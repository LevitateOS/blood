/*
 * Thin Linux syscall/ABI shim for blood/install-split.
 * Exposes PTY, termios, poll, waitpid, SIGWINCH self-pipe, winsize,
 * monotonic clock, and EINTR-safe I/O helpers under the `is_` prefix.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

_Static_assert(sizeof(struct termios) <= 128, "saved termios buffer too small");

static int g_winch_read_fd = -1;
static volatile sig_atomic_t g_winch_write_fd = -1;
static struct sigaction g_prev_winch;
static int g_winch_installed = 0;

static volatile sig_atomic_t g_exit_sig = 0;
static struct sigaction g_prev_sigpipe;
static struct sigaction g_prev_sigterm;
static struct sigaction g_prev_sigint;
static struct sigaction g_prev_sighup;
static int g_signals_installed = 0;

static void is_exit_handler(int sig) {
    g_exit_sig = (sig_atomic_t)sig;
}

static void is_winch_handler(int sig) {
    (void)sig;
    int fd = (int)g_winch_write_fd;
    if (fd >= 0) {
        int saved = errno;
        uint8_t b = 1;
        ssize_t n = write(fd, &b, 1);
        (void)n;
        errno = saved;
    }
}

int32_t is_errno(void) { return errno; }

int32_t is_close(int32_t fd) {
    if (fd < 0) return 0;
    return close(fd);
}

int32_t is_isatty(int32_t fd) {
    return isatty(fd) == 1 ? 1 : 0;
}

int32_t is_stat_is_file(const char *path) {
    struct stat st;
    if (stat(path, &st) < 0) return 0;
    return S_ISREG(st.st_mode) ? 1 : 0;
}

int32_t is_set_nonblock(int32_t fd, int32_t on) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, on ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK));
}

int32_t is_get_winsize(int32_t fd, uint16_t *rows, uint16_t *cols) {
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    if (ioctl(fd, TIOCGWINSZ, &ws) < 0) return -1;
    if (ws.ws_row == 0 || ws.ws_col == 0) {
        errno = EINVAL;
        return -1;
    }
    *rows = ws.ws_row;
    *cols = ws.ws_col;
    return 0;
}

int32_t is_set_winsize(int32_t fd, uint16_t rows, uint16_t cols) {
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = rows;
    ws.ws_col = cols;
    return ioctl(fd, TIOCSWINSZ, &ws);
}

int32_t is_openpty(uint16_t rows, uint16_t cols, int32_t *out_master, int32_t *out_slave) {
    int flags = O_RDWR | O_NOCTTY | O_CLOEXEC;
    int master = posix_openpt(flags);
    if (master < 0) return -1;
    if (unlockpt(master) < 0) {
        int e = errno;
        close(master);
        errno = e;
        return -1;
    }
    int slave = -1;
#ifdef TIOCGPTPEER
    slave = ioctl(master, TIOCGPTPEER, flags);
#endif
    if (slave < 0) {
        if (grantpt(master) < 0) {
            int e = errno;
            close(master);
            errno = e;
            return -1;
        }
        char name_buf[128];
        if (ptsname_r(master, name_buf, sizeof(name_buf)) != 0) {
            int e = errno;
            close(master);
            errno = e;
            return -1;
        }
        slave = open(name_buf, flags);
        if (slave < 0) {
            int e = errno;
            close(master);
            errno = e;
            return -1;
        }
    }
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = rows;
    ws.ws_col = cols;
    (void)ioctl(slave, TIOCSWINSZ, &ws);
    struct termios t;
    memset(&t, 0, sizeof(t));
    if (tcgetattr(slave, &t) == 0) {
#ifdef IUTF8
        t.c_iflag |= IUTF8;
#endif
        (void)tcsetattr(slave, TCSANOW, &t);
    }
    *out_master = master;
    *out_slave = slave;
    return 0;
}

static char **is_unpack_argv(const uint8_t *buf, size_t len, size_t count) {
    char **arr = (char **)calloc(count + 1, sizeof(char *));
    if (!arr) return NULL;
    size_t pos = 0;
    for (size_t i = 0; i < count; i++) {
        if (pos >= len) {
            free(arr);
            return NULL;
        }
        arr[i] = (char *)(buf + pos);
        size_t rem = len - pos;
        size_t slen = strnlen(arr[i], rem);
        if (slen >= rem) {
            free(arr);
            return NULL;
        }
        pos += slen + 1;
    }
    arr[count] = NULL;
    return arr;
}

int32_t is_spawn_pty(
    const uint8_t *args_buf,
    size_t args_len,
    size_t args_n,
    const char *term_val,
    int32_t master_fd,
    int32_t slave_fd
) {
    char **argv = is_unpack_argv(args_buf, args_len, args_n);
    if (!argv || !argv[0]) {
        free(argv);
        errno = EINVAL;
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        free(argv);
        errno = e;
        return -1;
    }
    if (pid == 0) {
        if (master_fd >= 0) close(master_fd);
        if (g_winch_read_fd >= 0) close(g_winch_read_fd);
        int wfd = (int)g_winch_write_fd;
        if (wfd >= 0) close(wfd);
        if (setsid() < 0) _exit(126);
        if (ioctl(slave_fd, TIOCSCTTY, 0) < 0) _exit(126);
        if (slave_fd != 0 && dup2(slave_fd, 0) < 0) _exit(126);
        if (slave_fd != 1 && dup2(slave_fd, 1) < 0) _exit(126);
        if (slave_fd != 2 && dup2(slave_fd, 2) < 0) _exit(126);
        if (slave_fd > 2) close(slave_fd);
        (void)fcntl(0, F_SETFD, 0);
        (void)fcntl(1, F_SETFD, 0);
        (void)fcntl(2, F_SETFD, 0);

        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = SIG_DFL;
        for (int s = 1; s < NSIG; s++) {
            (void)sigaction(s, &sa, NULL);
        }
        sigset_t empty;
        sigemptyset(&empty);
        (void)sigprocmask(SIG_SETMASK, &empty, NULL);

        if (term_val && term_val[0] != '\0') {
            (void)setenv("TERM", term_val, 1);
        }
        execvp(argv[0], argv);
        _exit(errno == ENOENT ? 127 : 126);
    }
    free(argv);
    return (int32_t)pid;
}

int32_t is_tty_take_raw(int32_t fd, uint8_t *saved_termios_128) {
    struct termios t;
    memset(&t, 0, sizeof(t));
    if (tcgetattr(fd, &t) != 0) return -1;
    memset(saved_termios_128, 0, 128);
    memcpy(saved_termios_128, &t, sizeof(t));
    cfmakeraw(&t);
    return tcsetattr(fd, TCSADRAIN, &t);
}

int32_t is_tty_restore(int32_t fd, const uint8_t *saved_termios_128) {
    struct termios t;
    memcpy(&t, saved_termios_128, sizeof(t));
    return tcsetattr(fd, TCSADRAIN, &t);
}

int32_t is_install_sigwinch(void) {
    if (g_winch_installed) return g_winch_read_fd;
    int p[2];
    if (pipe2(p, O_CLOEXEC | O_NONBLOCK) < 0) return -1;
    g_winch_read_fd = p[0];
    g_winch_write_fd = p[1];
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = is_winch_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    if (sigaction(SIGWINCH, &sa, &g_prev_winch) < 0) {
        int e = errno;
        g_winch_write_fd = -1;
        g_winch_read_fd = -1;
        close(p[0]);
        close(p[1]);
        errno = e;
        return -1;
    }
    g_winch_installed = 1;
    return g_winch_read_fd;
}

void is_drain_sigwinch(int32_t fd) {
    if (fd < 0) return;
    uint8_t buf[64];
    while (read(fd, buf, sizeof(buf)) > 0) {
    }
}

void is_close_sigwinch(void) {
    if (!g_winch_installed) return;
    int wfd = (int)g_winch_write_fd;
    g_winch_write_fd = -1;
    (void)sigaction(SIGWINCH, &g_prev_winch, NULL);
    if (g_winch_read_fd >= 0) close(g_winch_read_fd);
    if (wfd >= 0) close(wfd);
    g_winch_read_fd = -1;
    g_winch_installed = 0;
}

int32_t is_install_signals(void) {
    if (g_signals_installed) return 0;
    g_exit_sig = 0;
    struct sigaction sa_ign;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    sigemptyset(&sa_ign.sa_mask);
    if (sigaction(SIGPIPE, &sa_ign, &g_prev_sigpipe) < 0) return -1;

    struct sigaction sa_exit;
    memset(&sa_exit, 0, sizeof(sa_exit));
    sa_exit.sa_handler = is_exit_handler;
    sigemptyset(&sa_exit.sa_mask);
    sa_exit.sa_flags = 0;
    if (sigaction(SIGTERM, &sa_exit, &g_prev_sigterm) < 0) {
        int e = errno;
        (void)sigaction(SIGPIPE, &g_prev_sigpipe, NULL);
        errno = e;
        return -1;
    }
    if (sigaction(SIGINT, &sa_exit, &g_prev_sigint) < 0) {
        int e = errno;
        (void)sigaction(SIGTERM, &g_prev_sigterm, NULL);
        (void)sigaction(SIGPIPE, &g_prev_sigpipe, NULL);
        errno = e;
        return -1;
    }
    if (sigaction(SIGHUP, &sa_exit, &g_prev_sighup) < 0) {
        int e = errno;
        (void)sigaction(SIGINT, &g_prev_sigint, NULL);
        (void)sigaction(SIGTERM, &g_prev_sigterm, NULL);
        (void)sigaction(SIGPIPE, &g_prev_sigpipe, NULL);
        errno = e;
        return -1;
    }
    g_signals_installed = 1;
    return 0;
}

void is_restore_signals(void) {
    if (!g_signals_installed) return;
    (void)sigaction(SIGHUP, &g_prev_sighup, NULL);
    (void)sigaction(SIGINT, &g_prev_sigint, NULL);
    (void)sigaction(SIGTERM, &g_prev_sigterm, NULL);
    (void)sigaction(SIGPIPE, &g_prev_sigpipe, NULL);
    g_signals_installed = 0;
}

int32_t is_exit_signal(void) {
    return (int32_t)g_exit_sig;
}

int32_t is_poll(
    const int32_t *fds,
    const int16_t *events,
    int16_t *revents,
    size_t n,
    int32_t timeout_ms
) {
    struct pollfd p[8];
    if (n > 8) {
        errno = EINVAL;
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        p[i].fd = fds[i];
        p[i].events = events[i];
        p[i].revents = 0;
    }
    int rc = poll(p, (nfds_t)n, timeout_ms);
    if (rc < 0) {
        if (errno == EINTR) return 0;
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        revents[i] = p[i].revents;
    }
    return rc;
}

int64_t is_read_eintr(int32_t fd, uint8_t *buf, size_t len) {
    for (;;) {
        ssize_t n = read(fd, buf, len);
        if (n < 0 && errno == EINTR) continue;
        return (int64_t)n;
    }
}

int64_t is_write_eintr(int32_t fd, const uint8_t *buf, size_t len) {
    for (;;) {
        ssize_t n = write(fd, buf, len);
        if (n < 0 && errno == EINTR) continue;
        return (int64_t)n;
    }
}

int32_t is_write_all(int32_t fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                if (g_exit_sig != 0) {
                    errno = EINTR;
                    return -1;
                }
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (g_exit_sig != 0) {
                    errno = EINTR;
                    return -1;
                }
                struct pollfd pfd;
                pfd.fd = fd;
                pfd.events = POLLOUT;
                pfd.revents = 0;
                int pr = poll(&pfd, 1, 100);
                if (g_exit_sig != 0) {
                    errno = EINTR;
                    return -1;
                }
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    return -1;
                }
                if (pr > 0 && (pfd.revents & (POLLERR | POLLNVAL | POLLHUP))) {
                    errno = EIO;
                    return -1;
                }
                continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

int32_t is_kill(int32_t pid, int32_t sig) {
    return kill((pid_t)pid, sig);
}

int32_t is_waitpid_nohang(int32_t pid, int32_t *out_status) {
    int st = 0;
    pid_t r = waitpid((pid_t)pid, &st, WNOHANG);
    if (r > 0 && out_status) *out_status = st;
    return (int32_t)r;
}

int32_t is_waitpid_block(int32_t pid, int32_t *out_status) {
    int st = 0;
    pid_t r;
    do {
        r = waitpid((pid_t)pid, &st, 0);
    } while (r < 0 && errno == EINTR);
    if (r > 0 && out_status) *out_status = st;
    return (int32_t)r;
}

int32_t is_wifexited(int32_t status) {
    return WIFEXITED(status) ? 1 : 0;
}

int32_t is_wexitstatus(int32_t status) {
    return WEXITSTATUS(status);
}

int32_t is_wifsignaled(int32_t status) {
    return WIFSIGNALED(status) ? 1 : 0;
}

int32_t is_wtermsig(int32_t status) {
    return WTERMSIG(status);
}

uint64_t is_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

int32_t is_waitpid_timeout(int32_t pid, int32_t *out_status, int32_t timeout_ms) {
    uint64_t deadline = is_monotonic_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 0);
    for (;;) {
        int st = 0;
        pid_t r = waitpid((pid_t)pid, &st, WNOHANG);
        if (r > 0) {
            if (out_status) *out_status = st;
            return (int32_t)r;
        }
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (is_monotonic_ms() >= deadline) return 0;
        struct timespec ts;
        ts.tv_sec = 0;
        ts.tv_nsec = 2000000L;
        nanosleep(&ts, NULL);
    }
}
