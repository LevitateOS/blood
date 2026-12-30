/*
 * Thin Linux syscall/ABI shim for blood/part.
 * Equivalent to Rust's `libc` + `std::process::Command`: zero business logic,
 * only syscalls (stat/lstat/statfs/termios/sigaction/O_EXCL), /dev/urandom,
 * and subprocess orchestration (sync and non-blocking async pool for parallel
 * mkfs/LUKS2 formatting).
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#ifndef TMPFS_MAGIC
#define TMPFS_MAGIC 0x01021994
#endif
#ifndef RAMFS_MAGIC
#define RAMFS_MAGIC 0x858458f6
#endif

static volatile sig_atomic_t g_ending_signal = 0;

static void note_signal_handler(int sig) {
    g_ending_signal = sig;
}

static void set_ending_signals(void (*handler)(int), int flags) {
    int sigs[3] = { SIGINT, SIGTERM, SIGHUP };
    for (int i = 0; i < 3; i++) {
        struct sigaction old_sa;
        memset(&old_sa, 0, sizeof(old_sa));
        sigaction(sigs[i], NULL, &old_sa);
        if (old_sa.sa_handler == SIG_IGN) {
            continue;
        }
        struct sigaction new_sa;
        memset(&new_sa, 0, sizeof(new_sa));
        new_sa.sa_handler = handler;
        new_sa.sa_flags = flags;
        sigemptyset(&new_sa.sa_mask);
        sigaction(sigs[i], &new_sa, NULL);
    }
}

void rp_note_ending_signals(void) {
    set_ending_signals(note_signal_handler, SA_RESTART);
}

void rp_restore_ending_signals(void) {
    set_ending_signals(SIG_DFL, 0);
}

int32_t rp_interrupted(void) {
    return (int32_t)g_ending_signal;
}

uint32_t rp_geteuid(void) {
    return (uint32_t)geteuid();
}

int32_t rp_errno(void) {
    return errno;
}

int32_t rp_getpid(void) {
    return (int32_t)getpid();
}

void rp_sleep_ms(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000U;
    ts.tv_nsec = (long)(ms % 1000U) * 1000000L;
    nanosleep(&ts, NULL);
}

uint64_t rp_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

int32_t rp_is_block_device(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return S_ISBLK(st.st_mode) ? 1 : 0;
}

int32_t rp_stat_mode(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return (int32_t)(st.st_mode & 07777);
}

int32_t rp_lstat_is_dir(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return -1;
    return S_ISDIR(st.st_mode) ? 1 : 0;
}

int32_t rp_stat_is_file(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return S_ISREG(st.st_mode) ? 1 : 0;
}

int32_t rp_lstat_exists(const char *path) {
    struct stat st;
    if (lstat(path, &st) == 0) return 1;
    if (errno == ENOENT) return 0;
    return -1;
}

int32_t rp_stat_exists(const char *path) {
    struct stat st;
    if (stat(path, &st) == 0) return 1;
    if (errno == ENOENT) return 0;
    return -1;
}

int32_t rp_realpath(const char *path, uint8_t *buf, uint64_t cap) {
    char *resolved = realpath(path, NULL);
    if (!resolved) return -1;
    size_t len = strlen(resolved);
    if (len > cap) {
        free(resolved);
        errno = ENAMETOOLONG;
        return -1;
    }
    if (len > 0) memcpy(buf, resolved, len);
    free(resolved);
    return (int32_t)len;
}

int32_t rp_chmod(const char *path, uint32_t mode) {
    return chmod(path, (mode_t)mode);
}

int32_t rp_unlink(const char *path) {
    return unlink(path);
}

static int g_rp_cleanse_loaded = 0;
static void (*g_rp_openssl_cleanse)(void *ptr, size_t len) = NULL;

void rp_zeroize(uint8_t *buf, uint64_t len) {
    if (!buf || len == 0) return;
    if (!g_rp_cleanse_loaded) {
        g_rp_cleanse_loaded = 1;
        void *lib = dlopen("libcrypto.so.4", RTLD_LAZY | RTLD_LOCAL);
        if (!lib) lib = dlopen("libcrypto.so.3", RTLD_LAZY | RTLD_LOCAL);
        if (!lib) lib = dlopen("libcrypto.so", RTLD_LAZY | RTLD_LOCAL);
        if (lib) {
            *(void **)(&g_rp_openssl_cleanse) = dlsym(lib, "OPENSSL_cleanse");
        }
    }
    if (g_rp_openssl_cleanse) {
        g_rp_openssl_cleanse(buf, (size_t)len);
    } else {
        explicit_bzero(buf, (size_t)len);
    }
}

int32_t rp_ensure_run_dir_0700(const char *path) {
    if (mkdir(path, 0700) != 0 && errno != EEXIST) {
        return -1;
    }
    struct stat lst;
    if (lstat(path, &lst) != 0) return -1;
    if (!S_ISDIR(lst.st_mode) || lst.st_uid != 0) {
        errno = EPERM;
        return -1;
    }
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat fst;
    if (fstat(fd, &fst) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    if (!S_ISDIR(fst.st_mode) || fst.st_uid != 0) {
        close(fd);
        errno = EPERM;
        return -1;
    }
    if (fchmod(fd, 0700) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    close(fd);
    return 0;
}

int32_t rp_create_swapfile_0600(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (fchmod(fd, 0600) != 0) {
        int saved = errno;
        close(fd);
        unlink(path);
        errno = saved;
        return -1;
    }
    if (close(fd) != 0) {
        int saved = errno;
        unlink(path);
        errno = saved;
        return -1;
    }
    return 0;
}

int64_t rp_read_file_capped(const char *path, uint8_t *buf, uint64_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    uint64_t total = 0;
    while (total < cap) {
        ssize_t n = read(fd, buf + total, (size_t)(cap - total));
        if (n > 0) {
            total += (uint64_t)n;
        } else if (n == 0) {
            close(fd);
            return (int64_t)total;
        } else if (errno == EINTR) {
            continue;
        } else {
            int saved = errno;
            rp_zeroize(buf, cap);
            close(fd);
            errno = saved;
            return -1;
        }
    }
    /* Probe 1 more byte to detect files exceeding cap. */
    uint8_t extra = 0;
    for (;;) {
        ssize_t n = read(fd, &extra, 1);
        if (n < 0 && errno == EINTR) continue;
        close(fd);
        if (n > 0) {
            rp_zeroize(&extra, sizeof(extra));
            rp_zeroize(buf, cap);
            errno = EFBIG;
            return -2;
        }
        if (n < 0) {
            int saved = errno;
            rp_zeroize(buf, cap);
            errno = saved;
            return -1;
        }
        return (int64_t)total;
    }
}

int32_t rp_write_new_0600(const char *path, const uint8_t *data, uint64_t len) {
    if (unlink(path) != 0 && errno != ENOENT) {
        return -1;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    uint64_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, (size_t)(len - off));
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        off += (uint64_t)n;
    }
    if (close(fd) != 0) return -1;
    return 0;
}

int32_t rp_open_exclusive(const char *path) {
    int fd = open(path, O_RDONLY | O_EXCL | O_CLOEXEC);
    if (fd < 0) return -errno;
    close(fd);
    return 0;
}

int32_t rp_on_memory_fs(const char *path) {
    struct statfs sfs;
    if (statfs(path, &sfs) != 0) return 0;
    uint64_t magic = (uint64_t)sfs.f_type;
    /* Linux RAMFS_MAGIC is 0x858458f6 */
    return (magic == 0x01021994ULL || magic == 0x858458f6ULL) ? 1 : 0;
}

int64_t rp_seek_end(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    off_t end = lseek(fd, 0, SEEK_END);
    int saved = errno;
    close(fd);
    errno = saved;
    return (int64_t)end;
}

int32_t rp_isatty_stdin(void) {
    return isatty(STDIN_FILENO) ? 1 : 0;
}

static uint8_t *g_stdin_buf = NULL;
static uint64_t g_stdin_len = 0;

#define RP_MAX_STDIN_BYTES (16ULL * 1024ULL * 1024ULL)

/*
 * Read all bytes from STDIN_FILENO into a dynamically grown heap buffer (capped at 16 MiB).
 * Returns >= 0 total byte count on success, or -1 on error (errno set).
 */
int64_t rp_read_stdin_all(void) {
    free(g_stdin_buf);
    g_stdin_buf = NULL;
    g_stdin_len = 0;
    uint64_t cap = 4096;
    uint8_t *buf = (uint8_t *)malloc((size_t)cap);
    if (!buf) {
        errno = ENOMEM;
        return -1;
    }
    uint64_t len = 0;
    for (;;) {
        if (len == RP_MAX_STDIN_BYTES) {
            uint8_t extra = 0;
            ssize_t probe;
            do {
                probe = read(STDIN_FILENO, &extra, 1);
            } while (probe < 0 && errno == EINTR);
            if (probe == 0) break;
            int saved = (probe > 0) ? EFBIG : errno;
            free(buf);
            errno = saved;
            return -1;
        }
        if (len == cap) {
            uint64_t ncap = (cap > RP_MAX_STDIN_BYTES / 2) ? RP_MAX_STDIN_BYTES : (cap * 2);
            uint8_t *nb = (uint8_t *)realloc(buf, (size_t)ncap);
            if (!nb) {
                free(buf);
                errno = ENOMEM;
                return -1;
            }
            buf = nb;
            cap = ncap;
        }
        ssize_t n = read(STDIN_FILENO, buf + len, (size_t)(cap - len));
        if (n > 0) {
            len += (uint64_t)n;
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            int saved = errno;
            free(buf);
            errno = saved;
            return -1;
        }
    }
    g_stdin_buf = buf;
    g_stdin_len = len;
    return (int64_t)len;
}

int64_t rp_stdin_copy_slice(uint64_t off, uint8_t *dst, uint64_t cap) {
    if (!g_stdin_buf || off >= g_stdin_len || cap == 0) return 0;
    uint64_t rem = g_stdin_len - off;
    uint64_t n = rem < cap ? rem : cap;
    memcpy(dst, g_stdin_buf + off, (size_t)n);
    return (int64_t)n;
}

void rp_stdin_free(void) {
    free(g_stdin_buf);
    g_stdin_buf = NULL;
    g_stdin_len = 0;
}

int32_t rp_random_bytes(uint8_t *buf, uint64_t len) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    uint64_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, buf + off, (size_t)(len - off));
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            return -e;
        }
        if (n == 0) {
            close(fd);
            return -EIO;
        }
        off += (uint64_t)n;
    }
    close(fd);
    return 0;
}

/*
 * Read a secret line from /dev/tty (or /dev/console) with echo disabled.
 * Returns >= 0 byte count on success, or negative error:
 *   -1: cannot open tty/console
 *   -2: tcgetattr failed
 *   -3: read error
 *   -4: buffer overflow
 */
int32_t rp_read_secret(const char *prompt, uint8_t *buf, uint64_t cap) {
    int fd = open("/dev/tty", O_RDWR | O_CLOEXEC);
    if (fd < 0) fd = open("/dev/console", O_RDWR | O_CLOEXEC);
    if (fd < 0) return -1;

    size_t plen = strlen(prompt);
    if (plen > 0) {
        ssize_t ignored = write(fd, prompt, plen);
        (void)ignored;
    }

    struct termios saved, term;
    if (tcgetattr(fd, &saved) != 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -2;
    }
    term = saved;
    term.c_lflag &= (tcflag_t)~(ECHO | ECHONL);
    tcsetattr(fd, TCSANOW, &term);

    g_ending_signal = 0;
    set_ending_signals(note_signal_handler, 0);

    uint8_t local[4096];
    uint64_t max_len = cap < sizeof(local) ? cap : (uint64_t)sizeof(local);
    uint64_t len = 0;
    int err = 0;
    for (;;) {
        uint8_t ch = 0;
        ssize_t n = read(fd, &ch, 1);
        if (n == 0) {
            rp_zeroize(&ch, sizeof(ch));
            break;
        }
        if (n < 0) {
            rp_zeroize(&ch, sizeof(ch));
            err = (errno == 0) ? EIO : errno;
            break;
        }
        if (ch == '\n') {
            rp_zeroize(&ch, sizeof(ch));
            break;
        }
        if (len >= max_len) {
            rp_zeroize(&ch, sizeof(ch));
            err = -4;
            break;
        }
        local[len++] = ch;
        rp_zeroize(&ch, sizeof(ch));
    }

    tcsetattr(fd, TCSANOW, &saved);
    {
        ssize_t ignored = write(fd, "\n", 1);
        (void)ignored;
    }
    close(fd);
    set_ending_signals(SIG_DFL, 0);

    if (g_ending_signal != 0) {
        int sig = (int)g_ending_signal;
        g_ending_signal = 0;
        rp_zeroize(local, sizeof(local));
        if (buf && cap > 0) rp_zeroize(buf, cap);
        raise(sig);
    }

    if (err == -4) {
        rp_zeroize(local, sizeof(local));
        if (buf && cap > 0) rp_zeroize(buf, cap);
        return -4;
    }
    if (err != 0) {
        rp_zeroize(local, sizeof(local));
        if (buf && cap > 0) rp_zeroize(buf, cap);
        errno = err;
        return -3;
    }
    while (len > 0 && (local[len - 1] == '\n' || local[len - 1] == '\r')) {
        len--;
    }
    if (len > 0) memcpy(buf, local, (size_t)len);
    rp_zeroize(local, sizeof(local));
    return (int32_t)len;
}

/* ---------------------------------------------------------------- subprocess pool */

#define RP_MAX_PROCS 64

typedef struct {
    int active;
    int exited;
    int exec_errno;
    int io_oom;
    int status;
    pid_t pid;
    int in_w;
    int out_r;
    int err_r;
    int exec_err_r;
    uint8_t *stdin_buf;
    uint64_t stdin_len;
    uint64_t stdin_off;
    uint8_t *out_buf;
    uint64_t out_len;
    uint64_t out_cap;
    uint8_t *err_buf;
    uint64_t err_len;
    uint64_t err_cap;
} RpProc;

static RpProc g_procs[RP_MAX_PROCS];

static int buf_append(uint8_t **buf, uint64_t *len, uint64_t *cap, const uint8_t *src, uint64_t n) {
    if (n == 0) return 0;
    if (*len > UINT64_MAX - n) return -1;
    uint64_t need = *len + n;
    if (need > SIZE_MAX) return -1;
    if (need > *cap) {
        uint64_t ncap = (*cap == 0) ? 4096 : *cap;
        while (ncap < need) {
            if (ncap > UINT64_MAX / 2 || ncap > SIZE_MAX / 2) {
                ncap = need;
                break;
            }
            ncap *= 2;
        }
        uint8_t *nb = (uint8_t *)realloc(*buf, (size_t)ncap);
        if (!nb) return -1;
        *buf = nb;
        *cap = ncap;
    }
    memcpy(*buf + *len, src, (size_t)n);
    *len = need;
    return 0;
}

static char **rp_unpack_argv(const uint8_t *args_buf, uint64_t args_len, uint64_t args_n) {
    if (args_n >= SIZE_MAX / sizeof(char *)) {
        errno = ENOMEM;
        return NULL;
    }
    char **argv = (char **)calloc((size_t)args_n + 1, sizeof(char *));
    if (!argv) return NULL;
    uint64_t off = 0;
    for (uint64_t i = 0; i < args_n; i++) {
        if (off >= args_len) {
            free(argv);
            errno = EINVAL;
            return NULL;
        }
        argv[i] = (char *)(args_buf + off);
        while (off < args_len && args_buf[off] != 0) off++;
        if (off >= args_len) {
            free(argv);
            errno = EINVAL;
            return NULL;
        }
        off++;
    }
    argv[args_n] = NULL;
    return argv;
}

static void rp_set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

/*
 * Start a subprocess with packed NUL-separated argv.
 * Returns slot handle 0..63 on success, -1 on fork/pipe/slot/alloc error.
 * If execvp fails, the child writes errno over a CLOEXEC pipe, reported by
 * rp_cmd_finish as -(1000 + errno).
 */
int32_t rp_cmd_start(const char *exe,
                     const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
                     const uint8_t *stdin_buf, uint64_t stdin_len,
                     int32_t lc_all_c) {
    int slot = -1;
    for (int i = 0; i < RP_MAX_PROCS; i++) {
        if (!g_procs[i].active) { slot = i; break; }
    }
    if (slot < 0) { errno = EAGAIN; return -1; }

    char **argv = rp_unpack_argv(args_buf, args_len, args_n);
    if (!argv) return -1;

    uint8_t *stdin_copy = NULL;
    if (stdin_len > 0 && stdin_buf != NULL) {
        if (stdin_len > SIZE_MAX) {
            free(argv);
            errno = ENOMEM;
            return -1;
        }
        stdin_copy = (uint8_t *)malloc((size_t)stdin_len);
        if (!stdin_copy) {
            free(argv);
            errno = ENOMEM;
            return -1;
        }
        memcpy(stdin_copy, stdin_buf, (size_t)stdin_len);
    }

    int pin[2] = {-1, -1}, pout[2] = {-1, -1}, perr[2] = {-1, -1}, pexec[2] = {-1, -1};
    if (pipe2(pin, O_CLOEXEC) != 0) {
        int saved = errno;
        free(stdin_copy); free(argv);
        errno = saved;
        return -1;
    }
    if (pipe2(pout, O_CLOEXEC) != 0) {
        int saved = errno;
        close(pin[0]); close(pin[1]);
        free(stdin_copy); free(argv);
        errno = saved;
        return -1;
    }
    if (pipe2(perr, O_CLOEXEC) != 0) {
        int saved = errno;
        close(pin[0]); close(pin[1]); close(pout[0]); close(pout[1]);
        free(stdin_copy); free(argv);
        errno = saved;
        return -1;
    }
    if (pipe2(pexec, O_CLOEXEC) != 0) {
        int saved = errno;
        close(pin[0]); close(pin[1]); close(pout[0]); close(pout[1]); close(perr[0]); close(perr[1]);
        free(stdin_copy); free(argv);
        errno = saved;
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        int saved = errno;
        close(pin[0]); close(pin[1]); close(pout[0]); close(pout[1]);
        close(perr[0]); close(perr[1]); close(pexec[0]); close(pexec[1]);
        free(stdin_copy); free(argv);
        errno = saved;
        return -1;
    }
    if (pid == 0) {
        dup2(pin[0], 0);
        dup2(pout[1], 1);
        dup2(perr[1], 2);
        close(pin[0]); close(pin[1]);
        close(pout[0]); close(pout[1]);
        close(perr[0]); close(perr[1]);
        close(pexec[0]);
        /* pexec[1] stays CLOEXEC so execvp success closes it */

        if (lc_all_c) {
            setenv("LC_ALL", "C", 1);
        }
        execvp(exe, argv);
        int e = errno;
        ssize_t ignored = write(pexec[1], &e, sizeof(e));
        (void)ignored;
        _exit(127);
    }

    free(argv);
    close(pin[0]);
    close(pout[1]);
    close(perr[1]);
    close(pexec[1]);

    RpProc *p = &g_procs[slot];
    memset(p, 0, sizeof(*p));
    p->active = 1;
    p->pid = pid;
    p->in_w = pin[1];
    p->out_r = pout[0];
    p->err_r = perr[0];
    p->exec_err_r = pexec[0];

    rp_set_nonblock(p->in_w);
    rp_set_nonblock(p->out_r);
    rp_set_nonblock(p->err_r);

    if (stdin_copy != NULL) {
        p->stdin_buf = stdin_copy;
        p->stdin_len = stdin_len;
    } else {
        close(p->in_w);
        p->in_w = -1;
    }

    /* Check exec_err_r synchronously (blocks only until child calls execvp or fails) */
    int exec_e = 0;
    ssize_t got = 0;
    do {
        got = read(p->exec_err_r, &exec_e, sizeof(exec_e));
    } while (got < 0 && errno == EINTR);
    close(p->exec_err_r);
    p->exec_err_r = -1;
    if (got == (ssize_t)sizeof(exec_e) && exec_e != 0) {
        p->exec_errno = exec_e;
        if (p->in_w >= 0) { close(p->in_w); p->in_w = -1; }
    }
    return slot;
}

static void pump_proc(RpProc *p) {
    if (!p->active) return;

    if (p->in_w >= 0) {
        while (p->stdin_off < p->stdin_len) {
            ssize_t n = write(p->in_w, p->stdin_buf + p->stdin_off, (size_t)(p->stdin_len - p->stdin_off));
            if (n > 0) {
                p->stdin_off += (uint64_t)n;
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            } else {
                p->stdin_off = p->stdin_len;
                break;
            }
        }
        if (p->stdin_off >= p->stdin_len) {
            close(p->in_w);
            p->in_w = -1;
        }
    }

    if (p->out_r >= 0) {
        uint8_t tmp[8192];
        for (;;) {
            ssize_t n = read(p->out_r, tmp, sizeof(tmp));
            if (n > 0) {
                if (!p->io_oom && buf_append(&p->out_buf, &p->out_len, &p->out_cap, tmp, (uint64_t)n) != 0) {
                    p->io_oom = 1;
                }
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            } else {
                close(p->out_r);
                p->out_r = -1;
                break;
            }
        }
    }

    if (p->err_r >= 0) {
        uint8_t tmp[4096];
        for (;;) {
            ssize_t n = read(p->err_r, tmp, sizeof(tmp));
            if (n > 0) {
                if (!p->io_oom && buf_append(&p->err_buf, &p->err_len, &p->err_cap, tmp, (uint64_t)n) != 0) {
                    p->io_oom = 1;
                }
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            } else {
                close(p->err_r);
                p->err_r = -1;
                break;
            }
        }
    }

    if (!p->exited) {
        pid_t r = waitpid(p->pid, &p->status, WNOHANG);
        if (r == p->pid) {
            p->exited = 1;
        }
    }
}

/* Returns 1 if finished (pipes closed and reaped), 0 if still running, -1 if bad handle. */
int32_t rp_cmd_poll(int32_t handle) {
    if (handle < 0 || handle >= RP_MAX_PROCS || !g_procs[handle].active) return -1;
    RpProc *p = &g_procs[handle];
    pump_proc(p);
    if (p->in_w < 0 && p->out_r < 0 && p->err_r < 0 && p->exited) {
        return 1;
    }
    return 0;
}

/* Poll all active subprocess pipes for up to timeout_ms. */
int32_t rp_cmd_wait_step(int32_t timeout_ms) {
    struct pollfd pfds[RP_MAX_PROCS * 3];
    nfds_t nfds = 0;
    for (int i = 0; i < RP_MAX_PROCS; i++) {
        RpProc *p = &g_procs[i];
        if (!p->active) continue;
        if (p->in_w >= 0) { pfds[nfds].fd = p->in_w; pfds[nfds].events = POLLOUT; pfds[nfds].revents = 0; nfds++; }
        if (p->out_r >= 0) { pfds[nfds].fd = p->out_r; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++; }
        if (p->err_r >= 0) { pfds[nfds].fd = p->err_r; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++; }
    }
    if (nfds == 0) {
        if (timeout_ms > 0) rp_sleep_ms((uint32_t)(timeout_ms > 10 ? 10 : timeout_ms));
        return 0;
    }
    return (int32_t)poll(pfds, nfds, timeout_ms);
}

int32_t rp_cmd_stdout_len(int32_t handle) {
    if (handle < 0 || handle >= RP_MAX_PROCS || !g_procs[handle].active) return -1;
    return (int32_t)g_procs[handle].out_len;
}

int32_t rp_cmd_stderr_len(int32_t handle) {
    if (handle < 0 || handle >= RP_MAX_PROCS || !g_procs[handle].active) return -1;
    return (int32_t)g_procs[handle].err_len;
}

uint64_t rp_cmd_out_len_u64(int32_t handle, int32_t which) {
    if (handle < 0 || handle >= RP_MAX_PROCS || !g_procs[handle].active) return 0;
    RpProc *p = &g_procs[handle];
    return which == 0 ? p->out_len : p->err_len;
}

int64_t rp_cmd_copy_slice(int32_t handle, int32_t which, uint64_t off, uint8_t *dst, uint64_t cap) {
    if (handle < 0 || handle >= RP_MAX_PROCS || !g_procs[handle].active) return -1;
    RpProc *p = &g_procs[handle];
    const uint8_t *src = which == 0 ? p->out_buf : p->err_buf;
    uint64_t total = which == 0 ? p->out_len : p->err_len;
    if (!src || off >= total || cap == 0) return 0;
    uint64_t rem = total - off;
    uint64_t n = rem < cap ? rem : cap;
    memcpy(dst, src + off, (size_t)n);
    return (int64_t)n;
}

/* Wait until a subprocess finishes and all pipes drain, without freeing its buffers. */
int32_t rp_cmd_wait(int32_t handle) {
    if (handle < 0 || handle >= RP_MAX_PROCS || !g_procs[handle].active) return -1;
    RpProc *p = &g_procs[handle];
    while (p->in_w >= 0 || p->out_r >= 0 || p->err_r >= 0 || !p->exited) {
        pump_proc(p);
        if (p->in_w < 0 && p->out_r < 0 && p->err_r < 0 && p->exited) break;
        struct pollfd pfds[3];
        nfds_t nfds = 0;
        if (p->in_w >= 0) { pfds[nfds].fd = p->in_w; pfds[nfds].events = POLLOUT; pfds[nfds].revents = 0; nfds++; }
        if (p->out_r >= 0) { pfds[nfds].fd = p->out_r; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++; }
        if (p->err_r >= 0) { pfds[nfds].fd = p->err_r; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++; }
        if (nfds == 0) {
            if (!p->exited) {
                pid_t r;
                do { r = waitpid(p->pid, &p->status, 0); } while (r < 0 && errno == EINTR);
                if (r == p->pid || r < 0) p->exited = 1;
            }
            break;
        }
        poll(pfds, nfds, 20);
    }
    return 0;
}

int32_t rp_cmd_copy_out(int32_t handle, uint8_t *out_buf, uint64_t out_cap, uint8_t *err_buf, uint64_t err_cap,
                        uint64_t *out_len, uint64_t *err_len) {
    if (handle < 0 || handle >= RP_MAX_PROCS || !g_procs[handle].active) return -1;
    RpProc *p = &g_procs[handle];
    uint64_t ol = p->out_len < out_cap ? p->out_len : out_cap;
    uint64_t el = p->err_len < err_cap ? p->err_len : err_cap;
    if (ol > 0) memcpy(out_buf, p->out_buf, (size_t)ol);
    if (el > 0) memcpy(err_buf, p->err_buf, (size_t)el);
    *out_len = ol;
    *err_len = el;
    return 0;
}

/* Reap and free a finished (or blocking-wait) slot, returning exit status or -(1000+exec_errno). */
int32_t rp_cmd_finish(int32_t handle) {
    if (handle < 0 || handle >= RP_MAX_PROCS || !g_procs[handle].active) return -1;
    RpProc *p = &g_procs[handle];
    while (p->in_w >= 0 || p->out_r >= 0 || p->err_r >= 0 || !p->exited) {
        pump_proc(p);
        if (p->in_w < 0 && p->out_r < 0 && p->err_r < 0 && p->exited) break;
        struct pollfd pfds[3];
        nfds_t nfds = 0;
        if (p->in_w >= 0) { pfds[nfds].fd = p->in_w; pfds[nfds].events = POLLOUT; pfds[nfds].revents = 0; nfds++; }
        if (p->out_r >= 0) { pfds[nfds].fd = p->out_r; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++; }
        if (p->err_r >= 0) { pfds[nfds].fd = p->err_r; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++; }
        if (nfds == 0) {
            if (!p->exited) {
                pid_t r;
                do { r = waitpid(p->pid, &p->status, 0); } while (r < 0 && errno == EINTR);
                if (r == p->pid || r < 0) p->exited = 1;
            }
            break;
        }
        poll(pfds, nfds, 20);
    }
    int rc;
    if (p->exec_errno != 0) {
        rc = -(1000 + p->exec_errno);
    } else if (p->io_oom) {
        rc = -(1000 + ENOMEM);
    } else if (WIFEXITED(p->status)) {
        rc = WEXITSTATUS(p->status);
    } else {
        rc = -WTERMSIG(p->status);
        if (rc == 0) rc = -1;
    }
    if (p->stdin_buf && p->stdin_len > 0) {
        rp_zeroize(p->stdin_buf, p->stdin_len);
    }
    free(p->stdin_buf);
    free(p->out_buf);
    free(p->err_buf);
    memset(p, 0, sizeof(*p));
    return rc;
}

int32_t rp_cmd_wait_collect(int32_t handle,
                            uint8_t *out_buf, uint64_t out_cap,
                            uint8_t *err_buf, uint64_t err_cap,
                            uint64_t *out_len, uint64_t *err_len) {
    if (handle < 0 || handle >= RP_MAX_PROCS || !g_procs[handle].active) return -1;
    RpProc *p = &g_procs[handle];
    while (p->in_w >= 0 || p->out_r >= 0 || p->err_r >= 0 || !p->exited) {
        pump_proc(p);
        if (p->in_w < 0 && p->out_r < 0 && p->err_r < 0 && p->exited) break;
        struct pollfd pfds[3];
        nfds_t nfds = 0;
        if (p->in_w >= 0) { pfds[nfds].fd = p->in_w; pfds[nfds].events = POLLOUT; pfds[nfds].revents = 0; nfds++; }
        if (p->out_r >= 0) { pfds[nfds].fd = p->out_r; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++; }
        if (p->err_r >= 0) { pfds[nfds].fd = p->err_r; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++; }
        if (nfds == 0) {
            if (!p->exited) {
                pid_t r;
                do { r = waitpid(p->pid, &p->status, 0); } while (r < 0 && errno == EINTR);
                if (r == p->pid || r < 0) p->exited = 1;
            }
            break;
        }
        poll(pfds, nfds, 20);
    }
    uint64_t ol = p->out_len < out_cap ? p->out_len : out_cap;
    uint64_t el = p->err_len < err_cap ? p->err_len : err_cap;
    if (ol > 0) memcpy(out_buf, p->out_buf, (size_t)ol);
    if (el > 0) memcpy(err_buf, p->err_buf, (size_t)el);
    *out_len = ol;
    *err_len = el;
    int rc;
    if (p->exec_errno != 0) {
        rc = -(1000 + p->exec_errno);
    } else if (p->io_oom) {
        rc = -(1000 + ENOMEM);
    } else if (WIFEXITED(p->status)) {
        rc = WEXITSTATUS(p->status);
    } else {
        rc = -WTERMSIG(p->status);
        if (rc == 0) rc = -1;
    }
    if (p->stdin_buf && p->stdin_len > 0) {
        rp_zeroize(p->stdin_buf, p->stdin_len);
    }
    free(p->stdin_buf);
    free(p->out_buf);
    free(p->err_buf);
    memset(p, 0, sizeof(*p));
    return rc;
}

int32_t rp_run_cmd(const char *exe,
                   const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
                   const uint8_t *stdin_buf, uint64_t stdin_len,
                   int32_t lc_all_c,
                   uint8_t *out_buf, uint64_t out_cap,
                   uint8_t *err_buf, uint64_t err_cap,
                   uint64_t *out_len, uint64_t *err_len) {
    int32_t h = rp_cmd_start(exe, args_buf, args_len, args_n, stdin_buf, stdin_len, lc_all_c);
    if (h < 0) {
        *out_len = 0;
        *err_len = 0;
        return -1;
    }
    return rp_cmd_wait_collect(h, out_buf, out_cap, err_buf, err_cap, out_len, err_len);
}
