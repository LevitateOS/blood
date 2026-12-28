/*
 * Thin Linux syscall/ABI shim for blood/init.
 * Equivalent to Rust's `libc` / `tempfile` / `PermissionsExt` helpers:
 * zero business logic, only symlink, chmod, getpid, mkdtemp, errno,
 * and mode-preserving file write/copy.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

int32_t ri_errno(void) { return errno; }
int32_t ri_getpid(void) { return (int32_t)getpid(); }
int32_t ri_getcwd(uint8_t *buf, uint64_t cap) {
    if (!getcwd((char *)buf, (size_t)cap)) return -1;
    return (int32_t)strlen((const char *)buf);
}
int32_t ri_symlink(const char *target, const char *linkpath) { return symlink(target, linkpath); }
int32_t ri_chmod(const char *path, uint32_t mode) { return chmod(path, (mode_t)(mode & 07777U)); }

int32_t ri_mkdtemp(uint8_t *buf, uint64_t cap) {
    if (cap == 0) { errno = EINVAL; return -1; }
    size_t len = strnlen((const char *)buf, (size_t)cap);
    if (len >= (size_t)cap) { errno = EINVAL; return -1; }
    char *res = mkdtemp((char *)buf);
    if (!res) return -1;
    return (int32_t)strlen(res);
}

int32_t ri_write_file_mode(const char *path, const uint8_t *data, uint64_t len, uint32_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, (mode_t)(mode & 07777U));
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < (size_t)len) {
        ssize_t n = write(fd, data + off, (size_t)len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        off += (size_t)n;
    }
    if (fchmod(fd, (mode_t)(mode & 07777U)) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    if (close(fd) != 0) return -1;
    return 0;
}

int32_t ri_write_file_mode_sync(const char *path, const uint8_t *data, uint64_t len, uint32_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, (mode_t)(mode & 07777U));
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < (size_t)len) {
        ssize_t n = write(fd, data + off, (size_t)len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        off += (size_t)n;
    }
    if (fchmod(fd, (mode_t)(mode & 07777U)) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    if (fsync(fd) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    if (close(fd) != 0) return -1;
    return 0;
}

int32_t ri_mkstemp_write_mode(uint8_t *tmpl, uint64_t cap, const uint8_t *data, uint64_t len, uint32_t mode) {
    if (cap == 0) { errno = EINVAL; return -1; }
    size_t tlen = strnlen((const char *)tmpl, (size_t)cap);
    if (tlen >= (size_t)cap) { errno = EINVAL; return -1; }
    int fd = mkostemp((char *)tmpl, O_CLOEXEC);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < (size_t)len) {
        ssize_t n = write(fd, data + off, (size_t)len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            close(fd);
            unlink((const char *)tmpl);
            errno = saved;
            return -1;
        }
        off += (size_t)n;
    }
    if (fchmod(fd, (mode_t)(mode & 07777U)) != 0) {
        int saved = errno;
        close(fd);
        unlink((const char *)tmpl);
        errno = saved;
        return -1;
    }
    if (fsync(fd) != 0) {
        int saved = errno;
        close(fd);
        unlink((const char *)tmpl);
        errno = saved;
        return -1;
    }
    if (close(fd) != 0) {
        int saved = errno;
        unlink((const char *)tmpl);
        errno = saved;
        return -1;
    }
    return (int32_t)strlen((const char *)tmpl);
}

int32_t ri_nproc(void) {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    if (n < 1) return 1;
    if (n > 64) return 64;
    return (int32_t)n;
}

static char **ri_unpack_argv(const uint8_t *args_buf, uint64_t args_len, uint64_t args_n) {
    char **argv = (char **)calloc((size_t)args_n + 1, sizeof(char *));
    if (!argv) return NULL;
    uint64_t off = 0;
    for (uint64_t i = 0; i < args_n; i++) {
        argv[i] = (char *)(args_buf + off);
        while (off < args_len && args_buf[off] != 0) off++;
        off++;
    }
    argv[args_n] = NULL;
    return argv;
}

/*
 * Spawn `exe` with stdin redirected to /dev/null and stdout/stderr piped
 * (non-blocking). Uses an O_CLOEXEC exec-error pipe so missing/non-exec
 * binaries return -1 with errno set instead of exit 127.
 */
int32_t ri_spawn_capture(const char *exe,
                         const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
                         int32_t *out_fds) {
    int pout[2], perr[2], epipe[2];
    if (pipe2(pout, O_CLOEXEC) != 0) return -1;
    if (pipe2(perr, O_CLOEXEC) != 0) {
        int saved = errno;
        close(pout[0]); close(pout[1]);
        errno = saved;
        return -1;
    }
    if (pipe2(epipe, O_CLOEXEC) != 0) {
        int saved = errno;
        close(pout[0]); close(pout[1]);
        close(perr[0]); close(perr[1]);
        errno = saved;
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        int saved = errno;
        close(pout[0]); close(pout[1]);
        close(perr[0]); close(perr[1]);
        close(epipe[0]); close(epipe[1]);
        errno = saved;
        return -1;
    }
    if (pid == 0) {
        close(pout[0]);
        close(perr[0]);
        close(epipe[0]);
        int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (devnull >= 0) {
            dup2(devnull, 0);
            if (devnull > 2) close(devnull);
        }
        dup2(pout[1], 1);
        dup2(perr[1], 2);
        if (pout[1] > 2) close(pout[1]);
        if (perr[1] > 2) close(perr[1]);
        char **argv = ri_unpack_argv(args_buf, args_len, args_n);
        if (!argv) {
            int e = ENOMEM;
            ssize_t ignored = write(epipe[1], &e, sizeof(e));
            (void)ignored;
            _exit(127);
        }
        execv(exe, argv);
        int e = errno;
        ssize_t ignored = write(epipe[1], &e, sizeof(e));
        (void)ignored;
        _exit(127);
    }
    close(pout[1]);
    close(perr[1]);
    close(epipe[1]);
    int child_err = 0;
    ssize_t rn;
    do {
        rn = read(epipe[0], &child_err, sizeof(child_err));
    } while (rn < 0 && errno == EINTR);
    close(epipe[0]);
    if (rn == (ssize_t)sizeof(child_err)) {
        close(pout[0]);
        close(perr[0]);
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        errno = child_err;
        return -1;
    }
    fcntl(pout[0], F_SETFL, O_NONBLOCK);
    fcntl(perr[0], F_SETFL, O_NONBLOCK);
    out_fds[0] = pout[0];
    out_fds[1] = perr[0];
    return (int32_t)pid;
}

/* Returns >0 bytes read, 0 EOF, -1 EAGAIN/EINTR, -2 error. */
int32_t ri_read_pipe(int32_t fd, uint8_t *buf, uint64_t cap) {
    ssize_t n = read(fd, buf, (size_t)cap);
    if (n > 0) return (int32_t)n;
    if (n == 0) return 0;
    if (errno == EAGAIN || errno == EINTR) return -1;
    return -2;
}

int32_t ri_poll_fds(const int32_t *fds, uint64_t n, int32_t timeout_ms) {
    if (n == 0) return 0;
    struct pollfd *pfds = (struct pollfd *)malloc((size_t)n * sizeof(struct pollfd));
    if (!pfds) return -1;
    for (uint64_t i = 0; i < n; i++) {
        pfds[i].fd = fds[i];
        pfds[i].events = POLLIN;
        pfds[i].revents = 0;
    }
    int rc = poll(pfds, (nfds_t)n, timeout_ms);
    free(pfds);
    return rc;
}

int32_t ri_waitpid_status(int32_t pid, int32_t nohang, int32_t *out_status) {
    int st = 0;
    pid_t r;
    do {
        r = waitpid((pid_t)pid, &st, nohang ? WNOHANG : 0);
    } while (r < 0 && errno == EINTR);
    if (r > 0) {
        if (WIFEXITED(st)) out_status[0] = WEXITSTATUS(st);
        else if (WIFSIGNALED(st)) out_status[0] = 128 + WTERMSIG(st);
        else out_status[0] = -1;
        return (int32_t)r;
    }
    return r == 0 ? 0 : -1;
}

int32_t ri_kill(int32_t pid, int32_t sig) { return kill((pid_t)pid, sig); }
int32_t ri_close(int32_t fd) { return close(fd); }

int32_t ri_copy_file_mode(const char *src, const char *dst, uint32_t mode) {
    int in_fd = open(src, O_RDONLY | O_CLOEXEC);
    if (in_fd < 0) return -1;
    uint32_t use_mode = mode;
    if (use_mode == 0xFFFFFFFFU) {
        struct stat st;
        if (fstat(in_fd, &st) != 0) {
            int saved = errno;
            close(in_fd);
            errno = saved;
            return -1;
        }
        use_mode = (uint32_t)(st.st_mode & 07777U);
    }
    int out_fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, (mode_t)(use_mode & 07777U));
    if (out_fd < 0) {
        int saved = errno;
        close(in_fd);
        errno = saved;
        return -1;
    }
    uint8_t buf[65536];
    for (;;) {
        ssize_t n = read(in_fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            close(in_fd);
            close(out_fd);
            errno = saved;
            return -1;
        }
        if (n == 0) break;
        size_t off = 0;
        while (off < (size_t)n) {
            ssize_t w = write(out_fd, buf + off, (size_t)n - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                int saved = errno;
                close(in_fd);
                close(out_fd);
                errno = saved;
                return -1;
            }
            off += (size_t)w;
        }
    }
    if (fchmod(out_fd, (mode_t)(use_mode & 07777U)) != 0) {
        int saved = errno;
        close(in_fd);
        close(out_fd);
        errno = saved;
        return -1;
    }
    close(in_fd);
    if (close(out_fd) != 0) return -1;
    return 0;
}

/*
 * Check if `path` exists following symlinks (like Rust's Path::exists()).
 * Returns 1 if it exists, 0 if ENOENT/ENOTDIR/ELOOP, or -1 on other error.
 */
int32_t ri_stat_follow_exists(const char *path) {
    struct stat st;
    if (stat(path, &st) == 0) return 1;
    if (errno == ENOENT || errno == ENOTDIR || errno == ELOOP) return 0;
    return -1;
}

/*
 * Check if `path` is a directory following symlinks (like Rust's Path::is_dir()).
 */
int32_t ri_stat_follow_is_dir(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return S_ISDIR(st.st_mode) ? 1 : 0;
}

/*
 * Check if `path` is a regular file following symlinks (like Rust's Path::is_file()).
 */
int32_t ri_stat_follow_is_file(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return S_ISREG(st.st_mode) ? 1 : 0;
}
