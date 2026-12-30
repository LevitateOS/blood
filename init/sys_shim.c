/*
 * Thin Linux syscall/ABI shim for blood/init.
 * Equivalent to Rust's `libc` / `tempfile` / `PermissionsExt` helpers:
 * zero business logic, only symlink, chmod, getpid, mkdtemp, errno,
 * and mode-preserving file write/copy.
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
#include <sys/random.h>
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

/*
 * Spawn `exe` with stdin redirected to /dev/null and stdout/stderr piped
 * (non-blocking). Uses an O_CLOEXEC exec-error pipe so missing/non-exec
 * binaries return -1 with errno set instead of exit 127.
 */
int32_t ri_spawn_capture(const char *exe,
                         const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
                         int32_t *out_fds) {
    char **argv = ri_unpack_argv(args_buf, args_len, args_n);
    if (!argv) return -1;
    int pout[2], perr[2], epipe[2];
    if (pipe2(pout, O_CLOEXEC) != 0) {
        int saved = errno;
        free(argv);
        errno = saved;
        return -1;
    }
    if (pipe2(perr, O_CLOEXEC) != 0) {
        int saved = errno;
        close(pout[0]); close(pout[1]);
        free(argv);
        errno = saved;
        return -1;
    }
    if (pipe2(epipe, O_CLOEXEC) != 0) {
        int saved = errno;
        close(pout[0]); close(pout[1]);
        close(perr[0]); close(perr[1]);
        free(argv);
        errno = saved;
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        int saved = errno;
        close(pout[0]); close(pout[1]);
        close(perr[0]); close(perr[1]);
        close(epipe[0]); close(epipe[1]);
        free(argv);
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
        execv(exe, argv);
        int e = errno;
        ssize_t ignored = write(epipe[1], &e, sizeof(e));
        (void)ignored;
        _exit(127);
    }
    free(argv);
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
    int fl = fcntl(pout[0], F_GETFL, 0);
    if (fl >= 0) (void)fcntl(pout[0], F_SETFL, fl | O_NONBLOCK);
    fl = fcntl(perr[0], F_GETFL, 0);
    if (fl >= 0) (void)fcntl(perr[0], F_SETFL, fl | O_NONBLOCK);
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

/* ---------------------------------------------------------------- Dynamic codecs & streaming I/O */

#define RI_STREAM_BUF_SIZE (256U * 1024U)
#define RI_MAX_CODECS 8

static int ri_write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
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

int32_t ri_open_ro(const char *path) {
    return open(path, O_RDONLY | O_CLOEXEC);
}

int32_t ri_open_write_trunc(const char *path, uint32_t mode) {
    return open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, (mode_t)(mode & 07777U));
}

int32_t ri_open_temp_nofollow(uint8_t *out_path, uint64_t out_cap,
                              const char *dir, const char *name,
                              uint32_t mode, int32_t *out_len) {
    if (out_len) *out_len = 0;
    if (!out_path || out_cap == 0 || !dir || !name) { errno = EINVAL; return -1; }
    static const char HEX[] = "0123456789abcdef";
    for (int attempt = 0; attempt < 16; attempt++) {
        uint8_t rnd[8];
        size_t got = 0;
        while (got < sizeof(rnd)) {
            ssize_t n = getrandom(rnd + got, sizeof(rnd) - got, 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                return -1;
            }
            if (n == 0) { errno = EIO; return -1; }
            got += (size_t)n;
        }
        char hex[17];
        for (size_t i = 0; i < 8; i++) {
            hex[i * 2] = HEX[(rnd[i] >> 4) & 0xf];
            hex[i * 2 + 1] = HEX[rnd[i] & 0xf];
        }
        hex[16] = '\0';
        int written;
        if (strcmp(dir, "/") == 0) {
            written = snprintf((char *)out_path, (size_t)out_cap, "/.%s.tmp-%s", name, hex);
        } else {
            written = snprintf((char *)out_path, (size_t)out_cap, "%s/.%s.tmp-%s", dir, name, hex);
        }
        if (written < 0 || (uint64_t)written >= out_cap) {
            errno = ENAMETOOLONG;
            return -1;
        }
        int fd = open((const char *)out_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                      (mode_t)(mode & 07777U));
        if (fd >= 0) {
            if (out_len) *out_len = written;
            return fd;
        }
        if (errno != EEXIST) return -1;
    }
    errno = EEXIST;
    return -1;
}

int32_t ri_sync_path_nofollow(const char *path) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    int rc = fsync(fd);
    int saved = errno;
    close(fd);
    if (rc != 0) { errno = saved; return -1; }
    return 0;
}

int32_t ri_sync_dir(const char *dir) {
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return (errno == EINVAL) ? 0 : -1;
    int rc = fsync(fd);
    int saved = errno;
    close(fd);
    if (rc != 0 && saved != EINVAL) { errno = saved; return -1; }
    return 0;
}

int64_t ri_fd_read(int32_t fd, uint8_t *buf, uint64_t cap) {
    ssize_t n;
    do {
        n = read(fd, buf, (size_t)cap);
    } while (n < 0 && errno == EINTR);
    return (int64_t)n;
}

/* Returns 1 if n bytes read, 0 if clean EOF at offset 0, -1 on error or short read. */
int32_t ri_fd_read_exact(int32_t fd, uint8_t *buf, uint64_t n) {
    size_t off = 0;
    while (off < (size_t)n) {
        ssize_t r = read(fd, buf + off, (size_t)n - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) {
            if (off == 0) return 0;
            return -1;
        }
        off += (size_t)r;
    }
    return 1;
}

int32_t ri_fd_write_all(int32_t fd, const uint8_t *buf, uint64_t len) {
    return ri_write_all_fd(fd, buf, (size_t)len);
}

int32_t ri_fd_lseek_set(int32_t fd, uint64_t off) {
    return lseek(fd, (off_t)off, SEEK_SET) < 0 ? -1 : 0;
}

int64_t ri_fd_lseek_cur(int32_t fd, int64_t delta) {
    off_t pos = lseek(fd, (off_t)delta, SEEK_CUR);
    return pos < 0 ? -1 : (int64_t)pos;
}

/* Copy exact n bytes, or until EOF when n == UINT64_MAX. */
int32_t ri_fd_copy_bytes(int32_t src_fd, int32_t dst_fd, uint64_t n) {
    uint8_t buf[65536];
    uint64_t rem = n;
    while (rem > 0) {
        size_t want = sizeof(buf);
        if (n != UINT64_MAX && rem < (uint64_t)want) want = (size_t)rem;
        ssize_t r = read(src_fd, buf, want);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) {
            return (n == UINT64_MAX) ? 0 : -1;
        }
        if (ri_write_all_fd(dst_fd, buf, (size_t)r) != 0) return -1;
        if (n != UINT64_MAX) rem -= (uint64_t)r;
    }
    return 0;
}

int32_t ri_fd_fsync(int32_t fd) {
    return fsync(fd) == 0 ? 0 : -1;
}

int32_t ri_fd_fchmod(int32_t fd, uint32_t mode) {
    return fchmod(fd, (mode_t)(mode & 07777U)) == 0 ? 0 : -1;
}

int64_t ri_buf_copy_slice(uint64_t handle, uint64_t off, uint64_t total, uint8_t *dst, uint64_t cap) {
    if (handle == 0 || off >= total || cap == 0) return 0;
    const uint8_t *src = (const uint8_t *)(uintptr_t)handle;
    uint64_t rem = total - off;
    uint64_t take = rem < cap ? rem : cap;
    memcpy(dst, src + off, (size_t)take);
    return (int64_t)take;
}

void ri_buf_free(uint64_t handle) {
    if (handle == 0) return;
    free((void *)(uintptr_t)handle);
}

/* ---- Inline ABI-stable libzstd.so.1 bindings via dlopen ---- */

typedef struct {
    const void *src;
    size_t size;
    size_t pos;
} ri_zstd_in_t;

typedef struct {
    void *dst;
    size_t size;
    size_t pos;
} ri_zstd_out_t;

typedef struct {
    int loaded;
    int ok;
    void *lib;
    size_t (*is_error)(size_t);
    void *(*create_cstream)(void);
    size_t (*free_cstream)(void *);
    size_t (*init_cstream)(void *, int);
    size_t (*compress_stream)(void *, ri_zstd_out_t *, ri_zstd_in_t *);
    size_t (*end_stream)(void *, ri_zstd_out_t *);
    void *(*create_dstream)(void);
    size_t (*free_dstream)(void *);
    size_t (*init_dstream)(void *);
    size_t (*decompress_stream)(void *, ri_zstd_out_t *, ri_zstd_in_t *);
} ri_zstd_api_t;

static ri_zstd_api_t g_zstd;

static int ri_zstd_load(void) {
    if (g_zstd.loaded) return g_zstd.ok;
    g_zstd.loaded = 1;
    void *lib = dlopen("libzstd.so.1", RTLD_LAZY);
    if (!lib) return 0;
    g_zstd.lib = lib;
    g_zstd.is_error = (size_t (*)(size_t))dlsym(lib, "ZSTD_isError");
    g_zstd.create_cstream = (void *(*)(void))dlsym(lib, "ZSTD_createCStream");
    g_zstd.free_cstream = (size_t (*)(void *))dlsym(lib, "ZSTD_freeCStream");
    g_zstd.init_cstream = (size_t (*)(void *, int))dlsym(lib, "ZSTD_initCStream");
    g_zstd.compress_stream = (size_t (*)(void *, ri_zstd_out_t *, ri_zstd_in_t *))dlsym(lib, "ZSTD_compressStream");
    g_zstd.end_stream = (size_t (*)(void *, ri_zstd_out_t *))dlsym(lib, "ZSTD_endStream");
    g_zstd.create_dstream = (void *(*)(void))dlsym(lib, "ZSTD_createDStream");
    g_zstd.free_dstream = (size_t (*)(void *))dlsym(lib, "ZSTD_freeDStream");
    g_zstd.init_dstream = (size_t (*)(void *))dlsym(lib, "ZSTD_initDStream");
    g_zstd.decompress_stream = (size_t (*)(void *, ri_zstd_out_t *, ri_zstd_in_t *))dlsym(lib, "ZSTD_decompressStream");
    if (!g_zstd.is_error || !g_zstd.create_cstream || !g_zstd.free_cstream ||
        !g_zstd.init_cstream || !g_zstd.compress_stream || !g_zstd.end_stream ||
        !g_zstd.create_dstream || !g_zstd.free_dstream || !g_zstd.init_dstream ||
        !g_zstd.decompress_stream) {
        dlclose(lib);
        memset(&g_zstd, 0, sizeof(g_zstd));
        g_zstd.loaded = 1;
        return 0;
    }
    g_zstd.ok = 1;
    return 1;
}

/* ---- Inline ABI-stable libz.so.1 bindings via dlopen ---- */

typedef struct ri_z_stream_s {
    const unsigned char *next_in;
    unsigned int avail_in;
    unsigned long total_in;
    unsigned char *next_out;
    unsigned int avail_out;
    unsigned long total_out;
    const char *msg;
    void *state;
    void *(*zalloc)(void *, unsigned int, unsigned int);
    void (*zfree)(void *, void *);
    void *opaque;
    int data_type;
    unsigned long adler;
    unsigned long reserved;
} ri_z_stream_t;

typedef struct {
    int loaded;
    int ok;
    void *lib;
    const char *(*zlib_version)(void);
    int (*inflate_init2)(ri_z_stream_t *, int, const char *, int);
    int (*inflate)(ri_z_stream_t *, int);
    int (*inflate_reset)(ri_z_stream_t *);
    int (*inflate_end)(ri_z_stream_t *);
} ri_zlib_api_t;

static ri_zlib_api_t g_zlib;

static int ri_zlib_load(void) {
    if (g_zlib.loaded) return g_zlib.ok;
    g_zlib.loaded = 1;
    void *lib = dlopen("libz.so.1", RTLD_LAZY);
    if (!lib) return 0;
    g_zlib.lib = lib;
    g_zlib.zlib_version = (const char *(*)(void))dlsym(lib, "zlibVersion");
    g_zlib.inflate_init2 = (int (*)(ri_z_stream_t *, int, const char *, int))dlsym(lib, "inflateInit2_");
    g_zlib.inflate = (int (*)(ri_z_stream_t *, int))dlsym(lib, "inflate");
    g_zlib.inflate_reset = (int (*)(ri_z_stream_t *))dlsym(lib, "inflateReset");
    g_zlib.inflate_end = (int (*)(ri_z_stream_t *))dlsym(lib, "inflateEnd");
    if (!g_zlib.zlib_version || !g_zlib.inflate_init2 || !g_zlib.inflate ||
        !g_zlib.inflate_reset || !g_zlib.inflate_end) {
        dlclose(lib);
        memset(&g_zlib, 0, sizeof(g_zlib));
        g_zlib.loaded = 1;
        return 0;
    }
    g_zlib.ok = 1;
    return 1;
}

/* ---- Streaming ZSTD encoder slots ---- */

typedef struct {
    int active;
    int fd;
    int owns_fd;
    uint32_t mode;
    void *cs;
    uint8_t *out_buf;
} ri_zstd_enc_t;

static ri_zstd_enc_t g_zenc[RI_MAX_CODECS];

static int ri_zstd_enc_alloc(int fd, int owns_fd, uint32_t mode, int level) {
    int slot = -1;
    for (int i = 0; i < RI_MAX_CODECS; i++) {
        if (!g_zenc[i].active) { slot = i; break; }
    }
    if (slot < 0) { errno = EAGAIN; return -1; }
    void *cs = g_zstd.create_cstream();
    if (!cs) { errno = ENOMEM; return -1; }
    size_t init_r = g_zstd.init_cstream(cs, level);
    if (g_zstd.is_error(init_r)) {
        g_zstd.free_cstream(cs);
        errno = EINVAL;
        return -1;
    }
    uint8_t *buf = (uint8_t *)malloc(RI_STREAM_BUF_SIZE);
    if (!buf) {
        g_zstd.free_cstream(cs);
        errno = ENOMEM;
        return -1;
    }
    g_zenc[slot].active = 1;
    g_zenc[slot].fd = fd;
    g_zenc[slot].owns_fd = owns_fd;
    g_zenc[slot].mode = mode;
    g_zenc[slot].cs = cs;
    g_zenc[slot].out_buf = buf;
    return slot;
}

/* Returns handle >= 0, -2 if libzstd.so.1 unavailable, -1 on error. Does NOT own fd. */
int32_t ri_zstd_enc_open_fd(int32_t fd, int32_t level) {
    if (!ri_zstd_load()) return -2;
    return ri_zstd_enc_alloc(fd, 0, 0644U, level);
}

/* Returns handle >= 0 (with resolved path length in *out_len), -2 if libzstd.so.1 unavailable, -1 on error. */
int32_t ri_zstd_enc_open_temp(uint8_t *tmpl, uint64_t cap, int32_t level, uint32_t mode,
                              const uint8_t *prefix, uint64_t prefix_len, int32_t *out_len) {
    if (out_len) *out_len = 0;
    if (!ri_zstd_load()) return -2;
    if (cap == 0) { errno = EINVAL; return -1; }
    size_t tlen = strnlen((const char *)tmpl, (size_t)cap);
    if (tlen >= (size_t)cap) { errno = EINVAL; return -1; }
    int fd = mkostemp((char *)tmpl, O_CLOEXEC);
    if (fd < 0) return -1;
    if (prefix_len > 0 && ri_write_all_fd(fd, prefix, (size_t)prefix_len) != 0) {
        int saved = errno;
        close(fd);
        unlink((const char *)tmpl);
        errno = saved;
        return -1;
    }
    int slot = ri_zstd_enc_alloc(fd, 1, mode, level);
    if (slot < 0) {
        int saved = errno;
        close(fd);
        unlink((const char *)tmpl);
        errno = saved;
        return -1;
    }
    if (out_len) *out_len = (int32_t)strlen((const char *)tmpl);
    return slot;
}

int32_t ri_zstd_enc_write(int32_t h, const uint8_t *data, uint64_t len) {
    if (h < 0 || h >= RI_MAX_CODECS || !g_zenc[h].active) { errno = EINVAL; return -1; }
    if (len == 0) return 0;
    ri_zstd_enc_t *e = &g_zenc[h];
    ri_zstd_in_t in = { data, (size_t)len, 0 };
    while (in.pos < in.size) {
        ri_zstd_out_t out = { e->out_buf, RI_STREAM_BUF_SIZE, 0 };
        size_t r = g_zstd.compress_stream(e->cs, &out, &in);
        if (g_zstd.is_error(r)) { errno = EIO; return -1; }
        if (out.pos > 0 && ri_write_all_fd(e->fd, e->out_buf, out.pos) != 0) return -1;
    }
    return 0;
}

int32_t ri_zstd_enc_write_file(int32_t h, const char *src_path, uint64_t expect_len) {
    if (h < 0 || h >= RI_MAX_CODECS || !g_zenc[h].active) { errno = EINVAL; return -1; }
    int fd = open(src_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    uint8_t *buf = (uint8_t *)malloc(RI_STREAM_BUF_SIZE);
    if (!buf) {
        close(fd);
        errno = ENOMEM;
        return -1;
    }
    uint64_t total = 0;
    for (;;) {
        ssize_t n = read(fd, buf, RI_STREAM_BUF_SIZE);
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            free(buf);
            close(fd);
            errno = saved;
            return -1;
        }
        if (n == 0) break;
        total += (uint64_t)n;
        if (total > expect_len || ri_zstd_enc_write(h, buf, (uint64_t)n) != 0) {
            int saved = errno ? errno : EIO;
            free(buf);
            close(fd);
            errno = saved;
            return -1;
        }
    }
    free(buf);
    close(fd);
    if (total != expect_len) {
        errno = EIO;
        return -1;
    }
    return 0;
}

int32_t ri_zstd_enc_finish(int32_t h, int32_t do_fsync) {
    if (h < 0 || h >= RI_MAX_CODECS || !g_zenc[h].active) { errno = EINVAL; return -1; }
    ri_zstd_enc_t *e = &g_zenc[h];
    int rc = 0;
    int saved = 0;
    for (;;) {
        ri_zstd_out_t out = { e->out_buf, RI_STREAM_BUF_SIZE, 0 };
        size_t rem = g_zstd.end_stream(e->cs, &out);
        if (g_zstd.is_error(rem)) { rc = -1; saved = EIO; break; }
        if (out.pos > 0 && ri_write_all_fd(e->fd, e->out_buf, out.pos) != 0) {
            rc = -1; saved = errno; break;
        }
        if (rem == 0) break;
    }
    if (e->owns_fd) {
        if (rc == 0 && fchmod(e->fd, (mode_t)(e->mode & 07777U)) != 0) { rc = -1; saved = errno; }
        if (rc == 0 && do_fsync && fsync(e->fd) != 0) { rc = -1; saved = errno; }
        if (close(e->fd) != 0 && rc == 0) { rc = -1; saved = errno; }
    } else if (rc == 0 && do_fsync && fsync(e->fd) != 0) {
        rc = -1; saved = errno;
    }
    g_zstd.free_cstream(e->cs);
    free(e->out_buf);
    memset(e, 0, sizeof(*e));
    if (rc != 0) errno = saved;
    return rc;
}

void ri_zstd_enc_abort(int32_t h) {
    if (h < 0 || h >= RI_MAX_CODECS || !g_zenc[h].active) return;
    ri_zstd_enc_t *e = &g_zenc[h];
    if (e->owns_fd && e->fd >= 0) close(e->fd);
    g_zstd.free_cstream(e->cs);
    free(e->out_buf);
    memset(e, 0, sizeof(*e));
}

static int ri_dyn_append(uint8_t **buf, size_t *len, size_t *cap, const uint8_t *src, size_t n, uint64_t max_out) {
    if (n == 0) return 0;
    if ((uint64_t)*len > max_out || (uint64_t)n > max_out - (uint64_t)*len) {
        errno = EFBIG;
        return -1;
    }
    size_t need = *len + n;
    if (need > *cap) {
        size_t ncap = (*cap == 0) ? RI_STREAM_BUF_SIZE : *cap;
        while (ncap < need) {
            if (ncap > (size_t)max_out / 2U) { ncap = (size_t)max_out; break; }
            ncap *= 2U;
        }
        if (ncap < need) ncap = need;
        uint8_t *nb = (uint8_t *)realloc(*buf, ncap);
        if (!nb) { errno = ENOMEM; return -1; }
        *buf = nb;
        *cap = ncap;
    }
    memcpy(*buf + *len, src, n);
    *len = need;
    return 0;
}

int32_t ri_zstd_compress_bytes(const uint8_t *input, uint64_t in_len, int32_t level,
                               uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0;
    *out_len = 0;
    if (!ri_zstd_load()) return -2;
    void *cs = g_zstd.create_cstream();
    if (!cs) { errno = ENOMEM; return -1; }
    if (g_zstd.is_error(g_zstd.init_cstream(cs, level))) {
        g_zstd.free_cstream(cs);
        errno = EINVAL;
        return -1;
    }
    uint8_t *chunk = (uint8_t *)malloc(RI_STREAM_BUF_SIZE);
    if (!chunk) { g_zstd.free_cstream(cs); errno = ENOMEM; return -1; }
    uint8_t *res = NULL;
    size_t rlen = 0, rcap = 0;
    ri_zstd_in_t in = { input, (size_t)in_len, 0 };
    while (in.pos < in.size) {
        ri_zstd_out_t out = { chunk, RI_STREAM_BUF_SIZE, 0 };
        size_t r = g_zstd.compress_stream(cs, &out, &in);
        if (g_zstd.is_error(r) || ri_dyn_append(&res, &rlen, &rcap, chunk, out.pos, UINT64_MAX) != 0) {
            free(res); free(chunk); g_zstd.free_cstream(cs);
            return -1;
        }
    }
    for (;;) {
        ri_zstd_out_t out = { chunk, RI_STREAM_BUF_SIZE, 0 };
        size_t rem = g_zstd.end_stream(cs, &out);
        if (g_zstd.is_error(rem) || ri_dyn_append(&res, &rlen, &rcap, chunk, out.pos, UINT64_MAX) != 0) {
            free(res); free(chunk); g_zstd.free_cstream(cs);
            return -1;
        }
        if (rem == 0) break;
    }
    free(chunk);
    g_zstd.free_cstream(cs);
    *out_handle = (uint64_t)(uintptr_t)res;
    *out_len = (uint64_t)rlen;
    return 0;
}

/* ---- Streaming ZSTD / GZIP decoder slots ---- */

#define RI_DEC_ZSTD 1
#define RI_DEC_GZIP 2

typedef struct {
    int active;
    int kind;
    int fd;
    int eof;
    int zstd_in_frame;
    int gzip_need_reset;
    uint8_t *in_buf;
    size_t in_pos;
    size_t in_len;
    void *ds;
    ri_z_stream_t zs;
} ri_stream_dec_t;

static ri_stream_dec_t g_sdec[RI_MAX_CODECS];

static int ri_sdec_fill(ri_stream_dec_t *d) {
    if (d->in_pos > 0) {
        size_t rem = d->in_len - d->in_pos;
        if (rem > 0) memmove(d->in_buf, d->in_buf + d->in_pos, rem);
        d->in_pos = 0;
        d->in_len = rem;
    }
    if (d->eof) return 0;
    while (d->in_len < RI_STREAM_BUF_SIZE) {
        ssize_t n = read(d->fd, d->in_buf + d->in_len, RI_STREAM_BUF_SIZE - d->in_len);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            d->eof = 1;
            break;
        }
        d->in_len += (size_t)n;
        break;
    }
    return 0;
}

int32_t ri_stream_dec_open_zstd_fd(int32_t fd) {
    if (!ri_zstd_load()) return -2;
    int slot = -1;
    for (int i = 0; i < RI_MAX_CODECS; i++) {
        if (!g_sdec[i].active) { slot = i; break; }
    }
    if (slot < 0) { errno = EAGAIN; return -1; }
    void *ds = g_zstd.create_dstream();
    if (!ds) { errno = ENOMEM; return -1; }
    if (g_zstd.is_error(g_zstd.init_dstream(ds))) {
        g_zstd.free_dstream(ds);
        errno = EINVAL;
        return -1;
    }
    uint8_t *buf = (uint8_t *)malloc(RI_STREAM_BUF_SIZE);
    if (!buf) { g_zstd.free_dstream(ds); errno = ENOMEM; return -1; }
    memset(&g_sdec[slot], 0, sizeof(g_sdec[slot]));
    g_sdec[slot].active = 1;
    g_sdec[slot].kind = RI_DEC_ZSTD;
    g_sdec[slot].fd = fd;
    g_sdec[slot].in_buf = buf;
    g_sdec[slot].ds = ds;
    return slot;
}

int32_t ri_stream_dec_open_gzip_fd(int32_t fd) {
    if (!ri_zlib_load()) return -2;
    int slot = -1;
    for (int i = 0; i < RI_MAX_CODECS; i++) {
        if (!g_sdec[i].active) { slot = i; break; }
    }
    if (slot < 0) { errno = EAGAIN; return -1; }
    uint8_t *buf = (uint8_t *)malloc(RI_STREAM_BUF_SIZE);
    if (!buf) { errno = ENOMEM; return -1; }
    ri_stream_dec_t *d = &g_sdec[slot];
    memset(d, 0, sizeof(*d));
    if (g_zlib.inflate_init2(&d->zs, 15 + 16, g_zlib.zlib_version(), (int)sizeof(ri_z_stream_t)) != 0) {
        free(buf);
        memset(d, 0, sizeof(*d));
        errno = EINVAL;
        return -1;
    }
    d->active = 1;
    d->kind = RI_DEC_GZIP;
    d->fd = fd;
    d->in_buf = buf;
    return slot;
}

/* Returns >0 bytes produced, 0 clean EOF, -1 error/truncated/trailing garbage. */
int64_t ri_stream_dec_read(int32_t h, uint8_t *out, uint64_t cap) {
    if (h < 0 || h >= RI_MAX_CODECS || !g_sdec[h].active) { errno = EINVAL; return -1; }
    if (cap == 0) return 0;
    ri_stream_dec_t *d = &g_sdec[h];
    if (d->kind == RI_DEC_ZSTD) {
        size_t total_out = 0;
        while (total_out == 0) {
            if (d->in_pos == d->in_len) {
                if (ri_sdec_fill(d) != 0) return -1;
                if (d->in_len == 0) {
                    if (d->zstd_in_frame) { errno = EIO; return -1; }
                    return 0;
                }
            }
            ri_zstd_in_t in = { d->in_buf, d->in_len, d->in_pos };
            ri_zstd_out_t ob = { out, (size_t)cap, 0 };
            size_t ret = g_zstd.decompress_stream(d->ds, &ob, &in);
            if (g_zstd.is_error(ret)) { errno = EIO; return -1; }
            d->in_pos = in.pos;
            d->zstd_in_frame = (ret != 0);
            total_out = ob.pos;
        }
        return (int64_t)total_out;
    }
    /* RI_DEC_GZIP */
    size_t total_out = 0;
    while (total_out == 0) {
        if (d->gzip_need_reset) {
            while (d->in_len - d->in_pos < 2U && !d->eof) {
                if (ri_sdec_fill(d) != 0) return -1;
            }
            size_t rem = d->in_len - d->in_pos;
            if (rem == 0) return 0;
            if (rem < 2U || d->in_buf[d->in_pos] != 0x1fU || d->in_buf[d->in_pos + 1U] != 0x8bU) {
                errno = EBADMSG;
                return -1;
            }
            if (g_zlib.inflate_reset(&d->zs) != 0) { errno = EIO; return -1; }
            d->gzip_need_reset = 0;
        }
        if (d->in_pos == d->in_len) {
            if (ri_sdec_fill(d) != 0) return -1;
            if (d->in_len == 0) {
                errno = EIO;
                return -1;
            }
        }
        size_t avail = d->in_len - d->in_pos;
        unsigned int chunk_in = avail > 0x40000000U ? 0x40000000U : (unsigned int)avail;
        unsigned int chunk_out = cap > 0x40000000U ? 0x40000000U : (unsigned int)cap;
        d->zs.next_in = d->in_buf + d->in_pos;
        d->zs.avail_in = chunk_in;
        d->zs.next_out = out;
        d->zs.avail_out = chunk_out;
        int zr = g_zlib.inflate(&d->zs, 0);
        size_t used_in = (size_t)(chunk_in - d->zs.avail_in);
        size_t used_out = (size_t)(chunk_out - d->zs.avail_out);
        d->in_pos += used_in;
        total_out = used_out;
        if (zr == 1 /* Z_STREAM_END */) {
            d->gzip_need_reset = 1;
            if (total_out == 0) continue;
            return (int64_t)total_out;
        }
        if (zr != 0 && zr != -5 /* Z_BUF_ERROR */) {
            errno = EIO;
            return -1;
        }
        if (used_in == 0 && used_out == 0 && d->eof && d->in_pos == d->in_len) {
            errno = EIO;
            return -1;
        }
    }
    return (int64_t)total_out;
}

void ri_stream_dec_close(int32_t h) {
    if (h < 0 || h >= RI_MAX_CODECS || !g_sdec[h].active) return;
    ri_stream_dec_t *d = &g_sdec[h];
    if (d->kind == RI_DEC_ZSTD && d->ds) {
        g_zstd.free_dstream(d->ds);
    } else if (d->kind == RI_DEC_GZIP) {
        g_zlib.inflate_end(&d->zs);
    }
    free(d->in_buf);
    memset(d, 0, sizeof(*d));
}

int32_t ri_zstd_decompress_file(const char *src, const char *dst, uint64_t max_out, uint32_t mode) {
    if (!ri_zstd_load()) return -2;
    int sfd = open(src, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return -1;
    int dh = ri_stream_dec_open_zstd_fd(sfd);
    if (dh < 0) {
        int saved = errno;
        close(sfd);
        errno = saved;
        return dh;
    }
    int dfd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, (mode_t)(mode & 07777U));
    if (dfd < 0) {
        int saved = errno;
        ri_stream_dec_close(dh);
        close(sfd);
        errno = saved;
        return -1;
    }
    uint8_t *buf = (uint8_t *)malloc(RI_STREAM_BUF_SIZE);
    if (!buf) {
        ri_stream_dec_close(dh);
        close(sfd);
        close(dfd);
        unlink(dst);
        errno = ENOMEM;
        return -1;
    }
    uint64_t total = 0;
    int rc = 0;
    for (;;) {
        int64_t n = ri_stream_dec_read(dh, buf, RI_STREAM_BUF_SIZE);
        if (n < 0) { rc = -1; break; }
        if (n == 0) break;
        if ((uint64_t)n > max_out - total) { errno = EFBIG; rc = -1; break; }
        total += (uint64_t)n;
        if (ri_write_all_fd(dfd, buf, (size_t)n) != 0) { rc = -1; break; }
    }
    free(buf);
    ri_stream_dec_close(dh);
    close(sfd);
    if (rc == 0 && fchmod(dfd, (mode_t)(mode & 07777U)) != 0) rc = -1;
    if (close(dfd) != 0 && rc == 0) rc = -1;
    if (rc != 0) unlink(dst);
    return rc;
}

int32_t ri_zstd_decompress_bytes(const uint8_t *input, uint64_t in_len, uint64_t max_out,
                                 uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0;
    *out_len = 0;
    if (!ri_zstd_load()) return -2;
    void *ds = g_zstd.create_dstream();
    if (!ds) { errno = ENOMEM; return -1; }
    if (g_zstd.is_error(g_zstd.init_dstream(ds))) {
        g_zstd.free_dstream(ds);
        errno = EINVAL;
        return -1;
    }
    uint8_t *chunk = (uint8_t *)malloc(RI_STREAM_BUF_SIZE);
    if (!chunk) { g_zstd.free_dstream(ds); errno = ENOMEM; return -1; }
    uint8_t *res = NULL;
    size_t rlen = 0, rcap = 0;
    ri_zstd_in_t in = { input, (size_t)in_len, 0 };
    size_t last_ret = 0;
    while (in.pos < in.size) {
        ri_zstd_out_t out = { chunk, RI_STREAM_BUF_SIZE, 0 };
        size_t ret = g_zstd.decompress_stream(ds, &out, &in);
        if (g_zstd.is_error(ret) || ri_dyn_append(&res, &rlen, &rcap, chunk, out.pos, max_out) != 0) {
            free(res); free(chunk); g_zstd.free_dstream(ds);
            return -1;
        }
        last_ret = ret;
    }
    free(chunk);
    g_zstd.free_dstream(ds);
    if (last_ret != 0) {
        free(res);
        errno = EIO;
        return -1;
    }
    *out_handle = (uint64_t)(uintptr_t)res;
    *out_len = (uint64_t)rlen;
    return 0;
}

int32_t ri_gzip_decompress_strict(const uint8_t *input, uint64_t in_len, uint64_t max_out,
                                  uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0;
    *out_len = 0;
    if (!ri_zlib_load()) return -2;
    ri_z_stream_t zs;
    memset(&zs, 0, sizeof(zs));
    if (g_zlib.inflate_init2(&zs, 15 + 16, g_zlib.zlib_version(), (int)sizeof(ri_z_stream_t)) != 0) {
        errno = EINVAL;
        return -1;
    }
    uint8_t *chunk = (uint8_t *)malloc(RI_STREAM_BUF_SIZE);
    if (!chunk) {
        g_zlib.inflate_end(&zs);
        errno = ENOMEM;
        return -1;
    }
    uint8_t *res = NULL;
    size_t rlen = 0, rcap = 0;
    size_t pos = 0;
    int member_ended = 0;
    for (;;) {
        if (member_ended) {
            if (pos == (size_t)in_len) break;
            if ((size_t)in_len - pos < 2U || input[pos] != 0x1fU || input[pos + 1U] != 0x8bU) {
                free(res); free(chunk); g_zlib.inflate_end(&zs);
                errno = EBADMSG;
                return -1;
            }
            if (g_zlib.inflate_reset(&zs) != 0) {
                free(res); free(chunk); g_zlib.inflate_end(&zs);
                errno = EIO;
                return -1;
            }
            member_ended = 0;
        }
        size_t rem_in = (size_t)in_len - pos;
        unsigned int chunk_in = rem_in > 0x40000000U ? 0x40000000U : (unsigned int)rem_in;
        zs.next_in = input + pos;
        zs.avail_in = chunk_in;
        zs.next_out = chunk;
        zs.avail_out = RI_STREAM_BUF_SIZE;
        int zr = g_zlib.inflate(&zs, 0);
        size_t used_in = (size_t)(chunk_in - zs.avail_in);
        size_t used_out = RI_STREAM_BUF_SIZE - (size_t)zs.avail_out;
        pos += used_in;
        if (ri_dyn_append(&res, &rlen, &rcap, chunk, used_out, max_out) != 0) {
            free(res); free(chunk); g_zlib.inflate_end(&zs);
            return -1;
        }
        if (zr == 1 /* Z_STREAM_END */) {
            member_ended = 1;
            continue;
        }
        if (zr != 0 && zr != -5 /* Z_BUF_ERROR */) {
            free(res); free(chunk); g_zlib.inflate_end(&zs);
            errno = EIO;
            return -1;
        }
        if (used_in == 0 && used_out == 0) {
            free(res); free(chunk); g_zlib.inflate_end(&zs);
            errno = EIO;
            return -1;
        }
    }
    free(chunk);
    g_zlib.inflate_end(&zs);
    *out_handle = (uint64_t)(uintptr_t)res;
    *out_len = (uint64_t)rlen;
    return 0;
}

/* ---- Inline ABI-stable libcrypto (OpenSSL) SHA-256 via dlopen ---- */

typedef struct evp_md_ctx_st EVP_MD_CTX;

typedef struct {
    int loaded;
    int ok;
    void *lib;
    const void *(*EVP_sha256)(void);
    int (*EVP_Digest)(const void *data, size_t count, unsigned char *md, unsigned int *size, const void *type, void *impl);
    EVP_MD_CTX *(*EVP_MD_CTX_new)(void);
    void (*EVP_MD_CTX_free)(EVP_MD_CTX *ctx);
    int (*EVP_DigestInit_ex)(EVP_MD_CTX *ctx, const void *type, void *impl);
    int (*EVP_DigestUpdate)(EVP_MD_CTX *ctx, const void *d, size_t cnt);
    int (*EVP_DigestFinal_ex)(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s);
} ri_crypto_t;

static ri_crypto_t g_ri_crypto;
static EVP_MD_CTX *g_ri_hash[64];

static int ri_crypto_load(void) {
    if (g_ri_crypto.loaded) return g_ri_crypto.ok;
    g_ri_crypto.loaded = 1;
    void *lib = dlopen("libcrypto.so.4", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) lib = dlopen("libcrypto.so.3", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) lib = dlopen("libcrypto.so", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "recinit: failed to load libcrypto: %s\n", dlerror());
        fflush(stderr);
        return 0;
    }
    g_ri_crypto.lib = lib;
#define LOAD_C(sym) do { *(void **)(&g_ri_crypto.sym) = dlsym(lib, #sym); if (!g_ri_crypto.sym) { fprintf(stderr, "recinit: missing OpenSSL symbol %s\n", #sym); fflush(stderr); dlclose(lib); memset(&g_ri_crypto, 0, sizeof(g_ri_crypto)); g_ri_crypto.loaded = 1; return 0; } } while (0)
    LOAD_C(EVP_sha256);
    LOAD_C(EVP_Digest);
    LOAD_C(EVP_MD_CTX_new);
    LOAD_C(EVP_MD_CTX_free);
    LOAD_C(EVP_DigestInit_ex);
    LOAD_C(EVP_DigestUpdate);
    LOAD_C(EVP_DigestFinal_ex);
#undef LOAD_C
    g_ri_crypto.ok = 1;
    return 1;
}

int32_t ri_sha256(const uint8_t *data, uint64_t len, uint8_t *out32) {
    if (!out32) return -1;
    if (!ri_crypto_load()) return -1;
    static const uint8_t k_empty = 0;
    const uint8_t *src = (len > 0 && data) ? data : &k_empty;
    unsigned int md_len = 0;
    if (g_ri_crypto.EVP_Digest(src, (size_t)len, out32, &md_len, g_ri_crypto.EVP_sha256(), NULL) != 1 || md_len != 32) {
        fprintf(stderr, "recinit: OpenSSL EVP_Digest(SHA-256) failed\n");
        fflush(stderr);
        return -1;
    }
    return 0;
}

int32_t ri_sha256_new(void) {
    if (!ri_crypto_load()) return -1;
    int slot = -1;
    for (int i = 0; i < 64; i++) {
        if (!g_ri_hash[i]) { slot = i; break; }
    }
    if (slot < 0) return -1;
    EVP_MD_CTX *ctx = g_ri_crypto.EVP_MD_CTX_new();
    if (!ctx) return -1;
    if (g_ri_crypto.EVP_DigestInit_ex(ctx, g_ri_crypto.EVP_sha256(), NULL) != 1) {
        g_ri_crypto.EVP_MD_CTX_free(ctx);
        return -1;
    }
    g_ri_hash[slot] = ctx;
    return slot;
}

int32_t ri_sha256_update(int32_t h, const uint8_t *data, uint64_t len) {
    if (h < 0 || h >= 64 || !g_ri_hash[h] || !g_ri_crypto.ok) return -1;
    if (len == 0) return 0;
    if (!data) return -1;
    return g_ri_crypto.EVP_DigestUpdate(g_ri_hash[h], data, (size_t)len) == 1 ? 0 : -1;
}

int32_t ri_sha256_final(int32_t h, uint8_t *out32) {
    if (h < 0 || h >= 64 || !g_ri_hash[h] || !out32 || !g_ri_crypto.ok) return -1;
    unsigned int md_len = 0;
    if (g_ri_crypto.EVP_DigestFinal_ex(g_ri_hash[h], out32, &md_len) != 1 || md_len != 32) {
        return -1;
    }
    return 0;
}

void ri_sha256_free(int32_t h) {
    if (h < 0 || h >= 64 || !g_ri_hash[h]) return;
    EVP_MD_CTX *ctx = g_ri_hash[h];
    g_ri_hash[h] = NULL;
    if (g_ri_crypto.ok && g_ri_crypto.EVP_MD_CTX_free) {
        g_ri_crypto.EVP_MD_CTX_free(ctx);
    }
}
