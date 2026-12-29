/* Thin Linux syscall/ABI shim for blood/recipe (rr_*).
 * Zero business logic; wraps syscalls, credential dropping, signal forwarding,
 * hardened execve, directory/stat/flock/fd operations, dynamic heap capture
 * buffers, and optional dlopen("libzstd.so.1") streaming decompression.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#ifndef SYS_close_range
#define SYS_close_range 436
#endif

/* ---- Dynamic heap buffer pool ---- */

typedef struct {
    uint8_t *data;
    uint64_t len;
    int used;
} RrBuf;

#define RR_MAX_BUFS 512
static RrBuf g_bufs[RR_MAX_BUFS];
static pthread_mutex_t g_bufs_mu = PTHREAD_MUTEX_INITIALIZER;

static int32_t rr_buf_alloc_take(uint8_t *data, uint64_t len) {
    pthread_mutex_lock(&g_bufs_mu);
    for (int i = 0; i < RR_MAX_BUFS; i++) {
        if (!g_bufs[i].used) {
            g_bufs[i].data = data;
            g_bufs[i].len = len;
            g_bufs[i].used = 1;
            pthread_mutex_unlock(&g_bufs_mu);
            return i;
        }
    }
    pthread_mutex_unlock(&g_bufs_mu);
    free(data);
    return -ENOMEM;
}

static int32_t rr_buf_from_bytes(const void *src, uint64_t len) {
    uint8_t *copy = (uint8_t *)malloc(len > 0 ? (size_t)len : 1);
    if (!copy) {
        return -ENOMEM;
    }
    if (len > 0) {
        memcpy(copy, src, (size_t)len);
    }
    return rr_buf_alloc_take(copy, len);
}

uint64_t rr_buf_len(int32_t slot) {
    if (slot < 0 || slot >= RR_MAX_BUFS) {
        return 0;
    }
    pthread_mutex_lock(&g_bufs_mu);
    uint64_t len = g_bufs[slot].used ? g_bufs[slot].len : 0;
    pthread_mutex_unlock(&g_bufs_mu);
    return len;
}

int64_t rr_buf_copy_slice(int32_t slot, uint64_t off, uint8_t *dst, uint64_t cap) {
    if (slot < 0 || slot >= RR_MAX_BUFS || (!dst && cap > 0)) {
        return -EINVAL;
    }
    pthread_mutex_lock(&g_bufs_mu);
    if (!g_bufs[slot].used) {
        pthread_mutex_unlock(&g_bufs_mu);
        return -EINVAL;
    }
    uint64_t len = g_bufs[slot].len;
    if (off >= len) {
        pthread_mutex_unlock(&g_bufs_mu);
        return 0;
    }
    uint64_t n = len - off;
    if (n > cap) {
        n = cap;
    }
    if (n > 0) {
        memcpy(dst, g_bufs[slot].data + off, (size_t)n);
    }
    pthread_mutex_unlock(&g_bufs_mu);
    return (int64_t)n;
}

void rr_buf_free(int32_t slot) {
    if (slot < 0 || slot >= RR_MAX_BUFS) {
        return;
    }
    pthread_mutex_lock(&g_bufs_mu);
    if (g_bufs[slot].used) {
        free(g_bufs[slot].data);
        g_bufs[slot].data = NULL;
        g_bufs[slot].len = 0;
        g_bufs[slot].used = 0;
    }
    pthread_mutex_unlock(&g_bufs_mu);
}

/* ---- Basic process/env/time/errno helpers ---- */

int32_t rr_errno(void) {
    return errno;
}

int32_t rr_errno_msg(int32_t code, uint8_t *buf, uint64_t cap) {
    if (!buf || cap == 0) {
        return 0;
    }
    char tmp[256];
    memset(tmp, 0, sizeof(tmp));
    const char *msg = strerror_r(code, tmp, sizeof(tmp));
    size_t len = strlen(msg);
    if (len > (size_t)cap) {
        len = (size_t)cap;
    }
    memcpy(buf, msg, len);
    return (int32_t)len;
}

uint32_t rr_getuid(void) { return (uint32_t)getuid(); }
uint32_t rr_geteuid(void) { return (uint32_t)geteuid(); }
uint32_t rr_getgid(void) { return (uint32_t)getgid(); }
uint32_t rr_getegid(void) { return (uint32_t)getegid(); }
int32_t rr_getpid(void) { return (int32_t)getpid(); }
int32_t rr_isatty(int32_t fd) { return isatty(fd) ? 1 : 0; }
int64_t rr_now_unix_secs(void) { return (int64_t)time(NULL); }

int32_t rr_getenv_dyn(const char *name) {
    if (!name) {
        return -ENOENT;
    }
    const char *val = getenv(name);
    if (!val) {
        return -ENOENT;
    }
    return rr_buf_from_bytes(val, (uint64_t)strlen(val));
}

int32_t rr_getcwd_dyn(void) {
    char *buf = getcwd(NULL, 0);
    if (!buf) {
        return -errno;
    }
    uint64_t len = (uint64_t)strlen(buf);
    return rr_buf_alloc_take((uint8_t *)buf, len);
}

int32_t rr_chdir(const char *path) {
    if (!path) {
        return -EINVAL;
    }
    if (chdir(path) != 0) {
        return -errno;
    }
    return 0;
}

int32_t rr_random_bytes(uint8_t *buf, uint64_t len) {
    if (!buf && len > 0) {
        return -EINVAL;
    }
    uint64_t done = 0;
    while (done < len) {
        ssize_t n = getrandom(buf + done, (size_t)(len - done), 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            return -EIO;
        }
        done += (uint64_t)n;
    }
    return 0;
}

void rr_exit(int32_t code) {
    _exit(code);
}

int32_t rr_getpwnam_ids(const char *name, uint32_t *out_ids2) {
    if (!name || !out_ids2) {
        return -EINVAL;
    }
    errno = 0;
    struct passwd *pw = getpwnam(name);
    if (!pw) {
        return errno ? -errno : -ENOENT;
    }
    out_ids2[0] = (uint32_t)pw->pw_uid;
    out_ids2[1] = (uint32_t)pw->pw_gid;
    return 0;
}

/* Reset inherited fds, signals, umask, and limits for recipe-ginux-guard. */
void rr_harden_process(void) {
    for (int fd = 0; fd < 3; fd++) {
        if (fcntl(fd, F_GETFD) == -1) {
            (void)open("/dev/null", O_RDWR);
        }
    }
    if (syscall(SYS_close_range, 3u, ~0u, 0u) != 0) {
        long max_fd = sysconf(_SC_OPEN_MAX);
        if (max_fd < 1024) {
            max_fd = 1024;
        } else if (max_fd > (1L << 20)) {
            max_fd = (1L << 20);
        }
        for (int fd = 3; fd < (int)max_fd; fd++) {
            close(fd);
        }
    }
    sigset_t empty;
    sigemptyset(&empty);
    sigprocmask(SIG_SETMASK, &empty, NULL);
    int max_sig = SIGRTMAX;
    for (int sig = 1; sig <= max_sig; sig++) {
        if (sig != SIGKILL && sig != SIGSTOP) {
            signal(sig, SIG_DFL);
        }
    }
    umask(0022);
    struct rlimit inf_lim = { RLIM_INFINITY, RLIM_INFINITY };
    setrlimit(RLIMIT_FSIZE, &inf_lim);
    setrlimit(RLIMIT_CPU, &inf_lim);
    struct rlimit zero_lim = { 0, 0 };
    setrlimit(RLIMIT_CORE, &zero_lim);
}

/* ---- Stat / path / directory helpers ---- */

static void fill_stat13(const struct stat *st, uint64_t *out13) {
    out13[0] = (uint64_t)st->st_dev;
    out13[1] = (uint64_t)st->st_ino;
    out13[2] = (uint64_t)st->st_mode;
    out13[3] = (uint64_t)st->st_nlink;
    out13[4] = (uint64_t)st->st_uid;
    out13[5] = (uint64_t)st->st_gid;
    out13[6] = (uint64_t)st->st_rdev;
    out13[7] = (uint64_t)st->st_size;
    out13[8] = (uint64_t)st->st_blksize;
    out13[9] = (uint64_t)st->st_blocks;
    out13[10] = (uint64_t)st->st_atim.tv_sec;
    out13[11] = (uint64_t)st->st_mtim.tv_sec;
    out13[12] = (uint64_t)st->st_ctim.tv_sec;
}

int32_t rr_stat(const char *path, uint64_t *out13) {
    if (!path || !out13) return -EINVAL;
    struct stat st;
    if (stat(path, &st) != 0) return -errno;
    fill_stat13(&st, out13);
    return 0;
}

int32_t rr_lstat(const char *path, uint64_t *out13) {
    if (!path || !out13) return -EINVAL;
    struct stat st;
    if (lstat(path, &st) != 0) return -errno;
    fill_stat13(&st, out13);
    return 0;
}

int32_t rr_fstat(int32_t fd, uint64_t *out13) {
    if (fd < 0 || !out13) return -EINVAL;
    struct stat st;
    if (fstat(fd, &st) != 0) return -errno;
    fill_stat13(&st, out13);
    return 0;
}

int32_t rr_statvfs_free(const char *path, uint64_t *out_free) {
    if (!path || !out_free) return -EINVAL;
    struct statvfs vfs;
    if (statvfs(path, &vfs) != 0) return -errno;
    *out_free = (uint64_t)vfs.f_bavail * (uint64_t)vfs.f_frsize;
    return 0;
}

int32_t rr_realpath_dyn(const char *path) {
    if (!path) return -EINVAL;
    char *res = realpath(path, NULL);
    if (!res) return -errno;
    return rr_buf_alloc_take((uint8_t *)res, (uint64_t)strlen(res));
}

int32_t rr_readlink_dyn(const char *path) {
    if (!path) return -EINVAL;
    size_t cap = 512;
    for (;;) {
        char *buf = (char *)malloc(cap);
        if (!buf) return -ENOMEM;
        ssize_t n = readlink(path, buf, cap);
        if (n < 0) {
            int e = errno;
            free(buf);
            return -e;
        }
        if ((size_t)n < cap) {
            return rr_buf_alloc_take((uint8_t *)buf, (uint64_t)n);
        }
        free(buf);
        if (cap >= (1U << 20)) return -ENAMETOOLONG;
        cap *= 2;
    }
}

/* Returns newline-separated entry names (skipping . and ..). */
int32_t rr_listdir_dyn(const char *path) {
    if (!path) return -EINVAL;
    DIR *d = opendir(path);
    if (!d) return -errno;
    size_t cap = 1024;
    size_t len = 0;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) {
        closedir(d);
        return -ENOMEM;
    }
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        size_t n = strlen(ent->d_name);
        if (len + n + 1 > cap) {
            size_t ncap = cap * 2;
            while (ncap < len + n + 1) ncap *= 2;
            uint8_t *nbuf = (uint8_t *)realloc(buf, ncap);
            if (!nbuf) {
                free(buf);
                closedir(d);
                return -ENOMEM;
            }
            buf = nbuf;
            cap = ncap;
        }
        memcpy(buf + len, ent->d_name, n);
        len += n;
        buf[len++] = '\n';
    }
    closedir(d);
    return rr_buf_alloc_take(buf, (uint64_t)len);
}

/* ---- File descriptor / fs mutation helpers ---- */

int32_t rr_open_ro_nofollow(const char *path) {
    if (!path) return -EINVAL;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) return -errno;
    return fd;
}

int32_t rr_open_ro(const char *path) {
    if (!path) return -EINVAL;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    return fd;
}

int32_t rr_open_write_create_new_nofollow(const char *path, uint32_t mode) {
    if (!path) return -EINVAL;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, (mode_t)mode);
    if (fd < 0) return -errno;
    return fd;
}

int32_t rr_open_write_trunc(const char *path, uint32_t mode) {
    if (!path) return -EINVAL;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, (mode_t)mode);
    if (fd < 0) return -errno;
    return fd;
}

int32_t rr_open_lock(const char *path, uint32_t mode) {
    if (!path) return -EINVAL;
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, (mode_t)mode);
    if (fd < 0) return -errno;
    return fd;
}

int32_t rr_close(int32_t fd) {
    if (fd < 0) return -EINVAL;
    if (close(fd) != 0) return -errno;
    return 0;
}

int64_t rr_read_fd(int32_t fd, uint8_t *buf, uint64_t len) {
    if (fd < 0 || (!buf && len > 0)) return -EINVAL;
    for (;;) {
        ssize_t n = read(fd, buf, (size_t)len);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        return (int64_t)n;
    }
}

int64_t rr_write_fd(int32_t fd, const uint8_t *buf, uint64_t len) {
    if (fd < 0 || (!buf && len > 0)) return -EINVAL;
    uint64_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, buf + done, (size_t)(len - done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        done += (uint64_t)n;
    }
    return (int64_t)done;
}

int32_t rr_fsync(int32_t fd) {
    if (fd < 0) return -EINVAL;
    if (fsync(fd) != 0) return -errno;
    return 0;
}

int32_t rr_flock_ex_nb(int32_t fd) {
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) return -errno;
    return 0;
}

int32_t rr_flock_ex(int32_t fd) {
    for (;;) {
        if (flock(fd, LOCK_EX) == 0) return 0;
        if (errno != EINTR) return -errno;
    }
}

int32_t rr_mkdir(const char *path, uint32_t mode) {
    if (!path) return -EINVAL;
    if (mkdir(path, (mode_t)mode) != 0) return -errno;
    return 0;
}

int32_t rr_rmdir(const char *path) {
    if (!path) return -EINVAL;
    if (rmdir(path) != 0) return -errno;
    return 0;
}

int32_t rr_unlink(const char *path) {
    if (!path) return -EINVAL;
    if (unlink(path) != 0) return -errno;
    return 0;
}

int32_t rr_chmod(const char *path, uint32_t mode) {
    if (!path) return -EINVAL;
    if (chmod(path, (mode_t)mode) != 0) return -errno;
    return 0;
}

int32_t rr_fchmod(int32_t fd, uint32_t mode) {
    if (fd < 0) return -EINVAL;
    if (fchmod(fd, (mode_t)mode) != 0) return -errno;
    return 0;
}

int32_t rr_symlink(const char *target, const char *linkpath) {
    if (!target || !linkpath) return -EINVAL;
    if (symlink(target, linkpath) != 0) return -errno;
    return 0;
}

int32_t rr_rename(const char *from, const char *to) {
    if (!from || !to) return -EINVAL;
    if (rename(from, to) != 0) return -errno;
    return 0;
}

int32_t rr_read_bounded_fd_dyn(int32_t fd, uint64_t max_bytes, uint32_t *out_code) {
    if (!out_code) return -EINVAL;
    *out_code = 0;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        *out_code = 5;
        return -errno;
    }
    if (!S_ISREG(st.st_mode)) {
        *out_code = 3;
        return -EINVAL;
    }
    size_t cap = (st.st_size > 0 && (uint64_t)st.st_size <= max_bytes)
        ? (size_t)st.st_size + 1 : 4096;
    if (cap > (size_t)max_bytes + 1) cap = (size_t)max_bytes + 1;
    uint8_t *buf = (uint8_t *)malloc(cap > 0 ? cap : 1);
    if (!buf) {
        *out_code = 5;
        return -ENOMEM;
    }
    uint64_t len = 0;
    for (;;) {
        if (len >= cap) {
            if (len > max_bytes) {
                free(buf);
                *out_code = 4;
                return -EFBIG;
            }
            size_t ncap = cap * 2;
            if (ncap > (size_t)max_bytes + 1) ncap = (size_t)max_bytes + 1;
            uint8_t *nbuf = (uint8_t *)realloc(buf, ncap);
            if (!nbuf) {
                free(buf);
                *out_code = 5;
                return -ENOMEM;
            }
            buf = nbuf;
            cap = ncap;
        }
        ssize_t n = read(fd, buf + len, cap - len);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            free(buf);
            *out_code = 5;
            return -e;
        }
        if (n == 0) break;
        len += (uint64_t)n;
        if (len > max_bytes) {
            free(buf);
            *out_code = 4;
            return -EFBIG;
        }
    }
    return rr_buf_alloc_take(buf, len);
}

/* Read caller-chosen config file in a forked child that permanently drops
 * privileges to (uid, gid) with zero supplementary groups.
 * Returns buf slot >= 0 on success, or negative error.
 * *out_code: 0=ok, 2=unreadable, 3=not_regular, 4=too_large, 5=read_failed, 6=drop_failed, 7=killed.
 */
int32_t rr_read_as_caller_dyn(const char *path, uint32_t uid, uint32_t gid, uint64_t max_bytes, uint32_t *out_code) {
    if (!path || !out_code) return -EINVAL;
    *out_code = 0;
    int fds[2];
    if (pipe2(fds, O_CLOEXEC) != 0) {
        *out_code = 5;
        return -errno;
    }
    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(fds[0]);
        close(fds[1]);
        *out_code = 5;
        return -e;
    }
    if (pid == 0) {
        close(fds[0]);
        int dropped = (setgroups(0, NULL) == 0)
            && (setresgid(gid, gid, gid) == 0)
            && (setresuid(uid, uid, uid) == 0)
            && (getuid() == uid)
            && (geteuid() == uid)
            && (getegid() == gid)
            && (uid == 0 || setresuid(0, 0, 0) != 0);
        if (!dropped) {
            close(fds[1]);
            _exit(6);
        }
        int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
        if (fd < 0) {
            close(fds[1]);
            _exit(2);
        }
        uint32_t rc = 0;
        int32_t slot = rr_read_bounded_fd_dyn(fd, max_bytes, &rc);
        close(fd);
        if (slot < 0) {
            close(fds[1]);
            _exit((int)(rc ? rc : 5));
        }
        uint64_t total = g_bufs[slot].len;
        uint64_t sent = 0;
        while (sent < total) {
            ssize_t w = write(fds[1], g_bufs[slot].data + sent, (size_t)(total - sent));
            if (w < 0) {
                if (errno == EINTR) continue;
                close(fds[1]);
                _exit(5);
            }
            sent += (uint64_t)w;
        }
        close(fds[1]);
        _exit(0);
    }
    close(fds[1]);
    uint32_t rcode = 0;
    uint8_t *buf = (uint8_t *)malloc((size_t)max_bytes + 1);
    uint64_t len = 0;
    int read_err = 0;
    if (!buf) {
        read_err = 1;
    } else {
        for (;;) {
            if (len >= max_bytes + 1) break;
            ssize_t n = read(fds[0], buf + len, (size_t)(max_bytes + 1 - len));
            if (n < 0) {
                if (errno == EINTR) continue;
                read_err = 1;
                break;
            }
            if (n == 0) break;
            len += (uint64_t)n;
        }
    }
    close(fds[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) != pid) {
        if (errno != EINTR) {
            free(buf);
            *out_code = 5;
            return -errno;
        }
    }
    if (!WIFEXITED(status)) {
        free(buf);
        *out_code = 7;
        return -EIO;
    }
    int code = WEXITSTATUS(status);
    if (code == 0) {
        if (read_err || len > max_bytes) {
            free(buf);
            *out_code = 5;
            return -EIO;
        }
        return rr_buf_alloc_take(buf, len);
    }
    free(buf);
    rcode = (uint32_t)code;
    *out_code = rcode;
    return -EIO;
}

/* ---- Argument parsing helper for packed NUL-separated argv ---- */

static char **unpack_argv(const char *exe, const uint8_t *args_buf, uint64_t args_len, uint64_t args_n) {
    char **argv = (char **)calloc((size_t)args_n + 2, sizeof(char *));
    if (!argv) return NULL;
    argv[0] = (char *)exe;
    uint64_t pos = 0;
    for (uint64_t i = 0; i < args_n; i++) {
        if (pos > args_len) {
            free(argv);
            return NULL;
        }
        const char *s = (const char *)(args_buf + pos);
        argv[i + 1] = (char *)s;
        while (pos < args_len && args_buf[pos] != 0) pos++;
        if (pos < args_len) pos++;
    }
    argv[args_n + 1] = NULL;
    return argv;
}

/* Exec helper replacing current process, with cleared minimal environment. */
int32_t rr_exec_clean_replace(
    const char *exe,
    const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
    const char *path_env,
    const char *lc_all_env
) {
    if (!exe) return -EINVAL;
    char **argv = unpack_argv(exe, args_buf, args_len, args_n);
    if (!argv) return -ENOMEM;
    char path_kv[512];
    char lc_kv[128];
    snprintf(path_kv, sizeof(path_kv), "PATH=%s", path_env ? path_env : "/usr/sbin:/usr/bin:/sbin:/bin");
    snprintf(lc_kv, sizeof(lc_kv), "LC_ALL=%s", lc_all_env ? lc_all_env : "C");
    char *envp[3] = { path_kv, lc_kv, NULL };
    execve(exe, argv, envp);
    int e = errno;
    free(argv);
    return -e;
}

/* Spawn helper with cleared env, forwarding terminating signals until exit.
 * out_meta2[0] = exited? 1:0, out_meta2[1] = exit code or signal number.
 */
int32_t rr_exec_clean_wait_fwd(
    const char *exe,
    const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
    int32_t null_stdin,
    uint64_t *out_meta2
) {
    if (!exe || !out_meta2) return -EINVAL;
    out_meta2[0] = 0;
    out_meta2[1] = 0;
    char **argv = unpack_argv(exe, args_buf, args_len, args_n);
    if (!argv) return -ENOMEM;
    static const int fwd[6] = { SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2 };
    sigset_t set, empty;
    sigemptyset(&set);
    sigemptyset(&empty);
    for (int i = 0; i < 6; i++) sigaddset(&set, fwd[i]);
    sigaddset(&set, SIGCHLD);
    if (sigprocmask(SIG_BLOCK, &set, NULL) != 0) {
        int e = errno;
        free(argv);
        return -e;
    }
    int errpipe[2];
    if (pipe2(errpipe, O_CLOEXEC) != 0) {
        int e = errno;
        free(argv);
        return -e;
    }
    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(errpipe[0]);
        close(errpipe[1]);
        free(argv);
        return -e;
    }
    if (pid == 0) {
        close(errpipe[0]);
        sigprocmask(SIG_SETMASK, &empty, NULL);
        if (null_stdin) {
            int dn = open("/dev/null", O_RDONLY);
            if (dn >= 0) {
                dup2(dn, STDIN_FILENO);
                if (dn > STDERR_FILENO) close(dn);
            }
        }
        char *envp[3] = { "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", NULL };
        execve(exe, argv, envp);
        int e = errno;
        (void)write(errpipe[1], &e, sizeof(e));
        close(errpipe[1]);
        _exit(127);
    }
    close(errpipe[1]);
    free(argv);
    int child_errno = 0;
    ssize_t en = read(errpipe[0], &child_errno, sizeof(child_errno));
    close(errpipe[0]);
    if (en == (ssize_t)sizeof(child_errno)) {
        int st = 0;
        waitpid(pid, &st, 0);
        sigprocmask(SIG_SETMASK, &empty, NULL);
        return -child_errno;
    }
    int status = 0;
    for (;;) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) break;
        if (w < 0 && errno != EINTR) {
            int e = errno;
            sigprocmask(SIG_SETMASK, &empty, NULL);
            return -e;
        }
        int sig = 0;
        if (sigwait(&set, &sig) == 0 && sig != SIGCHLD) {
            kill(pid, sig);
        }
    }
    if (WIFEXITED(status)) {
        out_meta2[0] = 1;
        out_meta2[1] = (uint64_t)WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        out_meta2[0] = 0;
        out_meta2[1] = (uint64_t)WTERMSIG(status);
    }
    sigprocmask(SIG_SETMASK, &empty, NULL);
    return 0;
}

void rr_reraise_signal(int32_t sig) {
    sigset_t empty;
    sigemptyset(&empty);
    signal(sig, SIG_DFL);
    sigprocmask(SIG_SETMASK, &empty, NULL);
    raise(sig);
}

/* Capture stdout and stderr of a subprocess (execvp with inherited env).
 * Returns stdout buf slot >= 0, or negative errno.
 * out_meta4[0] = exit_code (or 128+sig), out_meta4[1] = stderr slot (or -1),
 * out_meta4[2] = stdout len, out_meta4[3] = stderr len.
 */
static int32_t read_all_pipe_dyn(int fd, uint64_t *out_len) {
    size_t cap = 4096;
    uint64_t len = 0;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) {
        *out_len = 0;
        return -ENOMEM;
    }
    for (;;) {
        if (len + 4096 > cap) {
            size_t ncap = cap * 2;
            uint8_t *nbuf = (uint8_t *)realloc(buf, ncap);
            if (!nbuf) {
                free(buf);
                *out_len = 0;
                return -ENOMEM;
            }
            buf = nbuf;
            cap = ncap;
        }
        ssize_t n = read(fd, buf + len, cap - len);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        len += (uint64_t)n;
    }
    *out_len = len;
    return rr_buf_alloc_take(buf, len);
}

int32_t rr_exec_capture_dyn(
    const char *exe,
    const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
    const char *cwd,
    uint64_t *out_meta4
) {
    if (!exe || !out_meta4) return -EINVAL;
    out_meta4[0] = 127;
    out_meta4[1] = (uint64_t)(int64_t)-1;
    out_meta4[2] = 0;
    out_meta4[3] = 0;
    char **argv = unpack_argv(exe, args_buf, args_len, args_n);
    if (!argv) return -ENOMEM;
    int outp[2], errp[2], execp[2];
    if (pipe2(outp, O_CLOEXEC) != 0) {
        int e = errno;
        free(argv);
        return -e;
    }
    if (pipe2(errp, O_CLOEXEC) != 0) {
        int e = errno;
        close(outp[0]); close(outp[1]);
        free(argv);
        return -e;
    }
    if (pipe2(execp, O_CLOEXEC) != 0) {
        int e = errno;
        close(outp[0]); close(outp[1]);
        close(errp[0]); close(errp[1]);
        free(argv);
        return -e;
    }
    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(outp[0]); close(outp[1]);
        close(errp[0]); close(errp[1]);
        close(execp[0]); close(execp[1]);
        free(argv);
        return -e;
    }
    if (pid == 0) {
        close(outp[0]);
        close(errp[0]);
        close(execp[0]);
        dup2(outp[1], STDOUT_FILENO);
        dup2(errp[1], STDERR_FILENO);
        if (outp[1] > STDERR_FILENO) close(outp[1]);
        if (errp[1] > STDERR_FILENO) close(errp[1]);
        if (cwd && cwd[0] != '\0') {
            if (chdir(cwd) != 0) {
                int e = errno;
                (void)write(execp[1], &e, sizeof(e));
                close(execp[1]);
                _exit(127);
            }
        }
        execvp(exe, argv);
        int e = errno;
        (void)write(execp[1], &e, sizeof(e));
        close(execp[1]);
        _exit(127);
    }
    close(outp[1]);
    close(errp[1]);
    close(execp[1]);
    free(argv);
    int child_errno = 0;
    ssize_t en = read(execp[0], &child_errno, sizeof(child_errno));
    close(execp[0]);
    if (en == (ssize_t)sizeof(child_errno)) {
        close(outp[0]);
        close(errp[0]);
        int st = 0;
        waitpid(pid, &st, 0);
        return -child_errno;
    }
    /* Read stdout and stderr concurrently-safe via simple sequential drain (small tool output) */
    uint64_t out_len = 0, err_len = 0;
    int32_t out_slot = read_all_pipe_dyn(outp[0], &out_len);
    int32_t err_slot = read_all_pipe_dyn(errp[0], &err_len);
    close(outp[0]);
    close(errp[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) != pid) {
        if (errno != EINTR) break;
    }
    if (WIFEXITED(status)) {
        out_meta4[0] = (uint64_t)WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        out_meta4[0] = (uint64_t)(128 + WTERMSIG(status));
    }
    out_meta4[1] = (uint64_t)(int64_t)err_slot;
    out_meta4[2] = out_len;
    out_meta4[3] = err_len;
    return out_slot;
}

/* ---- Hardlink and mtime helpers for RPM extraction ---- */
int32_t rr_link(const char *oldpath, const char *newpath) {
    if (!oldpath || !newpath) return -EINVAL;
    return link(oldpath, newpath) == 0 ? 0 : -errno;
}

int32_t rr_utimens(const char *path, int64_t mtime_sec) {
    if (!path) return -EINVAL;
    struct timespec ts[2];
    ts[0].tv_sec = (time_t)mtime_sec;
    ts[0].tv_nsec = 0;
    ts[1].tv_sec = (time_t)mtime_sec;
    ts[1].tv_nsec = 0;
    return utimensat(AT_FDCWD, path, ts, AT_SYMLINK_NOFOLLOW) == 0 ? 0 : -errno;
}

/* ---- Optional libzstd.so.1 check (dlopen) ---- */
int32_t rr_zstd_lib_available(void) {
    static int checked = 0;
    static int avail = 0;
    if (!checked) {
        void *h = dlopen("libzstd.so.1", RTLD_LAZY | RTLD_LOCAL);
        if (h) {
            avail = dlsym(h, "ZSTD_decompressStream") ? 1 : 0;
        }
        checked = 1;
    }
    return avail;
}
