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
#include <poll.h>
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
#include <sys/sendfile.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/xattr.h>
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

int32_t rr_setenv(const char *name, const char *value) {
    if (!name || !value) {
        return -EINVAL;
    }
    return setenv(name, value, 1);
}



int32_t rr_copy_file(const char *src, const char *dst, uint32_t mode) {
    if (!src || !dst) return -EINVAL;
    int in = open(src, O_RDONLY | O_CLOEXEC);
    if (in < 0) return -errno;
    struct stat st;
    if (fstat(in, &st) != 0) { int e = errno; close(in); return -e; }
    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (out < 0) { int e = errno; close(in); return -e; }
    char buf[262144];
    for (;;) {
        ssize_t n = read(in, buf, sizeof(buf));
        if (n < 0) { if (errno == EINTR) continue; int e = errno; close(in); close(out); return -e; }
        if (n == 0) break;
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(out, buf + off, (size_t)(n - off));
            if (w < 0) { if (errno == EINTR) continue; int e = errno; close(in); close(out); return -e; }
            off += w;
        }
    }
    if (fchmod(out, (mode_t)(mode & 07777)) != 0) { int e = errno; close(in); close(out); return -e; }
    struct timespec ts[2];
    ts[0] = st.st_atim;
    ts[1] = st.st_mtim;
    (void)futimens(out, ts);
    close(in);
    if (close(out) != 0) return -errno;
    return 0;
}

int32_t rr_pread_dyn(const char *path, uint64_t offset, uint64_t size) {
    if (!path) return -EINVAL;
    if (size > (64ULL << 20)) return -EFBIG;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    uint8_t *buf = (uint8_t *)malloc(size > 0 ? (size_t)size : 1);
    if (!buf) { close(fd); return -ENOMEM; }
    uint64_t done = 0;
    while (done < size) {
        ssize_t n = pread(fd, buf + done, (size_t)(size - done), (off_t)(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno; close(fd); free(buf); return -e;
        }
        if (n == 0) { close(fd); free(buf); return -EIO; }
        done += (uint64_t)n;
    }
    close(fd);
    return rr_buf_alloc_take(buf, size);
}

int32_t rr_lgetxattr_dyn(const char *path, const char *name) {
    if (!path || !name) return -EINVAL;
    size_t cap = 65536;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) return -ENOMEM;
    ssize_t n = lgetxattr(path, name, buf, cap);
    if (n < 0) { int e = errno; free(buf); return -e; }
    return rr_buf_alloc_take(buf, (uint64_t)n);
}

int32_t rr_llistxattr_dyn(const char *path) {
    if (!path) return -EINVAL;
    ssize_t n = llistxattr(path, NULL, 0);
    if (n < 0) return -errno;
    uint8_t *buf = (uint8_t *)malloc((size_t)n > 0 ? (size_t)n : 1);
    if (!buf) return -ENOMEM;
    if (n > 0) {
        ssize_t m = llistxattr(path, (char *)buf, (size_t)n);
        if (m < 0) { int e = errno; free(buf); return -e; }
        n = m;
    }
    return rr_buf_alloc_take(buf, (uint64_t)n);
}

int32_t rr_lsetxattr(const char *path, const char *name, const uint8_t *value, uint64_t len) {
    if (!path || !name) return -EINVAL;
    return lsetxattr(path, name, value, (size_t)len, 0) == 0 ? 0 : -errno;
}

int32_t rr_lchown(const char *path, uint32_t uid, uint32_t gid) {
    if (!path) return -EINVAL;
    return lchown(path, (uid_t)uid, (gid_t)gid) == 0 ? 0 : -errno;
}

int32_t rr_syncfs_dir(const char *path) {
    if (!path) return -EINVAL;
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return -errno;
#ifdef SYS_syncfs
    int r = (int)syscall(SYS_syncfs, fd);
#else
    int r = fsync(fd);
#endif
    int e = errno;
    close(fd);
    return r == 0 ? 0 : -e;
}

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
/* Read both pipes until both end. A program that fills one while the other is
 * still open would wait for ever if they were read one after the other. */
static void read_pipes_dyn(const int fds[2], int32_t slots[2], uint64_t lens[2]) {
    uint8_t *buf[2] = { NULL, NULL };
    size_t cap[2] = { 0, 0 };
    struct pollfd p[2] = { { fds[0], POLLIN, 0 }, { fds[1], POLLIN, 0 } };
    int failed[2] = { 0, 0 };
    lens[0] = lens[1] = 0;
    while (p[0].fd >= 0 || p[1].fd >= 0) {
        if (poll(p, 2, -1) < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < 2; i++) {
            if (p[i].fd < 0 || p[i].revents == 0) continue;
            if (lens[i] + 4096 > cap[i]) {
                size_t ncap = cap[i] ? cap[i] * 2 : 8192;
                uint8_t *nbuf = (uint8_t *)realloc(buf[i], ncap);
                if (!nbuf) { failed[i] = 1; p[i].fd = -1; continue; }
                buf[i] = nbuf;
                cap[i] = ncap;
            }
            ssize_t n = read(p[i].fd, buf[i] + lens[i], cap[i] - lens[i]);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { p[i].fd = -1; continue; }
            lens[i] += (uint64_t)n;
        }
    }
    for (int i = 0; i < 2; i++) {
        if (!buf[i]) buf[i] = (uint8_t *)malloc(1);
        if (failed[i] || !buf[i]) {
            free(buf[i]);
            lens[i] = 0;
            slots[i] = -ENOMEM;
        } else {
            slots[i] = rr_buf_alloc_take(buf[i], lens[i]);
        }
    }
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
    int32_t slots[2];
    uint64_t lens[2];
    read_pipes_dyn((const int[2]){ outp[0], errp[0] }, slots, lens);
    int32_t out_slot = slots[0], err_slot = slots[1];
    uint64_t out_len = lens[0], err_len = lens[1];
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

/* ---- OpenSSL libcrypto (dlopen) SHA-256 / SHA-512 ---- */

typedef struct rr_evp_md_ctx_st rr_evp_md_ctx_t;
typedef struct rr_evp_md_st rr_evp_md_t;
typedef struct rr_evp_pkey_st rr_evp_pkey_t;
typedef struct rr_evp_pkey_ctx_st rr_evp_pkey_ctx_t;
typedef struct rr_engine_st rr_engine_t;

typedef struct {
    void *handle;
    rr_evp_md_ctx_t *(*ctx_new)(void);
    void (*ctx_free)(rr_evp_md_ctx_t *);
    const rr_evp_md_t *(*sha256)(void);
    const rr_evp_md_t *(*sha512)(void);
    int (*digest_init_ex)(rr_evp_md_ctx_t *, const rr_evp_md_t *, void *);
    int (*digest_update)(rr_evp_md_ctx_t *, const void *, size_t);
    int (*digest_final_ex)(rr_evp_md_ctx_t *, unsigned char *, unsigned int *);
    int (*obj_txt2nid)(const char *);
    rr_evp_pkey_t *(*pkey_new_raw_public_key)(int, rr_engine_t *, const unsigned char *, size_t);
    void (*pkey_free)(rr_evp_pkey_t *);
    int (*digest_verify_init)(rr_evp_md_ctx_t *, rr_evp_pkey_ctx_t **, const rr_evp_md_t *, rr_engine_t *, rr_evp_pkey_t *);
    int (*digest_verify)(rr_evp_md_ctx_t *, const unsigned char *, size_t, const unsigned char *, size_t);
} RrCryptoApi;

static pthread_mutex_t g_crypto_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_crypto_state = 0; /* 0 = unloaded, 1 = ready, -1 = failed */
static RrCryptoApi g_crypto;

static int rr_crypto_try_load(const char *soname, RrCryptoApi *out) {
    void *h = dlopen(soname, RTLD_LAZY | RTLD_LOCAL);
    if (!h) {
        return 0;
    }
    RrCryptoApi api;
    memset(&api, 0, sizeof(api));
    api.handle = h;
    api.ctx_new = (rr_evp_md_ctx_t *(*)(void))dlsym(h, "EVP_MD_CTX_new");
    api.ctx_free = (void (*)(rr_evp_md_ctx_t *))dlsym(h, "EVP_MD_CTX_free");
    api.sha256 = (const rr_evp_md_t *(*)(void))dlsym(h, "EVP_sha256");
    api.sha512 = (const rr_evp_md_t *(*)(void))dlsym(h, "EVP_sha512");
    api.digest_init_ex = (int (*)(rr_evp_md_ctx_t *, const rr_evp_md_t *, void *))dlsym(h, "EVP_DigestInit_ex");
    api.digest_update = (int (*)(rr_evp_md_ctx_t *, const void *, size_t))dlsym(h, "EVP_DigestUpdate");
    api.digest_final_ex = (int (*)(rr_evp_md_ctx_t *, unsigned char *, unsigned int *))dlsym(h, "EVP_DigestFinal_ex");
    api.obj_txt2nid = (int (*)(const char *))dlsym(h, "OBJ_txt2nid");
    api.pkey_new_raw_public_key = (rr_evp_pkey_t *(*)(int, rr_engine_t *, const unsigned char *, size_t))dlsym(h, "EVP_PKEY_new_raw_public_key");
    api.pkey_free = (void (*)(rr_evp_pkey_t *))dlsym(h, "EVP_PKEY_free");
    api.digest_verify_init = (int (*)(rr_evp_md_ctx_t *, rr_evp_pkey_ctx_t **, const rr_evp_md_t *, rr_engine_t *, rr_evp_pkey_t *))dlsym(h, "EVP_DigestVerifyInit");
    api.digest_verify = (int (*)(rr_evp_md_ctx_t *, const unsigned char *, size_t, const unsigned char *, size_t))dlsym(h, "EVP_DigestVerify");
    if (!api.ctx_new || !api.ctx_free || !api.sha256 || !api.sha512
        || !api.digest_init_ex || !api.digest_update || !api.digest_final_ex
        || !api.pkey_new_raw_public_key || !api.pkey_free
        || !api.digest_verify_init || !api.digest_verify) {
        dlclose(h);
        return 0;
    }
    *out = api;
    return 1;
}

static int rr_crypto_ensure(void) {
    pthread_mutex_lock(&g_crypto_mu);
    if (g_crypto_state == 0) {
        if (rr_crypto_try_load("libcrypto.so.4", &g_crypto)
            || rr_crypto_try_load("libcrypto.so.3", &g_crypto)
            || rr_crypto_try_load("libcrypto.so", &g_crypto)) {
            g_crypto_state = 1;
        } else {
            g_crypto_state = -1;
        }
    }
    int st = g_crypto_state;
    pthread_mutex_unlock(&g_crypto_mu);
    return st > 0 ? 0 : -ENOSYS;
}

static int32_t rr_evp_digest(
    const uint8_t *data,
    uint64_t len,
    uint8_t *out,
    unsigned int expected_len,
    int is_sha512
) {
    if (!out || (!data && len > 0)) {
        return -EINVAL;
    }
    if (rr_crypto_ensure() != 0) {
        return -ENOSYS;
    }
    const rr_evp_md_t *md = is_sha512 ? g_crypto.sha512() : g_crypto.sha256();
    if (!md) {
        return -EIO;
    }
    rr_evp_md_ctx_t *ctx = g_crypto.ctx_new();
    if (!ctx) {
        return -ENOMEM;
    }
    unsigned int out_len = 0;
    int ok = g_crypto.digest_init_ex(ctx, md, NULL) == 1
          && (len == 0 || g_crypto.digest_update(ctx, data, (size_t)len) == 1)
          && g_crypto.digest_final_ex(ctx, out, &out_len) == 1
          && out_len == expected_len;
    g_crypto.ctx_free(ctx);
    return ok ? 0 : -EIO;
}

int32_t rr_sha256(const uint8_t *data, uint64_t len, uint8_t *out32) {
    return rr_evp_digest(data, len, out32, 32u, 0);
}

int32_t rr_sha512(const uint8_t *data, uint64_t len, uint8_t *out64) {
    return rr_evp_digest(data, len, out64, 64u, 1);
}

int32_t rr_ed25519_verify(const uint8_t *pk32, const uint8_t *msg, uint64_t msg_len, const uint8_t *sig64) {
    static const uint8_t empty = 0;
    if (!pk32 || !sig64) return 0;
    if (msg_len > 0 && !msg) return 0;
    if (rr_crypto_ensure() != 0) return 0;
    int nid = g_crypto.obj_txt2nid ? g_crypto.obj_txt2nid("ED25519") : 0;
    if (nid <= 0) nid = 1087;
    rr_evp_pkey_t *pkey = g_crypto.pkey_new_raw_public_key(nid, NULL, pk32, 32u);
    if (!pkey) return 0;
    rr_evp_md_ctx_t *ctx = g_crypto.ctx_new();
    if (!ctx) {
        g_crypto.pkey_free(pkey);
        return 0;
    }
    int ok = 0;
    if (g_crypto.digest_verify_init(ctx, NULL, NULL, NULL, pkey) == 1) {
        const unsigned char *m = msg_len ? (const unsigned char *)msg : &empty;
        if (g_crypto.digest_verify(ctx, sig64, 64u, m, (size_t)msg_len) == 1) {
            ok = 1;
        }
    }
    g_crypto.ctx_free(ctx);
    g_crypto.pkey_free(pkey);
    return ok ? 1 : 0;
}

/* ---- Pure C BLAKE3 (unkeyed, 32-byte digest, official spec) ---- */

#define RR_B3_OUT_LEN 32u
#define RR_B3_BLOCK_LEN 64u
#define RR_B3_CHUNK_LEN 1024u

#define RR_B3_CHUNK_START 1u
#define RR_B3_CHUNK_END 2u
#define RR_B3_PARENT 4u
#define RR_B3_ROOT 8u

static const uint32_t RR_B3_IV[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u,
};

static const uint8_t RR_B3_MSG_PERM[16] = {
    2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8,
};

static inline uint32_t rr_b3_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t rr_b3_load32(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static inline void rr_b3_store32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void rr_b3_g(uint32_t s[16], int a, int b, int c, int d, uint32_t mx, uint32_t my) {
    s[a] = s[a] + s[b] + mx;
    s[d] = rr_b3_rotr32(s[d] ^ s[a], 16u);
    s[c] = s[c] + s[d];
    s[b] = rr_b3_rotr32(s[b] ^ s[c], 12u);
    s[a] = s[a] + s[b] + my;
    s[d] = rr_b3_rotr32(s[d] ^ s[a], 8u);
    s[c] = s[c] + s[d];
    s[b] = rr_b3_rotr32(s[b] ^ s[c], 7u);
}

static void rr_b3_round(uint32_t s[16], const uint32_t m[16]) {
    rr_b3_g(s, 0, 4, 8, 12, m[0], m[1]);
    rr_b3_g(s, 1, 5, 9, 13, m[2], m[3]);
    rr_b3_g(s, 2, 6, 10, 14, m[4], m[5]);
    rr_b3_g(s, 3, 7, 11, 15, m[6], m[7]);
    rr_b3_g(s, 0, 5, 10, 15, m[8], m[9]);
    rr_b3_g(s, 1, 6, 11, 12, m[10], m[11]);
    rr_b3_g(s, 2, 7, 8, 13, m[12], m[13]);
    rr_b3_g(s, 3, 4, 9, 14, m[14], m[15]);
}

static void rr_b3_compress(
    const uint32_t cv[8],
    const uint8_t block[RR_B3_BLOCK_LEN],
    uint32_t block_len,
    uint64_t counter,
    uint32_t flags,
    uint32_t out[16]
) {
    uint32_t m[16];
    for (int i = 0; i < 16; i++) {
        m[i] = rr_b3_load32(block + (size_t)i * 4u);
    }
    uint32_t s[16];
    for (int i = 0; i < 8; i++) {
        s[i] = cv[i];
    }
    s[8]  = RR_B3_IV[0];
    s[9]  = RR_B3_IV[1];
    s[10] = RR_B3_IV[2];
    s[11] = RR_B3_IV[3];
    s[12] = (uint32_t)counter;
    s[13] = (uint32_t)(counter >> 32);
    s[14] = block_len;
    s[15] = flags;

    for (int r = 0; r < 7; r++) {
        rr_b3_round(s, m);
        if (r < 6) {
            uint32_t perm[16];
            for (int i = 0; i < 16; i++) {
                perm[i] = m[RR_B3_MSG_PERM[i]];
            }
            memcpy(m, perm, sizeof(perm));
        }
    }
    for (int i = 0; i < 8; i++) {
        s[i] ^= s[i + 8];
        s[i + 8] ^= cv[i];
    }
    memcpy(out, s, sizeof(s));
}

static void rr_b3_output_cv(
    const uint32_t cv[8],
    const uint8_t block[RR_B3_BLOCK_LEN],
    uint32_t block_len,
    uint64_t counter,
    uint32_t flags,
    uint32_t out_cv[8]
) {
    uint32_t words[16];
    rr_b3_compress(cv, block, block_len, counter, flags, words);
    memcpy(out_cv, words, 8u * sizeof(uint32_t));
}

static void rr_b3_output_root(
    const uint32_t cv[8],
    const uint8_t block[RR_B3_BLOCK_LEN],
    uint32_t block_len,
    uint64_t counter,
    uint32_t flags,
    uint8_t out32[RR_B3_OUT_LEN]
) {
    uint32_t words[16];
    rr_b3_compress(cv, block, block_len, counter, flags | RR_B3_ROOT, words);
    for (int i = 0; i < 8; i++) {
        rr_b3_store32(out32 + (size_t)i * 4u, words[i]);
    }
}

static void rr_b3_make_parent_block(
    const uint32_t left_cv[8],
    const uint32_t right_cv[8],
    uint8_t block[RR_B3_BLOCK_LEN]
) {
    for (int i = 0; i < 8; i++) {
        rr_b3_store32(block + (size_t)i * 4u, left_cv[i]);
        rr_b3_store32(block + 32u + (size_t)i * 4u, right_cv[i]);
    }
}

typedef struct {
    uint32_t cv[8];
    uint8_t block[RR_B3_BLOCK_LEN];
    uint32_t block_len;
    uint32_t blocks_compressed;
    uint64_t chunk_counter;
} RrB3Chunk;

static void rr_b3_chunk_init(RrB3Chunk *c, uint64_t chunk_counter) {
    memcpy(c->cv, RR_B3_IV, sizeof(RR_B3_IV));
    memset(c->block, 0, sizeof(c->block));
    c->block_len = 0;
    c->blocks_compressed = 0;
    c->chunk_counter = chunk_counter;
}

static uint32_t rr_b3_chunk_start_flag(const RrB3Chunk *c) {
    return c->blocks_compressed == 0 ? RR_B3_CHUNK_START : 0u;
}

static void rr_b3_chunk_update(RrB3Chunk *c, const uint8_t *data, size_t len) {
    while (len > 0) {
        if (c->block_len == RR_B3_BLOCK_LEN) {
            uint32_t next_cv[8];
            rr_b3_output_cv(c->cv, c->block, RR_B3_BLOCK_LEN, c->chunk_counter,
                            rr_b3_chunk_start_flag(c), next_cv);
            memcpy(c->cv, next_cv, sizeof(next_cv));
            c->blocks_compressed++;
            memset(c->block, 0, sizeof(c->block));
            c->block_len = 0;
        }
        size_t want = RR_B3_BLOCK_LEN - c->block_len;
        size_t take = len < want ? len : want;
        memcpy(c->block + c->block_len, data, take);
        c->block_len += (uint32_t)take;
        data += take;
        len -= take;
    }
}

static void rr_b3_stack_push(
    uint32_t cv_stack[54][8],
    size_t *cv_stack_len,
    uint32_t new_cv[8],
    uint64_t total_chunks
) {
    while ((total_chunks & 1u) == 0u) {
        (*cv_stack_len)--;
        uint8_t parent_block[RR_B3_BLOCK_LEN];
        rr_b3_make_parent_block(cv_stack[*cv_stack_len], new_cv, parent_block);
        uint32_t parent_cv[8];
        rr_b3_output_cv(RR_B3_IV, parent_block, RR_B3_BLOCK_LEN, 0u, RR_B3_PARENT, parent_cv);
        memcpy(new_cv, parent_cv, sizeof(parent_cv));
        total_chunks >>= 1;
    }
    memcpy(cv_stack[*cv_stack_len], new_cv, 8u * sizeof(uint32_t));
    (*cv_stack_len)++;
}

int32_t rr_blake3(const uint8_t *data, uint64_t len, uint8_t *out32) {
    if (!out32 || (!data && len > 0)) {
        return -EINVAL;
    }
    uint32_t cv_stack[54][8];
    size_t cv_stack_len = 0;
    RrB3Chunk chunk;
    rr_b3_chunk_init(&chunk, 0u);

    uint64_t pos = 0;
    while (pos < len) {
        uint64_t chunk_len = (uint64_t)chunk.blocks_compressed * RR_B3_BLOCK_LEN + chunk.block_len;
        if (chunk_len == RR_B3_CHUNK_LEN) {
            uint32_t chunk_cv[8];
            rr_b3_output_cv(chunk.cv, chunk.block, chunk.block_len, chunk.chunk_counter,
                            rr_b3_chunk_start_flag(&chunk) | RR_B3_CHUNK_END, chunk_cv);
            uint64_t total_chunks = chunk.chunk_counter + 1u;
            rr_b3_stack_push(cv_stack, &cv_stack_len, chunk_cv, total_chunks);
            rr_b3_chunk_init(&chunk, total_chunks);
        }
        uint64_t chunk_cur = (uint64_t)chunk.blocks_compressed * RR_B3_BLOCK_LEN + chunk.block_len;
        uint64_t want = RR_B3_CHUNK_LEN - chunk_cur;
        uint64_t rem = len - pos;
        uint64_t take = rem < want ? rem : want;
        rr_b3_chunk_update(&chunk, data + pos, (size_t)take);
        pos += take;
    }

    uint32_t out_cv[8];
    uint8_t out_block[RR_B3_BLOCK_LEN];
    uint32_t out_flags = rr_b3_chunk_start_flag(&chunk) | RR_B3_CHUNK_END;

    if (cv_stack_len == 0) {
        rr_b3_output_root(chunk.cv, chunk.block, chunk.block_len, chunk.chunk_counter, out_flags, out32);
        return 0;
    }

    rr_b3_output_cv(chunk.cv, chunk.block, chunk.block_len, chunk.chunk_counter, out_flags, out_cv);
    while (cv_stack_len > 0) {
        cv_stack_len--;
        rr_b3_make_parent_block(cv_stack[cv_stack_len], out_cv, out_block);
        if (cv_stack_len == 0) {
            rr_b3_output_root(RR_B3_IV, out_block, RR_B3_BLOCK_LEN, 0u, RR_B3_PARENT, out32);
            return 0;
        }
        uint32_t next_cv[8];
        rr_b3_output_cv(RR_B3_IV, out_block, RR_B3_BLOCK_LEN, 0u, RR_B3_PARENT, next_cv);
        memcpy(out_cv, next_cv, sizeof(next_cv));
    }
    return 0;
}

typedef struct {
    RrB3Chunk chunk;
    uint32_t cv_stack[54][8];
    size_t cv_stack_len;
} RrB3State;

static void rr_b3_state_init(RrB3State *st) {
    st->cv_stack_len = 0;
    rr_b3_chunk_init(&st->chunk, 0u);
}

static void rr_b3_state_update(RrB3State *st, const uint8_t *data, size_t len) {
    size_t pos = 0;
    while (pos < len) {
        uint64_t chunk_len = (uint64_t)st->chunk.blocks_compressed * RR_B3_BLOCK_LEN + st->chunk.block_len;
        if (chunk_len == RR_B3_CHUNK_LEN) {
            uint32_t chunk_cv[8];
            rr_b3_output_cv(st->chunk.cv, st->chunk.block, st->chunk.block_len, st->chunk.chunk_counter,
                            rr_b3_chunk_start_flag(&st->chunk) | RR_B3_CHUNK_END, chunk_cv);
            uint64_t total_chunks = st->chunk.chunk_counter + 1u;
            rr_b3_stack_push(st->cv_stack, &st->cv_stack_len, chunk_cv, total_chunks);
            rr_b3_chunk_init(&st->chunk, total_chunks);
        }
        uint64_t chunk_cur = (uint64_t)st->chunk.blocks_compressed * RR_B3_BLOCK_LEN + st->chunk.block_len;
        size_t want = (size_t)(RR_B3_CHUNK_LEN - chunk_cur);
        size_t rem = len - pos;
        size_t take = rem < want ? rem : want;
        rr_b3_chunk_update(&st->chunk, data + pos, take);
        pos += take;
    }
}

static void rr_b3_state_final(RrB3State *st, uint8_t *out32) {
    uint32_t out_cv[8];
    uint8_t out_block[RR_B3_BLOCK_LEN];
    uint32_t out_flags = rr_b3_chunk_start_flag(&st->chunk) | RR_B3_CHUNK_END;
    if (st->cv_stack_len == 0) {
        rr_b3_output_root(st->chunk.cv, st->chunk.block, st->chunk.block_len, st->chunk.chunk_counter, out_flags, out32);
        return;
    }
    rr_b3_output_cv(st->chunk.cv, st->chunk.block, st->chunk.block_len, st->chunk.chunk_counter, out_flags, out_cv);
    while (st->cv_stack_len > 0) {
        st->cv_stack_len--;
        rr_b3_make_parent_block(st->cv_stack[st->cv_stack_len], out_cv, out_block);
        if (st->cv_stack_len == 0) {
            rr_b3_output_root(RR_B3_IV, out_block, RR_B3_BLOCK_LEN, 0u, RR_B3_PARENT, out32);
            return;
        }
        uint32_t next_cv[8];
        rr_b3_output_cv(RR_B3_IV, out_block, RR_B3_BLOCK_LEN, 0u, RR_B3_PARENT, next_cv);
        memcpy(out_cv, next_cv, sizeof(next_cv));
    }
}

int32_t rr_sha256_file(const char *path, uint8_t *out32) {
    if (!path || !out32) return -EINVAL;
    int lrc = rr_crypto_ensure();
    if (lrc != 0) return lrc;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    rr_evp_md_ctx_t *ctx = g_crypto.ctx_new();
    if (!ctx) { close(fd); return -ENOMEM; }
    if (g_crypto.digest_init_ex(ctx, g_crypto.sha256(), NULL) != 1) {
        g_crypto.ctx_free(ctx); close(fd); return -EIO;
    }
    uint8_t buf[65536];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno; g_crypto.ctx_free(ctx); close(fd); return -e;
        }
        if (n == 0) break;
        if (g_crypto.digest_update(ctx, buf, (size_t)n) != 1) {
            g_crypto.ctx_free(ctx); close(fd); return -EIO;
        }
    }
    close(fd);
    unsigned int out_len = 0;
    int ok = g_crypto.digest_final_ex(ctx, out32, &out_len) == 1 && out_len == 32u;
    g_crypto.ctx_free(ctx);
    return ok ? 0 : -EIO;
}

int32_t rr_hash_file_all(const char *path, uint8_t *out_sha256, uint8_t *out_sha512, uint8_t *out_blake3) {
    if (!path || !out_sha256 || !out_sha512 || !out_blake3) return -EINVAL;
    int lrc = rr_crypto_ensure();
    if (lrc != 0) return lrc;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    rr_evp_md_ctx_t *c256 = g_crypto.ctx_new();
    rr_evp_md_ctx_t *c512 = g_crypto.ctx_new();
    if (!c256 || !c512) {
        if (c256) g_crypto.ctx_free(c256);
        if (c512) g_crypto.ctx_free(c512);
        close(fd);
        return -ENOMEM;
    }
    if (g_crypto.digest_init_ex(c256, g_crypto.sha256(), NULL) != 1
        || g_crypto.digest_init_ex(c512, g_crypto.sha512(), NULL) != 1) {
        g_crypto.ctx_free(c256); g_crypto.ctx_free(c512); close(fd); return -EIO;
    }
    RrB3State b3;
    rr_b3_state_init(&b3);
    uint8_t buf[65536];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            g_crypto.ctx_free(c256); g_crypto.ctx_free(c512); close(fd);
            return -e;
        }
        if (n == 0) break;
        if (g_crypto.digest_update(c256, buf, (size_t)n) != 1
            || g_crypto.digest_update(c512, buf, (size_t)n) != 1) {
            g_crypto.ctx_free(c256); g_crypto.ctx_free(c512); close(fd); return -EIO;
        }
        rr_b3_state_update(&b3, buf, (size_t)n);
    }
    close(fd);
    unsigned int l256 = 0, l512 = 0;
    int ok = g_crypto.digest_final_ex(c256, out_sha256, &l256) == 1 && l256 == 32u
          && g_crypto.digest_final_ex(c512, out_sha512, &l512) == 1 && l512 == 64u;
    g_crypto.ctx_free(c256);
    g_crypto.ctx_free(c512);
    if (!ok) return -EIO;
    rr_b3_state_final(&b3, out_blake3);
    return 0;
}

/* ---- Compressed streams (dlopen): zstd, xz/lzma and gzip, told apart by their first bytes.
   BLOODLOSS has the libraries, not the programs zstd and xz. ---- */
#define RR_IO (256u << 10)

typedef struct { const void *src; size_t size; size_t pos; } RrZIn;
typedef struct { void *dst; size_t size; size_t pos; } RrZOut;

/* liblzma's lzma_stream (its ABI is fixed since 5.0) */
typedef struct {
    const uint8_t *next_in; size_t avail_in; uint64_t total_in;
    uint8_t *next_out; size_t avail_out; uint64_t total_out;
    const void *allocator; void *internal;
    void *reserved_ptr[4]; uint64_t seek_pos; uint64_t reserved_int2;
    size_t reserved_int3; size_t reserved_int4; int reserved_enum1; int reserved_enum2;
} RrLzma;

static int rr_write_all(int fd, const uint8_t *buf, size_t n) {
    while (n > 0) {
        ssize_t w = write(fd, buf, n);
        if (w < 0) { if (errno == EINTR) continue; return -errno; }
        buf += w; n -= (size_t)w;
    }
    return 0;
}

static ssize_t rr_read_some(int fd, uint8_t *buf, size_t n) {
    for (;;) {
        ssize_t r = read(fd, buf, n);
        if (r >= 0 || errno != EINTR) return r;
    }
}

static int rr_unzstd(int in, int out, uint8_t *ib, size_t have, uint8_t *ob) {
    void *h = dlopen("libzstd.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (!h) return -ENOSYS;
    void *(*mk)(void) = (void *(*)(void))dlsym(h, "ZSTD_createDStream");
    size_t (*fr)(void *) = (size_t (*)(void *))dlsym(h, "ZSTD_freeDStream");
    size_t (*step)(void *, RrZOut *, RrZIn *) = (size_t (*)(void *, RrZOut *, RrZIn *))dlsym(h, "ZSTD_decompressStream");
    unsigned (*bad)(size_t) = (unsigned (*)(size_t))dlsym(h, "ZSTD_isError");
    size_t (*set)(void *, int, int) = (size_t (*)(void *, int, int))dlsym(h, "ZSTD_DCtx_setParameter");
    if (!mk || !fr || !step || !bad) return -ENOSYS;
    void *d = mk();
    if (!d) return -ENOMEM;
    if (set) (void)set(d, 100, 31); /* ZSTD_d_windowLogMax: packages made with --long */
    int rc = 0; size_t left = 0;
    while (have > 0) {
        RrZIn i = { ib, have, 0 };
        for (;;) {
            RrZOut o = { ob, RR_IO, 0 };
            left = step(d, &o, &i);
            if (bad(left)) { rc = -EBADMSG; goto done; }
            if ((rc = rr_write_all(out, ob, o.pos)) != 0) goto done;
            if (i.pos == i.size && o.pos < o.size) break;
        }
        ssize_t r = rr_read_some(in, ib, RR_IO);
        if (r < 0) { rc = -errno; goto done; }
        have = (size_t)r;
    }
    if (left != 0) rc = -EBADMSG;
done:
    fr(d);
    return rc;
}

static int rr_unxz(int in, int out, uint8_t *ib, size_t have, uint8_t *ob) {
    void *h = dlopen("liblzma.so.5", RTLD_LAZY | RTLD_LOCAL);
    if (!h) return -ENOSYS;
    int (*init)(RrLzma *, uint64_t, uint32_t) = (int (*)(RrLzma *, uint64_t, uint32_t))dlsym(h, "lzma_auto_decoder");
    int (*code)(RrLzma *, int) = (int (*)(RrLzma *, int))dlsym(h, "lzma_code");
    void (*end)(RrLzma *) = (void (*)(RrLzma *))dlsym(h, "lzma_end");
    if (!init || !code || !end) return -ENOSYS;
    RrLzma z;
    memset(&z, 0, sizeof(z));
    if (init(&z, UINT64_MAX, 0x08u) != 0) return -ENOMEM; /* LZMA_CONCATENATED */
    int rc = 0, st = 0, last = 0;
    z.next_in = ib; z.avail_in = have;
    while (st != 1) { /* LZMA_STREAM_END */
        if (z.avail_in == 0 && !last) {
            ssize_t r = rr_read_some(in, ib, RR_IO);
            if (r < 0) { rc = -errno; break; }
            if (r == 0) last = 1;
            z.next_in = ib; z.avail_in = (size_t)r;
        }
        z.next_out = ob; z.avail_out = RR_IO;
        st = code(&z, last ? 3 : 0); /* LZMA_FINISH : LZMA_RUN */
        if (st != 0 && st != 1) { rc = -EBADMSG; break; }
        if ((rc = rr_write_all(out, ob, RR_IO - z.avail_out)) != 0) break;
    }
    end(&z);
    return rc;
}

static int rr_gunzip(int in, int out, off_t start, uint8_t *ob) {
    void *h = dlopen("libz.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (!h) return -ENOSYS;
    void *(*op)(int, const char *) = (void *(*)(int, const char *))dlsym(h, "gzdopen");
    int (*rd)(void *, void *, unsigned) = (int (*)(void *, void *, unsigned))dlsym(h, "gzread");
    int (*cl)(void *) = (int (*)(void *))dlsym(h, "gzclose");
    if (!op || !rd || !cl) return -ENOSYS;
    if (lseek(in, start, SEEK_SET) < 0) return -errno;
    int fd = dup(in);
    if (fd < 0) return -errno;
    void *g = op(fd, "rb");
    if (!g) { close(fd); return -ENOMEM; }
    int rc = 0, n;
    while ((n = rd(g, ob, RR_IO)) > 0) {
        if ((rc = rr_write_all(out, ob, (size_t)n)) != 0) break;
    }
    if (n < 0) rc = -EBADMSG;
    if (cl(g) != 0 && rc == 0) rc = -EBADMSG;
    return rc;
}

static int rr_unpack_stream(int in, int out, off_t start) {
    uint8_t *ib = (uint8_t *)malloc(RR_IO), *ob = (uint8_t *)malloc(RR_IO);
    int rc;
    if (!ib || !ob) { rc = -ENOMEM; goto done; }
    size_t have = 0;
    while (have < 6) {
        ssize_t r = rr_read_some(in, ib + have, RR_IO - have);
        if (r < 0) { rc = -errno; goto done; }
        if (r == 0) break;
        have += (size_t)r;
    }
    if (have >= 4 && ib[0] == 0x28 && ib[1] == 0xb5 && ib[2] == 0x2f && ib[3] == 0xfd) rc = rr_unzstd(in, out, ib, have, ob);
    else if (have >= 6 && memcmp(ib, "\xfd" "7zXZ\0", 6) == 0) rc = rr_unxz(in, out, ib, have, ob);
    else if (have >= 2 && ib[0] == 0x1f && ib[1] == 0x8b) rc = rr_gunzip(in, out, start, ob);
    else if (have >= 3 && ib[0] == 0x5d && ib[1] == 0 && ib[2] == 0) rc = rr_unxz(in, out, ib, have, ob);
    else rc = -EPROTONOSUPPORT;
done:
    free(ib); free(ob);
    return rc;
}

/* The compressed stream at `offset` of `src` into the new file `dst`. */
int32_t rr_unpack_file(const char *src, uint64_t offset, const char *dst) {
    int in = open(src, O_RDONLY | O_CLOEXEC);
    if (in < 0) return -errno;
    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (out < 0) { int e = errno; close(in); return -e; }
    int rc = lseek(in, (off_t)offset, SEEK_SET) < 0 ? -errno : rr_unpack_stream(in, out, (off_t)offset);
    close(in);
    if (close(out) != 0 && rc == 0) rc = -errno;
    return rc;
}

/* Standard input to standard output, for `tar -I`. */
int32_t rr_unpack_stdio(void) { return rr_unpack_stream(0, 1, 0); }

int64_t rr_pread_fd(int32_t fd, uint64_t offset, uint8_t *buf, uint64_t cap) {
    uint64_t done = 0;
    while (done < cap) {
        ssize_t n = pread(fd, buf + done, (size_t)(cap - done), (off_t)(offset + done));
        if (n < 0) { if (errno == EINTR) continue; return -errno; }
        if (n == 0) break;
        done += (uint64_t)n;
    }
    return (int64_t)done;
}

/* `len` bytes at `offset` of `fd` into the new file `dst`, with its mode and time. */
int32_t rr_write_range(int32_t fd, uint64_t offset, uint64_t len, const char *dst, uint32_t mode, int64_t mtime) {
    int out = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (out < 0) return -errno;
    int rc = 0;
    off_t at = (off_t)offset;
    while (len > 0) {
        ssize_t n = sendfile(out, fd, &at, len > (1u << 30) ? (1u << 30) : (size_t)len);
        if (n < 0) { if (errno == EINTR) continue; rc = -errno; break; }
        if (n == 0) { rc = -EIO; break; }
        len -= (uint64_t)n;
    }
    if (rc == 0 && fchmod(out, (mode_t)(mode & 07777)) != 0) rc = -errno;
    struct timespec ts[2] = { { (time_t)mtime, 0 }, { (time_t)mtime, 0 } };
    (void)futimens(out, ts);
    if (close(out) != 0 && rc == 0) rc = -errno;
    return rc;
}

int32_t rr_append_file(const char *path, const uint8_t *data, uint64_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -errno;
    int rc = rr_write_all(fd, data, (size_t)len);
    if (close(fd) != 0 && rc == 0) rc = -errno;
    return rc;
}

int32_t rr_open_read(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}
