/* Thin Linux syscall/ABI shim for blood/update (ru_*).
 * Zero business logic; only syscalls, dynamic heap capture buffers,
 * EINTR retry loops, O_CLOEXEC exec-error pipes, flock, renameat2,
 * efivarfs writes, and streaming subprocess I/O (curl, recipe, notify).
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1U << 1)
#endif
#ifndef SYS_renameat2
#define SYS_renameat2 316
#endif
#ifndef FS_IMMUTABLE_FL
#define FS_IMMUTABLE_FL 0x00000010
#endif
#ifndef EFIVARFS_MAGIC
#define EFIVARFS_MAGIC 0xde5e81e4L
#endif

/* ---- Process-wide trust overrides and warn-once flags ---- */

static pthread_mutex_t g_state_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_skip_revocation_check = 0;
static char *g_trust_revoked_key = NULL;
static uint64_t g_env_warned_mask = 0;

void ru_set_overrides(int32_t skip_revocation, const char *trust_revoked_key) {
    pthread_mutex_lock(&g_state_mu);
    g_skip_revocation_check = skip_revocation ? 1 : 0;
    free(g_trust_revoked_key);
    g_trust_revoked_key = NULL;
    if (trust_revoked_key && trust_revoked_key[0] != '\0') {
        g_trust_revoked_key = strdup(trust_revoked_key);
    }
    pthread_mutex_unlock(&g_state_mu);
}

int32_t ru_get_skip_revocation(void) {
    pthread_mutex_lock(&g_state_mu);
    int32_t v = g_skip_revocation_check ? 1 : 0;
    pthread_mutex_unlock(&g_state_mu);
    return v;
}

/* ---- Dynamic heap buffer pool ---- */

typedef struct {
    uint8_t *data;
    uint64_t len;
    int used;
} RuBuf;

#define RU_MAX_BUFS 256
static RuBuf g_bufs[RU_MAX_BUFS];
static pthread_mutex_t g_bufs_mu = PTHREAD_MUTEX_INITIALIZER;

static int32_t ru_buf_alloc_take(uint8_t *data, uint64_t len) {
    pthread_mutex_lock(&g_bufs_mu);
    for (int i = 0; i < RU_MAX_BUFS; i++) {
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

uint64_t ru_buf_len(int32_t slot) {
    if (slot < 0 || slot >= RU_MAX_BUFS) return 0;
    pthread_mutex_lock(&g_bufs_mu);
    uint64_t n = g_bufs[slot].used ? g_bufs[slot].len : 0;
    pthread_mutex_unlock(&g_bufs_mu);
    return n;
}

int64_t ru_buf_copy_slice(int32_t slot, uint64_t off, uint8_t *dst, uint64_t cap) {
    if (slot < 0 || slot >= RU_MAX_BUFS || !dst) return -EINVAL;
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
    if (n > cap) n = cap;
    if (n > 0 && g_bufs[slot].data) {
        memcpy(dst, g_bufs[slot].data + off, (size_t)n);
    }
    pthread_mutex_unlock(&g_bufs_mu);
    return (int64_t)n;
}

void ru_buf_free(int32_t slot) {
    if (slot < 0 || slot >= RU_MAX_BUFS) return;
    pthread_mutex_lock(&g_bufs_mu);
    if (g_bufs[slot].used) {
        free(g_bufs[slot].data);
        g_bufs[slot].data = NULL;
        g_bufs[slot].len = 0;
        g_bufs[slot].used = 0;
    }
    pthread_mutex_unlock(&g_bufs_mu);
}

static int ru_append(uint8_t **buf, uint64_t *len, uint64_t *cap, const uint8_t *src, size_t n) {
    if (n == 0) return 0;
    if (*len + n > *cap) {
        uint64_t ncap = (*cap == 0) ? 4096 : *cap;
        while (ncap < *len + n) {
            if (ncap > (UINT64_MAX / 2)) return -ENOMEM;
            ncap *= 2;
        }
        uint8_t *p = (uint8_t *)realloc(*buf, (size_t)ncap);
        if (!p) return -ENOMEM;
        *buf = p;
        *cap = ncap;
    }
    memcpy(*buf + *len, src, n);
    *len += n;
    return 0;
}

int32_t ru_get_trust_revoked_key(void) {
    pthread_mutex_lock(&g_state_mu);
    if (!g_trust_revoked_key) {
        pthread_mutex_unlock(&g_state_mu);
        return -1;
    }
    size_t n = strlen(g_trust_revoked_key);
    uint8_t *copy = (uint8_t *)malloc(n + 1);
    if (!copy) {
        pthread_mutex_unlock(&g_state_mu);
        return -ENOMEM;
    }
    memcpy(copy, g_trust_revoked_key, n + 1);
    pthread_mutex_unlock(&g_state_mu);
    return ru_buf_alloc_take(copy, (uint64_t)n);
}

int32_t ru_env_warn_once(int32_t id) {
    if (id < 0 || id >= 64) return 1;
    pthread_mutex_lock(&g_state_mu);
    uint64_t bit = 1ULL << (unsigned)id;
    int32_t first = (g_env_warned_mask & bit) == 0 ? 1 : 0;
    g_env_warned_mask |= bit;
    pthread_mutex_unlock(&g_state_mu);
    return first;
}

/* ---- Basic process / time / errno / env ---- */

uint32_t ru_geteuid(void) { return (uint32_t)geteuid(); }
int32_t ru_getpid(void) { return (int32_t)getpid(); }
int32_t ru_getppid(void) { return (int32_t)getppid(); }
int32_t ru_errno(void) { return errno; }

int32_t ru_errno_msg(int32_t code, uint8_t *buf, uint64_t cap) {
    if (!buf || cap == 0) return 0;
    const char *s = strerror(code < 0 ? -code : code);
    if (!s) s = "unknown error";
    size_t n = strlen(s);
    if (n > cap) n = (size_t)cap;
    memcpy(buf, s, n);
    return (int32_t)n;
}

void ru_sleep_ms(uint32_t ms) {
    struct timespec req;
    req.tv_sec = ms / 1000U;
    req.tv_nsec = (long)(ms % 1000U) * 1000000L;
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {}
}

uint64_t ru_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

int64_t ru_now_unix_secs(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec;
}

int32_t ru_getenv_dyn(const char *name) {
    if (!name) return -1;
    const char *val = getenv(name);
    if (!val) return -1;
    size_t n = strlen(val);
    uint8_t *copy = (uint8_t *)malloc(n + 1);
    if (!copy) return -ENOMEM;
    memcpy(copy, val, n + 1);
    return ru_buf_alloc_take(copy, (uint64_t)n);
}

/* ---- Stat helpers (out13: dev, ino, mode, nlink, uid, gid, rdev, size, blksize, blocks, mtime, mtime_nsec, ctime) ---- */

static void pack_stat13(const struct stat *st, uint64_t *out13) {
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
    out13[10] = (uint64_t)(int64_t)st->st_mtim.tv_sec;
    out13[11] = (uint64_t)(int64_t)st->st_mtim.tv_nsec;
    out13[12] = (uint64_t)(int64_t)st->st_ctim.tv_sec;
}

int32_t ru_stat(const char *path, uint64_t *out13) {
    struct stat st;
    if (stat(path, &st) != 0) return -errno;
    pack_stat13(&st, out13);
    return 0;
}

int32_t ru_lstat(const char *path, uint64_t *out13) {
    struct stat st;
    if (lstat(path, &st) != 0) return -errno;
    pack_stat13(&st, out13);
    return 0;
}

int32_t ru_fstat(int32_t fd, uint64_t *out13) {
    struct stat st;
    if (fstat(fd, &st) != 0) return -errno;
    pack_stat13(&st, out13);
    return 0;
}

int32_t ru_statvfs_free(const char *path, uint64_t *out_free) {
    struct statvfs sv;
    if (statvfs(path, &sv) != 0) return -errno;
    uint64_t frsize = sv.f_frsize ? (uint64_t)sv.f_frsize : (uint64_t)sv.f_bsize;
    uint64_t avail = (uint64_t)sv.f_bavail;
    if (frsize > 0 && avail > UINT64_MAX / frsize) {
        *out_free = UINT64_MAX;
    } else {
        *out_free = avail * frsize;
    }
    return 0;
}

int32_t ru_is_efivarfs(const char *path) {
    struct statfs sf;
    if (statfs(path, &sf) != 0) return -errno;
    return ((long)sf.f_type == EFIVARFS_MAGIC) ? 1 : 0;
}

int32_t ru_realpath_dyn(const char *path) {
    char *rp = realpath(path, NULL);
    if (!rp) return -errno;
    size_t n = strlen(rp);
    return ru_buf_alloc_take((uint8_t *)rp, (uint64_t)n);
}

int32_t ru_readlink_dyn(const char *path) {
    size_t cap = 256;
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
            return ru_buf_alloc_take((uint8_t *)buf, (uint64_t)n);
        }
        free(buf);
        if (cap > (1U << 20)) return -ENAMETOOLONG;
        cap *= 2;
    }
}

/* ---- File I/O ---- */

static int32_t open_retry(const char *path, int flags, mode_t mode) {
    for (;;) {
        int fd = open(path, flags | O_CLOEXEC, mode);
        if (fd >= 0) return fd;
        if (errno == EINTR) continue;
        return -errno;
    }
}

int32_t ru_open_ro(const char *path) { return open_retry(path, O_RDONLY, 0); }
int32_t ru_open_dir_ro(const char *path) { return open_retry(path, O_RDONLY | O_DIRECTORY, 0); }
int32_t ru_open_write_trunc(const char *path, uint32_t mode) {
    return open_retry(path, O_WRONLY | O_CREAT | O_TRUNC, (mode_t)mode);
}
int32_t ru_open_write_create_new(const char *path, uint32_t mode) {
    return open_retry(path, O_WRONLY | O_CREAT | O_EXCL, (mode_t)mode);
}
int32_t ru_open_write_create_new_nofollow(const char *path, uint32_t mode) {
    return open_retry(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, (mode_t)mode);
}
int32_t ru_open_append_create(const char *path, uint32_t mode) {
    return open_retry(path, O_WRONLY | O_CREAT | O_APPEND, (mode_t)mode);
}
int32_t ru_open_write_nocreate(const char *path) {
    return open_retry(path, O_WRONLY | O_CREAT, 0644);
}
int32_t ru_open_lock_0600(const char *path) {
    int fd = open_retry(path, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    if (fd < 0) return fd;
    if (fchmod(fd, 0600) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    return fd;
}
int32_t ru_random_bytes(uint8_t *buf, uint64_t len) {
    if (!buf && len > 0) return -EINVAL;
    uint64_t done = 0;
    while (done < len) {
        ssize_t n = getrandom(buf + done, (size_t)(len - done), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            int ufd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
            if (ufd < 0) return -errno;
            while (done < len) {
                ssize_t r = read(ufd, buf + done, (size_t)(len - done));
                if (r < 0) {
                    if (errno == EINTR) continue;
                    int e = errno;
                    close(ufd);
                    return -e;
                }
                if (r == 0) {
                    close(ufd);
                    return -EIO;
                }
                done += (uint64_t)r;
            }
            close(ufd);
            return 0;
        }
        done += (uint64_t)n;
    }
    return 0;
}
int32_t ru_open_mkstemp(uint8_t *tmpl_buf, uint64_t tmpl_len) {
    if (!tmpl_buf || tmpl_len == 0) return -EINVAL;
    char *p = (char *)malloc((size_t)tmpl_len + 1);
    if (!p) return -ENOMEM;
    memcpy(p, tmpl_buf, (size_t)tmpl_len);
    p[tmpl_len] = '\0';
    int fd = mkostemp(p, O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        free(p);
        return -e;
    }
    memcpy(tmpl_buf, p, (size_t)tmpl_len);
    free(p);
    return fd;
}

int32_t ru_memfd_hdr(void) {
#ifdef MFD_CLOEXEC
    int fd = memfd_create("recupdate-hdr", MFD_CLOEXEC);
    if (fd >= 0) return fd;
#endif
    char tmpl[] = "/tmp/recupdate-hdr-XXXXXX";
    int tfd = mkostemp(tmpl, O_CLOEXEC);
    if (tfd < 0) return -errno;
    (void)unlink(tmpl);
    return tfd;
}

int32_t ru_pread_fd_dyn(int32_t fd, uint64_t limit) {
    if (fd < 0) return -EINVAL;
    uint8_t *buf = NULL;
    uint64_t len = 0, cap = 0;
    uint8_t tmp[16384];
    while (len < limit) {
        uint64_t remain = limit - len;
        size_t want = remain < sizeof(tmp) ? (size_t)remain : sizeof(tmp);
        ssize_t n = pread(fd, tmp, want, (off_t)len);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            free(buf);
            return -e;
        }
        if (n == 0) break;
        if (ru_append(&buf, &len, &cap, tmp, (size_t)n) != 0) {
            free(buf);
            return -ENOMEM;
        }
    }
    if (!buf) {
        buf = (uint8_t *)calloc(1, 1);
        if (!buf) return -ENOMEM;
    }
    return ru_buf_alloc_take(buf, len);
}

int64_t ru_write_fd(int32_t fd, const uint8_t *buf, uint64_t len);

int32_t ru_copy_file_fd(int32_t src_fd, int32_t dst_fd) {
    /* Try copy_file_range(2) first for zero-copy / reflink acceleration. */
    int use_cfr = 1;
    while (use_cfr) {
        ssize_t n = copy_file_range(src_fd, NULL, dst_fd, NULL, (size_t)(1024U * 1024U * 1024U), 0);
        if (n > 0) continue;
        if (n == 0) return 0;
        if (errno == EINTR) continue;
        if (errno == EXDEV || errno == EINVAL || errno == ENOSYS || errno == EOPNOTSUPP || errno == EPERM || errno == EBADF) {
            use_cfr = 0;
            break;
        }
        return -errno;
    }
    const size_t buf_sz = 262144U;
    uint8_t *buf = (uint8_t *)malloc(buf_sz);
    uint8_t stack_buf[65536];
    uint8_t *use_buf = buf ? buf : stack_buf;
    size_t use_sz = buf ? buf_sz : sizeof(stack_buf);
    int rc = 0;
    for (;;) {
        ssize_t n = read(src_fd, use_buf, use_sz);
        if (n < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            break;
        }
        if (n == 0) break;
        int64_t w = ru_write_fd(dst_fd, use_buf, (uint64_t)n);
        if (w < 0) {
            rc = (int)w;
            break;
        }
    }
    free(buf);
    return rc;
}

int32_t ru_set_nonblock_fd(int32_t fd) {
    if (fd < 0) return -EINVAL;
    int fl = fcntl(fd, F_GETFL);
    if (fl < 0) return -errno;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK) == 0 ? 0 : -errno;
}

int32_t ru_fork_pipe(int32_t *out_pair2) {
    if (!out_pair2) return -EINVAL;
    int p[2] = {-1, -1};
    if (pipe2(p, O_CLOEXEC) != 0) return -errno;
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(p[0]);
        close(p[1]);
        return -e;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        close(p[0]);
        out_pair2[0] = -1;
        out_pair2[1] = p[1];
        return 0;
    }
    (void)setpgid(pid, pid);
    close(p[1]);
    out_pair2[0] = p[0];
    out_pair2[1] = -1;
    return (int32_t)pid;
}

int32_t ru_poll_fds(const int32_t *fds, int32_t n, int32_t timeout_ms) {
    if (!fds || n <= 0) return 0;
    if (n > 16) n = 16;
    struct pollfd pfds[16];
    for (int i = 0; i < n; i++) {
        pfds[i].fd = fds[i];
        pfds[i].events = POLLIN;
        pfds[i].revents = 0;
    }
    for (;;) {
        int r = poll(pfds, (nfds_t)n, timeout_ms);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (r == 0) return 0;
        int32_t mask = 0;
        for (int i = 0; i < n; i++) {
            if (pfds[i].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
                mask |= (1 << i);
            }
        }
        return mask;
    }
}

int32_t ru_waitpid_kill(int32_t pid, int32_t do_kill) {
    if (pid <= 0) return -EINVAL;
    if (do_kill) {
        if (kill(-(pid_t)pid, SIGTERM) != 0 && errno == ESRCH) {
            (void)kill((pid_t)pid, SIGTERM);
        }
    }
    int st = 0;
    while (waitpid((pid_t)pid, &st, 0) < 0) {
        if (errno == EINTR) continue;
        return -errno;
    }
    return WIFEXITED(st) ? (int32_t)WEXITSTATUS(st) : -(int32_t)WTERMSIG(st);
}

int32_t ru_close(int32_t fd) {
    if (fd < 0) return 0;
    return close(fd) == 0 ? 0 : -errno;
}

int64_t ru_read_fd(int32_t fd, uint8_t *buf, uint64_t len) {
    for (;;) {
        ssize_t n = read(fd, buf, (size_t)len);
        if (n >= 0) return (int64_t)n;
        if (errno == EINTR) continue;
        return -errno;
    }
}

int64_t ru_write_fd(int32_t fd, const uint8_t *buf, uint64_t len) {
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

int32_t ru_fsync(int32_t fd) {
    for (;;) {
        if (fsync(fd) == 0) return 0;
        if (errno == EINTR) continue;
        return -errno;
    }
}

int32_t ru_lseek_set(int32_t fd, uint64_t off) {
    return lseek(fd, (off_t)off, SEEK_SET) == (off_t)-1 ? -errno : 0;
}

int32_t ru_unlink(const char *path) { return unlink(path) == 0 ? 0 : -errno; }
int32_t ru_rmdir(const char *path) { return rmdir(path) == 0 ? 0 : -errno; }
int32_t ru_mkdir(const char *path, uint32_t mode) { return mkdir(path, (mode_t)mode) == 0 ? 0 : -errno; }
int32_t ru_chmod(const char *path, uint32_t mode) { return chmod(path, (mode_t)mode) == 0 ? 0 : -errno; }
int32_t ru_fchmod(int32_t fd, uint32_t mode) { return fchmod(fd, (mode_t)mode) == 0 ? 0 : -errno; }
int32_t ru_symlink(const char *target, const char *linkpath) { return symlink(target, linkpath) == 0 ? 0 : -errno; }
int32_t ru_rename(const char *from, const char *to) { return rename(from, to) == 0 ? 0 : -errno; }

int32_t ru_rename_exchange(const char *from, const char *to) {
    long r = syscall(SYS_renameat2, AT_FDCWD, from, AT_FDCWD, to, RENAME_EXCHANGE);
    return r == 0 ? 0 : -errno;
}

/* ---- Directory listing (NUL-separated names in dynamic buffer) ---- */

int32_t ru_listdir_dyn(const char *path) {
    DIR *d = opendir(path);
    if (!d) return -errno;
    uint8_t *buf = NULL;
    uint64_t len = 0, cap = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        const char *nm = ent->d_name;
        if (strcmp(nm, ".") == 0 || strcmp(nm, "..") == 0) continue;
        size_t n = strlen(nm);
        if (ru_append(&buf, &len, &cap, (const uint8_t *)nm, n + 1) != 0) {
            closedir(d);
            free(buf);
            return -ENOMEM;
        }
    }
    closedir(d);
    if (!buf) {
        buf = (uint8_t *)calloc(1, 1);
        if (!buf) return -ENOMEM;
    }
    return ru_buf_alloc_take(buf, len);
}

/* ---- flock ---- */

int32_t ru_flock_ex_nb(int32_t fd) {
    return flock(fd, LOCK_EX | LOCK_NB) == 0 ? 0 : -errno;
}

int32_t ru_flock_ex(int32_t fd) {
    for (;;) {
        if (flock(fd, LOCK_EX) == 0) return 0;
        if (errno == EINTR) continue;
        return -errno;
    }
}

int32_t ru_flock_sh_nb(int32_t fd) {
    return flock(fd, LOCK_SH | LOCK_NB) == 0 ? 0 : -errno;
}

/* ---- efivarfs write/remove (handles FS_IMMUTABLE_FL) ---- */

static void clear_immutable_fd(int fd) {
    int flags = 0;
    if (ioctl(fd, FS_IOC_GETFLAGS, &flags) == 0 && (flags & FS_IMMUTABLE_FL)) {
        flags &= ~FS_IMMUTABLE_FL;
        (void)ioctl(fd, FS_IOC_SETFLAGS, &flags);
    }
}

static int open_efivar_retry(const char *path, int flags, mode_t mode) {
    for (;;) {
        int fd = open(path, flags | O_NOFOLLOW | O_CLOEXEC, mode);
        if (fd >= 0) return fd;
        if (errno == EINTR) continue;
        return -1;
    }
}

int32_t ru_write_efivar(const char *path, const uint8_t *data, uint64_t len) {
    int existing = open_efivar_retry(path, O_RDONLY, 0);
    if (existing >= 0) {
        clear_immutable_fd(existing);
        close(existing);
    }
    int fd = open_efivar_retry(path, O_WRONLY | O_CREAT, 0644);
    if (fd < 0) return -errno;
    clear_immutable_fd(fd);
    int e = 0;
    for (;;) {
        ssize_t w = write(fd, data, (size_t)len);
        if (w < 0) {
            if (errno == EINTR) continue;
            e = errno;
            break;
        }
        if ((uint64_t)w != len) {
            e = EIO;
        }
        break;
    }
    if (close(fd) != 0 && e == 0) e = errno;
    return e == 0 ? 0 : -e;
}

int32_t ru_remove_efivar(const char *path) {
    int existing = open_efivar_retry(path, O_RDONLY, 0);
    if (existing >= 0) {
        clear_immutable_fd(existing);
        close(existing);
    }
    for (;;) {
        if (unlink(path) == 0) return 0;
        if (errno == EINTR) continue;
        return -errno;
    }
}

/* ---- Subprocess helpers ---- */

static char **build_argv(const char *exe, const uint8_t *args_buf, uint64_t args_len, uint64_t args_n) {
    char **argv = (char **)calloc((size_t)(args_n + 2), sizeof(char *));
    if (!argv) return NULL;
    argv[0] = (char *)exe;
    uint64_t off = 0;
    for (uint64_t i = 0; i < args_n; i++) {
        if (off >= args_len) {
            free(argv);
            return NULL;
        }
        argv[i + 1] = (char *)(args_buf + off);
        size_t slen = strnlen((const char *)(args_buf + off), (size_t)(args_len - off));
        off += (uint64_t)slen + 1;
    }
    argv[args_n + 1] = NULL;
    return argv;
}

static int set_cloexec(int fd) {
    int fl = fcntl(fd, F_GETFD);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
}

static void set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

/* Capture stdout and stderr dynamically (returns status slot or negative errno).
 * out_meta4: [stdout_slot, stderr_slot, wait_status, exited_code_or_neg_sig]
 */
int32_t ru_exec_capture_dyn(
    const char *exe,
    const uint8_t *args_buf,
    uint64_t args_len,
    uint64_t args_n,
    uint64_t *out_meta4
) {
    char **argv = build_argv(exe, args_buf, args_len, args_n);
    if (!argv) return -EINVAL;

    int out_p[2] = {-1, -1};
    int err_p[2] = {-1, -1};
    int exc_p[2] = {-1, -1};
    if (pipe2(out_p, O_CLOEXEC) != 0 || pipe2(err_p, O_CLOEXEC) != 0 || pipe2(exc_p, O_CLOEXEC) != 0) {
        int e = errno;
        if (out_p[0] >= 0) { close(out_p[0]); close(out_p[1]); }
        if (err_p[0] >= 0) { close(err_p[0]); close(err_p[1]); }
        if (exc_p[0] >= 0) { close(exc_p[0]); close(exc_p[1]); }
        free(argv);
        return -e;
    }

    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        close(exc_p[0]); close(exc_p[1]);
        free(argv);
        return -e;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            if (devnull > 2) close(devnull);
        }
        dup2(out_p[1], STDOUT_FILENO);
        dup2(err_p[1], STDERR_FILENO);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        close(exc_p[0]);
        set_cloexec(exc_p[1]);
        execvp(exe, argv);
        int e = errno;
        ssize_t ignored = write(exc_p[1], &e, sizeof(e));
        (void)ignored;
        _exit(127);
    }
    free(argv);
    close(out_p[1]);
    close(err_p[1]);
    close(exc_p[1]);

    int exec_err = 0;
    ssize_t en;
    while ((en = read(exc_p[0], &exec_err, sizeof(exec_err))) < 0 && errno == EINTR) {}
    close(exc_p[0]);
    if (en == (ssize_t)sizeof(exec_err) && exec_err != 0) {
        close(out_p[0]);
        close(err_p[0]);
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        return -exec_err;
    }

    /* Non-blocking drain of both stdout and stderr using poll(2) */
    set_nonblock(out_p[0]);
    set_nonblock(err_p[0]);
    uint8_t *obuf = NULL, *ebuf = NULL;
    uint64_t olen = 0, ocap = 0, elen = 0, ecap = 0;
    int open_out = 1, open_err = 1;
    int oom = 0;
    uint8_t tmp[16384];
    while ((open_out || open_err) && !oom) {
        struct pollfd fds[2];
        nfds_t nfds = 0;
        int out_idx = -1, err_idx = -1;
        if (open_out) {
            out_idx = (int)nfds;
            fds[nfds].fd = out_p[0];
            fds[nfds].events = POLLIN;
            fds[nfds].revents = 0;
            nfds++;
        }
        if (open_err) {
            err_idx = (int)nfds;
            fds[nfds].fd = err_p[0];
            fds[nfds].events = POLLIN;
            fds[nfds].revents = 0;
            nfds++;
        }
        int pr = poll(fds, nfds, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (out_idx >= 0 && (fds[out_idx].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
            for (;;) {
                ssize_t n = read(out_p[0], tmp, sizeof(tmp));
                if (n > 0) {
                    if (ru_append(&obuf, &olen, &ocap, tmp, (size_t)n) != 0) {
                        oom = 1;
                        break;
                    }
                } else if (n == 0) {
                    open_out = 0;
                    break;
                } else if (errno == EINTR) {
                    continue;
                } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                } else {
                    open_out = 0;
                    break;
                }
            }
        }
        if (!oom && err_idx >= 0 && (fds[err_idx].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
            for (;;) {
                ssize_t n = read(err_p[0], tmp, sizeof(tmp));
                if (n > 0) {
                    if (ru_append(&ebuf, &elen, &ecap, tmp, (size_t)n) != 0) {
                        oom = 1;
                        break;
                    }
                } else if (n == 0) {
                    open_err = 0;
                    break;
                } else if (errno == EINTR) {
                    continue;
                } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                } else {
                    open_err = 0;
                    break;
                }
            }
        }
    }
    close(out_p[0]);
    close(err_p[0]);

    if (oom) {
        kill(pid, SIGKILL);
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        free(obuf);
        free(ebuf);
        return -ENOMEM;
    }

    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}

    if (!obuf) {
        obuf = (uint8_t *)calloc(1, 1);
        if (!obuf) { free(ebuf); return -ENOMEM; }
    }
    if (!ebuf) {
        ebuf = (uint8_t *)calloc(1, 1);
        if (!ebuf) { free(obuf); return -ENOMEM; }
    }
    int32_t oslot = ru_buf_alloc_take(obuf, olen);
    if (oslot < 0) { free(ebuf); return oslot; }
    int32_t eslot = ru_buf_alloc_take(ebuf, elen);
    if (eslot < 0) { ru_buf_free(oslot); return eslot; }
    int64_t code = WIFEXITED(st) ? (int64_t)WEXITSTATUS(st) : -(int64_t)WTERMSIG(st);
    out_meta4[0] = (uint64_t)(int64_t)oslot;
    out_meta4[1] = (uint64_t)(int64_t)eslot;
    out_meta4[2] = (uint64_t)(int64_t)st;
    out_meta4[3] = (uint64_t)code;
    return 0;
}

/* ---- Streaming subprocess pool (used for curl streaming HTTP & recipe apply-release) ---- */

typedef struct {
    int used;
    pid_t pid;
    int out_fd;
    int err_fd;
    uint8_t *line_buf;
    uint64_t line_off;
    uint64_t line_len;
    uint64_t line_cap;
    uint8_t *err_buf;
    uint64_t err_len;
    uint64_t err_cap;
    int out_eof;
    int err_eof;
    int err_oom;
} RuStream;

#define RU_MAX_STREAMS 16
static RuStream g_streams[RU_MAX_STREAMS];
static pthread_mutex_t g_streams_mu = PTHREAD_MUTEX_INITIALIZER;

static int drain_err_nb(
    int err_fd,
    uint8_t **err_buf,
    uint64_t *err_len,
    uint64_t *err_cap,
    int *err_oom
) {
    uint8_t tmp[16384];
    for (;;) {
        ssize_t n = read(err_fd, tmp, sizeof(tmp));
        if (n > 0) {
            if (!*err_oom) {
                if (ru_append(err_buf, err_len, err_cap, tmp, (size_t)n) != 0) {
                    *err_oom = 1;
                }
            }
            continue;
        }
        if (n == 0) return 1;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return 1;
    }
}

/* pipe_stderr: 0 = inherit parent stderr, 1 = capture into err_fd.
 * hdr_fd >= 0: exposed to child as fd 3 (/proc/self/fd/3) with FD_CLOEXEC cleared.
 */
int32_t ru_spawn_stream_hdr(
    const char *exe,
    const uint8_t *args_buf,
    uint64_t args_len,
    uint64_t args_n,
    int32_t pipe_stderr,
    int32_t hdr_fd
) {
    char **argv = build_argv(exe, args_buf, args_len, args_n);
    if (!argv) return -EINVAL;

    int out_p[2] = {-1, -1};
    int err_p[2] = {-1, -1};
    int exc_p[2] = {-1, -1};
    if (pipe2(out_p, O_CLOEXEC) != 0 || pipe2(exc_p, O_CLOEXEC) != 0) {
        int e = errno;
        if (out_p[0] >= 0) { close(out_p[0]); close(out_p[1]); }
        if (exc_p[0] >= 0) { close(exc_p[0]); close(exc_p[1]); }
        free(argv);
        return -e;
    }
    if (pipe_stderr) {
        if (pipe2(err_p, O_CLOEXEC) != 0) {
            int e = errno;
            close(out_p[0]); close(out_p[1]);
            close(exc_p[0]); close(exc_p[1]);
            free(argv);
            return -e;
        }
    }

    pid_t parent_pid = getpid();
    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(out_p[0]); close(out_p[1]);
        if (err_p[0] >= 0) { close(err_p[0]); close(err_p[1]); }
        close(exc_p[0]); close(exc_p[1]);
        free(argv);
        return -e;
    }
    if (pid == 0) {
        (void)prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (getppid() != parent_pid) _exit(127);
        int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            if (devnull > 2 && devnull != hdr_fd) close(devnull);
        }
        dup2(out_p[1], STDOUT_FILENO);
        if (pipe_stderr) {
            dup2(err_p[1], STDERR_FILENO);
        }
        close(out_p[0]); close(out_p[1]);
        if (err_p[0] >= 0) { close(err_p[0]); close(err_p[1]); }
        close(exc_p[0]);
        if (hdr_fd >= 0 && exc_p[1] == 3) {
            int nfd = fcntl(exc_p[1], F_DUPFD_CLOEXEC, 10);
            if (nfd >= 0) {
                close(exc_p[1]);
                exc_p[1] = nfd;
            }
        }
        set_cloexec(exc_p[1]);
        if (hdr_fd >= 0) {
            if (hdr_fd != 3) {
                if (dup2(hdr_fd, 3) < 0) {
                    int e = errno;
                    ssize_t ignored = write(exc_p[1], &e, sizeof(e));
                    (void)ignored;
                    _exit(127);
                }
                close(hdr_fd);
            } else {
                (void)fcntl(3, F_SETFD, 0);
            }
        }
        execvp(exe, argv);
        int e = errno;
        ssize_t ignored = write(exc_p[1], &e, sizeof(e));
        (void)ignored;
        _exit(127);
    }
    free(argv);
    close(out_p[1]);
    if (err_p[1] >= 0) close(err_p[1]);
    close(exc_p[1]);

    int exec_err = 0;
    ssize_t en;
    while ((en = read(exc_p[0], &exec_err, sizeof(exec_err))) < 0 && errno == EINTR) {}
    close(exc_p[0]);
    if (en == (ssize_t)sizeof(exec_err) && exec_err != 0) {
        close(out_p[0]);
        if (err_p[0] >= 0) close(err_p[0]);
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        return -exec_err;
    }

    set_nonblock(out_p[0]);
    if (err_p[0] >= 0) set_nonblock(err_p[0]);

    pthread_mutex_lock(&g_streams_mu);
    for (int i = 0; i < RU_MAX_STREAMS; i++) {
        if (!g_streams[i].used) {
            g_streams[i].used = 1;
            g_streams[i].pid = pid;
            g_streams[i].out_fd = out_p[0];
            g_streams[i].err_fd = err_p[0];
            g_streams[i].line_buf = NULL;
            g_streams[i].line_off = 0;
            g_streams[i].line_len = 0;
            g_streams[i].line_cap = 0;
            g_streams[i].err_buf = NULL;
            g_streams[i].err_len = 0;
            g_streams[i].err_cap = 0;
            g_streams[i].out_eof = 0;
            g_streams[i].err_eof = (err_p[0] < 0) ? 1 : 0;
            g_streams[i].err_oom = 0;
            pthread_mutex_unlock(&g_streams_mu);
            return i;
        }
    }
    pthread_mutex_unlock(&g_streams_mu);
    kill(pid, SIGKILL);
    close(out_p[0]);
    if (err_p[0] >= 0) close(err_p[0]);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    return -ENOMEM;
}

int32_t ru_spawn_stream(
    const char *exe,
    const uint8_t *args_buf,
    uint64_t args_len,
    uint64_t args_n,
    int32_t pipe_stderr
) {
    return ru_spawn_stream_hdr(exe, args_buf, args_len, args_n, pipe_stderr, -1);
}

static int64_t ru_stream_read_out_poll(int32_t sslot, uint8_t *buf, uint64_t cap) {
    for (;;) {
        pthread_mutex_lock(&g_streams_mu);
        if (!g_streams[sslot].used) {
            pthread_mutex_unlock(&g_streams_mu);
            return 0;
        }
        RuStream *s = &g_streams[sslot];
        if (s->out_eof || s->out_fd < 0) {
            pthread_mutex_unlock(&g_streams_mu);
            return 0;
        }
        /* Opportunistically drain stderr first so it never starves under heavy stdout. */
        if (s->err_fd >= 0 && !s->err_eof) {
            if (drain_err_nb(s->err_fd, &s->err_buf, &s->err_len, &s->err_cap, &s->err_oom)) {
                close(s->err_fd);
                s->err_fd = -1;
                s->err_eof = 1;
            }
        }
        ssize_t n = read(s->out_fd, buf, (size_t)cap);
        if (n > 0) {
            pthread_mutex_unlock(&g_streams_mu);
            return (int64_t)n;
        }
        if (n == 0) {
            s->out_eof = 1;
            pthread_mutex_unlock(&g_streams_mu);
            return 0;
        }
        if (errno == EINTR) {
            pthread_mutex_unlock(&g_streams_mu);
            continue;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            int e = errno;
            s->out_eof = 1;
            pthread_mutex_unlock(&g_streams_mu);
            return -e;
        }
        int out_fd = s->out_fd;
        int err_fd = (s->err_fd >= 0 && !s->err_eof) ? s->err_fd : -1;
        pthread_mutex_unlock(&g_streams_mu);

        struct pollfd fds[2];
        nfds_t nfds = 0;
        fds[nfds].fd = out_fd;
        fds[nfds].events = POLLIN;
        fds[nfds].revents = 0;
        nfds++;
        if (err_fd >= 0) {
            fds[nfds].fd = err_fd;
            fds[nfds].events = POLLIN;
            fds[nfds].revents = 0;
            nfds++;
        }
        while (poll(fds, nfds, -1) < 0 && errno == EINTR) {}
    }
}

int64_t ru_stream_read_stdout(int32_t sslot, uint8_t *buf, uint64_t cap) {
    if (sslot < 0 || sslot >= RU_MAX_STREAMS || !buf) return -EINVAL;
    return ru_stream_read_out_poll(sslot, buf, cap);
}

int32_t ru_stream_read_stderr_dyn(int32_t sslot) {
    if (sslot < 0 || sslot >= RU_MAX_STREAMS) return -EINVAL;
    pthread_mutex_lock(&g_streams_mu);
    if (!g_streams[sslot].used) {
        pthread_mutex_unlock(&g_streams_mu);
        return -EINVAL;
    }
    RuStream *s = &g_streams[sslot];
    int fd = s->err_fd;
    s->err_fd = -1;
    s->err_eof = 1;
    uint8_t *buf = s->err_buf;
    uint64_t len = s->err_len;
    uint64_t cap = s->err_cap;
    int oom = s->err_oom;
    s->err_buf = NULL;
    s->err_len = 0;
    s->err_cap = 0;
    s->err_oom = 0;
    pthread_mutex_unlock(&g_streams_mu);

    if (fd >= 0) {
        uint8_t tmp[16384];
        for (;;) {
            ssize_t n = read(fd, tmp, sizeof(tmp));
            if (n > 0) {
                if (!oom) {
                    if (ru_append(&buf, &len, &cap, tmp, (size_t)n) != 0) {
                        oom = 1;
                    }
                }
                continue;
            }
            if (n == 0) break;
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd pfd;
                pfd.fd = fd;
                pfd.events = POLLIN;
                pfd.revents = 0;
                while (poll(&pfd, 1, -1) < 0 && errno == EINTR) {}
                continue;
            }
            break;
        }
        close(fd);
    }
    if (oom) {
        free(buf);
        return -ENOMEM;
    }
    if (!buf) {
        buf = (uint8_t *)calloc(1, 1);
        if (!buf) return -ENOMEM;
    }
    return ru_buf_alloc_take(buf, len);
}

/* Read one line from stdout (without trailing \n or \r\n).
 * Returns 1 if a line was read (stored in *out_slot), 0 on EOF, <0 on error.
 */
int32_t ru_stream_read_line(int32_t sslot, uint64_t *out_slot) {
    if (sslot < 0 || sslot >= RU_MAX_STREAMS || !out_slot) return -EINVAL;
    pthread_mutex_lock(&g_streams_mu);
    if (!g_streams[sslot].used) {
        pthread_mutex_unlock(&g_streams_mu);
        return -EINVAL;
    }
    RuStream *s = &g_streams[sslot];
    for (;;) {
        for (uint64_t i = s->line_off; i < s->line_len; i++) {
            if (s->line_buf[i] == '\n') {
                uint64_t ll = i - s->line_off;
                if (ll > 0 && s->line_buf[s->line_off + ll - 1] == '\r') ll--;
                uint8_t *line = (uint8_t *)malloc((size_t)ll + 1);
                if (!line) {
                    pthread_mutex_unlock(&g_streams_mu);
                    return -ENOMEM;
                }
                if (ll > 0) memcpy(line, s->line_buf + s->line_off, (size_t)ll);
                line[ll] = '\0';
                s->line_off = i + 1;
                if (s->line_off == s->line_len) {
                    s->line_off = 0;
                    s->line_len = 0;
                }
                pthread_mutex_unlock(&g_streams_mu);
                int32_t slot = ru_buf_alloc_take(line, ll);
                if (slot < 0) return slot;
                *out_slot = (uint64_t)(int64_t)slot;
                return 1;
            }
        }
        if (s->out_eof || s->out_fd < 0) {
            uint64_t rem = s->line_len - s->line_off;
            if (rem > 0) {
                uint64_t ll = rem;
                if (ll > 0 && s->line_buf[s->line_off + ll - 1] == '\r') ll--;
                uint8_t *line = (uint8_t *)malloc((size_t)ll + 1);
                if (!line) {
                    pthread_mutex_unlock(&g_streams_mu);
                    return -ENOMEM;
                }
                memcpy(line, s->line_buf + s->line_off, (size_t)ll);
                line[ll] = '\0';
                s->line_off = 0;
                s->line_len = 0;
                pthread_mutex_unlock(&g_streams_mu);
                int32_t slot = ru_buf_alloc_take(line, ll);
                if (slot < 0) return slot;
                *out_slot = (uint64_t)(int64_t)slot;
                return 1;
            }
            pthread_mutex_unlock(&g_streams_mu);
            return 0;
        }
        /* Lazy compaction before appending more bytes */
        if (s->line_off > 0 && (s->line_off == s->line_len || s->line_off >= 32768 || s->line_off >= s->line_cap / 2)) {
            uint64_t rem = s->line_len - s->line_off;
            if (rem > 0) memmove(s->line_buf, s->line_buf + s->line_off, (size_t)rem);
            s->line_len = rem;
            s->line_off = 0;
        }
        pthread_mutex_unlock(&g_streams_mu);
        uint8_t tmp[32768];
        int64_t n = ru_stream_read_out_poll(sslot, tmp, sizeof(tmp));
        pthread_mutex_lock(&g_streams_mu);
        if (!g_streams[sslot].used) {
            pthread_mutex_unlock(&g_streams_mu);
            return 0;
        }
        s = &g_streams[sslot];
        if (n < 0) {
            s->out_eof = 1;
            pthread_mutex_unlock(&g_streams_mu);
            return (int32_t)n;
        }
        if (n == 0) {
            s->out_eof = 1;
        } else {
            if (ru_append(&s->line_buf, &s->line_len, &s->line_cap, tmp, (size_t)n) != 0) {
                pthread_mutex_unlock(&g_streams_mu);
                return -ENOMEM;
            }
        }
    }
}

/* Wait for child exit; returns exit code (>=0) or -signal (<0). Cleans up slot. */
int32_t ru_stream_wait(int32_t sslot) {
    if (sslot < 0 || sslot >= RU_MAX_STREAMS) return -EINVAL;
    pthread_mutex_lock(&g_streams_mu);
    if (!g_streams[sslot].used) {
        pthread_mutex_unlock(&g_streams_mu);
        return -EINVAL;
    }
    pid_t pid = g_streams[sslot].pid;
    int out_fd = g_streams[sslot].out_fd;
    int err_fd = g_streams[sslot].err_fd;
    free(g_streams[sslot].line_buf);
    free(g_streams[sslot].err_buf);
    memset(&g_streams[sslot], 0, sizeof(RuStream));
    pthread_mutex_unlock(&g_streams_mu);

    if (out_fd >= 0) close(out_fd);
    if (err_fd >= 0) close(err_fd);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(st) ? (int32_t)WEXITSTATUS(st) : -(int32_t)WTERMSIG(st);
}

void ru_stream_kill_and_close(int32_t sslot) {
    if (sslot < 0 || sslot >= RU_MAX_STREAMS) return;
    pthread_mutex_lock(&g_streams_mu);
    if (!g_streams[sslot].used) {
        pthread_mutex_unlock(&g_streams_mu);
        return;
    }
    pid_t pid = g_streams[sslot].pid;
    int out_fd = g_streams[sslot].out_fd;
    int err_fd = g_streams[sslot].err_fd;
    free(g_streams[sslot].line_buf);
    free(g_streams[sslot].err_buf);
    memset(&g_streams[sslot], 0, sizeof(RuStream));
    pthread_mutex_unlock(&g_streams_mu);

    if (pid > 0) kill(pid, SIGKILL);
    if (out_fd >= 0) close(out_fd);
    if (err_fd >= 0) close(err_fd);
    if (pid > 0) {
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    }
}

void ru_exit(int32_t code) {
    fflush(NULL);
    _exit(code);
}

/* ---- Optional runtime libzstd.so.1 streaming loader (no link-time -lzstd) ---- */

typedef struct {
    const void *src;
    size_t size;
    size_t pos;
} RuZstdInBuf;

typedef struct {
    void *dst;
    size_t size;
    size_t pos;
} RuZstdOutBuf;

typedef struct {
    int initialized;
    int available;
    void *handle;
    unsigned (*is_error)(size_t code);
    const char *(*get_error_name)(size_t code);
    void *(*create_dstream)(void);
    size_t (*free_dstream)(void *zds);
    size_t (*init_dstream)(void *zds);
    size_t (*decompress_stream)(void *zds, RuZstdOutBuf *out, RuZstdInBuf *in);
    void *(*create_cstream)(void);
    size_t (*free_cstream)(void *zcs);
    size_t (*init_cstream)(void *zcs, int compression_level);
    size_t (*compress_stream)(void *zcs, RuZstdOutBuf *out, RuZstdInBuf *in);
    size_t (*end_stream)(void *zcs, RuZstdOutBuf *out);
} RuZstdApi;

static RuZstdApi g_zstd;
static pthread_mutex_t g_zstd_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    int used;
    void *ptr;
    const char *last_err;
} RuZstdSlot;

#define RU_MAX_ZSTD_SLOTS 16
static RuZstdSlot g_zd[RU_MAX_ZSTD_SLOTS];
static RuZstdSlot g_zc[RU_MAX_ZSTD_SLOTS];

static int ru_zstd_load_locked(void) {
    if (g_zstd.initialized) return g_zstd.available;
    g_zstd.initialized = 1;
    void *h = dlopen("libzstd.so.1", RTLD_LAZY);
    if (!h) return 0;
    g_zstd.handle = h;
    g_zstd.is_error = (unsigned (*)(size_t))dlsym(h, "ZSTD_isError");
    g_zstd.get_error_name = (const char *(*)(size_t))dlsym(h, "ZSTD_getErrorName");
    g_zstd.create_dstream = (void *(*)(void))dlsym(h, "ZSTD_createDStream");
    g_zstd.free_dstream = (size_t (*)(void *))dlsym(h, "ZSTD_freeDStream");
    g_zstd.init_dstream = (size_t (*)(void *))dlsym(h, "ZSTD_initDStream");
    g_zstd.decompress_stream = (size_t (*)(void *, RuZstdOutBuf *, RuZstdInBuf *))dlsym(h, "ZSTD_decompressStream");
    g_zstd.create_cstream = (void *(*)(void))dlsym(h, "ZSTD_createCStream");
    g_zstd.free_cstream = (size_t (*)(void *))dlsym(h, "ZSTD_freeCStream");
    g_zstd.init_cstream = (size_t (*)(void *, int))dlsym(h, "ZSTD_initCStream");
    g_zstd.compress_stream = (size_t (*)(void *, RuZstdOutBuf *, RuZstdInBuf *))dlsym(h, "ZSTD_compressStream");
    g_zstd.end_stream = (size_t (*)(void *, RuZstdOutBuf *))dlsym(h, "ZSTD_endStream");
    if (!g_zstd.is_error || !g_zstd.get_error_name ||
        !g_zstd.create_dstream || !g_zstd.free_dstream ||
        !g_zstd.init_dstream || !g_zstd.decompress_stream ||
        !g_zstd.create_cstream || !g_zstd.free_cstream ||
        !g_zstd.init_cstream || !g_zstd.compress_stream ||
        !g_zstd.end_stream) {
        dlclose(h);
        memset(&g_zstd, 0, sizeof(g_zstd));
        g_zstd.initialized = 1;
        return 0;
    }
    g_zstd.available = 1;
    return 1;
}

static int32_t ru_cstr_to_buf(const char *s) {
    if (!s) s = "zstd error";
    size_t n = strlen(s);
    uint8_t *copy = (uint8_t *)malloc(n + 1);
    if (!copy) return -ENOMEM;
    memcpy(copy, s, n + 1);
    return ru_buf_alloc_take(copy, (uint64_t)n);
}

int32_t ru_zstd_available(void) {
    pthread_mutex_lock(&g_zstd_mu);
    int avail = ru_zstd_load_locked();
    pthread_mutex_unlock(&g_zstd_mu);
    return avail ? 1 : 0;
}

int32_t ru_zstd_d_new(void) {
    pthread_mutex_lock(&g_zstd_mu);
    if (!ru_zstd_load_locked()) {
        pthread_mutex_unlock(&g_zstd_mu);
        return -ENOTSUP;
    }
    int slot = -1;
    for (int i = 0; i < RU_MAX_ZSTD_SLOTS; i++) {
        if (!g_zd[i].used) { slot = i; break; }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&g_zstd_mu);
        return -ENOMEM;
    }
    void *d = g_zstd.create_dstream();
    if (!d) {
        pthread_mutex_unlock(&g_zstd_mu);
        return -ENOMEM;
    }
    size_t r = g_zstd.init_dstream(d);
    if (g_zstd.is_error(r)) {
        g_zstd.free_dstream(d);
        pthread_mutex_unlock(&g_zstd_mu);
        return -EIO;
    }
    g_zd[slot].used = 1;
    g_zd[slot].ptr = d;
    g_zd[slot].last_err = NULL;
    pthread_mutex_unlock(&g_zstd_mu);
    return slot;
}

int32_t ru_zstd_d_step(
    int32_t slot,
    const uint8_t *in_ptr,
    uint64_t in_len,
    uint8_t *out_ptr,
    uint64_t out_cap,
    uint64_t *out_meta3
) {
    if (slot < 0 || slot >= RU_MAX_ZSTD_SLOTS || !out_ptr || !out_meta3) return -EINVAL;
    pthread_mutex_lock(&g_zstd_mu);
    if (!g_zstd.available || !g_zd[slot].used) {
        pthread_mutex_unlock(&g_zstd_mu);
        return -EINVAL;
    }
    void *d = g_zd[slot].ptr;
    pthread_mutex_unlock(&g_zstd_mu);

    RuZstdInBuf in = { in_len ? (const void *)in_ptr : NULL, (size_t)in_len, 0 };
    RuZstdOutBuf out = { (void *)out_ptr, (size_t)out_cap, 0 };
    size_t ret = g_zstd.decompress_stream(d, &out, &in);
    out_meta3[0] = (uint64_t)in.pos;
    out_meta3[1] = (uint64_t)out.pos;
    out_meta3[2] = (uint64_t)ret;
    if (g_zstd.is_error(ret)) {
        const char *msg = g_zstd.get_error_name(ret);
        pthread_mutex_lock(&g_zstd_mu);
        if (g_zd[slot].used) g_zd[slot].last_err = msg;
        pthread_mutex_unlock(&g_zstd_mu);
        return -EBADMSG;
    }
    return 0;
}

int32_t ru_zstd_d_err_dyn(int32_t slot) {
    if (slot < 0 || slot >= RU_MAX_ZSTD_SLOTS) return ru_cstr_to_buf("invalid zstd decoder slot");
    pthread_mutex_lock(&g_zstd_mu);
    const char *msg = g_zd[slot].used ? g_zd[slot].last_err : NULL;
    pthread_mutex_unlock(&g_zstd_mu);
    return ru_cstr_to_buf(msg);
}

void ru_zstd_d_free(int32_t slot) {
    if (slot < 0 || slot >= RU_MAX_ZSTD_SLOTS) return;
    pthread_mutex_lock(&g_zstd_mu);
    if (g_zd[slot].used) {
        void *d = g_zd[slot].ptr;
        g_zd[slot].used = 0;
        g_zd[slot].ptr = NULL;
        g_zd[slot].last_err = NULL;
        if (g_zstd.available && d) g_zstd.free_dstream(d);
    }
    pthread_mutex_unlock(&g_zstd_mu);
}

int32_t ru_zstd_c_new(int32_t level) {
    pthread_mutex_lock(&g_zstd_mu);
    if (!ru_zstd_load_locked()) {
        pthread_mutex_unlock(&g_zstd_mu);
        return -ENOTSUP;
    }
    int slot = -1;
    for (int i = 0; i < RU_MAX_ZSTD_SLOTS; i++) {
        if (!g_zc[i].used) { slot = i; break; }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&g_zstd_mu);
        return -ENOMEM;
    }
    void *c = g_zstd.create_cstream();
    if (!c) {
        pthread_mutex_unlock(&g_zstd_mu);
        return -ENOMEM;
    }
    size_t r = g_zstd.init_cstream(c, (int)level);
    if (g_zstd.is_error(r)) {
        g_zstd.free_cstream(c);
        pthread_mutex_unlock(&g_zstd_mu);
        return -EIO;
    }
    g_zc[slot].used = 1;
    g_zc[slot].ptr = c;
    g_zc[slot].last_err = NULL;
    pthread_mutex_unlock(&g_zstd_mu);
    return slot;
}

int32_t ru_zstd_c_step(
    int32_t slot,
    const uint8_t *in_ptr,
    uint64_t in_len,
    uint8_t *out_ptr,
    uint64_t out_cap,
    uint64_t *out_meta3
) {
    if (slot < 0 || slot >= RU_MAX_ZSTD_SLOTS || !out_ptr || !out_meta3) return -EINVAL;
    pthread_mutex_lock(&g_zstd_mu);
    if (!g_zstd.available || !g_zc[slot].used) {
        pthread_mutex_unlock(&g_zstd_mu);
        return -EINVAL;
    }
    void *c = g_zc[slot].ptr;
    pthread_mutex_unlock(&g_zstd_mu);

    RuZstdInBuf in = { in_len ? (const void *)in_ptr : NULL, (size_t)in_len, 0 };
    RuZstdOutBuf out = { (void *)out_ptr, (size_t)out_cap, 0 };
    size_t ret = g_zstd.compress_stream(c, &out, &in);
    out_meta3[0] = (uint64_t)in.pos;
    out_meta3[1] = (uint64_t)out.pos;
    out_meta3[2] = (uint64_t)ret;
    if (g_zstd.is_error(ret)) {
        const char *msg = g_zstd.get_error_name(ret);
        pthread_mutex_lock(&g_zstd_mu);
        if (g_zc[slot].used) g_zc[slot].last_err = msg;
        pthread_mutex_unlock(&g_zstd_mu);
        return -EIO;
    }
    return 0;
}

int32_t ru_zstd_c_end(
    int32_t slot,
    uint8_t *out_ptr,
    uint64_t out_cap,
    uint64_t *out_meta2
) {
    if (slot < 0 || slot >= RU_MAX_ZSTD_SLOTS || !out_ptr || !out_meta2) return -EINVAL;
    pthread_mutex_lock(&g_zstd_mu);
    if (!g_zstd.available || !g_zc[slot].used) {
        pthread_mutex_unlock(&g_zstd_mu);
        return -EINVAL;
    }
    void *c = g_zc[slot].ptr;
    pthread_mutex_unlock(&g_zstd_mu);

    RuZstdOutBuf out = { (void *)out_ptr, (size_t)out_cap, 0 };
    size_t ret = g_zstd.end_stream(c, &out);
    out_meta2[0] = (uint64_t)out.pos;
    out_meta2[1] = (uint64_t)ret;
    if (g_zstd.is_error(ret)) {
        const char *msg = g_zstd.get_error_name(ret);
        pthread_mutex_lock(&g_zstd_mu);
        if (g_zc[slot].used) g_zc[slot].last_err = msg;
        pthread_mutex_unlock(&g_zstd_mu);
        return -EIO;
    }
    return 0;
}

int32_t ru_zstd_c_err_dyn(int32_t slot) {
    if (slot < 0 || slot >= RU_MAX_ZSTD_SLOTS) return ru_cstr_to_buf("invalid zstd encoder slot");
    pthread_mutex_lock(&g_zstd_mu);
    const char *msg = g_zc[slot].used ? g_zc[slot].last_err : NULL;
    pthread_mutex_unlock(&g_zstd_mu);
    return ru_cstr_to_buf(msg);
}

void ru_zstd_c_free(int32_t slot) {
    if (slot < 0 || slot >= RU_MAX_ZSTD_SLOTS) return;
    pthread_mutex_lock(&g_zstd_mu);
    if (g_zc[slot].used) {
        void *c = g_zc[slot].ptr;
        g_zc[slot].used = 0;
        g_zc[slot].ptr = NULL;
        g_zc[slot].last_err = NULL;
        if (g_zstd.available && c) g_zstd.free_cstream(c);
    }
    pthread_mutex_unlock(&g_zstd_mu);
}

/* ---- Lazy OpenSSL 3 libcrypto bindings (SHA-256, Ed25519 verify, cleanse) ---- */

typedef struct evp_md_st RuEvpMd;
typedef struct evp_md_ctx_st RuEvpMdCtx;
typedef struct evp_pkey_st RuEvpPkey;
typedef struct evp_pkey_ctx_st RuEvpPkeyCtx;
typedef struct engine_st RuEngine;

typedef struct {
    int initialized;
    int available;
    void *handle;
    const RuEvpMd *(*evp_sha256)(void);
    RuEvpMdCtx *(*md_ctx_new)(void);
    void (*md_ctx_free)(RuEvpMdCtx *ctx);
    int (*digest_init_ex)(RuEvpMdCtx *ctx, const RuEvpMd *type, RuEngine *impl);
    int (*digest_update)(RuEvpMdCtx *ctx, const void *d, size_t cnt);
    int (*digest_final_ex)(RuEvpMdCtx *ctx, unsigned char *md, unsigned int *s);
    int (*digest)(const void *data, size_t count, unsigned char *md, unsigned int *size, const RuEvpMd *type, RuEngine *impl);
    int (*obj_txt2nid)(const char *s);
    RuEvpPkey *(*pkey_new_raw_public_key)(int type, RuEngine *e, const unsigned char *key, size_t keylen);
    void (*pkey_free)(RuEvpPkey *pkey);
    int (*digest_verify_init)(RuEvpMdCtx *ctx, RuEvpPkeyCtx **pctx, const RuEvpMd *type, RuEngine *e, RuEvpPkey *pkey);
    int (*digest_verify)(RuEvpMdCtx *ctx, const unsigned char *sigret, size_t siglen, const unsigned char *tbs, size_t tbslen);
    void (*openssl_cleanse)(void *ptr, size_t len);
} RuCryptoApi;

#define RU_MAX_HASH_SLOTS 64
#define RU_NID_ED25519_FALLBACK 1087

static RuCryptoApi g_crypto;
static RuEvpMdCtx *g_hash_slots[RU_MAX_HASH_SLOTS];
static pthread_mutex_t g_crypto_mu = PTHREAD_MUTEX_INITIALIZER;

static int ru_crypto_load_locked(void) {
    if (g_crypto.initialized) return g_crypto.available;
    g_crypto.initialized = 1;
    void *h = dlopen("libcrypto.so.4", RTLD_LAZY | RTLD_LOCAL);
    if (!h) h = dlopen("libcrypto.so.3", RTLD_LAZY | RTLD_LOCAL);
    if (!h) h = dlopen("libcrypto.so", RTLD_LAZY | RTLD_LOCAL);
    if (!h) {
        fprintf(stderr, "recupdate: failed to load libcrypto: %s\n", dlerror());
        return 0;
    }

    g_crypto.handle = h;
    *(void **)(&g_crypto.evp_sha256) = dlsym(h, "EVP_sha256");
    *(void **)(&g_crypto.md_ctx_new) = dlsym(h, "EVP_MD_CTX_new");
    *(void **)(&g_crypto.md_ctx_free) = dlsym(h, "EVP_MD_CTX_free");
    *(void **)(&g_crypto.digest_init_ex) = dlsym(h, "EVP_DigestInit_ex");
    *(void **)(&g_crypto.digest_update) = dlsym(h, "EVP_DigestUpdate");
    *(void **)(&g_crypto.digest_final_ex) = dlsym(h, "EVP_DigestFinal_ex");
    *(void **)(&g_crypto.digest) = dlsym(h, "EVP_Digest");
    *(void **)(&g_crypto.obj_txt2nid) = dlsym(h, "OBJ_txt2nid");
    *(void **)(&g_crypto.pkey_new_raw_public_key) = dlsym(h, "EVP_PKEY_new_raw_public_key");
    *(void **)(&g_crypto.pkey_free) = dlsym(h, "EVP_PKEY_free");
    *(void **)(&g_crypto.digest_verify_init) = dlsym(h, "EVP_DigestVerifyInit");
    *(void **)(&g_crypto.digest_verify) = dlsym(h, "EVP_DigestVerify");
    *(void **)(&g_crypto.openssl_cleanse) = dlsym(h, "OPENSSL_cleanse");

    if (!g_crypto.evp_sha256 || !g_crypto.md_ctx_new || !g_crypto.md_ctx_free ||
        !g_crypto.digest_init_ex || !g_crypto.digest_update || !g_crypto.digest_final_ex ||
        !g_crypto.digest || !g_crypto.pkey_new_raw_public_key || !g_crypto.pkey_free ||
        !g_crypto.digest_verify_init || !g_crypto.digest_verify) {
        dlclose(h);
        memset(&g_crypto, 0, sizeof(g_crypto));
        g_crypto.initialized = 1;
        return 0;
    }
    g_crypto.available = 1;
    return 1;
}

int32_t ru_sha256(const uint8_t *data, uint64_t len, uint8_t *out32) {
    static const uint8_t empty = 0;
    if (!out32) return -1;
    if (len > 0 && !data) return -1;
    pthread_mutex_lock(&g_crypto_mu);
    if (!ru_crypto_load_locked()) {
        pthread_mutex_unlock(&g_crypto_mu);
        return -1;
    }
    unsigned int md_len = 0;
    const void *src = len ? (const void *)data : (const void *)&empty;
    int ok = g_crypto.digest(src, (size_t)len, out32, &md_len, g_crypto.evp_sha256(), NULL);
    pthread_mutex_unlock(&g_crypto_mu);
    return (ok == 1 && md_len == 32) ? 0 : -1;
}

int32_t ru_sha256_new(void) {
    pthread_mutex_lock(&g_crypto_mu);
    if (!ru_crypto_load_locked()) {
        pthread_mutex_unlock(&g_crypto_mu);
        return -1;
    }
    int slot = -1;
    for (int i = 0; i < RU_MAX_HASH_SLOTS; i++) {
        if (!g_hash_slots[i]) { slot = i; break; }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&g_crypto_mu);
        return -1;
    }
    RuEvpMdCtx *ctx = g_crypto.md_ctx_new();
    if (!ctx) {
        pthread_mutex_unlock(&g_crypto_mu);
        return -1;
    }
    if (g_crypto.digest_init_ex(ctx, g_crypto.evp_sha256(), NULL) != 1) {
        g_crypto.md_ctx_free(ctx);
        pthread_mutex_unlock(&g_crypto_mu);
        return -1;
    }
    g_hash_slots[slot] = ctx;
    pthread_mutex_unlock(&g_crypto_mu);
    return (int32_t)slot;
}

int32_t ru_sha256_reset(int32_t slot) {
    if (slot < 0 || slot >= RU_MAX_HASH_SLOTS) return -1;
    pthread_mutex_lock(&g_crypto_mu);
    if (!g_crypto.available || !g_hash_slots[slot]) {
        pthread_mutex_unlock(&g_crypto_mu);
        return -1;
    }
    int ok = g_crypto.digest_init_ex(g_hash_slots[slot], g_crypto.evp_sha256(), NULL);
    pthread_mutex_unlock(&g_crypto_mu);
    return (ok == 1) ? 0 : -1;
}

int32_t ru_sha256_update(int32_t slot, const uint8_t *data, uint64_t len) {
    if (slot < 0 || slot >= RU_MAX_HASH_SLOTS) return -1;
    if (len > 0 && !data) return -1;
    pthread_mutex_lock(&g_crypto_mu);
    if (!g_crypto.available || !g_hash_slots[slot]) {
        pthread_mutex_unlock(&g_crypto_mu);
        return -1;
    }
    int ok = 1;
    if (len > 0) {
        ok = g_crypto.digest_update(g_hash_slots[slot], data, (size_t)len);
    }
    pthread_mutex_unlock(&g_crypto_mu);
    return (ok == 1) ? 0 : -1;
}

int32_t ru_sha256_final(int32_t slot, uint8_t *out32) {
    if (slot < 0 || slot >= RU_MAX_HASH_SLOTS) return -1;
    pthread_mutex_lock(&g_crypto_mu);
    RuEvpMdCtx *ctx = g_hash_slots[slot];
    g_hash_slots[slot] = NULL;
    if (!ctx) {
        pthread_mutex_unlock(&g_crypto_mu);
        return -1;
    }
    int ok = 0;
    unsigned int md_len = 0;
    if (g_crypto.available && out32) {
        ok = g_crypto.digest_final_ex(ctx, out32, &md_len);
    }
    if (g_crypto.md_ctx_free) g_crypto.md_ctx_free(ctx);
    pthread_mutex_unlock(&g_crypto_mu);
    return (ok == 1 && md_len == 32) ? 0 : -1;
}

void ru_sha256_free(int32_t slot) {
    if (slot < 0 || slot >= RU_MAX_HASH_SLOTS) return;
    pthread_mutex_lock(&g_crypto_mu);
    RuEvpMdCtx *ctx = g_hash_slots[slot];
    g_hash_slots[slot] = NULL;
    if (ctx && g_crypto.md_ctx_free) {
        g_crypto.md_ctx_free(ctx);
    }
    pthread_mutex_unlock(&g_crypto_mu);
}

int32_t ru_ed25519_verify(const uint8_t *pk32, const uint8_t *msg, uint64_t msg_len, const uint8_t *sig64) {
    static const uint8_t empty = 0;
    if (!pk32 || !sig64) return 0;
    if (msg_len > 0 && !msg) return 0;
    pthread_mutex_lock(&g_crypto_mu);
    if (!ru_crypto_load_locked()) {
        pthread_mutex_unlock(&g_crypto_mu);
        return 0;
    }
    int nid = g_crypto.obj_txt2nid ? g_crypto.obj_txt2nid("ED25519") : 0;
    if (nid <= 0) nid = RU_NID_ED25519_FALLBACK;

    RuEvpPkey *pkey = g_crypto.pkey_new_raw_public_key(nid, NULL, pk32, 32);
    if (!pkey) {
        pthread_mutex_unlock(&g_crypto_mu);
        return 0;
    }
    RuEvpMdCtx *ctx = g_crypto.md_ctx_new();
    if (!ctx) {
        g_crypto.pkey_free(pkey);
        pthread_mutex_unlock(&g_crypto_mu);
        return 0;
    }
    int ok = 0;
    if (g_crypto.digest_verify_init(ctx, NULL, NULL, NULL, pkey) == 1) {
        const unsigned char *m = msg_len ? (const unsigned char *)msg : &empty;
        if (g_crypto.digest_verify(ctx, sig64, 64, m, (size_t)msg_len) == 1) {
            ok = 1;
        }
    }
    g_crypto.md_ctx_free(ctx);
    g_crypto.pkey_free(pkey);
    pthread_mutex_unlock(&g_crypto_mu);
    return ok ? 1 : 0;
}

void ru_cleanse(uint8_t *buf, uint64_t len) {
    if (!buf || len == 0) return;
    pthread_mutex_lock(&g_crypto_mu);
    int use_ossl = ru_crypto_load_locked() && g_crypto.openssl_cleanse != NULL;
    void (*fn)(void *, size_t) = use_ossl ? g_crypto.openssl_cleanse : NULL;
    pthread_mutex_unlock(&g_crypto_mu);
    if (fn) {
        fn(buf, (size_t)len);
    } else {
        volatile uint8_t *p = buf;
        for (uint64_t i = 0; i < len; i++) {
            p[i] = 0;
        }
    }
}
