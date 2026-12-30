/*
 * Thin Linux syscall/ABI shim for blood/strap.
 * Equivalent to Rust's `libc` + `nix::mount` + `std::thread::scope`: zero policy
 * or business logic, only syscalls, mount/namespace flags, flock, statx,
 * statvfs/statfs, xattr/mknod/utimensat, subprocess orchestration, and the
 * pthread worker pool for parallel EROFS extraction.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>

#ifndef MSDOS_SUPER_MAGIC
#define MSDOS_SUPER_MAGIC 0x4d44
#endif
#ifndef STATX_MNT_ID
#define STATX_MNT_ID 0x00001000U
#endif
#ifndef MNT_DETACH
#define MNT_DETACH 2
#endif

static const int HANDLED_SIGNALS[4] = { SIGHUP, SIGINT, SIGTERM, SIGQUIT };
static void (*g_prev_handlers[4])(int) = { SIG_DFL, SIG_DFL, SIG_DFL, SIG_DFL };
static int g_signals_saved = 0;
static _Atomic int g_stop = 0;

static void rs_stop_handler(int sig) {
    (void)sig;
    atomic_store_explicit(&g_stop, 1, memory_order_relaxed);
}

uint32_t rs_geteuid(void) { return (uint32_t)geteuid(); }
int32_t rs_getpid(void) { return (int32_t)getpid(); }
int32_t rs_errno(void) { return errno; }

int32_t rs_getrandom(uint8_t *buf, uint64_t len) {
    if (!buf && len > 0) return -EINVAL;
    size_t off = 0;
    while (off < (size_t)len) {
        ssize_t n = getrandom(buf + off, (size_t)len - off, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) return -EIO;
        off += (size_t)n;
    }
    return 0;
}

static int g_rs_cleanse_loaded = 0;
static void (*g_rs_openssl_cleanse)(void *ptr, size_t len) = NULL;

void rs_zeroize(uint8_t *buf, uint64_t len) {
    if (!buf || len == 0) return;
    if (!g_rs_cleanse_loaded) {
        g_rs_cleanse_loaded = 1;
        void *lib = dlopen("libcrypto.so.4", RTLD_LAZY | RTLD_LOCAL);
        if (!lib) lib = dlopen("libcrypto.so.3", RTLD_LAZY | RTLD_LOCAL);
        if (!lib) lib = dlopen("libcrypto.so", RTLD_LAZY | RTLD_LOCAL);
        if (lib) {
            *(void **)(&g_rs_openssl_cleanse) = dlsym(lib, "OPENSSL_cleanse");
        }
    }
    if (g_rs_openssl_cleanse) {
        g_rs_openssl_cleanse(buf, (size_t)len);
    } else {
        explicit_bzero(buf, (size_t)len);
    }
}

int32_t rs_errno_msg(int32_t code, uint8_t *buf, uint64_t cap) {
    if (!buf || cap == 0) return 0;
    const char *msg = strerror(code);
    size_t len = msg ? strlen(msg) : 0;
    if (len >= (size_t)cap) len = (size_t)cap - 1;
    if (len > 0) memcpy(buf, msg, len);
    buf[len] = '\0';
    return (int32_t)len;
}

void rs_sleep_ms(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000U;
    ts.tv_nsec = (long)(ms % 1000U) * 1000000L;
    nanosleep(&ts, NULL);
}

uint64_t rs_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

void rs_signal_ignore_handled(void) {
    for (int i = 0; i < 4; i++) {
        void (*prev)(int) = signal(HANDLED_SIGNALS[i], SIG_IGN);
        if (!g_signals_saved) {
            g_prev_handlers[i] = prev;
        }
    }
    g_signals_saved = 1;
}

void rs_signal_restore_handled(void) {
    if (!g_signals_saved) return;
    for (int i = 0; i < 4; i++) {
        signal(HANDLED_SIGNALS[i], g_prev_handlers[i]);
    }
    g_signals_saved = 0;
}

void rs_signal_install_stop(void) {
    atomic_store_explicit(&g_stop, 0, memory_order_relaxed);
    for (int i = 0; i < 4; i++) {
        signal(HANDLED_SIGNALS[i], rs_stop_handler);
    }
}

int32_t rs_stop_requested(void) {
    return atomic_load_explicit(&g_stop, memory_order_relaxed) ? 1 : 0;
}

void rs_reset_stop(void) {
    atomic_store_explicit(&g_stop, 0, memory_order_relaxed);
}

int32_t rs_access_w(const char *path) { return access(path, W_OK); }

static void fill_stat8(const struct stat *st, uint64_t *out8) {
    out8[0] = (uint64_t)st->st_mode;
    out8[1] = (uint64_t)st->st_dev;
    out8[2] = (uint64_t)st->st_ino;
    out8[3] = (uint64_t)st->st_uid;
    out8[4] = (uint64_t)st->st_gid;
    out8[5] = (uint64_t)st->st_rdev;
    out8[6] = (uint64_t)st->st_size;
    out8[7] = (uint64_t)st->st_nlink;
}

int32_t rs_lstat_info(const char *path, uint64_t *out8) {
    struct stat st;
    if (lstat(path, &st) != 0) return -errno;
    fill_stat8(&st, out8);
    return 0;
}

int32_t rs_stat_info(const char *path, uint64_t *out8) {
    struct stat st;
    if (stat(path, &st) != 0) return -errno;
    fill_stat8(&st, out8);
    return 0;
}

uint32_t rs_major(uint64_t rdev) { return (uint32_t)major((dev_t)rdev); }
uint32_t rs_minor(uint64_t rdev) { return (uint32_t)minor((dev_t)rdev); }

int32_t rs_statx_mnt_id(const char *path, uint64_t *out_mnt_id) {
    struct statx buf;
    memset(&buf, 0, sizeof(buf));
    if (statx(AT_FDCWD, path, 0, STATX_MNT_ID, &buf) != 0) {
        return -errno;
    }
    if ((buf.stx_mask & STATX_MNT_ID) != 0) {
        *out_mnt_id = (uint64_t)buf.stx_mnt_id;
        return 1;
    }
    return 0;
}

int32_t rs_statvfs_bytes(const char *path, uint64_t *out2) {
    struct statvfs st;
    memset(&st, 0, sizeof(st));
    if (statvfs(path, &st) != 0) return -errno;
    uint64_t avail = (uint64_t)st.f_bavail * (uint64_t)st.f_frsize;
    uint64_t blocks = (uint64_t)st.f_blocks;
    uint64_t bfree = (uint64_t)st.f_bfree;
    uint64_t used = (blocks > bfree ? blocks - bfree : 0ULL) * (uint64_t)st.f_frsize;
    out2[0] = avail;
    out2[1] = used;
    return 0;
}

int32_t rs_statfs_is_fat(const char *path) {
    struct statfs st;
    memset(&st, 0, sizeof(st));
    if (statfs(path, &st) != 0) return -errno;
    return ((int64_t)st.f_type == (int64_t)MSDOS_SUPER_MAGIC) ? 1 : 0;
}

int32_t rs_mkdtemp(const char *prefix, uint8_t *out_buf, uint64_t out_cap) {
    size_t plen = strlen(prefix);
    size_t need = plen + 7 + 1;
    if (need > (size_t)out_cap) return -ENAMETOOLONG;
    memcpy(out_buf, prefix, plen);
    memcpy(out_buf + plen, ".XXXXXX", 8);
    if (!mkdtemp((char *)out_buf)) return -errno;
    return (int32_t)strlen((char *)out_buf);
}

int32_t rs_mkdir_mode(const char *path, uint32_t mode) {
    if (mkdir(path, (mode_t)mode) != 0) return -errno;
    return 0;
}

int32_t rs_chmod(const char *path, uint32_t mode) {
    if (chmod(path, (mode_t)mode) != 0) return -errno;
    return 0;
}

int32_t rs_fchmod_dir_nofollow(const char *path, uint32_t mode) {
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    int rc = fchmod(fd, (mode_t)mode);
    int e = rc != 0 ? errno : 0;
    close(fd);
    return rc != 0 ? -e : 0;
}

int32_t rs_remove_file(const char *path) {
    if (unlink(path) != 0) return -errno;
    return 0;
}

int32_t rs_remove_dir(const char *path) {
    if (rmdir(path) != 0) return -errno;
    return 0;
}

static int remove_tree_rec(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return errno == ENOENT ? 0 : -errno;
    }
    if (!S_ISDIR(st.st_mode)) {
        return unlink(path) == 0 ? 0 : -errno;
    }
    DIR *d = opendir(path);
    if (!d) return -errno;
    struct dirent *ent;
    int first_err = 0;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        size_t len = strlen(path) + 1 + strlen(ent->d_name) + 1;
        char *child = (char *)malloc(len);
        if (!child) {
            first_err = -ENOMEM;
            break;
        }
        snprintf(child, len, "%s/%s", path, ent->d_name);
        int rc = remove_tree_rec(child);
        free(child);
        if (rc != 0 && first_err == 0) first_err = rc;
    }
    closedir(d);
    if (rmdir(path) != 0 && first_err == 0) first_err = -errno;
    return first_err;
}

int32_t rs_remove_dir_all(const char *path) {
    return remove_tree_rec(path);
}

int32_t rs_readlink(const char *path, uint8_t *out_buf, uint64_t out_cap) {
    if (!out_buf || out_cap == 0) return -EINVAL;
    ssize_t n = readlink(path, (char *)out_buf, (size_t)out_cap);
    if (n < 0) return -errno;
    return (int32_t)n;
}

int32_t rs_rename(const char *from, const char *to) {
    if (rename(from, to) != 0) return -errno;
    return 0;
}

int32_t rs_open_ro(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}

int32_t rs_open_ro_nofollow(const char *path) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}

int32_t rs_open_dir_ro(const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}

int32_t rs_open_ro_nofollow_nonblock(const char *path) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}

int32_t rs_open_write_create_new(const char *path, uint32_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, (mode_t)mode);
    return fd < 0 ? -errno : fd;
}

int32_t rs_open_lock_ex_nb(const char *path, uint64_t *out_stat8) {
    int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    fill_stat8(&st, out_stat8);
    if (!S_ISREG(st.st_mode) || st.st_uid != 0 || st.st_nlink != 1) {
        close(fd);
        return -EPERM;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int e = errno;
        close(fd);
        return -1000 - e;
    }
    return fd;
}

int32_t rs_fstat_info(int32_t fd, uint64_t *out8) {
    struct stat st;
    if (fstat(fd, &st) != 0) return -errno;
    fill_stat8(&st, out8);
    return 0;
}

int32_t rs_fchmod(int32_t fd, uint32_t mode) {
    if (fchmod(fd, (mode_t)mode) != 0) return -errno;
    return 0;
}

int64_t rs_read_fd(int32_t fd, uint8_t *buf, uint64_t len) {
    ssize_t n;
    do {
        n = read(fd, buf, (size_t)len);
    } while (n < 0 && errno == EINTR);
    return n < 0 ? -(int64_t)errno : (int64_t)n;
}

int64_t rs_pread(int32_t fd, uint8_t *buf, uint64_t len, uint64_t offset) {
    size_t got = 0;
    while (got < (size_t)len) {
        ssize_t n = pread(fd, buf + got, (size_t)len - got, (off_t)(offset + got));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -(int64_t)errno;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    return (int64_t)got;
}

int64_t rs_write_fd(int32_t fd, const uint8_t *buf, uint64_t len) {
    size_t off = 0;
    while (off < (size_t)len) {
        ssize_t n = write(fd, buf + off, (size_t)len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -(int64_t)errno;
        }
        if (n == 0) return -EIO;
        off += (size_t)n;
    }
    return (int64_t)off;
}

int32_t rs_fsync(int32_t fd) {
    if (fsync(fd) != 0) return -errno;
    return 0;
}

int32_t rs_close(int32_t fd) {
    if (close(fd) != 0) return -errno;
    return 0;
}

int64_t rs_read_stdin_all(uint8_t *buf, uint64_t cap) {
    size_t total = 0;
    while (total < (size_t)cap) {
        ssize_t n = read(STDIN_FILENO, buf + total, (size_t)cap - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -(int64_t)errno;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    return (int64_t)total;
}

/* ---- Mount & namespace ---- */

int32_t rs_unshare_mount_ns(void) {
    if (unshare(CLONE_NEWNS) != 0) return -errno;
    return 0;
}

int32_t rs_mount_private_root(void) {
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) return -errno;
    return 0;
}

int32_t rs_mount_bind_rec(const char *src, const char *target) {
    if (mount(src, target, NULL, MS_BIND | MS_REC, NULL) != 0) return -errno;
    return 0;
}

int32_t rs_mount_make_slave_rec(const char *target) {
    if (mount(NULL, target, NULL, MS_SLAVE | MS_REC, NULL) != 0) return -errno;
    return 0;
}

int32_t rs_mount_bind_file(const char *src, const char *target) {
    if (mount(src, target, NULL, MS_BIND, NULL) != 0) return -errno;
    return 0;
}

int32_t rs_umount_detach(const char *target) {
    if (umount2(target, MNT_DETACH) != 0) return -errno;
    return 0;
}

/* ---- Subprocess helpers ---- */

static void set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static char **unpack_strings(const uint8_t *buf, uint64_t len, uint64_t count) {
    if (count >= SIZE_MAX / sizeof(char *)) return NULL;
    char **arr = (char **)calloc((size_t)count + 1, sizeof(char *));
    if (!arr) return NULL;
    uint64_t off = 0;
    for (uint64_t i = 0; i < count; i++) {
        if (off >= len) {
            arr[i] = (char *)"";
            continue;
        }
        arr[i] = (char *)(buf + off);
        while (off < len && buf[off] != 0) off++;
        if (off < len) off++;
    }
    arr[count] = NULL;
    return arr;
}

static char **build_child_env(const uint8_t *env_buf, uint64_t env_len, uint64_t env_n) {
    extern char **environ;
    size_t base_n = 0;
    if (environ) {
        while (environ[base_n] != NULL) base_n++;
    }
    if (env_n >= SIZE_MAX / sizeof(char *) || base_n >= SIZE_MAX / sizeof(char *) - (size_t)env_n) {
        return NULL;
    }
    char **extra = env_n > 0 ? unpack_strings(env_buf, env_len, env_n) : NULL;
    if (env_n > 0 && !extra) return NULL;
    char **out = (char **)calloc(base_n + (size_t)env_n + 1, sizeof(char *));
    if (!out) { free(extra); return NULL; }
    size_t pos = 0;
    for (size_t i = 0; i < base_n; i++) {
        const char *eq = strchr(environ[i], '=');
        size_t klen = eq ? (size_t)(eq - environ[i]) : strlen(environ[i]);
        int overridden = 0;
        for (uint64_t j = 0; j < env_n; j++) {
            const char *eeq = strchr(extra[j], '=');
            size_t eklen = eeq ? (size_t)(eeq - extra[j]) : strlen(extra[j]);
            if (eklen == klen && strncmp(environ[i], extra[j], klen) == 0) {
                overridden = 1;
                break;
            }
        }
        if (!overridden) out[pos++] = environ[i];
    }
    for (uint64_t j = 0; j < env_n; j++) {
        out[pos++] = extra[j];
    }
    out[pos] = NULL;
    free(extra);
    return out;
}

/* ---- Dynamic byte-buffer slot table for subprocess capture and bulk pread ---- */

#define RS_MAX_DYN_BUFS 16

typedef struct {
    int active;
    uint8_t *data;
    uint64_t len;
    uint64_t cap;
} rs_dyn_buf_t;

static rs_dyn_buf_t g_dyn_bufs[RS_MAX_DYN_BUFS];

static int dyn_buf_alloc_slot(void) {
    for (int i = 0; i < RS_MAX_DYN_BUFS; i++) {
        if (!g_dyn_bufs[i].active) {
            memset(&g_dyn_bufs[i], 0, sizeof(g_dyn_bufs[i]));
            g_dyn_bufs[i].active = 1;
            return i;
        }
    }
    return -1;
}

static int dyn_buf_append(rs_dyn_buf_t *b, const uint8_t *src, uint64_t n) {
    if (n == 0) return 0;
    if (b->len > UINT64_MAX - n) return -1;
    uint64_t need = b->len + n;
    if (need > b->cap) {
        uint64_t ncap = b->cap == 0 ? 4096 : b->cap;
        while (ncap < need) {
            if (ncap > UINT64_MAX / 2) { ncap = need; break; }
            ncap *= 2;
        }
        uint8_t *nb = (uint8_t *)realloc(b->data, (size_t)ncap);
        if (!nb) return -1;
        b->data = nb;
        b->cap = ncap;
    }
    memcpy(b->data + b->len, src, (size_t)n);
    b->len = need;
    return 0;
}

int64_t rs_buf_copy_slice(int32_t slot, uint64_t off, uint8_t *dst, uint64_t cap) {
    if (slot < 0 || slot >= RS_MAX_DYN_BUFS || !g_dyn_bufs[slot].active) return -1;
    rs_dyn_buf_t *b = &g_dyn_bufs[slot];
    if (!b->data || off >= b->len || cap == 0) return 0;
    uint64_t rem = b->len - off;
    uint64_t n = rem < cap ? rem : cap;
    memcpy(dst, b->data + off, (size_t)n);
    return (int64_t)n;
}

void rs_buf_free(int32_t slot) {
    if (slot < 0 || slot >= RS_MAX_DYN_BUFS || !g_dyn_bufs[slot].active) return;
    free(g_dyn_bufs[slot].data);
    memset(&g_dyn_bufs[slot], 0, sizeof(g_dyn_bufs[slot]));
}

void rs_buf_free_zero(int32_t slot) {
    if (slot < 0 || slot >= RS_MAX_DYN_BUFS || !g_dyn_bufs[slot].active) return;
    if (g_dyn_bufs[slot].data && g_dyn_bufs[slot].cap > 0) {
        rs_zeroize(g_dyn_bufs[slot].data, g_dyn_bufs[slot].cap);
    }
    free(g_dyn_bufs[slot].data);
    memset(&g_dyn_bufs[slot], 0, sizeof(g_dyn_bufs[slot]));
}

int32_t rs_read_stdin_dyn_capped(uint64_t max_bytes, uint64_t *out_len) {
    *out_len = 0;
    int slot = dyn_buf_alloc_slot();
    if (slot < 0) return -EAGAIN;
    uint8_t tmp[8192];
    for (;;) {
        ssize_t n = read(STDIN_FILENO, tmp, sizeof(tmp));
        if (n > 0) {
            if (g_dyn_bufs[slot].len > max_bytes || (uint64_t)n > max_bytes - g_dyn_bufs[slot].len) {
                rs_zeroize(tmp, sizeof(tmp));
                rs_buf_free_zero(slot);
                return -EFBIG;
            }
            if (dyn_buf_append(&g_dyn_bufs[slot], tmp, (uint64_t)n) != 0) {
                rs_zeroize(tmp, sizeof(tmp));
                rs_buf_free_zero(slot);
                return -ENOMEM;
            }
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            int e = errno;
            rs_zeroize(tmp, sizeof(tmp));
            rs_buf_free_zero(slot);
            return -e;
        }
    }
    rs_zeroize(tmp, sizeof(tmp));
    *out_len = g_dyn_bufs[slot].len;
    return slot;
}

int32_t rs_read_stdin_dyn(uint64_t *out_len) {
    return rs_read_stdin_dyn_capped(16ULL * 1024ULL * 1024ULL, out_len);
}

int32_t rs_read_file_capped(const char *path, uint64_t max_bytes, uint64_t *out_len) {
    *out_len = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    int slot = dyn_buf_alloc_slot();
    if (slot < 0) {
        close(fd);
        return -EAGAIN;
    }
    uint8_t tmp[8192];
    for (;;) {
        ssize_t n = read(fd, tmp, sizeof(tmp));
        if (n > 0) {
            if (g_dyn_bufs[slot].len > max_bytes || (uint64_t)n > max_bytes - g_dyn_bufs[slot].len) {
                close(fd);
                rs_buf_free(slot);
                return -EFBIG;
            }
            if (dyn_buf_append(&g_dyn_bufs[slot], tmp, (uint64_t)n) != 0) {
                close(fd);
                rs_buf_free(slot);
                return -ENOMEM;
            }
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            int e = errno;
            close(fd);
            rs_buf_free(slot);
            return -e;
        }
    }
    close(fd);
    *out_len = g_dyn_bufs[slot].len;
    return slot;
}

/*
 * Allocate len bytes and fill them from fd at offset using pread(2).
 * Returns slot handle >= 0 (with length written to *out_got), or -errno on error.
 */
int32_t rs_pread_alloc(int32_t fd, uint64_t offset, uint64_t len, uint64_t *out_got) {
    *out_got = 0;
    if (len == 0) return -EINVAL;
    int slot = dyn_buf_alloc_slot();
    if (slot < 0) return -EAGAIN;
    uint8_t *buf = (uint8_t *)malloc((size_t)len);
    if (!buf) {
        g_dyn_bufs[slot].active = 0;
        return -ENOMEM;
    }
    uint64_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, buf + done, (size_t)(len - done), (off_t)(offset + done));
        if (n > 0) {
            done += (uint64_t)n;
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            int e = errno;
            free(buf);
            g_dyn_bufs[slot].active = 0;
            return -e;
        }
    }
    g_dyn_bufs[slot].data = buf;
    g_dyn_bufs[slot].len = done;
    g_dyn_bufs[slot].cap = len;
    *out_got = done;
    return slot;
}

static int32_t exec_status_impl(const char *chroot_root,
                                const char *exe,
                                const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
                                const uint8_t *env_buf, uint64_t env_len, uint64_t env_n,
                                int32_t reset_sigs) {
    extern char **environ;
    char **argv = unpack_strings(args_buf, args_len, args_n);
    char **envp = build_child_env(env_buf, env_len, env_n);
    if (!argv || !envp) {
        free(argv);
        free(envp);
        return -ENOMEM;
    }
    int errpipe[2];
    if (pipe2(errpipe, O_CLOEXEC) != 0) {
        int e = errno;
        free(argv);
        free(envp);
        return -e;
    }
    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(errpipe[0]); close(errpipe[1]);
        free(argv);
        free(envp);
        return -e;
    }
    if (pid == 0) {
        close(errpipe[0]);
        if (reset_sigs) {
            for (int i = 0; i < 4; i++) signal(HANDLED_SIGNALS[i], SIG_DFL);
        }
        if (chroot_root != NULL) {
            if (chroot(chroot_root) != 0 || chdir("/") != 0) {
                int e = errno;
                (void)write(errpipe[1], &e, sizeof(e));
                _exit(127);
            }
            environ = envp;
            execvp(argv[0], argv);
        } else {
            environ = envp;
            execvp(exe, argv);
        }
        int e = errno;
        (void)write(errpipe[1], &e, sizeof(e));
        _exit(127);
    }
    free(argv);
    free(envp);
    close(errpipe[1]);
    int exec_err = 0;
    ssize_t got;
    do {
        got = read(errpipe[0], &exec_err, sizeof(exec_err));
    } while (got < 0 && errno == EINTR);
    close(errpipe[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -errno;
    }
    if (got == (ssize_t)sizeof(exec_err) && exec_err != 0) {
        return -exec_err;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return -EPROTO;
}

/*
 * Spawn exe with inherited stdio (interactive chroot, mount(8)).
 * Returns >= 0 exit status (128+sig on signal), or -errno on fork/exec failure.
 */
int32_t rs_exec_status(const char *exe,
                       const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
                       const uint8_t *env_buf, uint64_t env_len, uint64_t env_n,
                       int32_t reset_sigs) {
    return exec_status_impl(NULL, exe, args_buf, args_len, args_n, env_buf, env_len, env_n, reset_sigs);
}

/*
 * Fork, chroot(root), chdir("/"), and execvp(argv[0], argv) with inherited stdio.
 * Returns >= 0 exit status (128+sig on signal), or -errno on fork/chroot/exec failure.
 */
int32_t rs_chroot_exec_status(const char *root,
                              const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
                              const uint8_t *env_buf, uint64_t env_len, uint64_t env_n,
                              int32_t reset_sigs) {
    return exec_status_impl(root, NULL, args_buf, args_len, args_n, env_buf, env_len, env_n, reset_sigs);
}

static int32_t exec_capture_dyn_impl(const char *chroot_root,
                                     const char *exe,
                                     const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
                                     const uint8_t *env_buf, uint64_t env_len, uint64_t env_n,
                                     const uint8_t *stdin_buf, uint64_t stdin_len,
                                     int32_t has_stdin, int32_t reset_sigs, int32_t stream_stderr,
                                     uint64_t *out_meta5) {
    extern char **environ;
    out_meta5[0] = 0;
    out_meta5[1] = 0;
    out_meta5[2] = 0;
    out_meta5[3] = (uint64_t)(int64_t)-1;
    out_meta5[4] = (uint64_t)(int64_t)-1;

    char **argv = unpack_strings(args_buf, args_len, args_n);
    char **envp = build_child_env(env_buf, env_len, env_n);
    if (!argv || !envp) {
        free(argv);
        free(envp);
        return -ENOMEM;
    }

    int out_slot = dyn_buf_alloc_slot();
    if (out_slot < 0) {
        free(argv); free(envp);
        return -EAGAIN;
    }
    int err_slot = dyn_buf_alloc_slot();
    if (err_slot < 0) {
        free(argv); free(envp);
        rs_buf_free(out_slot);
        return -EAGAIN;
    }

    int pin[2] = { -1, -1 }, pout[2], perr[2], pexec[2];
    if (has_stdin && pipe2(pin, O_CLOEXEC) != 0) {
        int e = errno;
        free(argv); free(envp);
        rs_buf_free(out_slot); rs_buf_free(err_slot);
        return -e;
    }
    if (pipe2(pout, O_CLOEXEC) != 0) {
        int e = errno;
        if (has_stdin) { close(pin[0]); close(pin[1]); }
        free(argv); free(envp);
        rs_buf_free(out_slot); rs_buf_free(err_slot);
        return -e;
    }
    if (pipe2(perr, O_CLOEXEC) != 0) {
        int e = errno;
        if (has_stdin) { close(pin[0]); close(pin[1]); }
        close(pout[0]); close(pout[1]);
        free(argv); free(envp);
        rs_buf_free(out_slot); rs_buf_free(err_slot);
        return -e;
    }
    if (pipe2(pexec, O_CLOEXEC) != 0) {
        int e = errno;
        if (has_stdin) { close(pin[0]); close(pin[1]); }
        close(pout[0]); close(pout[1]);
        close(perr[0]); close(perr[1]);
        free(argv); free(envp);
        rs_buf_free(out_slot); rs_buf_free(err_slot);
        return -e;
    }

    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        if (has_stdin) { close(pin[0]); close(pin[1]); }
        close(pout[0]); close(pout[1]);
        close(perr[0]); close(perr[1]);
        close(pexec[0]); close(pexec[1]);
        free(argv); free(envp);
        rs_buf_free(out_slot); rs_buf_free(err_slot);
        return -e;
    }
    if (pid == 0) {
        close(pexec[0]);
        if (has_stdin) {
            dup2(pin[0], STDIN_FILENO);
            close(pin[0]); close(pin[1]);
        } else {
            int dn = open("/dev/null", O_RDONLY);
            if (dn >= 0) { dup2(dn, STDIN_FILENO); close(dn); }
        }
        dup2(pout[1], STDOUT_FILENO);
        dup2(perr[1], STDERR_FILENO);
        close(pout[0]); close(pout[1]);
        close(perr[0]); close(perr[1]);
        if (reset_sigs) {
            for (int i = 0; i < 4; i++) signal(HANDLED_SIGNALS[i], SIG_DFL);
        }
        if (chroot_root != NULL) {
            if (chroot(chroot_root) != 0 || chdir("/") != 0) {
                int e = errno;
                (void)write(pexec[1], &e, sizeof(e));
                _exit(127);
            }
            environ = envp;
            execvp(argv[0], argv);
        } else {
            environ = envp;
            execvp(exe, argv);
        }
        int e = errno;
        (void)write(pexec[1], &e, sizeof(e));
        _exit(127);
    }

    free(argv);
    free(envp);
    close(pexec[1]);
    if (has_stdin) close(pin[0]);
    close(pout[1]);
    close(perr[1]);

    int in_w = has_stdin ? pin[1] : -1;
    int out_r = pout[0];
    int err_r = perr[0];
    if (in_w >= 0) set_nonblock(in_w);
    set_nonblock(out_r);
    set_nonblock(err_r);

    uint64_t in_off = 0;
    uint64_t stdin_err = 0;
    int last_err_nl = 1;
    uint64_t err_seen = 0;
    int io_oom = 0;
    if (has_stdin && stdin_len == 0) { close(in_w); in_w = -1; }

    while (in_w >= 0 || out_r >= 0 || err_r >= 0) {
        struct pollfd pfds[3];
        pfds[0].fd = in_w;  pfds[0].events = POLLOUT; pfds[0].revents = 0;
        pfds[1].fd = out_r; pfds[1].events = POLLIN;  pfds[1].revents = 0;
        pfds[2].fd = err_r; pfds[2].events = POLLIN;  pfds[2].revents = 0;
        int pr = poll(pfds, 3, 50);
        if (pr < 0 && errno == EINTR) continue;

        if (in_w >= 0 && pfds[0].revents != 0) {
            while (in_off < stdin_len) {
                ssize_t n = write(in_w, stdin_buf + in_off, (size_t)(stdin_len - in_off));
                if (n > 0) {
                    in_off += (uint64_t)n;
                } else if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
                    break;
                } else {
                    stdin_err = 1;
                    close(in_w); in_w = -1;
                    break;
                }
            }
            if (in_w >= 0 && in_off >= stdin_len) { close(in_w); in_w = -1; }
        }
        if (out_r >= 0 && pfds[1].revents != 0) {
            uint8_t tmp[8192];
            for (;;) {
                ssize_t n = read(out_r, tmp, sizeof(tmp));
                if (n > 0) {
                    if (!io_oom && dyn_buf_append(&g_dyn_bufs[out_slot], tmp, (uint64_t)n) != 0) {
                        io_oom = 1;
                    }
                } else if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
                    break;
                } else {
                    close(out_r); out_r = -1;
                    break;
                }
            }
        }
        if (err_r >= 0 && pfds[2].revents != 0) {
            uint8_t tmp[4096];
            for (;;) {
                ssize_t n = read(err_r, tmp, sizeof(tmp));
                if (n > 0) {
                    if (stream_stderr) {
                        ssize_t ignored = write(STDERR_FILENO, tmp, (size_t)n);
                        (void)ignored;
                    }
                    last_err_nl = (tmp[n - 1] == '\n');
                    err_seen += (uint64_t)n;
                    if (!io_oom && dyn_buf_append(&g_dyn_bufs[err_slot], tmp, (uint64_t)n) != 0) {
                        io_oom = 1;
                    }
                } else if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
                    break;
                } else {
                    close(err_r); err_r = -1;
                    break;
                }
            }
        }
    }

    if (stream_stderr && err_seen > 0 && last_err_nl == 0) {
        ssize_t ignored = write(STDERR_FILENO, "\n", 1);
        (void)ignored;
    }

    int exec_err = 0;
    ssize_t got;
    do {
        got = read(pexec[0], &exec_err, sizeof(exec_err));
    } while (got < 0 && errno == EINTR);
    close(pexec[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            int e = errno;
            rs_buf_free(out_slot); rs_buf_free(err_slot);
            return -e;
        }
    }
    if (got == (ssize_t)sizeof(exec_err) && exec_err != 0) {
        rs_buf_free(out_slot); rs_buf_free(err_slot);
        return -exec_err;
    }
    if (io_oom) {
        rs_buf_free(out_slot); rs_buf_free(err_slot);
        return -ENOMEM;
    }
    out_meta5[0] = g_dyn_bufs[out_slot].len;
    out_meta5[1] = g_dyn_bufs[err_slot].len;
    out_meta5[2] = stdin_err;
    out_meta5[3] = (uint64_t)out_slot;
    out_meta5[4] = (uint64_t)err_slot;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 1000 + WTERMSIG(status);
    rs_buf_free(out_slot); rs_buf_free(err_slot);
    return -EPROTO;
}

int32_t rs_exec_capture_dyn(const char *exe,
                            const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
                            const uint8_t *env_buf, uint64_t env_len, uint64_t env_n,
                            const uint8_t *stdin_buf, uint64_t stdin_len,
                            int32_t has_stdin, int32_t reset_sigs, int32_t stream_stderr,
                            uint64_t *out_meta5) {
    return exec_capture_dyn_impl(NULL, exe, args_buf, args_len, args_n, env_buf, env_len, env_n,
                                 stdin_buf, stdin_len, has_stdin, reset_sigs, stream_stderr, out_meta5);
}

int32_t rs_chroot_exec_capture_dyn(const char *root,
                                   const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
                                   const uint8_t *env_buf, uint64_t env_len, uint64_t env_n,
                                   const uint8_t *stdin_buf, uint64_t stdin_len,
                                   int32_t has_stdin, int32_t reset_sigs, int32_t stream_stderr,
                                   uint64_t *out_meta5) {
    return exec_capture_dyn_impl(root, NULL, args_buf, args_len, args_n, env_buf, env_len, env_n,
                                 stdin_buf, stdin_len, has_stdin, reset_sigs, stream_stderr, out_meta5);
}

int32_t rs_exec_capture(const char *exe,
                        const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
                        const uint8_t *env_buf, uint64_t env_len, uint64_t env_n,
                        const uint8_t *stdin_buf, uint64_t stdin_len,
                        int32_t has_stdin, int32_t reset_sigs, int32_t stream_stderr,
                        uint8_t *out_buf, uint64_t out_cap,
                        uint8_t *err_buf, uint64_t err_cap,
                        uint64_t *out_meta3) {
    uint64_t meta5[5];
    int32_t rc = rs_exec_capture_dyn(exe, args_buf, args_len, args_n, env_buf, env_len, env_n,
                                     stdin_buf, stdin_len, has_stdin, reset_sigs, stream_stderr, meta5);
    if (rc < 0) {
        out_meta3[0] = 0; out_meta3[1] = 0; out_meta3[2] = 0;
        return rc;
    }
    int32_t out_slot = (int32_t)meta5[3];
    int32_t err_slot = (int32_t)meta5[4];
    uint64_t ol = meta5[0] < out_cap ? meta5[0] : out_cap;
    uint64_t el = meta5[1] < err_cap ? meta5[1] : err_cap;
    if (ol > 0) (void)rs_buf_copy_slice(out_slot, 0, out_buf, ol);
    if (el > 0) (void)rs_buf_copy_slice(err_slot, 0, err_buf, el);
    rs_buf_free(out_slot);
    rs_buf_free(err_slot);
    out_meta3[0] = ol;
    out_meta3[1] = el;
    out_meta3[2] = meta5[2];
    return rc;
}

/* ---- Parallel native EROFS extraction ---- */

#define RS_COPY_BUF_SIZE (1024 * 1024)
#define RS_MAX_WORKERS 8
#define RS_MAX_JOBS 4

typedef struct {
    char *rel;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    struct timespec atime;
    struct timespec mtime;
} rs_dir_meta_t;

typedef struct {
    char *rel;
    char **hardlinks;
    size_t hardlink_count;
    size_t hardlink_cap;
    uint64_t size;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    struct timespec atime;
    struct timespec mtime;
} rs_file_work_t;

typedef struct {
    char *rel;
    char *target;
    uint32_t uid;
    uint32_t gid;
    struct timespec atime;
    struct timespec mtime;
} rs_sym_work_t;

typedef struct {
    char *rel;
    uint32_t mode;
    uint64_t rdev;
    uint32_t uid;
    uint32_t gid;
    struct timespec atime;
    struct timespec mtime;
} rs_special_work_t;

typedef struct {
    uint64_t dev;
    uint64_t ino;
    size_t file_idx;
} rs_hl_entry_t;

typedef struct {
    int in_use;
    char *src_root;
    char *dst_root;
    rs_dir_meta_t root_meta;
    rs_dir_meta_t *dirs;
    size_t dirs_len, dirs_cap;
    rs_file_work_t *files;
    size_t files_len, files_cap;
    rs_sym_work_t *syms;
    size_t syms_len, syms_cap;
    rs_special_work_t *specs;
    size_t specs_len, specs_cap;
    uint64_t total_entries;
    uint64_t total_bytes;

    _Atomic uint64_t done_entries;
    _Atomic uint64_t done_bytes;
    _Atomic size_t next_idx;
    _Atomic int active_workers;
    _Atomic int failed;
    _Atomic int started;
    pthread_mutex_t err_mu;
    char err_msg[1024];
    pthread_t threads[RS_MAX_WORKERS];
    int thread_count;
} rs_erofs_job_t;

static rs_erofs_job_t g_jobs[RS_MAX_JOBS];
static pthread_mutex_t g_jobs_mu = PTHREAD_MUTEX_INITIALIZER;

static void job_set_err(rs_erofs_job_t *job, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void job_set_err(rs_erofs_job_t *job, const char *fmt, ...) {
    atomic_store_explicit(&job->failed, 1, memory_order_relaxed);
    pthread_mutex_lock(&job->err_mu);
    if (job->err_msg[0] == '\0') {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(job->err_msg, sizeof(job->err_msg), fmt, ap);
        va_end(ap);
    }
    pthread_mutex_unlock(&job->err_mu);
}

static char *join_rel(const char *base, const char *rel) {
    if (!rel || rel[0] == '\0') return strdup(base);
    size_t bl = strlen(base);
    size_t rl = strlen(rel);
    int need_slash = (bl > 0 && base[bl - 1] != '/');
    char *out = (char *)malloc(bl + (size_t)need_slash + rl + 1);
    if (!out) return NULL;
    memcpy(out, base, bl);
    if (need_slash) out[bl] = '/';
    memcpy(out + bl + need_slash, rel, rl + 1);
    return out;
}

static int remove_if_symlink(const char *path, char *err_out, size_t err_cap) {
    struct stat st;
    if (lstat(path, &st) == 0) {
        if (S_ISLNK(st.st_mode) && unlink(path) != 0 && errno != ENOENT) {
            snprintf(err_out, err_cap, "removing symlink %s: %s", path, strerror(errno));
            return -1;
        }
    } else if (errno != ENOENT) {
        snprintf(err_out, err_cap, "inspecting %s: %s", path, strerror(errno));
        return -1;
    }
    return 0;
}

static int copy_xattrs(const char *src, int dst_fd, const char *dst,
                       char **names_buf, size_t *names_cap,
                       char **val_buf, size_t *val_cap,
                       char *err_out, size_t err_cap) {
    ssize_t total;
    for (;;) {
        total = llistxattr(src, *names_buf, *names_cap);
        if (total >= 0) break;
        if (errno == ERANGE) {
            ssize_t need = llistxattr(src, NULL, 0);
            if (need <= 0) return 0;
            char *nb = (char *)realloc(*names_buf, (size_t)need);
            if (!nb) { snprintf(err_out, err_cap, "llistxattr %s: out of memory", src); return -1; }
            *names_buf = nb;
            *names_cap = (size_t)need;
        } else if (errno == ENOTSUP || errno == ENOSYS) {
            return 0;
        } else {
            snprintf(err_out, err_cap, "llistxattr %s: %s", src, strerror(errno));
            return -1;
        }
    }
    size_t off = 0;
    while (off < (size_t)total) {
        const char *name = *names_buf + off;
        size_t nlen = strlen(name);
        if (nlen > 0) {
            ssize_t vlen;
            int skip = 0;
            for (;;) {
                vlen = lgetxattr(src, name, *val_buf, *val_cap);
                if (vlen >= 0) break;
                if (errno == ERANGE) {
                    ssize_t need = lgetxattr(src, name, NULL, 0);
                    if (need < 0) { skip = 1; break; }
                    char *vb = (char *)realloc(*val_buf, (size_t)need > 0 ? (size_t)need : 1);
                    if (!vb) { snprintf(err_out, err_cap, "lgetxattr %s: out of memory", src); return -1; }
                    *val_buf = vb;
                    *val_cap = (size_t)need > 0 ? (size_t)need : 1;
                } else if (errno == ENODATA || errno == ENOTSUP) {
                    skip = 1;
                    break;
                } else {
                    snprintf(err_out, err_cap, "lgetxattr %s: %s", src, strerror(errno));
                    return -1;
                }
            }
            if (!skip) {
                int rc = (dst_fd >= 0)
                    ? fsetxattr(dst_fd, name, *val_buf, (size_t)vlen, 0)
                    : lsetxattr(dst, name, *val_buf, (size_t)vlen, 0);
                if (rc != 0) {
                    snprintf(err_out, err_cap, "%s %s: %s",
                             dst_fd >= 0 ? "fsetxattr" : "lsetxattr", dst, strerror(errno));
                    return -1;
                }
            }
        }
        off += nlen + 1;
    }
    return 0;
}

static int apply_dir_meta(rs_erofs_job_t *job, const char *src, const char *dst,
                          const rs_dir_meta_t *dir,
                          char **names_buf, size_t *names_cap,
                          char **val_buf, size_t *val_cap,
                          char *err_out, size_t err_cap) {
    (void)job;
    int dfd = open(dst, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        snprintf(err_out, err_cap, "opening directory %s: %s", dst, strerror(errno));
        return -1;
    }
    if (fchown(dfd, dir->uid, dir->gid) != 0) {
        snprintf(err_out, err_cap, "fchown %s: %s", dst, strerror(errno));
        close(dfd);
        return -1;
    }
    if (fchmod(dfd, (mode_t)(dir->mode & 07777)) != 0) {
        snprintf(err_out, err_cap, "fchmod %s: %s", dst, strerror(errno));
        close(dfd);
        return -1;
    }
    if (copy_xattrs(src, dfd, dst, names_buf, names_cap, val_buf, val_cap, err_out, err_cap) != 0) {
        close(dfd);
        return -1;
    }
    struct timespec ts[2] = { dir->atime, dir->mtime };
    if (futimens(dfd, ts) != 0) {
        snprintf(err_out, err_cap, "futimens %s: %s", dst, strerror(errno));
        close(dfd);
        return -1;
    }
    close(dfd);
    return 0;
}

static int cmp_file_desc(const void *a, const void *b) {
    const rs_file_work_t *fa = (const rs_file_work_t *)a;
    const rs_file_work_t *fb = (const rs_file_work_t *)b;
    if (fa->size < fb->size) return 1;
    if (fa->size > fb->size) return -1;
    return 0;
}

static uint64_t hl_hash(uint64_t dev, uint64_t ino) {
    uint64_t h = dev * 11400714819323198485ULL ^ (ino * 14029467366897019727ULL);
    return h ^ (h >> 33);
}

static void job_free(rs_erofs_job_t *job) {
    free(job->src_root);
    free(job->dst_root);
    free(job->root_meta.rel);
    for (size_t i = 0; i < job->dirs_len; i++) free(job->dirs[i].rel);
    free(job->dirs);
    for (size_t i = 0; i < job->files_len; i++) {
        free(job->files[i].rel);
        for (size_t j = 0; j < job->files[i].hardlink_count; j++) free(job->files[i].hardlinks[j]);
        free(job->files[i].hardlinks);
    }
    free(job->files);
    for (size_t i = 0; i < job->syms_len; i++) {
        free(job->syms[i].rel);
        free(job->syms[i].target);
    }
    free(job->syms);
    for (size_t i = 0; i < job->specs_len; i++) free(job->specs[i].rel);
    free(job->specs);
    pthread_mutex_destroy(&job->err_mu);
    memset(job, 0, sizeof(*job));
}

int32_t rs_erofs_walk(const char *src_root, uint64_t *out_totals2, uint8_t *err_buf, uint64_t err_cap) {
    pthread_mutex_lock(&g_jobs_mu);
    int slot = -1;
    for (int i = 0; i < RS_MAX_JOBS; i++) {
        if (!g_jobs[i].in_use) { slot = i; break; }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&g_jobs_mu);
        snprintf((char *)err_buf, (size_t)err_cap, "too many active extraction jobs");
        return -1;
    }
    rs_erofs_job_t *job = &g_jobs[slot];
    memset(job, 0, sizeof(*job));
    job->in_use = 1;
    pthread_mutex_init(&job->err_mu, NULL);
    pthread_mutex_unlock(&g_jobs_mu);

    job->src_root = strdup(src_root);
    if (!job->src_root) {
        snprintf((char *)err_buf, (size_t)err_cap, "out of memory walking '%s'", src_root);
        job_free(job);
        return -1;
    }
    struct stat rst;
    if (lstat(src_root, &rst) != 0) {
        snprintf((char *)err_buf, (size_t)err_cap, "cannot resolve '%s': %s", src_root, strerror(errno));
        job_free(job);
        return -1;
    }
    job->root_meta.rel = strdup("");
    if (!job->root_meta.rel) {
        snprintf((char *)err_buf, (size_t)err_cap, "out of memory walking '%s'", src_root);
        job_free(job);
        return -1;
    }
    job->root_meta.mode = rst.st_mode;
    job->root_meta.uid = rst.st_uid;
    job->root_meta.gid = rst.st_gid;
    job->root_meta.atime = rst.st_atim;
    job->root_meta.mtime = rst.st_mtim;

    char **pending = (char **)malloc(sizeof(char *) * 64);
    size_t p_len = 0, p_cap = 64;
    size_t hl_cap = 1024;
    size_t hl_used = 0;
    rs_hl_entry_t *hl_map = (rs_hl_entry_t *)calloc(hl_cap, sizeof(rs_hl_entry_t));
    if (!pending || !hl_map) {
        snprintf((char *)err_buf, (size_t)err_cap, "out of memory walking '%s'", src_root);
        free(pending); free(hl_map);
        job_free(job);
        return -1;
    }
    pending[0] = strdup("");
    if (!pending[0]) {
        snprintf((char *)err_buf, (size_t)err_cap, "out of memory walking '%s'", src_root);
        free(pending); free(hl_map);
        job_free(job);
        return -1;
    }
    p_len = 1;

    while (p_len > 0) {
        char *rel_dir = pending[--p_len];
        char *abs_dir = join_rel(src_root, rel_dir);
        if (!abs_dir) {
            snprintf((char *)err_buf, (size_t)err_cap, "out of memory walking '%s'", src_root);
            free(rel_dir);
            for (size_t i = 0; i < p_len; i++) free(pending[i]);
            free(pending); free(hl_map);
            job_free(job);
            return -1;
        }
        DIR *d = opendir(abs_dir);
        if (!d) {
            snprintf((char *)err_buf, (size_t)err_cap, "cannot resolve '%s': %s", abs_dir, strerror(errno));
            free(abs_dir); free(rel_dir);
            for (size_t i = 0; i < p_len; i++) free(pending[i]);
            free(pending); free(hl_map);
            job_free(job);
            return -1;
        }
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
            char *rel = join_rel(rel_dir, ent->d_name);
            char *abs = join_rel(abs_dir, ent->d_name);
            if (!rel || !abs) {
                snprintf((char *)err_buf, (size_t)err_cap, "out of memory walking '%s'", abs_dir);
                free(abs); free(rel); closedir(d); free(abs_dir); free(rel_dir);
                for (size_t i = 0; i < p_len; i++) free(pending[i]);
                free(pending); free(hl_map);
                job_free(job);
                return -1;
            }
            struct stat st;
            if (lstat(abs, &st) != 0) {
                snprintf((char *)err_buf, (size_t)err_cap, "cannot resolve '%s': %s", abs, strerror(errno));
                free(abs); free(rel); closedir(d); free(abs_dir); free(rel_dir);
                for (size_t i = 0; i < p_len; i++) free(pending[i]);
                free(pending); free(hl_map);
                job_free(job);
                return -1;
            }
            job->total_entries++;
            if (S_ISDIR(st.st_mode)) {
                if (job->dirs_len == job->dirs_cap) {
                    size_t ncap = job->dirs_cap ? job->dirs_cap * 2 : 256;
                    rs_dir_meta_t *nd = (rs_dir_meta_t *)realloc(job->dirs, ncap * sizeof(rs_dir_meta_t));
                    if (!nd) {
                        snprintf((char *)err_buf, (size_t)err_cap, "out of memory walking '%s'", abs);
                        free(abs); free(rel); closedir(d); free(abs_dir); free(rel_dir);
                        for (size_t i = 0; i < p_len; i++) free(pending[i]);
                        free(pending); free(hl_map);
                        job_free(job);
                        return -1;
                    }
                    job->dirs = nd;
                    job->dirs_cap = ncap;
                }
                char *rel_dup = strdup(rel);
                if (!rel_dup) {
                    snprintf((char *)err_buf, (size_t)err_cap, "out of memory walking '%s'", abs);
                    free(abs); free(rel); closedir(d); free(abs_dir); free(rel_dir);
                    for (size_t i = 0; i < p_len; i++) free(pending[i]);
                    free(pending); free(hl_map);
                    job_free(job);
                    return -1;
                }
                if (p_len == p_cap) {
                    size_t ncap = p_cap * 2;
                    char **np = (char **)realloc(pending, ncap * sizeof(char *));
                    if (!np) {
                        free(rel_dup);
                        snprintf((char *)err_buf, (size_t)err_cap, "out of memory walking '%s'", abs);
                        free(abs); free(rel); closedir(d); free(abs_dir); free(rel_dir);
                        for (size_t i = 0; i < p_len; i++) free(pending[i]);
                        free(pending); free(hl_map);
                        job_free(job);
                        return -1;
                    }
                    pending = np;
                    p_cap = ncap;
                }
                rs_dir_meta_t *dm = &job->dirs[job->dirs_len++];
                dm->rel = rel_dup;
                dm->mode = st.st_mode;
                dm->uid = st.st_uid;
                dm->gid = st.st_gid;
                dm->atime = st.st_atim;
                dm->mtime = st.st_mtim;
                pending[p_len++] = rel;
                free(abs);
            } else if (S_ISREG(st.st_mode)) {
                int is_hl = 0;
                if (st.st_nlink > 1) {
                    if (hl_used * 2 >= hl_cap) {
                        size_t new_cap = hl_cap * 2;
                        rs_hl_entry_t *nm = (rs_hl_entry_t *)calloc(new_cap, sizeof(rs_hl_entry_t));
                        if (!nm) {
                            snprintf((char *)err_buf, (size_t)err_cap, "out of memory walking '%s'", abs);
                            free(abs); free(rel); closedir(d); free(abs_dir); free(rel_dir);
                            for (size_t i = 0; i < p_len; i++) free(pending[i]);
                            free(pending); free(hl_map);
                            job_free(job);
                            return -1;
                        }
                        for (size_t i = 0; i < hl_cap; i++) {
                            if (hl_map[i].ino != 0) {
                                size_t pos = hl_hash(hl_map[i].dev, hl_map[i].ino) & (new_cap - 1);
                                while (nm[pos].ino != 0) pos = (pos + 1) & (new_cap - 1);
                                nm[pos] = hl_map[i];
                            }
                        }
                        free(hl_map);
                        hl_map = nm;
                        hl_cap = new_cap;
                    }
                    size_t pos = hl_hash((uint64_t)st.st_dev, (uint64_t)st.st_ino) & (hl_cap - 1);
                    while (hl_map[pos].ino != 0) {
                        if (hl_map[pos].dev == (uint64_t)st.st_dev && hl_map[pos].ino == (uint64_t)st.st_ino) {
                            rs_file_work_t *fw = &job->files[hl_map[pos].file_idx];
                            if (fw->hardlink_count == fw->hardlink_cap) {
                                size_t ncap = fw->hardlink_cap ? fw->hardlink_cap * 2 : 4;
                                char **nh = (char **)realloc(fw->hardlinks, ncap * sizeof(char *));
                                if (!nh) {
                                    snprintf((char *)err_buf, (size_t)err_cap, "out of memory walking '%s'", abs);
                                    free(abs); free(rel); closedir(d); free(abs_dir); free(rel_dir);
                                    for (size_t i = 0; i < p_len; i++) free(pending[i]);
                                    free(pending); free(hl_map);
                                    job_free(job);
                                    return -1;
                                }
                                fw->hardlinks = nh;
                                fw->hardlink_cap = ncap;
                            }
                            fw->hardlinks[fw->hardlink_count++] = rel;
                            is_hl = 1;
                            break;
                        }
                        pos = (pos + 1) & (hl_cap - 1);
                    }
                    if (!is_hl) {
                        hl_map[pos].dev = (uint64_t)st.st_dev;
                        hl_map[pos].ino = (uint64_t)st.st_ino;
                        hl_map[pos].file_idx = job->files_len;
                        hl_used++;
                    }
                }
                if (!is_hl) {
                    if (job->files_len == job->files_cap) {
                        size_t ncap = job->files_cap ? job->files_cap * 2 : 1024;
                        rs_file_work_t *nf = (rs_file_work_t *)realloc(job->files, ncap * sizeof(rs_file_work_t));
                        if (!nf) {
                            snprintf((char *)err_buf, (size_t)err_cap, "out of memory walking '%s'", abs);
                            free(abs); free(rel); closedir(d); free(abs_dir); free(rel_dir);
                            for (size_t i = 0; i < p_len; i++) free(pending[i]);
                            free(pending); free(hl_map);
                            job_free(job);
                            return -1;
                        }
                        job->files = nf;
                        job->files_cap = ncap;
                    }
                    rs_file_work_t *fw = &job->files[job->files_len++];
                    memset(fw, 0, sizeof(*fw));
                    fw->rel = rel;
                    fw->size = (uint64_t)st.st_size;
                    fw->mode = st.st_mode;
                    fw->uid = st.st_uid;
                    fw->gid = st.st_gid;
                    fw->atime = st.st_atim;
                    fw->mtime = st.st_mtim;
                    job->total_bytes += (uint64_t)st.st_size;
                }
                free(abs);
            } else if (S_ISLNK(st.st_mode)) {
                size_t lcap = 4096;
                char *lbuf = (char *)malloc(lcap);
                if (!lbuf) {
                    snprintf((char *)err_buf, (size_t)err_cap, "out of memory walking '%s'", abs);
                    free(abs); free(rel); closedir(d); free(abs_dir); free(rel_dir);
                    for (size_t i = 0; i < p_len; i++) free(pending[i]);
                    free(pending); free(hl_map);
                    job_free(job);
                    return -1;
                }
                ssize_t lsz = -1;
                for (;;) {
                    lsz = readlink(abs, lbuf, lcap - 1);
                    if (lsz < 0) {
                        snprintf((char *)err_buf, (size_t)err_cap, "cannot resolve '%s': %s", abs, strerror(errno));
                        free(lbuf);
                        free(abs); free(rel); closedir(d); free(abs_dir); free(rel_dir);
                        for (size_t i = 0; i < p_len; i++) free(pending[i]);
                        free(pending); free(hl_map);
                        job_free(job);
                        return -1;
                    }
                    if ((size_t)lsz < lcap - 1) {
                        lbuf[lsz] = '\0';
                        break;
                    }
                    if (lcap >= 1024 * 1024) {
                        snprintf((char *)err_buf, (size_t)err_cap, "symlink target too long at '%s'", abs);
                        free(lbuf);
                        free(abs); free(rel); closedir(d); free(abs_dir); free(rel_dir);
                        for (size_t i = 0; i < p_len; i++) free(pending[i]);
                        free(pending); free(hl_map);
                        job_free(job);
                        return -1;
                    }
                    size_t next_cap = lcap * 2;
                    char *nl = (char *)realloc(lbuf, next_cap);
                    if (!nl) {
                        snprintf((char *)err_buf, (size_t)err_cap, "out of memory walking '%s'", abs);
                        free(lbuf);
                        free(abs); free(rel); closedir(d); free(abs_dir); free(rel_dir);
                        for (size_t i = 0; i < p_len; i++) free(pending[i]);
                        free(pending); free(hl_map);
                        job_free(job);
                        return -1;
                    }
                    lbuf = nl;
                    lcap = next_cap;
                }
                if (job->syms_len == job->syms_cap) {
                    size_t ncap = job->syms_cap ? job->syms_cap * 2 : 256;
                    rs_sym_work_t *ns = (rs_sym_work_t *)realloc(job->syms, ncap * sizeof(rs_sym_work_t));
                    if (!ns) {
                        snprintf((char *)err_buf, (size_t)err_cap, "out of memory walking '%s'", abs);
                        free(lbuf);
                        free(abs); free(rel); closedir(d); free(abs_dir); free(rel_dir);
                        for (size_t i = 0; i < p_len; i++) free(pending[i]);
                        free(pending); free(hl_map);
                        job_free(job);
                        return -1;
                    }
                    job->syms = ns;
                    job->syms_cap = ncap;
                }
                rs_sym_work_t *sw = &job->syms[job->syms_len++];
                sw->rel = rel;
                sw->target = lbuf;
                sw->uid = st.st_uid;
                sw->gid = st.st_gid;
                sw->atime = st.st_atim;
                sw->mtime = st.st_mtim;
                free(abs);
            } else {
                if (job->specs_len == job->specs_cap) {
                    size_t ncap = job->specs_cap ? job->specs_cap * 2 : 64;
                    rs_special_work_t *nsp = (rs_special_work_t *)realloc(job->specs, ncap * sizeof(rs_special_work_t));
                    if (!nsp) {
                        snprintf((char *)err_buf, (size_t)err_cap, "out of memory walking '%s'", abs);
                        free(abs); free(rel); closedir(d); free(abs_dir); free(rel_dir);
                        for (size_t i = 0; i < p_len; i++) free(pending[i]);
                        free(pending); free(hl_map);
                        job_free(job);
                        return -1;
                    }
                    job->specs = nsp;
                    job->specs_cap = ncap;
                }
                rs_special_work_t *sp = &job->specs[job->specs_len++];
                sp->rel = rel;
                sp->mode = st.st_mode;
                sp->rdev = (uint64_t)st.st_rdev;
                sp->uid = st.st_uid;
                sp->gid = st.st_gid;
                sp->atime = st.st_atim;
                sp->mtime = st.st_mtim;
                free(abs);
            }
        }
        closedir(d);
        free(abs_dir);
        free(rel_dir);
    }
    free(pending);
    free(hl_map);

    out_totals2[0] = job->total_entries;
    out_totals2[1] = job->total_bytes;
    return slot;
}

static _Atomic int g_cfr_enosys = 0;

static void *erofs_worker(void *arg) {
    rs_erofs_job_t *job = (rs_erofs_job_t *)arg;
    uint8_t *copy_buf = NULL;
    size_t names_cap = 4096, val_cap = 4096;
    char *names_buf = (char *)malloc(names_cap);
    char *val_buf = (char *)malloc(val_cap);
    if (!names_buf || !val_buf) {
        job_set_err(job, "out of memory allocating xattr buffers");
        free(names_buf);
        free(val_buf);
        atomic_fetch_sub_explicit(&job->active_workers, 1, memory_order_release);
        return NULL;
    }
    char err_local[512];
    err_local[0] = '\0';

    while (!atomic_load_explicit(&job->failed, memory_order_relaxed) &&
           !atomic_load_explicit(&g_stop, memory_order_relaxed)) {
        size_t idx = atomic_fetch_add_explicit(&job->next_idx, 1, memory_order_relaxed);
        if (idx >= job->files_len) break;
        const rs_file_work_t *fw = &job->files[idx];
        char *src = join_rel(job->src_root, fw->rel);
        char *dst = join_rel(job->dst_root, fw->rel);
        if (!src || !dst) {
            job_set_err(job, "out of memory building path for %s", fw->rel);
            free(src); free(dst);
            break;
        }

        int sfd = open(src, O_RDONLY | O_CLOEXEC);
        if (sfd < 0) {
            job_set_err(job, "opening %s: %s", src, strerror(errno));
            free(src); free(dst);
            break;
        }
        char rm_err[512];
        if (remove_if_symlink(dst, rm_err, sizeof(rm_err)) != 0) {
            job_set_err(job, "%s", rm_err);
            close(sfd); free(src); free(dst);
            break;
        }
        int dfd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (dfd < 0) {
            job_set_err(job, "creating %s: %s", dst, strerror(errno));
            close(sfd); free(src); free(dst);
            break;
        }

        int io_fail = 0;
        int need_rw_fallback = atomic_load_explicit(&g_cfr_enosys, memory_order_relaxed) ? 1 : 0;
        uint64_t copied = 0;
        while (!need_rw_fallback) {
            if (atomic_load_explicit(&job->failed, memory_order_relaxed) ||
                atomic_load_explicit(&g_stop, memory_order_relaxed)) {
                break;
            }
            ssize_t n = copy_file_range(sfd, NULL, dfd, NULL, RS_COPY_BUF_SIZE, 0);
            if (n > 0) {
                copied += (uint64_t)n;
                atomic_fetch_add_explicit(&job->done_bytes, (uint64_t)n, memory_order_relaxed);
                continue;
            }
            if (n == 0) {
                if (copied >= fw->size) {
                    break;
                }
                /* Short-zero guard: fall back to read/write loop cleanly. */
                need_rw_fallback = 1;
                break;
            }
            if (errno == EINTR) continue;
            if (errno == ENOSYS) {
                atomic_store_explicit(&g_cfr_enosys, 1, memory_order_relaxed);
                need_rw_fallback = 1;
                break;
            }
            if (errno == EXDEV || errno == EINVAL || errno == EOPNOTSUPP) {
                need_rw_fallback = 1;
                break;
            }
            job_set_err(job, "copying %s -> %s: %s", src, dst, strerror(errno));
            io_fail = 1;
            break;
        }
        if (need_rw_fallback && !io_fail &&
            !atomic_load_explicit(&job->failed, memory_order_relaxed) &&
            !atomic_load_explicit(&g_stop, memory_order_relaxed)) {
            if (copied > 0) {
                atomic_fetch_sub_explicit(&job->done_bytes, copied, memory_order_relaxed);
                if (lseek(sfd, 0, SEEK_SET) < 0 || lseek(dfd, 0, SEEK_SET) < 0 || ftruncate(dfd, 0) != 0) {
                    job_set_err(job, "resetting %s after copy_file_range fallback: %s", dst, strerror(errno));
                    io_fail = 1;
                }
            }
            if (!io_fail && !copy_buf) {
                copy_buf = (uint8_t *)malloc(RS_COPY_BUF_SIZE);
                if (!copy_buf) {
                    job_set_err(job, "out of memory allocating copy buffer");
                    io_fail = 1;
                }
            }
            while (!io_fail) {
                if (atomic_load_explicit(&job->failed, memory_order_relaxed) ||
                    atomic_load_explicit(&g_stop, memory_order_relaxed)) {
                    break;
                }
                ssize_t n = read(sfd, copy_buf, RS_COPY_BUF_SIZE);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    job_set_err(job, "reading %s: %s", src, strerror(errno));
                    io_fail = 1;
                    break;
                }
                if (n == 0) break;
                size_t off = 0;
                while (off < (size_t)n) {
                    ssize_t w = write(dfd, copy_buf + off, (size_t)n - off);
                    if (w < 0) {
                        if (errno == EINTR) continue;
                        job_set_err(job, "writing %s: %s", dst, strerror(errno));
                        io_fail = 1;
                        break;
                    }
                    off += (size_t)w;
                }
                if (io_fail) break;
                atomic_fetch_add_explicit(&job->done_bytes, (uint64_t)n, memory_order_relaxed);
            }
        }
        close(sfd);
        if (io_fail || atomic_load_explicit(&job->failed, memory_order_relaxed) ||
            atomic_load_explicit(&g_stop, memory_order_relaxed)) {
            close(dfd); free(src); free(dst);
            break;
        }
        if (fchown(dfd, fw->uid, fw->gid) != 0) {
            job_set_err(job, "fchown %s: %s", dst, strerror(errno));
            close(dfd); free(src); free(dst);
            break;
        }
        if (fchmod(dfd, (mode_t)(fw->mode & 07777)) != 0) {
            job_set_err(job, "fchmod %s: %s", dst, strerror(errno));
            close(dfd); free(src); free(dst);
            break;
        }
        if (copy_xattrs(src, dfd, dst, &names_buf, &names_cap, &val_buf, &val_cap, err_local, sizeof(err_local)) != 0) {
            job_set_err(job, "%s", err_local);
            close(dfd); free(src); free(dst);
            break;
        }
        struct timespec ts[2] = { fw->atime, fw->mtime };
        if (futimens(dfd, ts) != 0) {
            job_set_err(job, "futimens %s: %s", dst, strerror(errno));
            close(dfd); free(src); free(dst);
            break;
        }
        close(dfd);

        int hl_fail = 0;
        for (size_t h = 0; h < fw->hardlink_count; h++) {
            char *ldst = join_rel(job->dst_root, fw->hardlinks[h]);
            if (!ldst) {
                job_set_err(job, "out of memory building hardlink path %s", fw->hardlinks[h]);
                hl_fail = 1;
                break;
            }
            struct stat lst;
            if (lstat(ldst, &lst) == 0) (void)unlink(ldst);
            if (link(dst, ldst) != 0) {
                job_set_err(job, "hardlink %s -> %s: %s", ldst, dst, strerror(errno));
                free(ldst);
                hl_fail = 1;
                break;
            }
            free(ldst);
        }
        free(src); free(dst);
        if (hl_fail) break;
        atomic_fetch_add_explicit(&job->done_entries, 1ULL + (uint64_t)fw->hardlink_count, memory_order_relaxed);
    }

    free(copy_buf);
    free(names_buf);
    free(val_buf);
    atomic_fetch_sub_explicit(&job->active_workers, 1, memory_order_release);
    return NULL;
}

int32_t rs_erofs_start(int32_t job_id, const char *dst_root, uint8_t *err_buf, uint64_t err_cap) {
    if (job_id < 0 || job_id >= RS_MAX_JOBS || !g_jobs[job_id].in_use) {
        snprintf((char *)err_buf, (size_t)err_cap, "invalid extraction job");
        return -1;
    }
    rs_erofs_job_t *job = &g_jobs[job_id];
    job->dst_root = strdup(dst_root);
    if (!job->dst_root) {
        snprintf((char *)err_buf, (size_t)err_cap, "out of memory starting extraction");
        return -1;
    }

    for (size_t i = 0; i < job->dirs_len; i++) {
        if (atomic_load_explicit(&g_stop, memory_order_relaxed)) {
            snprintf((char *)err_buf, (size_t)err_cap, "interrupted; the target holds only part of the system");
            return -1;
        }
        char *dst = join_rel(dst_root, job->dirs[i].rel);
        if (!dst) {
            snprintf((char *)err_buf, (size_t)err_cap, "out of memory creating directory");
            return -1;
        }
        char rm_err[512];
        if (remove_if_symlink(dst, rm_err, sizeof(rm_err)) != 0) {
            snprintf((char *)err_buf, (size_t)err_cap, "%s", rm_err);
            free(dst);
            return -1;
        }
        if (mkdir(dst, 0755) != 0 && errno != EEXIST) {
            snprintf((char *)err_buf, (size_t)err_cap, "creating directory %s: %s", dst, strerror(errno));
            free(dst);
            return -1;
        }
        free(dst);
        atomic_fetch_add_explicit(&job->done_entries, 1, memory_order_relaxed);
    }
    for (size_t i = 0; i < job->syms_len; i++) {
        if (atomic_load_explicit(&g_stop, memory_order_relaxed)) {
            snprintf((char *)err_buf, (size_t)err_cap, "interrupted; the target holds only part of the system");
            return -1;
        }
        const rs_sym_work_t *sw = &job->syms[i];
        char *dst = join_rel(dst_root, sw->rel);
        if (!dst) {
            snprintf((char *)err_buf, (size_t)err_cap, "out of memory creating symlink");
            return -1;
        }
        struct stat st;
        if (lstat(dst, &st) == 0) (void)unlink(dst);
        if (symlink(sw->target, dst) != 0) {
            snprintf((char *)err_buf, (size_t)err_cap, "symlink %s -> %s: %s", dst, sw->target, strerror(errno));
            free(dst);
            return -1;
        }
        if (lchown(dst, sw->uid, sw->gid) != 0) {
            snprintf((char *)err_buf, (size_t)err_cap, "lchown %s: %s", dst, strerror(errno));
            free(dst);
            return -1;
        }
        struct timespec ts[2] = { sw->atime, sw->mtime };
        if (utimensat(AT_FDCWD, dst, ts, AT_SYMLINK_NOFOLLOW) != 0) {
            snprintf((char *)err_buf, (size_t)err_cap, "utimensat %s: %s", dst, strerror(errno));
            free(dst);
            return -1;
        }
        free(dst);
        atomic_fetch_add_explicit(&job->done_entries, 1, memory_order_relaxed);
    }
    size_t sp_ncap = 4096, sp_vcap = 4096;
    char *sp_nbuf = (char *)malloc(sp_ncap);
    char *sp_vbuf = (char *)malloc(sp_vcap);
    if (!sp_nbuf || !sp_vbuf) {
        free(sp_nbuf); free(sp_vbuf);
        snprintf((char *)err_buf, (size_t)err_cap, "out of memory allocating xattr buffers");
        return -1;
    }
    for (size_t i = 0; i < job->specs_len; i++) {
        if (atomic_load_explicit(&g_stop, memory_order_relaxed)) {
            free(sp_nbuf); free(sp_vbuf);
            snprintf((char *)err_buf, (size_t)err_cap, "interrupted; the target holds only part of the system");
            return -1;
        }
        const rs_special_work_t *sp = &job->specs[i];
        char *src = join_rel(job->src_root, sp->rel);
        char *dst = join_rel(dst_root, sp->rel);
        if (!src || !dst) {
            free(src); free(dst); free(sp_nbuf); free(sp_vbuf);
            snprintf((char *)err_buf, (size_t)err_cap, "out of memory creating special file");
            return -1;
        }
        struct stat st;
        if (lstat(dst, &st) == 0) (void)unlink(dst);
        if (mknod(dst, (mode_t)sp->mode, (dev_t)sp->rdev) != 0) {
            snprintf((char *)err_buf, (size_t)err_cap, "mknod %s: %s", dst, strerror(errno));
            free(src); free(dst); free(sp_nbuf); free(sp_vbuf);
            return -1;
        }
        if (lchown(dst, sp->uid, sp->gid) != 0) {
            snprintf((char *)err_buf, (size_t)err_cap, "lchown %s: %s", dst, strerror(errno));
            free(src); free(dst); free(sp_nbuf); free(sp_vbuf);
            return -1;
        }
        if (chmod(dst, (mode_t)(sp->mode & 07777)) != 0) {
            snprintf((char *)err_buf, (size_t)err_cap, "chmod %s: %s", dst, strerror(errno));
            free(src); free(dst); free(sp_nbuf); free(sp_vbuf);
            return -1;
        }
        if (copy_xattrs(src, -1, dst, &sp_nbuf, &sp_ncap, &sp_vbuf, &sp_vcap, (char *)err_buf, (size_t)err_cap) != 0) {
            free(src); free(dst); free(sp_nbuf); free(sp_vbuf);
            return -1;
        }
        struct timespec ts[2] = { sp->atime, sp->mtime };
        if (utimensat(AT_FDCWD, dst, ts, AT_SYMLINK_NOFOLLOW) != 0) {
            snprintf((char *)err_buf, (size_t)err_cap, "utimensat %s: %s", dst, strerror(errno));
            free(src); free(dst); free(sp_nbuf); free(sp_vbuf);
            return -1;
        }
        free(src); free(dst);
        atomic_fetch_add_explicit(&job->done_entries, 1, memory_order_relaxed);
    }
    free(sp_nbuf); free(sp_vbuf);

    if (job->files_len > 1) {
        qsort(job->files, job->files_len, sizeof(rs_file_work_t), cmp_file_desc);
    }
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    int workers = ncpu > 0 ? (int)ncpu : 4;
    if (workers < 1) workers = 1;
    if (workers > RS_MAX_WORKERS) workers = RS_MAX_WORKERS;
    if (job->files_len > 0 && (size_t)workers > job->files_len) workers = (int)job->files_len;
    if (job->files_len == 0) workers = 0;

    job->thread_count = workers;
    atomic_store_explicit(&job->active_workers, workers, memory_order_release);
    atomic_store_explicit(&job->started, 1, memory_order_release);
    for (int i = 0; i < workers; i++) {
        if (pthread_create(&job->threads[i], NULL, erofs_worker, job) != 0) {
            atomic_fetch_sub_explicit(&job->active_workers, 1, memory_order_release);
            job_set_err(job, "pthread_create: %s", strerror(errno));
            job->thread_count = i;
            break;
        }
    }
    return 0;
}

int32_t rs_erofs_poll(int32_t job_id, uint64_t *out2) {
    if (job_id < 0 || job_id >= RS_MAX_JOBS || !g_jobs[job_id].in_use) return -1;
    rs_erofs_job_t *job = &g_jobs[job_id];
    out2[0] = atomic_load_explicit(&job->done_entries, memory_order_relaxed);
    out2[1] = atomic_load_explicit(&job->done_bytes, memory_order_relaxed);
    int active = atomic_load_explicit(&job->active_workers, memory_order_acquire);
    return active > 0 ? 0 : 1;
}

int32_t rs_erofs_finish(int32_t job_id, uint64_t *out2, uint8_t *err_buf, uint64_t err_cap) {
    if (job_id < 0 || job_id >= RS_MAX_JOBS || !g_jobs[job_id].in_use) {
        snprintf((char *)err_buf, (size_t)err_cap, "invalid extraction job");
        return -1;
    }
    rs_erofs_job_t *job = &g_jobs[job_id];
    for (int i = 0; i < job->thread_count; i++) {
        pthread_join(job->threads[i], NULL);
    }
    out2[0] = atomic_load_explicit(&job->done_entries, memory_order_relaxed);
    out2[1] = atomic_load_explicit(&job->done_bytes, memory_order_relaxed);

    if (atomic_load_explicit(&job->failed, memory_order_relaxed)) {
        snprintf((char *)err_buf, (size_t)err_cap, "%s", job->err_msg[0] ? job->err_msg : "extraction failed");
        job_free(job);
        return -1;
    }
    if (atomic_load_explicit(&g_stop, memory_order_relaxed)) {
        snprintf((char *)err_buf, (size_t)err_cap, "interrupted; the target holds only part of the system");
        job_free(job);
        return -1;
    }
    if (atomic_load_explicit(&job->started, memory_order_relaxed)) {
        size_t names_cap = 4096, val_cap = 4096;
        char *names_buf = (char *)malloc(names_cap);
        char *val_buf = (char *)malloc(val_cap);
        if (!names_buf || !val_buf) {
            snprintf((char *)err_buf, (size_t)err_cap, "out of memory allocating xattr buffers");
            free(names_buf); free(val_buf);
            job_free(job);
            return -1;
        }
        for (size_t i = job->dirs_len; i > 0; i--) {
            const rs_dir_meta_t *dm = &job->dirs[i - 1];
            char *src = join_rel(job->src_root, dm->rel);
            char *dst = join_rel(job->dst_root, dm->rel);
            if (!src || !dst) {
                snprintf((char *)err_buf, (size_t)err_cap, "out of memory finalizing directory metadata");
                free(src); free(dst); free(names_buf); free(val_buf);
                job_free(job);
                return -1;
            }
            int fat = rs_statfs_is_fat(dst);
            if (fat < 0) {
                snprintf((char *)err_buf, (size_t)err_cap, "statfs %s: %s", dst, strerror(-fat));
                free(src); free(dst); free(names_buf); free(val_buf);
                job_free(job);
                return -1;
            }
            if (fat == 0) {
                if (apply_dir_meta(job, src, dst, dm, &names_buf, &names_cap, &val_buf, &val_cap, (char *)err_buf, (size_t)err_cap) != 0) {
                    free(src); free(dst); free(names_buf); free(val_buf);
                    job_free(job);
                    return -1;
                }
            }
            free(src); free(dst);
        }
        if (apply_dir_meta(job, job->src_root, job->dst_root, &job->root_meta,
                           &names_buf, &names_cap, &val_buf, &val_cap, (char *)err_buf, (size_t)err_cap) != 0) {
            free(names_buf); free(val_buf);
            job_free(job);
            return -1;
        }
        free(names_buf); free(val_buf);
    }
    job_free(job);
    return 0;
}

void rs_erofs_abort(int32_t job_id) {
    if (job_id < 0 || job_id >= RS_MAX_JOBS || !g_jobs[job_id].in_use) return;
    rs_erofs_job_t *job = &g_jobs[job_id];
    atomic_store_explicit(&job->failed, 1, memory_order_relaxed);
    for (int i = 0; i < job->thread_count; i++) {
        pthread_join(job->threads[i], NULL);
    }
    job_free(job);
}

int32_t rs_getcwd(uint8_t *out_buf, uint64_t out_cap) {
    if (!out_buf || out_cap == 0) return -EINVAL;
    if (!getcwd((char *)out_buf, (size_t)out_cap)) {
        return -errno;
    }
    return (int32_t)strlen((const char *)out_buf);
}
