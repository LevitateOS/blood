/*
 * Thin Linux syscall/ABI shim for blood/boot (boot and init-boot).
 * Equivalent to Rust's `libc` crate: zero business logic, only syscalls,
 * ioctl/statfs/statvfs/xattr/mount/reboot wrappers, signal self-pipe +
 * inotify wake, and subprocess orchestration.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/random.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#ifndef FS_IMMUTABLE_FL
#define FS_IMMUTABLE_FL 0x10
#endif
#ifndef FS_IOC_GETFLAGS
#define FS_IOC_GETFLAGS _IOR('f', 1, long)
#endif
#ifndef FS_IOC_SETFLAGS
#define FS_IOC_SETFLAGS _IOW('f', 2, long)
#endif
#ifndef BLKROSET
#define BLKROSET _IO(0x12, 93)
#endif

static uint64_t rb_mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

int32_t rb_getpid(void) { return (int32_t)getpid(); }
uint32_t rb_geteuid(void) { return (uint32_t)geteuid(); }
int32_t rb_errno(void) { return errno; }

int32_t rb_open(const char *path, int32_t flags, uint32_t mode) {
    return open(path, flags, (mode_t)mode);
}

int32_t rb_open_noctty(const char *path) {
    return open(path, O_RDWR | O_NOCTTY | O_CLOEXEC);
}

int32_t rb_close(int32_t fd) { return close(fd); }

int64_t rb_read(int32_t fd, uint8_t *buf, uint64_t len) {
    return (int64_t)read(fd, buf, (size_t)len);
}

int64_t rb_write(int32_t fd, const uint8_t *buf, uint64_t len) {
    ssize_t n;
    do {
        n = write(fd, buf, (size_t)len);
    } while (n < 0 && errno == EINTR);
    return (int64_t)n;
}

void rb_ensure_stdio_null(void) {
    int need = 0;
    for (int fd = 0; fd <= 2; fd++) {
        if (fcntl(fd, F_GETFD) < 0 && errno == EBADF) {
            need = 1;
            break;
        }
    }
    if (!need) return;
    int null_fd = open("/dev/null", O_RDWR);
    if (null_fd < 0) return;
    for (int fd = 0; fd <= 2; fd++) {
        if (fcntl(fd, F_GETFD) < 0 && errno == EBADF) {
            dup2(null_fd, fd);
        }
    }
    if (null_fd > 2) close(null_fd);
}

int32_t rb_dup2(int32_t oldfd, int32_t newfd) { return dup2(oldfd, newfd); }
int32_t rb_fsync(int32_t fd) { return fsync(fd); }
void rb_sync(void) { sync(); }

int32_t rb_syncfs_path(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    int rc = syncfs(fd);
    int e = errno;
    close(fd);
    return rc == 0 ? 0 : -e;
}

void rb_sleep_ms(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000U;
    ts.tv_nsec = (long)(ms % 1000U) * 1000000L;
    nanosleep(&ts, NULL);
}

uint64_t rb_now_ms(void) { return rb_mono_ms(); }
int32_t rb_kill(int32_t pid, int32_t sig) { return kill((pid_t)pid, sig); }
int32_t rb_chdir(const char *path) { return chdir(path) == 0 ? 0 : -errno; }
int32_t rb_chroot(const char *path) { return chroot(path) == 0 ? 0 : -errno; }
int32_t rb_unlink(const char *path) { return unlink(path) == 0 ? 0 : -errno; }
int32_t rb_rmdir(const char *path) { return rmdir(path) == 0 ? 0 : -errno; }
int32_t rb_rename(const char *oldp, const char *newp) { return rename(oldp, newp) == 0 ? 0 : -errno; }
int32_t rb_mkdir(const char *path, uint32_t mode) { return mkdir(path, (mode_t)mode) == 0 ? 0 : -errno; }
int32_t rb_chmod(const char *path, uint32_t mode) { return chmod(path, (mode_t)mode) == 0 ? 0 : -errno; }
int32_t rb_fchmod(int32_t fd, uint32_t mode) { return fchmod(fd, (mode_t)mode) == 0 ? 0 : -errno; }
int32_t rb_chown(const char *path, uint32_t uid, uint32_t gid) {
    return chown(path, (uid_t)uid, (gid_t)gid) == 0 ? 0 : -errno;
}

/* Returns: 0 missing/err, 1 file, 2 dir, 3 symlink, 4 block, 5 char, 6 other */
int32_t rb_lstat_kind(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return 0;
    if (S_ISREG(st.st_mode)) return 1;
    if (S_ISDIR(st.st_mode)) return 2;
    if (S_ISLNK(st.st_mode)) return 3;
    if (S_ISBLK(st.st_mode)) return 4;
    if (S_ISCHR(st.st_mode)) return 5;
    return 6;
}

int32_t rb_stat_kind(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    if (S_ISREG(st.st_mode)) return 1;
    if (S_ISDIR(st.st_mode)) return 2;
    if (S_ISLNK(st.st_mode)) return 3;
    if (S_ISBLK(st.st_mode)) return 4;
    if (S_ISCHR(st.st_mode)) return 5;
    return 6;
}

int32_t rb_stat_is_exec_file(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return (S_ISREG(st.st_mode) && (st.st_mode & 0111) != 0) ? 1 : 0;
}

int32_t rb_stat_meta(const char *path, uint64_t *out4) {
    struct stat st;
    if (stat(path, &st) != 0) return -errno;
    out4[0] = (uint64_t)st.st_uid;
    out4[1] = (uint64_t)st.st_gid;
    out4[2] = (uint64_t)(st.st_mode & 07777);
    out4[3] = (uint64_t)st.st_size;
    return 0;
}

int32_t rb_stat_dev(const char *path, uint64_t *out_dev) {
    struct stat st;
    if (stat(path, &st) != 0) return -errno;
    out_dev[0] = (uint64_t)st.st_dev;
    return 0;
}

int32_t rb_lstat_dev(const char *path, uint64_t *out_dev) {
    struct stat st;
    if (lstat(path, &st) != 0) return -errno;
    out_dev[0] = (uint64_t)st.st_dev;
    return 0;
}

int32_t rb_stat_rdev(const char *path, uint64_t *out_rdev) {
    struct stat st;
    if (stat(path, &st) != 0) return -errno;
    if (!S_ISBLK(st.st_mode)) return -EINVAL;
    out_rdev[0] = (uint64_t)st.st_rdev;
    return 0;
}

int32_t rb_realpath(const char *path, uint8_t *buf, uint64_t cap) {
    char *r = realpath(path, NULL);
    if (!r) return -errno;
    size_t len = strlen(r);
    if (len > cap) {
        free(r);
        return -ENAMETOOLONG;
    }
    memcpy(buf, r, len);
    free(r);
    return (int32_t)len;
}

int32_t rb_statvfs_rdonly(const char *dir) {
    struct statvfs st;
    if (statvfs(dir, &st) != 0) return -errno;
    return (st.f_flag & ST_RDONLY) != 0 ? 1 : 0;
}

int32_t rb_statvfs_free(const char *path, uint64_t *out_bytes) {
    struct statvfs st;
    if (statvfs(path, &st) != 0) return -errno;
    out_bytes[0] = (uint64_t)st.f_bavail * (uint64_t)st.f_frsize;
    return 0;
}

int32_t rb_statfs_type(const char *path, uint64_t *out_type) {
    struct statfs st;
    if (statfs(path, &st) != 0) return -errno;
    out_type[0] = (uint64_t)st.f_type;
    return 0;
}

#define RB_EFIVARFS_MAGIC 0xde5e81e4LL

int32_t rb_getrandom(uint8_t *buf, uint64_t len) {
    size_t got = 0;
    while (got < (size_t)len) {
        ssize_t n = getrandom(buf + got, (size_t)len - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) return -EIO;
        got += (size_t)n;
    }
    return 0;
}

int32_t rb_clear_immutable(const char *path) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct statfs sfs;
    if (fstatfs(fd, &sfs) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    if ((int64_t)sfs.f_type != RB_EFIVARFS_MAGIC) {
        close(fd);
        return -EINVAL;
    }
    int flags = 0;
    while (ioctl(fd, FS_IOC_GETFLAGS, &flags) != 0) {
        if (errno == EINTR) continue;
        int e = errno;
        close(fd);
        return -e;
    }
    if ((flags & FS_IMMUTABLE_FL) != 0) {
        flags &= ~FS_IMMUTABLE_FL;
        while (ioctl(fd, FS_IOC_SETFLAGS, &flags) != 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            return -e;
        }
    }
    close(fd);
    return 0;
}

int32_t rb_write_efivar(const char *path, const uint8_t *data, uint64_t len) {
    /* efivarfs replaces a variable with each complete write; never truncate. */
    int fd = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    struct statfs sfs;
    if (fstatfs(fd, &sfs) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    if ((int64_t)sfs.f_type != RB_EFIVARFS_MAGIC) {
        close(fd);
        return -EINVAL;
    }
    ssize_t n;
    do {
        n = write(fd, data, (size_t)len);
    } while (n < 0 && errno == EINTR);
    int e = errno;
    close(fd);
    if (n < 0) return -e;
    if ((uint64_t)n != len) return -EIO;
    return 0;
}

int32_t rb_write_file_nofollow(const char *path, const uint8_t *data, uint64_t len) {
    struct stat lst;
    if (lstat(path, &lst) == 0 && S_ISLNK(lst.st_mode)) {
        return -ELOOP;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    size_t off = 0;
    while (off < (size_t)len) {
        ssize_t n = write(fd, data + off, (size_t)len - off);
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
        off += (size_t)n;
    }
    if (close(fd) != 0) return -errno;
    return 0;
}

int32_t rb_write_new_account_file(const char *dst, const uint8_t *data, uint64_t len,
                                  uint32_t mode, uint32_t uid, uint32_t gid) {
    int fd = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -errno;
    size_t off = 0;
    while (off < (size_t)len) {
        ssize_t n = write(fd, data + off, (size_t)len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            unlink(dst);
            return -e;
        }
        if (n == 0) {
            close(fd);
            unlink(dst);
            return -EIO;
        }
        off += (size_t)n;
    }
    if (fchown(fd, (uid_t)uid, (gid_t)gid) != 0) {
        int e = errno;
        close(fd);
        unlink(dst);
        return -e;
    }
    if (fchmod(fd, (mode_t)(mode & 07777U)) != 0) {
        int e = errno;
        close(fd);
        unlink(dst);
        return -e;
    }
    if (close(fd) != 0) {
        int e = errno;
        unlink(dst);
        return -e;
    }
    return 0;
}

int32_t rb_write_durable_file(const char *tmp, const uint8_t *data, uint64_t len, int32_t mode) {
    mode_t create_mode = mode >= 0 ? (mode_t)mode : 0666;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, create_mode);
    if (fd < 0) return -errno;
    size_t off = 0;
    while (off < (size_t)len) {
        ssize_t n = write(fd, data + off, (size_t)len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            unlink(tmp);
            return -e;
        }
        off += (size_t)n;
    }
    if (mode >= 0 && fchmod(fd, (mode_t)mode) != 0) {
        int e = errno;
        close(fd);
        unlink(tmp);
        return -e;
    }
    if (fsync(fd) != 0) {
        int e = errno;
        close(fd);
        unlink(tmp);
        return -e;
    }
    if (close(fd) != 0) {
        int e = errno;
        unlink(tmp);
        return -e;
    }
    return 0;
}

int32_t rb_sync_path(const char *path) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    int rc = fsync(fd);
    int e = errno;
    close(fd);
    return rc == 0 ? 0 : -e;
}

int32_t rb_sync_dir(const char *dir) {
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return -errno;
    int rc = fsync(fd);
    int e = errno;
    close(fd);
    return rc == 0 ? 0 : -e;
}

int32_t rb_read_exact_head(const char *path, uint8_t *buf, uint64_t len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t off = 0;
    while (off < (size_t)len) {
        ssize_t n = read(fd, buf + off, (size_t)len - off);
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
        off += (size_t)n;
    }
    close(fd);
    return 0;
}

int32_t rb_blk_set_ro(const char *dev, int32_t ro) {
    int fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    int val = ro ? 1 : 0;
    int rc = ioctl(fd, BLKROSET, &val);
    int e = errno;
    close(fd);
    return rc == 0 ? 0 : -e;
}

int32_t rb_finit_module(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    long rc = syscall(SYS_finit_module, fd, "", 0);
    int e = errno;
    close(fd);
    return rc == 0 ? 0 : -e;
}

int32_t rb_mount(const char *src, const char *tgt, const char *fstype, uint64_t flags, const char *data) {
    const void *dptr = (data && data[0] != '\0') ? (const void *)data : NULL;
    if (mount(src, tgt, fstype, (unsigned long)flags, dptr) != 0) return -errno;
    return 0;
}

int32_t rb_umount(const char *tgt) { return umount(tgt) == 0 ? 0 : -errno; }
int32_t rb_umount2(const char *tgt, int32_t flags) { return umount2(tgt, flags) == 0 ? 0 : -errno; }

int32_t rb_reboot(int32_t cmd) { return reboot(cmd) == 0 ? 0 : -errno; }

int32_t rb_uname_release(uint8_t *buf, uint64_t cap) {
    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    if (uname(&uts) != 0) return -errno;
    size_t len = strlen(uts.release);
    if (len > cap) len = (size_t)cap;
    memcpy(buf, uts.release, len);
    return (int32_t)len;
}

int32_t rb_lremovexattr(const char *path, const char *name) {
    if (lremovexattr(path, name) != 0) return -errno;
    return 0;
}

int32_t rb_copy_xattrs(const char *src, const char *dst) {
    ssize_t list_len = llistxattr(src, NULL, 0);
    if (list_len < 0) return -errno;
    if (list_len > 0) {
        char *names = (char *)malloc((size_t)list_len);
        if (!names) return -ENOMEM;
        ssize_t got = llistxattr(src, names, (size_t)list_len);
        if (got < 0) {
            int e = errno;
            free(names);
            return -e;
        }
        size_t off = 0;
        while (off < (size_t)got) {
            const char *name = names + off;
            size_t nlen = strlen(name);
            ssize_t vlen = lgetxattr(src, name, NULL, 0);
            if (vlen < 0) {
                int e = errno;
                free(names);
                return -e;
            }
            uint8_t *val = vlen > 0 ? (uint8_t *)malloc((size_t)vlen) : NULL;
            if (vlen > 0 && !val) {
                free(names);
                return -ENOMEM;
            }
            ssize_t vgot = vlen > 0 ? lgetxattr(src, name, val, (size_t)vlen) : 0;
            if (vgot < 0) {
                int e = errno;
                free(val);
                free(names);
                return -e;
            }
            if (lsetxattr(dst, name, val, (size_t)vgot, 0) != 0) {
                int e = errno;
                free(val);
                free(names);
                return -e;
            }
            free(val);
            off += nlen + 1;
        }
        free(names);
    }
    struct stat st;
    if (lstat(src, &st) != 0) return -errno;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(src);
        if (!d) return -errno;
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
            size_t sl = strlen(src) + 2 + strlen(ent->d_name);
            size_t dl = strlen(dst) + 2 + strlen(ent->d_name);
            char *sp = (char *)malloc(sl);
            char *dp = (char *)malloc(dl);
            if (!sp || !dp) {
                free(sp);
                free(dp);
                closedir(d);
                return -ENOMEM;
            }
            snprintf(sp, sl, "%s/%s", src, ent->d_name);
            snprintf(dp, dl, "%s/%s", dst, ent->d_name);
            int rc = rb_copy_xattrs(sp, dp);
            free(sp);
            free(dp);
            if (rc != 0) {
                closedir(d);
                return rc;
            }
        }
        closedir(d);
    }
    return 0;
}

/* Signal self-pipe + optional inotify watch for `boot refresh --after-boot`. */
static int g_wake_r = -1;
static _Atomic int g_wake_w = -1;
static int g_wake_inotify = -1;
static int g_wake_parent = 0;

static void rb_on_shutdown_signal(int sig) {
    (void)sig;
    int fd = atomic_load_explicit(&g_wake_w, memory_order_acquire);
    if (fd >= 0) {
        uint8_t b = 1;
        (void)write(fd, &b, 1);
    }
}

int32_t rb_wake_init(void) {
    int fds[2];
    if (pipe2(fds, O_CLOEXEC | O_NONBLOCK) != 0) return -1;
    g_wake_r = fds[0];
    atomic_store_explicit(&g_wake_w, fds[1], memory_order_release);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = rb_on_shutdown_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ifd >= 0) {
        int wd = inotify_add_watch(ifd, "/run/recab", IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE);
        if (wd >= 0) {
            g_wake_inotify = ifd;
            g_wake_parent = 0;
        } else if (inotify_add_watch(ifd, "/run", IN_CREATE | IN_MOVED_TO) >= 0) {
            g_wake_inotify = ifd;
            g_wake_parent = 1;
        } else {
            close(ifd);
            g_wake_inotify = -1;
            g_wake_parent = 0;
        }
    }
    return 0;
}

/* Returns 1 if shutdown signal arrived, 0 on timeout or /run/recab change. */
int32_t rb_wake_wait(uint32_t timeout_ms) {
    if (g_wake_r < 0) {
        rb_sleep_ms(timeout_ms);
        return 0;
    }
    struct pollfd pfds[2];
    pfds[0].fd = g_wake_r;
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    pfds[1].fd = g_wake_inotify;
    pfds[1].events = POLLIN;
    pfds[1].revents = 0;
    nfds_t nfds = g_wake_inotify >= 0 ? 2 : 1;
    int ms = timeout_ms > 2147483647U ? 2147483647 : (int)timeout_ms;
    int rc = poll(pfds, nfds, ms);
    if (rc > 0 && (pfds[0].revents & POLLIN) != 0) return 1;
    if (rc > 0 && nfds == 2 && (pfds[1].revents & POLLIN) != 0) {
        uint8_t drain[512];
        while (read(g_wake_inotify, drain, sizeof(drain)) > 0) {}
        if (g_wake_parent && inotify_add_watch(g_wake_inotify, "/run/recab", IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE) >= 0) {
            g_wake_parent = 0;
        }
    }
    return 0;
}

void rb_wake_close(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_DFL;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    int wfd = atomic_exchange_explicit(&g_wake_w, -1, memory_order_acq_rel);
    if (wfd >= 0) close(wfd);
    if (g_wake_r >= 0) { close(g_wake_r); g_wake_r = -1; }
    if (g_wake_inotify >= 0) { close(g_wake_inotify); g_wake_inotify = -1; }
    g_wake_parent = 0;
}

static char **rb_unpack_argv(const uint8_t *args_buf, uint64_t args_len, uint64_t args_n) {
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

static int g_kmsg_fd = -1;

int32_t rb_kmsg_write(const uint8_t *buf, uint64_t len) {
    /*
     * Open and close /dev/kmsg per line to avoid Linux's 10-line/5s single-fd
     * ratelimit. Keep one idle fd opened once as fallback for after MS_MOVE.
     */
    int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    int opened_fresh = 0;
    if (fd >= 0) {
        opened_fresh = 1;
        if (g_kmsg_fd < 0) {
            g_kmsg_fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
        }
    } else {
        if (g_kmsg_fd < 0) return -1;
        fd = g_kmsg_fd;
    }
    int rc = 0;
    size_t off = 0;
    while (off < (size_t)len) {
        ssize_t n = write(fd, buf + off, (size_t)len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            rc = -1;
            break;
        }
        if (n == 0) {
            rc = -1;
            break;
        }
        off += (size_t)n;
    }
    if (opened_fresh) {
        close(fd);
    }
    return rc;
}

void rb_kmsg_close(void) {
    if (g_kmsg_fd >= 0) {
        close(g_kmsg_fd);
        g_kmsg_fd = -1;
    }
}

static int32_t rb_decode_wait_status(int st) {
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    if (WIFSIGNALED(st)) return 128 + WTERMSIG(st);
    return -1;
}

static void rb_send_exec_err(int fd, int err) {
    ssize_t ignored = write(fd, &err, sizeof(err));
    (void)ignored;
}

static int rb_recv_exec_err(int fd, int *out_err) {
    int child_err = 0;
    ssize_t rn;
    do {
        rn = read(fd, &child_err, sizeof(child_err));
    } while (rn < 0 && errno == EINTR);
    if (rn == (ssize_t)sizeof(child_err)) {
        *out_err = child_err;
        return 1;
    }
    return 0;
}

static int rb_buf_append(uint8_t **buf, uint64_t *len, uint64_t *cap, const uint8_t *src, size_t n) {
    if (n == 0) return 0;
    if (*len > UINT64_MAX - (uint64_t)n) return -1;
    uint64_t need = *len + (uint64_t)n;
    if (need > SIZE_MAX) return -1;
    if (need > *cap) {
        uint64_t new_cap = *cap == 0 ? 4096ULL : *cap;
        while (new_cap < need) {
            if (new_cap > UINT64_MAX / 2ULL || new_cap > SIZE_MAX / 2U) {
                new_cap = need;
                break;
            }
            new_cap *= 2ULL;
        }
        uint8_t *nb = (uint8_t *)realloc(*buf, (size_t)new_cap);
        if (!nb) return -1;
        *buf = nb;
        *cap = new_cap;
    }
    memcpy(*buf + *len, src, n);
    *len = need;
    return 0;
}

static void rb_set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

struct rb_cmd_capture {
    uint8_t *out_buf;
    uint64_t out_len;
    uint8_t *err_buf;
    uint64_t err_len;
};

/*
 * Captures stdout/stderr using execvp into dynamically grown heap buffers.
 * Returns exit code (128+sig if signaled), -1 spawn/exec/OOM err, -2 timeout.
 */
int32_t rb_run_cmd(const char *exe,
                   const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
                   uint64_t timeout_ms,
                   uint64_t *out_handle,
                   uint64_t *out_lens2) {
    out_handle[0] = 0;
    out_lens2[0] = 0;
    out_lens2[1] = 0;
    char **argv = rb_unpack_argv(args_buf, args_len, args_n);
    if (!argv) return -1;
    int pout[2], perr[2], epipe[2];
    if (pipe2(pout, O_CLOEXEC) != 0) { free(argv); return -1; }
    if (pipe2(perr, O_CLOEXEC) != 0) { close(pout[0]); close(pout[1]); free(argv); return -1; }
    if (pipe2(epipe, O_CLOEXEC) != 0) {
        close(pout[0]); close(pout[1]);
        close(perr[0]); close(perr[1]);
        free(argv);
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(pout[0]); close(pout[1]);
        close(perr[0]); close(perr[1]);
        close(epipe[0]); close(epipe[1]);
        free(argv);
        return -1;
    }
    if (pid == 0) {
        close(pout[0]);
        close(perr[0]);
        close(epipe[0]);
        int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (devnull >= 0) { dup2(devnull, 0); if (devnull > 2) close(devnull); }
        dup2(pout[1], 1);
        dup2(perr[1], 2);
        if (pout[1] > 2) close(pout[1]);
        if (perr[1] > 2) close(perr[1]);
        execvp(exe, argv);
        rb_send_exec_err(epipe[1], errno);
        _exit(127);
    }
    free(argv);
    close(pout[1]);
    close(perr[1]);
    close(epipe[1]);
    int child_err = 0;
    int exec_failed = rb_recv_exec_err(epipe[0], &child_err);
    close(epipe[0]);
    if (exec_failed) {
        close(pout[0]);
        close(perr[0]);
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        errno = child_err;
        return -1;
    }
    int out_r = pout[0], err_r = perr[0];
    rb_set_nonblock(out_r);
    rb_set_nonblock(err_r);
    uint8_t *o_buf = NULL, *e_buf = NULL;
    uint64_t o_len = 0, o_cap = 0, e_len = 0, e_cap = 0;
    uint64_t deadline = rb_mono_ms() + timeout_ms;
    int timed_out = 0, exited = 0, status = 0, oom = 0;
    while (out_r >= 0 || err_r >= 0 || !exited) {
        if (!exited) {
            pid_t r = waitpid(pid, &status, WNOHANG);
            if (r == pid) exited = 1;
        }
        uint64_t now = rb_mono_ms();
        if (!timed_out && now >= deadline) {
            timed_out = 1;
            if (!exited) {
                kill(pid, SIGKILL);
                while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
                exited = 1;
            }
            break;
        }
        if (out_r < 0 && err_r < 0) {
            if (exited) break;
            rb_sleep_ms(2);
            continue;
        }
        struct pollfd pfds[2];
        pfds[0].fd = out_r; pfds[0].events = POLLIN; pfds[0].revents = 0;
        pfds[1].fd = err_r; pfds[1].events = POLLIN; pfds[1].revents = 0;
        int rem = (int)(deadline > now ? deadline - now : 0);
        if (rem > 20) rem = 20;
        poll(pfds, 2, rem);
        if (out_r >= 0 && pfds[0].revents != 0) {
            uint8_t tmp[4096];
            for (;;) {
                ssize_t n = read(out_r, tmp, sizeof(tmp));
                if (n > 0) {
                    if (!oom && rb_buf_append(&o_buf, &o_len, &o_cap, tmp, (size_t)n) != 0) {
                        oom = 1;
                    }
                } else if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
                    break;
                } else {
                    close(out_r); out_r = -1;
                    break;
                }
            }
        }
        if (err_r >= 0 && pfds[1].revents != 0) {
            uint8_t tmp[2048];
            for (;;) {
                ssize_t n = read(err_r, tmp, sizeof(tmp));
                if (n > 0) {
                    if (!oom && rb_buf_append(&e_buf, &e_len, &e_cap, tmp, (size_t)n) != 0) {
                        oom = 1;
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
    if (out_r >= 0) close(out_r);
    if (err_r >= 0) close(err_r);
    if (!exited) {
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    }
    if (timed_out) {
        free(o_buf);
        free(e_buf);
        return -2;
    }
    if (oom) {
        free(o_buf);
        free(e_buf);
        errno = ENOMEM;
        return -1;
    }
    struct rb_cmd_capture *cap = (struct rb_cmd_capture *)malloc(sizeof(struct rb_cmd_capture));
    if (!cap) {
        free(o_buf);
        free(e_buf);
        errno = ENOMEM;
        return -1;
    }
    cap->out_buf = o_buf;
    cap->out_len = o_len;
    cap->err_buf = e_buf;
    cap->err_len = e_len;
    out_handle[0] = (uint64_t)(uintptr_t)cap;
    out_lens2[0] = o_len;
    out_lens2[1] = e_len;
    return rb_decode_wait_status(status);
}

void rb_cmd_copy_and_free(uint64_t handle,
                          uint8_t *out_dst, uint64_t out_cap,
                          uint8_t *err_dst, uint64_t err_cap) {
    struct rb_cmd_capture *cap = (struct rb_cmd_capture *)(uintptr_t)handle;
    if (!cap) return;
    if (cap->out_buf && out_cap > 0) {
        size_t n = (size_t)(cap->out_len < out_cap ? cap->out_len : out_cap);
        memcpy(out_dst, cap->out_buf, n);
    }
    if (cap->err_buf && err_cap > 0) {
        size_t n = (size_t)(cap->err_len < err_cap ? cap->err_len : err_cap);
        memcpy(err_dst, cap->err_buf, n);
    }
    free(cap->out_buf);
    free(cap->err_buf);
    free(cap);
}

/*
 * Run command with optional stdin file, null/inherit stdio, DM_DISABLE_UDEV=1,
 * and optional timeout_ms (0 = wait forever). Uses an O_CLOEXEC exec-error pipe
 * so missing/non-exec binaries return -1 instead of exit 127. If timeout expires,
 * sends SIGTERM, waits 5s (returning 124 if exited), then SIGKILL (returning 137).
 */
int32_t rb_run_status(const char *exe,
                      const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
                      const char *stdin_path,
                      int32_t null_out,
                      int32_t disable_udev,
                      uint64_t timeout_ms) {
    char **argv = rb_unpack_argv(args_buf, args_len, args_n);
    if (!argv) return -1;
    int epipe[2];
    if (pipe2(epipe, O_CLOEXEC) != 0) { free(argv); return -1; }
    pid_t pid = fork();
    if (pid < 0) {
        int saved = errno;
        close(epipe[0]); close(epipe[1]);
        free(argv);
        errno = saved;
        return -1;
    }
    if (pid == 0) {
        close(epipe[0]);
        if (stdin_path && stdin_path[0] != '\0') {
            int in_fd = open(stdin_path, O_RDONLY | O_CLOEXEC);
            if (in_fd < 0) {
                rb_send_exec_err(epipe[1], errno);
                _exit(127);
            }
            dup2(in_fd, 0);
            if (in_fd > 2) close(in_fd);
        } else {
            int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
            if (devnull >= 0) { dup2(devnull, 0); if (devnull > 2) close(devnull); }
        }
        if (null_out) {
            int devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
            if (devnull >= 0) {
                dup2(devnull, 1);
                dup2(devnull, 2);
                if (devnull > 2) close(devnull);
            }
        }
        if (disable_udev) {
            setenv("DM_DISABLE_UDEV", "1", 1);
        }
        execv(exe, argv);
        rb_send_exec_err(epipe[1], errno);
        _exit(127);
    }
    free(argv);
    close(epipe[1]);
    int child_err = 0;
    int exec_failed = rb_recv_exec_err(epipe[0], &child_err);
    close(epipe[0]);
    int status = 0;
    if (exec_failed) {
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        errno = child_err;
        return -1;
    }
    if (timeout_ms == 0) {
        while (waitpid(pid, &status, 0) < 0) {
            if (errno != EINTR) return -1;
        }
        return rb_decode_wait_status(status);
    }
    uint64_t deadline = rb_mono_ms() + timeout_ms;
    uint32_t backoff = 5;
    for (;;) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) return rb_decode_wait_status(status);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (rb_mono_ms() >= deadline) break;
        rb_sleep_ms(backoff);
        if (backoff < 50) {
            backoff *= 2;
            if (backoff > 50) backoff = 50;
        }
    }
    kill(pid, SIGTERM);
    uint64_t term_deadline = rb_mono_ms() + 5000ULL;
    uint32_t tb = 5;
    for (;;) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) return 124;
        if (r < 0 && errno != EINTR) return 124;
        if (rb_mono_ms() >= term_deadline) break;
        rb_sleep_ms(tb);
        if (tb < 50) {
            tb *= 2;
            if (tb > 50) tb = 50;
        }
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return 137;
}

int32_t rb_spawn_cryptsetup_tty(const char *dev, const char *name, int32_t tty_fd) {
    int epipe[2];
    if (pipe2(epipe, O_CLOEXEC) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        int saved = errno;
        close(epipe[0]); close(epipe[1]);
        errno = saved;
        return -1;
    }
    if (pid == 0) {
        close(epipe[0]);
        dup2(tty_fd, 0);
        dup2(tty_fd, 1);
        dup2(tty_fd, 2);
        if (tty_fd > 2) close(tty_fd);
        setenv("DM_DISABLE_UDEV", "1", 1);
        char *argv[8] = {
            (char *)"/usr/sbin/cryptsetup",
            (char *)"open",
            (char *)"--tries",
            (char *)"1",
            (char *)"--",
            (char *)dev,
            (char *)name,
            NULL
        };
        execv("/usr/sbin/cryptsetup", argv);
        rb_send_exec_err(epipe[1], errno);
        _exit(127);
    }
    close(epipe[1]);
    int child_err = 0;
    int exec_failed = rb_recv_exec_err(epipe[0], &child_err);
    close(epipe[0]);
    if (exec_failed) {
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        errno = child_err;
        return -1;
    }
    return (int32_t)pid;
}

int32_t rb_wait_any_nohang(int32_t *out_status) {
    int st = 0;
    pid_t r = waitpid(-1, &st, WNOHANG);
    if (r > 0) {
        out_status[0] = rb_decode_wait_status(st);
        return (int32_t)r;
    }
    return r == 0 ? 0 : -1;
}

int32_t rb_waitpid_nohang(int32_t pid, int32_t *out_status) {
    int st = 0;
    pid_t r = waitpid((pid_t)pid, &st, WNOHANG);
    if (r > 0) {
        out_status[0] = rb_decode_wait_status(st);
        return (int32_t)r;
    }
    return r == 0 ? 0 : -1;
}

int32_t rb_spawn_e2fsck(const char *dev) {
    int epipe[2];
    if (pipe2(epipe, O_CLOEXEC) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        int saved = errno;
        close(epipe[0]); close(epipe[1]);
        errno = saved;
        return -1;
    }
    if (pid == 0) {
        close(epipe[0]);
        int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (devnull >= 0) { dup2(devnull, 0); if (devnull > 2) close(devnull); }
        char *argv[5] = { (char *)"/usr/sbin/e2fsck", (char *)"-p", (char *)"--", (char *)dev, NULL };
        execv("/usr/sbin/e2fsck", argv);
        rb_send_exec_err(epipe[1], errno);
        _exit(127);
    }
    close(epipe[1]);
    int child_err = 0;
    int exec_failed = rb_recv_exec_err(epipe[0], &child_err);
    close(epipe[0]);
    if (exec_failed) {
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        errno = child_err;
        return -1;
    }
    return (int32_t)pid;
}

int32_t rb_waitpid_block(int32_t pid) {
    int st = 0;
    while (waitpid((pid_t)pid, &st, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return rb_decode_wait_status(st);
}

int32_t rb_execve_init(const char *init_path, const char *strip_prefix) {
    size_t count = 0;
    if (environ) {
        while (environ[count] != NULL) count++;
    }
    char **envp = (char **)calloc(count + 1, sizeof(char *));
    if (!envp) return -ENOMEM;
    size_t plen = strip_prefix ? strlen(strip_prefix) : 0;
    size_t out = 0;
    for (size_t i = 0; i < count; i++) {
        if (strncmp(environ[i], "RECINIT_", 8) == 0) continue;
        if (strncmp(environ[i], "INIT_BOOT_", 10) == 0) continue;
        if (plen > 0 && strncmp(environ[i], strip_prefix, plen) == 0) continue;
        envp[out++] = environ[i];
    }
    envp[out] = NULL;
    char *argv[2] = { (char *)init_path, NULL };
    execve(init_path, argv, envp);
    int e = errno;
    free(envp);
    return -e;
}

int32_t rb_execve_sh(void) {
    char *argv[3] = { (char *)"/bin/busybox", (char *)"sh", NULL };
    execve("/bin/busybox", argv, environ);
    return -errno;
}

/* -------------------- dlopen: libcrypto (OpenSSL) -------------------- */

typedef struct {
    int loaded;
    int ok;
    void *lib;
    const void *(*EVP_sha256)(void);
    int (*EVP_Digest)(const void *data, size_t count, unsigned char *md, unsigned int *size, const void *type, void *impl);
} rb_crypto_t;

static rb_crypto_t g_rb_crypto;

static int rb_crypto_load(void) {
    if (g_rb_crypto.loaded) return g_rb_crypto.ok;
    g_rb_crypto.loaded = 1;
    void *lib = dlopen("libcrypto.so.4", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) lib = dlopen("libcrypto.so.3", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) lib = dlopen("libcrypto.so", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "recboot: failed to load libcrypto: %s\n", dlerror());
        fflush(stderr);
        return 0;
    }
    g_rb_crypto.lib = lib;
#define LOAD_C(sym) do { *(void **)(&g_rb_crypto.sym) = dlsym(lib, #sym); if (!g_rb_crypto.sym) { fprintf(stderr, "recboot: missing OpenSSL symbol %s\n", #sym); fflush(stderr); dlclose(lib); memset(&g_rb_crypto, 0, sizeof(g_rb_crypto)); g_rb_crypto.loaded = 1; return 0; } } while (0)
    LOAD_C(EVP_sha256);
    LOAD_C(EVP_Digest);
#undef LOAD_C
    g_rb_crypto.ok = 1;
    return 1;
}

int32_t rb_sha256(const uint8_t *data, uint64_t len, uint8_t *out32) {
    if (!out32) return -1;
    if (!rb_crypto_load()) return -1;
    static const uint8_t k_empty = 0;
    const uint8_t *src = (len > 0 && data) ? data : &k_empty;
    unsigned int md_len = 0;
    if (g_rb_crypto.EVP_Digest(src, (size_t)len, out32, &md_len, g_rb_crypto.EVP_sha256(), NULL) != 1 || md_len != 32) {
        fprintf(stderr, "recboot: OpenSSL EVP_Digest(SHA-256) failed\n");
        fflush(stderr);
        return -1;
    }
    return 0;
}
