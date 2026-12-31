/*
 * Thin Linux syscall/ABI + runtime dlopen shim for blood/login
 * (port of tools/reclogin 0.5.0, commit b352643).
 *
 * Zero -devel headers required: libpam, libinput, libxkbcommon, libdrm,
 * libdbus-1, libcairo, libpangocairo, libpango, libfontconfig, librsvg-2,
 * libgobject-2.0 are loaded lazily at runtime via dlopen().
 * Zero policy or business logic lives here.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <math.h>
#include <poll.h>
#include <pwd.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#ifndef CLOSE_RANGE_CLOEXEC
#define CLOSE_RANGE_CLOEXEC (1U << 2)
#endif
#ifndef SYS_close_range
#define SYS_close_range 436
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_send_signal
#define SYS_pidfd_send_signal 424
#endif
#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#endif
#ifndef SYS_landlock_add_rule
#define SYS_landlock_add_rule 445
#endif
#ifndef SYS_landlock_restrict_self
#define SYS_landlock_restrict_self 446
#endif
#ifndef LANDLOCK_CREATE_RULESET_VERSION
#define LANDLOCK_CREATE_RULESET_VERSION (1U << 0)
#endif
#ifndef LANDLOCK_RULE_PATH_BENEATH
#define LANDLOCK_RULE_PATH_BENEATH 1
#endif
#ifndef SECCOMP_SET_MODE_FILTER
#define SECCOMP_SET_MODE_FILTER 1
#endif
#ifndef SECCOMP_MODE_FILTER
#define SECCOMP_MODE_FILTER 2
#endif
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
#ifndef SECCOMP_RET_ERRNO
#define SECCOMP_RET_ERRNO 0x00050000U
#endif
#ifndef SECCOMP_RET_ALLOW
#define SECCOMP_RET_ALLOW 0x7fff0000U
#endif
#ifndef SECCOMP_RET_DATA
#define SECCOMP_RET_DATA 0x0000ffffU
#endif
#ifndef MNT_DETACH
#define MNT_DETACH 2
#endif
#ifndef MS_NODEV
#define MS_NODEV 4
#endif
#ifndef MS_NOSUID
#define MS_NOSUID 2
#endif
#ifndef MS_NOEXEC
#define MS_NOEXEC 8
#endif
#ifndef PR_CAPBSET_DROP
#define PR_CAPBSET_DROP 24
#endif
#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#endif
#ifndef PR_CAP_AMBIENT_CLEAR_ALL
#define PR_CAP_AMBIENT_CLEAR_ALL 4
#endif

/* Linux VT/KD/evdev ioctls */
#define RL_VT_OPENQRY  0x5600UL
#define RL_VT_SETMODE  0x5602UL
#define RL_VT_GETSTATE 0x5603UL
#define RL_VT_RELDISP  0x5605UL
#define RL_VT_ACTIVATE 0x5606UL
#define RL_VT_WAITACTIVE 0x5607UL
#define RL_KDSETMODE   0x4B3AUL
#define RL_KDGETMODE   0x4B3BUL
#define RL_KDGKBMODE   0x4B44UL
#define RL_KDSKBMODE   0x4B45UL
#define RL_EVIOCREVOKE 0x40044591UL

struct rl_vt_mode {
    char mode;
    char waitv;
    short relsig;
    short acqsig;
    short frsig;
};

struct rl_vt_stat {
    unsigned short v_active;
    unsigned short v_signal;
    unsigned short v_state;
};

struct rl_sock_filter {
    uint16_t code;
    uint8_t jt;
    uint8_t jf;
    uint32_t k;
};

struct rl_sock_fprog {
    uint16_t len;
    struct rl_sock_filter *filter;
};

struct rl_ll_ruleset_attr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
};

struct rl_ll_path_beneath_attr {
    uint64_t allowed_access;
    int32_t parent_fd;
} __attribute__((packed));

struct rl_cap_header {
    uint32_t version;
    int pid;
};

struct rl_cap_data {
    uint32_t effective;
    uint32_t permitted;
    uint32_t inheritable;
};

/* -------------------- dynamic heap capture buffers -------------------- */

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} rl_buf_t;

static int rl_buf_reserve(rl_buf_t *b, size_t extra) {
    if (extra == 0) return 0;
    if (extra > SIZE_MAX - b->len) return -1;
    size_t need = b->len + extra;
    if (need <= b->cap) return 0;
    size_t ncap = b->cap ? b->cap : 4096;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2) { ncap = need; break; }
        ncap *= 2;
    }
    uint8_t *nd = (uint8_t *)realloc(b->data, ncap);
    if (!nd) return -1;
    b->data = nd;
    b->cap = ncap;
    return 0;
}

static int rl_buf_append(rl_buf_t *b, const void *src, size_t n) {
    if (n == 0) return 0;
    if (rl_buf_reserve(b, n) < 0) return -1;
    memcpy(b->data + b->len, src, n);
    b->len += n;
    return 0;
}

static uint64_t rl_buf_pack_handle(rl_buf_t *b, uint64_t *out_len) {
    *out_len = (uint64_t)b->len;
    if (!b->data || b->len == 0) {
        free(b->data);
        b->data = NULL;
        b->len = 0;
        b->cap = 0;
        return 0;
    }
    uint64_t h = (uint64_t)(uintptr_t)b->data;
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    return h;
}

void rl_buf_copy_free(uint64_t handle, uint8_t *dst, uint64_t len) {
    if (handle == 0) return;
    void *src = (void *)(uintptr_t)handle;
    if (dst && len > 0) memcpy(dst, src, (size_t)len);
    free(src);
}

static void rl_memzero(void *p, size_t n) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0; i < n; i++) vp[i] = 0;
}

void rl_zeroize(uint8_t *buf, uint64_t len) {
    if (buf && len > 0) rl_memzero(buf, (size_t)len);
}

/* -------------------- basic OS, identity, errno, files -------------------- */

int32_t rl_errno(void) { return errno; }
int32_t rl_strerror_buf(int32_t err, uint8_t *buf, uint64_t cap) {
    if (!buf || cap == 0) return -1;
    char tmp[256];
    tmp[0] = '\0';
#if (_POSIX_C_SOURCE >= 200112L) && !defined(_GNU_SOURCE)
    strerror_r(err, tmp, sizeof(tmp));
    const char *s = tmp;
#else
    const char *s = strerror_r(err, tmp, sizeof(tmp));
#endif
    size_t n = strlen(s);
    if (n > (size_t)cap) n = (size_t)cap;
    memcpy(buf, s, n);
    return (int32_t)n;
}

uint32_t rl_getuid(void) { return (uint32_t)getuid(); }
uint32_t rl_geteuid(void) { return (uint32_t)geteuid(); }
uint32_t rl_getgid(void) { return (uint32_t)getgid(); }
uint32_t rl_getegid(void) { return (uint32_t)getegid(); }
int32_t rl_getpid(void) { return (int32_t)getpid(); }
int32_t rl_setsid(void) { return (int32_t)setsid(); }
int32_t rl_setpgid(int32_t pid, int32_t pgid) { return (int32_t)setpgid((pid_t)pid, (pid_t)pgid); }
int32_t rl_umask(uint32_t mask) { return (int32_t)umask((mode_t)mask); }
int32_t rl_chdir(const char *path) { return chdir(path); }
int32_t rl_kill(int32_t pid, int32_t sig) { return kill((pid_t)pid, sig); }
int32_t rl_fork(void) { return (int32_t)fork(); }
void rl_exit_raw(int32_t code) { _exit(code); }
void rl_sleep_ms(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

int32_t rl_open(const char *path, int32_t flags, uint32_t mode) {
    for (;;) {
        int fd = open(path, flags, (mode_t)mode);
        if (fd >= 0 || errno != EINTR) return fd;
    }
}

int32_t rl_close(int32_t fd) {
    if (fd < 0) return 0;
    return close(fd);
}

int32_t rl_dup(int32_t fd) { return fcntl(fd, F_DUPFD_CLOEXEC, 0); }
int32_t rl_dup2(int32_t oldfd, int32_t newfd) { return dup2(oldfd, newfd); }

int32_t rl_set_nonblock(int32_t fd, int32_t on) {
    int f = fcntl(fd, F_GETFL);
    if (f < 0) return -1;
    return fcntl(fd, F_SETFL, on ? (f | O_NONBLOCK) : (f & ~O_NONBLOCK));
}

int32_t rl_set_cloexec(int32_t fd, int32_t on) {
    int f = fcntl(fd, F_GETFD);
    if (f < 0) return -1;
    return fcntl(fd, F_SETFD, on ? (f | FD_CLOEXEC) : (f & ~FD_CLOEXEC));
}

int32_t rl_close_range_cloexec(uint32_t from_fd) {
    if (syscall(SYS_close_range, from_fd, ~0U, CLOSE_RANGE_CLOEXEC) == 0) return 0;
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        int fd = atoi(de->d_name);
        if ((uint32_t)fd >= from_fd && fd != dfd) {
            int f = fcntl(fd, F_GETFD);
            if (f >= 0) fcntl(fd, F_SETFD, f | FD_CLOEXEC);
        }
    }
    closedir(d);
    return 0;
}

int64_t rl_read(int32_t fd, uint8_t *buf, uint64_t len) {
    for (;;) {
        ssize_t n = read(fd, buf, (size_t)len);
        if (n >= 0 || errno != EINTR) return (int64_t)n;
    }
}

int64_t rl_write(int32_t fd, const uint8_t *buf, uint64_t len) {
    for (;;) {
        ssize_t n = write(fd, buf, (size_t)len);
        if (n >= 0 || errno != EINTR) return (int64_t)n;
    }
}

int32_t rl_write_all(int32_t fd, const uint8_t *buf, uint64_t len) {
    uint64_t off = 0;
    while (off < len) {
        int64_t n = rl_write(fd, buf + off, len - off);
        if (n <= 0) return -1;
        off += (uint64_t)n;
    }
    return 0;
}

int32_t rl_fsync(int32_t fd) { return fsync(fd); }
int32_t rl_ftruncate(int32_t fd, int64_t size) { return ftruncate(fd, (off_t)size); }
int32_t rl_flock_ex_nb(int32_t fd) { return flock(fd, LOCK_EX | LOCK_NB); }
int32_t rl_flock_ex(int32_t fd) {
    for (;;) {
        int r = flock(fd, LOCK_EX);
        if (r == 0 || errno != EINTR) return r;
    }
}
int32_t rl_chmod(const char *path, uint32_t mode) { return chmod(path, (mode_t)mode); }
int32_t rl_fchmod(int32_t fd, uint32_t mode) { return fchmod(fd, (mode_t)mode); }
int32_t rl_chown(const char *path, uint32_t uid, uint32_t gid) { return chown(path, (uid_t)uid, (gid_t)gid); }
int32_t rl_fchown(int32_t fd, uint32_t uid, uint32_t gid) { return fchown(fd, (uid_t)uid, (gid_t)gid); }
int32_t rl_mkdir(const char *path, uint32_t mode) { return mkdir(path, (mode_t)mode); }
int32_t rl_unlink(const char *path) { return unlink(path); }
int32_t rl_rmdir(const char *path) { return rmdir(path); }
int32_t rl_rename(const char *a, const char *b) { return rename(a, b); }
int32_t rl_access_r(const char *path) { return access(path, R_OK); }
int32_t rl_access_x(const char *path) { return access(path, X_OK); }
int32_t rl_pipe_cloexec(int32_t *out_fds) { return pipe2(out_fds, O_CLOEXEC); }

int32_t rl_lstat_kind_mode_size_mtime(const char *path, int32_t *out_kind, uint32_t *out_mode, int64_t *out_size, int64_t *out_mtime, uint32_t *out_uid, uint32_t *out_gid) {
    struct stat st;
    if (lstat(path, &st) < 0) return -1;
    int32_t kind = 0;
    if (S_ISREG(st.st_mode)) kind = 1;
    else if (S_ISDIR(st.st_mode)) kind = 2;
    else if (S_ISLNK(st.st_mode)) kind = 3;
    else if (S_ISCHR(st.st_mode)) kind = 4;
    else if (S_ISBLK(st.st_mode)) kind = 5;
    else if (S_ISFIFO(st.st_mode)) kind = 6;
    else if (S_ISSOCK(st.st_mode)) kind = 7;
    if (out_kind) *out_kind = kind;
    if (out_mode) *out_mode = (uint32_t)(st.st_mode & 07777);
    if (out_size) *out_size = (int64_t)st.st_size;
    if (out_mtime) *out_mtime = (int64_t)st.st_mtime;
    if (out_uid) *out_uid = (uint32_t)st.st_uid;
    if (out_gid) *out_gid = (uint32_t)st.st_gid;
    return 0;
}

int32_t rl_fstat_chr_rdev(int32_t fd, int32_t *out_is_chr, uint32_t *out_major, uint64_t *out_rdev) {
    struct stat st;
    if (fstat(fd, &st) < 0) return -1;
    if (out_is_chr) *out_is_chr = S_ISCHR(st.st_mode) ? 1 : 0;
    if (out_major) *out_major = (uint32_t)major(st.st_rdev);
    if (out_rdev) *out_rdev = (uint64_t)st.st_rdev;
    return 0;
}

int32_t rl_stat_is_dir(const char *path) {
    struct stat st;
    if (stat(path, &st) < 0) return 0;
    return S_ISDIR(st.st_mode) ? 1 : 0;
}

int32_t rl_stat_is_file(const char *path) {
    struct stat st;
    if (stat(path, &st) < 0) return 0;
    return S_ISREG(st.st_mode) ? 1 : 0;
}

int32_t rl_readlink(const char *path, uint8_t *buf, uint64_t cap) {
    ssize_t n = readlink(path, (char *)buf, (size_t)cap);
    return (int32_t)n;
}

int32_t rl_self_exe(uint8_t *buf, uint64_t cap) {
    return rl_readlink("/proc/self/exe", buf, cap);
}

int32_t rl_realpath_buf(const char *path, uint8_t *buf, uint64_t cap) {
    char *rp = realpath(path, NULL);
    if (!rp) return -1;
    size_t n = strlen(rp);
    if (n > (size_t)cap) { free(rp); errno = ENAMETOOLONG; return -1; }
    memcpy(buf, rp, n);
    free(rp);
    return (int32_t)n;
}

int32_t rl_list_dir_dyn(const char *path, uint64_t *out_handle, uint64_t *out_len) {
    DIR *d = opendir(path);
    if (!d) return -1;
    rl_buf_t b = {0};
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        rl_buf_append(&b, de->d_name, strlen(de->d_name));
        rl_buf_append(&b, "\n", 1);
    }
    closedir(d);
    *out_handle = rl_buf_pack_handle(&b, out_len);
    return 0;
}

int32_t rl_remove_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) < 0) return errno == ENOENT ? 0 : -1;
    if (!S_ISDIR(st.st_mode)) return unlink(path);
    DIR *d = opendir(path);
    if (!d) return -1;
    struct dirent *de;
    int rc = 0;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        size_t len = strlen(path) + 1 + strlen(de->d_name) + 1;
        char *sub = (char *)malloc(len);
        if (!sub) { rc = -1; break; }
        snprintf(sub, len, "%s/%s", path, de->d_name);
        if (rl_remove_tree(sub) < 0) rc = -1;
        free(sub);
    }
    closedir(d);
    if (rmdir(path) < 0) rc = -1;
    return rc;
}

int32_t rl_read_file_dyn(const char *path, uint64_t max_bytes, uint64_t *out_handle, uint64_t *out_len) {
    int fd = rl_open(path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return -1;
    rl_buf_t b = {0};
    uint8_t chunk[16384];
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            free(b.data);
            return -1;
        }
        if (n == 0) break;
        if (max_bytes > 0 && b.len + (size_t)n > (size_t)max_bytes) {
            close(fd);
            free(b.data);
            errno = EFBIG;
            return -1;
        }
        if (rl_buf_append(&b, chunk, (size_t)n) < 0) {
            close(fd);
            free(b.data);
            return -1;
        }
    }
    close(fd);
    *out_handle = rl_buf_pack_handle(&b, out_len);
    return 0;
}

int32_t rl_write_file_mode(const char *path, const uint8_t *data, uint64_t len, uint32_t mode) {
    int fd = rl_open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    int rc = rl_write_all(fd, data, len);
    if (rc == 0) fsync(fd);
    fchmod(fd, (mode_t)mode);
    close(fd);
    return rc;
}

int32_t rl_getrandom(uint8_t *buf, uint64_t len) {
    uint64_t off = 0;
    while (off < len) {
        ssize_t n = getrandom(buf + off, (size_t)(len - off), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (uint64_t)n;
    }
    return 0;
}

/* -------------------- time & locale -------------------- */

int64_t rl_now_secs(void) {
    return (int64_t)time(NULL);
}

uint64_t rl_now_mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

/* Unpacks local broken-down time: year, mon(1..12), mday(1..31), wday(0=Sun..6=Sat), hour, min, sec */
int32_t rl_localtime_parts(int64_t epoch, int32_t *out7) {
    time_t t = (time_t)epoch;
    struct tm lt;
    if (!localtime_r(&t, &lt)) return -1;
    out7[0] = lt.tm_year + 1900;
    out7[1] = lt.tm_mon + 1;
    out7[2] = lt.tm_mday;
    out7[3] = lt.tm_wday;
    out7[4] = lt.tm_hour;
    out7[5] = lt.tm_min;
    out7[6] = lt.tm_sec;
    return 0;
}

int64_t rl_mktime_local(int32_t year, int32_t mon, int32_t mday, int32_t hour, int32_t min, int32_t sec) {
    struct tm lt;
    memset(&lt, 0, sizeof(lt));
    lt.tm_year = year - 1900;
    lt.tm_mon = mon - 1;
    lt.tm_mday = mday;
    lt.tm_hour = hour;
    lt.tm_min = min;
    lt.tm_sec = sec;
    lt.tm_isdst = -1;
    return (int64_t)mktime(&lt);
}

int32_t rl_format_rfc3339_utc(int64_t epoch, uint8_t *buf, uint64_t cap) {
    time_t t = (time_t)epoch;
    struct tm gt;
    if (!gmtime_r(&t, &gt)) return -1;
    int n = snprintf((char *)buf, (size_t)cap, "%04d-%02d-%02dT%02d:%02d:%02d+00:00",
                     gt.tm_year + 1900, gt.tm_mon + 1, gt.tm_mday,
                     gt.tm_hour, gt.tm_min, gt.tm_sec);
    return (n > 0 && (uint64_t)n < cap) ? n : -1;
}

int32_t rl_get_hostname(uint8_t *buf, uint64_t cap) {
    if (gethostname((char *)buf, (size_t)cap) < 0) return -1;
    buf[cap - 1] = 0;
    return (int32_t)strlen((const char *)buf);
}

/* -------------------- users, groups, credentials -------------------- */

/* Pack uid|gid|name|gecos|home|shell */
static int32_t rl_pack_passwd(const struct passwd *pw, uint8_t *buf, uint64_t cap) {
    int n = snprintf((char *)buf, (size_t)cap, "%u\n%u\n%s\n%s\n%s\n%s",
                     (unsigned)pw->pw_uid, (unsigned)pw->pw_gid,
                     pw->pw_name ? pw->pw_name : "",
                     pw->pw_gecos ? pw->pw_gecos : "",
                     pw->pw_dir ? pw->pw_dir : "",
                     pw->pw_shell ? pw->pw_shell : "");
    return (n >= 0 && (uint64_t)n < cap) ? n : -1;
}

int32_t rl_getpwuid_pack(uint32_t uid, uint8_t *buf, uint64_t cap) {
    struct passwd pwd, *res = NULL;
    char tmp[16384];
    if (getpwuid_r((uid_t)uid, &pwd, tmp, sizeof(tmp), &res) != 0 || !res) return -1;
    return rl_pack_passwd(res, buf, cap);
}

int32_t rl_getpwnam_pack(const char *name, uint8_t *buf, uint64_t cap) {
    struct passwd pwd, *res = NULL;
    char tmp[16384];
    if (getpwnam_r(name, &pwd, tmp, sizeof(tmp), &res) != 0 || !res) return -1;
    return rl_pack_passwd(res, buf, cap);
}

int32_t rl_initgroups_user(const char *user, uint32_t gid) {
    return initgroups(user, (gid_t)gid);
}

int32_t rl_clear_groups(void) {
    return setgroups(0, NULL);
}

int32_t rl_setresgid(uint32_t r, uint32_t e, uint32_t s) { return setresgid(r, e, s); }
int32_t rl_setresuid(uint32_t r, uint32_t e, uint32_t s) { return setresuid(r, e, s); }

/* -------------------- processes, signals, polling -------------------- */

int32_t rl_waitpid_nohang(int32_t pid, int32_t *out_status) {
    for (;;) {
        pid_t r = waitpid((pid_t)pid, out_status, WNOHANG);
        if (r >= 0 || errno != EINTR) return (int32_t)r;
    }
}

int32_t rl_waitpid_block(int32_t pid, int32_t *out_status) {
    for (;;) {
        pid_t r = waitpid((pid_t)pid, out_status, 0);
        if (r >= 0 || errno != EINTR) return (int32_t)r;
    }
}

int32_t rl_wait_exit_code(int32_t status) {
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}

int32_t rl_pidfd_open(int32_t pid) {
    return (int32_t)syscall(SYS_pidfd_open, pid, 0U);
}

int32_t rl_pidfd_send_signal(int32_t pidfd, int32_t sig) {
    return (int32_t)syscall(SYS_pidfd_send_signal, pidfd, sig, NULL, 0U);
}

int32_t rl_signal_block(const int32_t *sigs, uint64_t n) {
    sigset_t set;
    sigemptyset(&set);
    for (uint64_t i = 0; i < n; i++) sigaddset(&set, sigs[i]);
    return sigprocmask(SIG_BLOCK, &set, NULL);
}

int32_t rl_signal_unblock_all(void) {
    sigset_t set;
    sigemptyset(&set);
    return sigprocmask(SIG_SETMASK, &set, NULL);
}

int32_t rl_signalfd_create(const int32_t *sigs, uint64_t n) {
    sigset_t set;
    sigemptyset(&set);
    for (uint64_t i = 0; i < n; i++) sigaddset(&set, sigs[i]);
    return signalfd(-1, &set, SFD_NONBLOCK | SFD_CLOEXEC);
}

int32_t rl_signalfd_read(int32_t sfd) {
    struct signalfd_siginfo info;
    ssize_t n = read(sfd, &info, sizeof(info));
    if (n != (ssize_t)sizeof(info)) return -1;
    return (int32_t)info.ssi_signo;
}

int32_t rl_stop_signal_pending(void) {
    sigset_t pending;
    if (sigpending(&pending) < 0) return 0;
    return (sigismember(&pending, SIGTERM) == 1 ||
            sigismember(&pending, SIGINT) == 1 ||
            sigismember(&pending, SIGHUP) == 1) ? 1 : 0;
}

int32_t rl_poll(const int32_t *fds, const int16_t *events, int16_t *revents, uint64_t n, int32_t timeout_ms) {
    if (n == 0) {
        if (timeout_ms > 0) rl_sleep_ms((uint32_t)timeout_ms);
        return 0;
    }
    struct pollfd stack[16];
    struct pollfd *pfds = n <= 16 ? stack : (struct pollfd *)malloc(sizeof(struct pollfd) * n);
    if (!pfds) return -1;
    for (uint64_t i = 0; i < n; i++) {
        pfds[i].fd = fds[i];
        pfds[i].events = events[i];
        pfds[i].revents = 0;
    }
    int r;
    for (;;) {
        r = poll(pfds, (nfds_t)n, timeout_ms);
        if (r >= 0 || errno != EINTR) break;
    }
    if (r >= 0) {
        for (uint64_t i = 0; i < n; i++) revents[i] = pfds[i].revents;
    }
    if (pfds != stack) free(pfds);
    return r;
}

int32_t rl_prctl_dumpable(int32_t val) { return prctl(PR_SET_DUMPABLE, (unsigned long)val, 0, 0, 0); }
int32_t rl_prctl_pdeathsig(int32_t sig) { return prctl(PR_SET_PDEATHSIG, (unsigned long)sig, 0, 0, 0); }
int32_t rl_prctl_no_new_privs(void) { return prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0, 0, 0); }
int32_t rl_prctl_get_no_new_privs(void) { return prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); }

int32_t rl_execve_packed(
    const char *path,
    const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
    const uint8_t *env_buf, uint64_t env_len, uint64_t env_n
) {
    char **argv = (char **)calloc(args_n + 1, sizeof(char *));
    char **envp = (char **)calloc(env_n + 1, sizeof(char *));
    if (!argv || !envp) { free(argv); free(envp); return -1; }
    uint64_t off = 0, idx = 0;
    while (idx < args_n && off < args_len) {
        argv[idx++] = (char *)(args_buf + off);
        off += strlen((const char *)(args_buf + off)) + 1;
    }
    argv[idx] = NULL;
    off = 0; idx = 0;
    while (idx < env_n && off < env_len) {
        envp[idx++] = (char *)(env_buf + off);
        off += strlen((const char *)(env_buf + off)) + 1;
    }
    envp[idx] = NULL;
    execve(path, argv, envp);
    int e = errno;
    free(argv);
    free(envp);
    errno = e;
    return -1;
}

int32_t rl_mount_tmpfs(const char *target, const char *opts) {
    return mount("tmpfs", target, "tmpfs", MS_NODEV | MS_NOSUID, opts);
}

int32_t rl_umount_detach(const char *target) {
    return umount2(target, MNT_DETACH);
}

int32_t rl_is_tmpfs(const char *path) {
    struct statfs sf;
    if (statfs(path, &sf) < 0) return 0;
    return ((uint64_t)sf.f_type == 0x01021994ULL) ? 1 : 0;
}

/* -------------------- SOCK_SEQPACKET + SCM_RIGHTS -------------------- */

int32_t rl_socketpair_seqpacket(int32_t *out_fds) {
    return socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, out_fds);
}

int64_t rl_send_seqpacket(int32_t fd, const uint8_t *buf, uint64_t len, const int32_t *fds, uint64_t nfds) {
    if (nfds > 4) { errno = EINVAL; return -1; }
    struct iovec iov;
    iov.iov_base = (void *)buf;
    iov.iov_len = (size_t)len;
    union {
        char buf[CMSG_SPACE(sizeof(int) * 4)];
        struct cmsghdr align;
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    struct msghdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.msg_iov = &iov;
    hdr.msg_iovlen = 1;
    if (nfds > 0) {
        size_t payload = sizeof(int) * (size_t)nfds;
        hdr.msg_control = ctrl.buf;
        hdr.msg_controllen = CMSG_SPACE(payload);
        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&hdr);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_RIGHTS;
        cmsg->cmsg_len = CMSG_LEN(payload);
        memcpy(CMSG_DATA(cmsg), fds, payload);
    }
    for (;;) {
        ssize_t sent = sendmsg(fd, &hdr, MSG_NOSIGNAL);
        if (sent >= 0 || errno != EINTR) return (int64_t)sent;
    }
}

int64_t rl_recv_seqpacket(int32_t fd, uint8_t *buf, uint64_t cap, int32_t *out_fds, int32_t *out_nfds, int32_t *out_trunc) {
    struct iovec iov;
    iov.iov_base = buf;
    iov.iov_len = (size_t)cap;
    union {
        char buf[CMSG_SPACE(sizeof(int) * 4)];
        struct cmsghdr align;
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    struct msghdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.msg_iov = &iov;
    hdr.msg_iovlen = 1;
    hdr.msg_control = ctrl.buf;
    hdr.msg_controllen = sizeof(ctrl.buf);
    ssize_t got;
    for (;;) {
        got = recvmsg(fd, &hdr, MSG_CMSG_CLOEXEC);
        if (got >= 0 || errno != EINTR) break;
    }
    if (out_trunc) *out_trunc = (hdr.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ? 1 : 0;
    int32_t nfds = 0;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&hdr);
    while (cmsg) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
            size_t payload = (size_t)cmsg->cmsg_len - CMSG_LEN(0);
            int count = (int)(payload / sizeof(int));
            int *data = (int *)CMSG_DATA(cmsg);
            for (int i = 0; i < count; i++) {
                if (out_fds && nfds < 4) out_fds[nfds++] = data[i];
                else close(data[i]);
            }
        }
        cmsg = CMSG_NXTHDR(&hdr, cmsg);
    }
    if (out_nfds) *out_nfds = nfds;
    return (int64_t)got;
}

/* -------------------- VT / KD / evdev ioctls -------------------- */

int32_t rl_vt_get_active(int32_t tty0_fd) {
    struct rl_vt_stat st;
    memset(&st, 0, sizeof(st));
    if (ioctl(tty0_fd, RL_VT_GETSTATE, &st) < 0) return -1;
    return (int32_t)st.v_active;
}

int32_t rl_vt_openqry(int32_t tty0_fd) {
    int vt = 0;
    if (ioctl(tty0_fd, RL_VT_OPENQRY, &vt) < 0) return -1;
    return vt;
}

int32_t rl_vt_setmode_process(int32_t tty_fd, int32_t relsig, int32_t acqsig) {
    struct rl_vt_mode m = {1, 0, (short)relsig, (short)acqsig, 0};
    return ioctl(tty_fd, RL_VT_SETMODE, &m);
}

int32_t rl_vt_setmode_auto(int32_t tty_fd) {
    struct rl_vt_mode m = {0, 0, 0, 0, 0};
    return ioctl(tty_fd, RL_VT_SETMODE, &m);
}

int32_t rl_vt_reldisp(int32_t tty_fd, int32_t val) {
    return ioctl(tty_fd, RL_VT_RELDISP, (unsigned long)val);
}

int32_t rl_vt_activate(int32_t tty0_fd, int32_t num) {
    return ioctl(tty0_fd, RL_VT_ACTIVATE, (unsigned long)num);
}

int32_t rl_vt_waitactive(int32_t tty0_fd, int32_t num) {
    return ioctl(tty0_fd, RL_VT_WAITACTIVE, (unsigned long)num);
}

int32_t rl_kd_getmode(int32_t tty_fd, int32_t *out_mode) {
    return ioctl(tty_fd, RL_KDGETMODE, out_mode);
}

int32_t rl_kd_setmode(int32_t tty_fd, int32_t mode) {
    return ioctl(tty_fd, RL_KDSETMODE, (unsigned long)mode);
}

int32_t rl_kd_getkbmode(int32_t tty_fd, int32_t *out_mode) {
    return ioctl(tty_fd, RL_KDGKBMODE, out_mode);
}

int32_t rl_kd_setkbmode(int32_t tty_fd, int32_t mode) {
    return ioctl(tty_fd, RL_KDSKBMODE, (unsigned long)mode);
}

int32_t rl_eviocrevoke(int32_t fd) {
    return ioctl(fd, RL_EVIOCREVOKE, 0UL);
}

/* -------------------- Sandbox: caps, netns, rlimits, Landlock, seccomp -------------------- */

int32_t rl_unshare_newnet(void) {
    return unshare(CLONE_NEWNET);
}

int32_t rl_set_rlimits_greeter(uint64_t nofile, uint64_t nproc) {
    struct rlimit rl;
    rl.rlim_cur = 0; rl.rlim_max = 0;
    if (setrlimit(RLIMIT_CORE, &rl) < 0) return -1;
    rl.rlim_cur = nofile; rl.rlim_max = nofile;
    if (setrlimit(RLIMIT_NOFILE, &rl) < 0) return -1;
    rl.rlim_cur = nproc; rl.rlim_max = nproc;
    if (setrlimit(RLIMIT_NPROC, &rl) < 0) return -1;
    return 0;
}

int32_t rl_drop_caps_bounding_ambient(void) {
    for (int cap = 0; cap < 64; cap++) {
        if (prctl(PR_CAPBSET_DROP, (unsigned long)cap, 0, 0, 0) < 0) {
            if (errno == EINVAL) break;
        }
    }
    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
    return 0;
}

int32_t rl_clear_caps_self(void) {
    struct rl_cap_header hdr = {0x20080522U, 0};
    struct rl_cap_data data[2] = {{0, 0, 0}, {0, 0, 0}};
    return (int32_t)syscall(SYS_capset, &hdr, data);
}

int32_t rl_landlock_abi(void) {
    return (int32_t)syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
}

int32_t rl_landlock_create(uint64_t fs_mask, uint64_t net_mask, uint64_t scoped_mask, uint64_t struct_size) {
    struct rl_ll_ruleset_attr attr = {fs_mask, net_mask, scoped_mask};
    return (int32_t)syscall(SYS_landlock_create_ruleset, &attr, (size_t)struct_size, 0U);
}

int32_t rl_landlock_add_path(int32_t ruleset_fd, const char *path, uint64_t access) {
    int pfd = open(path, O_PATH | O_CLOEXEC);
    if (pfd < 0) return -1;
    struct rl_ll_path_beneath_attr attr;
    attr.allowed_access = access;
    attr.parent_fd = pfd;
    int rc = (int)syscall(SYS_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &attr, 0U);
    close(pfd);
    return rc;
}

int32_t rl_landlock_restrict(int32_t ruleset_fd) {
    return (int32_t)syscall(SYS_landlock_restrict_self, ruleset_fd, 0U);
}

/* seccomp BPF filter refusing new sockets and io_uring (matches reclogin-greeter/sandbox.rs). */
int32_t rl_seccomp_no_new_sockets(void) {
    /* BPF constants from linux/bpf_common.h */
    const uint16_t LD_W_ABS = 0x20;
    const uint16_t JEQ_K = 0x15;
    const uint16_t JGE_K = 0x35;
    const uint16_t RET_K = 0x06;
    const uint32_t ARCH_X86_64 = 0xC000003EU;
    const uint32_t X32_BIT = 0x40000000U;
    struct rl_sock_filter filter[] = {
        {LD_W_ABS, 0, 0, 4},
        {JEQ_K, 1, 0, ARCH_X86_64},
        {RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS},
        {LD_W_ABS, 0, 0, 0},
        {JGE_K, 0, 1, X32_BIT},
        {RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS},
        /* socket (41), connect (42), accept (43), bind (49), listen (50), socketpair (53), accept4 (288) */
        {JEQ_K, 0, 1, 41},  {RET_K, 0, 0, SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA)},
        {JEQ_K, 0, 1, 53},  {RET_K, 0, 0, SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA)},
        {JEQ_K, 0, 1, 42},  {RET_K, 0, 0, SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA)},
        {JEQ_K, 0, 1, 49},  {RET_K, 0, 0, SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA)},
        {JEQ_K, 0, 1, 50},  {RET_K, 0, 0, SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA)},
        {JEQ_K, 0, 1, 43},  {RET_K, 0, 0, SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA)},
        {JEQ_K, 0, 1, 288}, {RET_K, 0, 0, SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA)},
        /* io_uring_setup (425), enter (426), register (427) */
        {JEQ_K, 0, 1, 425}, {RET_K, 0, 0, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)},
        {JEQ_K, 0, 1, 426}, {RET_K, 0, 0, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)},
        {JEQ_K, 0, 1, 427}, {RET_K, 0, 0, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)},
        {RET_K, 0, 0, SECCOMP_RET_ALLOW},
    };
    struct rl_sock_fprog prog = {
        (uint16_t)(sizeof(filter) / sizeof(filter[0])),
        filter,
    };
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, (unsigned long)&prog, 0, 0);
}

/* -------------------- dlopen: libpam.so.0 -------------------- */

struct rl_pam_message {
    int msg_style;
    const char *msg;
};

struct rl_pam_response {
    char *resp;
    int resp_retcode;
};

struct rl_pam_conv {
    int (*conv)(int num_msg, const struct rl_pam_message **msg, struct rl_pam_response **resp, void *appdata_ptr);
    void *appdata_ptr;
};

typedef struct {
    void *lib;
    int (*pam_start)(const char *, const char *, const struct rl_pam_conv *, void **);
    int (*pam_end)(void *, int);
    int (*pam_authenticate)(void *, int);
    int (*pam_acct_mgmt)(void *, int);
    int (*pam_chauthtok)(void *, int);
    int (*pam_setcred)(void *, int);
    int (*pam_open_session)(void *, int);
    int (*pam_close_session)(void *, int);
    int (*pam_set_item)(void *, int, const void *);
    int (*pam_get_item)(const void *, int, const void **);
    int (*pam_putenv)(void *, const char *);
    char **(*pam_getenvlist)(void *);
    const char *(*pam_strerror)(void *, int);
} rl_pam_api_t;

static rl_pam_api_t g_pam;
static int g_pam_fd = -1;
static uint64_t g_pam_prompt_id = 1;

static int rl_pam_load(void) {
    if (g_pam.lib) return 0;
    void *lib = dlopen("libpam.so.0", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) lib = dlopen("libpam.so", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) return -1;
    g_pam.pam_start = dlsym(lib, "pam_start");
    g_pam.pam_end = dlsym(lib, "pam_end");
    g_pam.pam_authenticate = dlsym(lib, "pam_authenticate");
    g_pam.pam_acct_mgmt = dlsym(lib, "pam_acct_mgmt");
    g_pam.pam_chauthtok = dlsym(lib, "pam_chauthtok");
    g_pam.pam_setcred = dlsym(lib, "pam_setcred");
    g_pam.pam_open_session = dlsym(lib, "pam_open_session");
    g_pam.pam_close_session = dlsym(lib, "pam_close_session");
    g_pam.pam_set_item = dlsym(lib, "pam_set_item");
    g_pam.pam_get_item = dlsym(lib, "pam_get_item");
    g_pam.pam_putenv = dlsym(lib, "pam_putenv");
    g_pam.pam_getenvlist = dlsym(lib, "pam_getenvlist");
    g_pam.pam_strerror = dlsym(lib, "pam_strerror");
    if (!g_pam.pam_start || !g_pam.pam_end || !g_pam.pam_authenticate) {
        dlclose(lib);
        return -1;
    }
    g_pam.lib = lib;
    return 0;
}

static void rl_json_escape_append(rl_buf_t *b, const char *s) {
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"') rl_buf_append(b, "\\\"", 2);
        else if (c == '\\') rl_buf_append(b, "\\\\", 2);
        else if (c == '\n') rl_buf_append(b, "\\n", 2);
        else if (c == '\r') rl_buf_append(b, "\\r", 2);
        else if (c == '\t') rl_buf_append(b, "\\t", 2);
        else if (c < 0x20) {
            char esc[8];
            snprintf(esc, sizeof(esc), "\\u%04x", c);
            rl_buf_append(b, esc, 6);
        } else {
            rl_buf_append(b, &c, 1);
        }
    }
}

static int rl_json_is_type(const char *s, const char *want) {
    const char *p = strstr(s, "\"type\"");
    if (!p) return 0;
    p += 6;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != ':') return 0;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '"') return 0;
    p++;
    size_t wl = strlen(want);
    return strncmp(p, want, wl) == 0 && p[wl] == '"';
}

/* Conversation bridge over worker SOCK_SEQPACKET fd (matching reclogin wire protocol). */
static int rl_pam_conv_cb(int num_msg, const struct rl_pam_message **msg, struct rl_pam_response **resp, void *appdata) {
    int fd = appdata ? *(int *)appdata : g_pam_fd;
    if (num_msg <= 0 || num_msg > 32) return 19; /* PAM_CONV_ERR */
    struct rl_pam_response *out = (struct rl_pam_response *)calloc((size_t)num_msg, sizeof(*out));
    if (!out) return 5; /* PAM_BUF_ERR */
    for (int i = 0; i < num_msg; i++) {
        const struct rl_pam_message *m = msg[i];
        if (!m) continue;
        const char *text = m->msg ? m->msg : "";
        if (m->msg_style == 3 || m->msg_style == 4) {
            if (fd >= 0) {
                rl_buf_t b = {0};
                rl_buf_append(&b, "{\"type\":\"message\",\"kind\":\"", 26);
                const char *k = (m->msg_style == 3) ? "error" : "info";
                rl_buf_append(&b, k, strlen(k));
                rl_buf_append(&b, "\",\"text\":\"", 10);
                rl_json_escape_append(&b, text);
                rl_buf_append(&b, "\"}\n", 3);
                rl_send_seqpacket(fd, b.data, b.len, NULL, 0);
                free(b.data);
            }
        } else if (m->msg_style == 1 || m->msg_style == 2) {
            if (fd < 0) goto fail;
            rl_buf_t b = {0};
            uint64_t pid = g_pam_prompt_id++;
            char hdr[96];
            int hn = snprintf(hdr, sizeof(hdr), "{\"type\":\"prompt\",\"id\":%llu,\"kind\":\"%s\",\"text\":\"",
                              (unsigned long long)pid, (m->msg_style == 1) ? "secret" : "visible");
            rl_buf_append(&b, hdr, (size_t)hn);
            rl_json_escape_append(&b, text);
            rl_buf_append(&b, "\"}\n", 3);
            int64_t sent = rl_send_seqpacket(fd, b.data, b.len, NULL, 0);
            free(b.data);
            if (sent < 0) goto fail;
            uint8_t cmd[4096];
            int32_t nfds = 0, trunc = 0;
            int64_t got = rl_recv_seqpacket(fd, cmd, sizeof(cmd) - 1, NULL, &nfds, &trunc);
            if (got <= 0 || trunc || nfds != 0) goto fail;
            cmd[got] = 0;
            if (!rl_json_is_type((const char *)cmd, "answer")) goto fail;
            uint8_t sbuf[1026];
            got = rl_recv_seqpacket(fd, sbuf, sizeof(sbuf), NULL, &nfds, &trunc);
            if (got <= 0 || trunc || nfds != 0 || sbuf[0] != 'S' || got - 1 > 1024) {
                rl_memzero(sbuf, sizeof(sbuf));
                goto fail;
            }
            size_t slen = (size_t)(got - 1);
            char *copy = (char *)malloc(slen + 1);
            if (!copy) {
                rl_memzero(sbuf, sizeof(sbuf));
                goto fail;
            }
            memcpy(copy, sbuf + 1, slen);
            copy[slen] = '\0';
            rl_memzero(sbuf, sizeof(sbuf));
            out[i].resp = copy;
            out[i].resp_retcode = 0;
        }
    }
    *resp = out;
    return 0;
fail:
    for (int j = 0; j < num_msg; j++) {
        if (out[j].resp) {
            rl_memzero(out[j].resp, strlen(out[j].resp));
            free(out[j].resp);
        }
    }
    free(out);
    return 19;
}

int32_t rl_pam_start_fd(const char *service, const char *user, int32_t conv_fd, uint64_t *out_handle) {
    if (rl_pam_load() < 0) return -1;
    g_pam_fd = conv_fd;
    struct rl_pam_conv conv = {rl_pam_conv_cb, &g_pam_fd};
    void *h = NULL;
    int rc = g_pam.pam_start(service, user, &conv, &h);
    *out_handle = (uint64_t)(uintptr_t)h;
    return rc;
}

int32_t rl_pam_end(uint64_t h, int32_t status) {
    if (!g_pam.lib || !h) return -1;
    return g_pam.pam_end((void *)(uintptr_t)h, status);
}
int32_t rl_pam_authenticate(uint64_t h) { return g_pam.pam_authenticate ? g_pam.pam_authenticate((void *)(uintptr_t)h, 0) : -1; }
int32_t rl_pam_acct_mgmt(uint64_t h) { return g_pam.pam_acct_mgmt ? g_pam.pam_acct_mgmt((void *)(uintptr_t)h, 0) : -1; }
int32_t rl_pam_chauthtok(uint64_t h, int32_t flags) { return g_pam.pam_chauthtok ? g_pam.pam_chauthtok((void *)(uintptr_t)h, flags) : -1; }
int32_t rl_pam_setcred(uint64_t h, int32_t flags) { return g_pam.pam_setcred ? g_pam.pam_setcred((void *)(uintptr_t)h, flags) : -1; }
int32_t rl_pam_open_session(uint64_t h) { return g_pam.pam_open_session ? g_pam.pam_open_session((void *)(uintptr_t)h, 0) : -1; }
int32_t rl_pam_close_session(uint64_t h) { return g_pam.pam_close_session ? g_pam.pam_close_session((void *)(uintptr_t)h, 0) : -1; }
int32_t rl_pam_set_item_str(uint64_t h, int32_t item, const char *val) {
    return g_pam.pam_set_item ? g_pam.pam_set_item((void *)(uintptr_t)h, item, val) : -1;
}
int32_t rl_pam_get_user(uint64_t h, uint8_t *buf, uint64_t cap) {
    if (!g_pam.pam_get_item) return -1;
    const void *p = NULL;
    if (g_pam.pam_get_item((const void *)(uintptr_t)h, 2, &p) != 0 || !p) return -1;
    size_t n = strlen((const char *)p);
    if (n > (size_t)cap) n = (size_t)cap;
    memcpy(buf, p, n);
    return (int32_t)n;
}
int32_t rl_pam_putenv(uint64_t h, const char *kv) {
    return g_pam.pam_putenv ? g_pam.pam_putenv((void *)(uintptr_t)h, kv) : -1;
}
int32_t rl_pam_getenvlist_dyn(uint64_t h, uint64_t *out_handle, uint64_t *out_len) {
    if (!g_pam.pam_getenvlist) return -1;
    char **list = g_pam.pam_getenvlist((void *)(uintptr_t)h);
    if (!list) { *out_handle = 0; *out_len = 0; return 0; }
    rl_buf_t b = {0};
    for (int i = 0; list[i]; i++) {
        rl_buf_append(&b, list[i], strlen(list[i]) + 1);
        free(list[i]);
    }
    free(list);
    *out_handle = rl_buf_pack_handle(&b, out_len);
    return 0;
}
int32_t rl_pam_strerror(uint64_t h, int32_t rc, uint8_t *buf, uint64_t cap) {
    const char *s = g_pam.pam_strerror ? g_pam.pam_strerror((void *)(uintptr_t)h, rc) : "PAM unavailable";
    if (!s) s = "PAM error";
    size_t n = strlen(s);
    if (n > (size_t)cap) n = (size_t)cap;
    memcpy(buf, s, n);
    return (int32_t)n;
}

/* -------------------- dlopen: libdrm.so.2 (KMS) -------------------- */

/* Linux x86_64 DRM mode structures (stable kernel UAPI). */
struct rl_drm_mode_info {
    uint32_t clock;
    uint16_t hdisplay, hsync_start, hsync_end, htotal, hskew;
    uint16_t vdisplay, vsync_start, vsync_end, vtotal, vscan;
    uint32_t vrefresh;
    uint32_t flags;
    uint32_t type;
    char name[32];
};

struct rl_drm_res {
    int count_fbs; uint32_t *fbs;
    int count_crtcs; uint32_t *crtcs;
    int count_connectors; uint32_t *connectors;
    int count_encoders; uint32_t *encoders;
    uint32_t min_width, max_width, min_height, max_height;
};

struct rl_drm_conn {
    uint32_t connector_id, encoder_id, connector_type, connector_type_id;
    int connection; /* 1=connected, 2=disconnected, 3=unknown */
    uint32_t mmWidth, mmHeight;
    int subpixel;
    int count_modes;
    struct rl_drm_mode_info *modes;
    int count_props;
    uint32_t *props;
    uint64_t *prop_values;
    int count_encoders;
    uint32_t *encoders;
};

struct rl_drm_enc {
    uint32_t encoder_id, encoder_type, crtc_id, possible_crtcs, possible_clones;
};

struct rl_drm_prop {
    uint32_t prop_id, flags;
    char name[32];
    int count_values;
    uint64_t *values;
    int count_enums;
    void *enums;
    int count_blobs;
    uint32_t *blob_ids;
};

struct rl_drm_prop_blob {
    uint32_t id, length;
    void *data;
};

struct rl_drm_version {
    int version_major, version_minor, version_patchlevel;
    int name_len; char *name;
    int date_len; char *date;
    int desc_len; char *desc;
};

struct rl_drm_create_dumb {
    uint32_t height, width, bpp, flags, handle, pitch;
    uint64_t size;
};

struct rl_drm_map_dumb {
    uint32_t handle, pad;
    uint64_t offset;
};

struct rl_drm_destroy_dumb {
    uint32_t handle;
};

#define RL_DRM_IOCTL_CREATE_DUMB  0xC02064B2UL
#define RL_DRM_IOCTL_MAP_DUMB     0xC01064B3UL
#define RL_DRM_IOCTL_DESTROY_DUMB 0xC00464B4UL
#define RL_DRM_IOCTL_SET_MASTER   0x0000641EUL
#define RL_DRM_IOCTL_DROP_MASTER  0x0000641FUL

typedef struct {
    void *lib;
    struct rl_drm_res *(*get_res)(int);
    void (*free_res)(struct rl_drm_res *);
    struct rl_drm_conn *(*get_conn)(int, uint32_t);
    struct rl_drm_conn *(*get_conn_cur)(int, uint32_t);
    void (*free_conn)(struct rl_drm_conn *);
    struct rl_drm_enc *(*get_enc)(int, uint32_t);
    void (*free_enc)(struct rl_drm_enc *);
    int (*set_crtc)(int, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t *, int, struct rl_drm_mode_info *);
    int (*add_fb)(int, uint32_t, uint32_t, uint8_t, uint8_t, uint32_t, uint32_t, uint32_t *);
    int (*rm_fb)(int, uint32_t);
    int (*page_flip)(int, uint32_t, uint32_t, uint32_t, void *);
    struct rl_drm_prop *(*get_prop)(int, uint32_t);
    void (*free_prop)(struct rl_drm_prop *);
    struct rl_drm_prop_blob *(*get_blob)(int, uint32_t);
    void (*free_blob)(struct rl_drm_prop_blob *);
    int (*conn_set_prop)(int, uint32_t, uint32_t, uint64_t);
    int (*set_cursor)(int, uint32_t, uint32_t, uint32_t, uint32_t);
    int (*move_cursor)(int, uint32_t, int, int);
    struct rl_drm_version *(*get_version)(int);
    void (*free_version)(struct rl_drm_version *);
    int (*ioctl_fn)(int, unsigned long, void *);
    int (*handle_event)(int, void *);
} rl_drm_api_t;

static rl_drm_api_t g_drm;

static int rl_drm_load(void) {
    if (g_drm.lib) return 0;
    void *lib = dlopen("libdrm.so.2", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) lib = dlopen("libdrm.so", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) return -1;
    g_drm.get_res = dlsym(lib, "drmModeGetResources");
    g_drm.free_res = dlsym(lib, "drmModeFreeResources");
    g_drm.get_conn = dlsym(lib, "drmModeGetConnector");
    g_drm.get_conn_cur = dlsym(lib, "drmModeGetConnectorCurrent");
    g_drm.free_conn = dlsym(lib, "drmModeFreeConnector");
    g_drm.get_enc = dlsym(lib, "drmModeGetEncoder");
    g_drm.free_enc = dlsym(lib, "drmModeFreeEncoder");
    g_drm.set_crtc = dlsym(lib, "drmModeSetCrtc");
    g_drm.add_fb = dlsym(lib, "drmModeAddFB");
    g_drm.rm_fb = dlsym(lib, "drmModeRmFB");
    g_drm.page_flip = dlsym(lib, "drmModePageFlip");
    g_drm.get_prop = dlsym(lib, "drmModeGetProperty");
    g_drm.free_prop = dlsym(lib, "drmModeFreeProperty");
    g_drm.get_blob = dlsym(lib, "drmModeGetPropertyBlob");
    g_drm.free_blob = dlsym(lib, "drmModeFreePropertyBlob");
    g_drm.conn_set_prop = dlsym(lib, "drmModeConnectorSetProperty");
    g_drm.set_cursor = dlsym(lib, "drmModeSetCursor");
    g_drm.move_cursor = dlsym(lib, "drmModeMoveCursor");
    g_drm.get_version = dlsym(lib, "drmGetVersion");
    g_drm.free_version = dlsym(lib, "drmFreeVersion");
    g_drm.ioctl_fn = dlsym(lib, "drmIoctl");
    g_drm.handle_event = dlsym(lib, "drmHandleEvent");
    if (!g_drm.get_res || !g_drm.get_conn || !g_drm.set_crtc) {
        dlclose(lib);
        return -1;
    }
    g_drm.lib = lib;
    return 0;
}

int32_t rl_drm_driver_name(int32_t fd, uint8_t *buf, uint64_t cap) {
    if (rl_drm_load() < 0 || !g_drm.get_version) return -1;
    struct rl_drm_version *v = g_drm.get_version(fd);
    if (!v || !v->name) return -1;
    size_t n = (size_t)v->name_len;
    if (n > (size_t)cap) n = (size_t)cap;
    memcpy(buf, v->name, n);
    g_drm.free_version(v);
    return (int32_t)n;
}

int32_t rl_drm_set_master(int32_t fd) { return ioctl(fd, RL_DRM_IOCTL_SET_MASTER, 0); }
int32_t rl_drm_drop_master(int32_t fd) { return ioctl(fd, RL_DRM_IOCTL_DROP_MASTER, 0); }

int32_t rl_drm_has_connected(int32_t fd, int32_t force) {
    if (rl_drm_load() < 0) return -1;
    struct rl_drm_res *res = g_drm.get_res(fd);
    if (!res) return -1;
    int found = 0;
    for (int i = 0; i < res->count_connectors; i++) {
        struct rl_drm_conn *c = force ? g_drm.get_conn(fd, res->connectors[i])
                                      : g_drm.get_conn_cur(fd, res->connectors[i]);
        if (c) {
            if (c->connection == 1) found = 1;
            g_drm.free_conn(c);
        }
        if (found) break;
    }
    g_drm.free_res(res);
    return found;
}

/* What tells one monitor from another: its EDID's content. The blob's number
 * changes each time the kernel reads the same monitor again. */
static uint64_t rl_drm_blob_mark(int32_t fd, uint32_t id) {
    if (!id || !g_drm.get_blob) return 0;
    struct rl_drm_prop_blob *b = g_drm.get_blob(fd, id);
    if (!b) return 0;
    uint64_t mark = 1469598103934665603ULL;
    for (uint32_t i = 0; i < b->length; i++) mark = (mark ^ ((uint8_t *)b->data)[i]) * 1099511628211ULL;
    if (g_drm.free_blob) g_drm.free_blob(b);
    return mark;
}

/* Pack connectors: id|type|connection|w|h|dpms_prop|edid_blob\n */
int32_t rl_drm_list_connectors_dyn(int32_t fd, int32_t force, uint64_t *out_handle, uint64_t *out_len) {
    if (rl_drm_load() < 0) return -1;
    struct rl_drm_res *res = g_drm.get_res(fd);
    if (!res) return -1;
    rl_buf_t b = {0};
    for (int i = 0; i < res->count_connectors; i++) {
        uint32_t cid = res->connectors[i];
        struct rl_drm_conn *c = force ? g_drm.get_conn(fd, cid)
                                      : g_drm.get_conn_cur(fd, cid);
        if (!c) continue;
        uint32_t pref_w = 0, pref_h = 0;
        if (c->count_modes > 0) {
            int chosen = 0;
            for (int m = 0; m < c->count_modes; m++) {
                if (c->modes[m].type & 0x08 /* DRM_MODE_TYPE_PREFERRED */) {
                    chosen = m;
                    break;
                }
            }
            pref_w = c->modes[chosen].hdisplay;
            pref_h = c->modes[chosen].vdisplay;
        }
        uint32_t dpms_prop = 0;
        uint64_t edid_blob = 0;
        for (int p = 0; p < c->count_props; p++) {
            struct rl_drm_prop *pr = g_drm.get_prop(fd, c->props[p]);
            if (!pr) continue;
            if (strcmp(pr->name, "DPMS") == 0) dpms_prop = pr->prop_id;
            else if (strcmp(pr->name, "EDID") == 0) edid_blob = rl_drm_blob_mark(fd, (uint32_t)c->prop_values[p]);
            g_drm.free_prop(pr);
        }
        char line[160];
        int n = snprintf(line, sizeof(line), "%u\t%u\t%d\t%u\t%u\t%u\t%llu\n",
                         c->connector_id, c->connector_type, c->connection,
                         pref_w, pref_h, dpms_prop, (unsigned long long)edid_blob);
        rl_buf_append(&b, line, (size_t)n);
        g_drm.free_conn(c);
    }
    g_drm.free_res(res);
    *out_handle = rl_buf_pack_handle(&b, out_len);
    return 0;
}

typedef struct {
    uint32_t conn_id;
    uint32_t crtc_id;
    uint32_t dpms_prop;
    uint32_t width, height;
    struct rl_drm_mode_info mode;
    uint32_t fb_id[2];
    uint32_t dumb_handle[2];
    uint32_t pitch[2];
    uint64_t size[2];
    uint8_t *map[2];
    int front;
} rl_kms_out_t;

int32_t rl_drm_output_open(int32_t fd, uint32_t conn_id, uint64_t *out_handle, uint32_t *out_w, uint32_t *out_h) {
    if (rl_drm_load() < 0) return -1;
    struct rl_drm_res *res = g_drm.get_res(fd);
    if (!res) return -1;
    struct rl_drm_conn *c = g_drm.get_conn(fd, conn_id);
    if (!c || c->connection != 1 || c->count_modes == 0) {
        if (c) g_drm.free_conn(c);
        g_drm.free_res(res);
        return -1;
    }
    int chosen_m = 0;
    for (int m = 0; m < c->count_modes; m++) {
        if (c->modes[m].type & 0x08) { chosen_m = m; break; }
    }
    uint32_t crtc_id = 0;
    if (c->encoder_id) {
        struct rl_drm_enc *e = g_drm.get_enc(fd, c->encoder_id);
        if (e) { crtc_id = e->crtc_id; g_drm.free_enc(e); }
    }
    if (!crtc_id) {
        for (int i = 0; i < c->count_encoders && !crtc_id; i++) {
            struct rl_drm_enc *e = g_drm.get_enc(fd, c->encoders[i]);
            if (!e) continue;
            for (int k = 0; k < res->count_crtcs; k++) {
                if (e->possible_crtcs & (1U << k)) { crtc_id = res->crtcs[k]; break; }
            }
            g_drm.free_enc(e);
        }
    }
    if (!crtc_id) {
        g_drm.free_conn(c);
        g_drm.free_res(res);
        return -1;
    }
    rl_kms_out_t *ko = (rl_kms_out_t *)calloc(1, sizeof(*ko));
    if (!ko) { g_drm.free_conn(c); g_drm.free_res(res); return -1; }
    ko->conn_id = conn_id;
    ko->crtc_id = crtc_id;
    ko->mode = c->modes[chosen_m];
    ko->width = ko->mode.hdisplay;
    ko->height = ko->mode.vdisplay;
    for (int p = 0; p < c->count_props; p++) {
        struct rl_drm_prop *pr = g_drm.get_prop(fd, c->props[p]);
        if (pr) {
            if (strcmp(pr->name, "DPMS") == 0) ko->dpms_prop = pr->prop_id;
            g_drm.free_prop(pr);
        }
    }
    g_drm.free_conn(c);
    g_drm.free_res(res);
    for (int i = 0; i < 2; i++) {
        struct rl_drm_create_dumb creq;
        memset(&creq, 0, sizeof(creq));
        creq.width = ko->width;
        creq.height = ko->height;
        creq.bpp = 32;
        if (ioctl(fd, RL_DRM_IOCTL_CREATE_DUMB, &creq) < 0) goto fail;
        ko->dumb_handle[i] = creq.handle;
        ko->pitch[i] = creq.pitch;
        ko->size[i] = creq.size;
        if (g_drm.add_fb(fd, ko->width, ko->height, 24, 32, creq.pitch, creq.handle, &ko->fb_id[i]) < 0) goto fail;
        struct rl_drm_map_dumb mreq;
        memset(&mreq, 0, sizeof(mreq));
        mreq.handle = creq.handle;
        if (ioctl(fd, RL_DRM_IOCTL_MAP_DUMB, &mreq) < 0) goto fail;
        uint8_t *m = (uint8_t *)mmap(NULL, (size_t)creq.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)mreq.offset);
        if (m == MAP_FAILED) goto fail;
        ko->map[i] = m;
        memset(m, 0, (size_t)creq.size);
    }
    *out_handle = (uint64_t)(uintptr_t)ko;
    *out_w = ko->width;
    *out_h = ko->height;
    return 0;
fail:
    for (int i = 0; i < 2; i++) {
        if (ko->map[i]) munmap(ko->map[i], (size_t)ko->size[i]);
        if (ko->fb_id[i]) g_drm.rm_fb(fd, ko->fb_id[i]);
        if (ko->dumb_handle[i]) {
            struct rl_drm_destroy_dumb dreq = {ko->dumb_handle[i]};
            ioctl(fd, RL_DRM_IOCTL_DESTROY_DUMB, &dreq);
        }
    }
    free(ko);
    return -1;
}

void rl_drm_output_close(int32_t fd, uint64_t handle) {
    rl_kms_out_t *ko = (rl_kms_out_t *)(uintptr_t)handle;
    if (!ko) return;
    for (int i = 0; i < 2; i++) {
        if (ko->map[i]) munmap(ko->map[i], (size_t)ko->size[i]);
        if (ko->fb_id[i]) g_drm.rm_fb(fd, ko->fb_id[i]);
        if (ko->dumb_handle[i]) {
            struct rl_drm_destroy_dumb dreq = {ko->dumb_handle[i]};
            ioctl(fd, RL_DRM_IOCTL_DESTROY_DUMB, &dreq);
        }
    }
    free(ko);
}

int32_t rl_drm_output_present(int32_t fd, uint64_t handle, const uint8_t *xrgb, uint32_t stride, int32_t modeset) {
    rl_kms_out_t *ko = (rl_kms_out_t *)(uintptr_t)handle;
    if (!ko || !xrgb) return -1;
    int back = 1 - ko->front;
    uint32_t copy_w = ko->width * 4;
    if (stride < copy_w) copy_w = stride;
    if (ko->pitch[back] < copy_w) copy_w = ko->pitch[back];
    for (uint32_t y = 0; y < ko->height; y++) {
        memcpy(ko->map[back] + (size_t)y * ko->pitch[back],
               xrgb + (size_t)y * stride, copy_w);
    }
    int rc;
    if (modeset) {
        rc = g_drm.set_crtc(fd, ko->crtc_id, ko->fb_id[back], 0, 0, &ko->conn_id, 1, &ko->mode);
    } else {
        rc = g_drm.page_flip(fd, ko->crtc_id, ko->fb_id[back], 0x01 /* DRM_MODE_PAGE_FLIP_EVENT */, NULL);
        if (rc < 0) {
            rc = g_drm.set_crtc(fd, ko->crtc_id, ko->fb_id[back], 0, 0, &ko->conn_id, 1, &ko->mode);
        }
    }
    if (rc == 0) ko->front = back;
    return rc;
}

int32_t rl_drm_output_dpms(int32_t fd, uint64_t handle, int32_t on) {
    rl_kms_out_t *ko = (rl_kms_out_t *)(uintptr_t)handle;
    if (!ko) return -1;
    if (ko->dpms_prop && g_drm.conn_set_prop) {
        return g_drm.conn_set_prop(fd, ko->conn_id, ko->dpms_prop, on ? 0ULL : 3ULL);
    }
    if (!on) {
        return g_drm.set_crtc(fd, ko->crtc_id, 0, 0, 0, NULL, 0, NULL);
    }
    return g_drm.set_crtc(fd, ko->crtc_id, ko->fb_id[ko->front], 0, 0, &ko->conn_id, 1, &ko->mode);
}

int32_t rl_drm_drain_events(int32_t fd) {
    uint8_t buf[1024];
    ssize_t n = read(fd, buf, sizeof(buf));
    return (int32_t)n;
}

/* -------------------- dlopen: libdbus-1.so.3 (logind/elogind) -------------------- */

typedef struct {
    void *lib;
    void *(*bus_open_private)(const char *, void *);
    void (*conn_close)(void *);
    void (*conn_unref)(void *);
    void (*conn_set_exit)(void *, int);
    int (*conn_get_fd)(void *, int *);
    int (*conn_read_write)(void *, int);
    void *(*conn_pop_msg)(void *);
    void *(*conn_send_with_reply_block)(void *, void *, int, void *);
    void *(*msg_new_method)(const char *, const char *, const char *, const char *);
    void (*msg_unref)(void *);
    int (*msg_get_type)(void *);
    const char *(*msg_get_interface)(void *);
    const char *(*msg_get_member)(void *);
    int (*msg_iter_init)(void *, void *);
    void (*msg_iter_init_append)(void *, void *);
    int (*msg_iter_append_basic)(void *, int, const void *);
    int (*msg_iter_get_arg_type)(void *);
    void (*msg_iter_get_basic)(void *, void *);
    int (*msg_iter_next)(void *);
    void (*msg_iter_recurse)(void *, void *);
    void (*bus_add_match)(void *, const char *, void *);
    void (*error_init)(void *);
    void (*error_free)(void *);
    int (*error_is_set)(const void *);
} rl_dbus_api_t;

typedef struct { uint64_t opaque[16]; } rl_dbus_iter_t;
typedef struct { const char *name; const char *message; uint32_t dummy[8]; } rl_dbus_err_t;

static rl_dbus_api_t g_dbus;

static int rl_dbus_load(void) {
    if (g_dbus.lib) return 0;
    void *lib = dlopen("libdbus-1.so.3", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) lib = dlopen("libdbus-1.so", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) return -1;
    g_dbus.bus_open_private = dlsym(lib, "dbus_connection_open_private");
    g_dbus.conn_close = dlsym(lib, "dbus_connection_close");
    g_dbus.conn_unref = dlsym(lib, "dbus_connection_unref");
    g_dbus.conn_set_exit = dlsym(lib, "dbus_connection_set_exit_on_disconnect");
    g_dbus.conn_get_fd = dlsym(lib, "dbus_connection_get_unix_fd");
    g_dbus.conn_read_write = dlsym(lib, "dbus_connection_read_write");
    g_dbus.conn_pop_msg = dlsym(lib, "dbus_connection_pop_message");
    g_dbus.conn_send_with_reply_block = dlsym(lib, "dbus_connection_send_with_reply_and_block");
    g_dbus.msg_new_method = dlsym(lib, "dbus_message_new_method_call");
    g_dbus.msg_unref = dlsym(lib, "dbus_message_unref");
    g_dbus.msg_get_type = dlsym(lib, "dbus_message_get_type");
    g_dbus.msg_get_interface = dlsym(lib, "dbus_message_get_interface");
    g_dbus.msg_get_member = dlsym(lib, "dbus_message_get_member");
    g_dbus.msg_iter_init = dlsym(lib, "dbus_message_iter_init");
    g_dbus.msg_iter_init_append = dlsym(lib, "dbus_message_iter_init_append");
    g_dbus.msg_iter_append_basic = dlsym(lib, "dbus_message_iter_append_basic");
    g_dbus.msg_iter_get_arg_type = dlsym(lib, "dbus_message_iter_get_arg_type");
    g_dbus.msg_iter_get_basic = dlsym(lib, "dbus_message_iter_get_basic");
    g_dbus.msg_iter_next = dlsym(lib, "dbus_message_iter_next");
    g_dbus.msg_iter_recurse = dlsym(lib, "dbus_message_iter_recurse");
    g_dbus.bus_add_match = dlsym(lib, "dbus_bus_add_match");
    g_dbus.error_init = dlsym(lib, "dbus_error_init");
    g_dbus.error_free = dlsym(lib, "dbus_error_free");
    g_dbus.error_is_set = dlsym(lib, "dbus_error_is_set");
    int (*bus_register)(void *, void *) = dlsym(lib, "dbus_bus_register");
    (void)bus_register;
    if (!g_dbus.bus_open_private || !g_dbus.conn_send_with_reply_block) {
        dlclose(lib);
        return -1;
    }
    g_dbus.lib = lib;
    return 0;
}

static void *rl_dbus_connect_system(void) {
    if (rl_dbus_load() < 0) return NULL;
    int (*bus_register)(void *, void *) = dlsym(g_dbus.lib, "dbus_bus_register");
    rl_dbus_err_t err;
    g_dbus.error_init(&err);
    void *conn = g_dbus.bus_open_private("unix:path=/run/dbus/system_bus_socket", &err);
    if (!conn || g_dbus.error_is_set(&err)) {
        g_dbus.error_free(&err);
        if (conn) { g_dbus.conn_close(conn); g_dbus.conn_unref(conn); }
        return NULL;
    }
    g_dbus.conn_set_exit(conn, 0);
    if (bus_register && !bus_register(conn, &err)) {
        g_dbus.error_free(&err);
        g_dbus.conn_close(conn);
        g_dbus.conn_unref(conn);
        return NULL;
    }
    g_dbus.error_free(&err);
    return conn;
}

static int rl_dbus_can_action(void *conn, const char *method, int timeout_ms) {
    void *msg = g_dbus.msg_new_method("org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", method);
    if (!msg) return 0;
    rl_dbus_err_t err;
    g_dbus.error_init(&err);
    void *rep = g_dbus.conn_send_with_reply_block(conn, msg, timeout_ms, &err);
    g_dbus.msg_unref(msg);
    if (!rep || g_dbus.error_is_set(&err)) {
        g_dbus.error_free(&err);
        if (rep) g_dbus.msg_unref(rep);
        return 0;
    }
    rl_dbus_iter_t it;
    int yes = 0;
    if (g_dbus.msg_iter_init(rep, &it) && g_dbus.msg_iter_get_arg_type(&it) == 's') {
        const char *val = NULL;
        g_dbus.msg_iter_get_basic(&it, &val);
        if (val && strcmp(val, "yes") == 0) yes = 1;
    }
    g_dbus.msg_unref(rep);
    return yes;
}

static int rl_dbus_prop_get(void *conn, const char *path, const char *iface, const char *prop, int timeout_ms, char *out_str, size_t str_cap, uint64_t *out_u64, int *out_bool) {
    void *msg = g_dbus.msg_new_method("org.freedesktop.login1", path, "org.freedesktop.DBus.Properties", "Get");
    if (!msg) return -1;
    rl_dbus_iter_t ap;
    g_dbus.msg_iter_init_append(msg, &ap);
    g_dbus.msg_iter_append_basic(&ap, 's', &iface);
    g_dbus.msg_iter_append_basic(&ap, 's', &prop);
    rl_dbus_err_t err;
    g_dbus.error_init(&err);
    void *rep = g_dbus.conn_send_with_reply_block(conn, msg, timeout_ms, &err);
    g_dbus.msg_unref(msg);
    if (!rep || g_dbus.error_is_set(&err)) {
        g_dbus.error_free(&err);
        if (rep) g_dbus.msg_unref(rep);
        return -1;
    }
    rl_dbus_iter_t it, var;
    int rc = -1;
    if (g_dbus.msg_iter_init(rep, &it) && g_dbus.msg_iter_get_arg_type(&it) == 'v') {
        g_dbus.msg_iter_recurse(&it, &var);
        int t = g_dbus.msg_iter_get_arg_type(&var);
        if (t == 's' && out_str) {
            const char *s = NULL;
            g_dbus.msg_iter_get_basic(&var, &s);
            snprintf(out_str, str_cap, "%s", s ? s : "");
            rc = 0;
        } else if (t == 'u' && out_u64) {
            uint32_t v = 0;
            g_dbus.msg_iter_get_basic(&var, &v);
            *out_u64 = v;
            rc = 0;
        } else if (t == 't' && out_u64) {
            uint64_t v = 0;
            g_dbus.msg_iter_get_basic(&var, &v);
            *out_u64 = v;
            rc = 0;
        } else if (t == 'b' && out_bool) {
            int v = 0;
            g_dbus.msg_iter_get_basic(&var, &v);
            *out_bool = v ? 1 : 0;
            rc = 0;
        }
    }
    g_dbus.msg_unref(rep);
    return rc;
}

int32_t rl_login1_open(uint64_t *out_conn) {
    void *c = rl_dbus_connect_system();
    if (!c) return -1;
    if (g_dbus.bus_add_match) {
        rl_dbus_err_t err;
        g_dbus.error_init(&err);
        g_dbus.bus_add_match(c, "type='signal',sender='org.freedesktop.login1',path_namespace='/org/freedesktop/login1'", &err);
        g_dbus.error_free(&err);
    }
    *out_conn = (uint64_t)(uintptr_t)c;
    return 0;
}

void rl_login1_close(uint64_t conn) {
    void *c = (void *)(uintptr_t)conn;
    if (!c) return;
    g_dbus.conn_close(c);
    g_dbus.conn_unref(c);
}

int32_t rl_login1_fd(uint64_t conn) {
    void *c = (void *)(uintptr_t)conn;
    if (!c || !g_dbus.conn_get_fd) return -1;
    int fd = -1;
    if (g_dbus.conn_get_fd(c, &fd)) return fd;
    return -1;
}

int32_t rl_login1_drain_signals(uint64_t conn) {
    void *c = (void *)(uintptr_t)conn;
    if (!c) return 0;
    if (g_dbus.conn_read_write) g_dbus.conn_read_write(c, 0);
    int saw = 0;
    void *m;
    while ((m = g_dbus.conn_pop_msg(c)) != NULL) {
        if (g_dbus.msg_get_type(m) == 4 /* DBUS_MESSAGE_TYPE_SIGNAL */) saw = 1;
        g_dbus.msg_unref(m);
    }
    return saw;
}

/* Query view as TSV:
 * Line 1: avail\tsleep\trestart\tshut_down
 * Lines 2+: id\tuser\tuid\tconsole\tkind\tstate\tdesktop\tsince\tseat\tremote
 */
int32_t rl_login1_query_dyn(uint64_t conn, uint64_t *out_handle, uint64_t *out_len) {
    void *c = (void *)(uintptr_t)conn;
    if (!c) return -1;
    int sleep_ok = rl_dbus_can_action(c, "CanSuspend", 5000);
    int restart_ok = rl_dbus_can_action(c, "CanReboot", 5000);
    int power_ok = rl_dbus_can_action(c, "CanPowerOff", 5000);
    void *msg = g_dbus.msg_new_method("org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "ListSessions");
    if (!msg) return -1;
    rl_dbus_err_t err;
    g_dbus.error_init(&err);
    void *rep = g_dbus.conn_send_with_reply_block(c, msg, 5000, &err);
    g_dbus.msg_unref(msg);
    if (!rep || g_dbus.error_is_set(&err)) {
        g_dbus.error_free(&err);
        if (rep) g_dbus.msg_unref(rep);
        return -1;
    }
    rl_buf_t b = {0};
    char hdr[64];
    int hn = snprintf(hdr, sizeof(hdr), "1\t%d\t%d\t%d\n", sleep_ok, restart_ok, power_ok);
    rl_buf_append(&b, hdr, (size_t)hn);

    rl_dbus_iter_t it, arr, st;
    if (g_dbus.msg_iter_init(rep, &it) && g_dbus.msg_iter_get_arg_type(&it) == 'a') {
        g_dbus.msg_iter_recurse(&it, &arr);
        while (g_dbus.msg_iter_get_arg_type(&arr) == 'r') {
            g_dbus.msg_iter_recurse(&arr, &st);
            const char *sid = "", *user = "", *seat = "", *spath = "";
            uint32_t uid = 0;
            g_dbus.msg_iter_get_basic(&st, &sid);
            g_dbus.msg_iter_next(&st);
            g_dbus.msg_iter_get_basic(&st, &uid);
            g_dbus.msg_iter_next(&st);
            g_dbus.msg_iter_get_basic(&st, &user);
            g_dbus.msg_iter_next(&st);
            g_dbus.msg_iter_get_basic(&st, &seat);
            g_dbus.msg_iter_next(&st);
            g_dbus.msg_iter_get_basic(&st, &spath);
            if (spath && spath[0]) {
                char cls[64] = {0}, kind[64] = {0}, state[64] = {0}, desktop[128] = {0};
                uint64_t vtnr = 0, ts_us = 0;
                int remote = 0;
                rl_dbus_prop_get(c, spath, "org.freedesktop.login1.Session", "Class", 3000, cls, sizeof(cls), NULL, NULL);
                if (cls[0] == '\0' || strcmp(cls, "user") == 0) {
                    rl_dbus_prop_get(c, spath, "org.freedesktop.login1.Session", "VTNr", 3000, NULL, 0, &vtnr, NULL);
                    rl_dbus_prop_get(c, spath, "org.freedesktop.login1.Session", "Type", 3000, kind, sizeof(kind), NULL, NULL);
                    rl_dbus_prop_get(c, spath, "org.freedesktop.login1.Session", "State", 3000, state, sizeof(state), NULL, NULL);
                    rl_dbus_prop_get(c, spath, "org.freedesktop.login1.Session", "Desktop", 3000, desktop, sizeof(desktop), NULL, NULL);
                    rl_dbus_prop_get(c, spath, "org.freedesktop.login1.Session", "Timestamp", 3000, NULL, 0, &ts_us, NULL);
                    rl_dbus_prop_get(c, spath, "org.freedesktop.login1.Session", "Remote", 3000, NULL, 0, NULL, &remote);
                    char line[512];
                    int n = snprintf(line, sizeof(line), "%s\t%s\t%u\t%llu\t%s\t%s\t%s\t%llu\t%s\t%d\n",
                                     sid ? sid : "", user ? user : "", uid, (unsigned long long)vtnr,
                                     kind, state, desktop, (unsigned long long)(ts_us / 1000000ULL),
                                     seat ? seat : "", remote);
                    rl_buf_append(&b, line, (size_t)n);
                }
            }
            g_dbus.msg_iter_next(&arr);
        }
    }
    g_dbus.msg_unref(rep);
    *out_handle = rl_buf_pack_handle(&b, out_len);
    return 0;
}

int32_t rl_login1_activate(uint64_t conn, const char *session_id, uint8_t *err_buf, uint64_t err_cap) {
    void *c = (void *)(uintptr_t)conn;
    if (!c) return -1;
    void *msg = g_dbus.msg_new_method("org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "ActivateSession");
    if (!msg) return -1;
    rl_dbus_iter_t ap;
    g_dbus.msg_iter_init_append(msg, &ap);
    g_dbus.msg_iter_append_basic(&ap, 's', &session_id);
    rl_dbus_err_t err;
    g_dbus.error_init(&err);
    void *rep = g_dbus.conn_send_with_reply_block(c, msg, 15000, &err);
    g_dbus.msg_unref(msg);
    if (!rep || g_dbus.error_is_set(&err)) {
        if (err_buf && err_cap > 0) snprintf((char *)err_buf, (size_t)err_cap, "%s", err.message ? err.message : "ActivateSession failed");
        g_dbus.error_free(&err);
        if (rep) g_dbus.msg_unref(rep);
        return -1;
    }
    g_dbus.msg_unref(rep);
    return 0;
}

int32_t rl_login1_power(uint64_t conn, int32_t action, uint8_t *err_buf, uint64_t err_cap) {
    void *c = (void *)(uintptr_t)conn;
    if (!c) return -1;
    const char *method = (action == 0) ? "Suspend" : (action == 1) ? "Reboot" : "PowerOff";
    void *msg = g_dbus.msg_new_method("org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", method);
    if (!msg) return -1;
    int interactive = 0;
    rl_dbus_iter_t ap;
    g_dbus.msg_iter_init_append(msg, &ap);
    g_dbus.msg_iter_append_basic(&ap, 'b', &interactive);
    rl_dbus_err_t err;
    g_dbus.error_init(&err);
    void *rep = g_dbus.conn_send_with_reply_block(c, msg, 15000, &err);
    g_dbus.msg_unref(msg);
    if (!rep || g_dbus.error_is_set(&err)) {
        if (err_buf && err_cap > 0) snprintf((char *)err_buf, (size_t)err_cap, "%s", err.message ? err.message : "Power action failed");
        g_dbus.error_free(&err);
        if (rep) g_dbus.msg_unref(rep);
        return -1;
    }
    g_dbus.msg_unref(rep);
    return 0;
}

int32_t rl_login1_terminate_user(uint32_t uid) {
    void *c = rl_dbus_connect_system();
    if (!c) return -1;
    void *msg = g_dbus.msg_new_method("org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "TerminateUser");
    if (!msg) { g_dbus.conn_close(c); g_dbus.conn_unref(c); return -1; }
    rl_dbus_iter_t ap;
    g_dbus.msg_iter_init_append(msg, &ap);
    g_dbus.msg_iter_append_basic(&ap, 'u', &uid);
    rl_dbus_err_t err;
    g_dbus.error_init(&err);
    void *rep = g_dbus.conn_send_with_reply_block(c, msg, 4000, &err);
    g_dbus.msg_unref(msg);
    int rc = (rep && !g_dbus.error_is_set(&err)) ? 0 : -1;
    g_dbus.error_free(&err);
    if (rep) g_dbus.msg_unref(rep);
    g_dbus.conn_close(c);
    g_dbus.conn_unref(c);
    return rc;
}

/* -------------------- dlopen: libinput.so.10 & libxkbcommon.so.0 -------------------- */

struct rl_libinput_interface {
    int (*open_restricted)(const char *path, int flags, void *user_data);
    void (*close_restricted)(int fd, void *user_data);
};

typedef struct {
    void *lib;
    void *(*path_create_context)(const struct rl_libinput_interface *, void *);
    void *(*path_add_device)(void *, const char *);
    void (*path_remove_device)(void *);
    int (*get_fd)(void *);
    int (*dispatch)(void *);
    void *(*get_event)(void *);
    void (*event_destroy)(void *);
    int (*event_get_type)(void *);
    void *(*event_get_kb)(void *);
    uint32_t (*kb_get_key)(void *);
    int (*kb_get_key_state)(void *);
    void *(*event_get_ptr)(void *);
    double (*ptr_get_dx)(void *);
    double (*ptr_get_dy)(void *);
    uint32_t (*ptr_get_button)(void *);
    int (*ptr_get_button_state)(void *);
    void *(*event_get_touch)(void *);
    double (*touch_get_x_transformed)(void *, uint32_t);
    double (*touch_get_y_transformed)(void *, uint32_t);
    void *(*event_get_switch)(void *);
    int (*switch_get_switch)(void *);
    int (*switch_get_state)(void *);
    void (*unref)(void *);
    void (*suspend)(void *);
    int (*resume)(void *);
} rl_input_api_t;

static rl_input_api_t g_inp;
static int g_inp_sock_fd = -1;
static uint64_t g_inp_req_id = 1;
static rl_buf_t g_inp_pending; /* queued non-Device packets stored as u32 len + bytes */

typedef struct {
    uint64_t req_id;
    int fd;
} rl_inp_fd_entry_t;

static rl_inp_fd_entry_t g_inp_fds[64];
static int g_inp_nfds = 0;

static int rl_inp_open_restricted(const char *path, int flags, void *user_data) {
    (void)flags; (void)user_data;
    if (g_inp_sock_fd < 0) return -EACCES;
    uint64_t rid = g_inp_req_id++;
    rl_buf_t b = {0};
    char hdr[96];
    int hn = snprintf(hdr, sizeof(hdr), "{\"type\":\"open_device\",\"request_id\":%llu,\"path\":\"", (unsigned long long)rid);
    rl_buf_append(&b, hdr, (size_t)hn);
    rl_json_escape_append(&b, path);
    rl_buf_append(&b, "\"}\n", 3);
    int64_t sent = rl_send_seqpacket(g_inp_sock_fd, b.data, b.len, NULL, 0);
    free(b.data);
    if (sent < 0) return -errno;
    for (int tries = 0; tries < 64; tries++) {
        uint8_t msg[131072];
        int32_t fds[4] = {-1, -1, -1, -1};
        int32_t nfds = 0, trunc = 0;
        int64_t got = rl_recv_seqpacket(g_inp_sock_fd, msg, sizeof(msg) - 1, fds, &nfds, &trunc);
        if (got <= 0) {
            for (int i = 0; i < nfds; i++) close(fds[i]);
            return -EIO;
        }
        msg[got] = 0;
        if (rl_json_is_type((const char *)msg, "device") && nfds == 1) {
            if (g_inp_nfds < 64) {
                g_inp_fds[g_inp_nfds].req_id = rid;
                g_inp_fds[g_inp_nfds].fd = fds[0];
                g_inp_nfds++;
            }
            return fds[0];
        }
        if (rl_json_is_type((const char *)msg, "device_refused")) {
            for (int i = 0; i < nfds; i++) close(fds[i]);
            return -EACCES;
        }
        for (int i = 0; i < nfds; i++) close(fds[i]);
        uint32_t l = (uint32_t)got;
        rl_buf_append(&g_inp_pending, &l, 4);
        rl_buf_append(&g_inp_pending, msg, (size_t)got);
    }
    return -EIO;
}

static void rl_inp_close_restricted(int fd, void *user_data) {
    (void)user_data;
    for (int i = 0; i < g_inp_nfds; i++) {
        if (g_inp_fds[i].fd == fd) {
            uint64_t rid = g_inp_fds[i].req_id;
            g_inp_fds[i] = g_inp_fds[--g_inp_nfds];
            if (g_inp_sock_fd >= 0) {
                char msg[96];
                int n = snprintf(msg, sizeof(msg), "{\"type\":\"close_device\",\"request_id\":%llu}\n", (unsigned long long)rid);
                rl_send_seqpacket(g_inp_sock_fd, (const uint8_t *)msg, (uint64_t)n, NULL, 0);
            }
            break;
        }
    }
    close(fd);
}

static struct rl_libinput_interface g_inp_iface = {
    rl_inp_open_restricted,
    rl_inp_close_restricted,
};

static int rl_inp_load(void) {
    if (g_inp.lib) return 0;
    void *lib = dlopen("libinput.so.10", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) lib = dlopen("libinput.so", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) return -1;
    g_inp.path_create_context = dlsym(lib, "libinput_path_create_context");
    g_inp.path_add_device = dlsym(lib, "libinput_path_add_device");
    g_inp.path_remove_device = dlsym(lib, "libinput_path_remove_device");
    g_inp.get_fd = dlsym(lib, "libinput_get_fd");
    g_inp.dispatch = dlsym(lib, "libinput_dispatch");
    g_inp.get_event = dlsym(lib, "libinput_get_event");
    g_inp.event_destroy = dlsym(lib, "libinput_event_destroy");
    g_inp.event_get_type = dlsym(lib, "libinput_event_get_type");
    g_inp.event_get_kb = dlsym(lib, "libinput_event_get_keyboard_event");
    g_inp.kb_get_key = dlsym(lib, "libinput_event_keyboard_get_key");
    g_inp.kb_get_key_state = dlsym(lib, "libinput_event_keyboard_get_key_state");
    g_inp.event_get_ptr = dlsym(lib, "libinput_event_get_pointer_event");
    g_inp.ptr_get_dx = dlsym(lib, "libinput_event_pointer_get_dx");
    g_inp.ptr_get_dy = dlsym(lib, "libinput_event_pointer_get_dy");
    g_inp.ptr_get_button = dlsym(lib, "libinput_event_pointer_get_button");
    g_inp.ptr_get_button_state = dlsym(lib, "libinput_event_pointer_get_button_state");
    g_inp.event_get_touch = dlsym(lib, "libinput_event_get_touch_event");
    g_inp.touch_get_x_transformed = dlsym(lib, "libinput_event_touch_get_x_transformed");
    g_inp.touch_get_y_transformed = dlsym(lib, "libinput_event_touch_get_y_transformed");
    g_inp.event_get_switch = dlsym(lib, "libinput_event_get_switch_event");
    g_inp.switch_get_switch = dlsym(lib, "libinput_event_switch_get_switch");
    g_inp.switch_get_state = dlsym(lib, "libinput_event_switch_get_switch_state");
    g_inp.unref = dlsym(lib, "libinput_unref");
    g_inp.suspend = dlsym(lib, "libinput_suspend");
    g_inp.resume = dlsym(lib, "libinput_resume");
    if (!g_inp.path_create_context || !g_inp.dispatch || !g_inp.get_event) {
        dlclose(lib);
        return -1;
    }
    g_inp.lib = lib;
    return 0;
}

int32_t rl_input_create(int32_t sock_fd, uint64_t *out_li) {
    if (rl_inp_load() < 0) return -1;
    g_inp_sock_fd = sock_fd;
    void *li = g_inp.path_create_context(&g_inp_iface, NULL);
    if (!li) return -1;
    *out_li = (uint64_t)(uintptr_t)li;
    return 0;
}

void rl_input_destroy(uint64_t li) {
    if (g_inp.unref && li) g_inp.unref((void *)(uintptr_t)li);
    free(g_inp_pending.data);
    g_inp_pending.data = NULL;
    g_inp_pending.len = 0;
    g_inp_pending.cap = 0;
}

int32_t rl_input_add_device(uint64_t li, const char *path) {
    if (!g_inp.path_add_device || !li) return -1;
    void *dev = g_inp.path_add_device((void *)(uintptr_t)li, path);
    return dev ? 0 : -1;
}

void rl_input_suspend(uint64_t li) {
    if (g_inp.suspend && li) g_inp.suspend((void *)(uintptr_t)li);
}

int32_t rl_input_resume(uint64_t li) {
    return (g_inp.resume && li) ? g_inp.resume((void *)(uintptr_t)li) : -1;
}

int32_t rl_input_fd(uint64_t li) {
    return (g_inp.get_fd && li) ? g_inp.get_fd((void *)(uintptr_t)li) : -1;
}

int32_t rl_input_dispatch(uint64_t li) {
    return (g_inp.dispatch && li) ? g_inp.dispatch((void *)(uintptr_t)li) : -1;
}

/* Returns queued non-Device message packet bytes if any (0 = none). */
int32_t rl_input_pop_pending(uint8_t *buf, uint64_t cap) {
    if (g_inp_pending.len < 4) return 0;
    uint32_t plen = 0;
    memcpy(&plen, g_inp_pending.data, 4);
    if (4 + plen > g_inp_pending.len || plen > cap) return -1;
    memcpy(buf, g_inp_pending.data + 4, plen);
    size_t rem = g_inp_pending.len - (4 + plen);
    if (rem > 0) memmove(g_inp_pending.data, g_inp_pending.data + 4 + plen, rem);
    g_inp_pending.len = rem;
    return (int32_t)plen;
}

/* Pop next libinput event: kind: 0=none, 1=key, 2=ptr_motion, 3=ptr_btn, 4=touch_down, 5=touch_motion, 6=touch_up, 7=lid */
int32_t rl_input_next_event(uint64_t li, uint32_t screen_w, uint32_t screen_h, int32_t *out_kind, uint32_t *out_code, int32_t *out_val, double *out_x, double *out_y) {
    if (!g_inp.get_event || !li) return 0;
    for (;;) {
        void *ev = g_inp.get_event((void *)(uintptr_t)li);
        if (!ev) { *out_kind = 0; return 0; }
        int t = g_inp.event_get_type(ev);
        if (t == 300 /* KEYBOARD_KEY */) {
            void *k = g_inp.event_get_kb(ev);
            *out_kind = 1;
            *out_code = g_inp.kb_get_key(k);
            *out_val = g_inp.kb_get_key_state(k);
            g_inp.event_destroy(ev);
            return 1;
        } else if (t == 400 /* POINTER_MOTION */) {
            void *p = g_inp.event_get_ptr(ev);
            *out_kind = 2;
            *out_x = g_inp.ptr_get_dx(p);
            *out_y = g_inp.ptr_get_dy(p);
            g_inp.event_destroy(ev);
            return 1;
        } else if (t == 402 /* POINTER_BUTTON */) {
            void *p = g_inp.event_get_ptr(ev);
            *out_kind = 3;
            *out_code = g_inp.ptr_get_button(p);
            *out_val = g_inp.ptr_get_button_state(p);
            g_inp.event_destroy(ev);
            return 1;
        } else if (t == 500 || t == 501 || t == 502 /* TOUCH DOWN/UP/MOTION */) {
            void *te = g_inp.event_get_touch(ev);
            *out_kind = (t == 500) ? 4 : (t == 502) ? 5 : 6;
            if (t != 501) {
                *out_x = g_inp.touch_get_x_transformed(te, screen_w);
                *out_y = g_inp.touch_get_y_transformed(te, screen_h);
            }
            g_inp.event_destroy(ev);
            return 1;
        } else if (t == 700 /* SWITCH_TOGGLE */) {
            void *sw = g_inp.event_get_switch(ev);
            if (g_inp.switch_get_switch(sw) == 1 /* SW_LID */) {
                *out_kind = 7;
                *out_val = g_inp.switch_get_state(sw);
                g_inp.event_destroy(ev);
                return 1;
            }
        }
        g_inp.event_destroy(ev);
    }
}

/* libxkbcommon */
struct rl_xkb_rule_names {
    const char *rules;
    const char *model;
    const char *layout;
    const char *variant;
    const char *options;
};

typedef struct {
    void *lib;
    void *(*ctx_new)(int);
    void (*ctx_unref)(void *);
    void *(*km_from_names)(void *, const struct rl_xkb_rule_names *, int);
    void (*km_unref)(void *);
    void *(*state_new)(void *);
    void (*state_unref)(void *);
    int (*state_update_key)(void *, uint32_t, int);
    uint32_t (*state_key_get_one_sym)(void *, uint32_t);
    int (*state_key_get_utf8)(void *, uint32_t, char *, size_t);
    int (*state_mod_name_is_active)(void *, const char *, int);
    int (*km_key_get_syms_by_level)(void *, uint32_t, uint32_t, uint32_t, const uint32_t **);
    uint32_t (*keysym_to_utf32)(uint32_t);
} rl_xkb_api_t;

static rl_xkb_api_t g_xkb;

static int rl_xkb_load(void) {
    if (g_xkb.lib) return 0;
    void *lib = dlopen("libxkbcommon.so.0", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) lib = dlopen("libxkbcommon.so", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) return -1;
    g_xkb.ctx_new = dlsym(lib, "xkb_context_new");
    g_xkb.ctx_unref = dlsym(lib, "xkb_context_unref");
    g_xkb.km_from_names = dlsym(lib, "xkb_keymap_new_from_names");
    g_xkb.km_unref = dlsym(lib, "xkb_keymap_unref");
    g_xkb.state_new = dlsym(lib, "xkb_state_new");
    g_xkb.state_unref = dlsym(lib, "xkb_state_unref");
    g_xkb.state_update_key = dlsym(lib, "xkb_state_update_key");
    g_xkb.state_key_get_one_sym = dlsym(lib, "xkb_state_key_get_one_sym");
    g_xkb.state_key_get_utf8 = dlsym(lib, "xkb_state_key_get_utf8");
    g_xkb.state_mod_name_is_active = dlsym(lib, "xkb_state_mod_name_is_active");
    g_xkb.km_key_get_syms_by_level = dlsym(lib, "xkb_keymap_key_get_syms_by_level");
    g_xkb.keysym_to_utf32 = dlsym(lib, "xkb_keysym_to_utf32");
    if (!g_xkb.ctx_new || !g_xkb.km_from_names || !g_xkb.state_new) {
        dlclose(lib);
        return -1;
    }
    g_xkb.lib = lib;
    return 0;
}

typedef struct {
    void *ctx;
    void *km;
    void *state;
} rl_xkb_wrap_t;

int32_t rl_xkb_create(const char *model, const char *layout, const char *variant, const char *options, uint64_t *out_handle) {
    if (rl_xkb_load() < 0) return -1;
    void *ctx = g_xkb.ctx_new(0);
    if (!ctx) return -1;
    struct rl_xkb_rule_names names = {
        NULL,
        (model && model[0]) ? model : NULL,
        (layout && layout[0]) ? layout : "us",
        (variant && variant[0]) ? variant : NULL,
        (options && options[0]) ? options : NULL,
    };
    void *km = g_xkb.km_from_names(ctx, &names, 0);
    if (!km) {
        struct rl_xkb_rule_names fb = {NULL, NULL, "us", NULL, NULL};
        km = g_xkb.km_from_names(ctx, &fb, 0);
    }
    if (!km) { g_xkb.ctx_unref(ctx); return -1; }
    void *st = g_xkb.state_new(km);
    if (!st) { g_xkb.km_unref(km); g_xkb.ctx_unref(ctx); return -1; }
    rl_xkb_wrap_t *w = (rl_xkb_wrap_t *)calloc(1, sizeof(*w));
    w->ctx = ctx; w->km = km; w->state = st;
    *out_handle = (uint64_t)(uintptr_t)w;
    return 0;
}

void rl_xkb_destroy(uint64_t h) {
    rl_xkb_wrap_t *w = (rl_xkb_wrap_t *)(uintptr_t)h;
    if (!w) return;
    if (w->state) g_xkb.state_unref(w->state);
    if (w->km) g_xkb.km_unref(w->km);
    if (w->ctx) g_xkb.ctx_unref(w->ctx);
    free(w);
}

int32_t rl_xkb_key(uint64_t h, uint32_t evdev_code, int32_t pressed, uint32_t *out_sym, int32_t *out_mods, uint8_t *utf8_buf, uint64_t utf8_cap) {
    rl_xkb_wrap_t *w = (rl_xkb_wrap_t *)(uintptr_t)h;
    if (!w) return -1;
    uint32_t kc = evdev_code + 8;
    uint32_t sym = g_xkb.state_key_get_one_sym(w->state, kc);
    int len = 0;
    if (pressed && utf8_buf && utf8_cap > 1) {
        len = g_xkb.state_key_get_utf8(w->state, kc, (char *)utf8_buf, (size_t)utf8_cap);
        if (len < 0) len = 0;
    }
    g_xkb.state_update_key(w->state, kc, pressed ? 1 : 0);
    int mods = 0;
    if (g_xkb.state_mod_name_is_active(w->state, "Control", 3) > 0) mods |= 1;
    if (g_xkb.state_mod_name_is_active(w->state, "Mod1", 3) > 0) mods |= 2;
    if (g_xkb.state_mod_name_is_active(w->state, "Shift", 3) > 0) mods |= 4;
    if (g_xkb.state_mod_name_is_active(w->state, "Lock", 3) > 0) mods |= 8;
    if (out_sym) *out_sym = sym;
    if (out_mods) *out_mods = mods;
    return len;
}

/* Extract OSK cell (4 levels of UTF-32 codepoints, 0 if none) for an evdev keycode. */
int32_t rl_xkb_osk_cell(uint64_t h, uint32_t evdev_code, uint32_t *out4) {
    rl_xkb_wrap_t *w = (rl_xkb_wrap_t *)(uintptr_t)h;
    if (!w || !g_xkb.km_key_get_syms_by_level || !g_xkb.keysym_to_utf32) return -1;
    uint32_t kc = evdev_code + 8;
    for (uint32_t lv = 0; lv < 4; lv++) {
        const uint32_t *syms = NULL;
        int n = g_xkb.km_key_get_syms_by_level(w->km, kc, 0, lv, &syms);
        uint32_t cp = 0;
        if (n == 1 && syms) cp = g_xkb.keysym_to_utf32(syms[0]);
        out4[lv] = cp;
    }
    return 0;
}

/* -------------------- dlopen: Cairo / PangoCairo / Fontconfig / librsvg -------------------- */

typedef struct { double x, y, width, height; } rl_rsvg_rect_t;
typedef struct { int width, height; double em, ex; } rl_rsvg_dim_t;

typedef struct {
    void *libcairo, *libpango, *libpangocairo, *libfc, *librsvg, *libgobj;
    void *(*cairo_image_create)(int, int, int);
    void *(*cairo_image_from_png)(const char *);
    void (*cairo_surface_destroy)(void *);
    uint8_t *(*cairo_surface_get_data)(void *);
    int (*cairo_surface_get_stride)(void *);
    int (*cairo_surface_get_width)(void *);
    int (*cairo_surface_get_height)(void *);
    void (*cairo_surface_flush)(void *);
    int (*cairo_surface_status)(void *);
    int (*cairo_surface_write_png)(void *, const char *);
    int (*cairo_surface_write_png_stream)(void *, int (*)(void *, const unsigned char *, unsigned int), void *);
    void *(*cairo_create)(void *);
    void (*cairo_destroy)(void *);
    void (*cairo_save)(void *);
    void (*cairo_restore)(void *);
    void (*cairo_translate)(void *, double, double);
    void (*cairo_scale)(void *, double, double);
    void (*cairo_set_source_rgba)(void *, double, double, double, double);
    void (*cairo_set_source_surface)(void *, void *, double, double);
    void *(*cairo_get_source)(void *);
    void (*cairo_set_filter)(void *, int);
    void (*cairo_set_source)(void *, void *);
    void (*cairo_set_line_width)(void *, double);
    void (*cairo_set_line_cap)(void *, int);
    void (*cairo_set_line_join)(void *, int);
    void (*cairo_set_fill_rule)(void *, int);
    void (*cairo_new_path)(void *);
    void (*cairo_move_to)(void *, double, double);
    void (*cairo_line_to)(void *, double, double);
    void (*cairo_curve_to)(void *, double, double, double, double, double, double);
    void (*cairo_arc)(void *, double, double, double, double, double);
    void (*cairo_close_path)(void *);
    void (*cairo_rectangle)(void *, double, double, double, double);
    void (*cairo_fill)(void *);
    void (*cairo_stroke)(void *);
    void (*cairo_clip)(void *);
    void (*cairo_paint)(void *);
    void (*cairo_paint_with_alpha)(void *, double);
    void (*cairo_push_group)(void *);
    void (*cairo_pop_group_to_source)(void *);
    void *(*cairo_pattern_linear)(double, double, double, double);
    void *(*cairo_pattern_radial)(double, double, double, double, double, double);
    void (*cairo_pattern_add_stop)(void *, double, double, double, double, double);
    void (*cairo_pattern_destroy)(void *);

    void *(*pango_create_layout)(void *);
    void (*pango_layout_set_text)(void *, const char *, int);
    void (*pango_layout_set_font_desc)(void *, const void *);
    void (*pango_layout_set_width)(void *, int);
    void (*pango_layout_set_alignment)(void *, int);
    void (*pango_layout_set_ellipsize)(void *, int);
    void (*pango_layout_set_wrap)(void *, int);
    void (*pango_layout_set_spacing)(void *, int);
    void (*pango_layout_set_attributes)(void *, void *);
    void (*pango_layout_get_pixel_size)(void *, int *, int *);
    void (*pango_show_layout)(void *, void *);
    void *(*pango_font_desc_new)(void);
    void (*pango_font_desc_free)(void *);
    void (*pango_font_desc_set_family)(void *, const char *);
    void (*pango_font_desc_set_absolute_size)(void *, double);
    void (*pango_font_desc_set_weight)(void *, int);
    void (*pango_font_desc_set_style)(void *, int);
    void *(*pango_attr_list_new)(void);
    void (*pango_attr_list_unref)(void *);
    void (*pango_attr_list_insert)(void *, void *);
    void *(*pango_attr_letter_spacing_new)(int);
    void *(*pango_attr_underline_new)(int);
    void *(*pango_attr_foreground_new)(uint16_t, uint16_t, uint16_t);
    void *(*pango_attr_foreground_alpha_new)(uint16_t);
    void (*pango_layout_set_auto_dir)(void *, int);
    void *(*pango_layout_get_context)(void *);
    int (*pango_layout_get_baseline)(void *);
    void (*pango_context_set_base_dir)(void *, int);
    void (*pango_context_set_language)(void *, void *);
    void *(*pango_language_from_string)(const char *);
    void (*pango_cairo_update_layout)(void *, void *);
    void (*g_object_unref)(void *);

    int (*fc_app_font_add_file)(void *, const unsigned char *);
    void *(*fc_get_current)(void);

    void *(*rsvg_new_from_data)(const uint8_t *, size_t, void **);
    void *(*rsvg_new_from_file)(const char *, void **);
    int (*rsvg_render_doc)(void *, void *, const rl_rsvg_rect_t *, void **);
    int (*rsvg_get_intrinsic_size)(void *, double *, double *);
    void (*rsvg_get_dims)(void *, rl_rsvg_dim_t *);
} rl_gfx_api_t;

static rl_gfx_api_t g_gfx;

static int rl_gfx_load(void) {
    if (g_gfx.libcairo) return 0;
    g_gfx.libcairo = dlopen("libcairo.so.2", RTLD_LAZY | RTLD_LOCAL);
    g_gfx.libpango = dlopen("libpango-1.0.so.0", RTLD_LAZY | RTLD_LOCAL);
    g_gfx.libpangocairo = dlopen("libpangocairo-1.0.so.0", RTLD_LAZY | RTLD_LOCAL);
    g_gfx.libfc = dlopen("libfontconfig.so.1", RTLD_LAZY | RTLD_LOCAL);
    g_gfx.librsvg = dlopen("librsvg-2.so.2", RTLD_LAZY | RTLD_LOCAL);
    g_gfx.libgobj = dlopen("libgobject-2.0.so.0", RTLD_LAZY | RTLD_LOCAL);
    if (!g_gfx.libcairo) return -1;
    void *c = g_gfx.libcairo;
    g_gfx.cairo_image_create = dlsym(c, "cairo_image_surface_create");
    g_gfx.cairo_image_from_png = dlsym(c, "cairo_image_surface_create_from_png");
    g_gfx.cairo_surface_destroy = dlsym(c, "cairo_surface_destroy");
    g_gfx.cairo_surface_get_data = dlsym(c, "cairo_image_surface_get_data");
    g_gfx.cairo_surface_get_stride = dlsym(c, "cairo_image_surface_get_stride");
    g_gfx.cairo_surface_get_width = dlsym(c, "cairo_image_surface_get_width");
    g_gfx.cairo_surface_get_height = dlsym(c, "cairo_image_surface_get_height");
    g_gfx.cairo_surface_flush = dlsym(c, "cairo_surface_flush");
    g_gfx.cairo_surface_status = dlsym(c, "cairo_surface_status");
    g_gfx.cairo_surface_write_png = dlsym(c, "cairo_surface_write_to_png");
    g_gfx.cairo_surface_write_png_stream = dlsym(c, "cairo_surface_write_to_png_stream");
    g_gfx.cairo_create = dlsym(c, "cairo_create");
    g_gfx.cairo_destroy = dlsym(c, "cairo_destroy");
    g_gfx.cairo_save = dlsym(c, "cairo_save");
    g_gfx.cairo_restore = dlsym(c, "cairo_restore");
    g_gfx.cairo_translate = dlsym(c, "cairo_translate");
    g_gfx.cairo_scale = dlsym(c, "cairo_scale");
    g_gfx.cairo_set_source_rgba = dlsym(c, "cairo_set_source_rgba");
    g_gfx.cairo_set_source_surface = dlsym(c, "cairo_set_source_surface");
    g_gfx.cairo_get_source = dlsym(c, "cairo_get_source");
    g_gfx.cairo_set_filter = dlsym(c, "cairo_pattern_set_filter");
    g_gfx.cairo_set_source = dlsym(c, "cairo_set_source");
    g_gfx.cairo_set_line_width = dlsym(c, "cairo_set_line_width");
    g_gfx.cairo_set_line_cap = dlsym(c, "cairo_set_line_cap");
    g_gfx.cairo_set_line_join = dlsym(c, "cairo_set_line_join");
    g_gfx.cairo_set_fill_rule = dlsym(c, "cairo_set_fill_rule");
    g_gfx.cairo_new_path = dlsym(c, "cairo_new_path");
    g_gfx.cairo_move_to = dlsym(c, "cairo_move_to");
    g_gfx.cairo_line_to = dlsym(c, "cairo_line_to");
    g_gfx.cairo_curve_to = dlsym(c, "cairo_curve_to");
    g_gfx.cairo_arc = dlsym(c, "cairo_arc");
    g_gfx.cairo_close_path = dlsym(c, "cairo_close_path");
    g_gfx.cairo_rectangle = dlsym(c, "cairo_rectangle");
    g_gfx.cairo_fill = dlsym(c, "cairo_fill");
    g_gfx.cairo_stroke = dlsym(c, "cairo_stroke");
    g_gfx.cairo_clip = dlsym(c, "cairo_clip");
    g_gfx.cairo_paint = dlsym(c, "cairo_paint");
    g_gfx.cairo_paint_with_alpha = dlsym(c, "cairo_paint_with_alpha");
    g_gfx.cairo_push_group = dlsym(c, "cairo_push_group");
    g_gfx.cairo_pop_group_to_source = dlsym(c, "cairo_pop_group_to_source");
    g_gfx.cairo_pattern_linear = dlsym(c, "cairo_pattern_create_linear");
    g_gfx.cairo_pattern_radial = dlsym(c, "cairo_pattern_create_radial");
    g_gfx.cairo_pattern_add_stop = dlsym(c, "cairo_pattern_add_color_stop_rgba");
    g_gfx.cairo_pattern_destroy = dlsym(c, "cairo_pattern_destroy");
    if (g_gfx.libpangocairo && g_gfx.libpango) {
        g_gfx.pango_create_layout = dlsym(g_gfx.libpangocairo, "pango_cairo_create_layout");
        g_gfx.pango_show_layout = dlsym(g_gfx.libpangocairo, "pango_cairo_show_layout");
        g_gfx.pango_layout_set_text = dlsym(g_gfx.libpango, "pango_layout_set_text");
        g_gfx.pango_layout_set_font_desc = dlsym(g_gfx.libpango, "pango_layout_set_font_description");
        g_gfx.pango_layout_set_width = dlsym(g_gfx.libpango, "pango_layout_set_width");
        g_gfx.pango_layout_set_alignment = dlsym(g_gfx.libpango, "pango_layout_set_alignment");
        g_gfx.pango_layout_set_ellipsize = dlsym(g_gfx.libpango, "pango_layout_set_ellipsize");
        g_gfx.pango_layout_set_wrap = dlsym(g_gfx.libpango, "pango_layout_set_wrap");
        g_gfx.pango_layout_set_spacing = dlsym(g_gfx.libpango, "pango_layout_set_spacing");
        g_gfx.pango_layout_set_attributes = dlsym(g_gfx.libpango, "pango_layout_set_attributes");
        g_gfx.pango_layout_get_pixel_size = dlsym(g_gfx.libpango, "pango_layout_get_pixel_size");
        g_gfx.pango_font_desc_new = dlsym(g_gfx.libpango, "pango_font_description_new");
        g_gfx.pango_font_desc_free = dlsym(g_gfx.libpango, "pango_font_description_free");
        g_gfx.pango_font_desc_set_family = dlsym(g_gfx.libpango, "pango_font_description_set_family");
        g_gfx.pango_font_desc_set_absolute_size = dlsym(g_gfx.libpango, "pango_font_description_set_absolute_size");
        g_gfx.pango_font_desc_set_weight = dlsym(g_gfx.libpango, "pango_font_description_set_weight");
        g_gfx.pango_font_desc_set_style = dlsym(g_gfx.libpango, "pango_font_description_set_style");
        g_gfx.pango_attr_list_new = dlsym(g_gfx.libpango, "pango_attr_list_new");
        g_gfx.pango_attr_list_unref = dlsym(g_gfx.libpango, "pango_attr_list_unref");
        g_gfx.pango_attr_list_insert = dlsym(g_gfx.libpango, "pango_attr_list_insert");
        g_gfx.pango_attr_letter_spacing_new = dlsym(g_gfx.libpango, "pango_attr_letter_spacing_new");
        g_gfx.pango_attr_underline_new = dlsym(g_gfx.libpango, "pango_attr_underline_new");
        g_gfx.pango_attr_foreground_new = dlsym(g_gfx.libpango, "pango_attr_foreground_new");
        g_gfx.pango_attr_foreground_alpha_new = dlsym(g_gfx.libpango, "pango_attr_foreground_alpha_new");
        g_gfx.pango_layout_set_auto_dir = dlsym(g_gfx.libpango, "pango_layout_set_auto_dir");
        g_gfx.pango_layout_get_context = dlsym(g_gfx.libpango, "pango_layout_get_context");
        g_gfx.pango_layout_get_baseline = dlsym(g_gfx.libpango, "pango_layout_get_baseline");
        g_gfx.pango_context_set_base_dir = dlsym(g_gfx.libpango, "pango_context_set_base_dir");
        g_gfx.pango_context_set_language = dlsym(g_gfx.libpango, "pango_context_set_language");
        g_gfx.pango_language_from_string = dlsym(g_gfx.libpango, "pango_language_from_string");
        g_gfx.pango_cairo_update_layout = dlsym(g_gfx.libpangocairo, "pango_cairo_update_layout");
    }
    if (g_gfx.libgobj) g_gfx.g_object_unref = dlsym(g_gfx.libgobj, "g_object_unref");
    if (g_gfx.libfc) {
        g_gfx.fc_app_font_add_file = dlsym(g_gfx.libfc, "FcConfigAppFontAddFile");
        g_gfx.fc_get_current = dlsym(g_gfx.libfc, "FcConfigGetCurrent");
    }
    if (g_gfx.librsvg) {
        g_gfx.rsvg_new_from_data = dlsym(g_gfx.librsvg, "rsvg_handle_new_from_data");
        g_gfx.rsvg_new_from_file = dlsym(g_gfx.librsvg, "rsvg_handle_new_from_file");
        g_gfx.rsvg_render_doc = dlsym(g_gfx.librsvg, "rsvg_handle_render_document");
        g_gfx.rsvg_get_intrinsic_size = dlsym(g_gfx.librsvg, "rsvg_handle_get_intrinsic_size_in_pixels");
        g_gfx.rsvg_get_dims = dlsym(g_gfx.librsvg, "rsvg_handle_get_dimensions");
    }
    return 0;
}

typedef struct {
    void *surf;
    void *cr;
    int width, height;
} rl_gfx_ctx_t;

int32_t rl_gfx_create(int32_t w, int32_t h, uint64_t *out_handle) {
    if (rl_gfx_load() < 0 || w <= 0 || h <= 0) return -1;
    void *surf = g_gfx.cairo_image_create(0 /* CAIRO_FORMAT_ARGB32 */, w, h);
    if (!surf || g_gfx.cairo_surface_status(surf) != 0) {
        if (surf) g_gfx.cairo_surface_destroy(surf);
        return -1;
    }
    void *cr = g_gfx.cairo_create(surf);
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)calloc(1, sizeof(*ctx));
    ctx->surf = surf;
    ctx->cr = cr;
    ctx->width = w;
    ctx->height = h;
    *out_handle = (uint64_t)(uintptr_t)ctx;
    return 0;
}

void rl_gfx_destroy(uint64_t h) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (!ctx) return;
    if (ctx->cr) g_gfx.cairo_destroy(ctx->cr);
    if (ctx->surf) g_gfx.cairo_surface_destroy(ctx->surf);
    free(ctx);
}

int32_t rl_gfx_add_font(const char *path) {
    if (rl_gfx_load() < 0 || !g_gfx.fc_app_font_add_file || !g_gfx.fc_get_current) return -1;
    return g_gfx.fc_app_font_add_file(g_gfx.fc_get_current(), (const unsigned char *)path) ? 0 : -1;
}

void rl_gfx_save(uint64_t h) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (ctx && ctx->cr) g_gfx.cairo_save(ctx->cr);
}
void rl_gfx_restore(uint64_t h) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (ctx && ctx->cr) g_gfx.cairo_restore(ctx->cr);
}

static void rl_cairo_round_rect(void *cr, double x, double y, double w, double h, double tl, double tr, double br, double bl) {
    double max_r = (w < h ? w : h) * 0.5;
    if (max_r < 0) max_r = 0;
    if (tl > max_r) tl = max_r;
    if (tr > max_r) tr = max_r;
    if (br > max_r) br = max_r;
    if (bl > max_r) bl = max_r;
    const double pi = 3.14159265358979323846;
    g_gfx.cairo_new_path(cr);
    g_gfx.cairo_arc(cr, x + w - tr, y + tr, tr, -pi * 0.5, 0.0);
    g_gfx.cairo_arc(cr, x + w - br, y + h - br, br, 0.0, pi * 0.5);
    g_gfx.cairo_arc(cr, x + bl, y + h - bl, bl, pi * 0.5, pi);
    g_gfx.cairo_arc(cr, x + tl, y + tl, tl, pi, pi * 1.5);
    g_gfx.cairo_close_path(cr);
}

void rl_gfx_clip_rect(uint64_t h, double x, double y, double w, double hh, double r) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (!ctx || !ctx->cr) return;
    if (r > 0.0) rl_cairo_round_rect(ctx->cr, x, y, w, hh, r, r, r, r);
    else g_gfx.cairo_rectangle(ctx->cr, x, y, w, hh);
    g_gfx.cairo_clip(ctx->cr);
}

void rl_gfx_fill_rect(uint64_t h, double x, double y, double w, double hh, double r, double cr_c, double cg, double cb, double ca) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (!ctx || !ctx->cr || w <= 0 || hh <= 0) return;
    g_gfx.cairo_set_source_rgba(ctx->cr, cr_c, cg, cb, ca);
    if (r > 0.0) rl_cairo_round_rect(ctx->cr, x, y, w, hh, r, r, r, r);
    else g_gfx.cairo_rectangle(ctx->cr, x, y, w, hh);
    g_gfx.cairo_fill(ctx->cr);
}

void rl_gfx_stroke_rect(uint64_t h, double x, double y, double w, double hh, double r, double lw, double cr_c, double cg, double cb, double ca) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (!ctx || !ctx->cr || w <= 0 || hh <= 0 || lw <= 0) return;
    double ins = lw * 0.5;
    g_gfx.cairo_set_source_rgba(ctx->cr, cr_c, cg, cb, ca);
    g_gfx.cairo_set_line_width(ctx->cr, lw);
    if (r > 0.0) rl_cairo_round_rect(ctx->cr, x + ins, y + ins, w - lw, hh - lw, r > ins ? r - ins : 0, r > ins ? r - ins : 0, r > ins ? r - ins : 0, r > ins ? r - ins : 0);
    else g_gfx.cairo_rectangle(ctx->cr, x + ins, y + ins, w - lw, hh - lw);
    g_gfx.cairo_stroke(ctx->cr);
}

void rl_gfx_fill_circle(uint64_t h, double cx, double cy, double rad, double cr_c, double cg, double cb, double ca) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (!ctx || !ctx->cr || rad <= 0) return;
    g_gfx.cairo_set_source_rgba(ctx->cr, cr_c, cg, cb, ca);
    g_gfx.cairo_new_path(ctx->cr);
    g_gfx.cairo_arc(ctx->cr, cx, cy, rad, 0.0, 6.28318530717958647692);
    g_gfx.cairo_fill(ctx->cr);
}

void rl_gfx_stroke_circle(uint64_t h, double cx, double cy, double rad, double lw, double cr_c, double cg, double cb, double ca) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (!ctx || !ctx->cr || rad <= 0 || lw <= 0) return;
    g_gfx.cairo_set_source_rgba(ctx->cr, cr_c, cg, cb, ca);
    g_gfx.cairo_set_line_width(ctx->cr, lw);
    g_gfx.cairo_new_path(ctx->cr);
    g_gfx.cairo_arc(ctx->cr, cx, cy, rad, 0.0, 6.28318530717958647692);
    g_gfx.cairo_stroke(ctx->cr);
}

/* Linear gradient with up to 8 stops: stops = [offset, r, g, b, a] * n */
void rl_gfx_fill_linear_grad(uint64_t h, double x, double y, double w, double hh, double r, double x0, double y0, double x1, double y1, const double *stops, int32_t nstops) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (!ctx || !ctx->cr || nstops < 2 || !g_gfx.cairo_pattern_linear) return;
    void *pat = g_gfx.cairo_pattern_linear(x0, y0, x1, y1);
    for (int i = 0; i < nstops; i++) {
        g_gfx.cairo_pattern_add_stop(pat, stops[i * 5], stops[i * 5 + 1], stops[i * 5 + 2], stops[i * 5 + 3], stops[i * 5 + 4]);
    }
    g_gfx.cairo_set_source(ctx->cr, pat);
    if (r > 0.0) rl_cairo_round_rect(ctx->cr, x, y, w, hh, r, r, r, r);
    else g_gfx.cairo_rectangle(ctx->cr, x, y, w, hh);
    g_gfx.cairo_fill(ctx->cr);
    g_gfx.cairo_pattern_destroy(pat);
}

void rl_gfx_fill_radial_grad(uint64_t h, double x, double y, double w, double hh, double r, double cx, double cy, double rad, const double *stops, int32_t nstops) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (!ctx || !ctx->cr || nstops < 2 || !g_gfx.cairo_pattern_radial) return;
    void *pat = g_gfx.cairo_pattern_radial(cx, cy, 0.0, cx, cy, rad);
    for (int i = 0; i < nstops; i++) {
        g_gfx.cairo_pattern_add_stop(pat, stops[i * 5], stops[i * 5 + 1], stops[i * 5 + 2], stops[i * 5 + 3], stops[i * 5 + 4]);
    }
    g_gfx.cairo_set_source(ctx->cr, pat);
    if (r > 0.0) rl_cairo_round_rect(ctx->cr, x, y, w, hh, r, r, r, r);
    else g_gfx.cairo_rectangle(ctx->cr, x, y, w, hh);
    g_gfx.cairo_fill(ctx->cr);
    g_gfx.cairo_pattern_destroy(pat);
}

/* Render SVG markup string (wraps brand mark or inline SVG cleanly via librsvg). */
int32_t rl_gfx_draw_svg_mem(uint64_t h, const uint8_t *svg_data, uint64_t len, double x, double y, double w, double hh, double opacity) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (!ctx || !ctx->cr || !g_gfx.rsvg_new_from_data || !g_gfx.rsvg_render_doc) return -1;
    void *rh = g_gfx.rsvg_new_from_data(svg_data, (size_t)len, NULL);
    if (!rh) return -1;
    g_gfx.cairo_save(ctx->cr);
    if (opacity < 0.999 && g_gfx.cairo_push_group && g_gfx.cairo_pop_group_to_source) {
        g_gfx.cairo_push_group(ctx->cr);
    }
    rl_rsvg_rect_t vp = {x, y, w, hh};
    g_gfx.rsvg_render_doc(rh, ctx->cr, &vp, NULL);
    if (opacity < 0.999 && g_gfx.cairo_push_group && g_gfx.cairo_pop_group_to_source) {
        g_gfx.cairo_pop_group_to_source(ctx->cr);
        g_gfx.cairo_paint_with_alpha(ctx->cr, opacity);
    }
    g_gfx.cairo_restore(ctx->cr);
    if (g_gfx.g_object_unref) g_gfx.g_object_unref(rh);
    return 0;
}

int32_t rl_gfx_draw_svg_file(uint64_t h, const char *path, double x, double y, double w, double hh, int32_t cover, double opacity) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (!ctx || !ctx->cr || !g_gfx.rsvg_new_from_file || !g_gfx.rsvg_render_doc) return -1;
    void *rh = g_gfx.rsvg_new_from_file(path, NULL);
    if (!rh) return -1;
    double sw = w, sh = hh;
    if (g_gfx.rsvg_get_intrinsic_size && !g_gfx.rsvg_get_intrinsic_size(rh, &sw, &sh)) {
        rl_rsvg_dim_t d = {0};
        if (g_gfx.rsvg_get_dims) { g_gfx.rsvg_get_dims(rh, &d); sw = d.width; sh = d.height; }
    }
    if (sw <= 0 || sh <= 0) { sw = w; sh = hh; }
    double scale = cover ? fmax(w / sw, hh / sh) : fmin(w / sw, hh / sh);
    double dw = sw * scale, dh = sh * scale;
    double dx = x + (w - dw) * 0.5, dy = y + (hh - dh) * 0.5;
    g_gfx.cairo_save(ctx->cr);
    g_gfx.cairo_rectangle(ctx->cr, x, y, w, hh);
    g_gfx.cairo_clip(ctx->cr);
    if (opacity < 0.999 && g_gfx.cairo_push_group && g_gfx.cairo_pop_group_to_source) {
        g_gfx.cairo_push_group(ctx->cr);
    }
    rl_rsvg_rect_t vp = {dx, dy, dw, dh};
    g_gfx.rsvg_render_doc(rh, ctx->cr, &vp, NULL);
    if (opacity < 0.999 && g_gfx.cairo_push_group && g_gfx.cairo_pop_group_to_source) {
        g_gfx.cairo_pop_group_to_source(ctx->cr);
        g_gfx.cairo_paint_with_alpha(ctx->cr, opacity);
    }
    g_gfx.cairo_restore(ctx->cr);
    if (g_gfx.g_object_unref) g_gfx.g_object_unref(rh);
    return 0;
}

int32_t rl_gfx_draw_png_file(uint64_t h, const char *path, double x, double y, double w, double hh, int32_t cover, double opacity) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (!ctx || !ctx->cr || !g_gfx.cairo_image_from_png) return -1;
    void *img = g_gfx.cairo_image_from_png(path);
    if (!img || g_gfx.cairo_surface_status(img) != 0) {
        if (img) g_gfx.cairo_surface_destroy(img);
        return -1;
    }
    double sw = (double)g_gfx.cairo_surface_get_width(img);
    double sh = (double)g_gfx.cairo_surface_get_height(img);
    if (sw <= 0 || sh <= 0) { g_gfx.cairo_surface_destroy(img); return -1; }
    /* cover 2 is pixel art: whole-number scale, nearest pixel, against the right edge. */
    double scale = cover ? fmax(w / sw, hh / sh) : fmin(w / sw, hh / sh);
    if (cover == 2) scale = fmax(1.0, floor(scale));
    double dw = sw * scale, dh = sh * scale;
    double dx = x + (w - dw) * 0.5, dy = y + (hh - dh) * 0.5;
    if (cover == 2) { dx = x + w - dw; dy = floor(dy); }
    g_gfx.cairo_save(ctx->cr);
    g_gfx.cairo_rectangle(ctx->cr, x, y, w, hh);
    g_gfx.cairo_clip(ctx->cr);
    g_gfx.cairo_translate(ctx->cr, dx, dy);
    g_gfx.cairo_scale(ctx->cr, scale, scale);
    g_gfx.cairo_set_source_surface(ctx->cr, img, 0.0, 0.0);
    if (cover == 2 && g_gfx.cairo_set_filter && g_gfx.cairo_get_source)
        g_gfx.cairo_set_filter(g_gfx.cairo_get_source(ctx->cr), 3 /* CAIRO_FILTER_NEAREST */);
    if (opacity < 0.999) g_gfx.cairo_paint_with_alpha(ctx->cr, opacity);
    else g_gfx.cairo_paint(ctx->cr);
    g_gfx.cairo_restore(ctx->cr);
    g_gfx.cairo_surface_destroy(img);
    return 0;
}

int32_t rl_gfx_image_size(const char *path, int32_t *out_w, int32_t *out_h) {
    if (rl_gfx_load() < 0) return -1;
    size_t len = strlen(path);
    if (len > 4 && strcasecmp(path + len - 4, ".svg") == 0 && g_gfx.rsvg_new_from_file) {
        void *rh = g_gfx.rsvg_new_from_file(path, NULL);
        if (!rh) return -1;
        double sw = 0, sh = 0;
        if (g_gfx.rsvg_get_intrinsic_size && g_gfx.rsvg_get_intrinsic_size(rh, &sw, &sh)) {
            *out_w = (int32_t)sw; *out_h = (int32_t)sh;
        } else if (g_gfx.rsvg_get_dims) {
            rl_rsvg_dim_t d = {0};
            g_gfx.rsvg_get_dims(rh, &d);
            *out_w = d.width; *out_h = d.height;
        }
        if (g_gfx.g_object_unref) g_gfx.g_object_unref(rh);
        return (*out_w > 0 && *out_h > 0) ? 0 : -1;
    }
    if (!g_gfx.cairo_image_from_png) return -1;
    void *img = g_gfx.cairo_image_from_png(path);
    if (!img || g_gfx.cairo_surface_status(img) != 0) {
        if (img) g_gfx.cairo_surface_destroy(img);
        return -1;
    }
    *out_w = g_gfx.cairo_surface_get_width(img);
    *out_h = g_gfx.cairo_surface_get_height(img);
    g_gfx.cairo_surface_destroy(img);
    return 0;
}

static void *rl_make_pango_layout_ex(rl_gfx_ctx_t *ctx, const char *family, double size_px, int weight, int italic, double tracking_em, double max_w, int align, int dir_mode, const char *lang, int underline, const char *text) {
    if (!g_gfx.pango_create_layout || !g_gfx.pango_font_desc_new) return NULL;
    void *layout = g_gfx.pango_create_layout(ctx->cr);
    void *desc = g_gfx.pango_font_desc_new();
    g_gfx.pango_font_desc_set_family(desc, (family && family[0]) ? family : "sans");
    g_gfx.pango_font_desc_set_absolute_size(desc, size_px * 1024.0 /* PANGO_SCALE */);
    g_gfx.pango_font_desc_set_weight(desc, weight > 0 ? weight : 400);
    g_gfx.pango_font_desc_set_style(desc, italic ? 2 /* PANGO_STYLE_ITALIC */ : 0);
    g_gfx.pango_layout_set_font_desc(layout, desc);
    g_gfx.pango_font_desc_free(desc);
    if (g_gfx.pango_layout_get_context) {
        void *pctx = g_gfx.pango_layout_get_context(layout);
        if (pctx) {
            if (g_gfx.pango_context_set_base_dir) {
                /* PANGO_DIRECTION_LTR = 0, RTL = 1, WEAK_LTR = 4 */
                if (dir_mode == 1) g_gfx.pango_context_set_base_dir(pctx, 0);
                else if (dir_mode == 2) g_gfx.pango_context_set_base_dir(pctx, 1);
            }
            if (lang && lang[0] && g_gfx.pango_context_set_language && g_gfx.pango_language_from_string) {
                void *pl = g_gfx.pango_language_from_string(lang);
                if (pl) g_gfx.pango_context_set_language(pctx, pl);
            }
        }
    }
    if (g_gfx.pango_layout_set_auto_dir) {
        g_gfx.pango_layout_set_auto_dir(layout, dir_mode == 0 ? 1 : 0);
    }
    if ((tracking_em != 0.0 || underline) && g_gfx.pango_attr_list_new) {
        void *attrs = g_gfx.pango_attr_list_new();
        if (tracking_em != 0.0 && g_gfx.pango_attr_letter_spacing_new) {
            g_gfx.pango_attr_list_insert(attrs, g_gfx.pango_attr_letter_spacing_new((int)(tracking_em * size_px * 1024.0)));
        }
        if (underline && g_gfx.pango_attr_underline_new) {
            g_gfx.pango_attr_list_insert(attrs, g_gfx.pango_attr_underline_new(1 /* PANGO_UNDERLINE_SINGLE */));
        }
        g_gfx.pango_layout_set_attributes(layout, attrs);
        g_gfx.pango_attr_list_unref(attrs);
    }
    if (max_w > 0.0) {
        g_gfx.pango_layout_set_width(layout, (int)(max_w * 1024.0));
        if (g_gfx.pango_layout_set_wrap) g_gfx.pango_layout_set_wrap(layout, 2 /* WORD_CHAR */);
    }
    if (g_gfx.pango_layout_set_alignment) g_gfx.pango_layout_set_alignment(layout, align);
    g_gfx.pango_layout_set_text(layout, text ? text : "", -1);
    if (g_gfx.pango_cairo_update_layout) g_gfx.pango_cairo_update_layout(ctx->cr, layout);
    return layout;
}

static void *rl_make_pango_layout(rl_gfx_ctx_t *ctx, const char *family, double size_px, int weight, int italic, double tracking_em, double max_w, int align, const char *text) {
    return rl_make_pango_layout_ex(ctx, family, size_px, weight, italic, tracking_em, max_w, align, 0, NULL, 0, text);
}

int32_t rl_gfx_measure_text_ex(uint64_t h, const char *family, double size_px, int32_t weight, int32_t italic, double tracking_em, double max_w, int32_t dir_mode, const char *lang, const char *text, double *out_w, double *out_h, double *out_baseline) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (!ctx || !ctx->cr) {
        double n = text ? (double)strlen(text) : 0.0;
        *out_w = n * size_px * 0.56;
        *out_h = size_px * 1.25;
        if (out_baseline) *out_baseline = size_px;
        return 0;
    }
    void *layout = rl_make_pango_layout_ex(ctx, family, size_px, weight, italic, tracking_em, max_w, 0, dir_mode, lang, 0, text);
    if (!layout) {
        double n = text ? (double)strlen(text) : 0.0;
        *out_w = n * size_px * 0.56;
        *out_h = size_px * 1.25;
        if (out_baseline) *out_baseline = size_px;
        return 0;
    }
    int pw = 0, ph = 0;
    g_gfx.pango_layout_get_pixel_size(layout, &pw, &ph);
    if (out_baseline) {
        *out_baseline = g_gfx.pango_layout_get_baseline ? ((double)g_gfx.pango_layout_get_baseline(layout) / 1024.0) : (size_px * 0.85);
    }
    if (g_gfx.g_object_unref) g_gfx.g_object_unref(layout);
    *out_w = (double)pw;
    *out_h = (double)ph;
    return 0;
}

int32_t rl_gfx_draw_text_ex(uint64_t h, const char *family, double size_px, int32_t weight, int32_t italic, double tracking_em, double cr_c, double cg, double cb, double ca, double x, double y, double max_w, int32_t align, int32_t dir_mode, const char *lang, int32_t underline, const char *text) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (!ctx || !ctx->cr || !g_gfx.pango_show_layout) return -1;
    void *layout = rl_make_pango_layout_ex(ctx, family, size_px, weight, italic, tracking_em, max_w, align, dir_mode, lang, underline, text);
    if (!layout) return -1;
    g_gfx.cairo_save(ctx->cr);
    g_gfx.cairo_set_source_rgba(ctx->cr, cr_c, cg, cb, ca);
    g_gfx.cairo_translate(ctx->cr, x, y);
    g_gfx.pango_show_layout(ctx->cr, layout);
    g_gfx.cairo_restore(ctx->cr);
    if (g_gfx.g_object_unref) g_gfx.g_object_unref(layout);
    return 0;
}

int32_t rl_gfx_measure_text(uint64_t h, const char *family, double size_px, int32_t weight, int32_t italic, double tracking_em, double max_w, const char *text, double *out_w, double *out_h) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (!ctx || !ctx->cr) {
        double n = text ? (double)strlen(text) : 0.0;
        *out_w = n * size_px * 0.56;
        *out_h = size_px * 1.25;
        return 0;
    }
    void *layout = rl_make_pango_layout(ctx, family, size_px, weight, italic, tracking_em, max_w, 0, text);
    if (!layout) {
        double n = text ? (double)strlen(text) : 0.0;
        *out_w = n * size_px * 0.56;
        *out_h = size_px * 1.25;
        return 0;
    }
    int pw = 0, ph = 0;
    g_gfx.pango_layout_get_pixel_size(layout, &pw, &ph);
    if (g_gfx.g_object_unref) g_gfx.g_object_unref(layout);
    *out_w = (double)pw;
    *out_h = (double)ph;
    return 0;
}

int32_t rl_gfx_draw_text(uint64_t h, const char *family, double size_px, int32_t weight, int32_t italic, double tracking_em, double cr_c, double cg, double cb, double ca, double x, double y, double max_w, int32_t align, const char *text) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (!ctx || !ctx->cr || !g_gfx.pango_show_layout) return -1;
    void *layout = rl_make_pango_layout(ctx, family, size_px, weight, italic, tracking_em, max_w, align, text);
    if (!layout) return -1;
    g_gfx.cairo_save(ctx->cr);
    g_gfx.cairo_set_source_rgba(ctx->cr, cr_c, cg, cb, ca);
    g_gfx.cairo_translate(ctx->cr, x, y);
    g_gfx.pango_show_layout(ctx->cr, layout);
    g_gfx.cairo_restore(ctx->cr);
    if (g_gfx.g_object_unref) g_gfx.g_object_unref(layout);
    return 0;
}

int32_t rl_gfx_write_png_file(uint64_t h, const char *path) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (!ctx || !ctx->surf || !g_gfx.cairo_surface_write_png) return -1;
    g_gfx.cairo_surface_flush(ctx->surf);
    return g_gfx.cairo_surface_write_png(ctx->surf, path) == 0 ? 0 : -1;
}

static int rl_png_stream_cb(void *closure, const unsigned char *data, unsigned int length) {
    rl_buf_t *b = (rl_buf_t *)closure;
    return rl_buf_append(b, data, length) == 0 ? 0 /* CAIRO_STATUS_SUCCESS */ : 11 /* WRITE_ERROR */;
}

int32_t rl_gfx_encode_png_dyn(uint64_t h, uint64_t *out_handle, uint64_t *out_len) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)h;
    if (!ctx || !ctx->surf || !g_gfx.cairo_surface_write_png_stream) return -1;
    g_gfx.cairo_surface_flush(ctx->surf);
    rl_buf_t b = {0};
    int st = g_gfx.cairo_surface_write_png_stream(ctx->surf, rl_png_stream_cb, &b);
    if (st != 0) { free(b.data); return -1; }
    *out_handle = rl_buf_pack_handle(&b, out_len);
    return 0;
}

int32_t rl_gfx_present_kms(uint64_t gfx_h, int32_t drm_fd, uint64_t kms_out_h, int32_t modeset) {
    rl_gfx_ctx_t *ctx = (rl_gfx_ctx_t *)(uintptr_t)gfx_h;
    if (!ctx || !ctx->surf) return -1;
    g_gfx.cairo_surface_flush(ctx->surf);
    uint8_t *data = g_gfx.cairo_surface_get_data(ctx->surf);
    int stride = g_gfx.cairo_surface_get_stride(ctx->surf);
    return rl_drm_output_present(drm_fd, kms_out_h, data, (uint32_t)stride, modeset);
}

int32_t rl_gfx_draw_cursor(int32_t drm_fd, uint64_t kms_out_h, int32_t x, int32_t y) {
    rl_kms_out_t *ko = (rl_kms_out_t *)(uintptr_t)kms_out_h;
    if (!ko || !g_drm.move_cursor) return -1;
    return g_drm.move_cursor(drm_fd, ko->crtc_id, x, y);
}

int32_t rl_setenv(const char *k, const char *v) { return setenv(k, v, 1); }
int32_t rl_unsetenv(const char *k) { return unsetenv(k); }
int32_t rl_set_ctty(int32_t fd) { return ioctl(fd, TIOCSCTTY, 0); }

int32_t rl_clock_24h(void) {
    const char *lc = getenv("LC_TIME");
    if (!lc || !lc[0]) lc = getenv("LANG");
    if (!lc) return 1;
    if (strstr(lc, "en_US") || strstr(lc, "en_CA") || strstr(lc, "en_AU") || strstr(lc, "en_PH")) return 0;
    return 1;
}

/* Return total RAM in bytes from /proc/meminfo, 0 on failure. */
uint64_t rl_mem_total_bytes(void) {
    FILE *f = fopen("/proc/meminfo", "r");
    if (!f) return 0;
    char line[256];
    uint64_t kb = 0;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "MemTotal: %llu kB", (unsigned long long *)&kb) == 1) break;
    }
    fclose(f);
    return kb * 1024ULL;
}

/* Parse /proc/self/stat-free uid sweep: kill all non-zombie procs matching real/eff/saved uid. */
int32_t rl_kill_uid_procs(uint32_t target_uid, int32_t sig) {
    DIR *d = opendir("/proc");
    if (!d) return -1;
    int self = getpid();
    int found = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        int pid = atoi(de->d_name);
        if (pid <= 1 || pid == self) continue;
        char path[64];
        snprintf(path, sizeof(path), "/proc/%d/status", pid);
        FILE *f = fopen(path, "r");
        if (!f) continue;
        char line[256];
        int match = 0, zombie = 0;
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "State:\tZ", 8) == 0) zombie = 1;
            else if (strncmp(line, "Uid:", 4) == 0) {
                unsigned ru = 0, eu = 0, su = 0, fu = 0;
                if (sscanf(line + 4, "%u %u %u %u", &ru, &eu, &su, &fu) >= 3) {
                    if (ru == target_uid || eu == target_uid || su == target_uid) match = 1;
                }
            }
        }
        fclose(f);
        if (match && !zombie) {
            if (sig > 0) kill(pid, sig);
            found++;
        }
    }
    closedir(d);
    return found;
}

/* Unmount any mountpoint matching or under `prefix` from /proc/self/mountinfo (deepest first). */
int32_t rl_umount_under(const char *prefix) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f) return 0;
    size_t plen = strlen(prefix);
    char *mps[128];
    int n = 0;
    char line[1024];
    while (fgets(line, sizeof(line), f) && n < 128) {
        char *sp1 = strchr(line, ' ');
        if (!sp1) continue;
        char *sp2 = strchr(sp1 + 1, ' ');
        if (!sp2) continue;
        char *sp3 = strchr(sp2 + 1, ' ');
        if (!sp3) continue;
        char *sp4 = strchr(sp3 + 1, ' ');
        if (!sp4) continue;
        char *mp = sp4 + 1;
        char *sp5 = strchr(mp, ' ');
        if (!sp5) continue;
        *sp5 = '\0';
        if (strncmp(mp, prefix, plen) == 0 && (mp[plen] == '\0' || mp[plen] == '/')) {
            mps[n++] = strdup(mp);
        }
    }
    fclose(f);
    int errs = 0;
    for (int i = n - 1; i >= 0; i--) {
        if (umount2(mps[i], MNT_DETACH) < 0 && errno != EINVAL && errno != ENOENT) errs++;
        free(mps[i]);
    }
    return errs;
}

/* Check/remove entries owned by target_uid directly or recursively under dir (no symlink following, stay on same dev). */
static int rl_clean_uid_rec(const char *path, uint32_t uid, dev_t root_dev, int remove) {
    struct stat st;
    if (lstat(path, &st) < 0) return 0;
    if (st.st_dev != root_dev) return 0;
    int found = 0;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                size_t len = strlen(path) + 1 + strlen(de->d_name) + 1;
                char *sub = (char *)malloc(len);
                if (!sub) continue;
                snprintf(sub, len, "%s/%s", path, de->d_name);
                found += rl_clean_uid_rec(sub, uid, root_dev, remove);
                free(sub);
            }
            closedir(d);
        }
        if (st.st_uid == uid) {
            found++;
            if (remove) rmdir(path);
        }
    } else if (st.st_uid == uid) {
        found++;
        if (remove) unlink(path);
    }
    return found;
}

int32_t rl_clean_uid_under(const char *dir, uint32_t uid, int32_t remove) {
    struct stat st;
    if (lstat(dir, &st) < 0 || !S_ISDIR(st.st_mode)) return 0;
    DIR *d = opendir(dir);
    if (!d) return 0;
    int found = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        size_t len = strlen(dir) + 1 + strlen(de->d_name) + 1;
        char *sub = (char *)malloc(len);
        if (!sub) continue;
        snprintf(sub, len, "%s/%s", dir, de->d_name);
        found += rl_clean_uid_rec(sub, uid, st.st_dev, remove);
        free(sub);
    }
    closedir(d);
    return found;
}

/* Recursively copy src tree into dst, chowning entries to uid:gid, skipping symlinks outside if unsafe. */
int32_t rl_copy_tree_chown(const char *src, const char *dst, uint32_t uid, uint32_t gid) {
    struct stat st;
    if (lstat(src, &st) < 0) return 0;
    if (S_ISDIR(st.st_mode)) {
        mkdir(dst, (mode_t)(st.st_mode & 0777));
        chown(dst, (uid_t)uid, (gid_t)gid);
        DIR *d = opendir(src);
        if (!d) return -1;
        struct dirent *de;
        int rc = 0;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            size_t sl = strlen(src) + 1 + strlen(de->d_name) + 1;
            size_t dl = strlen(dst) + 1 + strlen(de->d_name) + 1;
            char *s = (char *)malloc(sl), *t = (char *)malloc(dl);
            if (!s || !t) { free(s); free(t); rc = -1; continue; }
            snprintf(s, sl, "%s/%s", src, de->d_name);
            snprintf(t, dl, "%s/%s", dst, de->d_name);
            if (rl_copy_tree_chown(s, t, uid, gid) < 0) rc = -1;
            free(s); free(t);
        }
        closedir(d);
        return rc;
    } else if (S_ISREG(st.st_mode)) {
        int in = rl_open(src, O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0);
        if (in < 0) return -1;
        int out = rl_open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, (uint32_t)(st.st_mode & 0777));
        if (out < 0) { close(in); return -1; }
        uint8_t buf[16384];
        int rc = 0;
        for (;;) {
            ssize_t r = read(in, buf, sizeof(buf));
            if (r < 0) { if (errno == EINTR) continue; rc = -1; break; }
            if (r == 0) break;
            if (rl_write_all(out, buf, (uint64_t)r) < 0) { rc = -1; break; }
        }
        fchmod(out, (mode_t)(st.st_mode & 0777));
        fchown(out, (uid_t)uid, (gid_t)gid);
        close(in);
        close(out);
        return rc;
    } else if (S_ISLNK(st.st_mode)) {
        char link[4096];
        ssize_t n = readlink(src, link, sizeof(link) - 1);
        if (n > 0) {
            link[n] = '\0';
            unlink(dst);
            if (symlink(link, dst) == 0) lchown(dst, (uid_t)uid, (gid_t)gid);
        }
    }
    return 0;
}

/* Parse ELF64 PT_INTERP from executable path. */
int32_t rl_elf_interp(const char *path, uint8_t *buf, uint64_t cap) {
    int fd = rl_open(path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return -1;
    uint8_t eh[64];
    if (read(fd, eh, 64) != 64 || memcmp(eh, "\x7f""ELF\x02\x01", 6) != 0) {
        close(fd);
        return 0;
    }
    uint64_t phoff = 0;
    uint16_t phentsize = 0, phnum = 0;
    memcpy(&phoff, eh + 32, 8);
    memcpy(&phentsize, eh + 54, 2);
    memcpy(&phnum, eh + 56, 2);
    if (phentsize < 56 || phnum > 64) { close(fd); return 0; }
    for (uint16_t i = 0; i < phnum; i++) {
        uint8_t ph[64];
        if (pread(fd, ph, 56, (off_t)(phoff + (uint64_t)i * phentsize)) != 56) break;
        uint32_t p_type = 0;
        memcpy(&p_type, ph, 4);
        if (p_type == 3 /* PT_INTERP */) {
            uint64_t off = 0, filesz = 0;
            memcpy(&off, ph + 8, 8);
            memcpy(&filesz, ph + 32, 8);
            if (filesz > 1 && filesz < cap) {
                ssize_t n = pread(fd, buf, (size_t)filesz, (off_t)off);
                close(fd);
                if (n > 1) {
                    if (buf[n - 1] == 0) n--;
                    return (int32_t)n;
                }
                return 0;
            }
            break;
        }
    }
    close(fd);
    return 0;
}

/* Read all /etc/passwd entries as TSV: name\tuid\tgid\tgecos\thome\tshell\n */
int32_t rl_list_passwd_dyn(uint64_t *out_handle, uint64_t *out_len) {
    FILE *f = fopen("/etc/passwd", "r");
    if (!f) return -1;
    rl_buf_t b = {0};
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        rl_buf_append(&b, line, strlen(line));
    }
    fclose(f);
    *out_handle = rl_buf_pack_handle(&b, out_len);
    return 0;
}

/* Return process-wide f64 pow(base, exp) since Blood v0.0.25 std might differ for fractional exp. */
double rl_pow_f64(double base, double exp) { return pow(base, exp); }
double rl_fmod_f64(double a, double b) { return fmod(a, b); }
double rl_round_f64(double x) { return round(x); }
double rl_floor_f64(double x) { return floor(x); }
double rl_ceil_f64(double x) { return ceil(x); }
double rl_abs_f64(double x) { return fabs(x); }
double rl_cos_f64(double x) { return cos(x); }
double rl_sin_f64(double x) { return sin(x); }

/* -------------------- dlopen: libcrypto (OpenSSL) -------------------- */

typedef struct {
    int loaded;
    int ok;
    void *lib;
    const void *(*EVP_sha256)(void);
    int (*EVP_Digest)(const void *data, size_t count, unsigned char *md, unsigned int *size, const void *type, void *impl);
    void (*OPENSSL_cleanse)(void *ptr, size_t len);
} rl_crypto_t;

static rl_crypto_t g_rl_crypto;

static int rl_crypto_load(void) {
    if (g_rl_crypto.loaded) return g_rl_crypto.ok;
    g_rl_crypto.loaded = 1;
    void *lib = dlopen("libcrypto.so.4", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) lib = dlopen("libcrypto.so.3", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) lib = dlopen("libcrypto.so", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "reclogin: failed to load libcrypto: %s\n", dlerror());
        fflush(stderr);
        return 0;
    }
    g_rl_crypto.lib = lib;
#define LOAD_C(sym) do { *(void **)(&g_rl_crypto.sym) = dlsym(lib, #sym); if (!g_rl_crypto.sym) { fprintf(stderr, "reclogin: missing OpenSSL symbol %s\n", #sym); fflush(stderr); dlclose(lib); memset(&g_rl_crypto, 0, sizeof(g_rl_crypto)); g_rl_crypto.loaded = 1; return 0; } } while (0)
    LOAD_C(EVP_sha256);
    LOAD_C(EVP_Digest);
    LOAD_C(OPENSSL_cleanse);
#undef LOAD_C
    g_rl_crypto.ok = 1;
    return 1;
}

int32_t rl_sha256(const uint8_t *data, uint64_t len, uint8_t *out32) {
    if (!out32) return -1;
    if (!rl_crypto_load()) return -1;
    static const uint8_t k_empty = 0;
    const uint8_t *src = (len > 0 && data) ? data : &k_empty;
    unsigned int md_len = 0;
    if (g_rl_crypto.EVP_Digest(src, (size_t)len, out32, &md_len, g_rl_crypto.EVP_sha256(), NULL) != 1 || md_len != 32) {
        fprintf(stderr, "reclogin: OpenSSL EVP_Digest(SHA-256) failed\n");
        fflush(stderr);
        return -1;
    }
    return 0;
}

void rl_cleanse(uint8_t *buf, uint64_t len) {
    if (!buf || len == 0) return;
    if (rl_crypto_load()) {
        g_rl_crypto.OPENSSL_cleanse(buf, (size_t)len);
    } else {
        rl_memzero(buf, (size_t)len);
    }
}

