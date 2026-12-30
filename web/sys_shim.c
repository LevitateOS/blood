/*
 * Thin Linux syscall/ABI shim for blood/web (port of tools/recweb).
 * Zero policy or business logic: only structs, macros, dynamic heap capture
 * buffers, EINTR-retried I/O, O_CLOEXEC exec-error pipes, and kernel syscalls
 * that Blood v0.0.25 stdlib does not expose directly.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/personality.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

/* -------------------- dynamic heap capture buffers -------------------- */

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} rw_buf_t;

static int rw_buf_reserve(rw_buf_t *b, size_t extra) {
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

static int rw_buf_append(rw_buf_t *b, const uint8_t *src, size_t n) {
    if (n == 0) return 0;
    if (rw_buf_reserve(b, n) < 0) return -1;
    memcpy(b->data + b->len, src, n);
    b->len += n;
    return 0;
}

static uint64_t rw_buf_pack_handle(rw_buf_t *b, uint64_t *out_len) {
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

void rw_buf_copy_free(uint64_t handle, uint8_t *dst, uint64_t len) {
    if (handle == 0) return;
    void *src = (void *)(uintptr_t)handle;
    if (dst && len > 0) memcpy(dst, src, (size_t)len);
    free(src);
}

void rw_u32_copy_free(uint64_t handle, uint32_t *dst, uint64_t count) {
    if (handle == 0) return;
    void *src = (void *)(uintptr_t)handle;
    if (dst && count > 0) memcpy(dst, src, (size_t)count * sizeof(uint32_t));
    free(src);
}

/* -------------------- identity, errno, basic process -------------------- */

int32_t rw_errno(void) { return errno; }
uint32_t rw_getuid(void) { return (uint32_t)getuid(); }
uint32_t rw_geteuid(void) { return (uint32_t)geteuid(); }
uint32_t rw_getegid(void) { return (uint32_t)getegid(); }
int32_t rw_getpid(void) { return (int32_t)getpid(); }
int32_t rw_setsid(void) { return (int32_t)setsid(); }
int32_t rw_umask(uint32_t mask) { return (int32_t)umask((mode_t)mask); }
int32_t rw_chdir(const char *path) { return chdir(path); }
int32_t rw_kill(int32_t pid, int32_t sig) { return kill((pid_t)pid, sig); }
int32_t rw_alarm(uint32_t secs) { return (int32_t)alarm(secs); }
int32_t rw_isatty(int32_t fd) { return isatty(fd); }
void rw_exit_raw(int32_t code) { _exit(code); }
int32_t rw_fork(void) { return (int32_t)fork(); }

void rw_sleep_ms(uint32_t ms) {
    struct timespec req, rem;
    req.tv_sec = (time_t)(ms / 1000U);
    req.tv_nsec = (long)(ms % 1000U) * 1000000L;
    while (nanosleep(&req, &rem) < 0 && errno == EINTR) {
        req = rem;
    }
}

int32_t rw_getresuid(uint32_t *r, uint32_t *e, uint32_t *s) {
    uid_t ru = 0, eu = 0, su = 0;
    if (getresuid(&ru, &eu, &su) < 0) return -1;
    *r = (uint32_t)ru; *e = (uint32_t)eu; *s = (uint32_t)su;
    return 0;
}

int32_t rw_getresgid(uint32_t *r, uint32_t *e, uint32_t *s) {
    gid_t rg = 0, eg = 0, sg = 0;
    if (getresgid(&rg, &eg, &sg) < 0) return -1;
    *r = (uint32_t)rg; *e = (uint32_t)eg; *s = (uint32_t)sg;
    return 0;
}

int32_t rw_setresuid(uint32_t r, uint32_t e, uint32_t s) {
    return setresuid((uid_t)r, (uid_t)e, (uid_t)s);
}

int32_t rw_setresgid(uint32_t r, uint32_t e, uint32_t s) {
    return setresgid((gid_t)r, (gid_t)e, (gid_t)s);
}

int32_t rw_setgroups(const uint32_t *gids, uint64_t n) {
    if (n == 0) return setgroups(0, NULL);
    gid_t *tmp = (gid_t *)malloc((size_t)n * sizeof(gid_t));
    if (!tmp) { errno = ENOMEM; return -1; }
    for (uint64_t i = 0; i < n; i++) tmp[i] = (gid_t)gids[i];
    int rc = setgroups((size_t)n, tmp);
    int saved = errno;
    free(tmp);
    errno = saved;
    return rc;
}

int32_t rw_getgroups_has(uint32_t target_gid) {
    int count = getgroups(0, NULL);
    if (count < 0) return 0;
    if (count == 0) return 0;
    gid_t *gids = (gid_t *)malloc((size_t)count * sizeof(gid_t));
    if (!gids) return 0;
    int got = getgroups(count, gids);
    int yes = 0;
    for (int i = 0; i < got; i++) {
        if ((uint32_t)gids[i] == target_gid) { yes = 1; break; }
    }
    free(gids);
    return yes;
}

int32_t rw_getgroups_dyn(uint64_t *out_handle, uint64_t *out_count) {
    *out_handle = 0;
    *out_count = 0;
    int count = getgroups(0, NULL);
    if (count < 0) return -1;
    if (count == 0) return 0;
    gid_t *tmp = (gid_t *)malloc((size_t)count * sizeof(gid_t));
    if (!tmp) return -1;
    int got = getgroups(count, tmp);
    if (got < 0) { free(tmp); return -1; }
    uint32_t *u32 = (uint32_t *)malloc((size_t)got * sizeof(uint32_t));
    if (!u32) { free(tmp); return -1; }
    for (int i = 0; i < got; i++) u32[i] = (uint32_t)tmp[i];
    free(tmp);
    *out_handle = (uint64_t)(uintptr_t)u32;
    *out_count = (uint64_t)got;
    return got;
}

int32_t rw_getgrouplist_dyn(const char *name, uint32_t primary_gid, uint64_t *out_handle, uint64_t *out_count) {
    *out_handle = 0;
    *out_count = 0;
    int cap = 64;
    for (;;) {
        gid_t *tmp = (gid_t *)malloc((size_t)cap * sizeof(gid_t));
        if (!tmp) return -1;
        int ngroups = cap;
        int rc = getgrouplist(name, (gid_t)primary_gid, tmp, &ngroups);
        if (rc >= 0) {
            uint32_t *u32 = NULL;
            if (ngroups > 0) {
                u32 = (uint32_t *)malloc((size_t)ngroups * sizeof(uint32_t));
                if (!u32) { free(tmp); return -1; }
                for (int i = 0; i < ngroups; i++) u32[i] = (uint32_t)tmp[i];
            }
            free(tmp);
            *out_count = (uint64_t)ngroups;
            *out_handle = (uint64_t)(uintptr_t)u32;
            return ngroups;
        }
        free(tmp);
        if (cap >= 65536) return -1;
        cap = (ngroups > cap) ? ngroups : cap * 2;
    }
}

int32_t rw_getgrnam_gid(const char *name) {
    struct group grp, *res = NULL;
    size_t cap = 4096;
    for (;;) {
        char *buf = (char *)malloc(cap);
        if (!buf) return -1;
        int rc = getgrnam_r(name, &grp, buf, cap, &res);
        if (rc == ERANGE && cap < 1024 * 1024) {
            free(buf);
            cap *= 4;
            continue;
        }
        int32_t gid = (rc == 0 && res) ? (int32_t)res->gr_gid : -1;
        free(buf);
        return gid;
    }
}

/* Packs "name\nuid\ngid\nhome\nshell" dynamically. Returns len or -1. */
static int32_t rw_pack_passwd(const struct passwd *p, uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0;
    *out_len = 0;
    if (!p) return -1;
    const char *nm = p->pw_name ? p->pw_name : "";
    const char *hd = p->pw_dir ? p->pw_dir : "";
    const char *sh = p->pw_shell ? p->pw_shell : "";
    int need = snprintf(NULL, 0, "%s\n%u\n%u\n%s\n%s", nm, (unsigned)p->pw_uid, (unsigned)p->pw_gid, hd, sh);
    if (need < 0) return -1;
    char *out = (char *)malloc((size_t)need + 1);
    if (!out) return -1;
    snprintf(out, (size_t)need + 1, "%s\n%u\n%u\n%s\n%s", nm, (unsigned)p->pw_uid, (unsigned)p->pw_gid, hd, sh);
    *out_handle = (uint64_t)(uintptr_t)out;
    *out_len = (uint64_t)need;
    return need;
}

int32_t rw_getpwnam_dyn(const char *name, uint64_t *out_handle, uint64_t *out_len) {
    struct passwd pwd, *res = NULL;
    size_t cap = 4096;
    for (;;) {
        char *buf = (char *)malloc(cap);
        if (!buf) return -1;
        int rc = getpwnam_r(name, &pwd, buf, cap, &res);
        if (rc == ERANGE && cap < 1024 * 1024) {
            free(buf);
            cap *= 4;
            continue;
        }
        int32_t ret = (rc == 0 && res) ? rw_pack_passwd(res, out_handle, out_len) : -1;
        free(buf);
        return ret;
    }
}

int32_t rw_getpwuid_dyn(uint32_t uid, uint64_t *out_handle, uint64_t *out_len) {
    struct passwd pwd, *res = NULL;
    size_t cap = 4096;
    for (;;) {
        char *buf = (char *)malloc(cap);
        if (!buf) return -1;
        int rc = getpwuid_r((uid_t)uid, &pwd, buf, cap, &res);
        if (rc == ERANGE && cap < 1024 * 1024) {
            free(buf);
            cap *= 4;
            continue;
        }
        int32_t ret = (rc == 0 && res) ? rw_pack_passwd(res, out_handle, out_len) : -1;
        free(buf);
        return ret;
    }
}

/* -------------------- capabilities, prctl, apart -------------------- */

int32_t rw_prctl(int32_t option, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5) {
    return (int32_t)prctl(option, (unsigned long)arg2, (unsigned long)arg3, (unsigned long)arg4, (unsigned long)arg5);
}

int32_t rw_prctl_dumpable(int32_t val) { return prctl(PR_SET_DUMPABLE, (unsigned long)val, 0, 0, 0); }
int32_t rw_prctl_get_dumpable(void) { return prctl(PR_GET_DUMPABLE, 0, 0, 0, 0); }
int32_t rw_prctl_no_new_privs(void) { return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); }
int32_t rw_prctl_get_no_new_privs(void) { return prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); }
int32_t rw_prctl_pdeathsig(int32_t sig) { return prctl(PR_SET_PDEATHSIG, (unsigned long)sig, 0, 0, 0); }

int32_t rw_drop_bset_and_keepcaps(void) {
    if (prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0) < 0) {
        return -2;
    }
    int rc = 0;
    for (unsigned long cap = 0; cap < 64; cap++) {
        int present = prctl(PR_CAPBSET_READ, cap, 0, 0, 0);
        if (present < 0) break;
        if (present > 0 && prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) < 0) {
            rc = -1;
        }
    }
    return rc;
}

int32_t rw_capbset_is_empty(void) {
    for (unsigned long cap = 0; cap < 64; cap++) {
        int present = prctl(PR_CAPBSET_READ, cap, 0, 0, 0);
        if (present < 0) break;
        if (present > 0) return 0;
    }
    return 1;
}

int32_t rw_drop_all_caps(void) {
    uint32_t header[2] = { 0x20080522U, 0U };
    uint32_t none[6] = { 0, 0, 0, 0, 0, 0 };
    return (int32_t)syscall(SYS_capset, header, none);
}

int32_t rw_caps_are_empty(void) {
    uint32_t header[2] = { 0x20080522U, 0U };
    uint32_t held[6] = { ~0U, ~0U, ~0U, ~0U, ~0U, ~0U };
    if (syscall(SYS_capget, header, held) != 0) return 0;
    for (int i = 0; i < 6; i++) if (held[i] != 0) return 0;
    return 1;
}

int32_t rw_clear_inheritable_caps(void) {
    uint32_t header[2] = { 0x20080522U, 0U };
    uint32_t held[6] = { 0, 0, 0, 0, 0, 0 };
    if (syscall(SYS_capget, header, held) != 0) return -1;
    held[2] = 0;
    held[5] = 0;
    return (int32_t)syscall(SYS_capset, header, held);
}

int32_t rw_close_range_from(uint32_t first) {
    return (int32_t)syscall(SYS_close_range, first, (uint32_t)0xFFFFFFFFU, 0);
}

int32_t rw_prlimit_get(int32_t pid, int32_t which, uint64_t *out_cur, uint64_t *out_max) {
    struct rlimit rl;
    if (syscall(SYS_prlimit64, (long)pid, (long)which, NULL, &rl) != 0) return -1;
    *out_cur = (uint64_t)rl.rlim_cur;
    *out_max = (uint64_t)rl.rlim_max;
    return 0;
}

int32_t rw_prlimit_set(int32_t pid, int32_t which, uint64_t cur, uint64_t max) {
    struct rlimit rl;
    rl.rlim_cur = (rlim_t)cur;
    rl.rlim_max = (rlim_t)max;
    return (int32_t)syscall(SYS_prlimit64, (long)pid, (long)which, &rl, NULL);
}

void rw_reset_signals_except_sigpipe(void) {
    uint64_t def[4] = { 0, 0, 0, 0 };
    for (int sig = 1; sig <= 64; sig++) {
        if (sig != SIGPIPE) {
            (void)syscall(SYS_rt_sigaction, (long)sig, def, NULL, 8L);
        }
    }
    uint64_t none = 0;
    (void)syscall(SYS_rt_sigprocmask, (long)SIG_SETMASK, &none, NULL, 8L);
}

void rw_reset_sigalrm_and_alarm(uint32_t secs) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGALRM);
    signal(SIGALRM, SIG_DFL);
    sigprocmask(SIG_UNBLOCK, &s, NULL);
    alarm(secs);
}

int32_t rw_personality(uint64_t persona) {
    return (int32_t)personality((unsigned long)persona);
}

int32_t rw_keyctl_join_session(void) {
    return (int32_t)syscall(SYS_keyctl, 1L, 0L);
}

int32_t rw_apart_reset_schedule(void) {
    struct {
        uint32_t size;
        uint32_t policy;
        uint64_t flags;
        int32_t nice;
        uint32_t priority;
        uint64_t deadline[3];
        uint32_t least;
        uint32_t most;
    } attr;
    memset(&attr, 0, sizeof(attr));
    attr.size = 56;
    attr.flags = 0x20ULL | 0x40ULL;
    attr.least = 0xFFFFFFFFU;
    attr.most = 0xFFFFFFFFU;
    if (syscall(SYS_sched_setattr, 0L, &attr, 0L) != 0) {
        attr.flags = 0;
        attr.least = 0;
        attr.most = 0;
        (void)syscall(SYS_sched_setattr, 0L, &attr, 0L);
    }
    long first = syscall(SYS_getpriority, (long)PRIO_PROCESS, 1L);
    (void)syscall(SYS_setpriority, (long)PRIO_PROCESS, 0L, 20L - first);
    uint64_t cpus[128];
    memset(cpus, 0, sizeof(cpus));
    long rd = syscall(SYS_sched_getaffinity, 1L, (long)sizeof(cpus), cpus);
    if (rd > 0) (void)syscall(SYS_sched_setaffinity, 0L, rd, cpus);
    (void)syscall(SYS_set_mempolicy, 0L, 0L, 0L);
    (void)syscall(SYS_ioprio_set, 1L, 0L, 0L);
    return 0;
}

int64_t rw_getpriority(int32_t who) { return (int64_t)syscall(SYS_getpriority, (long)PRIO_PROCESS, (long)who); }
int64_t rw_ioprio_get(int32_t who) { return (int64_t)syscall(SYS_ioprio_get, 1L, (long)who); }
int64_t rw_sched_getscheduler(int32_t who) { return (int64_t)syscall(SYS_sched_getscheduler, (long)who); }

int32_t rw_prctl_get_tsc(void) {
    int32_t val = PR_TSC_ENABLE;
    prctl(PR_GET_TSC, (unsigned long)&val, 0, 0, 0);
    return val;
}

int64_t rw_prctl_get_mdwe(void) {
    return (int64_t)syscall(SYS_prctl, 66L, 0L, 0L, 0L, 0L);
}

int64_t rw_prctl_get_securebits(void) {
    return (int64_t)syscall(SYS_prctl, 27L, 0L, 0L, 0L, 0L);
}

/* -------------------- file descriptors, I/O, locking, stat -------------------- */

int32_t rw_open(const char *path, int32_t flags, uint32_t mode) {
    int fd;
    do {
        fd = open(path, flags, (mode_t)mode);
    } while (fd < 0 && errno == EINTR);
    return fd;
}

int32_t rw_openat(int32_t dirfd, const char *path, int32_t flags, uint32_t mode) {
    int fd;
    do {
        fd = openat(dirfd, path, flags, (mode_t)mode);
    } while (fd < 0 && errno == EINTR);
    return fd;
}

int32_t rw_close(int32_t fd) { return close(fd); }
int32_t rw_dup2(int32_t oldfd, int32_t newfd) {
    int rc;
    do { rc = dup2(oldfd, newfd); } while (rc < 0 && errno == EINTR);
    return rc;
}
int32_t rw_dup_cloexec(int32_t fd) { return fcntl(fd, F_DUPFD_CLOEXEC, 3); }
int32_t rw_set_nonblock(int32_t fd, int32_t on) {
    int fl = fcntl(fd, F_GETFL);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, on ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK));
}
int32_t rw_pipe_cloexec(int32_t *out_fds) {
    int p[2];
    if (pipe2(p, O_CLOEXEC) < 0) return -1;
    out_fds[0] = p[0];
    out_fds[1] = p[1];
    return 0;
}

int64_t rw_read(int32_t fd, uint8_t *buf, uint64_t len) {
    ssize_t n;
    do { n = read(fd, buf, (size_t)len); } while (n < 0 && errno == EINTR);
    return (int64_t)n;
}

int64_t rw_pread(int32_t fd, uint8_t *buf, uint64_t len, uint64_t offset) {
    ssize_t n;
    do { n = pread(fd, buf, (size_t)len, (off_t)offset); } while (n < 0 && errno == EINTR);
    return (int64_t)n;
}

int64_t rw_write(int32_t fd, const uint8_t *buf, uint64_t len) {
    ssize_t n;
    do { n = write(fd, buf, (size_t)len); } while (n < 0 && errno == EINTR);
    return (int64_t)n;
}

int32_t rw_write_all(int32_t fd, const uint8_t *buf, uint64_t len) {
    uint64_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, (size_t)(len - off));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (uint64_t)n;
    }
    return 0;
}

int32_t rw_fsync(int32_t fd) {
    int rc;
    do { rc = fsync(fd); } while (rc < 0 && errno == EINTR);
    return rc;
}

int32_t rw_ftruncate(int32_t fd, uint64_t len) {
    int rc;
    do { rc = ftruncate(fd, (off_t)len); } while (rc < 0 && errno == EINTR);
    return rc;
}

int64_t rw_lseek(int32_t fd, int64_t off, int32_t whence) {
    return (int64_t)lseek(fd, (off_t)off, whence);
}

int32_t rw_fchmod(int32_t fd, uint32_t mode) { return fchmod(fd, (mode_t)mode); }
int32_t rw_chmod(const char *path, uint32_t mode) { return chmod(path, (mode_t)mode); }
int32_t rw_fchown(int32_t fd, int32_t uid, int32_t gid) { return fchown(fd, (uid_t)uid, (gid_t)gid); }
int32_t rw_chown(const char *path, int32_t uid, int32_t gid) { return chown(path, (uid_t)uid, (gid_t)gid); }
int32_t rw_unlink(const char *path) { return unlink(path); }
int32_t rw_rmdir(const char *path) { return rmdir(path); }
int32_t rw_mkdir_mode(const char *path, uint32_t mode) { return mkdir(path, (mode_t)mode); }
int32_t rw_rename(const char *from, const char *to) { return rename(from, to); }
int32_t rw_link(const char *from, const char *to) { return link(from, to); }
int32_t rw_access(const char *path, int32_t mode) { return access(path, mode); }
int32_t rw_set_mtime_now(int32_t fd) {
    struct timespec ts[2];
    ts[0].tv_sec = 0; ts[0].tv_nsec = UTIME_OMIT;
    ts[1].tv_sec = 0; ts[1].tv_nsec = UTIME_NOW;
    return futimens(fd, ts);
}

int32_t rw_sync_dir_of(const char *path) {
    const char *slash = strrchr(path, '/');
    char *dir = NULL;
    if (!slash) {
        dir = strdup(".");
    } else if (slash == path) {
        dir = strdup("/");
    } else {
        size_t n = (size_t)(slash - path);
        dir = (char *)malloc(n + 1);
        if (dir) { memcpy(dir, path, n); dir[n] = '\0'; }
    }
    if (!dir) return -1;
    int fd = rw_open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    free(dir);
    if (fd < 0) return -1;
    int rc = rw_fsync(fd);
    int saved = errno;
    close(fd);
    errno = saved;
    return rc;
}

int32_t rw_sync_dir(const char *dir) {
    int fd = rw_open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd < 0) return -1;
    int rc = rw_fsync(fd);
    int saved = errno;
    close(fd);
    errno = saved;
    return rc;
}

int32_t rw_flock_ex_nb(int32_t fd) { return flock(fd, LOCK_EX | LOCK_NB); }
int32_t rw_flock_sh_nb(int32_t fd) { return flock(fd, LOCK_SH | LOCK_NB); }
int32_t rw_flock_ex_wait(int32_t fd) {
    int rc;
    do { rc = flock(fd, LOCK_EX); } while (rc < 0 && errno == EINTR);
    return rc;
}
int32_t rw_flock_unlock(int32_t fd) { return flock(fd, LOCK_UN); }

/* Stat output tuple: [mode, uid, gid, dev, ino, size, mtime, rdev] */
static void fill_stat_out(const struct stat *st, uint64_t *out8) {
    out8[0] = (uint64_t)st->st_mode;
    out8[1] = (uint64_t)st->st_uid;
    out8[2] = (uint64_t)st->st_gid;
    out8[3] = (uint64_t)st->st_dev;
    out8[4] = (uint64_t)st->st_ino;
    out8[5] = (uint64_t)st->st_size;
    out8[6] = (uint64_t)st->st_mtime;
    out8[7] = (uint64_t)st->st_rdev;
}

int32_t rw_lstat8(const char *path, uint64_t *out8) {
    struct stat st;
    if (lstat(path, &st) < 0) return -1;
    fill_stat_out(&st, out8);
    return 0;
}

int32_t rw_stat8(const char *path, uint64_t *out8) {
    struct stat st;
    if (stat(path, &st) < 0) return -1;
    fill_stat_out(&st, out8);
    return 0;
}

int32_t rw_fstat8(int32_t fd, uint64_t *out8) {
    struct stat st;
    if (fstat(fd, &st) < 0) return -1;
    fill_stat_out(&st, out8);
    return 0;
}

int32_t rw_statx_mnt_id(const char *path, uint64_t *out_mnt_id) {
    struct statx stx;
    memset(&stx, 0, sizeof(stx));
    if (statx(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, STATX_MNT_ID, &stx) != 0) return -1;
    if ((stx.stx_mask & STATX_MNT_ID) == 0) return -1;
    *out_mnt_id = (uint64_t)stx.stx_mnt_id;
    return 0;
}

int32_t rw_statvfs4(const char *path, uint64_t *out4) {
    struct statvfs sv;
    if (statvfs(path, &sv) != 0) return -1;
    out4[0] = (uint64_t)sv.f_frsize;
    out4[1] = (uint64_t)sv.f_blocks;
    out4[2] = (uint64_t)sv.f_bfree;
    out4[3] = (uint64_t)sv.f_bavail;
    return 0;
}

int32_t rw_readlink_dyn(const char *path, uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0; *out_len = 0;
    size_t cap = 256;
    for (;;) {
        char *buf = (char *)malloc(cap);
        if (!buf) return -1;
        ssize_t n = readlink(path, buf, cap);
        if (n < 0) { free(buf); return -1; }
        if ((size_t)n < cap) {
            *out_handle = (uint64_t)(uintptr_t)buf;
            *out_len = (uint64_t)n;
            return 0;
        }
        free(buf);
        if (cap >= 1024 * 1024) { errno = ENAMETOOLONG; return -1; }
        cap *= 2;
    }
}

int32_t rw_readlinkat_dyn(int32_t dirfd, const char *path, uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0; *out_len = 0;
    size_t cap = 256;
    for (;;) {
        char *buf = (char *)malloc(cap);
        if (!buf) return -1;
        ssize_t n = readlinkat(dirfd, path, buf, cap);
        if (n < 0) { free(buf); return -1; }
        if ((size_t)n < cap) {
            *out_handle = (uint64_t)(uintptr_t)buf;
            *out_len = (uint64_t)n;
            return 0;
        }
        free(buf);
        if (cap >= 1024 * 1024) { errno = ENAMETOOLONG; return -1; }
        cap *= 2;
    }
}

int32_t rw_realpath_dyn(const char *path, uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0; *out_len = 0;
    char *rp = realpath(path, NULL);
    if (!rp) return -1;
    *out_handle = (uint64_t)(uintptr_t)rp;
    *out_len = (uint64_t)strlen(rp);
    return 0;
}

int32_t rw_memfd_create(const char *name, uint32_t flags) {
    return (int32_t)syscall(SYS_memfd_create, name, flags);
}

int32_t rw_memfd_seal(int32_t fd) {
    return fcntl(fd, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL);
}

int32_t rw_read_file_dyn(const char *path, uint64_t max_bytes, uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0; *out_len = 0;
    int fd = rw_open(path, O_RDONLY | O_NOCTTY | O_CLOEXEC, 0);
    if (fd < 0) return -1;
    rw_buf_t b = { NULL, 0, 0 };
    uint8_t tmp[8192];
    int rc = 0;
    for (;;) {
        if (max_bytes > 0 && b.len >= max_bytes) break;
        size_t want = sizeof(tmp);
        if (max_bytes > 0 && max_bytes - b.len < want) want = (size_t)(max_bytes - b.len);
        int64_t n = rw_read(fd, tmp, (uint64_t)want);
        if (n < 0) { rc = -1; break; }
        if (n == 0) break;
        if (rw_buf_append(&b, tmp, (size_t)n) < 0) { errno = ENOMEM; rc = -1; break; }
    }
    int saved = errno;
    close(fd);
    if (rc < 0) { free(b.data); errno = saved; return -1; }
    *out_handle = rw_buf_pack_handle(&b, out_len);
    return 0;
}

int32_t rw_read_file_nofollow_dyn(const char *path, uint64_t max_bytes, uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0; *out_len = 0;
    int fd = rw_open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    rw_buf_t b = { NULL, 0, 0 };
    uint8_t tmp[8192];
    int rc = 0;
    for (;;) {
        if (max_bytes > 0 && b.len >= max_bytes) break;
        size_t want = sizeof(tmp);
        if (max_bytes > 0 && max_bytes - b.len < want) want = (size_t)(max_bytes - b.len);
        int64_t n = rw_read(fd, tmp, (uint64_t)want);
        if (n < 0) { rc = -1; break; }
        if (n == 0) break;
        if (rw_buf_append(&b, tmp, (size_t)n) < 0) { errno = ENOMEM; rc = -1; break; }
    }
    int saved = errno;
    close(fd);
    if (rc < 0) { free(b.data); errno = saved; return -1; }
    *out_handle = rw_buf_pack_handle(&b, out_len);
    return 0;
}

int32_t rw_mkostemp_write(const char *target_path, const uint8_t *data, uint64_t len, uint32_t mode, uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0; *out_len = 0;
    size_t plen = strlen(target_path);
    char *tmp = (char *)malloc(plen + 8);
    if (!tmp) { errno = ENOMEM; return -1; }
    snprintf(tmp, plen + 8, "%s.XXXXXX", target_path);
    int fd = mkostemp(tmp, O_CLOEXEC);
    if (fd < 0) { int e = errno; free(tmp); errno = e; return -1; }
    int rc = 0;
    if (len > 0 && rw_write_all(fd, data, len) < 0) rc = -1;
    if (rc == 0 && fchmod(fd, (mode_t)mode) < 0) rc = -1;
    if (rc == 0 && rw_fsync(fd) < 0) rc = -1;
    int saved = errno;
    close(fd);
    if (rc != 0) {
        unlink(tmp);
        free(tmp);
        errno = saved;
        return -1;
    }
    rw_buf_t b = { (uint8_t *)tmp, strlen(tmp), plen + 8 };
    *out_handle = rw_buf_pack_handle(&b, out_len);
    return 0;
}

int32_t rw_write_atomic_owner_mode(const char *path, const uint8_t *data, uint64_t len, int32_t uid, int32_t gid, uint32_t mode) {
    size_t plen = strlen(path);
    char *tmp = (char *)malloc(plen + 8);
    if (!tmp) { errno = ENOMEM; return -1; }
    snprintf(tmp, plen + 8, "%s.XXXXXX", path);
    int fd = mkostemp(tmp, O_CLOEXEC);
    if (fd < 0) { int e = errno; free(tmp); errno = e; return -1; }
    int rc = 0;
    if (len > 0 && rw_write_all(fd, data, len) < 0) rc = -1;
    if (rc == 0 && (uid >= 0 || gid >= 0) && fchown(fd, (uid_t)uid, (gid_t)gid) < 0) rc = -1;
    if (rc == 0 && fchmod(fd, (mode_t)mode) < 0) rc = -1;
    if (rc == 0 && rw_fsync(fd) < 0) rc = -1;
    int saved = errno;
    close(fd);
    if (rc == 0 && rename(tmp, path) < 0) { saved = errno; rc = -1; }
    if (rc == 0 && rw_sync_dir_of(path) < 0) { saved = errno; rc = -1; }
    if (rc != 0) unlink(tmp);
    free(tmp);
    errno = saved;
    return rc;
}

int32_t rw_write_atomic_mode(const char *path, const uint8_t *data, uint64_t len, uint32_t mode) {
    return rw_write_atomic_owner_mode(path, data, len, -1, -1, mode);
}

/* -------------------- time & random -------------------- */

uint64_t rw_now_unix_secs(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec;
}

uint64_t rw_now_boottime_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

int32_t rw_getrandom(uint8_t *buf, uint64_t len) {
    uint64_t off = 0;
    while (off < len) {
        ssize_t got = getrandom(buf + off, (size_t)(len - off), 0);
        if (got < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (uint64_t)got;
    }
    return 0;
}

int32_t rw_strftime_local(uint64_t secs, const char *fmt, uint8_t *buf, uint64_t cap) {
    struct tm parts;
    time_t t = (time_t)secs;
    if (!localtime_r(&t, &parts)) return -1;
    size_t n = strftime((char *)buf, (size_t)cap, fmt, &parts);
    return (int32_t)n;
}

int32_t rw_strftime_utc(uint64_t secs, const char *fmt, uint8_t *buf, uint64_t cap) {
    struct tm parts;
    time_t t = (time_t)secs;
    if (!gmtime_r(&t, &parts)) return -1;
    size_t n = strftime((char *)buf, (size_t)cap, fmt, &parts);
    return (int32_t)n;
}

/* out6: [year(full), mon(0..11), mday(1..31), hour, min, sec] */
int32_t rw_localtime_parts(uint64_t secs, int32_t *out6) {
    struct tm parts;
    time_t t = (time_t)secs;
    if (!localtime_r(&t, &parts)) return -1;
    out6[0] = parts.tm_year + 1900;
    out6[1] = parts.tm_mon;
    out6[2] = parts.tm_mday;
    out6[3] = parts.tm_hour;
    out6[4] = parts.tm_min;
    out6[5] = parts.tm_sec;
    return 0;
}

int64_t rw_mktime_local(int32_t year, int32_t mon, int32_t mday, int32_t hour, int32_t min, int32_t sec) {
    struct tm parts;
    memset(&parts, 0, sizeof(parts));
    parts.tm_year = year - 1900;
    parts.tm_mon = mon;
    parts.tm_mday = mday;
    parts.tm_hour = hour;
    parts.tm_min = min;
    parts.tm_sec = sec;
    parts.tm_isdst = -1;
    time_t t = mktime(&parts);
    if (parts.tm_mon != mon || parts.tm_mday != mday || t < 0) return -1;
    return (int64_t)t;
}

int64_t rw_timegm_utc(int32_t year, int32_t mon, int32_t mday, int32_t hour, int32_t min, int32_t sec) {
    struct tm parts;
    memset(&parts, 0, sizeof(parts));
    parts.tm_year = year - 1900;
    parts.tm_mon = mon - 1;
    parts.tm_mday = mday;
    parts.tm_hour = hour;
    parts.tm_min = min;
    parts.tm_sec = sec;
    time_t t = timegm(&parts);
    if (t < 0) return -1;
    return (int64_t)t;
}

int64_t rw_clk_tck(void) {
    long t = sysconf(_SC_CLK_TCK);
    return t > 0 ? (int64_t)t : 100;
}

/* -------------------- poll, eventfd, epoll, inotify -------------------- */

int32_t rw_poll(const int32_t *fds, const int16_t *events, int16_t *revents, uint64_t n, int32_t timeout_ms) {
    struct pollfd stack_pfds[4];
    struct pollfd *pfds = (n <= 4) ? stack_pfds : (struct pollfd *)malloc((size_t)(n ? n : 1) * sizeof(struct pollfd));
    if (!pfds) return -1;
    for (uint64_t i = 0; i < n; i++) {
        pfds[i].fd = fds[i];
        pfds[i].events = events[i];
        pfds[i].revents = 0;
    }
    int rc;
    do {
        rc = poll(pfds, (nfds_t)n, timeout_ms);
    } while (rc < 0 && errno == EINTR);
    int saved = errno;
    for (uint64_t i = 0; i < n; i++) revents[i] = pfds[i].revents;
    if (n > 4) free(pfds);
    errno = saved;
    return rc;
}

int32_t rw_eventfd_create(void) { return eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK); }
int32_t rw_eventfd_wake(int32_t fd) {
    uint64_t one = 1;
    ssize_t n;
    do { n = write(fd, &one, sizeof(one)); } while (n < 0 && errno == EINTR);
    return n == (ssize_t)sizeof(one) ? 0 : -1;
}
int32_t rw_eventfd_drain(int32_t fd) {
    uint64_t v = 0;
    ssize_t n;
    do { n = read(fd, &v, sizeof(v)); } while (n < 0 && errno == EINTR);
    return n >= 0 ? 1 : 0;
}

int32_t rw_epoll_create(void) { return epoll_create1(EPOLL_CLOEXEC); }
int32_t rw_epoll_add_in(int32_t epfd, int32_t fd, uint64_t tag) {
    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.data.u64 = tag;
    return epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev);
}
int32_t rw_epoll_wait_one(int32_t epfd, int32_t timeout_ms, uint64_t *out_tag) {
    struct epoll_event ev;
    int rc;
    do { rc = epoll_wait(epfd, &ev, 1, timeout_ms); } while (rc < 0 && errno == EINTR);
    if (rc > 0) *out_tag = ev.data.u64;
    return rc;
}

int32_t rw_inotify_init(void) { return inotify_init1(IN_NONBLOCK | IN_CLOEXEC); }
int32_t rw_inotify_add(int32_t fd, const char *path, uint32_t extra_mask) {
    uint32_t mask = IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE_SELF | IN_MOVE_SELF | extra_mask;
    return inotify_add_watch(fd, path, mask);
}
int32_t rw_inotify_read_dyn(int32_t fd, uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0; *out_len = 0;
    rw_buf_t b = { NULL, 0, 0 };
    uint8_t tmp[4096];
    for (;;) {
        ssize_t n = read(fd, tmp, sizeof(tmp));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        if (rw_buf_append(&b, tmp, (size_t)n) < 0) break;
    }
    *out_handle = rw_buf_pack_handle(&b, out_len);
    return (int32_t)*out_len;
}

/* -------------------- unix sockets & syslog -------------------- */

int32_t rw_unix_listen(const char *path, uint32_t mode) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t plen = strlen(path);
    if (plen >= sizeof(addr.sun_path)) { close(fd); errno = ENAMETOOLONG; return -1; }
    memcpy(addr.sun_path, path, plen + 1);
    unlink(path);
    mode_t want = mode > 0 ? (mode_t)(mode & 0777) : (mode_t)0600;
    mode_t prev = umask((~want) & 0777);
    int brc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    int be = errno;
    (void)umask(prev);
    if (brc < 0) { close(fd); errno = be; return -1; }
    if (listen(fd, 16) < 0) { int e = errno; close(fd); errno = e; return -1; }
    return fd;
}

int32_t rw_unix_accept(int32_t lfd) {
    int cfd;
    do { cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC); } while (cfd < 0 && errno == EINTR);
    return cfd;
}

int32_t rw_unix_peer_uid(int32_t fd, uint32_t *out_uid) {
    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) < 0 || len != sizeof(cred)) {
        return -1;
    }
    *out_uid = (uint32_t)cred.uid;
    return 0;
}

int32_t rw_unix_connect(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t plen = strlen(path);
    if (plen >= sizeof(addr.sun_path)) { close(fd); errno = ENAMETOOLONG; return -1; }
    memcpy(addr.sun_path, path, plen + 1);
    int rc;
    do { rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr)); } while (rc < 0 && errno == EINTR);
    if (rc < 0) { int e = errno; close(fd); errno = e; return -1; }
    return fd;
}

int32_t rw_shutdown_wr(int32_t fd) { return shutdown(fd, SHUT_WR); }
int32_t rw_shutdown_rd(int32_t fd) { return shutdown(fd, SHUT_RD); }

int32_t rw_syslog_send(const char *line) {
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, "/dev/log", 9);
    size_t len = strlen(line);
    char *msg = (char *)malloc(len + 16);
    if (!msg) { close(fd); return -1; }
    int n = snprintf(msg, len + 16, "<%d>%s", LOG_AUTHPRIV | LOG_NOTICE, line);
    ssize_t sent = sendto(fd, msg, (size_t)(n > 0 ? n : 0), 0, (struct sockaddr *)&addr, sizeof(addr));
    free(msg);
    close(fd);
    return sent >= 0 ? 0 : -1;
}

/* -------------------- environment -------------------- */

int32_t rw_environ_pack_dyn(uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0; *out_len = 0;
    rw_buf_t b = { NULL, 0, 0 };
    if (environ) {
        for (char **ep = environ; *ep; ep++) {
            size_t len = strlen(*ep);
            if (rw_buf_append(&b, (const uint8_t *)*ep, len + 1) < 0) {
                free(b.data);
                return -1;
            }
        }
    }
    *out_handle = rw_buf_pack_handle(&b, out_len);
    return 0;
}

int32_t rw_setenv(const char *name, const char *val) {
    return setenv(name, val, 1);
}

int32_t rw_unsetenv(const char *name) {
    return unsetenv(name);
}

int32_t rw_clearenv(void) {
    return clearenv();
}

/* -------------------- subprocess execution with O_CLOEXEC exec-error pipe -------------------- */

static char **unpack_argv(const uint8_t *buf, uint64_t len, uint64_t n) {
    if (n == UINT64_MAX || n >= (uint64_t)(SIZE_MAX / sizeof(char *))) return NULL;
    if (n > 0 && (!buf || len == 0)) return NULL;
    char **argv = (char **)calloc((size_t)n + 1, sizeof(char *));
    if (!argv) return NULL;
    uint64_t off = 0;
    for (uint64_t i = 0; i < n; i++) {
        if (off >= len) { free(argv); return NULL; }
        argv[i] = (char *)(buf + off);
        while (off < len && buf[off] != 0) off++;
        if (off >= len) { free(argv); return NULL; }
        off++;
    }
    argv[n] = NULL;
    return argv;
}

/*
 * Run command dynamically with timeout_ms (0 = no timeout), optional stdin,
 * optional cwd, optional env_override (env_clear=1 clears inherited env),
 * optional inherited fd dup2'd to inherit_target_fd (cleared of FD_CLOEXEC).
 * Uses an O_CLOEXEC exec-error pipe to report execve/chdir errno accurately.
 * Captures stdout and stderr into unbounded dynamic heap buffers.
 * Returns exit code (0..255), 128+sig on signal, -124 on timeout, or -errno on spawn/exec error.
 */
#define RW_RUN_OUT_CAP (16ULL * 1024ULL * 1024ULL + 1ULL)
#define RW_RUN_ERR_CAP (1ULL * 1024ULL * 1024ULL + 1ULL)

static int32_t rw_run_cmd_impl(
    const char *exe,
    const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
    const uint8_t *env_buf, uint64_t env_len, uint64_t env_n, int32_t env_clear,
    const char *cwd,
    const uint8_t *stdin_buf, uint64_t stdin_len,
    uint64_t timeout_ms,
    int32_t new_setsid,
    int32_t inherit_fd, int32_t inherit_target_fd,
    uint64_t *out_handle, uint64_t *out_len,
    uint64_t *err_handle, uint64_t *err_len,
    int32_t *out_signal
) {
    *out_handle = 0; *out_len = 0;
    *err_handle = 0; *err_len = 0;
    if (out_signal) *out_signal = 0;

    int in_p[2] = { -1, -1 }, out_p[2] = { -1, -1 }, err_p[2] = { -1, -1 }, exec_p[2] = { -1, -1 };
    if (pipe2(out_p, O_CLOEXEC) < 0 || pipe2(err_p, O_CLOEXEC) < 0 || pipe2(exec_p, O_CLOEXEC) < 0) {
        int e = errno;
        if (out_p[0] >= 0) { close(out_p[0]); close(out_p[1]); }
        if (err_p[0] >= 0) { close(err_p[0]); close(err_p[1]); }
        if (exec_p[0] >= 0) { close(exec_p[0]); close(exec_p[1]); }
        return -e;
    }
    if (stdin_len > 0) {
        if (pipe2(in_p, O_CLOEXEC) < 0) {
            int e = errno;
            close(out_p[0]); close(out_p[1]);
            close(err_p[0]); close(err_p[1]);
            close(exec_p[0]); close(exec_p[1]);
            return -e;
        }
    }

    char **argv = unpack_argv(args_buf, args_len, args_n);
    char **envp = (env_clear || env_n > 0) ? unpack_argv(env_buf, env_len, env_n) : NULL;
    if (!argv || ((env_clear || env_n > 0) && !envp)) {
        free(argv); free(envp);
        if (in_p[0] >= 0) { close(in_p[0]); close(in_p[1]); }
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        close(exec_p[0]); close(exec_p[1]);
        return -EINVAL;
    }

    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        free(argv); free(envp);
        if (in_p[0] >= 0) { close(in_p[0]); close(in_p[1]); }
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        close(exec_p[0]); close(exec_p[1]);
        return -e;
    }
    if (pid == 0) {
        close(out_p[0]); close(err_p[0]); close(exec_p[0]);
        if (new_setsid) setsid();
        if (cwd && cwd[0] && chdir(cwd) != 0) {
            int e = errno;
            (void)write(exec_p[1], &e, sizeof(e));
            close(exec_p[1]);
            _exit(127);
        }
        if (in_p[0] >= 0) {
            close(in_p[1]);
            dup2(in_p[0], 0);
            close(in_p[0]);
        } else {
            int devnull = open("/dev/null", O_RDONLY);
            if (devnull >= 0) { dup2(devnull, 0); if (devnull > 2) close(devnull); }
        }
        dup2(out_p[1], 1); close(out_p[1]);
        dup2(err_p[1], 2); close(err_p[1]);
        if (inherit_fd >= 0 && inherit_target_fd >= 3) {
            if (exec_p[1] == inherit_target_fd) {
                int nf = fcntl(exec_p[1], F_DUPFD_CLOEXEC, inherit_target_fd + 1);
                if (nf < 0) {
                    int e = errno;
                    (void)write(exec_p[1], &e, sizeof(e));
                    close(exec_p[1]);
                    _exit(127);
                }
                close(exec_p[1]);
                exec_p[1] = nf;
            }
            if (inherit_fd != inherit_target_fd && dup2(inherit_fd, inherit_target_fd) < 0) {
                int e = errno;
                (void)write(exec_p[1], &e, sizeof(e));
                close(exec_p[1]);
                _exit(127);
            }
            int fl = fcntl(inherit_target_fd, F_GETFD);
            if (fl < 0 || fcntl(inherit_target_fd, F_SETFD, fl & ~FD_CLOEXEC) < 0) {
                int e = errno;
                (void)write(exec_p[1], &e, sizeof(e));
                close(exec_p[1]);
                _exit(127);
            }
        }
        if (env_clear) {
            execve(exe, argv, envp);
        } else {
            if (env_n > 0 && envp) {
                for (uint64_t i = 0; i < env_n; i++) {
                    if (envp[i] && envp[i][0]) putenv(envp[i]);
                }
            }
            execvp(exe, argv);
        }
        int e = errno;
        (void)write(exec_p[1], &e, sizeof(e));
        close(exec_p[1]);
        _exit(127);
    }

    free(argv); free(envp);
    close(out_p[1]); close(err_p[1]); close(exec_p[1]);
    if (in_p[0] >= 0) close(in_p[0]);

    int exec_err = 0;
    ssize_t en;
    do { en = read(exec_p[0], &exec_err, sizeof(exec_err)); } while (en < 0 && errno == EINTR);
    close(exec_p[0]);
    if (en == (ssize_t)sizeof(exec_err) && exec_err != 0) {
        if (in_p[1] >= 0) close(in_p[1]);
        close(out_p[0]); close(err_p[0]);
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        return -exec_err;
    }

    (void)rw_set_nonblock(out_p[0], 1);
    (void)rw_set_nonblock(err_p[0], 1);
    uint64_t in_off = 0;
    if (in_p[1] >= 0) (void)rw_set_nonblock(in_p[1], 1);

    rw_buf_t outb = { NULL, 0, 0 };
    rw_buf_t errb = { NULL, 0, 0 };
    uint64_t deadline = timeout_ms > 0 ? rw_now_boottime_ms() + timeout_ms : 0;
    int timed_out = 0;
    uint8_t tmp[8192];

    while (out_p[0] >= 0 || err_p[0] >= 0 || in_p[1] >= 0) {
        struct pollfd pfds[3];
        int map[3];
        nfds_t nf = 0;
        if (out_p[0] >= 0) { pfds[nf].fd = out_p[0]; pfds[nf].events = POLLIN; pfds[nf].revents = 0; map[nf++] = 0; }
        if (err_p[0] >= 0) { pfds[nf].fd = err_p[0]; pfds[nf].events = POLLIN; pfds[nf].revents = 0; map[nf++] = 1; }
        if (in_p[1] >= 0)  { pfds[nf].fd = in_p[1];  pfds[nf].events = POLLOUT; pfds[nf].revents = 0; map[nf++] = 2; }
        int wait_ms = 200;
        if (deadline > 0) {
            uint64_t now = rw_now_boottime_ms();
            if (now >= deadline) {
                timed_out = 1;
                kill(new_setsid ? -pid : pid, SIGKILL);
                break;
            }
            uint64_t rem = deadline - now;
            wait_ms = rem > 200 ? 200 : (int)rem;
        }
        int ready = poll(pfds, nf, wait_ms);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (ready == 0) continue;
        for (nfds_t i = 0; i < nf; i++) {
            if (pfds[i].revents == 0) continue;
            if (map[i] == 0) {
                for (;;) {
                    ssize_t n = read(out_p[0], tmp, sizeof(tmp));
                    if (n > 0) {
                        if (outb.len < RW_RUN_OUT_CAP) {
                            size_t keep = (size_t)n;
                            if (RW_RUN_OUT_CAP - outb.len < keep) keep = (size_t)(RW_RUN_OUT_CAP - outb.len);
                            (void)rw_buf_append(&outb, tmp, keep);
                        }
                        continue;
                    }
                    if (n < 0 && errno == EINTR) continue;
                    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                    close(out_p[0]); out_p[0] = -1; break;
                }
            } else if (map[i] == 1) {
                for (;;) {
                    ssize_t n = read(err_p[0], tmp, sizeof(tmp));
                    if (n > 0) {
                        if (errb.len < RW_RUN_ERR_CAP) {
                            size_t keep = (size_t)n;
                            if (RW_RUN_ERR_CAP - errb.len < keep) keep = (size_t)(RW_RUN_ERR_CAP - errb.len);
                            (void)rw_buf_append(&errb, tmp, keep);
                        }
                        continue;
                    }
                    if (n < 0 && errno == EINTR) continue;
                    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                    close(err_p[0]); err_p[0] = -1; break;
                }
            } else if (map[i] == 2) {
                if (pfds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                    close(in_p[1]); in_p[1] = -1;
                } else {
                    while (in_off < stdin_len) {
                        ssize_t n = write(in_p[1], stdin_buf + in_off, (size_t)(stdin_len - in_off));
                        if (n > 0) { in_off += (uint64_t)n; continue; }
                        if (n < 0 && errno == EINTR) continue;
                        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                        close(in_p[1]); in_p[1] = -1; break;
                    }
                    if (in_p[1] >= 0 && in_off >= stdin_len) { close(in_p[1]); in_p[1] = -1; }
                }
            }
        }
    }
    if (out_p[0] >= 0) close(out_p[0]);
    if (err_p[0] >= 0) close(err_p[0]);
    if (in_p[1] >= 0) close(in_p[1]);

    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    *out_handle = rw_buf_pack_handle(&outb, out_len);
    *err_handle = rw_buf_pack_handle(&errb, err_len);
    if (timed_out) return -124;
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    if (WIFSIGNALED(st)) {
        if (out_signal) *out_signal = WTERMSIG(st);
        return 128 + WTERMSIG(st);
    }
    return 1;
}

int32_t rw_run_cmd_dyn(
    const char *exe,
    const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
    const uint8_t *env_buf, uint64_t env_len, uint64_t env_n, int32_t env_clear,
    const char *cwd,
    const uint8_t *stdin_buf, uint64_t stdin_len,
    uint64_t timeout_ms,
    int32_t new_setsid,
    uint64_t *out_handle, uint64_t *out_len,
    uint64_t *err_handle, uint64_t *err_len,
    int32_t *out_signal
) {
    return rw_run_cmd_impl(
        exe, args_buf, args_len, args_n, env_buf, env_len, env_n, env_clear,
        cwd, stdin_buf, stdin_len, timeout_ms, new_setsid,
        -1, -1,
        out_handle, out_len, err_handle, err_len, out_signal
    );
}

int32_t rw_run_cmd_pass_fd_dyn(
    const char *exe,
    const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
    const uint8_t *env_buf, uint64_t env_len, uint64_t env_n, int32_t env_clear,
    const char *cwd,
    const uint8_t *stdin_buf, uint64_t stdin_len,
    uint64_t timeout_ms,
    int32_t new_setsid,
    int32_t inherit_fd, int32_t inherit_target_fd,
    uint64_t *out_handle, uint64_t *out_len,
    uint64_t *err_handle, uint64_t *err_len,
    int32_t *out_signal
) {
    return rw_run_cmd_impl(
        exe, args_buf, args_len, args_n, env_buf, env_len, env_n, env_clear,
        cwd, stdin_buf, stdin_len, timeout_ms, new_setsid,
        inherit_fd, inherit_target_fd,
        out_handle, out_len, err_handle, err_len, out_signal
    );
}

/* Spawn child with explicit fds, O_CLOEXEC exec-error pipe, optional setsid/pgroup/pdeathsig/cwd. */
int32_t rw_spawn_packed(
    const char *exe,
    const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
    const uint8_t *env_buf, uint64_t env_len, uint64_t env_n, int32_t env_clear,
    const char *cwd,
    int32_t stdin_fd, int32_t stdout_fd, int32_t stderr_fd,
    int32_t new_setsid, int32_t new_pgroup, int32_t pdeathsig
) {
    int exec_p[2];
    if (pipe2(exec_p, O_CLOEXEC) < 0) return -errno;
    char **argv = unpack_argv(args_buf, args_len, args_n);
    char **envp = (env_clear || env_n > 0) ? unpack_argv(env_buf, env_len, env_n) : NULL;
    if (!argv || ((env_clear || env_n > 0) && !envp)) {
        free(argv); free(envp);
        close(exec_p[0]); close(exec_p[1]);
        return -EINVAL;
    }
    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        free(argv); free(envp);
        close(exec_p[0]); close(exec_p[1]);
        return -e;
    }
    if (pid == 0) {
        close(exec_p[0]);
        if (new_setsid) setsid();
        else if (new_pgroup) setpgid(0, 0);
        if (pdeathsig > 0) prctl(PR_SET_PDEATHSIG, (unsigned long)pdeathsig, 0, 0, 0);
        if (cwd && cwd[0] && chdir(cwd) != 0) {
            int e = errno;
            (void)write(exec_p[1], &e, sizeof(e));
            close(exec_p[1]);
            _exit(127);
        }
        if (stdin_fd >= 0 && stdin_fd != 0) { dup2(stdin_fd, 0); }
        if (stdout_fd >= 0 && stdout_fd != 1) { dup2(stdout_fd, 1); }
        if (stderr_fd >= 0 && stderr_fd != 2) { dup2(stderr_fd, 2); }
        if (stdin_fd > 2) close(stdin_fd);
        if (stdout_fd > 2 && stdout_fd != stdin_fd) close(stdout_fd);
        if (stderr_fd > 2 && stderr_fd != stdin_fd && stderr_fd != stdout_fd) close(stderr_fd);
        if (env_clear) {
            execve(exe, argv, envp);
        } else {
            if (env_n > 0 && envp) {
                for (uint64_t i = 0; i < env_n; i++) {
                    if (envp[i] && envp[i][0]) putenv(envp[i]);
                }
            }
            execvp(exe, argv);
        }
        int e = errno;
        (void)write(exec_p[1], &e, sizeof(e));
        close(exec_p[1]);
        _exit(127);
    }
    free(argv); free(envp);
    close(exec_p[1]);
    int exec_err = 0;
    ssize_t en;
    do { en = read(exec_p[0], &exec_err, sizeof(exec_err)); } while (en < 0 && errno == EINTR);
    close(exec_p[0]);
    if (en == (ssize_t)sizeof(exec_err) && exec_err != 0) {
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        return -exec_err;
    }
    return (int32_t)pid;
}

int32_t rw_waitpid(int32_t pid, int32_t nohang, int32_t *out_status) {
    int st = 0;
    pid_t r;
    do {
        r = waitpid((pid_t)pid, &st, nohang ? WNOHANG : 0);
    } while (r < 0 && errno == EINTR);
    *out_status = st;
    return (int32_t)r;
}

int32_t rw_wait_exited(int32_t st) { return WIFEXITED(st) ? 1 : 0; }
int32_t rw_wait_exit_code(int32_t st) { return WIFEXITED(st) ? WEXITSTATUS(st) : -1; }
int32_t rw_wait_term_sig(int32_t st) { return WIFSIGNALED(st) ? WTERMSIG(st) : 0; }

int32_t rw_stat_is_reg(uint64_t mode) { return S_ISREG((mode_t)mode) ? 1 : 0; }
int32_t rw_stat_is_dir(uint64_t mode) { return S_ISDIR((mode_t)mode) ? 1 : 0; }
int32_t rw_stat_is_lnk(uint64_t mode) { return S_ISLNK((mode_t)mode) ? 1 : 0; }
int32_t rw_stat_is_chr(uint64_t mode) { return S_ISCHR((mode_t)mode) ? 1 : 0; }
int32_t rw_stat_is_sock(uint64_t mode) { return S_ISSOCK((mode_t)mode) ? 1 : 0; }
int32_t rw_stat_is_fifo(uint64_t mode) { return S_ISFIFO((mode_t)mode) ? 1 : 0; }
int32_t rw_stat_is_blk(uint64_t mode) { return S_ISBLK((mode_t)mode) ? 1 : 0; }

uint64_t rw_now_unix_micros(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

/* -------------------- per-process grant check caches -------------------- */

static int32_t g_cache_free_sudo = -1; /* -1 = unset, 0 = false, 1 = true */

int32_t rw_cache_get_free_sudo(void) {
    return g_cache_free_sudo;
}

void rw_cache_set_free_sudo(int32_t val) {
    g_cache_free_sudo = val ? 1 : 0;
}

static int32_t g_cache_op_set = 0;
static uint64_t g_cache_op_granted = 0;
static uint8_t g_cache_op_level = 0;
static char *g_cache_op_exe = NULL;
static int32_t g_cache_op_has_msg = 0;
static char *g_cache_op_msg = NULL;
static uint64_t g_cache_op_msg_len = 0;

/* Returns: 0 = miss, 1 = hit (None), 2 = hit (Some in out_handle/out_len). */
int32_t rw_cache_get_other_program(
    uint64_t granted, uint8_t level, const char *exe,
    uint64_t *out_handle, uint64_t *out_len
) {
    *out_handle = 0;
    *out_len = 0;
    if (!g_cache_op_set) return 0;
    if (g_cache_op_granted != granted || g_cache_op_level != level) return 0;
    if (!g_cache_op_exe || !exe || strcmp(g_cache_op_exe, exe) != 0) return 0;
    if (!g_cache_op_has_msg) return 1;
    rw_buf_t b = { NULL, 0, 0 };
    if (g_cache_op_msg && g_cache_op_msg_len > 0) {
        if (rw_buf_append(&b, (const uint8_t *)g_cache_op_msg, (size_t)g_cache_op_msg_len) < 0) return 0;
    }
    *out_handle = rw_buf_pack_handle(&b, out_len);
    return 2;
}

void rw_cache_set_other_program(
    uint64_t granted, uint8_t level, const char *exe,
    int32_t has_msg, const uint8_t *msg, uint64_t msg_len
) {
    free(g_cache_op_exe);
    free(g_cache_op_msg);
    g_cache_op_exe = exe ? strdup(exe) : NULL;
    g_cache_op_msg = NULL;
    g_cache_op_msg_len = 0;
    g_cache_op_set = (g_cache_op_exe != NULL) ? 1 : 0;
    g_cache_op_granted = granted;
    g_cache_op_level = level;
    g_cache_op_has_msg = has_msg ? 1 : 0;
    if (has_msg && msg && msg_len > 0) {
        g_cache_op_msg = (char *)malloc((size_t)msg_len);
        if (g_cache_op_msg) {
            memcpy(g_cache_op_msg, msg, (size_t)msg_len);
            g_cache_op_msg_len = msg_len;
        } else {
            g_cache_op_set = 0;
        }
    }
}

/* ==================== recweb additions ==================== */

#include <arpa/inet.h>
#include <dlfcn.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pty.h>
#include <termios.h>
#include <sys/ioctl.h>
#include "assets_data.h"
#include "assets_bloodloss.h"

/* -------------------- signals, cloexec, clock, tz -------------------- */

void rw_ignore_sigpipe(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGPIPE, &sa, NULL);
}

int32_t rw_set_cloexec(int32_t fd, int32_t on) {
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0) return -1;
    if (on) flags |= FD_CLOEXEC;
    else flags &= ~FD_CLOEXEC;
    return fcntl(fd, F_SETFD, flags);
}

uint64_t rw_now_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

int64_t rw_local_offset_secs(void) {
    time_t t = time(NULL);
    struct tm tm;
    if (!localtime_r(&t, &tm)) return 0;
    return (int64_t)tm.tm_gmtoff;
}

int32_t rw_gethostname(uint8_t *buf, uint64_t cap) {
    if (!buf || cap == 0) return -1;
    char tmp[256];
    memset(tmp, 0, sizeof(tmp));
    if (gethostname(tmp, sizeof(tmp) - 1) != 0) return -1;
    size_t n = strnlen(tmp, sizeof(tmp) - 1);
    if (n >= (size_t)cap) n = (size_t)cap - 1;
    memcpy(buf, tmp, n);
    return (int32_t)n;
}

int32_t rw_getifaddrs_pack_dyn(uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0;
    *out_len = 0;
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) != 0) return -1;
    rw_buf_t b = {0};
    char text[INET6_ADDRSTRLEN];
    for (struct ifaddrs *cur = list; cur; cur = cur->ifa_next) {
        if (!cur->ifa_addr) continue;
        int fam = cur->ifa_addr->sa_family;
        const char *res = NULL;
        if (fam == AF_INET) {
            struct sockaddr_in *sa = (struct sockaddr_in *)cur->ifa_addr;
            res = inet_ntop(AF_INET, &sa->sin_addr, text, sizeof(text));
        } else if (fam == AF_INET6) {
            struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)cur->ifa_addr;
            res = inet_ntop(AF_INET6, &sa6->sin6_addr, text, sizeof(text));
        }
        if (res) {
            size_t len = strlen(res);
            if (rw_buf_append(&b, (const uint8_t *)res, len) < 0 ||
                rw_buf_append(&b, (const uint8_t *)"\n", 1) < 0) {
                free(b.data);
                freeifaddrs(list);
                errno = ENOMEM;
                return -1;
            }
        }
    }
    freeifaddrs(list);
    *out_handle = rw_buf_pack_handle(&b, out_len);
    return 0;
}

/* -------------------- non-blocking fd I/O -------------------- */

/* Returns >0 bytes, 0 EOF, -2 EAGAIN/EWOULDBLOCK, -1 error. */
int64_t rw_read_nb(int32_t fd, uint8_t *buf, uint64_t len) {
    for (;;) {
        ssize_t n = read(fd, buf, (size_t)len);
        if (n >= 0) return (int64_t)n;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return -2;
        return -1;
    }
}

/* Returns >=0 bytes, -2 EAGAIN/EWOULDBLOCK, -1 error. */
int64_t rw_write_nb(int32_t fd, const uint8_t *buf, uint64_t len) {
    for (;;) {
        ssize_t n = send(fd, buf, (size_t)len, MSG_NOSIGNAL);
        if (n < 0 && errno == ENOTSOCK) {
            n = write(fd, buf, (size_t)len);
        }
        if (n >= 0) return (int64_t)n;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return -2;
        return -1;
    }
}

/* -------------------- TCP listener & socket helpers -------------------- */

static int rw_addr_is_loopback(const struct sockaddr *sa) {
    if (!sa) return 0;
    if (sa->sa_family == AF_INET) {
        uint32_t addr = ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr);
        return (addr >> 24) == 127U;
    }
    if (sa->sa_family == AF_INET6) {
        const struct in6_addr *a6 = &((const struct sockaddr_in6 *)sa)->sin6_addr;
        if (IN6_IS_ADDR_LOOPBACK(a6)) return 1;
        if (IN6_IS_ADDR_V4MAPPED(a6)) {
            return a6->s6_addr[12] == 127;
        }
    }
    return 0;
}

static void rw_fill_ip_info(const struct sockaddr *sa, uint8_t *out16, uint16_t *out_port, int32_t *out_v6, int32_t *out_lo) {
    if (out16) memset(out16, 0, 16);
    if (out_port) *out_port = 0;
    if (out_v6) *out_v6 = 0;
    if (out_lo) *out_lo = 0;
    if (!sa) return;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        if (out16) memcpy(out16, &sin->sin_addr.s_addr, 4);
        if (out_port) *out_port = ntohs(sin->sin_port);
        if (out_v6) *out_v6 = 0;
        if (out_lo) *out_lo = rw_addr_is_loopback(sa);
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            if (out16) memcpy(out16, sin6->sin6_addr.s6_addr + 12, 4);
            if (out_v6) *out_v6 = 0;
        } else {
            if (out16) memcpy(out16, sin6->sin6_addr.s6_addr, 16);
            if (out_v6) *out_v6 = 1;
        }
        if (out_port) *out_port = ntohs(sin6->sin6_port);
        if (out_lo) *out_lo = rw_addr_is_loopback(sa);
    }
}

static int rw_split_host_port(const char *bind_str, char *host, size_t hcap, char *port, size_t pcap) {
    if (!bind_str || !*bind_str) return -1;
    if (bind_str[0] == '[') {
        const char *rb = strchr(bind_str, ']');
        if (!rb || rb[1] != ':' || !rb[2]) return -1;
        size_t hlen = (size_t)(rb - (bind_str + 1));
        size_t plen = strlen(rb + 2);
        if (hlen >= hcap || plen >= pcap) return -1;
        memcpy(host, bind_str + 1, hlen);
        host[hlen] = '\0';
        memcpy(port, rb + 2, plen + 1);
        return 0;
    }
    const char *colon = strrchr(bind_str, ':');
    if (!colon || !colon[1]) return -1;
    size_t hlen = (size_t)(colon - bind_str);
    size_t plen = strlen(colon + 1);
    if (hlen >= hcap || plen >= pcap) return -1;
    memcpy(host, bind_str, hlen);
    host[hlen] = '\0';
    memcpy(port, colon + 1, plen + 1);
    return 0;
}

int32_t rw_tcp_listen(const char *bind_str, uint16_t *out_port, int32_t *out_v6, int32_t *out_lo) {
    char host[256], port[32];
    if (rw_split_host_port(bind_str, host, sizeof(host), port, sizeof(port)) < 0) {
        errno = EINVAL;
        return -1;
    }
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    int gai = getaddrinfo(host[0] ? host : NULL, port, &hints, &res);
    if (gai != 0 || !res) {
        errno = EADDRNOTAVAIL;
        return -1;
    }
    int fd = -1;
    int saved_err = EADDRNOTAVAIL;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        int s = socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, ai->ai_protocol);
        if (s < 0) { saved_err = errno; continue; }
        int one = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(s, ai->ai_addr, ai->ai_addrlen) == 0 && listen(s, 128) == 0) {
            fd = s;
            break;
        }
        saved_err = errno;
        close(s);
    }
    freeaddrinfo(res);
    if (fd < 0) {
        errno = saved_err;
        return -1;
    }
    struct sockaddr_storage ss;
    socklen_t sl = sizeof(ss);
    if (getsockname(fd, (struct sockaddr *)&ss, &sl) == 0) {
        rw_fill_ip_info((struct sockaddr *)&ss, NULL, out_port, out_v6, out_lo);
    }
    return fd;
}

int32_t rw_tcp_fd_info(int32_t fd, uint8_t *out16, uint16_t *out_port, int32_t *out_v6, int32_t *out_lo) {
    struct sockaddr_storage ss;
    socklen_t sl = sizeof(ss);
    if (getsockname(fd, (struct sockaddr *)&ss, &sl) != 0) return -1;
    rw_fill_ip_info((struct sockaddr *)&ss, out16, out_port, out_v6, out_lo);
    return 0;
}

int32_t rw_tcp_accept(int32_t lfd, uint8_t *out16, int32_t *out_v6) {
    struct sockaddr_storage ss;
    socklen_t sl = sizeof(ss);
    int cfd = accept4(lfd, (struct sockaddr *)&ss, &sl, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (cfd < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return -2;
        return -1;
    }
    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    rw_fill_ip_info((struct sockaddr *)&ss, out16, NULL, out_v6, NULL);
    return cfd;
}

int32_t rw_tcp_peer_ip(int32_t fd, uint8_t *out16, int32_t *out_v6) {
    struct sockaddr_storage ss;
    socklen_t sl = sizeof(ss);
    if (getpeername(fd, (struct sockaddr *)&ss, &sl) != 0) return -1;
    rw_fill_ip_info((struct sockaddr *)&ss, out16, NULL, out_v6, NULL);
    return 0;
}

/* Returns byte (0..255), -2 EAGAIN, -3 EOF, -1 error. */
int32_t rw_tcp_peek_byte(int32_t fd) {
    uint8_t b = 0;
    for (;;) {
        ssize_t n = recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT);
        if (n == 1) return (int32_t)b;
        if (n == 0) return -3;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return -2;
        return -1;
    }
}

/* -------------------- PTY helpers -------------------- */

int32_t rw_openpty(uint16_t rows, uint16_t cols, int32_t *out_master, int32_t *out_slave) {
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = rows;
    ws.ws_col = cols;
    int m = -1, s = -1;
    if (openpty(&m, &s, NULL, NULL, &ws) != 0) return -1;
    fcntl(m, F_SETFD, FD_CLOEXEC);
    fcntl(s, F_SETFD, FD_CLOEXEC);
    rw_set_nonblock(m, 1);
    *out_master = m;
    *out_slave = s;
    return 0;
}

int32_t rw_spawn_pty(const char *shell, const char *home, int32_t master_fd, int32_t slave_fd) {
    int err_pipe[2] = {-1, -1};
    if (pipe2(err_pipe, O_CLOEXEC) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(err_pipe[0]);
        close(err_pipe[1]);
        errno = e;
        return -1;
    }
    if (pid == 0) {
        close(err_pipe[0]);
        close(master_fd);
        rw_reset_signals_except_sigpipe();
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = SIG_DFL;
        sigaction(SIGPIPE, &sa, NULL);
        if (setsid() < 0) { int e = errno; (void)write(err_pipe[1], &e, sizeof(e)); _exit(127); }
        ioctl(slave_fd, TIOCSCTTY, 0);
        if (dup2(slave_fd, 0) < 0 || dup2(slave_fd, 1) < 0 || dup2(slave_fd, 2) < 0) {
            int e = errno; (void)write(err_pipe[1], &e, sizeof(e)); _exit(127);
        }
        if (slave_fd > 2) close(slave_fd);
        if (home && *home) (void)chdir(home);
        setenv("TERM", "xterm-256color", 1);
        unsetenv("LC_ALL");
        /* Close inherited fds above 2 except err_pipe[1]. */
        long maxfd = sysconf(_SC_OPEN_MAX);
        if (maxfd < 64 || maxfd > 65536) maxfd = 4096;
        for (int fd = 3; fd < (int)maxfd; fd++) {
            if (fd != err_pipe[1]) close(fd);
        }
        char *argv[] = {(char *)shell, (char *)"-l", NULL};
        execv(shell, argv);
        int e = errno;
        (void)write(err_pipe[1], &e, sizeof(e));
        _exit(127);
    }
    close(err_pipe[1]);
    int child_err = 0;
    ssize_t r;
    do { r = read(err_pipe[0], &child_err, sizeof(child_err)); } while (r < 0 && errno == EINTR);
    close(err_pipe[0]);
    if (r > 0) {
        int st = 0;
        waitpid(pid, &st, 0);
        errno = child_err ? child_err : EIO;
        return -1;
    }
    close(slave_fd);
    return (int32_t)pid;
}

int32_t rw_tcgetpgrp(int32_t master_fd) {
    return (int32_t)tcgetpgrp(master_fd);
}

int32_t rw_set_winsize(int32_t master_fd, uint16_t rows, uint16_t cols) {
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = rows;
    ws.ws_col = cols;
    return ioctl(master_fd, TIOCSWINSZ, &ws);
}

/* -------------------- static assets -------------------- */

/* The shared assets, then those of the BLOODLOSS look. */
static const rw_asset_t *rw_asset_at(int32_t idx) {
    if (idx < 0) return NULL;
    if ((size_t)idx < RW_ASSET_COUNT) return &RW_ASSETS[idx];
    if ((size_t)idx - RW_ASSET_COUNT < RW_BL_COUNT) return &RW_BL_ASSETS[(size_t)idx - RW_ASSET_COUNT];
    return NULL;
}

int32_t rw_asset_count(void) {
    return (int32_t)(RW_ASSET_COUNT + RW_BL_COUNT);
}

int32_t rw_asset_find(const char *path) {
    if (!path) return -1;
    for (int32_t i = 0; i < rw_asset_count(); i++) {
        if (strcmp(rw_asset_at(i)->path, path) == 0) return i;
    }
    return -1;
}

int32_t rw_asset_content_type(int32_t idx, uint8_t *buf, uint64_t cap) {
    if (!rw_asset_at(idx) || !buf || cap == 0) return -1;
    const char *s = rw_asset_at(idx)->content_type;
    size_t n = strlen(s);
    if (n > (size_t)cap) n = (size_t)cap;
    memcpy(buf, s, n);
    return (int32_t)n;
}

int32_t rw_asset_etag(int32_t idx, uint8_t *buf, uint64_t cap) {
    if (!rw_asset_at(idx) || !buf || cap == 0) return -1;
    const char *s = rw_asset_at(idx)->etag;
    size_t n = strlen(s);
    if (n > (size_t)cap) n = (size_t)cap;
    memcpy(buf, s, n);
    return (int32_t)n;
}

uint64_t rw_asset_len(int32_t idx) {
    if (!rw_asset_at(idx)) return 0;
    return (uint64_t)rw_asset_at(idx)->len;
}

int32_t rw_asset_copy(int32_t idx, uint8_t *dst, uint64_t len) {
    if (!rw_asset_at(idx) || !dst) return -1;
    size_t n = rw_asset_at(idx)->len;
    if (len < (uint64_t)n) n = (size_t)len;
    if (n > 0) memcpy(dst, rw_asset_at(idx)->bytes, n);
    return 0;
}

/* -------------------- dynamic OpenSSL 3 TLS loader -------------------- */

#define RW_SSL_FILETYPE_PEM 1
#define RW_SSL_ERROR_WANT_READ 2
#define RW_SSL_ERROR_WANT_WRITE 3
#define RW_SSL_CTRL_SET_MIN_PROTO_VERSION 123
#define RW_TLS1_2_VERSION 0x0303
#define RW_BIO_CTRL_INFO 3
#define RW_NID_SUBJECT_ALT_NAME 85
#define RW_NID_EXT_KEY_USAGE 126
#define RW_MBSTRING_ASC 0x1001

typedef struct {
    int loaded;
    int ok;
    int crypto_loaded;
    int crypto_ok;
    void *libssl;
    void *libcrypto;
    const void *(*TLS_server_method)(void);
    void *(*SSL_CTX_new)(const void *meth);
    void (*SSL_CTX_free)(void *ctx);
    long (*SSL_CTX_ctrl)(void *ctx, int cmd, long larg, void *parg);
    int (*SSL_CTX_use_certificate_chain_file)(void *ctx, const char *file);
    int (*SSL_CTX_use_PrivateKey_file)(void *ctx, const char *file, int type);
    int (*SSL_CTX_check_private_key)(const void *ctx);
    void *(*SSL_new)(void *ctx);
    void (*SSL_free)(void *ssl);
    int (*SSL_set_fd)(void *ssl, int fd);
    int (*SSL_accept)(void *ssl);
    int (*SSL_read)(void *ssl, void *buf, int num);
    int (*SSL_write)(void *ssl, const void *buf, int num);
    int (*SSL_shutdown)(void *ssl);
    int (*SSL_get_error)(const void *ssl, int ret);
    int (*SSL_pending)(const void *ssl);

    void *(*EVP_PKEY_Q_keygen)(void *libctx, const char *propq, const char *type, ...);
    void (*EVP_PKEY_free)(void *pkey);
    const void *(*EVP_sha256)(void);
    int (*EVP_Digest)(const void *data, size_t count, unsigned char *md, unsigned int *size, const void *type, void *impl);
    void (*OPENSSL_cleanse)(void *ptr, size_t len);
    void *(*X509_new)(void);
    void (*X509_free)(void *x);
    int (*X509_set_version)(void *x, long version);
    int (*X509_set_pubkey)(void *x, void *pkey);
    void *(*X509_get_serialNumber)(void *x);
    int (*ASN1_INTEGER_set_int64)(void *a, int64_t r);
    void *(*X509_getm_notBefore)(const void *x);
    void *(*X509_getm_notAfter)(const void *x);
    const void *(*X509_get0_notAfter)(const void *x);
    void *(*ASN1_TIME_set)(void *s, time_t t);
    void *(*ASN1_TIME_new)(void);
    void (*ASN1_TIME_free)(void *a);
    int (*ASN1_TIME_diff)(int *pday, int *psec, const void *from, const void *to);
    void *(*X509_get_subject_name)(const void *x);
    int (*X509_NAME_add_entry_by_txt)(void *name, const char *field, int type, const unsigned char *bytes, int len, int loc, int set);
    int (*X509_set_issuer_name)(void *x, void *name);
    int (*X509_sign)(void *x, void *pkey, const void *md);
    int (*X509_add_ext)(void *x, void *ex, int loc);
    void (*X509_EXTENSION_free)(void *a);
    void (*X509V3_set_ctx)(void *ctx, void *issuer, void *subject, void *req, void *crl, int flags);
    void *(*X509V3_EXT_conf_nid)(void *conf, void *ctx, int ext_nid, const char *value);
    int (*PEM_write_bio_X509)(void *bp, void *x);
    int (*PEM_write_bio_PrivateKey)(void *bp, void *x, const void *enc, const unsigned char *kstr, int klen, void *cb, void *u);
    void *(*PEM_read_bio_X509)(void *bp, void **x, void *cb, void *u);
    void *(*BIO_new_mem_buf)(const void *buf, int len);
    void *(*BIO_new)(const void *type);
    const void *(*BIO_s_mem)(void);
    int (*BIO_free)(void *a);
    long (*BIO_ctrl)(void *bp, int cmd, long larg, void *parg);
    int (*i2d_X509)(const void *x, unsigned char **out);
    void (*CRYPTO_free)(void *ptr, const char *file, int line);
    unsigned long (*ERR_get_error)(void);
    void (*ERR_error_string_n)(unsigned long e, char *buf, size_t len);
} rw_ossl_t;

static rw_ossl_t g_ossl;
static char g_tls_err[512];

static void rw_tls_set_err(const char *msg) {
    unsigned long e = g_ossl.ok && g_ossl.ERR_get_error ? g_ossl.ERR_get_error() : 0;
    if (e && g_ossl.ERR_error_string_n) {
        char ebuf[256];
        g_ossl.ERR_error_string_n(e, ebuf, sizeof(ebuf));
        snprintf(g_tls_err, sizeof(g_tls_err), "%s: %s", msg, ebuf);
    } else {
        snprintf(g_tls_err, sizeof(g_tls_err), "%s", msg);
    }
}

int32_t rw_tls_last_err(uint8_t *buf, uint64_t cap) {
    if (!buf || cap == 0) return 0;
    size_t n = strnlen(g_tls_err, sizeof(g_tls_err));
    if (n > (size_t)cap) n = (size_t)cap;
    memcpy(buf, g_tls_err, n);
    return (int32_t)n;
}

static int rw_crypto_load(void) {
    if (g_ossl.crypto_loaded) return g_ossl.crypto_ok;
    g_ossl.crypto_loaded = 1;
    if (!g_ossl.libcrypto) {
        g_ossl.libcrypto = dlopen("libcrypto.so.4", RTLD_LAZY | RTLD_GLOBAL);
        if (!g_ossl.libcrypto) g_ossl.libcrypto = dlopen("libcrypto.so.3", RTLD_LAZY | RTLD_GLOBAL);
        if (!g_ossl.libcrypto) {
            g_ossl.libcrypto = dlopen("libcrypto.so", RTLD_LAZY | RTLD_GLOBAL);
        }
    }
    if (!g_ossl.libcrypto) {
        fprintf(stderr, "recweb: failed to load libcrypto: %s\n", dlerror());
        fflush(stderr);
        return 0;
    }
#define LOAD_CH(sym) do { *(void **)(&g_ossl.sym) = dlsym(g_ossl.libcrypto, #sym); if (!g_ossl.sym) { fprintf(stderr, "recweb: missing OpenSSL symbol %s\n", #sym); fflush(stderr); return 0; } } while (0)
    LOAD_CH(EVP_sha256);
    LOAD_CH(EVP_Digest);
    LOAD_CH(OPENSSL_cleanse);
#undef LOAD_CH
    g_ossl.crypto_ok = 1;
    return 1;
}

int32_t rw_sha256(const uint8_t *data, uint64_t len, uint8_t *out32) {
    if (!out32) return -1;
    if (!rw_crypto_load()) return -1;
    static const uint8_t k_empty = 0;
    const uint8_t *src = (len > 0 && data) ? data : &k_empty;
    unsigned int md_len = 0;
    if (g_ossl.EVP_Digest(src, (size_t)len, out32, &md_len, g_ossl.EVP_sha256(), NULL) != 1 || md_len != 32) {
        fprintf(stderr, "recweb: OpenSSL EVP_Digest(SHA-256) failed\n");
        fflush(stderr);
        return -1;
    }
    return 0;
}

void rw_cleanse(uint8_t *buf, uint64_t len) {
    if (!buf || len == 0) return;
    if (rw_crypto_load()) {
        g_ossl.OPENSSL_cleanse(buf, (size_t)len);
    } else {
        volatile uint8_t *vp = (volatile uint8_t *)buf;
        for (uint64_t i = 0; i < len; i++) vp[i] = 0;
    }
}

static int rw_ossl_load(void) {
    if (g_ossl.loaded) return g_ossl.ok;
    g_ossl.loaded = 1;
    if (!g_ossl.libcrypto) {
        g_ossl.libcrypto = dlopen("libcrypto.so.4", RTLD_LAZY | RTLD_GLOBAL);
        if (!g_ossl.libcrypto) g_ossl.libcrypto = dlopen("libcrypto.so.3", RTLD_LAZY | RTLD_GLOBAL);
        if (!g_ossl.libcrypto) {
            g_ossl.libcrypto = dlopen("libcrypto.so", RTLD_LAZY | RTLD_GLOBAL);
        }
    }
    /* The libssl of the same version as the libcrypto loaded above. */
    if (g_ossl.libcrypto) {
        unsigned int (*major)(void);
        *(void **)(&major) = dlsym(g_ossl.libcrypto, "OPENSSL_version_major");
        g_ossl.libssl = dlopen(major && major() >= 4 ? "libssl.so.4" : "libssl.so.3", RTLD_LAZY);
    }
    if (!g_ossl.libcrypto || !g_ossl.libssl) {
        rw_tls_set_err("could not load libssl / libcrypto");
        return 0;
    }
#define LOAD_S(sym) do { *(void **)(&g_ossl.sym) = dlsym(g_ossl.libssl, #sym); if (!g_ossl.sym) { rw_tls_set_err("missing " #sym); return 0; } } while (0)
#define LOAD_C(sym) do { *(void **)(&g_ossl.sym) = dlsym(g_ossl.libcrypto, #sym); if (!g_ossl.sym) { rw_tls_set_err("missing " #sym); return 0; } } while (0)
    LOAD_S(TLS_server_method);
    LOAD_S(SSL_CTX_new);
    LOAD_S(SSL_CTX_free);
    LOAD_S(SSL_CTX_ctrl);
    LOAD_S(SSL_CTX_use_certificate_chain_file);
    LOAD_S(SSL_CTX_use_PrivateKey_file);
    LOAD_S(SSL_CTX_check_private_key);
    LOAD_S(SSL_new);
    LOAD_S(SSL_free);
    LOAD_S(SSL_set_fd);
    LOAD_S(SSL_accept);
    LOAD_S(SSL_read);
    LOAD_S(SSL_write);
    LOAD_S(SSL_shutdown);
    LOAD_S(SSL_get_error);
    LOAD_S(SSL_pending);

    LOAD_C(EVP_PKEY_Q_keygen);
    LOAD_C(EVP_PKEY_free);
    LOAD_C(EVP_sha256);
    LOAD_C(X509_new);
    LOAD_C(X509_free);
    LOAD_C(X509_set_version);
    LOAD_C(X509_set_pubkey);
    LOAD_C(X509_get_serialNumber);
    LOAD_C(ASN1_INTEGER_set_int64);
    LOAD_C(X509_getm_notBefore);
    LOAD_C(X509_getm_notAfter);
    LOAD_C(X509_get0_notAfter);
    LOAD_C(ASN1_TIME_set);
    LOAD_C(ASN1_TIME_new);
    LOAD_C(ASN1_TIME_free);
    LOAD_C(ASN1_TIME_diff);
    LOAD_C(X509_get_subject_name);
    LOAD_C(X509_NAME_add_entry_by_txt);
    LOAD_C(X509_set_issuer_name);
    LOAD_C(X509_sign);
    LOAD_C(X509_add_ext);
    LOAD_C(X509_EXTENSION_free);
    LOAD_C(X509V3_set_ctx);
    LOAD_C(X509V3_EXT_conf_nid);
    LOAD_C(PEM_write_bio_X509);
    LOAD_C(PEM_write_bio_PrivateKey);
    LOAD_C(PEM_read_bio_X509);
    LOAD_C(BIO_new_mem_buf);
    LOAD_C(BIO_new);
    LOAD_C(BIO_s_mem);
    LOAD_C(BIO_free);
    LOAD_C(BIO_ctrl);
    LOAD_C(i2d_X509);
    LOAD_C(CRYPTO_free);
    LOAD_C(ERR_get_error);
    LOAD_C(ERR_error_string_n);
#undef LOAD_S
#undef LOAD_C
    g_ossl.ok = 1;
    return 1;
}

uint64_t rw_tls_ctx_load(const char *cert_path, const char *key_path) {
    if (!rw_ossl_load()) return 0;
    const void *meth = g_ossl.TLS_server_method();
    if (!meth) { rw_tls_set_err("TLS_server_method failed"); return 0; }
    void *ctx = g_ossl.SSL_CTX_new(meth);
    if (!ctx) { rw_tls_set_err("SSL_CTX_new failed"); return 0; }
    g_ossl.SSL_CTX_ctrl(ctx, RW_SSL_CTRL_SET_MIN_PROTO_VERSION, RW_TLS1_2_VERSION, NULL);
    if (g_ossl.SSL_CTX_use_certificate_chain_file(ctx, cert_path) != 1) {
        rw_tls_set_err("could not load certificate");
        g_ossl.SSL_CTX_free(ctx);
        return 0;
    }
    if (g_ossl.SSL_CTX_use_PrivateKey_file(ctx, key_path, RW_SSL_FILETYPE_PEM) != 1) {
        rw_tls_set_err("could not load private key");
        g_ossl.SSL_CTX_free(ctx);
        return 0;
    }
    if (g_ossl.SSL_CTX_check_private_key(ctx) != 1) {
        rw_tls_set_err("the certificate and its key do not go together");
        g_ossl.SSL_CTX_free(ctx);
        return 0;
    }
    return (uint64_t)(uintptr_t)ctx;
}

static int rw_bytes_contains(const uint8_t *hay, size_t hlen, const uint8_t *ndl, size_t nlen) {
    if (nlen == 0) return 1;
    if (nlen > hlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (memcmp(hay + i, ndl, nlen) == 0) return 1;
    }
    return 0;
}

int32_t rw_tls_cert_inspect(const char *cert_path, const char *marker, int32_t *out_ours, int64_t *out_not_after) {
    *out_ours = 0;
    *out_not_after = -1;
    if (!rw_ossl_load()) return -1;
    uint64_t h = 0, len = 0;
    if (rw_read_file_dyn(cert_path, 1024 * 1024, &h, &len) != 0 || h == 0 || len == 0) {
        return -1;
    }
    void *raw = (void *)(uintptr_t)h;
    void *bio = g_ossl.BIO_new_mem_buf(raw, (int)len);
    if (!bio) { free(raw); return -1; }
    void *x = g_ossl.PEM_read_bio_X509(bio, NULL, NULL, NULL);
    g_ossl.BIO_free(bio);
    free(raw);
    if (!x) return -1;
    unsigned char *der = NULL;
    int der_len = g_ossl.i2d_X509(x, &der);
    if (der_len > 0 && der) {
        if (marker && rw_bytes_contains(der, (size_t)der_len, (const uint8_t *)marker, strlen(marker))) {
            *out_ours = 1;
        }
        g_ossl.CRYPTO_free(der, __FILE__, __LINE__);
    }
    const void *na = g_ossl.X509_get0_notAfter(x);
    void *epoch = g_ossl.ASN1_TIME_new();
    if (na && epoch) {
        g_ossl.ASN1_TIME_set(epoch, 0);
        int days = 0, secs = 0;
        if (g_ossl.ASN1_TIME_diff(&days, &secs, epoch, na) == 1) {
            *out_not_after = (int64_t)days * 86400LL + (int64_t)secs;
        }
    }
    if (epoch) g_ossl.ASN1_TIME_free(epoch);
    g_ossl.X509_free(x);
    return 0;
}

static int rw_write_new_file(const char *path, uint32_t mode, const uint8_t *data, size_t len) {
    char tmp[4096];
    int n = snprintf(tmp, sizeof(tmp), "%s.new", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) return -1;
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, (mode_t)mode);
    if (fd < 0) return -1;
    if (fchmod(fd, (mode_t)mode) != 0 || rw_write_all(fd, data, (uint64_t)len) != 0 || rw_fsync(fd) != 0) {
        int e = errno;
        close(fd);
        unlink(tmp);
        errno = e;
        return -1;
    }
    close(fd);
    return 0;
}

uint64_t rw_tls_ctx_generate(const char *dir_path, const uint8_t *names_buf, uint64_t names_len, uint64_t names_n, const char *marker) {
    if (!rw_ossl_load()) return 0;
    if (names_n == 0 || !names_buf || names_len == 0) {
        rw_tls_set_err("no host names for certificate");
        return 0;
    }
    /* Parse packed NUL-separated names. */
    const char *cn = (const char *)names_buf;
    rw_buf_t san = {0};
    size_t pos = 0;
    for (uint64_t i = 0; i < names_n && pos < (size_t)names_len; i++) {
        const char *nm = (const char *)(names_buf + pos);
        size_t nlen = strnlen(nm, (size_t)names_len - pos);
        pos += nlen + 1;
        if (nlen == 0) continue;
        struct in_addr a4;
        struct in6_addr a6;
        const char *prefix = (inet_pton(AF_INET, nm, &a4) == 1 || inet_pton(AF_INET6, nm, &a6) == 1) ? "IP:" : "DNS:";
        if (san.len > 0 && rw_buf_append(&san, (const uint8_t *)",", 1) < 0) { free(san.data); return 0; }
        if (rw_buf_append(&san, (const uint8_t *)prefix, strlen(prefix)) < 0 ||
            rw_buf_append(&san, (const uint8_t *)nm, nlen) < 0) {
            free(san.data);
            return 0;
        }
    }
    if (rw_buf_append(&san, (const uint8_t *)"\0", 1) < 0) { free(san.data); return 0; }

    void *pkey = g_ossl.EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    if (!pkey) { free(san.data); rw_tls_set_err("EVP_PKEY_Q_keygen failed"); return 0; }
    void *x = g_ossl.X509_new();
    if (!x) { free(san.data); g_ossl.EVP_PKEY_free(pkey); rw_tls_set_err("X509_new failed"); return 0; }
    g_ossl.X509_set_version(x, 2L);
    int64_t serial = 1;
    (void)rw_getrandom((uint8_t *)&serial, sizeof(serial));
    serial &= 0x7fffffffffffffffLL;
    if (serial == 0) serial = 1;
    g_ossl.ASN1_INTEGER_set_int64(g_ossl.X509_get_serialNumber(x), serial);

    time_t now = time(NULL);
    struct tm t;
    gmtime_r(&now, &t);
    t.tm_hour = 0; t.tm_min = 0; t.tm_sec = 0;
    if (t.tm_mon == 1 && t.tm_mday == 29) t.tm_mday = 28;
    time_t nb = timegm(&t);
    t.tm_year += 2;
    time_t na = timegm(&t);
    g_ossl.ASN1_TIME_set(g_ossl.X509_getm_notBefore(x), nb);
    g_ossl.ASN1_TIME_set(g_ossl.X509_getm_notAfter(x), na);

    g_ossl.X509_set_pubkey(x, pkey);
    void *subj = g_ossl.X509_get_subject_name(x);
    g_ossl.X509_NAME_add_entry_by_txt(subj, "CN", RW_MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    if (marker && *marker) {
        g_ossl.X509_NAME_add_entry_by_txt(subj, "O", RW_MBSTRING_ASC, (const unsigned char *)marker, -1, -1, 0);
    }
    g_ossl.X509_set_issuer_name(x, subj);

    /* X509V3_CTX is 48-64 bytes on x86_64; reserve 128 bytes cleanly. */
    uint8_t v3ctx[128];
    memset(v3ctx, 0, sizeof(v3ctx));
    g_ossl.X509V3_set_ctx(v3ctx, x, x, NULL, NULL, 0);
    void *ext_san = g_ossl.X509V3_EXT_conf_nid(NULL, v3ctx, RW_NID_SUBJECT_ALT_NAME, (const char *)san.data);
    free(san.data);
    if (ext_san) { g_ossl.X509_add_ext(x, ext_san, -1); g_ossl.X509_EXTENSION_free(ext_san); }
    void *ext_eku = g_ossl.X509V3_EXT_conf_nid(NULL, v3ctx, RW_NID_EXT_KEY_USAGE, "serverAuth");
    if (ext_eku) { g_ossl.X509_add_ext(x, ext_eku, -1); g_ossl.X509_EXTENSION_free(ext_eku); }

    if (g_ossl.X509_sign(x, pkey, g_ossl.EVP_sha256()) == 0) {
        g_ossl.X509_free(x);
        g_ossl.EVP_PKEY_free(pkey);
        rw_tls_set_err("X509_sign failed");
        return 0;
    }

    void *bio_c = g_ossl.BIO_new(g_ossl.BIO_s_mem());
    void *bio_k = g_ossl.BIO_new(g_ossl.BIO_s_mem());
    g_ossl.PEM_write_bio_X509(bio_c, x);
    g_ossl.PEM_write_bio_PrivateKey(bio_k, pkey, NULL, NULL, 0, NULL, NULL);
    char *cptr = NULL, *kptr = NULL;
    long clen = g_ossl.BIO_ctrl(bio_c, RW_BIO_CTRL_INFO, 0, &cptr);
    long klen = g_ossl.BIO_ctrl(bio_k, RW_BIO_CTRL_INFO, 0, &kptr);

    char cert_path[4096], key_path[4096], cert_tmp[4096], key_tmp[4096];
    snprintf(cert_path, sizeof(cert_path), "%s/server.crt", dir_path);
    snprintf(key_path, sizeof(key_path), "%s/server.key", dir_path);
    snprintf(cert_tmp, sizeof(cert_tmp), "%s/server.crt.new", dir_path);
    snprintf(key_tmp, sizeof(key_tmp), "%s/server.key.new", dir_path);

    int wrote = 0;
    if (clen > 0 && klen > 0 &&
        rw_write_new_file(cert_path, 0644, (const uint8_t *)cptr, (size_t)clen) == 0 &&
        rw_write_new_file(key_path, 0600, (const uint8_t *)kptr, (size_t)klen) == 0 &&
        rename(cert_tmp, cert_path) == 0 &&
        rename(key_tmp, key_path) == 0) {
        wrote = 1;
    } else {
        rw_tls_set_err("writing generated certificate failed");
        unlink(cert_tmp);
        unlink(key_tmp);
    }

    g_ossl.BIO_free(bio_c);
    g_ossl.BIO_free(bio_k);
    g_ossl.X509_free(x);
    g_ossl.EVP_PKEY_free(pkey);
    if (!wrote) return 0;
    return rw_tls_ctx_load(cert_path, key_path);
}

void rw_tls_ctx_free(uint64_t ctx_handle) {
    if (ctx_handle && g_ossl.ok) g_ossl.SSL_CTX_free((void *)(uintptr_t)ctx_handle);
}

uint64_t rw_tls_new(uint64_t ctx_handle, int32_t fd) {
    if (!ctx_handle || !g_ossl.ok) return 0;
    void *ssl = g_ossl.SSL_new((void *)(uintptr_t)ctx_handle);
    if (!ssl) return 0;
    if (g_ossl.SSL_set_fd(ssl, fd) != 1) {
        g_ossl.SSL_free(ssl);
        return 0;
    }
    return (uint64_t)(uintptr_t)ssl;
}

/* Returns 1 ready, -2 want_read, -3 want_write, -1 error. */
int32_t rw_tls_accept(uint64_t ssl_handle) {
    if (!ssl_handle || !g_ossl.ok) return -1;
    void *ssl = (void *)(uintptr_t)ssl_handle;
    int r = g_ossl.SSL_accept(ssl);
    if (r == 1) return 1;
    int e = g_ossl.SSL_get_error(ssl, r);
    if (e == RW_SSL_ERROR_WANT_READ) return -2;
    if (e == RW_SSL_ERROR_WANT_WRITE) return -3;
    return -1;
}

/* Returns >0 bytes, 0 EOF, -2 want_read, -3 want_write, -1 error. */
int64_t rw_tls_read(uint64_t ssl_handle, uint8_t *buf, uint64_t len) {
    if (!ssl_handle || !g_ossl.ok) return -1;
    void *ssl = (void *)(uintptr_t)ssl_handle;
    int req = len > 65536ULL ? 65536 : (int)len;
    int r = g_ossl.SSL_read(ssl, buf, req);
    if (r > 0) return (int64_t)r;
    int e = g_ossl.SSL_get_error(ssl, r);
    if (e == RW_SSL_ERROR_WANT_READ) return -2;
    if (e == RW_SSL_ERROR_WANT_WRITE) return -3;
    if (r == 0) return 0;
    return -1;
}

/* Returns >0 bytes, -2 want_read, -3 want_write, -1 error. */
int64_t rw_tls_write(uint64_t ssl_handle, const uint8_t *buf, uint64_t len) {
    if (!ssl_handle || !g_ossl.ok) return -1;
    void *ssl = (void *)(uintptr_t)ssl_handle;
    int req = len > 65536ULL ? 65536 : (int)len;
    int r = g_ossl.SSL_write(ssl, buf, req);
    if (r > 0) return (int64_t)r;
    int e = g_ossl.SSL_get_error(ssl, r);
    if (e == RW_SSL_ERROR_WANT_READ) return -2;
    if (e == RW_SSL_ERROR_WANT_WRITE) return -3;
    return -1;
}

int32_t rw_tls_pending(uint64_t ssl_handle) {
    if (!ssl_handle || !g_ossl.ok) return 0;
    return g_ossl.SSL_pending((void *)(uintptr_t)ssl_handle);
}

int32_t rw_tls_shutdown(uint64_t ssl_handle) {
    if (!ssl_handle || !g_ossl.ok) return 0;
    return g_ossl.SSL_shutdown((void *)(uintptr_t)ssl_handle);
}

void rw_tls_free(uint64_t ssl_handle) {
    if (ssl_handle && g_ossl.ok) g_ossl.SSL_free((void *)(uintptr_t)ssl_handle);
}
