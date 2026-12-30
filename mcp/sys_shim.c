/*
 * Thin Linux syscall/ABI shim for blood/mcp (port of tools/recmcp).
 * Zero policy or business logic: only structs, macros, dynamic heap capture
 * buffers, EINTR-retried I/O, O_CLOEXEC exec-error pipes, and kernel syscalls
 * that Blood v0.0.25 stdlib does not expose directly.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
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
} rm_buf_t;

static int rm_buf_reserve(rm_buf_t *b, size_t extra) {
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

static int rm_buf_append(rm_buf_t *b, const uint8_t *src, size_t n) {
    if (n == 0) return 0;
    if (rm_buf_reserve(b, n) < 0) return -1;
    memcpy(b->data + b->len, src, n);
    b->len += n;
    return 0;
}

static uint64_t rm_buf_pack_handle(rm_buf_t *b, uint64_t *out_len) {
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

void rm_buf_copy_free(uint64_t handle, uint8_t *dst, uint64_t len) {
    if (handle == 0) return;
    void *src = (void *)(uintptr_t)handle;
    if (dst && len > 0) memcpy(dst, src, (size_t)len);
    free(src);
}

void rm_u32_copy_free(uint64_t handle, uint32_t *dst, uint64_t count) {
    if (handle == 0) return;
    void *src = (void *)(uintptr_t)handle;
    if (dst && count > 0) memcpy(dst, src, (size_t)count * sizeof(uint32_t));
    free(src);
}

/* -------------------- identity, errno, basic process -------------------- */

int32_t rm_errno(void) { return errno; }
uint32_t rm_getuid(void) { return (uint32_t)getuid(); }
uint32_t rm_geteuid(void) { return (uint32_t)geteuid(); }
uint32_t rm_getegid(void) { return (uint32_t)getegid(); }
int32_t rm_getpid(void) { return (int32_t)getpid(); }
int32_t rm_setsid(void) { return (int32_t)setsid(); }
int32_t rm_umask(uint32_t mask) { return (int32_t)umask((mode_t)mask); }
int32_t rm_chdir(const char *path) { return chdir(path); }
int32_t rm_kill(int32_t pid, int32_t sig) { return kill((pid_t)pid, sig); }
int32_t rm_alarm(uint32_t secs) { return (int32_t)alarm(secs); }
int32_t rm_isatty(int32_t fd) { return isatty(fd); }
void rm_exit_raw(int32_t code) { _exit(code); }
int32_t rm_fork(void) { return (int32_t)fork(); }

void rm_sleep_ms(uint32_t ms) {
    struct timespec req, rem;
    req.tv_sec = (time_t)(ms / 1000U);
    req.tv_nsec = (long)(ms % 1000U) * 1000000L;
    while (nanosleep(&req, &rem) < 0 && errno == EINTR) {
        req = rem;
    }
}

int32_t rm_getresuid(uint32_t *r, uint32_t *e, uint32_t *s) {
    uid_t ru = 0, eu = 0, su = 0;
    if (getresuid(&ru, &eu, &su) < 0) return -1;
    *r = (uint32_t)ru; *e = (uint32_t)eu; *s = (uint32_t)su;
    return 0;
}

int32_t rm_getresgid(uint32_t *r, uint32_t *e, uint32_t *s) {
    gid_t rg = 0, eg = 0, sg = 0;
    if (getresgid(&rg, &eg, &sg) < 0) return -1;
    *r = (uint32_t)rg; *e = (uint32_t)eg; *s = (uint32_t)sg;
    return 0;
}

int32_t rm_setresuid(uint32_t r, uint32_t e, uint32_t s) {
    return setresuid((uid_t)r, (uid_t)e, (uid_t)s);
}

int32_t rm_setresgid(uint32_t r, uint32_t e, uint32_t s) {
    return setresgid((gid_t)r, (gid_t)e, (gid_t)s);
}

int32_t rm_setgroups(const uint32_t *gids, uint64_t n) {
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

int32_t rm_getgroups_has(uint32_t target_gid) {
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

int32_t rm_getgroups_dyn(uint64_t *out_handle, uint64_t *out_count) {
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

int32_t rm_getgrouplist_dyn(const char *name, uint32_t primary_gid, uint64_t *out_handle, uint64_t *out_count) {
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

int32_t rm_getgrnam_gid(const char *name) {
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
static int32_t rm_pack_passwd(const struct passwd *p, uint64_t *out_handle, uint64_t *out_len) {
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

int32_t rm_getpwnam_dyn(const char *name, uint64_t *out_handle, uint64_t *out_len) {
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
        int32_t ret = (rc == 0 && res) ? rm_pack_passwd(res, out_handle, out_len) : -1;
        free(buf);
        return ret;
    }
}

int32_t rm_getpwuid_dyn(uint32_t uid, uint64_t *out_handle, uint64_t *out_len) {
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
        int32_t ret = (rc == 0 && res) ? rm_pack_passwd(res, out_handle, out_len) : -1;
        free(buf);
        return ret;
    }
}

/* -------------------- capabilities, prctl, apart -------------------- */

int32_t rm_prctl(int32_t option, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5) {
    return (int32_t)prctl(option, (unsigned long)arg2, (unsigned long)arg3, (unsigned long)arg4, (unsigned long)arg5);
}

int32_t rm_prctl_dumpable(int32_t val) { return prctl(PR_SET_DUMPABLE, (unsigned long)val, 0, 0, 0); }
int32_t rm_prctl_get_dumpable(void) { return prctl(PR_GET_DUMPABLE, 0, 0, 0, 0); }
int32_t rm_prctl_no_new_privs(void) { return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); }
int32_t rm_prctl_get_no_new_privs(void) { return prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); }
int32_t rm_prctl_pdeathsig(int32_t sig) { return prctl(PR_SET_PDEATHSIG, (unsigned long)sig, 0, 0, 0); }

int32_t rm_drop_bset_and_keepcaps(void) {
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

int32_t rm_capbset_is_empty(void) {
    for (unsigned long cap = 0; cap < 64; cap++) {
        int present = prctl(PR_CAPBSET_READ, cap, 0, 0, 0);
        if (present < 0) break;
        if (present > 0) return 0;
    }
    return 1;
}

int32_t rm_drop_all_caps(void) {
    uint32_t header[2] = { 0x20080522U, 0U };
    uint32_t none[6] = { 0, 0, 0, 0, 0, 0 };
    return (int32_t)syscall(SYS_capset, header, none);
}

int32_t rm_caps_are_empty(void) {
    uint32_t header[2] = { 0x20080522U, 0U };
    uint32_t held[6] = { ~0U, ~0U, ~0U, ~0U, ~0U, ~0U };
    if (syscall(SYS_capget, header, held) != 0) return 0;
    for (int i = 0; i < 6; i++) if (held[i] != 0) return 0;
    return 1;
}

int32_t rm_clear_inheritable_caps(void) {
    uint32_t header[2] = { 0x20080522U, 0U };
    uint32_t held[6] = { 0, 0, 0, 0, 0, 0 };
    if (syscall(SYS_capget, header, held) != 0) return -1;
    held[2] = 0;
    held[5] = 0;
    return (int32_t)syscall(SYS_capset, header, held);
}

int32_t rm_close_range_from(uint32_t first) {
    return (int32_t)syscall(SYS_close_range, first, (uint32_t)0xFFFFFFFFU, 0);
}

int32_t rm_prlimit_get(int32_t pid, int32_t which, uint64_t *out_cur, uint64_t *out_max) {
    struct rlimit rl;
    if (syscall(SYS_prlimit64, (long)pid, (long)which, NULL, &rl) != 0) return -1;
    *out_cur = (uint64_t)rl.rlim_cur;
    *out_max = (uint64_t)rl.rlim_max;
    return 0;
}

int32_t rm_prlimit_set(int32_t pid, int32_t which, uint64_t cur, uint64_t max) {
    struct rlimit rl;
    rl.rlim_cur = (rlim_t)cur;
    rl.rlim_max = (rlim_t)max;
    return (int32_t)syscall(SYS_prlimit64, (long)pid, (long)which, &rl, NULL);
}

void rm_reset_signals_except_sigpipe(void) {
    uint64_t def[4] = { 0, 0, 0, 0 };
    for (int sig = 1; sig <= 64; sig++) {
        if (sig != SIGPIPE) {
            (void)syscall(SYS_rt_sigaction, (long)sig, def, NULL, 8L);
        }
    }
    uint64_t none = 0;
    (void)syscall(SYS_rt_sigprocmask, (long)SIG_SETMASK, &none, NULL, 8L);
}

void rm_reset_sigalrm_and_alarm(uint32_t secs) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGALRM);
    signal(SIGALRM, SIG_DFL);
    sigprocmask(SIG_UNBLOCK, &s, NULL);
    alarm(secs);
}

int32_t rm_personality(uint64_t persona) {
    return (int32_t)personality((unsigned long)persona);
}

int32_t rm_keyctl_join_session(void) {
    return (int32_t)syscall(SYS_keyctl, 1L, 0L);
}

int32_t rm_apart_reset_schedule(void) {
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

int64_t rm_getpriority(int32_t who) { return (int64_t)syscall(SYS_getpriority, (long)PRIO_PROCESS, (long)who); }
int64_t rm_ioprio_get(int32_t who) { return (int64_t)syscall(SYS_ioprio_get, 1L, (long)who); }
int64_t rm_sched_getscheduler(int32_t who) { return (int64_t)syscall(SYS_sched_getscheduler, (long)who); }

int32_t rm_prctl_get_tsc(void) {
    int32_t val = PR_TSC_ENABLE;
    prctl(PR_GET_TSC, (unsigned long)&val, 0, 0, 0);
    return val;
}

int64_t rm_prctl_get_mdwe(void) {
    return (int64_t)syscall(SYS_prctl, 66L, 0L, 0L, 0L, 0L);
}

int64_t rm_prctl_get_securebits(void) {
    return (int64_t)syscall(SYS_prctl, 27L, 0L, 0L, 0L, 0L);
}

/* -------------------- file descriptors, I/O, locking, stat -------------------- */

int32_t rm_open(const char *path, int32_t flags, uint32_t mode) {
    int fd;
    do {
        fd = open(path, flags, (mode_t)mode);
    } while (fd < 0 && errno == EINTR);
    return fd;
}

int32_t rm_openat(int32_t dirfd, const char *path, int32_t flags, uint32_t mode) {
    int fd;
    do {
        fd = openat(dirfd, path, flags, (mode_t)mode);
    } while (fd < 0 && errno == EINTR);
    return fd;
}

int32_t rm_close(int32_t fd) { return close(fd); }
int32_t rm_dup2(int32_t oldfd, int32_t newfd) {
    int rc;
    do { rc = dup2(oldfd, newfd); } while (rc < 0 && errno == EINTR);
    return rc;
}
int32_t rm_dup_cloexec(int32_t fd) { return fcntl(fd, F_DUPFD_CLOEXEC, 3); }
int32_t rm_set_nonblock(int32_t fd, int32_t on) {
    int fl = fcntl(fd, F_GETFL);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, on ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK));
}
int32_t rm_pipe_cloexec(int32_t *out_fds) {
    int p[2];
    if (pipe2(p, O_CLOEXEC) < 0) return -1;
    out_fds[0] = p[0];
    out_fds[1] = p[1];
    return 0;
}

int64_t rm_read(int32_t fd, uint8_t *buf, uint64_t len) {
    ssize_t n;
    do { n = read(fd, buf, (size_t)len); } while (n < 0 && errno == EINTR);
    return (int64_t)n;
}

int64_t rm_pread(int32_t fd, uint8_t *buf, uint64_t len, uint64_t offset) {
    ssize_t n;
    do { n = pread(fd, buf, (size_t)len, (off_t)offset); } while (n < 0 && errno == EINTR);
    return (int64_t)n;
}

int64_t rm_write(int32_t fd, const uint8_t *buf, uint64_t len) {
    ssize_t n;
    do { n = write(fd, buf, (size_t)len); } while (n < 0 && errno == EINTR);
    return (int64_t)n;
}

int32_t rm_write_all(int32_t fd, const uint8_t *buf, uint64_t len) {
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

int32_t rm_fsync(int32_t fd) {
    int rc;
    do { rc = fsync(fd); } while (rc < 0 && errno == EINTR);
    return rc;
}

int32_t rm_ftruncate(int32_t fd, uint64_t len) {
    int rc;
    do { rc = ftruncate(fd, (off_t)len); } while (rc < 0 && errno == EINTR);
    return rc;
}

int64_t rm_lseek(int32_t fd, int64_t off, int32_t whence) {
    return (int64_t)lseek(fd, (off_t)off, whence);
}

int32_t rm_fchmod(int32_t fd, uint32_t mode) { return fchmod(fd, (mode_t)mode); }
int32_t rm_chmod(const char *path, uint32_t mode) { return chmod(path, (mode_t)mode); }
int32_t rm_fchown(int32_t fd, int32_t uid, int32_t gid) { return fchown(fd, (uid_t)uid, (gid_t)gid); }
int32_t rm_chown(const char *path, int32_t uid, int32_t gid) { return chown(path, (uid_t)uid, (gid_t)gid); }
int32_t rm_unlink(const char *path) { return unlink(path); }
int32_t rm_rmdir(const char *path) { return rmdir(path); }
int32_t rm_mkdir_mode(const char *path, uint32_t mode) { return mkdir(path, (mode_t)mode); }
int32_t rm_rename(const char *from, const char *to) { return rename(from, to); }
int32_t rm_link(const char *from, const char *to) { return link(from, to); }
int32_t rm_access(const char *path, int32_t mode) { return access(path, mode); }
int32_t rm_set_mtime_now(int32_t fd) {
    struct timespec ts[2];
    ts[0].tv_sec = 0; ts[0].tv_nsec = UTIME_OMIT;
    ts[1].tv_sec = 0; ts[1].tv_nsec = UTIME_NOW;
    return futimens(fd, ts);
}

int32_t rm_sync_dir_of(const char *path) {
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
    int fd = rm_open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    free(dir);
    if (fd < 0) return -1;
    int rc = rm_fsync(fd);
    int saved = errno;
    close(fd);
    errno = saved;
    return rc;
}

int32_t rm_sync_dir(const char *dir) {
    int fd = rm_open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd < 0) return -1;
    int rc = rm_fsync(fd);
    int saved = errno;
    close(fd);
    errno = saved;
    return rc;
}

int32_t rm_flock_ex_nb(int32_t fd) { return flock(fd, LOCK_EX | LOCK_NB); }
int32_t rm_flock_sh_nb(int32_t fd) { return flock(fd, LOCK_SH | LOCK_NB); }
int32_t rm_flock_ex_wait(int32_t fd) {
    int rc;
    do { rc = flock(fd, LOCK_EX); } while (rc < 0 && errno == EINTR);
    return rc;
}
int32_t rm_flock_unlock(int32_t fd) { return flock(fd, LOCK_UN); }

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

int32_t rm_lstat8(const char *path, uint64_t *out8) {
    struct stat st;
    if (lstat(path, &st) < 0) return -1;
    fill_stat_out(&st, out8);
    return 0;
}

int32_t rm_stat8(const char *path, uint64_t *out8) {
    struct stat st;
    if (stat(path, &st) < 0) return -1;
    fill_stat_out(&st, out8);
    return 0;
}

int32_t rm_fstat8(int32_t fd, uint64_t *out8) {
    struct stat st;
    if (fstat(fd, &st) < 0) return -1;
    fill_stat_out(&st, out8);
    return 0;
}

int32_t rm_statx_mnt_id(const char *path, uint64_t *out_mnt_id) {
    struct statx stx;
    memset(&stx, 0, sizeof(stx));
    if (statx(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, STATX_MNT_ID, &stx) != 0) return -1;
    if ((stx.stx_mask & STATX_MNT_ID) == 0) return -1;
    *out_mnt_id = (uint64_t)stx.stx_mnt_id;
    return 0;
}

int32_t rm_statvfs4(const char *path, uint64_t *out4) {
    struct statvfs sv;
    if (statvfs(path, &sv) != 0) return -1;
    out4[0] = (uint64_t)sv.f_frsize;
    out4[1] = (uint64_t)sv.f_blocks;
    out4[2] = (uint64_t)sv.f_bfree;
    out4[3] = (uint64_t)sv.f_bavail;
    return 0;
}

int32_t rm_readlink_dyn(const char *path, uint64_t *out_handle, uint64_t *out_len) {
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

int32_t rm_readlinkat_dyn(int32_t dirfd, const char *path, uint64_t *out_handle, uint64_t *out_len) {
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

int32_t rm_realpath_dyn(const char *path, uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0; *out_len = 0;
    char *rp = realpath(path, NULL);
    if (!rp) return -1;
    *out_handle = (uint64_t)(uintptr_t)rp;
    *out_len = (uint64_t)strlen(rp);
    return 0;
}

int32_t rm_memfd_create(const char *name, uint32_t flags) {
    return (int32_t)syscall(SYS_memfd_create, name, flags);
}

int32_t rm_memfd_seal(int32_t fd) {
    return fcntl(fd, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL);
}

int32_t rm_read_file_dyn(const char *path, uint64_t max_bytes, uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0; *out_len = 0;
    int fd = rm_open(path, O_RDONLY | O_NOCTTY | O_CLOEXEC, 0);
    if (fd < 0) return -1;
    rm_buf_t b = { NULL, 0, 0 };
    uint8_t tmp[8192];
    int rc = 0;
    for (;;) {
        if (max_bytes > 0 && b.len >= max_bytes) break;
        size_t want = sizeof(tmp);
        if (max_bytes > 0 && max_bytes - b.len < want) want = (size_t)(max_bytes - b.len);
        int64_t n = rm_read(fd, tmp, (uint64_t)want);
        if (n < 0) { rc = -1; break; }
        if (n == 0) break;
        if (rm_buf_append(&b, tmp, (size_t)n) < 0) { errno = ENOMEM; rc = -1; break; }
    }
    int saved = errno;
    close(fd);
    if (rc < 0) { free(b.data); errno = saved; return -1; }
    *out_handle = rm_buf_pack_handle(&b, out_len);
    return 0;
}

int32_t rm_read_file_nofollow_dyn(const char *path, uint64_t max_bytes, uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0; *out_len = 0;
    int fd = rm_open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC, 0);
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
    rm_buf_t b = { NULL, 0, 0 };
    uint8_t tmp[8192];
    int rc = 0;
    for (;;) {
        if (max_bytes > 0 && b.len >= max_bytes) break;
        size_t want = sizeof(tmp);
        if (max_bytes > 0 && max_bytes - b.len < want) want = (size_t)(max_bytes - b.len);
        int64_t n = rm_read(fd, tmp, (uint64_t)want);
        if (n < 0) { rc = -1; break; }
        if (n == 0) break;
        if (rm_buf_append(&b, tmp, (size_t)n) < 0) { errno = ENOMEM; rc = -1; break; }
    }
    int saved = errno;
    close(fd);
    if (rc < 0) { free(b.data); errno = saved; return -1; }
    *out_handle = rm_buf_pack_handle(&b, out_len);
    return 0;
}

int32_t rm_mkostemp_write(const char *target_path, const uint8_t *data, uint64_t len, uint32_t mode, uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0; *out_len = 0;
    size_t plen = strlen(target_path);
    char *tmp = (char *)malloc(plen + 8);
    if (!tmp) { errno = ENOMEM; return -1; }
    snprintf(tmp, plen + 8, "%s.XXXXXX", target_path);
    int fd = mkostemp(tmp, O_CLOEXEC);
    if (fd < 0) { int e = errno; free(tmp); errno = e; return -1; }
    int rc = 0;
    if (len > 0 && rm_write_all(fd, data, len) < 0) rc = -1;
    if (rc == 0 && fchmod(fd, (mode_t)mode) < 0) rc = -1;
    if (rc == 0 && rm_fsync(fd) < 0) rc = -1;
    int saved = errno;
    close(fd);
    if (rc != 0) {
        unlink(tmp);
        free(tmp);
        errno = saved;
        return -1;
    }
    rm_buf_t b = { (uint8_t *)tmp, strlen(tmp), plen + 8 };
    *out_handle = rm_buf_pack_handle(&b, out_len);
    return 0;
}

int32_t rm_write_atomic_owner_mode(const char *path, const uint8_t *data, uint64_t len, int32_t uid, int32_t gid, uint32_t mode) {
    size_t plen = strlen(path);
    char *tmp = (char *)malloc(plen + 8);
    if (!tmp) { errno = ENOMEM; return -1; }
    snprintf(tmp, plen + 8, "%s.XXXXXX", path);
    int fd = mkostemp(tmp, O_CLOEXEC);
    if (fd < 0) { int e = errno; free(tmp); errno = e; return -1; }
    int rc = 0;
    if (len > 0 && rm_write_all(fd, data, len) < 0) rc = -1;
    if (rc == 0 && (uid >= 0 || gid >= 0) && fchown(fd, (uid_t)uid, (gid_t)gid) < 0) rc = -1;
    if (rc == 0 && fchmod(fd, (mode_t)mode) < 0) rc = -1;
    if (rc == 0 && rm_fsync(fd) < 0) rc = -1;
    int saved = errno;
    close(fd);
    if (rc == 0 && rename(tmp, path) < 0) { saved = errno; rc = -1; }
    if (rc == 0 && rm_sync_dir_of(path) < 0) { saved = errno; rc = -1; }
    if (rc != 0) unlink(tmp);
    free(tmp);
    errno = saved;
    return rc;
}

int32_t rm_write_atomic_mode(const char *path, const uint8_t *data, uint64_t len, uint32_t mode) {
    return rm_write_atomic_owner_mode(path, data, len, -1, -1, mode);
}

/* -------------------- time & random -------------------- */

uint64_t rm_now_unix_secs(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec;
}

uint64_t rm_now_boottime_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

int32_t rm_getrandom(uint8_t *buf, uint64_t len) {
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

int32_t rm_strftime_local(uint64_t secs, const char *fmt, uint8_t *buf, uint64_t cap) {
    struct tm parts;
    time_t t = (time_t)secs;
    if (!localtime_r(&t, &parts)) return -1;
    size_t n = strftime((char *)buf, (size_t)cap, fmt, &parts);
    return (int32_t)n;
}

int32_t rm_strftime_utc(uint64_t secs, const char *fmt, uint8_t *buf, uint64_t cap) {
    struct tm parts;
    time_t t = (time_t)secs;
    if (!gmtime_r(&t, &parts)) return -1;
    size_t n = strftime((char *)buf, (size_t)cap, fmt, &parts);
    return (int32_t)n;
}

/* out6: [year(full), mon(0..11), mday(1..31), hour, min, sec] */
int32_t rm_localtime_parts(uint64_t secs, int32_t *out6) {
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

int64_t rm_mktime_local(int32_t year, int32_t mon, int32_t mday, int32_t hour, int32_t min, int32_t sec) {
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

int64_t rm_timegm_utc(int32_t year, int32_t mon, int32_t mday, int32_t hour, int32_t min, int32_t sec) {
    struct tm parts;
    memset(&parts, 0, sizeof(parts));
    parts.tm_year = year - 1900;
    parts.tm_mon = mon;
    parts.tm_mday = mday;
    parts.tm_hour = hour;
    parts.tm_min = min;
    parts.tm_sec = sec;
    time_t t = timegm(&parts);
    if (t < 0) return -1;
    return (int64_t)t;
}

int64_t rm_clk_tck(void) {
    long t = sysconf(_SC_CLK_TCK);
    return t > 0 ? (int64_t)t : 100;
}

/* -------------------- poll, eventfd, epoll, inotify -------------------- */

int32_t rm_poll(const int32_t *fds, const int16_t *events, int16_t *revents, uint64_t n, int32_t timeout_ms) {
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

int32_t rm_eventfd_create(void) { return eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK); }
int32_t rm_eventfd_wake(int32_t fd) {
    uint64_t one = 1;
    ssize_t n;
    do { n = write(fd, &one, sizeof(one)); } while (n < 0 && errno == EINTR);
    return n == (ssize_t)sizeof(one) ? 0 : -1;
}
int32_t rm_eventfd_drain(int32_t fd) {
    uint64_t v = 0;
    ssize_t n;
    do { n = read(fd, &v, sizeof(v)); } while (n < 0 && errno == EINTR);
    return n >= 0 ? 1 : 0;
}

int32_t rm_epoll_create(void) { return epoll_create1(EPOLL_CLOEXEC); }
int32_t rm_epoll_add_in(int32_t epfd, int32_t fd, uint64_t tag) {
    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.data.u64 = tag;
    return epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev);
}
int32_t rm_epoll_wait_one(int32_t epfd, int32_t timeout_ms, uint64_t *out_tag) {
    struct epoll_event ev;
    int rc;
    do { rc = epoll_wait(epfd, &ev, 1, timeout_ms); } while (rc < 0 && errno == EINTR);
    if (rc > 0) *out_tag = ev.data.u64;
    return rc;
}

int32_t rm_inotify_init(void) { return inotify_init1(IN_NONBLOCK | IN_CLOEXEC); }
int32_t rm_inotify_add(int32_t fd, const char *path, uint32_t extra_mask) {
    uint32_t mask = IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE_SELF | IN_MOVE_SELF | extra_mask;
    return inotify_add_watch(fd, path, mask);
}
int32_t rm_inotify_read_dyn(int32_t fd, uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0; *out_len = 0;
    rm_buf_t b = { NULL, 0, 0 };
    uint8_t tmp[4096];
    for (;;) {
        ssize_t n = read(fd, tmp, sizeof(tmp));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        if (rm_buf_append(&b, tmp, (size_t)n) < 0) break;
    }
    *out_handle = rm_buf_pack_handle(&b, out_len);
    return (int32_t)*out_len;
}

/* -------------------- unix sockets & syslog -------------------- */

int32_t rm_unix_listen(const char *path, uint32_t mode) {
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

int32_t rm_unix_accept(int32_t lfd) {
    int cfd;
    do { cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC); } while (cfd < 0 && errno == EINTR);
    return cfd;
}

int32_t rm_unix_peer_uid(int32_t fd, uint32_t *out_uid) {
    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) < 0 || len != sizeof(cred)) {
        return -1;
    }
    *out_uid = (uint32_t)cred.uid;
    return 0;
}

int32_t rm_unix_connect(const char *path) {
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

int32_t rm_shutdown_wr(int32_t fd) { return shutdown(fd, SHUT_WR); }
int32_t rm_shutdown_rd(int32_t fd) { return shutdown(fd, SHUT_RD); }

int32_t rm_syslog_send(const char *line) {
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

int32_t rm_environ_pack_dyn(uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0; *out_len = 0;
    rm_buf_t b = { NULL, 0, 0 };
    if (environ) {
        for (char **ep = environ; *ep; ep++) {
            size_t len = strlen(*ep);
            if (rm_buf_append(&b, (const uint8_t *)*ep, len + 1) < 0) {
                free(b.data);
                return -1;
            }
        }
    }
    *out_handle = rm_buf_pack_handle(&b, out_len);
    return 0;
}

int32_t rm_setenv(const char *name, const char *val) {
    return setenv(name, val, 1);
}

int32_t rm_unsetenv(const char *name) {
    return unsetenv(name);
}

int32_t rm_clearenv(void) {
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
#define RM_RUN_OUT_CAP (16ULL * 1024ULL * 1024ULL + 1ULL)
#define RM_RUN_ERR_CAP (1ULL * 1024ULL * 1024ULL + 1ULL)

static int32_t rm_run_cmd_impl(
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

    (void)rm_set_nonblock(out_p[0], 1);
    (void)rm_set_nonblock(err_p[0], 1);
    uint64_t in_off = 0;
    if (in_p[1] >= 0) (void)rm_set_nonblock(in_p[1], 1);

    rm_buf_t outb = { NULL, 0, 0 };
    rm_buf_t errb = { NULL, 0, 0 };
    uint64_t deadline = timeout_ms > 0 ? rm_now_boottime_ms() + timeout_ms : 0;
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
            uint64_t now = rm_now_boottime_ms();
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
                        if (outb.len < RM_RUN_OUT_CAP) {
                            size_t keep = (size_t)n;
                            if (RM_RUN_OUT_CAP - outb.len < keep) keep = (size_t)(RM_RUN_OUT_CAP - outb.len);
                            (void)rm_buf_append(&outb, tmp, keep);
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
                        if (errb.len < RM_RUN_ERR_CAP) {
                            size_t keep = (size_t)n;
                            if (RM_RUN_ERR_CAP - errb.len < keep) keep = (size_t)(RM_RUN_ERR_CAP - errb.len);
                            (void)rm_buf_append(&errb, tmp, keep);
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
    *out_handle = rm_buf_pack_handle(&outb, out_len);
    *err_handle = rm_buf_pack_handle(&errb, err_len);
    if (timed_out) return -124;
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    if (WIFSIGNALED(st)) {
        if (out_signal) *out_signal = WTERMSIG(st);
        return 128 + WTERMSIG(st);
    }
    return 1;
}

int32_t rm_run_cmd_dyn(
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
    return rm_run_cmd_impl(
        exe, args_buf, args_len, args_n, env_buf, env_len, env_n, env_clear,
        cwd, stdin_buf, stdin_len, timeout_ms, new_setsid,
        -1, -1,
        out_handle, out_len, err_handle, err_len, out_signal
    );
}

int32_t rm_run_cmd_pass_fd_dyn(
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
    return rm_run_cmd_impl(
        exe, args_buf, args_len, args_n, env_buf, env_len, env_n, env_clear,
        cwd, stdin_buf, stdin_len, timeout_ms, new_setsid,
        inherit_fd, inherit_target_fd,
        out_handle, out_len, err_handle, err_len, out_signal
    );
}

/* Spawn child with explicit fds, O_CLOEXEC exec-error pipe, optional setsid/pgroup/pdeathsig/cwd. */
int32_t rm_spawn_packed(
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

int32_t rm_waitpid(int32_t pid, int32_t nohang, int32_t *out_status) {
    int st = 0;
    pid_t r;
    do {
        r = waitpid((pid_t)pid, &st, nohang ? WNOHANG : 0);
    } while (r < 0 && errno == EINTR);
    *out_status = st;
    return (int32_t)r;
}

int32_t rm_wait_exited(int32_t st) { return WIFEXITED(st) ? 1 : 0; }
int32_t rm_wait_exit_code(int32_t st) { return WIFEXITED(st) ? WEXITSTATUS(st) : -1; }
int32_t rm_wait_term_sig(int32_t st) { return WIFSIGNALED(st) ? WTERMSIG(st) : 0; }

int32_t rm_stat_is_reg(uint64_t mode) { return S_ISREG((mode_t)mode) ? 1 : 0; }
int32_t rm_stat_is_dir(uint64_t mode) { return S_ISDIR((mode_t)mode) ? 1 : 0; }
int32_t rm_stat_is_lnk(uint64_t mode) { return S_ISLNK((mode_t)mode) ? 1 : 0; }
int32_t rm_stat_is_chr(uint64_t mode) { return S_ISCHR((mode_t)mode) ? 1 : 0; }
int32_t rm_stat_is_sock(uint64_t mode) { return S_ISSOCK((mode_t)mode) ? 1 : 0; }
int32_t rm_stat_is_fifo(uint64_t mode) { return S_ISFIFO((mode_t)mode) ? 1 : 0; }
int32_t rm_stat_is_blk(uint64_t mode) { return S_ISBLK((mode_t)mode) ? 1 : 0; }

uint64_t rm_now_unix_micros(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

/* -------------------- per-process grant check caches -------------------- */

static int32_t g_cache_free_sudo = -1; /* -1 = unset, 0 = false, 1 = true */

int32_t rm_cache_get_free_sudo(void) {
    return g_cache_free_sudo;
}

void rm_cache_set_free_sudo(int32_t val) {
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
int32_t rm_cache_get_other_program(
    uint64_t granted, uint8_t level, const char *exe,
    uint64_t *out_handle, uint64_t *out_len
) {
    *out_handle = 0;
    *out_len = 0;
    if (!g_cache_op_set) return 0;
    if (g_cache_op_granted != granted || g_cache_op_level != level) return 0;
    if (!g_cache_op_exe || !exe || strcmp(g_cache_op_exe, exe) != 0) return 0;
    if (!g_cache_op_has_msg) return 1;
    rm_buf_t b = { NULL, 0, 0 };
    if (g_cache_op_msg && g_cache_op_msg_len > 0) {
        if (rm_buf_append(&b, (const uint8_t *)g_cache_op_msg, (size_t)g_cache_op_msg_len) < 0) return 0;
    }
    *out_handle = rm_buf_pack_handle(&b, out_len);
    return 2;
}

void rm_cache_set_other_program(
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

/* -------------------- dlopen: libcrypto (OpenSSL) -------------------- */

typedef struct {
    int loaded;
    int ok;
    void *lib;
    const void *(*EVP_sha256)(void);
    int (*EVP_Digest)(const void *data, size_t count, unsigned char *md, unsigned int *size, const void *type, void *impl);
    unsigned char *(*HMAC)(const void *evp_md, const void *key, int key_len, const unsigned char *d, size_t n, unsigned char *md, unsigned int *md_len);
    int (*CRYPTO_memcmp)(const void *a, const void *b, size_t len);
    void (*OPENSSL_cleanse)(void *ptr, size_t len);
} rm_crypto_t;

static rm_crypto_t g_rm_crypto;

static int rm_crypto_load(void) {
    if (g_rm_crypto.loaded) return g_rm_crypto.ok;
    g_rm_crypto.loaded = 1;
    void *lib = dlopen("libcrypto.so.4", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) lib = dlopen("libcrypto.so.3", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) lib = dlopen("libcrypto.so", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "mcp: failed to load libcrypto: %s\n", dlerror());
        fflush(stderr);
        return 0;
    }
    g_rm_crypto.lib = lib;
#define LOAD_C(sym) do { *(void **)(&g_rm_crypto.sym) = dlsym(lib, #sym); if (!g_rm_crypto.sym) { fprintf(stderr, "mcp: missing OpenSSL symbol %s\n", #sym); fflush(stderr); dlclose(lib); memset(&g_rm_crypto, 0, sizeof(g_rm_crypto)); g_rm_crypto.loaded = 1; return 0; } } while (0)
    LOAD_C(EVP_sha256);
    LOAD_C(EVP_Digest);
    LOAD_C(HMAC);
    LOAD_C(CRYPTO_memcmp);
    LOAD_C(OPENSSL_cleanse);
#undef LOAD_C
    g_rm_crypto.ok = 1;
    return 1;
}

int32_t rm_sha256(const uint8_t *data, uint64_t len, uint8_t *out32) {
    if (!out32) return -1;
    if (!rm_crypto_load()) return -1;
    static const uint8_t k_empty = 0;
    const uint8_t *src = (len > 0 && data) ? data : &k_empty;
    unsigned int md_len = 0;
    if (g_rm_crypto.EVP_Digest(src, (size_t)len, out32, &md_len, g_rm_crypto.EVP_sha256(), NULL) != 1 || md_len != 32) {
        fprintf(stderr, "mcp: OpenSSL EVP_Digest(SHA-256) failed\n");
        fflush(stderr);
        return -1;
    }
    return 0;
}

int32_t rm_hmac_sha256(const uint8_t *key, uint64_t klen, const uint8_t *data, uint64_t dlen, uint8_t *out32) {
    if (!out32 || klen > (uint64_t)INT_MAX) return -1;
    if (!rm_crypto_load()) return -1;
    static const uint8_t k_empty = 0;
    const uint8_t *k = (klen > 0 && key) ? key : &k_empty;
    const uint8_t *d = (dlen > 0 && data) ? data : &k_empty;
    unsigned int md_len = 0;
    if (!g_rm_crypto.HMAC(g_rm_crypto.EVP_sha256(), k, (int)klen, d, (size_t)dlen, out32, &md_len) || md_len != 32) {
        fprintf(stderr, "mcp: OpenSSL HMAC(SHA-256) failed\n");
        fflush(stderr);
        return -1;
    }
    return 0;
}

int32_t rm_ct_eq(const uint8_t *a, const uint8_t *b, uint64_t len) {
    if (len == 0) return 0;
    if (!a || !b) return -1;
    if (!rm_crypto_load()) return -1;
    return g_rm_crypto.CRYPTO_memcmp(a, b, (size_t)len) == 0 ? 0 : 1;
}

void rm_cleanse(uint8_t *buf, uint64_t len) {
    if (!buf || len == 0) return;
    if (rm_crypto_load()) {
        g_rm_crypto.OPENSSL_cleanse(buf, (size_t)len);
    } else {
        volatile uint8_t *vp = (volatile uint8_t *)buf;
        for (uint64_t i = 0; i < len; i++) vp[i] = 0;
    }
}
