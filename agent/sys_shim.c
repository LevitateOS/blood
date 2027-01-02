/*
 * Thin Linux syscall/ABI shim for blood/agent.
 * Equivalent to Rust's `libc` crate: zero policy or business logic, only
 * structs, macros (CMSG_*, WIFEXITED, etc.), and kernel syscalls that Blood's
 * stdlib does not expose directly.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netinet/in.h>
#include <linux/audit.h>
#include <linux/bpf.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/mount.h>
#include <linux/seccomp.h>
#include <linux/securebits.h>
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
#include <sys/fsuid.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

/* -------------------- identity, groups, time -------------------- */

uint32_t ra_getuid(void) { return (uint32_t)getuid(); }
uint32_t ra_geteuid(void) { return (uint32_t)geteuid(); }
int32_t ra_getpid(void) { return (int32_t)getpid(); }
int32_t ra_getppid(void) { return (int32_t)getppid(); }
int32_t ra_getsid(int32_t pid) { return (int32_t)getsid((pid_t)pid); }
int32_t ra_getpgrp(void) { return (int32_t)getpgrp(); }
int32_t ra_setsid(void) { return (int32_t)setsid(); }
int32_t ra_umask(uint32_t mask) { return (int32_t)umask((mode_t)mask); }
int32_t ra_chdir(const char *path) { return chdir(path); }
int32_t ra_access_x(const char *path) { return access(path, X_OK); }
int32_t ra_access_w(const char *path) { return access(path, W_OK); }
int32_t ra_unlink(const char *path) { return unlink(path); }
int32_t ra_mkfifo(const char *path, uint32_t mode) { return mkfifo(path, (mode_t)mode); }
int32_t ra_fchown(int32_t fd, int32_t uid, int32_t gid) { return fchown(fd, (uid_t)uid, (gid_t)gid); }
int32_t ra_fchmod(int32_t fd, uint32_t mode) { return fchmod(fd, (mode_t)mode); }
int32_t ra_chmod(const char *path, uint32_t mode) { return chmod(path, (mode_t)mode); }
int32_t ra_alarm(uint32_t secs) { return (int32_t)alarm(secs); }
int32_t ra_kill(int32_t pid, int32_t sig) { return kill((pid_t)pid, sig); }
void ra_sleep_ms(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}
int32_t ra_close(int32_t fd) { return close(fd); }
int32_t ra_open(const char *path, int32_t flags, uint32_t mode) { return open(path, flags, (mode_t)mode); }
int64_t ra_read(int32_t fd, uint8_t *buf, size_t len) { return (int64_t)read(fd, buf, len); }
int64_t ra_write(int32_t fd, const uint8_t *buf, size_t len) { return (int64_t)write(fd, buf, len); }
int32_t ra_fsync(int32_t fd) { return fsync(fd); }
int32_t ra_dup_cloexec(int32_t fd) { return fcntl(fd, F_DUPFD_CLOEXEC, 3); }
int32_t ra_set_cloexec(int32_t fd, int32_t on) { return fcntl(fd, F_SETFD, on ? FD_CLOEXEC : 0); }
int32_t ra_set_nonblock(int32_t fd, int32_t on) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, on ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK));
}
int32_t ra_set_pipe_sz(int32_t fd, int32_t sz) { return fcntl(fd, F_SETPIPE_SZ, sz); }
int32_t ra_fionread(int32_t fd) {
    int left = -1;
    if (ioctl(fd, FIONREAD, &left) < 0) return -1;
    return left;
}
int32_t ra_pipe_cloexec(int32_t *out_fds) {
    int p[2];
    if (pipe2(p, O_CLOEXEC) < 0) return -1;
    out_fds[0] = p[0];
    out_fds[1] = p[1];
    return 0;
}
int32_t ra_lock_fd(int32_t fd) {
    struct flock fl;
    memset(&fl, 0, sizeof(fl));
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    return fcntl(fd, F_SETLKW, &fl);
}
int32_t ra_ftruncate_zero_seek(int32_t fd) {
    if (lseek(fd, 0, SEEK_SET) < 0) return -1;
    return ftruncate(fd, 0);
}
int32_t ra_fstat_is_file(int32_t fd) {
    struct stat st;
    if (fstat(fd, &st) < 0) return -1;
    return S_ISREG(st.st_mode) ? 1 : 0;
}
int32_t ra_flock_ex(int32_t fd) {
    int rc;
    do {
        rc = flock(fd, LOCK_EX);
    } while (rc < 0 && errno == EINTR);
    return rc;
}
int32_t ra_flock_ex_nb(int32_t fd) {
    return flock(fd, LOCK_EX | LOCK_NB);
}
void ra_pause_forever(void) {
    for (;;) pause();
}
int32_t ra_trylock_fd(int32_t fd) {
    struct flock fl;
    memset(&fl, 0, sizeof(fl));
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    return fcntl(fd, F_SETLK, &fl);
}
int32_t ra_dup2(int32_t oldfd, int32_t newfd) { return dup2(oldfd, newfd); }
int32_t ra_errno(void) { return errno; }

int32_t ra_stat_uid(const char *path, uint32_t *out_uid) {
    struct stat st;
    if (lstat(path, &st) < 0) return -1;
    if (out_uid) *out_uid = (uint32_t)st.st_uid;
    return 0;
}
int32_t ra_stat_gid(const char *path, uint32_t *out_gid) {
    struct stat st;
    if (lstat(path, &st) < 0) return -1;
    if (out_gid) *out_gid = (uint32_t)st.st_gid;
    return 0;
}
int32_t ra_stat_dir_uid_mode(const char *path, uint32_t *out_uid, uint32_t *out_mode) {
    struct stat st;
    if (lstat(path, &st) < 0 || !S_ISDIR(st.st_mode)) return -1;
    if (out_uid) *out_uid = (uint32_t)st.st_uid;
    if (out_mode) *out_mode = (uint32_t)st.st_mode;
    return 0;
}
int32_t ra_stat_is_file(const char *path) {
    struct stat st;
    if (lstat(path, &st) < 0) return -1;
    return S_ISREG(st.st_mode) ? 1 : 0;
}
int32_t ra_stat_is_dir(const char *path) {
    struct stat st;
    if (lstat(path, &st) < 0) return -1;
    return S_ISDIR(st.st_mode) ? 1 : 0;
}
int32_t ra_stat_follow_is_file(const char *path) {
    struct stat st;
    if (stat(path, &st) < 0) return -1;
    return S_ISREG(st.st_mode) ? 1 : 0;
}
int32_t ra_stat_follow_is_dir(const char *path) {
    struct stat st;
    if (stat(path, &st) < 0) return -1;
    return S_ISDIR(st.st_mode) ? 1 : 0;
}
int64_t ra_stat_size(const char *path) {
    struct stat st;
    if (stat(path, &st) < 0) return -1;
    return (int64_t)st.st_size;
}
int64_t ra_stat_mtime(const char *path) {
    struct stat st;
    if (lstat(path, &st) < 0) return -1;
    return (int64_t)st.st_mtime;
}
int32_t ra_set_mtime_now(int32_t fd) {
    struct timespec ts[2];
    ts[0].tv_sec = 0; ts[0].tv_nsec = UTIME_OMIT;
    ts[1].tv_sec = 0; ts[1].tv_nsec = UTIME_NOW;
    return futimens(fd, ts);
}

int32_t ra_getgrnam_gid(const char *name, uint32_t *out_gid) {
    struct group *g = getgrnam(name);
    if (!g) return -1;
    if (out_gid) *out_gid = (uint32_t)g->gr_gid;
    return 0;
}

int32_t ra_getpwnam_uid(const char *name, uint32_t *out_uid) {
    struct passwd *p = getpwnam(name);
    if (!p) return -1;
    if (out_uid) *out_uid = (uint32_t)p->pw_uid;
    return 0;
}

/* Writes "name\0gid\0home\0shell\0" (as "gid" decimal) into buf. Returns length or -1. */
int32_t ra_getpwuid_pack(uint32_t uid, uint8_t *buf, size_t cap) {
    struct passwd *p = getpwuid((uid_t)uid);
    if (!p || !p->pw_name || !p->pw_dir || !p->pw_shell) return -1;
    int n = snprintf((char *)buf, cap, "%s\n%u\n%s\n%s", p->pw_name, (unsigned)p->pw_gid, p->pw_dir, p->pw_shell);
    if (n < 0 || (size_t)n >= cap) return -1;
    return n;
}

int32_t ra_getgroups_has(uint32_t target_gid) {
    int count = getgroups(0, NULL);
    if (count < 0) return 0;
    if (count == 0) return 0;
    gid_t *gids = malloc((size_t)count * sizeof(gid_t));
    if (!gids) return 0;
    int found = getgroups(count, gids);
    int yes = 0;
    for (int i = 0; i < found; i++) {
        if ((uint32_t)gids[i] == target_gid) { yes = 1; break; }
    }
    free(gids);
    return yes;
}

int32_t ra_getgrouplist_dyn(const char *name, uint32_t primary_gid, uint64_t *out_handle, uint64_t *out_count) {
    *out_handle = 0;
    *out_count = 0;
    int cap = 64;
    for (;;) {
        gid_t *tmp = malloc((size_t)cap * sizeof(gid_t));
        if (!tmp) return -1;
        int ngroups = cap;
        int rc = getgrouplist(name, (gid_t)primary_gid, tmp, &ngroups);
        if (rc >= 0) {
            uint32_t *u32 = NULL;
            if (ngroups > 0) {
                u32 = malloc((size_t)ngroups * sizeof(uint32_t));
                if (!u32) { free(tmp); return -1; }
                for (int i = 0; i < ngroups; i++) u32[i] = (uint32_t)tmp[i];
            }
            free(tmp);
            *out_count = (uint64_t)ngroups;
            *out_handle = (uint64_t)(uintptr_t)u32;
            return ngroups;
        }
        free(tmp);
        if (ngroups <= cap) {
            if (cap >= 65536) return -1;
            cap *= 2;
        } else {
            cap = ngroups;
        }
    }
}

void ra_buf_copy_free(uint64_t handle, uint8_t *dst, uint64_t len) {
    if (handle == 0) return;
    void *src = (void *)(uintptr_t)handle;
    if (dst && len > 0) memcpy(dst, src, (size_t)len);
    free(src);
}

void ra_u32_copy_free(uint64_t handle, uint32_t *dst, uint64_t count) {
    if (handle == 0) return;
    void *src = (void *)(uintptr_t)handle;
    if (dst && count > 0) memcpy(dst, src, (size_t)count * sizeof(uint32_t));
    free(src);
}

int32_t ra_setgroups(const uint32_t *gids, size_t n) {
    if (n == 0) return setgroups(0, NULL);
    gid_t *tmp = malloc(n * sizeof(gid_t));
    if (!tmp) return -1;
    for (size_t i = 0; i < n; i++) tmp[i] = (gid_t)gids[i];
    int rc = setgroups(n, tmp);
    free(tmp);
    return rc;
}

int32_t ra_setresgid(uint32_t r, uint32_t e, uint32_t s) { return setresgid((gid_t)r, (gid_t)e, (gid_t)s); }
int32_t ra_setresuid(uint32_t r, uint32_t e, uint32_t s) { return setresuid((uid_t)r, (uid_t)e, (uid_t)s); }
int32_t ra_setfsuid(uint32_t uid) { return setfsuid((uid_t)uid); }
int32_t ra_setfsgid(uint32_t gid) { return setfsgid((gid_t)gid); }

int32_t ra_reset_rlimits_for_check(void) {
    struct rlimit inf = { RLIM_INFINITY, RLIM_INFINITY };
    setrlimit(RLIMIT_FSIZE, &inf);
    setrlimit(RLIMIT_AS, &inf);
    setrlimit(RLIMIT_CPU, &inf);
    struct rlimit nof = { 1024, 1024 };
    setrlimit(RLIMIT_NOFILE, &nof);
    return 0;
}

int32_t ra_set_nofile(uint64_t cur, uint64_t max) {
    struct rlimit rl = { (rlim_t)cur, (rlim_t)max };
    return setrlimit(RLIMIT_NOFILE, &rl);
}

int32_t ra_format_local_time(uint64_t secs, uint8_t *buf, size_t cap) {
    time_t t = (time_t)secs;
    struct tm parts;
    memset(&parts, 0, sizeof(parts));
    if (!localtime_r(&t, &parts)) return -1;
    size_t n = strftime((char *)buf, cap, "%Y-%m-%d %H:%M", &parts);
    if (n == 0) return -1;
    return (int32_t)n;
}

uint64_t ra_now_secs(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec;
}

uint64_t ra_now_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

/* Returns 0..255 for the last byte of fd, 256 if empty, or -1 on error (errno set). */
int32_t ra_pread_last_byte(int32_t fd) {
    struct stat st;
    if (fstat(fd, &st) < 0) return -1;
    if (st.st_size <= 0) return 256;
    uint8_t b = 0;
    for (;;) {
        ssize_t n = pread(fd, &b, 1, (off_t)(st.st_size - 1));
        if (n == 1) return (int32_t)b;
        if (n < 0 && errno == EINTR) continue;
        if (n == 0) errno = EIO;
        return -1;
    }
}

int64_t ra_pwrite_zero(int32_t fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = pwrite(fd, buf + off, len - off, (off_t)off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) { errno = EIO; return -1; }
        off += (size_t)n;
    }
    return (int64_t)off;
}

/* Cached once per process: 0 = Systemd, 1 = Openrc, 2 = Container. */
int32_t ra_detect_system(void) {
    static int32_t cached = -1;
    if (cached >= 0) return cached;
    struct stat st;
    if ((stat("/run/systemd/system", &st) == 0 && S_ISDIR(st.st_mode)) ||
        stat("/usr/lib/systemd/systemd", &st) == 0) {
        cached = 0;
    } else if ((stat("/run/openrc", &st) == 0 && S_ISDIR(st.st_mode)) ||
               stat("/etc/init.d/recagent", &st) == 0) {
        cached = 1;
    } else {
        cached = 2;
    }
    return cached;
}

int32_t ra_self_exe(uint8_t *buf, size_t cap) {
    if (!buf || cap == 0) { errno = EINVAL; return -1; }
    ssize_t n = readlink("/proc/self/exe", (char *)buf, cap - 1);
    if (n < 0) return -1;
    if ((size_t)n >= cap - 1) { errno = ENAMETOOLONG; return -1; }
    buf[n] = '\0';
    return (int32_t)n;
}

/* Dynamically pack current environ as NUL-separated bytes. */
int32_t ra_environ_pack_dyn(uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0;
    *out_len = 0;
    if (!environ) return 0;
    size_t pos = 0;
    for (char **e = environ; *e; e++) {
        pos += strlen(*e) + 1;
    }
    if (pos == 0) return 0;
    uint8_t *buf = malloc(pos);
    if (!buf) return -1;
    size_t off = 0;
    for (char **e = environ; *e; e++) {
        size_t len = strlen(*e) + 1;
        memcpy(buf + off, *e, len);
        off += len;
    }
    *out_len = (uint64_t)off;
    *out_handle = (uint64_t)(uintptr_t)buf;
    return 0;
}

/* -------------------- sockets & SCM_RIGHTS -------------------- */

int32_t ra_unix_connect(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t plen = strlen(path);
    if (plen >= sizeof(addr.sun_path)) { close(fd); errno = ENAMETOOLONG; return -1; }
    memcpy(addr.sun_path, path, plen + 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int e = errno; close(fd); errno = e; return -1;
    }
    return fd;
}

int32_t ra_unix_listen(const char *path, uint32_t mode) {
    if (unlink(path) < 0 && errno != ENOENT) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t plen = strlen(path);
    if (plen >= sizeof(addr.sun_path)) { close(fd); errno = ENAMETOOLONG; return -1; }
    memcpy(addr.sun_path, path, plen + 1);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int e = errno; close(fd); errno = e; return -1;
    }
    if (listen(fd, 128) < 0) {
        int e = errno; close(fd); errno = e; return -1;
    }
    if (chmod(path, (mode_t)mode) < 0) {
        int e = errno; close(fd); errno = e; return -1;
    }
    return fd;
}

int32_t ra_unix_accept(int32_t lfd) {
    return accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
}

int32_t ra_unix_dgram_unbound(int32_t nonblock) {
    int type = SOCK_DGRAM | SOCK_CLOEXEC | (nonblock ? SOCK_NONBLOCK : 0);
    return socket(AF_UNIX, type, 0);
}

int32_t ra_unix_sendto(int32_t fd, const char *path, const uint8_t *bytes, size_t len) {
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t plen = strlen(path);
    if (plen >= sizeof(addr.sun_path)) { errno = ENAMETOOLONG; return -1; }
    memcpy(addr.sun_path, path, plen + 1);
    ssize_t n = sendto(fd, bytes, len, MSG_NOSIGNAL, (struct sockaddr *)&addr, sizeof(addr));
    return n >= 0 ? 0 : -1;
}

int32_t ra_unix_dgram_syslog(void) {
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, "/dev/log");
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int e = errno; close(fd); errno = e; return -1;
    }
    return fd;
}

int32_t ra_shutdown_rd(int32_t fd) { return shutdown(fd, SHUT_RD); }
int32_t ra_shutdown_wr(int32_t fd) { return shutdown(fd, SHUT_WR); }

int32_t ra_set_timeout_ms(int32_t fd, int32_t which_send, uint64_t ms) {
    struct timeval tv;
    tv.tv_sec = (time_t)(ms / 1000);
    tv.tv_usec = (suseconds_t)((ms % 1000) * 1000);
    return setsockopt(fd, SOL_SOCKET, which_send ? SO_SNDTIMEO : SO_RCVTIMEO, &tv, sizeof(tv));
}

int32_t ra_peer_cred(int32_t fd, int32_t *out_pid, uint32_t *out_uid, uint32_t *out_gid) {
    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) < 0) return -1;
    *out_pid = (int32_t)cred.pid;
    *out_uid = (uint32_t)cred.uid;
    *out_gid = (uint32_t)cred.gid;
    return 0;
}

int32_t ra_peer_pidfd(int32_t fd) {
    int pfd = -1;
    socklen_t len = sizeof(pfd);
#ifdef SO_PEERPIDFD
    if (getsockopt(fd, SOL_SOCKET, SO_PEERPIDFD, &pfd, &len) < 0) return -1;
    return pfd;
#else
    errno = ENOPROTOOPT;
    return -1;
#endif
}

int32_t ra_pidfd_open(int32_t pid) {
    return (int32_t)syscall(SYS_pidfd_open, (pid_t)pid, 0);
}

int32_t ra_pidfd_send_signal(int32_t pidfd, int32_t sig) {
    return (int32_t)syscall(SYS_pidfd_send_signal, pidfd, sig, NULL, 0);
}

int64_t ra_sendmsg_fds(int32_t fd, const uint8_t *bytes, size_t len, const int32_t *fds, size_t nfds) {
    if (nfds == 0) {
        size_t off = 0;
        while (off < len) {
            ssize_t n = send(fd, bytes + off, len - off, MSG_NOSIGNAL);
            if (n < 0) {
                if (errno == EINTR) continue;
                return -1;
            }
            off += (size_t)n;
        }
        return (int64_t)off;
    }
    if (nfds > 3) { errno = EINVAL; return -1; }
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    struct iovec iov;
    iov.iov_base = (void *)bytes;
    iov.iov_len = len;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    union {
        struct cmsghdr align;
        char buf[64];
    } control;
    memset(&control, 0, sizeof(control));
    size_t data_sz = nfds * sizeof(int);
    msg.msg_control = control.buf;
    msg.msg_controllen = CMSG_SPACE((unsigned)data_sz);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN((unsigned)data_sz);
    memcpy(CMSG_DATA(cmsg), fds, data_sz);
    ssize_t sent;
    do {
        sent = sendmsg(fd, &msg, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) return -1;
    size_t off = (size_t)sent;
    while (off < len) {
        ssize_t n = send(fd, bytes + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return (int64_t)off;
}

int32_t ra_recvmsg_fds(int32_t fd, uint8_t *buf, size_t len, int32_t *out_fds, int32_t *out_nfds) {
    *out_nfds = 0;
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    struct iovec iov;
    iov.iov_base = buf;
    iov.iov_len = len;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    union {
        struct cmsghdr align;
        char buf[64];
    } control;
    memset(&control, 0, sizeof(control));
    msg.msg_control = control.buf;
    msg.msg_controllen = CMSG_SPACE(3 * sizeof(int));
    ssize_t r;
    do {
        msg.msg_controllen = CMSG_SPACE(3 * sizeof(int));
        msg.msg_flags = 0;
        r = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
    } while (r < 0 && errno == EINTR);
    if (r < 0) return -1;

    int32_t collected[3] = { -1, -1, -1 };
    int n_got = 0;
    int overflow = 0;
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS && cmsg->cmsg_len >= CMSG_LEN(0)) {
            size_t data_sz = cmsg->cmsg_len - CMSG_LEN(0);
            size_t count = data_sz / sizeof(int);
            unsigned char *data = CMSG_DATA(cmsg);
            for (size_t i = 0; i < count; i++) {
                int rfd = -1;
                memcpy(&rfd, data + i * sizeof(int), sizeof(int));
                if (n_got < 3) {
                    collected[n_got++] = rfd;
                } else {
                    if (rfd >= 0) close(rfd);
                    overflow = 1;
                }
            }
        }
    }
    if (r == 0) {
        for (int i = 0; i < n_got; i++) { if (collected[i] >= 0) close(collected[i]); }
        return 0;
    }
    if ((msg.msg_flags & MSG_CTRUNC) || overflow) {
        for (int i = 0; i < n_got; i++) { if (collected[i] >= 0) close(collected[i]); }
        errno = EBADMSG;
        return -1;
    }
    size_t got = (size_t)r;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            for (int i = 0; i < n_got; i++) { if (collected[i] >= 0) close(collected[i]); }
            errno = e;
            return -1;
        }
        if (n == 0) {
            for (int i = 0; i < n_got; i++) { if (collected[i] >= 0) close(collected[i]); }
            errno = EPIPE;
            return -1;
        }
        got += (size_t)n;
    }
    for (int i = 0; i < n_got; i++) out_fds[i] = collected[i];
    *out_nfds = n_got;
    return (int32_t)got;
}

/* -------------------- terminal / PTY -------------------- */

int32_t ra_isatty(int32_t fd) { return isatty(fd) == 1 ? 1 : 0; }
int32_t ra_set_ctty(int32_t fd) { return ioctl(fd, TIOCSCTTY, 0); }
int32_t ra_tcgetpgrp(int32_t fd) { return (int32_t)tcgetpgrp(fd); }

int32_t ra_get_winsize(int32_t fd, uint16_t *rows, uint16_t *cols) {
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    if (ioctl(fd, TIOCGWINSZ, &ws) < 0) return -1;
    *rows = ws.ws_row;
    *cols = ws.ws_col;
    return 0;
}

int32_t ra_set_winsize(int32_t fd, uint16_t rows, uint16_t cols) {
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = rows;
    ws.ws_col = cols;
    return ioctl(fd, TIOCSWINSZ, &ws);
}

int32_t ra_openpty(uint16_t rows, uint16_t cols, int32_t *out_master, int32_t *out_slave) {
    int flags = O_RDWR | O_NOCTTY | O_CLOEXEC;
    int master = posix_openpt(flags);
    if (master < 0) return -1;
    if (unlockpt(master) < 0) { int e = errno; close(master); errno = e; return -1; }
    int slave = ioctl(master, TIOCGPTPEER, flags);
    if (slave < 0) { int e = errno; close(master); errno = e; return -1; }
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = rows;
    ws.ws_col = cols;
    ioctl(slave, TIOCSWINSZ, &ws);
    struct termios t;
    memset(&t, 0, sizeof(t));
    if (tcgetattr(slave, &t) == 0) {
        t.c_iflag |= IUTF8;
        tcsetattr(slave, TCSANOW, &t);
    }
    *out_master = master;
    *out_slave = slave;
    return 0;
}

int32_t ra_tty_take_raw(int32_t fd, uint8_t *saved_termios_64, int32_t has_saved, int32_t preserve_oflag) {
    _Static_assert(sizeof(struct termios) <= 64, "termios exceeds 64 bytes");
    int front = tcgetpgrp(fd);
    if (front >= 0 && front != getpgrp()) return 1; /* background */
    struct termios t;
    memset(&t, 0, sizeof(t));
    if (!has_saved) {
        if (tcgetattr(fd, &t) != 0) return -1;
        memcpy(saved_termios_64, &t, sizeof(t));
    } else {
        memcpy(&t, saved_termios_64, sizeof(t));
    }
    tcflag_t old_oflag = t.c_oflag;
    cfmakeraw(&t);
    if (preserve_oflag) t.c_oflag = old_oflag;
    return tcsetattr(fd, TCSADRAIN, &t);
}

int32_t ra_tty_restore(int32_t fd, const uint8_t *saved_termios_64) {
    struct termios t;
    memcpy(&t, saved_termios_64, sizeof(t));
    return tcsetattr(fd, TCSADRAIN, &t);
}

/* -------------------- signals, poll, processes -------------------- */

int32_t ra_close_range_from_3(void) {
    return (int32_t)syscall(SYS_close_range, 3, ~0U, 0);
}

void ra_default_signals(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_DFL;
    for (int s = 1; s <= 64; s++) sigaction(s, &sa, NULL);
    sigset_t empty;
    sigemptyset(&empty);
    sigprocmask(SIG_SETMASK, &empty, NULL);
}

void ra_sigpipe_default(void) {
    signal(SIGPIPE, SIG_DFL);
}

int32_t ra_signal_block(const int32_t *sigs, size_t n) {
    sigset_t set;
    sigemptyset(&set);
    for (size_t i = 0; i < n; i++) sigaddset(&set, sigs[i]);
    return sigprocmask(SIG_BLOCK, &set, NULL);
}

int32_t ra_signalfd_create(const int32_t *sigs, size_t n) {
    sigset_t set;
    sigemptyset(&set);
    for (size_t i = 0; i < n; i++) sigaddset(&set, sigs[i]);
    if (sigprocmask(SIG_BLOCK, &set, NULL) < 0) return -1;
    return signalfd(-1, &set, SFD_CLOEXEC);
}

int32_t ra_signalfd_read_sig(int32_t sfd) {
    struct signalfd_siginfo info;
    ssize_t n = read(sfd, &info, sizeof(info));
    if (n != (ssize_t)sizeof(info)) return -1;
    return (int32_t)info.ssi_signo;
}

int32_t ra_poll(const int32_t *fds, const int16_t *events, int16_t *revents, size_t n, int32_t timeout_ms) {
    struct pollfd stack_p[64];
    struct pollfd *p = (n <= 64) ? stack_p : malloc(n * sizeof(struct pollfd));
    if (!p) { errno = ENOMEM; return -1; }
    for (size_t i = 0; i < n; i++) {
        p[i].fd = fds[i];
        p[i].events = events[i];
        p[i].revents = 0;
    }
    int rc = poll(p, (nfds_t)n, timeout_ms);
    int e = errno;
    if (rc >= 0) {
        for (size_t i = 0; i < n; i++) revents[i] = p[i].revents;
    }
    if (p != stack_p) free(p);
    errno = e;
    return rc < 0 ? -1 : rc;
}

int32_t ra_sigtimedwait(const int32_t *sigs, size_t n, uint64_t timeout_ms) {
    sigset_t set;
    sigemptyset(&set);
    for (size_t i = 0; i < n; i++) sigaddset(&set, sigs[i]);
    struct timespec ts;
    ts.tv_sec = (time_t)(timeout_ms / 1000);
    ts.tv_nsec = (long)((timeout_ms % 1000) * 1000000UL);
    return sigtimedwait(&set, NULL, &ts);
}

int32_t ra_fork(void) { return (int32_t)fork(); }

int32_t ra_clone_flags(uint64_t flags) {
    return (int32_t)syscall(SYS_clone, (unsigned long)flags, 0, 0, 0, 0);
}

void ra_exit_raw(int32_t code) { _exit(code); }

int32_t ra_prctl_pdeathsig(int32_t sig) {
    return prctl(PR_SET_PDEATHSIG, (unsigned long)sig, 0, 0, 0);
}

int32_t ra_prctl_dumpable(int32_t val) {
    return prctl(PR_SET_DUMPABLE, (unsigned long)val, 0, 0, 0);
}

int32_t ra_prctl_no_new_privs(void) {
    return prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0, 0, 0);
}

int32_t ra_waitpid_nohang(int32_t pid, int32_t *out_status) {
    int st = 0;
    pid_t r = waitpid((pid_t)pid, &st, WNOHANG);
    if (r > 0 && out_status) *out_status = st;
    return (int32_t)r;
}

int32_t ra_waitpid_block(int32_t pid, int32_t *out_status) {
    int st = 0;
    pid_t r;
    do {
        r = waitpid((pid_t)pid, &st, 0);
    } while (r < 0 && errno == EINTR);
    if (r > 0 && out_status) *out_status = st;
    return (int32_t)r;
}

int32_t ra_wait_status_exit_code(int32_t st) {
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    return 128 + WTERMSIG(st);
}

/* Parse NUL-separated string buffer into argv/envp pointer arrays and execve. */
static char **unpack_cstr_array(const uint8_t *buf, size_t len, size_t count) {
    char **arr = calloc(count + 1, sizeof(char *));
    if (!arr) return NULL;
    size_t pos = 0;
    for (size_t i = 0; i < count; i++) {
        if (pos >= len) { free(arr); return NULL; }
        arr[i] = (char *)(buf + pos);
        size_t slen = strnlen(arr[i], len - pos);
        if (slen >= len - pos) { free(arr); return NULL; }
        pos += slen + 1;
    }
    arr[count] = NULL;
    return arr;
}

int32_t ra_execve_packed(
    const char *path,
    const uint8_t *args_buf, size_t args_len, size_t args_n,
    const uint8_t *env_buf, size_t env_len, size_t env_n
) {
    char **argv = unpack_cstr_array(args_buf, args_len, args_n);
    char **envp = unpack_cstr_array(env_buf, env_len, env_n);
    if (!argv || !envp) { free(argv); free(envp); errno = ENOMEM; return -1; }
    execve(path, argv, envp);
    int e = errno;
    free(argv);
    free(envp);
    errno = e;
    return -1;
}

static int32_t move_fd_away_if_low(int32_t fd, int32_t target) {
    if (fd >= 0 && fd < 3 && fd != target) {
        int nf = fcntl(fd, F_DUPFD_CLOEXEC, 3);
        if (nf < 0) _exit(126);
        return nf;
    }
    return fd;
}

int32_t ra_mount_private_root(void);
int32_t ra_mount_setattr_ro_root(void);
int32_t ra_drop_bounding_capabilities(void);
int32_t ra_clear_capabilities(void);
int32_t ra_drop_capabilities(void);

/* Spawn child with explicit std fds, optional inherited extra fd (kept open across exec),
 * optional unblocked signal mask, optional PDEATHSIG to parent, optional RO mount ns & cap drop,
 * optional alarm & uid/gid drop. */
int32_t ra_spawn_packed(
    const char *path,
    const uint8_t *args_buf, size_t args_len, size_t args_n,
    const uint8_t *env_buf, size_t env_len, size_t env_n,
    int32_t stdin_fd, int32_t stdout_fd, int32_t stderr_fd,
    int32_t keep_fd,
    int32_t parent_pid,
    int32_t pdeath_sig,
    uint32_t alarm_secs,
    int32_t do_drop_uid, uint32_t drop_uid, uint32_t drop_gid,
    const uint32_t *drop_groups, size_t drop_ngroups,
    int32_t no_new_privs,
    int32_t reset_sigmask,
    const char *cwd,
    int32_t ro_mount_ns,
    int32_t drop_caps
) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int s0 = move_fd_away_if_low(stdin_fd, 0);
        int s1 = move_fd_away_if_low(stdout_fd, 1);
        int s2 = move_fd_away_if_low(stderr_fd, 2);
        if (s0 >= 0 && s0 != stdin_fd) { if (stdout_fd == stdin_fd) s1 = s0; if (stderr_fd == stdin_fd) s2 = s0; }
        if (s1 >= 0 && s1 != stdout_fd) { if (stderr_fd == stdout_fd) s2 = s1; }
        int kfd = keep_fd;
        if (kfd >= 0 && kfd < 3) {
            int nk = fcntl(kfd, F_DUPFD_CLOEXEC, 3);
            if (nk < 0) _exit(126);
            kfd = nk;
        }
        if (s0 >= 0) {
            if (s0 != 0) { if (dup2(s0, 0) < 0) _exit(126); }
            else fcntl(0, F_SETFD, 0);
        }
        if (s1 >= 0) {
            if (s1 != 1) { if (dup2(s1, 1) < 0) _exit(126); }
            else fcntl(1, F_SETFD, 0);
        }
        if (s2 >= 0) {
            if (s2 != 2) { if (dup2(s2, 2) < 0) _exit(126); }
            else fcntl(2, F_SETFD, 0);
        }
        if (kfd >= 0) fcntl(kfd, F_SETFD, 0);
        if (reset_sigmask) {
            sigset_t empty;
            sigemptyset(&empty);
            sigprocmask(SIG_SETMASK, &empty, NULL);
        }
        if (ro_mount_ns) {
            if (unshare(CLONE_NEWNS) < 0) _exit(125);
            if (ra_mount_private_root() < 0) _exit(125);
            if (ra_mount_setattr_ro_root() < 0) _exit(125);
            if (ro_mount_ns == 1) {
                /* ProtectHome=yes equivalent for without_rights(). */
                const char *homes[2] = { "/var/home", "/home" };
                for (int hi = 0; hi < 2; hi++) {
                    struct stat hst;
                    if (lstat(homes[hi], &hst) == 0 && S_ISDIR(hst.st_mode)) {
                        (void)mount("tmpfs", homes[hi], "tmpfs",
                                    MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_RDONLY, "mode=0000");
                    }
                }
            } else if (ro_mount_ns == 2) {
                /* as_account_isolated() fresh /tmp for recmcp events. */
                (void)mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777");
            }
        }
        if (drop_caps) {
            if (ra_drop_bounding_capabilities() < 0) _exit(125);
        }
        if (do_drop_uid) {
            if (drop_ngroups > 0 && drop_groups) {
                gid_t *gs = malloc(drop_ngroups * sizeof(gid_t));
                if (!gs) _exit(125);
                for (size_t i = 0; i < drop_ngroups; i++) gs[i] = (gid_t)drop_groups[i];
                if (setgroups(drop_ngroups, gs) < 0) _exit(125);
            } else {
                if (setgroups(0, NULL) < 0) _exit(125);
            }
            if (setresgid((gid_t)drop_gid, (gid_t)drop_gid, (gid_t)drop_gid) < 0) _exit(125);
            if (setresuid((uid_t)drop_uid, (uid_t)drop_uid, (uid_t)drop_uid) < 0) _exit(125);
        }
        if (drop_caps || do_drop_uid) {
            if (ra_clear_capabilities() < 0) _exit(125);
        }
        if (cwd && cwd[0]) {
            if (chdir(cwd) < 0) _exit(126);
        }
        if (no_new_privs) {
            if (prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0, 0, 0) < 0) _exit(125);
        }
        if (alarm_secs > 0) alarm(alarm_secs);
        if (pdeath_sig > 0 && parent_pid > 0) {
            if (prctl(PR_SET_PDEATHSIG, (unsigned long)pdeath_sig, 0, 0, 0) < 0) _exit(125);
            if ((int32_t)getppid() != parent_pid) _exit(125);
        }
        char **argv = unpack_cstr_array(args_buf, args_len, args_n);
        char **envp = unpack_cstr_array(env_buf, env_len, env_n);
        if (!argv || !envp) _exit(126);
        execve(path, argv, envp);
        _exit(errno == ENOENT ? 127 : 126);
    }
    return (int32_t)pid;
}

/* -------------------- look walls (mount, caps, seccomp, landlock, bpf) -------------------- */

int32_t ra_unshare(int32_t flags) { return unshare(flags); }
int32_t ra_open_tree_clone(const char *from) {
    return (int32_t)syscall(SYS_open_tree, AT_FDCWD, from, OPEN_TREE_CLONE | (unsigned)O_CLOEXEC);
}
int32_t ra_move_mount_empty(int32_t taken_fd, const char *to) {
    return (int32_t)syscall(SYS_move_mount, taken_fd, "", AT_FDCWD, to, MOVE_MOUNT_F_EMPTY_PATH);
}
int32_t ra_mount_tmpfs(const char *target, uint64_t flags, const char *opts) {
    return mount("tmpfs", target, "tmpfs", (unsigned long)flags, opts);
}
int32_t ra_mount_proc(const char *target, uint64_t flags) {
    return mount("proc", target, "proc", (unsigned long)flags, NULL);
}
int32_t ra_mount_private_root(void) {
    return mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
}
int32_t ra_mount_setattr_ro_root(void) {
    struct mount_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.attr_set = MOUNT_ATTR_RDONLY;
    return (int32_t)syscall(SYS_mount_setattr, AT_FDCWD, "/", AT_RECURSIVE, &attr, sizeof(attr));
}
int32_t ra_drop_bounding_capabilities(void) {
    int cur = prctl(PR_GET_SECUREBITS, 0, 0, 0, 0);
    if (cur >= 0) {
        unsigned long want = (unsigned long)cur | SECBIT_NOROOT | SECBIT_NOROOT_LOCKED;
        if (prctl(PR_SET_SECUREBITS, want, 0, 0, 0) < 0 && errno != EPERM) {
            return -1;
        }
    }
    for (unsigned long cap = 0; cap < 64; cap++) {
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) < 0) {
            if (errno == EINVAL && cap > 0) break;
            return -1;
        }
    }
    return prctl(PR_CAP_AMBIENT, (unsigned long)PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
}
int32_t ra_clear_capabilities(void) {
    struct __user_cap_header_struct hdr;
    struct __user_cap_data_struct data[2];
    memset(&hdr, 0, sizeof(hdr));
    memset(data, 0, sizeof(data));
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    return (int32_t)syscall(SYS_capset, &hdr, data);
}
int32_t ra_drop_capabilities(void) {
    if (ra_drop_bounding_capabilities() < 0) return -1;
    return ra_clear_capabilities();
}
int32_t ra_keyctl_join_session(void) {
    return (int32_t)syscall(SYS_keyctl, 1 /* KEYCTL_JOIN_SESSION_KEYRING */, 0, 0, 0, 0);
}

int32_t ra_landlock_restrict(void) {
    struct {
        uint64_t handled_access_fs;
        uint64_t handled_access_net;
        uint64_t scoped;
    } rules;
    long ver = syscall(SYS_landlock_create_ruleset, NULL, 0, 1U /* LANDLOCK_CREATE_RULESET_VERSION */);
    if (ver < 6) { errno = ENOSYS; return -1; }
    rules.handled_access_fs = 0;
    rules.handled_access_net = 0;
    rules.scoped = 1ULL | 2ULL; /* abstract sockets + signals */
    int fd = (int)syscall(SYS_landlock_create_ruleset, &rules, sizeof(rules), 0);
    if (fd < 0) return -1;
    int rc = (int)syscall(SYS_landlock_restrict_self, fd, 0);
    int e = errno;
    close(fd);
    errno = e;
    return rc;
}

static struct sock_filter ra_bpf(uint16_t code, uint8_t jt, uint8_t jf, uint32_t k) {
    struct sock_filter f = { code, jt, jf, k };
    return f;
}

static size_t ra_append_ways_out(struct sock_filter *filter, size_t i) {
    /* socketpair: allow only SOCK_STREAM and SOCK_SEQPACKET */
    filter[i++] = ra_bpf(BPF_JMP | BPF_JEQ | BPF_K, 0, 6, (uint32_t)SYS_socketpair);
    filter[i++] = ra_bpf(BPF_LD | BPF_W | BPF_ABS, 0, 0, 24);
    filter[i++] = ra_bpf(BPF_ALU | BPF_AND | BPF_K, 0, 0, 0xfU);
    filter[i++] = ra_bpf(BPF_JMP | BPF_JEQ | BPF_K, 2, 0, SOCK_STREAM);
    filter[i++] = ra_bpf(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, SOCK_SEQPACKET);
    filter[i++] = ra_bpf(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EPERM);
    filter[i++] = ra_bpf(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    /* setsockopt: deny SOL_SOCKET + SO_BROADCAST */
    filter[i++] = ra_bpf(BPF_JMP | BPF_JEQ | BPF_K, 0, 6, (uint32_t)SYS_setsockopt);
    filter[i++] = ra_bpf(BPF_LD | BPF_W | BPF_ABS, 0, 0, 24);
    filter[i++] = ra_bpf(BPF_JMP | BPF_JEQ | BPF_K, 0, 2, SOL_SOCKET);
    filter[i++] = ra_bpf(BPF_LD | BPF_W | BPF_ABS, 0, 0, 32);
    filter[i++] = ra_bpf(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, SO_BROADCAST);
    filter[i++] = ra_bpf(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    filter[i++] = ra_bpf(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EPERM);
    return i;
}

int32_t ra_install_ways_out(void) {
    struct sock_filter filter[32];
    size_t i = 0;
    filter[i++] = ra_bpf(BPF_LD | BPF_W | BPF_ABS, 0, 0, 4); /* arch */
    filter[i++] = ra_bpf(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, AUDIT_ARCH_X86_64);
    filter[i++] = ra_bpf(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EPERM);
    filter[i++] = ra_bpf(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0); /* nr */
    filter[i++] = ra_bpf(BPF_JMP | BPF_JGE | BPF_K, 0, 1, 0x40000000U); /* x32 */
    filter[i++] = ra_bpf(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EPERM);
    i = ra_append_ways_out(filter, i);
    filter[i++] = ra_bpf(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    struct sock_fprog prog = { (unsigned short)i, filter };
    return prctl(PR_SET_SECCOMP, (unsigned long)SECCOMP_MODE_FILTER, &prog, 0, 0);
}

int32_t ra_install_look_seccomp(void) {
    static const long refused[] = {
        SYS_io_uring_setup, SYS_io_uring_enter, SYS_io_uring_register,
        SYS_add_key, SYS_request_key, SYS_keyctl,
        SYS_unshare, SYS_setns, SYS_mount, SYS_umount2, SYS_pivot_root, SYS_chroot,
        SYS_open_tree, SYS_move_mount, SYS_fsopen, SYS_fsconfig, SYS_fsmount, SYS_fspick,
        SYS_mount_setattr, SYS_ptrace, SYS_pidfd_getfd, SYS_bpf,
        SYS_perf_event_open, SYS_userfaultfd, SYS_open_by_handle_at,
    };
    const uint32_t ns_flags = CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS |
                              CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET;
    const size_t n_ref = sizeof(refused) / sizeof(refused[0]);
    struct sock_filter filter[160];
    size_t i = 0;
    filter[i++] = ra_bpf(BPF_LD | BPF_W | BPF_ABS, 0, 0, 4); /* arch */
    filter[i++] = ra_bpf(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, AUDIT_ARCH_X86_64);
    filter[i++] = ra_bpf(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EPERM);
    filter[i++] = ra_bpf(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0); /* nr */
    filter[i++] = ra_bpf(BPF_JMP | BPF_JGE | BPF_K, 0, 1, 0x40000000U); /* x32 */
    filter[i++] = ra_bpf(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EPERM);
    filter[i++] = ra_bpf(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, (uint32_t)SYS_clone3);
    filter[i++] = ra_bpf(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | ENOSYS);
    filter[i++] = ra_bpf(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, (uint32_t)SYS_clone);
    filter[i++] = ra_bpf(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16);
    filter[i++] = ra_bpf(BPF_JMP | BPF_JSET | BPF_K, 0, 1, ns_flags);
    filter[i++] = ra_bpf(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EPERM);
    filter[i++] = ra_bpf(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    filter[i++] = ra_bpf(BPF_JMP | BPF_JEQ | BPF_K, 0, 6, (uint32_t)SYS_socket);
    filter[i++] = ra_bpf(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16);
    filter[i++] = ra_bpf(BPF_JMP | BPF_JEQ | BPF_K, 3, 0, AF_INET);
    filter[i++] = ra_bpf(BPF_JMP | BPF_JEQ | BPF_K, 2, 0, AF_INET6);
    filter[i++] = ra_bpf(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, AF_NETLINK);
    filter[i++] = ra_bpf(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EAFNOSUPPORT);
    filter[i++] = ra_bpf(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    filter[i++] = ra_bpf(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, (uint32_t)SYS_personality);
    filter[i++] = ra_bpf(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16);
    filter[i++] = ra_bpf(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 0xffffffffU);
    filter[i++] = ra_bpf(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EPERM);
    filter[i++] = ra_bpf(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    i = ra_append_ways_out(filter, i);
    for (size_t k = 0; k < n_ref; k++) {
        filter[i++] = ra_bpf(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, (uint32_t)refused[k]);
        filter[i++] = ra_bpf(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EPERM);
    }
    filter[i++] = ra_bpf(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    struct sock_fprog prog = { (unsigned short)i, filter };
    return prctl(PR_SET_SECCOMP, (unsigned long)SECCOMP_MODE_FILTER, &prog, 0, 0);
}

int32_t ra_close_loopback(const char *cgroup_dir) {
    struct {
        uint32_t prog_type;
        uint32_t insn_cnt;
        uint64_t insns;
        uint64_t license;
        uint32_t log_buf[6];
        uint8_t name[16];
        uint32_t ifindex;
        uint32_t expected_attach_type;
    } load;
    struct {
        uint32_t target_fd;
        uint32_t attach_bpf_fd;
        uint32_t attach_type;
        uint32_t attach_flags;
    } attach;
    /* Drop loopback (ifindex == 1), IPv4 multicast (224.0.0.0/4), and IPv6 multicast (ff00::/8). */
    const uint64_t insns[32] = {
        0x00000000000016bfULL, /*  0: r6 = r1 */
        0x0000000000286261ULL, /*  1: r2 = *(u32*)(r6 + 40) (ifindex) */
        0x00000001001b0215ULL, /*  2: if r2 == 1 goto +27 (drop) */
        0x00000000fffc0a62ULL, /*  3: *(u32*)(r10 - 4) = 0 */
        0x0000000000106261ULL, /*  4: r2 = *(u32*)(r6 + 16) (protocol) */
        0x0000000800020215ULL, /*  5: if r2 == htons(ETH_P_IP) goto +2 (ipv4) */
        0x0000dd86000c0215ULL, /*  6: if r2 == htons(ETH_P_IPV6) goto +12 (ipv6) */
        0x0000000000140005ULL, /*  7: goto +20 (allow) */
        0x00000000000061bfULL, /*  8: r1 = r6 (ipv4) */
        0x00000010000002b7ULL, /*  9: r2 = 16 (IPv4 dst first octet) */
        0x000000000000a3bfULL, /* 10: r3 = r10 */
        0xfffffffc00000307ULL, /* 11: r3 += -4 */
        0x00000001000004b7ULL, /* 12: r4 = 1 */
        0x0000001a00000085ULL, /* 13: call bpf_skb_load_bytes (26) */
        0x00000000000d0055ULL, /* 14: if r0 != 0 goto +13 (allow) */
        0x00000000fffca271ULL, /* 15: r2 = *(u8*)(r10 - 4) */
        0x000000f000000257ULL, /* 16: r2 &= 0xf0 */
        0x000000e0000c0215ULL, /* 17: if r2 == 0xe0 goto +12 (drop) */
        0x0000000000090005ULL, /* 18: goto +9 (allow) */
        0x00000000000061bfULL, /* 19: r1 = r6 (ipv6) */
        0x00000018000002b7ULL, /* 20: r2 = 24 (IPv6 dst first octet) */
        0x000000000000a3bfULL, /* 21: r3 = r10 */
        0xfffffffc00000307ULL, /* 22: r3 += -4 */
        0x00000001000004b7ULL, /* 23: r4 = 1 */
        0x0000001a00000085ULL, /* 24: call bpf_skb_load_bytes (26) */
        0x0000000000020055ULL, /* 25: if r0 != 0 goto +2 (allow) */
        0x00000000fffca271ULL, /* 26: r2 = *(u8*)(r10 - 4) */
        0x000000ff00020215ULL, /* 27: if r2 == 0xff goto +2 (drop) */
        0x00000001000000b7ULL, /* 28: r0 = 1 (allow) */
        0x0000000000000095ULL, /* 29: exit */
        0x00000000000000b7ULL, /* 30: r0 = 0 (drop) */
        0x0000000000000095ULL, /* 31: exit */
    };
    int dfd = open(cgroup_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return -1;
    for (uint32_t dir = 0; dir < 2; dir++) {
        memset(&load, 0, sizeof(load));
        load.prog_type = 8; /* BPF_PROG_TYPE_CGROUP_SKB */
        load.insn_cnt = 32;
        load.insns = (uint64_t)(uintptr_t)insns;
        load.license = (uint64_t)(uintptr_t)"GPL";
        load.expected_attach_type = dir;
        int pfd = (int)syscall(SYS_bpf, 5 /* BPF_PROG_LOAD */, &load, sizeof(load));
        if (pfd < 0) { int e = errno; close(dfd); errno = e; return -1; }
        attach.target_fd = (uint32_t)dfd;
        attach.attach_bpf_fd = (uint32_t)pfd;
        attach.attach_type = dir;
        attach.attach_flags = 2; /* BPF_F_ALLOW_MULTI */
        int rc = (int)syscall(SYS_bpf, 8 /* BPF_PROG_ATTACH */, &attach, sizeof(attach));
        int e = errno;
        close(pfd);
        if (rc < 0) { close(dfd); errno = e; return -1; }
    }
    close(dfd);
    return 0;
}

int32_t ra_socket_unix_test(void) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd >= 0) { close(fd); return 0; }
    return errno;
}

int32_t ra_udp_loopback_blocked(void) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return 1;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(9);
    dst.sin_addr.s_addr = htonl(0x7f000001U);
    char b = '?';
    ssize_t n = sendto(fd, &b, 1, 0, (struct sockaddr *)&dst, sizeof(dst));
    close(fd);
    return n < 0 ? 1 : 0;
}

int32_t ra_udp_v4_blocked(const char *ip, uint16_t port) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return 1;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &dst.sin_addr) != 1) { close(fd); return 1; }
    char b = '?';
    ssize_t n = sendto(fd, &b, 1, 0, (struct sockaddr *)&dst, sizeof(dst));
    close(fd);
    return n < 0 ? 1 : 0;
}

int32_t ra_udp6_loopback_blocked(void) {
    int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return 1;
    struct sockaddr_in6 dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin6_family = AF_INET6;
    dst.sin6_port = htons(9);
    dst.sin6_addr = in6addr_loopback;
    char b = '?';
    ssize_t n = sendto(fd, &b, 1, 0, (struct sockaddr *)&dst, sizeof(dst));
    close(fd);
    return n < 0 ? 1 : 0;
}

int32_t ra_socketpair_dgram_blocked(void) {
    int pair[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) == 0) {
        close(pair[0]);
        close(pair[1]);
        return 0;
    }
    return 1;
}

int32_t ra_broadcast_blocked(void) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return 1;
    int one = 1;
    int rc = setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    close(fd);
    return rc == 0 ? 0 : 1;
}

/* -------------------- dlopen: libcrypto (OpenSSL) -------------------- */

typedef struct {
    int loaded;
    int ok;
    void *lib;
    const void *(*EVP_sha256)(void);
    int (*EVP_Digest)(const void *data, size_t count, unsigned char *md, unsigned int *size, const void *type, void *impl);
} ra_crypto_t;

static ra_crypto_t g_ra_crypto;

static int ra_crypto_load(void) {
    if (g_ra_crypto.loaded) return g_ra_crypto.ok;
    g_ra_crypto.loaded = 1;
    void *lib = dlopen("libcrypto.so.4", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) lib = dlopen("libcrypto.so.3", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) lib = dlopen("libcrypto.so", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "recagent: failed to load libcrypto: %s\n", dlerror());
        fflush(stderr);
        return 0;
    }
    g_ra_crypto.lib = lib;
#define LOAD_C(sym) do { *(void **)(&g_ra_crypto.sym) = dlsym(lib, #sym); if (!g_ra_crypto.sym) { fprintf(stderr, "recagent: missing OpenSSL symbol %s\n", #sym); fflush(stderr); dlclose(lib); memset(&g_ra_crypto, 0, sizeof(g_ra_crypto)); g_ra_crypto.loaded = 1; return 0; } } while (0)
    LOAD_C(EVP_sha256);
    LOAD_C(EVP_Digest);
#undef LOAD_C
    g_ra_crypto.ok = 1;
    return 1;
}

int32_t ra_sha256(const uint8_t *data, uint64_t len, uint8_t *out32) {
    if (!out32) return -1;
    if (!ra_crypto_load()) return -1;
    static const uint8_t k_empty = 0;
    const uint8_t *src = (len > 0 && data) ? data : &k_empty;
    unsigned int md_len = 0;
    if (g_ra_crypto.EVP_Digest(src, (size_t)len, out32, &md_len, g_ra_crypto.EVP_sha256(), NULL) != 1 || md_len != 32) {
        fprintf(stderr, "recagent: OpenSSL EVP_Digest(SHA-256) failed\n");
        fflush(stderr);
        return -1;
    }
    return 0;
}

int32_t ra_statvfs(const char *path, uint64_t *out4) {
    struct statvfs st;
    if (statvfs(path, &st) != 0) return -1;
    out4[0] = (uint64_t)st.f_blocks;
    out4[1] = (uint64_t)st.f_bfree;
    out4[2] = (uint64_t)st.f_bavail;
    out4[3] = (uint64_t)st.f_frsize;
    return 0;
}

int32_t ra_lstat_entry(const char *path, uint64_t *out5) {
    struct stat st;
    if (lstat(path, &st) != 0) return -1;
    out5[0] = S_ISDIR(st.st_mode) ? 1ULL : 0ULL;
    out5[1] = (uint64_t)st.st_dev;
    out5[2] = (uint64_t)st.st_ino;
    out5[3] = (uint64_t)st.st_nlink;
    out5[4] = (uint64_t)st.st_blocks;
    return 0;
}

int64_t ra_pread_at(int32_t fd, uint8_t *buf, uint64_t len, int64_t off) {
    return (int64_t)pread(fd, buf, (size_t)len, (off_t)off);
}

int64_t ra_pwrite_at(int32_t fd, const uint8_t *buf, uint64_t len, int64_t off) {
    return (int64_t)pwrite(fd, buf, (size_t)len, (off_t)off);
}

int32_t ra_ftruncate(int32_t fd, int64_t len) {
    return ftruncate(fd, (off_t)len);
}
