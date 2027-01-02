/*
 * Thin Linux syscall/ABI shim for blood/firewall.
 * Equivalent to Rust's `libc` crate: zero business logic, only syscalls,
 * netlink structs/macros, flock/fcntl/sigwaitinfo, ifaddrs, and subprocess
 * orchestration with optional CLONE_NEWNET unshare.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/inet_diag.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netlink.h>
#include <linux/seccomp.h>
#include <linux/sock_diag.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef NFT_TABLE_F_OWNER
#define NFT_TABLE_F_OWNER 0x2
#endif
#ifndef NFT_TABLE_F_PERSIST
#define NFT_TABLE_F_PERSIST 0x4
#endif
#ifndef INET_DIAG_SKV6ONLY
#define INET_DIAG_SKV6ONLY 11
#endif
#ifndef NFNL_MSG_BATCH_BEGIN
#define NFNL_MSG_BATCH_BEGIN 0x10
#endif
#ifndef NFNL_MSG_BATCH_END
#define NFNL_MSG_BATCH_END 0x11
#endif
#ifndef NFNL_SUBSYS_NFTABLES
#define NFNL_SUBSYS_NFTABLES 10
#endif
#ifndef NFT_MSG_NEWTABLE
#define NFT_MSG_NEWTABLE 0
#endif
#ifndef NFTA_TABLE_NAME
#define NFTA_TABLE_NAME 1
#endif
#ifndef NFTA_TABLE_FLAGS
#define NFTA_TABLE_FLAGS 2
#endif

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

uint64_t rf_now_mono_ms(void) { return now_ms(); }
int32_t rf_umask(uint32_t mask) { return (int32_t)umask((mode_t)mask); }
void rf_ignore_sigpipe(void) { signal(SIGPIPE, SIG_IGN); }
uint32_t rf_geteuid(void) { return (uint32_t)geteuid(); }
int32_t rf_at_secure(void) { return getauxval(AT_SECURE) != 0 ? 1 : 0; }
int32_t rf_getpid(void) { return (int32_t)getpid(); }
int32_t rf_kill(int32_t pid, int32_t sig) { return kill((pid_t)pid, sig); }
void rf_sleep_ms(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000U;
    ts.tv_nsec = (long)(ms % 1000U) * 1000000L;
    nanosleep(&ts, NULL);
}
int32_t rf_errno(void) { return errno; }
int32_t rf_close(int32_t fd) { return close(fd); }

int32_t rf_today_ymd(uint8_t *buf, uint64_t cap) {
    time_t now = time(NULL);
    struct tm day;
    memset(&day, 0, sizeof(day));
    localtime_r(&now, &day);
    if (cap < 11) return -1;
    return snprintf((char *)buf, (size_t)cap, "%04d-%02d-%02d",
                    day.tm_year + 1900, day.tm_mon + 1, day.tm_mday);
}

int32_t rf_stat_file_id(const char *path, uint64_t *out4) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    out4[0] = (uint64_t)st.st_ino;
    out4[1] = (uint64_t)st.st_mtim.tv_sec;
    out4[2] = (uint64_t)st.st_mtim.tv_nsec;
    out4[3] = (uint64_t)st.st_size;
    return 0;
}

int32_t rf_stat_dev_ino(const char *path, uint64_t *out2) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    out2[0] = (uint64_t)st.st_dev;
    out2[1] = (uint64_t)st.st_ino;
    return 0;
}

static int fill_random_hex(char hex[17]) {
    static const char digits[16] = "0123456789abcdef";
    uint8_t raw[8];
    size_t off = 0;
    while (off < sizeof(raw)) {
        ssize_t n = getrandom(raw + off, sizeof(raw) - off, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    for (size_t i = 0; i < sizeof(raw); i++) {
        hex[i * 2] = digits[raw[i] >> 4];
        hex[i * 2 + 1] = digits[raw[i] & 0x0f];
    }
    hex[16] = '\0';
    return 0;
}

int32_t rf_write_atomic_preserve(const char *path, const uint8_t *data, uint64_t len) {
    char *resolved = realpath(path, NULL);
    const char *target = resolved ? resolved : path;
    const char *slash = strrchr(target, '/');
    size_t dlen = slash ? (size_t)(slash - target) : 0;
    const char *base = slash ? slash + 1 : target;

    size_t dir_alloc = (dlen > 0 ? dlen : 1) + 1;
    char *dir = (char *)malloc(dir_alloc);
    if (!dir) { free(resolved); errno = ENOMEM; return -1; }
    if (dlen > 0) {
        memcpy(dir, target, dlen);
        dir[dlen] = '\0';
    } else if (slash) {
        strcpy(dir, "/");
    } else {
        strcpy(dir, ".");
    }

    /* "<dir>/.<base>.<16hex>.tmp\0" */
    size_t tmp_alloc = strlen(dir) + 2 + strlen(base) + 1 + 16 + 4 + 1;
    char *tmp = (char *)malloc(tmp_alloc);
    if (!tmp) { free(dir); free(resolved); errno = ENOMEM; return -1; }

    int fd = -1;
    for (int attempt = 0; attempt < 16; attempt++) {
        char rhex[17];
        if (fill_random_hex(rhex) != 0) {
            int saved = errno;
            free(tmp); free(dir); free(resolved);
            errno = saved;
            return -1;
        }
        if (strcmp(dir, "/") == 0) {
            snprintf(tmp, tmp_alloc, "/.%s.%s.tmp", base, rhex);
        } else {
            snprintf(tmp, tmp_alloc, "%s/.%s.%s.tmp", dir, base, rhex);
        }
        fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) break;
        if (errno != EEXIST) {
            int saved = errno;
            free(tmp); free(dir); free(resolved);
            errno = saved;
            return -1;
        }
    }
    if (fd < 0) {
        free(tmp); free(dir); free(resolved);
        errno = EEXIST;
        return -1;
    }

    size_t off = 0;
    while (off < (size_t)len) {
        ssize_t n = write(fd, data + off, (size_t)len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            goto fail;
        }
        off += (size_t)n;
    }

    struct stat old_st, new_st;
    mode_t mode = 0644;
    if (stat(target, &old_st) == 0) {
        if (fstat(fd, &new_st) != 0) goto fail;
        if (old_st.st_uid != new_st.st_uid || old_st.st_gid != new_st.st_gid) {
            if (fchown(fd, old_st.st_uid, old_st.st_gid) != 0) goto fail;
        }
        mode = old_st.st_mode & 0666;
    }
    if (fchmod(fd, mode) != 0) goto fail;
    if (fsync(fd) != 0) goto fail;
    if (close(fd) != 0) { fd = -1; goto fail; }
    fd = -1;
    if (rename(tmp, target) != 0) goto fail;

    int dfd = open(dir, O_RDONLY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
    free(tmp); free(dir); free(resolved);
    return 0;

fail: {
    int saved = errno;
    if (fd >= 0) close(fd);
    unlink(tmp);
    free(tmp); free(dir); free(resolved);
    errno = saved;
    return -1;
}
}

int32_t rf_fcntl_getlk_pid(const char *path) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return 0;
    struct flock fl;
    memset(&fl, 0, sizeof(fl));
    fl.l_type = F_RDLCK;
    fl.l_whence = SEEK_SET;
    int rc = fcntl(fd, F_GETLK, &fl);
    close(fd);
    if (rc == 0 && fl.l_type != F_UNLCK && fl.l_pid > 0) {
        return (int32_t)fl.l_pid;
    }
    return 0;
}

static int open_lock_file(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (fchmod(fd, 0600) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    if (geteuid() == 0 && fchown(fd, 0, 0) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

int32_t rf_fcntl_setlk_open(const char *path) {
    int fd = open_lock_file(path);
    if (fd < 0) return -1;
    struct flock fl;
    memset(&fl, 0, sizeof(fl));
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    if (fcntl(fd, F_SETLK, &fl) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return (saved == EACCES || saved == EAGAIN) ? -2 : -1;
    }
    return fd;
}

int32_t rf_flock_open_try(const char *path) {
    return open_lock_file(path);
}

int32_t rf_flock_ex_nb(int32_t fd) {
    return flock(fd, LOCK_EX | LOCK_NB);
}

static sigset_t g_wait_set;

int32_t rf_sigwait_block(void) {
    sigemptyset(&g_wait_set);
    sigaddset(&g_wait_set, SIGHUP);
    sigaddset(&g_wait_set, SIGTERM);
    sigaddset(&g_wait_set, SIGINT);
    return sigprocmask(SIG_BLOCK, &g_wait_set, NULL);
}

int32_t rf_sigwaitinfo(void) {
    return sigwaitinfo(&g_wait_set, NULL);
}

int32_t rf_notify_systemd(const char *state) {
    const char *name = getenv("NOTIFY_SOCKET");
    if (!name || !name[0]) return 0;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t nlen = strlen(name);
    if (nlen >= sizeof(addr.sun_path)) {
        close(fd);
        errno = ENAMETOOLONG;
        return -1;
    }
    socklen_t alen;
    if (name[0] == '@') {
        addr.sun_path[0] = '\0';
        memcpy(addr.sun_path + 1, name + 1, nlen - 1);
        alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + nlen);
    } else {
        memcpy(addr.sun_path, name, nlen + 1);
        alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + nlen + 1);
    }
    ssize_t sent = sendto(fd, state, strlen(state), 0, (struct sockaddr *)&addr, alen);
    int saved = errno;
    close(fd);
    errno = saved;
    return sent < 0 ? -1 : 0;
}

static size_t append_nlattr(uint8_t *buf, uint16_t type, const void *data, size_t dlen) {
    uint16_t len = (uint16_t)(4 + dlen);
    size_t aligned = (len + 3U) & ~3U;
    memcpy(buf, &len, 2);
    memcpy(buf + 2, &type, 2);
    if (dlen > 0) memcpy(buf + 4, data, dlen);
    if (aligned > len) memset(buf + len, 0, aligned - len);
    return aligned;
}

static size_t append_nlmsg(uint8_t *buf, uint16_t type, uint16_t flags,
                           uint8_t family, uint16_t resource,
                           const void *data, size_t dlen) {
    uint32_t total = (uint32_t)(16 + 4 + dlen);
    uint16_t req_flags = (uint16_t)(NLM_F_REQUEST | flags);
    uint16_t res_be = htons(resource);
    memset(buf, 0, 20);
    memcpy(buf, &total, 4);
    memcpy(buf + 4, &type, 2);
    memcpy(buf + 6, &req_flags, 2);
    buf[16] = family;
    buf[17] = 0;
    memcpy(buf + 18, &res_be, 2);
    if (dlen > 0) memcpy(buf + 20, data, dlen);
    return total;
}

int32_t rf_netlink_lock_table(const char *table_name) {
    if (!table_name) return -EINVAL;
    size_t name_len = strlen(table_name);
    if (name_len == 0) return -EINVAL;
    if (name_len >= 200) return -ENAMETOOLONG;
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if (fd < 0) return -errno;
    struct timeval tv;
    tv.tv_sec = 10;
    tv.tv_usec = 0;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }

    uint8_t attr[256];
    size_t alen = 0;
    alen += append_nlattr(attr + alen, NFTA_TABLE_NAME, table_name, name_len + 1);
    uint32_t tflags = htonl(NFT_TABLE_F_OWNER | NFT_TABLE_F_PERSIST);
    alen += append_nlattr(attr + alen, NFTA_TABLE_FLAGS, &tflags, 4);

    uint8_t batch[512];
    size_t blen = 0;
    blen += append_nlmsg(batch + blen, NFNL_MSG_BATCH_BEGIN, 0, 0, NFNL_SUBSYS_NFTABLES, NULL, 0);
    blen += append_nlmsg(batch + blen,
                         (uint16_t)((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE),
                         NLM_F_ACK, NFPROTO_INET, 0, attr, alen);
    blen += append_nlmsg(batch + blen, NFNL_MSG_BATCH_END, 0, 0, NFNL_SUBSYS_NFTABLES, NULL, 0);

    if (send(fd, batch, blen, 0) < 0) {
        int e = errno;
        close(fd);
        return -e;
    }

    uint8_t ans[4096];
    ssize_t got = recv(fd, ans, sizeof(ans), 0);
    if (got < 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    uint16_t msg_type = 0;
    if (got >= 6) memcpy(&msg_type, ans + 4, 2);
    if (got < 20 || msg_type != NLMSG_ERROR) {
        close(fd);
        return -EPROTO;
    }
    int32_t err = 0;
    memcpy(&err, ans + 16, 4);
    if (err != 0) {
        close(fd);
        return err < 0 ? err : -err;
    }
    return fd;
}

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} rf_buf_t;

static int rf_buf_append(rf_buf_t *b, const uint8_t *src, size_t n) {
    if (n == 0) return 0;
    if (b->len + n > b->cap) {
        size_t ncap = b->cap ? b->cap * 2 : 8192;
        while (ncap < b->len + n) ncap *= 2;
        uint8_t *nd = (uint8_t *)realloc(b->data, ncap);
        if (!nd) return -1;
        b->data = nd;
        b->cap = ncap;
    }
    memcpy(b->data + b->len, src, n);
    b->len += n;
    return 0;
}

static uint64_t rf_buf_pack_handle(rf_buf_t *b) {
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

void rf_buf_copy_free(uint64_t handle, uint8_t *dst, uint64_t len) {
    if (handle == 0) return;
    uint8_t *src = (uint8_t *)(uintptr_t)handle;
    if (dst && len > 0) memcpy(dst, src, (size_t)len);
    free(src);
}

/* Reads up to max_bytes from a file. Returns 0 on ok, -2 on ENOENT, -3 if larger than max_bytes, -1 on other error. */
int32_t rf_read_file_capped_dyn(const uint8_t *path_bytes, uint64_t path_len,
                                uint64_t max_bytes,
                                uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0;
    *out_len = 0;
    if (!path_bytes || path_len == 0 || path_len > 4096 ||
        memchr(path_bytes, 0, (size_t)path_len) != NULL) {
        errno = EINVAL;
        return -1;
    }
    char path[4097];
    memcpy(path, path_bytes, (size_t)path_len);
    path[path_len] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return (errno == ENOENT) ? -2 : -1;
    }
    rf_buf_t out = { NULL, 0, 0 };
    uint8_t tmp[8192];
    for (;;) {
        uint64_t room = (out.len <= max_bytes) ? (max_bytes - out.len) + 1ULL : 0ULL;
        if (room == 0) {
            free(out.data);
            close(fd);
            return -3;
        }
        size_t want = sizeof(tmp);
        if (want > room) want = (size_t)room;
        ssize_t n = read(fd, tmp, want);
        if (n > 0) {
            if (rf_buf_append(&out, tmp, (size_t)n) != 0) {
                free(out.data);
                close(fd);
                errno = ENOMEM;
                return -1;
            }
            if ((uint64_t)out.len > max_bytes) {
                free(out.data);
                close(fd);
                return -3;
            }
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            int saved = errno;
            free(out.data);
            close(fd);
            errno = saved;
            return -1;
        }
    }
    close(fd);
    *out_len = (uint64_t)out.len;
    *out_handle = rf_buf_pack_handle(&out);
    return 0;
}

int32_t rf_netlink_v6only_dyn(uint64_t *out_handle, uint64_t *out_count) {
    *out_handle = 0;
    *out_count = 0;
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    if (fd < 0) return 0;
    struct timeval tv;
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    rf_buf_t out = { NULL, 0, 0 };
    uint64_t count = 0;
    const uint8_t protos[2] = { IPPROTO_TCP, IPPROTO_UDP };
    const uint8_t states[2] = { 0x0a, 0x07 };
    uint8_t ans[65536];

    for (int p = 0; p < 2; p++) {
        uint8_t ask[72];
        memset(ask, 0, sizeof(ask));
        uint32_t nl_len = 16 + 56;
        uint16_t nl_type = SOCK_DIAG_BY_FAMILY;
        uint16_t nl_flags = NLM_F_REQUEST | NLM_F_DUMP;
        uint32_t state_mask = 1U << states[p];
        memcpy(ask + 0, &nl_len, 4);
        memcpy(ask + 4, &nl_type, 2);
        memcpy(ask + 6, &nl_flags, 2);
        ask[16] = AF_INET6;
        ask[17] = protos[p];
        memcpy(ask + 20, &state_mask, 4);
        if (send(fd, ask, sizeof(ask), 0) < 0) continue;

        int done = 0;
        while (!done) {
            ssize_t got = recv(fd, ans, sizeof(ans), 0);
            if (got <= 0) break;
            size_t off = 0;
            size_t total = (size_t)got;
            while (total - off >= 16) {
                uint32_t len = 0;
                uint16_t kind = 0;
                memcpy(&len, ans + off, 4);
                memcpy(&kind, ans + off + 4, 2);
                if (kind != SOCK_DIAG_BY_FAMILY || len < 16 || len > total - off) {
                    done = 1;
                    break;
                }
                const uint8_t *msg = ans + off + 16;
                size_t mlen = len - 16;
                size_t step = (len + 3U) & ~3U;
                off += step < total - off ? step : total - off;
                if (mlen < 72) continue;
                uint16_t port_be = 0;
                uint32_t inode = 0;
                memcpy(&port_be, msg + 4, 2);
                memcpy(&inode, msg + 68, 4);
                uint16_t port = ntohs(port_be);

                size_t aoff = 72;
                while (mlen - aoff >= 4) {
                    uint16_t alen = 0, atype = 0;
                    memcpy(&alen, msg + aoff, 2);
                    memcpy(&atype, msg + aoff + 2, 2);
                    if (alen < 4 || alen > mlen - aoff) break;
                    if (atype == INET_DIAG_SKV6ONLY && alen >= 5 && msg[aoff + 4] != 0) {
                        uint8_t rec[16];
                        memset(rec, 0, sizeof(rec));
                        rec[0] = protos[p];
                        memcpy(rec + 2, &port, 2);
                        uint64_t ino64 = (uint64_t)inode;
                        memcpy(rec + 8, &ino64, 8);
                        if (rf_buf_append(&out, rec, sizeof(rec)) != 0) {
                            done = 1;
                            break;
                        }
                        count++;
                    }
                    size_t astep = (alen + 3U) & ~3U;
                    aoff += astep < mlen - aoff ? astep : mlen - aoff;
                }
            }
        }
    }
    close(fd);
    *out_handle = rf_buf_pack_handle(&out);
    *out_count = count;
    return (int32_t)count;
}

/* Packs records: [name_len:u8][name][family:u8 (4 or 16)][addr_bytes (4 or 16)] */
int32_t rf_getifaddrs_dyn(uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0;
    *out_len = 0;
    struct ifaddrs *first = NULL;
    if (getifaddrs(&first) != 0) return -1;
    rf_buf_t out = { NULL, 0, 0 };
    for (struct ifaddrs *e = first; e != NULL; e = e->ifa_next) {
        if (!e->ifa_addr || !e->ifa_name) continue;
        int fam = e->ifa_addr->sa_family;
        uint8_t alen = 0;
        const void *aptr = NULL;
        if (fam == AF_INET) {
            alen = 4;
            aptr = &((const struct sockaddr_in *)e->ifa_addr)->sin_addr;
        } else if (fam == AF_INET6) {
            alen = 16;
            aptr = &((const struct sockaddr_in6 *)e->ifa_addr)->sin6_addr;
        } else {
            continue;
        }
        size_t nlen = strlen(e->ifa_name);
        if (nlen > 255) continue;
        uint8_t nl = (uint8_t)nlen;
        if (rf_buf_append(&out, &nl, 1) != 0 ||
            rf_buf_append(&out, (const uint8_t *)e->ifa_name, nlen) != 0 ||
            rf_buf_append(&out, &alen, 1) != 0 ||
            rf_buf_append(&out, (const uint8_t *)aptr, alen) != 0) {
            free(out.data);
            freeifaddrs(first);
            errno = ENOMEM;
            return -1;
        }
    }
    freeifaddrs(first);
    *out_len = (uint64_t)out.len;
    *out_handle = rf_buf_pack_handle(&out);
    return 0;
}

/* Packs NUL-terminated interface names. */
int32_t rf_if_nameindex_dyn(uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0;
    *out_len = 0;
    struct if_nameindex *list = if_nameindex();
    if (!list) return -1;
    rf_buf_t out = { NULL, 0, 0 };
    for (struct if_nameindex *at = list; at->if_name != NULL; at++) {
        size_t nlen = strlen(at->if_name);
        if (rf_buf_append(&out, (const uint8_t *)at->if_name, nlen + 1) != 0) {
            free(out.data);
            if_freenameindex(list);
            errno = ENOMEM;
            return -1;
        }
    }
    if_freenameindex(list);
    *out_len = (uint64_t)out.len;
    *out_handle = rf_buf_pack_handle(&out);
    return 0;
}

static int run_child_io(pid_t pid, int in_w, int out_r, int err_r,
                        const uint8_t *stdin_buf, uint64_t stdin_len,
                        uint64_t timeout_ms, int kill_pgroup,
                        rf_buf_t *out_b, rf_buf_t *err_b) {
    fcntl(in_w, F_SETFL, O_NONBLOCK);
    fcntl(out_r, F_SETFL, O_NONBLOCK);
    fcntl(err_r, F_SETFL, O_NONBLOCK);

    uint64_t in_off = 0;
    if (stdin_len == 0) {
        close(in_w);
        in_w = -1;
    }
    uint64_t deadline = now_ms() + timeout_ms;
    int timed_out = 0;
    int exited = 0;
    int status = 0;

    while (in_w >= 0 || out_r >= 0 || err_r >= 0 || !exited) {
        if (!exited) {
            pid_t r = waitpid(pid, &status, WNOHANG);
            if (r == pid) exited = 1;
        }
        uint64_t now = now_ms();
        if (!timed_out && now >= deadline) {
            timed_out = 1;
            if (!exited) {
                if (kill_pgroup) {
                    kill(-pid, SIGKILL);
                }
                kill(pid, SIGKILL);
                while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
                exited = 1;
            }
            break;
        }
        if (in_w < 0 && out_r < 0 && err_r < 0) {
            if (exited) break;
            rf_sleep_ms(2);
            continue;
        }
        struct pollfd pfds[3];
        pfds[0].fd = in_w;  pfds[0].events = POLLOUT; pfds[0].revents = 0;
        pfds[1].fd = out_r; pfds[1].events = POLLIN;  pfds[1].revents = 0;
        pfds[2].fd = err_r; pfds[2].events = POLLIN;  pfds[2].revents = 0;
        int rem = (int)(deadline > now ? deadline - now : 0);
        if (rem > 20) rem = 20;
        poll(pfds, 3, rem);

        if (in_w >= 0 && pfds[0].revents != 0) {
            while (in_off < stdin_len) {
                ssize_t n = write(in_w, stdin_buf + in_off, (size_t)(stdin_len - in_off));
                if (n > 0) { in_off += (uint64_t)n; }
                else if (n < 0 && errno == EINTR) { continue; }
                else if (n < 0 && errno == EAGAIN) { break; }
                else { in_off = stdin_len; break; }
            }
            if (in_off >= stdin_len) { close(in_w); in_w = -1; }
        }
        if (out_r >= 0 && pfds[1].revents != 0) {
            uint8_t tmp[8192];
            for (;;) {
                ssize_t n = read(out_r, tmp, sizeof(tmp));
                if (n > 0) {
                    if (out_b) (void)rf_buf_append(out_b, tmp, (size_t)n);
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
                    if (err_b) (void)rf_buf_append(err_b, tmp, (size_t)n);
                } else if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
                    break;
                } else {
                    close(err_r); err_r = -1;
                    break;
                }
            }
        }
    }
    if (in_w >= 0) close(in_w);
    if (out_r >= 0) close(out_r);
    if (err_r >= 0) close(err_r);
    if (!exited) {
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    }
    if (timed_out) return -2;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return 128 + WTERMSIG(status);
}

static int32_t run_cmd_buf(const char *exe,
                           const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
                           const uint8_t *stdin_buf, uint64_t stdin_len,
                           uint64_t timeout_ms,
                           rf_buf_t *out_b, rf_buf_t *err_b) {
    int pin[2], pout[2], perr[2];
    if (pipe2(pin, O_CLOEXEC) != 0) return -1;
    if (pipe2(pout, O_CLOEXEC) != 0) { close(pin[0]); close(pin[1]); return -1; }
    if (pipe2(perr, O_CLOEXEC) != 0) { close(pin[0]); close(pin[1]); close(pout[0]); close(pout[1]); return -1; }

    pid_t pid = fork();
    if (pid < 0) {
        close(pin[0]); close(pin[1]); close(pout[0]); close(pout[1]); close(perr[0]); close(perr[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(pin[0], 0);
        dup2(pout[1], 1);
        dup2(perr[1], 2);
        close(pin[0]); close(pin[1]);
        close(pout[0]); close(pout[1]);
        close(perr[0]); close(perr[1]);
        if (args_n > args_len || (args_n > 0 && !args_buf)) _exit(127);
        char **argv = (char **)calloc((size_t)args_n + 1, sizeof(char *));
        if (!argv) _exit(127);
        uint64_t off = 0;
        for (uint64_t i = 0; i < args_n; i++) {
            if (off >= args_len) _exit(127);
            uint64_t start = off;
            while (off < args_len && args_buf[off] != 0) off++;
            if (off >= args_len) _exit(127);
            argv[i] = (char *)(args_buf + start);
            off++;
        }
        argv[args_n] = NULL;
        char *envp[3] = {
            (char *)"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
            (char *)"LC_ALL=C",
            NULL
        };
        execve(exe, argv, envp);
        _exit(127);
    }
    close(pin[0]);
    close(pout[1]);
    close(perr[1]);
    return run_child_io(pid, pin[1], pout[0], perr[0],
                        stdin_buf, stdin_len, timeout_ms, 0,
                        out_b, err_b);
}

int32_t rf_run_cmd_dyn(const char *exe,
                       const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
                       const uint8_t *stdin_buf, uint64_t stdin_len,
                       uint64_t timeout_ms,
                       uint64_t *out_handle, uint64_t *out_len,
                       uint64_t *err_handle, uint64_t *err_len) {
    rf_buf_t out_b = { NULL, 0, 0 };
    rf_buf_t err_b = { NULL, 0, 0 };
    int32_t rc = run_cmd_buf(exe, args_buf, args_len, args_n,
                             stdin_buf, stdin_len, timeout_ms,
                             &out_b, &err_b);
    *out_len = (uint64_t)out_b.len;
    *out_handle = rf_buf_pack_handle(&out_b);
    *err_len = (uint64_t)err_b.len;
    *err_handle = rf_buf_pack_handle(&err_b);
    return rc;
}

/*
 * Forks a helper process, calls unshare(CLONE_NEWNET) once in that child,
 * runs `nft -f -` with rules_buf on stdin, then runs `nft -j list ruleset`
 * in the same network namespace and returns its stdout/stderr.
 * Return: 0 on ok, -(1000+errno) if unshare failed, -2 timeout, >0 nft exit code.
 */
int32_t rf_unshare_nft_expected_dyn(const char *nft_exe,
                                    const uint8_t *rules_buf, uint64_t rules_len,
                                    uint64_t timeout_ms,
                                    uint64_t *out_handle, uint64_t *out_len,
                                    uint64_t *err_handle, uint64_t *err_len) {
    *out_handle = 0; *out_len = 0;
    *err_handle = 0; *err_len = 0;
    size_t nft_len = strlen(nft_exe);
    if (nft_len + 1 + 3 + 2 > 4096 + 16) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int pin[2], pout[2], perr[2], pun[2];
    if (pipe2(pin, O_CLOEXEC) != 0) return -1;
    if (pipe2(pout, O_CLOEXEC) != 0) { close(pin[0]); close(pin[1]); return -1; }
    if (pipe2(perr, O_CLOEXEC) != 0) { close(pin[0]); close(pin[1]); close(pout[0]); close(pout[1]); return -1; }
    if (pipe2(pun, O_CLOEXEC) != 0) {
        close(pin[0]); close(pin[1]); close(pout[0]); close(pout[1]); close(perr[0]); close(perr[1]);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pin[0]); close(pin[1]); close(pout[0]); close(pout[1]);
        close(perr[0]); close(perr[1]); close(pun[0]); close(pun[1]);
        return -1;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        close(pin[1]); close(pout[0]); close(perr[0]); close(pun[0]);
        if (unshare(CLONE_NEWNET) != 0) {
            int e = errno;
            (void)write(pun[1], &e, sizeof(e));
            close(pun[1]);
            _exit(200);
        }
        close(pun[1]);
        rf_buf_t in_all = { NULL, 0, 0 };
        uint8_t tmp[8192];
        for (;;) {
            ssize_t n = read(pin[0], tmp, sizeof(tmp));
            if (n > 0) {
                if (rf_buf_append(&in_all, tmp, (size_t)n) != 0) _exit(127);
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                break;
            }
        }
        close(pin[0]);

        /* Step 1: nft -f - */
        uint8_t dummy[1] = { 0 };
        rf_buf_t err1 = { NULL, 0, 0 };
        char a1[4096 + 16];
        size_t a1l = 0;
        if (nft_len + 1 + 3 + 2 > sizeof(a1)) {
            free(in_all.data);
            close(pout[1]); close(perr[1]);
            _exit(127);
        }
        memcpy(a1 + a1l, nft_exe, nft_len + 1); a1l += nft_len + 1;
        memcpy(a1 + a1l, "-f", 3); a1l += 3;
        memcpy(a1 + a1l, "-", 2); a1l += 2;
        int rc1 = run_cmd_buf(nft_exe, (const uint8_t *)a1, a1l, 3,
                              in_all.data ? in_all.data : dummy, in_all.len, timeout_ms,
                              NULL, &err1);
        free(in_all.data);
        if (rc1 != 0) {
            size_t eoff = 0;
            while (eoff < err1.len) {
                ssize_t w = write(perr[1], err1.data + eoff, err1.len - eoff);
                if (w > 0) eoff += (size_t)w;
                else if (w < 0 && errno == EINTR) continue;
                else break;
            }
            free(err1.data);
            close(pout[1]); close(perr[1]);
            _exit(rc1 > 0 ? rc1 : 125);
        }
        free(err1.data);

        /* Step 2: nft -j list ruleset */
        dup2(pout[1], 1);
        dup2(perr[1], 2);
        close(pout[1]);
        close(perr[1]);
        char *argv[5] = { (char *)nft_exe, (char *)"-j", (char *)"list", (char *)"ruleset", NULL };
        char *envp[3] = { (char *)"PATH=/usr/sbin:/usr/bin:/sbin:/bin", (char *)"LC_ALL=C", NULL };
        execve(nft_exe, argv, envp);
        _exit(127);
    }
    (void)setpgid(pid, pid);
    close(pin[0]); close(pout[1]); close(perr[1]); close(pun[1]);
    int unshare_err = 0;
    ssize_t ug;
    do {
        ug = read(pun[0], &unshare_err, sizeof(unshare_err));
    } while (ug < 0 && errno == EINTR);
    close(pun[0]);
    if (ug == (ssize_t)sizeof(unshare_err) && unshare_err != 0) {
        close(pin[1]); close(pout[0]); close(perr[0]);
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
        return -(1000 + unshare_err);
    }
    rf_buf_t out_b = { NULL, 0, 0 };
    rf_buf_t err_b = { NULL, 0, 0 };
    int32_t rc = run_child_io(pid, pin[1], pout[0], perr[0],
                              rules_buf, rules_len, timeout_ms, 1,
                              &out_b, &err_b);
    *out_len = (uint64_t)out_b.len;
    *out_handle = rf_buf_pack_handle(&out_b);
    *err_len = (uint64_t)err_b.len;
    *err_handle = rf_buf_pack_handle(&err_b);
    return rc;
}

/* ---- Process-wide Paths cache ---- */

static int g_follows_cached = -1;
static int g_paths_cached = 0;
static char *g_paths_vals[7];

int32_t rf_follows_cached_get(void) {
    return (int32_t)g_follows_cached;
}

void rf_follows_cached_set(int32_t v) {
    g_follows_cached = v ? 1 : 0;
}

int32_t rf_paths_is_cached(void) {
    return (int32_t)g_paths_cached;
}

int32_t rf_paths_cached_set(const uint8_t *packed, uint64_t packed_len) {
    if (g_paths_cached) return 0;
    char *dups[7] = { NULL, NULL, NULL, NULL, NULL, NULL, NULL };
    uint64_t off = 0;
    for (int i = 0; i < 7; i++) {
        uint64_t start = off;
        while (off < packed_len && packed[off] != 0) off++;
        size_t len = (size_t)(off - start);
        dups[i] = (char *)malloc(len + 1);
        if (!dups[i]) {
            for (int j = 0; j < i; j++) free(dups[j]);
            return -1;
        }
        if (len > 0) memcpy(dups[i], packed + start, len);
        dups[i][len] = '\0';
        if (off < packed_len) off++;
    }
    for (int i = 0; i < 7; i++) g_paths_vals[i] = dups[i];
    g_paths_cached = 1;
    return 0;
}

int32_t rf_paths_cached_get_dyn(int32_t idx, uint64_t *out_handle, uint64_t *out_len) {
    *out_handle = 0;
    *out_len = 0;
    if (!g_paths_cached || idx < 0 || idx >= 7 || !g_paths_vals[idx]) return -1;
    size_t len = strlen(g_paths_vals[idx]);
    if (len == 0) return 0;
    char *copy = (char *)malloc(len);
    if (!copy) return -1;
    memcpy(copy, g_paths_vals[idx], len);
    *out_handle = (uint64_t)(uintptr_t)copy;
    *out_len = (uint64_t)len;
    return 1;
}

/* ---- Fast /proc socket-inode resolver using openat+readlinkat ---- */

static int rf_cmp_u32(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a;
    uint32_t y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

static int rf_find_u64_sorted(const uint64_t *xs, uint64_t n, uint64_t target, uint64_t *out_idx) {
    uint64_t lo = 0, hi = n;
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2ULL;
        uint64_t v = xs[mid];
        if (v == target) { *out_idx = mid; return 1; }
        if (v < target) lo = mid + 1ULL;
        else hi = mid;
    }
    return 0;
}

static int rf_parse_pid_name(const char *s, uint32_t *out_pid) {
    if (!s || !s[0]) return 0;
    uint64_t v = 0;
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9') return 0;
        v = v * 10ULL + (uint64_t)(c - '0');
        if (v > UINT32_MAX) return 0;
    }
    if (v == 0) return 0;
    *out_pid = (uint32_t)v;
    return 1;
}

static int rf_parse_socket_inode(const char *link, ssize_t len, uint64_t *out_ino) {
    if (len < 10) return 0;
    if (memcmp(link, "socket:[", 8) != 0) return 0;
    if (link[len - 1] != ']') return 0;
    uint64_t v = 0;
    for (ssize_t i = 8; i < len - 1; i++) {
        unsigned char c = (unsigned char)link[i];
        if (c < '0' || c > '9') return 0;
        if (v > (UINT64_MAX - (uint64_t)(c - '0')) / 10ULL) return 0;
        v = v * 10ULL + (uint64_t)(c - '0');
    }
    if (v == 0) return 0;
    *out_ino = v;
    return 1;
}

/*
 * Resolves sorted unique socket inodes in `wanted_sorted[0..n_wanted]`.
 * Excludes inode == 0, skips scan when no non-zero inode is requested,
 * stops early once every non-zero inode resolves to a non-PID-1 process,
 * and packs NUL-terminated comm strings into out_names_handle/out_names_len.
 */
int32_t rf_proc_socket_names(const uint64_t *wanted_sorted, uint64_t n_wanted,
                             uint32_t *out_pids,
                             uint64_t *out_names_handle, uint64_t *out_names_len) {
    *out_names_handle = 0;
    *out_names_len = 0;
    if (n_wanted == 0) return 0;
    memset(out_pids, 0, (size_t)n_wanted * sizeof(uint32_t));
    uint64_t remaining = 0;
    for (uint64_t i = 0; i < n_wanted; i++) {
        if (wanted_sorted[i] != 0) remaining++;
    }
    if (remaining == 0) return 0;

    char **names = (char **)calloc((size_t)n_wanted, sizeof(char *));
    uint8_t *done = (uint8_t *)calloc((size_t)n_wanted, 1);
    if (!names || !done) {
        free(names); free(done);
        return -1;
    }

    int proc_fd = open("/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (proc_fd < 0) {
        free(names); free(done);
        return 0;
    }
    DIR *proc_dir = fdopendir(proc_fd);
    if (!proc_dir) {
        close(proc_fd);
        free(names); free(done);
        return 0;
    }
    uint32_t *pids = NULL;
    size_t pids_len = 0, pids_cap = 0;
    struct dirent *ent;
    while ((ent = readdir(proc_dir)) != NULL) {
        uint32_t pid = 0;
        if (!rf_parse_pid_name(ent->d_name, &pid)) continue;
        if (pids_len == pids_cap) {
            size_t ncap = pids_cap ? pids_cap * 2 : 256;
            uint32_t *np = (uint32_t *)realloc(pids, ncap * sizeof(uint32_t));
            if (!np) break;
            pids = np;
            pids_cap = ncap;
        }
        pids[pids_len++] = pid;
    }
    closedir(proc_dir);
    if (pids_len > 1) qsort(pids, pids_len, sizeof(uint32_t), rf_cmp_u32);

    int pdir_fd = open("/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (pdir_fd >= 0) {
        for (size_t pi = 0; pi < pids_len && remaining > 0; pi++) {
            uint32_t pid = pids[pi];
            char pid_str[16];
            snprintf(pid_str, sizeof(pid_str), "%u", pid);
            int pid_fd = openat(pdir_fd, pid_str, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (pid_fd < 0) continue;
            int fds_fd = openat(pid_fd, "fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (fds_fd < 0) {
                close(pid_fd);
                continue;
            }
            DIR *fds_dir = fdopendir(fds_fd);
            if (!fds_dir) {
                close(fds_fd);
                close(pid_fd);
                continue;
            }
            int comm_loaded = 0;
            char comm_buf[256];
            comm_buf[0] = '\0';
            struct dirent *fe;
            while (remaining > 0 && (fe = readdir(fds_dir)) != NULL) {
                if (fe->d_name[0] == '.') continue;
                char linkbuf[128];
                ssize_t lsz = readlinkat(fds_fd, fe->d_name, linkbuf, sizeof(linkbuf) - 1);
                if (lsz <= 0) continue;
                uint64_t inode = 0;
                if (!rf_parse_socket_inode(linkbuf, lsz, &inode)) continue;
                uint64_t wi = 0;
                if (!rf_find_u64_sorted(wanted_sorted, n_wanted, inode, &wi)) continue;
                if (done[wi]) continue;
                if (!comm_loaded) {
                    comm_loaded = 1;
                    int cfd = openat(pid_fd, "comm", O_RDONLY | O_CLOEXEC);
                    if (cfd >= 0) {
                        ssize_t cn = read(cfd, comm_buf, sizeof(comm_buf) - 1);
                        close(cfd);
                        if (cn > 0) {
                            comm_buf[cn] = '\0';
                            while (cn > 0 && (comm_buf[cn - 1] == '\n' || comm_buf[cn - 1] == '\r' ||
                                              comm_buf[cn - 1] == ' ' || comm_buf[cn - 1] == '\t')) {
                                comm_buf[--cn] = '\0';
                            }
                        }
                    }
                }
                free(names[wi]);
                names[wi] = strdup(comm_buf);
                out_pids[wi] = pid;
                if (pid != 1U) {
                    done[wi] = 1;
                    remaining--;
                }
            }
            closedir(fds_dir);
            close(pid_fd);
        }
        close(pdir_fd);
    }
    free(pids);

    rf_buf_t out = { NULL, 0, 0 };
    for (uint64_t i = 0; i < n_wanted; i++) {
        const char *s = names[i] ? names[i] : "";
        size_t slen = strlen(s);
        if (rf_buf_append(&out, (const uint8_t *)s, slen + 1) != 0) {
            free(out.data);
            for (uint64_t j = 0; j < n_wanted; j++) free(names[j]);
            free(names); free(done);
            return -1;
        }
    }
    for (uint64_t i = 0; i < n_wanted; i++) free(names[i]);
    free(names);
    free(done);
    *out_names_len = (uint64_t)out.len;
    *out_names_handle = rf_buf_pack_handle(&out);
    return 0;
}

/*
 * Applies the same syscall, address-family, namespace, and personality limits
 * as recfirewall.service when running without systemd (OpenRC).
 */
int32_t rf_harden_in_process(void) {
#if defined(__x86_64__)
    const uint32_t namespaces = (uint32_t)(
        CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS |
        CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET
    );
    static const long refused[] = {
        SYS_io_uring_setup,
        SYS_io_uring_enter,
        SYS_io_uring_register,
        SYS_unshare,
        SYS_setns,
        SYS_mount,
        SYS_umount2,
        SYS_pivot_root,
        SYS_chroot,
        SYS_ptrace,
        SYS_bpf,
        SYS_kexec_load,
        SYS_kexec_file_load,
        SYS_init_module,
        SYS_finit_module,
        SYS_delete_module,
        SYS_perf_event_open,
        SYS_userfaultfd,
        SYS_add_key,
        SYS_request_key,
        SYS_keyctl,
    };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) != 0) {
        return -1;
    }
    struct sock_filter rules[128];
    size_t n = 0;
    rules[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, arch));
    rules[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0);
    rules[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
    rules[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr));
    rules[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0, 1);
    rules[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
    rules[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_clone3, 0, 1);
    rules[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS);
    rules[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_clone, 0, 4);
    rules[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[0]));
    rules[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, namespaces, 0, 1);
    rules[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
    rules[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    rules[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_socket, 0, 5);
    rules[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[0]));
    rules[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_NETLINK, 2, 0);
    rules[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 1, 0);
    rules[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EAFNOSUPPORT);
    rules[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    rules[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_personality, 0, 4);
    rules[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[0]));
    rules[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0xffffffffU, 1, 0);
    rules[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
    rules[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        rules[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)refused[i], 0, 1);
        rules[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
    }
    rules[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    struct sock_fprog prog = { .len = (unsigned short)n, .filter = rules };
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0UL, 0UL) != 0) {
        return -1;
    }
#endif
    return 0;
}
