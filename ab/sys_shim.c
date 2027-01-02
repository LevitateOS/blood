/* Thin Linux syscall/ABI shim for blood/ab (rab_*).
 * Zero business logic; only syscalls, dynamic heap capture buffers,
 * EINTR retry loops, O_CLOEXEC exec-error pipes, flock, openat2, xattrs,
 * termios, inotify, mounts, and streaming subprocess I/O.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <emmintrin.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/mount.h>
#include <linux/openat2.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#ifndef CLOSE_RANGE_CLOEXEC
#define CLOSE_RANGE_CLOEXEC (1U << 2)
#endif
#ifndef SYS_close_range
#define SYS_close_range 436
#endif
#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#ifndef SYS_mount_setattr
#define SYS_mount_setattr 442
#endif
#ifndef SYS_ioprio_set
#define SYS_ioprio_set 251
#endif
#ifndef BLKROSET
#define BLKROSET _IO(0x12, 93)
#endif
#ifndef BLKROGET
#define BLKROGET _IO(0x12, 94)
#endif
#ifndef RAMFS_MAGIC
#define RAMFS_MAGIC 0x858458f6
#endif
#ifndef TMPFS_MAGIC
#define TMPFS_MAGIC 0x01021994
#endif
#ifndef MSDOS_SUPER_MAGIC
#define MSDOS_SUPER_MAGIC 0x4d44
#endif
#ifndef FALLOC_FL_KEEP_SIZE
#define FALLOC_FL_KEEP_SIZE 0x01
#endif
#ifndef FALLOC_FL_PUNCH_HOLE
#define FALLOC_FL_PUNCH_HOLE 0x02
#endif
#ifndef MS_PRIVATE
#define MS_PRIVATE (1UL << 18)
#endif
#ifndef MS_REC
#define MS_REC 16384
#endif
#ifndef MNT_DETACH
#define MNT_DETACH 2
#endif
#ifndef MOUNT_ATTR_NOATIME
#define MOUNT_ATTR_NOATIME 0x00000010
#endif
#ifndef MOUNT_ATTR__ATIME
#define MOUNT_ATTR__ATIME 0x00000070
#endif

/* ---- Dynamic heap buffer pool ---- */

typedef struct {
    uint8_t *data;
    uint64_t len;
    int used;
} RabBuf;

#define RAB_MAX_BUFS 256
static RabBuf g_bufs[RAB_MAX_BUFS];
static pthread_mutex_t g_bufs_mu = PTHREAD_MUTEX_INITIALIZER;

static int32_t rab_buf_alloc_take(uint8_t *data, uint64_t len) {
    pthread_mutex_lock(&g_bufs_mu);
    for (int i = 0; i < RAB_MAX_BUFS; i++) {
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

uint64_t rab_buf_len(int32_t slot) {
    if (slot < 0 || slot >= RAB_MAX_BUFS) return 0;
    pthread_mutex_lock(&g_bufs_mu);
    uint64_t n = g_bufs[slot].used ? g_bufs[slot].len : 0;
    pthread_mutex_unlock(&g_bufs_mu);
    return n;
}

int64_t rab_buf_copy_slice(int32_t slot, uint64_t off, uint8_t *dst, uint64_t cap) {
    if (slot < 0 || slot >= RAB_MAX_BUFS || !dst) return -EINVAL;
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

void rab_buf_free(int32_t slot) {
    if (slot < 0 || slot >= RAB_MAX_BUFS) return;
    pthread_mutex_lock(&g_bufs_mu);
    if (g_bufs[slot].used) {
        free(g_bufs[slot].data);
        g_bufs[slot].data = NULL;
        g_bufs[slot].len = 0;
        g_bufs[slot].used = 0;
    }
    pthread_mutex_unlock(&g_bufs_mu);
}

void rab_buf_free_zero(int32_t slot) {
    if (slot < 0 || slot >= RAB_MAX_BUFS) return;
    pthread_mutex_lock(&g_bufs_mu);
    if (g_bufs[slot].used) {
        if (g_bufs[slot].data && g_bufs[slot].len > 0) {
            explicit_bzero(g_bufs[slot].data, (size_t)g_bufs[slot].len);
        }
        free(g_bufs[slot].data);
        g_bufs[slot].data = NULL;
        g_bufs[slot].len = 0;
        g_bufs[slot].used = 0;
    }
    pthread_mutex_unlock(&g_bufs_mu);
}

static int rab_append(uint8_t **buf, uint64_t *len, uint64_t *cap, const uint8_t *src, size_t n) {
    if (n == 0) return 0;
    if ((uint64_t)n > UINT64_MAX - *len) return -ENOMEM;
    uint64_t need = *len + (uint64_t)n;
    if ((uint64_t)n > *cap - *len) {
        uint64_t ncap = (*cap == 0) ? 4096 : *cap;
        while (ncap < need) {
            if (ncap > (UINT64_MAX / 2)) {
                ncap = need;
                break;
            }
            ncap *= 2;
        }
        uint8_t *p = (uint8_t *)realloc(*buf, (size_t)ncap);
        if (!p) return -ENOMEM;
        *buf = p;
        *cap = ncap;
    }
    memcpy(*buf + *len, src, n);
    *len = need;
    return 0;
}

/* ---- Skipping JSON (receipt.blood) ----
 * What is not wanted of Recipe's receipt, which is megabytes of file lists, is
 * checked and passed over as serde's IgnoredAny does it. Each function takes an
 * index into `p` and returns the one after what it read, 0 when malformed. */

static uint64_t js_space(const uint8_t *p, uint64_t len, uint64_t i) {
    while (i < len && (p[i] == ' ' || p[i] == '\n' || p[i] == '\t' || p[i] == '\r')) i++;
    return i;
}

/* The first quote, backslash or control character from `i` on, or `len`;
 * sixteen bytes at a time. */
static uint64_t js_plain(const uint8_t *p, uint64_t len, uint64_t i) {
    const __m128i quote = _mm_set1_epi8('"'), slash = _mm_set1_epi8('\\'), ctl = _mm_set1_epi8(31);
    for (; i + 16 <= len; i += 16) {
        __m128i v = _mm_loadu_si128((const __m128i *)(p + i));
        __m128i hit = _mm_or_si128(_mm_or_si128(_mm_cmpeq_epi8(v, quote), _mm_cmpeq_epi8(v, slash)),
                                   _mm_cmpeq_epi8(_mm_min_epu8(v, ctl), v));
        int bits = _mm_movemask_epi8(hit);
        if (bits) return i + (uint64_t)__builtin_ctz((unsigned)bits);
    }
    while (i < len && p[i] != '"' && p[i] != '\\' && p[i] >= 32) i++;
    return i;
}

static uint64_t js_string(const uint8_t *p, uint64_t len, uint64_t i) {
    if (i >= len || p[i] != '"') return 0;
    i++;
    for (;;) {
        i = js_plain(p, len, i);
        if (i >= len || p[i] < 32) return 0;
        if (p[i] == '"') return i + 1;
        if (++i >= len) return 0;
        uint8_t e = p[i++];
        if (e == 'u') { /* surrogates need no partner in what is skipped */
            if (len - i < 4) return 0;
            for (int k = 0; k < 4; k++)
                if (!isxdigit(p[i++])) return 0;
        } else if (e == 0 || !strchr("\"\\/bfnrt", e)) {
            return 0;
        }
    }
}

/* A member's key and colon. */
static uint64_t js_key(const uint8_t *p, uint64_t len, uint64_t i) {
    i = js_string(p, len, i);
    if (!i) return 0;
    i = js_space(p, len, i);
    return i < len && p[i] == ':' ? i + 1 : 0;
}

static uint64_t js_digits(const uint8_t *p, uint64_t len, uint64_t i) {
    uint64_t from = i;
    while (i < len && p[i] >= '0' && p[i] <= '9') i++;
    return i > from ? i : 0;
}

static uint64_t js_number(const uint8_t *p, uint64_t len, uint64_t i) {
    if (i < len && p[i] == '-') i++;
    i = i < len && p[i] == '0' ? i + 1 : js_digits(p, len, i);
    if (i && i < len && p[i] == '.') i = js_digits(p, len, i + 1);
    if (i && i < len && (p[i] == 'e' || p[i] == 'E')) {
        i++;
        if (i < len && (p[i] == '+' || p[i] == '-')) i++;
        i = js_digits(p, len, i);
    }
    return i;
}

/* Past any one value, however deeply nested: the closing bytes of what is open
 * are kept on the heap. -1 when malformed. */
int64_t rab_json_skip(const uint8_t *p, uint64_t len, uint64_t i) {
    uint8_t *open = NULL;
    uint64_t depth = 0, cap = 0;
    int64_t end = -1;
    for (;;) {
        i = js_space(p, len, i);
        if (i >= len) goto done;
        uint8_t c = p[i];
        if (c == '[' || c == '{') {
            uint8_t close = c == '[' ? ']' : '}';
            i = js_space(p, len, i + 1);
            if (i >= len) goto done;
            if (p[i] != close) {
                if (rab_append(&open, &depth, &cap, &close, 1) < 0) goto done;
                if (close == '}' && !(i = js_key(p, len, i))) goto done;
                continue;
            }
            i++;
        } else if (c == '"') {
            i = js_string(p, len, i);
        } else if (c == '-' || (c >= '0' && c <= '9')) {
            i = js_number(p, len, i);
        } else if (len - i >= 4 && (!memcmp(p + i, "null", 4) || !memcmp(p + i, "true", 4))) {
            i += 4;
        } else if (len - i >= 5 && !memcmp(p + i, "false", 5)) {
            i += 5;
        } else {
            goto done;
        }
        if (!i) goto done;
        /* A value ended: close what ends here, then go to the next one. */
        for (;;) {
            if (depth == 0) {
                end = (int64_t)i;
                goto done;
            }
            uint8_t close = open[depth - 1];
            i = js_space(p, len, i);
            if (i >= len) goto done;
            if (p[i] == close) {
                depth--;
                i++;
                continue;
            }
            if (p[i] != ',') goto done;
            i++;
            if (close == '}' && !(i = js_key(p, len, js_space(p, len, i)))) goto done;
            break;
        }
    }
done:
    free(open);
    return end;
}

/* ---- Basic process / time / errno ---- */

uint32_t rab_geteuid(void) { return (uint32_t)geteuid(); }
int32_t rab_getpid(void) { return (int32_t)getpid(); }
int32_t rab_getppid(void) { return (int32_t)getppid(); }
int32_t rab_errno(void) { return errno; }

int32_t rab_errno_msg(int32_t code, uint8_t *buf, uint64_t cap) {
    if (!buf || cap == 0) return 0;
    const char *s = strerror(code < 0 ? -code : code);
    if (!s) s = "unknown error";
    size_t n = strlen(s);
    if (n > cap) n = (size_t)cap;
    memcpy(buf, s, n);
    return (int32_t)n;
}

void rab_sleep_ms(uint32_t ms) {
    struct timespec req;
    req.tv_sec = ms / 1000U;
    req.tv_nsec = (long)(ms % 1000U) * 1000000L;
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {}
}

void rab_sleep_us(uint32_t us) {
    struct timespec req;
    req.tv_sec = us / 1000000U;
    req.tv_nsec = (long)(us % 1000000U) * 1000L;
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {}
}

uint64_t rab_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

int64_t rab_now_unix_secs(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec;
}

int32_t rab_localtime_hms(int64_t unix_secs, int32_t *out3) {
    if (!out3) return -EINVAL;
    time_t t = (time_t)unix_secs;
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    if (!localtime_r(&t, &tm)) return -EINVAL;
    out3[0] = (int32_t)tm.tm_hour;
    out3[1] = (int32_t)tm.tm_min;
    out3[2] = (int32_t)tm.tm_sec;
    return 0;
}

void rab_step_back(void) {
    (void)setpriority(PRIO_PROCESS, 0, 19);
    (void)syscall(SYS_ioprio_set, 1 /* IOPRIO_WHO_PROCESS */, 0, 3 << 13 /* IOPRIO_IDLE */);
}

int32_t rab_random_bytes(uint8_t *buf, uint64_t len) {
    if (!buf) return -EINVAL;
    uint64_t done = 0;
    while (done < len) {
        ssize_t n = getrandom(buf + done, (size_t)(len - done), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == ENOSYS) break;
            return -errno;
        }
        done += (uint64_t)n;
    }
    if (done == len) return 0;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    while (done < len) {
        ssize_t n = read(fd, buf + done, (size_t)(len - done));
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
        done += (uint64_t)n;
    }
    close(fd);
    return 0;
}

/* ---- Stop latch & signal handling ---- */

static volatile sig_atomic_t g_stopped = 0;
static volatile sig_atomic_t g_child_pid = 0;
static int g_stdin_armed = 0;
static pthread_mutex_t g_stop_mu = PTHREAD_MUTEX_INITIALIZER;

static void rab_latch_stop(void) {
    g_stopped = 1;
    pid_t pid = (pid_t)g_child_pid;
    if (pid > 0) {
        (void)kill(pid, SIGTERM);
    }
}

static void rab_stop_handler(int sig) {
    (void)sig;
    rab_latch_stop();
}

void rab_signal_install_stop(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = rab_stop_handler;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
}

static void *rab_stdin_watcher(void *arg) {
    (void)arg;
    uint8_t buf[256];
    for (;;) {
        ssize_t n = read(0, buf, sizeof(buf));
        if (n == 0) break;
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
    }
    rab_latch_stop();
    return NULL;
}

void rab_stop_arm_stdin(void) {
    pthread_mutex_lock(&g_stop_mu);
    if (g_stdin_armed) {
        pthread_mutex_unlock(&g_stop_mu);
        return;
    }
    g_stdin_armed = 1;
    pthread_mutex_unlock(&g_stop_mu);
    rab_signal_install_stop();
    pthread_t th;
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) == 0) {
        (void)pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        (void)pthread_create(&th, &attr, rab_stdin_watcher, NULL);
        (void)pthread_attr_destroy(&attr);
    }
}

int32_t rab_stop_is_armed(void) {
    int armed;
    pthread_mutex_lock(&g_stop_mu);
    armed = g_stdin_armed;
    pthread_mutex_unlock(&g_stop_mu);
    return armed ? 1 : 0;
}

int32_t rab_stop_requested(void) { return g_stopped ? 1 : 0; }
void rab_stop_set(void) { rab_latch_stop(); }
void rab_stop_set_child(int32_t pid) { g_child_pid = (sig_atomic_t)pid; }

/* ---- systemd-inhibit guard for recab update ---- */

static pid_t g_inhibit_pid = -1;
static int g_inhibit_fd = -1;

void rab_inhibit_stop(void) {
    if (g_inhibit_fd >= 0) {
        close(g_inhibit_fd);
        g_inhibit_fd = -1;
    }
    if (g_inhibit_pid > 0) {
        kill(g_inhibit_pid, SIGKILL);
        int status = 0;
        while (waitpid(g_inhibit_pid, &status, 0) < 0 && errno == EINTR) {}
        g_inhibit_pid = -1;
    }
}

void rab_inhibit_start(const char *why) {
    rab_inhibit_stop();
    if (access("/run/systemd/system", F_OK) != 0) return;
    int pfd[2];
    if (pipe2(pfd, O_CLOEXEC) != 0) return;
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return;
    }
    if (pid == 0) {
        dup2(pfd[0], STDIN_FILENO);
        int devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) close(devnull);
        }
        close(pfd[0]);
        close(pfd[1]);
        char why_arg[512];
        snprintf(why_arg, sizeof(why_arg), "--why=%s", why ? why : "Updating root");
        char *argv[] = {
            "systemd-inhibit",
            "--what=shutdown:sleep:idle",
            "--who=recab",
            why_arg,
            "--mode=block",
            "cat",
            NULL
        };
        execvp("systemd-inhibit", argv);
        _exit(127);
    }
    close(pfd[0]);
    g_inhibit_pid = pid;
    g_inhibit_fd = pfd[1];
}

/* ---- Health assessment cancel signals & self-pipe ---- */

static volatile sig_atomic_t g_assess_cancelled = 0;
static int g_assess_pipe[2] = {-1, -1};
static struct sigaction g_assess_old[3];
static int g_assess_saved = 0;
static const int g_assess_sigs[3] = {SIGTERM, SIGINT, SIGHUP};

static void rab_assess_handler(int sig) {
    (void)sig;
    g_assess_cancelled = 1;
    int fd = g_assess_pipe[1];
    if (fd >= 0) {
        uint8_t b = 1;
        ssize_t r = write(fd, &b, 1);
        (void)r;
    }
}

int32_t rab_assess_sig_init(void) {
    g_assess_cancelled = 0;
    if (g_assess_pipe[0] >= 0) close(g_assess_pipe[0]);
    if (g_assess_pipe[1] >= 0) close(g_assess_pipe[1]);
    g_assess_pipe[0] = -1;
    g_assess_pipe[1] = -1;
    if (pipe2(g_assess_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        return -errno;
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = rab_assess_handler;
    sigemptyset(&sa.sa_mask);
    g_assess_saved = 1;
    for (int i = 0; i < 3; i++) {
        if (sigaction(g_assess_sigs[i], &sa, &g_assess_old[i]) != 0) {
            int e = errno;
            for (int j = 0; j < i; j++) {
                (void)sigaction(g_assess_sigs[j], &g_assess_old[j], NULL);
            }
            g_assess_saved = 0;
            close(g_assess_pipe[0]);
            close(g_assess_pipe[1]);
            g_assess_pipe[0] = -1;
            g_assess_pipe[1] = -1;
            return -e;
        }
    }
    return 0;
}

void rab_assess_sig_restore(void) {
    if (g_assess_saved) {
        for (int i = 0; i < 3; i++) {
            (void)sigaction(g_assess_sigs[i], &g_assess_old[i], NULL);
        }
        g_assess_saved = 0;
    }
    if (g_assess_pipe[0] >= 0) { close(g_assess_pipe[0]); g_assess_pipe[0] = -1; }
    if (g_assess_pipe[1] >= 0) { close(g_assess_pipe[1]); g_assess_pipe[1] = -1; }
}

int32_t rab_assess_cancelled(void) { return g_assess_cancelled ? 1 : 0; }
int32_t rab_assess_cancel_fd(void) { return g_assess_pipe[0]; }

/* ---- Exec error pipe helpers ---- */

static void rab_send_exec_err(int fd, int err) {
    ssize_t r;
    do { r = write(fd, &err, sizeof(err)); } while (r < 0 && errno == EINTR);
}

static int rab_recv_exec_err(int fd, int *out_err) {
    size_t got = 0;
    uint8_t *p = (uint8_t *)out_err;
    while (got < sizeof(*out_err)) {
        ssize_t r = read(fd, p + got, sizeof(*out_err) - got);
        if (r == 0) return (got == 0) ? 0 : -EIO;
        if (r < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        got += (size_t)r;
    }
    return 1;
}

static int32_t rab_decode_status(int st) {
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    if (WIFSIGNALED(st)) return 128 + WTERMSIG(st);
    return 1;
}

/* Unpack NUL-delimited buffer of `count` strings into a malloc'd NULL-terminated argv array. */
static char **rab_unpack_strs(const uint8_t *buf, uint64_t len, uint64_t count, const char *argv0) {
    if (count > 0 && !buf) return NULL;
    uint64_t extra = argv0 ? 1 : 0;
    char **arr = (char **)calloc((size_t)(count + extra + 1), sizeof(char *));
    if (!arr) return NULL;
    uint64_t idx = 0;
    if (argv0) {
        arr[idx] = strdup(argv0);
        if (!arr[idx]) { free(arr); return NULL; }
        idx++;
    }
    uint64_t off = 0;
    for (uint64_t i = 0; i < count; i++) {
        if (off >= len) {
            for (uint64_t j = 0; j < idx; j++) free(arr[j]);
            free(arr);
            return NULL;
        }
        uint64_t start = off;
        while (off < len && buf[off] != 0) off++;
        if (off >= len) {
            for (uint64_t j = 0; j < idx; j++) free(arr[j]);
            free(arr);
            return NULL;
        }
        size_t slen = (size_t)(off - start);
        char *s = (char *)malloc(slen + 1);
        if (!s) {
            for (uint64_t j = 0; j < idx; j++) free(arr[j]);
            free(arr);
            return NULL;
        }
        if (slen > 0) memcpy(s, buf + start, slen);
        s[slen] = '\0';
        arr[idx++] = s;
        off++;
    }
    arr[idx] = NULL;
    return arr;
}

static void rab_free_strv(char **arr) {
    if (!arr) return;
    for (size_t i = 0; arr[i]; i++) free(arr[i]);
    free(arr);
}

/* Build child envp pre-fork so the child never calls async-signal-unsafe setenv/unsetenv. */
static char **rab_build_envp(int remove_lock_env, int set_lock_fd_9) {
    size_t count = 0;
    if (environ) {
        while (environ[count]) count++;
    }
    char **envp = (char **)calloc(count + 2, sizeof(char *));
    if (!envp) return NULL;
    size_t out = 0;
    for (size_t i = 0; i < count; i++) {
        const char *e = environ[i];
        if ((remove_lock_env || set_lock_fd_9) && strncmp(e, "RECAB_LOCK_FD=", 14) == 0) {
            continue;
        }
        envp[out] = strdup(e);
        if (!envp[out]) {
            rab_free_strv(envp);
            return NULL;
        }
        out++;
    }
    if (set_lock_fd_9) {
        envp[out] = strdup("RECAB_LOCK_FD=9");
        if (!envp[out]) {
            rab_free_strv(envp);
            return NULL;
        }
        out++;
    }
    envp[out] = NULL;
    return envp;
}

/* Duplicate lock fd to fd 9 (clearing CLOEXEC). Guards exec_pipe_w if it happens to be fd 9. */
static int rab_child_pass_lock(int32_t lock_fd, int *exec_pipe_w) {
    if (lock_fd < 0) return 0;
    const int target_fd = 9;
    if (exec_pipe_w && *exec_pipe_w == target_fd) {
        int moved = fcntl(*exec_pipe_w, F_DUPFD_CLOEXEC, 10);
        if (moved < 0) return -errno;
        close(*exec_pipe_w);
        *exec_pipe_w = moved;
    }
    if (lock_fd != target_fd) {
        if (dup2(lock_fd, target_fd) < 0) return -errno;
    }
    int flags = fcntl(target_fd, F_GETFD);
    if (flags < 0 || fcntl(target_fd, F_SETFD, flags & ~FD_CLOEXEC) < 0) return -errno;
    return 0;
}

/* Thread-safe write to a pipe suppressing SIGPIPE. */
static ssize_t rab_write_nosigpipe(int fd, const uint8_t *buf, size_t len) {
    sigset_t set, oldset;
    sigemptyset(&set);
    sigaddset(&set, SIGPIPE);
    int masked = (pthread_sigmask(SIG_BLOCK, &set, &oldset) == 0);
    int was_pending = 0;
    if (masked) {
        sigset_t pend;
        sigemptyset(&pend);
        if (sigpending(&pend) == 0 && sigismember(&pend, SIGPIPE) == 1) {
            was_pending = 1;
        }
    }
    ssize_t w = write(fd, buf, len);
    int saved_err = errno;
    if (masked) {
        if (!was_pending && w < 0 && saved_err == EPIPE) {
            struct timespec zero = {0, 0};
            while (sigtimedwait(&set, NULL, &zero) < 0 && errno == EINTR) {}
        }
        (void)pthread_sigmask(SIG_SETMASK, &oldset, NULL);
    }
    errno = saved_err;
    return w;
}

/* out_meta5: [0]=stdout_slot, [1]=stdout_len, [2]=stderr_slot, [3]=stderr_len, [4]=child_status_or_flags
 * flags:
 *   bit 0: has_stdin
 *   bit 1: stream_stderr (also write stderr to parent stderr)
 *   bit 2: stop_track (record child pid in g_child_pid)
 *   bit 3: remove_lock_env (unsetenv RECAB_LOCK_FD)
 *   bit 4: new_pgrp_pdeath (setpgid(0,0) + PR_SET_PDEATHSIG(SIGKILL), check g_assess_cancelled)
 *   bit 5: stdin_null
 *   bit 6: inherit_stderr
 * Returns:
 *   >= 0: decoded exit code (or signal+128)
 *   -ETIMEDOUT: timeout exceeded
 *   -ECANCELED: assessment cancel pipe fired
 *   < 0: -errno for spawn/fork failure
 */
int32_t rab_exec_capture_dyn(
    const char *exe,
    const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
    const uint8_t *stdin_buf, uint64_t stdin_len,
    int32_t pass_lock_fd,
    int32_t timeout_ms,
    int32_t flags,
    uint64_t *out_meta5
) {
    if (!exe || !out_meta5) return -EINVAL;
    memset(out_meta5, 0, 5 * sizeof(uint64_t));
    int has_stdin = (flags & 1) != 0;
    int stream_stderr = (flags & 2) != 0;
    int stop_track = (flags & 4) != 0;
    int remove_lock_env = (flags & 8) != 0;
    int new_pgrp = (flags & 16) != 0;
    int stdin_null = (flags & 32) != 0;
    int inherit_stderr = (flags & 64) != 0;

    char **argv = rab_unpack_strs(args_buf, args_len, args_n, exe);
    if (!argv) return -ENOMEM;
    char **envp = rab_build_envp(remove_lock_env, pass_lock_fd >= 0);
    if (!envp) { rab_free_strv(argv); return -ENOMEM; }

    int in_pipe[2] = {-1, -1};
    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    int exec_pipe[2] = {-1, -1};

    if (pipe2(out_pipe, O_CLOEXEC | O_NONBLOCK) != 0) { int e = errno; rab_free_strv(argv); rab_free_strv(envp); return -e; }
    if (!inherit_stderr) {
        if (pipe2(err_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
            int e = errno;
            close(out_pipe[0]); close(out_pipe[1]);
            rab_free_strv(argv);
            rab_free_strv(envp);
            return -e;
        }
    }
    if (pipe2(exec_pipe, O_CLOEXEC) != 0) {
        int e = errno;
        close(out_pipe[0]); close(out_pipe[1]);
        if (err_pipe[0] >= 0) { close(err_pipe[0]); close(err_pipe[1]); }
        rab_free_strv(argv);
        rab_free_strv(envp);
        return -e;
    }
    if (has_stdin && pipe2(in_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        int e = errno;
        close(out_pipe[0]); close(out_pipe[1]);
        if (err_pipe[0] >= 0) { close(err_pipe[0]); close(err_pipe[1]); }
        close(exec_pipe[0]); close(exec_pipe[1]);
        rab_free_strv(argv);
        rab_free_strv(envp);
        return -e;
    }

    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(out_pipe[0]); close(out_pipe[1]);
        if (err_pipe[0] >= 0) { close(err_pipe[0]); close(err_pipe[1]); }
        close(exec_pipe[0]); close(exec_pipe[1]);
        if (in_pipe[0] >= 0) { close(in_pipe[0]); close(in_pipe[1]); }
        rab_free_strv(argv);
        rab_free_strv(envp);
        return -e;
    }

    if (pid == 0) {
        /* Child */
        close(exec_pipe[0]);
        close(out_pipe[0]);
        if (err_pipe[0] >= 0) close(err_pipe[0]);
        if (in_pipe[1] >= 0) close(in_pipe[1]);

        if (new_pgrp) {
            if (setpgid(0, 0) != 0 || prctl(PR_SET_PDEATHSIG, SIGKILL) != 0) {
                rab_send_exec_err(exec_pipe[1], errno);
                _exit(127);
            }
        }
        /* Clear O_NONBLOCK on child stdout/stderr/stdin */
        int fl = fcntl(out_pipe[1], F_GETFL);
        if (fl >= 0) (void)fcntl(out_pipe[1], F_SETFL, fl & ~O_NONBLOCK);
        if (dup2(out_pipe[1], 1) < 0) { rab_send_exec_err(exec_pipe[1], errno); _exit(127); }
        close(out_pipe[1]);

        if (!inherit_stderr) {
            fl = fcntl(err_pipe[1], F_GETFL);
            if (fl >= 0) (void)fcntl(err_pipe[1], F_SETFL, fl & ~O_NONBLOCK);
            if (dup2(err_pipe[1], 2) < 0) { rab_send_exec_err(exec_pipe[1], errno); _exit(127); }
            close(err_pipe[1]);
        }

        if (has_stdin) {
            fl = fcntl(in_pipe[0], F_GETFL);
            if (fl >= 0) (void)fcntl(in_pipe[0], F_SETFL, fl & ~O_NONBLOCK);
            if (dup2(in_pipe[0], 0) < 0) { rab_send_exec_err(exec_pipe[1], errno); _exit(127); }
            close(in_pipe[0]);
        } else if (stdin_null) {
            int nfd = open("/dev/null", O_RDONLY);
            if (nfd >= 0) {
                (void)dup2(nfd, 0);
                if (nfd > 0) close(nfd);
            }
        }

        if (pass_lock_fd >= 0) {
            int lrc = rab_child_pass_lock(pass_lock_fd, &exec_pipe[1]);
            if (lrc < 0) { rab_send_exec_err(exec_pipe[1], -lrc); _exit(127); }
        }

        execvpe(exe, argv, envp);
        rab_send_exec_err(exec_pipe[1], errno);
        _exit(127);
    }

    /* Parent */
    rab_free_strv(argv);
    rab_free_strv(envp);
    close(exec_pipe[1]);
    close(out_pipe[1]);
    if (err_pipe[1] >= 0) close(err_pipe[1]);
    if (in_pipe[0] >= 0) close(in_pipe[0]);

    int exec_err = 0;
    int er = rab_recv_exec_err(exec_pipe[0], &exec_err);
    close(exec_pipe[0]);
    if (er > 0) {
        close(out_pipe[0]);
        if (err_pipe[0] >= 0) close(err_pipe[0]);
        if (in_pipe[1] >= 0) close(in_pipe[1]);
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        return -(exec_err > 0 ? exec_err : ENOENT);
    }

    if (stop_track) {
        g_child_pid = (sig_atomic_t)pid;
        if (g_stopped) (void)kill(pid, SIGTERM);
    }

    uint64_t in_off = 0;
    int in_closed = !(has_stdin && in_pipe[1] >= 0);
    if (!in_closed && (!stdin_buf || stdin_len == 0)) {
        close(in_pipe[1]);
        in_pipe[1] = -1;
        in_closed = 1;
    }

    uint8_t *o_buf = NULL, *e_buf = NULL;
    uint64_t o_len = 0, o_cap = 0, e_len = 0, e_cap = 0;
    int o_closed = 0, e_closed = (inherit_stderr ? 1 : 0);
    int waited = 0, status = 0;
    int timed_out = 0, cancelled = 0;
    uint64_t deadline_ms = (timeout_ms > 0) ? (rab_mono_ms() + (uint64_t)timeout_ms) : 0;

    while (!o_closed || !e_closed || !in_closed || !waited) {
        if (new_pgrp && g_assess_cancelled) {
            cancelled = 1;
            break;
        }
        if (deadline_ms > 0 && rab_mono_ms() >= deadline_ms) {
            timed_out = 1;
            break;
        }

        if (!in_closed) {
            while (in_off < stdin_len) {
                ssize_t w = rab_write_nosigpipe(in_pipe[1], stdin_buf + in_off, (size_t)(stdin_len - in_off));
                if (w > 0) {
                    in_off += (uint64_t)w;
                } else if (w == 0) {
                    close(in_pipe[1]); in_pipe[1] = -1; in_closed = 1;
                    break;
                } else if (errno == EINTR) {
                    continue;
                } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                } else {
                    /* EPIPE or other write error */
                    close(in_pipe[1]); in_pipe[1] = -1; in_closed = 1;
                    break;
                }
            }
            if (!in_closed && in_off >= stdin_len) {
                close(in_pipe[1]); in_pipe[1] = -1; in_closed = 1;
            }
        }

        uint8_t tmp[8192];
        if (!o_closed) {
            for (int k = 0; k < 16; k++) {
                ssize_t n = read(out_pipe[0], tmp, sizeof(tmp));
                if (n > 0) {
                    if (rab_append(&o_buf, &o_len, &o_cap, tmp, (size_t)n) < 0) {
                        timed_out = -ENOMEM;
                        break;
                    }
                } else if (n == 0) {
                    o_closed = 1;
                    break;
                } else if (errno == EINTR) {
                    continue;
                } else {
                    break;
                }
            }
        }
        if (!e_closed && timed_out == 0) {
            for (int k = 0; k < 16; k++) {
                ssize_t n = read(err_pipe[0], tmp, sizeof(tmp));
                if (n > 0) {
                    if (stream_stderr) {
                        size_t wo = 0;
                        while (wo < (size_t)n) {
                            ssize_t wr = write(2, tmp + wo, (size_t)n - wo);
                            if (wr < 0) { if (errno == EINTR) continue; break; }
                            if (wr == 0) break;
                            wo += (size_t)wr;
                        }
                    }
                    if (rab_append(&e_buf, &e_len, &e_cap, tmp, (size_t)n) < 0) {
                        timed_out = -ENOMEM;
                        break;
                    }
                } else if (n == 0) {
                    e_closed = 1;
                    break;
                } else if (errno == EINTR) {
                    continue;
                } else {
                    break;
                }
            }
        }
        if (timed_out < 0) break;

        if (!waited) {
            pid_t w = waitpid(pid, &status, WNOHANG);
            if (w == pid) waited = 1;
            else if (w < 0 && errno != EINTR) waited = 1;
        }
        if (o_closed && e_closed && in_closed && waited) break;

        int wait_ms = (o_closed && e_closed && in_closed) ? 10 : 250;
        if (deadline_ms > 0) {
            uint64_t now = rab_mono_ms();
            if (now >= deadline_ms) { timed_out = 1; break; }
            uint64_t rem = deadline_ms - now;
            if (rem < (uint64_t)wait_ms) wait_ms = (int)rem;
            if (wait_ms < 1) wait_ms = 1;
        }
        struct pollfd pfds[4];
        pfds[0].fd = o_closed ? -1 : out_pipe[0];
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = e_closed ? -1 : err_pipe[0];
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        pfds[2].fd = new_pgrp ? g_assess_pipe[0] : -1;
        pfds[2].events = POLLIN;
        pfds[2].revents = 0;
        pfds[3].fd = in_closed ? -1 : in_pipe[1];
        pfds[3].events = POLLOUT;
        pfds[3].revents = 0;
        (void)poll(pfds, 4, wait_ms);
        if (!in_closed && (pfds[3].revents & (POLLERR | POLLHUP | POLLNVAL))) {
            close(in_pipe[1]); in_pipe[1] = -1; in_closed = 1;
        }
    }

    if (stop_track) g_child_pid = 0;
    if (in_pipe[1] >= 0) close(in_pipe[1]);
    close(out_pipe[0]);
    if (err_pipe[0] >= 0) close(err_pipe[0]);

    if (cancelled || timed_out != 0) {
        if (new_pgrp) (void)kill(-pid, SIGKILL);
        else (void)kill(pid, SIGKILL);
        if (!waited) {
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        }
        free(o_buf);
        free(e_buf);
        if (timed_out < 0) return timed_out;
        return cancelled ? -ECANCELED : -ETIMEDOUT;
    }

    if (!waited) {
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    }

    int32_t o_slot = rab_buf_alloc_take(o_buf, o_len);
    int32_t e_slot = rab_buf_alloc_take(e_buf, e_len);
    if (o_slot < 0 || e_slot < 0) {
        if (o_slot >= 0) rab_buf_free(o_slot);
        if (e_slot >= 0) rab_buf_free(e_slot);
        return -ENOMEM;
    }
    out_meta5[0] = (uint64_t)o_slot;
    out_meta5[1] = o_len;
    out_meta5[2] = (uint64_t)e_slot;
    out_meta5[3] = e_len;
    out_meta5[4] = WIFEXITED(status) ? 0ULL : 1ULL;
    return rab_decode_status(status);
}

int32_t rab_exec_status(
    const char *exe,
    const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
    int32_t pass_lock_fd,
    int32_t timeout_ms,
    int32_t quiet
) {
    if (!exe) return -EINVAL;
    char **argv = rab_unpack_strs(args_buf, args_len, args_n, exe);
    if (!argv) return -ENOMEM;
    char **envp = rab_build_envp(0, pass_lock_fd >= 0);
    if (!envp) { rab_free_strv(argv); return -ENOMEM; }
    int exec_pipe[2] = {-1, -1};
    if (pipe2(exec_pipe, O_CLOEXEC) != 0) {
        int e = errno;
        rab_free_strv(argv);
        rab_free_strv(envp);
        return -e;
    }
    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(exec_pipe[0]); close(exec_pipe[1]);
        rab_free_strv(argv);
        rab_free_strv(envp);
        return -e;
    }
    if (pid == 0) {
        close(exec_pipe[0]);
        if (quiet) {
            int nfd = open("/dev/null", O_RDWR);
            if (nfd >= 0) {
                (void)dup2(nfd, 0);
                (void)dup2(nfd, 1);
                (void)dup2(nfd, 2);
                if (nfd > 2) close(nfd);
            }
        }
        if (pass_lock_fd >= 0) {
            int lrc = rab_child_pass_lock(pass_lock_fd, &exec_pipe[1]);
            if (lrc < 0) { rab_send_exec_err(exec_pipe[1], -lrc); _exit(127); }
        }
        execvpe(exe, argv, envp);
        rab_send_exec_err(exec_pipe[1], errno);
        _exit(127);
    }
    rab_free_strv(argv);
    rab_free_strv(envp);
    close(exec_pipe[1]);
    int exec_err = 0;
    int er = rab_recv_exec_err(exec_pipe[0], &exec_err);
    close(exec_pipe[0]);
    if (er > 0) {
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        return -(exec_err > 0 ? exec_err : ENOENT);
    }
    int status = 0;
    if (timeout_ms <= 0) {
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        return rab_decode_status(status);
    }
    uint64_t deadline = rab_mono_ms() + (uint64_t)timeout_ms;
    for (;;) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) return rab_decode_status(status);
        if (w < 0 && errno != EINTR) return -errno;
        if (rab_mono_ms() >= deadline) {
            (void)kill(pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
            return -ETIMEDOUT;
        }
        rab_sleep_ms(25);
    }
}

/* ---- Streaming subprocess (line-by-line stdout or stderr) ---- */

typedef struct {
    pid_t pid;
    int fd;
    uint8_t *buf;
    uint64_t len;
    uint64_t cap;
    uint64_t pos;
    uint64_t scan_pos;
    int eof;
    int used;
} RabStream;

#define RAB_MAX_STREAMS 16
static RabStream g_streams[RAB_MAX_STREAMS];
static pthread_mutex_t g_streams_mu = PTHREAD_MUTEX_INITIALIZER;

/* which: 1 = pipe stdout (stdin=/dev/null, inherit stderr), 2 = pipe stderr (stdin=/dev/null, stdout=/dev/null) */
int32_t rab_spawn_stream(
    const char *exe,
    const uint8_t *args_buf, uint64_t args_len, uint64_t args_n,
    int32_t pass_lock_fd,
    int32_t remove_lock_env,
    int32_t which
) {
    if (!exe) return -EINVAL;
    int slot = -1;
    pthread_mutex_lock(&g_streams_mu);
    for (int i = 0; i < RAB_MAX_STREAMS; i++) {
        if (!g_streams[i].used) {
            g_streams[i].used = 1;
            slot = i;
            break;
        }
    }
    pthread_mutex_unlock(&g_streams_mu);
    if (slot < 0) return -EMFILE;

    char **argv = rab_unpack_strs(args_buf, args_len, args_n, exe);
    if (!argv) {
        pthread_mutex_lock(&g_streams_mu); g_streams[slot].used = 0; pthread_mutex_unlock(&g_streams_mu);
        return -ENOMEM;
    }
    char **envp = rab_build_envp(remove_lock_env, pass_lock_fd >= 0);
    if (!envp) {
        rab_free_strv(argv);
        pthread_mutex_lock(&g_streams_mu); g_streams[slot].used = 0; pthread_mutex_unlock(&g_streams_mu);
        return -ENOMEM;
    }
    int pfd[2] = {-1, -1};
    int exec_pipe[2] = {-1, -1};
    if (pipe2(pfd, O_CLOEXEC) != 0 || pipe2(exec_pipe, O_CLOEXEC) != 0) {
        int e = errno;
        if (pfd[0] >= 0) { close(pfd[0]); close(pfd[1]); }
        if (exec_pipe[0] >= 0) { close(exec_pipe[0]); close(exec_pipe[1]); }
        rab_free_strv(argv);
        rab_free_strv(envp);
        pthread_mutex_lock(&g_streams_mu); g_streams[slot].used = 0; pthread_mutex_unlock(&g_streams_mu);
        return -e;
    }
    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(pfd[0]); close(pfd[1]);
        close(exec_pipe[0]); close(exec_pipe[1]);
        rab_free_strv(argv);
        rab_free_strv(envp);
        pthread_mutex_lock(&g_streams_mu); g_streams[slot].used = 0; pthread_mutex_unlock(&g_streams_mu);
        return -e;
    }
    if (pid == 0) {
        close(exec_pipe[0]);
        close(pfd[0]);
        int nfd = open("/dev/null", O_RDWR);
        if (nfd >= 0) {
            (void)dup2(nfd, 0);
            if (which == 2) (void)dup2(nfd, 1);
            if (nfd > 2) close(nfd);
        }
        int dst = (which == 2) ? 2 : 1;
        if (dup2(pfd[1], dst) < 0) { rab_send_exec_err(exec_pipe[1], errno); _exit(127); }
        close(pfd[1]);
        if (pass_lock_fd >= 0) {
            int lrc = rab_child_pass_lock(pass_lock_fd, &exec_pipe[1]);
            if (lrc < 0) { rab_send_exec_err(exec_pipe[1], -lrc); _exit(127); }
        }
        execvpe(exe, argv, envp);
        rab_send_exec_err(exec_pipe[1], errno);
        _exit(127);
    }
    rab_free_strv(argv);
    rab_free_strv(envp);
    close(exec_pipe[1]);
    close(pfd[1]);
    int exec_err = 0;
    int er = rab_recv_exec_err(exec_pipe[0], &exec_err);
    close(exec_pipe[0]);
    if (er > 0) {
        close(pfd[0]);
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        pthread_mutex_lock(&g_streams_mu); g_streams[slot].used = 0; pthread_mutex_unlock(&g_streams_mu);
        return -(exec_err > 0 ? exec_err : ENOENT);
    }
    g_streams[slot].pid = pid;
    g_streams[slot].fd = pfd[0];
    g_streams[slot].buf = NULL;
    g_streams[slot].len = 0;
    g_streams[slot].cap = 0;
    g_streams[slot].pos = 0;
    g_streams[slot].scan_pos = 0;
    g_streams[slot].eof = 0;
    g_child_pid = (sig_atomic_t)pid;
    if (g_stopped) (void)kill(pid, SIGTERM);
    return slot;
}

/* Read one line (without trailing \n, \r) into a dynamic buffer slot.
 * Returns: 1 (got line, out_buf2=[slot,len]), 0 (EOF), <0 (-errno). */
int32_t rab_stream_read_line(int32_t sslot, uint64_t *out_buf2) {
    if (sslot < 0 || sslot >= RAB_MAX_STREAMS || !g_streams[sslot].used || !out_buf2) return -EINVAL;
    RabStream *s = &g_streams[sslot];
    out_buf2[0] = 0; out_buf2[1] = 0;
    for (;;) {
        if (s->scan_pos < s->pos) s->scan_pos = s->pos;
        if (s->scan_pos < s->len) {
            uint8_t *nl = (uint8_t *)memchr(s->buf + s->scan_pos, '\n', (size_t)(s->len - s->scan_pos));
            if (nl) {
                uint64_t i = (uint64_t)(nl - s->buf);
                uint64_t end = i;
                while (end > s->pos && s->buf[end - 1] == '\r') end--;
                uint64_t llen = end - s->pos;
                uint8_t *line = (uint8_t *)malloc(llen > 0 ? (size_t)llen : 1);
                if (!line) return -ENOMEM;
                if (llen > 0) memcpy(line, s->buf + s->pos, (size_t)llen);
                s->pos = i + 1;
                if (s->pos == s->len) { s->pos = 0; s->len = 0; }
                s->scan_pos = s->pos;
                int32_t bslot = rab_buf_alloc_take(line, llen);
                if (bslot < 0) return bslot;
                out_buf2[0] = (uint64_t)bslot;
                out_buf2[1] = llen;
                return 1;
            }
            s->scan_pos = s->len;
        }
        if (s->eof) {
            if (s->pos < s->len) {
                uint64_t end = s->len;
                while (end > s->pos && s->buf[end - 1] == '\r') end--;
                uint64_t llen = end - s->pos;
                uint8_t *line = (uint8_t *)malloc(llen > 0 ? (size_t)llen : 1);
                if (!line) return -ENOMEM;
                if (llen > 0) memcpy(line, s->buf + s->pos, (size_t)llen);
                s->pos = 0; s->len = 0; s->scan_pos = 0;
                int32_t bslot = rab_buf_alloc_take(line, llen);
                if (bslot < 0) return bslot;
                out_buf2[0] = (uint64_t)bslot;
                out_buf2[1] = llen;
                return 1;
            }
            return 0;
        }
        if (s->pos > 0 && s->len > s->pos) {
            uint64_t shift = s->pos;
            memmove(s->buf, s->buf + shift, (size_t)(s->len - shift));
            s->len -= shift;
            s->scan_pos = (s->scan_pos > shift) ? (s->scan_pos - shift) : 0;
            s->pos = 0;
        } else if (s->pos == s->len) {
            s->pos = 0;
            s->len = 0;
            s->scan_pos = 0;
        }
        uint8_t tmp[8192];
        ssize_t n = read(s->fd, tmp, sizeof(tmp));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) {
            s->eof = 1;
            continue;
        }
        if (rab_append(&s->buf, &s->len, &s->cap, tmp, (size_t)n) < 0) return -ENOMEM;
    }
}

int32_t rab_stream_wait(int32_t sslot) {
    if (sslot < 0 || sslot >= RAB_MAX_STREAMS || !g_streams[sslot].used) return -EINVAL;
    RabStream *s = &g_streams[sslot];
    g_child_pid = 0;
    if (s->fd >= 0) { close(s->fd); s->fd = -1; }
    int st = 0;
    while (waitpid(s->pid, &st, 0) < 0 && errno == EINTR) {}
    free(s->buf);
    s->buf = NULL; s->len = 0; s->cap = 0; s->pos = 0; s->scan_pos = 0;
    pthread_mutex_lock(&g_streams_mu); s->used = 0; pthread_mutex_unlock(&g_streams_mu);
    return rab_decode_status(st);
}

void rab_stream_kill_and_close(int32_t sslot) {
    if (sslot < 0 || sslot >= RAB_MAX_STREAMS || !g_streams[sslot].used) return;
    RabStream *s = &g_streams[sslot];
    g_child_pid = 0;
    if (s->pid > 0) (void)kill(s->pid, SIGTERM);
    if (s->fd >= 0) { close(s->fd); s->fd = -1; }
    int st = 0;
    while (waitpid(s->pid, &st, 0) < 0 && errno == EINTR) {}
    free(s->buf);
    s->buf = NULL; s->len = 0; s->cap = 0; s->pos = 0; s->scan_pos = 0;
    pthread_mutex_lock(&g_streams_mu); s->used = 0; pthread_mutex_unlock(&g_streams_mu);
}

/* ---- Stat / fd / file / directory syscalls ---- */

static void rab_pack_stat(const struct stat *st, uint64_t *out10) {
    out10[0] = (uint64_t)st->st_dev;
    out10[1] = (uint64_t)st->st_ino;
    out10[2] = (uint64_t)st->st_mode;
    out10[3] = (uint64_t)st->st_nlink;
    out10[4] = (uint64_t)st->st_uid;
    out10[5] = (uint64_t)st->st_gid;
    out10[6] = (uint64_t)st->st_rdev;
    out10[7] = (uint64_t)st->st_size;
    out10[8] = (uint64_t)st->st_mtim.tv_sec;
    out10[9] = (uint64_t)st->st_mtim.tv_nsec;
}

static void rab_pack_stat_ext(const struct stat *st, uint64_t *out13) {
    rab_pack_stat(st, out13);
    out13[10] = (uint64_t)st->st_ctim.tv_sec;
    out13[11] = (uint64_t)st->st_ctim.tv_nsec;
    out13[12] = (uint64_t)st->st_blocks;
}

int32_t rab_stat_ext(const char *path, uint64_t *out13) {
    struct stat st;
    if (stat(path, &st) != 0) return -errno;
    rab_pack_stat_ext(&st, out13);
    return 0;
}

int32_t rab_lstat_ext(const char *path, uint64_t *out13) {
    struct stat st;
    if (lstat(path, &st) != 0) return -errno;
    rab_pack_stat_ext(&st, out13);
    return 0;
}

int32_t rab_fstat_ext(int32_t fd, uint64_t *out13) {
    struct stat st;
    if (fstat(fd, &st) != 0) return -errno;
    rab_pack_stat_ext(&st, out13);
    return 0;
}

int32_t rab_fstatat_ext(int32_t dirfd, const char *name, uint64_t *out13) {
    struct stat st;
    if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) return -errno;
    rab_pack_stat_ext(&st, out13);
    return 0;
}

int32_t rab_stat_blksize(const char *path, uint64_t *out_blk) {
    struct stat st;
    if (stat(path, &st) != 0) return -errno;
    *out_blk = (uint64_t)st.st_blksize;
    return 0;
}

int32_t rab_lstat_atime(const char *path, int64_t *out2) {
    struct stat st;
    if (lstat(path, &st) != 0) return -errno;
    out2[0] = (int64_t)st.st_atim.tv_sec;
    out2[1] = (int64_t)st.st_atim.tv_nsec;
    return 0;
}

int32_t rab_statvfs_info(const char *path, uint64_t *out6) {
    struct statvfs s;
    if (statvfs(path, &s) != 0) return -errno;
    out6[0] = (uint64_t)s.f_frsize;
    out6[1] = (uint64_t)s.f_blocks;
    out6[2] = (uint64_t)s.f_bfree;
    out6[3] = (uint64_t)s.f_bavail;
    out6[4] = (uint64_t)s.f_files;
    out6[5] = (uint64_t)s.f_favail;
    return 0;
}

int32_t rab_fstatvfs_info(int32_t fd, uint64_t *out7) {
    struct statvfs s;
    if (fstatvfs(fd, &s) != 0) return -errno;
    out7[0] = (uint64_t)s.f_frsize;
    out7[1] = (uint64_t)s.f_blocks;
    out7[2] = (uint64_t)s.f_bfree;
    out7[3] = (uint64_t)s.f_bavail;
    out7[4] = (uint64_t)s.f_files;
    out7[5] = (uint64_t)s.f_ffree;
    out7[6] = (uint64_t)s.f_favail;
    return 0;
}

int32_t rab_statvfs_readonly(const char *path) {
    struct statvfs s;
    if (statvfs(path, &s) != 0) return -errno;
    return (s.f_flag & ST_RDONLY) ? 1 : 0;
}

int32_t rab_statfs_type(const char *path, uint64_t *out_type) {
    struct statfs s;
    if (statfs(path, &s) != 0) return -errno;
    *out_type = (uint64_t)s.f_type;
    return 0;
}

int32_t rab_on_memory_fs(const char *path) {
    struct statfs s;
    if (statfs(path, &s) != 0) return -1;
    return (s.f_type == TMPFS_MAGIC || s.f_type == RAMFS_MAGIC) ? 1 : 0;
}

uint32_t rab_major(uint64_t rdev) { return (uint32_t)major((dev_t)rdev); }
uint32_t rab_minor(uint64_t rdev) { return (uint32_t)minor((dev_t)rdev); }
uint64_t rab_makedev(uint32_t maj, uint32_t min) { return (uint64_t)makedev(maj, min); }

int32_t rab_open_ro(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}

int32_t rab_open_excl_ro(const char *path) {
    int fd = open(path, O_RDONLY | O_EXCL | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}

int32_t rab_open_dir_nofollow(const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}

int32_t rab_open_at_nofollow(int32_t dirfd, const char *name, int32_t flags, uint32_t mode) {
    int fd = openat(dirfd, name, flags | O_NOFOLLOW | O_CLOEXEC, (mode_t)mode);
    return fd < 0 ? -errno : fd;
}

int32_t rab_open_dir_at(int32_t dirfd, const char *name) {
    int fd = openat(dirfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}

int32_t rab_open_file_at(int32_t dirfd, const char *name) {
    int fd = openat(dirfd, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}

int32_t rab_open_write_create_new(const char *path, uint32_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, (mode_t)mode);
    return fd < 0 ? -errno : fd;
}

int32_t rab_open_rw_nofollow(const char *path, int32_t create_new, uint32_t mode) {
    int flags = O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
    if (create_new) flags |= O_CREAT | O_EXCL;
    int fd = open(path, flags, (mode_t)mode);
    return fd < 0 ? -errno : fd;
}

int32_t rab_open_lock_ex_nb(const char *path, uint64_t *out_stat13) {
    int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -errno;
    if (out_stat13) {
        struct stat st;
        if (fstat(fd, &st) != 0) { int e = errno; close(fd); return -e; }
        rab_pack_stat_ext(&st, out_stat13);
    }
    return fd;
}

int32_t rab_open_account_lock(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    return fd < 0 ? -errno : fd;
}

int32_t rab_fcntl_wrlck_nb(int32_t fd) {
    struct flock fl;
    memset(&fl, 0, sizeof(fl));
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    if (fcntl(fd, F_SETLK, &fl) == 0) return 0;
    return -errno;
}

int32_t rab_flock_ex_nb(int32_t fd) {
    if (flock(fd, LOCK_EX | LOCK_NB) == 0) return 0;
    return -errno;
}

int32_t rab_set_cloexec(int32_t fd, int32_t on) {
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0) return -errno;
    int next = on ? (flags | FD_CLOEXEC) : (flags & ~FD_CLOEXEC);
    if (fcntl(fd, F_SETFD, next) < 0) return -errno;
    return 0;
}

int32_t rab_dup_fd(int32_t fd) {
    int n = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    return n < 0 ? -errno : n;
}

int32_t rab_open_resolved_in_root(int32_t rootfd, const char *rel) {
    struct open_how how;
    memset(&how, 0, sizeof(how));
    how.flags = (uint64_t)(O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    how.mode = 0;
    how.resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS;
    for (int attempt = 0; attempt < 32; attempt++) {
        long fd = syscall(SYS_openat2, rootfd, rel, &how, sizeof(how));
        if (fd >= 0) return (int32_t)fd;
        if (errno != EAGAIN) return -errno;
        if (attempt < 31) sched_yield();
    }
    return -EAGAIN;
}

int32_t rab_close(int32_t fd) {
    if (fd < 0) return 0;
    return close(fd) == 0 ? 0 : -errno;
}

int64_t rab_read_fd(int32_t fd, uint8_t *buf, uint64_t len) {
    for (;;) {
        ssize_t n = read(fd, buf, (size_t)len);
        if (n >= 0) return (int64_t)n;
        if (errno == EINTR) continue;
        return -errno;
    }
}

int64_t rab_pread(int32_t fd, uint8_t *buf, uint64_t len, uint64_t offset) {
    for (;;) {
        ssize_t n = pread(fd, buf, (size_t)len, (off_t)offset);
        if (n >= 0) return (int64_t)n;
        if (errno == EINTR) continue;
        return -errno;
    }
}

int64_t rab_pwrite(int32_t fd, const uint8_t *buf, uint64_t len, uint64_t offset) {
    uint64_t done = 0;
    while (done < len) {
        ssize_t n = pwrite(fd, buf + done, (size_t)(len - done), (off_t)(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) return -EIO;
        done += (uint64_t)n;
    }
    return (int64_t)done;
}

int64_t rab_write_fd(int32_t fd, const uint8_t *buf, uint64_t len) {
    uint64_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, buf + done, (size_t)(len - done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) return -EIO;
        done += (uint64_t)n;
    }
    return (int64_t)done;
}

int32_t rab_ftruncate(int32_t fd, uint64_t size) {
    while (ftruncate(fd, (off_t)size) != 0) {
        if (errno == EINTR) continue;
        return -errno;
    }
    return 0;
}

int32_t rab_fsync(int32_t fd) {
    while (fsync(fd) != 0) {
        if (errno == EINTR) continue;
        return -errno;
    }
    return 0;
}

int32_t rab_syncfs_fd(int32_t fd) {
    return syncfs(fd) == 0 ? 0 : -errno;
}

/* Sync the filesystem of `fd` in a double-forked grandchild so init reaps it if
 * `patience_ms` expires (zero zombie leak). */
int32_t rab_syncfs_child(int32_t fd, uint32_t patience_ms) {
    if (fd < 0) return 0;
    int pfd[2] = {-1, -1};
    if (pipe2(pfd, O_CLOEXEC) != 0) return 0;
    pid_t child = fork();
    if (child == 0) {
        close(pfd[0]);
        pid_t gc = fork();
        if (gc == 0) {
            unsigned int ufd = (unsigned int)fd;
            unsigned int wfd = (unsigned int)pfd[1];
            /* Close all fds except fd and pfd[1]. */
            unsigned int lo = (ufd < wfd) ? ufd : wfd;
            unsigned int hi = (ufd > wfd) ? ufd : wfd;
            if (lo > 0) (void)syscall(SYS_close_range, 0U, lo - 1U, 0U);
            if (hi > lo + 1U) (void)syscall(SYS_close_range, lo + 1U, hi - 1U, 0U);
            (void)syscall(SYS_close_range, hi + 1U, ~0U, 0U);
            uint8_t ok = (syncfs(fd) == 0) ? 1U : 0U;
            ssize_t r;
            do { r = write(pfd[1], &ok, 1); } while (r < 0 && errno == EINTR);
            close(pfd[1]);
            _exit(ok ? 0 : 1);
        }
        close(pfd[1]);
        _exit(gc < 0 ? 1 : 0);
    }
    close(pfd[1]);
    if (child < 0) {
        close(pfd[0]);
        return 0;
    }
    int st = 0;
    while (waitpid(child, &st, 0) < 0 && errno == EINTR) {}
    if (!(WIFEXITED(st) && WEXITSTATUS(st) == 0)) {
        close(pfd[0]);
        return 0;
    }
    uint64_t deadline = rab_mono_ms() + (uint64_t)patience_ms;
    for (;;) {
        uint64_t now = rab_mono_ms();
        if (now >= deadline) { close(pfd[0]); return 0; }
        uint64_t rem = deadline - now;
        int wait_ms = (rem > (uint64_t)INT32_MAX) ? INT32_MAX : (int)rem;
        struct pollfd p = { pfd[0], POLLIN, 0 };
        int rc = poll(&p, 1, wait_ms);
        if (rc < 0) {
            if (errno == EINTR) continue;
            close(pfd[0]);
            return 0;
        }
        if (rc == 0) {
            close(pfd[0]);
            return 0;
        }
        uint8_t ok = 0;
        ssize_t n = read(pfd[0], &ok, 1);
        close(pfd[0]);
        return (n == 1 && ok == 1U) ? 1 : 0;
    }
}

int64_t rab_seek_data(int32_t fd, uint64_t offset) {
    off_t r = lseek(fd, (off_t)offset, SEEK_DATA);
    return r < 0 ? -errno : (int64_t)r;
}

int64_t rab_seek_hole(int32_t fd, uint64_t offset) {
    off_t r = lseek(fd, (off_t)offset, SEEK_HOLE);
    return r < 0 ? -errno : (int64_t)r;
}

int32_t rab_fallocate_punch(int32_t fd, uint64_t offset, uint64_t len) {
    return fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, (off_t)offset, (off_t)len) == 0 ? 0 : -errno;
}

int32_t rab_mkdirat(int32_t dirfd, const char *name, uint32_t mode) {
    return mkdirat(dirfd, name, (mode_t)mode) == 0 ? 0 : -errno;
}

int32_t rab_mkdir_mode(const char *path, uint32_t mode) {
    return mkdir(path, (mode_t)mode) == 0 ? 0 : -errno;
}

int32_t rab_chmod(const char *path, uint32_t mode) {
    return chmod(path, (mode_t)mode) == 0 ? 0 : -errno;
}

int32_t rab_fchmod(int32_t fd, uint32_t mode) {
    return fchmod(fd, (mode_t)mode) == 0 ? 0 : -errno;
}

int32_t rab_lchown(const char *path, uint32_t uid, uint32_t gid) {
    return lchown(path, (uid_t)uid, (gid_t)gid) == 0 ? 0 : -errno;
}

int32_t rab_fchown(int32_t fd, uint32_t uid, uint32_t gid) {
    return fchown(fd, (uid_t)uid, (gid_t)gid) == 0 ? 0 : -errno;
}

int32_t rab_utimensat_nofollow(const char *path, int64_t asec, int64_t ansec, int64_t msec, int64_t mnsec) {
    struct timespec ts[2];
    ts[0].tv_sec = (time_t)asec;
    ts[0].tv_nsec = (long)ansec;
    ts[1].tv_sec = (time_t)msec;
    ts[1].tv_nsec = (long)mnsec;
    return utimensat(AT_FDCWD, path, ts, AT_SYMLINK_NOFOLLOW) == 0 ? 0 : -errno;
}

int32_t rab_futimens(int32_t fd, int64_t asec, int64_t ansec, int64_t msec, int64_t mnsec) {
    struct timespec ts[2];
    ts[0].tv_sec = (time_t)asec;
    ts[0].tv_nsec = (long)ansec;
    ts[1].tv_sec = (time_t)msec;
    ts[1].tv_nsec = (long)mnsec;
    return futimens(fd, ts) == 0 ? 0 : -errno;
}

int32_t rab_mknod(const char *path, uint32_t mode, uint64_t rdev) {
    return mknod(path, (mode_t)mode, (dev_t)rdev) == 0 ? 0 : -errno;
}

int32_t rab_symlinkat(const char *target, int32_t dirfd, const char *name) {
    return symlinkat(target, dirfd, name) == 0 ? 0 : -errno;
}

int32_t rab_symlink(const char *target, const char *linkpath) {
    return symlink(target, linkpath) == 0 ? 0 : -errno;
}

int32_t rab_hard_link(const char *oldp, const char *newp) {
    return link(oldp, newp) == 0 ? 0 : -errno;
}

int32_t rab_unlinkat(int32_t dirfd, const char *name, int32_t flags) {
    return unlinkat(dirfd, name, flags) == 0 ? 0 : -errno;
}

int32_t rab_remove_file(const char *path) {
    return unlink(path) == 0 ? 0 : -errno;
}

int32_t rab_remove_dir(const char *path) {
    return rmdir(path) == 0 ? 0 : -errno;
}

static int rab_rm_rf_at(int parent_fd, const char *name) {
    struct stat st;
    if (fstatat(parent_fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        return errno == ENOENT ? 0 : -errno;
    }
    if (!S_ISDIR(st.st_mode)) {
        return unlinkat(parent_fd, name, 0) == 0 ? 0 : -errno;
    }
    int fd = openat(parent_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    DIR *d = fdopendir(fd);
    if (!d) { int e = errno; close(fd); return -e; }
    struct dirent *ent;
    int err = 0;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        int rc = rab_rm_rf_at(dirfd(d), ent->d_name);
        if (rc < 0 && err == 0) err = rc;
    }
    closedir(d);
    if (err < 0) return err;
    return unlinkat(parent_fd, name, AT_REMOVEDIR) == 0 ? 0 : -errno;
}

int32_t rab_remove_dir_all(const char *path) {
    return rab_rm_rf_at(AT_FDCWD, path);
}

int32_t rab_rename(const char *oldp, const char *newp) {
    return rename(oldp, newp) == 0 ? 0 : -errno;
}

int32_t rab_readlink(const char *path, uint8_t *buf, uint64_t cap) {
    ssize_t n = readlink(path, (char *)buf, (size_t)cap);
    if (n < 0) return -errno;
    if ((uint64_t)n >= cap) return -ENAMETOOLONG;
    return (int32_t)n;
}

int32_t rab_readlinkat(int32_t dirfd, const char *name, uint8_t *buf, uint64_t cap) {
    ssize_t n = readlinkat(dirfd, name, (char *)buf, (size_t)cap);
    if (n < 0) return -errno;
    if ((uint64_t)n >= cap) return -ENAMETOOLONG;
    return (int32_t)n;
}

int32_t rab_canonicalize(const char *path, uint8_t *buf, uint64_t cap) {
    char *r = realpath(path, NULL);
    if (!r) return -errno;
    size_t n = strlen(r);
    if (n >= cap) { free(r); return -ENAMETOOLONG; }
    memcpy(buf, r, n);
    free(r);
    return (int32_t)n;
}

/* ---- Dynamic directory listing (NUL-separated names in dynamic buf pool) ---- */

static int32_t rab_readdir_common(DIR *d, uint64_t *out_len) {
    uint8_t *buf = NULL;
    uint64_t len = 0, cap = 0;
    struct dirent *ent;
    errno = 0;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        size_t n = strlen(ent->d_name);
        if (rab_append(&buf, &len, &cap, (const uint8_t *)ent->d_name, n + 1) < 0) {
            free(buf);
            return -ENOMEM;
        }
    }
    int e = errno;
    if (e != 0) {
        free(buf);
        return -e;
    }
    int32_t slot = rab_buf_alloc_take(buf, len);
    if (slot < 0) return slot;
    *out_len = len;
    return slot;
}

int32_t rab_readdir_fd_dyn(int32_t fd, uint64_t *out_len) {
    if (!out_len) return -EINVAL;
    *out_len = 0;
    int dupfd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (dupfd < 0) return -errno;
    (void)lseek(dupfd, 0, SEEK_SET);
    DIR *d = fdopendir(dupfd);
    if (!d) { int e = errno; close(dupfd); return -e; }
    int32_t slot = rab_readdir_common(d, out_len);
    closedir(d);
    return slot;
}

int32_t rab_readdir_path_dyn(const char *path, uint64_t *out_len) {
    if (!out_len) return -EINVAL;
    *out_len = 0;
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    DIR *d = fdopendir(fd);
    if (!d) { int e = errno; close(fd); return -e; }
    int32_t slot = rab_readdir_common(d, out_len);
    closedir(d);
    return slot;
}

/* ---- Dynamic extended attributes ---- */

int32_t rab_llistxattr_dyn(const char *path, uint64_t *out_len) {
    if (!out_len) return -EINVAL;
    *out_len = 0;
    uint8_t stack[4096];
    ssize_t actual = llistxattr(path, (char *)stack, sizeof(stack));
    if (actual >= 0) {
        if (actual == 0) return rab_buf_alloc_take(NULL, 0);
        uint8_t *buf = (uint8_t *)malloc((size_t)actual);
        if (!buf) return -ENOMEM;
        memcpy(buf, stack, (size_t)actual);
        int32_t slot = rab_buf_alloc_take(buf, (uint64_t)actual);
        if (slot < 0) return slot;
        *out_len = (uint64_t)actual;
        return slot;
    }
    if (errno == ENOTSUP || errno == EOPNOTSUPP) return rab_buf_alloc_take(NULL, 0);
    if (errno != ERANGE) return -errno;
    size_t cap = 8192;
    for (int attempt = 0; attempt < 16; attempt++) {
        uint8_t *buf = (uint8_t *)malloc(cap);
        if (!buf) return -ENOMEM;
        actual = llistxattr(path, (char *)buf, cap);
        if (actual >= 0) {
            int32_t slot = rab_buf_alloc_take(buf, (uint64_t)actual);
            if (slot < 0) return slot;
            *out_len = (uint64_t)actual;
            return slot;
        }
        int e = errno;
        free(buf);
        if (e == ENOTSUP || e == EOPNOTSUPP) return rab_buf_alloc_take(NULL, 0);
        if (e != ERANGE) return -e;
        if (cap > (64U * 1024U * 1024U) / 2U) return -E2BIG;
        cap *= 2U;
    }
    return -ERANGE;
}

int32_t rab_lgetxattr_dyn(const char *path, const char *name, uint64_t *out_len) {
    if (!out_len) return -EINVAL;
    *out_len = 0;
    uint8_t stack[512];
    ssize_t actual = lgetxattr(path, name, stack, sizeof(stack));
    if (actual >= 0) {
        if (actual == 0) return rab_buf_alloc_take(NULL, 0);
        uint8_t *buf = (uint8_t *)malloc((size_t)actual);
        if (!buf) return -ENOMEM;
        memcpy(buf, stack, (size_t)actual);
        int32_t slot = rab_buf_alloc_take(buf, (uint64_t)actual);
        if (slot < 0) return slot;
        *out_len = (uint64_t)actual;
        return slot;
    }
    if (errno != ERANGE) return -errno;
    size_t cap = 4096;
    for (int attempt = 0; attempt < 16; attempt++) {
        uint8_t *buf = (uint8_t *)malloc(cap);
        if (!buf) return -ENOMEM;
        actual = lgetxattr(path, name, buf, cap);
        if (actual >= 0) {
            int32_t slot = rab_buf_alloc_take(buf, (uint64_t)actual);
            if (slot < 0) return slot;
            *out_len = (uint64_t)actual;
            return slot;
        }
        int e = errno;
        free(buf);
        if (e != ERANGE) return -e;
        if (cap > (64U * 1024U * 1024U) / 2U) return -E2BIG;
        cap *= 2U;
    }
    return -ERANGE;
}

int32_t rab_lsetxattr(const char *path, const char *name, const uint8_t *val, uint64_t len) {
    const void *p = (len > 0) ? (const void *)val : (const void *)"";
    return lsetxattr(path, name, p, (size_t)len, 0) == 0 ? 0 : -errno;
}

int32_t rab_lremovexattr(const char *path, const char *name) {
    return lremovexattr(path, name) == 0 ? 0 : -errno;
}

int32_t rab_fsetxattr(int32_t fd, const char *name, const uint8_t *val, uint64_t len) {
    const void *p = (len > 0) ? (const void *)val : (const void *)"";
    return fsetxattr(fd, name, p, (size_t)len, 0) == 0 ? 0 : -errno;
}

/* ---- Mount / namespace / block device ---- */

int32_t rab_mount(const char *src, const char *tgt, const char *fstype, uint64_t flags, const char *data) {
    const char *s = (src && src[0] != '\0') ? src : NULL;
    const char *fs = (fstype && fstype[0] != '\0') ? fstype : NULL;
    const char *d = (data && data[0] != '\0') ? data : NULL;
    return mount(s, tgt, fs, (unsigned long)flags, d) == 0 ? 0 : -errno;
}

int32_t rab_umount(const char *tgt) { return umount(tgt) == 0 ? 0 : -errno; }
int32_t rab_umount2(const char *tgt, int32_t flags) { return umount2(tgt, flags) == 0 ? 0 : -errno; }
int32_t rab_unshare_mount_ns(void) { return unshare(CLONE_NEWNS) == 0 ? 0 : -errno; }
int32_t rab_mount_private_root(void) { return mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == 0 ? 0 : -errno; }

int32_t rab_mount_setattr_noatime(int32_t fd) {
    struct mount_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.attr_set = MOUNT_ATTR_NOATIME;
    attr.attr_clr = MOUNT_ATTR__ATIME;
    return syscall(SYS_mount_setattr, fd, "", AT_EMPTY_PATH, &attr, sizeof(attr)) == 0 ? 0 : -errno;
}

int32_t rab_blk_set_ro(const char *dev, int32_t ro) {
    int fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    int v = ro ? 1 : 0;
    int rc = ioctl(fd, BLKROSET, &v);
    int e = errno;
    close(fd);
    return rc == 0 ? 0 : -e;
}

int32_t rab_clear_immutable(const char *path) {
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    int attrs = 0;
    if (ioctl(fd, FS_IOC_GETFLAGS, &attrs) == 0 && (attrs & FS_IMMUTABLE_FL)) {
        attrs &= ~FS_IMMUTABLE_FL;
        if (ioctl(fd, FS_IOC_SETFLAGS, &attrs) != 0) {
            int e = errno;
            close(fd);
            return -e;
        }
    }
    close(fd);
    return 0;
}

/* ---- Terminal / secret prompt ---- */

int32_t rab_isatty(int32_t fd) { return isatty(fd) ? 1 : 0; }

/* Read a line from /dev/tty without echo. Returns slot >= 0 (with length in *out_len),
 * or -ECANCELED if interrupted with Ctrl-C, or -errno. */
int32_t rab_read_secret_dyn(const char *prompt, uint64_t *out_len) {
    if (!out_len) return -EINVAL;
    *out_len = 0;
    int fd = open("/dev/tty", O_RDWR | O_CLOEXEC);
    if (fd < 0) return -errno;
    if (prompt && prompt[0] != '\0') {
        size_t plen = strlen(prompt);
        size_t off = 0;
        while (off < plen) {
            ssize_t w = write(fd, prompt + off, plen - off);
            if (w < 0) { if (errno == EINTR) continue; break; }
            off += (size_t)w;
        }
    }
    struct termios saved, cur;
    if (tcgetattr(fd, &saved) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    cur = saved;
    cur.c_lflag &= ~(tcflag_t)(ECHO | ECHONL | ISIG);
    cur.c_cc[VEOL] = saved.c_cc[VINTR];
    (void)tcsetattr(fd, TCSANOW, &cur);

    uint8_t *buf = NULL;
    uint64_t len = 0, cap = 0;
    int err = 0;
    uint8_t ch = 0;
    for (;;) {
        ssize_t n = read(fd, &ch, 1);
        if (n < 0) {
            if (errno == EINTR) continue;
            err = -errno;
            break;
        }
        if (n == 0 || ch == '\n') break;
        if (ch != 0 && ch == saved.c_cc[VINTR]) {
            err = -ECANCELED;
            break;
        }
        if (rab_append(&buf, &len, &cap, &ch, 1) < 0) {
            err = -ENOMEM;
            break;
        }
    }
    (void)tcsetattr(fd, TCSANOW, &saved);
    ssize_t nl = write(fd, "\n", 1);
    (void)nl;
    close(fd);
    if (err < 0) {
        if (buf && len > 0) explicit_bzero(buf, (size_t)len);
        free(buf);
        return err;
    }
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
        buf[--len] = 0;
    }
    int32_t slot = rab_buf_alloc_take(buf, len);
    if (slot < 0) return slot;
    *out_len = len;
    return slot;
}

int32_t rab_wipe_and_remove_file(const char *path) {
    int fd = open(path, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
            uint8_t zeros[4096];
            memset(zeros, 0, sizeof(zeros));
            uint64_t rem = (uint64_t)st.st_size;
            uint64_t off = 0;
            while (rem > 0) {
                size_t chunk = (rem > sizeof(zeros)) ? sizeof(zeros) : (size_t)rem;
                int64_t w = rab_pwrite(fd, zeros, chunk, off);
                if (w <= 0) break;
                off += (uint64_t)w;
                rem -= (uint64_t)w;
            }
            (void)fsync(fd);
        }
        close(fd);
    }
    return unlink(path) == 0 ? 0 : -errno;
}

/* ---- Inotify / poll (for OpenRC startup wait) ---- */

int32_t rab_inotify_open(void) {
    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    return fd < 0 ? -errno : fd;
}

int32_t rab_inotify_add_watch(int32_t ifd, const char *path, uint32_t mask) {
    int wd = inotify_add_watch(ifd, path, mask);
    return wd < 0 ? -errno : wd;
}

void rab_drain_fd(int32_t fd) {
    uint8_t tmp[512];
    for (;;) {
        ssize_t n = read(fd, tmp, sizeof(tmp));
        if (n <= 0) break;
    }
}

int32_t rab_poll2(int32_t fd0, int32_t fd1, int32_t timeout_ms) {
    struct pollfd pfds[2];
    pfds[0].fd = fd0;
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    pfds[1].fd = fd1;
    pfds[1].events = POLLIN;
    pfds[1].revents = 0;
    uint64_t deadline = (timeout_ms >= 0) ? (rab_mono_ms() + (uint64_t)timeout_ms) : 0;
    for (;;) {
        int wait_ms = timeout_ms;
        if (timeout_ms >= 0) {
            uint64_t now = rab_mono_ms();
            if (now >= deadline) return 0;
            uint64_t rem = deadline - now;
            wait_ms = (rem > (uint64_t)INT32_MAX) ? INT32_MAX : (int)rem;
        }
        int rc = poll(pfds, 2, wait_ms);
        if (rc < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        int mask = 0;
        if (pfds[0].revents & POLLIN) mask |= 1;
        if (pfds[1].revents & POLLIN) mask |= 2;
        return mask;
    }
}

int32_t rab_read_stdin_dyn(uint64_t *out_len) {
    if (!out_len) return -EINVAL;
    *out_len = 0;
    uint8_t *buf = NULL;
    uint64_t len = 0, cap = 0;
    uint8_t tmp[4096];
    for (;;) {
        ssize_t n = read(0, tmp, sizeof(tmp));
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf);
            return -errno;
        }
        if (n == 0) break;
        if (rab_append(&buf, &len, &cap, tmp, (size_t)n) < 0) {
            free(buf);
            return -ENOMEM;
        }
    }
    int32_t slot = rab_buf_alloc_take(buf, len);
    if (slot < 0) return slot;
    *out_len = len;
    return slot;
}

int32_t rab_read_stdin_line_dyn(uint64_t *out_len) {
    if (!out_len) return -EINVAL;
    *out_len = 0;
    uint8_t *buf = NULL;
    uint64_t len = 0, cap = 0;
    uint8_t ch = 0;
    for (;;) {
        ssize_t n = read(0, &ch, 1);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf);
            return -errno;
        }
        if (n == 0 || ch == '\n') break;
        if (rab_append(&buf, &len, &cap, &ch, 1) < 0) {
            free(buf);
            return -ENOMEM;
        }
    }
    int32_t slot = rab_buf_alloc_take(buf, len);
    if (slot < 0) return slot;
    *out_len = len;
    return slot;
}

int32_t rab_write_efivar(const char *path, const uint8_t *data, uint64_t len) {
    (void)rab_clear_immutable(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    int64_t w = rab_write_fd(fd, data, len);
    int e = (w < 0) ? (int)(-w) : 0;
    if (close(fd) != 0 && e == 0) e = errno;
    return e == 0 ? 0 : -e;
}

void rab_explicit_bzero(uint8_t *buf, uint64_t len) {
    if (buf && len > 0) explicit_bzero(buf, (size_t)len);
}

int32_t rab_remove_efivar(const char *path) {
    (void)rab_clear_immutable(path);
    return unlink(path) == 0 ? 0 : -errno;
}

int32_t rab_read_all_fd_dyn(int32_t fd, uint64_t max_bytes, uint64_t *out_len) {
    if (!out_len) return -EINVAL;
    *out_len = 0;
    uint8_t *buf = NULL;
    uint64_t len = 0, cap = 0;
    /* A regular file is read in one piece, the second read finding its end.
     * What says size 0 (/proc) or grows meanwhile gets a growing buffer. */
    uint64_t want = 16384;
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 &&
        (max_bytes == 0 || (uint64_t)st.st_size <= max_bytes))
        want = (uint64_t)st.st_size + 1;
    for (;;) {
        if (len == cap) {
            uint64_t ncap = cap == 0 ? want : cap * 2;
            uint8_t *p = ncap > cap ? (uint8_t *)realloc(buf, (size_t)ncap) : NULL;
            if (!p) {
                free(buf);
                return -ENOMEM;
            }
            buf = p;
            cap = ncap;
        }
        ssize_t n = read(fd, buf + len, (size_t)(cap - len));
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            free(buf);
            return -e;
        }
        if (n == 0) break;
        len += (uint64_t)n;
        if (max_bytes > 0 && len > max_bytes) {
            free(buf);
            return -EFBIG;
        }
    }
    int32_t slot = rab_buf_alloc_take(buf, len);
    if (slot < 0) return slot;
    *out_len = len;
    return slot;
}

/* Read into `dst` until `len` bytes or the end; the number read. */
int64_t rab_read_fill(int32_t fd, uint8_t *dst, uint64_t len) {
    uint64_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, dst + got, (size_t)(len - got));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) break;
        got += (uint64_t)n;
    }
    return (int64_t)got;
}

int32_t rab_read_file_dyn(const char *path, uint64_t max_bytes, uint64_t *out_len) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -errno;
    int32_t slot = rab_read_all_fd_dyn(fd, max_bytes, out_len);
    close(fd);
    return slot;
}

int32_t rab_fchmod_path_nofollow(const char *path, uint32_t mode) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    if (S_ISLNK(st.st_mode)) {
        close(fd);
        return -ELOOP;
    }
    int rc = fchmod(fd, (mode_t)mode);
    int e = errno;
    close(fd);
    return rc == 0 ? 0 : -e;
}

int32_t rab_copy_file_fd(int32_t src_fd, int32_t dst_fd) {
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
        int64_t w = rab_write_fd(dst_fd, use_buf, (uint64_t)n);
        if (w < 0) {
            rc = (int)w;
            break;
        }
    }
    free(buf);
    return rc;
}

int32_t rab_get_env_dyn(const char *name, uint64_t *out_len) {
    if (!name || !out_len) return -EINVAL;
    *out_len = 0;
    const char *v = getenv(name);
    if (!v) return -ENOENT;
    size_t n = strlen(v);
    uint8_t *buf = (uint8_t *)malloc(n > 0 ? n : 1);
    if (!buf) return -ENOMEM;
    if (n > 0) memcpy(buf, v, n);
    int32_t slot = rab_buf_alloc_take(buf, (uint64_t)n);
    if (slot < 0) return slot;
    *out_len = (uint64_t)n;
    return slot;
}

int32_t rab_stat_is_exec_file(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return (S_ISREG(st.st_mode) && (st.st_mode & 0111) != 0) ? 1 : 0;
}

int32_t rab_open_write_trunc(const char *path, uint32_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, (mode_t)mode);
    return fd < 0 ? -errno : fd;
}

int32_t rab_stat_dev_ino_ctim(const char *path, uint64_t *out4) {
    struct stat st;
    if (lstat(path, &st) != 0) return -errno;
    out4[0] = (uint64_t)st.st_dev;
    out4[1] = (uint64_t)st.st_ino;
    out4[2] = (uint64_t)st.st_ctim.tv_sec;
    out4[3] = (uint64_t)st.st_ctim.tv_nsec;
    return 0;
}

int32_t rab_open_write_create_new_nofollow(int32_t dirfd, const char *name, uint32_t mode) {
    int fd = openat(dirfd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, (mode_t)mode);
    return fd < 0 ? -errno : fd;
}

int32_t rab_fstat_is_file(int32_t fd) {
    struct stat st;
    if (fstat(fd, &st) != 0) return 0;
    return S_ISREG(st.st_mode) ? 1 : 0;
}

int32_t rab_lseek_set(int32_t fd, uint64_t offset) {
    off_t r = lseek(fd, (off_t)offset, SEEK_SET);
    return r < 0 ? -errno : 0;
}

int32_t rab_get_uid_gid(const char *path, uint32_t *out2) {
    struct stat st;
    if (lstat(path, &st) != 0) return -errno;
    out2[0] = (uint32_t)st.st_uid;
    out2[1] = (uint32_t)st.st_gid;
    return 0;
}

int64_t rab_buf_copy_u64(int32_t slot, uint64_t off_u64, uint64_t *dst, uint64_t count) {
    if (!dst) return -EINVAL;
    if (count > UINT64_MAX / 8ULL || off_u64 > UINT64_MAX / 8ULL) return -EINVAL;
    int64_t bytes = rab_buf_copy_slice(slot, off_u64 * 8ULL, (uint8_t *)dst, count * 8ULL);
    if (bytes < 0) return bytes;
    return bytes / 8;
}

/* ---- Dynamic libcrypto SHA-256 loader (no -lcrypto link dependency) ---- */

typedef struct evp_md_ctx_st EVP_MD_CTX;
typedef struct evp_md_st EVP_MD;

typedef struct {
    int loaded;
    void *handle;
    const EVP_MD *(*EVP_sha256)(void);
    EVP_MD_CTX *(*EVP_MD_CTX_new)(void);
    void (*EVP_MD_CTX_free)(EVP_MD_CTX *);
    int (*EVP_DigestInit_ex)(EVP_MD_CTX *, const EVP_MD *, void *);
    int (*EVP_DigestUpdate)(EVP_MD_CTX *, const void *, size_t);
    int (*EVP_DigestFinal_ex)(EVP_MD_CTX *, unsigned char *, unsigned int *);
} RabCryptoApi;

static RabCryptoApi g_crypto;
static pthread_once_t g_crypto_once = PTHREAD_ONCE_INIT;

static void rab_crypto_load_impl(void) {
    void *h = dlopen("libcrypto.so.4", RTLD_LAZY | RTLD_LOCAL);
    if (!h) h = dlopen("libcrypto.so.3", RTLD_LAZY | RTLD_LOCAL);
    if (!h) h = dlopen("libcrypto.so", RTLD_LAZY | RTLD_LOCAL);
    if (!h) return;
    g_crypto.handle = h;
    g_crypto.EVP_sha256 = (const EVP_MD *(*)(void))dlsym(h, "EVP_sha256");
    g_crypto.EVP_MD_CTX_new = (EVP_MD_CTX *(*)(void))dlsym(h, "EVP_MD_CTX_new");
    g_crypto.EVP_MD_CTX_free = (void (*)(EVP_MD_CTX *))dlsym(h, "EVP_MD_CTX_free");
    g_crypto.EVP_DigestInit_ex = (int (*)(EVP_MD_CTX *, const EVP_MD *, void *))dlsym(h, "EVP_DigestInit_ex");
    g_crypto.EVP_DigestUpdate = (int (*)(EVP_MD_CTX *, const void *, size_t))dlsym(h, "EVP_DigestUpdate");
    g_crypto.EVP_DigestFinal_ex = (int (*)(EVP_MD_CTX *, unsigned char *, unsigned int *))dlsym(h, "EVP_DigestFinal_ex");
    if (g_crypto.EVP_sha256 && g_crypto.EVP_MD_CTX_new && g_crypto.EVP_MD_CTX_free &&
        g_crypto.EVP_DigestInit_ex && g_crypto.EVP_DigestUpdate && g_crypto.EVP_DigestFinal_ex) {
        g_crypto.loaded = 1;
    }
}

static int rab_crypto_ensure(void) {
    pthread_once(&g_crypto_once, rab_crypto_load_impl);
    return g_crypto.loaded;
}

/* ---- OpenSSL EVP SHA-256 wrapper for internal C workers ---- */

typedef struct {
    EVP_MD_CTX *ctx;
    int ok;
} RabSha256;

static void rab_sw_sha256_init(RabSha256 *s) {
    s->ctx = NULL;
    s->ok = 0;
    if (!rab_crypto_ensure()) return;
    EVP_MD_CTX *ctx = g_crypto.EVP_MD_CTX_new();
    if (!ctx) return;
    if (g_crypto.EVP_DigestInit_ex(ctx, g_crypto.EVP_sha256(), NULL) != 1) {
        g_crypto.EVP_MD_CTX_free(ctx);
        return;
    }
    s->ctx = ctx;
    s->ok = 1;
}

static void rab_sw_sha256_update(RabSha256 *s, const uint8_t *data, size_t len) {
    if (!s->ok || !s->ctx || len == 0) return;
    if (!data || g_crypto.EVP_DigestUpdate(s->ctx, data, len) != 1) {
        s->ok = 0;
    }
}

static int rab_sw_sha256_final(RabSha256 *s, uint8_t out[32]) {
    int ok = 0;
    if (s->ok && s->ctx && out) {
        unsigned int out_len = 0;
        ok = g_crypto.EVP_DigestFinal_ex(s->ctx, out, &out_len) == 1 && out_len == 32U;
    }
    if (s->ctx) {
        g_crypto.EVP_MD_CTX_free(s->ctx);
        s->ctx = NULL;
    }
    s->ok = 0;
    return ok ? 0 : -EIO;
}

static void rab_sw_sha256_free(RabSha256 *s) {
    if (s->ctx && g_crypto.EVP_MD_CTX_free) {
        g_crypto.EVP_MD_CTX_free(s->ctx);
    }
    s->ctx = NULL;
    s->ok = 0;
}

#define RAB_MAX_HASH 64
static EVP_MD_CTX *g_rab_hash[RAB_MAX_HASH];
static pthread_mutex_t g_rab_hash_mu = PTHREAD_MUTEX_INITIALIZER;

int32_t rab_sha256(const uint8_t *data, uint64_t len, uint8_t *out32) {
    if (!out32) return -1;
    if (!rab_crypto_ensure()) return -1;
    EVP_MD_CTX *ctx = g_crypto.EVP_MD_CTX_new();
    if (!ctx) return -1;
    unsigned int out_len = 0;
    int ok = g_crypto.EVP_DigestInit_ex(ctx, g_crypto.EVP_sha256(), NULL) == 1;
    if (ok && len > 0) {
        if (!data) ok = 0;
        else ok = g_crypto.EVP_DigestUpdate(ctx, data, (size_t)len) == 1;
    }
    if (ok) {
        ok = g_crypto.EVP_DigestFinal_ex(ctx, out32, &out_len) == 1 && out_len == 32U;
    }
    g_crypto.EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}

int32_t rab_sha256_new(void) {
    if (!rab_crypto_ensure()) return -1;
    EVP_MD_CTX *ctx = g_crypto.EVP_MD_CTX_new();
    if (!ctx) return -1;
    if (g_crypto.EVP_DigestInit_ex(ctx, g_crypto.EVP_sha256(), NULL) != 1) {
        g_crypto.EVP_MD_CTX_free(ctx);
        return -1;
    }
    pthread_mutex_lock(&g_rab_hash_mu);
    for (int i = 0; i < RAB_MAX_HASH; i++) {
        if (!g_rab_hash[i]) {
            g_rab_hash[i] = ctx;
            pthread_mutex_unlock(&g_rab_hash_mu);
            return i;
        }
    }
    pthread_mutex_unlock(&g_rab_hash_mu);
    g_crypto.EVP_MD_CTX_free(ctx);
    return -1;
}

int32_t rab_sha256_update(int32_t slot, const uint8_t *data, uint64_t len) {
    if (slot < 0 || slot >= RAB_MAX_HASH) return -1;
    if (len == 0) return 0;
    if (!data) return -1;
    pthread_mutex_lock(&g_rab_hash_mu);
    EVP_MD_CTX *ctx = g_rab_hash[slot];
    pthread_mutex_unlock(&g_rab_hash_mu);
    if (!ctx) return -1;
    return g_crypto.EVP_DigestUpdate(ctx, data, (size_t)len) == 1 ? 0 : -1;
}

int32_t rab_sha256_final(int32_t slot, uint8_t *out32) {
    if (slot < 0 || slot >= RAB_MAX_HASH || !out32) return -1;
    pthread_mutex_lock(&g_rab_hash_mu);
    EVP_MD_CTX *ctx = g_rab_hash[slot];
    g_rab_hash[slot] = NULL;
    pthread_mutex_unlock(&g_rab_hash_mu);
    if (!ctx) return -1;
    unsigned int out_len = 0;
    int ok = g_crypto.EVP_DigestFinal_ex(ctx, out32, &out_len) == 1 && out_len == 32U;
    g_crypto.EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}

void rab_sha256_free(int32_t slot) {
    if (slot < 0 || slot >= RAB_MAX_HASH) return;
    pthread_mutex_lock(&g_rab_hash_mu);
    EVP_MD_CTX *ctx = g_rab_hash[slot];
    g_rab_hash[slot] = NULL;
    pthread_mutex_unlock(&g_rab_hash_mu);
    if (ctx && g_crypto.EVP_MD_CTX_free) {
        g_crypto.EVP_MD_CTX_free(ctx);
    }
}

/* ---- Dynamic libzstd.so.1 streaming loader (no -lzstd link dependency) ---- */

typedef struct ZSTD_CCtx_s ZSTD_CStream;
typedef struct ZSTD_DCtx_s ZSTD_DStream;
typedef struct {
    const void *src;
    size_t size;
    size_t pos;
} RabZstdInBuf;
typedef struct {
    void *dst;
    size_t size;
    size_t pos;
} RabZstdOutBuf;

typedef struct {
    int loaded;
    void *handle;
    ZSTD_CStream *(*createCStream)(void);
    size_t (*freeCStream)(ZSTD_CStream *);
    size_t (*initCStream)(ZSTD_CStream *, int);
    size_t (*compressStream)(ZSTD_CStream *, RabZstdOutBuf *, RabZstdInBuf *);
    size_t (*endStream)(ZSTD_CStream *, RabZstdOutBuf *);
    size_t (*CStreamInSize)(void);
    size_t (*CStreamOutSize)(void);
    ZSTD_DStream *(*createDStream)(void);
    size_t (*freeDStream)(ZSTD_DStream *);
    size_t (*initDStream)(ZSTD_DStream *);
    size_t (*decompressStream)(ZSTD_DStream *, RabZstdOutBuf *, RabZstdInBuf *);
    size_t (*DStreamInSize)(void);
    size_t (*DStreamOutSize)(void);
    unsigned (*isError)(size_t);
} RabZstdApi;

static RabZstdApi g_zstd;
static pthread_once_t g_zstd_once = PTHREAD_ONCE_INIT;

static void rab_zstd_load_impl(void) {
    void *h = dlopen("libzstd.so.1", RTLD_LAZY);
    if (!h) return;
    g_zstd.handle = h;
    g_zstd.createCStream = (ZSTD_CStream *(*)(void))dlsym(h, "ZSTD_createCStream");
    g_zstd.freeCStream = (size_t (*)(ZSTD_CStream *))dlsym(h, "ZSTD_freeCStream");
    g_zstd.initCStream = (size_t (*)(ZSTD_CStream *, int))dlsym(h, "ZSTD_initCStream");
    g_zstd.compressStream = (size_t (*)(ZSTD_CStream *, RabZstdOutBuf *, RabZstdInBuf *))dlsym(h, "ZSTD_compressStream");
    g_zstd.endStream = (size_t (*)(ZSTD_CStream *, RabZstdOutBuf *))dlsym(h, "ZSTD_endStream");
    g_zstd.CStreamInSize = (size_t (*)(void))dlsym(h, "ZSTD_CStreamInSize");
    g_zstd.CStreamOutSize = (size_t (*)(void))dlsym(h, "ZSTD_CStreamOutSize");
    g_zstd.createDStream = (ZSTD_DStream *(*)(void))dlsym(h, "ZSTD_createDStream");
    g_zstd.freeDStream = (size_t (*)(ZSTD_DStream *))dlsym(h, "ZSTD_freeDStream");
    g_zstd.initDStream = (size_t (*)(ZSTD_DStream *))dlsym(h, "ZSTD_initDStream");
    g_zstd.decompressStream = (size_t (*)(ZSTD_DStream *, RabZstdOutBuf *, RabZstdInBuf *))dlsym(h, "ZSTD_decompressStream");
    g_zstd.DStreamInSize = (size_t (*)(void))dlsym(h, "ZSTD_DStreamInSize");
    g_zstd.DStreamOutSize = (size_t (*)(void))dlsym(h, "ZSTD_DStreamOutSize");
    g_zstd.isError = (unsigned (*)(size_t))dlsym(h, "ZSTD_isError");
    if (g_zstd.createCStream && g_zstd.freeCStream && g_zstd.initCStream &&
        g_zstd.compressStream && g_zstd.endStream && g_zstd.CStreamInSize && g_zstd.CStreamOutSize &&
        g_zstd.createDStream && g_zstd.freeDStream && g_zstd.initDStream &&
        g_zstd.decompressStream && g_zstd.DStreamInSize && g_zstd.DStreamOutSize &&
        g_zstd.isError) {
        g_zstd.loaded = 1;
    }
}

static int rab_zstd_ensure(void) {
    pthread_once(&g_zstd_once, rab_zstd_load_impl);
    return g_zstd.loaded;
}

int32_t rab_zstd_available(void) {
    return rab_zstd_ensure() ? 1 : 0;
}

typedef struct {
    int used;
    int out_fd;
    ZSTD_CStream *cs;
    uint8_t *out_buf;
    size_t out_cap;
} RabZstdEnc;

typedef struct {
    int used;
    int in_fd;
    int in_eof;
    int track_sha;
    size_t last_ret;
    ZSTD_DStream *ds;
    uint8_t *in_buf;
    size_t in_cap;
    size_t in_pos;
    size_t in_size;
    RabSha256 sha;
} RabZstdDec;

#define RAB_MAX_ZSTD 8
static RabZstdEnc g_zenc[RAB_MAX_ZSTD];
static RabZstdDec g_zdec[RAB_MAX_ZSTD];
static pthread_mutex_t g_zstd_mu = PTHREAD_MUTEX_INITIALIZER;

int32_t rab_zstd_enc_open_fd(int32_t out_fd, int32_t level) {
    if (!rab_zstd_ensure()) return -ENOTSUP;
    if (out_fd < 0) return -EINVAL;
    int slot = -1;
    pthread_mutex_lock(&g_zstd_mu);
    for (int i = 0; i < RAB_MAX_ZSTD; i++) {
        if (!g_zenc[i].used) { g_zenc[i].used = 1; slot = i; break; }
    }
    pthread_mutex_unlock(&g_zstd_mu);
    if (slot < 0) return -EMFILE;
    size_t out_cap = g_zstd.CStreamOutSize();
    if (out_cap < 16384) out_cap = 131072;
    uint8_t *ob = (uint8_t *)malloc(out_cap);
    ZSTD_CStream *cs = g_zstd.createCStream();
    if (!ob || !cs) {
        if (cs) g_zstd.freeCStream(cs);
        free(ob);
        pthread_mutex_lock(&g_zstd_mu); g_zenc[slot].used = 0; pthread_mutex_unlock(&g_zstd_mu);
        return -ENOMEM;
    }
    size_t init_rc = g_zstd.initCStream(cs, level > 0 ? level : 3);
    if (g_zstd.isError(init_rc)) {
        g_zstd.freeCStream(cs);
        free(ob);
        pthread_mutex_lock(&g_zstd_mu); g_zenc[slot].used = 0; pthread_mutex_unlock(&g_zstd_mu);
        return -EIO;
    }
    g_zenc[slot].out_fd = out_fd;
    g_zenc[slot].cs = cs;
    g_zenc[slot].out_buf = ob;
    g_zenc[slot].out_cap = out_cap;
    return slot;
}

int32_t rab_zstd_enc_write(int32_t slot, const uint8_t *buf, uint64_t len) {
    if (slot < 0 || slot >= RAB_MAX_ZSTD || !g_zenc[slot].used) return -EINVAL;
    if (len == 0) return 0;
    if (!buf) return -EINVAL;
    RabZstdEnc *e = &g_zenc[slot];
    RabZstdInBuf in = { buf, (size_t)len, 0 };
    while (in.pos < in.size) {
        RabZstdOutBuf out = { e->out_buf, e->out_cap, 0 };
        size_t rc = g_zstd.compressStream(e->cs, &out, &in);
        if (g_zstd.isError(rc)) return -EIO;
        if (out.pos > 0) {
            int64_t w = rab_write_fd(e->out_fd, e->out_buf, (uint64_t)out.pos);
            if (w < 0) return (int32_t)w;
        }
    }
    return 0;
}

int32_t rab_zstd_enc_finish(int32_t slot) {
    if (slot < 0 || slot >= RAB_MAX_ZSTD || !g_zenc[slot].used) return -EINVAL;
    RabZstdEnc *e = &g_zenc[slot];
    int32_t res = 0;
    for (;;) {
        RabZstdOutBuf out = { e->out_buf, e->out_cap, 0 };
        size_t rem = g_zstd.endStream(e->cs, &out);
        if (g_zstd.isError(rem)) { res = -EIO; break; }
        if (out.pos > 0) {
            int64_t w = rab_write_fd(e->out_fd, e->out_buf, (uint64_t)out.pos);
            if (w < 0) { res = (int32_t)w; break; }
        }
        if (rem == 0) break;
    }
    g_zstd.freeCStream(e->cs);
    free(e->out_buf);
    e->cs = NULL; e->out_buf = NULL; e->out_cap = 0; e->out_fd = -1;
    pthread_mutex_lock(&g_zstd_mu); e->used = 0; pthread_mutex_unlock(&g_zstd_mu);
    return res;
}

void rab_zstd_enc_abort(int32_t slot) {
    if (slot < 0 || slot >= RAB_MAX_ZSTD || !g_zenc[slot].used) return;
    RabZstdEnc *e = &g_zenc[slot];
    if (e->cs) g_zstd.freeCStream(e->cs);
    free(e->out_buf);
    e->cs = NULL; e->out_buf = NULL; e->out_cap = 0; e->out_fd = -1;
    pthread_mutex_lock(&g_zstd_mu); e->used = 0; pthread_mutex_unlock(&g_zstd_mu);
}

int32_t rab_zstd_dec_open_fd(int32_t in_fd, uint64_t start_off, int32_t track_sha256) {
    if (!rab_zstd_ensure()) return -ENOTSUP;
    if (in_fd < 0) return -EINVAL;
    if (lseek(in_fd, (off_t)start_off, SEEK_SET) < 0) return -errno;
    int slot = -1;
    pthread_mutex_lock(&g_zstd_mu);
    for (int i = 0; i < RAB_MAX_ZSTD; i++) {
        if (!g_zdec[i].used) { g_zdec[i].used = 1; slot = i; break; }
    }
    pthread_mutex_unlock(&g_zstd_mu);
    if (slot < 0) return -EMFILE;
    size_t in_cap = g_zstd.DStreamInSize();
    if (in_cap < 16384) in_cap = 131072;
    uint8_t *ib = (uint8_t *)malloc(in_cap);
    ZSTD_DStream *ds = g_zstd.createDStream();
    if (!ib || !ds) {
        if (ds) g_zstd.freeDStream(ds);
        free(ib);
        pthread_mutex_lock(&g_zstd_mu); g_zdec[slot].used = 0; pthread_mutex_unlock(&g_zstd_mu);
        return -ENOMEM;
    }
    size_t init_rc = g_zstd.initDStream(ds);
    if (g_zstd.isError(init_rc)) {
        g_zstd.freeDStream(ds);
        free(ib);
        pthread_mutex_lock(&g_zstd_mu); g_zdec[slot].used = 0; pthread_mutex_unlock(&g_zstd_mu);
        return -EIO;
    }
    g_zdec[slot].in_fd = in_fd;
    g_zdec[slot].in_eof = 0;
    g_zdec[slot].track_sha = track_sha256 ? 1 : 0;
    g_zdec[slot].last_ret = 0;
    g_zdec[slot].ds = ds;
    g_zdec[slot].in_buf = ib;
    g_zdec[slot].in_cap = in_cap;
    g_zdec[slot].in_pos = 0;
    g_zdec[slot].in_size = 0;
    if (g_zdec[slot].track_sha) {
        rab_sw_sha256_init(&g_zdec[slot].sha);
        if (!g_zdec[slot].sha.ok) {
            g_zstd.freeDStream(ds);
            free(ib);
            pthread_mutex_lock(&g_zstd_mu); g_zdec[slot].used = 0; pthread_mutex_unlock(&g_zstd_mu);
            return -ENOSYS;
        }
    }
    return slot;
}

int64_t rab_zstd_dec_read(int32_t slot, uint8_t *buf, uint64_t cap) {
    if (slot < 0 || slot >= RAB_MAX_ZSTD || !g_zdec[slot].used || !buf) return -EINVAL;
    if (cap == 0) return 0;
    RabZstdDec *d = &g_zdec[slot];
    RabZstdOutBuf out = { buf, (size_t)cap, 0 };
    while (out.pos < out.size) {
        if (d->in_pos >= d->in_size) {
            if (d->in_eof) {
                if (out.pos > 0) return (int64_t)out.pos;
                if (d->last_ret != 0) return -EBADMSG;
                return 0;
            }
            ssize_t r;
            do {
                r = read(d->in_fd, d->in_buf, d->in_cap);
            } while (r < 0 && errno == EINTR);
            if (r < 0) return -errno;
            if (r == 0) {
                d->in_eof = 1;
                if (out.pos > 0) return (int64_t)out.pos;
                if (d->last_ret != 0) return -EBADMSG;
                return 0;
            }
            d->in_pos = 0;
            d->in_size = (size_t)r;
            if (d->track_sha) rab_sw_sha256_update(&d->sha, d->in_buf, d->in_size);
        }
        RabZstdInBuf in = { d->in_buf, d->in_size, d->in_pos };
        size_t ret = g_zstd.decompressStream(d->ds, &out, &in);
        if (g_zstd.isError(ret)) return -EBADMSG;
        d->in_pos = in.pos;
        d->last_ret = ret;
        if (out.pos > 0) return (int64_t)out.pos;
    }
    return (int64_t)out.pos;
}

int32_t rab_zstd_dec_drain_and_sha256(int32_t slot, uint8_t *out_digest32) {
    if (slot < 0 || slot >= RAB_MAX_ZSTD || !g_zdec[slot].used) return -EINVAL;
    uint8_t sink[65536];
    int32_t rc = 0;
    for (;;) {
        int64_t n = rab_zstd_dec_read(slot, sink, sizeof(sink));
        if (n < 0) { rc = (int32_t)n; break; }
        if (n == 0) break;
    }
    RabZstdDec *d = &g_zdec[slot];
    if (rc == 0 && out_digest32 && d->track_sha) {
        rc = rab_sw_sha256_final(&d->sha, out_digest32);
    } else if (d->track_sha) {
        rab_sw_sha256_free(&d->sha);
    }
    g_zstd.freeDStream(d->ds);
    free(d->in_buf);
    d->ds = NULL; d->in_buf = NULL; d->in_cap = 0; d->in_pos = 0; d->in_size = 0; d->in_fd = -1;
    pthread_mutex_lock(&g_zstd_mu); d->used = 0; pthread_mutex_unlock(&g_zstd_mu);
    return rc;
}

void rab_zstd_dec_close(int32_t slot) {
    if (slot < 0 || slot >= RAB_MAX_ZSTD || !g_zdec[slot].used) return;
    RabZstdDec *d = &g_zdec[slot];
    if (d->track_sha) rab_sw_sha256_free(&d->sha);
    if (d->ds) g_zstd.freeDStream(d->ds);
    free(d->in_buf);
    d->ds = NULL; d->in_buf = NULL; d->in_cap = 0; d->in_pos = 0; d->in_size = 0; d->in_fd = -1;
    pthread_mutex_lock(&g_zstd_mu); d->used = 0; pthread_mutex_unlock(&g_zstd_mu);
}

/* ---- Parallel file open helpers (RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) ---- */

static int rab_open_beneath_walk(int root_fd, const char *rel, int leaf_flags, mode_t leaf_mode) {
    if (!rel || rel[0] == '\0' || rel[0] == '/') return -EXDEV;
    int dir_fd = fcntl(root_fd, F_DUPFD_CLOEXEC, 0);
    if (dir_fd < 0) return -errno;
    const char *p = rel;
    for (;;) {
        const char *slash = strchr(p, '/');
        size_t len = slash ? (size_t)(slash - p) : strlen(p);
        if (len == 0 ||
            (len == 1 && p[0] == '.') ||
            (len == 2 && p[0] == '.' && p[1] == '.')) {
            close(dir_fd);
            return -EXDEV;
        }
        if (!slash) {
            int fd = openat(dir_fd, p, leaf_flags | O_NOFOLLOW | O_CLOEXEC, leaf_mode);
            int e = errno;
            close(dir_fd);
            return fd < 0 ? -e : fd;
        }
        char stack[256];
        char *comp = (len < sizeof(stack)) ? stack : (char *)malloc(len + 1);
        if (!comp) { close(dir_fd); return -ENOMEM; }
        memcpy(comp, p, len);
        comp[len] = '\0';
        int next = openat(dir_fd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int e = errno;
        if (comp != stack) free(comp);
        close(dir_fd);
        if (next < 0) return -e;
        dir_fd = next;
        p = slash + 1;
    }
}

static int rab_open_beneath(int root_fd, const char *rel, int flags) {
    struct open_how how;
    memset(&how, 0, sizeof(how));
    how.flags = (uint64_t)(flags | O_CLOEXEC);
    how.mode = 0;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    for (int attempt = 0; attempt < 16; attempt++) {
        long fd = syscall(SYS_openat2, root_fd, rel, &how, sizeof(how));
        if (fd >= 0) return (int)fd;
        if (errno == ENOSYS) return rab_open_beneath_walk(root_fd, rel, flags, 0);
        if (errno != EAGAIN) return -errno;
        if (attempt < 15) sched_yield();
    }
    return -EAGAIN;
}

static int rab_open_beneath_ro(int root_fd, const char *rel) {
    return rab_open_beneath(root_fd, rel, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
}

static int rab_open_beneath_parent_dir(int root_fd, const char *rel, const char **out_leaf) {
    const char *slash = strrchr(rel, '/');
    if (!slash) {
        *out_leaf = rel;
        int d = fcntl(root_fd, F_DUPFD_CLOEXEC, 0);
        return d < 0 ? -errno : d;
    }
    *out_leaf = slash + 1;
    size_t plen = (size_t)(slash - rel);
    char stack[512];
    char *pdir = (plen < sizeof(stack)) ? stack : (char *)malloc(plen + 1);
    if (!pdir) return -ENOMEM;
    memcpy(pdir, rel, plen);
    pdir[plen] = '\0';
    struct open_how how;
    memset(&how, 0, sizeof(how));
    how.flags = (uint64_t)(O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    how.mode = 0;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    int res = -EAGAIN;
    for (int attempt = 0; attempt < 16; attempt++) {
        long fd = syscall(SYS_openat2, root_fd, pdir, &how, sizeof(how));
        if (fd >= 0) { res = (int)fd; break; }
        if (errno == ENOSYS) {
            res = rab_open_beneath_walk(root_fd, pdir, O_RDONLY | O_DIRECTORY, 0);
            break;
        }
        if (errno != EAGAIN) { res = -errno; break; }
        if (attempt < 15) sched_yield();
    }
    if (pdir != stack) free(pdir);
    return res;
}

static int rab_cmp_desc_size(const void *a, const void *b, void *ctx) {
    const uint64_t *sizes = (const uint64_t *)ctx;
    uint64_t ia = *(const uint64_t *)a;
    uint64_t ib = *(const uint64_t *)b;
    if (sizes[ia] > sizes[ib]) return -1;
    if (sizes[ia] < sizes[ib]) return 1;
    return 0;
}

static int rab_online_cpus_clamped(int max_workers, uint64_t work_len) {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    int w = (n > 0) ? (int)n : 4;
    if (w < 1) w = 1;
    if (w > max_workers) w = max_workers;
    if ((uint64_t)w > work_len) w = (int)work_len;
    return w;
}

/* ---- Parallel inventory hashing + SEEK_DATA/SEEK_HOLE extent capture ---- */

typedef struct {
    int32_t root_fd;
    const char **paths;
    uint64_t count;
    const uint64_t *sizes;
    const uint64_t *inos;
    const int64_t *ctimes;
    const int64_t *ctime_nsecs;
    const uint64_t *order;
    uint8_t *out_digests;
    uint64_t *out_ext_meta;
    uint64_t next_idx;
    int32_t failed;
    int32_t first_rc;
    char first_err[512];
    pthread_mutex_t err_mu;
} RabHashJob;

typedef struct {
    RabHashJob *job;
    uint64_t *ext_pairs;
    uint64_t ext_len;
    uint64_t ext_cap;
    uint64_t *item_ext_off; /* local offset in ext_pairs for items this worker handled */
} RabHashWorker;

static void rab_hash_set_err(RabHashJob *j, int32_t rc, const char *msg) {
    __atomic_store_n(&j->failed, 1, __ATOMIC_RELAXED);
    pthread_mutex_lock(&j->err_mu);
    if (j->first_rc == 0) {
        j->first_rc = rc;
        snprintf(j->first_err, sizeof(j->first_err), "%s", msg);
    }
    pthread_mutex_unlock(&j->err_mu);
}

static int rab_hash_ext_push(RabHashWorker *w, uint64_t off, uint64_t len) {
    if (w->ext_len + 2 > w->ext_cap) {
        uint64_t ncap = (w->ext_cap == 0) ? 256 : w->ext_cap * 2;
        uint64_t *p = (uint64_t *)realloc(w->ext_pairs, (size_t)ncap * sizeof(uint64_t));
        if (!p) return -ENOMEM;
        w->ext_pairs = p;
        w->ext_cap = ncap;
    }
    w->ext_pairs[w->ext_len++] = off;
    w->ext_pairs[w->ext_len++] = len;
    return 0;
}

static void *rab_hash_worker_fn(void *arg) {
    RabHashWorker *w = (RabHashWorker *)arg;
    RabHashJob *j = w->job;
    const size_t buf_sz = 1048576U;
    uint8_t *buf = (uint8_t *)malloc(buf_sz);
    if (!buf) {
        rab_hash_set_err(j, -ENOMEM, "out of memory allocating hash buffer");
        return NULL;
    }
    while (!__atomic_load_n(&j->failed, __ATOMIC_RELAXED)) {
        if (g_stopped) {
            rab_hash_set_err(j, -ECANCELED, "stopped");
            break;
        }
        uint64_t pos = __atomic_fetch_add(&j->next_idx, 1ULL, __ATOMIC_RELAXED);
        if (pos >= j->count) break;
        uint64_t idx = j->order[pos];
        const char *rel = j->paths[idx];
        int fd = rab_open_beneath_ro(j->root_fd, rel);
        if (fd < 0) {
            char msg[512];
            snprintf(msg, sizeof(msg), "opening '%s': %s", rel, strerror(-fd));
            rab_hash_set_err(j, fd, msg);
            break;
        }
        struct stat before;
        if (fstat(fd, &before) != 0 || !S_ISREG(before.st_mode)) {
            int e = errno;
            close(fd);
            char msg[512];
            snprintf(msg, sizeof(msg), "system payload '%s' is not a regular file", rel);
            rab_hash_set_err(j, e ? -e : -EBADMSG, msg);
            break;
        }
        RabSha256 sha;
        rab_sw_sha256_init(&sha);
        int read_err = 0;
        for (;;) {
            ssize_t r = read(fd, buf, buf_sz);
            if (r < 0) {
                if (errno == EINTR) continue;
                read_err = -errno;
                break;
            }
            if (r == 0) break;
            rab_sw_sha256_update(&sha, buf, (size_t)r);
        }
        if (read_err < 0) {
            rab_sw_sha256_free(&sha);
            close(fd);
            char msg[512];
            snprintf(msg, sizeof(msg), "reading '%s': %s", rel, strerror(-read_err));
            rab_hash_set_err(j, read_err, msg);
            break;
        }
        if (rab_sw_sha256_final(&sha, j->out_digests + idx * 32ULL) != 0) {
            close(fd);
            rab_hash_set_err(j, -EIO, "OpenSSL SHA-256 failed");
            break;
        }

        /* Sparse extents via SEEK_DATA/SEEK_HOLE (matches tools/recab/src/inventory.rs). */
        uint64_t size = j->sizes[idx];
        uint64_t start_pair = w->ext_len / 2ULL;
        uint64_t num_pairs = 0;
        uint64_t has_ext = 1;
        uint64_t offset = 0;
        while (offset < size) {
            off_t ds = lseek(fd, (off_t)offset, SEEK_DATA);
            if (ds < 0) {
                if (errno == ENXIO) break;
                if (errno == EINVAL || errno == ENOTSUP || errno == EOPNOTSUPP) {
                    has_ext = 0;
                    num_pairs = 0;
                    break;
                }
                int e = errno;
                close(fd);
                char msg[512];
                snprintf(msg, sizeof(msg), "SEEK_DATA '%s': %s", rel, strerror(e));
                rab_hash_set_err(j, -e, msg);
                free(buf);
                return NULL;
            }
            off_t de = lseek(fd, ds, SEEK_HOLE);
            if (de < 0) {
                int e = errno;
                close(fd);
                char msg[512];
                snprintf(msg, sizeof(msg), "SEEK_HOLE '%s': %s", rel, strerror(e));
                rab_hash_set_err(j, -e, msg);
                free(buf);
                return NULL;
            }
            if (de <= ds) {
                close(fd);
                char msg[512];
                snprintf(msg, sizeof(msg), "invalid sparse extent from system filesystem at '%s'", rel);
                rab_hash_set_err(j, -EBADMSG, msg);
                free(buf);
                return NULL;
            }
            uint64_t next = ((uint64_t)de < size) ? (uint64_t)de : size;
            if (rab_hash_ext_push(w, (uint64_t)ds, next - (uint64_t)ds) < 0) {
                close(fd);
                rab_hash_set_err(j, -ENOMEM, "out of memory storing extents");
                free(buf);
                return NULL;
            }
            num_pairs++;
            offset = next;
        }
        close(fd);

        struct stat after;
        int pfd = rab_open_beneath(j->root_fd, rel, O_PATH | O_NOFOLLOW | O_CLOEXEC);
        int after_ok = (pfd >= 0 && fstat(pfd, &after) == 0);
        if (pfd >= 0) close(pfd);
        if (!after_ok ||
            after.st_dev != before.st_dev ||
            after.st_ino != before.st_ino ||
            (uint64_t)after.st_ino != j->inos[idx] ||
            (int64_t)after.st_ctim.tv_sec != j->ctimes[idx] ||
            (int64_t)after.st_ctim.tv_nsec != j->ctime_nsecs[idx]) {
            char msg[512];
            snprintf(msg, sizeof(msg), "system changed during inventory at '%s'", rel);
            rab_hash_set_err(j, -EBADMSG, msg);
            break;
        }
        /* Store worker id in high bits temporarily; fixed up after pthread_join. */
        j->out_ext_meta[idx * 3ULL + 0ULL] = has_ext;
        j->out_ext_meta[idx * 3ULL + 1ULL] = start_pair;
        j->out_ext_meta[idx * 3ULL + 2ULL] = num_pairs;
        w->item_ext_off[idx] = 1;
    }
    free(buf);
    return NULL;
}

int32_t rab_hash_batch_parallel(
    int32_t root_fd,
    const uint8_t *paths_buf, uint64_t paths_len, uint64_t count,
    const uint64_t *sizes,
    const uint64_t *inos,
    const int64_t *ctimes,
    const int64_t *ctime_nsecs,
    uint8_t *out_digests,
    uint64_t *out_ext_meta,
    uint64_t *out_ext_slot2,
    uint8_t *out_err, uint64_t err_cap
) {
    if (out_ext_slot2) { out_ext_slot2[0] = 0; out_ext_slot2[1] = 0; }
    if (out_err && err_cap > 0) out_err[0] = 0;
    if (count == 0) return 0;
    if (!paths_buf || !sizes || !inos || !ctimes || !ctime_nsecs || !out_digests || !out_ext_meta || !out_ext_slot2) {
        return -EINVAL;
    }
    const char **paths = (const char **)malloc((size_t)count * sizeof(const char *));
    uint64_t *order = (uint64_t *)malloc((size_t)count * sizeof(uint64_t));
    if (!paths || !order) { free(paths); free(order); return -ENOMEM; }
    uint64_t off = 0;
    for (uint64_t i = 0; i < count; i++) {
        if (off >= paths_len) { free(paths); free(order); return -EINVAL; }
        paths[i] = (const char *)(paths_buf + off);
        while (off < paths_len && paths_buf[off] != 0) off++;
        if (off >= paths_len) { free(paths); free(order); return -EINVAL; }
        off++;
        order[i] = i;
    }
    qsort_r(order, (size_t)count, sizeof(uint64_t), rab_cmp_desc_size, (void *)sizes);

    int nw = rab_online_cpus_clamped(16, count);
    RabHashJob job;
    memset(&job, 0, sizeof(job));
    job.root_fd = root_fd;
    job.paths = paths;
    job.count = count;
    job.sizes = sizes;
    job.inos = inos;
    job.ctimes = ctimes;
    job.ctime_nsecs = ctime_nsecs;
    job.order = order;
    job.out_digests = out_digests;
    job.out_ext_meta = out_ext_meta;
    pthread_mutex_init(&job.err_mu, NULL);

    RabHashWorker *workers = (RabHashWorker *)calloc((size_t)nw, sizeof(RabHashWorker));
    pthread_t *threads = (pthread_t *)calloc((size_t)nw, sizeof(pthread_t));
    if (!workers || !threads) {
        free(workers); free(threads); free(paths); free(order);
        pthread_mutex_destroy(&job.err_mu);
        return -ENOMEM;
    }
    for (int i = 0; i < nw; i++) {
        workers[i].job = &job;
        workers[i].item_ext_off = (uint64_t *)calloc((size_t)count, sizeof(uint64_t));
        if (!workers[i].item_ext_off) {
            rab_hash_set_err(&job, -ENOMEM, "out of memory");
        }
    }
    if (!job.failed) {
        if (nw == 1) {
            rab_hash_worker_fn(&workers[0]);
        } else {
            int started = 0;
            for (int i = 0; i < nw; i++) {
                if (pthread_create(&threads[i], NULL, rab_hash_worker_fn, &workers[i]) != 0) {
                    rab_hash_set_err(&job, -EAGAIN, "pthread_create failed");
                    break;
                }
                started++;
            }
            for (int i = 0; i < started; i++) {
                (void)pthread_join(threads[i], NULL);
            }
        }
    }

    int32_t rc = job.first_rc;
    if (rc != 0) {
        if (out_err && err_cap > 0) {
            snprintf((char *)out_err, (size_t)err_cap, "%s", job.first_err);
        }
    } else {
        uint64_t total_u64 = 0;
        for (int i = 0; i < nw; i++) total_u64 += workers[i].ext_len;
        uint64_t *merged = NULL;
        if (total_u64 > 0) {
            merged = (uint64_t *)malloc((size_t)total_u64 * sizeof(uint64_t));
            if (!merged) {
                rc = -ENOMEM;
            } else {
                uint64_t cursor_u64 = 0;
                for (int i = 0; i < nw; i++) {
                    uint64_t base_pair = cursor_u64 / 2ULL;
                    if (workers[i].ext_len > 0) {
                        memcpy(merged + cursor_u64, workers[i].ext_pairs, (size_t)workers[i].ext_len * sizeof(uint64_t));
                        cursor_u64 += workers[i].ext_len;
                    }
                    for (uint64_t idx = 0; idx < count; idx++) {
                        if (workers[i].item_ext_off[idx]) {
                            out_ext_meta[idx * 3ULL + 1ULL] += base_pair;
                        }
                    }
                }
            }
        }
        if (rc == 0) {
            int32_t slot = rab_buf_alloc_take((uint8_t *)merged, total_u64 * sizeof(uint64_t));
            if (slot < 0) {
                rc = slot;
            } else {
                out_ext_slot2[0] = (uint64_t)slot;
                out_ext_slot2[1] = total_u64;
            }
        }
    }

    for (int i = 0; i < nw; i++) {
        free(workers[i].ext_pairs);
        free(workers[i].item_ext_off);
    }
    free(workers);
    free(threads);
    free(paths);
    free(order);
    pthread_mutex_destroy(&job.err_mu);
    return rc;
}

/* ---- Parallel apply_fresh file copy (min(cpus, 8), LPT-sorted) ---- */

typedef struct {
    int32_t src_root_fd;
    int32_t dst_root_fd;
    const char **paths;
    uint64_t count;
    const uint64_t *sizes;
    const uint32_t *modes;
    const uint32_t *uids;
    const uint32_t *gids;
    const int64_t *mtimes;
    const int64_t *mtime_nsecs;
    const uint8_t *expected_sha256;
    const uint8_t *has_expected;
    const uint64_t *ext_meta;
    const uint64_t *ext_pairs;
    const uint64_t *xattr_meta;
    const uint64_t *xattr_desc;
    const uint8_t *xattr_data;
    const uint64_t *order;
    uint64_t *out_stats;
    uint8_t *out_digests;
    uint64_t next_idx;
    uint64_t bytes_written;
    uint64_t range_writes;
    uint64_t files_created;
    uint64_t metadata_updates;
    int32_t failed;
    int32_t first_rc;
    char first_err[512];
    pthread_mutex_t err_mu;
} RabCopyJob;

static void rab_copy_set_err(RabCopyJob *j, int32_t rc, const char *msg) {
    __atomic_store_n(&j->failed, 1, __ATOMIC_RELAXED);
    pthread_mutex_lock(&j->err_mu);
    if (j->first_rc == 0) {
        j->first_rc = rc;
        snprintf(j->first_err, sizeof(j->first_err), "%s", msg);
    }
    pthread_mutex_unlock(&j->err_mu);
}

static void rab_sha_feed_zeros(RabSha256 *sha, const uint8_t *zeros, size_t zlen, uint64_t rem) {
    while (rem > 0) {
        size_t take = (rem > (uint64_t)zlen) ? zlen : (size_t)rem;
        rab_sw_sha256_update(sha, zeros, take);
        rem -= (uint64_t)take;
    }
}

static void *rab_copy_worker_fn(void *arg) {
    RabCopyJob *j = (RabCopyJob *)arg;
    const size_t buf_sz = 1048576U;
    uint8_t *buf = NULL; /* Lazily allocated on first non-zero read or copy_file_range fallback. */
    static const uint8_t zeros[65536] = {0};

    while (!__atomic_load_n(&j->failed, __ATOMIC_RELAXED)) {
        if (g_stopped) {
            rab_copy_set_err(j, -ECANCELED, "stopped");
            break;
        }
        uint64_t pos = __atomic_fetch_add(&j->next_idx, 1ULL, __ATOMIC_RELAXED);
        if (pos >= j->count) break;
        uint64_t idx = j->order[pos];
        const char *rel = j->paths[idx];
        uint64_t size = j->sizes[idx];

        const char *leaf = NULL;
        int parent_fd = rab_open_beneath_parent_dir(j->dst_root_fd, rel, &leaf);
        if (parent_fd < 0) {
            char msg[512];
            snprintf(msg, sizeof(msg), "opening parent of '%s': %s", rel, strerror(-parent_fd));
            rab_copy_set_err(j, parent_fd, msg);
            break;
        }
        int out_fd = openat(parent_fd, leaf, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (out_fd < 0) {
            int e = errno;
            close(parent_fd);
            char msg[512];
            snprintf(msg, sizeof(msg), "creating '%s': %s", rel, strerror(e));
            rab_copy_set_err(j, -e, msg);
            break;
        }
        if (size > 0) {
            while (ftruncate(out_fd, (off_t)size) != 0) {
                if (errno == EINTR) continue;
                int e = errno;
                close(out_fd);
                (void)unlinkat(parent_fd, leaf, 0);
                close(parent_fd);
                char msg[512];
                snprintf(msg, sizeof(msg), "ftruncate '%s': %s", rel, strerror(e));
                rab_copy_set_err(j, -e, msg);
                free(buf);
                return NULL;
            }
        }
        int in_fd = rab_open_beneath_ro(j->src_root_fd, rel);
        if (in_fd < 0) {
            close(out_fd);
            (void)unlinkat(parent_fd, leaf, 0);
            close(parent_fd);
            char msg[512];
            snprintf(msg, sizeof(msg), "opening source '%s': %s", rel, strerror(-in_fd));
            rab_copy_set_err(j, in_fd, msg);
            break;
        }

        uint64_t has_ext = j->ext_meta[idx * 3ULL + 0ULL];
        uint64_t ext_start = j->ext_meta[idx * 3ULL + 1ULL];
        uint64_t ext_num = j->ext_meta[idx * 3ULL + 2ULL];
        uint64_t fallback_pair[2] = {0, size};
        const uint64_t *pairs = (has_ext && ext_num > 0) ? (j->ext_pairs + ext_start * 2ULL) : fallback_pair;
        uint64_t npairs = has_ext ? ext_num : (size > 0 ? 1ULL : 0ULL);

        int need_hash = j->has_expected[idx] != 0;
        RabSha256 sha;
        if (need_hash) rab_sw_sha256_init(&sha);
        uint64_t hash_pos = 0;
        uint64_t written = 0;
        uint64_t ranges = 0;
        int io_err = 0;

        for (uint64_t pi = 0; pi < npairs; pi++) {
            uint64_t eoff = pairs[pi * 2ULL];
            uint64_t elen = pairs[pi * 2ULL + 1ULL];
            if (need_hash && eoff > hash_pos) {
                rab_sha_feed_zeros(&sha, zeros, sizeof(zeros), eoff - hash_pos);
                hash_pos = eoff;
            }
            uint64_t off = eoff;
            uint64_t end = eoff + elen;
            int use_cfr = !need_hash;
            while (off < end && use_cfr) {
                loff_t in_o = (loff_t)off;
                loff_t out_o = (loff_t)off;
                size_t chunk = (size_t)((end - off > (uint64_t)(1024U * 1024U * 1024U)) ? (1024U * 1024U * 1024U) : (end - off));
                ssize_t n = copy_file_range(in_fd, &in_o, out_fd, &out_o, chunk, 0);
                if (n > 0) {
                    off += (uint64_t)n;
                    written += (uint64_t)n;
                    ranges++;
                } else if (n == 0) {
                    io_err = -EIO;
                    break;
                } else if (errno == EINTR) {
                    continue;
                } else if (errno == EXDEV || errno == EINVAL || errno == ENOSYS || errno == EOPNOTSUPP || errno == EPERM || errno == EBADF) {
                    use_cfr = 0;
                    break;
                } else {
                    io_err = -errno;
                    break;
                }
            }
            if (io_err < 0) break;
            if (off < end) {
                if (!buf) {
                    buf = (uint8_t *)malloc(buf_sz);
                    if (!buf) { io_err = -ENOMEM; break; }
                }
                while (off < end) {
                    size_t want = (end - off > (uint64_t)buf_sz) ? buf_sz : (size_t)(end - off);
                    ssize_t r;
                    do {
                        r = pread(in_fd, buf, want, (off_t)off);
                    } while (r < 0 && errno == EINTR);
                    if (r <= 0) { io_err = (r < 0) ? -errno : -EIO; break; }
                    int64_t w = rab_pwrite(out_fd, buf, (uint64_t)r, off);
                    if (w < 0) { io_err = (int)w; break; }
                    if (need_hash) rab_sw_sha256_update(&sha, buf, (size_t)r);
                    off += (uint64_t)r;
                    hash_pos = off;
                    written += (uint64_t)r;
                    ranges++;
                }
            }
            if (io_err < 0) break;
        }
        close(in_fd);
        if (io_err < 0) {
            if (need_hash) rab_sw_sha256_free(&sha);
            close(out_fd);
            (void)unlinkat(parent_fd, leaf, 0);
            close(parent_fd);
            char msg[512];
            snprintf(msg, sizeof(msg), "copying '%s': %s", rel, strerror(-io_err));
            rab_copy_set_err(j, io_err, msg);
            break;
        }
        if (need_hash) {
            if (size > hash_pos) {
                rab_sha_feed_zeros(&sha, zeros, sizeof(zeros), size - hash_pos);
            }
            uint8_t dig[32];
            if (rab_sw_sha256_final(&sha, dig) != 0) {
                close(out_fd);
                (void)unlinkat(parent_fd, leaf, 0);
                close(parent_fd);
                rab_copy_set_err(j, -EIO, "OpenSSL SHA-256 failed");
                break;
            }
            memcpy(j->out_digests + idx * 32ULL, dig, 32);
            if (memcmp(dig, j->expected_sha256 + idx * 32ULL, 32) != 0) {
                close(out_fd);
                (void)unlinkat(parent_fd, leaf, 0);
                close(parent_fd);
                char msg[512];
                snprintf(msg, sizeof(msg), "source file '%s' changed while copying", rel);
                rab_copy_set_err(j, -EBADMSG, msg);
                break;
            }
        }
        /* Order: fchown -> fchmod -> fsetxattr -> futimens (fchown clears caps & setuid). */
        if (fchown(out_fd, (uid_t)j->uids[idx], (gid_t)j->gids[idx]) != 0) {
            int e = errno;
            close(out_fd);
            (void)unlinkat(parent_fd, leaf, 0);
            close(parent_fd);
            char msg[512];
            snprintf(msg, sizeof(msg), "setting file owner of '%s': %s", rel, strerror(e));
            rab_copy_set_err(j, -e, msg);
            break;
        }
        if (fchmod(out_fd, (mode_t)j->modes[idx]) != 0) {
            int e = errno;
            close(out_fd);
            (void)unlinkat(parent_fd, leaf, 0);
            close(parent_fd);
            char msg[512];
            snprintf(msg, sizeof(msg), "setting file mode of '%s': %s", rel, strerror(e));
            rab_copy_set_err(j, -e, msg);
            break;
        }
        uint64_t xa_start = j->xattr_meta[idx * 2ULL + 0ULL];
        uint64_t xa_num = j->xattr_meta[idx * 2ULL + 1ULL];
        int xa_err = 0;
        for (uint64_t xi = 0; xi < xa_num; xi++) {
            const uint64_t *d = j->xattr_desc + (xa_start + xi) * 4ULL;
            uint64_t n_off = d[0], n_len = d[1], v_off = d[2], v_len = d[3];
            char nstack[256];
            char *cname = (n_len < sizeof(nstack)) ? nstack : (char *)malloc((size_t)n_len + 1);
            if (!cname) { xa_err = -ENOMEM; break; }
            if (n_len > 0) memcpy(cname, j->xattr_data + n_off, (size_t)n_len);
            cname[n_len] = '\0';
            const void *vp = (v_len > 0) ? (const void *)(j->xattr_data + v_off) : (const void *)"";
            int r = fsetxattr(out_fd, cname, vp, (size_t)v_len, 0);
            int e = errno;
            if (cname != nstack) free(cname);
            if (r != 0) { xa_err = -e; break; }
        }
        if (xa_err < 0) {
            close(out_fd);
            (void)unlinkat(parent_fd, leaf, 0);
            close(parent_fd);
            char msg[512];
            snprintf(msg, sizeof(msg), "setting xattrs on '%s': %s", rel, strerror(-xa_err));
            rab_copy_set_err(j, xa_err, msg);
            break;
        }
        struct timespec ts[2];
        ts[0].tv_sec = 0;
        ts[0].tv_nsec = UTIME_OMIT;
        ts[1].tv_sec = (time_t)j->mtimes[idx];
        ts[1].tv_nsec = (long)j->mtime_nsecs[idx];
        if (futimens(out_fd, ts) != 0) {
            int e = errno;
            close(out_fd);
            (void)unlinkat(parent_fd, leaf, 0);
            close(parent_fd);
            char msg[512];
            snprintf(msg, sizeof(msg), "setting file mtime of '%s': %s", rel, strerror(e));
            rab_copy_set_err(j, -e, msg);
            break;
        }
        struct stat st;
        if (fstat(out_fd, &st) == 0) {
            j->out_stats[idx * 6ULL + 0ULL] = (uint64_t)st.st_ino;
            j->out_stats[idx * 6ULL + 1ULL] = (uint64_t)st.st_size;
            j->out_stats[idx * 6ULL + 2ULL] = (uint64_t)st.st_mtim.tv_sec;
            j->out_stats[idx * 6ULL + 3ULL] = (uint64_t)st.st_mtim.tv_nsec;
            j->out_stats[idx * 6ULL + 4ULL] = (uint64_t)st.st_ctim.tv_sec;
            j->out_stats[idx * 6ULL + 5ULL] = (uint64_t)st.st_ctim.tv_nsec;
        }
        close(out_fd);
        close(parent_fd);
        __atomic_fetch_add(&j->bytes_written, written, __ATOMIC_RELAXED);
        __atomic_fetch_add(&j->range_writes, ranges, __ATOMIC_RELAXED);
        __atomic_fetch_add(&j->files_created, 1ULL, __ATOMIC_RELAXED);
        __atomic_fetch_add(&j->metadata_updates, 1ULL, __ATOMIC_RELAXED);
    }
    free(buf);
    return NULL;
}

int32_t rab_copy_fresh_parallel(
    int32_t src_root_fd,
    int32_t dst_root_fd,
    const uint8_t *paths_buf, uint64_t paths_len, uint64_t count,
    const uint64_t *sizes,
    const uint32_t *modes,
    const uint32_t *uids,
    const uint32_t *gids,
    const int64_t *mtimes,
    const int64_t *mtime_nsecs,
    const uint8_t *expected_sha256,
    const uint8_t *has_expected,
    const uint64_t *ext_meta,
    const uint64_t *ext_pairs,
    const uint64_t *xattr_meta,
    const uint64_t *xattr_desc,
    const uint8_t *xattr_data,
    uint64_t *out_stats,
    uint8_t *out_digests,
    uint64_t *out_counters4,
    uint8_t *out_err, uint64_t err_cap
) {
    if (out_counters4) memset(out_counters4, 0, 4 * sizeof(uint64_t));
    if (out_err && err_cap > 0) out_err[0] = 0;
    if (count == 0) return 0;
    if (!paths_buf || !sizes || !modes || !uids || !gids || !mtimes || !mtime_nsecs ||
        !expected_sha256 || !has_expected || !ext_meta || !xattr_meta ||
        !out_stats || !out_digests || !out_counters4) {
        return -EINVAL;
    }
    const char **paths = (const char **)malloc((size_t)count * sizeof(const char *));
    uint64_t *order = (uint64_t *)malloc((size_t)count * sizeof(uint64_t));
    if (!paths || !order) { free(paths); free(order); return -ENOMEM; }
    uint64_t off = 0;
    for (uint64_t i = 0; i < count; i++) {
        if (off >= paths_len) { free(paths); free(order); return -EINVAL; }
        paths[i] = (const char *)(paths_buf + off);
        while (off < paths_len && paths_buf[off] != 0) off++;
        if (off >= paths_len) { free(paths); free(order); return -EINVAL; }
        off++;
        order[i] = i;
    }
    qsort_r(order, (size_t)count, sizeof(uint64_t), rab_cmp_desc_size, (void *)sizes);

    RabCopyJob job;
    memset(&job, 0, sizeof(job));
    job.src_root_fd = src_root_fd;
    job.dst_root_fd = dst_root_fd;
    job.paths = paths;
    job.count = count;
    job.sizes = sizes;
    job.modes = modes;
    job.uids = uids;
    job.gids = gids;
    job.mtimes = mtimes;
    job.mtime_nsecs = mtime_nsecs;
    job.expected_sha256 = expected_sha256;
    job.has_expected = has_expected;
    job.ext_meta = ext_meta;
    job.ext_pairs = ext_pairs;
    job.xattr_meta = xattr_meta;
    job.xattr_desc = xattr_desc;
    job.xattr_data = xattr_data;
    job.order = order;
    job.out_stats = out_stats;
    job.out_digests = out_digests;
    pthread_mutex_init(&job.err_mu, NULL);

    int nw = rab_online_cpus_clamped(8, count);
    if (nw == 1) {
        rab_copy_worker_fn(&job);
    } else {
        pthread_t *threads = (pthread_t *)calloc((size_t)nw, sizeof(pthread_t));
        if (!threads) {
            rab_copy_set_err(&job, -ENOMEM, "out of memory");
        } else {
            int started = 0;
            for (int i = 0; i < nw; i++) {
                if (pthread_create(&threads[i], NULL, rab_copy_worker_fn, &job) != 0) {
                    rab_copy_set_err(&job, -EAGAIN, "pthread_create failed");
                    break;
                }
                started++;
            }
            for (int i = 0; i < started; i++) {
                (void)pthread_join(threads[i], NULL);
            }
            free(threads);
        }
    }

    out_counters4[0] = job.bytes_written;
    out_counters4[1] = job.range_writes;
    out_counters4[2] = job.files_created;
    out_counters4[3] = job.metadata_updates;
    int32_t rc = job.first_rc;
    if (rc != 0 && out_err && err_cap > 0) {
        snprintf((char *)out_err, (size_t)err_cap, "%s", job.first_err);
    }
    free(paths);
    free(order);
    pthread_mutex_destroy(&job.err_mu);
    return rc;
}

int32_t rab_kill_zero_esrch(int32_t pid) {
    if (kill((pid_t)pid, 0) != 0 && errno == ESRCH) {
        return 1;
    }
    return 0;
}

static void rab_enter_write_err(const char *msg) {
    (void)write(STDERR_FILENO, msg, strlen(msg));
}

static int rab_enter_mount(const char *src, const char *tgt, const char *fstype, unsigned long flags, const void *data, const char *err_msg) {
    if (mount(src, tgt, fstype, flags, data) != 0) {
        rab_enter_write_err(err_msg);
        return -1;
    }
    return 0;
}

static char **rab_unpack_cstrs(const uint8_t *buf, uint64_t len, uint64_t count) {
    char **arr = (char **)calloc((size_t)count + 1, sizeof(char *));
    if (!arr) return NULL;
    uint64_t pos = 0;
    for (uint64_t i = 0; i < count; i++) {
        if (pos >= len) { free(arr); return NULL; }
        arr[i] = (char *)(buf + pos);
        size_t slen = strnlen(arr[i], (size_t)(len - pos));
        if (pos + slen >= len) { free(arr); return NULL; }
        pos += (uint64_t)slen + 1;
    }
    arr[count] = NULL;
    return arr;
}

/*
 * Run a program inside the already-mounted other root in a private mount
 * namespace (`CLONE_NEWNS` + `MS_REC | MS_PRIVATE`). Parent ignores
 * SIGINT/SIGQUIT/SIGTERM while waiting so recab.lock is never dropped early.
 * `resolv_mode`: 0=none, 1=RunNm (/run/NetworkManager/resolv.conf), 2=EtcFile.
 * Returns child exit code (or 128 + sig), or negative errno on fork/wait failure.
 */
int32_t rab_enter_run(
    const char *other,
    int32_t read_only,
    int32_t resolv_mode,
    const char *program,
    const uint8_t *argv_buf, uint64_t argv_len, uint64_t argv_n,
    const uint8_t *envp_buf, uint64_t envp_len, uint64_t envp_n
) {
    if (argv_n >= 256 || envp_n >= 256) return -EINVAL;
    char other_dev[4096], other_proc[4096], other_sys[4096];
    char other_run[4096], other_tmp[4096], other_run_nm[4096];
    char other_run_nm_resolv[4096], other_etc_resolv[4096];
    if (snprintf(other_dev, sizeof(other_dev), "%s/dev", other) >= (int)sizeof(other_dev) ||
        snprintf(other_proc, sizeof(other_proc), "%s/proc", other) >= (int)sizeof(other_proc) ||
        snprintf(other_sys, sizeof(other_sys), "%s/sys", other) >= (int)sizeof(other_sys) ||
        snprintf(other_run, sizeof(other_run), "%s/run", other) >= (int)sizeof(other_run) ||
        snprintf(other_tmp, sizeof(other_tmp), "%s/tmp", other) >= (int)sizeof(other_tmp) ||
        snprintf(other_run_nm, sizeof(other_run_nm), "%s/run/NetworkManager", other) >= (int)sizeof(other_run_nm) ||
        snprintf(other_run_nm_resolv, sizeof(other_run_nm_resolv), "%s/run/NetworkManager/resolv.conf", other) >= (int)sizeof(other_run_nm_resolv) ||
        snprintf(other_etc_resolv, sizeof(other_etc_resolv), "%s/etc/resolv.conf", other) >= (int)sizeof(other_etc_resolv)) {
        return -ENAMETOOLONG;
    }
    pid_t parent_pid = getpid();
    sighandler_t old_int = signal(SIGINT, SIG_IGN);
    sighandler_t old_quit = signal(SIGQUIT, SIG_IGN);
    sighandler_t old_term = signal(SIGTERM, SIG_IGN);
    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        signal(SIGINT, old_int);
        signal(SIGQUIT, old_quit);
        signal(SIGTERM, old_term);
        return -e;
    }
    if (pid == 0) {
        signal(SIGINT, old_int);
        signal(SIGQUIT, old_quit);
        signal(SIGTERM, old_term);
        (void)prctl(PR_SET_PDEATHSIG, (unsigned long)SIGKILL, 0UL, 0UL, 0UL);
        if (getppid() != parent_pid) _exit(126);
        if (unshare(CLONE_NEWNS) != 0) {
            rab_enter_write_err("recab enter: unshare(CLONE_NEWNS) failed\n");
            _exit(126);
        }
        if (rab_enter_mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL, "recab enter: making mount tree private failed\n") != 0 ||
            rab_enter_mount(other, other, NULL, MS_BIND, NULL, "recab enter: binding the other root onto itself failed\n") != 0) {
            _exit(126);
        }
        if (read_only && rab_enter_mount(NULL, other, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL, "recab enter: remounting the private bind read-only failed\n") != 0) {
            _exit(126);
        }
        if (rab_enter_mount("/dev", other_dev, NULL, MS_BIND | MS_REC, NULL, "recab enter: binding /dev failed\n") != 0 ||
            rab_enter_mount("/proc", other_proc, NULL, MS_BIND | MS_REC, NULL, "recab enter: binding /proc failed\n") != 0 ||
            rab_enter_mount("/sys", other_sys, NULL, MS_BIND | MS_REC, NULL, "recab enter: binding /sys failed\n") != 0) {
            _exit(126);
        }
        (void)mount(NULL, other_sys, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
        if (rab_enter_mount("tmpfs", other_run, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755", "recab enter: mounting private /run tmpfs failed\n") != 0 ||
            rab_enter_mount("tmpfs", other_tmp, "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777", "recab enter: mounting private /tmp tmpfs failed\n") != 0) {
            _exit(126);
        }
        if (resolv_mode == 1) {
            if (mkdir(other_run_nm, 0755) != 0) {
                rab_enter_write_err("recab enter: creating /run/NetworkManager failed\n");
                _exit(126);
            }
            int fd = open(other_run_nm_resolv, O_CREAT | O_WRONLY, 0644);
            if (fd < 0) {
                rab_enter_write_err("recab enter: creating /run/NetworkManager/resolv.conf failed\n");
                _exit(126);
            }
            close(fd);
            if (rab_enter_mount("/etc/resolv.conf", other_run_nm_resolv, NULL, MS_BIND, NULL, "recab enter: binding /etc/resolv.conf into /run/NetworkManager failed\n") != 0 ||
                rab_enter_mount(NULL, other_run_nm_resolv, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL, "recab enter: making bound resolv.conf read-only failed\n") != 0) {
                _exit(126);
            }
        } else if (resolv_mode == 2) {
            if (rab_enter_mount("/etc/resolv.conf", other_etc_resolv, NULL, MS_BIND, NULL, "recab enter: binding /etc/resolv.conf failed\n") != 0 ||
                rab_enter_mount(NULL, other_etc_resolv, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL, "recab enter: making bound resolv.conf read-only failed\n") != 0) {
                _exit(126);
            }
        }
        if (chroot(other) != 0) {
            rab_enter_write_err("recab enter: chroot failed\n");
            _exit(126);
        }
        if (chdir("/") != 0) {
            rab_enter_write_err("recab enter: chdir(/) failed\n");
            _exit(126);
        }
        char *argv_ptrs[256];
        char *envp_ptrs[256];
        uint64_t pos = 0;
        for (uint64_t i = 0; i < argv_n; i++) {
            if (pos >= argv_len) _exit(126);
            argv_ptrs[i] = (char *)(argv_buf + pos);
            size_t slen = strnlen(argv_ptrs[i], (size_t)(argv_len - pos));
            if (pos + slen >= argv_len) _exit(126);
            pos += (uint64_t)slen + 1;
        }
        argv_ptrs[argv_n] = NULL;
        pos = 0;
        for (uint64_t i = 0; i < envp_n; i++) {
            if (pos >= envp_len) _exit(126);
            envp_ptrs[i] = (char *)(envp_buf + pos);
            size_t slen = strnlen(envp_ptrs[i], (size_t)(envp_len - pos));
            if (pos + slen >= envp_len) _exit(126);
            pos += (uint64_t)slen + 1;
        }
        envp_ptrs[envp_n] = NULL;
        execve(program, argv_ptrs, envp_ptrs);
        rab_enter_write_err("recab enter: exec failed\n");
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno == EINTR) continue;
        int e = errno;
        signal(SIGINT, old_int);
        signal(SIGQUIT, old_quit);
        signal(SIGTERM, old_term);
        return -e;
    }
    signal(SIGINT, old_int);
    signal(SIGQUIT, old_quit);
    signal(SIGTERM, old_term);
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}
