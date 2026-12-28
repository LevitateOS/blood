/*
 * Thin Linux syscall/ABI shim for blood/init.
 * Equivalent to Rust's `libc` / `tempfile` / `PermissionsExt` helpers:
 * zero business logic, only symlink, chmod, getpid, mkdtemp, errno,
 * and mode-preserving file write/copy.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

int32_t ri_errno(void) { return errno; }
int32_t ri_getpid(void) { return (int32_t)getpid(); }
int32_t ri_getcwd(uint8_t *buf, uint64_t cap) {
    if (!getcwd((char *)buf, (size_t)cap)) return -1;
    return (int32_t)strlen((const char *)buf);
}
int32_t ri_symlink(const char *target, const char *linkpath) { return symlink(target, linkpath); }
int32_t ri_chmod(const char *path, uint32_t mode) { return chmod(path, (mode_t)(mode & 07777U)); }

int32_t ri_mkdtemp(uint8_t *buf, uint64_t cap) {
    if (cap == 0) { errno = EINVAL; return -1; }
    size_t len = strnlen((const char *)buf, (size_t)cap);
    if (len >= (size_t)cap) { errno = EINVAL; return -1; }
    char *res = mkdtemp((char *)buf);
    if (!res) return -1;
    return (int32_t)strlen(res);
}

int32_t ri_write_file_mode(const char *path, const uint8_t *data, uint64_t len, uint32_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, (mode_t)(mode & 07777U));
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < (size_t)len) {
        ssize_t n = write(fd, data + off, (size_t)len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        off += (size_t)n;
    }
    if (fchmod(fd, (mode_t)(mode & 07777U)) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    if (close(fd) != 0) return -1;
    return 0;
}

int32_t ri_copy_file_mode(const char *src, const char *dst, uint32_t mode) {
    int in_fd = open(src, O_RDONLY | O_CLOEXEC);
    if (in_fd < 0) return -1;
    uint32_t use_mode = mode;
    if (use_mode == 0xFFFFFFFFU) {
        struct stat st;
        if (fstat(in_fd, &st) != 0) {
            int saved = errno;
            close(in_fd);
            errno = saved;
            return -1;
        }
        use_mode = (uint32_t)(st.st_mode & 07777U);
    }
    int out_fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, (mode_t)(use_mode & 07777U));
    if (out_fd < 0) {
        int saved = errno;
        close(in_fd);
        errno = saved;
        return -1;
    }
    uint8_t buf[65536];
    for (;;) {
        ssize_t n = read(in_fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            close(in_fd);
            close(out_fd);
            errno = saved;
            return -1;
        }
        if (n == 0) break;
        size_t off = 0;
        while (off < (size_t)n) {
            ssize_t w = write(out_fd, buf + off, (size_t)n - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                int saved = errno;
                close(in_fd);
                close(out_fd);
                errno = saved;
                return -1;
            }
            off += (size_t)w;
        }
    }
    if (fchmod(out_fd, (mode_t)(use_mode & 07777U)) != 0) {
        int saved = errno;
        close(in_fd);
        close(out_fd);
        errno = saved;
        return -1;
    }
    close(in_fd);
    if (close(out_fd) != 0) return -1;
    return 0;
}

/*
 * Check if `path` exists following symlinks (like Rust's Path::exists()).
 * Returns 1 if it exists, 0 if ENOENT/ENOTDIR/ELOOP, or -1 on other error.
 */
int32_t ri_stat_follow_exists(const char *path) {
    struct stat st;
    if (stat(path, &st) == 0) return 1;
    if (errno == ENOENT || errno == ENOTDIR || errno == ELOOP) return 0;
    return -1;
}

/*
 * Check if `path` is a directory following symlinks (like Rust's Path::is_dir()).
 */
int32_t ri_stat_follow_is_dir(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return S_ISDIR(st.st_mode) ? 1 : 0;
}

/*
 * Check if `path` is a regular file following symlinks (like Rust's Path::is_file()).
 */
int32_t ri_stat_follow_is_file(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return S_ISREG(st.st_mode) ? 1 : 0;
}
