/*
 * tg_fastlog.c — Optional Zero-Copy Log Reader Accelerator for TrapGuard Firewall (#673)
 *
 * Uses Linux splice(2) pipe-to-stdout zero-copy transfer (and probes io_uring kernel
 * support via syscall availability) with a portable POSIX pread(2) fallback on macOS/BSD.
 *
 * Build:
 *   cc -O2 -Wall -Wextra -o integrations/native/tg_fastlog integrations/native/tg_fastlog.c
 *
 * Usage:
 *   tg_fastlog <file_path> [byte_offset] [max_bytes]
 *   tg_fastlog --caps
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/syscall.h>
#endif

static int has_io_uring_syscall(void) {
#if defined(__linux__) && defined(__NR_io_uring_setup)
    /* Probe kernel support without allocating a ring (invalid 0 entries -> EINVAL if supported, ENOSYS if absent) */
    long rc = syscall(__NR_io_uring_setup, 0, NULL);
    return (rc < 0 && errno == ENOSYS) ? 0 : 1;
#else
    return 0;
#endif
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--caps") == 0) {
        int splice_ok = 0;
#ifdef __linux__
        splice_ok = 1;
#endif
        printf("{\"splice\":%d,\"io_uring\":%d,\"pread\":1}\n", splice_ok, has_io_uring_syscall());
        return 0;
    }

    if (argc < 2) {
        fprintf(stderr, "Usage: %s <file_path> [offset] [max_bytes]\n", argv[0]);
        return 2;
    }

    const char *path = argv[1];
    off_t offset = (argc >= 3) ? (off_t)strtoll(argv[2], NULL, 10) : 0;
    size_t max_bytes = (argc >= 4) ? (size_t)strtoull(argv[3], NULL, 10) : (1024 * 1024);
    if (offset < 0) offset = 0;
    if (max_bytes == 0 || max_bytes > 16 * 1024 * 1024) max_bytes = 1024 * 1024;

    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        fprintf(stderr, "tg_fastlog: open(%s) failed: %s\n", path, strerror(errno));
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        fprintf(stderr, "tg_fastlog: not a regular file\n");
        return 1;
    }
    if (offset >= st.st_size) {
        close(fd);
        return 0;
    }

    size_t remaining = (size_t)(st.st_size - offset);
    if (remaining > max_bytes) remaining = max_bytes;

#ifdef __linux__
    /* Zero-copy Linux splice(2) via kernel pipe buffer when stdout is a pipe */
    struct stat out_st;
    if (fstat(STDOUT_FILENO, &out_st) == 0 && S_ISFIFO(out_st.st_mode)) {
        loff_t loff = (loff_t)offset;
        while (remaining > 0) {
            size_t chunk = remaining > 65536 ? 65536 : remaining;
            ssize_t n = splice(fd, &loff, STDOUT_FILENO, NULL, chunk, SPLICE_F_MOVE);
            if (n < 0) {
                if (errno == EINTR) continue;
                break; /* fall through to pread fallback */
            }
            if (n == 0) break;
            remaining -= (size_t)n;
            offset = (off_t)loff;
        }
        if (remaining == 0) {
            close(fd);
            return 0;
        }
    }
#endif

    char buf[65536];
    while (remaining > 0) {
        size_t chunk = remaining > sizeof(buf) ? sizeof(buf) : remaining;
        ssize_t n = pread(fd, buf, chunk, offset);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return 1;
        }
        if (n == 0) break;
        size_t written = 0;
        while (written < (size_t)n) {
            ssize_t w = write(STDOUT_FILENO, buf + written, (size_t)n - written);
            if (w < 0) {
                if (errno == EINTR) continue;
                close(fd);
                return 1;
            }
            written += (size_t)w;
        }
        offset += n;
        remaining -= (size_t)n;
    }

    close(fd);
    return 0;
}
