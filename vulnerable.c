/*
 * SPDX-License-Identifier: MIT
 *
 * Dirty Wrap - non-destructive vulnerability checker.
 *
 * Creates a temporary file, writes known contents, and uses the same kTLS
 * page-cache write primitive as DirtyWrap to overwrite the cached bytes with
 * a marker. The file is unlinked immediately after opening, so no test file
 * is left behind and no system file is ever touched.
 *
 * Exit codes:
 *   100 - vulnerable: page cache was mutated
 *   0   - not vulnerable: primitive ran, but cached bytes did not change
 *   2   - kTLS/TLS_TX unavailable; vulnerability state cannot be determined
 *   3   - inconclusive: old-kernel race did not win within the timeout
 *   1   - other runtime error
 */

#define _GNU_SOURCE

#include "utils.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <unistd.h>

#define CHECK_TIMEOUT_DEFAULT 3u
#define CHECK_TEST_FILE_SIZE 4096

static const unsigned char check_marker[] = "dirtywrap-vuln\n";
#define CHECK_MARKER_LEN (sizeof(check_marker) - 1)

static void usage(FILE *stream, const char *prog)
{
    fprintf(stream,
            "usage: %s [timeout_seconds]\n"
            "  Creates an unlinked temporary file and checks whether the\n"
            "  DirtyWrap kTLS primitive can mutate its page cache.\n"
            "  Exit: 100 vulnerable, 0 not vulnerable, 2 kTLS unavailable,\n"
            "        3 inconclusive, 1 runtime error\n",
            prog);
}

static int write_full(int fd, const void *buf, size_t len)
{
    const unsigned char *p = buf;

    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static int create_test_file(char *path, size_t path_size)
{
    static const char template[] = "dirtywrap-check-XXXXXX";
    unsigned char initial[CHECK_TEST_FILE_SIZE];
    int fd;

    if (path_size < sizeof(template)) {
        errno = EINVAL;
        return -1;
    }

    memcpy(path, template, sizeof(template));
    fd = mkstemp(path);
    if (fd < 0)
        return -1;

    memset(initial, 'A', sizeof(initial));
    if (write_full(fd, initial, sizeof(initial)) < 0)
        goto fail;
    (void)fsync(fd);
    if (close(fd) < 0) {
        fd = -1;
        goto fail;
    }
    return 0;

fail:
    {
        int saved_errno = errno;

        if (fd >= 0)
            close(fd);
        unlink(path);
        errno = saved_errno;
    }
    return -1;
}

static int cached_marker_matches(int fd)
{
    unsigned char buf[CHECK_MARKER_LEN];
    ssize_t got = pread(fd, buf, sizeof(buf), 0);

    if (got < 0)
        return -1;
    return (size_t)got == sizeof(buf) &&
           memcmp(buf, check_marker, sizeof(buf)) == 0;
}

static int parse_timeout(const char *value, unsigned *timeout)
{
    char *end = NULL;
    unsigned long parsed;

    errno = 0;
    parsed = strtoul(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' ||
        parsed == 0 || parsed > 3600)
        return -1;
    *timeout = (unsigned)parsed;
    return 0;
}

/* Hint only: returns 1 for kernels with splice_to_socket(), 0 for older
 * kernels, and -1 if uname/version parsing fails. */
static int kernel_deterministic_hint(void)
{
    struct utsname uts;
    int major;
    int minor;

    if (uname(&uts) < 0)
        return -1;
    if (sscanf(uts.release, "%d.%d", &major, &minor) != 2)
        return -1;
    return major > 6 || (major == 6 && minor >= 5);
}

int main(int argc, char **argv)
{
    char path[64];
    int target;
    int init_result;
    int patch_result;
    int mutated;
    int hint;
    unsigned timeout = CHECK_TIMEOUT_DEFAULT;
    const char *failed_step = NULL;

    if (argc > 1 && (!strcmp(argv[1], "-h") || !strcmp(argv[1], "--help"))) {
        usage(stdout, argv[0]);
        return 0;
    }
    if (argc > 2) {
        usage(stderr, argv[0]);
        return 2;
    }
    if (argc == 2 && parse_timeout(argv[1], &timeout) < 0) {
        usage(stderr, argv[0]);
        return 2;
    }

    if (create_test_file(path, sizeof(path)) < 0) {
        perror("create testfile");
        return 1;
    }

    target = open(path, O_RDONLY | O_CLOEXEC);
    if (target < 0) {
        int saved_errno = errno;

        unlink(path);
        errno = saved_errno;
        perror("open testfile");
        return 1;
    }
    (void)unlink(path);

    fprintf(stderr, "[+] testfile: %s (unlinked)\n", path);
    fprintf(stderr, "[+] payload:  %zu bytes\n", CHECK_MARKER_LEN);

    init_result = dirtywrap_init(&failed_step);
    if (init_result == DIRTYWRAP_INIT_UNAVAILABLE) {
        fprintf(stderr, "[?] %s: %s\n",
                failed_step ? failed_step : "kTLS", strerror(errno));
        fprintf(stderr,
                "[?] kTLS unavailable; kernel patch state cannot be "
                "determined\n");
        close(target);
        return 2;
    }
    if (init_result != DIRTYWRAP_INIT_OK) {
        fprintf(stderr, "[-] %s: %s\n",
                failed_step ? failed_step : "dirtywrap_init", strerror(errno));
        close(target);
        return 1;
    }

    patch_result = dirtywrap_patch_file(target, 0, check_marker,
                                        CHECK_MARKER_LEN, timeout);
    mutated = cached_marker_matches(target);
    close(target);

    if (mutated < 0) {
        perror("pread testfile");
        return 1;
    }
    if (mutated) {
        fprintf(stderr, "[!] VULNERABLE\n");
        return 100;
    }

    if (patch_result == DIRTYWRAP_PATCH_TIMEOUT) {
        hint = kernel_deterministic_hint();
        if (hint == 1) {
            fprintf(stderr,
                    "[-] not vulnerable (page cache unchanged after %u s)\n",
                    timeout);
            return 0;
        }
        fprintf(stderr,
                "[?] inconclusive: race path did not land within %u s\n",
                timeout);
        return 3;
    }

    fprintf(stderr, "[-] not vulnerable\n");
    return 0;
}
