/* Linux counterpart of programs/procbench with the same subcommands:
 *
 *   startup <n> <child> [args..]         posix_spawn n children at once,
 *                                        time to first stdout byte each,
 *                                        RSS while all are resident
 *   spawn-wait <n> <child> [args..]      spawn, drain, wait, n times
 *   pingpong <rounds> <bytes> <child>..  message round trips over pipes
 *   stream <total> <child> [args..]      push total bytes through the child
 *   swap-cycle [--mib <n>] [--seed <n>] [--content <random|mixed>]
 *              [--phase-handshake] [--settle-swapcache] <child> [args..]
 *                                        evict an idle child's anonymous
 *                                        memory into zswap/swap via
 *                                        process_madvise(MADV_PAGEOUT) and
 *                                        measure resume latency and swap deltas
 *   swap-child <mib> <seed> <corrupt|-> [random|mixed]
 *
 * The child is any argv, so the same binary drives native children and
 * `wasmtime run --allow-precompiled <cwasm>` children for the
 * Linux+Wasmtime column. */
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "bench_metrics.h"

#ifndef MADV_PAGEOUT
#define MADV_PAGEOUT 21
#endif

extern char **environ;

#define STREAM_CHUNK_BYTES (64 * 1024)
#define READ_CHUNK_BYTES (64 * 1024)
#define SWAP_PAGE_BYTES 4096u
#define SWAP_PAGES_PER_MIB (1024u * 1024u / SWAP_PAGE_BYTES)
#define SWAP_DEFAULT_MIB 64ull
#define SWAP_DEFAULT_SEED 0x5eed5eed5eed5eedull

static const char USAGE[] =
    "usage: procbench startup <n> <child> [args..] | spawn-wait <n> <child> [args..] | "
    "pingpong <rounds> <bytes> <child> [args..] | stream <total-bytes> <child> [args..] | "
    "swap-cycle [--mib <n>] [--seed <n>] [--content <random|mixed>] [--phase-handshake] "
    "[--settle-swapcache] <child> [args..] | "
    "swap-child <mib> <seed> <corrupt-page|-> [random|mixed]";

struct child {
    pid_t pid;
    int stdin_fd;
    int stdout_fd;
};

/* Spawns argv with fresh pipes on stdin and stdout; stderr is inherited.
 * The ends the parent keeps are O_CLOEXEC, or a later spawn inherits an
 * earlier child's stdin writer and that child never sees its stdin close. */
static struct child spawn_child(char **argv) {
    int stdin_pipe[2];
    int stdout_pipe[2];
    if (pipe2(stdin_pipe, O_CLOEXEC) != 0 || pipe2(stdout_pipe, O_CLOEXEC) != 0) {
        die("pipe2");
    }
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, stdin_pipe[0], STDIN_FILENO);
    posix_spawn_file_actions_adddup2(&actions, stdout_pipe[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, stdin_pipe[0]);
    posix_spawn_file_actions_addclose(&actions, stdin_pipe[1]);
    posix_spawn_file_actions_addclose(&actions, stdout_pipe[0]);
    posix_spawn_file_actions_addclose(&actions, stdout_pipe[1]);
    struct child child;
    int rc = posix_spawn(&child.pid, argv[0], &actions, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    if (rc != 0) {
        errno = rc;
        die("posix_spawn");
    }
    close(stdin_pipe[0]);
    close(stdout_pipe[1]);
    child.stdin_fd = stdin_pipe[1];
    child.stdout_fd = stdout_pipe[0];
    return child;
}

static void wait_child(pid_t pid) {
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        die("waitpid");
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        errno = 0;
        fprintf(stderr, "child exited with status %d\n", status);
        exit(1);
    }
}

static void write_exact(int fd, const unsigned char *data, size_t len) {
    size_t written = 0;
    while (written < len) {
        ssize_t wrote = write(fd, data + written, len - written);
        if (wrote < 0) {
            die("write to child");
        }
        written += (size_t)wrote;
    }
}

static void read_exact(int fd, unsigned char *data, size_t len) {
    size_t received = 0;
    while (received < len) {
        ssize_t got = read(fd, data + received, len - received);
        if (got < 0) {
            die("read from child");
        }
        if (got == 0) {
            errno = 0;
            die("the child closed its stdout early");
        }
        received += (size_t)got;
    }
}

static uint64_t drain(int fd) {
    static unsigned char buffer[READ_CHUNK_BYTES];
    uint64_t total = 0;
    for (;;) {
        ssize_t got = read(fd, buffer, sizeof buffer);
        if (got < 0) {
            die("read from child");
        }
        if (got == 0) {
            return total;
        }
        total += (uint64_t)got;
    }
}

/* Resident set size of one process in bytes, from /proc/<pid>/statm. */
static uint64_t resident_bytes(pid_t pid) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/statm", (int)pid);
    FILE *statm = fopen(path, "r");
    if (statm == NULL) {
        die("open /proc/<pid>/statm");
    }
    unsigned long size_pages = 0;
    unsigned long resident_pages = 0;
    if (fscanf(statm, "%lu %lu", &size_pages, &resident_pages) != 2) {
        errno = 0;
        die("parse /proc/<pid>/statm");
    }
    fclose(statm);
    return (uint64_t)resident_pages * (uint64_t)sysconf(_SC_PAGESIZE);
}

static void startup(uint64_t count, char **child_argv) {
    struct child *children = calloc((size_t)count, sizeof *children);
    uint64_t *spawned_at = calloc((size_t)count, sizeof *spawned_at);
    struct pollfd *fds = calloc((size_t)count, sizeof *fds);
    if (children == NULL || spawned_at == NULL || fds == NULL) {
        die("calloc");
    }
    struct latency_samples samples;
    samples_init(&samples, (size_t)count);

    uint64_t batch_started = monotonic_nanos();
    for (uint64_t index = 0; index < count; index++) {
        spawned_at[index] = monotonic_nanos();
        children[index] = spawn_child(child_argv);
        fds[index].fd = children[index].stdout_fd;
        fds[index].events = POLLIN;
    }
    uint64_t pending = count;
    while (pending > 0) {
        if (poll(fds, (nfds_t)count, -1) < 0) {
            die("poll");
        }
        uint64_t now = monotonic_nanos();
        for (uint64_t index = 0; index < count; index++) {
            if (fds[index].fd < 0 || (fds[index].revents & (POLLIN | POLLHUP)) == 0) {
                continue;
            }
            unsigned char first[READ_CHUNK_BYTES];
            ssize_t got = read(fds[index].fd, first, sizeof first);
            if (got < 0) {
                die("read from child");
            }
            if (got == 0) {
                errno = 0;
                die("a child closed its stdout before producing output");
            }
            samples_record(&samples, now - spawned_at[index]);
            fds[index].fd = -1;
            pending--;
        }
    }
    uint64_t batch_elapsed = monotonic_nanos() - batch_started;

    uint64_t resident_total = 0;
    for (uint64_t index = 0; index < count; index++) {
        resident_total += resident_bytes(children[index].pid);
    }
    for (uint64_t index = 0; index < count; index++) {
        close(children[index].stdin_fd);
        drain(children[index].stdout_fd);
        close(children[index].stdout_fd);
        wait_child(children[index].pid);
    }

    printf("instance-startup:%llu\n", (unsigned long long)count);
    samples_report(&samples, "first_output");
    printf("bench.batch_ms=%.3f\n", (double)batch_elapsed / 1e6);
    printf("bench.memory_per_instance_bytes=%llu\n", (unsigned long long)(resident_total / count));
}

static void spawn_wait(uint64_t count, char **child_argv) {
    struct latency_samples samples;
    samples_init(&samples, (size_t)count);
    for (uint64_t index = 0; index < count; index++) {
        uint64_t started = monotonic_nanos();
        struct child child = spawn_child(child_argv);
        close(child.stdin_fd);
        drain(child.stdout_fd);
        close(child.stdout_fd);
        wait_child(child.pid);
        samples_record(&samples, monotonic_nanos() - started);
    }
    printf("spawn-wait:%llu\n", (unsigned long long)count);
    samples_report(&samples, "spawn_wait");
}

static void pingpong(uint64_t rounds, uint64_t bytes, char **child_argv) {
    struct child child = spawn_child(child_argv);
    unsigned char *message = malloc((size_t)bytes);
    unsigned char *reply = malloc((size_t)bytes);
    if (message == NULL || reply == NULL) {
        die("malloc");
    }
    struct latency_samples samples;
    samples_init(&samples, (size_t)rounds);
    for (uint64_t round = 0; round < rounds; round++) {
        for (uint64_t index = 0; index < bytes; index++) {
            message[index] = (unsigned char)(round + index);
        }
        uint64_t started = monotonic_nanos();
        write_exact(child.stdin_fd, message, (size_t)bytes);
        read_exact(child.stdout_fd, reply, (size_t)bytes);
        samples_record(&samples, monotonic_nanos() - started);
        if (memcmp(message, reply, (size_t)bytes) != 0) {
            errno = 0;
            die("the child returned a corrupted message");
        }
    }
    close(child.stdin_fd);
    drain(child.stdout_fd);
    close(child.stdout_fd);
    wait_child(child.pid);

    printf("pipe-pingpong:%llu\n", (unsigned long long)rounds);
    samples_report(&samples, "rtt");
}

struct stream_writer {
    int fd;
    uint64_t total;
};

static void *run_stream_writer(void *argument) {
    struct stream_writer *writer = argument;
    static unsigned char chunk[STREAM_CHUNK_BYTES];
    uint64_t written = 0;
    while (written < writer->total) {
        uint64_t len = writer->total - written;
        if (len > sizeof chunk) {
            len = sizeof chunk;
        }
        for (uint64_t index = 0; index < len; index++) {
            chunk[index] = (unsigned char)(written + index);
        }
        write_exact(writer->fd, chunk, (size_t)len);
        written += len;
    }
    close(writer->fd);
    return NULL;
}

static void stream(uint64_t total, char **child_argv) {
    struct child child = spawn_child(child_argv);
    struct stream_writer writer = {child.stdin_fd, total};
    uint64_t started = monotonic_nanos();
    pthread_t thread;
    int rc = pthread_create(&thread, NULL, run_stream_writer, &writer);
    if (rc != 0) {
        errno = rc;
        die("pthread_create");
    }
    uint64_t echoed = drain(child.stdout_fd);
    uint64_t elapsed = monotonic_nanos() - started;
    rc = pthread_join(thread, NULL);
    if (rc != 0) {
        errno = rc;
        die("pthread_join");
    }
    close(child.stdout_fd);
    wait_child(child.pid);
    if (echoed != total) {
        errno = 0;
        fprintf(stderr, "the child echoed %llu bytes, expected %llu\n",
                (unsigned long long)echoed, (unsigned long long)total);
        exit(1);
    }
    printf("pipe-stream:%llu\n", (unsigned long long)total);
    report_mib_per_second("mib_per_s", total, elapsed);
}

enum swap_content {
    SWAP_CONTENT_RANDOM = 0,
    SWAP_CONTENT_MIXED = 1,
};

/* Real prose and code corpus for compressible pages in `--content mixed`. */
static const char SWAP_TEXT_CORPUS[] =
    "Helios separates kernel memory and user memory into distinct ownership domains. "
    "The user pool serves page-granular allocations for Wasm linear memories and native "
    "address spaces, while the kernel heap remains bounded and non-swappable. Under "
    "Yellow pressure (25% to 50% free), idle instances are evicted in 2 MiB batches: "
    "all-zero pages are deduplicated in the shared radix slot table without touching "
    "storage, compressible pages are LZ4-compressed and packed into 64-byte granules "
    "inside user-pool frames, and incompressible or overflow pages spill to the "
    "virtio-blk scratch disk. Freed frames return to the buddy allocator where the "
    "virtio-balloon free-page reporter names 2 MiB contiguous runs back to the host "
    "hypervisor so QEMU drops the backing physical pages via MADV_DONTNEED. "
    "On Linux, the counterpart configures zswap with LZ4 compression in front of a "
    "virtio-blk swap device and reclaims the idle child's anonymous pages through "
    "process_madvise(MADV_PAGEOUT), exercising shrink_folio_list, swap_writepage, "
    "zswap_store, and swap-device spill on the same mixed page distribution.\n"
    "static void verify_page(uint64_t seed, uint64_t index, enum swap_content content) {\n"
    "    /* Deterministic per-page pattern keyed by (seed ^ index) for byte-exact checks. */\n"
    "    uint64_t state = seed ^ index;\n"
    "    state += 0x9E3779B97F4A7C15ull;\n"
    "    state = (state ^ (state >> 30)) * 0xBF58476D1CE4E5B9ull;\n"
    "    state = (state ^ (state >> 27)) * 0x94D049BB133111EBull;\n"
    "    return state ^ (state >> 31);\n"
    "}\n";

static uint64_t splitmix64_next(uint64_t *state) {
    *state += 0x9E3779B97F4A7C15ull;
    uint64_t z = *state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

static void fill_swap_page(uint64_t seed, uint64_t index, enum swap_content content, unsigned char *page) {
    if (content == SWAP_CONTENT_MIXED && (index % 4u) == 0u) {
        memset(page, 0, SWAP_PAGE_BYTES);
        return;
    }
    if (content == SWAP_CONTENT_MIXED && ((index % 4u) == 1u || (index % 4u) == 2u)) {
        uint64_t tag = seed ^ index;
        for (size_t i = 0; i < sizeof(uint64_t); i++) {
            page[i] = (unsigned char)((tag >> (i * 8u)) & 0xffu);
        }
        size_t corpus_len = sizeof(SWAP_TEXT_CORPUS) - 1u;
        size_t offset = (size_t)((seed + index * 257ull) % corpus_len);
        size_t written = sizeof(uint64_t);
        while (written < SWAP_PAGE_BYTES) {
            size_t avail = corpus_len - offset;
            size_t take = SWAP_PAGE_BYTES - written;
            if (avail < take) {
                take = avail;
            }
            memcpy(page + written, SWAP_TEXT_CORPUS + offset, take);
            written += take;
            offset = (offset + take) % corpus_len;
        }
        return;
    }
    uint64_t state = seed ^ index;
    for (size_t offset = 0; offset < SWAP_PAGE_BYTES; offset += sizeof(uint64_t)) {
        uint64_t word = splitmix64_next(&state);
        for (size_t i = 0; i < sizeof(uint64_t); i++) {
            page[offset + i] = (unsigned char)((word >> (i * 8u)) & 0xffu);
        }
    }
}

static enum swap_content parse_swap_content(const char *raw) {
    if (strcmp(raw, "random") == 0) {
        return SWAP_CONTENT_RANDOM;
    }
    if (strcmp(raw, "mixed") == 0) {
        return SWAP_CONTENT_MIXED;
    }
    fprintf(stderr, "%s\n", USAGE);
    exit(2);
}

static uint64_t parse_u64_any(const char *raw) {
    char *end = NULL;
    errno = 0;
    unsigned long long value = strtoull(raw, &end, 10);
    if (errno != 0 || end == raw || *end != '\0') {
        fprintf(stderr, "%s\n", USAGE);
        exit(2);
    }
    return (uint64_t)value;
}

static void swap_child(int argc, char **argv) {
    if (argc < 3 || argc > 4) {
        fprintf(stderr, "%s\n", USAGE);
        exit(2);
    }
    uint64_t mib = parse_count(argv[0], USAGE);
    uint64_t seed = parse_u64_any(argv[1]);
    bool has_corrupt = strcmp(argv[2], "-") != 0;
    uint64_t corrupt_page = has_corrupt ? parse_u64_any(argv[2]) : 0;
    enum swap_content content = argc == 4 ? parse_swap_content(argv[3]) : SWAP_CONTENT_RANDOM;
    uint64_t pages = mib * SWAP_PAGES_PER_MIB;
    if (has_corrupt && corrupt_page >= pages) {
        errno = 0;
        die("--corrupt-page out of range");
    }
    size_t total_bytes = (size_t)(pages * SWAP_PAGE_BYTES);
    unsigned char *region = mmap(NULL, total_bytes, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED) {
        die("mmap");
    }
    for (uint64_t i = 0; i < pages; i++) {
        fill_swap_page(seed, i, content, region + (size_t)i * SWAP_PAGE_BYTES);
    }
    if (has_corrupt) {
        region[(size_t)corrupt_page * SWAP_PAGE_BYTES] ^= 0xffu;
    }

    printf("filled=%llu\n", (unsigned long long)pages);
    fflush(stdout);

    unsigned char wake = 0;
    ssize_t got = read(STDIN_FILENO, &wake, 1);
    if (got < 0) {
        die("read wake byte");
    }
    if (got == 0) {
        errno = 0;
        die("parent closed stdin without waking child");
    }

    struct latency_samples samples;
    samples_init(&samples, (size_t)pages);
    volatile unsigned char sink = 0;
    for (uint64_t i = 0; i < pages; i++) {
        uint64_t started = monotonic_nanos();
        sink ^= region[(size_t)i * SWAP_PAGE_BYTES];
        samples_record(&samples, monotonic_nanos() - started);
    }
    (void)sink;

    unsigned char expected[SWAP_PAGE_BYTES];
    for (uint64_t i = 0; i < pages; i++) {
        fill_swap_page(seed, i, content, expected);
        const unsigned char *actual = region + (size_t)i * SWAP_PAGE_BYTES;
        if (memcmp(actual, expected, SWAP_PAGE_BYTES) != 0) {
            for (size_t off = 0; off < SWAP_PAGE_BYTES; off++) {
                if (actual[off] != expected[off]) {
                    fprintf(stderr, "page %llu differs at offset %zu: expected 0x%02x, found 0x%02x\n",
                            (unsigned long long)i, off, expected[off], actual[off]);
                    exit(1);
                }
            }
        }
    }

    samples_report(&samples, "resume");
    printf("verified=%llu\n", (unsigned long long)pages);
    fflush(stdout);
    munmap(region, total_bytes);
}

struct vmstat_swap {
    uint64_t pswpin;
    uint64_t pswpout;
    uint64_t zswpin;
    uint64_t zswpout;
    uint64_t zswpwb;
};

static struct vmstat_swap read_vmstat_swap(void) {
    struct vmstat_swap stats;
    memset(&stats, 0, sizeof stats);
    FILE *fp = fopen("/proc/vmstat", "r");
    if (fp == NULL) {
        die("open /proc/vmstat");
    }
    char key[128];
    unsigned long long val = 0;
    while (fscanf(fp, "%127s %llu", key, &val) == 2) {
        if (strcmp(key, "pswpin") == 0) {
            stats.pswpin = (uint64_t)val;
        } else if (strcmp(key, "pswpout") == 0) {
            stats.pswpout = (uint64_t)val;
        } else if (strcmp(key, "zswpin") == 0) {
            stats.zswpin = (uint64_t)val;
        } else if (strcmp(key, "zswpout") == 0) {
            stats.zswpout = (uint64_t)val;
        } else if (strcmp(key, "zswpwb") == 0) {
            stats.zswpwb = (uint64_t)val;
        }
    }
    fclose(fp);
    return stats;
}

static uint64_t sat_sub(uint64_t after, uint64_t before) {
    return after > before ? after - before : 0;
}

static void cgroup_control_path(char *path, size_t size, const char *file) {
    FILE *fp = fopen("/proc/self/cgroup", "r");
    if (fp == NULL) {
        die("open /proc/self/cgroup");
    }
    char line[512];
    char cgroup[256] = {0};
    while (fgets(line, sizeof line, fp) != NULL) {
        if (strncmp(line, "0::", 3) == 0) {
            snprintf(cgroup, sizeof cgroup, "%s", line + 3);
            cgroup[strcspn(cgroup, "\n")] = '\0';
            break;
        }
    }
    fclose(fp);
    if (cgroup[0] != '/') {
        errno = 0;
        die("cgroup v2 path missing from /proc/self/cgroup");
    }
    snprintf(path, size, "/sys/fs/cgroup%s/%s", cgroup, file);
}

/* Writes one cgroup control file and returns its errno, restoring errno to
 * zero on success so a tolerated EAGAIN does not leak into later diagnostics. */
static int write_cgroup_file(const char *file, const char *value) {
    char path[512];
    cgroup_control_path(path, sizeof path, file);
    FILE *fp = fopen(path, "w");
    if (fp == NULL) {
        return errno;
    }
    int error = 0;
    if (fputs(value, fp) == EOF) {
        error = errno;
    }
    if (fclose(fp) != 0 && error == 0) {
        error = errno;
    }
    errno = 0;
    return error;
}

static uint64_t swap_devices_inflight(void) {
    FILE *swaps = fopen("/proc/swaps", "r");
    if (swaps == NULL) {
        return 0;
    }
    uint64_t inflight = 0;
    char line[512];
    if (fgets(line, sizeof line, swaps) != NULL) {
        while (fgets(line, sizeof line, swaps) != NULL) {
            char device[256] = {0};
            if (sscanf(line, "%255s", device) != 1 || strncmp(device, "/dev/", 5) != 0) {
                continue;
            }
            char resolved[512];
            ssize_t len = readlink(device, resolved, sizeof(resolved) - 1);
            const char *path = device;
            if (len >= 0) {
                resolved[len] = '\0';
                path = resolved;
            }
            const char *name = strrchr(path, '/');
            name = name == NULL ? path : name + 1;
            char stat_path[1024];
            snprintf(stat_path, sizeof stat_path, "/sys/class/block/%s/stat", name);
            FILE *stat = fopen(stat_path, "r");
            if (stat == NULL) {
                continue;
            }
            unsigned long long fields[16] = {0};
            unsigned int count = 0;
            while (count < 16 && fscanf(stat, "%llu", &fields[count]) == 1) {
                count++;
            }
            fclose(stat);
            if (count > 8) {
                inflight += fields[8];
            }
        }
    }
    fclose(swaps);
    return inflight;
}

static void wait_for_swap_device_writes(void) {
    struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};
    for (int attempt = 0; attempt < 5000; attempt++) {
        if (swap_devices_inflight() == 0) {
            return;
        }
        nanosleep(&pause, NULL);
    }
    errno = 0;
    die("timed out waiting for swap device writes");
}

/* `MADV_PAGEOUT` submits virtio-blk writes asynchronously, and even a completed
 * write leaves a clean copy in swapcache that a later fault can use without
 * touching the device. Once those writes finish, reclaim exactly the bytes this
 * eviction wrote. Zswap writeback is suppressed only for the reclaim itself:
 * proactive reclaim otherwise invokes the zswap shrinker and moves compressed
 * entries the eviction deliberately left in RAM. */
static void settle_swapcache(uint64_t bytes) {
    if (bytes == 0) {
        return;
    }
    int error = write_cgroup_file("memory.zswap.writeback", "0");
    if (error != 0) {
        errno = error;
        die("write memory.zswap.writeback=0");
    }
    char request[128];
    snprintf(request, sizeof request, "%llu swappiness=max", (unsigned long long)bytes);
    error = write_cgroup_file("memory.reclaim", request);
    int restore_error = write_cgroup_file("memory.zswap.writeback", "1");
    if (restore_error != 0) {
        errno = restore_error;
        die("restore memory.zswap.writeback=1");
    }
    /* memory.reclaim reports EAGAIN when part of the requested bytes had
     * already been reclaimed; the bytes it could reclaim are still gone. */
    if (error != 0 && error != EAGAIN) {
        errno = error;
        die("write memory.reclaim");
    }
}

static void evict_child_anonymous_pages(pid_t pid) {
    int pidfd = (int)syscall(SYS_pidfd_open, pid, 0u);
    if (pidfd < 0) {
        die("pidfd_open");
    }
    char maps_path[64];
    snprintf(maps_path, sizeof maps_path, "/proc/%d/maps", (int)pid);
    FILE *maps = fopen(maps_path, "r");
    if (maps == NULL) {
        close(pidfd);
        die("open /proc/<pid>/maps");
    }
    struct iovec iovs[64];
    size_t count = 0;
    char line[512];
    while (fgets(line, sizeof line, maps) != NULL) {
        unsigned long long start = 0;
        unsigned long long end = 0;
        char perms[8] = {0};
        unsigned long long offset = 0;
        char dev[16] = {0};
        unsigned long long inode = 0;
        int matched = sscanf(line, "%llx-%llx %7s %llx %15s %llu",
                             &start, &end, perms, &offset, dev, &inode);
        if (matched < 6 || inode != 0 || perms[0] != 'r' || perms[1] != 'w' || perms[3] != 'p') {
            continue;
        }
        if (end <= start) {
            continue;
        }
        iovs[count].iov_base = (void *)(uintptr_t)start;
        iovs[count].iov_len = (size_t)(end - start);
        count++;
        if (count == 64) {
            if (syscall(SYS_process_madvise, pidfd, iovs, count, MADV_PAGEOUT, 0u) < 0) {
                fclose(maps);
                close(pidfd);
                die("process_madvise(MADV_PAGEOUT)");
            }
            count = 0;
        }
    }
    if (count > 0) {
        if (syscall(SYS_process_madvise, pidfd, iovs, count, MADV_PAGEOUT, 0u) < 0) {
            fclose(maps);
            close(pidfd);
            die("process_madvise(MADV_PAGEOUT)");
        }
    }
    fclose(maps);
    close(pidfd);
}

static char *read_line_fd(int fd) {
    size_t cap = 256;
    size_t len = 0;
    char *buf = malloc(cap);
    if (buf == NULL) {
        die("malloc");
    }
    for (;;) {
        unsigned char ch = 0;
        ssize_t got = read(fd, &ch, 1);
        if (got < 0) {
            die("read from child");
        }
        if (got == 0) {
            if (len == 0) {
                free(buf);
                return NULL;
            }
            break;
        }
        if (len + 1 >= cap) {
            cap *= 2;
            char *grown = realloc(buf, cap);
            if (grown == NULL) {
                die("realloc");
            }
            buf = grown;
        }
        buf[len++] = (char)ch;
        if (ch == '\n') {
            break;
        }
    }
    buf[len] = '\0';
    return buf;
}

static void phase_handshake(const char *phase) {
    printf("phase:%s\n", phase);
    fflush(stdout);
    unsigned char ack = 0;
    ssize_t got = read(STDIN_FILENO, &ack, 1);
    if (got <= 0) {
        errno = got < 0 ? errno : 0;
        die("phase handshake stdin closed");
    }
}

static void swap_cycle(int argc, char **argv) {
    uint64_t mib = SWAP_DEFAULT_MIB;
    uint64_t seed = SWAP_DEFAULT_SEED;
    enum swap_content content = SWAP_CONTENT_RANDOM;
    bool handshake = false;
    bool settle = false;
    int idx = 0;
    while (idx < argc && strncmp(argv[idx], "--", 2) == 0) {
        if (strcmp(argv[idx], "--mib") == 0 && idx + 1 < argc) {
            mib = parse_count(argv[idx + 1], USAGE);
            idx += 2;
        } else if (strcmp(argv[idx], "--seed") == 0 && idx + 1 < argc) {
            seed = parse_u64_any(argv[idx + 1]);
            idx += 2;
        } else if (strcmp(argv[idx], "--content") == 0 && idx + 1 < argc) {
            content = parse_swap_content(argv[idx + 1]);
            idx += 2;
        } else if (strcmp(argv[idx], "--phase-handshake") == 0) {
            handshake = true;
            idx += 1;
        } else if (strcmp(argv[idx], "--settle-swapcache") == 0) {
            settle = true;
            idx += 1;
        } else {
            fprintf(stderr, "%s\n", USAGE);
            exit(2);
        }
    }
    if (idx >= argc) {
        fprintf(stderr, "%s\n", USAGE);
        exit(2);
    }

    int child_base_argc = argc - idx;
    char **child_argv = calloc((size_t)(child_base_argc + 5), sizeof *child_argv);
    if (child_argv == NULL) {
        die("calloc");
    }
    for (int i = 0; i < child_base_argc; i++) {
        child_argv[i] = argv[idx + i];
    }
    char mib_str[32];
    char seed_str[32];
    snprintf(mib_str, sizeof mib_str, "%llu", (unsigned long long)mib);
    snprintf(seed_str, sizeof seed_str, "%llu", (unsigned long long)seed);
    child_argv[child_base_argc] = mib_str;
    child_argv[child_base_argc + 1] = seed_str;
    child_argv[child_base_argc + 2] = "-";
    child_argv[child_base_argc + 3] = content == SWAP_CONTENT_MIXED ? "mixed" : "random";
    child_argv[child_base_argc + 4] = NULL;

    uint64_t child_pages = mib * SWAP_PAGES_PER_MIB;
    struct vmstat_swap before = read_vmstat_swap();
    struct child child = spawn_child(child_argv);
    free(child_argv);

    char *filled = read_line_fd(child.stdout_fd);
    char expected_filled[64];
    snprintf(expected_filled, sizeof expected_filled, "filled=%llu", (unsigned long long)child_pages);
    if (filled == NULL || strncmp(filled, expected_filled, strlen(expected_filled)) != 0) {
        errno = 0;
        fprintf(stderr, "expected %s, got %s\n", expected_filled, filled ? filled : "<eof>");
        exit(1);
    }
    free(filled);

    if (handshake) {
        phase_handshake("before-eviction");
    }

    evict_child_anonymous_pages(child.pid);
    if (settle) {
        struct vmstat_swap evicted = read_vmstat_swap();
        wait_for_swap_device_writes();
        settle_swapcache(sat_sub(evicted.pswpout, before.pswpout) * SWAP_PAGE_BYTES);
    }

    if (handshake) {
        phase_handshake("after-eviction");
    }

    uint64_t resume_started = monotonic_nanos();
    unsigned char wake = '\n';
    write_exact(child.stdin_fd, &wake, 1);
    close(child.stdin_fd);

    char expected_verified[64];
    snprintf(expected_verified, sizeof expected_verified, "verified=%llu", (unsigned long long)child_pages);
    bool verified_ok = false;
    char *line = NULL;
    while ((line = read_line_fd(child.stdout_fd)) != NULL) {
        if (strncmp(line, "bench.", 6) == 0) {
            fputs(line, stdout);
        } else if (strncmp(line, expected_verified, strlen(expected_verified)) == 0) {
            verified_ok = true;
        }
        free(line);
    }
    close(child.stdout_fd);
    wait_child(child.pid);
    uint64_t resume_elapsed = monotonic_nanos() - resume_started;

    if (!verified_ok) {
        errno = 0;
        fprintf(stderr, "child did not report %s\n", expected_verified);
        exit(1);
    }

    struct vmstat_swap after = read_vmstat_swap();
    uint64_t pages_out_disk = sat_sub(after.pswpout, before.pswpout);
    uint64_t pages_out_store = sat_sub(after.zswpout, before.zswpout);
    uint64_t pages_in_disk = sat_sub(after.pswpin, before.pswpin);
    uint64_t pages_in_store = sat_sub(after.zswpin, before.zswpin);

    printf("swap-cycle:%llu\n", (unsigned long long)child_pages);
    printf("bench.resume_ms=%.3f\n", (double)resume_elapsed / 1e6);
    printf("bench.pages_out_pages=%llu\n", (unsigned long long)(pages_out_disk + pages_out_store));
    printf("bench.pages_out_store_pages=%llu\n", (unsigned long long)pages_out_store);
    printf("bench.pages_out_disk_raw_pages=%llu\n", (unsigned long long)pages_out_disk);
    printf("bench.pages_in_pages=%llu\n", (unsigned long long)(pages_in_disk + pages_in_store));
    printf("bench.faults_store_count=%llu\n", (unsigned long long)pages_in_store);
    printf("bench.faults_disk_count=%llu\n", (unsigned long long)pages_in_disk);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "%s\n", USAGE);
        return 2;
    }
    const char *command = argv[1];
    if (strcmp(command, "startup") == 0 && argc >= 4) {
        startup(parse_count(argv[2], USAGE), argv + 3);
    } else if (strcmp(command, "spawn-wait") == 0 && argc >= 4) {
        spawn_wait(parse_count(argv[2], USAGE), argv + 3);
    } else if (strcmp(command, "pingpong") == 0 && argc >= 5) {
        pingpong(parse_count(argv[2], USAGE), parse_count(argv[3], USAGE), argv + 4);
    } else if (strcmp(command, "stream") == 0 && argc >= 4) {
        stream(parse_count(argv[2], USAGE), argv + 3);
    } else if (strcmp(command, "swap-cycle") == 0 && argc >= 3) {
        swap_cycle(argc - 2, argv + 2);
    } else if (strcmp(command, "swap-child") == 0 && argc >= 5) {
        swap_child(argc - 2, argv + 2);
    } else {
        fprintf(stderr, "%s\n", USAGE);
        return 2;
    }
    return 0;
}
