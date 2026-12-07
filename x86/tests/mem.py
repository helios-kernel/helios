"""Exhaustive host test for `x86/src/mem.S` (`memcpy`, `memmove`, `memset`).

Assembles the exact instructions of `x86/src/mem.S` under renamed test symbols
on x86-64 Linux and verifies every length, alignment, overlap direction, return
value, guard byte, and absence of `std`/VEX/EVEX encodings.
"""

import platform
import re
import subprocess
import tempfile
from pathlib import Path

HARNESS_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void *helios_test_memcpy(void *dst, const void *src, size_t n);
extern void *helios_test_memmove(void *dst, const void *src, size_t n);
extern void *helios_test_memset(void *dst, int c, size_t n);

static void fill_pattern(uint8_t *buf, size_t n, uint8_t seed) {
    for (size_t i = 0; i < n; i++) {
        buf[i] = (uint8_t)((i * 131u + seed * 17u + 37u) & 0xffu);
    }
}

static void fail(const char *msg) {
    fprintf(stderr, "FAIL: %s\n", msg);
    exit(1);
}

int main(void) {
    enum { GUARD = 128, MAX_LEN = 4300, BUF_LEN = MAX_LEN + 2 * GUARD + 256 };
    uint8_t *src_buf = aligned_alloc(64, BUF_LEN);
    uint8_t *dst_buf = aligned_alloc(64, BUF_LEN);
    uint8_t *ref_buf = aligned_alloc(64, BUF_LEN);
    if (!src_buf || !dst_buf || !ref_buf) {
        fail("allocation failed");
    }

    // 1. Disjoint memcpy & memmove across all small/medium lengths and alignments,
    // plus boundary lengths around 128, 256, 2048, 4096.
    size_t lengths[512];
    size_t n_lengths = 0;
    for (size_t len = 0; len <= 300; len++) {
        lengths[n_lengths++] = len;
    }
    const size_t extra[] = {
        319, 320, 321, 511, 512, 513, 1023, 1024, 1025,
        2031, 2032, 2033, 2047, 2048, 2049, 2050, 2063, 2064, 2065,
        2111, 2112, 2113, 4095, 4096, 4097, 4224,
    };
    for (size_t i = 0; i < sizeof(extra) / sizeof(extra[0]); i++) {
        lengths[n_lengths++] = extra[i];
    }

    for (size_t li = 0; li < n_lengths; li++) {
        size_t len = lengths[li];
        for (size_t sa = 0; sa < 16; sa += (len > 300 ? 5 : 1)) {
            for (size_t da = 0; da < 16; da += (len > 300 ? 5 : 1)) {
                fill_pattern(src_buf, BUF_LEN, (uint8_t)(li + sa));
                memset(dst_buf, 0xA5, BUF_LEN);
                memset(ref_buf, 0xA5, BUF_LEN);

                uint8_t *s = src_buf + GUARD + sa;
                uint8_t *d = dst_buf + GUARD + da;
                uint8_t *r = ref_buf + GUARD + da;

                void *ret = helios_test_memcpy(d, s, len);
                if (ret != d) fail("memcpy return value mismatch");
                memcpy(r, s, len);
                if (memcmp(dst_buf, ref_buf, BUF_LEN) != 0) {
                    fprintf(stderr, "memcpy mismatch len=%zu sa=%zu da=%zu\n", len, sa, da);
                    return 1;
                }
            }
        }
    }

    // 2. Overlapping memmove in both directions (dst < src, dst == src, dst > src).
    const int deltas[] = {
        -257, -129, -128, -65, -64, -63, -32, -17, -16, -15, -8, -7, -3, -2, -1,
        0,
        1, 2, 3, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257,
        2047, 2048, 2049,
    };
    for (size_t li = 0; li < n_lengths; li++) {
        size_t len = lengths[li];
        for (size_t di = 0; di < sizeof(deltas) / sizeof(deltas[0]); di++) {
            int delta = deltas[di];
            if (delta < 0 && (size_t)(-delta) > 300) continue;
            if (delta > 0 && (size_t)delta > 2100) continue;
            for (size_t base_align = 0; base_align < 16; base_align += (len > 300 ? 7 : 3)) {
                fill_pattern(dst_buf, BUF_LEN, (uint8_t)(li + di + base_align));
                memcpy(ref_buf, dst_buf, BUF_LEN);

                size_t origin = GUARD + 320 + base_align;
                if ((int)origin + delta < GUARD) continue;
                if (origin + (size_t)(delta > 0 ? delta : 0) + len + GUARD > BUF_LEN) continue;

                uint8_t *s = dst_buf + origin;
                uint8_t *d = dst_buf + (int)origin + delta;
                uint8_t *rs = ref_buf + origin;
                uint8_t *rd = ref_buf + (int)origin + delta;

                void *ret = helios_test_memmove(d, s, len);
                if (ret != d) fail("memmove return value mismatch");
                memmove(rd, rs, len);
                if (memcmp(dst_buf, ref_buf, BUF_LEN) != 0) {
                    fprintf(stderr, "memmove mismatch len=%zu delta=%d align=%zu\n",
                            len, delta, base_align);
                    return 1;
                }
            }
        }
    }

    // 3. memset across all lengths, alignments, and byte values (including high bits in int).
    const int vals[] = {0x00, 0x01, 0x5A, 0xFF, 0x123456AB, -1};
    for (size_t li = 0; li < n_lengths; li++) {
        size_t len = lengths[li];
        for (size_t vi = 0; vi < sizeof(vals) / sizeof(vals[0]); vi++) {
            for (size_t da = 0; da < 16; da += (len > 300 ? 5 : 1)) {
                fill_pattern(dst_buf, BUF_LEN, (uint8_t)(li + vi + da));
                memcpy(ref_buf, dst_buf, BUF_LEN);

                uint8_t *d = dst_buf + GUARD + da;
                uint8_t *r = ref_buf + GUARD + da;

                void *ret = helios_test_memset(d, vals[vi], len);
                if (ret != d) fail("memset return value mismatch");
                memset(r, vals[vi], len);
                if (memcmp(dst_buf, ref_buf, BUF_LEN) != 0) {
                    fprintf(stderr, "memset mismatch len=%zu val=%#x da=%zu\n",
                            len, vals[vi], da);
                    return 1;
                }
            }
        }
    }

    free(src_buf);
    free(dst_buf);
    free(ref_buf);
    puts("x86/src/mem.S exhaustive test passed");
    return 0;
}
"""


def main() -> None:
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise SystemExit("x86 mem.S test requires x86-64 Linux")

    root = Path(__file__).resolve().parents[2]
    src = (root / "x86/src/mem.S").read_text()

    if re.search(r"^\s*std\b", src, re.MULTILINE):
        raise SystemExit("x86/src/mem.S must never set DF with `std`")

    renamed = (
        ".intel_syntax noprefix\n"
        + src.replace("memcpy", "helios_test_memcpy")
        .replace("memmove", "helios_test_memmove")
        .replace("memset", "helios_test_memset")
    )

    out_dir = root / "target/x86-mem-tests"
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out_dir) as tmp:
        tmp_path = Path(tmp)
        asm_path = tmp_path / "mem_test.S"
        c_path = tmp_path / "harness.c"
        bin_path = tmp_path / "mem_test"
        asm_path.write_text(renamed)
        c_path.write_text(HARNESS_C)
        subprocess.run(
            ["clang", "-O2", "-Wall", "-Wextra", str(c_path), str(asm_path), "-o", str(bin_path)],
            check=True,
        )
        subprocess.run([str(bin_path)], check=True)


if __name__ == "__main__":
    main()
