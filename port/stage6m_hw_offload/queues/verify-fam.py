#!/usr/bin/env python3
"""Exercise FAM initialization and DMA lifetime with simulated MMIO."""

from pathlib import Path
import subprocess
import tempfile


SOURCE = Path(__file__).resolve().parent
SHIM = r"""
#ifndef MOCK_LINUX_H
#define MOCK_LINUX_H
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
typedef uint32_t u32;
typedef uint32_t __le32;
typedef uint64_t dma_addr_t;
typedef uint64_t resource_size_t;
#define __iomem
#define BIT(n) (1UL << (n))
#define BIT_ULL(n) (1ULL << (n))
#define GENMASK(h, l) ((UINT32_MAX >> (31 - (h))) & (UINT32_MAX << (l)))
#define U32_MAX UINT32_MAX
#define SZ_4M 0x400000U
#define SZ_16M 0x1000000U
#define IORESOURCE_MEM 0x200
#define GFP_KERNEL 0
#define IS_ALIGNED(v, a) (((v) & ((a) - 1)) == 0)
#define min(a, b) ((a) < (b) ? (a) : (b))
#define min_t(t, a, b) min((t)(a), (t)(b))
#define round_down(x, y) ((x) & ~((__typeof__(x))(y) - 1))
#define lower_32_bits(x) ((u32)(x))
#define cpu_to_le32(x) ((u32)(x))
#define dma_wmb() ((void)0)
struct device { unsigned refs; };
struct resource { resource_size_t start, end; unsigned flags; };
#define resource_type(r) ((r)->flags)
#define resource_size(r) ((r)->end - (r)->start + 1)
static inline struct device *get_device(struct device *d) { d->refs++; return d; }
static inline void put_device(struct device *d) { assert(d->refs); d->refs--; }
extern bool mock_ack;
extern u32 fam[0x600/4];
extern unsigned int writes;
extern dma_addr_t mock_dma;
static inline u32 readl(void *p) { return *(u32 *)p; }
static inline void writel(u32 value, void *p) {
    ++writes;
    *(u32 *)p = value;
    if (p == &fam[0x510/4] && value && mock_ack)
        fam[0] |= 1;
}
#define readl_poll_timeout(p, val, cond, delay, timeout) \
    ((void)(delay), (void)(timeout), (val) = readl(p), (cond) ? 0 : -ETIMEDOUT)
static inline void *dma_alloc_coherent(struct device *dev, unsigned size, dma_addr_t *addr, int flags) {
    (void)dev;
    (void)flags;
    *addr = mock_dma;
    return calloc(1, size);
}
static inline void dma_free_coherent(struct device *dev, unsigned size, void *ptr, dma_addr_t addr) {
    (void)dev;
    (void)size;
    (void)addr;
    free(ptr);
}
#endif
"""

TEST = r"""
#include "mock-linux.h"
#include "hsan-woe-fam.h"
#include <stdio.h>

bool mock_ack;
u32 fam[0x600/4];
unsigned int writes;
dma_addr_t mock_dma = 0x86000000;
static u32 dp[0x400/4], eqm[0x400/4];

static int check_watchdog(void *ctx)
{
    return *(int *)ctx;
}

int main(void)
{
    struct resource mem = {0x90000000, 0x923fffff, IORESOURCE_MEM};
    struct device dev = {0};
    struct hsan_woe_fam pool = {0};
    int watchdog = -EIO;

    assert(hsan_woe_fam_prepare(&pool, &dev, &mem) == 0);
    assert(dev.refs == 1 && pool.block_count == 0x4000);
    assert(pool.blocks[0] == 0x90400000 && pool.blocks[0x3fff] == 0x923ff800);
    assert(hsan_woe_fam_publish(&pool, dp, eqm, fam, check_watchdog, &watchdog) == -EIO);
    assert(!writes && !pool.published);
    watchdog = 0;
    fam[0] = 1;
    assert(hsan_woe_fam_publish(&pool, dp, eqm, fam, check_watchdog, &watchdog) == -EBUSY);
    assert(!writes && !pool.published);
    fam[0] = 0;
    fam[0x50c/4] = 0x10000;
    fam[0x514/4] = 0x86000000;
    assert(hsan_woe_fam_publish(&pool, dp, eqm, fam, check_watchdog, &watchdog) == -EBUSY);
    assert(!writes && !pool.published);
    fam[0x514/4] = 0;
    fam[0x50c/4] = 0x10001;
    assert(hsan_woe_fam_publish(&pool, dp, eqm, fam, check_watchdog, &watchdog) == -EBUSY);
    assert(!writes && !pool.published);
    fam[0x50c/4] = 0x10000;
    mock_ack = true;
    assert(hsan_woe_fam_publish(&pool, dp, eqm, fam, check_watchdog, &watchdog) == 0);
    assert(pool.published && pool.ready && fam[0] == 1);
    assert(dp[0x28/4] == 0x10000000 && dp[0x1c/4] == 0x10000);
    assert(fam[0x514/4] == 0x86000000 && fam[0x50c/4] == 0x4000);
    assert(fam[0x504/4] == 0x2000 && eqm[0x388/4] == 0x40002000);
    assert(eqm[0xa4/4] == 8128 && dp[0x44/4] == 0);
    assert(hsan_woe_fam_release(&pool, false) == -EBUSY && dev.refs == 1);
    assert(hsan_woe_fam_release(&pool, true) == 0 && !pool.blocks && !dev.refs);

    memset(fam, 0, sizeof(fam));
    mock_ack = false;
    assert(hsan_woe_fam_prepare(&pool, &dev, &mem) == 0);
    assert(hsan_woe_fam_publish(&pool, dp, eqm, fam, check_watchdog, &watchdog) == -ETIMEDOUT);
    assert(pool.published && !pool.ready && pool.blocks && dev.refs == 1);
    assert(hsan_woe_fam_publish(&pool, dp, eqm, fam, check_watchdog, &watchdog) == -EBUSY);
    assert(hsan_woe_fam_release(&pool, false) == -EBUSY);
    assert(hsan_woe_fam_release(&pool, true) == 0 && !dev.refs);

    mock_dma = 0xffff0000;
    assert(hsan_woe_fam_prepare(&pool, &dev, &mem) == -ERANGE);
    mem.start += 4;
    assert(hsan_woe_fam_prepare(&pool, &dev, &mem) == -EINVAL);
    assert(!pool.blocks && !dev.refs);
    puts("FAM stock geometry, DMA size gate, cold admission and retention checks passed");
    return 0;
}
"""


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="hsan-woe-fam-") as tmp:
        path = Path(tmp)
        linux = path / "linux"
        linux.mkdir()
        (path / "mock-linux.h").write_text(SHIM, encoding="utf-8")
        (path / "test.c").write_text(TEST, encoding="utf-8")
        for name in ("bitops", "device", "dma-mapping", "errno", "io", "iopoll",
                     "ioport", "kernel", "limits", "sizes", "string", "types"):
            (linux / f"{name}.h").write_text('#include <mock-linux.h>\n', encoding="utf-8")
        exe = path / "test.exe"
        subprocess.run(["gcc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-I", str(path),
                        "-I", str(SOURCE), str(path / "test.c"), str(SOURCE / "hsan-woe-fam.c"),
                        "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)
