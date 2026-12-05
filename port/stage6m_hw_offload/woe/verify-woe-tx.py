# SPDX-License-Identifier: GPL-2.0-only
"""Check the Stage 6m WOE prefix and PIE descriptor against fixed byte vectors."""
from pathlib import Path
import os
import subprocess
import tempfile

src = Path(__file__).resolve().parent
types = r'''#ifndef TEST_LINUX_TYPES
#define TEST_LINUX_TYPES
#include <stdint.h>
#include <stdbool.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint32_t __le32;
typedef uint64_t dma_addr_t;
#endif
'''
bitfield = r'''#include "types.h"
#define BIT(n) (1UL << (n))
#define GENMASK(high, low) (((1ULL << ((high) + 1)) - 1) & ~((1ULL << (low)) - 1))
#define FIELD_MAX(mask) ((mask) >> __builtin_ctzl(mask))
#define FIELD_PREP(mask, val) (((unsigned long long)(val) << __builtin_ctzl(mask)) & (mask))
'''
etherdevice = r'''#include <errno.h>
#include <string.h>
#include "types.h"
#define ETH_ALEN 6
#define ETH_HLEN 14
#define ETH_FRAME_LEN 1514
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86dd
#define ETH_P_ARP 0x0806
static inline bool is_valid_ether_addr(const u8 *src)
{
    return !(src[0] & 1) && memcmp(src, "\0\0\0\0\0\0", 6) != 0;
}
'''
unaligned = r'''#include "types.h"
#define cpu_to_le32(x) ((uint32_t)(x))
static inline u16 get_unaligned_be16(const u8 *src)
{
    return (src[0] << 8) | src[1];
}
static inline void put_unaligned_be32(u32 v, u8 *dst)
{
    dst[0] = v >> 24;
    dst[1] = v >> 16;
    dst[2] = v >> 8;
    dst[3] = v;
}
'''
test = r'''#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "hsan-woe-tx.h"

static void untouched(const u8 *slot, const u8 *original, const __le32 *desc)
{
    assert(!memcmp(slot, original, 1530));
    assert(!memcmp(desc, "\xa5\xa5\xa5\xa5\xa5\xa5\xa5\xa5"
                         "\xa5\xa5\xa5\xa5\xa5\xa5\xa5\xa5"
                         "\xa5\xa5\xa5\xa5\xa5\xa5\xa5\xa5"
                         "\xa5\xa5\xa5\xa5\xa5\xa5\xa5\xa5", 32));
}

int main(void)
{
    struct hsan_woe_tx_peer peer = {0};
    u8 slot[1530] = {0};
    u8 original[sizeof(slot)];
    __le32 desc[HSAN_WOE_PIE_TX_DESC_WORDS];
    u8 *frame = slot + HSAN_WOE_TX_PREFIX_LEN;
    const unsigned int len = 60;
    const dma_addr_t addr = 0x99824000ull;
    const u8 prefix[16] = { 0, 2, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0 };
    const __le32 words[8] = { 0x7400004c, 0x99824000, 0x00080400, 0xc0000800, 3, 0, 0, 0 };
    const u8 offset_prefix[16] = { 0, 6, 0, 0, 0, 0, 0, 0, 0x8a, 0x97, 0xe7, 0, 0, 0, 0, 0 };
    const __le32 offset_words[8] = {
        0x740005fa, 0x99824000, 0x700a7515, 0xc0000800, 0x0000e703, 0, 0, 0
    };

    memset(slot, 0x5a, sizeof(slot));
    frame[0] = 2;
    frame[12] = 8;
    frame[13] = 0;
    memcpy(original, slot, sizeof(slot));
    assert(!hsan_woe_tx_encode(&peer, 0, slot, sizeof(slot), len, addr, desc));
    assert(!memcmp(prefix, slot, sizeof(prefix)));
    assert(!memcmp(words, desc, sizeof(words)));
    assert(!memcmp(slot + 16, original + 16, sizeof(slot) - 16));

    peer = (struct hsan_woe_tx_peer){ .woe_user = 0x15, .woe_user_offset = 0x100,
                                     .pfe_vap = 0xe7, .user_tx_flag = true };
    frame[12] = 0x86;
    frame[13] = 0xdd;
    assert(!hsan_woe_tx_encode(&peer, 7, slot, sizeof(slot), 1514, addr, desc));
    assert(!memcmp(offset_prefix, slot, sizeof(offset_prefix)));
    assert(!memcmp(offset_words, desc, sizeof(offset_words)));

    memset(desc, 0xa5, sizeof(desc));
    memcpy(original, slot, sizeof(slot));
    assert(hsan_woe_tx_encode(&peer, 8, slot, sizeof(slot), len, addr, desc) == -EINVAL);
    untouched(slot, original, desc);
    assert(hsan_woe_tx_encode(&peer, 0, slot, sizeof(slot), 1515, addr, desc) == -EMSGSIZE);
    untouched(slot, original, desc);
    assert(hsan_woe_tx_encode(&peer, 0, slot, 75, len, addr, desc) == -ENOSPC);
    untouched(slot, original, desc);
    assert(hsan_woe_tx_encode(&peer, 0, slot, sizeof(slot), len, 0xffffffd0, desc) == -ERANGE);
    untouched(slot, original, desc);
    assert(hsan_woe_tx_encode(&peer, 0, slot, sizeof(slot), len, 0x100000000ull, desc) == -ERANGE);
    untouched(slot, original, desc);
    peer.woe_user_offset = 500;
    assert(hsan_woe_tx_encode(&peer, 0, slot, sizeof(slot), len, addr, desc) == -ERANGE);
    untouched(slot, original, desc);
    peer.woe_user_offset = 0;

    frame[12] = 0x88;
    frame[13] = 0x8e;
    memcpy(original, slot, sizeof(slot));
    assert(hsan_woe_tx_encode(&peer, 0, slot, sizeof(slot), len, addr, desc) == -EOPNOTSUPP);
    untouched(slot, original, desc);
    frame[12] = 0x08;
    frame[13] = 0x06;
    peer = (struct hsan_woe_tx_peer){0};
    memcpy(original, slot, sizeof(slot));
    assert(!hsan_woe_tx_encode(&peer, 0, slot, sizeof(slot), len, addr, desc));
    assert(!memcmp(prefix, slot, sizeof(prefix)));
    assert(!memcmp(words, desc, sizeof(words)));
    assert(!memcmp(slot + 16, original + 16, sizeof(slot) - 16));

    memset(desc, 0xa5, sizeof(desc));
    frame[13] = 0;
    frame[0] = 1;
    memcpy(original, slot, sizeof(slot));
    assert(hsan_woe_tx_encode(&peer, 0, slot, sizeof(slot), len, addr, desc) == -EOPNOTSUPP);
    untouched(slot, original, desc);

    frame[0] = 2;
    assert(!hsan_woe_tx_encode(&peer, 0, slot, sizeof(slot), len, 0xffffffb4, desc));
    assert(desc[1] == 0xffffffb4);
    puts("HSAN_WOE_TX_HOST_PASS");
    return 0;
}
'''

def main():
    with tempfile.TemporaryDirectory(prefix="hsan-woe-tx-test-") as directory:
        work = Path(directory)
        (work / "linux").mkdir()
        files = {
            "types.h": types, "bitfield.h": bitfield, "etherdevice.h": etherdevice,
            "limits.h": "#define U32_MAX UINT32_MAX\n", "unaligned.h": unaligned,
        }
        for name, content in files.items():
            (work / "linux" / name).write_text(content, newline="\n")
        (work / "test.c").write_text(test, newline="\n")
        binary = work / ("test.exe" if os.name == "nt" else "test")
        subprocess.run(
            ["gcc", "-Wall", "-Wextra", "-Werror", "-std=gnu11", "-I", str(work),
             "-I", str(src), str(src / "hsan-woe-tx.c"), str(work / "test.c"),
             "-o", str(binary)],
            check=True,
        )
        subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    main()

