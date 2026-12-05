/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _HSAN_WOE_TX_H
#define _HSAN_WOE_TX_H

#include <linux/types.h>

#define HSAN_WOE_TX_PREFIX_LEN 16
#define HSAN_WOE_PIE_TX_DESC_WORDS 8

struct hsan_woe_tx_peer {
	u16 woe_user;
	u16 woe_user_offset;
	u8 pfe_vap;
	/* Bit 0 of the WOE software-user record at +20. */
	bool user_tx_flag;
};

/*
 * Prepare an untagged IPv4/IPv6 Band 1 AP unicast frame. The persistent TX
 * slot already contains the complete, checksum-ready Ethernet frame after
 * the reserved prefix. The caller holds the active WOE peer/TID/PTK binding.
 *
 * desc is a host-side descriptor image, separate from the live ring. The
 * caller publishes words 1..7 and packet bytes before committing word 0 with
 * its ownership bit, then rings the doorbell under the PIE TX producer lock.
 *
 * On failure neither the prefix nor desc changes.
 */
int hsan_woe_tx_encode(const struct hsan_woe_tx_peer *peer, u8 tid,
		       void *slot, unsigned int slot_len, unsigned int frame_len,
		       dma_addr_t slot_dma, __le32 desc[HSAN_WOE_PIE_TX_DESC_WORDS]);

#endif
