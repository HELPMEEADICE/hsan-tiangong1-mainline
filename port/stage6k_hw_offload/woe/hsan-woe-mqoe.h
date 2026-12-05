/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _HSAN_WOE_MQOE_H
#define _HSAN_WOE_MQOE_H

#include <linux/types.h>

#define HSAN_MQOE_WLAN_TX_DCP_BYTES	0x40000
#define HSAN_MQOE_WLAN_RX_DCP_BYTES	0x20000
#define HSAN_MQOE_MODE2_CHANNEL_WORDS	13

/* Pool 2 uses the same numerical addresses for A9 physical and Quark command. */
struct hsan_mqoe_pool2_layout {
	u64 phys_start;
	u32 size;
	u64 wlan_tx_dcp;
	u64 wlan_rx_dcp;
};

struct hsan_mqoe_reg_word {
	u32 offset;
	u32 mask;
	u32 value;
};

struct hsan_mqoe_mode2_words {
	struct hsan_mqoe_reg_word reg[HSAN_MQOE_MODE2_CHANNEL_WORDS];
};

/* Offsets are relative to the MQOE resource. Values preserve stock write order. */
int hsan_mqoe_encode_mode2(unsigned int channel,
			  const struct hsan_mqoe_pool2_layout *pool,
			  struct hsan_mqoe_mode2_words *words);

#endif
