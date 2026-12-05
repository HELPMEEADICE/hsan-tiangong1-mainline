// SPDX-License-Identifier: GPL-2.0-only
#include <linux/errno.h>

#include "hsan-woe-mqoe.h"

#define MQOE_DCP_ALIGN	16U
#define MQOE_ADDR_LIMIT	(1ULL << 32)

static bool hsan_mqoe_ring_fits(u64 start, u32 size, u64 pool_start, u64 pool_end)
{
	return start >= pool_start && start < pool_end && size <= pool_end - start;
}

int hsan_mqoe_encode_mode2(unsigned int channel,
			  const struct hsan_mqoe_pool2_layout *pool,
			  struct hsan_mqoe_mode2_words *words)
{
	u64 pool_end;
	u32 tx_command, rx_command, stride;
	u32 mode_shift, channel_bit;

	if (channel != 8 && channel != 9)
		return -EINVAL;
	if ((pool->wlan_tx_dcp | pool->wlan_rx_dcp) & (MQOE_DCP_ALIGN - 1))
		return -EINVAL;
	if (pool->phys_start >= MQOE_ADDR_LIMIT ||
	    pool->size > MQOE_ADDR_LIMIT - pool->phys_start)
		return -ERANGE;
	pool_end = pool->phys_start + pool->size;
	if (!hsan_mqoe_ring_fits(pool->wlan_tx_dcp, HSAN_MQOE_WLAN_TX_DCP_BYTES,
				 pool->phys_start, pool_end) ||
	    !hsan_mqoe_ring_fits(pool->wlan_rx_dcp, HSAN_MQOE_WLAN_RX_DCP_BYTES,
				 pool->phys_start, pool_end))
		return -ERANGE;
	if (pool->wlan_tx_dcp < pool->wlan_rx_dcp + HSAN_MQOE_WLAN_RX_DCP_BYTES &&
	    pool->wlan_rx_dcp < pool->wlan_tx_dcp + HSAN_MQOE_WLAN_TX_DCP_BYTES)
		return -EINVAL;

	/* MQOE TX serves WLAN RX DCP. MQOE RX serves WLAN TX DCP. */
	tx_command = (u32)pool->wlan_rx_dcp + (channel - 8) * (HSAN_MQOE_WLAN_RX_DCP_BYTES / 2);
	rx_command = (u32)pool->wlan_tx_dcp + (channel - 8) * (HSAN_MQOE_WLAN_TX_DCP_BYTES / 2);
	stride = 4 * channel;
	mode_shift = 2 * channel;
	channel_bit = 1U << channel;
	*words = (struct hsan_mqoe_mode2_words) { .reg = {
		{ 0x2000 + stride, ~0U, tx_command },
		{ 0x2100 + stride, ~0U, 12 },
		{ 0x2408, 3U << mode_shift, 2U << mode_shift },
		{ 0x240c, channel_bit, 0 },
		{ 0x20c0 + stride, ~0U, 0 },
		{ 0x2080 + stride, ~0U, 0 },
		{ 0x2200 + stride, ~0U, 0 },
		{ 0x4000 + stride, ~0U, rx_command },
		{ 0x4100 + stride, ~0U, 13 },
		{ 0x4400, 3U << mode_shift, 2U << mode_shift },
		{ 0x4404, channel_bit, 0 },
		{ 0x40c0 + stride, ~0U, 12 },
		{ 0x4080 + stride, ~0U, 0x00040000 },
	} };
	return 0;
}
