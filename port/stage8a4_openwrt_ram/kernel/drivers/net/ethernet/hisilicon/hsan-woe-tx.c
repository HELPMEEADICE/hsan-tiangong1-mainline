// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bitfield.h>
#include <linux/etherdevice.h>
#include <linux/limits.h>
#include <linux/unaligned.h>

#include "hsan-woe-tx.h"

/* PIE v300: one segment, special/direct TX, physical port 1 (WOE). */
#define PIE_TX_OWN		BIT(26)
#define PIE_TX_SPEC		BIT(28)
#define PIE_TX_EOF		BIT(29)
#define PIE_TX_SOF		BIT(30)
#define PIE_TX_WOE_USER		GENMASK(8, 0)
#define PIE_TX_FROM_DS		BIT(10)
#define PIE_TX_WOE_VAP_LOW	GENMASK(17, 12)
#define PIE_TX_TYPE		BIT(19)
#define PIE_TX_TID		GENMASK(30, 28)
#define PIE_TX_WOE_PORT		BIT(11)
#define PIE_TX_WOE_PORT_MAP	GENMASK(31, 30)
#define PIE_TX_TID_VALID	BIT(0)
#define PIE_TX_PORT_VALID	BIT(1)
#define PIE_TX_WOE_VAP		GENMASK(15, 8)

/* WOE prefix fields before reversing each 32-bit word. */
#define WOE_PREFIX_LINK		GENMASK(17, 16)
#define WOE_PREFIX_USER_FLAG	BIT(18)
#define WOE_PREFIX_WOE_VAP	GENMASK(15, 8)
#define WOE_PREFIX_TID		GENMASK(18, 16)
#define WOE_PREFIX_FROM_DS	BIT(20)
#define WOE_PREFIX_WOE_USER	GENMASK(31, 23)

int hsan_woe_tx_encode(const struct hsan_woe_tx_peer *peer, u8 tid,
		       void *slot, unsigned int slot_len, unsigned int frame_len,
		       dma_addr_t slot_dma, __le32 desc[HSAN_WOE_PIE_TX_DESC_WORDS])
{
	u32 user, control, peer_info;
	unsigned int dma_len;
	u8 *prefix = slot;
	const u8 *frame;
	u16 proto;

	if (!peer || !slot || !desc || tid > FIELD_MAX(PIE_TX_TID))
		return -EINVAL;
	user = peer->woe_user + peer->woe_user_offset;
	if (user > FIELD_MAX(PIE_TX_WOE_USER))
		return -ERANGE;
	if (frame_len < ETH_HLEN || frame_len > ETH_FRAME_LEN)
		return -EMSGSIZE;

	dma_len = HSAN_WOE_TX_PREFIX_LEN + frame_len;
	if (slot_len < dma_len)
		return -ENOSPC;
	if (slot_dma > U32_MAX - (dma_len - 1))
		return -ERANGE;

	frame = prefix + HSAN_WOE_TX_PREFIX_LEN;
	proto = get_unaligned_be16(frame + 2 * ETH_ALEN);
	if (!is_valid_ether_addr(frame) ||
	    (proto != ETH_P_IP && proto != ETH_P_IPV6 && proto != ETH_P_ARP))
		return -EOPNOTSUPP;

	/* The stock injection word selects link 0 and 1 as values 1 and 2. */
	control = FIELD_PREP(WOE_PREFIX_LINK, peer->band0 ? 1 : 2);
	if (peer->user_tx_flag)
		control |= WOE_PREFIX_USER_FLAG;
	peer_info = FIELD_PREP(WOE_PREFIX_WOE_VAP, peer->pfe_vap) |
		    FIELD_PREP(WOE_PREFIX_TID, tid) | WOE_PREFIX_FROM_DS |
		    FIELD_PREP(WOE_PREFIX_WOE_USER, user);
	put_unaligned_be32(control, prefix);
	put_unaligned_be32(0, prefix + 4);
	put_unaligned_be32(peer_info, prefix + 8);
	put_unaligned_be32(0, prefix + 12);

	desc[0] = cpu_to_le32(dma_len | PIE_TX_OWN | PIE_TX_SPEC | PIE_TX_EOF | PIE_TX_SOF);
	desc[1] = cpu_to_le32(slot_dma);
	desc[2] = cpu_to_le32(FIELD_PREP(PIE_TX_WOE_USER, user) | PIE_TX_FROM_DS |
			      FIELD_PREP(PIE_TX_WOE_VAP_LOW, peer->pfe_vap & 0x3f) |
			      PIE_TX_TYPE | FIELD_PREP(PIE_TX_TID, tid));
	desc[3] = cpu_to_le32(PIE_TX_WOE_PORT_MAP | PIE_TX_WOE_PORT);
	desc[4] = cpu_to_le32(PIE_TX_TID_VALID | PIE_TX_PORT_VALID |
			      FIELD_PREP(PIE_TX_WOE_VAP, peer->pfe_vap));
	desc[5] = 0;
	desc[6] = 0;
	desc[7] = 0;
	return 0;
}
