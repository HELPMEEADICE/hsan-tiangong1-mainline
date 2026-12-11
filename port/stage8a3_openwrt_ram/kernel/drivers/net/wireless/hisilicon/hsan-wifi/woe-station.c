// SPDX-License-Identifier: GPL-2.0-only
#include <linux/align.h>
#include <linux/bitfield.h>
#include <linux/errno.h>
#include <linux/hsan-woe.h>
#include <linux/io.h>
#include <linux/log2.h>
#include <linux/sizes.h>

#include "hsan-woe-cop-mailbox.h"
#include "hsan-woe-pool.h"
#include "woe-station.h"

#define WOE_TID_TX	776
#define WOE_LINK_USER	777
#define WOE_PFE_USER	778
#define WOE_TX_PN	780
#define WOE_REORDER	789
#define WOE_MAC_MSDU	1024
#define WOE_REORDER_BYTES	SZ_8K
#define WOE_LINK_OFFSET	160
#define WOE_LINK_VALID	BIT(31)
#define WOE_LINK_SLOT	GENMASK(30, 29)
#define WOE_LINK_PRIMARY	BIT(27)
#define WOE_LINK_HW_USER	GENMASK(24, 16)
#define WOE_LINK_PORT_ENABLED	BIT(9)
#define WOE_LINK_VAP_CAP	BIT(8)
#define WOE_USER_LINK_PEER	GENMASK(8, 0)
#define WOE_USER_LINK_VAP	GENMASK(13, 9)
#define WOE_USER_LINK_BAND	GENMASK(15, 14)
#define WOE_USER_LINKS		GENMASK(31, 28)
#define WOE_USER_PRIMARY_LINK	GENMASK(19, 18)
#define WOE_TID_CONTROL		0x00f00000
#define WOE_TID_LINKS		GENMASK(31, 28)
#define WOE_BAND0_BUFFERS	SZ_2M

static const u16 hsan_woe_tid_depth[HSAN_WOE_TIDS] = {
	16384, 4096, 4096, 4096, 1024, 1024, 1024, 128,
};

struct hsan_woe_tid_buffers {
	u32 info;
	u32 address;
	u32 reorder;
	u32 control;
};

static int hsan_woe_station_buffers(const struct hsan_woe_region *ddr, u32 used, bool band0,
				     struct hsan_woe_tid_buffers *buffers)
{
	u32 first = band0 ? WOE_BAND0_BUFFERS : ALIGN(used, SZ_4K);
	u32 limit = band0 ? ddr->length : min_t(u32, ddr->length, WOE_BAND0_BUFFERS);
	u32 offset = first;
	unsigned int tid;

	for (tid = 0; tid < HSAN_WOE_TIDS; tid++) {
		u32 bytes = ALIGN(hsan_woe_tid_depth[tid] * sizeof(u32), SZ_4K);

		if (first < used || offset > limit || 2 * bytes + WOE_REORDER_BYTES > limit - offset)
			return -ENOSPC;
		buffers[tid] = (struct hsan_woe_tid_buffers) {
			.info = ddr->physical + offset,
			.address = ddr->physical + offset + bytes,
			.reorder = ddr->physical + offset + 2 * bytes,
			.control = WOE_TID_CONTROL | (ilog2(hsan_woe_tid_depth[tid]) << 16) |
				   FIELD_PREP(WOE_TID_LINKS, band0 ? BIT(0) : BIT(1)),
		};
		offset += 2 * bytes + WOE_REORDER_BYTES;
	}
	memset_io(ddr->base + first, 0, offset - first);
	wmb();
	return 0;
}

static int hsan_woe_station_tid(struct hsan_woe_cop_mailbox *cop,
				void __iomem *mac, unsigned int tid,
				const struct hsan_woe_tid_buffers *buffers)
{
	/* COP exposes the words of each 128-bit element in reverse order. */
	const u32 tx[] = { 0, buffers->control, buffers->info, buffers->address };
	const u32 reorder[] = { 0, 0, buffers->reorder, 0 };
	int ret;

	memset_io(mac, 0, 32);
	writel(buffers->info, mac);
	writel(buffers->address, mac + 4);
	writel(buffers->control, mac + 8);
	if (readl(mac) != buffers->info || readl(mac + 4) != buffers->address ||
	    readl(mac + 8) != buffers->control)
		return -EIO;
	ret = hsan_woe_cop_write_table(cop, WOE_TID_TX, tid * sizeof(tx), tx, ARRAY_SIZE(tx));
	if (ret)
		return ret;
	return hsan_woe_cop_write_table(cop, WOE_REORDER, tid * sizeof(reorder),
					reorder, ARRAY_SIZE(reorder));
}

static int hsan_woe_station_link_write(struct hsan_woe_cop_mailbox *cop,
				       void __iomem *link, unsigned int offset, u32 value)
{
	int ret;

	ret = hsan_woe_cop_write_table(cop, WOE_LINK_USER, offset, &value, 1);
	if (ret)
		return ret;
	return ioread32be(link + offset) == value ? 0 : -EIO;
}

int hsan_woe_station_publish(struct hsan_woe_cop_mailbox *cop,
			     const struct hsan_woe_region *ddr,
			     struct hsan_woe_station *station)
{
	const struct hsan_woe_table *heads = hsan_woe_pool_table(cop->pool, WOE_MAC_MSDU);
	const struct hsan_woe_table *links = hsan_woe_pool_table(cop->pool, WOE_LINK_USER);
	struct hsan_woe_tid_buffers buffers[HSAN_WOE_TIDS];
	const u16 hw_user = station->band0 ? HSAN_WOE_BAND0_USER : 0;
	const u8 vap = station->band0 ? HSAN_WOE_BAND0_VPORT : 0;
	const u8 band = station->band0 ? 0 : 1;
	const u8 link_vap = station->band0 ? HSAN_WOE_BAND0_AP_VAP : 0;
	const u32 pn[] = { 0, 1 };
	const u32 link = WOE_LINK_VALID | FIELD_PREP(WOE_LINK_SLOT, band) | WOE_LINK_PRIMARY |
			 FIELD_PREP(WOE_LINK_HW_USER, hw_user) | WOE_LINK_VAP_CAP;
	u32 user[] = {
		BIT(23) | BIT(18),
		0xfffc0000,
		(u32)vap << 24 | (u32)band << 22 | FIELD_PREP(WOE_USER_PRIMARY_LINK, band),
		FIELD_PREP(WOE_USER_LINKS, BIT(band)) | FIELD_PREP(GENMASK(26, 18), station->main_peer),
	};
	unsigned int row = HSAN_WOE_TIDS * station->main_peer;
	unsigned int link_offset = station->main_peer * sizeof(u32);
	unsigned int tid;
	int ret;

	/* XOE 777 is indexed by the WLAN peer on this chip. XOE 778 uses the WOE user. */
	if (!links || links->stride != sizeof(u32) || station->main_peer >= links->depth ||
	    !heads || heads->stride != 32 || row + HSAN_WOE_TIDS > heads->depth ||
	    station->main_peer >= 128 || station->link_peer != station->main_peer + WOE_LINK_OFFSET)
		return -EINVAL;
	if (ioread32be(links->base + link_offset) & WOE_LINK_VALID)
		return -EBUSY;
	/* XOE 778 carries four link records in COP word order, one per slot. */
	user[band] |= FIELD_PREP(WOE_USER_LINK_PEER, station->main_peer) |
		      FIELD_PREP(WOE_USER_LINK_VAP, link_vap) | FIELD_PREP(WOE_USER_LINK_BAND, band);
	ret = hsan_woe_station_buffers(ddr, cop->pool->ddr_used, station->band0, buffers);
	if (ret)
		return ret;
	for (tid = 0; tid < HSAN_WOE_TIDS; tid++) {
		ret = hsan_woe_station_tid(cop, heads->base + (row + tid) * heads->stride,
					   hw_user * HSAN_WOE_TIDS + tid, &buffers[tid]);
		if (ret)
			return ret;
		station->msdu_addr[tid] = buffers[tid].address;
	}
	ret = hsan_woe_cop_write_table(cop, WOE_TX_PN, station->main_peer * sizeof(pn),
				       pn, ARRAY_SIZE(pn));
	if (ret)
		return ret;
	ret = hsan_pie_woe_station_add(station->mac, vap, BIT(band), hw_user,
				      cop->watchdog_ready, cop->watchdog_context);
	if (ret)
		return ret;
	ret = hsan_woe_cop_write_table(cop, WOE_PFE_USER, hw_user * sizeof(user),
				       user, ARRAY_SIZE(user));
	if (ret)
		return ret;
	return hsan_woe_station_link_write(cop, links->base, link_offset, link);
}

int hsan_woe_station_authorize(struct hsan_woe_cop_mailbox *cop, u16 main_peer,
				 u16 hw_user, bool authorized)
{
	const struct hsan_woe_table *links = hsan_woe_pool_table(cop->pool, WOE_LINK_USER);
	unsigned int offset = main_peer * sizeof(u32);
	u32 old, updated;

	if (!links || links->stride != sizeof(u32) || main_peer >= links->depth)
		return -EINVAL;
	old = ioread32be(links->base + offset);
	if (!(old & WOE_LINK_VALID) || FIELD_GET(WOE_LINK_HW_USER, old) != hw_user)
		return -ENOENT;
	updated = authorized ? old | WOE_LINK_PORT_ENABLED : old & ~WOE_LINK_PORT_ENABLED;
	if (updated == old)
		return 0;
	return hsan_woe_station_link_write(cop, links->base, offset, updated);
}
