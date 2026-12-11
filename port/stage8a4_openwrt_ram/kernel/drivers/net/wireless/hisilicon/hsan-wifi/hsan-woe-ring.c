// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bits.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/kernel.h>
#include <linux/log2.h>
#include <linux/mutex.h>
#include <linux/printk.h>
#include <linux/timekeeping.h>

#include "hsan-woe-mqoe.h"
#include "hsan-woe-ring.h"

#define WOE_RESET		0x1000
#define WOE_COP_DDR_START	0x1008
#define WOE_COP_DDR_END		0x100c
#define WOE_COP_AXI_AREA0	0x1230
#define WOE_MQOE_CH_ENABLE	0x1028
#define WOE_MAC_COMMON		0x43000
#define WOE_MAC_LUT		0x44000
#define WOE_MAC_GLOBAL		0x53000
#define WOE_MAC_RPU		0x56000
#define WOE_MAC_BAND_STRIDE	0x10000
#define WOE_WMAC_PHYSICAL	0x26000000
#define WOE_MQOE_TIMEOUT_MASK	0x808

struct woe_band {
	const struct hsan_woe_table *ba;
	const struct hsan_woe_table *complete;
	const struct hsan_woe_table *normal;
	const struct hsan_woe_table *small;
};

static void woe_update(void __iomem *reg, u32 mask, u32 value)
{
	writel(mask == U32_MAX ? value : (readl(reg) & ~mask) | value, reg);
}

int hsan_woe_ring_reset(struct hsan_woe_rings *rings,
			const struct hsan_woe_region *ddr)
{
	void __iomem *mqoe = rings->mqoe_regs;
	void __iomem *cop = rings->cop_regs;
	unsigned int channel;
	u32 state, ddr_bus;
	int err;

	lockdep_assert_held(rings->pool->owner_lock);
	if (!rings->watchdog_ready || !mqoe || !cop || !rings->eps_map ||
	    !rings->wlan_regs || !rings->pub || !ddr || ddr->physical < BIT(31) ||
	    !ddr->length || ddr->length > U32_MAX - ddr->physical)
		return -EINVAL;
	if (rings->pool->prepared || rings->reset || rings->pool->quarantined)
		return -EBUSY;
	err = rings->watchdog_ready(rings->watchdog_context);
	if (err)
		return err;
	if (readl(mqoe + WOE_RESET) & BIT(0) || readl(cop + WOE_RESET) & BIT(0) ||
	    readl(cop + 0x1010) & BIT(0))
		return -EBUSY;

	writel(1, mqoe + WOE_RESET);
	err = readl_poll_timeout(mqoe + WOE_RESET, state, !(state & BIT(0)),
				 100, 20000);
	if (err)
		goto quarantine;
	writel(0, mqoe + 0x1010);
	writel(58, mqoe + 0x1004);
	writel(16, mqoe + 0x100c);
	writel(1, mqoe + 0x1020);
	writel(0, mqoe + 0x1020);
	writel(100, mqoe + 0x780);
	writel(U32_MAX, mqoe + WOE_MQOE_CH_ENABLE);
	for (channel = 0; channel < 16; channel++) {
		u32 lane = 4 * channel;
		u32 shift = 2 * channel;
		u32 mode = (channel & 3) << shift;

		writel(1, mqoe + 0x180 + lane);
		writel(1, mqoe + 0x200 + lane);
		woe_update(mqoe + 0x300, 3U << shift, mode);
		writel(0, mqoe + 0x380 + lane);
		writel(1, mqoe + 0x480 + lane);
		writel(1, mqoe + 0x500 + lane);
		woe_update(mqoe + 0x784, 3U << shift, mode);
		writel(0, mqoe + 0x600 + lane);
		writel(0, mqoe + 0x700 + lane);
		writel(0, mqoe + 0x700 + lane);
	}
	woe_update(mqoe + 0x2400, ~0xe0b81ffeU | 0x0805e000U, 0x0805e000);
	writel(1, mqoe + WOE_MQOE_TIMEOUT_MASK);

	writel(1, cop + WOE_RESET);
	err = readl_poll_timeout(cop + WOE_RESET, state, !(state & BIT(0)),
				 100, 20000);
	if (err)
		goto quarantine;
	writel(0x80000000, cop + 0x1224);
	writel(0, cop + 0x1220);
	writel(1, cop + 0x1228);
	writel(0, cop + 0x161c);
	ddr_bus = ddr->physical & ~BIT(31);
	writel(ddr_bus, cop + WOE_COP_DDR_START);
	writel(ddr_bus + ddr->length, cop + WOE_COP_DDR_END);
	if (readl(cop + WOE_COP_DDR_START) != ddr_bus ||
	    readl(cop + WOE_COP_DDR_END) != ddr_bus + ddr->length) {
		err = -EIO;
		goto quarantine;
	}
	rings->ddr_physical = ddr->physical;
	rings->ddr_length = ddr->length;
	rings->reset = true;
	return 0;

quarantine:
	rings->pool->quarantined = true;
	return err;
}

static bool woe_register(void __iomem *base, const char *bank,
			 unsigned int offset, u32 mask, u32 value, bool publish)
{
	u32 observed;

	if (publish)
		woe_update(base + offset, mask, value);
	observed = readl(base + offset);
	if ((observed & mask) == value)
		return true;
	pr_err("hsan-woe %s %s+%#x expected=%#x mask=%#x got=%#x\n",
	       publish ? "publish" : "verify", bank, offset, value, mask, observed);
	return false;
}

#define woe_reg(base, offset, mask, value, publish) \
	woe_register(base, #base, offset, mask, value, publish)

static bool woe_cop_profiles(struct hsan_woe_rings *rings, bool publish)
{
	static const struct {
		u16 table;
		u8 index;
		u8 width;
		u32 flags;
	} profiles[] = {
		{ 1537, 8, 0x40, 0x00000001 },
		{ 774, 1, 0x40, 0x00000000 },
		{ 773, 0, 0x30, 0x00000000 },
		{ 788, 2, 0x10, 0x00000000 },
		{ 793, 3, 0x10, 0x00000000 },
		{ 794, 4, 0x40, 0x10001002 },
	};
	void __iomem *cop = rings->cop_regs;
	bool valid = true;
	unsigned int i;

	if (publish) {
		for (i = 0; i < ARRAY_SIZE(profiles); i++) {
			const struct hsan_woe_table *t = hsan_woe_pool_table(rings->pool, profiles[i].table);
			unsigned int reg = 0x1400 + 16 * profiles[i].index;

			if (!t)
				return false;
			writel(profiles[i].width, cop + reg);
			writel(profiles[i].flags, cop + reg + 4);
			writel(t->depth, cop + reg + 8);
			writel(t->command, cop + reg + 12);
		}
		writel(4, cop + 0x1628);
		writel(4, cop + 0x1638);
		readl(cop + 0x1000);
		usleep_range(500, 1000);
	}
	for (i = 0; i < ARRAY_SIZE(profiles); i++) {
		const struct hsan_woe_table *t = hsan_woe_pool_table(rings->pool, profiles[i].table);
		unsigned int reg = 0x1400 + 16 * profiles[i].index;

		if (!t)
			return false;
		valid &= woe_reg(cop, reg, U32_MAX, profiles[i].width, false);
		valid &= woe_reg(cop, reg + 4, U32_MAX, profiles[i].flags, false);
		valid &= woe_reg(cop, reg + 8, U32_MAX, t->depth, false);
		valid &= woe_reg(cop, reg + 12, U32_MAX, t->command, false);
	}
	return valid;
}

static bool woe_dcp(struct hsan_woe_rings *rings, bool publish)
{
	const struct hsan_woe_table *tx = hsan_woe_pool_table(rings->pool, 768);
	const struct hsan_woe_table *rx = hsan_woe_pool_table(rings->pool, 769);
	struct hsan_mqoe_mode2_words words;
	struct hsan_mqoe_pool2_layout layout;
	unsigned int channel, i;
	bool valid = true;

	if (!tx || !rx)
		return false;
	layout = (struct hsan_mqoe_pool2_layout) {
		.phys_start = rings->ddr_physical, .size = rings->ddr_length,
		.wlan_tx_dcp = tx->command, .wlan_rx_dcp = rx->command,
	};
	for (channel = 8; channel <= 9; channel++) {
		if (hsan_mqoe_encode_mode2(channel, &layout, &words))
			return false;
		for (i = 0; i < 64; i++)
			valid &= woe_reg(rings->eps_map, 256 * (channel - 8) + 4 * i,
					 U32_MAX, channel * 0x11111111U, publish);
		for (i = 0; i < ARRAY_SIZE(words.reg); i++) {
			const struct hsan_mqoe_reg_word *word = &words.reg[i];

			valid &= woe_reg(rings->mqoe_regs, word->offset, word->mask,
					 word->value, publish);
		}
	}
	return valid;
}

static bool woe_band_tables(struct hsan_woe_pool *pool, unsigned int band,
			    struct woe_band *tables)
{
	tables->ba = hsan_woe_pool_table(pool, 1025 + band);
	tables->complete = hsan_woe_pool_table(pool, 1027 + band);
	tables->normal = hsan_woe_pool_table(pool, 1029 + 2 * band);
	tables->small = hsan_woe_pool_table(pool, 1030 + 2 * band);
	return tables->ba && tables->complete && tables->normal && tables->small;
}

static bool woe_mac(struct hsan_woe_rings *rings, bool publish)
{
	void __iomem *wlan = rings->wlan_regs;
	void __iomem *common = wlan + WOE_MAC_COMMON;
	void __iomem *lut = wlan + WOE_MAC_LUT;
	const struct hsan_woe_table *msdu;
	unsigned int band;
	bool valid = true;

	msdu = hsan_woe_pool_table(rings->pool, 1024);
	if (!msdu)
		return false;
	valid &= woe_reg(common, 0x78, U32_MAX, 0, publish);
	valid &= woe_reg(common, 0x74, U32_MAX, msdu->physical, publish);
	valid &= woe_reg(common, 0x7c, BIT(7), BIT(7), publish);
	valid &= woe_reg(common, 0xb8, U32_MAX, U32_MAX, publish);
	valid &= woe_reg(lut, 0x08, BIT(6), BIT(6), publish);
	valid &= woe_reg(lut, 0x58, BIT(9), BIT(9), publish);
	for (band = 0; band < 2; band++) {
		u32 lane = 4 * band;
		void __iomem *rpu = wlan + WOE_MAC_RPU + WOE_MAC_BAND_STRIDE * band;
		void __iomem *mac = wlan + WOE_MAC_GLOBAL + WOE_MAC_BAND_STRIDE * band;
		struct woe_band tables;

		if (!woe_band_tables(rings->pool, band, &tables))
			return false;
		valid &= woe_reg(mac, 0x1c, GENMASK(1, 0), band, publish);
		valid &= woe_reg(mac, 0x408, U32_MAX, U32_MAX, publish);
		valid &= woe_reg(lut, 0x78 + lane, U32_MAX, 0, publish);
		valid &= woe_reg(lut, 0x6c + lane, U32_MAX, tables.ba->physical, publish);
		valid &= woe_reg(lut, 0x60 + lane, GENMASK(15, 0), tables.ba->depth, publish);
		valid &= woe_reg(rpu, 0x11c, BIT(0), BIT(0), publish);
		valid &= woe_reg(rpu, 0x5c, U32_MAX, 0x01000700, publish);
		valid &= woe_reg(rpu, 0x68, U32_MAX, 0, publish);
		valid &= woe_reg(rpu, 0x64, U32_MAX, tables.normal->physical, publish);
		valid &= woe_reg(rpu, 0x70, U32_MAX, 0, publish);
		valid &= woe_reg(rpu, 0x6c, U32_MAX, tables.small->physical, publish);
		valid &= woe_reg(rpu, 0xe4, U32_MAX, 0, publish);
		valid &= woe_reg(rpu, 0xe0, U32_MAX, tables.complete->physical, publish);
		if (publish) {
			writel(0, lut + 0x84 + lane);
			writel(0, rpu + 0x108);
			writel(0, rpu + 0xc4);
			writel(0, rpu + 0xc8);
			writel(0, rpu + 0xa8);
			writel(0, rpu + 0xac);
		}
		valid &= woe_reg(rpu, 0x8c, GENMASK(11, 0), tables.normal->depth, publish);
		valid &= woe_reg(rpu, 0x90, GENMASK(11, 0), tables.small->depth, publish);
		valid &= woe_reg(rpu, 0xf0, GENMASK(11, 0), tables.complete->depth, publish);
	}
	return valid;
}

static bool woe_mqoe_mode3(void __iomem *mqoe, unsigned int band,
			   const struct hsan_woe_table *table, bool tx,
			   u32 producer, bool publish)
{
	u32 base = tx ? 0x2000 : 0x4000;
	u32 lane = 4 * band;
	u32 bit = BIT(band);
	u32 mode_shift = 2 * band;
	bool valid;

	valid = woe_reg(mqoe, base + lane, U32_MAX, table->physical, publish);
	valid &= woe_reg(mqoe, base + 0x100 + lane, U32_MAX, ilog2(table->depth), publish);
	valid &= woe_reg(mqoe, tx ? 0x2408 : 0x4400, 3U << mode_shift,
			 3U << mode_shift, publish);
	valid &= woe_reg(mqoe, tx ? 0x240c : 0x4404, bit, tx ? bit : 0, publish);
	valid &= woe_reg(mqoe, (tx ? 0x2240 : 0x42c0) + lane, U32_MAX, producer, publish);
	valid &= woe_reg(mqoe, base + 0x40 + lane, U32_MAX, tx ? 8 : 0, publish);
	valid &= woe_reg(mqoe, WOE_MQOE_CH_ENABLE, tx ? bit << 16 : bit, 0, publish);
	valid &= woe_reg(mqoe, tx ? 0x2424 : 0x4424, bit, bit, publish);
	valid &= woe_reg(mqoe, base + 0xc0 + lane, U32_MAX, 12, publish);
	valid &= woe_reg(mqoe, base + 0x80 + lane, U32_MAX,
			 tx ? 0x00020006 : 0x00040000, publish);
	if (tx)
		valid &= woe_reg(mqoe, base + 0x200 + lane, U32_MAX, 0, publish);
	return valid;
}

static bool woe_mqoe_mac(struct hsan_woe_rings *rings, bool publish)
{
	unsigned int band;
	bool valid = true;

	for (band = 0; band < 2; band++) {
		struct woe_band tables;

		if (!woe_band_tables(rings->pool, band, &tables))
			return false;
		/* MQOE DMA queries WMAC over physical AXI. The Quark program uses
		 * a separate COP command window for the same registers.
		 */
		valid &= woe_mqoe_mode3(rings->mqoe_regs, band, tables.ba, false,
					WOE_WMAC_PHYSICAL + 0x44500 + 4 * band, publish);
		valid &= woe_mqoe_mode3(rings->mqoe_regs, band, tables.complete, true,
					WOE_WMAC_PHYSICAL + WOE_MAC_RPU + 0xc08 +
					WOE_MAC_BAND_STRIDE * band, publish);
	}
	return valid;
}

static int woe_configure_rings(struct hsan_woe_rings *rings, bool publish)
{
	u32 bus = rings->ddr_physical & ~BIT(31);

	if (readl(rings->cop_regs + WOE_COP_DDR_START) != bus ||
	    readl(rings->cop_regs + WOE_COP_DDR_END) != bus + rings->ddr_length ||
	    !woe_reg(rings->cop_regs, WOE_COP_AXI_AREA0, U32_MAX,
		     WOE_WMAC_PHYSICAL, publish) ||
	    !woe_cop_profiles(rings, publish) || !woe_dcp(rings, publish) ||
	    !woe_mac(rings, publish) || !woe_mqoe_mac(rings, publish))
		return -EIO;
	return 0;
}

int hsan_woe_ring_publish(struct hsan_woe_rings *rings)
{
	int err;

	lockdep_assert_held(rings->pool->owner_lock);
	if (!rings->reset || !rings->pool->prepared || rings->pool->quarantined ||
	    rings->published)
		return -EBUSY;
	err = rings->watchdog_ready(rings->watchdog_context);
	if (err)
		return err;
	err = woe_configure_rings(rings, true);
	if (err) {
		rings->pool->quarantined = true;
		return err;
	}
	/* hi_woe_dpu_start_micro() writes these after both bands register. */
	writel(1, rings->pub);
	writel(0x00a00003, rings->pub + 4);
	pr_info("hsan-woe PUB startup readback %#x/%#x\n",
		readl(rings->pub), readl(rings->pub + 4));
	rings->published = true;
	return 0;
}

int hsan_woe_ring_verify(struct hsan_woe_rings *rings)
{
	int err;

	lockdep_assert_held(rings->pool->owner_lock);
	if (!rings->published || rings->pool->quarantined)
		return -EIO;
	err = rings->watchdog_ready(rings->watchdog_context);
	if (err)
		return err;
	return woe_configure_rings(rings, false);
}

int hsan_woe_ring_sample_band1(struct hsan_woe_rings *rings,
			      struct hsan_woe_free_sample *sample)
{
	void __iomem *rpu = rings->wlan_regs + WOE_MAC_RPU + WOE_MAC_BAND_STRIDE;
	const struct hsan_woe_table *free[2];
	struct woe_band tables;
	u32 completion_producer, completion_consumer;
	unsigned int i;
	int err;

	lockdep_assert_held(rings->pool->owner_lock);
	if (!rings->published || !woe_band_tables(rings->pool, 1, &tables))
		return -EIO;
	err = rings->watchdog_ready(rings->watchdog_context);
	if (err)
		return err;
	free[0] = tables.normal;
	free[1] = tables.small;
	for (i = 0; i < ARRAY_SIZE(free); i++) {
		sample->producer[i] = readl(rpu + 0xa8 + 4 * i);
		sample->consumer[i] = readl(rpu + 0xc00 + 4 * i);
		sample->first_word[i][0] = readl(free[i]->base);
		sample->first_word[i][1] = readl(free[i]->base + 4);
	}
	completion_producer = readl(rpu + 0xc08);
	completion_consumer = readl(rpu + 0x108);
	pr_info("hsan-woe Band 1 RPU completion producer=%#x consumer=%#x slot0=%08x:%08x\n",
		completion_producer, completion_consumer,
		readl(tables.complete->base), readl(tables.complete->base + 4));
	return 0;
}

int hsan_woe_ring_sample_peer(struct hsan_woe_rings *rings, u16 main_peer,
			      u16 woe_user, u16 ba_slot, u8 band,
			      struct hsan_woe_retire_sample *sample)
{
	void __iomem *wlan = rings->wlan_regs;
	void __iomem *lut = wlan + WOE_MAC_LUT;
	void __iomem *rpu = wlan + WOE_MAC_RPU + WOE_MAC_BAND_STRIDE * band;
	void __iomem *mqoe = rings->mqoe_regs;
	const struct hsan_woe_table *ba, *msdu, *release;
	unsigned int tid_count = ARRAY_SIZE(sample->tid);
	unsigned int lane = sizeof(u32) * band;
	unsigned int i;
	int err;

	lockdep_assert_held(rings->pool->owner_lock);
	if (!rings->published || band > 1 || ba_slot > HSAN_WOE_BA_NEXT_SLOT)
		return -EINVAL;
	err = rings->watchdog_ready(rings->watchdog_context);
	if (err)
		return err;
	ba = hsan_woe_pool_table(rings->pool, 1025 + band);
	msdu = hsan_woe_pool_table(rings->pool, 1024);
	release = hsan_woe_pool_table(rings->pool, 776);
	if (!ba || !msdu || !release || ba->depth != HSAN_WOE_BA_NEXT_SLOT ||
	    ba->stride != sizeof(sample->ba_row) || msdu->stride != 32 ||
	    release->stride != 16 || main_peer >= msdu->depth / tid_count ||
	    woe_user >= release->depth / tid_count)
		return -ENODEV;

	*sample = (struct hsan_woe_retire_sample) {};
	sample->ba_producer = readl(lut + 0x500 + lane);
	sample->ba_consumer = readl(lut + 0x084 + lane);
	sample->ba_depth = readl(lut + 0x060 + lane);
	sample->ba_mac = (u64)readl(lut + 0x078 + lane) << 32 | readl(lut + 0x06c + lane);
	sample->ba_mqoe = readl(mqoe + 0x4000 + lane);
	sample->msdu_mac = readl(wlan + WOE_MAC_COMMON + 0x074);
	if (sample->ba_mac != ba->physical || sample->ba_mqoe != ba->physical ||
	    sample->ba_depth != ba->depth || sample->msdu_mac != msdu->physical ||
	    readl(wlan + WOE_MAC_COMMON + 0x078))
		return -EIO;
	if ((sample->ba_producer | sample->ba_consumer) & ~(BIT(15) | GENMASK(7, 0)))
		return -EIO;
	if (ba_slot == HSAN_WOE_BA_NEXT_SLOT)
		ba_slot = sample->ba_producer & GENMASK(7, 0);
	sample->ba_slot = ba_slot;
	for (i = 0; i < ARRAY_SIZE(sample->ba_row); i++)
		sample->ba_row[i] = cpu_to_le32(readl(ba->base + ba_slot * ba->stride + 4 * i));

	/* MQOE reads are the original diagnostic windows. Keep all raw bits. */
	sample->mqoe_ba[0] = readl(mqoe + 0x4140 + lane);
	sample->mqoe_ba[1] = readl(mqoe + 0x41c0 + lane);
	sample->mqoe_ba[2] = readl(mqoe + 0x4180 + lane);
	sample->mqoe_ba[3] = readl(mqoe + 0x4500 + lane);
	sample->mqoe_rx[0] = readl(mqoe + 0x2140 + lane);
	sample->mqoe_rx[1] = readl(mqoe + 0x2180 + lane);
	sample->mqoe_rx[2] = readl(mqoe + 0x21c0 + lane);
	sample->rpu_rx[0] = readl(rpu + 0xc08);
	sample->rpu_rx[1] = readl(rpu + 0x108);
	sample->ppdu[0] = readl(wlan + 0x54528 + WOE_MAC_BAND_STRIDE * band);
	sample->ppdu[1] = readl(wlan + 0x5452c + WOE_MAC_BAND_STRIDE * band);
	for (i = 0; i < tid_count; i++) {
		void __iomem *mac = msdu->base + (tid_count * main_peer + i) * msdu->stride;
		void __iomem *cop = release->base + (tid_count * woe_user + i) * release->stride;
		unsigned int word;

		/* Keep raw words for comparison against the stock COP SRAM probe. */
		for (word = 0; word < ARRAY_SIZE(sample->tid[i].release); word++)
			sample->tid[i].release[word] = readl(cop + 4 * word);
		sample->tid[i].msdu_tx = readl(mac + 8);
		sample->tid[i].msdu_link1 = readl(mac + 16 + lane);
	}
	sample->sampled_ns = ktime_get_ns();
	if (sample->ba_producer != readl(lut + 0x500 + lane) ||
	    sample->ba_consumer != readl(lut + 0x084 + lane))
		return -EAGAIN;
	return 0;
}

int hsan_woe_ring_sample_retirement(struct hsan_woe_rings *rings, u16 main_peer,
				   u16 woe_user, u16 ba_slot,
				   struct hsan_woe_retire_sample *sample)
{
	return hsan_woe_ring_sample_peer(rings, main_peer, woe_user, ba_slot, 1, sample);
}
