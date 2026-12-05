/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _HSAN_GPON_SERDES_H
#define _HSAN_GPON_SERDES_H

#include <linux/array_size.h>
#include <linux/bitfield.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/err.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/of_address.h>
#include <linux/seq_file.h>
#include <linux/unaligned.h>

#include "hsan-ponlink-fw.h"

/* Byte offsets from the PonLink resource, twice the stock helper arguments. */
#define PONLINK_DSTX(offset)		(0x8000 + (offset))
#define PONLINK_DSRX(offset)		(0x8100 + (offset))
#define PONLINK_DSCLK(offset)		(0x8200 + (offset))
#define PONLINK_CMU(offset)		(0x10000 + (offset))
#define PONLINK_FW_SRAM			0x20000
#define PONLINK_DS_REQ			0x27f7c
#define PONLINK_DS_CFG			0x27f80
#define PONLINK_CS_REQ			0x27fbc
#define PONLINK_CS_CFG			0x27fc0
#define PONLINK_FW_STATUS		0x27ffc
#define PONLINK_FW_ECC			0x7ffd4
#define PONLINK_FW_KICK			0x7ffe0
#define PONLINK_FW_IRQ0			0x7ffe4
#define PONLINK_FW_IRQ1			0x7ffe8
#define PONLINK_REVISION		0x7fff0
#define PONLINK_FW_RUN			0x7fffc
#define PONLINK_FW_SIZE			0x4000
#define PONLINK_FW_COMPLETE		BIT(15)
#define PONLINK_FW_REQUEST		BIT(15)
#define PONLINK_FW_INT			BIT(0)
#define PONLINK_APPLY_CONFIG		BIT(14)

/* FastIO resource starts at 0x1181920c, Top resource at 0x11814238. */
#define PONLINK_AHB_GATE			0
#define PONLINK_AHB_RESET		0x200
#define PONLINK_TOP_RESET		0
#define PONLINK_TOP_MODE		0x20
#define PONLINK_TOP_ENABLE		0x28
#define PONLINK_GRSTB			BIT(0)
#define PONLINK_MACROPWRDB		BIT(1)
#define PONLINK_MISC_MODE		BIT(1)
#define PONLINK_ENDB_CS			BIT(0)
#define PONLINK_ENDB_DS			BIT(1)
#define PONLINK_ENDB_CMU		BIT(2)

struct hsan_gpon_serdes {
	struct device *dev;
	void __iomem *base;
	void __iomem *fastio;
	void __iomem *top;
	bool active;
	bool mmio_ready;
};

struct ponlink_update {
	u32 offset;
	u16 mask;
	u16 value;
};

#define PONLINK_FIELD(offset, hi, lo, value) \
	{ (offset), GENMASK(hi, lo), (value) << (lo) }

/*
 * Board 600, lane 0, hwver 0x40, 50 MHz reference, GPON mode 1.
 * hi_ponlink10t28v1_init @0xb38, mode record @0x4b38 and reference
 * record @0x50f0 from the Stage 7b ARM export.
 */
static const struct ponlink_update ponlink_gpon_clock[] = {
	PONLINK_FIELD(PONLINK_CMU(0x138), 6, 6, 0),
	PONLINK_FIELD(PONLINK_CMU(0x138), 12, 10, 2),
	PONLINK_FIELD(PONLINK_CMU(0x1ec), 15, 13, 2),
	PONLINK_FIELD(PONLINK_CMU(0x1f0), 6, 4, 2),
	PONLINK_FIELD(PONLINK_CMU(0x1f4), 6, 4, 2),
	PONLINK_FIELD(PONLINK_CMU(0x13c), 6, 0, 0),
	PONLINK_FIELD(PONLINK_CMU(0x088), 11, 0, 0),
	PONLINK_FIELD(PONLINK_CMU(0x08c), 15, 0, 0),
	PONLINK_FIELD(PONLINK_CMU(0x134), 8, 4, 0),
	PONLINK_FIELD(PONLINK_CMU(0x134), 3, 1, 0),
	PONLINK_FIELD(PONLINK_CMU(0x1fc), 2, 0, 0),
	PONLINK_FIELD(0x64, 5, 5, 0),
	PONLINK_FIELD(0x68, 6, 4, 2),
	PONLINK_FIELD(0x68, 3, 1, 2),
	PONLINK_FIELD(0x0c, 6, 5, 0),
	PONLINK_FIELD(0x0c, 9, 7, 7),
	PONLINK_FIELD(0x00, 3, 3, 0),
	PONLINK_FIELD(0x00, 15, 8, 0x67),
	PONLINK_FIELD(0x04, 15, 0, 0x147a),
	PONLINK_FIELD(0x08, 15, 8, 0xae),
	PONLINK_FIELD(0x00, 5, 4, 1),
	PONLINK_FIELD(0x00, 2, 1, 1),
	PONLINK_FIELD(0x00, 0, 0, 0),
	PONLINK_FIELD(0x00, 7, 7, 0),
};

/* Downstream 2.48832 Gb/s lane configuration, before DS calibration. */
static const struct ponlink_update ponlink_gpon_rx[] = {
	PONLINK_FIELD(PONLINK_DSRX(0x00), 11, 11, 1),
	PONLINK_FIELD(PONLINK_DSRX(0x00), 12, 12, 0),
	PONLINK_FIELD(PONLINK_DSRX(0x04), 8, 7, 0),
	PONLINK_FIELD(PONLINK_DSRX(0x04), 11, 9, 0),
	PONLINK_FIELD(PONLINK_DSRX(0x0c), 12, 10, 4),
	PONLINK_FIELD(PONLINK_DSRX(0x0c), 14, 13, 0),
	PONLINK_FIELD(PONLINK_DSRX(0x0c), 9, 8, 2),
	PONLINK_FIELD(PONLINK_DSRX(0x1c), 13, 12, 2),
	PONLINK_FIELD(PONLINK_DSRX(0x1c), 9, 7, 1),
	PONLINK_FIELD(PONLINK_DSRX(0x1c), 11, 10, 2),
	PONLINK_FIELD(PONLINK_DSRX(0x50), 15, 13, 0),
	PONLINK_FIELD(PONLINK_DSRX(0x94), 15, 12, 4),
	PONLINK_FIELD(PONLINK_DSRX(0x94), 11, 2, 0),
	PONLINK_FIELD(PONLINK_DSRX(0x50), 12, 9, 4),
	PONLINK_FIELD(PONLINK_DSRX(0xe0), 15, 14, 0),
	PONLINK_FIELD(PONLINK_DSRX(0xe0), 11, 8, 4),
	PONLINK_FIELD(PONLINK_DSRX(0xe0), 13, 12, 0),
};

/*
 * The board's four BOSA gates and the independent NNI sds_tx reset cover
 * the mixed-direction analog calibration. These DSTX inputs are the stock
 * mode 1 calibration prerequisites.
 */
static const struct ponlink_update ponlink_gpon_ds_calibration[] = {
	PONLINK_FIELD(PONLINK_DSTX(0x04), 1, 0, 2),
	PONLINK_FIELD(PONLINK_DSTX(0x04), 3, 2, 0),
	PONLINK_FIELD(PONLINK_DSTX(0x70), 3, 2, 1),
	PONLINK_FIELD(PONLINK_DSTX(0x70), 1, 0, 0),
	PONLINK_FIELD(PONLINK_DSTX(0x04), 14, 14, 1),
	PONLINK_FIELD(PONLINK_DSTX(0x04), 13, 13, 0),
	PONLINK_FIELD(PONLINK_DSTX(0x1c), 9, 8, 1),
	PONLINK_FIELD(PONLINK_DSTX(0x1c), 12, 10, 0),
	PONLINK_FIELD(PONLINK_DSTX(0x44), 15, 6, 0),
	PONLINK_FIELD(PONLINK_DSTX(0x44), 5, 0, 0x3f),
	PONLINK_FIELD(PONLINK_DSTX(0x48), 15, 6, 0),
	PONLINK_FIELD(PONLINK_DSTX(0x1c), 15, 13, 0),
	PONLINK_FIELD(PONLINK_DSTX(0x1c), 7, 6, 3),
	PONLINK_FIELD(PONLINK_DSTX(0x04), 12, 11, 0),
};

#undef PONLINK_FIELD

static void ponlink_update_bits(void __iomem *reg, u32 mask, u32 value)
{
	writel((readl(reg) & ~mask) | value, reg);
}

static void ponlink_apply(void __iomem *base,
			  const struct ponlink_update *sequence, size_t count)
{
	size_t i;

	for (i = 0; i < count; i++)
		ponlink_update_bits(base + sequence[i].offset, sequence[i].mask,
				    sequence[i].value);
}

static void __iomem *ponlink_map_window(struct device *dev,
				      struct device_node *np, const char *name,
				      resource_size_t minimum)
{
	struct resource res;
	void __iomem *base;
	int index, ret;

	index = of_property_match_string(np, "reg-names", name);
	if (index < 0)
		return ERR_PTR(index);
	ret = of_address_to_resource(np, index, &res);
	if (ret)
		return ERR_PTR(ret);
	if (resource_size(&res) < minimum)
		return ERR_PTR(-EINVAL);
	base = devm_ioremap(dev, res.start, resource_size(&res));
	return base ?: ERR_PTR(-ENOMEM);
}

static int hsan_gpon_serdes_map(struct device *dev, struct device_node *np,
				struct hsan_gpon_serdes *serdes)
{
	serdes->dev = dev;
	serdes->base = ponlink_map_window(dev, np, "ponlink", PONLINK_FW_RUN + 4);
	if (IS_ERR(serdes->base))
		return PTR_ERR(serdes->base);
	serdes->fastio = ponlink_map_window(dev, np, "ponlink-fastio",
					    PONLINK_AHB_RESET + 4);
	if (IS_ERR(serdes->fastio))
		return PTR_ERR(serdes->fastio);
	serdes->top = ponlink_map_window(dev, np, "ponlink-top",
					 PONLINK_TOP_ENABLE + 4);
	return PTR_ERR_OR_ZERO(serdes->top);
}

static int ponlink_power_on(struct hsan_gpon_serdes *serdes)
{
	void __iomem *base = serdes->base;
	void __iomem *top = serdes->top;
	void __iomem *fastio = serdes->fastio;
	u32 enabled = PONLINK_ENDB_CS | PONLINK_ENDB_DS | PONLINK_ENDB_CMU;
	u32 released = PONLINK_GRSTB | PONLINK_MACROPWRDB;

	/* sub_470 @0x470 and macro_power_up @0x2458, hwver 0x40. */
	ponlink_update_bits(fastio + PONLINK_AHB_GATE, BIT(0), BIT(0));
	ponlink_update_bits(fastio + PONLINK_AHB_RESET, BIT(0), BIT(0));
	ponlink_update_bits(top + PONLINK_TOP_ENABLE, PONLINK_ENDB_DS,
			    PONLINK_ENDB_DS);
	ponlink_update_bits(top + PONLINK_TOP_ENABLE, PONLINK_ENDB_CMU,
			    PONLINK_ENDB_CMU);
	ponlink_update_bits(top + PONLINK_TOP_ENABLE, PONLINK_ENDB_CS,
			    PONLINK_ENDB_CS);
	usleep_range(1000, 1200);
	ponlink_update_bits(top + PONLINK_TOP_RESET, PONLINK_MACROPWRDB, 0);
	ponlink_update_bits(top + PONLINK_TOP_RESET, PONLINK_GRSTB, 0);
	usleep_range(1000, 1200);
	ponlink_update_bits(top + PONLINK_TOP_RESET, PONLINK_GRSTB, PONLINK_GRSTB);
	usleep_range(1000, 1200);
	ponlink_update_bits(top + PONLINK_TOP_RESET, PONLINK_MACROPWRDB,
			    PONLINK_MACROPWRDB);
	usleep_range(1000, 1200);
	ponlink_update_bits(top + PONLINK_TOP_MODE, PONLINK_MISC_MODE,
			    PONLINK_MISC_MODE);
	usleep_range(1000, 1200);

	if (!(readl(fastio + PONLINK_AHB_GATE) & BIT(0)) ||
	    !(readl(fastio + PONLINK_AHB_RESET) & BIT(0)) ||
	    (readl(top + PONLINK_TOP_RESET) & released) != released ||
	    (readl(top + PONLINK_TOP_ENABLE) & enabled) != enabled ||
	    !(readl(top + PONLINK_TOP_MODE) & PONLINK_MISC_MODE))
		return -EIO;

	serdes->mmio_ready = true;
	ponlink_update_bits(base + PONLINK_DSCLK(0x2c), BIT(2), BIT(2));
	usleep_range(5000, 6000);
	ponlink_update_bits(base + PONLINK_DSTX(0x00), BIT(13), BIT(13));
	usleep_range(5000, 6000);
	ponlink_update_bits(base + PONLINK_DSRX(0x2c), BIT(15), BIT(15));
	usleep_range(5000, 6000);
	return 0;
}

static void ponlink_load_firmware(void __iomem *base)
{
	size_t offset;

	static_assert(sizeof(hsan_ponlink_fw) == PONLINK_FW_SIZE);
	/* Firmware words are 16-bit little endian in a 32-bit MMIO stride. */
	ponlink_update_bits(base + PONLINK_FW_RUN, BIT(1), 0);
	ponlink_update_bits(base + PONLINK_FW_RUN, BIT(0), 0);
	ponlink_update_bits(base + PONLINK_FW_ECC, BIT(8), BIT(8));
	ponlink_update_bits(base + PONLINK_FW_KICK, PONLINK_FW_INT, 0);
	ponlink_update_bits(base + PONLINK_CS_REQ, PONLINK_FW_REQUEST, 0);
	ponlink_update_bits(base + PONLINK_DS_REQ, PONLINK_FW_REQUEST, 0);
	for (offset = 0; offset < sizeof(hsan_ponlink_fw); offset += 2)
		writel(get_unaligned_le16(hsan_ponlink_fw + offset),
		       base + PONLINK_FW_SRAM + 2 * offset);
	ponlink_update_bits(base + PONLINK_FW_IRQ0, BIT(10), 0);
	ponlink_update_bits(base + PONLINK_FW_IRQ1, BIT(10), BIT(10));
	ponlink_update_bits(base + PONLINK_FW_RUN, BIT(1), BIT(1));
	ponlink_update_bits(base + PONLINK_FW_RUN, BIT(0), BIT(0));
	ponlink_update_bits(base + PONLINK_FW_ECC, BIT(8), 0);
}

static int ponlink_calibrate(void __iomem *base, u32 request, unsigned int delay,
			     unsigned int timeout)
{
	u32 value, revision;
	int ret;

	ponlink_update_bits(base + PONLINK_FW_KICK, PONLINK_FW_INT, 0);
	revision = FIELD_GET(GENMASK(7, 5), readl(base + PONLINK_REVISION));
	ponlink_update_bits(base + PONLINK_FW_STATUS, GENMASK(5, 4),
			    FIELD_PREP(GENMASK(5, 4), revision == 4));
	ponlink_update_bits(base + request, PONLINK_FW_REQUEST, PONLINK_FW_REQUEST);
	ponlink_update_bits(base + PONLINK_FW_STATUS, PONLINK_FW_COMPLETE, 0);
	ponlink_update_bits(base + PONLINK_FW_KICK, PONLINK_FW_INT, PONLINK_FW_INT);
	ret = read_poll_timeout(readl, value, value & PONLINK_FW_COMPLETE,
				delay, timeout, true, base + PONLINK_FW_STATUS);
	ponlink_update_bits(base + PONLINK_FW_KICK, PONLINK_FW_INT, 0);
	ponlink_update_bits(base + request, PONLINK_FW_REQUEST, 0);
	return ret;
}

static int hsan_gpon_serdes_start(struct hsan_gpon_serdes *serdes)
{
	void __iomem *base = serdes->base;
	u32 value;
	int ret;

	serdes->active = true;
	ret = ponlink_power_on(serdes);
	if (ret)
		return dev_err_probe(serdes->dev, ret, "PonLink reset readback\n");
	ponlink_load_firmware(base);
	ponlink_apply(base, ponlink_gpon_clock, ARRAY_SIZE(ponlink_gpon_clock));
	ponlink_update_bits(base + PONLINK_CS_CFG, GENMASK(15, 13),
			    BIT(15) | BIT(13));
	ret = ponlink_calibrate(base, PONLINK_CS_REQ, 5000, 500000);
	if (ret)
		return dev_err_probe(serdes->dev, ret, "PonLink clock calibration\n");

	/* Shared clock and lane power control after clock calibration. */
	ponlink_update_bits(base + PONLINK_DSCLK(0x20), BIT(14), 0);
	ponlink_update_bits(base + PONLINK_DSCLK(0x2c),
			    GENMASK(15, 13) | GENMASK(8, 4), BIT(14));
	ponlink_update_bits(base + PONLINK_DSCLK(0x2c), BIT(2), BIT(2));
	ponlink_update_bits(base + PONLINK_DSRX(0x2c), BIT(15), BIT(15));
	ponlink_update_bits(base + PONLINK_DSTX(0x00), BIT(13), BIT(13));
	usleep_range(1000, 1200);

	ponlink_apply(base, ponlink_gpon_rx, ARRAY_SIZE(ponlink_gpon_rx));
	ponlink_apply(base, ponlink_gpon_ds_calibration,
		      ARRAY_SIZE(ponlink_gpon_ds_calibration));
	ponlink_update_bits(base + PONLINK_DS_CFG, GENMASK(15, 2), BIT(2));
	ret = ponlink_calibrate(base, PONLINK_DS_REQ, 100000, 12000000);
	if (ret)
		return dev_err_probe(serdes->dev, ret, "PonLink DS calibration\n");

	/* GPON mode 1 RX divider is zero. */
	ponlink_update_bits(base + PONLINK_DSRX(0x04), BIT(15), BIT(15));
	ponlink_update_bits(base + PONLINK_DSRX(0x00), BIT(9), 0);
	ponlink_update_bits(base + PONLINK_DSRX(0x70), BIT(1), BIT(1));
	ponlink_update_bits(base + PONLINK_DSRX(0x1c), BIT(15), BIT(15));
	ponlink_update_bits(base + PONLINK_DSRX(0x3c), GENMASK(15, 12),
			    FIELD_PREP(GENMASK(15, 12), 7));
	ponlink_update_bits(base + PONLINK_DSTX(0x30), GENMASK(13, 2),
			    BIT(13) | BIT(7));
	ponlink_update_bits(base + PONLINK_DSTX(0x3c), GENMASK(15, 14), BIT(15));

	/*
	 * The stock helper uses byte address 0x51888000 here (@0x1580,
	 * @0x1d70 and @0x1e50). This self-clearing bit acknowledges setup.
	 */
	ponlink_update_bits(base + PONLINK_DSTX(0x00), PONLINK_APPLY_CONFIG, 0);
	ponlink_update_bits(base + PONLINK_DSTX(0x00), PONLINK_APPLY_CONFIG,
			    PONLINK_APPLY_CONFIG);
	ret = read_poll_timeout(readl, value, !(value & PONLINK_APPLY_CONFIG),
				100, 10000, true, base + PONLINK_DSTX(0x00));
	ponlink_update_bits(base + PONLINK_DSTX(0x3c), GENMASK(15, 14), 0);
	if (ret)
		return dev_err_probe(serdes->dev, ret, "PonLink lane configuration\n");

	/* The stock MAC waits 30 x 100 ms between SerDes setup and MAC reset. */
	msleep(3000);
	return 0;
}

static void hsan_gpon_serdes_stop(struct hsan_gpon_serdes *serdes)
{
	void __iomem *top = serdes->top;

	if (!serdes->active)
		return;
	if (serdes->mmio_ready) {
		ponlink_update_bits(serdes->base + PONLINK_FW_KICK, PONLINK_FW_INT, 0);
		ponlink_update_bits(serdes->base + PONLINK_FW_RUN, BIT(0) | BIT(1), 0);
		serdes->mmio_ready = false;
	}
	ponlink_update_bits(top + PONLINK_TOP_RESET,
			    PONLINK_GRSTB | PONLINK_MACROPWRDB, 0);
	ponlink_update_bits(top + PONLINK_TOP_MODE, PONLINK_MISC_MODE, 0);
	ponlink_update_bits(top + PONLINK_TOP_ENABLE,
			    PONLINK_ENDB_CS | PONLINK_ENDB_DS | PONLINK_ENDB_CMU, 0);
	readl(top + PONLINK_TOP_ENABLE);
	ponlink_update_bits(serdes->fastio + PONLINK_AHB_RESET, BIT(0), 0);
	ponlink_update_bits(serdes->fastio + PONLINK_AHB_GATE, BIT(0), 0);
	readl(serdes->fastio + PONLINK_AHB_GATE);
	serdes->active = false;
}

static void hsan_gpon_serdes_show(struct seq_file *s,
				 struct hsan_gpon_serdes *serdes)
{
	void __iomem *base = serdes->base;

	seq_puts(s, "cdr_lock=unavailable\n");
	if (!serdes->mmio_ready)
		return;
	seq_puts(s, "serdes_rate_bps=2488320000\n");
	seq_printf(s, "ponlink_top_reset=0x%08x\n",
		   readl(serdes->top + PONLINK_TOP_RESET));
	seq_printf(s, "ponlink_top_enable=0x%08x\n",
		   readl(serdes->top + PONLINK_TOP_ENABLE));
	seq_printf(s, "serdes_0x51888100=0x%08x\n", readl(base + PONLINK_DSRX(0)));
	seq_printf(s, "serdes_0x51888104=0x%08x\n", readl(base + PONLINK_DSRX(4)));
	seq_printf(s, "serdes_0x51888110=0x%08x\n", readl(base + PONLINK_DSRX(0x10)));
	seq_printf(s, "serdes_0x51888000=0x%08x\n", readl(base + PONLINK_DSTX(0)));
	seq_printf(s, "serdes_0x518a7ffc=0x%08x\n", readl(base + PONLINK_FW_STATUS));
}

#endif /* _HSAN_GPON_SERDES_H */
