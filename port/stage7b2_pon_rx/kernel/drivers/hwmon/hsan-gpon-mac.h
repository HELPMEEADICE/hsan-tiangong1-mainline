/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _HSAN_GPON_MAC_H
#define _HSAN_GPON_MAC_H

#include <linux/bits.h>
#include <linux/cleanup.h>
#include <linux/device.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/of_address.h>
#include <linux/of_irq.h>
#include <linux/seq_file.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/unaligned.h>
#include <linux/workqueue.h>

#define GPON_SYS_FIFO_CTRL	0x00
#define GPON_SYS_FIFO_VALID	BIT(0)
#define GPON_SYS_FIFO_DATA	0x1c
#define GPON_SYS_BIP_ERRORS	0x28
#define GPON_SYS_PLOAMD_RX	0x5c
#define GPON_SYS_PLOAMD_CRC_ERR	0x60
#define GPON_SYS_PLOAMD_ERR	0x68
#define GPON_SYS_PLOAMD_BCAST	0xe4
#define GPON_SYS_PLOAMD_UCAST	0xe8
#define GPON_LINE_STATE		0x18
#define GPON_LINE_LOF		BIT(0)
#define GPON_LINE_LOS		BIT(1)
#define GPON_EXT_IRQ_STATUS	0x78
#define GPON_EXT_IRQ_MASK	0x7c
#define GPON_EXT_IRQ_PLOAMD	BIT(6)
/* Sources enumerated by the stock GPON IRQ handler and alarm mask table. */
#define GPON_EXT_IRQ_KNOWN	(BIT(20) | BIT(16) | GENMASK(10, 8) | \
				 GPON_EXT_IRQ_PLOAMD | GENMASK(5, 0))

#define GPON_PLOAMD_BYTES	12
#define GPON_PLOAMD_BUDGET	25
#define GPON_PLOAMD_BROADCAST	0xff
#define GPON_PLOAMD_OVERHEAD	0x01

struct hsan_gpon_mac {
	struct device *dev;
	void __iomem *sys;
	void __iomem *line;
	void __iomem *ext;
	struct delayed_work drain_work;
	spinlock_t lock;
	int irq;
	bool configured;
	bool running;
	bool irq_enabled;
	bool irq_quarantined;
	unsigned int unattributed_irqs;
	u32 irq_last_status;
	u64 irq_count;
	u64 irq_empty_count;
	u64 drain_deferred_count;
	u64 frames;
	u64 broadcasts;
	u8 last[GPON_PLOAMD_BYTES];
	u8 last_broadcast[GPON_PLOAMD_BYTES];
};

static void hsan_gpon_mac_mask(struct hsan_gpon_mac *mac, bool unmask_ploamd)
{
	u32 mask = readl(mac->ext + GPON_EXT_IRQ_MASK) | GPON_EXT_IRQ_KNOWN;

	if (unmask_ploamd)
		mask &= ~GPON_EXT_IRQ_PLOAMD;
	writel(mask, mac->ext + GPON_EXT_IRQ_MASK);
	readl(mac->ext + GPON_EXT_IRQ_MASK);
}

static unsigned int hsan_gpon_mac_drain(struct hsan_gpon_mac *mac)
{
	u32 control;
	unsigned int count, offset;

	for (count = 0; count < GPON_PLOAMD_BUDGET; count++) {
		control = readl(mac->sys + GPON_SYS_FIFO_CTRL);
		if (!(control & GPON_SYS_FIFO_VALID))
			break;

		/* The three words are packed most-significant byte first. */
		for (offset = 0; offset < sizeof(mac->last); offset += sizeof(u32))
			put_unaligned_be32(readl(mac->sys + GPON_SYS_FIFO_DATA + offset),
					   mac->last + offset);

		control = readl(mac->sys + GPON_SYS_FIFO_CTRL);
		writel(control & ~GPON_SYS_FIFO_VALID, mac->sys + GPON_SYS_FIFO_CTRL);
		mac->frames++;
		if (mac->last[0] == GPON_PLOAMD_BROADCAST) {
			mac->broadcasts++;
			memcpy(mac->last_broadcast, mac->last, sizeof(mac->last));
		}
	}
	return count;
}

static void hsan_gpon_mac_service(struct hsan_gpon_mac *mac, u32 status,
				  bool irq_context)
{
	unsigned int drained;
	bool empty_irq;

	if (status & GPON_EXT_IRQ_PLOAMD)
		writel(GPON_EXT_IRQ_PLOAMD, mac->ext + GPON_EXT_IRQ_STATUS);
	drained = hsan_gpon_mac_drain(mac);
	empty_irq = irq_context && !drained;
	if (empty_irq)
		mac->irq_empty_count++;

	/* Keep the hardware source masked until a bounded drain catches up. */
	if (empty_irq || (readl(mac->sys + GPON_SYS_FIFO_CTRL) & GPON_SYS_FIFO_VALID)) {
		mac->drain_deferred_count++;
		schedule_delayed_work(&mac->drain_work, 1);
		return;
	}
	hsan_gpon_mac_mask(mac, true);
}

static irqreturn_t hsan_gpon_mac_irq(int irq, void *data)
{
	struct hsan_gpon_mac *mac = data;
	u32 status, active;

	guard(spinlock_irqsave)(&mac->lock);
	if (!mac->running || mac->irq_quarantined)
		return IRQ_HANDLED;

	status = readl(mac->ext + GPON_EXT_IRQ_STATUS);
	active = status & ~readl(mac->ext + GPON_EXT_IRQ_MASK);
	mac->irq_last_status = status;
	/* A level already latched in the GIC can outlive the device source. */
	if (!active && ++mac->unattributed_irqs < 3)
		return IRQ_HANDLED;

	hsan_gpon_mac_mask(mac, false);
	if (active != GPON_EXT_IRQ_PLOAMD) {
		/* An undocumented source can also hold this level IRQ high. */
		mac->irq_quarantined = true;
		mac->irq_enabled = false;
		disable_irq_nosync(irq);
		dev_err(mac->dev, "GPON SPI136 quarantined: status=%#010x active=%#010x\n",
			status, active);
		return IRQ_HANDLED;
	}

	mac->unattributed_irqs = 0;
	mac->irq_count++;
	hsan_gpon_mac_service(mac, status, true);
	return IRQ_HANDLED;
}

static void hsan_gpon_mac_drain_work(struct work_struct *work)
{
	struct hsan_gpon_mac *mac = container_of(to_delayed_work(work),
						struct hsan_gpon_mac, drain_work);

	guard(spinlock_irqsave)(&mac->lock);
	if (mac->running && !mac->irq_quarantined)
		hsan_gpon_mac_service(mac, readl(mac->ext + GPON_EXT_IRQ_STATUS), false);
}

static void __iomem *hsan_gpon_mac_map_reg(struct device *dev, struct device_node *np,
					 const char *name)
{
	struct resource resource;
	int index, ret;

	index = of_property_match_string(np, "reg-names", name);
	if (index < 0)
		return ERR_PTR(index);
	ret = of_address_to_resource(np, index, &resource);
	if (ret)
		return ERR_PTR(ret);
	return devm_ioremap_resource(dev, &resource);
}

static int hsan_gpon_mac_map(struct device *dev, struct device_node *np,
			    struct hsan_gpon_mac *mac)
{
	mac->dev = dev;
	mac->sys = hsan_gpon_mac_map_reg(dev, np, "dgtc-sys");
	if (IS_ERR(mac->sys))
		return PTR_ERR(mac->sys);
	mac->line = hsan_gpon_mac_map_reg(dev, np, "dgtc-line");
	if (IS_ERR(mac->line))
		return PTR_ERR(mac->line);
	mac->ext = hsan_gpon_mac_map_reg(dev, np, "gpon-ext");
	if (IS_ERR(mac->ext))
		return PTR_ERR(mac->ext);
	mac->irq = of_irq_get_byname(np, "ploamd");
	if (mac->irq <= 0)
		return mac->irq ?: -EINVAL;

	spin_lock_init(&mac->lock);
	INIT_DELAYED_WORK(&mac->drain_work, hsan_gpon_mac_drain_work);
	return devm_request_irq(dev, mac->irq, hsan_gpon_mac_irq, IRQF_NO_AUTOEN,
				"hsan-ploamd", mac);
}

static bool hsan_gpon_mac_write(void __iomem *addr, u32 mask, u32 value)
{
	writel((readl(addr) & ~mask) | value, addr);
	return (readl(addr) & mask) == value;
}

static int hsan_gpon_mac_configure(struct hsan_gpon_mac *mac)
{
	/* Caller has released the MAC resets and prepared the 2.488G RX lane. */
	mac->configured = true;
	hsan_gpon_mac_mask(mac, false);
	if (!(readl(mac->ext + GPON_EXT_IRQ_MASK) & GPON_EXT_IRQ_PLOAMD))
		return -EIO;

	/* Downstream portion of stock hi_gmac_set_en, @0x2cf4–0x2db0. */
	if (!hsan_gpon_mac_write(mac->sys + 0x04, BIT(1), BIT(1)) ||
	    !hsan_gpon_mac_write(mac->sys + 0x78, GENMASK(13, 12), BIT(12)) ||
	    !hsan_gpon_mac_write(mac->sys + 0xc8, GENMASK(5, 3), 6 << 3) ||
	    !hsan_gpon_mac_write(mac->line + 0x74, GENMASK(15, 0), 0x00f8) ||
	    !hsan_gpon_mac_write(mac->line + 0x08, GENMASK(2, 1), BIT(1)) ||
	    !hsan_gpon_mac_write(mac->line + 0x58, BIT(0), BIT(0)))
		return -EIO;
	return 0;
}

static int hsan_gpon_mac_start(struct hsan_gpon_mac *mac)
{
	if (WARN_ON(!mac->configured))
		return -EINVAL;

	hsan_gpon_mac_mask(mac, true);
	if (readl(mac->ext + GPON_EXT_IRQ_MASK) & GPON_EXT_IRQ_PLOAMD)
		return -EIO;

	mac->running = true;
	mac->irq_enabled = true;
	enable_irq(mac->irq);
	return 0;
}

static void hsan_gpon_mac_stop(struct hsan_gpon_mac *mac)
{
	if (!mac->configured)
		return;

	{
		guard(spinlock_irqsave)(&mac->lock);
		mac->running = false;
		hsan_gpon_mac_mask(mac, false);
		if (mac->irq_enabled) {
			mac->irq_enabled = false;
			disable_irq_nosync(mac->irq);
		}
	}
	synchronize_irq(mac->irq);
	cancel_delayed_work_sync(&mac->drain_work);
	mac->configured = false;
}

/* Stage 7b ploamd-decode.py mac-record mode, G.984.3 §9.2.3.1. */
static void hsan_gpon_mac_show_broadcast(struct seq_file *s, const u8 *data)
{
	u8 flags = data[9];

	seq_printf(s, "ploamd_last_broadcast_raw=%12ph\n", data);
	seq_printf(s, "ploamd_broadcast_onu_id=0x%02x\nploamd_broadcast_message_id=0x%02x\n"
		   "ploamd_broadcast_message_data=%10ph\nploamd_broadcast_crc8=unavailable\n",
		   data[0], data[1], data + 2);
	if (data[1] != GPON_PLOAMD_OVERHEAD)
		return;

	seq_printf(s, "ploamd_broadcast_message=Upstream_Overhead\n"
		   "ploamd_guard_bits=%u\nploamd_type1_preamble_bits=%u\n"
		   "ploamd_type2_preamble_bits=%u\nploamd_type3_preamble_pattern=0x%02x\n"
		   "ploamd_delimiter=%3ph\nploamd_reserved_flag_bits=%u\n"
		   "ploamd_preassigned_delay_enabled=%u\nploamd_sn_mask_flag=%u\n"
		   "ploamd_extra_sn_transmissions=%u\nploamd_power_mode=%u\n"
		   "ploamd_preassigned_delay_32byte_units=%u\n",
		   data[2], data[3], data[4], data[5], data + 6, flags >> 6,
		   !!(flags & BIT(5)), !!(flags & BIT(4)), (flags >> 2) & 3, flags & 3,
		   get_unaligned_be16(data + 10));
}

static void hsan_gpon_mac_show(struct seq_file *s, struct hsan_gpon_mac *mac)
{
	u8 last[GPON_PLOAMD_BYTES], last_broadcast[GPON_PLOAMD_BYTES];
	u64 irq_count, irq_empty_count, deferred_count, frames, broadcasts;
	u32 status, irq_status, irq_mask, last_irq_status;
	unsigned int unattributed_irqs;
	bool quarantined;

	{
		guard(spinlock_irqsave)(&mac->lock);
		status = readl(mac->line + GPON_LINE_STATE);
		irq_status = readl(mac->ext + GPON_EXT_IRQ_STATUS);
		irq_mask = readl(mac->ext + GPON_EXT_IRQ_MASK);
		last_irq_status = mac->irq_last_status;
		quarantined = mac->irq_quarantined;
		unattributed_irqs = mac->unattributed_irqs;
		irq_count = mac->irq_count;
		irq_empty_count = mac->irq_empty_count;
		deferred_count = mac->drain_deferred_count;
		frames = mac->frames;
		broadcasts = mac->broadcasts;
		memcpy(last, mac->last, sizeof(last));
		memcpy(last_broadcast, mac->last_broadcast, sizeof(last_broadcast));
	}
	seq_printf(s, "mac_line_state=0x%08x\nmac_los=%u\nmac_lof=%u\n"
		   "mac_bip8=%u\nmac_sfc=unavailable\n",
		   status, !!(status & GPON_LINE_LOS), !!(status & GPON_LINE_LOF),
		   readl(mac->sys + GPON_SYS_BIP_ERRORS));
	seq_printf(s, "ploamd_irq_status=0x%08x\nploamd_irq_mask=0x%08x\n"
		   "ploamd_last_irq_status=0x%08x\nploamd_irq_quarantined=%u\n"
		   "ploamd_unattributed_irqs=%u\n"
		   "ploamd_irqs=%llu\nploamd_empty_irqs=%llu\nploamd_deferred_drains=%llu\n"
		   "ploamd_frames=%llu\nploamd_broadcasts=%llu\n",
		   irq_status, irq_mask, last_irq_status, quarantined, unattributed_irqs, irq_count,
		   irq_empty_count, deferred_count, frames, broadcasts);
	seq_printf(s, "ploamd_hw_rx=%u\nploamd_hw_crc_errors=%u\nploamd_hw_errors=%u\n"
		   "ploamd_hw_broadcasts=%u\nploamd_hw_unicasts=%u\n",
		   readl(mac->sys + GPON_SYS_PLOAMD_RX),
		   readl(mac->sys + GPON_SYS_PLOAMD_CRC_ERR),
		   readl(mac->sys + GPON_SYS_PLOAMD_ERR),
		   readl(mac->sys + GPON_SYS_PLOAMD_BCAST),
		   readl(mac->sys + GPON_SYS_PLOAMD_UCAST));
	if (frames)
		seq_printf(s, "ploamd_last_raw=%12ph\n", last);
	if (broadcasts)
		hsan_gpon_mac_show_broadcast(s, last_broadcast);
}

#endif /* _HSAN_GPON_MAC_H */
