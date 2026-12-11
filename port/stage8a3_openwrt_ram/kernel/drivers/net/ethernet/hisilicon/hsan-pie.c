// SPDX-License-Identifier: GPL-2.0-only
/*
 * Tiangong1 HBMB GEMAC front end for the PIE v300 CPU DMA rings.
 * Restore the switch CPU path and use the PHY firmware loaded by U-Boot.
 */
#include <linux/bitfield.h>
#include <linux/clk.h>
#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/etherdevice.h>
#include <linux/ethtool.h>
#include <linux/hrtimer.h>
#include <linux/hsan-woe-static.h>
#include <linux/hsan-woe.h>
#include <linux/io.h>
#include <linux/io-64-nonatomic-lo-hi.h>
#include <linux/if_vlan.h>
#include <linux/in.h>
#include <linux/iopoll.h>
#include <linux/ip.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/of_address.h>
#include <linux/of_mdio.h>
#include <linux/of_net.h>
#include <linux/platform_device.h>
#include <linux/rcupdate.h>
#include <linux/reset.h>
#include <linux/rtnetlink.h>
#include <linux/seq_file.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/tcp.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>

#include "hsan-woe-fam.h"
#include "hsan-woe-tx.h"

#define HSAN_MMIO_UNAVAILABLE	0x89abcdef

#define MDIO_MODE		0x00
#define MDIO_DONE		0x20
#define MDIO_STATUS		0x2c
#define MDIO_CMD		0x30
#define MDIO_DATA		0x38
#define MDIO_BUSY		GENMASK(18, 16)
#define MDIO_COMPLETE		GENMASK(1, 0)
#define MDIO_C22_READ		BIT(31)
#define MDIO_C22_WRITE		GENMASK(31, 30)
#define MDIO_REG		GENMASK(28, 24)
#define MDIO_PHY		GENMASK(20, 16)

#define MAC_MODE		0x14
#define MAC_MODE_CHANGE		0x18
#define MAC_ENABLE		0x1c
#define MAC_FULL_DUPLEX		BIT(2)
#define MAC_LOOPBACK		0x6c
#define MAC_LOOPBACK_MASK	(BIT(0) | BIT(2))
#define MAC_MIB_RX_FRAMES	0x400
#define MAC_MIB_TX_FRAMES	0x4d0

#define PIE_RX_IRQ(c)		(0x300 + 4 * (c))
#define PIE_RX_MASK(c)		(0x400 + 4 * (c))
#define PIE_CONFIG		0x1000
#define PIE_TX_BASE		0x2000
#define PIE_TX_CHANNEL_STRIDE	0x10
#define PIE_TX_RING		0x00
#define PIE_TX_DEPTH		0x04
#define PIE_TX_WRITE		0x08
#define PIE_TX_READ		0x0c
#define PIE_TX_CONFIG		0x2200
#define PIE_RX_RING		0x3000
#define PIE_RX_DEPTH		0x3004
#define PIE_RX_WRITE		0x3008
#define PIE_RX_READ		0x300c
#define PIE_RX_CONTROL		0x3200
#define PIE_RX_TIMESTAMP	0x3204
#define PIE_RX_TIMER		0x3208
#define PIE_RX_FORMAT		0x3404
#define PIE_RX_GRO_ENABLE	0x3408
#define PIE_RX_SIZE		0x3504
#define PIE_RX_ACTIVE		BIT(0)
#define PIE_RX_SINGLE		BIT(1)

#define PIE_DESC_OWN		BIT(26)
#define PIE_TX_SOF		BIT(30)
#define PIE_TX_EOF		BIT(29)
#define PIE_TX_SPEC		BIT(28)
#define PIE_TX_TYPE		BIT(19)
#define PIE_TX_PORT_MAP		BIT(30)
#define PIE_TX_PORT_VALID	BIT(1)
#define PIE_RING_ORDER		7
#define PIE_RING_COUNT		(1U << PIE_RING_ORDER)
#define PIE_RING_MASK		(PIE_RING_COUNT - 1)
#define PIE_BUFFER_SIZE		2048
#define PIE_WOE_TX_HEADROOM	2
#define PIE_RX_PREFIX_BYTES	16
#define PIE_RX_SOURCE_PORT	GENMASK(15, 11)
#define PIE_RX_REASON		GENMASK(6, 0)
#define PIE_RX_WOE_FULL_BUFFER	BIT(8)
#define PIE_RX_TO_DEVICE	BIT(27)
#define PIE_RX_WOE_VPORT	GENMASK(23, 16)
#define PIE_RX_WOE_TID		GENMASK(31, 29)
#define PIE_RX_WOE_USER		GENMASK(16, 8)
#define PIE_RX_WOE_FLAGS	GENMASK(23, 22)
#define PIE_RX_WOE_CHIP		BIT(0)
#define WOE_STA_REQUEST		0x00 /* PUB + 0x538 */
#define WOE_STA_OPCODE		0x08
#define WOE_STA_STATUS		0x0c
#define WOE_STA_STAGING		0x14
#define WOE_STA_RESULT		0x28
#define WOE_STA_BUSY		BIT(0)
#define WOE_STA_SUCCESS		BIT(31)
#define WOE_STA_LOOKUP		0x400
#define WOE_STA_COMMIT		0x600
#define WOE_STA_AGE		GENMASK(1, 0)
#define WOE_STA_USER		GENMASK(10, 2)
#define WOE_STA_LINKS		GENMASK(14, 11)
#define WOE_STA_VALID		BIT(16)
#define WOE_STA_USE_USER	BIT(17)
#define WOE_STA_VAP		GENMASK(25, 18)
#define WOE_STA_WORDS		5
#define HBMB_LAN2		10
#define HBMB_LAN1		11
#define HBMB_PORTS		2
#define PIE_POLL_NS		125000

struct hsan_pie_desc {
	__le32 words[8];
};

static_assert(sizeof(struct hsan_pie_desc) == 32);

struct hsan_pie;
struct hsan_stage1;

struct hsan_port {
	struct hsan_pie *pie;
	struct net_device *ndev;
	void __iomem *mac;
	struct rtnl_link_stats64 stats;
	u32 number;
	bool running;
	u32 test_loopback;
	u32 test_saved_loopback;
	u32 test_saved_mode;
};

struct hsan_tx_slot {
	struct hsan_port *port;
	unsigned int len;
};

struct hsan_woe_rx_handler {
	hsan_pie_woe_receive_t receive;
	void *context;
};

struct hsan_pie {
	struct hsan_port *ports[HBMB_PORTS];
	void __iomem *pie;
	void __iomem *tx_regs;
	void __iomem *rx_regs;
	void __iomem *mdio;
	void __iomem *ifc;
	void __iomem *woe_dp;
	void __iomem *woe_eqm;
	void __iomem *woe_fam_regs;
	void __iomem *woe_opp;
	void __iomem *woe_opp_dp33;
	void __iomem *woe_eps;
	void __iomem *woe_sta_map;
	void __iomem *woe_pa_parser;
	void __iomem *woe_pa_port;
	void __iomem *woe_ofc_control;
	void __iomem *woe_ips_control;
	struct reset_control *woe_datapath_reset;
	struct resource woe_buffers;
	struct hsan_woe_fam woe_fam;
	struct hsan_woe_rx_handler __rcu *woe_rx;
	struct hsan_stage1 *woe_test;
	struct hsan_pie_desc *tx_ring;
	struct hsan_pie_desc *rx_ring;
	dma_addr_t tx_dma;
	dma_addr_t rx_dma;
	u8 *tx_buf;
	u8 *rx_buf;
	dma_addr_t tx_buf_dma;
	dma_addr_t rx_buf_dma;
	unsigned int rx_stride;
	unsigned int rx_headroom;
	struct napi_struct napi;
	struct hrtimer timer;
	spinlock_t lock;
	unsigned int tx_head;
	unsigned int tx_tail;
	unsigned int rx_head;
	u8 rx_channel;
	unsigned int users;
	struct hsan_tx_slot tx[PIE_RING_COUNT];
	u64 tx_wraps;
	u64 rx_wraps;
	u64 woe_tx_posted;
	u64 woe_tx_reclaimed;
	u64 woe_rx_ethernet;
	u64 woe_rx_raw;
	u64 woe_rx_dropped;
	unsigned int woe_rx_unclassified;
	u8 woe_rx_split_tcp;
	u8 woe_rx_aging_tcp;
	u64 bad_desc;
	u64 unknown_port;
	u64 inactive_port;
	unsigned int tx_peak;
	unsigned int rx_peak;
	bool initialized;
	bool woe_fam_ready;
	bool woe_ft_fault;
};

static bool hsan_woe_bench;
module_param_named(woe_bench, hsan_woe_bench, bool, 0400);
MODULE_PARM_DESC(woe_bench, "Defer FAM publication to the watchdog-gated WOE owner");
static bool hsan_woe_tx_ch1;
module_param_named(woe_tx_ch1, hsan_woe_tx_ch1, bool, 0400);
MODULE_PARM_DESC(woe_tx_ch1, "Use PIE TX channel 1 for the shared WOE bench ring");
static bool hsan_woe_rx_full;
module_param_named(woe_rx_full, hsan_woe_rx_full, bool, 0400);
MODULE_PARM_DESC(woe_rx_full, "Probe the stock PIE RX control mode during WOE cold setup");
static bool hsan_woe_rx_ch1;
module_param_named(woe_rx_ch1, hsan_woe_rx_ch1, bool, 0400);
MODULE_PARM_DESC(woe_rx_ch1, "Use the stock format-1 PIE RX channel in the WOE bench");
static bool hsan_woe_rx_align;
module_param_named(woe_rx_align, hsan_woe_rx_align, bool, 0400);
MODULE_PARM_DESC(woe_rx_align, "Probe the stock DMA address alignment in the WOE bench");
static bool hsan_woe_rx_stock_post;
module_param_named(woe_rx_stock_post, hsan_woe_rx_stock_post, bool, 0400);
MODULE_PARM_DESC(woe_rx_stock_post, "Post address-only RX descriptors as the stock v300 driver does");

static DEFINE_MUTEX(hsan_woe_pie_lock);
static struct platform_device *hsan_woe_pie;

static int hsan_mdio_access(struct mii_bus *bus, int addr, int reg,
			    u16 data, bool write)
{
	struct hsan_pie *priv = bus->priv;
	void __iomem *mdio = priv->mdio;
	u32 value;
	int ret;

	if ((addr != 3 && addr != 4) || reg < 0 || reg > 31)
		return -EINVAL;

	writel(0, mdio + MDIO_MODE);
	ret = readl_poll_timeout(mdio + MDIO_STATUS, value,
				 !(value & MDIO_BUSY), 5, 20000);
	if (ret) {
		dev_err(bus->parent, "MDIO PHY %d reg %d initially busy: %08x\n",
			addr, reg, value);
		return ret;
	}

	value = readl(mdio + MDIO_DONE);
	if (value & MDIO_COMPLETE)
		writel(value & MDIO_COMPLETE, mdio + MDIO_DONE);
	value = FIELD_PREP(MDIO_REG, reg) | FIELD_PREP(MDIO_PHY, addr);
	value |= write ? MDIO_C22_WRITE | data : MDIO_C22_READ;
	writel(value, mdio + MDIO_CMD);
	ret = readl_poll_timeout(mdio + MDIO_DONE, value,
				 value & MDIO_COMPLETE, 5, 20000);
	if (ret) {
		dev_err(bus->parent, "MDIO PHY %d reg %d %s completion: done %08x status %08x cmd %08x data %08x\n",
			addr, reg, write ? "write" : "read", value,
			readl(mdio + MDIO_STATUS), readl(mdio + MDIO_CMD),
			readl(mdio + MDIO_DATA));
		return ret;
	}
	writel(value & MDIO_COMPLETE, mdio + MDIO_DONE);
	if (write)
		return 0;

	ret = readl_poll_timeout(mdio + MDIO_STATUS, value,
				 !(value & MDIO_BUSY), 5, 20000);
	if (ret)
		return ret;
	return readl(mdio + MDIO_DATA) & 0xffff;
}

static int hsan_mdio_read(struct mii_bus *bus, int addr, int reg)
{
	return hsan_mdio_access(bus, addr, reg, 0, false);
}

static int hsan_mdio_write(struct mii_bus *bus, int addr, int reg, u16 data)
{
	return hsan_mdio_access(bus, addr, reg, data, true);
}

static void hsan_adjust_link(struct net_device *ndev)
{
	struct hsan_port *port = netdev_priv(ndev);
	struct phy_device *phy = ndev->phydev;
	u32 mode;

	if (port->test_loopback)
		return;
	if (!phy->link) {
		writel(0, port->mac + MAC_ENABLE);
		return;
	}

	switch (phy->speed) {
	case SPEED_1000:
		mode = 2;
		break;
	case SPEED_100:
		mode = 1;
		break;
	case SPEED_10:
		mode = 0;
		break;
	default:
		return;
	}
	if (phy->duplex == DUPLEX_FULL)
		mode |= MAC_FULL_DUPLEX;
	writel(1, port->mac + MAC_MODE_CHANGE);
	writel(mode, port->mac + MAC_MODE);
	writel(0, port->mac + MAC_MODE_CHANGE);
	writel(1, port->mac + MAC_ENABLE);
	phy_print_status(phy);
}

/* Test only. The normal PHY state machine retains ownership outside the trial. */
static int hsan_gemac3_loopback(struct hsan_port *port, u32 value)
{
	struct net_device *ndev = port->ndev;
	void __iomem *mac = port->mac;
	u32 loop, mode;
	int ret = 0;

	mutex_lock(&ndev->phydev->lock);
	if (value && (!netif_running(ndev) || ndev->phydev->link)) {
		ret = -EBUSY;
		goto out;
	}
	if (value == port->test_loopback)
		goto out;
	if (value && !port->test_loopback) {
		port->test_saved_loopback = readl(mac + MAC_LOOPBACK);
		port->test_saved_mode = readl(mac + MAC_MODE);
	}
	loop = port->test_saved_loopback;
	mode = port->test_saved_mode;
	if (value) {
		loop = (loop & ~MAC_LOOPBACK_MASK) | value;
		mode = MAC_FULL_DUPLEX | 2; /* 1000 Mb/s, full duplex */
	}
	writel(0, mac + MAC_ENABLE);
	writel(1, mac + MAC_MODE_CHANGE);
	writel(mode, mac + MAC_MODE);
	writel(loop, mac + MAC_LOOPBACK);
	writel(0, mac + MAC_MODE_CHANGE);
	WRITE_ONCE(port->test_loopback, value);
	if (value) {
		writel(1, mac + MAC_ENABLE);
		/* Expose the test MAC service to the packet socket without a link partner. */
		netif_carrier_on(ndev);
	} else if (ndev->phydev->link) {
		hsan_adjust_link(ndev);
	} else {
		netif_carrier_off(ndev);
	}
	if (readl(mac + MAC_LOOPBACK) != loop)
		ret = -EIO;
out:
	mutex_unlock(&ndev->phydev->lock);
	return ret;
}

static unsigned int hsan_rx_offset(const struct hsan_pie *priv, unsigned int slot)
{
	return slot * priv->rx_stride + priv->rx_headroom;
}

static void hsan_rx_arm(struct hsan_pie *priv, unsigned int slot)
{
	struct hsan_pie_desc *desc = &priv->rx_ring[slot];

	memset(desc, 0, sizeof(*desc));
	desc->words[1] = cpu_to_le32(priv->rx_buf_dma + hsan_rx_offset(priv, slot));
	dma_wmb();
	if (!hsan_woe_bench || !hsan_woe_rx_stock_post)
		WRITE_ONCE(desc->words[0], cpu_to_le32(PIE_DESC_OWN));
}

static void hsan_rx_copy_prefix(u8 *header, const struct hsan_pie_desc *desc)
{
	/* The first two 64-bit groups of frame data are stored high word first. */
	put_unaligned_be32(le32_to_cpu(desc->words[5]), header);
	put_unaligned_be32(le32_to_cpu(desc->words[4]), header + 4);
	put_unaligned_be32(le32_to_cpu(desc->words[7]), header + 8);
	put_unaligned_be32(le32_to_cpu(desc->words[6]), header + 12);
}

static void hsan_rx_prefix(struct sk_buff *skb, const struct hsan_pie_desc *desc)
{
	hsan_rx_copy_prefix(skb_put(skb, PIE_RX_PREFIX_BYTES), desc);
}

static void hsan_woe_log_split_tcp(struct hsan_pie *priv, const struct hsan_pie_desc *desc,
				  unsigned int slot, unsigned int dma_len, u32 word2, u8 reason)
{
	u8 header[ETH_HLEN + 60 + sizeof(struct tcphdr)];
	const u8 *ip = header + ETH_HLEN;
	const u8 *tcp;
	unsigned int prefix = word2 & PIE_RX_WOE_FULL_BUFFER ? 0 : PIE_RX_PREFIX_BYTES;
	unsigned int len = min_t(unsigned int, sizeof(header), dma_len + prefix);
	unsigned int ip_len, tcp_len;
	u16 source_port;

	if ((priv->woe_rx_split_tcp >= 12 && priv->woe_rx_aging_tcp >= 8) ||
	    (reason != 33 && reason != 74 && reason != 75 && reason != 76) ||
	    len < ETH_HLEN + sizeof(struct iphdr) + sizeof(struct tcphdr))
		return;
	if (prefix)
		hsan_rx_copy_prefix(header, desc);
	memcpy(header + prefix, priv->rx_buf + hsan_rx_offset(priv, slot), len - prefix);
	if (get_unaligned_be16(header + 12) != ETH_P_IP)
		return;
	ip_len = (ip[0] & 0xf) * 4;
	if (ip[0] >> 4 != 4 || ip_len < sizeof(struct iphdr) || ip[9] != IPPROTO_TCP ||
	    len < ETH_HLEN + ip_len + sizeof(struct tcphdr) ||
	    get_unaligned_be16(ip + 6) & GENMASK(13, 0) ||
	    get_unaligned_be32(ip + 12) != 0xc0a84d02 ||
	    get_unaligned_be32(ip + 16) != 0xc0000202)
		return;
	tcp = ip + ip_len;
	tcp_len = (tcp[12] >> 4) * 4;
	source_port = get_unaligned_be16(tcp);
	if ((source_port != 42779 && source_port != 42780 && source_port != 42781) ||
	    get_unaligned_be16(tcp + 2) != 42778 ||
	    tcp_len < sizeof(struct tcphdr) || get_unaligned_be16(ip + 2) < ip_len + tcp_len ||
	    get_unaligned_be16(ip + 2) > dma_len + prefix - ETH_HLEN)
		return;
	if (source_port == 42781) {
		if (priv->woe_rx_aging_tcp >= 8)
			return;
		priv->woe_rx_aging_tcp++;
	} else {
		if (priv->woe_rx_split_tcp >= 12)
			return;
		priv->woe_rx_split_tcp++;
	}
	netdev_info(priv->ports[0]->ndev,
		    "PIE WOE TCP reason=%u sport=%u w2=%08x w4=%08x w7=%08x dma=%u prefix=%u ihl=%u doff=%u ip_id=%04x flags=%02x seq=%08x ack=%08x\n",
		    reason, source_port, word2, le32_to_cpu(desc->words[4]), le32_to_cpu(desc->words[7]), dma_len,
		    prefix, ip_len, tcp_len, get_unaligned_be16(ip + 4), tcp[13],
		    get_unaligned_be32(tcp + 4), get_unaligned_be32(tcp + 8));
}

static void hsan_woe_rx_poll(struct hsan_pie *priv, const struct hsan_pie_desc *desc,
			     unsigned int slot, unsigned int dma_len, bool bad_desc)
{
	u32 word2 = le32_to_cpu(desc->words[2]);
	u32 word4 = le32_to_cpu(desc->words[4]);
	u32 word7 = le32_to_cpu(desc->words[7]);
	struct hsan_woe_rx_handler *handler;
	struct sk_buff *skb = NULL;
	unsigned int length = dma_len;
	bool route_to_device = false;
	u64 packets;
	struct hsan_pie_woe_rx meta = {
		.reason = FIELD_GET(PIE_RX_REASON, word2),
		.source_port = FIELD_GET(PIE_RX_SOURCE_PORT, word2),
	};

	/*
	 * Raw WLAN and Ethernet exception completions can carry the first
	 * 16 bytes of the payload in words 4 through 7. Only full-buffer
	 * completions of these reasons carry PIE metadata in those words.
	 */
	meta.inline_prefix = !(word2 & PIE_RX_WOE_FULL_BUFFER) &&
		(meta.reason == HSAN_WOE_RX_REASON_RAW || hsan_woe_ethernet_reason(meta.reason));
	if (meta.inline_prefix) {
		length += PIE_RX_PREFIX_BYTES;
	} else {
		route_to_device = word4 & PIE_RX_TO_DEVICE;
		meta.woe_user = FIELD_GET(PIE_RX_WOE_USER, word7);
		meta.vport = FIELD_GET(PIE_RX_WOE_VPORT, word4);
		meta.chip = FIELD_GET(PIE_RX_WOE_CHIP, word7);
		meta.tid = FIELD_GET(PIE_RX_WOE_TID, word4);
		meta.flags = FIELD_GET(PIE_RX_WOE_FLAGS, word7);
	}
	rcu_read_lock();
	handler = rcu_dereference(priv->woe_rx);
	if (handler && !bad_desc && !route_to_device &&
	    (meta.reason == HSAN_WOE_RX_REASON_RAW || length >= ETH_HLEN))
		skb = napi_alloc_skb(&priv->napi, length);
	spin_lock(&priv->lock);
	if (meta.reason == HSAN_WOE_RX_REASON_RAW)
		priv->woe_rx_raw++;
	else
		priv->woe_rx_ethernet++;
	if (!skb)
		priv->woe_rx_dropped++;
	packets = priv->woe_rx_ethernet + priv->woe_rx_raw;
	spin_unlock(&priv->lock);
	if (packets <= 8) {
		const char *disposition;

		if (bad_desc)
			disposition = "bad_descriptor";
		else if (route_to_device)
			disposition = "route_to_device";
		else if (!handler)
			disposition = "no_receiver";
		else if (meta.reason != HSAN_WOE_RX_REASON_RAW && length < ETH_HLEN)
			disposition = "short_ethernet";
		else
			disposition = skb ? "delivered" : "allocation_failed";
		dev_info(&priv->ports[0]->ndev->dev,
			 "WOE RX #%llu slot=%u vport=%u chip=%u user=%u reason=%u len=%u inline=%u route_to_dev=%u %s\n",
			 packets, slot, meta.vport, meta.chip, meta.woe_user, meta.reason,
			 length, meta.inline_prefix, route_to_device, disposition);
	}
	if (packets <= 4 && meta.reason == HSAN_WOE_RX_REASON_RAW && !bad_desc && dma_len >= 40) {
		const u8 *payload = priv->rx_buf + hsan_rx_offset(priv, slot);
		int sample = 40;

		/* Keep EAPOL bodies outside the sample in either observed layout. */
		if (get_unaligned_be16(payload + 12) == ETH_P_PAE)
			sample = ETH_HLEN;
		else if (get_unaligned_be16(payload + 36) == ETH_P_PAE)
			sample = 38;
		dev_info(&priv->ports[0]->ndev->dev,
			 "WOE RX raw slot=%u desc=%08x/%08x/%08x/%08x/%08x/%08x/%08x/%08x dma=%*phN\n",
			 slot, le32_to_cpu(desc->words[0]), le32_to_cpu(desc->words[1]),
			 word2, le32_to_cpu(desc->words[3]), word4, le32_to_cpu(desc->words[5]),
			 le32_to_cpu(desc->words[6]), word7, sample, payload);
	}
	if (!bad_desc)
		hsan_woe_log_split_tcp(priv, desc, slot, dma_len, word2, meta.reason);
	if (skb) {
		if (meta.inline_prefix)
			hsan_rx_prefix(skb, desc);
		skb_put_data(skb, priv->rx_buf + hsan_rx_offset(priv, slot), dma_len);
		handler->receive(handler->context, skb, &meta);
	}
	rcu_read_unlock();
}

static int hsan_rx_poll(struct hsan_pie *priv, int budget)
{
	void __iomem *rx = priv->rx_regs;
	unsigned int producer = readl(rx + PIE_RX_READ) & PIE_RING_MASK;
	unsigned int backlog = (producer - priv->rx_head) & PIE_RING_MASK;
	int done = 0;

	spin_lock(&priv->lock);
	priv->rx_peak = max(priv->rx_peak, backlog);
	spin_unlock(&priv->lock);

	while (priv->rx_head != producer && done < budget) {
		unsigned int slot = priv->rx_head;
		struct hsan_pie_desc *desc = &priv->rx_ring[slot];
		u32 status = le32_to_cpu(READ_ONCE(desc->words[0]));
		struct sk_buff *skb = NULL;
		struct hsan_port *port = NULL;
		unsigned int dma_len, length, source;
		u32 word2;
		bool inline_prefix;
		bool woe_source, bad_length, bad_desc;

		if (status & PIE_DESC_OWN)
			break;
		dma_rmb();
		dma_len = status & 0xffff;
		word2 = le32_to_cpu(desc->words[2]);
		inline_prefix = !(hsan_woe_bench && (hsan_woe_rx_full || priv->rx_channel || priv->rx_headroom) &&
				  (word2 & PIE_RX_WOE_FULL_BUFFER));
		length = dma_len + (inline_prefix ? PIE_RX_PREFIX_BYTES : 0);
		source = FIELD_GET(PIE_RX_SOURCE_PORT, word2);
		woe_source = hsan_woe_bench && source == HSAN_WOE_BAND1_PORT;
		if (source == HBMB_LAN1 || source == HBMB_LAN2)
			port = priv->ports[source - HBMB_LAN2];

		bad_length = !dma_len || (woe_source ? dma_len > PIE_BUFFER_SIZE :
					  length > ETH_FRAME_LEN + VLAN_HLEN);
		bad_desc = bad_length ||
			   le32_to_cpu(desc->words[1]) != priv->rx_buf_dma + hsan_rx_offset(priv, slot) ||
			   (status & (PIE_TX_SOF | PIE_TX_EOF)) != (PIE_TX_SOF | PIE_TX_EOF);
		if (hsan_woe_bench && !woe_source &&
		    (!port || FIELD_GET(PIE_RX_REASON, le32_to_cpu(desc->words[2])) == HSAN_WOE_RX_REASON_RAW) &&
		    priv->woe_rx_unclassified < 16) {
			priv->woe_rx_unclassified++;
			dev_info(&priv->ports[0]->ndev->dev,
				 "WOE RX unclassified slot=%u source=%u status=%08x w2=%08x w4=%08x w7=%08x\n",
				 slot, source, status, le32_to_cpu(desc->words[2]),
				 le32_to_cpu(desc->words[4]), le32_to_cpu(desc->words[7]));
		}
		if (woe_source) {
			hsan_woe_rx_poll(priv, desc, slot, dma_len, bad_desc);
			spin_lock(&priv->lock);
			priv->bad_desc += bad_desc;
			goto consume;
		}

		spin_lock(&priv->lock);
		if (bad_desc)
			priv->bad_desc++;
		if (!port) {
			priv->unknown_port++;
		} else if (!port->running) {
			priv->inactive_port++;
		} else {
			if (!bad_desc)
				skb = napi_alloc_skb(&priv->napi, length);
			if (skb) {
				skb->dev = port->ndev;
				if (inline_prefix)
					hsan_rx_prefix(skb, desc);
				skb_put_data(skb, priv->rx_buf + hsan_rx_offset(priv, slot), dma_len);
				skb->protocol = eth_type_trans(skb, port->ndev);
				port->stats.rx_packets++;
				port->stats.rx_bytes += length;
			} else {
				port->stats.rx_dropped++;
				if (bad_desc)
					port->stats.rx_errors++;
				if (bad_length)
					port->stats.rx_length_errors++;
			}
		}

consume:
		priv->rx_head = (slot + 1) & PIE_RING_MASK;
		if (!priv->rx_head)
			priv->rx_wraps++;
		spin_unlock(&priv->lock);
		hsan_rx_arm(priv, slot);
		dma_wmb();
		writel((priv->rx_head << 16) | slot, rx + PIE_RX_WRITE);
		if (skb)
			napi_gro_receive(&priv->napi, skb);
		done++;
	}

	return done;
}

/* The hardware read index advances after consuming the TX descriptor. */
static void hsan_tx_complete(struct hsan_pie *priv)
{
	unsigned int head = readl(priv->tx_regs + PIE_TX_READ) & PIE_RING_MASK;
	unsigned int i;

	while (priv->tx_tail != head && priv->tx_tail != priv->tx_head) {
		struct hsan_tx_slot *slot = &priv->tx[priv->tx_tail];

		if (slot->port) {
			slot->port->stats.tx_packets++;
			slot->port->stats.tx_bytes += slot->len;
		} else {
			priv->woe_tx_reclaimed++;
			if (priv->woe_tx_reclaimed <= 4)
				netdev_info(priv->ports[0]->ndev,
					    "WOE TX reclaim #%llu slot=%u read=%u write=%u status=%08x w1=%08x\n",
					    priv->woe_tx_reclaimed, priv->tx_tail, head, priv->tx_head,
					    le32_to_cpu(READ_ONCE(priv->tx_ring[priv->tx_tail].words[0])),
					    le32_to_cpu(READ_ONCE(priv->tx_ring[priv->tx_tail].words[1])));
		}
		priv->tx_tail = (priv->tx_tail + 1) & PIE_RING_MASK;
	}

	if (((priv->tx_head + 1) & PIE_RING_MASK) == priv->tx_tail)
		return;
	for (i = 0; i < ARRAY_SIZE(priv->ports); i++) {
		struct hsan_port *port = priv->ports[i];

		if (port && port->running && netif_queue_stopped(port->ndev))
			netif_wake_queue(port->ndev);
	}
}

static int hsan_poll(struct napi_struct *napi, int budget)
{
	struct hsan_pie *priv = container_of(napi, struct hsan_pie, napi);
	int done;

	spin_lock(&priv->lock);
	hsan_tx_complete(priv);
	spin_unlock(&priv->lock);
	if (!budget)
		return 0;

	done = hsan_rx_poll(priv, budget);
	if (done < budget)
		napi_complete_done(napi, done);
	return done;
}

static enum hrtimer_restart hsan_poll_timer(struct hrtimer *timer)
{
	struct hsan_pie *priv = container_of(timer, struct hsan_pie, timer);

	napi_schedule(&priv->napi);
	hrtimer_forward_now(timer, ns_to_ktime(PIE_POLL_NS));
	return HRTIMER_RESTART;
}

static void hsan_tx_post(struct hsan_pie *priv, unsigned int slot,
			 unsigned int next, struct hsan_port *port, unsigned int len,
			 __le32 control)
{
	priv->tx[slot] = (struct hsan_tx_slot){ .port = port, .len = len };
	if (!next)
		priv->tx_wraps++;
	priv->tx_peak = max(priv->tx_peak, (next - priv->tx_tail) & PIE_RING_MASK);
	priv->tx_head = next;
	dma_wmb();
	WRITE_ONCE(priv->tx_ring[slot].words[0], control);
	dma_wmb();
	writel(next, priv->tx_regs + PIE_TX_WRITE);
}

static netdev_tx_t hsan_start_xmit(struct sk_buff *skb, struct net_device *ndev)
{
	struct hsan_port *port = netdev_priv(ndev);
	struct hsan_pie *priv = port->pie;
	struct hsan_pie_desc *desc;
	unsigned int slot, next, len;
	u8 *data;

	spin_lock(&priv->lock);
	hsan_tx_complete(priv);
	slot = priv->tx_head;
	next = (slot + 1) & PIE_RING_MASK;
	if (next == priv->tx_tail) {
		netif_stop_queue(ndev);
		spin_unlock(&priv->lock);
		return NETDEV_TX_BUSY;
	}

	data = priv->tx_buf + slot * PIE_BUFFER_SIZE;
	if (skb->len > ETH_FRAME_LEN + VLAN_HLEN ||
	    skb_copy_bits(skb, 0, data, skb->len)) {
		port->stats.tx_dropped++;
		spin_unlock(&priv->lock);
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}
	len = max_t(unsigned int, skb->len, ETH_ZLEN);
	memset(data + skb->len, 0, len - skb->len);

	/* Special/direct transmission, one segment, no checksum offload. */
	desc = &priv->tx_ring[slot];
	memset(desc, 0, sizeof(*desc));
	desc->words[1] = cpu_to_le32(priv->tx_buf_dma + slot * PIE_BUFFER_SIZE);
	desc->words[2] = cpu_to_le32(PIE_TX_TYPE);
	desc->words[3] = cpu_to_le32(PIE_TX_PORT_MAP | BIT(port->number + 10));
	desc->words[4] = cpu_to_le32(PIE_TX_PORT_VALID);
	hsan_tx_post(priv, slot, next, port, len,
		     cpu_to_le32(len | PIE_DESC_OWN | PIE_TX_SOF | PIE_TX_EOF | PIE_TX_SPEC));
	if (((next + 1) & PIE_RING_MASK) == priv->tx_tail)
		netif_stop_queue(ndev);
	spin_unlock(&priv->lock);
	dev_consume_skb_any(skb);
	return NETDEV_TX_OK;
}

int hsan_pie_woe_xmit(struct sk_buff *skb, const struct hsan_woe_tx_peer *peer, u8 tid)
{
	__le32 image[HSAN_WOE_PIE_TX_DESC_WORDS];
	unsigned int frame_len, slot, next, i;
	struct hsan_pie *priv;
	dma_addr_t dma;
	u8 *data;
	int ret;

	if (!hsan_woe_bench)
		return -EOPNOTSUPP;
	if (skb_is_gso(skb) || skb_vlan_tag_present(skb))
		return -EOPNOTSUPP;
	if (skb->len < ETH_HLEN || skb->len > ETH_FRAME_LEN)
		return -EMSGSIZE;
	frame_len = max_t(unsigned int, skb->len, ETH_ZLEN);
	if (skb->ip_summed == CHECKSUM_PARTIAL) {
		ret = skb_checksum_help(skb);
		if (ret)
			return ret;
	}

	mutex_lock(&hsan_woe_pie_lock);
	if (!hsan_woe_pie) {
		ret = -ENODEV;
		goto unlock_owner;
	}
	priv = platform_get_drvdata(hsan_woe_pie);
	spin_lock_bh(&priv->lock);
	if (!priv->woe_fam_ready || !priv->ports[0]->running) {
		ret = -ENETDOWN;
		goto unlock_ring;
	}
	hsan_tx_complete(priv);
	slot = priv->tx_head;
	next = (slot + 1) & PIE_RING_MASK;
	if (next == priv->tx_tail) {
		ret = -EAGAIN;
		goto unlock_ring;
	}

	/* Match the stock Band 1 unicast TX DMA alignment. */
	dma = priv->tx_buf_dma + slot * PIE_BUFFER_SIZE + PIE_WOE_TX_HEADROOM;
	data = priv->tx_buf + slot * PIE_BUFFER_SIZE + PIE_WOE_TX_HEADROOM;
	ret = skb_copy_bits(skb, 0, data + HSAN_WOE_TX_PREFIX_LEN, skb->len);
	if (ret)
		goto unlock_ring;
	/* The mainline IPS input checks the Ethernet length after the WOE prefix. */
	memset(data + HSAN_WOE_TX_PREFIX_LEN + skb->len, 0, frame_len - skb->len);
	ret = hsan_woe_tx_encode(peer, tid, data, PIE_BUFFER_SIZE - PIE_WOE_TX_HEADROOM,
				 frame_len, dma, image);
	if (ret)
		goto unlock_ring;
	for (i = 1; i < ARRAY_SIZE(image); i++)
		priv->tx_ring[slot].words[i] = image[i];
	priv->woe_tx_posted++;
	hsan_tx_post(priv, slot, next, NULL, skb->len, image[0]);
	if (priv->woe_tx_posted <= 4)
		netdev_info(priv->ports[0]->ndev,
			    "WOE TX post #%llu slot=%u read=%u write=%u proto=%04x len=%u padded=%u w0=%08x w1=%08x w2=%08x w3=%08x w4=%08x\n",
			    priv->woe_tx_posted, slot, priv->tx_tail, priv->tx_head,
			    get_unaligned_be16(data + HSAN_WOE_TX_PREFIX_LEN + 2 * ETH_ALEN),
			    skb->len, frame_len, le32_to_cpu(image[0]), le32_to_cpu(image[1]),
			    le32_to_cpu(image[2]),
			    le32_to_cpu(image[3]), le32_to_cpu(image[4]));

unlock_ring:
	spin_unlock_bh(&priv->lock);
unlock_owner:
	mutex_unlock(&hsan_woe_pie_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_xmit);

static int hsan_woe_station_command(void __iomem *regs, u32 opcode,
				    const u32 words[WOE_STA_WORDS], u32 *match,
				    int (*watchdog_ready)(void *), void *context)
{
	u32 value;
	unsigned int i;
	int ret;

	lockdep_assert_held(&hsan_woe_pie_lock);
	ret = watchdog_ready(context);
	if (ret)
		return ret;
	ret = readl_poll_timeout(regs + WOE_STA_REQUEST, value, !(value & WOE_STA_BUSY),
				 5, 50000);
	if (ret)
		return ret;
	for (i = 0; i < WOE_STA_WORDS; i++)
		writel(words[i], regs + WOE_STA_STAGING + i * sizeof(u32));
	writel(opcode, regs + WOE_STA_OPCODE);
	writel(WOE_STA_BUSY, regs + WOE_STA_REQUEST);
	ret = readl_poll_timeout(regs + WOE_STA_REQUEST, value, !(value & WOE_STA_BUSY),
				 5, 50000);
	if (ret)
		return ret;
	if (!(readl(regs + WOE_STA_STATUS) & WOE_STA_SUCCESS))
		return opcode == WOE_STA_LOOKUP ? -ENOENT : -EIO;
	if (match)
		for (i = 0; i < WOE_STA_WORDS; i++)
			match[i] = readl(regs + WOE_STA_RESULT + i * sizeof(u32));
	return 0;
}

int hsan_pie_woe_station_add(const u8 *mac, u8 vap, u8 links, u16 user,
			     int (*watchdog_ready)(void *), void *context)
{
	struct hsan_pie *priv;
	u32 key[WOE_STA_WORDS] = {};
	u32 entry[WOE_STA_WORDS], match[WOE_STA_WORDS];
	int ret = -ENODEV;

	if (!hsan_woe_bench)
		return -EOPNOTSUPP;
	if (!mac || !is_valid_ether_addr(mac) || !links || !FIELD_FIT(WOE_STA_LINKS, links) ||
	    !FIELD_FIT(WOE_STA_USER, user) || !watchdog_ready)
		return -EINVAL;

	key[0] = FIELD_PREP(WOE_STA_VAP, vap);
	key[1] = get_unaligned_be16(mac);
	key[2] = get_unaligned_be32(mac + 2);
	memcpy(entry, key, sizeof(entry));
	entry[0] |= WOE_STA_VALID | WOE_STA_USE_USER |
		    FIELD_PREP(WOE_STA_USER, user) | FIELD_PREP(WOE_STA_LINKS, links);

	mutex_lock(&hsan_woe_pie_lock);
	if (!hsan_woe_pie)
		goto unlock;
	priv = platform_get_drvdata(hsan_woe_pie);
	if (!priv->woe_fam_ready || !priv->woe_sta_map)
		goto unlock;

	/* A row already present may belong to a previous hardware owner. */
	ret = hsan_woe_station_command(priv->woe_sta_map, WOE_STA_LOOKUP, key, NULL,
					watchdog_ready, context);
	if (!ret) {
		ret = -EEXIST;
		goto unlock;
	}
	if (ret != -ENOENT)
		goto unlock;
	ret = hsan_woe_station_command(priv->woe_sta_map, WOE_STA_COMMIT, entry, NULL,
					watchdog_ready, context);
	if (ret)
		goto unlock;
	ret = hsan_woe_station_command(priv->woe_sta_map, WOE_STA_LOOKUP, key, match,
					watchdog_ready, context);
	if (!ret && ((match[0] & ~WOE_STA_AGE) != entry[0] ||
		     (u16)match[1] != entry[1] || match[2] != entry[2]))
		ret = -EIO;
	if (!ret)
		dev_info(&hsan_woe_pie->dev, "WOE PFE STA %pM VAP %u links %#x user %u read back\n",
			 mac, vap, links, user);
	/* Preserve a submitted row until the associated DMA paths can be retired. */
unlock:
	mutex_unlock(&hsan_woe_pie_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_station_add);

int hsan_pie_woe_station_remove(const u8 *mac, u8 vap, u8 links, u16 user,
				int (*watchdog_ready)(void *), void *context)
{
	struct hsan_pie *priv;
	u32 key[WOE_STA_WORDS] = {};
	u32 match[WOE_STA_WORDS], owned;
	unsigned int attempt;
	int ret = -ENODEV;

	if (!hsan_woe_bench)
		return -EOPNOTSUPP;
	if (!mac || !is_valid_ether_addr(mac) || !links || !FIELD_FIT(WOE_STA_LINKS, links) ||
	    !FIELD_FIT(WOE_STA_USER, user) || !watchdog_ready)
		return -EINVAL;
	key[0] = FIELD_PREP(WOE_STA_VAP, vap);
	key[1] = get_unaligned_be16(mac);
	key[2] = get_unaligned_be32(mac + 2);
	owned = key[0] | WOE_STA_VALID | WOE_STA_USE_USER |
		FIELD_PREP(WOE_STA_USER, user) | FIELD_PREP(WOE_STA_LINKS, links);

	mutex_lock(&hsan_woe_pie_lock);
	if (!hsan_woe_pie)
		goto unlock;
	priv = platform_get_drvdata(hsan_woe_pie);
	if (!priv->woe_fam_ready || !priv->woe_sta_map)
		goto unlock;

	for (attempt = 0; attempt <= 2; attempt++) {
		ret = hsan_woe_station_command(priv->woe_sta_map, WOE_STA_LOOKUP, key,
					       match, watchdog_ready, context);
		if (ret == -ENOENT) {
			ret = 0;
			netdev_info(priv->ports[0]->ndev, "WOE PFE STA %pM VAP %u absent after retirement\n",
				    mac, vap);
			goto unlock;
		}
		if (ret)
			goto unlock;
		/* Hardware updates the age field independently of station ownership. */
		if ((match[0] & ~WOE_STA_AGE) != owned || (u16)match[1] != key[1] || match[2] != key[2] ||
		    attempt == 2) {
			ret = -EIO;
			goto unlock;
		}
		/* Table 512 removes the matched VAP/MAC with a valid-clear commit. */
		ret = hsan_woe_station_command(priv->woe_sta_map, WOE_STA_COMMIT, key,
					       NULL, watchdog_ready, context);
		if (ret)
			goto unlock;
	}
unlock:
	mutex_unlock(&hsan_woe_pie_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_station_remove);

int hsan_pie_woe_rx_drained(int (*watchdog_ready)(void *), void *context)
{
	struct hsan_pie *priv;
	u32 last = U32_MAX;
	u32 producer, posted;
	unsigned int attempt;
	int ret = -ENODEV;

	if (!hsan_woe_bench || !watchdog_ready)
		return -EINVAL;
	mutex_lock(&hsan_woe_pie_lock);
	if (!hsan_woe_pie)
		goto unlock;
	priv = platform_get_drvdata(hsan_woe_pie);
	if (!priv->woe_fam_ready)
		goto unlock;
	for (attempt = 0; attempt < 50; attempt++) {
		ret = watchdog_ready(context);
		if (ret)
			goto unlock;
		if (!READ_ONCE(priv->ports[0]->running) ||
		    !(readl(priv->pie + PIE_RX_CONTROL) & PIE_RX_ACTIVE)) {
			ret = -ENETDOWN;
			goto unlock;
		}
		producer = readl(priv->rx_regs + PIE_RX_READ) & PIE_RING_MASK;
		posted = readl(priv->rx_regs + PIE_RX_WRITE);
		/* NAPI writes this consumer only after handling and rearming a slot. */
		if (((posted >> 16) & PIE_RING_MASK) == producer &&
		    (posted & PIE_RING_MASK) == ((producer - 1) & PIE_RING_MASK) &&
		    (readl(priv->rx_regs + PIE_RX_READ) & PIE_RING_MASK) == producer) {
			if (last == producer) {
				netdev_info(priv->ports[0]->ndev, "WOE PIE RX drained at slot %u\n", producer);
				goto unlock;
			}
			last = producer;
		} else {
			last = U32_MAX;
		}
		usleep_range(1000, 2000);
	}
	ret = -ETIMEDOUT;
	netdev_err(priv->ports[0]->ndev, "WOE PIE RX did not drain producer=%u posted=%08x\n",
		   producer, posted);
unlock:
	mutex_unlock(&hsan_woe_pie_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_rx_drained);

/* Retire the descriptors already in flight while the other band may be active. */
int hsan_pie_woe_fence(bool tx, int (*watchdog_ready)(void *), void *context)
{
	struct hsan_pie *priv;
	unsigned int retries;
	u64 head, retired, target;
	u32 producer;
	int ret = -ENODEV;

	mutex_lock(&hsan_woe_pie_lock);
	if (!hsan_woe_pie)
		goto unlock;
	priv = platform_get_drvdata(hsan_woe_pie);
	if (!priv->woe_fam_ready || !READ_ONCE(priv->ports[0]->running))
		goto unlock;
	ret = watchdog_ready(context);
	if (ret)
		goto unlock;
	spin_lock_bh(&priv->lock);
	if (tx) {
		target = priv->woe_tx_posted;
	} else {
		head = priv->rx_wraps * PIE_RING_COUNT + priv->rx_head;
		producer = readl(priv->rx_regs + PIE_RX_READ) & PIE_RING_MASK;
		target = head + ((producer - priv->rx_head) & PIE_RING_MASK);
	}
	spin_unlock_bh(&priv->lock);
	for (retries = 0; retries < 100; retries++) {
		spin_lock_bh(&priv->lock);
		if (tx) {
			hsan_tx_complete(priv);
			retired = priv->woe_tx_reclaimed;
		} else {
			retired = priv->rx_wraps * PIE_RING_COUNT + priv->rx_head;
		}
		spin_unlock_bh(&priv->lock);
		if (retired >= target)
			goto unlock;
		usleep_range(500, 1000);
	}
	ret = -ETIMEDOUT;
unlock:
	mutex_unlock(&hsan_woe_pie_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_fence);

int hsan_pie_woe_bind_rx(hsan_pie_woe_receive_t receive, void *context)
{
	struct hsan_woe_rx_handler *handler;
	struct hsan_pie *priv;
	int ret;

	if (!receive || !context)
		return -EINVAL;
	handler = kmalloc(sizeof(*handler), GFP_KERNEL);
	if (!handler)
		return -ENOMEM;
	handler->receive = receive;
	handler->context = context;
	mutex_lock(&hsan_woe_pie_lock);
	if (!hsan_woe_pie) {
		ret = -ENODEV;
		goto unlock;
	}
	priv = platform_get_drvdata(hsan_woe_pie);
	spin_lock_bh(&priv->lock);
	if (!priv->woe_fam_ready || !priv->ports[0]->running) {
		ret = -ENETDOWN;
	} else if (rcu_access_pointer(priv->woe_rx)) {
		ret = -EBUSY;
	} else {
		rcu_assign_pointer(priv->woe_rx, handler);
		ret = 0;
	}
	spin_unlock_bh(&priv->lock);
unlock:
	mutex_unlock(&hsan_woe_pie_lock);
	if (ret)
		kfree(handler);
	return ret;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_bind_rx);

static void hsan_woe_clear_rx(struct hsan_pie *priv, void *context)
{
	struct hsan_woe_rx_handler *handler;

	handler = rcu_dereference_protected(priv->woe_rx, lockdep_is_held(&hsan_woe_pie_lock));
	if (!handler || (context && context != handler->context))
		return;
	RCU_INIT_POINTER(priv->woe_rx, NULL);
	synchronize_rcu();
	kfree(handler);
}

void hsan_pie_woe_unbind_rx(void *context)
{
	if (!context)
		return;
	mutex_lock(&hsan_woe_pie_lock);
	if (hsan_woe_pie)
		hsan_woe_clear_rx(platform_get_drvdata(hsan_woe_pie), context);
	mutex_unlock(&hsan_woe_pie_lock);
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_unbind_rx);

static int hsan_start_rings(struct hsan_pie *priv, struct net_device *ndev)
{
	void __iomem *pie = priv->pie;
	void __iomem *tx = priv->tx_regs;
	void __iomem *rx = priv->rx_regs;
	unsigned int i, first, last;
	u32 value;

	value = readl(tx + PIE_TX_WRITE) & PIE_RING_MASK;
	first = readl(tx + PIE_TX_READ) & PIE_RING_MASK;
	if (value != first) {
		netdev_err(ndev, "PIE TX ring is busy (read %u write %u)\n",
			   first, value);
		return -EBUSY;
	}

	value = readl(pie + PIE_RX_CONTROL) & ~PIE_RX_ACTIVE;
	writel(value, pie + PIE_RX_CONTROL);
	readl(pie + PIE_RX_CONTROL);

	if (!priv->initialized) {
		for (i = 0; i < 8; i++) {
			writel(1, pie + PIE_RX_MASK(i));
			writel(1, pie + PIE_RX_IRQ(i));
			writel(i == priv->rx_channel ? 1 : 3, pie + 0x3210 + 4 * i);
			writel(8, pie + 0x3310 + 4 * i);
			writel(2, pie + 0x3290 + 4 * i);
		}
		writel(125, pie + PIE_RX_TIMER);
		writel(0, pie + PIE_RX_TIMESTAMP);
		writel((readl(pie + PIE_CONFIG) & ~0x1c1) | 0x1c0,
		       pie + PIE_CONFIG);
		writel(readl(pie + PIE_TX_CONFIG) & ~BIT(22), pie + PIE_TX_CONFIG);
		/* Stock RX channel 1 selects format 1. */
		writel(priv->rx_channel ? BIT(2) : 0, pie + PIE_RX_FORMAT);
		writel(0, pie + PIE_RX_GRO_ENABLE);

		priv->initialized = true;
	}

	memset(priv->tx_ring, 0, PIE_RING_COUNT * sizeof(*priv->tx_ring));
	for (i = 0; i < PIE_RING_COUNT; i++)
		hsan_rx_arm(priv, i);

	priv->tx_head = first;
	priv->tx_tail = first;
	priv->rx_head = readl(rx + PIE_RX_READ) & PIE_RING_MASK;
	last = (priv->rx_head - 1) & PIE_RING_MASK;
	dma_wmb();
	writel(priv->tx_dma, tx + PIE_TX_RING);
	writel(PIE_RING_ORDER, tx + PIE_TX_DEPTH);
	writel(first, tx + PIE_TX_WRITE);
	writel(priv->rx_dma, rx + PIE_RX_RING);
	writel(PIE_RING_ORDER, rx + PIE_RX_DEPTH);
	writel(PIE_BUFFER_SIZE >> 7, rx + PIE_RX_SIZE);
	writel((priv->rx_head << 16) | last, rx + PIE_RX_WRITE);
	if (hsan_woe_bench && (hsan_woe_rx_full || priv->rx_channel)) {
		value &= ~PIE_RX_SINGLE;
		netdev_info(ndev, "WOE PIE stock RX control probe active on channel %u format=%08x\n",
			    priv->rx_channel, readl(pie + PIE_RX_FORMAT));
	} else {
		value |= PIE_RX_SINGLE;
	}
	if (hsan_woe_bench && hsan_woe_rx_stock_post)
		netdev_info(ndev, "WOE PIE address-only RX post probe active\n");
	writel(value | PIE_RX_ACTIVE, pie + PIE_RX_CONTROL);

	netdev_info(ndev, "PIE: %u slots, %zu-byte desc, TX %pad RX %pad, indices %u/%u\n",
		    PIE_RING_COUNT, sizeof(*priv->tx_ring), &priv->tx_dma,
		    &priv->rx_dma, first, priv->rx_head);
	napi_enable(&priv->napi);
	hrtimer_start(&priv->timer, ns_to_ktime(PIE_POLL_NS), HRTIMER_MODE_REL);
	return 0;
}

static int hsan_open(struct net_device *ndev)
{
	struct hsan_port *port = netdev_priv(ndev);
	struct hsan_pie *priv = port->pie;
	int ret;

	if (hsan_woe_bench && !smp_load_acquire(&priv->woe_fam_ready))
		return -EAGAIN;
	if (port->number == HBMB_LAN2 && READ_ONCE(priv->woe_ft_fault))
		return -EIO;

	writel(0, port->mac + MAC_ENABLE);
	if (!priv->users) {
		ret = hsan_start_rings(priv, ndev);
		if (ret)
			return ret;
	}

	spin_lock_bh(&priv->lock);
	port->running = true;
	spin_unlock_bh(&priv->lock);
	priv->users++;
	netif_carrier_off(ndev);
	phy_start(ndev->phydev);
	netif_start_queue(ndev);
	if (hsan_woe_bench && port->number == HBMB_LAN2)
		hsan_woe_ft_resume(ndev);
	return 0;
}

static int hsan_stop(struct net_device *ndev)
{
	struct hsan_port *port = netdev_priv(ndev);
	struct hsan_pie *priv = port->pie;
	void __iomem *pie = priv->pie;
	u32 value;
	int ret;

	if (hsan_woe_bench && port->number == HBMB_LAN2) {
		ret = hsan_woe_ft_quiesce(ndev);
		if (ret) {
			WRITE_ONCE(priv->woe_ft_fault, true);
			writel(0, port->mac + MAC_ENABLE);
			readl(port->mac + MAC_ENABLE);
			netdev_err(ndev, "WOE retirement failed on stop: %d\n", ret);
		}
	}

	spin_lock_bh(&priv->lock);
	port->running = false;
	spin_unlock_bh(&priv->lock);
	netif_tx_disable(ndev);

	if (!--priv->users) {
		hrtimer_cancel(&priv->timer);
		napi_disable(&priv->napi);
		if (readl_poll_timeout(priv->tx_regs + PIE_TX_READ, value,
				       (value & PIE_RING_MASK) == priv->tx_head, 20, 20000))
			netdev_warn(ndev, "PIE TX ring did not drain\n");
		spin_lock_bh(&priv->lock);
		hsan_tx_complete(priv);
		spin_unlock_bh(&priv->lock);
		writel(readl(pie + PIE_RX_CONTROL) & ~PIE_RX_ACTIVE, pie + PIE_RX_CONTROL);
		readl(pie + PIE_RX_CONTROL);
	}

	if (port->test_loopback)
		hsan_gemac3_loopback(port, 0);
	phy_stop(ndev->phydev);
	writel(0, port->mac + MAC_ENABLE);
	return 0;
}

static void hsan_get_stats(struct net_device *ndev, struct rtnl_link_stats64 *stats)
{
	struct hsan_port *port = netdev_priv(ndev);

	spin_lock_bh(&port->pie->lock);
	*stats = port->stats;
	spin_unlock_bh(&port->pie->lock);
}

static void hsan_tx_timeout(struct net_device *ndev, unsigned int queue)
{
	struct hsan_port *port = netdev_priv(ndev);

	spin_lock_bh(&port->pie->lock);
	port->stats.tx_errors++;
	spin_unlock_bh(&port->pie->lock);
	netdev_err(ndev, "PIE TX timeout (queue %u)\n", queue);
}

/* GEMAC MIB offsets used by the factory MAC diagnostics. */
static const struct {
	char name[ETH_GSTRING_LEN];
	u16 offset;
} hsan_mac_counters[] = {
	{ "mac_rx_fcs_errors", 0x4a0 },
	{ "mac_rx_align_errors", 0x4a8 },
	{ "mac_rx_fifo_overruns", 0x4b0 },
	{ "mac_rx_tag_errors", 0x4b8 },
	{ "mac_tx_crc_errors", 0x540 },
	{ "mac_tx_carrier_errors", 0x570 },
	{ "mac_tx_abort_errors", 0x578 },
	{ "mac_tx_fifo_underruns", 0x580 },
};

static const char hsan_stat_names[][ETH_GSTRING_LEN] = {
	"pie_tx_ring_wraps", "pie_rx_ring_wraps",
	"pie_tx_ring_peak", "pie_rx_ring_peak",
	"pie_bad_desc", "pie_unknown_source", "pie_inactive_source",
	"woe_tx_posted", "woe_tx_reclaimed",
	"woe_rx_ethernet", "woe_rx_raw", "woe_rx_dropped",
	"pie_rx_consumer", "pie_rx_producer", "pie_rx_doorbell",
};

static int hsan_get_sset_count(struct net_device *ndev, int set)
{
	if (set != ETH_SS_STATS)
		return -EOPNOTSUPP;
	return ARRAY_SIZE(hsan_stat_names) + ARRAY_SIZE(hsan_mac_counters);
}

static void hsan_get_strings(struct net_device *ndev, u32 set, u8 *data)
{
	unsigned int i;

	if (set != ETH_SS_STATS)
		return;
	memcpy(data, hsan_stat_names, sizeof(hsan_stat_names));
	data += sizeof(hsan_stat_names);
	for (i = 0; i < ARRAY_SIZE(hsan_mac_counters); i++, data += ETH_GSTRING_LEN)
		memcpy(data, hsan_mac_counters[i].name, ETH_GSTRING_LEN);
}

static void hsan_get_ethtool_stats(struct net_device *ndev,
				   struct ethtool_stats *stats, u64 *data)
{
	struct hsan_port *port = netdev_priv(ndev);
	struct hsan_pie *priv = port->pie;
	unsigned int i;

	spin_lock_bh(&priv->lock);
	*data++ = priv->tx_wraps;
	*data++ = priv->rx_wraps;
	*data++ = priv->tx_peak;
	*data++ = priv->rx_peak;
	*data++ = priv->bad_desc;
	*data++ = priv->unknown_port;
	*data++ = priv->inactive_port;
	*data++ = priv->woe_tx_posted;
	*data++ = priv->woe_tx_reclaimed;
	*data++ = priv->woe_rx_ethernet;
	*data++ = priv->woe_rx_raw;
	*data++ = priv->woe_rx_dropped;
	*data++ = priv->rx_head;
	*data++ = readl(priv->rx_regs + PIE_RX_READ) & PIE_RING_MASK;
	*data++ = readl(priv->rx_regs + PIE_RX_WRITE);
	spin_unlock_bh(&priv->lock);

	for (i = 0; i < ARRAY_SIZE(hsan_mac_counters); i++)
		*data++ = lo_hi_readq(port->mac + hsan_mac_counters[i].offset);
}

static const struct net_device_ops hsan_netdev_ops = {
	.ndo_open		= hsan_open,
	.ndo_stop		= hsan_stop,
	.ndo_setup_tc		= hsan_woe_setup_tc,
	.ndo_start_xmit		= hsan_start_xmit,
	.ndo_get_stats64	= hsan_get_stats,
	.ndo_tx_timeout		= hsan_tx_timeout,
	.ndo_set_mac_address	= eth_mac_addr,
	.ndo_validate_addr	= eth_validate_addr,
};

static const struct ethtool_ops hsan_ethtool_ops = {
	.get_link		= ethtool_op_get_link,
	.get_link_ksettings	= phy_ethtool_get_link_ksettings,
	.get_sset_count		= hsan_get_sset_count,
	.get_strings		= hsan_get_strings,
	.get_ethtool_stats	= hsan_get_ethtool_stats,
};

static void hsan_phy_disconnect(void *data)
{
	phy_disconnect(data);
}

static int hsan_register_mdio(struct hsan_pie *priv, struct device *dev)
{
	struct device_node *bus_np;
	struct mii_bus *bus;
	int ret;

	bus = devm_mdiobus_alloc(dev);
	if (!bus)
		return -ENOMEM;
	bus->name = "HSAN MDIO0";
	bus->parent = dev;
	bus->priv = priv;
	bus->read = hsan_mdio_read;
	bus->write = hsan_mdio_write;
	strscpy(bus->id, "hsan-mdio0", sizeof(bus->id));

	bus_np = of_get_child_by_name(dev->of_node, "mdio");
	if (!bus_np)
		return -ENODEV;
	ret = devm_of_mdiobus_register(dev, bus, bus_np);
	of_node_put(bus_np);
	return ret;
}

/*
 * The switch is held in reset at bootm handoff. Recreate the CPU path
 * using the reserved queue memory and the two ports needed on HBMB.
 */
#define DP_CPU_PORT		4
#define DP_CMD			0x48
#define DP_TABLE_ID		GENMASK(26, 20)
#define TABLE_WRITE		GENMASK(31, 30)
#define TABLE_BUSY		BIT(31)
#define TABLE_ERROR		BIT(29)
#define IFC_CMD			0x120

static int hsan_eqm_command(void __iomem *eqm, u32 command)
{
	u32 value;
	int ret;

	writel(command, eqm + DP_CMD);
	ret = readl_poll_timeout(eqm + DP_CMD, value, !(value & TABLE_BUSY),
				 1, 1000);
	if (ret)
		return ret;
	return value & TABLE_ERROR ? -EIO : 0;
}

#define HSAN_EQM_READ_WORDS	5
#define HSAN_EQM_QUEUE_OCCUPANCY	80
#define HSAN_EQM_QUEUE_COUNTERS	81
#define HSAN_EQM_QUEUE_COUNT	512
#define HSAN_EQM_WOE_FIRST_QUEUE	41
#define HSAN_EQM_WOE_QUEUE_COUNT	32
#define HSAN_EQM_OCCUPANCY_LOG_MAX	16

static int hsan_eqm_read(void __iomem *eqm, u32 table, u32 index,
			 u32 row[HSAN_EQM_READ_WORDS])
{
	static const u16 offsets[HSAN_EQM_READ_WORDS] = { 0x4c, 0x50, 0x54, 0x58, 0x6c };
	unsigned int i;
	int ret;

	if (readl(eqm + DP_CMD) & TABLE_BUSY)
		return -EBUSY;
	ret = hsan_eqm_command(eqm, TABLE_BUSY | FIELD_PREP(DP_TABLE_ID, table) | index);
	if (ret)
		return ret;
	for (i = 0; i < ARRAY_SIZE(offsets); i++)
		row[i] = readl(eqm + offsets[i]);
	return 0;
}

int hsan_pie_woe_dump_cpu_queues(int (*watchdog_ready)(void *), void *context)
{
	static const u8 queues[] = {
		0, 33, 34, 35, 36, 37, 38, 39, 40,
		97, 98, 99, 100, 101, 102, 103, 104, 124,
	};
	struct hsan_pie *priv;
	struct device *dev;
	u32 row[HSAN_EQM_READ_WORDS];
	unsigned int i, qid, occupied = 0;
	int ret = -ENODEV;

	if (!hsan_woe_bench)
		return -EOPNOTSUPP;
	if (!watchdog_ready)
		return -EINVAL;

	mutex_lock(&hsan_woe_pie_lock);
	if (!hsan_woe_pie)
		goto unlock;
	dev = &hsan_woe_pie->dev;
	priv = platform_get_drvdata(hsan_woe_pie);
	if (!priv->woe_fam_ready || !priv->woe_eqm)
		goto unlock;
	ret = watchdog_ready(context);
	if (ret)
		goto unlock;

	for (i = 0; i < ARRAY_SIZE(queues) + HSAN_EQM_WOE_QUEUE_COUNT; i++) {
		u64 out, drop;

		qid = i < ARRAY_SIZE(queues) ? queues[i] :
			HSAN_EQM_WOE_FIRST_QUEUE + i - ARRAY_SIZE(queues);
		ret = hsan_eqm_read(priv->woe_eqm, HSAN_EQM_QUEUE_COUNTERS, qid, row);
		if (ret) {
			dev_err(dev, "WOE EQM table81 qid=%u read failed: %d\n", qid, ret);
			goto unlock;
		}
		/* Stock queue_dfx_cnt() uses a 36-bit out count and three drop counts. */
		out = ((u64)(row[4] & 0xf) << 32) | row[3];
		drop = (u64)row[0] + row[1] + row[2];
		dev_info(dev, "WOE EQM table81 qid=%u out=%llu drop=%llu raw=%08x/%08x/%08x/%08x/%08x\n",
			 qid, out, drop, row[0], row[1], row[2], row[3], row[4]);
	}

	for (qid = 0; qid < HSAN_EQM_QUEUE_COUNT; qid++) {
		u32 cells, packets;

		ret = hsan_eqm_read(priv->woe_eqm, HSAN_EQM_QUEUE_OCCUPANCY, qid, row);
		if (ret) {
			dev_err(dev, "WOE EQM table80 qid=%u read failed: %d\n", qid, ret);
			goto unlock;
		}
		/* Stock queue_dfx_cnt() uses table80 LE16 at +4 and +8. */
		cells = row[1] & GENMASK(14, 0);
		packets = row[2] & GENMASK(14, 0);
		if (!cells && !packets)
			continue;
		if (occupied++ >= HSAN_EQM_OCCUPANCY_LOG_MAX)
			continue;
		dev_info(dev, "WOE EQM table80 qid=%u cells=%u packets=%u private=%u raw=%08x/%08x/%08x/%08x/%08x\n",
			 qid, cells, packets, (u32)(row[0] & GENMASK(9, 0)),
			 row[0], row[1], row[2], row[3], row[4]);
	}
	dev_info(dev, "WOE EQM table80 scanned %u queues, %u occupied (up to %u shown)\n",
		 HSAN_EQM_QUEUE_COUNT, occupied, HSAN_EQM_OCCUPANCY_LOG_MAX);
unlock:
	mutex_unlock(&hsan_woe_pie_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_dump_cpu_queues);

static int hsan_eqm_write(void __iomem *eqm, u32 table, u32 index,
			   const u32 *words, unsigned int count)
{
	static const u16 offsets[] = { 0x5c, 0x60, 0x64, 0x68, 0x70, 0x100 };
	unsigned int i;

	for (i = 0; i < count; i++)
		writel(words[i], eqm + offsets[i]);
	return hsan_eqm_command(eqm, TABLE_WRITE | FIELD_PREP(DP_TABLE_ID, table) | index);
}

/* WOE initialization and diagnostics share the PIE owner lock. */
static int hsan_woe_eqm_update(void __iomem *eqm, u32 table, u32 index,
				u32 word, u32 mask, u32 value)
{
	u32 row[HSAN_EQM_READ_WORDS];
	int ret;

	ret = hsan_eqm_read(eqm, table, index, row);
	if (ret)
		return ret;
	if ((row[word] & mask) == value)
		return 0;
	if (table == 34 && (row[0] & BIT(18)))
		return -EBUSY;
	row[word] = (row[word] & ~mask) | value;
	return hsan_eqm_write(eqm, table, index, row, ARRAY_SIZE(row));
}

static int hsan_init_eqm(struct hsan_pie *priv, void __iomem *eqm)
{
	const u32 limits[] = { 0xffff, 0xffff, 0xffff, 0xfffff, 0xfffff, 0xfffff };
	const u32 pools[] = { BIT(31), 0x020003e8, 200, 0x7fffff, 0x3fff, 0x7fffff };
	const u32 qos[] = { 0x80808080, 0x80808080, 0x80808080, 0x80808080, 0, 0 };
	const unsigned int ports[] = { DP_CPU_PORT, HBMB_LAN2, HBMB_LAN1 };
	unsigned int i, j, index, port;
	u32 row[6] = {};
	int ret;

	ret = hsan_eqm_write(eqm, 19, 0, limits, ARRAY_SIZE(limits));
	if (ret)
		return ret;
	ret = hsan_eqm_write(eqm, 17, 0, pools, ARRAY_SIZE(pools));
	if (ret)
		return ret;
	for (i = 0; i < 8; i++) {
		ret = hsan_eqm_write(eqm, 16, i, qos, ARRAY_SIZE(qos));
		if (ret)
			return ret;
	}

	for (i = 0; i < ARRAY_SIZE(ports); i++) {
		port = ports[i];
		if (port == HBMB_LAN1 && !priv->ports[1])
			continue;
		row[0] = 8 * port;
		ret = hsan_eqm_write(eqm, 32, port, row, ARRAY_SIZE(row));
		if (ret)
			return ret;
		for (j = 0; j < 8; j++) {
			index = 8 * port + j + 1;
			row[0] = 0x42000 | (j << 14) | port;
			ret = hsan_eqm_write(eqm, 34, index, row, ARRAY_SIZE(row));
			if (ret)
				return ret;
			row[0] = 63 << 16;
			ret = hsan_eqm_write(eqm, 35, index, row, ARRAY_SIZE(row));
			if (ret)
				return ret;
		}
	}
	return 0;
}

static int hsan_woe_init_eqm(void __iomem *eqm)
{
	const u32 wlan_limits[] = { U32_MAX, 0xffff03e8, U32_MAX, U32_MAX, U32_MAX };
	const u32 wlan_queue[] = { 0x00070000, 0, 0, 0, 0 };
	u32 pool[] = { BIT(31), 0x010003e8, 1000, 0, 0 };
	u32 available = readl(eqm + 0xa4) & 0xffff;
	unsigned int alias, priority, index, queue, byte, shift;
	int ret;

	if (available < 768)
		return -EIO;
	if (available / 4 >= 1000)
		pool[2] = 500;
	writel((readl(eqm + 0x18) & 0x7fff0000) | BIT(31) | (available - 768), eqm + 0x18);
	writel((readl(eqm + 0x38) & 0xffff0000) | (available / 4), eqm + 0x38);
	writel(readl(eqm + 0x40) | 0x8a880000, eqm + 0x40);
	ret = hsan_eqm_write(eqm, 19, 0, wlan_limits, ARRAY_SIZE(wlan_limits));
	if (ret)
		return ret;
	/* DP root 32 uses EQM index 1. Aliases 40..43 use indices 16..19. */
	ret = hsan_woe_eqm_update(eqm, 32, 1, 0, 0xff, 16);
	if (ret)
		return ret;
	for (alias = 0; alias < 4; alias++) {
		index = 16 + alias;
		ret = hsan_woe_eqm_update(eqm, 32, index, 0, 0xff, 16);
		if (ret)
			return ret;
		ret = hsan_woe_eqm_update(eqm, 34, 128 + index, 0, 0x5e03f,
					 0x42001 | (alias << 14));
		if (ret)
			return ret;
		for (priority = 0; priority < 8; priority++) {
			queue = 41 + 8 * alias + priority;
			ret = hsan_eqm_write(eqm, 35, queue, wlan_queue, ARRAY_SIZE(wlan_queue));
			if (ret)
				return ret;
		}
		for (priority = 0; priority < 8; priority++) {
			queue = 41 + 8 * alias + priority;
			byte = queue % 16;
			shift = 8 * (byte % 4);
			ret = hsan_eqm_write(eqm, 17, 16 + priority, pool, ARRAY_SIZE(pool));
			if (ret)
				return ret;
			ret = hsan_woe_eqm_update(eqm, 16, queue / 16, byte / 4, 0xbfU << shift,
						 (0x80U | (16 + priority)) << shift);
			if (ret)
				return ret;
			ret = hsan_woe_eqm_update(eqm, 34, queue, 0, 0x5e03f,
						 BIT(18) | (priority << 14) | index);
			if (ret)
				return ret;
		}
	}
	return 0;
}

static int hsan_woe_verify_eqm(void __iomem *eqm, u32 table, u32 index,
			      u32 word, u32 mask, u32 expected)
{
	u32 row[HSAN_EQM_READ_WORDS];
	int ret;

	ret = hsan_eqm_read(eqm, table, index, row);
	if (ret)
		return ret;
	return (row[word] & mask) == expected ? 0 : -EIO;
}

static int hsan_woe_init_dp33(void __iomem *eqm, void __iomem *opp)
{
	const u32 profile[] = { BIT(31), 0x020005dc,
		(readl(eqm + 0x38) & 0xffff) >= 1500 ? 750 : 1500, 0, 0 };
	const u32 queue_default[] = { 0x00070000, 0, 0, 0, 0 };
	const unsigned int first_queue = 97;
	const unsigned int first_profile = 24;
	const unsigned int eqm_index = 32;
	const u32 schedule = 0x053977;
	const u32 eqm_queue_mask = 0x5e03f;
	const u32 opp_queue_mask = GENMASK(8, 0);
	u32 row[HSAN_EQM_READ_WORDS];
	unsigned int priority, selector;
	int ret;

	/* Board 600 maps DP port 33 to scheduler 32 and queues 97 through 104. */
	for (priority = 0; priority < 8; priority++) {
		u32 queue = 0x42020 | (priority << 14);

		ret = hsan_eqm_read(eqm, 34, first_queue + priority, row);
		if (ret)
			return ret;
		if ((row[0] & BIT(18)) && (row[0] & eqm_queue_mask) != queue)
			return -EBUSY;
		ret = hsan_eqm_read(eqm, 17, first_profile + priority, row);
		if (ret)
			return ret;
		if ((row[0] & BIT(31)) && memcmp(row, profile, sizeof(profile)))
			return -EBUSY;
		for (selector = 0; selector < 128; selector++) {
			void __iomem *entry = opp + 0x20 * selector + 4 * priority;
			u32 old = readl(entry);

			if ((old & BIT(8)) &&
			    (old & opp_queue_mask) != (BIT(8) | (first_queue + priority)))
				return -EBUSY;
		}
	}

	ret = hsan_woe_eqm_update(eqm, 32, eqm_index, 0, 0xff, 160);
	if (!ret)
		ret = hsan_woe_eqm_update(eqm, 32, eqm_index, 1, GENMASK(23, 0), schedule);
	if (!ret)
		ret = hsan_woe_verify_eqm(eqm, 32, eqm_index, 0, 0xff, 160);
	if (!ret)
		ret = hsan_woe_verify_eqm(eqm, 32, eqm_index, 1, GENMASK(23, 0), schedule);
	if (ret)
		return ret;

	for (priority = 0; priority < 8; priority++) {
		unsigned int qid = first_queue + priority;
		unsigned int pool = first_profile + priority;
		unsigned int byte = qid % 16;
		unsigned int shift = 8 * (byte % 4);
		u32 eqm_queue = 0x42020 | (priority << 14);
		u32 opp_queue = BIT(8) | qid;

		ret = hsan_eqm_write(eqm, 17, pool, profile, ARRAY_SIZE(profile));
		if (!ret)
			ret = hsan_eqm_read(eqm, 17, pool, row);
		if (ret || memcmp(row, profile, sizeof(profile)))
			return ret ?: -EIO;
		ret = hsan_eqm_write(eqm, 35, qid, queue_default, ARRAY_SIZE(queue_default));
		if (!ret)
			ret = hsan_eqm_read(eqm, 35, qid, row);
		if (ret || memcmp(row, queue_default, sizeof(queue_default)))
			return ret ?: -EIO;
		ret = hsan_woe_eqm_update(eqm, 16, qid / 16, byte / 4, 0xbfU << shift,
					  (0x80U | pool) << shift);
		if (!ret)
			ret = hsan_woe_eqm_update(eqm, 38, qid, 0, 0x00ff001f, 0);
		if (!ret)
			ret = hsan_woe_eqm_update(eqm, 34, qid, 0, eqm_queue_mask, eqm_queue);
		if (!ret)
			ret = hsan_woe_verify_eqm(eqm, 16, qid / 16, byte / 4, 0xbfU << shift,
						  (0x80U | pool) << shift);
		if (!ret)
			ret = hsan_woe_verify_eqm(eqm, 38, qid, 0, 0x00ff001f, 0);
		if (!ret)
			ret = hsan_woe_verify_eqm(eqm, 34, qid, 0, eqm_queue_mask, eqm_queue);
		if (ret)
			return ret;

		/* Every DP33 selector chooses the same queue for a given priority. */
		for (selector = 0; selector < 128; selector++) {
			void __iomem *entry = opp + 0x20 * selector + 4 * priority;
			u32 old = readl(entry);

			writel((old & ~opp_queue_mask) | opp_queue, entry);
			if ((readl(entry) & opp_queue_mask) != opp_queue)
				return -EIO;
		}
	}
	return 0;
}

static int hsan_ifc_write_key(void __iomem *ifc, unsigned int entry,
			      const u32 key[7])
{
	static const u16 offsets[] = { 0x138, 0x13c, 0x140, 0x144, 0x148, 0x14c, 0x154 };
	unsigned int i;
	u32 value;
	int ret;

	ret = readl_poll_timeout(ifc + IFC_CMD, value, !(value & TABLE_BUSY), 1, 1000);
	if (ret)
		return ret;
	for (i = 0; i < ARRAY_SIZE(offsets); i++)
		writel(key[i], ifc + offsets[i]);
	value = readl(ifc + IFC_CMD);
	writel((value & 0x3ffffe00) | TABLE_WRITE | entry, ifc + IFC_CMD);
	ret = readl_poll_timeout(ifc + IFC_CMD, value, !(value & TABLE_BUSY),
				 1, 1000);
	if (ret)
		return ret;
	return value & TABLE_ERROR ? -EIO : 0;
}

static int hsan_ifc_write(void __iomem *ifc, unsigned int entry, u32 port_mask)
{
	const u32 key[] = { 0, 0, 0, port_mask << 16, 0x30800 | entry, 0, 0 };

	return hsan_ifc_write_key(ifc, entry, key);
}

/* Each v300 ingress lookup has two 128-bit halves. */
static void hsan_ifc_write_lookup(void __iomem *entry, u32 first_word,
				  u32 second_word, u32 third_word)
{
	writel(0, entry + 12);
	writel(third_word, entry + 8);
	writel(second_word, entry + 4);
	writel(first_word, entry);
	writel(0, entry + 28);
	writel(0, entry + 24);
	writel(0, entry + 20);
	writel(0, entry + 16);
}

#define STAGE1_NAPT_CFG		0x68
#define STAGE1_NAPT_MAINLINE_CFG	0x00010000
#define STAGE1_NAPT_STOCK_CFG	0x00010404
#define STAGE1_FLOW_SIZE		0x410000
#define STAGE1_FLOW_ALIGN	8
#define STAGE1_NAPT_IPV6_DATA	0x010000
#define STAGE1_NAPT_IPV4_HEAD	0x1aa000
#define STAGE1_NAPT_IPV4_DATA	0x1ba000
#define STAGE1_NAPT_USED		0x403800

static_assert(STAGE1_NAPT_USED <= STAGE1_FLOW_SIZE);

#define STAGE1_IFC_ACTION	0x50000
#define STAGE1_IFC_STATS	0x60000
#define STAGE1_IFC_INDEX	12
#define STAGE1_IFC_STAT_ID	127
#define STAGE1_IFC_STAT_VALID	BIT(20)
#define STAGE1_IFC_SELECTOR	0x118
#define STAGE1_IFC_SELECTOR_MAINLINE	1
#define STAGE1_IFC_SELECTOR_STOCK	0
#define STAGE1_IFC_FWD_NONE	0
/* hi_pfe_ifc_init() selects opcode 7 for l4t and ip_frame rules. */
#define STAGE1_IFC_FWD_IP	(7 << 10)
/* hi_lsw_pfe:sub_0() stores fwd_cmd_pri in action word 2 bits 31:30. */
#define STAGE1_IFC_FWD_PRIORITY	GENMASK(31, 30)
/* The mainline CPU TX IFC action uses opcode 4 and an egress bitmap. */
#define STAGE1_IFC_FWD_GEMAC3	((BIT(HBMB_LAN1) << 16) | (4 << 10))
#define STAGE1_IFC_CPU_TRAP	0x00100800

static const struct {
	u16 reg;
	u32 offset;
} hsan_stage1_napt_base[] = {
	{ 0x130, 0 },
	{ 0x138, STAGE1_NAPT_IPV6_DATA },
	{ 0x134, STAGE1_NAPT_IPV4_HEAD },
	{ 0x13c, STAGE1_NAPT_IPV4_DATA },
};

enum hsan_stage1_ifc_state {
	HSAN_STAGE1_IFC_PRISTINE,
	HSAN_STAGE1_IFC_ACTIVE,
	HSAN_STAGE1_IFC_REMOVED,
	HSAN_STAGE1_IFC_UNCERTAIN,
};

enum hsan_napt_test_state {
	HSAN_NAPT_TEST_PRISTINE,
	HSAN_NAPT_TEST_ACTIVE,
	HSAN_NAPT_TEST_REMOVED,
	HSAN_NAPT_TEST_UNCERTAIN,
};

enum hsan_napt_pa_state {
	HSAN_NAPT_PA_IDLE,
	HSAN_NAPT_PA_ACTIVE,
	HSAN_NAPT_PA_UNCERTAIN,
};

struct hsan_napt_slot_query {
	u32 request;
	u32 completion;
	u32 age_raw;
	int error;
	bool age_valid;
};

struct hsan_static_napt_actions {
	u32 nhp[4];
	u32 mac[4];
	u32 policy[4];
};

#define WOE_FLOW_PAIRS		64
#define WOE_FLOW_STAT_FIRST	128
#define WOE_FLOW_NHP_FIRST	32
#define WOE_FLOW_L3IF_ROWS	27

struct hsan_woe_napt_count {
	u64 frames;
	u64 octets;
	u64 last_octets;
	u32 last_frames;
};

struct hsan_woe_flow_dir {
	struct hsan_woe_ipv4_tuple match;
	struct hsan_woe_napt_count count;
	u32 slot;
	u32 inactive_key_word;
	u8 l3if;
	bool inserted;
	bool nhp_written;
};

struct hsan_woe_flow {
	u64 cookie;
	struct hsan_woe_flow_dir dir[2];
	u8 protocol;
	bool uncertain;
	bool live;
};

struct hsan_woe_l3if {
	u32 mac[4];
	unsigned int users;
};

struct hsan_stage1 {
	struct mutex lock;
	void __iomem *ifc;
	void __iomem *napt;
	void __iomem *napt_pub;
	void __iomem *napt_l3_count;
	void __iomem *napt_l3_diag;
	void __iomem *napt_l3_config;
	void __iomem *napt_pa_704;
	void __iomem *napt_pa_port10;
	u32 napt_pa_port10_saved[4];
	enum hsan_napt_pa_state napt_pa_state;
	struct hsan_pie *pie;
	phys_addr_t flow_start;
	enum hsan_stage1_ifc_state ifc_state;
	u32 ifc_action_first;
	u32 ifc_action_third;
	u32 ifc_selector_saved;
	bool ifc_selector_active;
	bool ifc_selector_uncertain;
	bool napt_initialized;
	bool napt_fault;
	enum hsan_napt_test_state napt_test_state;
	u32 napt_test_result;
	int napt_test_error;
	u32 napt_test_slot;
	u32 napt_test_erase_status;
	struct hsan_napt_slot_query napt_test_query[2];
	u8 napt_test_egress;
	u8 napt_test_nhp_ready;
	u8 napt_engine_init_completed;
	bool napt_test_slot_valid;
	u8 napt_test_l3if_ready;
	bool napt_lookup_initialized;
	bool napt_direct_stat;
	struct {
		u64 cookie;
		u64 retired_cookie;
		struct hsan_static_napt_actions actions[2];
		u32 retired_napt[2][4];
		struct {
			u64 frames;
			u64 octets;
		} ifc_counts[2];
		struct hsan_woe_napt_count napt_counts[2];
		u32 slots[2];
		unsigned long ifc_keys;
		unsigned long ifc_stats_ready;
		unsigned long napt_valid;
		bool slot0_changed;
		bool published;
		bool rows_modified;
		bool uncertain;
	} woe;
	struct hsan_woe_flow flows[WOE_FLOW_PAIRS];
	struct hsan_woe_l3if l3if[WOE_FLOW_L3IF_ROWS];
	DECLARE_BITMAP(flow_used, WOE_FLOW_PAIRS);
	u8 flow_ingress_mac[2][ETH_ALEN];
	u8 band0_bssid[ETH_ALEN];
	u32 band0_ifc_reset_word;
	unsigned long flow_ifc_actions;
	bool band0_ifc_installed;
	bool band0_ifc_uncertain;
	bool flow_fault;
	bool flow_resources;
};

static int hsan_stage1_init_napt(struct hsan_stage1 *test)
{
	void __iomem *flow;
	unsigned int i;

	if (test->napt_fault)
		return -EIO;
	if (test->napt_initialized)
		return 0;
	if (readl(test->napt + STAGE1_NAPT_CFG) != STAGE1_NAPT_MAINLINE_CFG)
		return -EIO;
	for (i = 0; i < ARRAY_SIZE(hsan_stage1_napt_base); i++)
		if (readl(test->napt + hsan_stage1_napt_base[i].reg))
			return -EBUSY;

	/* The no-map carveout has no cacheable alias in this DT. */
	flow = ioremap_wc(test->flow_start, STAGE1_FLOW_SIZE);
	if (!flow)
		return -ENOMEM;
	memset_io(flow, 0, STAGE1_FLOW_SIZE);
	wmb();
	iounmap(flow);

	for (i = 0; i < ARRAY_SIZE(hsan_stage1_napt_base); i++)
		writel(test->flow_start + hsan_stage1_napt_base[i].offset,
		       test->napt + hsan_stage1_napt_base[i].reg);
	writel(STAGE1_NAPT_STOCK_CFG, test->napt + STAGE1_NAPT_CFG);
	for (i = 0; i < ARRAY_SIZE(hsan_stage1_napt_base); i++)
		if (readl(test->napt + hsan_stage1_napt_base[i].reg) !=
		    test->flow_start + hsan_stage1_napt_base[i].offset)
			goto restore;
	if (readl(test->napt + STAGE1_NAPT_CFG) != STAGE1_NAPT_STOCK_CFG)
		goto restore;
	test->napt_initialized = true;
	return 0;

restore:
	writel(STAGE1_NAPT_MAINLINE_CFG, test->napt + STAGE1_NAPT_CFG);
	for (i = ARRAY_SIZE(hsan_stage1_napt_base); i > 0; i--)
		writel(0, test->napt + hsan_stage1_napt_base[i - 1].reg);
	readl(test->napt + STAGE1_NAPT_CFG);
	test->napt_fault = true;
	return -EIO;
}

/* hi_pfe_ifc_init() (.text+0xdb4) selects zero after publishing stock defaults. */
static int hsan_stage1_set_ifc_selector(struct hsan_stage1 *test, bool stock)
{
	void __iomem *selector = test->ifc + STAGE1_IFC_SELECTOR;
	u32 value, expected;
	int ret;

	lockdep_assert_held(&test->lock);
	if (stock && test->ifc_selector_uncertain)
		return -EIO;
	if (!stock && !test->ifc_selector_active && !test->ifc_selector_uncertain)
		return 0;
	if (stock && (test->ifc_state != HSAN_STAGE1_IFC_ACTIVE ||
		      test->ifc_action_first != STAGE1_IFC_FWD_IP ||
		      test->napt_test_state != HSAN_NAPT_TEST_ACTIVE))
		return -EAGAIN;

	ret = readl_poll_timeout(test->ifc + IFC_CMD, value, !(value & TABLE_BUSY), 1, 1000);
	if (ret)
		return ret;
	if (stock && !test->ifc_selector_active) {
		if (readl(test->ifc + STAGE1_IFC_ACTION) != STAGE1_IFC_CPU_TRAP ||
		    readl(test->ifc + STAGE1_IFC_ACTION + 32) != 0x0c101000)
			return -EIO;
		value = readl(selector);
		if (value != STAGE1_IFC_SELECTOR_MAINLINE)
			return -EIO;
		test->ifc_selector_saved = value;
	}

	expected = stock ? STAGE1_IFC_SELECTOR_STOCK : test->ifc_selector_saved;
	writel(expected, selector);
	if (readl(selector) == expected) {
		test->ifc_selector_active = stock;
		test->ifc_selector_uncertain = false;
		return 0;
	}

	writel(test->ifc_selector_saved, selector);
	test->ifc_selector_uncertain = readl(selector) != test->ifc_selector_saved;
	test->ifc_selector_active = test->ifc_selector_uncertain;
	return !stock && !test->ifc_selector_uncertain ? 0 : -EIO;
}

static int hsan_stage1_set_ifc_action(struct hsan_stage1 *test, bool install,
				      u32 first_word, unsigned int fwd_priority)
{
	/* Exact untagged DMAC 02:00:00:06:08:01 from GEMAC2, label 4/prio 5. */
	static const u32 match[] = {
		0x00060801, 0x00000200, 0x00490101, BIT(HBMB_LAN2) << 16,
		0x00135800 | STAGE1_IFC_INDEX, 0x08000000, 0,
	};
	static const u32 empty[ARRAY_SIZE(match)];
	static const u32 reset_action[] = { 0, 0, 0x40000000, 0, 0, 0, 0, 0 };
	void __iomem *action = test->ifc + STAGE1_IFC_ACTION + 32 * STAGE1_IFC_INDEX;
	void __iomem *stat = test->ifc + STAGE1_IFC_STATS + 16 * STAGE1_IFC_STAT_ID;
	const u32 third_word = FIELD_PREP(STAGE1_IFC_FWD_PRIORITY, fwd_priority);
	unsigned int i;
	u32 old_stat[4], cmd;
	int ret;

	lockdep_assert_held(&test->lock);
	if (!install) {
		ret = hsan_stage1_set_ifc_selector(test, false);
		if (ret)
			return ret;
	}
	if (test->ifc_state == HSAN_STAGE1_IFC_UNCERTAIN)
		return -EIO;
	/* Retire the owned action across removals; compare another mode on a new boot. */
	if (install && test->ifc_state != HSAN_STAGE1_IFC_PRISTINE &&
	    (first_word != test->ifc_action_first || third_word != test->ifc_action_third))
		return -EBUSY;
	if (install == (test->ifc_state == HSAN_STAGE1_IFC_ACTIVE))
		return 0;
	ret = readl_poll_timeout(test->ifc + IFC_CMD, cmd, !(cmd & TABLE_BUSY),
				 1, 1000);
	if (ret)
		return ret;

	if (install && test->ifc_state == HSAN_STAGE1_IFC_PRISTINE) {
		for (i = 0; i < ARRAY_SIZE(reset_action); i++)
			if (readl(action + 4 * i) != reset_action[i])
				return -EBUSY;
		if (readl(test->ifc + STAGE1_IFC_ACTION) != STAGE1_IFC_CPU_TRAP)
			return -EIO;
		for (i = 0; i < ARRAY_SIZE(old_stat); i++)
			old_stat[i] = readl(stat + 4 * i);
		if ((first_word == STAGE1_IFC_FWD_IP || first_word == STAGE1_IFC_FWD_GEMAC3) &&
		    memchr_inv(old_stat, 0, sizeof(old_stat)))
			return -EBUSY;
		writel(0, stat + 12);
		writel(STAGE1_IFC_STAT_VALID, stat + 8);
		writel(0, stat + 4);
		writel(0, stat);
		hsan_ifc_write_lookup(action, first_word, STAGE1_IFC_STAT_ID << 13, third_word);
		/* Read the statistics line in the hardware's 128-bit order. */
		readl(stat);
		readl(stat + 4);
		cmd = readl(stat + 8);
		readl(stat + 12);
		if (cmd != STAGE1_IFC_STAT_VALID ||
		    readl(action) != first_word ||
		    readl(action + 4) != STAGE1_IFC_STAT_ID << 13 ||
		    readl(action + 8) != third_word)
			goto restore_unpublished;
		test->ifc_action_first = first_word;
		test->ifc_action_third = third_word;
	}

	ret = hsan_ifc_write_key(test->ifc, STAGE1_IFC_INDEX, install ? match : empty);
	if (ret) {
		test->ifc_state = HSAN_STAGE1_IFC_UNCERTAIN;
		/* A failed write can have reached lookup. Try to disarm the owned key. */
		if (!readl_poll_timeout(test->ifc + IFC_CMD, cmd, !(cmd & TABLE_BUSY), 1, 1000) &&
		    !hsan_ifc_write_key(test->ifc, STAGE1_IFC_INDEX, empty))
			test->ifc_state = HSAN_STAGE1_IFC_REMOVED;
		return ret;
	}
	/* Retain action and counter for in-flight packets and post-remove sampling. */
	test->ifc_state = install ? HSAN_STAGE1_IFC_ACTIVE : HSAN_STAGE1_IFC_REMOVED;
	return 0;

restore_unpublished:
	/* No key command was issued. Restore the saved setup in SRAM write order. */
	for (i = 4; i > 0; i--)
		writel(reset_action[i - 1], action + 4 * (i - 1));
	for (i = ARRAY_SIZE(reset_action); i > 4; i--)
		writel(reset_action[i - 1], action + 4 * (i - 1));
	for (i = ARRAY_SIZE(old_stat); i > 0; i--)
		writel(old_stat[i - 1], stat + 4 * (i - 1));
	for (i = 0; i < ARRAY_SIZE(reset_action); i++) {
		if (readl(action + 4 * i) != reset_action[i])
			test->ifc_state = HSAN_STAGE1_IFC_UNCERTAIN;
	}
	for (i = 0; i < ARRAY_SIZE(old_stat); i++) {
		if (readl(stat + 4 * i) != old_stat[i])
			test->ifc_state = HSAN_STAGE1_IFC_UNCERTAIN;
	}
	return -EIO;
}

static int hsan_stage1_set_ifc(struct hsan_stage1 *test, bool install)
{
	return hsan_stage1_set_ifc_action(test, install, STAGE1_IFC_CPU_TRAP, 0);
}

static int hsan_stage1_set_ip_ifc(struct hsan_stage1 *test, unsigned int fwd_priority)
{
	if (test->napt_test_state != HSAN_NAPT_TEST_ACTIVE ||
	    test->napt_test_egress != HBMB_LAN1)
		return -EAGAIN;
	return hsan_stage1_set_ifc_action(test, true, STAGE1_IFC_FWD_IP, fwd_priority);
}

static int hsan_stage1_set_gemac3_ifc(struct hsan_stage1 *test)
{
	struct hsan_port *port = test->pie->ports[1];

	if (!port || !netif_running(port->ndev) || !READ_ONCE(port->test_loopback))
		return -ENETDOWN;
	if (test->napt_test_slot_valid || test->napt_test_state == HSAN_NAPT_TEST_UNCERTAIN)
		return -EBUSY;
	return hsan_stage1_set_ifc_action(test, true, STAGE1_IFC_FWD_GEMAC3, 3);
}

/* Stage 6j one-flow IPv4 NAPT experiment. Caller holds test->lock. */
#define NAPT_TEST_ENGINE_CMD	0x060
#define NAPT_TEST_ENGINE_BUSY	BIT(0)
#define NAPT_TEST_CONFIG_64	0x064
#define NAPT_TEST_CONFIG_70	0x070
#define NAPT_TEST_CONFIG_70_KEEP	0xbccce0c0
#define NAPT_TEST_CONFIG_70_STOCK	0x40111d38
#define NAPT_TEST_CONFIG_168	0x168
#define NAPT_TEST_CONFIG_170	0x170
#define NAPT_TEST_CMD_INSERT	0x08c
#define NAPT_TEST_INSERT_BUSY	BIT(24)
#define NAPT_TEST_INSERT_OK	BIT(21)
#define NAPT_TEST_RESULT	0x090
#define NAPT_TEST_CMD_ERASE	0x0d4
#define NAPT_TEST_SLOT_AGE	0x0dc
#define NAPT_TEST_AGE_CODE	GENMASK(2, 0)
#define NAPT_TEST_SLOT_SRAM	BIT(19)
#define NAPT_TEST_ERASE_BUSY	BIT(31)
#define NAPT_TEST_ERASE_WRITE	BIT(30)
#define NAPT_TEST_ERASE_ERROR	BIT(29)
#define NAPT_TEST_SLOT		GENMASK(20, 0)
#define NAPT_TEST_STAT_BASE	0x40000
#define NAPT_TEST_STAT_ID	126

/* Offsets relative to the Stage 6j PUB action resource. */
#define NAPT_TEST_NHP_BASE	0x0000
#define NAPT_TEST_L3IF_MAC	0x2000
#define NAPT_TEST_L3IF_POLICY	0x3000
#define NAPT_TEST_L3IF_ID	29
#define NAPT_TEST_L3IF_NAT_ID	30

#define NAPT_TEST_SRC_IP	0xc0000202 /* 192.0.2.2 */
#define NAPT_TEST_DST_IP	0xc6336402 /* 198.51.100.2 */
#define NAPT_TEST_SRC_PORT	41000
#define NAPT_TEST_DST_PORT	41001
#define NAPT_TEST_NEW_DST_IP	0xc6336403 /* 198.51.100.3 */
#define NAPT_TEST_NEW_DST_PORT	41002
#define NAPT_TEST_MAC_PREFIX	0x0200
#define NAPT_TEST_DST_MAC_LOW	0x00060802
#define NAPT_TEST_SRC_MAC_LOW	0x00060803

static const struct {
	u8 port;
	u8 nhp;
} hsan_napt_test_egress[] = {
	{ HBMB_LAN2, 27 },
	{ DP_CPU_PORT, 28 },
	{ HBMB_LAN1, 29 },
};

static const struct {
	u16 reg;
	u8 word;
} hsan_napt_test_staging[] = {
	{ 0x0a8, 1 }, { 0x0b0, 3 }, { 0x0ac, 2 },
	{ 0x0b4, 4 }, { 0x0b8, 5 }, { 0x0bc, 6 }, { 0x0c0, 7 },
	{ 0x0c4, 8 }, { 0x0c8, 9 }, { 0x0cc, 10 }, { 0x0d0, 11 },
	{ 0x2d8, 12 }, { 0x2d4, 13 }, { 0x2dc, 14 }, { 0x2e0, 15 },
	{ 0x2e4, 16 }, { 0x2e8, 17 }, { 0x2ec, 18 },
};

static void hsan_napt_test_read_row(void __iomem *address, u32 words[4])
{
	unsigned int i;

	for (i = 0; i < 4; i++)
		words[i] = readl(address + sizeof(*words) * i);
}

static bool hsan_napt_test_row_empty(void __iomem *address)
{
	const u32 empty[4] = {};
	u32 actual[4];

	hsan_napt_test_read_row(address, actual);
	return !memcmp(actual, empty, sizeof(actual));
}

static void hsan_napt_test_write_row(void __iomem *address, const u32 words[4])
{
	unsigned int i;

	for (i = 4; i > 0; i--)
		writel(words[i - 1], address + sizeof(*words) * (i - 1));
}

static int hsan_napt_test_write_action(void __iomem *address, const u32 words[4])
{
	u32 actual[4];

	if (!hsan_napt_test_row_empty(address))
		return -EBUSY;
	hsan_napt_test_write_row(address, words);
	hsan_napt_test_read_row(address, actual);

	/* The NHP SRAM's known live readback carries another bit 26. */
	if ((words[2] & BIT(25)) && actual[2] == (words[2] | BIT(26)))
		actual[2] &= ~BIT(26);
	return memcmp(actual, words, sizeof(actual)) ? -EIO : 0;
}

static int hsan_napt_test_prepare_actions(struct hsan_stage1 *test,
					 unsigned int path)
{
	const u8 egress = hsan_napt_test_egress[path].port;
	const u8 nhp_id = hsan_napt_test_egress[path].nhp;
	const bool dnat = egress == HBMB_LAN1;
	const u8 l3if_id = dnat ? NAPT_TEST_L3IF_NAT_ID : NAPT_TEST_L3IF_ID;
	const u32 nhp[] = {
		dnat ? NAPT_TEST_NEW_DST_IP : 0, NAPT_TEST_DST_MAC_LOW,
		NAPT_TEST_MAC_PREFIX | BIT(17) | FIELD_PREP(GENMASK(24, 20), egress) |
		BIT(25) | (dnat ? BIT(16) : 0),
		BIT(3),
	};
	const u32 l3if_mac[] = {
		0, NAPT_TEST_SRC_MAC_LOW, NAPT_TEST_MAC_PREFIX | BIT(17), 0,
	};
	const u32 l3if_policy[] = {
		dnat ? BIT(7) : 0, BIT(19) | BIT(18) | BIT(12) | 1500, 0, 0,
	};
	int ret;

	if (!(test->napt_test_l3if_ready & BIT(dnat))) {
		void __iomem *mac = test->napt_pub + NAPT_TEST_L3IF_MAC + 16 * l3if_id;
		void __iomem *policy = test->napt_pub + NAPT_TEST_L3IF_POLICY + 16 * l3if_id;
		u32 actual[4];

		if (!hsan_napt_test_row_empty(mac) || !hsan_napt_test_row_empty(policy))
			return -EBUSY;

		/* Check the two rows independently before the MAC row becomes visible. */
		hsan_napt_test_write_row(policy, l3if_policy);
		hsan_napt_test_read_row(policy, actual);
		if (memcmp(actual, l3if_policy, sizeof(actual)))
			return -EIO;

		hsan_napt_test_write_row(mac, l3if_mac);
		hsan_napt_test_read_row(mac, actual);
		if (memcmp(actual, l3if_mac, sizeof(actual)))
			return -EIO;

		/* Only policy word 2 can reflect the matching MAC word. */
		hsan_napt_test_read_row(policy, actual);
		if (actual[2] == l3if_mac[2])
			actual[2] = l3if_policy[2];
		if (memcmp(actual, l3if_policy, sizeof(actual)))
			return -EIO;
		test->napt_test_l3if_ready |= BIT(dnat);
	}
	if (test->napt_test_nhp_ready & BIT(path))
		return 0;

	ret = hsan_napt_test_write_action(test->napt_pub + NAPT_TEST_NHP_BASE +
					 16 * nhp_id, nhp);
	if (!ret)
		test->napt_test_nhp_ready |= BIT(path);
	return ret;
}

static int hsan_napt_test_wait_idle(struct hsan_stage1 *test)
{
	u32 value;
	int ret;

	ret = readl_poll_timeout(test->napt + NAPT_TEST_CMD_INSERT, value,
				 !(value & NAPT_TEST_INSERT_BUSY), 1, 1000);
	if (ret)
		return ret;
	return readl_poll_timeout(test->napt + NAPT_TEST_CMD_ERASE, value,
				  !(value & NAPT_TEST_ERASE_BUSY), 1, 1000);
}

/* Archived hi_pfe_napt_init() issues these commands after BAR and size setup. */
static const u32 hsan_napt_engine_commands[] = { 0x00080001, 0x000c0001 };

static int hsan_napt_test_engine_init(struct hsan_stage1 *test)
{
	void __iomem *command = test->napt + NAPT_TEST_ENGINE_CMD;
	unsigned int i;
	u32 value;
	int ret;

	lockdep_assert_held(&test->lock);

	if (!test->napt_pub)
		return -EOPNOTSUPP;
	if (test->napt_fault)
		return -EIO;
	if (!test->napt_initialized)
		return -EAGAIN;
	if (test->napt_test_state != HSAN_NAPT_TEST_PRISTINE ||
	    test->ifc_state != HSAN_STAGE1_IFC_PRISTINE)
		return -EBUSY;
	if (test->napt_engine_init_completed == ARRAY_SIZE(hsan_napt_engine_commands))
		return 0;

	ret = -EIO;
	if (readl(test->napt + STAGE1_NAPT_CFG) != STAGE1_NAPT_STOCK_CFG)
		goto fault;
	for (i = 0; i < ARRAY_SIZE(hsan_stage1_napt_base); i++)
		if (readl(test->napt + hsan_stage1_napt_base[i].reg) !=
		    test->flow_start + hsan_stage1_napt_base[i].offset)
			goto fault;

	ret = hsan_napt_test_wait_idle(test);
	if (ret)
		goto fault;
	ret = readl_poll_timeout(test->ifc + IFC_CMD, value, !(value & TABLE_BUSY), 1, 1000);
	if (ret)
		goto fault;
	ret = readl_poll_timeout(command, value, !(value & NAPT_TEST_ENGINE_BUSY), 1, 1000);
	if (ret)
		goto fault;

	for (i = 0; i < ARRAY_SIZE(hsan_napt_engine_commands); i++) {
		writel(hsan_napt_engine_commands[i], command);
		ret = readl_poll_timeout(command, value, !(value & NAPT_TEST_ENGINE_BUSY),
					 1, 200000);
		if (ret)
			goto fault;
		test->napt_engine_init_completed++;
	}
	return 0;

fault:
	test->napt_fault = true;
	test->napt_test_state = HSAN_NAPT_TEST_UNCERTAIN;
	return ret;
}

/* Non-age configuration from hi_pfe_napt_init(), .text 0x7834-0x7894. */
static int hsan_napt_test_lookup_init(struct hsan_stage1 *test)
{
	static const struct {
		u16 reg;
		u32 value;
	} stock[] = {
		{ NAPT_TEST_CONFIG_64, 1 },
		{ NAPT_TEST_CONFIG_168, 0x00010000 },
		{ NAPT_TEST_CONFIG_170, 0x26 },
	};
	u32 cfg70, value;
	unsigned int i;
	int ret;

	lockdep_assert_held(&test->lock);
	if (!test->napt_pub)
		return -EOPNOTSUPP;
	if (test->napt_fault)
		return -EIO;
	if (!test->napt_initialized)
		return -EAGAIN;
	if (test->napt_test_state != HSAN_NAPT_TEST_PRISTINE ||
	    test->ifc_state != HSAN_STAGE1_IFC_PRISTINE)
		return -EBUSY;
	if (test->napt_lookup_initialized)
		return 0;

	ret = hsan_napt_test_wait_idle(test);
	if (ret)
		return ret;
	ret = readl_poll_timeout(test->napt + NAPT_TEST_ENGINE_CMD, value,
				 !(value & NAPT_TEST_ENGINE_BUSY), 1, 1000);
	if (ret)
		return ret;

	cfg70 = readl(test->napt + NAPT_TEST_CONFIG_70);
	cfg70 = (cfg70 & NAPT_TEST_CONFIG_70_KEEP) | NAPT_TEST_CONFIG_70_STOCK;
	writel(cfg70, test->napt + NAPT_TEST_CONFIG_70);
	for (i = 0; i < ARRAY_SIZE(stock); i++)
		writel(stock[i].value, test->napt + stock[i].reg);

	if (readl(test->napt + NAPT_TEST_CONFIG_70) != cfg70)
		goto fault;
	for (i = 0; i < ARRAY_SIZE(stock); i++) {
		if (readl(test->napt + stock[i].reg) != stock[i].value)
			goto fault;
	}
	test->napt_lookup_initialized = true;
	return 0;

fault:
	test->napt_fault = true;
	test->napt_test_state = HSAN_NAPT_TEST_UNCERTAIN;
	return -EIO;
}

/* Reserve the empty candidate row before publishing a direct stat reference. */
static int hsan_napt_test_enable_direct_stat(struct hsan_stage1 *test)
{
	void __iomem *row = test->napt + NAPT_TEST_STAT_BASE + 16 * NAPT_TEST_STAT_ID;

	lockdep_assert_held(&test->lock);
	if (!test->napt_pub)
		return -EOPNOTSUPP;
	if (test->napt_fault)
		return -EIO;
	if (!test->napt_initialized)
		return -EAGAIN;
	if (test->napt_test_state != HSAN_NAPT_TEST_PRISTINE)
		return -EBUSY;
	if (!hsan_napt_test_row_empty(row))
		return -EBUSY;
	test->napt_direct_stat = true;
	return 0;
}

/* hi_pfe_init() (ELF .text+0x3208/0x322c) sets PA port rows' word 0 bit 19. */
#define NAPT_PA_PORT_PROFILE_BIT	BIT(19)

static int hsan_napt_test_port10_profile(struct hsan_stage1 *test, bool enable)
{
	void __iomem *row = test->napt_pa_port10;
	u32 wanted[4], actual[4], cmd;
	int ret;

	lockdep_assert_held(&test->lock);
	if (!row)
		return -EOPNOTSUPP;
	if (enable && test->napt_pa_state == HSAN_NAPT_PA_UNCERTAIN)
		return -EIO;
	if ((enable && test->napt_pa_state == HSAN_NAPT_PA_ACTIVE) ||
	    (!enable && test->napt_pa_state == HSAN_NAPT_PA_IDLE))
		return 0;
	if (test->napt_test_state == HSAN_NAPT_TEST_ACTIVE ||
	    test->ifc_state == HSAN_STAGE1_IFC_ACTIVE)
		return -EBUSY;
	if (enable && (!test->napt_initialized || test->napt_fault ||
		       test->napt_test_state == HSAN_NAPT_TEST_UNCERTAIN ||
		       test->ifc_state == HSAN_STAGE1_IFC_UNCERTAIN))
		return -EAGAIN;
	ret = hsan_napt_test_wait_idle(test);
	if (ret)
		return ret;
	ret = readl_poll_timeout(test->ifc + IFC_CMD, cmd, !(cmd & TABLE_BUSY), 1, 1000);
	if (ret)
		return ret;

	if (enable) {
		hsan_napt_test_read_row(row, test->napt_pa_port10_saved);
		if (test->napt_pa_port10_saved[0] & NAPT_PA_PORT_PROFILE_BIT)
			return -EALREADY;
	}
	memcpy(wanted, test->napt_pa_port10_saved, sizeof(wanted));
	if (enable)
		wanted[0] |= NAPT_PA_PORT_PROFILE_BIT;

	/* Write the full 128-bit row in the original order, preserving other bits. */
	hsan_napt_test_write_row(row, wanted);
	hsan_napt_test_read_row(row, actual);
	if (!memcmp(actual, wanted, sizeof(actual))) {
		test->napt_pa_state = enable ? HSAN_NAPT_PA_ACTIVE : HSAN_NAPT_PA_IDLE;
		return 0;
	}

	/* Preserve the saved baseline for an explicit recovery or RAM reboot. */
	hsan_napt_test_write_row(row, test->napt_pa_port10_saved);
	hsan_napt_test_read_row(row, actual);
	test->napt_pa_state = memcmp(actual, test->napt_pa_port10_saved, sizeof(actual)) ?
			     HSAN_NAPT_PA_UNCERTAIN : HSAN_NAPT_PA_IDLE;
	return !enable && test->napt_pa_state == HSAN_NAPT_PA_IDLE ? 0 : -EIO;
}

static int hsan_napt_test_insert(struct hsan_stage1 *test, unsigned int path)
{
	const u8 egress = hsan_napt_test_egress[path].port;
	const u8 nhp = hsan_napt_test_egress[path].nhp;
	const bool dnat = egress == HBMB_LAN1;
	const u8 l3if_id = dnat ? NAPT_TEST_L3IF_NAT_ID : NAPT_TEST_L3IF_ID;
	const u32 words[19] = {
		[0] = BIT(8) | BIT(16),
		[1] = FIELD_PREP(GENMASK(30, 26), l3if_id) |
		      FIELD_PREP(GENMASK(25, 17), nhp) |
		      (dnat ? FIELD_PREP(GENMASK(16, 1), NAPT_TEST_NEW_DST_PORT) | BIT(0) : 0),
		[2] = FIELD_PREP(GENMASK(31, 27), HBMB_LAN2) | BIT(26) | BIT(8) | BIT(2) |
		      (dnat ? BIT(12) : 0),
		[3] = FIELD_PREP(GENMASK(31, 16), NAPT_TEST_DST_PORT) | NAPT_TEST_SRC_PORT,
		[4] = NAPT_TEST_SRC_IP,
		[8] = NAPT_TEST_DST_IP,
		[12] = (IPPROTO_UDP << 8) | 3,
		/* No QoS action. The direct selector is independent of the QoS ID. */
		[13] = 0,
		/* hi_lsw_pfe:sub_6AE4(), .text+0x6c50: stat index and enable. */
		[17] = dnat && test->napt_direct_stat ? BIT(8) | NAPT_TEST_STAT_ID : 0,
	};
	unsigned int i;
	struct hsan_port *port;
	u32 value;
	int ret;

	if (!test->napt_pub)
		return -EOPNOTSUPP;
	if (test->napt_fault)
		return -EIO;
	if (!test->napt_initialized)
		return -EAGAIN;
	if (test->ifc_state == HSAN_STAGE1_IFC_ACTIVE &&
	    test->ifc_action_first == STAGE1_IFC_FWD_GEMAC3)
		return -EBUSY;
	if (test->ifc_state == HSAN_STAGE1_IFC_UNCERTAIN ||
	    test->napt_test_state == HSAN_NAPT_TEST_UNCERTAIN ||
	    test->napt_pa_state == HSAN_NAPT_PA_UNCERTAIN)
		return -EIO;
	if (test->napt_test_state == HSAN_NAPT_TEST_ACTIVE)
		return test->napt_test_egress == egress ? 0 : -EBUSY;
	if (egress != DP_CPU_PORT) {
		port = test->pie->ports[egress - HBMB_LAN2];
		if (!port || !netif_running(port->ndev) ||
		    (!netif_carrier_ok(port->ndev) && !READ_ONCE(port->test_loopback)))
			return -ENETDOWN;
	}
	ret = hsan_napt_test_wait_idle(test);
	if (ret)
		return ret;

	test->napt_test_egress = egress;
	ret = hsan_napt_test_prepare_actions(test, path);
	if (ret)
		goto uncertain;

	for (i = 0; i < ARRAY_SIZE(hsan_napt_test_staging); i++)
		writel(words[hsan_napt_test_staging[i].word],
		       test->napt + hsan_napt_test_staging[i].reg);

	writel(words[0] | NAPT_TEST_INSERT_BUSY | BIT(0),
	       test->napt + NAPT_TEST_CMD_INSERT);
	ret = readl_poll_timeout(test->napt + NAPT_TEST_CMD_INSERT, value,
				 !(value & NAPT_TEST_INSERT_BUSY), 1, 10000);
	if (ret)
		goto uncertain;
	value = readl(test->napt + NAPT_TEST_RESULT);
	test->napt_test_result = value;
	if (!(value & NAPT_TEST_INSERT_OK)) {
		ret = -EIO;
		goto uncertain;
	}
	test->napt_test_slot = FIELD_GET(NAPT_TEST_SLOT, value);
	test->napt_test_erase_status = 0;
	memset(test->napt_test_query, 0, sizeof(test->napt_test_query));
	test->napt_test_slot_valid = true;
	test->napt_test_state = HSAN_NAPT_TEST_ACTIVE;
	return 0;

uncertain:
	test->napt_test_state = HSAN_NAPT_TEST_UNCERTAIN;
	return ret;
}

static int hsan_napt_test_remove(struct hsan_stage1 *test)
{
	unsigned int offset;
	int ifc_ret, ret;
	u32 value;

	if (!test->napt_pub)
		return -EOPNOTSUPP;
	ifc_ret = hsan_stage1_set_ifc(test, false);
	if (test->ifc_selector_active || test->ifc_selector_uncertain)
		return ifc_ret ?: -EIO;
	if (test->napt_test_state == HSAN_NAPT_TEST_UNCERTAIN)
		return -EIO;
	if (!test->napt_test_slot_valid)
		return ifc_ret;

	ret = hsan_napt_test_wait_idle(test);
	if (ret)
		goto uncertain;
	for (offset = 0x104; offset <= 0x12c; offset += 4)
		writel(0, test->napt + offset);
	writel(0, test->napt + 0x180);
	for (offset = 0x280; offset <= 0x294; offset += 4)
		writel(0, test->napt + offset);
	writel(test->napt_test_slot | NAPT_TEST_ERASE_BUSY | NAPT_TEST_ERASE_WRITE,
	       test->napt + NAPT_TEST_CMD_ERASE);
	ret = readl_poll_timeout(test->napt + NAPT_TEST_CMD_ERASE, value,
				 !(value & NAPT_TEST_ERASE_BUSY), 1, 10000);
	test->napt_test_erase_status = value;
	if (ret)
		goto uncertain;
	if (value & NAPT_TEST_ERASE_ERROR) {
		ret = -EIO;
		goto uncertain;
	}
	test->napt_test_slot_valid = false;
	test->napt_test_state = HSAN_NAPT_TEST_REMOVED;
	return ifc_ret;

uncertain:
	test->napt_test_state = HSAN_NAPT_TEST_UNCERTAIN;
	return ret;
}

/* Original sub_7480(): bit 31 starts an age query; bit 30 stays clear. */
static int hsan_napt_test_query_slot(struct hsan_stage1 *test)
{
	const bool removed = test->napt_test_state == HSAN_NAPT_TEST_REMOVED;
	struct hsan_napt_slot_query *query = &test->napt_test_query[removed];
	u32 value;
	int ret;

	lockdep_assert_held(&test->lock);
	if (!test->napt_pub)
		return -EOPNOTSUPP;
	if (test->napt_fault || test->napt_test_state == HSAN_NAPT_TEST_UNCERTAIN)
		return -EIO;
	if (!test->napt_initialized || !(test->napt_test_result & NAPT_TEST_INSERT_OK) ||
	    (!test->napt_test_slot_valid && !removed))
		return -EAGAIN;
	ret = hsan_napt_test_wait_idle(test);
	if (ret)
		return ret;

	memset(query, 0, sizeof(*query));
	query->request = NAPT_TEST_ERASE_BUSY | (test->napt_test_slot & NAPT_TEST_SLOT);
	writel(query->request, test->napt + NAPT_TEST_CMD_ERASE);
	ret = readl_poll_timeout(test->napt + NAPT_TEST_CMD_ERASE, value,
				 !(value & NAPT_TEST_ERASE_BUSY), 1, 10000);
	query->completion = value;
	if (ret) {
		test->napt_fault = true;
		test->napt_test_state = HSAN_NAPT_TEST_UNCERTAIN;
	} else if (value & NAPT_TEST_ERASE_ERROR) {
		ret = -EIO;
	} else {
		query->age_raw = readl(test->napt + NAPT_TEST_SLOT_AGE);
		query->age_valid = true;
	}
	query->error = ret;
	return ret;
}

/* One isolated route pair per RAM boot. Action and counter rows remain held. */
#define WOE_STATIC_IFC_FIRST	12
#define WOE_STATIC_IFC_PER_DIR	4
#define WOE_BAND0_IFC_CPU	(WOE_STATIC_IFC_FIRST + 2 * WOE_STATIC_IFC_PER_DIR)
#define WOE_STATIC_STAT_FIRST	125
#define WOE_STATIC_NHP_FIRST	30
#define WOE_STATIC_L3IF_FIRST	27
#define WOE_STATIC_CPU_PORTS	(0xffffU & ~BIT(DP_CPU_PORT))
#define WOE_STATIC_LAN_IP	0xc0000202U
#define WOE_STATIC_WLAN_IP	0xc0a84d02U
#define WOE_STATIC_LAN_TCP	42778

/* Keep the second AP's routed traffic on the CPU after flowtable narrows IFC 0. */
int hsan_pie_woe_band0_trap(const u8 *bssid, int (*watchdog_ready)(void *), void *context)
{
	const u32 empty[7] = {};
	struct hsan_stage1 *test;
	struct hsan_pie *priv;
	void __iomem *action;
	unsigned int word;
	int ret = -ENODEV;

	if (bssid && !is_valid_ether_addr(bssid))
		return -EINVAL;
	mutex_lock(&hsan_woe_pie_lock);
	if (!hsan_woe_pie)
		goto unlock_owner;
	priv = platform_get_drvdata(hsan_woe_pie);
	test = priv->woe_test;
	if (!priv->woe_fam_ready || !test)
		goto unlock_owner;
	mutex_lock(&test->lock);
	if (test->band0_ifc_uncertain) {
		ret = -EIO;
		goto unlock_test;
	}
	ret = watchdog_ready(context);
	if (ret)
		goto unlock_test;
	action = test->ifc + STAGE1_IFC_ACTION + 32 * WOE_BAND0_IFC_CPU;
	if (bssid) {
		const u32 key[] = {
			get_unaligned_be32(bssid + 2), get_unaligned_be16(bssid),
			0x00490101, BIT(16 + HSAN_WOE_BAND1_PORT),
			0x00135800 | WOE_BAND0_IFC_CPU, 0x08000000, 0,
		};

		if (test->band0_ifc_installed) {
			ret = ether_addr_equal(test->band0_bssid, bssid) ? 0 : -EBUSY;
			goto unlock_test;
		}
		for (word = 0; word < 8; word++) {
			u32 mask = word == 2 ? ~BIT(30) : U32_MAX;

			if (readl(action + 4 * word) & mask) {
				ret = -EBUSY;
				goto unlock_test;
			}
		}
		test->band0_ifc_reset_word = readl(action + 8);
		hsan_ifc_write_lookup(action, STAGE1_IFC_CPU_TRAP, 0, 0);
		if (readl(action) != STAGE1_IFC_CPU_TRAP) {
			ret = -EIO;
			goto restore_action;
		}
		ret = hsan_ifc_write_key(test->ifc, WOE_BAND0_IFC_CPU, key);
		if (ret) {
			/* Keep the exact CPU action if the key cannot be disarmed. */
			if (hsan_ifc_write_key(test->ifc, WOE_BAND0_IFC_CPU, empty)) {
				test->band0_ifc_uncertain = true;
				goto unlock_test;
			}
			goto restore_action;
		}
		ether_addr_copy(test->band0_bssid, bssid);
		test->band0_ifc_installed = true;
		netdev_info(priv->ports[0]->ndev, "WOE Band 0 BSSID %pM IFC %u CPU trap installed\n",
			    bssid, WOE_BAND0_IFC_CPU);
		goto unlock_test;
	}
	if (!test->band0_ifc_installed)
		goto unlock_test;
	ret = hsan_ifc_write_key(test->ifc, WOE_BAND0_IFC_CPU, empty);
	if (ret) {
		test->band0_ifc_uncertain = true;
		goto unlock_test;
	}
	test->band0_ifc_installed = false;
restore_action:
	hsan_ifc_write_lookup(action, 0, 0, test->band0_ifc_reset_word);
	if (readl(action) || readl(action + 8) != test->band0_ifc_reset_word) {
		test->band0_ifc_uncertain = true;
		ret = ret ?: -EIO;
	}
unlock_test:
	mutex_unlock(&test->lock);
unlock_owner:
	mutex_unlock(&hsan_woe_pie_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_band0_trap);

static int hsan_static_tcp_row_error(struct hsan_stage1 *test, unsigned int direction,
				     const char *table, unsigned int index, const u32 *actual,
				     const u32 *expected, int error)
{
	netdev_err(test->pie->ports[0]->ndev,
		   "WOE static dir=%u %s[%u] err=%d actual=%08x/%08x/%08x/%08x expected=%08x/%08x/%08x/%08x\n",
		   direction, table, index, error, actual[0], actual[1], actual[2], actual[3],
		   expected[0], expected[1], expected[2], expected[3]);
	return error;
}

static void hsan_static_tcp_sample_ifc(struct hsan_stage1 *test, unsigned int direction)
{
	u32 words[4];

	lockdep_assert_held(&test->lock);
	if (!test_bit(direction, &test->woe.ifc_stats_ready))
		return;
	/* Reading the IFC counter row clears its frame and octet counters. */
	hsan_napt_test_read_row(test->ifc + STAGE1_IFC_STATS +
			       16 * (WOE_STATIC_STAT_FIRST + direction), words);
	test->woe.ifc_counts[direction].frames += ((u64)(words[1] & 0xf) << 32) | words[0];
	test->woe.ifc_counts[direction].octets += ((u64)(words[2] & 0xfffff) << 28) |
						   (words[1] >> 4);
}

static int hsan_woe_sample_napt(void __iomem *row, struct hsan_woe_napt_count *count)
{
	u32 frames, lower, upper;
	u64 octets;
	unsigned int retry;

	/* Retry if the packet count or the high octet word changes mid-read. */
	for (retry = 0; retry < 4; retry++) {
		frames = readl(row);
		upper = readl(row + 8) & 0xff;
		lower = readl(row + 4);
		if (upper == (readl(row + 8) & 0xff) && frames == readl(row))
			break;
	}
	if (retry == 4)
		return -EAGAIN;

	octets = (u64)upper << 32 | lower;
	count->frames +=
		frames - count->last_frames;
	count->octets +=
		(octets - count->last_octets) & GENMASK_ULL(39, 0);
	count->last_frames = frames;
	count->last_octets = octets;
	return 0;
}

static int hsan_woe_tcp_sample_napt(struct hsan_stage1 *test, unsigned int direction)
{
	void __iomem *row = test->napt + NAPT_TEST_STAT_BASE +
			    16 * (WOE_STATIC_STAT_FIRST + direction);

	return hsan_woe_sample_napt(row, &test->woe.napt_counts[direction]);
}

static int hsan_static_tcp_ifc(struct hsan_stage1 *test, unsigned int direction,
			       const u8 *mac)
{
	const u32 ingress = direction ? HSAN_WOE_BAND1_PORT : HBMB_LAN2;
	const u32 stat = WOE_STATIC_STAT_FIRST + direction;
	void __iomem *stats = test->ifc + STAGE1_IFC_STATS + 16 * stat;
	const u32 stats_row[] = { 0, 0, STAGE1_IFC_STAT_VALID, 0 };
	const u32 selectors[] = { 0x004b0101, 1, 1 << 8, 75 << 16 };
	const u32 compare[] = { 0, BIT(10), BIT(12), BIT(14) };
	const u32 empty[4] = {};
	const u32 values[] = {
		get_unaligned_be32(mac + 2), get_unaligned_be16(mac), BIT(16),
	};
	u32 actual[4];
	unsigned int i;
	int ret;

	hsan_napt_test_read_row(stats, actual);
	if (memcmp(actual, empty, sizeof(actual)))
		return hsan_static_tcp_row_error(test, direction, "IFC stat ownership", stat,
						 actual, empty, -EBUSY);
	test->woe.rows_modified = true;
	if (!test->woe.cookie)
		set_bit(direction, &test->woe.ifc_stats_ready);
	hsan_napt_test_write_row(stats, stats_row);
	hsan_napt_test_read_row(stats, actual);
	if (memcmp(stats_row, actual, sizeof(actual)))
		return hsan_static_tcp_row_error(test, direction, "IFC stat publication", stat,
						 actual, stats_row, -EIO);
	set_bit(direction, &test->woe.ifc_stats_ready);
	for (i = 0; i < WOE_STATIC_IFC_PER_DIR; i++) {
		u32 offset = direction * WOE_STATIC_IFC_PER_DIR + i;
		u32 entry = WOE_STATIC_IFC_FIRST + offset;
		void __iomem *action = test->ifc + STAGE1_IFC_ACTION + 32 * entry;
		u32 key[] = {
			values[0], values[1] | values[2], selectors[i],
			BIT(16 + ingress) | compare[i], 0x00135800 | entry,
			0x08000000, 0,
		};
		u32 word0 = i ? STAGE1_IFC_CPU_TRAP : STAGE1_IFC_FWD_IP;
		u32 word1 = i ? 0 : stat << 13;
		const u32 cold_action[] = { 0, 0, BIT(30), 0 };
		const u32 expected[] = { word0, word1, 0, 0 };

		hsan_napt_test_read_row(action, actual);
		if (actual[0] || actual[1] || (actual[2] & ~BIT(30)) || actual[3])
			return hsan_static_tcp_row_error(test, direction, "IFC action ownership", entry,
							 actual, cold_action, -EBUSY);
		hsan_napt_test_read_row(action + 16, actual);
		if (memcmp(actual, empty, sizeof(actual)))
			return hsan_static_tcp_row_error(test, direction, "IFC action extension", entry,
							 actual, empty, -EBUSY);

		/* The three unequal predicates preserve control and other Ethernet. */
		if (!test->woe.cookie)
			set_bit(offset, &test->flow_ifc_actions);
		hsan_ifc_write_lookup(action, word0, word1, 0);
		hsan_napt_test_read_row(action, actual);
		if (actual[0] != word0 || actual[1] != word1)
			return hsan_static_tcp_row_error(test, direction, "IFC action publication", entry,
							 actual, expected, -EIO);
		set_bit(offset, &test->woe.ifc_keys);
		ret = hsan_ifc_write_key(test->ifc, entry, key);
		if (ret) {
			netdev_err(test->pie->ports[0]->ndev,
				   "WOE static dir=%u IFC key[%u] err=%d cmd=%08x selector=%08x match=%08x\n",
				   direction, entry, ret, readl(test->ifc + IFC_CMD), key[2], key[3]);
			return ret;
		}
	}
	return 0;
}

static bool hsan_static_tcp_l3if_matches(const u32 actual[4], const u32 expected[4])
{
	/* L3IF can reflect the preceding NHP read's bit 3 in its unused high word. */
	return !memcmp(actual, expected, 3 * sizeof(*actual)) &&
	       (!actual[3] || actual[3] == BIT(3));
}

static void hsan_woe_napt_command(const struct hsan_woe_ipv4_pair *pair,
				  unsigned int direction, u8 nhp, u8 l3if,
				  u8 stat, u32 words[19])
{
	const struct hsan_woe_ipv4_direction *rule = &pair->dir[direction];
	const u8 ingress = direction ? HSAN_WOE_BAND1_PORT : HBMB_LAN2;
	u32 command[19] = {
		[0] = BIT(8) | BIT(16),
		[1] = (l3if << 26) | (nhp << 17),
		[2] = (ingress << 27) | BIT(26) | BIT(2),
		[3] = (u32)be16_to_cpu(rule->match.dst_port) << 16 |
		       be16_to_cpu(rule->match.src_port),
		[4] = be32_to_cpu(rule->match.src_addr),
		[8] = be32_to_cpu(rule->match.dst_addr),
		[12] = (pair->protocol << 8) | 3,
		[17] = BIT(8) | stat,
	};

	/*
	 * PFE routing applies the IPv4 and L4 checksum edits. The stock NAPT
	 * action has one L4 replacement field and a side selector.
	 */
	if (rule->edit.dst_port != rule->match.dst_port) {
		command[1] |= (u32)be16_to_cpu(rule->edit.dst_port) << 1 | BIT(0);
		command[2] |= BIT(12);
	} else if (rule->edit.src_port != rule->match.src_port) {
		command[1] |= (u32)be16_to_cpu(rule->edit.src_port) << 1 | BIT(0);
	}

	/* Wireless metadata follows the stock ARM packers. */
	if (direction) {
		command[14] = BIT(17) | (pair->pfe_vap << 9) | pair->woe_user;
	} else {
		command[15] = BIT(9) | pair->woe_user;
		command[16] = 2;
		command[17] |= 0x41008000;
	}
	if (pair->protocol == IPPROTO_UDP)
		command[2] |= BIT(8);
	memcpy(words, command, sizeof(command));
}

static int hsan_woe_napt_insert(struct hsan_stage1 *test, const u32 words[19],
				u32 *value)
{
	unsigned int i;
	int ret;

	ret = hsan_napt_test_wait_idle(test);
	if (ret)
		return ret;
	for (i = 0; i < ARRAY_SIZE(hsan_napt_test_staging); i++)
		writel(words[hsan_napt_test_staging[i].word], test->napt + hsan_napt_test_staging[i].reg);
	writel(words[0] | NAPT_TEST_INSERT_BUSY | BIT(0), test->napt + NAPT_TEST_CMD_INSERT);
	ret = readl_poll_timeout(test->napt + NAPT_TEST_CMD_INSERT, *value,
				 !(*value & NAPT_TEST_INSERT_BUSY), 1, 10000);
	if (ret)
		return ret;
	*value = readl(test->napt + NAPT_TEST_RESULT);
	return *value & NAPT_TEST_INSERT_OK ? 0 : -ENOSPC;
}

static int hsan_woe_tcp_napt(struct hsan_stage1 *test,
			     const struct hsan_woe_ipv4_pair *pair, unsigned int direction)
{
	const struct hsan_woe_ipv4_direction *rule = &pair->dir[direction];
	const u8 *dmac = rule->dst_mac;
	const u8 *smac = rule->src_mac;
	const u8 egress = direction ? HBMB_LAN2 : HSAN_WOE_BAND1_PORT;
	const u8 nhp = WOE_STATIC_NHP_FIRST + direction;
	const u8 l3if = WOE_STATIC_L3IF_FIRST + direction;
	const u8 stat = WOE_STATIC_STAT_FIRST + direction;
	const bool dnat = rule->edit.dst_addr != rule->match.dst_addr;
	const bool snat = rule->edit.src_addr != rule->match.src_addr;
	/* Stock nhp_write and l3intf_write each have an independent IPv4 edit. */
	const u32 nhp_row[] = {
		dnat ? be32_to_cpu(rule->edit.dst_addr) : 0, get_unaligned_be32(dmac + 2),
		get_unaligned_be16(dmac) | BIT(17) | (dnat ? BIT(16) : 0) |
		(egress << 20) | BIT(25), BIT(3),
	};
	const u32 mac_row[] = {
		snat ? be32_to_cpu(rule->edit.src_addr) : 0, get_unaligned_be32(smac + 2),
		get_unaligned_be16(smac) | BIT(17) | (snat ? BIT(16) : 0), 0,
	};
	const u32 policy_row[] = { 0, BIT(19) | BIT(18) | BIT(12) | 1500, 0, 0 };
	const u32 empty[4] = {};
	void __iomem *nhp_addr = test->napt_pub + NAPT_TEST_NHP_BASE + 16 * nhp;
	void __iomem *mac_addr = test->napt_pub + NAPT_TEST_L3IF_MAC + 16 * l3if;
	void __iomem *policy_addr = test->napt_pub + NAPT_TEST_L3IF_POLICY + 16 * l3if;
	void __iomem *stat_addr = test->napt + NAPT_TEST_STAT_BASE + 16 * stat;
	u32 words[19], actual[4], value = 0;
	int ret;

	hsan_woe_napt_command(pair, direction, nhp, l3if, stat, words);
	hsan_napt_test_read_row(stat_addr, actual);
	if (memcmp(actual, empty, sizeof(actual)))
		return hsan_static_tcp_row_error(test, direction, "NAPT stat ownership", stat,
						 actual, empty, -EBUSY);
	hsan_napt_test_read_row(mac_addr, actual);
	if (!hsan_static_tcp_l3if_matches(actual, empty))
		return hsan_static_tcp_row_error(test, direction, "L3IF MAC ownership", l3if,
						 actual, empty, -EBUSY);
	hsan_napt_test_read_row(policy_addr, actual);
	if (!hsan_static_tcp_l3if_matches(actual, empty))
		return hsan_static_tcp_row_error(test, direction, "L3IF policy ownership", l3if,
						 actual, empty, -EBUSY);
	test->woe.rows_modified = true;
	hsan_napt_test_write_row(policy_addr, policy_row);
	hsan_napt_test_read_row(policy_addr, actual);
	if (!hsan_static_tcp_l3if_matches(actual, policy_row))
		return hsan_static_tcp_row_error(test, direction, "L3IF policy publication", l3if,
						 actual, policy_row, -EIO);
	hsan_napt_test_write_row(mac_addr, mac_row);
	hsan_napt_test_read_row(mac_addr, actual);
	if (!hsan_static_tcp_l3if_matches(actual, mac_row))
		return hsan_static_tcp_row_error(test, direction, "L3IF MAC publication", l3if,
						 actual, mac_row, -EIO);
	hsan_napt_test_read_row(policy_addr, actual);
	if (actual[2] == mac_row[2])
		actual[2] = policy_row[2];
	if (!hsan_static_tcp_l3if_matches(actual, policy_row))
		return hsan_static_tcp_row_error(test, direction, "L3IF policy after MAC", l3if,
						 actual, policy_row, -EIO);
	ret = hsan_napt_test_write_action(nhp_addr, nhp_row);
	if (ret) {
		hsan_napt_test_read_row(nhp_addr, actual);
		return hsan_static_tcp_row_error(test, direction, "NAPT next hop", nhp,
						 actual, ret == -EBUSY ? empty : nhp_row, ret);
	}
	memcpy(test->woe.actions[direction].nhp, nhp_row, sizeof(nhp_row));
	memcpy(test->woe.actions[direction].mac, mac_row, sizeof(mac_row));
	memcpy(test->woe.actions[direction].policy, policy_row, sizeof(policy_row));
	ret = hsan_woe_napt_insert(test, words, &value);
	if (ret) {
		test->woe.uncertain = ret != -ENOSPC;
		return ret;
	}
	test->woe.slots[direction] = FIELD_GET(NAPT_TEST_SLOT, value);
	set_bit(direction, &test->woe.napt_valid);
	return 0;
}

static int hsan_woe_napt_erase(struct hsan_stage1 *test, u32 slot, u32 inactive_key_word)
{
	u32 value, write_status, readback;
	unsigned int offset;
	int ret;

	ret = hsan_napt_test_wait_idle(test);
	if (ret)
		return ret;
	for (offset = 0x104; offset <= 0x12c; offset += 4)
		writel(0, test->napt + offset);
	writel(0, test->napt + 0x180);
	for (offset = 0x280; offset <= 0x294; offset += 4)
		writel(0, test->napt + offset);
	writel(slot | NAPT_TEST_ERASE_BUSY | NAPT_TEST_ERASE_WRITE, test->napt + NAPT_TEST_CMD_ERASE);
	ret = readl_poll_timeout(test->napt + NAPT_TEST_CMD_ERASE, value,
				 !(value & NAPT_TEST_ERASE_BUSY), 1, 10000);
	if (ret || (value & NAPT_TEST_ERASE_ERROR)) {
		netdev_err(test->pie->ports[0]->ndev,
			   "WOE NAPT erase slot=%#x write=%#x errno=%d\n", slot, value, ret);
		return ret ?: -EIO;
	}
	write_status = value;
	writel(slot | NAPT_TEST_ERASE_BUSY, test->napt + NAPT_TEST_CMD_ERASE);
	ret = readl_poll_timeout(test->napt + NAPT_TEST_CMD_ERASE, value,
				 !(value & NAPT_TEST_ERASE_BUSY), 1, 10000);
	readback = readl(test->napt + NAPT_TEST_SLOT_AGE);
	/*
	 * Indexed SRAM reads zero after delete. DDR can retain the ingress
	 * and protocol bits of the old key word after clearing its age field.
	 * Verify the exact inactive word belonging to this flow.
	 */
	if (ret || (value & NAPT_TEST_ERASE_ERROR) ||
	    (readback && ((slot & NAPT_TEST_SLOT_SRAM) || readback != inactive_key_word))) {
		netdev_err(test->pie->ports[0]->ndev,
			   "WOE NAPT erase slot=%#x write=%#x read=%#x age=%#x errno=%d\n",
			   slot, write_status, value, readback, ret);
		return ret ?: -EIO;
	}
	if (readback)
		netdev_info(test->pie->ports[0]->ndev,
			    "WOE NAPT DDR retired slot=%#x write=%#x read=%#x inactive=%#x\n",
			    slot, write_status, value, readback);
	return 0;
}

static int hsan_static_tcp_slot0(struct hsan_stage1 *test, u32 ports)
{
	int ret = hsan_ifc_write(test->ifc, 0, ports);

	if (ret)
		return ret;
	if ((readl(test->ifc + IFC_CMD) & (TABLE_BUSY | TABLE_ERROR | GENMASK(8, 0))) ||
	    readl(test->ifc + 0x144) != ports << 16)
		return -EIO;
	return 0;
}

static int hsan_static_tcp_retire(struct hsan_stage1 *test)
{
	const u32 empty[7] = {};
	unsigned int i;
	int ret, err;

	ret = 0;
	for (i = 0; i < ARRAY_SIZE(test->woe.ifc_counts); i++)
		hsan_static_tcp_sample_ifc(test, i);
	if (test->woe.slot0_changed) {
		ret = hsan_static_tcp_slot0(test, WOE_STATIC_CPU_PORTS);
		if (!ret)
			test->woe.slot0_changed = false;
	}
	for_each_set_bit(i, &test->woe.ifc_keys, 2 * WOE_STATIC_IFC_PER_DIR) {
		err = hsan_ifc_write_key(test->ifc, WOE_STATIC_IFC_FIRST + i, empty);
		if (!err)
			clear_bit(i, &test->woe.ifc_keys);
		else if (!ret)
			ret = err;
	}
	for_each_set_bit(i, &test->woe.napt_valid, ARRAY_SIZE(test->woe.slots)) {
		err = hsan_woe_napt_erase(test, test->woe.slots[i], 0);
		if (!err)
			clear_bit(i, &test->woe.napt_valid);
		else if (!ret)
			ret = err;
	}
	for (i = 0; i < ARRAY_SIZE(test->woe.ifc_counts); i++)
		hsan_static_tcp_sample_ifc(test, i);
	return test->woe.uncertain ? -EIO : ret;
}

static bool hsan_static_tcp_a9_drained(struct hsan_pie *priv)
{
	bool drained;

	spin_lock_bh(&priv->lock);
	if (priv->ports[0]->running)
		hsan_tx_complete(priv);
	drained = priv->woe_tx_posted == priv->woe_tx_reclaimed;
	spin_unlock_bh(&priv->lock);
	return drained;
}

int hsan_pie_woe_tx_drained(int (*watchdog_ready)(void *), void *context)
{
	struct hsan_pie *priv;
	bool drained;
	int ret = -ENODEV;

	mutex_lock(&hsan_woe_pie_lock);
	if (hsan_woe_pie) {
		priv = platform_get_drvdata(hsan_woe_pie);
		ret = watchdog_ready(context);
		if (!ret)
			ret = read_poll_timeout(hsan_static_tcp_a9_drained, drained, drained,
						100, 100000, false, priv);
	}
	mutex_unlock(&hsan_woe_pie_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_tx_drained);

bool hsan_pie_woe_endpoint(const struct net_device *dev)
{
	struct hsan_pie *priv;
	bool match = false;

	mutex_lock(&hsan_woe_pie_lock);
	if (hsan_woe_pie) {
		priv = platform_get_drvdata(hsan_woe_pie);
		match = priv->ports[0]->ndev == dev;
	}
	mutex_unlock(&hsan_woe_pie_lock);
	return match;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_endpoint);

static bool hsan_woe_tcp_idle(const struct hsan_stage1 *test)
{
	return bitmap_empty(test->flow_used, WOE_FLOW_PAIRS) && !test->flow_fault &&
	       !test->woe.cookie && !test->woe.uncertain && !test->woe.slot0_changed &&
	       !test->woe.ifc_keys && !test->woe.napt_valid && !test->napt_fault &&
	       test->ifc_state == HSAN_STAGE1_IFC_PRISTINE &&
	       test->napt_test_state == HSAN_NAPT_TEST_PRISTINE;
}

int hsan_pie_woe_tcp_ready(void)
{
	struct hsan_stage1 *test;
	struct hsan_pie *priv;
	int ret = -ENODEV;

	mutex_lock(&hsan_woe_pie_lock);
	if (hsan_woe_pie) {
		priv = platform_get_drvdata(hsan_woe_pie);
		test = priv->woe_test;
		if (test && test->napt_pub && !READ_ONCE(priv->woe_ft_fault)) {
			mutex_lock(&test->lock);
			ret = hsan_woe_tcp_idle(test) ? 0 : -EBUSY;
			mutex_unlock(&test->lock);
		}
	}
	mutex_unlock(&hsan_woe_pie_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_tcp_ready);

static bool hsan_woe_tcp_reverse(const struct hsan_woe_ipv4_tuple *left,
				 const struct hsan_woe_ipv4_tuple *right)
{
	return left->src_addr == right->dst_addr && left->dst_addr == right->src_addr &&
	       left->src_port == right->dst_port && left->dst_port == right->src_port;
}

static int hsan_woe_tcp_validate(const struct hsan_woe_ipv4_pair *pair)
{
	unsigned int i;

	if (!pair->cookie || pair->woe_user || pair->pfe_vap || pair->tid ||
	    (pair->protocol != IPPROTO_TCP && pair->protocol != IPPROTO_UDP))
		return -EOPNOTSUPP;
	for (i = 0; i < ARRAY_SIZE(pair->dir); i++) {
		const struct hsan_woe_ipv4_direction *rule = &pair->dir[i];
		const struct hsan_woe_ipv4_direction *reverse = &pair->dir[i ^ 1];

		if (!is_valid_ether_addr(rule->ingress_mac) || !is_valid_ether_addr(rule->src_mac) ||
		    !is_valid_ether_addr(rule->dst_mac) ||
		    !ether_addr_equal(rule->ingress_mac, reverse->src_mac) ||
		    !hsan_woe_tcp_reverse(&rule->match, &reverse->edit))
			return -EINVAL;
		if (!rule->match.src_port || !rule->match.dst_port ||
		    ipv4_is_zeronet(rule->match.src_addr) || ipv4_is_zeronet(rule->match.dst_addr) ||
		    ipv4_is_multicast(rule->match.src_addr) || ipv4_is_multicast(rule->match.dst_addr) ||
		    ipv4_is_loopback(rule->match.src_addr) || ipv4_is_loopback(rule->match.dst_addr) ||
		    ipv4_is_lbcast(rule->match.src_addr) || ipv4_is_lbcast(rule->match.dst_addr))
			return -EOPNOTSUPP;
		/* The inverse match check also validates both edited addresses. */
		if (rule->match.src_port != rule->edit.src_port &&
		    rule->match.dst_port != rule->edit.dst_port)
			return -EOPNOTSUPP;
	}
	return 0;
}

int hsan_pie_woe_tcp_add(const struct hsan_woe_ipv4_pair *pair, bool *retirement_required,
			 int (*watchdog_ready)(void *), void *context)
{
	struct hsan_stage1 *test;
	struct hsan_pie *priv;
	const char *step = "initialization";
	unsigned int i;
	int cleanup, ret;

	if (!retirement_required)
		return -EINVAL;
	*retirement_required = false;
	if (!pair || !watchdog_ready)
		return -EINVAL;
	ret = hsan_woe_tcp_validate(pair);
	if (ret)
		return ret;
	mutex_lock(&hsan_woe_pie_lock);
	ret = -ENODEV;
	if (!hsan_woe_pie)
		goto unlock_owner;
	priv = platform_get_drvdata(hsan_woe_pie);
	test = priv->woe_test;
	if (!test || !test->napt_pub || !rcu_access_pointer(priv->woe_rx) ||
	    READ_ONCE(priv->woe_ft_fault) ||
	    !netif_running(priv->ports[0]->ndev) || !netif_carrier_ok(priv->ports[0]->ndev))
		goto unlock_owner;
	mutex_lock(&test->lock);
	ret = -EBUSY;
	if (!hsan_woe_tcp_idle(test))
		goto unlock_test;
	ret = watchdog_ready(context);
	if (ret)
		goto unlock_test;
	if (readl(test->ifc + STAGE1_IFC_SELECTOR) != STAGE1_IFC_SELECTOR_MAINLINE ||
	    readl(test->ifc + STAGE1_IFC_ACTION) != STAGE1_IFC_CPU_TRAP) {
		ret = -EIO;
		goto unlock_test;
	}
	ret = hsan_stage1_init_napt(test);
	if (!ret)
		ret = hsan_napt_test_lookup_init(test);
	if (!ret)
		ret = hsan_napt_test_engine_init(test);
	if (ret) {
		netdev_err(priv->ports[0]->ndev, "WOE static cookie=%llu %s err=%d\n",
			   pair->cookie, step, ret);
		goto unlock_test;
	}
	test->woe.cookie = pair->cookie;
	*retirement_required = true;
	test->woe.retired_cookie = 0;
	memset(test->woe.ifc_counts, 0, sizeof(test->woe.ifc_counts));
	memset(test->woe.napt_counts, 0, sizeof(test->woe.napt_counts));
	test->woe.ifc_stats_ready = 0;
	test->woe.rows_modified = false;
	for (i = 0; i < ARRAY_SIZE(test->woe.slots); i++) {
		step = "NAPT publication";
		ret = hsan_woe_tcp_napt(test, pair, i);
		if (ret)
			goto rollback;
		step = "IFC publication";
		ret = hsan_static_tcp_ifc(test, i, pair->dir[i].ingress_mac);
		if (ret)
			goto rollback;
	}
	step = "IFC slot 0 switch";
	test->woe.slot0_changed = true;
	ret = hsan_static_tcp_slot0(test, WOE_STATIC_CPU_PORTS & ~BIT(HBMB_LAN2) & ~BIT(HSAN_WOE_BAND1_PORT));
	if (!ret) {
		test->woe.published = true;
		netdev_info(priv->ports[0]->ndev,
			    "WOE static cookie=%llu active IFC=%#lx NAPT=%#lx slots=%#x/%#x\n",
			    pair->cookie, test->woe.ifc_keys, test->woe.napt_valid,
			    test->woe.slots[0], test->woe.slots[1]);
		goto unlock_test;
	}
rollback:
	cleanup = hsan_static_tcp_retire(test);
	if (!cleanup && !test->woe.rows_modified) {
		test->woe.cookie = 0;
		*retirement_required = false;
	}
	netdev_err(priv->ports[0]->ndev,
		   "WOE static cookie=%llu failed %s dir=%u err=%d rollback=%d IFC=%#lx NAPT=%#lx slots=%#x/%#x\n",
		   pair->cookie, step, i, ret, cleanup, test->woe.ifc_keys,
		   test->woe.napt_valid, test->woe.slots[0], test->woe.slots[1]);
unlock_test:
	mutex_unlock(&test->lock);
unlock_owner:
	mutex_unlock(&hsan_woe_pie_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_tcp_add);

int hsan_pie_woe_static_tcp_add(const struct hsan_woe_static_tcp *flow,
				int (*watchdog_ready)(void *), void *context)
{
	struct hsan_woe_ipv4_pair pair = {};
	bool retirement_required;

	if (!flow || !flow->cookie || flow->woe_user || flow->pfe_vap || flow->tid ||
	    flow->sta_port < 42779 || flow->sta_port > 42780 || !watchdog_ready ||
	    !is_valid_ether_addr(flow->sta) || !is_valid_ether_addr(flow->ap) ||
	    !is_valid_ether_addr(flow->lan_host) || !is_valid_ether_addr(flow->lan_router))
		return -EINVAL;
	pair.cookie = flow->cookie;
	pair.protocol = IPPROTO_TCP;
	pair.dir[0].match = (struct hsan_woe_ipv4_tuple) {
		.src_addr = cpu_to_be32(WOE_STATIC_LAN_IP),
		.dst_addr = cpu_to_be32(WOE_STATIC_WLAN_IP),
		.src_port = cpu_to_be16(WOE_STATIC_LAN_TCP),
		.dst_port = cpu_to_be16(flow->sta_port),
	};
	pair.dir[1].match = (struct hsan_woe_ipv4_tuple) {
		.src_addr = pair.dir[0].match.dst_addr,
		.dst_addr = pair.dir[0].match.src_addr,
		.src_port = pair.dir[0].match.dst_port,
		.dst_port = pair.dir[0].match.src_port,
	};
	pair.dir[0].edit = pair.dir[0].match;
	pair.dir[1].edit = pair.dir[1].match;
	ether_addr_copy(pair.dir[0].ingress_mac, flow->lan_router);
	ether_addr_copy(pair.dir[0].src_mac, flow->ap);
	ether_addr_copy(pair.dir[0].dst_mac, flow->sta);
	ether_addr_copy(pair.dir[1].ingress_mac, flow->ap);
	ether_addr_copy(pair.dir[1].src_mac, flow->lan_router);
	ether_addr_copy(pair.dir[1].dst_mac, flow->lan_host);
	return hsan_pie_woe_tcp_add(&pair, &retirement_required, watchdog_ready, context);
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_static_tcp_add);

int hsan_pie_woe_tcp_stats(u64 cookie, unsigned int direction, u64 *packets, u64 *bytes,
			   int (*watchdog_ready)(void *), void *context)
{
	struct hsan_stage1 *test;
	struct hsan_pie *priv;
	int ret = -ENODEV;

	if (!cookie || direction >= 2 || !packets || !bytes || !watchdog_ready)
		return -EINVAL;
	mutex_lock(&hsan_woe_pie_lock);
	if (!hsan_woe_pie)
		goto unlock_owner;
	priv = platform_get_drvdata(hsan_woe_pie);
	test = priv->woe_test;
	if (!test)
		goto unlock_owner;
	mutex_lock(&test->lock);
	if (test->woe.cookie == cookie && test->woe.published && !test->woe.uncertain) {
		ret = watchdog_ready(context);
		if (!ret)
			ret = hsan_woe_tcp_sample_napt(test, direction);
	} else {
		ret = test->woe.retired_cookie == cookie && !test->woe.cookie ? 0 : -ENOENT;
	}
	if (!ret) {
		*packets = test->woe.napt_counts[direction].frames;
		*bytes = test->woe.napt_counts[direction].octets;
	}
	mutex_unlock(&test->lock);
unlock_owner:
	mutex_unlock(&hsan_woe_pie_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_tcp_stats);

int hsan_pie_woe_static_tcp_remove(u64 cookie, int (*watchdog_ready)(void *), void *context)
{
	struct hsan_stage1 *test;
	struct hsan_pie *priv;
	bool drained;
	int ret = -ENODEV;

	if (!cookie || !watchdog_ready)
		return -EINVAL;
	mutex_lock(&hsan_woe_pie_lock);
	if (!hsan_woe_pie)
		goto unlock_owner;
	priv = platform_get_drvdata(hsan_woe_pie);
	test = priv->woe_test;
	if (!test)
		goto unlock_owner;
	mutex_lock(&test->lock);
	ret = -ENOENT;
	if (test->woe.cookie == cookie) {
		ret = watchdog_ready(context);
		if (!ret)
			ret = hsan_static_tcp_retire(test);
		/* The WOE owner holds TX admission closed until this call completes. */
		if (!ret)
			ret = read_poll_timeout(hsan_static_tcp_a9_drained, drained, drained,
						100, 100000, false, priv);
		if (!ret)
			netdev_info(priv->ports[0]->ndev,
				    "WOE static cookie=%llu IFC/NAPT retired, A9 TX drained\n", cookie);
	}
	mutex_unlock(&test->lock);
unlock_owner:
	mutex_unlock(&hsan_woe_pie_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_static_tcp_remove);

static int hsan_static_tcp_check_retired_rows(struct hsan_stage1 *test,
					      unsigned int direction, bool cleared)
{
	const struct hsan_static_napt_actions *actions = &test->woe.actions[direction];
	const unsigned int nhp = WOE_STATIC_NHP_FIRST + direction;
	const unsigned int l3if = WOE_STATIC_L3IF_FIRST + direction;
	const unsigned int stat = WOE_STATIC_STAT_FIRST + direction;
	const unsigned int first = WOE_STATIC_IFC_FIRST + WOE_STATIC_IFC_PER_DIR * direction;
	const u32 empty[4] = {};
	const u32 *expected_mac = cleared ? empty : actions->mac;
	const u32 *expected_policy = cleared ? empty : actions->policy;
	const u32 *expected_nhp = cleared ? empty : actions->nhp;
	u32 stat_row[4] = { 0, 0, cleared ? 0 : STAGE1_IFC_STAT_VALID, 0 };
	u32 actual[4];
	unsigned int i;

	hsan_napt_test_read_row(test->napt_pub + NAPT_TEST_NHP_BASE + 16 * nhp, actual);
	if (!cleared && actual[2] == (expected_nhp[2] | BIT(26)))
		actual[2] = expected_nhp[2];
	if (memcmp(actual, expected_nhp, sizeof(actual)))
		return hsan_static_tcp_row_error(test, direction, "retired NHP", nhp,
						 actual, expected_nhp, -EIO);
	hsan_napt_test_read_row(test->napt_pub + NAPT_TEST_L3IF_MAC + 16 * l3if, actual);
	if (!hsan_static_tcp_l3if_matches(actual, expected_mac))
		return hsan_static_tcp_row_error(test, direction, "retired L3IF MAC", l3if,
						 actual, expected_mac, -EIO);
	hsan_napt_test_read_row(test->napt_pub + NAPT_TEST_L3IF_POLICY + 16 * l3if, actual);
	if (actual[2] == expected_mac[2])
		actual[2] = expected_policy[2];
	if (!hsan_static_tcp_l3if_matches(actual, expected_policy))
		return hsan_static_tcp_row_error(test, direction, "retired L3IF policy", l3if,
						 actual, expected_policy, -EIO);
	for (i = 0; i < WOE_STATIC_IFC_PER_DIR; i++) {
		const unsigned int index = first + i;
		void __iomem *action = test->ifc + STAGE1_IFC_ACTION + 32 * index;
		u32 expected[4] = {};

		if (!cleared) {
			expected[0] = i ? STAGE1_IFC_CPU_TRAP : STAGE1_IFC_FWD_IP;
			expected[1] = i ? 0 : stat << 13;
		}
		hsan_napt_test_read_row(action, actual);
		actual[2] &= ~BIT(30);
		if (memcmp(actual, expected, sizeof(actual)))
			return hsan_static_tcp_row_error(test, direction, "retired IFC action", index,
							 actual, expected, -EIO);
		hsan_napt_test_read_row(action + 16, actual);
		if (memcmp(actual, empty, sizeof(actual)))
			return hsan_static_tcp_row_error(test, direction, "retired IFC action extension",
							 index, actual, empty, -EIO);
	}
	hsan_napt_test_read_row(test->ifc + STAGE1_IFC_STATS + 16 * stat, actual);
	if (memcmp(actual, stat_row, sizeof(actual)))
		return hsan_static_tcp_row_error(test, direction, "retired IFC stat", stat,
						 actual, stat_row, -EIO);
	if (cleared) {
		hsan_napt_test_read_row(test->napt + NAPT_TEST_STAT_BASE + 16 * stat, actual);
		if (memcmp(actual, empty, sizeof(actual)))
			return hsan_static_tcp_row_error(test, direction, "retired NAPT stat", stat,
							 actual, empty, -EIO);
	}
	return 0;
}

int hsan_pie_woe_static_tcp_finalize(u64 cookie, int (*watchdog_ready)(void *), void *context)
{
	const u32 empty[4] = {};
	struct hsan_stage1 *test;
	struct hsan_pie *priv;
	unsigned int direction, i;
	int ret = -ENODEV;

	if (!hsan_woe_bench || !cookie || !watchdog_ready)
		return -EINVAL;
	mutex_lock(&hsan_woe_pie_lock);
	if (!hsan_woe_pie)
		goto unlock_owner;
	priv = platform_get_drvdata(hsan_woe_pie);
	test = priv->woe_test;
	if (!test || !test->napt_pub)
		goto unlock_owner;
	mutex_lock(&test->lock);
	if (test->woe.retired_cookie == cookie && !test->woe.cookie) {
		ret = 0;
		goto unlock_test;
	}
	ret = -ENOENT;
	if (test->woe.cookie != cookie)
		goto unlock_test;
	ret = -EBUSY;
	if (!test->woe.published || test->woe.uncertain || test->woe.slot0_changed ||
	    test->woe.napt_valid || test->woe.ifc_keys)
		goto unlock_test;
	ret = watchdog_ready(context);
	if (ret)
		goto unlock_test;
	if (!hsan_static_tcp_a9_drained(priv)) {
		ret = -EBUSY;
		goto unlock_test;
	}

	/* Verify every owned row before changing any retained hardware action. */
	for (direction = 0; direction < ARRAY_SIZE(test->woe.slots); direction++) {
		hsan_static_tcp_sample_ifc(test, direction);
		ret = hsan_static_tcp_check_retired_rows(test, direction, false);
		if (ret)
			goto quarantine;
		ret = hsan_woe_tcp_sample_napt(test, direction);
		if (ret)
			goto quarantine;
	}
	for (direction = 0; direction < ARRAY_SIZE(test->woe.slots); direction++) {
		const unsigned int nhp = WOE_STATIC_NHP_FIRST + direction;
		const unsigned int l3if = WOE_STATIC_L3IF_FIRST + direction;
		const unsigned int stat = WOE_STATIC_STAT_FIRST + direction;
		const unsigned int first = WOE_STATIC_IFC_FIRST + WOE_STATIC_IFC_PER_DIR * direction;
		void __iomem *napt_stat = test->napt + NAPT_TEST_STAT_BASE + 16 * stat;

		hsan_napt_test_read_row(napt_stat, test->woe.retired_napt[direction]);
		hsan_napt_test_write_row(napt_stat, empty);
		hsan_napt_test_write_row(test->ifc + STAGE1_IFC_STATS + 16 * stat, empty);
		hsan_napt_test_write_row(test->napt_pub + NAPT_TEST_NHP_BASE + 16 * nhp, empty);
		hsan_napt_test_write_row(test->napt_pub + NAPT_TEST_L3IF_MAC + 16 * l3if, empty);
		hsan_napt_test_write_row(test->napt_pub + NAPT_TEST_L3IF_POLICY + 16 * l3if, empty);
		for (i = 0; i < WOE_STATIC_IFC_PER_DIR; i++)
			hsan_ifc_write_lookup(test->ifc + STAGE1_IFC_ACTION + 32 * (first + i), 0, 0, 0);
	}
	for (direction = 0; direction < ARRAY_SIZE(test->woe.slots); direction++) {
		ret = hsan_static_tcp_check_retired_rows(test, direction, true);
		if (ret)
			goto quarantine;
	}
	test->woe.ifc_stats_ready = 0;
	test->woe.retired_cookie = cookie;
	test->woe.published = false;
	test->woe.rows_modified = false;
	test->woe.cookie = 0;
	netdev_info(priv->ports[0]->ndev, "WOE static cookie=%llu action/stat rows released\n", cookie);
	goto unlock_test;

quarantine:
	test->woe.uncertain = true;
unlock_test:
	mutex_unlock(&test->lock);
unlock_owner:
	mutex_unlock(&hsan_woe_pie_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_static_tcp_finalize);

static void hsan_napt_test_show_pipeline(struct seq_file *m, struct hsan_stage1 *test)
{
	static const struct {
		u16 reg;
		const char *name;
	} counters[] = {
		{ 0x1000, "napt_out" },
		{ 0x1004, "dn_drop" },
		{ 0x1008, "up_drop" },
		/* Directional matches in the original hi_pfe_dfx_dump_cnt(). */
		{ 0x100c, "dn_tocpu" },
		{ 0x1010, "up_tocpu" },
		{ 0x1014, "dn_match" },
		{ 0x1018, "up_match" },
		{ 0x101c, "ctrl_tocpu" },
		{ 0x1020, "option_tocpu" },
		{ 0x1024, "option_drop" },
		{ 0x1028, "flag_tocpu" },
		{ 0x102c, "flag_drop" },
		{ 0x1038, "sip_chk_drop" },
		{ 0x103c, "sip_chk_tocpu" },
		{ 0x1040, "mtu_chk_drop" },
		{ 0x1044, "mtu_chk_tocpu" },
		{ 0x1048, "ddr_xor_err" },
	};
	unsigned int i;

	/* The archive sums the two ingress components. Keep both raw readings. */
	seq_printf(m, "NAPT_PIPE ifc_to_napt=%u ifc_in=%u ifc_tocpu=%u ifc_rt=%u",
		   readl(test->ifc + 0x1024), readl(test->ifc + 0x1000),
		   readl(test->ifc + 0x1014), readl(test->ifc + 0x1028));
	/* IFC hit/multi-hit/miss and explicit-send in the original PFE diagnostics. */
	seq_printf(m, " ifc_hit=%u ifc_mhit=%u ifc_unhit=%u ifc_cpycpu=%u ifc_spec_send=%u",
		   readl(test->ifc + 0x1008), readl(test->ifc + 0x100c),
		   readl(test->ifc + 0x1010), readl(test->ifc + 0x101c),
		   readl(test->ifc + 0x1020));
	for (i = 0; i < ARRAY_SIZE(counters); i++)
		seq_printf(m, " %s=%u", counters[i].name, readl(test->napt + counters[i].reg));
	seq_putc(m, '\n');
	if (test->napt_l3_count)
		seq_printf(m, "NAPT_L3 l3_to_napt=%u\n", readl(test->napt_l3_count));
}

static void hsan_napt_test_show_ingress(struct seq_file *m, struct hsan_stage1 *test)
{
	static const struct {
		u8 reg;
		const char *name;
	} l3_counters[] = {
		{ 0x00, "rx_ok" }, { 0x04, "rx_drop" }, { 0x18, "tx_ok" },
		{ 0x1c, "tx_drop" }, { 0x20, "unip" }, { 0x24, "ipv4_frag" },
		{ 0x2c, "ipv4_sip_err" }, { 0x34, "ipv4_ttl_err" },
		{ 0x3c, "ipv4_option" }, { 0x44, "ctrl_bit" }, { 0x4c, "rt_fail" },
		{ 0x58, "no_nhp" },
	};
	u32 words[4];
	unsigned int i;

	/* The original PFE initializer writes this control register. */
	seq_printf(m, "NAPT_INGRESS IFC+020=%08x IFC+118=%08x\n",
		   readl(test->ifc + 0x20), readl(test->ifc + 0x118));
	if (test->napt_pa_704)
		seq_printf(m, "NAPT_INGRESS PA+704=%08x\n", readl(test->napt_pa_704));
	if (test->napt_pa_port10) {
		hsan_napt_test_read_row(test->napt_pa_port10, words);
		seq_printf(m, "NAPT_INGRESS PA_PORT10 %08x %08x %08x %08x\n",
			   words[0], words[1], words[2], words[3]);
		seq_printf(m, "NAPT_PA_PROFILE active=%u uncertain=%u saved=%08x %08x %08x %08x\n",
			   test->napt_pa_state == HSAN_NAPT_PA_ACTIVE,
			   test->napt_pa_state == HSAN_NAPT_PA_UNCERTAIN,
			   test->napt_pa_port10_saved[0], test->napt_pa_port10_saved[1],
			   test->napt_pa_port10_saved[2], test->napt_pa_port10_saved[3]);
	}
	if (test->napt_l3_config) {
		hsan_napt_test_read_row(test->napt_l3_config, words);
		seq_printf(m, "NAPT_INGRESS L3+090=%08x L3+094=%08x L3+098=%08x L3+09c=%08x\n",
			   words[0], words[1], words[2], words[3]);
	}
	if (!test->napt_l3_diag)
		return;
	seq_puts(m, "NAPT_L3_DIAG");
	for (i = 0; i < ARRAY_SIZE(l3_counters); i++)
		seq_printf(m, " %s=%u", l3_counters[i].name,
			   readl(test->napt_l3_diag + l3_counters[i].reg));
	seq_putc(m, '\n');
}

static const u32 hsan_woe_l3if_policy[4] = { 0, BIT(19) | BIT(18) | BIT(12) | 1500 };

static int hsan_woe_flow_get_l3if(struct hsan_stage1 *test,
				   const struct hsan_woe_ipv4_direction *rule,
				   struct hsan_woe_flow_dir *dir)
{
	const bool snat = rule->edit.src_addr != rule->match.src_addr;
	const u32 row[4] = {
		snat ? be32_to_cpu(rule->edit.src_addr) : 0,
		get_unaligned_be32(rule->src_mac + 2),
		get_unaligned_be16(rule->src_mac) | BIT(17) | (snat ? BIT(16) : 0),
	};
	unsigned int i, free = 0;
	void __iomem *mac, *policy;
	u32 actual[4];

	for (i = 1; i < ARRAY_SIZE(test->l3if); i++) {
		if (test->l3if[i].users) {
			if (memcmp(test->l3if[i].mac, row, sizeof(row)))
				continue;
			test->l3if[i].users++;
			dir->l3if = i;
			return 0;
		}
		if (!free &&
		    hsan_napt_test_row_empty(test->napt_pub + NAPT_TEST_L3IF_MAC + 16 * i) &&
		    hsan_napt_test_row_empty(test->napt_pub + NAPT_TEST_L3IF_POLICY + 16 * i))
			free = i;
	}
	if (!free)
		return -ENOSPC;

	dir->l3if = free;
	test->l3if[free].users = 1;
	memcpy(test->l3if[free].mac, row, sizeof(row));
	policy = test->napt_pub + NAPT_TEST_L3IF_POLICY + 16 * free;
	mac = test->napt_pub + NAPT_TEST_L3IF_MAC + 16 * free;
	hsan_napt_test_write_row(policy, hsan_woe_l3if_policy);
	hsan_napt_test_read_row(policy, actual);
	if (!hsan_static_tcp_l3if_matches(actual, hsan_woe_l3if_policy))
		return -EIO;
	hsan_napt_test_write_row(mac, row);
	hsan_napt_test_read_row(mac, actual);
	if (!hsan_static_tcp_l3if_matches(actual, row))
		return -EIO;
	return 0;
}

static void hsan_woe_flow_put_l3if(struct hsan_stage1 *test, unsigned int index)
{
	const u32 zero[4] = {};

	if (!index || --test->l3if[index].users)
		return;
	hsan_napt_test_write_row(test->napt_pub + NAPT_TEST_L3IF_MAC + 16 * index, zero);
	hsan_napt_test_write_row(test->napt_pub + NAPT_TEST_L3IF_POLICY + 16 * index, zero);
}

static void __iomem *hsan_woe_flow_stat(struct hsan_stage1 *test, unsigned int id,
					unsigned int direction)
{
	return test->napt + NAPT_TEST_STAT_BASE + 16 * (WOE_FLOW_STAT_FIRST + 2 * id + direction);
}

static int hsan_woe_flow_insert(struct hsan_stage1 *test, const struct hsan_woe_ipv4_pair *pair,
				unsigned int id, unsigned int direction)
{
	struct hsan_woe_flow *flow = &test->flows[id];
	struct hsan_woe_flow_dir *dir = &flow->dir[direction];
	const struct hsan_woe_ipv4_direction *rule = &pair->dir[direction];
	const bool dnat = rule->edit.dst_addr != rule->match.dst_addr;
	const unsigned int nhp = WOE_FLOW_NHP_FIRST + 2 * id + direction;
	const unsigned int stat = WOE_FLOW_STAT_FIRST + 2 * id + direction;
	const unsigned int egress = direction ? HBMB_LAN2 : HSAN_WOE_BAND1_PORT;
	const u8 *dmac = rule->dst_mac;
	const u32 row[4] = {
		dnat ? be32_to_cpu(rule->edit.dst_addr) : 0,
		get_unaligned_be32(dmac + 2),
		get_unaligned_be16(dmac) | BIT(17) | (dnat ? BIT(16) : 0) |
		(egress << 20) | BIT(25), BIT(3),
	};
	void __iomem *next_hop = test->napt_pub + NAPT_TEST_NHP_BASE + 16 * nhp;
	u32 words[19], result, actual[4];
	unsigned int other, d;
	int ret;

	if (!hsan_napt_test_row_empty(hsan_woe_flow_stat(test, id, direction)) ||
	    !hsan_napt_test_row_empty(next_hop))
		return -EBUSY;
	ret = hsan_woe_flow_get_l3if(test, rule, dir);
	if (ret)
		return ret;
	dir->nhp_written = true;
	hsan_napt_test_write_row(next_hop, row);
	hsan_napt_test_read_row(next_hop, actual);
	if (memcmp(row, actual, sizeof(row)))
		return -EIO;

	hsan_woe_napt_command(pair, direction, nhp, dir->l3if, stat, words);
	ret = hsan_woe_napt_insert(test, words, &result);
	if (ret) {
		flow->uncertain = ret != -ENOSPC;
		return ret;
	}
	dir->slot = FIELD_GET(NAPT_TEST_SLOT, result);
	dir->inactive_key_word = words[2] & ~NAPT_TEST_AGE_CODE;
	for_each_set_bit(other, test->flow_used, WOE_FLOW_PAIRS) {
		for (d = 0; d < 2; d++) {
			const struct hsan_woe_flow_dir *existing = &test->flows[other].dir[d];

			if (existing->inserted && existing->slot == dir->slot) {
				flow->uncertain = true;
				return -EIO;
			}
		}
	}
	dir->inserted = true;
	return 0;
}

static int hsan_woe_flow_clear_ifc(struct hsan_stage1 *test)
{
	const u32 zero[4] = {};
	unsigned int i;
	int ret;

	ret = hsan_static_tcp_retire(test);
	if (ret)
		return ret;
	for_each_set_bit(i, &test->flow_ifc_actions, 2 * WOE_STATIC_IFC_PER_DIR)
		hsan_ifc_write_lookup(test->ifc + STAGE1_IFC_ACTION + 32 * (WOE_STATIC_IFC_FIRST + i),
				      0, 0, 0);
	for_each_set_bit(i, &test->woe.ifc_stats_ready, 2)
		hsan_napt_test_write_row(test->ifc + STAGE1_IFC_STATS +
					 16 * (WOE_STATIC_STAT_FIRST + i), zero);
	test->flow_ifc_actions = 0;
	test->woe.ifc_stats_ready = 0;
	test->woe.rows_modified = false;
	return 0;
}

static int hsan_woe_flow_retire(struct hsan_stage1 *test, unsigned int id)
{
	struct hsan_woe_flow *flow = &test->flows[id];
	const u32 zero[4] = {};
	unsigned int i;
	int err, ret = 0;

	lockdep_assert_held(&test->lock);
	flow->live = false;
	for (i = 0; i < ARRAY_SIZE(flow->dir); i++) {
		struct hsan_woe_flow_dir *dir = &flow->dir[i];

		if (!dir->inserted)
			continue;
		err = hsan_woe_napt_erase(test, dir->slot, dir->inactive_key_word);
		if (err) {
			ret = err;
			continue;
		}
		dir->inserted = false;
	}
	if (bitmap_weight(test->flow_used, WOE_FLOW_PAIRS) == 1) {
		err = hsan_woe_flow_clear_ifc(test);
		if (err)
			ret = err;
	}
	if (ret || flow->uncertain) {
		test->flow_fault = true;
		/* Restore the CPU trap while retaining any unconfirmed hardware rows. */
		if (test->woe.slot0_changed && !hsan_static_tcp_slot0(test, WOE_STATIC_CPU_PORTS))
			test->woe.slot0_changed = false;
		return ret ?: -EIO;
	}

	/* The erase command and a zero-age read complete before action reuse. */
	for (i = 0; i < ARRAY_SIZE(flow->dir); i++) {
		struct hsan_woe_flow_dir *dir = &flow->dir[i];
		unsigned int nhp = WOE_FLOW_NHP_FIRST + 2 * id + i;

		if (dir->nhp_written) {
			void __iomem *stat = hsan_woe_flow_stat(test, id, i);

			if (!hsan_woe_sample_napt(stat, &dir->count))
				netdev_info(test->pie->ports[0]->ndev,
					    "WOE_FLOW_RETIRED cookie=%llu direction=%u slot=%#x frames=%llu raw_octets=%llu\n",
					    flow->cookie, i, dir->slot, dir->count.frames, dir->count.octets);
			hsan_napt_test_write_row(stat, zero);
			hsan_napt_test_write_row(test->napt_pub + NAPT_TEST_NHP_BASE + 16 * nhp, zero);
		}
		hsan_woe_flow_put_l3if(test, dir->l3if);
	}
	clear_bit(id, test->flow_used);
	memset(flow, 0, sizeof(*flow));
	return 0;
}

static int hsan_woe_flow_reserve(struct hsan_stage1 *test,
				const struct hsan_woe_ipv4_pair *pair)
{
	unsigned int id, direction;

	for_each_set_bit(id, test->flow_used, WOE_FLOW_PAIRS) {
		const struct hsan_woe_flow *flow = &test->flows[id];

		if (flow->cookie == pair->cookie)
			return -EEXIST;
		if (flow->protocol != pair->protocol)
			continue;
		/* The NAPT ingress port is fixed by direction. The edit is not a key. */
		for (direction = 0; direction < ARRAY_SIZE(flow->dir); direction++)
			if (!memcmp(&flow->dir[direction].match, &pair->dir[direction].match,
				    sizeof(flow->dir[direction].match)))
				return -EEXIST;
	}
	id = find_first_zero_bit(test->flow_used, WOE_FLOW_PAIRS);
	return id < WOE_FLOW_PAIRS ? id : -ENOSPC;
}

int hsan_pie_woe_flow_add(const struct hsan_woe_ipv4_pair *pair, bool *owned,
			  int (*watchdog_ready)(void *), void *context)
{
	struct hsan_woe_flow *flow;
	struct hsan_stage1 *test;
	struct hsan_pie *priv;
	unsigned int i;
	bool first;
	int id, ret;

	*owned = false;
	ret = hsan_woe_tcp_validate(pair);
	if (ret)
		return ret;
	mutex_lock(&hsan_woe_pie_lock);
	ret = -ENODEV;
	if (!hsan_woe_pie)
		goto unlock_owner;
	priv = platform_get_drvdata(hsan_woe_pie);
	test = priv->woe_test;
	if (!test || !test->flow_resources || !rcu_access_pointer(priv->woe_rx) ||
	    READ_ONCE(priv->woe_ft_fault) ||
	    !netif_running(priv->ports[0]->ndev) || !netif_carrier_ok(priv->ports[0]->ndev))
		goto unlock_owner;
	mutex_lock(&test->lock);
	first = bitmap_empty(test->flow_used, WOE_FLOW_PAIRS);
	ret = -EBUSY;
	if (test->flow_fault || test->napt_fault || (first && !hsan_woe_tcp_idle(test)))
		goto unlock_test;
	ret = hsan_woe_flow_reserve(test, pair);
	if (ret < 0)
		goto unlock_test;
	id = ret;
	ret = watchdog_ready(context);
	if (ret)
		goto unlock_test;

	if (first) {
		ret = -EIO;
		if (readl(test->ifc + STAGE1_IFC_SELECTOR) != STAGE1_IFC_SELECTOR_MAINLINE ||
		    readl(test->ifc + STAGE1_IFC_ACTION) != STAGE1_IFC_CPU_TRAP)
			goto unlock_test;
		ret = hsan_stage1_init_napt(test);
		if (!ret)
			ret = hsan_napt_test_lookup_init(test);
		if (!ret)
			ret = hsan_napt_test_engine_init(test);
		if (ret)
			goto unlock_test;
		memset(test->woe.ifc_counts, 0, sizeof(test->woe.ifc_counts));
	} else {
		for (i = 0; i < ARRAY_SIZE(pair->dir); i++)
			if (!ether_addr_equal(test->flow_ingress_mac[i], pair->dir[i].ingress_mac)) {
				ret = -EOPNOTSUPP;
				goto unlock_test;
			}
	}

	flow = &test->flows[id];
	flow->cookie = pair->cookie;
	flow->protocol = pair->protocol;
	set_bit(id, test->flow_used);
	for (i = 0; i < ARRAY_SIZE(pair->dir); i++) {
		flow->dir[i].match = pair->dir[i].match;
		ret = hsan_woe_flow_insert(test, pair, id, i);
		if (ret)
			goto rollback;
	}
	if (first) {
		for (i = 0; i < ARRAY_SIZE(pair->dir); i++) {
			ether_addr_copy(test->flow_ingress_mac[i], pair->dir[i].ingress_mac);
			ret = hsan_static_tcp_ifc(test, i, test->flow_ingress_mac[i]);
			if (ret)
				goto rollback;
		}
		test->woe.slot0_changed = true;
		ret = hsan_static_tcp_slot0(test, WOE_STATIC_CPU_PORTS &
					    ~BIT(HBMB_LAN2) & ~BIT(HSAN_WOE_BAND1_PORT));
		if (ret)
			goto rollback;
	}
	flow->live = true;
	*owned = true;
	netdev_info(priv->ports[0]->ndev, "WOE_FLOW cookie=%llu id=%d protocol=%u slots=%#x/%#x\n",
		    flow->cookie, id, flow->protocol, flow->dir[0].slot, flow->dir[1].slot);
	goto unlock_test;

rollback:
	*owned = hsan_woe_flow_retire(test, id) != 0;
	if (ret != -ENOSPC || *owned)
		netdev_err(priv->ports[0]->ndev, "WOE_FLOW cookie=%llu id=%d direction=%u err=%d retained=%u\n",
			   pair->cookie, id, i, ret, *owned);
unlock_test:
	mutex_unlock(&test->lock);
unlock_owner:
	mutex_unlock(&hsan_woe_pie_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_flow_add);

int hsan_pie_woe_flow_remove(u64 cookie, int (*watchdog_ready)(void *), void *context)
{
	struct hsan_stage1 *test;
	struct hsan_pie *priv;
	unsigned int id;
	int ret = -ENODEV;

	mutex_lock(&hsan_woe_pie_lock);
	if (!hsan_woe_pie)
		goto unlock_owner;
	priv = platform_get_drvdata(hsan_woe_pie);
	test = priv->woe_test;
	if (!test)
		goto unlock_owner;
	mutex_lock(&test->lock);
	ret = -ENOENT;
	for_each_set_bit(id, test->flow_used, WOE_FLOW_PAIRS) {
		if (test->flows[id].cookie != cookie)
			continue;
		ret = watchdog_ready(context);
		if (!ret)
			ret = hsan_woe_flow_retire(test, id);
		break;
	}
	mutex_unlock(&test->lock);
unlock_owner:
	mutex_unlock(&hsan_woe_pie_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_flow_remove);

int hsan_pie_woe_flow_stats(u64 cookie, unsigned int direction, u64 *packets, u64 *bytes,
			    int (*watchdog_ready)(void *), void *context)
{
	struct hsan_stage1 *test;
	struct hsan_pie *priv;
	unsigned int id;
	int ret = -ENODEV;

	if (direction >= 2)
		return -EINVAL;
	mutex_lock(&hsan_woe_pie_lock);
	if (!hsan_woe_pie)
		goto unlock_owner;
	priv = platform_get_drvdata(hsan_woe_pie);
	test = priv->woe_test;
	if (!test)
		goto unlock_owner;
	mutex_lock(&test->lock);
	ret = -ENOENT;
	for_each_set_bit(id, test->flow_used, WOE_FLOW_PAIRS) {
		struct hsan_woe_flow *flow = &test->flows[id];
		struct hsan_woe_napt_count *count = &flow->dir[direction].count;

		if (flow->cookie != cookie || !flow->live || test->flow_fault)
			continue;
		ret = watchdog_ready(context);
		if (!ret)
			ret = hsan_woe_sample_napt(hsan_woe_flow_stat(test, id, direction), count);
		if (!ret) {
			*packets = count->frames;
			*bytes = count->octets;
		}
		break;
	}
	mutex_unlock(&test->lock);
unlock_owner:
	mutex_unlock(&hsan_woe_pie_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_flow_stats);

static void hsan_woe_flow_show(struct seq_file *m, struct hsan_stage1 *test)
{
	unsigned int id, i;

	seq_printf(m, "WOE_FLOW_TABLE used=%u capacity=%u ifc_keys=%#lx slot0=%u fault=%u\n",
		   bitmap_weight(test->flow_used, WOE_FLOW_PAIRS), WOE_FLOW_PAIRS,
		   test->woe.ifc_keys, test->woe.slot0_changed, test->flow_fault);
	if (bitmap_empty(test->flow_used, WOE_FLOW_PAIRS))
		return;
	for (i = 0; i < 2; i++) {
		hsan_static_tcp_sample_ifc(test, i);
		seq_printf(m, "WOE_IFC direction=%u frames=%llu raw_octets=%llu\n", i,
			   test->woe.ifc_counts[i].frames, test->woe.ifc_counts[i].octets);
	}
	for_each_set_bit(id, test->flow_used, WOE_FLOW_PAIRS) {
		struct hsan_woe_flow *flow = &test->flows[id];

		for (i = 0; i < ARRAY_SIZE(flow->dir); i++) {
			struct hsan_woe_flow_dir *dir = &flow->dir[i];
			int ret = -ENOENT;

			if (dir->inserted)
				ret = hsan_woe_sample_napt(hsan_woe_flow_stat(test, id, i), &dir->count);
			seq_printf(m,
				   "WOE_FLOW cookie=%llu id=%u proto=%u direction=%u src=%pI4:%u dst=%pI4:%u slot=%#x stat=%u valid=%u frames=%llu raw_octets=%llu err=%d\n",
				   flow->cookie, id, flow->protocol, i,
				   &dir->match.src_addr, be16_to_cpu(dir->match.src_port),
				   &dir->match.dst_addr, be16_to_cpu(dir->match.dst_port),
				   dir->slot, WOE_FLOW_STAT_FIRST + 2 * id + i, dir->inserted,
				   dir->count.frames, dir->count.octets, ret);
		}
	}
}


static void hsan_napt_test_show(struct seq_file *m, struct hsan_stage1 *test)
{
	static const char * const names[] = {
		[HSAN_NAPT_TEST_PRISTINE] = "pristine",
		[HSAN_NAPT_TEST_ACTIVE] = "active",
		[HSAN_NAPT_TEST_REMOVED] = "removed",
		[HSAN_NAPT_TEST_UNCERTAIN] = "uncertain",
	};
	static const u16 regs[] = {
		0x054, 0x060, NAPT_TEST_CONFIG_64, NAPT_TEST_CONFIG_70, 0x08c, 0x090,
		0x0d4, 0x0dc, NAPT_TEST_CONFIG_168, NAPT_TEST_CONFIG_170,
	};
	u32 words[4];
	u64 octets;
	unsigned int i;

	if (!test->napt_pub)
		return;
	hsan_woe_flow_show(m, test);
	if ((test->woe.cookie || test->woe.retired_cookie) &&
	    bitmap_empty(test->flow_used, WOE_FLOW_PAIRS)) {
		seq_printf(m, "WOE_STATIC cookie=%llu ifc_keys=%#lx napt_valid=%#lx slot0=%u uncertain=%u\n",
			   test->woe.cookie ?: test->woe.retired_cookie, test->woe.ifc_keys, test->woe.napt_valid,
			   test->woe.slot0_changed, test->woe.uncertain);
		for (i = 0; i < ARRAY_SIZE(test->woe.slots); i++) {
			unsigned int stat = WOE_STATIC_STAT_FIRST + i;
			u32 napt_frames;
			u64 napt_octets;

			if (test->woe.cookie)
				hsan_napt_test_read_row(test->napt + NAPT_TEST_STAT_BASE + 16 * stat, words);
			else
				memcpy(words, test->woe.retired_napt[i], sizeof(words));
			napt_frames = words[0];
			napt_octets = ((u64)(words[2] & 0xff) << 32) | words[1];
			hsan_static_tcp_sample_ifc(test, i);
			seq_printf(m, "WOE_STATIC direction=%u slot=%#07x frames=%u raw_octets=%llu ifc_frames=%llu ifc_raw_octets=%llu\n",
				   i, test->woe.slots[i], napt_frames, napt_octets,
				   test->woe.ifc_counts[i].frames, test->woe.ifc_counts[i].octets);
		}
	}

	seq_printf(m, "napt_test_state=%s slot_valid=%u slot=0x%05x egress=%u result=%08x\n",
		   names[test->napt_test_state], test->napt_test_slot_valid,
		   test->napt_test_slot, test->napt_test_egress, test->napt_test_result);
	seq_printf(m, "NAPT_TEST_LAST_ERRNO %d\n", test->napt_test_error);
	seq_printf(m, "NAPT_TEST_ENGINE_INIT completed=%u fault=%u\n",
		   test->napt_engine_init_completed, test->napt_fault);
	seq_printf(m, "NAPT_TEST_LOOKUP_INIT complete=%u\n", test->napt_lookup_initialized);
	seq_printf(m, "NAPT_SLOT_LAST_ERASE completion=%08x\n", test->napt_test_erase_status);
	for (i = 0; i < ARRAY_SIZE(test->napt_test_query); i++) {
		const struct hsan_napt_slot_query *query = &test->napt_test_query[i];

		if (!query->request)
			continue;
		seq_printf(m, "NAPT_SLOT_QUERY phase=%s request=%08x completion=%08x age_raw=%08x age_code=%u age_valid=%u errno=%d\n",
			   i ? "removed" : "active", query->request, query->completion,
			   query->age_raw, query->age_raw & 7, query->age_valid, query->error);
	}
	for (i = 0; i < ARRAY_SIZE(regs); i++)
		seq_printf(m, "NAPT_TEST_REG %03x %08x\n", regs[i],
			   readl(test->napt + regs[i]));
	hsan_napt_test_show_pipeline(m, test);
	hsan_napt_test_show_ingress(m, test);
	seq_printf(m, "NAPT_TEST_QOS id=0 stat_candidate=%u direct=%u\n",
		   NAPT_TEST_STAT_ID, test->napt_direct_stat);
	hsan_napt_test_read_row(test->napt + NAPT_TEST_STAT_BASE + 16 * NAPT_TEST_STAT_ID,
			       words);
	octets = ((u64)(words[2] & 0xff) << 32) | words[1];
	seq_printf(m, "NAPT_STAT %u %08x %08x %08x %08x frames=%u raw_octets=%llu\n",
		   NAPT_TEST_STAT_ID, words[0], words[1], words[2], words[3],
		   words[0], octets);

	for (i = 0; i < ARRAY_SIZE(hsan_napt_test_egress); i++) {
		u8 nhp = hsan_napt_test_egress[i].nhp;

		hsan_napt_test_read_row(test->napt_pub + NAPT_TEST_NHP_BASE + 16 * nhp, words);
		seq_printf(m, "NAPT_TEST_NHP %u %08x %08x %08x %08x\n",
			   nhp, words[0], words[1], words[2], words[3]);
	}
	hsan_napt_test_read_row(test->napt_pub + NAPT_TEST_L3IF_MAC + 16 * NAPT_TEST_L3IF_ID,
			       words);
	seq_printf(m, "NAPT_TEST_L3IF_MAC %u %08x %08x %08x %08x\n",
		   NAPT_TEST_L3IF_ID, words[0], words[1], words[2], words[3]);
	hsan_napt_test_read_row(test->napt_pub + NAPT_TEST_L3IF_POLICY + 16 * NAPT_TEST_L3IF_ID,
			       words);
	seq_printf(m, "NAPT_TEST_L3IF_POLICY %u %08x %08x %08x %08x\n",
		   NAPT_TEST_L3IF_ID, words[0], words[1], words[2], words[3]);
	hsan_napt_test_read_row(test->napt_pub + NAPT_TEST_L3IF_MAC +
			       16 * NAPT_TEST_L3IF_NAT_ID, words);
	seq_printf(m, "NAPT_TEST_L3IF_MAC %u %08x %08x %08x %08x\n",
		   NAPT_TEST_L3IF_NAT_ID, words[0], words[1], words[2], words[3]);
	hsan_napt_test_read_row(test->napt_pub + NAPT_TEST_L3IF_POLICY +
			       16 * NAPT_TEST_L3IF_NAT_ID, words);
	seq_printf(m, "NAPT_TEST_L3IF_POLICY %u %08x %08x %08x %08x\n",
		   NAPT_TEST_L3IF_NAT_ID, words[0], words[1], words[2], words[3]);
}

static int hsan_stage1_status_show(struct seq_file *m, void *data)
{
	static const char * const state[] = {
		[HSAN_STAGE1_IFC_PRISTINE] = "pristine",
		[HSAN_STAGE1_IFC_ACTIVE] = "active",
		[HSAN_STAGE1_IFC_REMOVED] = "removed",
		[HSAN_STAGE1_IFC_UNCERTAIN] = "uncertain",
	};
	static const unsigned int ifc_indices[] = { 0, 1, STAGE1_IFC_INDEX };
	struct hsan_stage1 *test = m->private;
	void __iomem *stat = test->ifc + STAGE1_IFC_STATS + 16 * STAGE1_IFC_STAT_ID;
	struct hsan_port *gemac3 = test->pie->ports[1];
	unsigned int i, word, index;
	u32 stat0, stat1, stat2, stat3;
	u64 frames, octets;

	mutex_lock(&test->lock);
	seq_printf(m, "flow_start=%pa napt_initialized=%u napt_fault=%u\n",
		   &test->flow_start, test->napt_initialized, test->napt_fault);
	seq_printf(m, "NAPT+%03x %08x\n", STAGE1_NAPT_CFG,
		   readl(test->napt + STAGE1_NAPT_CFG));
	for (i = 0; i < ARRAY_SIZE(hsan_stage1_napt_base); i++)
		seq_printf(m, "NAPT+%03x %08x\n", hsan_stage1_napt_base[i].reg,
			   readl(test->napt + hsan_stage1_napt_base[i].reg));
	seq_printf(m, "ifc_state=%s IFC+118=%08x IFC+120=%08x\n",
		   state[test->ifc_state], readl(test->ifc + STAGE1_IFC_SELECTOR),
		   readl(test->ifc + IFC_CMD));
	seq_printf(m, "NAPT_IFC_SELECTOR active=%u uncertain=%u saved=%08x\n",
		   test->ifc_selector_active, test->ifc_selector_uncertain,
		   test->ifc_selector_saved);
	for (i = 0; i < ARRAY_SIZE(ifc_indices); i++) {
		index = ifc_indices[i];
		seq_printf(m, "IFC_ACTION %u", index);
		for (word = 0; word < 8; word++)
			seq_printf(m, " %08x", readl(test->ifc + STAGE1_IFC_ACTION +
						 32 * index + 4 * word));
		seq_putc(m, '\n');
	}
	for (i = 0x1100; i <= 0x111c; i += 4)
		seq_printf(m, "IFC+%04x %08x\n", i, readl(test->ifc + i));
	stat0 = readl(stat);
	stat1 = readl(stat + 4);
	stat2 = readl(stat + 8);
	stat3 = readl(stat + 12);
	frames = ((u64)(stat1 & 0xf) << 32) | stat0;
	octets = ((u64)(stat2 & 0xfffff) << 28) | (stat1 >> 4);
	seq_printf(m, "IFC_STAT %u %08x %08x %08x %08x frames=%llu raw_octets=%llu\n",
		   STAGE1_IFC_STAT_ID, stat0, stat1, stat2, stat3, frames, octets);
	hsan_napt_test_show(m, test);
	if (gemac3)
		seq_printf(m, "GEMAC3_LOOP selected=%u ctrl=%08x mode=%08x enable=%08x tx_frames=%llu rx_frames=%llu\n",
			   READ_ONCE(gemac3->test_loopback), readl(gemac3->mac + MAC_LOOPBACK),
			   readl(gemac3->mac + MAC_MODE), readl(gemac3->mac + MAC_ENABLE),
			   lo_hi_readq(gemac3->mac + MAC_MIB_TX_FRAMES),
			   lo_hi_readq(gemac3->mac + MAC_MIB_RX_FRAMES));
	mutex_unlock(&test->lock);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(hsan_stage1_status);

static ssize_t hsan_stage1_control_write(struct file *file,
					 const char __user *buf, size_t size,
					 loff_t *pos)
{
	struct hsan_stage1 *test = file->private_data;
	char line[32];
	bool loop_cmd;
	int ret;

	if (!size || size >= sizeof(line))
		return -EINVAL;
	if (copy_from_user(line, buf, size))
		return -EFAULT;
	line[size] = '\0';

	loop_cmd = str_has_prefix(line, "gemac3-loop-");
	if (loop_cmd)
		rtnl_lock();
	mutex_lock(&test->lock);
	if (test->woe.cookie || test->flow_fault || !bitmap_empty(test->flow_used, WOE_FLOW_PAIRS)) {
		ret = -EBUSY;
		goto unlock;
	}
	if (loop_cmd) {
		struct hsan_port *port = test->pie->ports[1];
		u32 mode;

		if (sysfs_streq(line, "gemac3-loop-1"))
			mode = BIT(0);
		else if (sysfs_streq(line, "gemac3-loop-2"))
			mode = BIT(2);
		else if (sysfs_streq(line, "gemac3-loop-off"))
			mode = 0;
		else
			mode = U32_MAX;
		if (mode == U32_MAX)
			ret = -EINVAL;
		else if (!port)
			ret = -ENODEV;
		else if (test->napt_test_slot_valid ||
			 test->napt_test_state == HSAN_NAPT_TEST_UNCERTAIN ||
			 ((test->ifc_state == HSAN_STAGE1_IFC_ACTIVE ||
			   test->ifc_state == HSAN_STAGE1_IFC_UNCERTAIN) &&
			  test->ifc_action_first == STAGE1_IFC_FWD_GEMAC3))
			ret = -EBUSY;
		else
			ret = hsan_gemac3_loopback(port, mode);
	} else if (sysfs_streq(line, "napt-init"))
		ret = hsan_stage1_init_napt(test);
	else if (sysfs_streq(line, "napt-engine-init"))
		ret = hsan_napt_test_engine_init(test);
	else if (sysfs_streq(line, "napt-lookup-init"))
		ret = hsan_napt_test_lookup_init(test);
	else if (sysfs_streq(line, "napt-direct-stat"))
		ret = hsan_napt_test_enable_direct_stat(test);
	else if (sysfs_streq(line, "napt-pa-port10-stock"))
		ret = hsan_napt_test_port10_profile(test, true);
	else if (sysfs_streq(line, "napt-pa-port10-restore"))
		ret = hsan_napt_test_port10_profile(test, false);
	else if (sysfs_streq(line, "napt-install"))
		ret = hsan_napt_test_insert(test, 0);
	else if (sysfs_streq(line, "napt-install-cpu"))
		ret = hsan_napt_test_insert(test, 1);
	else if (sysfs_streq(line, "napt-install-lan1"))
		ret = hsan_napt_test_insert(test, 2);
	else if (sysfs_streq(line, "napt-remove"))
		ret = hsan_napt_test_remove(test);
	else if (sysfs_streq(line, "napt-query-slot"))
		ret = hsan_napt_test_query_slot(test);
	else if (sysfs_streq(line, "ifc-install"))
		ret = hsan_stage1_set_ifc(test, true);
	else if (sysfs_streq(line, "ifc-remove"))
		ret = hsan_stage1_set_ifc(test, false);
	else if (sysfs_streq(line, "ifc-selector-stock"))
		ret = hsan_stage1_set_ifc_selector(test, true);
	else if (sysfs_streq(line, "ifc-selector-restore"))
		ret = hsan_stage1_set_ifc_selector(test, false);
	else if (sysfs_streq(line, "ifc-install-no-fwd"))
		ret = test->napt_test_state == HSAN_NAPT_TEST_ACTIVE ?
		      hsan_stage1_set_ifc_action(test, true, STAGE1_IFC_FWD_NONE, 0) : -EAGAIN;
	else if (sysfs_streq(line, "ifc-install-napt"))
		ret = hsan_stage1_set_ip_ifc(test, 0);
	else if (sysfs_streq(line, "ifc-install-napt-pri1"))
		ret = hsan_stage1_set_ip_ifc(test, 1);
	else if (sysfs_streq(line, "ifc-install-napt-pri3"))
		ret = hsan_stage1_set_ip_ifc(test, 3);
	else if (sysfs_streq(line, "ifc-direct-gemac3"))
		ret = hsan_stage1_set_gemac3_ifc(test);
	else
		ret = -EINVAL;
	if (str_has_prefix(line, "napt-"))
	test->napt_test_error = ret;
unlock:
	mutex_unlock(&test->lock);
	if (loop_cmd)
		rtnl_unlock();
	if (ret)
		return ret;
	return size;
}

static const struct file_operations hsan_stage1_control_fops = {
	.owner = THIS_MODULE,
	.open = simple_open,
	.write = hsan_stage1_control_write,
};

static void hsan_stage1_remove_debugfs(void *data)
{
	debugfs_remove(data);
}

static void __iomem *hsan_stage1_map_optional(struct platform_device *pdev,
					      const char *name, resource_size_t size)
{
	struct resource *resource = platform_get_resource_byname(pdev, IORESOURCE_MEM, name);
	void __iomem *base;

	if (!resource || resource_size(resource) != size)
		return NULL;
	base = devm_ioremap_resource(&pdev->dev, resource);
	return IS_ERR(base) ? NULL : base;
}

static void hsan_stage1_debugfs_init(struct platform_device *pdev, struct hsan_pie *priv)
{
	struct device *dev = &pdev->dev;
	struct device_node *region;
	struct resource *ifc_regs, *napt_regs, *pub_regs, flow;
	struct hsan_stage1 *test;
	struct dentry *root;
	int index, ret;

	if (!IS_ENABLED(CONFIG_DEBUG_FS))
		return;
	ifc_regs = platform_get_resource_byname(pdev, IORESOURCE_MEM, "ifc");
	if (!ifc_regs || resource_size(ifc_regs) <
	    STAGE1_IFC_STATS + 16 * (STAGE1_IFC_STAT_ID + 1))
		return;
	index = of_property_match_string(dev->of_node, "memory-region-names", "napt-flow");
	if (index < 0)
		return;
	region = of_parse_phandle(dev->of_node, "memory-region", index);
	if (!region)
		return;
	ret = of_address_to_resource(region, 0, &flow);
	if (!of_property_read_bool(region, "no-map"))
		ret = -EINVAL;
	of_node_put(region);
	if (ret || resource_size(&flow) != STAGE1_FLOW_SIZE || !flow.start ||
	    !IS_ALIGNED(flow.start, STAGE1_FLOW_ALIGN) || flow.end > U32_MAX)
		return;

	test = devm_kzalloc(dev, sizeof(*test), GFP_KERNEL);
	if (!test)
		return;
	test->napt = devm_platform_ioremap_resource_byname(pdev, "napt");
	if (IS_ERR(test->napt))
		return;
	napt_regs = platform_get_resource_byname(pdev, IORESOURCE_MEM, "napt");
	pub_regs = platform_get_resource_byname(pdev, IORESOURCE_MEM, "napt-actions");
	if (pub_regs && napt_regs &&
	    resource_size(napt_regs) >= NAPT_TEST_STAT_BASE + 16 * (NAPT_TEST_STAT_ID + 1) &&
	    resource_size(pub_regs) >= NAPT_TEST_L3IF_POLICY + 16 * (NAPT_TEST_L3IF_ID + 1)) {
		test->napt_pub = devm_ioremap_resource(dev, pub_regs);
		if (IS_ERR(test->napt_pub))
			test->napt_pub = NULL;
	}
	test->flow_resources = test->napt_pub &&
		resource_size(napt_regs) >= NAPT_TEST_STAT_BASE + 16 * (WOE_FLOW_STAT_FIRST + 2 * WOE_FLOW_PAIRS) &&
		resource_size(pub_regs) >= NAPT_TEST_NHP_BASE + 16 * (WOE_FLOW_NHP_FIRST + 2 * WOE_FLOW_PAIRS);
	test->napt_l3_diag = hsan_stage1_map_optional(pdev, "l3-diag-counts", 0x5c);
	if (test->napt_l3_diag)
		test->napt_l3_count = test->napt_l3_diag + 0x14;
	else
		test->napt_l3_count = hsan_stage1_map_optional(pdev, "l3-napt-count", sizeof(u32));
	test->napt_l3_config = hsan_stage1_map_optional(pdev, "l3-ingress-config", 16);
		test->napt_pa_704 = priv->woe_pa_parser ?:
			hsan_stage1_map_optional(pdev, "pa-parser-config", sizeof(u32));
	test->napt_pa_port10 = hsan_stage1_map_optional(pdev, "pa-port10", 16);
	test->pie = priv;
	test->ifc = priv->ifc;
	test->flow_start = flow.start;
	mutex_init(&test->lock);
	priv->woe_test = test;
	root = debugfs_create_dir("hsan-pie-stage1", NULL);
	if (IS_ERR_OR_NULL(root))
		return;
	if (devm_add_action_or_reset(dev, hsan_stage1_remove_debugfs, root))
		return;
	debugfs_create_file("status", 0400, root, test, &hsan_stage1_status_fops);
	debugfs_create_file("control", 0200, root, test, &hsan_stage1_control_fops);
}

static int hsan_init_switch_tables(struct device *dev, struct hsan_pie *priv,
				   void __iomem *eqm, void __iomem *opp)
{
	unsigned long port_mask = BIT(DP_CPU_PORT) | BIT(HBMB_LAN2);
	void __iomem *ifc = priv->ifc;
	unsigned int i, port;
	u32 value;
	int ret;

	if (priv->ports[1])
		port_mask |= BIT(HBMB_LAN1);
	ret = hsan_init_eqm(priv, eqm);
	if (ret)
		return dev_err_probe(dev, ret, "cannot program switch queue tables\n");
	ret = hsan_ifc_write(ifc, 0, 0xffff & ~BIT(DP_CPU_PORT));
	if (ret)
		return dev_err_probe(dev, ret, "cannot program switch ingress entry zero\n");
	ret = hsan_ifc_write(ifc, 1, BIT(DP_CPU_PORT));
	if (ret)
		return dev_err_probe(dev, ret, "cannot program switch ingress entry one\n");

	/* Mirror the two ingress entries into the OPP lookup SRAM. */
	hsan_ifc_write_lookup(ifc + 0x50000, 0x00100800, 0, 0);
	value = (port_mask << 16) | 0x1000;
	hsan_ifc_write_lookup(ifc + 0x50020, value, 0, 0);
	if (readl(ifc + 0x50020) != value)
		dev_warn(dev, "switch ingress lookup SRAM did not retain its value\n");
	for_each_set_bit(port, &port_mask, 16)
		for (i = 0; i < 8; i++)
			writel(0x100 | (8 * port + i + 1),
			       opp + 0x42800 + 32 * port + 4 * i);
	return 0;
}

static int hsan_init_switch(struct platform_device *pdev, struct hsan_pie *priv)
{
	struct device *dev = &pdev->dev;
	struct device_node *queues;
	void __iomem *eqm, *dp, *fam, *ifc, *opp, *eps;
	struct resource mem;
	int ret;

	eqm = devm_platform_ioremap_resource_byname(pdev, "eqm");
	if (IS_ERR(eqm))
		return PTR_ERR(eqm);
	eps = devm_platform_ioremap_resource_byname(pdev, "eps");
	if (IS_ERR(eps))
		return PTR_ERR(eps);
	dp = devm_platform_ioremap_resource_byname(pdev, "datapath");
	if (IS_ERR(dp))
		return PTR_ERR(dp);
	fam = devm_platform_ioremap_resource_byname(pdev, "fam");
	if (IS_ERR(fam))
		return PTR_ERR(fam);
	ifc = devm_platform_ioremap_resource_byname(pdev, "ifc");
	if (IS_ERR(ifc))
		return PTR_ERR(ifc);
	priv->ifc = ifc;
	opp = devm_platform_ioremap_resource_byname(pdev, "opp");
	if (IS_ERR(opp))
		return PTR_ERR(opp);

	queues = of_parse_phandle(dev->of_node, "memory-region", 0);
	if (!queues)
		return -ENODEV;
	ret = of_address_to_resource(queues, 0, &mem);
	if (!ret && hsan_woe_bench && !of_property_present(queues, "no-map"))
		ret = -EINVAL;
	of_node_put(queues);
	if (ret)
		return ret;
	if (resource_size(&mem) < SZ_32M || mem.start & (SZ_1M - 1))
		return -EINVAL;

	if (hsan_woe_bench) {
		priv->woe_sta_map = devm_platform_ioremap_resource_byname(pdev, "woe-sta-map");
		if (IS_ERR(priv->woe_sta_map))
			return PTR_ERR(priv->woe_sta_map);
		priv->woe_pa_parser = devm_platform_ioremap_resource_byname(pdev, "pa-parser-config");
		if (IS_ERR(priv->woe_pa_parser))
			return PTR_ERR(priv->woe_pa_parser);
		priv->woe_pa_port = devm_platform_ioremap_resource_byname(pdev, "woe-pa-port");
		if (IS_ERR(priv->woe_pa_port))
			return PTR_ERR(priv->woe_pa_port);
		priv->woe_ofc_control =
			devm_platform_ioremap_resource_byname(pdev, "woe-ofc-control");
		if (IS_ERR(priv->woe_ofc_control))
			return PTR_ERR(priv->woe_ofc_control);
		priv->woe_ips_control =
			devm_platform_ioremap_resource_byname(pdev, "woe-ips-control");
		if (IS_ERR(priv->woe_ips_control))
			return PTR_ERR(priv->woe_ips_control);
		priv->woe_opp_dp33 =
			devm_platform_ioremap_resource_byname(pdev, "woe-opp-dp33");
		if (IS_ERR(priv->woe_opp_dp33))
			return PTR_ERR(priv->woe_opp_dp33);
		priv->woe_dp = dp;
		priv->woe_eqm = eqm;
		priv->woe_fam_regs = fam;
		priv->woe_opp = opp;
		priv->woe_eps = eps;
		priv->woe_buffers = mem;
		return 0;
	}

	writel(readl(dp + 0x1c) | BIT(16), dp + 0x1c);
	writel(mem.start & GENMASK(30, 0), dp + 0x28);
	writel(0x2000, fam + 0x504);
	writel(0, fam + 0x50c);
	writel(readl(fam + 0x508) + 8128, eqm + 0xa4);
	writel(1, fam + 0x510);

	return hsan_init_switch_tables(dev, priv, eqm, opp);
}

static int hsan_woe_init_cpu_map(struct device *dev, void __iomem *eps, u8 channel)
{
	u32 route;
	unsigned int i;

	/* Stock hi_pie_map_init() maps normal CPU port 4 through four RSS rows. */
	for (i = 0; i < 4; i++) {
		/* Keep the original selector and use the selected mainline RX channel. */
		route = 0x80000880 | (i << 8) | ((u32)channel << 28);
		writel(route, eps + 0xb00 + 4 * i);
		writel(0xffff, eps + 0xb80 + 4 * i);
		if (readl(eps + 0xb00 + 4 * i) != route ||
		    readl(eps + 0xb80 + 4 * i) != 0xffff)
			return -EIO;
	}
	dev_info(dev, "WOE EPS CPU port 4: four RSS routes to PIE RX channel %u\n", channel);
	return 0;
}

static int hsan_woe_init_parser(struct hsan_pie *priv)
{
	static const u32 port[4] = { BIT(19), 0, 0, 0 };
	unsigned int i;

	/* hi_pfe_init() publishes the WOE physical port before RX is enabled. */
	hsan_napt_test_write_row(priv->woe_pa_port, port);
	writel(1, priv->woe_pa_parser);
	for (i = 0; i < ARRAY_SIZE(port); i++)
		if (readl(priv->woe_pa_port + sizeof(u32) * i) != port[i])
			return -EIO;
	return readl(priv->woe_pa_parser) == 1 ? 0 : -EIO;
}

static int hsan_woe_init_opp(struct device *dev, void __iomem *opp)
{
	unsigned int alias, tid, pcp;
	u32 control, flags, mode, control_140, control_144;

	/* Original hi_pfe_init() initializes this pair before the OPP tables. */
	writel(1, opp + 0x140);
	writel(0, opp + 0x144);
	control_140 = readl(opp + 0x140);
	control_144 = readl(opp + 0x144);
	dev_info(dev, "WOE OPP: +140=%08x +144=%08x\n", control_140, control_144);
	if (control_140 != 1 || control_144 != 0)
		return -EIO;

	/* Restore the original hi_pfe_opp_init() control fields after reset. */
	writel(readl(opp + 0xb0) | BIT(1), opp + 0xb0);
	writel((readl(opp + 0x1b4) & ~GENMASK(7, 0)) | 0x21, opp + 0x1b4);
	writel(readl(opp + 0xc0) | 0x88, opp + 0xc0);
	control = readl(opp + 0xb0);
	flags = readl(opp + 0xc0);
	mode = readl(opp + 0x1b4);
	dev_info(dev, "WOE OPP: +0b0=%08x +0c0=%08x +1b4=%08x\n",
		 control, flags, mode);
	if (!(control & BIT(1)) || (flags & 0x88) != 0x88 ||
	    (mode & GENMASK(7, 0)) != 0x21)
		return -EIO;

	/* Each of the eight PCP values selects the same queue for a given TID. */
	for (alias = 0; alias < 4; alias++) {
		for (tid = 0; tid < 8; tid++) {
			void __iomem *row = opp + 0x43800 + 0x100 * alias + 0x20 * tid;
			u32 queue = BIT(8) | (41 + 8 * alias + tid);

			for (pcp = 0; pcp < 8; pcp++) {
				writel(queue, row + sizeof(u32) * pcp);
				if (readl(row + sizeof(u32) * pcp) != queue) {
					dev_err(dev, "WOE OPP queue failed for port %u TID %u PCP %u\n",
						40 + alias, tid, pcp);
					return -EIO;
				}
			}
		}
	}
	dev_info(dev, "WOE OPP: ports 40-43 mapped to queues 41-72\n");
	return 0;
}

static int hsan_woe_reset_datapath(struct device *dev, struct hsan_pie *priv)
{
	struct reset_control *reset = priv->woe_datapath_reset;
	void __iomem *fam = priv->woe_fam_regs;
	unsigned int i;
	int ret;

	/* PIE rings remain unpublished. Disable MAC ingress left on by U-Boot. */
	for (i = 0; i < ARRAY_SIZE(priv->ports); i++) {
		if (!priv->ports[i])
			continue;
		writel(0, priv->ports[i]->mac + MAC_ENABLE);
		readl(priv->ports[i]->mac + MAC_ENABLE);
	}
	dev_info(dev, "FAM before switch reset: +000=%08x +50c=%08x +514=%08x reset-status=%d\n",
		 readl(fam), readl(fam + 0x50c), readl(fam + 0x514), reset_control_status(reset));
	ret = reset_control_assert(reset);
	if (ret)
		return ret;
	udelay(20);
	ret = reset_control_deassert(reset);
	if (ret)
		return ret;
	udelay(20);
	dev_info(dev, "FAM after switch reset: +000=%08x +50c=%08x +514=%08x reset-status=%d\n",
		 readl(fam), readl(fam + 0x50c), readl(fam + 0x514), reset_control_status(reset));
	return 0;
}

int hsan_pie_woe_prepare(int (*watchdog_ready)(void *), void *context)
{
	struct hsan_pie *priv;
	struct device *dev;
	u32 ofc_control;
	int ret = 0;

	if (!hsan_woe_bench)
		return -EOPNOTSUPP;
	if (!watchdog_ready)
		return -EINVAL;

	mutex_lock(&hsan_woe_pie_lock);
	if (!hsan_woe_pie) {
		ret = -ENODEV;
		goto out_unlock;
	}
	dev = &hsan_woe_pie->dev;
	priv = platform_get_drvdata(hsan_woe_pie);
	if (priv->woe_fam_ready)
		goto out_unlock;
	if (priv->woe_fam.published) {
		ret = -EIO;
		goto out_unlock;
	}

	ret = watchdog_ready(context);
	if (ret)
		goto out_unlock;
	ret = hsan_woe_reset_datapath(dev, priv);
	if (ret)
		goto out_unlock;
	ret = hsan_woe_fam_prepare(&priv->woe_fam, dev, &priv->woe_buffers);
	if (ret)
		goto out_unlock;
	ret = hsan_woe_fam_publish(&priv->woe_fam, priv->woe_dp, priv->woe_eqm,
				   priv->woe_fam_regs, watchdog_ready, context);
	if (ret) {
		if (!priv->woe_fam.published)
			hsan_woe_fam_release(&priv->woe_fam, false);
		dev_err(dev, "WOE FAM cold publication failed: %d\n", ret);
		goto out_unlock;
	}
	ret = hsan_init_switch_tables(dev, priv, priv->woe_eqm, priv->woe_opp);
	if (ret)
		goto out_unlock;
	ret = hsan_woe_init_eqm(priv->woe_eqm);
	if (ret) {
		dev_err(dev, "cannot configure WOE EQM scheduling: %d\n", ret);
		goto out_unlock;
	}
	dev_info(dev, "WOE EQM ready: root 32, aliases 40-43, queues 41-72\n");
	ret = watchdog_ready(context);
	if (ret)
		goto out_unlock;
	/* Original hi_pfe_init() writes BIT(25) to the OFC startup control. */
	writel(BIT(25), priv->woe_ofc_control);
	ofc_control = readl(priv->woe_ofc_control);
	if (ofc_control != BIT(25)) {
		dev_err(dev, "WOE OFC startup control did not retain bit 25\n");
		ret = -EIO;
		goto out_unlock;
	}
	dev_info(dev, "WOE OFC physical 0x16300070: %08x\n", ofc_control);
	/* Stock hi_dp_probe() writes 6 to IPS +0x580. */
	writel(6, priv->woe_ips_control);
	if (readl(priv->woe_ips_control) != 6) {
		dev_err(dev, "WOE IPS physical 0x15080580 did not retain its startup value\n");
		ret = -EIO;
		goto out_unlock;
	}
	ret = hsan_woe_init_opp(dev, priv->woe_opp);
	if (ret)
		goto out_unlock;
	ret = hsan_woe_init_dp33(priv->woe_eqm, priv->woe_opp_dp33);
	if (ret) {
		dev_err(dev, "cannot configure WOE DP33 queues: %d\n", ret);
		goto out_unlock;
	}
	dev_info(dev, "WOE DP33 scheduler and OPP selectors verified for queues 97-104\n");
	ret = hsan_woe_init_parser(priv);
	if (ret) {
		dev_err(dev, "cannot configure WOE PFE parser: %d\n", ret);
		goto out_unlock;
	}
	ret = hsan_woe_init_cpu_map(dev, priv->woe_eps, priv->rx_channel);
	if (ret) {
		dev_err(dev, "cannot configure WOE PIE RX channel map: %d\n", ret);
		goto out_unlock;
	}
	/* Match the cold scheduler fields published by hi_dp_probe(). */
	writel((readl(priv->woe_eqm + 0x47c) & ~0x0707) | 0x0302,
	       priv->woe_eqm + 0x47c);
	if ((readl(priv->woe_eqm + 0x47c) & 0x0707) != 0x0302) {
		dev_err(dev, "WOE EQM scheduler did not retain its startup value\n");
		ret = -EIO;
		goto out_unlock;
	}
	/* Stock hi_dp_probe publishes this after the switch queue setup. */
	writel(1, priv->woe_fam_regs + 0x610);
	if (readl(priv->woe_fam_regs + 0x610) != 1) {
		dev_err(dev, "WOE FAM offset 0x610 did not retain its startup value\n");
		ret = -EIO;
		goto out_unlock;
	}
	dev_info(dev, "WOE FAM ready: cell base %08x, block base %08x, %u blocks, table %pad\n",
		 priv->woe_fam.cell_base, priv->woe_fam.block_base,
		 priv->woe_fam.block_count, &priv->woe_fam.blocks_dma);
	smp_store_release(&priv->woe_fam_ready, true);
	hsan_stage1_debugfs_init(hsan_woe_pie, priv);

out_unlock:
	mutex_unlock(&hsan_woe_pie_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(hsan_pie_woe_prepare);


static int hsan_init_port(struct platform_device *pdev, struct hsan_pie *priv,
			  unsigned int number, const char *resource)
{
	struct device *dev = &pdev->dev;
	struct net_device *ndev;
	struct hsan_port *port;

	ndev = devm_alloc_etherdev(dev, sizeof(*port));
	if (!ndev)
		return -ENOMEM;
	port = netdev_priv(ndev);
	port->mac = devm_platform_ioremap_resource_byname(pdev, resource);
	if (IS_ERR(port->mac))
		return PTR_ERR(port->mac);
	port->pie = priv;
	port->ndev = ndev;
	port->number = number;
	priv->ports[number - HBMB_LAN2] = port;

	SET_NETDEV_DEV(ndev, dev);
	ndev->netdev_ops = &hsan_netdev_ops;
	ndev->ethtool_ops = &hsan_ethtool_ops;
	ndev->max_mtu = ETH_DATA_LEN;
	ndev->watchdog_timeo = 2 * HZ;
	netif_carrier_off(ndev);
	return 0;
}

static int hsan_connect_port(struct device *dev, struct hsan_port *port)
{
	struct net_device *ndev = port->ndev;
	struct device_node *phy_np;
	struct phy_device *phy;
	const char *handle = port->number == HBMB_LAN1 ?
				"hisilicon,lan1-phy-handle" : "phy-handle";
	int ret;

	phy_np = of_parse_phandle(dev->of_node, handle, 0);
	if (!phy_np)
		return -ENODEV;
	phy = of_phy_connect(ndev, phy_np, hsan_adjust_link, 0,
			     PHY_INTERFACE_MODE_GMII);
	of_node_put(phy_np);
	if (!phy)
		return -ENODEV;
	ret = devm_add_action_or_reset(dev, hsan_phy_disconnect, phy);
	if (ret)
		return ret;

	dev_info(dev, "PIE port %u, MDIO0 PHY %d id %08x\n",
		 port->number, phy->mdio.addr, phy->phy_id);
	return 0;
}

static void hsan_delete_napi(void *data)
{
	struct hsan_pie *priv = data;

	netif_napi_del(&priv->napi);
}

static int hsan_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct clk_bulk_data *clks;
	struct reset_control_bulk_data switch_resets[] = {
		{ .id = "switch-comm" },
		{ .id = "switch-datapath" },
	};
	struct reset_control_bulk_data lan1_resets[] = {
		{ .id = "gemac3-logic" },
		{ .id = "gemac3" },
	};
	struct reset_control *pie_reset;
	struct hsan_pie *priv;
	struct net_device *lan1, *lan2;
	phy_interface_t mode;
	u8 address[ETH_ALEN];
	u32 hwver, port;
	bool dual;
	int ret;

	priv = devm_kzalloc(dev, sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;
	spin_lock_init(&priv->lock);
	hrtimer_setup(&priv->timer, hsan_poll_timer, CLOCK_MONOTONIC, HRTIMER_MODE_REL);

	if (of_property_read_u32(dev->of_node, "hisilicon,port", &port) ||
	    port != HBMB_LAN2 ||
	    of_property_read_u32(dev->of_node, "hisilicon,hw-version", &hwver) ||
	    hwver != 0x310 ||
	    of_get_phy_mode(dev->of_node, &mode) || mode != PHY_INTERFACE_MODE_GMII)
		return dev_err_probe(dev, -EINVAL, "expected HBMB PIE v300 GMII\n");

	dual = of_property_present(dev->of_node, "hisilicon,lan1-phy-handle");
	ret = hsan_init_port(pdev, priv, HBMB_LAN2, "gemac");
	if (ret)
		return ret;
	if (dual) {
		ret = hsan_init_port(pdev, priv, HBMB_LAN1, "gemac3");
		if (ret)
			return ret;
	}

	priv->pie = devm_platform_ioremap_resource_byname(pdev, "pie");
	if (IS_ERR(priv->pie))
		return PTR_ERR(priv->pie);
	priv->tx_regs = priv->pie + PIE_TX_BASE;
	priv->rx_channel = hsan_woe_bench && hsan_woe_rx_ch1;
	priv->rx_regs = priv->pie + 0x10 * priv->rx_channel;
	/* Stock maps its 2 KiB RX buffer after reserving 128 bytes and NET_IP_ALIGN. */
	priv->rx_headroom = hsan_woe_bench && hsan_woe_rx_align ? 130 : 0;
	priv->rx_stride = ALIGN(PIE_BUFFER_SIZE + priv->rx_headroom, 128);
	if (hsan_woe_bench && hsan_woe_tx_ch1) {
		priv->tx_regs += PIE_TX_CHANNEL_STRIDE;
		dev_info(dev, "WOE bench shares PIE TX channel 1\n");
	}
	priv->mdio = devm_platform_ioremap_resource_byname(pdev, "mdio");
	if (IS_ERR(priv->mdio))
		return PTR_ERR(priv->mdio);

	ret = devm_reset_control_bulk_get_exclusive(dev, ARRAY_SIZE(switch_resets),
						     switch_resets);
	if (ret)
		return dev_err_probe(dev, ret, "failed to get switch resets\n");
	ret = reset_control_bulk_deassert(ARRAY_SIZE(switch_resets), switch_resets);
	if (ret)
		return dev_err_probe(dev, ret, "failed to release switch resets\n");
	priv->woe_datapath_reset = switch_resets[1].rstc;

	ret = devm_clk_bulk_get_all_enabled(dev, &clks);
	if (ret < 0)
		return dev_err_probe(dev, ret, "failed to enable network clocks\n");

	if (dual) {
		ret = devm_reset_control_bulk_get_exclusive(dev, ARRAY_SIZE(lan1_resets),
							 lan1_resets);
		if (ret)
			return ret;
		ret = reset_control_bulk_deassert(ARRAY_SIZE(lan1_resets), lan1_resets);
		if (ret)
			return ret;
	}

	if (readl(priv->ports[0]->mac) == HSAN_MMIO_UNAVAILABLE ||
	    (dual && readl(priv->ports[1]->mac) == HSAN_MMIO_UNAVAILABLE))
		return dev_err_probe(dev, -EIO, "GEMAC I/O window is unavailable\n");
	if (readl(priv->mdio + MDIO_STATUS) == HSAN_MMIO_UNAVAILABLE)
		return dev_err_probe(dev, -EIO, "switch I/O window is unavailable\n");
	/* Discard the 16-byte descriptors prefetched by U-Boot. */
	pie_reset = devm_reset_control_get_exclusive(dev, "pie");
	if (IS_ERR(pie_reset))
		return dev_err_probe(dev, PTR_ERR(pie_reset), "failed to get PIE reset\n");
	ret = reset_control_assert(pie_reset);
	if (ret)
		return ret;
	udelay(20);
	ret = reset_control_deassert(pie_reset);
	if (ret)
		return ret;

	ret = hsan_init_switch(pdev, priv);
	if (ret)
		return ret;

	ret = dma_set_mask_and_coherent(dev, DMA_BIT_MASK(32));
	if (ret)
		return ret;
	priv->tx_ring = dmam_alloc_coherent(dev, PIE_RING_COUNT * sizeof(*priv->tx_ring),
					    &priv->tx_dma, GFP_KERNEL);
	priv->rx_ring = dmam_alloc_coherent(dev, PIE_RING_COUNT * sizeof(*priv->rx_ring),
					    &priv->rx_dma, GFP_KERNEL);
	priv->tx_buf = dmam_alloc_coherent(dev, PIE_RING_COUNT * PIE_BUFFER_SIZE,
					   &priv->tx_buf_dma, GFP_KERNEL);
	priv->rx_buf = dmam_alloc_coherent(dev, PIE_RING_COUNT * priv->rx_stride,
					   &priv->rx_buf_dma, GFP_KERNEL);
	if (!priv->tx_ring || !priv->rx_ring || !priv->tx_buf || !priv->rx_buf)
		return -ENOMEM;

	ret = hsan_register_mdio(priv, dev);
	if (ret)
		return dev_err_probe(dev, ret, "failed to register MDIO0\n");
	ret = hsan_connect_port(dev, priv->ports[0]);
	if (ret)
		return dev_err_probe(dev, ret, "failed to attach LAN2 PHY\n");

	lan2 = priv->ports[0]->ndev;
	if (of_get_ethdev_address(dev->of_node, lan2))
		eth_hw_addr_random(lan2);
	netif_napi_add(lan2, &priv->napi, hsan_poll);
	ret = devm_add_action_or_reset(dev, hsan_delete_napi, priv);
	if (ret)
		return ret;
	if (dual) {
		ret = hsan_connect_port(dev, priv->ports[1]);
		if (ret)
			return dev_err_probe(dev, ret, "failed to attach LAN1 PHY\n");
		lan1 = priv->ports[1]->ndev;
		ether_addr_copy(address, lan2->dev_addr);
		address[0] |= 0x02;
		address[5] ^= 0x01;
		eth_hw_addr_set(lan1, address);
		ret = devm_register_netdev(dev, lan1);
		if (ret)
			return ret;
	}
	ret = devm_register_netdev(dev, lan2);
	if (ret)
		return ret;
	if (hsan_woe_bench) {
		mutex_lock(&hsan_woe_pie_lock);
		if (!hsan_woe_pie) {
			platform_set_drvdata(pdev, priv);
			hsan_woe_pie = pdev;
		} else {
			ret = -EBUSY;
		}
		mutex_unlock(&hsan_woe_pie_lock);
		return ret;
	}
	hsan_stage1_debugfs_init(pdev, priv);
	return 0;
}

static void hsan_remove(struct platform_device *pdev)
{
	mutex_lock(&hsan_woe_pie_lock);
	if (hsan_woe_pie == pdev) {
		hsan_woe_clear_rx(platform_get_drvdata(pdev), NULL);
		hsan_woe_pie = NULL;
	}
	mutex_unlock(&hsan_woe_pie_lock);
	/* Published FAM DMA can still be in use until board reset. */
}

static const struct of_device_id hsan_pie_of_match[] = {
	{ .compatible = "hisilicon,hsan-hbmb-pie-v300" },
	{ }
};

static struct platform_driver hsan_pie_driver = {
	.probe = hsan_probe,
	.remove = hsan_remove,
	.driver = {
		.name = "hsan-pie",
		.of_match_table = hsan_pie_of_match,
		.suppress_bind_attrs = true,
	},
};
builtin_platform_driver(hsan_pie_driver);
