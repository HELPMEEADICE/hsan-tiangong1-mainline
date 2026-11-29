// SPDX-License-Identifier: GPL-2.0-only
/*
 * Tiangong1 HBMB GEMAC front end for the PIE v300 CPU DMA rings.
 * Restore the switch CPU path and use the PHY firmware loaded by U-Boot.
 */
#include <linux/bitfield.h>
#include <linux/clk.h>
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/etherdevice.h>
#include <linux/ethtool.h>
#include <linux/hrtimer.h>
#include <linux/io.h>
#include <linux/io-64-nonatomic-lo-hi.h>
#include <linux/if_vlan.h>
#include <linux/iopoll.h>
#include <linux/of.h>
#include <linux/of_address.h>
#include <linux/of_mdio.h>
#include <linux/of_net.h>
#include <linux/platform_device.h>
#include <linux/reset.h>
#include <linux/sizes.h>
#include <linux/unaligned.h>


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

#define PIE_RX_IRQ(c)		(0x300 + 4 * (c))
#define PIE_RX_MASK(c)		(0x400 + 4 * (c))
#define PIE_CONFIG		0x1000
#define PIE_TX_RING		0x2000
#define PIE_TX_DEPTH		0x2004
#define PIE_TX_WRITE		0x2008
#define PIE_TX_READ		0x200c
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
#define PIE_RX_PREFIX_BYTES	16
#define PIE_RX_SOURCE_PORT	GENMASK(15, 11)
#define HBMB_LAN2		10
#define HBMB_LAN1		11
#define HBMB_PORTS		2
#define PIE_POLL_NS		125000

struct hsan_pie_desc {
	__le32 words[8];
};

static_assert(sizeof(struct hsan_pie_desc) == 32);

struct hsan_pie;

struct hsan_port {
	struct hsan_pie *pie;
	struct net_device *ndev;
	void __iomem *mac;
	struct rtnl_link_stats64 stats;
	u32 number;
	bool running;
};

struct hsan_tx_slot {
	struct hsan_port *port;
	unsigned int len;
};

struct hsan_pie {
	struct hsan_port *ports[HBMB_PORTS];
	void __iomem *pie;
	void __iomem *mdio;
	struct hsan_pie_desc *tx_ring;
	struct hsan_pie_desc *rx_ring;
	dma_addr_t tx_dma;
	dma_addr_t rx_dma;
	u8 *tx_buf;
	u8 *rx_buf;
	dma_addr_t tx_buf_dma;
	dma_addr_t rx_buf_dma;
	struct napi_struct napi;
	struct hrtimer timer;
	spinlock_t lock;
	unsigned int tx_head;
	unsigned int tx_tail;
	unsigned int rx_head;
	unsigned int users;
	struct hsan_tx_slot tx[PIE_RING_COUNT];
	u64 tx_wraps;
	u64 rx_wraps;
	u64 bad_desc;
	u64 unknown_port;
	u64 inactive_port;
	unsigned int tx_peak;
	unsigned int rx_peak;
	bool initialized;
};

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

static void hsan_rx_arm(struct hsan_pie *priv, unsigned int slot)
{
	struct hsan_pie_desc *desc = &priv->rx_ring[slot];

	memset(desc, 0, sizeof(*desc));
	desc->words[1] = cpu_to_le32(priv->rx_buf_dma + slot * PIE_BUFFER_SIZE);
	dma_wmb();
	WRITE_ONCE(desc->words[0], cpu_to_le32(PIE_DESC_OWN));
}

static void hsan_rx_prefix(struct sk_buff *skb, const struct hsan_pie_desc *desc)
{
	u8 *header = skb_put(skb, PIE_RX_PREFIX_BYTES);

	/* The first two 64-bit groups of frame data are stored high word first. */
	put_unaligned_be32(le32_to_cpu(desc->words[5]), header);
	put_unaligned_be32(le32_to_cpu(desc->words[4]), header + 4);
	put_unaligned_be32(le32_to_cpu(desc->words[7]), header + 8);
	put_unaligned_be32(le32_to_cpu(desc->words[6]), header + 12);
}

static int hsan_rx_poll(struct hsan_pie *priv, int budget)
{
	void __iomem *pie = priv->pie;
	unsigned int producer = readl(pie + PIE_RX_READ) & PIE_RING_MASK;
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
		bool bad_length, bad_desc;

		if (status & PIE_DESC_OWN)
			break;
		dma_rmb();
		dma_len = status & 0xffff;
		length = dma_len + PIE_RX_PREFIX_BYTES;
		source = FIELD_GET(PIE_RX_SOURCE_PORT, le32_to_cpu(desc->words[2]));
		if (source == HBMB_LAN1 || source == HBMB_LAN2)
			port = priv->ports[source - HBMB_LAN2];

		bad_length = !dma_len || length > ETH_FRAME_LEN + VLAN_HLEN;
		bad_desc = bad_length ||
			   le32_to_cpu(desc->words[1]) != priv->rx_buf_dma + slot * PIE_BUFFER_SIZE ||
			   (status & (PIE_TX_SOF | PIE_TX_EOF)) != (PIE_TX_SOF | PIE_TX_EOF);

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
				hsan_rx_prefix(skb, desc);
				skb_put_data(skb, priv->rx_buf + slot * PIE_BUFFER_SIZE, dma_len);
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

		priv->rx_head = (slot + 1) & PIE_RING_MASK;
		if (!priv->rx_head)
			priv->rx_wraps++;
		spin_unlock(&priv->lock);
		hsan_rx_arm(priv, slot);
		dma_wmb();
		writel((priv->rx_head << 16) | slot, pie + PIE_RX_WRITE);
		if (skb)
			napi_gro_receive(&priv->napi, skb);
		done++;
	}

	return done;
}

/* The hardware read index advances after consuming the TX descriptor. */
static void hsan_tx_complete(struct hsan_pie *priv)
{
	unsigned int head = readl(priv->pie + PIE_TX_READ) & PIE_RING_MASK;
	unsigned int i;

	while (priv->tx_tail != head && priv->tx_tail != priv->tx_head) {
		struct hsan_tx_slot *slot = &priv->tx[priv->tx_tail];

		slot->port->stats.tx_packets++;
		slot->port->stats.tx_bytes += slot->len;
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
	dma_wmb();
	desc->words[0] = cpu_to_le32(len | PIE_DESC_OWN | PIE_TX_SOF |
				     PIE_TX_EOF | PIE_TX_SPEC);
	priv->tx[slot] = (struct hsan_tx_slot){ .port = port, .len = len };
	if (!next)
		priv->tx_wraps++;
	priv->tx_peak = max(priv->tx_peak, (next - priv->tx_tail) & PIE_RING_MASK);
	priv->tx_head = next;
	dma_wmb();
	writel(next, priv->pie + PIE_TX_WRITE);
	if (((next + 1) & PIE_RING_MASK) == priv->tx_tail)
		netif_stop_queue(ndev);
	spin_unlock(&priv->lock);
	dev_consume_skb_any(skb);
	return NETDEV_TX_OK;
}

static int hsan_start_rings(struct hsan_pie *priv, struct net_device *ndev)
{
	void __iomem *pie = priv->pie;
	unsigned int i, first, last;
	u32 value;

	value = readl(pie + PIE_TX_WRITE) & PIE_RING_MASK;
	first = readl(pie + PIE_TX_READ) & PIE_RING_MASK;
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
			writel(i ? 3 : 1, pie + 0x3210 + 4 * i);
			writel(8, pie + 0x3310 + 4 * i);
			writel(2, pie + 0x3290 + 4 * i);
		}
		writel(125, pie + PIE_RX_TIMER);
		writel(0, pie + PIE_RX_TIMESTAMP);
		writel((readl(pie + PIE_CONFIG) & ~0x1c1) | 0x1c0,
		       pie + PIE_CONFIG);
		writel(readl(pie + PIE_TX_CONFIG) & ~BIT(22), pie + PIE_TX_CONFIG);
		writel(0, pie + PIE_RX_FORMAT);
		writel(0, pie + PIE_RX_GRO_ENABLE);

		priv->initialized = true;
	}

	memset(priv->tx_ring, 0, PIE_RING_COUNT * sizeof(*priv->tx_ring));
	for (i = 0; i < PIE_RING_COUNT; i++)
		hsan_rx_arm(priv, i);

	priv->tx_head = first;
	priv->tx_tail = first;
	priv->rx_head = readl(pie + PIE_RX_READ) & PIE_RING_MASK;
	last = (priv->rx_head - 1) & PIE_RING_MASK;
	dma_wmb();
	writel(priv->tx_dma, pie + PIE_TX_RING);
	writel(PIE_RING_ORDER, pie + PIE_TX_DEPTH);
	writel(first, pie + PIE_TX_WRITE);
	writel(priv->rx_dma, pie + PIE_RX_RING);
	writel(PIE_RING_ORDER, pie + PIE_RX_DEPTH);
	writel(PIE_BUFFER_SIZE >> 7, pie + PIE_RX_SIZE);
	writel((priv->rx_head << 16) | last, pie + PIE_RX_WRITE);
	writel((value & ~PIE_RX_ACTIVE) | PIE_RX_SINGLE | PIE_RX_ACTIVE,
	       pie + PIE_RX_CONTROL);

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
	return 0;
}

static int hsan_stop(struct net_device *ndev)
{
	struct hsan_port *port = netdev_priv(ndev);
	struct hsan_pie *priv = port->pie;
	void __iomem *pie = priv->pie;
	u32 value;

	spin_lock_bh(&priv->lock);
	port->running = false;
	spin_unlock_bh(&priv->lock);
	netif_tx_disable(ndev);

	if (!--priv->users) {
		hrtimer_cancel(&priv->timer);
		napi_disable(&priv->napi);
		if (readl_poll_timeout(pie + PIE_TX_READ, value,
				       (value & PIE_RING_MASK) == priv->tx_head, 20, 20000))
			netdev_warn(ndev, "PIE TX ring did not drain\n");
		spin_lock_bh(&priv->lock);
		hsan_tx_complete(priv);
		spin_unlock_bh(&priv->lock);
		writel(readl(pie + PIE_RX_CONTROL) & ~PIE_RX_ACTIVE, pie + PIE_RX_CONTROL);
		readl(pie + PIE_RX_CONTROL);
	}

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
	spin_unlock_bh(&priv->lock);

	for (i = 0; i < ARRAY_SIZE(hsan_mac_counters); i++)
		*data++ = lo_hi_readq(port->mac + hsan_mac_counters[i].offset);
}

static const struct net_device_ops hsan_netdev_ops = {
	.ndo_open		= hsan_open,
	.ndo_stop		= hsan_stop,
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

static int hsan_eqm_write(void __iomem *eqm, u32 table, u32 index,
			   const u32 *words)
{
	static const u16 offsets[] = { 0x5c, 0x60, 0x64, 0x68, 0x70, 0x100 };
	unsigned int i;
	u32 value;
	int ret;

	for (i = 0; i < ARRAY_SIZE(offsets); i++)
		writel(words[i], eqm + offsets[i]);

	writel(TABLE_WRITE | FIELD_PREP(DP_TABLE_ID, table) | index,
	       eqm + DP_CMD);
	ret = readl_poll_timeout(eqm + DP_CMD, value, !(value & TABLE_BUSY),
				 1, 1000);
	if (ret)
		return ret;
	return value & TABLE_ERROR ? -EIO : 0;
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

	ret = hsan_eqm_write(eqm, 19, 0, limits);
	if (ret)
		return ret;
	ret = hsan_eqm_write(eqm, 17, 0, pools);
	if (ret)
		return ret;
	for (i = 0; i < 8; i++) {
		ret = hsan_eqm_write(eqm, 16, i, qos);
		if (ret)
			return ret;
	}

	for (i = 0; i < ARRAY_SIZE(ports); i++) {
		port = ports[i];
		if (port == HBMB_LAN1 && !priv->ports[1])
			continue;
		row[0] = 8 * port;
		ret = hsan_eqm_write(eqm, 32, port, row);
		if (ret)
			return ret;
		for (j = 0; j < 8; j++) {
			index = 8 * port + j + 1;
			row[0] = 0x42000 | (j << 14) | port;
			ret = hsan_eqm_write(eqm, 34, index, row);
			if (ret)
				return ret;
			row[0] = 63 << 16;
			ret = hsan_eqm_write(eqm, 35, index, row);
			if (ret)
				return ret;
		}
	}
	return 0;
}

static int hsan_ifc_write(void __iomem *ifc, unsigned int entry, u32 port_mask)
{
	u32 value;
	int ret;

	writel(0, ifc + 0x138);
	writel(0, ifc + 0x13c);
	writel(0, ifc + 0x140);
	writel(port_mask << 16, ifc + 0x144);
	writel(0x30800 | entry, ifc + 0x148);
	writel(0, ifc + 0x14c);
	writel(0, ifc + 0x154);
	value = readl(ifc + IFC_CMD);
	writel((value & 0x3ffffe00) | TABLE_WRITE | entry, ifc + IFC_CMD);
	ret = readl_poll_timeout(ifc + IFC_CMD, value, !(value & TABLE_BUSY),
				 1, 1000);
	if (ret)
		return ret;
	return value & TABLE_ERROR ? -EIO : 0;
}

/* Each v300 ingress lookup has two 128-bit halves. */
static void hsan_ifc_write_lookup(void __iomem *entry, u32 first_word)
{
	writel(0, entry + 12);
	writel(0, entry + 8);
	writel(0, entry + 4);
	writel(first_word, entry);
	writel(0, entry + 28);
	writel(0, entry + 24);
	writel(0, entry + 20);
	writel(0, entry + 16);
}

static int hsan_init_switch(struct platform_device *pdev, struct hsan_pie *priv)
{
	struct device *dev = &pdev->dev;
	struct device_node *queues;
	void __iomem *eqm, *dp, *fam, *ifc, *opp, *eps;
	struct resource mem;
	unsigned int i, port;
	unsigned long port_mask = BIT(DP_CPU_PORT) | BIT(HBMB_LAN2);
	u32 value;
	int ret;

	if (priv->ports[1])
		port_mask |= BIT(HBMB_LAN1);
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
	opp = devm_platform_ioremap_resource_byname(pdev, "opp");
	if (IS_ERR(opp))
		return PTR_ERR(opp);

	queues = of_parse_phandle(dev->of_node, "memory-region", 0);
	if (!queues)
		return -ENODEV;
	ret = of_address_to_resource(queues, 0, &mem);
	of_node_put(queues);
	if (ret)
		return ret;
	if (resource_size(&mem) < SZ_32M || mem.start & (SZ_1M - 1))
		return -EINVAL;

	writel(readl(dp + 0x1c) | BIT(16), dp + 0x1c);
	writel(mem.start & GENMASK(30, 0), dp + 0x28);
	writel(0x2000, fam + 0x504);
	writel(0, fam + 0x50c);
	writel(readl(fam + 0x508) + 8128, eqm + 0xa4);
	writel(1, fam + 0x510);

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
	hsan_ifc_write_lookup(ifc + 0x50000, 0x00100800);
	value = (port_mask << 16) | 0x1000;
	hsan_ifc_write_lookup(ifc + 0x50020, value);
	if (readl(ifc + 0x50020) != value)
		dev_warn(dev, "switch ingress lookup SRAM did not retain its value\n");
	for_each_set_bit(port, &port_mask, 16)
		for (i = 0; i < 8; i++)
			writel(0x100 | (8 * port + i + 1),
			       opp + 0x42800 + 32 * port + 4 * i);
	return 0;
}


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
	priv->rx_buf = dmam_alloc_coherent(dev, PIE_RING_COUNT * PIE_BUFFER_SIZE,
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
	return devm_register_netdev(dev, lan2);
}

static const struct of_device_id hsan_pie_of_match[] = {
	{ .compatible = "hisilicon,hsan-hbmb-pie-v300" },
	{ }
};

static struct platform_driver hsan_pie_driver = {
	.probe = hsan_probe,
	.driver = {
		.name = "hsan-pie",
		.of_match_table = hsan_pie_of_match,
		.suppress_bind_attrs = true,
	},
};
builtin_platform_driver(hsan_pie_driver);
