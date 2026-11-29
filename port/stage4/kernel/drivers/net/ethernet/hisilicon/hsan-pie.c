// SPDX-License-Identifier: GPL-2.0-only
/*
 * Tiangong1 HBMB GEMAC2 front end for the PIE v300 CPU DMA rings.
 * Restore the switch CPU path and use the PHY firmware loaded by U-Boot.
 */
#include <linux/bitfield.h>
#include <linux/clk.h>
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/etherdevice.h>
#include <linux/ethtool.h>
#include <linux/io.h>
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
#include <linux/workqueue.h>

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
#define PIE_RING_ORDER		3
#define PIE_RING_COUNT		(1U << PIE_RING_ORDER)
#define PIE_RING_MASK		(PIE_RING_COUNT - 1)
#define PIE_BUFFER_SIZE		2048
#define PIE_RX_PREFIX_BYTES	16
#define PIE_RX_SOURCE_PORT	GENMASK(15, 11)
#define HBMB_PORT		10
#define HBMB_PHY		3

struct hsan_pie_desc {
	__le32 words[8];
};

static_assert(sizeof(struct hsan_pie_desc) == 32);

struct hsan_pie {
	struct net_device *ndev;
	void __iomem *pie;
	void __iomem *mac;
	void __iomem *mdio;
	struct hsan_pie_desc *tx_ring;
	struct hsan_pie_desc *rx_ring;
	dma_addr_t tx_dma;
	dma_addr_t rx_dma;
	u8 *tx_buf;
	u8 *rx_buf;
	dma_addr_t tx_buf_dma;
	dma_addr_t rx_buf_dma;
	struct delayed_work poll;
	spinlock_t lock;
	struct rtnl_link_stats64 stats;
	unsigned int tx_head;
	unsigned int tx_tail;
	unsigned int rx_head;
	unsigned int tx_len[PIE_RING_COUNT];
	u32 port;
	bool running;
	bool first_rx;
	bool first_tx;
	bool initialized;
};

static int hsan_mdio_access(struct mii_bus *bus, int addr, int reg,
			    u16 data, bool write)
{
	struct hsan_pie *priv = bus->priv;
	void __iomem *mdio = priv->mdio;
	u32 value;
	int ret;

	if (addr != HBMB_PHY || reg < 0 || reg > 31)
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
	struct hsan_pie *priv = netdev_priv(ndev);
	struct phy_device *phy = ndev->phydev;
	u32 mode;

	if (!phy->link) {
		writel(0, priv->mac + MAC_ENABLE);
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
	writel(1, priv->mac + MAC_MODE_CHANGE);
	writel(mode, priv->mac + MAC_MODE);
	writel(0, priv->mac + MAC_MODE_CHANGE);
	writel(1, priv->mac + MAC_ENABLE);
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

static void hsan_rx_poll(struct hsan_pie *priv)
{
	struct net_device *ndev = priv->ndev;
	void __iomem *pie = priv->pie;
	unsigned int pending = PIE_RING_COUNT;
	unsigned int producer;
	unsigned int slot;

	producer = readl(pie + PIE_RX_READ) & PIE_RING_MASK;
	while (priv->rx_head != producer && pending--) {
		struct hsan_pie_desc *desc = &priv->rx_ring[priv->rx_head];
		u32 status = le32_to_cpu(READ_ONCE(desc->words[0]));
		struct sk_buff *skb = NULL;
		unsigned int dma_len, length, port;
		bool bad_length;
		u32 buffer;

		if (status & PIE_DESC_OWN)
			break;
		dma_rmb();
		slot = priv->rx_head;
		dma_len = status & 0xffff;
		length = dma_len + PIE_RX_PREFIX_BYTES;
		buffer = le32_to_cpu(desc->words[1]);
		port = FIELD_GET(PIE_RX_SOURCE_PORT, le32_to_cpu(desc->words[2]));
		bad_length = !dma_len || length > ETH_FRAME_LEN + VLAN_HLEN;
		if (port == priv->port && !bad_length &&
		    buffer == priv->rx_buf_dma + slot * PIE_BUFFER_SIZE &&
		    (status & (PIE_TX_SOF | PIE_TX_EOF)) == (PIE_TX_SOF | PIE_TX_EOF)) {
			skb = netdev_alloc_skb_ip_align(ndev, length);
			if (skb) {
				hsan_rx_prefix(skb, desc);
				skb_put_data(skb, priv->rx_buf + slot * PIE_BUFFER_SIZE,
					     dma_len);
				skb->protocol = eth_type_trans(skb, ndev);
				if (!priv->first_rx) {
					netdev_info(ndev, "RX DMA slot %u port %u len %u (%u prefix + %u buffer)\n",
						    slot, port, length, PIE_RX_PREFIX_BYTES, dma_len);
					priv->first_rx = true;
				}
				netif_rx(skb);
			}
		}

		spin_lock_bh(&priv->lock);
		if (skb) {
			priv->stats.rx_packets++;
			priv->stats.rx_bytes += length;
		} else {
			priv->stats.rx_dropped++;
			if (bad_length)
				priv->stats.rx_length_errors++;
		}
		spin_unlock_bh(&priv->lock);

		priv->rx_head = (slot + 1) & PIE_RING_MASK;
		hsan_rx_arm(priv, slot);
		dma_wmb();
		writel((priv->rx_head << 16) | slot, pie + PIE_RX_WRITE);
	}
}

/* The hardware read index advances after consuming the TX descriptor. */
static void hsan_tx_complete(struct hsan_pie *priv)
{
	unsigned int head = readl(priv->pie + PIE_TX_READ) & PIE_RING_MASK;

	while (priv->tx_tail != head && priv->tx_tail != priv->tx_head) {
		priv->stats.tx_packets++;
		priv->stats.tx_bytes += priv->tx_len[priv->tx_tail];
		priv->tx_tail = (priv->tx_tail + 1) & PIE_RING_MASK;
	}
}

static void hsan_poll(struct work_struct *work)
{
	struct hsan_pie *priv = container_of(to_delayed_work(work),
					     struct hsan_pie, poll);

	hsan_rx_poll(priv);
	spin_lock_bh(&priv->lock);
	hsan_tx_complete(priv);
	if (priv->running) {
		if (netif_queue_stopped(priv->ndev) &&
		    ((priv->tx_head + 1) & PIE_RING_MASK) != priv->tx_tail)
			netif_wake_queue(priv->ndev);
		schedule_delayed_work(&priv->poll, 1);
	}
	spin_unlock_bh(&priv->lock);
}

static netdev_tx_t hsan_start_xmit(struct sk_buff *skb, struct net_device *ndev)
{
	struct hsan_pie *priv = netdev_priv(ndev);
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
		priv->stats.tx_dropped++;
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
	desc->words[3] = cpu_to_le32(PIE_TX_PORT_MAP | BIT(priv->port + 10));
	desc->words[4] = cpu_to_le32(PIE_TX_PORT_VALID);
	dma_wmb();
	desc->words[0] = cpu_to_le32(len | PIE_DESC_OWN | PIE_TX_SOF |
				     PIE_TX_EOF | PIE_TX_SPEC);
	priv->tx_len[slot] = len;
	priv->tx_head = next;
	dma_wmb();
	writel(next, priv->pie + PIE_TX_WRITE);
	if (!priv->first_tx) {
		netdev_info(ndev, "first TX DMA slot %u port %u len %u desc %08x %08x %08x %08x\n",
			    slot, priv->port, len, le32_to_cpu(desc->words[0]),
			    le32_to_cpu(desc->words[1]), le32_to_cpu(desc->words[2]),
			    le32_to_cpu(desc->words[3]));
		priv->first_tx = true;
	}
	if (((next + 1) & PIE_RING_MASK) == priv->tx_tail)
		netif_stop_queue(ndev);
	spin_unlock(&priv->lock);
	dev_consume_skb_any(skb);
	return NETDEV_TX_OK;
}

static int hsan_open(struct net_device *ndev)
{
	struct hsan_pie *priv = netdev_priv(ndev);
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

	writel(0, priv->mac + MAC_ENABLE);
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

	netdev_info(ndev, "PIE port %u desc %zu bytes tx %pad rx %pad, indices tx %u rx %u, mode %08x\n",
		    priv->port, sizeof(*priv->tx_ring), &priv->tx_dma,
		    &priv->rx_dma, first, priv->rx_head, readl(pie + PIE_CONFIG));
	netif_carrier_off(ndev);
	priv->running = true;
	schedule_delayed_work(&priv->poll, 1);
	phy_start(ndev->phydev);
	netif_start_queue(ndev);
	return 0;
}

static int hsan_stop(struct net_device *ndev)
{
	struct hsan_pie *priv = netdev_priv(ndev);
	void __iomem *pie = priv->pie;
	u32 value;

	netif_tx_disable(ndev);
	spin_lock_bh(&priv->lock);
	priv->running = false;
	spin_unlock_bh(&priv->lock);
	cancel_delayed_work_sync(&priv->poll);
	if (readl_poll_timeout(pie + PIE_TX_READ, value,
			       (value & PIE_RING_MASK) == priv->tx_head, 20, 20000))
		netdev_warn(ndev, "PIE TX ring did not drain\n");
	spin_lock_bh(&priv->lock);
	hsan_tx_complete(priv);
	spin_unlock_bh(&priv->lock);
	phy_stop(ndev->phydev);
	writel(0, priv->mac + MAC_ENABLE);
	writel(readl(pie + PIE_RX_CONTROL) & ~PIE_RX_ACTIVE,
	       pie + PIE_RX_CONTROL);
	readl(pie + PIE_RX_CONTROL);
	return 0;
}

static void hsan_get_stats(struct net_device *ndev, struct rtnl_link_stats64 *stats)
{
	struct hsan_pie *priv = netdev_priv(ndev);

	spin_lock_bh(&priv->lock);
	*stats = priv->stats;
	spin_unlock_bh(&priv->lock);
}

static const struct net_device_ops hsan_netdev_ops = {
	.ndo_open		= hsan_open,
	.ndo_stop		= hsan_stop,
	.ndo_start_xmit		= hsan_start_xmit,
	.ndo_get_stats64	= hsan_get_stats,
	.ndo_set_mac_address	= eth_mac_addr,
	.ndo_validate_addr	= eth_validate_addr,
};

static const struct ethtool_ops hsan_ethtool_ops = {
	.get_link		= ethtool_op_get_link,
	.get_link_ksettings	= phy_ethtool_get_link_ksettings,
};

static void hsan_phy_disconnect(void *data)
{
	phy_disconnect(data);
}

static int hsan_register_phy(struct hsan_pie *priv, struct device *dev)
{
	struct device_node *bus_np, *phy_np;
	struct phy_device *phy;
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
	if (ret)
		return ret;

	phy_np = of_parse_phandle(dev->of_node, "phy-handle", 0);
	if (!phy_np)
		return -ENODEV;
	phy = of_phy_connect(priv->ndev, phy_np, hsan_adjust_link, 0,
			     PHY_INTERFACE_MODE_GMII);
	of_node_put(phy_np);
	if (!phy)
		return -ENODEV;
	return devm_add_action_or_reset(dev, hsan_phy_disconnect, phy);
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
	const unsigned int ports[] = { DP_CPU_PORT, priv->port };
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
	unsigned int i;
	u32 value;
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
	value = ((BIT(DP_CPU_PORT) | BIT(priv->port)) << 16) | 0x1000;
	hsan_ifc_write_lookup(ifc + 0x50020, value);
	if (readl(ifc + 0x50020) != value)
		dev_warn(dev, "switch ingress lookup SRAM did not retain its value\n");
	for (i = 0; i < 8; i++) {
		void __iomem *queue = opp + 0x42800 + 32 * priv->port + 4 * i;

		writel(0x100 | (8 * priv->port + i + 1), queue);
		queue = opp + 0x42800 + 32 * DP_CPU_PORT + 4 * i;
		writel(0x100 | (8 * DP_CPU_PORT + i + 1), queue);
	}
	return 0;
}


static int hsan_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct net_device *ndev;
	struct clk_bulk_data *clks;
	struct reset_control_bulk_data switch_resets[] = {
		{ .id = "switch-comm" },
		{ .id = "switch-datapath" },
	};
	struct reset_control *pie_reset;
	struct hsan_pie *priv;
	phy_interface_t mode;
	u32 hwver;
	int ret;

	ndev = devm_alloc_etherdev(dev, sizeof(*priv));
	if (!ndev)
		return -ENOMEM;

	priv = netdev_priv(ndev);
	priv->ndev = ndev;
	SET_NETDEV_DEV(ndev, dev);
	spin_lock_init(&priv->lock);
	INIT_DELAYED_WORK(&priv->poll, hsan_poll);

	if (of_property_read_u32(dev->of_node, "hisilicon,port", &priv->port) ||
	    priv->port != HBMB_PORT ||
	    of_property_read_u32(dev->of_node, "hisilicon,hw-version", &hwver) ||
	    hwver != 0x310 ||
	    of_get_phy_mode(dev->of_node, &mode) || mode != PHY_INTERFACE_MODE_GMII)
		return dev_err_probe(dev, -EINVAL, "expected HBMB PIE v300 port 10 GMII\n");

	priv->pie = devm_platform_ioremap_resource_byname(pdev, "pie");
	if (IS_ERR(priv->pie))
		return PTR_ERR(priv->pie);
	priv->mac = devm_platform_ioremap_resource_byname(pdev, "gemac");
	if (IS_ERR(priv->mac))
		return PTR_ERR(priv->mac);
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

	if (readl(priv->mdio + MDIO_STATUS) == 0x89abcdef)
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

	ndev->netdev_ops = &hsan_netdev_ops;
	ndev->ethtool_ops = &hsan_ethtool_ops;
	ndev->max_mtu = ETH_DATA_LEN;
	if (of_get_ethdev_address(dev->of_node, ndev))
		eth_hw_addr_random(ndev);
	netif_carrier_off(ndev);

	ret = hsan_register_phy(priv, dev);
	if (ret)
		return dev_err_probe(dev, ret, "failed to attach MDIO0 PHY 3\n");

	dev_info(dev, "MDIO0 PHY %d id %08x\n",
		    ndev->phydev->mdio.addr, ndev->phydev->phy_id);
	return devm_register_netdev(dev, ndev);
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
