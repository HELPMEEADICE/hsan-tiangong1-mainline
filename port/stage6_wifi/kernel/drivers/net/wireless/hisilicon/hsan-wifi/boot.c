// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bitops.h>
#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/etherdevice.h>
#include <linux/firmware.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of_address.h>
#include <linux/platform_device.h>
#include <linux/sizes.h>
#include <linux/unaligned.h>
#include <linux/workqueue.h>
#include <net/cfg80211.h>
#include <net/checksum.h>

#define TG1_TCM_SIZE		0xb0000
#define TG1_PACKET_SIZE		0xa0000
#define TG1_DDR_SIZE		SZ_4M
#define TG1_TCM_BUS		0x23000000
#define TG1_PACKET_BUS		0x24000000
#define TG1_DDR_BUS		0x27000000
#define TG1_DDR_WCPU		0x00800000
#define TG1_CPU_RESET		0x0a300
#define TG1_CPU_BELL		0x0a314
#define TG1_DDR_BASE		0x40108
#define TG1_TX_MAILBOX		0x40110
#define TG1_RX_MAILBOX		0x40114
#define TG1_REMAP_START		0x40250
#define TG1_REMAP_END		0x40254
#define TG1_REMAP_OFFSET	0x40284
#define TG1_PINMUX		0xb7600
#define TG1_PLAT_CUSTOM		0x9e800
#define TG1_WIFI_CUSTOM		0x9e840
#define TG1_CUSTOM_SIZE		5336
#define TG1_CALI_FILE_SIZE	8472
#define TG1_CALI_DMA_SIZE	254336
#define TG1_CALI_ANT_STRIDE	120292
#define TG1_CALI_RECORD_SIZE	184
#define TG1_CALI_RECORDS	23
#define TG1_RING_COUNT		3
#define TG1_RING_SLOTS		32
#define TG1_RING_MAX_FRAME	4096

#define TG1_MAILBOX_RX		BIT(11)
#define TG1_MAILBOX_HEARTBEAT	BIT(1)
#define TG1_MAILBOX_TX_DONE	BIT(12)
#define TG1_MAILBOX_RX_DONE	BIT(15)
#define TG1_MAILBOX_TX		BIT(14)
#define TG1_HCC_INIT_RSP	1
#define TG1_HCC_CONFIG_REQ	3
#define TG1_HCC_CONFIG_RSP	4
#define TG1_HCC_ALG_REQ		4
#define TG1_HCC_TX_MGMT		8
#define TG1_HCC_ADD_STA		9
#define TG1_HCC_DEL_STA		13
#define TG1_HCC_PLATFORM	4
#define TG1_HCC_READY		1
#define TG1_HCC_HEADER		12
#define TG1_HCC_RADIO_READY	52
#define TG1_HCC_HOST_READY	59
#define TG1_HCC_RX_MGMT		14
#define TG1_HCC_SCAN_REQ	17
#define TG1_HCC_SCAN_BSS	16
#define TG1_HCC_SCAN_DONE	17
#define TG1_CFG_STA_ADDRESS	0
#define TG1_CFG_BSS_TYPE	4
#define TG1_CFG_SSID		5
#define TG1_CFG_ADD_VAP		100
#define TG1_CFG_START_VAP	101
#define TG1_CFG_DEL_VAP		102
#define TG1_CFG_DOWN_VAP	103
#define TG1_CFG_VAP_STATE	115
#define TG1_CFG_ADD_KEY		120
#define TG1_CFG_DEFAULT_KEY	121
#define TG1_CFG_DEL_KEY		122
#define TG1_CFG_EQUIPMENT	257
#define TG1_CFG_CHANNEL		292
#define TG1_CFG_BEACON		295
#define TG1_CFG_MGMT_TX_STATUS	499
#define TG1_CFG_PEER_TX_STATUS	511
#define TG1_CFG_BEACON_RATE	657
#define TG1_CFG_VAP		64
#define TG1_CFG_GET_KO_VERSION	709
#define TG1_CFG_HOST_TX_QUEUE	800
#define TG1_CFG_STA_STATE	2002
#define TG1_CFG_STA_RATES	2005
#define TG1_PROTOCOL_11G	4
#define TG1_PROTOCOL_HE		10
#define TG1_HE_MCS_1SS_0_7	0xfffc
#define TG1_STA_VAP		1
#define TG1_AP_VAP		2
#define TG1_RX_METADATA		48
#define TG1_TX_METADATA		48
#define TG1_TX_QUEUE_LIMIT	64
#define TG1_DATA_TX_TIMEOUT_MS	40
#define TG1_DATA_TX_SPACING_MS	20
#define TG1_BSS_TRAILER		20
#define TG1_SCAN_CHANNELS	43
#define TG1_MAX_STATIONS	32
#define TG1_FIRST_STATION	32
#define TG1_FIRST_LINK_STATION	160
#define TG1_EQUIPMENT_LEN	272
#define TG1_BEACON_RSN_LEN	64
#define TG1_BEACON_MAX_LEN	856
#define TG1_BEACON_TEST_LEN	192
#define TG1_RPU_BASE		0x56000
#define TG1_MAC_BAND_STRIDE	0x10000
#define TG1_RPU_BUFFER_LENGTH	92
#define TG1_RPU_COMPLETION_BASE	224
#define TG1_RPU_COMPLETION_SIZE	240
#define TG1_RPU_COMPLETION_READ	264
#define TG1_RPU_COMPLETION_MODE	284
#define TG1_RPU_COMPLETION_WRITE 3080
#define TG1_RX_COMPLETIONS	4095
#define TG1_RX_DESC_SIZE	40
#define TG1_RX_NORMAL_LENGTH	1596
#define TG1_RX_SMALL_LENGTH	176
#define TG1_RX_RING_PHASE	BIT(15)
#define TG1_RX_RING_INDEX	GENMASK(14, 0)
#define TG1_MAC_COMMON_BASE	0x43000
#define TG1_TX_TABLE_BASE_LO	116
#define TG1_TX_TABLE_BASE_HI	120
#define TG1_TX_TABLE_CELL_SIZE	32
#define TG1_TX_TID_COUNT	8
#define TG1_HOST_TX_QUEUE_SIZE	10416

struct tg1_rx_pool {
	__le64 *entries;
	dma_addr_t entries_dma;
	u8 *buffers;
	dma_addr_t buffers_dma;
	u16 cursor;
};

struct tg1_rx_queue {
	void __iomem *rpu;
	struct tg1_rx_pool pools[2];
	__le64 *completion;
	dma_addr_t completion_dma;
	u16 cursor;
};

struct tg1_desc {
	__le64 source;
	__le64 destination;
	__le32 length;
	__le32 count;
};

struct tg1_ring {
	__le64 descriptors;
	__le64 reserved;
	__le32 posted;
	__le32 consumed;
	__le32 copied;
	__le32 supplied;
};

struct tg1_plat_custom {
	u8 options[44];
	__le32 host_ddr_base;
	u8 reserved[8];
	__le64 ring_table;
};

struct tg1_station {
	u8 address[ETH_ALEN];
	u16 id;
	u32 flags;
	bool pairwise_key;
	unsigned long associated_at;
};

struct tg1_mgmt_tx_report {
	struct list_head list;
	u64 cookie;
	size_t len;
	bool ack;
	u8 data[];
};

struct tg1_wifi {
	struct device *dev;
	void __iomem *tcm_load;
	void __iomem *tcm;
	void __iomem *packet;
	void __iomem *ddr;
	void __iomem *ddr_acp;
	void __iomem *peri;
	void __iomem *host_irq;
	void __iomem *chip_id;
	void __iomem *chip_config;
	phys_addr_t ddr_pa;
	struct tg1_ring *rings;
	dma_addr_t rings_dma;
	struct tg1_desc *desc;
	dma_addr_t desc_dma;
	__le64 *table;
	dma_addr_t table_dma;
	u8 *rx;
	u8 *tx;
	dma_addr_t tx_dma;
	u8 *calibration;
	dma_addr_t cal_dma;
	u32 pending;
	bool mailbox_busy;
	bool running;
	struct mutex state_lock;
	struct mutex mailbox_lock;
	struct completion traffic;
	struct completion report;
	struct completion cal_done;
	struct completion tx_done;
	struct completion mgmt_done;
	struct completion factory_done;
	struct completion scan_done;
	u32 heartbeat_count;
	u32 scan_bss;
	u32 mgmt_status;
	u32 factory_status;
	u32 tx_table_addr;
	void *tx_sched_table;
	dma_addr_t tx_sched_dma;
	u16 factory_id;
	u64 mgmt_cookie;
	u8 mgmt_id;
	u8 scan_status;
	u8 address[ETH_ALEN];
	bool cal_accepted;
	bool host_ready;
	bool scan_vap;
	bool ap_vap;
	bool protected_ap;
	u8 group_keys;
	u8 group_key_index;
	struct wiphy *wiphy;
	struct wireless_dev wdev;
	struct wiphy_work scan_work;
	struct wiphy_work mgmt_report_work;
	struct list_head mgmt_reports;
	struct cfg80211_scan_request *scan_request;
	struct work_struct data_tx_work;
	struct delayed_work data_rx_work;
	struct sk_buff_head data_tx_queue;
	struct tg1_rx_queue data_rx;
	ktime_t data_tx_next;
	u16 data_seq;
	u8 data_token;
	struct cfg80211_chan_def ap_chandef;
	struct ieee80211_supported_band bands[2];
	struct ieee80211_channel channels_2g[11];
	struct ieee80211_channel channels_5g[4];
	struct tg1_station stations[TG1_MAX_STATIONS];
	u8 beacon[284];
	int irq_rx;
	int irq_ack;
};

static_assert(sizeof(struct tg1_desc) == 24);
static_assert(sizeof(struct tg1_ring) == 32);
static_assert(sizeof(struct tg1_plat_custom) == 64);

static void tg1_report_oam(struct tg1_wifi *wifi, const u8 *data, size_t len)
{
	while (len >= 21 && data[0] == 0x7e) {
		u16 size = get_unaligned_le16(data + 4);
		u16 file = get_unaligned_le16(data + 12);
		u16 line = get_unaligned_le16(data + 14);

		if (size < 21 || size > len || data[size - 1] != 0x7e)
			return;
		if (file == 0xfa || file == 0xff || file == 0x155 || file == 0x15b ||
		    file == 0x16a || file == 0x3b7)
			dev_info_ratelimited(wifi->dev, "WCPU OAM file %#x line %u args %*ph\n",
					     file, line, min_t(u16, size - 21, 16), data + 20);
		data += size;
		len -= size;
	}
}

static void tg1_report_bss(struct tg1_wifi *wifi, const u8 *data, size_t len)
{
	struct wiphy *wiphy = READ_ONCE(wifi->wiphy);
	struct ieee80211_mgmt *mgmt;
	struct ieee80211_channel *channel;
	struct cfg80211_bss *bss;
	enum nl80211_band band;
	u16 mpdu_len;
	int frequency;

	if (!wiphy || len < TG1_RX_METADATA + TG1_BSS_TRAILER + 36)
		return;
	if (get_unaligned_le16(data + 6) != len - TG1_RX_METADATA)
		return;
	mpdu_len = len - TG1_RX_METADATA - TG1_BSS_TRAILER;
	mgmt = (struct ieee80211_mgmt *)(data + TG1_RX_METADATA);
	if (!ieee80211_is_beacon(mgmt->frame_control) &&
	    !ieee80211_is_probe_resp(mgmt->frame_control))
		return;
	band = data[14] <= 14 ? NL80211_BAND_2GHZ : NL80211_BAND_5GHZ;
	frequency = ieee80211_channel_to_frequency(data[14], band);
	channel = ieee80211_get_channel(wiphy, frequency);
	if (!channel)
		return;
	bss = cfg80211_inform_bss_frame(wiphy, channel, mgmt, mpdu_len,
				       100 * (s8)data[TG1_RX_METADATA + mpdu_len], GFP_KERNEL);
	if (bss)
		cfg80211_put_bss(wiphy, bss);
}

static void tg1_report_mgmt(struct tg1_wifi *wifi, const u8 *data, size_t len)
{
	struct wireless_dev *wdev = &wifi->wdev;
	const u8 *frame = data + TG1_RX_METADATA;
	__le16 fc;
	u16 mpdu_len;
	int freq;

	if (!smp_load_acquire(&wifi->ap_vap) || len < TG1_RX_METADATA + 24)
		return;
	mpdu_len = get_unaligned_le16(data + 6);
	if (mpdu_len < 24 || mpdu_len > len - TG1_RX_METADATA)
		return;
	fc = cpu_to_le16(get_unaligned_le16(frame));
	if (!ieee80211_is_mgmt(fc))
		return;
	freq = wifi->ap_chandef.chan->center_freq;
	if (!ieee80211_is_beacon(fc))
		dev_info_ratelimited(wifi->dev, "WCPU AP management RX fc=%04x len=%u\n",
				     le16_to_cpu(fc), mpdu_len);
	if ((ieee80211_is_deauth(fc) || ieee80211_is_disassoc(fc)) && mpdu_len >= 26)
		dev_info_ratelimited(wifi->dev, "WCPU AP client reason %u\n",
				     get_unaligned_le16(frame + 24));
	if (ieee80211_is_beacon(fc) && mpdu_len >= 36)
		cfg80211_report_obss_beacon(wdev->wiphy, frame, mpdu_len, freq, (s8)data[39]);
	else
		cfg80211_rx_mgmt(wdev, freq, (s8)data[39], frame, mpdu_len, 0);
}

static void tg1_receive_frame(struct tg1_wifi *wifi, u32 len)
{
	const u8 *frame = wifi->rx;
	u8 type = frame[0] & 0xf;
	u16 id = get_unaligned_le16(frame + 6);

	if ((frame[1] >> 4) || get_unaligned_le16(frame + 4) != len)
		return;
	if (type == TG1_HCC_PLATFORM && id == 0) {
		tg1_report_oam(wifi, frame + TG1_HCC_HEADER, len - TG1_HCC_HEADER);
		return;
	} else if (type == TG1_HCC_PLATFORM && id == TG1_HCC_READY) {
		dev_info(wifi->dev, "WCPU HCC Ready\n");
		complete(&wifi->traffic);
	} else if (type == TG1_HCC_INIT_RSP && id == 0) {
		wifi->cal_accepted = len == TG1_HCC_RADIO_READY;
		if (wifi->cal_accepted) {
			wifi->tx_table_addr = get_unaligned_le32(frame + TG1_HCC_HEADER);
		}
		dev_info(wifi->dev, "WCPU radio init response %u B: %*ph\n",
			 len, (int)(len - TG1_HCC_HEADER), frame + TG1_HCC_HEADER);
		complete(&wifi->cal_done);
	}
	if (type == TG1_HCC_INIT_RSP && id == TG1_HCC_SCAN_BSS) {
		wifi->scan_bss++;
		tg1_report_bss(wifi, frame + TG1_HCC_HEADER, len - TG1_HCC_HEADER);
	}
	if (type == TG1_HCC_INIT_RSP && id == TG1_HCC_RX_MGMT)
		tg1_report_mgmt(wifi, frame + TG1_HCC_HEADER, len - TG1_HCC_HEADER);
	if (type == TG1_HCC_INIT_RSP && id == TG1_HCC_CONFIG_RSP && len >= 32 &&
	    (get_unaligned_le16(frame + 20) == TG1_CFG_MGMT_TX_STATUS ||
	     get_unaligned_le16(frame + 20) == TG1_CFG_PEER_TX_STATUS)) {
		u32 status = get_unaligned_le32(frame + 24);

		dev_info_ratelimited(wifi->dev, "WCPU management completion VAP %u WID %u slot %u status %u user %u\n",
				     frame[3], get_unaligned_le16(frame + 20), frame[28],
				     status, get_unaligned_le16(frame + 30));
		if (frame[3] == TG1_AP_VAP && frame[28] == READ_ONCE(wifi->mgmt_id)) {
			wifi->mgmt_status = status;
			complete(&wifi->mgmt_done);
		}
	}
	if (type == TG1_HCC_INIT_RSP && id == TG1_HCC_CONFIG_RSP &&
	    frame[3] == TG1_AP_VAP && len >= 32 &&
	    get_unaligned_le16(frame + 20) == TG1_CFG_EQUIPMENT &&
	    get_unaligned_le16(frame + 24) == READ_ONCE(wifi->factory_id)) {
		wifi->factory_status = get_unaligned_le32(frame + 28);
		complete(&wifi->factory_done);
	}
	if (type == TG1_HCC_INIT_RSP && id == TG1_HCC_CONFIG_RSP &&
	    frame[3] == TG1_AP_VAP && len >= 24)
		dev_info_ratelimited(wifi->dev, "WCPU AP config reply WID %u: %*ph\n",
				     get_unaligned_le16(frame + 20), min_t(u32, len - 24, 16), frame + 24);
	if (type == TG1_HCC_INIT_RSP && id == TG1_HCC_SCAN_DONE &&
	    len > TG1_HCC_HEADER && frame[12] != 1) {
		wifi->scan_status = frame[12];
		dev_info(wifi->dev, "WCPU scan result %u, BSS frames %u\n",
			 wifi->scan_status, wifi->scan_bss);
		complete(&wifi->scan_done);
	}
	if (len > TG1_HCC_HEADER) {
		dev_dbg(wifi->dev, "WCPU HCC type %u id %u payload %*ph\n", type, id,
			 min_t(u32, len - TG1_HCC_HEADER, 160), frame + TG1_HCC_HEADER);
		if (type == TG1_HCC_INIT_RSP && id == TG1_HCC_CONFIG_RSP && len > 28 &&
		    get_unaligned_le16(frame + 20) == TG1_CFG_GET_KO_VERSION) {
			u32 version_len = get_unaligned_le32(frame + 24);

			if (version_len && version_len <= len - 28) {
				dev_info(wifi->dev, "WCPU firmware version %.*s\n",
					 (int)version_len, frame + 28);
				complete(&wifi->report);
			}
		}
	}
}

static void __iomem *tg1_rx_window(struct tg1_wifi *wifi, u64 source, u32 len)
{
	if (source >= TG1_TCM_BUS && source - TG1_TCM_BUS <= TG1_TCM_SIZE - len)
		return wifi->tcm + (source - TG1_TCM_BUS);
	if (source >= TG1_PACKET_BUS && source - TG1_PACKET_BUS <= TG1_PACKET_SIZE - len)
		return wifi->packet + (source - TG1_PACKET_BUS);
	if (source >= TG1_DDR_BUS && source - TG1_DDR_BUS <= TG1_DDR_SIZE - len)
		return wifi->ddr_acp + (source - TG1_DDR_BUS);
	if (source >= wifi->ddr_pa && source - wifi->ddr_pa <= TG1_DDR_SIZE - len)
		return wifi->ddr + (source - wifi->ddr_pa);
	return NULL;
}

static void __iomem *tg1_fw_memory(struct tg1_wifi *wifi, u32 address, u32 len)
{
	if (address < TG1_TCM_SIZE)
		return tg1_rx_window(wifi, TG1_TCM_BUS + address, len);
	if (address >= TG1_DDR_WCPU && address - TG1_DDR_WCPU < TG1_DDR_SIZE)
		return tg1_rx_window(wifi, TG1_DDR_BUS + address - TG1_DDR_WCPU, len);
	if (address >= 0x20000000 && address - 0x20000000 < TG1_TCM_SIZE)
		return tg1_rx_window(wifi, TG1_TCM_BUS + address - 0x20000000, len);
	if (address >= 0x21000000 && address - 0x21000000 < TG1_PACKET_SIZE)
		return tg1_rx_window(wifi, TG1_PACKET_BUS + address - 0x21000000, len);
	return tg1_rx_window(wifi, address, len);
}

static int tg1_tx_table_snapshot(struct tg1_wifi *wifi)
{
	const u16 users[] = { TG1_AP_VAP - 1, TG1_FIRST_STATION, TG1_FIRST_LINK_STATION };
	void __iomem *mac = wifi->peri + TG1_MAC_COMMON_BASE;
	unsigned int i;

	if (wifi->tx_table_addr < TG1_DDR_WCPU ||
	    wifi->tx_table_addr >= TG1_DDR_WCPU + TG1_DDR_SIZE)
		return -ENODATA;
	dev_info(wifi->dev, "TX MSDU table firmware %#x MAC base %08x:%08x\n",
		 wifi->tx_table_addr, readl(mac + TG1_TX_TABLE_BASE_HI),
		 readl(mac + TG1_TX_TABLE_BASE_LO));
	for (i = 0; i < ARRAY_SIZE(users); i++) {
		u32 address = wifi->tx_table_addr + users[i] *
			      TG1_TX_TID_COUNT * TG1_TX_TABLE_CELL_SIZE;
		void __iomem *cell = tg1_fw_memory(wifi, address, TG1_TX_TABLE_CELL_SIZE);
		u8 bytes[TG1_TX_TABLE_CELL_SIZE];

		if (!cell)
			return -ERANGE;
		memcpy_fromio(bytes, cell, sizeof(bytes));
		dev_info(wifi->dev, "TX MSDU cell user %u TID 0 %#x: %*ph\n",
			 users[i], address, (int)sizeof(bytes), bytes);
	}
	return 0;
}

static int tg1_send_sync(struct tg1_wifi *wifi, const u8 *frame, size_t len);

static int tg1_beacon_snapshot(struct tg1_wifi *wifi, bool transmit)
{
	const u32 chip = 0x61628;
	const size_t header = TG1_HCC_HEADER + TG1_TX_METADATA;
	const size_t fixed = offsetof(struct ieee80211_mgmt, u.beacon.variable);
	void __iomem *vap, *beacon;
	u8 *packet, *bytes;
	u32 index, frame;
	u16 len;
	unsigned int i;
	int err = 0;

	index = readl(wifi->tcm + chip + 4 * (TG1_AP_VAP + 506));
	if (!index)
		return -ENODATA;
	index += readw(wifi->tcm + chip + 2610);
	vap = tg1_fw_memory(wifi, index, 1500);
	if (!vap)
		return -EFAULT;
	frame = readl(vap + 1236);
	len = readw(vap + 1246);
	dev_info(wifi->dev, "WCPU AP VAP %#x mode %u protocol %u channel %u beacon %#x len %u\n",
		 index, readb(vap + 4), readb(vap + 15), readb(vap + 16), frame, len);
	dev_info(wifi->dev, "WCPU AP Beacon TX counters failed=%u sent=%u\n",
		 readl(vap + 0x5d4), readl(vap + 0x5d8));
	if (len < fixed || len > TG1_BEACON_MAX_LEN)
		return -EBADMSG;
	if (transmit && len > TG1_BEACON_TEST_LEN)
		return -EMSGSIZE;
	beacon = tg1_fw_memory(wifi, frame, len);
	if (!beacon)
		return -EFAULT;
	packet = kzalloc(header + len, GFP_KERNEL);
	if (!packet)
		return -ENOMEM;
	bytes = packet + header;
	memcpy_fromio(bytes, beacon, len);
	if (transmit) {
		packet[1] = 1;
		packet[3] = TG1_AP_VAP;
		put_unaligned_le16(header + len, packet + 4);
		put_unaligned_le16(TG1_HCC_TX_MGMT, packet + 6);
		put_unaligned_le16(len - 24, packet + TG1_HCC_HEADER);
		packet[TG1_HCC_HEADER + 2] = 24;
		put_unaligned_le16(TG1_AP_VAP - 1, packet + TG1_HCC_HEADER + 9);
		packet[TG1_HCC_HEADER + 11] = 3;
		err = tg1_send_sync(wifi, packet, header + len);
	} else {
		dev_info(wifi->dev, "WCPU AP Beacon HE capability=%u operation=%u\n",
			 !!cfg80211_find_ext_ie(WLAN_EID_EXT_HE_CAPABILITY, bytes + fixed, len - fixed),
			 !!cfg80211_find_ext_ie(WLAN_EID_EXT_HE_OPERATION, bytes + fixed, len - fixed));
		for (i = 0; i < len; i += 64)
			dev_info(wifi->dev, "WCPU AP Beacon +%u %*phN\n",
				 i, min_t(u16, 64, len - i), bytes + i);
	}
	kfree(packet);
	return err;
}

static void tg1_ring_receive(struct tg1_wifi *wifi, unsigned int index)
{
	struct tg1_ring *ring = &wifi->rings[index];
	u32 copied = le32_to_cpu(READ_ONCE(ring->copied));
	u32 posted = le32_to_cpu(READ_ONCE(ring->posted));

	if (posted - copied > TG1_RING_SLOTS) {
		dev_warn_ratelimited(wifi->dev, "ring %u producer advanced too far (%u/%u)\n",
				     index, posted, copied);
		return;
	}
	dma_rmb();
	while (copied != posted) {
		struct tg1_desc *d = &wifi->desc[index * TG1_RING_SLOTS +
					       copied % TG1_RING_SLOTS];
		u32 length = le32_to_cpu(READ_ONCE(d->length));
		u64 source = le64_to_cpu(READ_ONCE(d->source));
		void __iomem *payload;

		if (length < 12 || length > TG1_RING_MAX_FRAME) {
			dev_warn_ratelimited(wifi->dev, "ring %u invalid frame length %u\n",
					     index, length);
		} else {
			payload = tg1_rx_window(wifi, source, length);
			if (payload) {
				memcpy_fromio(wifi->rx, payload, length);
				dev_dbg(wifi->dev, "ring %u WCPU frame %u B at %llx hdr %12ph\n",
					 index, length, source, wifi->rx);
				tg1_receive_frame(wifi, length);
			} else {
				dev_warn_ratelimited(wifi->dev, "ring %u unsupported addr %llx\n",
						     index, source);
			}
		}
		++copied;
	}
	WRITE_ONCE(ring->supplied, cpu_to_le32(copied));
	dma_wmb();
	WRITE_ONCE(ring->copied, cpu_to_le32(copied));
}

static void tg1_mailbox_send_pending(struct tg1_wifi *wifi)
{
	if (wifi->mailbox_busy || !wifi->pending)
		return;

	writel(wifi->pending, wifi->peri + TG1_TX_MAILBOX);
	writel(1, wifi->peri + TG1_CPU_BELL);
	wifi->pending = 0;
	wifi->mailbox_busy = true;
}

static void tg1_mailbox_send(struct tg1_wifi *wifi, u32 events)
{
	mutex_lock(&wifi->mailbox_lock);
	wifi->pending |= events;
	tg1_mailbox_send_pending(wifi);
	mutex_unlock(&wifi->mailbox_lock);
}

static int tg1_submit(struct tg1_wifi *wifi, const u8 *frame, u32 length)
{
	struct tg1_ring *ring = &wifi->rings[0];
	u32 posted = le32_to_cpu(READ_ONCE(ring->posted));
	u32 consumed = le32_to_cpu(READ_ONCE(ring->consumed));
	struct tg1_desc *desc = &wifi->desc[posted % TG1_RING_SLOTS];

	if (posted != consumed)
		return -EBUSY;
	memcpy(wifi->tx, frame, length);
	reinit_completion(&wifi->tx_done);
	desc->source = cpu_to_le64(wifi->tx_dma);
	desc->destination = 0;
	desc->length = cpu_to_le32(length);
	desc->count = cpu_to_le32(1);
	dma_wmb();
	WRITE_ONCE(ring->posted, cpu_to_le32(posted + 1));
	tg1_mailbox_send(wifi, TG1_MAILBOX_TX);
	return 0;
}

static int tg1_command_timeout(struct tg1_wifi *wifi)
{
	struct tg1_ring *ring = &wifi->rings[0];

	dev_warn(wifi->dev, "WCPU command timed out, TX counters %u/%u/%u/%u, heartbeat %u\n",
		 le32_to_cpu(READ_ONCE(ring->posted)), le32_to_cpu(READ_ONCE(ring->consumed)),
		 le32_to_cpu(READ_ONCE(ring->copied)), le32_to_cpu(READ_ONCE(ring->supplied)),
		 READ_ONCE(wifi->heartbeat_count));
	return -ETIMEDOUT;
}

static int tg1_send_sync(struct tg1_wifi *wifi, const u8 *frame, size_t len)
{
	int err = tg1_submit(wifi, frame, len);

	if (err)
		return err;
	if (!wait_for_completion_timeout(&wifi->tx_done, msecs_to_jiffies(850))) {
		dev_warn(wifi->dev, "WCPU did not consume HCC %u/%u VAP %u len %zu\n",
			 frame[0] & 0xf, get_unaligned_le16(frame + 6), frame[3], len);
		return tg1_command_timeout(wifi);
	}
	return 0;
}

static int tg1_send_config(struct tg1_wifi *wifi, u8 vap, u16 message_id, u16 command,
			   const u8 *data, u16 length)
{
	const size_t size = 28 + length;
	u8 *message;
	int err;

	message = kzalloc(size, GFP_KERNEL);
	if (!message)
		return -ENOMEM;
	message[1] = 1;
	message[3] = vap;
	put_unaligned_le16(size, message + 4);
	put_unaligned_le16(message_id, message + 6);
	put_unaligned_le16(command, message + 20);
	put_unaligned_le16(length, message + 22);
	memcpy(message + 24, data, length);
	err = tg1_send_sync(wifi, message, size);
	if (command == TG1_CFG_ADD_KEY) {
		if (!err)
			memzero_explicit(wifi->tx, size);
		kfree_sensitive(message);
	} else {
		kfree(message);
	}
	return err;
}

static int tg1_configure_vap(struct tg1_wifi *wifi, u8 vap, u16 command,
			      const u8 *data, u16 length)
{
	return tg1_send_config(wifi, vap, TG1_HCC_CONFIG_REQ, command, data, length);
}

static int tg1_set_host_tx_schedule(struct tg1_wifi *wifi)
{
	void __iomem *mac = wifi->peri + TG1_MAC_COMMON_BASE;
	__le32 config;
	u32 mac_table;
	int err;

	if (wifi->tx_table_addr < TG1_DDR_WCPU ||
	    wifi->tx_table_addr - TG1_DDR_WCPU > TG1_DDR_SIZE -
		    320 * TG1_TX_TID_COUNT * TG1_TX_TABLE_CELL_SIZE)
		return -ERANGE;
	if (!wifi->tx_sched_table) {
		wifi->tx_sched_table = dmam_alloc_coherent(wifi->dev, TG1_HOST_TX_QUEUE_SIZE,
							 &wifi->tx_sched_dma, GFP_KERNEL);
		if (!wifi->tx_sched_table)
			return -ENOMEM;
	}

	mac_table = TG1_DDR_BUS + wifi->tx_table_addr - TG1_DDR_WCPU;
	writel(0, mac + TG1_TX_TABLE_BASE_HI);
	writel(mac_table, mac + TG1_TX_TABLE_BASE_LO);
	config = cpu_to_le32(lower_32_bits(wifi->tx_sched_dma));
	dma_wmb();
	err = tg1_configure_vap(wifi, TG1_CFG_VAP, TG1_CFG_HOST_TX_QUEUE,
				(const u8 *)&config, sizeof(config));
	if (err)
		writel(0, mac + TG1_TX_TABLE_BASE_LO);
	else
		dev_info(wifi->dev, "WCPU host TXQ %pad, MAC MSDU table %#x\n",
			 &wifi->tx_sched_dma, readl(mac + TG1_TX_TABLE_BASE_LO));
	return err;
}

static irqreturn_t tg1_mailbox_ack(int irq, void *data)
{
	struct tg1_wifi *wifi = data;

	writel(2, wifi->host_irq);
	mutex_lock(&wifi->mailbox_lock);
	wifi->mailbox_busy = false;
	tg1_mailbox_send_pending(wifi);
	mutex_unlock(&wifi->mailbox_lock);
	return IRQ_HANDLED;
}

static irqreturn_t tg1_mailbox_rx(int irq, void *data)
{
	struct tg1_wifi *wifi = data;
	u32 events;

	writel(1, wifi->host_irq);
	events = readl(wifi->peri + TG1_RX_MAILBOX);
	writel(0, wifi->peri + TG1_RX_MAILBOX);
	writel(2, wifi->peri + TG1_CPU_BELL);
	if (!events)
		return IRQ_HANDLED;

	if (events != TG1_MAILBOX_HEARTBEAT || !wifi->heartbeat_count)
		dev_info_ratelimited(wifi->dev, "WCPU mailbox events %#08x\n", events);
	if (events & TG1_MAILBOX_HEARTBEAT)
		wifi->heartbeat_count++;
	if (events & TG1_MAILBOX_TX_DONE) {
		struct tg1_ring *tx = &wifi->rings[0];
		__le32 copied = READ_ONCE(tx->copied);

		/* Bit 12 is sent after the WCPU has copied the source buffer. */
		dma_rmb();
		WRITE_ONCE(tx->consumed, copied);
		complete(&wifi->tx_done);
	}
	if (events & TG1_MAILBOX_RX) {
		tg1_ring_receive(wifi, 1);
		tg1_ring_receive(wifi, 2);
		tg1_mailbox_send(wifi, TG1_MAILBOX_RX_DONE);
	}
	return IRQ_HANDLED;
}

static void tg1_configure_pads(struct tg1_wifi *wifi)
{
	bool variant = (readl(wifi->chip_id) & GENMASK(31, 16)) == 0x11560000;
	bool extra = readl(wifi->chip_config) & GENMASK(4, 3);
	void __iomem *pads = wifi->peri + TG1_PINMUX;
	unsigned int pin;
	u32 mask = BIT(0) | BIT(2) | BIT(3);

	for (pin = 0; pin < 5; pin++) {
		u32 value = variant ? 0 : BIT(3);

		if (pin == 3 && !extra)
			continue;
		if (!pin && !variant)
			value |= BIT(0);
		writel((readl(pads + pin * 4) & ~mask) | value, pads + pin * 4);
	}
}

static int tg1_boot(struct tg1_wifi *wifi)
{
	const struct firmware *tcm, *ddr;
	struct tg1_plat_custom custom = {};
	unsigned int i;
	u32 reset;
	int ret;

	ret = request_firmware(&tcm, "hi_wifi/FIRMWARE.bin", wifi->dev);
	if (ret)
		return ret;
	ret = request_firmware(&ddr, "hi_wifi/WCPU_DDR.bin", wifi->dev);
	if (ret)
		goto release_tcm;
	if (!tcm->size || tcm->size > TG1_TCM_SIZE ||
	    !ddr->size || ddr->size > TG1_DDR_SIZE) {
		ret = -EINVAL;
		goto release_both;
	}

	for (i = 0; i < TG1_RING_COUNT; i++) {
		wifi->rings[i].descriptors = cpu_to_le64(wifi->desc_dma +
			i * TG1_RING_SLOTS * sizeof(*wifi->desc));
		wifi->table[i] = cpu_to_le64(wifi->rings_dma + i * sizeof(*wifi->rings));
	}
	custom.options[3] = 1; /* HBMB uses the external 5 GHz FEM. */
	custom.host_ddr_base = cpu_to_le32(0x80000000);
	custom.ring_table = cpu_to_le64(wifi->table_dma);

	dev_info(wifi->dev, "WCPU pinmux\n");
	tg1_configure_pads(wifi);
	dev_info(wifi->dev, "WCPU hold reset\n");
	reset = readl(wifi->peri + TG1_CPU_RESET);
	writel(0, wifi->peri + TG1_CPU_RESET);
	writel(reset & ~BIT(0), wifi->peri + TG1_CPU_RESET);
	writel(0, wifi->peri + TG1_TX_MAILBOX);
	writel(0, wifi->peri + TG1_RX_MAILBOX);
	writel(3, wifi->host_irq);

	dev_info(wifi->dev, "WCPU load firmware (%zu and %zu bytes), rings %pad\n",
		 tcm->size, ddr->size, &wifi->table_dma);
	memcpy_toio(wifi->tcm_load, tcm->data, tcm->size);
	memcpy_toio(wifi->ddr, ddr->data, ddr->size);
	memcpy_toio(wifi->tcm_load + TG1_PLAT_CUSTOM, &custom, sizeof(custom));
	writel(8, wifi->peri + TG1_REMAP_START);
	writel(11, wifi->peri + TG1_REMAP_END);
	writel(wifi->ddr_pa - TG1_DDR_WCPU, wifi->peri + TG1_REMAP_OFFSET);
	writel(wifi->ddr_pa, wifi->peri + TG1_DDR_BASE);
	dma_wmb();
	enable_irq(wifi->irq_rx);
	enable_irq(wifi->irq_ack);
	dev_info(wifi->dev, "WCPU release reset (was %#x)\n", reset);
	writel(reset | BIT(0), wifi->peri + TG1_CPU_RESET);
	wifi->running = true;

	ret = 0;
	if (!wait_for_completion_timeout(&wifi->traffic, msecs_to_jiffies(4000))) {
		dev_err(wifi->dev, "WCPU response timed out, reset=%#x H2D=%#x D2H=%#x\n",
			readl(wifi->peri + TG1_CPU_RESET), readl(wifi->peri + TG1_TX_MAILBOX),
			readl(wifi->peri + TG1_RX_MAILBOX));
		ret = -ETIMEDOUT;
	}
release_both:
	release_firmware(ddr);
release_tcm:
	release_firmware(tcm);
	return ret;
}

static int tg1_version(struct tg1_wifi *wifi)
{
	const u8 query = 0;
	int err;

	reinit_completion(&wifi->report);
	err = tg1_configure_vap(wifi, TG1_CFG_VAP, TG1_CFG_GET_KO_VERSION, &query, 1);
	if (err)
		return err;
	dev_info(wifi->dev, "WCPU firmware version query sent (configuration 709)\n");
	if (!wait_for_completion_timeout(&wifi->report, msecs_to_jiffies(1800)))
		return tg1_command_timeout(wifi);
	return 0;
}

static int tg1_load_calibration(struct tg1_wifi *wifi)
{
	const struct firmware *kv, *config;
	unsigned int ant, entry;
	u8 *params;
	u8 init[TG1_HCC_HEADER] = { [1] = 1, [4] = TG1_HCC_HEADER };
	int ret;

	ret = request_firmware(&config, "hi_wifi/tg1-rf-config.bin", wifi->dev);
	if (ret)
		return ret;
	ret = request_firmware(&kv, "hi_wifi/wifi_cali_data.kv", wifi->dev);
	if (ret)
		goto release_config;
	if (config->size != TG1_CUSTOM_SIZE ||
	    get_unaligned_le32(config->data + config->size - 4) != 0xdeadbeef ||
	    kv->size != TG1_CALI_FILE_SIZE ||
	    get_unaligned_le32(kv->data) != 0x5a5a5a5a ||
	    get_unaligned_le32(kv->data + kv->size - 4) != 0xa5a5a5a5) {
		ret = -EINVAL;
		goto release_kv;
	}
	if (!wifi->calibration) {
		wifi->calibration = dmam_alloc_coherent(wifi->dev, TG1_CALI_DMA_SIZE,
							&wifi->cal_dma, GFP_KERNEL);
		if (!wifi->calibration) {
			ret = -ENOMEM;
			goto release_kv;
		}
	}
	params = kmemdup(config->data, config->size, GFP_KERNEL);
	if (!params) {
		ret = -ENOMEM;
		goto release_kv;
	}
	for (ant = 0; ant < 2; ant++) {
		for (entry = 0; entry < TG1_CALI_RECORDS; entry++) {
			const u8 *source = kv->data + 4 +
				(ant * TG1_CALI_RECORDS + entry) * TG1_CALI_RECORD_SIZE;
			u8 *dest = wifi->calibration + ant * TG1_CALI_ANT_STRIDE +
				24984 + entry * 4148;

			memcpy(dest, source, 4);
			memcpy(dest + 8, source + 4, 8);
			memcpy(dest + 20, source + 12, 172);
		}
	}
	put_unaligned_le64(wifi->cal_dma, params + 36);
	params[44] = 1;
	dma_wmb();
	memcpy_toio(wifi->tcm_load + TG1_WIFI_CUSTOM, params, config->size);
	kfree(params);

	reinit_completion(&wifi->cal_done);
	wifi->cal_accepted = false;
	ret = tg1_submit(wifi, init, sizeof(init));
	if (ret)
		goto release_kv;
	dev_info(wifi->dev, "WCPU RF configuration and factory calibration sent\n");
	if (!wait_for_completion_timeout(&wifi->cal_done, msecs_to_jiffies(6000)))
		ret = tg1_command_timeout(wifi);
	else if (!wifi->cal_accepted)
		ret = -EIO;
	else
		dev_info(wifi->dev, "WCPU radio-ready event accepted\n");
release_kv:
	release_firmware(kv);
release_config:
	release_firmware(config);
	return ret;
}

static int tg1_host_ready(struct tg1_wifi *wifi)
{
	u8 frame[16] = { [1] = 1, [4] = 16, [6] = TG1_HCC_HOST_READY, [13] = 4 };
	int err;

	if (!wifi->cal_accepted)
		return -EAGAIN;
	err = tg1_submit(wifi, frame, sizeof(frame));
	if (err)
		return err;
	if (!wait_for_completion_timeout(&wifi->tx_done, msecs_to_jiffies(500)))
		return tg1_command_timeout(wifi);
	wifi->host_ready = true;
	dev_info(wifi->dev, "WCPU consumed host-ready notice with the NP path disabled\n");
	return 0;
}

static int tg1_create_vap(struct tg1_wifi *wifi, u8 vap, u8 mode)
{
	u8 create[52] = { [0] = mode, [1] = TG1_CFG_VAP, [8] = vap, [24] = 1 };
	u8 address[8] = {};
	int err;

	put_unaligned_le16(vap - 1, create + 2);
	err = tg1_configure_vap(wifi, vap, TG1_CFG_ADD_VAP, create, sizeof(create));
	if (err)
		return err;
	ether_addr_copy(address, wifi->address);
	err = tg1_configure_vap(wifi, vap, TG1_CFG_STA_ADDRESS, address, sizeof(address));
	if (err)
		tg1_configure_vap(wifi, vap, TG1_CFG_DEL_VAP, create, sizeof(create));
	return err;
}

static int tg1_set_channel(struct tg1_wifi *wifi, u8 vap, u8 band, u8 channel)
{
	const u8 setting[4] = { band, 0, channel, 0 };

	return tg1_configure_vap(wifi, vap, TG1_CFG_CHANNEL, setting, sizeof(setting));
}

static int tg1_start_vap(struct tg1_wifi *wifi, u8 vap, u8 protocol, u8 band)
{
	const u8 start[12] = { 1, protocol, band, 0 };
	const u8 state = vap == TG1_AP_VAP ? 1 : 4;
	int err;

	err = tg1_configure_vap(wifi, vap, TG1_CFG_VAP_STATE, &state, sizeof(state));
	if (err)
		return err;
	return tg1_configure_vap(wifi, vap, TG1_CFG_START_VAP, start, sizeof(start));
}

static int tg1_scan_fw(struct tg1_wifi *wifi, const struct cfg80211_scan_request *request,
		       bool passive)
{
	u8 frame[TG1_HCC_HEADER + 512] = { [1] = 1, [3] = TG1_STA_VAP, [6] = TG1_HCC_SCAN_REQ };
	u8 *scan = frame + TG1_HCC_HEADER;
	unsigned int i, n_channels = 0;
	int err;

	if (!wifi->scan_vap) {
		err = tg1_create_vap(wifi, TG1_STA_VAP, 1);
		if (err)
			return err;
		err = tg1_set_channel(wifi, TG1_STA_VAP, 0, 6);
		if (err)
			return err;
		err = tg1_start_vap(wifi, TG1_STA_VAP, 3, 0);
		if (err)
			return err;
		wifi->scan_vap = true;
	}

	put_unaligned_le16(sizeof(frame), frame + 4);
	scan[0] = 1;
	scan[1] = !passive;
	scan[2] = 1;
	ether_addr_copy(scan + 4, wifi->address);
	scan[11] = 1;
	ether_addr_copy(scan + 12, request->bssid);
	scan[312] = 1;
	if (request->n_ssids && !passive) {
		scan[3] = request->n_ssids;
		memcpy(scan + 24, request->ssids[0].ssid, request->ssids[0].ssid_len);
	}
	for (i = 0; i < request->n_channels; i++) {
		const struct ieee80211_channel *chan = request->channels[i];
		u8 *entry = scan + 320 + n_channels * 4;
		bool needs_passive = !request->n_ssids || (chan->flags & IEEE80211_CHAN_NO_IR);

		if (needs_passive != passive)
			continue;
		entry[0] = chan->hw_value;
		entry[1] = chan->band == NL80211_BAND_5GHZ;
		entry[3] = entry[1] ? (chan->hw_value - 36) / 4 : chan->hw_value - 1;
		n_channels++;
	}
	if (!n_channels)
		return 0;
	scan[492] = n_channels;
	put_unaligned_le16(150, scan + 494);
	scan[498] = 8;
	scan[499] = TG1_STA_VAP;
	wifi->scan_bss = 0;
	reinit_completion(&wifi->scan_done);
	err = tg1_send_sync(wifi, frame, sizeof(frame));
	if (err)
		return err;
	if (!wait_for_completion_timeout(&wifi->scan_done, msecs_to_jiffies(800 + n_channels * 150)))
		return tg1_command_timeout(wifi);
	return wifi->scan_status ? -EIO : 0;
}

static struct tg1_wifi *tg1_wiphy_to_wifi(struct wiphy *wiphy)
{
	return *(struct tg1_wifi **)wiphy_priv(wiphy);
}

static void tg1_scan_work(struct wiphy *wiphy, struct wiphy_work *work)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	struct cfg80211_scan_request *request = wifi->scan_request;
	struct cfg80211_scan_info info = {};
	int err;

	mutex_lock(&wifi->state_lock);
	if (wifi->ap_vap || !netif_running(request->wdev->netdev)) {
		err = -EBUSY;
	} else {
		err = tg1_scan_fw(wifi, request, false);
		if (!err)
			err = tg1_scan_fw(wifi, request, true);
	}
	mutex_unlock(&wifi->state_lock);
	wifi->scan_request = NULL;
	info.aborted = err != 0;
	cfg80211_scan_done(request, &info);
	if (err)
		dev_warn(wifi->dev, "WCPU scan failed (%d)\n", err);
}

static int tg1_scan(struct wiphy *wiphy, struct cfg80211_scan_request *request)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);

	if (!request->n_channels || request->n_channels > TG1_SCAN_CHANNELS)
		return -EINVAL;
	if (wifi->ap_vap || wifi->scan_request)
		return -EBUSY;
	wifi->scan_request = request;
	wiphy_work_queue(wiphy, &wifi->scan_work);
	return 0;
}

static void tg1_abort_scan(struct wiphy *wiphy, struct wireless_dev *wdev)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	struct cfg80211_scan_info info = { .aborted = true };

	if (!wifi->scan_request)
		return;
	wiphy_work_cancel(wiphy, &wifi->scan_work);
	cfg80211_scan_done(wifi->scan_request, &info);
	wifi->scan_request = NULL;
}

static void tg1_stop_firmware_vap(struct tg1_wifi *wifi, u8 vap, u8 mode)
{
	const u8 down[12] = {};
	u8 del[52] = { [0] = mode, [1] = TG1_CFG_VAP, [8] = vap, [24] = 1 };

	put_unaligned_le16(vap - 1, del + 2);
	tg1_configure_vap(wifi, vap, TG1_CFG_DOWN_VAP, down, sizeof(down));
	tg1_configure_vap(wifi, vap, TG1_CFG_DEL_VAP, del, sizeof(del));
}

static int tg1_start_data_rx(struct tg1_wifi *wifi, unsigned int band);
static void tg1_stop_data_rx(struct tg1_wifi *wifi);

static int tg1_beacon_security(u8 *config, bool privacy, const struct cfg80211_beacon_data *beacon)
{
	const u8 *rsn = NULL;

	if (beacon->tail)
		rsn = cfg80211_find_ie(WLAN_EID_RSN, beacon->tail, beacon->tail_len);
	if (privacy && (!rsn || rsn[1] + 2 > TG1_BEACON_RSN_LEN))
		return -EINVAL;
	config[8] = privacy;
	memset(config + 9, 0, TG1_BEACON_RSN_LEN);
	if (rsn)
		memcpy(config + 9, rsn, rsn[1] + 2);
	return 0;
}

static int tg1_factory_trim(struct tg1_wifi *wifi)
{
	static const char prefix[] = "Hisilicon0  alg:[SUCC]";
	static const struct { u16 operation; u8 words; } records[] = {
		{ 3515, 6 }, { 3520, 6 }, { 3516, 19 }, { 3521, 19 },
		{ 3516, 19 }, { 3521, 19 }, { 3506, 1 }, { 3507, 10 },
	};
	const struct firmware *firmware;
	u8 (*commands)[TG1_EQUIPMENT_LEN];
	char *content, *cursor, *line;
	unsigned int i, words;
	int err;

	err = request_firmware(&firmware, "hi_wifi/wifi.cal", wifi->dev);
	if (err)
		return err;
	if (!firmware->size || firmware->size > SZ_4K) {
		err = -EINVAL;
		goto release;
	}
	content = kmemdup_nul(firmware->data, firmware->size, GFP_KERNEL);
	commands = kcalloc(ARRAY_SIZE(records), sizeof(*commands), GFP_KERNEL);
	if (!content || !commands) {
		err = -ENOMEM;
		goto free;
	}
	cursor = content;
	for (i = 0; i < ARRAY_SIZE(records); i++) {
		char *word;
		u8 *command = commands[i];

		line = strsep(&cursor, "\n");
		if (!line || strncmp(line, prefix, sizeof(prefix) - 1)) {
			err = -EINVAL;
			goto free;
		}
		line = strim(line + sizeof(prefix) - 1);
		put_unaligned_le16(records[i].operation, command);
		command[3] = 13;
		command[8] = 1;
		for (words = 0; (word = strsep(&line, " \t")); ) {
			u32 value;

			if (!*word)
				continue;
			if (words == records[i].words || kstrtou32(word, 16, &value)) {
				err = -EINVAL;
				goto free;
			}
			put_unaligned_le32(value, command + 12 + 4 * words++);
		}
		if (words != records[i].words) {
			err = -EINVAL;
			goto free;
		}
		if (words == 1 || !get_unaligned_le32(command + 12))
			put_unaligned_le32(1, command + 268);
	}
	if (cursor && *strim(cursor)) {
		err = -EINVAL;
		goto free;
	}
	for (i = 0; i < ARRAY_SIZE(records); i++) {
		reinit_completion(&wifi->factory_done);
		WRITE_ONCE(wifi->factory_id, records[i].operation);
		err = tg1_send_config(wifi, TG1_AP_VAP, TG1_HCC_ALG_REQ, TG1_CFG_EQUIPMENT,
				      commands[i], TG1_EQUIPMENT_LEN);
		if (!err && !wait_for_completion_timeout(&wifi->factory_done, msecs_to_jiffies(800)))
			err = -ETIMEDOUT;
		if (!err && wifi->factory_status)
			err = -EIO;
		if (err) {
			dev_err(wifi->dev, "Factory WLAN trim %u failed (%d, firmware %#x)\n",
				records[i].operation, err, wifi->factory_status);
			break;
		}
		dev_info(wifi->dev, "WCPU accepted factory WLAN trim %u\n", records[i].operation);
	}
	WRITE_ONCE(wifi->factory_id, 0);
free:
	kfree(commands);
	kfree(content);
release:
	release_firmware(firmware);
	return err;
}

static u8 tg1_ap_protocol(const struct cfg80211_ap_settings *settings)
{
	const struct cfg80211_beacon_data *beacon = &settings->beacon;
	const size_t fixed = offsetof(struct ieee80211_mgmt, u.beacon.variable);
	const u8 *rates;
	unsigned int i;

	if (settings->he_cap)
		return TG1_PROTOCOL_HE;
	if (settings->chandef.chan->band == NL80211_BAND_5GHZ)
		return 0;
	if (beacon->head_len <= fixed)
		return 3;
	rates = cfg80211_find_ie(WLAN_EID_SUPP_RATES, beacon->head + fixed,
				 beacon->head_len - fixed);
	if (!rates || !rates[1])
		return 3;
	for (i = 0; i < rates[1]; i++) {
		u8 rate = rates[i + 2] & 0x7f;

		if (rate == 2 || rate == 4 || rate == 11 || rate == 22)
			return 3;
	}
	return TG1_PROTOCOL_11G;
}

static int tg1_start_ap(struct wiphy *wiphy, struct net_device *netdev,
			struct cfg80211_ap_settings *settings)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	const struct ieee80211_channel *chan = settings->chandef.chan;
	static const u8 rate_codes[] = { 0, 1, 2, 3, 11, 15, 10, 14, 9, 13, 8, 12 };
	u32 rate_mask = settings->beacon_rate.control[chan->band].legacy;
	u8 band = chan->band == NL80211_BAND_5GHZ;
	u8 protocol = tg1_ap_protocol(settings);
	u8 ssid[36] = { settings->ssid_len };
	const u8 bss_type[4] = { 1 };
	const u8 wait_start = 3;
	const struct cfg80211_crypto_settings *crypto = &settings->crypto;
	u8 beacon[sizeof(wifi->beacon)] = {};
	u8 rate[4] = { 1 };
	int err;

	if (!settings->ssid_len || settings->ssid_len > IEEE80211_MAX_SSID_LEN)
		return -EINVAL;
	if (settings->he_cap) {
		if (band || settings->chandef.width != NL80211_CHAN_WIDTH_20)
			return -EOPNOTSUPP;
	} else if (settings->chandef.width != NL80211_CHAN_WIDTH_20_NOHT) {
		return -EOPNOTSUPP;
	}
	if (settings->privacy &&
	    (crypto->wpa_versions != NL80211_WPA_VERSION_2 ||
	     crypto->cipher_group != WLAN_CIPHER_SUITE_CCMP ||
	     crypto->n_ciphers_pairwise != 1 || crypto->ciphers_pairwise[0] != WLAN_CIPHER_SUITE_CCMP ||
	     crypto->n_akm_suites != 1 || crypto->akm_suites[0] != WLAN_AKM_SUITE_PSK))
		return -EOPNOTSUPP;
	err = tg1_beacon_security(beacon, settings->privacy, &settings->beacon);
	if (err)
		return err;
	if (rate_mask) {
		unsigned int index = __ffs(rate_mask) + (band ? 4 : 0);

		if (!is_power_of_2(rate_mask) || index >= ARRAY_SIZE(rate_codes))
			return -EINVAL;
		rate[1] = rate_codes[index];
	}
	memcpy(ssid + 3, settings->ssid, settings->ssid_len);
	mutex_lock(&wifi->state_lock);
	err = tg1_create_vap(wifi, TG1_AP_VAP, 2);
	if (err)
		goto unlock;
	err = tg1_set_channel(wifi, TG1_AP_VAP, band, chan->hw_value);
	if (!err)
		err = tg1_factory_trim(wifi);
	if (!err)
		err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_SSID, ssid, sizeof(ssid));
	if (!err)
		err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_BSS_TYPE, bss_type, sizeof(bss_type));
	if (!err)
		err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_VAP_STATE,
					&wait_start, sizeof(wait_start));
	put_unaligned_le32(settings->beacon_interval, beacon);
	put_unaligned_le32(settings->dtim_period, beacon + 4);
	beacon[137] = settings->hidden_ssid != NL80211_HIDDEN_SSID_NOT_IN_USE;
	beacon[142] = protocol;
	put_unaligned_le16(1, beacon + 144);
	if (!err)
		err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_BEACON, beacon, sizeof(beacon));
	if (!err && rate_mask)
		err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_BEACON_RATE, rate, sizeof(rate));
	if (!err)
		err = tg1_start_vap(wifi, TG1_AP_VAP, protocol, band);
	if (!err)
		err = tg1_set_host_tx_schedule(wifi);
	if (!err)
		err = tg1_start_data_rx(wifi, band);
	if (err) {
		tg1_stop_firmware_vap(wifi, TG1_AP_VAP, 2);
	} else {
		memcpy(wifi->beacon, beacon, sizeof(beacon));
		wifi->ap_chandef = settings->chandef;
		wifi->protected_ap = settings->privacy;
		smp_store_release(&wifi->ap_vap, true);
		netif_carrier_on(netdev);
		netif_wake_queue(netdev);
		dev_info(wifi->dev, "WCPU consumed AP start on %u MHz in protocol %u\n",
			 chan->center_freq, protocol);
	}
unlock:
	mutex_unlock(&wifi->state_lock);
	return err;
}

static int tg1_change_beacon(struct wiphy *wiphy, struct net_device *netdev,
			      struct cfg80211_ap_update *update)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	u8 beacon[sizeof(wifi->beacon)];
	int err;

	mutex_lock(&wifi->state_lock);
	if (!wifi->ap_vap) {
		err = -ENETDOWN;
		goto unlock;
	}
	memcpy(beacon, wifi->beacon, sizeof(beacon));
	if (update->beacon.tail) {
		err = tg1_beacon_security(beacon, wifi->protected_ap, &update->beacon);
		if (err)
			goto unlock;
	}
	err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_BEACON, beacon, sizeof(beacon));
	if (!err)
		memcpy(wifi->beacon, beacon, sizeof(beacon));
unlock:
	mutex_unlock(&wifi->state_lock);
	return err;
}

static int tg1_stop_ap(struct wiphy *wiphy, struct net_device *netdev, unsigned int link_id)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);

	mutex_lock(&wifi->state_lock);
	if (wifi->ap_vap) {
		WRITE_ONCE(wifi->ap_vap, false);
		netif_stop_queue(netdev);
		netif_carrier_off(netdev);
		tg1_stop_firmware_vap(wifi, TG1_AP_VAP, 2);
		tg1_stop_data_rx(wifi);
		wifi->protected_ap = false;
		wifi->group_keys = 0;
		wifi->group_key_index = 0;
		memset(wifi->stations, 0, sizeof(wifi->stations));
	}
	mutex_unlock(&wifi->state_lock);
	return 0;
}

static int tg1_get_channel(struct wiphy *wiphy, struct wireless_dev *wdev,
			   unsigned int link_id, struct cfg80211_chan_def *chandef)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);

	/* cfg80211 serializes these calls with start_ap and stop_ap. */
	if (!wifi->ap_vap)
		return -ENODATA;
	*chandef = wifi->ap_chandef;
	return 0;
}

static int tg1_change_iface(struct wiphy *wiphy, struct net_device *netdev,
			    enum nl80211_iftype type, struct vif_params *params)
{
	return type == NL80211_IFTYPE_AP ? 0 : -EOPNOTSUPP;
}

static struct tg1_station *tg1_find_sta(struct tg1_wifi *wifi, const u8 *mac)
{
	unsigned int i;

	for (i = 0; i < TG1_MAX_STATIONS; i++) {
		struct tg1_station *sta = &wifi->stations[i];

		if (sta->id && ether_addr_equal(sta->address, mac))
			return sta;
	}
	return NULL;
}

static const struct tg1_rx_pool_config {
	u16 slots;
	u16 stride;
	u16 length;
	u16 base_reg;
	u16 size_reg;
	u16 post_reg;
	u16 reset_reg;
} tg1_rx_pools[] = {
	{ 256, 2048, TG1_RX_NORMAL_LENGTH, 100, 140, 168, 196 },
	{ 512, 256, TG1_RX_SMALL_LENGTH, 108, 144, 172, 200 },
};

static u16 tg1_rx_next(u16 cursor, u16 slots)
{
	u16 next = (cursor & TG1_RX_RING_INDEX) + 1;

	if (next == slots)
		return (cursor ^ TG1_RX_RING_PHASE) & TG1_RX_RING_PHASE;
	return (cursor & TG1_RX_RING_PHASE) | next;
}

static void tg1_rx_write_size(void __iomem *reg, u16 slots)
{
	writel((readl(reg) & ~GENMASK(11, 0)) | slots, reg);
}

static int tg1_alloc_data_rx(struct tg1_wifi *wifi)
{
	struct tg1_rx_queue *rx = &wifi->data_rx;
	unsigned int i;

	if (!rx->completion)
		rx->completion = dmam_alloc_coherent(wifi->dev,
			TG1_RX_COMPLETIONS * sizeof(*rx->completion),
			&rx->completion_dma, GFP_KERNEL);
	if (!rx->completion)
		return -ENOMEM;
	for (i = 0; i < ARRAY_SIZE(tg1_rx_pools); i++) {
		const struct tg1_rx_pool_config *cfg = &tg1_rx_pools[i];
		struct tg1_rx_pool *pool = &rx->pools[i];

		if (!pool->entries)
			pool->entries = dmam_alloc_coherent(wifi->dev,
				cfg->slots * sizeof(*pool->entries),
				&pool->entries_dma, GFP_KERNEL);
		if (!pool->buffers)
			pool->buffers = dmam_alloc_coherent(wifi->dev, cfg->slots * cfg->stride,
				&pool->buffers_dma, GFP_KERNEL);
		if (!pool->entries || !pool->buffers)
			return -ENOMEM;
	}
	return 0;
}

static int tg1_start_data_rx(struct tg1_wifi *wifi, unsigned int band)
{
	struct tg1_rx_queue *rx = &wifi->data_rx;
	unsigned int i, slot;
	int err;

	err = tg1_alloc_data_rx(wifi);
	if (err)
		return err;
	rx->rpu = wifi->peri + TG1_RPU_BASE + TG1_MAC_BAND_STRIDE * band;
	rx->cursor = 0;
	memset(rx->completion, 0, TG1_RX_COMPLETIONS * sizeof(*rx->completion));
	writel(readl(rx->rpu + TG1_RPU_COMPLETION_MODE) | BIT(0),
	       rx->rpu + TG1_RPU_COMPLETION_MODE);
	writel(TG1_RX_NORMAL_LENGTH | (TG1_RX_SMALL_LENGTH << 16),
	       rx->rpu + TG1_RPU_BUFFER_LENGTH);
	writel(0, rx->rpu + TG1_RPU_COMPLETION_READ);
	writel(0, rx->rpu + TG1_RPU_COMPLETION_BASE + 4);
	writel(lower_32_bits(rx->completion_dma), rx->rpu + TG1_RPU_COMPLETION_BASE);
	dma_wmb();
	tg1_rx_write_size(rx->rpu + TG1_RPU_COMPLETION_SIZE, TG1_RX_COMPLETIONS);
	for (i = 0; i < ARRAY_SIZE(tg1_rx_pools); i++) {
		const struct tg1_rx_pool_config *cfg = &tg1_rx_pools[i];
		struct tg1_rx_pool *pool = &rx->pools[i];

		for (slot = 0; slot < cfg->slots; slot++) {
			memset(pool->buffers + slot * cfg->stride, 0, TG1_RX_DESC_SIZE);
			pool->entries[slot] = cpu_to_le64(pool->buffers_dma + slot * cfg->stride);
		}
		pool->cursor = TG1_RX_RING_PHASE;
		writel(0, rx->rpu + cfg->reset_reg);
		writel(0, rx->rpu + cfg->base_reg + 4);
		writel(lower_32_bits(pool->entries_dma), rx->rpu + cfg->base_reg);
		tg1_rx_write_size(rx->rpu + cfg->size_reg, cfg->slots);
		dma_wmb();
		writel(pool->cursor, rx->rpu + cfg->post_reg);
	}
	dev_info(wifi->dev, "RPU RX rings band %u completion producer %#x\n",
		 band, readl(rx->rpu + TG1_RPU_COMPLETION_WRITE));
	schedule_delayed_work(&wifi->data_rx_work, msecs_to_jiffies(20));
	return 0;
}

static void tg1_stop_data_rx(struct tg1_wifi *wifi)
{
	struct tg1_rx_queue *rx = &wifi->data_rx;
	unsigned int i;

	cancel_delayed_work(&wifi->data_rx_work);
	for (i = 0; i < ARRAY_SIZE(tg1_rx_pools); i++)
		tg1_rx_write_size(rx->rpu + tg1_rx_pools[i].size_reg, 0);
	tg1_rx_write_size(rx->rpu + TG1_RPU_COMPLETION_SIZE, 0);
	rx->rpu = NULL;
}

static void tg1_receive_data(struct tg1_wifi *wifi, const u8 *buffer, u16 capacity)
{
	struct net_device *netdev = wifi->wdev.netdev;
	const u8 *data = buffer + TG1_RX_DESC_SIZE;
	u16 len = get_unaligned_le16(buffer + 30);
	u8 format = (buffer[35] >> 2) & 3;
	u8 status = buffer[11] >> 4;
	const struct ethhdr *ether;
	struct tg1_station *sta;
	struct sk_buff *skb;

	dev_info_ratelimited(wifi->dev, "RPU RX status %u format %u len %u FC %#06x user %u\n",
			     status, format, len, get_unaligned_le16(buffer + 22),
			     get_unaligned_le16(buffer + 24) & 0xfff);
	if (status != 1 || len < ETH_HLEN || len > capacity - TG1_RX_DESC_SIZE ||
	    (buffer[9] & BIT(6)))
		goto drop;
	skb = netdev_alloc_skb_ip_align(netdev, len);
	if (!skb)
		goto drop;
	skb_put_data(skb, data, len);
	if (format == 3 && ieee80211_data_to_8023(skb, netdev->dev_addr, NL80211_IFTYPE_AP))
		goto free;
	if (skb->len < ETH_HLEN)
		goto free;
	ether = (const void *)skb->data;
	sta = tg1_find_sta(wifi, ether->h_source);
	if (!sta || (!(sta->flags & BIT(NL80211_STA_FLAG_AUTHORIZED)) &&
		     ether->h_proto != htons(ETH_P_PAE)))
		goto free;
	if (wifi->protected_ap && ether->h_proto != htons(ETH_P_PAE) &&
	    (!sta->pairwise_key || !ieee80211_has_protected(get_unaligned((__le16 *)(buffer + 22)))))
		goto free;
	netdev->stats.rx_packets++;
	netdev->stats.rx_bytes += skb->len;
	skb->protocol = eth_type_trans(skb, netdev);
	netif_rx(skb);
	return;

free:
	dev_kfree_skb(skb);
drop:
	dev_core_stats_rx_dropped_inc(netdev);
}

static void tg1_rx_complete(struct tg1_wifi *wifi, dma_addr_t address)
{
	struct tg1_rx_queue *rx = &wifi->data_rx;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(tg1_rx_pools); i++) {
		const struct tg1_rx_pool_config *cfg = &tg1_rx_pools[i];
		struct tg1_rx_pool *pool = &rx->pools[i];
		dma_addr_t offset = address - pool->buffers_dma;
		u8 *buffer;

		if (offset >= cfg->slots * cfg->stride || !IS_ALIGNED(offset, cfg->stride))
			continue;
		buffer = pool->buffers + offset;
		tg1_receive_data(wifi, buffer, cfg->length);
		memset(buffer, 0, TG1_RX_DESC_SIZE);
		pool->entries[pool->cursor & TG1_RX_RING_INDEX] = cpu_to_le64(address);
		pool->cursor = tg1_rx_next(pool->cursor, cfg->slots);
		dma_wmb();
		writel(pool->cursor, rx->rpu + cfg->post_reg);
		return;
	}
	dev_warn_ratelimited(wifi->dev, "RPU RX invalid buffer DMA address %pad\n", &address);
}

static void tg1_data_rx_work(struct work_struct *work)
{
	struct tg1_wifi *wifi = container_of(to_delayed_work(work), struct tg1_wifi, data_rx_work);
	struct tg1_rx_queue *rx = &wifi->data_rx;
	unsigned int budget = 128;
	u16 producer;

	mutex_lock(&wifi->state_lock);
	if (!wifi->ap_vap)
		goto unlock;
	producer = readl(rx->rpu + TG1_RPU_COMPLETION_WRITE);
	if ((producer & TG1_RX_RING_INDEX) >= TG1_RX_COMPLETIONS)
		goto reschedule;
	dma_rmb();
	while (rx->cursor != producer && budget--) {
		__le64 *entry = &rx->completion[rx->cursor & TG1_RX_RING_INDEX];
		u64 address = le64_to_cpu(READ_ONCE(*entry)) & ~3ULL;

		if (!address)
			break;
		WRITE_ONCE(*entry, 0);
		rx->cursor = tg1_rx_next(rx->cursor, TG1_RX_COMPLETIONS);
		if (address <= DMA_BIT_MASK(32))
			tg1_rx_complete(wifi, address);
	}
	dma_wmb();
	writel(rx->cursor, rx->rpu + TG1_RPU_COMPLETION_READ);
reschedule:
	schedule_delayed_work(&wifi->data_rx_work, msecs_to_jiffies(20));
unlock:
	mutex_unlock(&wifi->state_lock);
}

static int tg1_del_sta_fw(struct tg1_wifi *wifi, u16 id, const u8 *mac)
{
	u8 frame[24] = { [1] = 1, [3] = TG1_AP_VAP, [4] = 24, [6] = TG1_HCC_DEL_STA };

	put_unaligned_le16(id, frame + 12);
	ether_addr_copy(frame + 14, mac);
	return tg1_send_sync(wifi, frame, sizeof(frame));
}

static int tg1_sta_he_rates(const struct link_station_parameters *link, u8 *rates)
{
	const size_t fixed = sizeof(struct ieee80211_he_cap_elem);
	const u8 *mcs;

	if (!link->he_capa) {
		rates[197] = TG1_PROTOCOL_11G;
		return 0;
	}
	if (link->he_capa_len < fixed + 4)
		return -EINVAL;
	mcs = (const u8 *)link->he_capa + fixed;
	if ((get_unaligned_le16(mcs) & 3) == 3 ||
	    (get_unaligned_le16(mcs + 2) & 3) == 3)
		return -EINVAL;

	/* WID 2005 carries the HE handle at byte 2 and its MCS maps at byte 21. */
	rates[2] = 1;
	put_unaligned_le16(TG1_HE_MCS_1SS_0_7, rates + 21);
	put_unaligned_le16(TG1_HE_MCS_1SS_0_7, rates + 23);
	memset(rates + 25, 0xff, 8);
	return 0;
}

static int tg1_add_sta(struct wiphy *wiphy, struct net_device *netdev, const u8 *mac,
			struct station_parameters *params)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	const struct link_station_parameters *link = &params->link_sta_params;
	struct tg1_station *sta;
	u8 frame[TG1_HCC_HEADER + 264] = { [1] = 1, [3] = TG1_AP_VAP, [6] = TG1_HCC_ADD_STA };
	u8 rates[200] = {}, state[4] = {};
	u16 id;
	int err;

	if (!wifi->ap_vap || !is_valid_ether_addr(mac) || !params->aid ||
	    params->aid > TG1_MAX_STATIONS || link->supported_rates_len > 12)
		return -EINVAL;
	if (params->vlan && params->vlan != netdev)
		return -EOPNOTSUPP;
	sta = &wifi->stations[params->aid - 1];
	if (sta->id || tg1_find_sta(wifi, mac))
		return -EEXIST;
	id = TG1_FIRST_STATION + params->aid - 1;
	put_unaligned_le16(sizeof(frame), frame + 4);
	put_unaligned_le16(id, frame + 12);
	ether_addr_copy(frame + 14, mac);
	put_unaligned_le16(params->aid, frame + 20);
	frame[208] = 2;
	frame[209] = 12;
	frame[228] = 100;
	put_unaligned_le16(TG1_FIRST_LINK_STATION + params->aid - 1, frame + 240);
	put_unaligned_le16(id, rates);
	if (link->supported_rates_len)
		memcpy(rates + 185, link->supported_rates, link->supported_rates_len);
	rates[184] = link->supported_rates_len;
	rates[197] = wifi->beacon[142];
	if (rates[197] == TG1_PROTOCOL_HE) {
		err = tg1_sta_he_rates(link, rates);
		if (err)
			return err;
	}
	put_unaligned_le16(id, state);
	state[2] = 3;

	mutex_lock(&wifi->state_lock);
	err = tg1_send_sync(wifi, frame, sizeof(frame));
	if (!err) {
		err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_STA_RATES, rates, sizeof(rates));
		if (!err)
			err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_STA_STATE, state, sizeof(state));
		if (err)
			tg1_del_sta_fw(wifi, id, mac);
	}
	if (!err) {
		ether_addr_copy(sta->address, mac);
		sta->id = id;
		sta->flags = params->sta_flags_set;
		sta->associated_at = jiffies;
		if (rates[2])
			dev_info(wifi->dev, "WCPU HE peer %u mapped to 20 MHz 1SS MCS 0-7\n", id);
	}
	mutex_unlock(&wifi->state_lock);
	return err;
}

static int tg1_del_sta(struct wiphy *wiphy, struct net_device *netdev,
			struct station_del_parameters *params)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	unsigned int i;
	int err = 0;

	mutex_lock(&wifi->state_lock);
	for (i = 0; i < TG1_MAX_STATIONS; i++) {
		struct tg1_station *sta = &wifi->stations[i];

		if (!sta->id || (params->mac && !ether_addr_equal(sta->address, params->mac)))
			continue;
		err = tg1_del_sta_fw(wifi, sta->id, sta->address);
		if (err)
			break;
		memset(sta, 0, sizeof(*sta));
	}
	mutex_unlock(&wifi->state_lock);
	return err;
}

static int tg1_change_sta(struct wiphy *wiphy, struct net_device *netdev, const u8 *mac,
			   struct station_parameters *params)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	struct tg1_station *sta = tg1_find_sta(wifi, mac);

	if (!sta)
		return -ENOENT;
	if (params->vlan && params->vlan != netdev)
		return -EOPNOTSUPP;
	mutex_lock(&wifi->state_lock);
	sta->flags &= ~params->sta_flags_mask;
	sta->flags |= params->sta_flags_set & params->sta_flags_mask;
	mutex_unlock(&wifi->state_lock);
	return 0;
}

static int tg1_get_sta(struct wiphy *wiphy, struct net_device *netdev, const u8 *mac,
			struct station_info *info)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	struct tg1_station *sta = tg1_find_sta(wifi, mac);

	if (!sta)
		return -ENOENT;
	info->connected_time = (jiffies - sta->associated_at) / HZ;
	info->sta_flags.mask = BIT(NL80211_STA_FLAG_AUTHORIZED) |
			       BIT(NL80211_STA_FLAG_AUTHENTICATED) | BIT(NL80211_STA_FLAG_ASSOCIATED);
	info->sta_flags.set = sta->flags & info->sta_flags.mask;
	info->filled = BIT_ULL(NL80211_STA_INFO_CONNECTED_TIME) | BIT_ULL(NL80211_STA_INFO_STA_FLAGS);
	return 0;
}

static int tg1_add_key(struct wiphy *wiphy, struct net_device *netdev, int link_id,
		       u8 index, bool pairwise, const u8 *mac, struct key_params *params)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	struct tg1_station *sta = pairwise && mac ? tg1_find_sta(wifi, mac) : NULL;
	u8 key[68] = { index, pairwise };
	int err;

	if (link_id > 0 || index >= 4 || (pairwise && index) ||
	    params->cipher != WLAN_CIPHER_SUITE_CCMP ||
	    params->key_len != WLAN_KEY_LEN_CCMP || params->seq_len > 6)
		return -EOPNOTSUPP;
	if (pairwise && !sta)
		return -ENOENT;
	if (mac)
		ether_addr_copy(key + 2, mac);
	memcpy(key + 8, params->key, params->key_len);
	if (params->seq_len)
		memcpy(key + 40, params->seq, params->seq_len);
	put_unaligned_le32(params->key_len, key + 56);
	put_unaligned_le32(params->seq_len, key + 60);
	put_unaligned_le32(params->cipher, key + 64);
	mutex_lock(&wifi->state_lock);
	if (!wifi->ap_vap || !wifi->protected_ap) {
		err = -ENETDOWN;
	} else {
		err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_ADD_KEY, key, sizeof(key));
		if (!err) {
			if (pairwise)
				sta->pairwise_key = true;
			else
				wifi->group_keys |= BIT(index);
		}
	}
	mutex_unlock(&wifi->state_lock);
	memzero_explicit(key, sizeof(key));
	return err;
}

static int tg1_del_key(struct wiphy *wiphy, struct net_device *netdev, int link_id,
		       u8 index, bool pairwise, const u8 *mac)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	struct tg1_station *sta = pairwise && mac ? tg1_find_sta(wifi, mac) : NULL;
	u8 key[8] = { index, pairwise };
	int err = 0;

	if (link_id > 0 || index >= 4 || (pairwise && index))
		return -ENOENT;
	if (pairwise && !sta)
		return 0;
	if (mac)
		ether_addr_copy(key + 2, mac);
	mutex_lock(&wifi->state_lock);
	if (wifi->ap_vap && (pairwise ? sta->pairwise_key : wifi->group_keys & BIT(index))) {
		err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_DEL_KEY, key, sizeof(key));
		if (!err) {
			if (pairwise)
				sta->pairwise_key = false;
			else
				wifi->group_keys &= ~BIT(index);
		}
	}
	mutex_unlock(&wifi->state_lock);
	return err;
}

static int tg1_set_default_key(struct wiphy *wiphy, struct net_device *netdev, int link_id,
			       u8 index, bool unicast, bool multicast)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	u8 key[40] = { index, unicast, multicast };
	int err;

	if (link_id > 0 || index >= 4)
		return -EINVAL;
	mutex_lock(&wifi->state_lock);
	if (!wifi->ap_vap || !(wifi->group_keys & BIT(index))) {
		err = -ENOENT;
	} else {
		err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_DEFAULT_KEY, key, sizeof(key));
		if (!err && multicast)
			wifi->group_key_index = index;
	}
	mutex_unlock(&wifi->state_lock);
	return err;
}

static void tg1_mgmt_report_work(struct wiphy *wiphy, struct wiphy_work *work)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	struct tg1_mgmt_tx_report *report, *next;

	list_for_each_entry_safe(report, next, &wifi->mgmt_reports, list) {
		list_del(&report->list);
		cfg80211_mgmt_tx_status(&wifi->wdev, report->cookie, report->data,
				       report->len, report->ack, GFP_KERNEL);
		kfree(report);
	}
}

static int tg1_mgmt_tx(struct wiphy *wiphy, struct wireless_dev *wdev,
		       struct cfg80211_mgmt_tx_params *params, u64 *cookie)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	const size_t header_len = 24;
	const size_t offset = TG1_HCC_HEADER + TG1_TX_METADATA;
	struct tg1_mgmt_tx_report *report = NULL;
	struct tg1_station *sta;
	u8 *frame, *ctl;
	u8 id;
	int err;

	if (params->offchan || params->n_csa_offsets || !wifi->ap_vap ||
	    (params->chan && params->chan != wifi->ap_chandef.chan))
		return -EOPNOTSUPP;
	if (params->len < header_len || params->len > TG1_RING_MAX_FRAME - offset)
		return -EINVAL;
	frame = kzalloc(offset + params->len, GFP_KERNEL);
	if (!frame)
		return -ENOMEM;
	if (!params->dont_wait_for_ack) {
		report = kmalloc(struct_size(report, data, params->len), GFP_KERNEL);
		if (!report) {
			kfree(frame);
			return -ENOMEM;
		}
	}
	frame[1] = 1;
	frame[3] = TG1_AP_VAP;
	put_unaligned_le16(offset + params->len, frame + 4);
	put_unaligned_le16(TG1_HCC_TX_MGMT, frame + 6);
	ctl = frame + TG1_HCC_HEADER;
	put_unaligned_le16(params->len - header_len, ctl);
	ctl[2] = header_len;
	sta = tg1_find_sta(wifi, params->buf + 4);
	put_unaligned_le16(sta ? sta->id : 4095, ctl + 9);
	ctl[11] = 3;
	memcpy(frame + offset, params->buf, params->len);

	mutex_lock(&wifi->state_lock);
	*cookie = ++wifi->mgmt_cookie;
	id = (((u32)*cookie - 1) % 14) + 1;
	ctl[8] = id << 4;
	reinit_completion(&wifi->mgmt_done);
	WRITE_ONCE(wifi->mgmt_id, id);
	err = tg1_send_sync(wifi, frame, offset + params->len);
	if (!err && report) {
		report->ack = wait_for_completion_timeout(&wifi->mgmt_done, msecs_to_jiffies(170)) &&
			      wifi->mgmt_status == 1;
		report->cookie = *cookie;
		report->len = params->len;
		memcpy(report->data, params->buf, params->len);
		dev_info_ratelimited(wifi->dev, "WCPU management TX fc %#06x slot %u ACK %d\n",
				     get_unaligned_le16(params->buf), id, report->ack);
		list_add_tail(&report->list, &wifi->mgmt_reports);
		wiphy_work_queue(wiphy, &wifi->mgmt_report_work);
		report = NULL;
	}
	WRITE_ONCE(wifi->mgmt_id, U8_MAX);
	mutex_unlock(&wifi->state_lock);
	kfree(frame);
	kfree(report);
	return err;
}

static const struct cfg80211_ops tg1_cfg80211_ops = {
	.change_virtual_intf = tg1_change_iface,
	.scan = tg1_scan,
	.abort_scan = tg1_abort_scan,
	.start_ap = tg1_start_ap,
	.change_beacon = tg1_change_beacon,
	.stop_ap = tg1_stop_ap,
	.mgmt_tx = tg1_mgmt_tx,
	.add_station = tg1_add_sta,
	.del_station = tg1_del_sta,
	.change_station = tg1_change_sta,
	.get_station = tg1_get_sta,
	.add_key = tg1_add_key,
	.del_key = tg1_del_key,
	.set_default_key = tg1_set_default_key,
	.get_channel = tg1_get_channel,
};

static int tg1_data_tx(struct tg1_wifi *wifi, const struct sk_buff *skb)
{
	static const u8 llc[] = { 0xaa, 0xaa, 0x03, 0, 0, 0 };
	const size_t control = TG1_HCC_HEADER + TG1_TX_METADATA;
	const size_t header = 24;
	const struct ethhdr *ether = (const void *)skb->data;
	struct tg1_station *sta;
	struct ieee80211_hdr_3addr *wlan;
	size_t body_len, length;
	u16 user, fc = IEEE80211_FTYPE_DATA | IEEE80211_FCTL_FROMDS;
	u8 *frame, *ctl, *body;
	bool encrypt, key_installed;
	const u8 *echo = NULL;
	unsigned int echo_ip_len = 0;
	unsigned int echo_len = 0;
	int err;

	if (unlikely(!wifi->ap_vap || skb_headlen(skb) < ETH_HLEN ||
		     skb->len > ETH_FRAME_LEN))
		return -EINVAL;
	encrypt = wifi->protected_ap && ether->h_proto != htons(ETH_P_PAE);
	if (is_multicast_ether_addr(ether->h_dest)) {
		user = TG1_AP_VAP - 1;
		key_installed = wifi->group_keys & BIT(wifi->group_key_index);
	} else {
		sta = tg1_find_sta(wifi, ether->h_dest);
		if (!sta || (!(sta->flags & BIT(NL80211_STA_FLAG_AUTHORIZED)) &&
			     ether->h_proto != htons(ETH_P_PAE)))
			return -EACCES;
		user = sta->id;
		key_installed = sta->pairwise_key;
	}
	if (encrypt && !key_installed)
		return -ENOKEY;
	body_len = skb->len - ETH_HLEN + sizeof(llc) + sizeof(ether->h_proto);
	length = control + header + body_len;
	frame = kzalloc(length, GFP_KERNEL);
	if (!frame)
		return -ENOMEM;
	frame[1] = 1;
	frame[3] = TG1_AP_VAP;
	put_unaligned_le16(length, frame + 4);
	put_unaligned_le16(TG1_HCC_TX_MGMT, frame + 6);
	ctl = frame + TG1_HCC_HEADER;
	put_unaligned_le16(body_len, ctl);
	ctl[2] = header;
	wifi->data_token ^= 15;
	ctl[8] = wifi->data_token << 4;
	put_unaligned_le16(user, ctl + 9);
	ctl[11] = 3;
	wlan = (void *)(frame + control);
	/* The MAC builds the CCMP header and MIC from the firmware user key. */
	if (encrypt)
		fc |= IEEE80211_FCTL_PROTECTED;
	wlan->frame_control = cpu_to_le16(fc);
	wlan->seq_ctrl = cpu_to_le16((wifi->data_seq++ & 0xfff) << 4);
	ether_addr_copy(wlan->addr1, ether->h_dest);
	ether_addr_copy(wlan->addr2, wifi->address);
	ether_addr_copy(wlan->addr3, ether->h_source);
	body = frame + control + header;
	memcpy(body, llc, sizeof(llc));
	memcpy(body + sizeof(llc), &ether->h_proto, sizeof(ether->h_proto));
	err = skb_copy_bits(skb, ETH_HLEN, body + sizeof(llc) + sizeof(ether->h_proto),
			    skb->len - ETH_HLEN);
	if (!err && ether->h_proto == htons(ETH_P_IP) && skb->len >= ETH_HLEN + 28) {
		const u8 *ip = body + sizeof(llc) + sizeof(ether->h_proto);
		size_t ip_header = (ip[0] & 0xf) * 4;

		if (ip[9] == IPPROTO_ICMP && ip_header >= 20 &&
		    ip_header + 8 <= skb->len - ETH_HLEN && ip[ip_header] == 8) {
			echo = ip + ip_header;
			echo_ip_len = ip_header;
			echo_len = skb->len - ETH_HLEN - ip_header;
		}
	}
	if (!err) {
		/* HCC completion frees the DMA buffer. Wait for MAC completion before
		 * feeding another MPDU into the firmware's management TX queue.
		 */
		reinit_completion(&wifi->mgmt_done);
		WRITE_ONCE(wifi->mgmt_id, wifi->data_token);
		err = tg1_send_sync(wifi, frame, length);
		if (!err && (!wait_for_completion_timeout(&wifi->mgmt_done,
						msecs_to_jiffies(TG1_DATA_TX_TIMEOUT_MS)) ||
			     wifi->mgmt_status != 1))
			err = -EIO;
		WRITE_ONCE(wifi->mgmt_id, U8_MAX);
	}
	if (echo)
		dev_info_ratelimited(wifi->dev,
				     "WLAN echo request TX user %u status %u result %d IP checksum %#x ICMP checksum %#x\n",
				     user, wifi->mgmt_status, err,
				     (__force u16)ip_fast_csum(echo - echo_ip_len, echo_ip_len / 4),
				     (__force u16)ip_compute_csum(echo, echo_len));
	kfree(frame);
	return err;
}

static void tg1_data_tx_work(struct work_struct *work)
{
	struct tg1_wifi *wifi = container_of(work, struct tg1_wifi, data_tx_work);
	struct net_device *netdev = wifi->wdev.netdev;
	struct sk_buff *skb;

	while ((skb = skb_dequeue(&wifi->data_tx_queue))) {
		s64 delay = ktime_us_delta(wifi->data_tx_next, ktime_get());
		int err;

		spin_lock_bh(&wifi->data_tx_queue.lock);
		if (wifi->data_tx_queue.qlen <= TG1_TX_QUEUE_LIMIT / 2 &&
		    netif_queue_stopped(netdev) && READ_ONCE(wifi->ap_vap))
			netif_wake_queue(netdev);
		spin_unlock_bh(&wifi->data_tx_queue.lock);
		if (delay > 0)
			usleep_range(delay, delay + 1000);
		mutex_lock(&wifi->state_lock);
		err = tg1_data_tx(wifi, skb);
		mutex_unlock(&wifi->state_lock);
		if (err)
			dev_core_stats_tx_dropped_inc(netdev);
		else {
			/* Data shares the firmware's management TX queue with beacons. */
			wifi->data_tx_next = ktime_add_ms(ktime_get(), TG1_DATA_TX_SPACING_MS);
			netdev->stats.tx_packets++;
			netdev->stats.tx_bytes += skb->len;
		}
		dev_kfree_skb(skb);
	}
}

static netdev_tx_t tg1_start_xmit(struct sk_buff *skb, struct net_device *netdev)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(netdev->ieee80211_ptr->wiphy);

	if (!READ_ONCE(wifi->ap_vap)) {
		dev_core_stats_tx_dropped_inc(netdev);
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}
	spin_lock(&wifi->data_tx_queue.lock);
	if (wifi->data_tx_queue.qlen >= TG1_TX_QUEUE_LIMIT) {
		netif_stop_queue(netdev);
		spin_unlock(&wifi->data_tx_queue.lock);
		return NETDEV_TX_BUSY;
	}
	__skb_queue_tail(&wifi->data_tx_queue, skb);
	if (wifi->data_tx_queue.qlen == TG1_TX_QUEUE_LIMIT)
		netif_stop_queue(netdev);
	spin_unlock(&wifi->data_tx_queue.lock);
	schedule_work(&wifi->data_tx_work);
	return NETDEV_TX_OK;
}

static int tg1_netdev_stop(struct net_device *netdev)
{
	struct wireless_dev *wdev = netdev->ieee80211_ptr;

	wiphy_lock(wdev->wiphy);
	tg1_abort_scan(wdev->wiphy, wdev);
	wiphy_work_flush(wdev->wiphy, &tg1_wiphy_to_wifi(wdev->wiphy)->mgmt_report_work);
	wiphy_unlock(wdev->wiphy);
	cancel_work_sync(&tg1_wiphy_to_wifi(wdev->wiphy)->data_tx_work);
	skb_queue_purge(&tg1_wiphy_to_wifi(wdev->wiphy)->data_tx_queue);
	return 0;
}

static const struct net_device_ops tg1_netdev_ops = {
	.ndo_start_xmit = tg1_start_xmit,
	.ndo_stop = tg1_netdev_stop,
};

static struct ieee80211_rate tg1_legacy_rates[] = {
	{ .bitrate = 10 }, { .bitrate = 20 }, { .bitrate = 55 }, { .bitrate = 110 },
	{ .bitrate = 60 }, { .bitrate = 90 }, { .bitrate = 120 }, { .bitrate = 180 },
	{ .bitrate = 240 }, { .bitrate = 360 }, { .bitrate = 480 }, { .bitrate = 540 },
};

static const struct ieee80211_sband_iftype_data tg1_he_2g[] = {
	{
		.types_mask = BIT(NL80211_IFTYPE_AP),
		.he_cap = {
			.has_he = true,
			.he_mcs_nss_supp = {
				.rx_mcs_80 = cpu_to_le16(TG1_HE_MCS_1SS_0_7),
				.tx_mcs_80 = cpu_to_le16(TG1_HE_MCS_1SS_0_7),
				.rx_mcs_160 = cpu_to_le16(0xffff),
				.tx_mcs_160 = cpu_to_le16(0xffff),
				.rx_mcs_80p80 = cpu_to_le16(0xffff),
				.tx_mcs_80p80 = cpu_to_le16(0xffff),
			},
		},
	},
};

static const struct ieee80211_txrx_stypes tg1_mgmt_stypes[NUM_NL80211_IFTYPES] = {
	[NL80211_IFTYPE_AP] = {
		.tx = BIT(IEEE80211_STYPE_ASSOC_RESP >> 4) |
		      BIT(IEEE80211_STYPE_REASSOC_RESP >> 4) |
		      BIT(IEEE80211_STYPE_PROBE_RESP >> 4) |
		      BIT(IEEE80211_STYPE_DISASSOC >> 4) |
		      BIT(IEEE80211_STYPE_AUTH >> 4) |
		      BIT(IEEE80211_STYPE_DEAUTH >> 4) |
		      BIT(IEEE80211_STYPE_ACTION >> 4),
		.rx = BIT(IEEE80211_STYPE_ASSOC_REQ >> 4) |
		      BIT(IEEE80211_STYPE_REASSOC_REQ >> 4) |
		      BIT(IEEE80211_STYPE_PROBE_REQ >> 4) |
		      BIT(IEEE80211_STYPE_DISASSOC >> 4) |
		      BIT(IEEE80211_STYPE_AUTH >> 4) |
		      BIT(IEEE80211_STYPE_DEAUTH >> 4) |
		      BIT(IEEE80211_STYPE_ACTION >> 4),
	},
};

static void tg1_set_band(struct wiphy *wiphy, struct ieee80211_supported_band *band,
			 enum nl80211_band id, struct ieee80211_channel *channels, unsigned int count)
{
	unsigned int i, rate_start = id == NL80211_BAND_5GHZ ? 4 : 0;

	for (i = 0; i < count; i++) {
		unsigned int channel = id == NL80211_BAND_2GHZ ? i + 1 : 36 + 4 * i;

		channels[i].band = id;
		channels[i].hw_value = channel;
		channels[i].center_freq = ieee80211_channel_to_frequency(channel, id);
		channels[i].max_power = 20;
	}
	band->band = id;
	band->channels = channels;
	band->n_channels = count;
	band->bitrates = tg1_legacy_rates + rate_start;
	band->n_bitrates = ARRAY_SIZE(tg1_legacy_rates) - rate_start;
	if (id == NL80211_BAND_2GHZ) {
		band->ht_cap.ht_supported = true;
		band->ht_cap.mcs.rx_mask[0] = 0xff;
		band->ht_cap.mcs.tx_params = IEEE80211_HT_MCS_TX_DEFINED;
		ieee80211_set_sband_iftype_data(band, tg1_he_2g);
	}
	wiphy->bands[id] = band;
}

static int tg1_register_wlan(struct tg1_wifi *wifi)
{
	static const u32 ciphers[] = { WLAN_CIPHER_SUITE_CCMP };
	struct net_device *netdev;
	struct wiphy *wiphy;
	int err;

	if (wifi->wiphy)
		return 0;
	dev_notice(wifi->dev, "Allocating cfg80211 device\n");
	wiphy = wiphy_new(&tg1_cfg80211_ops, sizeof(wifi));
	if (!wiphy)
		return -ENOMEM;
	*(struct tg1_wifi **)wiphy_priv(wiphy) = wifi;
	wiphy_work_init(&wifi->scan_work, tg1_scan_work);
	wiphy_work_init(&wifi->mgmt_report_work, tg1_mgmt_report_work);
	INIT_LIST_HEAD(&wifi->mgmt_reports);
	set_wiphy_dev(wiphy, wifi->dev);
	wiphy->interface_modes = BIT(NL80211_IFTYPE_AP);
	wiphy->flags |= WIPHY_FLAG_REPORTS_OBSS;
	wiphy_ext_feature_set(wiphy, NL80211_EXT_FEATURE_BEACON_RATE_LEGACY);
	wiphy->mgmt_stypes = tg1_mgmt_stypes;
	wiphy->cipher_suites = ciphers;
	wiphy->n_cipher_suites = ARRAY_SIZE(ciphers);
	wiphy->max_scan_ssids = 1;
	wiphy->signal_type = CFG80211_SIGNAL_TYPE_MBM;
	ether_addr_copy(wiphy->perm_addr, wifi->address);
	tg1_set_band(wiphy, &wifi->bands[0], NL80211_BAND_2GHZ,
		     wifi->channels_2g, ARRAY_SIZE(wifi->channels_2g));
	tg1_set_band(wiphy, &wifi->bands[1], NL80211_BAND_5GHZ,
		     wifi->channels_5g, ARRAY_SIZE(wifi->channels_5g));
	dev_notice(wifi->dev, "Registering cfg80211 device\n");
	err = wiphy_register(wiphy);
	if (err)
		goto free_wiphy;
	netdev = alloc_netdev(0, "wlan%d", NET_NAME_ENUM, ether_setup);
	if (!netdev) {
		err = -ENOMEM;
		goto unregister_wiphy;
	}
	wifi->wdev.wiphy = wiphy;
	wifi->wdev.iftype = NL80211_IFTYPE_AP;
	wifi->wdev.netdev = netdev;
	netdev->ieee80211_ptr = &wifi->wdev;
	netdev->netdev_ops = &tg1_netdev_ops;
	SET_NETDEV_DEV(netdev, wiphy_dev(wiphy));
	eth_hw_addr_set(netdev, wifi->address);
	netif_carrier_off(netdev);
	WRITE_ONCE(wifi->wiphy, wiphy);
	dev_notice(wifi->dev, "Registering wlan netdev\n");
	err = register_netdev(netdev);
	if (err) {
		WRITE_ONCE(wifi->wiphy, NULL);
		free_netdev(netdev);
		goto unregister_wiphy;
	}
	return 0;

unregister_wiphy:
	wiphy_unregister(wiphy);
free_wiphy:
	wiphy_free(wiphy);
	return err;
}

static ssize_t bringup_store(struct device *dev, struct device_attribute *attr,
			     const char *buf, size_t count)
{
	struct tg1_wifi *wifi = dev_get_drvdata(dev);
	int err;

	mutex_lock(&wifi->state_lock);
	if (sysfs_streq(buf, "start")) {
		err = wifi->running ? -EALREADY : tg1_boot(wifi);
	} else if (sysfs_streq(buf, "version") && wifi->running) {
		err = tg1_version(wifi);
	} else if (sysfs_streq(buf, "calibrate") && wifi->running) {
		err = tg1_load_calibration(wifi);
	} else if (sysfs_streq(buf, "host-ready") && wifi->running) {
		err = tg1_host_ready(wifi);
	} else if (sysfs_streq(buf, "register") && wifi->host_ready) {
		err = tg1_register_wlan(wifi);
	} else if (sysfs_streq(buf, "dump-beacon") && wifi->ap_vap) {
		err = tg1_beacon_snapshot(wifi, false);
	} else if (sysfs_streq(buf, "dump-tx") && wifi->ap_vap) {
		err = tg1_tx_table_snapshot(wifi);
	} else if (sysfs_streq(buf, "init-tx-schedule") && wifi->ap_vap) {
		err = tg1_set_host_tx_schedule(wifi);
	} else if (sysfs_streq(buf, "test-beacon") && wifi->ap_vap) {
		err = tg1_beacon_snapshot(wifi, true);
	} else {
		err = -EINVAL;
	}
	mutex_unlock(&wifi->state_lock);
	return err ? err : count;
}
static DEVICE_ATTR_WO(bringup);

static struct attribute *tg1_attrs[] = {
	&dev_attr_bringup.attr,
	NULL,
};
ATTRIBUTE_GROUPS(tg1);

static int tg1_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct device_node *memory;
	struct resource *host_irq;
	struct resource ddr;
	struct tg1_wifi *wifi;
	int err;

	wifi = devm_kzalloc(dev, sizeof(*wifi), GFP_KERNEL);
	if (!wifi)
		return -ENOMEM;
	wifi->dev = dev;
	mutex_init(&wifi->state_lock);
	mutex_init(&wifi->mailbox_lock);
	INIT_WORK(&wifi->data_tx_work, tg1_data_tx_work);
	INIT_DELAYED_WORK(&wifi->data_rx_work, tg1_data_rx_work);
	skb_queue_head_init(&wifi->data_tx_queue);
	init_completion(&wifi->traffic);
	init_completion(&wifi->report);
	init_completion(&wifi->cal_done);
	init_completion(&wifi->tx_done);
	init_completion(&wifi->mgmt_done);
	init_completion(&wifi->factory_done);
	wifi->mgmt_id = U8_MAX;
	init_completion(&wifi->scan_done);
	eth_random_addr(wifi->address);
	platform_set_drvdata(pdev, wifi);

	wifi->tcm_load = devm_platform_ioremap_resource_byname(pdev, "tcm-load");
	if (IS_ERR(wifi->tcm_load))
		return PTR_ERR(wifi->tcm_load);
	wifi->tcm = devm_platform_ioremap_resource_byname(pdev, "tcm");
	if (IS_ERR(wifi->tcm))
		return PTR_ERR(wifi->tcm);
	wifi->packet = devm_platform_ioremap_resource_byname(pdev, "packet-ram");
	if (IS_ERR(wifi->packet))
		return PTR_ERR(wifi->packet);
	wifi->peri = devm_platform_ioremap_resource_byname(pdev, "wifi-peri");
	if (IS_ERR(wifi->peri))
		return PTR_ERR(wifi->peri);
	/* The COMM CRG owns this MMIO window. Its WLAN ACK word is W1C. */
	host_irq = platform_get_resource_byname(pdev, IORESOURCE_MEM, "host-irq");
	if (!host_irq || resource_size(host_irq) != sizeof(u32))
		return -EINVAL;
	wifi->host_irq = devm_ioremap(dev, host_irq->start, sizeof(u32));
	if (!wifi->host_irq)
		return -ENOMEM;
	wifi->chip_id = devm_platform_ioremap_resource_byname(pdev, "chip-id");
	if (IS_ERR(wifi->chip_id))
		return PTR_ERR(wifi->chip_id);
	wifi->chip_config = devm_platform_ioremap_resource_byname(pdev, "chip-config");
	if (IS_ERR(wifi->chip_config))
		return PTR_ERR(wifi->chip_config);
	wifi->ddr_acp = devm_platform_ioremap_resource_byname(pdev, "ddr-acp");
	if (IS_ERR(wifi->ddr_acp))
		return PTR_ERR(wifi->ddr_acp);

	memory = of_parse_phandle(dev->of_node, "memory-region", 0);
	if (!memory)
		return -EINVAL;
	err = of_address_to_resource(memory, 0, &ddr);
	of_node_put(memory);
	if (err)
		return err;
	if (resource_size(&ddr) != TG1_DDR_SIZE || !IS_ALIGNED(ddr.start, SZ_1M))
		return -EINVAL;
	wifi->ddr_pa = ddr.start;
	wifi->ddr = devm_ioremap(dev, ddr.start, TG1_DDR_SIZE);
	if (!wifi->ddr)
		return -ENOMEM;

	err = dma_set_mask_and_coherent(dev, DMA_BIT_MASK(32));
	if (err)
		return err;
	wifi->rings = dmam_alloc_coherent(dev, TG1_RING_COUNT * sizeof(*wifi->rings),
					  &wifi->rings_dma, GFP_KERNEL);
	wifi->desc = dmam_alloc_coherent(dev, TG1_RING_COUNT * TG1_RING_SLOTS *
					 sizeof(*wifi->desc), &wifi->desc_dma, GFP_KERNEL);
	wifi->table = dmam_alloc_coherent(dev, TG1_RING_COUNT * sizeof(*wifi->table),
					  &wifi->table_dma, GFP_KERNEL);
	wifi->tx = dmam_alloc_coherent(dev, TG1_RING_MAX_FRAME, &wifi->tx_dma, GFP_KERNEL);
	wifi->rx = devm_kmalloc(dev, TG1_RING_MAX_FRAME, GFP_KERNEL);
	if (!wifi->rings || !wifi->desc || !wifi->table || !wifi->tx || !wifi->rx)
		return -ENOMEM;

	wifi->irq_rx = platform_get_irq_byname(pdev, "mailbox-rx");
	if (wifi->irq_rx < 0)
		return wifi->irq_rx;
	wifi->irq_ack = platform_get_irq_byname(pdev, "mailbox-ack");
	if (wifi->irq_ack < 0)
		return wifi->irq_ack;
	err = devm_request_threaded_irq(dev, wifi->irq_rx, NULL, tg1_mailbox_rx,
					IRQF_ONESHOT | IRQF_NO_AUTOEN, "tg1-wifi-rx", wifi);
	if (err)
		return err;
	return devm_request_threaded_irq(dev, wifi->irq_ack, NULL, tg1_mailbox_ack,
					 IRQF_ONESHOT | IRQF_NO_AUTOEN, "tg1-wifi-ack", wifi);
}

static const struct of_device_id tg1_ids[] = {
	{ .compatible = "hisilicon,hsan-tiangong1-wifi" },
	{}
};
MODULE_DEVICE_TABLE(of, tg1_ids);

static void tg1_remove(struct platform_device *pdev)
{
	struct tg1_wifi *wifi = platform_get_drvdata(pdev);
	struct wiphy *wiphy = wifi->wiphy;

	if (wiphy)
		unregister_netdev(wifi->wdev.netdev);
	cancel_delayed_work_sync(&wifi->data_rx_work);
	if (wifi->running) {
		disable_irq(wifi->irq_rx);
		disable_irq(wifi->irq_ack);
		writel(readl(wifi->peri + TG1_CPU_RESET) & ~BIT(0), wifi->peri + TG1_CPU_RESET);
	}
	if (wiphy) {
		free_netdev(wifi->wdev.netdev);
		wiphy_unregister(wiphy);
		wiphy_free(wiphy);
	}
}

static struct platform_driver tg1_driver = {
	.probe = tg1_probe,
	.remove = tg1_remove,
	.driver = {
		.name = "hsan-tg1-wifi",
		.of_match_table = tg1_ids,
		.dev_groups = tg1_groups,
		.suppress_bind_attrs = true,
	},
};
module_platform_driver(tg1_driver);

MODULE_DESCRIPTION("HiSilicon Tiangong1 WLAN firmware transport");
MODULE_LICENSE("GPL");
MODULE_FIRMWARE("hi_wifi/FIRMWARE.bin");
MODULE_FIRMWARE("hi_wifi/WCPU_DDR.bin");
MODULE_FIRMWARE("hi_wifi/tg1-rf-config.bin");
MODULE_FIRMWARE("hi_wifi/wifi_cali_data.kv");
MODULE_FIRMWARE("hi_wifi/wifi.cal");
