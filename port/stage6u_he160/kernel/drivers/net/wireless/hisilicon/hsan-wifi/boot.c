// SPDX-License-Identifier: GPL-2.0-only
#include <crypto/algapi.h>
#include <crypto/sha2.h>
#include <linux/bitops.h>
#include <linux/bitfield.h>
#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/etherdevice.h>
#include <linux/firmware.h>
#include <linux/hsan-woe.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/iopoll.h>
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

#define TG1_MAILBOX_TX_SCHEDULE	BIT(7)
#define TG1_MAILBOX_WOE_FEEDBACK	BIT(8)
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
#define TG1_HCC_JOIN		21
#define TG1_HCC_BA_SYNC		15
#define TG1_HCC_TID_AGG		16
#define TG1_HCC_ADD_STA		9
#define TG1_HCC_STA_SCHED	12
#define TG1_HCC_STA_SCHED_READY	76
#define TG1_HCC_DEL_STA		13
#define TG1_HCC_PLATFORM	4
#define TG1_HCC_READY		1
#define TG1_HCC_HEADER		12
#define TG1_HCC_RADIO_READY	52
#define TG1_HCC_HOST_READY	59
#define TG1_HCC_QUERY_TX_QUEUE	67
#define TG1_HCC_RX_MGMT		14
#define TG1_HCC_SCAN_REQ	17
#define TG1_HCC_SCAN_BSS	16
#define TG1_HCC_SCAN_DONE	17
#define TG1_HCC_RADAR_DETECTED	26
#define TG1_HCC_CHANNEL_SYNC	27
#define TG1_RADAR_EVENT_LEN	8
#define TG1_BAND1_TX_GATE	0x63020
#define TG1_BAND1_TX_SUSPEND	BIT(22)
#define TG1_BAND1_TX_STATUS	0x63568
#define TG1_BAND1_TX_IDLE	BIT(4)
#define TG1_BAND1_DFS_STATUS	0x66140
#define TG1_BAND1_DFS_ACTIVE	BIT(1)
#define TG1_PHY_DFS_ENABLE	0xc53dc
#define TG1_PHY_DFS_IRQ_MASK	0xc7024
#define TG1_PHY_DFS_IRQ_STATUS	0xc7144
#define TG1_PHY_DFS_BIT		BIT(0)
#define TG1_PHY_WIDTH_CFG	0xc381c
#define TG1_PHY_WIDTH_160_MASK	(GENMASK(12, 8) | GENMASK(20, 16) | GENMASK(28, 24))
#define TG1_PHY_WIDTH_160_CFG	0x0b0a0400
#define TG1_PHY_FREQ_CFG	0xc5080
#define TG1_PHY_FREQ_MASK	GENMASK(25, 8)
#define TG1_PHY_FREQ_5250	0x7cd5
#define TG1_WATCHDOG_BASE	0x10128000
#define TG1_WATCHDOG_TOP_15	0xf
#define TG1_CFG_STA_ADDRESS	0
#define TG1_CFG_BSS_TYPE	4
#define TG1_CFG_SSID		5
#define TG1_CFG_ADD_VAP		100
#define TG1_CFG_START_VAP	101
#define TG1_CFG_DEL_VAP		102
#define TG1_CFG_DOWN_VAP	103
#define TG1_CFG_VAP_STATE	115
#define TG1_CFG_STA_VAP_INFO	119
#define TG1_CFG_ADD_KEY		120
#define TG1_CFG_DEFAULT_KEY	121
#define TG1_CFG_DEL_KEY		122
#define TG1_CFG_EQUIPMENT	257
#define TG1_CFG_CHANNEL		292
#define TG1_CFG_BEACON		295
#define TG1_CFG_MGMT_TX_STATUS	499
#define TG1_CFG_PEER_TX_STATUS	511
#define TG1_CFG_DFS_REGION	503
#define TG1_CFG_STA_NSS		524
#define TG1_CFG_EDCA_CWMIN	41
#define TG1_CFG_BEACON_RATE	657
#define TG1_CFG_VAP		64
#define TG1_CFG_GET_KO_VERSION	709
#define TG1_CFG_HOST_TX_QUEUE	800
#define TG1_WCPU_HOST_TX_QUEUE	0x8ef80
#define TG1_CFG_STA_INFO	2001
#define TG1_CFG_STA_STATE	2002
#define TG1_CFG_STA_RATES	2005
#define TG1_CFG_STA_CAPS	2007
#define TG1_CFG_STA_RATE_SAMPLE	489
#define TG1_STA_RATE_SAMPLE_LEN	84
#define TG1_CFG_REGDOMAIN	247
#define TG1_CFG_DFS_CAC		2023
#define TG1_CFG_CALIBRATION_MODE 2024
#define TG1_DFS_REGION_CN	5
#define TG1_CFG_TX_QUEUE_EMPTY	0x13de
#define TG1_CFG_STA_TX_DEPTH	2003
#define TG1_PROTOCOL_11A	0
#define TG1_PROTOCOL_11G	4
#define TG1_PROTOCOL_HE		10
#define TG1_HE_MCS_1SS_0_7	0xfffc
#define TG1_HE_MCS_2SS_0_11	0xfffa
#define TG1_VHT_MCS_2SS_0_9	0xfffa
#define TG1_STA_RATE_LEN	200
#define TG1_STA_VAP		1
#define TG1_AP_VAP		2
#define TG1_RX_METADATA		48
#define TG1_TX_METADATA		48
#define TG1_TX_QUEUE_LIMIT	256
#define TG1_TX_QUEUE_WAKE	128
#define TG1_TX_QUEUE_LIMIT_2G	64
#define TG1_TX_QUEUE_WAKE_2G	32
#define TG1_TX_PUBLISH_BATCH	32
#define TG1_DATA_TX_SLOW_MS	40
#define TG1_DATA_TX_TIMEOUT_MS	200
#define TG1_WOE_TX_RETRIES	8
#define TG1_WOE_EAPOL_TRACE_MAX	16
#define TG1_BSS_TRAILER		20
#define TG1_SCAN_CHANNELS	43
#define TG1_MAX_STATIONS	32
#define TG1_FIRST_STATION	32
#define TG1_LINK_PEER_OFFSET	160
#define TG1_FIRST_LINK_STATION	(TG1_FIRST_STATION + TG1_LINK_PEER_OFFSET)
#define TG1_EQUIPMENT_LEN	272
#define TG1_BEACON_RSN_LEN	64
#define TG1_BEACON_MAX_LEN	856
#define TG1_BEACON_TEST_LEN	192
#define TG1_AP_VAP_BEACON_FAILED 0x5d4
#define TG1_AP_VAP_BEACON_SENT	0x5d8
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
#define TG1_PEER_CONTEXT_SIZE	4236
#define TG1_MAC_LUT_BASE	0x44000
#define TG1_MAC_GLOBAL_BASE	0x53000
#define TG1_MAC_CTRL_BASE	0x54000
#define TG1_TPU_BASE		0x55000
#define TG1_MAC_IRQ_STATUS	0x504
#define TG1_MAC_IRQ_ACK		0x404
#define TG1_MAC_IRQ_MASK	0x408
#define TG1_MAC_RX_COMPLETE	BIT(2)
#define TG1_COMMON_IRQ_ACK	0xb4
#define TG1_COMMON_IRQ_MASK	0xb8
#define TG1_COMMON_IRQ_STATUS	0x218
#define TG1_MAC_TX_COMPLETE	BIT(2)
#define TG1_BA_BASE_LO		0x6c
#define TG1_BA_BASE_HI		0x78
#define TG1_BA_DEPTH		0x60
#define TG1_BA_READ		0x84
#define TG1_BA_WRITE		0x500
#define TG1_BA_SLOTS		256
#define TG1_MSDU_ORDER		11
#define TG1_MSDU_ORDER_5G	12
#define TG1_MSDU_AMSDU_LIMIT	GENMASK(23, 20)
#define TG1_MSDU_HEADROOM	20
#define TG1_MSDU_FROM_DS	BIT(21)
#define TG1_MSDU_LINK0		BIT(28)
#define TG1_MSDU_ASYNC		1
#define TG1_TX_NOTIFY_OFFSET	36
#define TG1_TX_REQUEST_OFFSET	44
#define TG1_BAND1_SCHED_GATE	0x00a978fc
#define TG1_BA_MPDU_WINDOW	256
#define TG1_BA_REORDER_MS	60
#define TG1_BA_RETRY_MS		1000
#define TG1_RX_SEQ_CTRL		28
#define TG1_RX_TID		27
#define TG1_RX_CIPHER_MASK	GENMASK(7, 4)
#define TG1_RX_CIPHER_CCMP	2

struct tg1_rx_pool {
	__le64 *entries;
	dma_addr_t entries_dma;
	u8 *buffers;
	dma_addr_t buffers_dma;
	u16 cursor;
};

struct tg1_rx_queue {
	void __iomem *rpu;
	void __iomem *mac;
	bool irq_driven;
	struct tg1_rx_pool pools[2];
	__le64 *completion;
	dma_addr_t completion_dma;
	int irq[2];
	u32 irq_mask;
	u32 ampdu_mpdus;
	u8 band;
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

struct tg1_rx_ba {
	struct list_head list;
	struct sk_buff *frames[TG1_BA_MPDU_WINDOW];
	unsigned long arrival[TG1_BA_MPDU_WINDOW];
	u16 head;
	u16 window;
	u16 pending;
};

struct tg1_station {
	u8 address[ETH_ALEN];
	u16 id;
	u32 flags;
	u32 woe_ptk_generation;
	bool pairwise_key;
	bool woe_tk_seen;
	u8 woe_tk_digest[SHA256_DIGEST_SIZE];
	bool protected_ip_rx;
	bool sta_caps_sent;
	unsigned long associated_at;
	u8 rates[TG1_STA_RATE_LEN];
	struct tg1_rx_ba *rx_ba[TG1_TX_TID_COUNT];
	unsigned long tx_ba_retry;
	u16 tx_ba_window;
	u8 tx_ba_dialog;
	u8 tx_ba_attempts;
};

struct tg1_mgmt_tx_report {
	struct list_head list;
	u64 cookie;
	size_t len;
	bool ack;
	u8 data[];
};

struct tg1_msdu_slot {
	void *data;
	dma_addr_t dma;
	u16 len;
};

struct tg1_msdu_ring {
	void __iomem *cell;
	__le32 *entries;
	dma_addr_t dma;
	u16 producer;
	u16 reclaimed;
	u16 pending;
	u16 unpublished;
	u32 bytes;
	u32 unpublished_bytes;
	u16 slots_count;
	u8 order;
	u8 band;
	struct tg1_msdu_slot slots[TG1_TX_QUEUE_LIMIT];
};

struct tg1_native_tx {
	spinlock_t lock;
	void __iomem *notify;
	__le32 (*ba[2])[4];
	dma_addr_t ba_dma[2];
	struct tg1_msdu_ring *peers[TG1_MAX_STATIONS];
	u32 notify_addr;
	u32 irq_mask;
	u16 ba_read;
	u8 band;
	int irq;
	bool requested;
	bool active;
	bool paused;
	bool generic_notify;
	bool rx_ba_only;
	bool replay_sta_caps;
	u32 irqs;
	u64 reports;
	u64 bad_reports;
	u64 no_progress_reports;
	u64 submitted;
	u64 reclaimed;
	u64 doorbells;
	u64 single_reports;
	u64 bitmap_reports;
	u64 bitmap_acked;
	u32 pending_peak;
};

struct tg1_sta_link {
	struct completion reply_done;
	spinlock_t reply_lock;
	struct cfg80211_chan_def chandef;
	u8 bssid[ETH_ALEN];
	u8 reply[768];
	size_t reply_len;
	u16 expected_subtype;
	bool connected;
};

struct tg1_queue_query {
	spinlock_t lock;
	struct completion done;
	u8 address[ETH_ALEN] __aligned(2);
	u8 cookie;
	bool pending;
	bool empty;
	bool timed_out;
};

struct tg1_wifi {
	struct tg1_queue_query queue_query;
	struct tg1_sta_link sta_link;
	struct device *dev;
	void __iomem *tcm_load;
	void __iomem *tcm;
	void __iomem *packet;
	void __iomem *ddr;
	void __iomem *ddr_acp;
	void __iomem *peri;
	void __iomem *radar_watchdog;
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
	spinlock_t hcc_tx_lock;
	struct completion traffic;
	struct completion report;
	struct completion cal_done;
	struct completion tx_done;
	struct completion mgmt_done;
	struct completion data_done;
	struct completion factory_done;
	struct completion scan_done;
	struct completion sta_rate_done;
	spinlock_t sta_rate_lock;
	u16 sta_rate_peer;
	u8 sta_rate_mcs[2];
	u32 sta_rate_kbps[2];
	u32 heartbeat_count;
	u32 scan_bss;
	u32 mgmt_status;
	u32 data_status;
	u32 factory_status;
	u32 tx_table_addr;
	void *tx_sched_table;
	dma_addr_t tx_sched_dma;
	void *peer_context[TG1_MAX_STATIONS];
	dma_addr_t peer_context_dma[TG1_MAX_STATIONS];
	u16 factory_id;
	u64 mgmt_cookie;
	u8 mgmt_id;
	u8 scan_status;
	u8 address[ETH_ALEN];
	bool cal_accepted;
	bool host_ready;
	bool woe_selected;
	bool woe_fault;
	u32 woe_wid800;
	u32 woe_ptk_generation;
	unsigned int woe_eapol_tx_traces;
	bool ap_vap;
	bool protected_ap;
	u8 group_keys;
	u8 group_key_index;
	struct wiphy *wiphy;
	struct wireless_dev wdev;
	struct wiphy_work scan_work;
	/* The wiphy mutex and state_lock serialize tuning, CAC and AP startup. */
	struct wiphy_hrtimer_work cac_work;
	struct wiphy_work dfs_reg_work;
	struct cfg80211_chan_def dfs_chandef;
	ktime_t cac_listen_start;
	u32 cac_time_ms;
	bool dfs_vap;
	bool dfs_cn;
	bool cac_started;
	bool cac_complete;
	struct wiphy_work mgmt_report_work;
	struct wiphy_work ba_work;
	struct wiphy_work radar_work;
	spinlock_t radar_lock;
	bool radar_armed;
	bool radar_pending;
	ktime_t radar_nop_until;
	u32 cac_beacon_sent;
	u32 cac_beacon_failed;
	u32 cac_ba_producer;
	u64 cac_host_data_sent;
	struct sk_buff_head ba_actions;
	u32 woe_ba_generation;
	u16 woe_ba_peer;
	struct list_head rx_ba_sessions;
	struct delayed_work rx_ba_timeout;
	u8 ba_dialog;
	spinlock_t assoc_signal_lock;
	struct {
		u8 mac[ETH_ALEN];
		s8 dbm;
	} assoc_signal[TG1_MAX_STATIONS];
	u8 assoc_signal_next;
	struct list_head mgmt_reports;
	struct cfg80211_scan_request *scan_request;
	struct work_struct data_tx_work;
	struct delayed_work data_rx_work;
	struct napi_struct napi;
	spinlock_t napi_irq_lock;
	spinlock_t rx_sta_lock;
	bool napi_running;
	struct sk_buff_head data_tx_queue;
	struct tg1_rx_queue data_rx;
	struct tg1_native_tx native_tx;
	unsigned int native_pending;
	/* Protected by data_tx_queue.lock. */
	bool data_tx_inflight;
	u64 data_tx_ok;
	u64 data_tx_timeout;
	u64 data_tx_failed;
	u64 data_tx_slow;
	u32 data_tx_max_us;
	u64 data_tx_stops;
	u64 data_tx_wakes;
	u16 data_seq;
	u8 data_token;
	u8 data_wait_id;
	struct cfg80211_chan_def ap_chandef;
	struct ieee80211_supported_band bands[2];
	struct ieee80211_channel channels_2g[11];
	struct ieee80211_channel channels_5g[12];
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
		    file == 0x16a || file == 0x3b7 ||
		    (READ_ONCE(wifi->native_tx.requested) && (file == 0x111 || file == 0x112)))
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

static bool tg1_link_active(struct tg1_wifi *wifi)
{
	return READ_ONCE(wifi->ap_vap) || READ_ONCE(wifi->sta_link.connected);
}

static u8 tg1_active_vap(struct tg1_wifi *wifi)
{
	return wifi->sta_link.connected ? TG1_STA_VAP : TG1_AP_VAP;
}

static bool tg1_queue_ba_action(struct tg1_wifi *wifi, const u8 *frame, u16 size)
{
	struct sk_buff *skb;

	if (size < 26 || frame[24] != WLAN_CATEGORY_BACK || frame[25] > WLAN_ACTION_DELBA)
		return false;
	if (!ether_addr_equal(frame + 4, wifi->address) ||
	    !ether_addr_equal(frame + 16, wifi->address) || wifi->ba_actions.qlen >= 64)
		return true;
	if (size < (frame[25] == WLAN_ACTION_DELBA ? 30 : 33))
		return true;
	skb = alloc_skb(33, GFP_KERNEL);
	if (skb) {
		skb_put_data(skb, frame, min_t(u16, size, 33));
		skb_queue_tail(&wifi->ba_actions, skb);
		wiphy_work_queue(wifi->wiphy, &wifi->ba_work);
	}
	return true;
}

static void tg1_report_mgmt(struct tg1_wifi *wifi, u8 vap, const u8 *data, size_t len)
{
	struct wireless_dev *wdev = &wifi->wdev;
	const u8 *frame = data + TG1_RX_METADATA;
	__le16 fc;
	u16 mpdu_len;
	int freq;

	if (len < TG1_RX_METADATA + 24)
		return;
	mpdu_len = get_unaligned_le16(data + 6);
	if (mpdu_len < 24 || mpdu_len > len - TG1_RX_METADATA)
		return;
	fc = cpu_to_le16(get_unaligned_le16(frame));
	if (!ieee80211_is_mgmt(fc))
		return;
	if (vap == TG1_STA_VAP) {
		struct tg1_sta_link *link = &wifi->sta_link;

		if (ieee80211_is_auth(fc) || ieee80211_is_assoc_resp(fc))
			dev_info_ratelimited(wifi->dev, "WCPU STA management RX fc=%04x len=%u\n",
					     le16_to_cpu(fc), mpdu_len);
		spin_lock(&link->reply_lock);
		if (link->expected_subtype != U16_MAX &&
		    link->expected_subtype == (le16_to_cpu(fc) & IEEE80211_FCTL_STYPE) &&
		    mpdu_len <= sizeof(link->reply) && ether_addr_equal(frame + 4, wifi->address) &&
		    ether_addr_equal(frame + 10, link->bssid) && ether_addr_equal(frame + 16, link->bssid)) {
			memcpy(link->reply, frame, mpdu_len);
			link->reply_len = mpdu_len;
			link->expected_subtype = U16_MAX;
			complete(&link->reply_done);
		}
		spin_unlock(&link->reply_lock);
		return;
	}
	if (!smp_load_acquire(&wifi->ap_vap))
		return;
	if (ieee80211_is_action(fc) && tg1_queue_ba_action(wifi, frame, mpdu_len))
		return;
	if (ieee80211_is_assoc_req(fc) || ieee80211_is_reassoc_req(fc)) {
		unsigned int i;

		spin_lock(&wifi->assoc_signal_lock);
		i = wifi->assoc_signal_next++ % TG1_MAX_STATIONS;
		ether_addr_copy(wifi->assoc_signal[i].mac, frame + 10);
		wifi->assoc_signal[i].dbm = (s8)data[39];
		spin_unlock(&wifi->assoc_signal_lock);
	}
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

static void tg1_report_tx_queue(struct tg1_wifi *wifi, const u8 *frame, u32 len)
{
	struct tg1_queue_query *query = &wifi->queue_query;
	const u8 *payload = frame + 24;

	if (len < 32 || frame[3] != TG1_AP_VAP ||
	    get_unaligned_le16(frame + 22) != 8 || payload[6] > 1)
		return;

	spin_lock(&query->lock);
	if (query->pending && payload[7] == query->cookie &&
	    ether_addr_equal(payload, query->address)) {
		query->empty = payload[6];
		query->pending = false;
		complete(&query->done);
	}
	spin_unlock(&query->lock);
}

static int tg1_radar_watchdog_ready(struct tg1_wifi *wifi)
{
	u32 control = readl(wifi->radar_watchdog);
	u32 top = readl(wifi->radar_watchdog + 4);
	u32 count = readl(wifi->radar_watchdog + 8);

	if (!(control & BIT(0)) || top != TG1_WATCHDOG_TOP_15 || !count || count > BIT(31)) {
		dev_err_ratelimited(wifi->dev, "DFS watchdog gate CR=%#x TORR=%#x CCVR=%#x\n",
				    control, top, count);
		return -EAGAIN;
	}
	return 0;
}

static bool tg1_radar_pending(struct tg1_wifi *wifi)
{
	return READ_ONCE(wifi->radar_pending);
}

static bool tg1_radar_nop_active(struct tg1_wifi *wifi)
{
	ktime_t deadline, now;

	spin_lock_bh(&wifi->radar_lock);
	deadline = wifi->radar_nop_until;
	spin_unlock_bh(&wifi->radar_lock);
	now = ktime_get_boottime();
	if (!ktime_after(deadline, now))
		return false;

	dev_info_ratelimited(wifi->dev, "DFS CH36/50 non-occupancy active: %lld ms remaining\n",
			     ktime_ms_delta(deadline, now));
	return true;
}

static int tg1_radar_arm(struct tg1_wifi *wifi)
{
	int err = 0;

	spin_lock_bh(&wifi->radar_lock);
	if (wifi->radar_pending)
		err = -EBUSY;
	else
		WRITE_ONCE(wifi->radar_armed, true);
	spin_unlock_bh(&wifi->radar_lock);
	return err;
}

static void tg1_radar_disarm(struct tg1_wifi *wifi)
{
	spin_lock_bh(&wifi->radar_lock);
	WRITE_ONCE(wifi->radar_armed, false);
	spin_unlock_bh(&wifi->radar_lock);
}

static bool tg1_radar_finish_cac(struct tg1_wifi *wifi,
				const struct cfg80211_chan_def *chandef)
{
	bool finished;

	spin_lock_bh(&wifi->radar_lock);
	finished = wifi->radar_armed && !wifi->radar_pending;
	if (finished)
		cfg80211_cac_event(wifi->wdev.netdev, chandef, NL80211_RADAR_CAC_FINISHED,
				   GFP_ATOMIC, 0);
	spin_unlock_bh(&wifi->radar_lock);
	return finished;
}

static bool tg1_radar_start_ap(struct tg1_wifi *wifi, struct net_device *netdev)
{
	bool started;

	spin_lock_bh(&wifi->radar_lock);
	started = wifi->radar_armed && !wifi->radar_pending;
	if (started) {
		smp_store_release(&wifi->ap_vap, true);
		netif_carrier_on(netdev);
		netif_wake_queue(netdev);
	}
	spin_unlock_bh(&wifi->radar_lock);
	return started;
}

static bool tg1_radar_detector_matches(struct tg1_wifi *wifi)
{
	return (readl(wifi->peri + TG1_BAND1_DFS_STATUS) & TG1_BAND1_DFS_ACTIVE) &&
	       (readl(wifi->peri + TG1_PHY_WIDTH_CFG) & TG1_PHY_WIDTH_160_MASK) ==
			TG1_PHY_WIDTH_160_CFG &&
	       FIELD_GET(TG1_PHY_FREQ_MASK, readl(wifi->peri + TG1_PHY_FREQ_CFG)) ==
			TG1_PHY_FREQ_5250 &&
	       (readl(wifi->peri + TG1_PHY_DFS_ENABLE) & TG1_PHY_DFS_BIT) &&
	       !(readl(wifi->peri + TG1_PHY_DFS_IRQ_MASK) & TG1_PHY_DFS_BIT);
}

static int tg1_radar_detector_ready(struct tg1_wifi *wifi)
{
	bool matched;
	int err;

	err = tg1_radar_watchdog_ready(wifi);
	if (err)
		return err;
	err = read_poll_timeout(tg1_radar_detector_matches, matched,
				matched || tg1_radar_pending(wifi), 1000, 1000000,
				false, wifi);
	dev_info(wifi->dev,
		 "DFS 5180/5250 160 MHz PHY: dfs=%#x width=%#x center=%#x enable=%#x mask=%#x irq=%#x\n",
		 readl(wifi->peri + TG1_BAND1_DFS_STATUS), readl(wifi->peri + TG1_PHY_WIDTH_CFG),
		 readl(wifi->peri + TG1_PHY_FREQ_CFG), readl(wifi->peri + TG1_PHY_DFS_ENABLE),
		 readl(wifi->peri + TG1_PHY_DFS_IRQ_MASK), readl(wifi->peri + TG1_PHY_DFS_IRQ_STATUS));
	if (tg1_radar_pending(wifi))
		return -EBUSY;
	return err;
}

static int tg1_radar_suspend_tx(struct tg1_wifi *wifi)
{
	void __iomem *gate = wifi->peri + TG1_BAND1_TX_GATE;
	u32 value = readl(gate);

	if (value == U32_MAX)
		return -EIO;
	writel(value | TG1_BAND1_TX_SUSPEND, gate);
	value = readl(gate);
	return value != U32_MAX && (value & TG1_BAND1_TX_SUSPEND) ? 0 : -EIO;
}

static int tg1_hmac_dfs_radar_detect_event(struct tg1_wifi *wifi, u8 vap,
					 const u8 *data, size_t len, bool selftest)
{
	bool latched = false;
	int err = 0;

	if (len != TG1_RADAR_EVENT_LEN)
		return -EMSGSIZE;
	if (vap != TG1_AP_VAP)
		return -ENOENT;
	/* A detection may identify any occupied 20 MHz segment. */
	if (data[4] < 36 || data[4] > 64 || data[4] % 4 || data[5] > 14)
		return -EINVAL;

	spin_lock_bh(&wifi->radar_lock);
	if (wifi->radar_armed && !wifi->radar_pending) {
		/* Keep the NOP across cfg80211 resets caused by userspace fallback. */
		wifi->radar_nop_until = ktime_add_ms(ktime_get_boottime(),
						   IEEE80211_DFS_MIN_NOP_TIME_MS);
		WRITE_ONCE(wifi->radar_pending, true);
		netif_stop_queue(wifi->wdev.netdev);
		netif_carrier_off(wifi->wdev.netdev);
		/* This runs in the threaded mailbox handler before any wiphy work. */
		err = tg1_radar_watchdog_ready(wifi);
		if (!err)
			err = tg1_radar_suspend_tx(wifi);
		wiphy_work_queue(wifi->wiphy, &wifi->radar_work);
		latched = true;
	}
	spin_unlock_bh(&wifi->radar_lock);
	dev_info_ratelimited(wifi->dev,
			     "hmac_dfs_radar_detect_event: HCC 1/26 %s VAP %u class %u channel %u width %u chain %u: %s\n",
			     selftest ? "selftest" : "WCPU", vap, data[0], data[4],
			     data[5], data[7], latched ? "DFS TX stop latched" : "no DFS session or already pending");
	if (err)
		dev_err_ratelimited(wifi->dev, "DFS immediate Band 1 TX gate failed: %d\n", err);
	return 0;
}

static int tg1_receive_frame(struct tg1_wifi *wifi, const u8 *frame, u32 len,
			     bool selftest)
{
	u16 id;
	u8 type;

	if (len < TG1_HCC_HEADER || get_unaligned_le16(frame + 4) != len)
		return -EMSGSIZE;
	if (frame[1] >> 4)
		return -EPROTO;

	type = frame[0] & 0xf;
	id = get_unaligned_le16(frame + 6);
	if (type == TG1_HCC_INIT_RSP && id == TG1_HCC_RADAR_DETECTED)
		return tg1_hmac_dfs_radar_detect_event(wifi, frame[3],
						     frame + TG1_HCC_HEADER,
						     len - TG1_HCC_HEADER, selftest);
	if (type == TG1_HCC_PLATFORM && id == 0) {
		tg1_report_oam(wifi, frame + TG1_HCC_HEADER, len - TG1_HCC_HEADER);
		return 0;
	} else if (type == TG1_HCC_PLATFORM && id == TG1_HCC_READY) {
		dev_info(wifi->dev, "WCPU HCC Ready\n");
		complete(&wifi->traffic);
	} else if (type == TG1_HCC_INIT_RSP && id == 0) {
		wifi->cal_accepted = len == TG1_HCC_RADIO_READY;
		if (wifi->cal_accepted) {
			wifi->tx_table_addr = get_unaligned_le32(frame + TG1_HCC_HEADER);
			wifi->native_tx.notify_addr = get_unaligned_le32(frame + TG1_HCC_HEADER + 4);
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
		tg1_report_mgmt(wifi, frame[3], frame + TG1_HCC_HEADER, len - TG1_HCC_HEADER);
	if (type == TG1_HCC_INIT_RSP && id == TG1_HCC_CONFIG_RSP && len >= 24 &&
	    get_unaligned_le16(frame + 20) == TG1_CFG_TX_QUEUE_EMPTY) {
		tg1_report_tx_queue(wifi, frame, len);
		return 0;
	}
	if (type == TG1_HCC_INIT_RSP && id == TG1_HCC_CONFIG_RSP && len >= 32 &&
	    (get_unaligned_le16(frame + 20) == TG1_CFG_MGMT_TX_STATUS ||
	     get_unaligned_le16(frame + 20) == TG1_CFG_PEER_TX_STATUS)) {
		u32 status = get_unaligned_le32(frame + 24);

		dev_info_ratelimited(wifi->dev, "WCPU management completion VAP %u WID %u slot %u status %u user %u\n",
				     frame[3], get_unaligned_le16(frame + 20), frame[28],
				     status, get_unaligned_le16(frame + 30));
		if ((frame[3] == TG1_AP_VAP || frame[3] == TG1_STA_VAP) && frame[28] <= 15 &&
		    frame[28] == READ_ONCE(wifi->data_wait_id)) {
			wifi->data_status = status;
			complete(&wifi->data_done);
		} else if (frame[3] == TG1_AP_VAP && frame[28] == READ_ONCE(wifi->mgmt_id)) {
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
	if (type == TG1_HCC_INIT_RSP && id == TG1_HCC_CONFIG_RSP && frame[3] == TG1_AP_VAP &&
	    len >= 24 + TG1_STA_RATE_SAMPLE_LEN &&
	    get_unaligned_le16(frame + 20) == TG1_CFG_STA_RATE_SAMPLE &&
	    get_unaligned_le16(frame + 22) == TG1_STA_RATE_SAMPLE_LEN) {
		const u8 *sample = frame + 24;

		spin_lock_bh(&wifi->sta_rate_lock);
		if (wifi->sta_rate_peer && get_unaligned_le16(sample + 2) == wifi->sta_rate_peer) {
			wifi->sta_rate_mcs[0] = sample[18];
			wifi->sta_rate_mcs[1] = sample[19];
			wifi->sta_rate_kbps[0] = get_unaligned_le32(sample + 20);
			wifi->sta_rate_kbps[1] = get_unaligned_le32(sample + 36);
			wifi->sta_rate_peer = 0;
			complete(&wifi->sta_rate_done);
		}
		spin_unlock_bh(&wifi->sta_rate_lock);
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
	return 0;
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

static void tg1_native_mac_snapshot(struct tg1_wifi *wifi)
{
	void __iomem *common = wifi->peri + TG1_MAC_COMMON_BASE;
	u8 link = wifi->native_tx.band;
	void __iomem *global = wifi->peri + TG1_MAC_GLOBAL_BASE + TG1_MAC_BAND_STRIDE * link;
	void __iomem *lut = wifi->peri + TG1_MAC_LUT_BASE;
	void __iomem *tpu = wifi->peri + TG1_TPU_BASE + TG1_MAC_BAND_STRIDE * link;
	void __iomem *rpu = wifi->peri + TG1_RPU_BASE + TG1_MAC_BAND_STRIDE * link;
	void __iomem *mac;
	unsigned int queue;

	/* Registers read by the WCPU MAC enable and idle checks. */
	dev_info(wifi->dev,
		 "Native TX fetch common 008=%08x 070=%08x 074=%08x 078=%08x 07c=%08x global 008=%08x 010=%08x 018=%08x 01c=%08x 020=%08x 3e4=%08x\n",
		 readl(common + 0x8), readl(common + 0x70),
		 readl(common + TG1_TX_TABLE_BASE_LO), readl(common + TG1_TX_TABLE_BASE_HI),
		 readl(common + 0x7c), readl(global + 0x8), readl(global + 0x10),
		 readl(global + 0x18), readl(global + 0x1c), readl(global + 0x20),
		 readl(global + 0x3e4));
	dev_info(wifi->dev,
		 "Native TX fetch idle common 200=%08x 208=%08x 214=%08x global 57c=%08x LUT 008=%08x 058=%08x\n",
		 readl(common + 0x200), readl(common + 0x208), readl(common + 0x214),
		 readl(global + 0x57c), readl(lut + 0x8), readl(lut + 0x58));
	mac = wifi->peri + TG1_MAC_CTRL_BASE + TG1_MAC_BAND_STRIDE * link;
	dev_info(wifi->dev,
		 "Native TX MAC ctrl 0f4=%08x TPU 300=%08x RPU cd8=%08x\n",
		 readl(mac + 0xf4), readl(tpu + 0x300), readl(rpu + 0xcd8));
	dev_info(wifi->dev, "Native TX MAC queue occupancy %08x %08x\n",
		 readl(mac + 1320), readl(mac + 1324));
	for (queue = 0; queue < 14; queue++) {
		u32 address = readl(mac + 4 * (queue + 39));
		void __iomem *desc;
		u8 header[24], user[64];

		if (!address)
			continue;
		desc = tg1_fw_memory(wifi, address, 212);
		if (!desc)
			continue;
		memcpy_fromio(header, desc, sizeof(header));
		memcpy_fromio(user, desc + 148, sizeof(user));
		dev_info(wifi->dev, "Native TX MAC queue %u last descriptor %#x header %*phN peer %u user %*phN\n",
			 queue, address, (int)sizeof(header), header, readw(desc + 132) & 0xfff,
			 (int)sizeof(user), user);
		/* Offsets relative to the PPDU address published by the WCPU. */
		dev_info(wifi->dev, "Native TX MAC queue %u PPDU +71=%02x +72=%08x +76=%08x +80=%08x\n",
			 queue, readb(desc + 71), readl(desc + 72), readl(desc + 76),
			 readl(desc + 80));
	}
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
		if (wifi->native_tx.active && i == 1) {
			void __iomem *physical = wifi->ddr + (address - TG1_DDR_WCPU);

			dev_info(wifi->dev, "Native TX MSDU physical alias %08x %08x %08x rptr %08x\n",
				 readl(physical), readl(physical + 4),
				 readl(physical + 8),
				 readl(physical + 16 + sizeof(u32) * wifi->native_tx.band));
		}
	}
	if (wifi->native_tx.active) {
		u8 link = wifi->native_tx.band;
		void __iomem *global = wifi->peri + TG1_MAC_GLOBAL_BASE + TG1_MAC_BAND_STRIDE * link;
		void __iomem *lut = wifi->peri + TG1_MAC_LUT_BASE;
		u8 *table = wifi->tx_sched_table;
		u8 *tid = table + 2224 + 64 * TG1_FIRST_STATION;
		void __iomem *scheduler = tg1_fw_memory(wifi, 0x5f8c0, 16);
		void __iomem *band = tg1_fw_memory(wifi, 0xa94f10, 6736);
		void __iomem *cache = tg1_fw_memory(wifi, 0x8c6d0, TG1_HOST_TX_QUEUE_SIZE + 4);
		void __iomem *callback = tg1_fw_memory(wifi, 0x5faac, 8);
		void __iomem *alg_tid = tg1_fw_memory(wifi, 0x50e04 + 96 * TG1_FIRST_STATION, 12);
		void __iomem *peer_state = tg1_fw_memory(wifi, 0x55104, 4);
		void __iomem *vap_slot = tg1_fw_memory(wifi, 398888 + 4 * (TG1_AP_VAP + 506), 4);
		void __iomem *vap_offset = tg1_fw_memory(wifi, 398888 + 2610, 2);
		void __iomem *vap = NULL;
		void __iomem *selector = tg1_fw_memory(wifi, 0x57338, 4);
		void __iomem *sched = tg1_fw_memory(wifi, 0x99e420, 408);
		void __iomem *users = tg1_fw_memory(wifi, 0x6206c, 24);
		void __iomem *sta = NULL;

		spin_lock_bh(&wifi->native_tx.lock);
		dev_info(wifi->dev,
			 "Native TX notify %#x H2D %#x MAC status %#x common status %#x mask %#x BA wr %#x rd %#x TXQ %#x count %u bytes %u\n",
			 readl(wifi->native_tx.notify), readl(wifi->peri + TG1_TX_MAILBOX),
			 readl(global + TG1_MAC_IRQ_STATUS), readl(mac + TG1_COMMON_IRQ_STATUS),
			 readl(mac + TG1_COMMON_IRQ_MASK), readl(lut + TG1_BA_WRITE),
			 readl(lut + TG1_BA_READ), table[16 + TG1_FIRST_STATION],
			 get_unaligned_le16(tid), get_unaligned_le32(tid + 32));
		dma_rmb();
		dev_info(wifi->dev, "Native TX BA first %08x %08x %08x %08x last %08x\n",
			 le32_to_cpu(READ_ONCE(wifi->native_tx.ba[link][0][0])),
			 le32_to_cpu(READ_ONCE(wifi->native_tx.ba[link][0][1])),
			 le32_to_cpu(READ_ONCE(wifi->native_tx.ba[link][0][2])),
			 le32_to_cpu(READ_ONCE(wifi->native_tx.ba[link][0][3])),
			 le32_to_cpu(READ_ONCE(wifi->native_tx.ba[link][TG1_BA_SLOTS - 1][3])));
		if (scheduler && band && cache && callback)
			dev_info(wifi->dev,
				 "Native TX WCPU schedule cfg %#x ids %#x selected %u returns %u flags %#x cache DMA %#x bitmap %#x count %u alg %x/%x\n",
				 readl(band + 3708), readl(band + 3628), readl(scheduler),
				 readl(scheduler + 4), readl(scheduler + 12),
				 readl(cache + TG1_HOST_TX_QUEUE_SIZE),
				 readb(cache + 16 + TG1_FIRST_STATION),
				 readw(cache + 2224 + 64 * TG1_FIRST_STATION),
				 readl(callback), readl(callback + 4));
		if (vap_slot && vap_offset && readl(vap_slot))
			vap = tg1_fw_memory(wifi, readl(vap_slot) + readw(vap_offset), 16);
		dev_info(wifi->dev,
			 "Native TX WCPU VAP state %d peer %#x mode %u TID node %#x next %#x prev %#x queued bytes %u assigned %u\n",
			 vap ? readb(vap + 14) : -1, peer_state ? readl(peer_state) : 0,
			 selector ? readb(selector + 2) : 0, alg_tid ? readl(alg_tid) : 0,
			 alg_tid ? readl(alg_tid + 4) : 0, alg_tid ? readl(alg_tid + 8) : 0,
			 cache ? readl(cache + 2224 + 64 * TG1_FIRST_STATION + 32) : 0,
			 readb(wifi->ddr_acp + 0x2985f1));
		if (users && readw(users) > TG1_FIRST_STATION && readl(users + 20))
			sta = tg1_fw_memory(wifi, readl(users + 20) +
					    readl(users + 4) * TG1_FIRST_STATION, 982);
		if (sched)
			dev_info(wifi->dev,
				 "Native TX WCPU timer %u strategy %u/%u AC usage %u/%u/%u/%u BE list %#x tid0 %#x sta %u/%u/%u ps %#x depth %u\n",
				 readl(sched + 316), readb(sched + 400), readb(sched + 401),
				 readl(sched + 336), readl(sched + 340),
				 readl(sched + 344), readl(sched + 348), readl(sched),
				 readl(sched + 40), sta ? readb(sta + 61) : 0,
				 sta ? readb(sta + 278) : 0, sta ? readb(sta + 708) : 0,
				 sta ? readb(sta + 420) : 0, sta ? readb(sta + 810) : 0);
		if (sta)
			dev_info(wifi->dev, "Native TX WCPU TID 0 BA window %u state %#x flags %#x limit %u\n",
				 readw(sta + 432), readw(sta + 434),
				 readb(sta + 439), readb(sta + 981));
		tg1_native_mac_snapshot(wifi);
		spin_unlock_bh(&wifi->native_tx.lock);
	}
	return 0;
}

static int tg1_send_sync(struct tg1_wifi *wifi, const u8 *frame, size_t len);

static u32 tg1_firmware_ap_vap_address(struct tg1_wifi *wifi)
{
	const u32 chip = 0x61628;
	u32 address = readl(wifi->tcm + chip + 4 * (TG1_AP_VAP + 506));

	return address ? address + readw(wifi->tcm + chip + 2610) : 0;
}

static int tg1_radar_tx_snapshot(struct tg1_wifi *wifi, bool start)
{
	u32 address = tg1_firmware_ap_vap_address(wifi);
	void __iomem *vap;
	u32 sent, failed, ba_producer;
	u64 host_data;

	if (!address)
		return -ENODATA;
	vap = tg1_fw_memory(wifi, address, TG1_AP_VAP_BEACON_SENT + sizeof(u32));
	if (!vap)
		return -EFAULT;
	failed = readl(vap + TG1_AP_VAP_BEACON_FAILED);
	sent = readl(vap + TG1_AP_VAP_BEACON_SENT);
	/* Band 1 data BA completions advance this MAC ring producer. */
	ba_producer = readl(wifi->peri + TG1_MAC_LUT_BASE + TG1_BA_WRITE + sizeof(u32));
	if (ba_producer == U32_MAX)
		return -EIO;
	spin_lock_bh(&wifi->data_tx_queue.lock);
	host_data = wifi->data_tx_ok;
	spin_unlock_bh(&wifi->data_tx_queue.lock);
	dev_info(wifi->dev,
		 "DFS CAC TX window %s: beacon_sent=%u beacon_failed=%u ba_producer=%#x host_data_tx_ok=%llu\n",
		 start ? "start" : "end", sent, failed, ba_producer, host_data);
	if (start) {
		wifi->cac_beacon_sent = sent;
		wifi->cac_beacon_failed = failed;
		wifi->cac_ba_producer = ba_producer;
		wifi->cac_host_data_sent = host_data;
		return 0;
	}
	return sent == wifi->cac_beacon_sent && failed == wifi->cac_beacon_failed &&
	       ba_producer == wifi->cac_ba_producer && host_data == wifi->cac_host_data_sent ? 0 : -EIO;
}

static int tg1_beacon_snapshot(struct tg1_wifi *wifi, bool transmit)
{
	const size_t header = TG1_HCC_HEADER + TG1_TX_METADATA;
	const size_t fixed = offsetof(struct ieee80211_mgmt, u.beacon.variable);
	void __iomem *vap, *beacon;
	u8 *packet, *bytes;
	u32 index, frame;
	u16 len;
	unsigned int i;
	int err = 0;

	index = tg1_firmware_ap_vap_address(wifi);
	if (!index)
		return -ENODATA;
	vap = tg1_fw_memory(wifi, index, 1500);
	if (!vap)
		return -EFAULT;
	frame = readl(vap + 1236);
	len = readw(vap + 1246);
	dev_info(wifi->dev, "WCPU AP VAP %#x mode %u protocol %u channel %u beacon %#x len %u\n",
		 index, readb(vap + 4), readb(vap + 15), readb(vap + 16), frame, len);
	dev_info(wifi->dev, "WCPU AP Beacon TX counters failed=%u sent=%u\n",
		 readl(vap + TG1_AP_VAP_BEACON_FAILED), readl(vap + TG1_AP_VAP_BEACON_SENT));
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
				tg1_receive_frame(wifi, wifi->rx, length, false);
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

static int tg1_woe_schedule_peer(void *context, u16 peer, u8 tid)
{
	struct tg1_wifi *wifi = context;
	void __iomem *notify;
	u32 request;

	if (peer >= 1024 || tid >= 8)
		return -EINVAL;
	notify = tg1_fw_memory(wifi, wifi->native_tx.notify_addr + TG1_TX_NOTIFY_OFFSET +
			       sizeof(u32), sizeof(u32));
	if (!notify)
		return -EINVAL;
	/* The stock WOE callback leaves the scheduler override bit clear. */
	request = BIT(0) | ((u32)tid << 1) | ((u32)peer << 5) |
		  BIT(20) | (TG1_AP_VAP << 22);
	spin_lock_bh(&wifi->radar_lock);
	if (wifi->radar_pending) {
		spin_unlock_bh(&wifi->radar_lock);
		return -ENETDOWN;
	}
	writel(request, notify);
	wmb();
	spin_unlock_bh(&wifi->radar_lock);
	tg1_mailbox_send(wifi, TG1_MAILBOX_TX_SCHEDULE);
	return 0;
}

static int tg1_submit(struct tg1_wifi *wifi, const u8 *frame, u32 length)
{
	struct tg1_ring *ring = &wifi->rings[0];
	struct tg1_desc *desc;
	u16 id = get_unaligned_le16(frame + 6);
	bool ap_tx = frame[3] == TG1_AP_VAP &&
		     (id == TG1_HCC_TX_MGMT ||
		      (id == TG1_HCC_CONFIG_REQ && length >= 24 &&
		       (get_unaligned_le16(frame + 20) == TG1_CFG_START_VAP ||
		        get_unaligned_le16(frame + 20) == TG1_CFG_BEACON)));
	int err = 0;
	u32 posted;

	lockdep_assert_held(&wifi->state_lock);
	if (length > TG1_RING_MAX_FRAME)
		return -EMSGSIZE;
	if (ap_tx) {
		spin_lock_bh(&wifi->radar_lock);
		if (wifi->radar_pending) {
			err = -ENETDOWN;
			goto unlock_radar;
		}
	}
	spin_lock(&wifi->hcc_tx_lock);
	posted = le32_to_cpu(READ_ONCE(ring->posted));
	if (posted != le32_to_cpu(READ_ONCE(ring->consumed))) {
		err = -EBUSY;
		goto unlock_hcc;
	}
	desc = &wifi->desc[posted % TG1_RING_SLOTS];
	memcpy(wifi->tx, frame, length);
	reinit_completion(&wifi->tx_done);
	desc->source = cpu_to_le64(wifi->tx_dma);
	desc->destination = 0;
	desc->length = cpu_to_le32(length);
	desc->count = cpu_to_le32(1);
	dma_wmb();
	WRITE_ONCE(ring->posted, cpu_to_le32(posted + 1));
unlock_hcc:
	spin_unlock(&wifi->hcc_tx_lock);
unlock_radar:
	if (ap_tx)
		spin_unlock_bh(&wifi->radar_lock);
	if (!err)
		tg1_mailbox_send(wifi, TG1_MAILBOX_TX);
	return err;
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

	if (wifi->woe_selected)
		return -EBUSY;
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

static u16 tg1_ring_advance(u16 cursor, unsigned int depth)
{
	unsigned int next = (cursor & TG1_RX_RING_INDEX) + 1;

	if (next == depth)
		return (cursor ^ TG1_RX_RING_PHASE) & TG1_RX_RING_PHASE;
	return (cursor & TG1_RX_RING_PHASE) | next;
}

static bool tg1_ring_count(u16 head, u16 tail, unsigned int depth, unsigned int *count)
{
	unsigned int first = head & TG1_RX_RING_INDEX;
	unsigned int last = tail & TG1_RX_RING_INDEX;

	if (first >= depth || last >= depth)
		return false;
	if ((head ^ tail) & TG1_RX_RING_PHASE)
		last += depth;
	if (last < first || last - first > depth)
		return false;
	*count = last - first;
	return true;
}

static void tg1_tx_maybe_wake(struct tg1_wifi *wifi)
{
	struct net_device *netdev = wifi->wdev.netdev;
	unsigned int wake = (wifi->native_tx.band || wifi->woe_selected) ?
			    TG1_TX_QUEUE_WAKE : TG1_TX_QUEUE_WAKE_2G;

	if (wifi->data_tx_queue.qlen + wifi->native_pending + wifi->data_tx_inflight > wake ||
	    !netif_queue_stopped(netdev) || !tg1_link_active(wifi))
		return;
	spin_lock_bh(&wifi->radar_lock);
	if (!wifi->radar_pending) {
		wifi->data_tx_wakes++;
		netif_wake_queue(netdev);
	}
	spin_unlock_bh(&wifi->radar_lock);
}

static void tg1_native_update_txq(struct tg1_wifi *wifi, u16 user, struct tg1_msdu_ring *ring)
{
	u8 *table = wifi->tx_sched_table;
	u8 *tid = table + 2224 + 64 * user;
	u16 pending = ring->pending - ring->unpublished;

	WRITE_ONCE(*(__le16 *)table, cpu_to_le16(jiffies_to_msecs(jiffies)));
	if (pending)
		WRITE_ONCE(*(__le16 *)(tid + 16), cpu_to_le16(jiffies_to_msecs(jiffies)));
	WRITE_ONCE(*(__le16 *)tid, cpu_to_le16(pending));
	WRITE_ONCE(*(__le32 *)(tid + 32), cpu_to_le32(ring->bytes - ring->unpublished_bytes));
	WRITE_ONCE(table[16 + user], pending ? BIT(0) : 0);
}

static void tg1_native_reclaim(struct tg1_wifi *wifi, u32 report)
{
	struct tg1_native_tx *tx = &wifi->native_tx;
	struct net_device *netdev = wifi->wdev.netdev;
	unsigned int user = report & GENMASK(11, 0), count, done;
	struct tg1_msdu_ring *ring;
	unsigned int bytes = 0;
	u16 rptr;

	if (!(report & BIT(31)) || (report & GENMASK(15, 12)))
		goto invalid;
	if (user >= TG1_FIRST_LINK_STATION && user < TG1_FIRST_LINK_STATION + TG1_MAX_STATIONS)
		user -= TG1_FIRST_LINK_STATION - TG1_FIRST_STATION;
	if (user < TG1_FIRST_STATION || user >= TG1_FIRST_STATION + TG1_MAX_STATIONS)
		goto invalid;
	ring = tx->peers[user - TG1_FIRST_STATION];
	if (!ring)
		goto invalid;
	rptr = readl(ring->cell + 16 + sizeof(u32) * tx->band);
	if (!tg1_ring_count(ring->reclaimed, rptr, ring->slots_count, &count) ||
	    count > ring->pending - ring->unpublished)
		goto invalid;
	if (!count) {
		tx->no_progress_reports++;
		return;
	}

	dma_rmb();
	for (done = 0; done < count; done++) {
		struct tg1_msdu_slot *slot =
			&ring->slots[ring->reclaimed & (TG1_TX_QUEUE_LIMIT - 1)];

		dma_unmap_single(wifi->dev, slot->dma, slot->len + TG1_MSDU_HEADROOM,
				 DMA_BIDIRECTIONAL);
		bytes += slot->len;
		kfree(slot->data);
		slot->data = NULL;
		ring->reclaimed = tg1_ring_advance(ring->reclaimed, ring->slots_count);
	}
	ring->pending -= count;
	ring->bytes -= bytes;
	tx->reclaimed += count;
	tg1_native_update_txq(wifi, user, ring);
	spin_lock_bh(&wifi->data_tx_queue.lock);
	wifi->native_pending -= count;
	wifi->data_tx_ok += count;
	netdev->stats.tx_packets += count;
	netdev->stats.tx_bytes += bytes;
	tg1_tx_maybe_wake(wifi);
	spin_unlock_bh(&wifi->data_tx_queue.lock);
	return;

invalid:
	tx->bad_reports++;
	dev_warn_ratelimited(wifi->dev, "Unexpected TX BA report %#08x\n", report);
}

static bool tg1_poll_tx(struct tg1_wifi *wifi, unsigned int budget)
{
	struct tg1_native_tx *tx = &wifi->native_tx;
	void __iomem *lut = wifi->peri + TG1_MAC_LUT_BASE;
	unsigned int count, limit;
	u32 offset = sizeof(u32) * tx->band;
	u16 producer;
	bool more = false;

	spin_lock_bh(&tx->lock);
	if (!READ_ONCE(tx->active))
		goto unlock;
	producer = readl(lut + TG1_BA_WRITE + offset);
	if (!tg1_ring_count(tx->ba_read, producer, TG1_BA_SLOTS, &count)) {
		tx->bad_reports++;
		goto unlock;
	}
	limit = min(budget, count);
	more = count > limit;
	dma_rmb();
	while (limit--) {
		const __le32 *raw = tx->ba[tx->band][tx->ba_read & TG1_RX_RING_INDEX];
		u32 report = le32_to_cpu(READ_ONCE(raw[3]));

		tx->ba_read = tg1_ring_advance(tx->ba_read, TG1_BA_SLOTS);
		tx->reports++;
		if (report & BIT(31)) {
			if (report & BIT(28)) {
				tx->bitmap_reports++;
				tx->bitmap_acked += hweight32(le32_to_cpu(READ_ONCE(raw[0]))) +
						    hweight32(le32_to_cpu(READ_ONCE(raw[1])));
			} else {
				tx->single_reports++;
			}
		}
		tg1_native_reclaim(wifi, report);
	}
	writel(tx->ba_read, lut + TG1_BA_READ + offset);
unlock:
	spin_unlock_bh(&tx->lock);
	return more;
}

static void tg1_mask_data_irqs(struct tg1_wifi *wifi, bool masked)
{
	struct tg1_native_tx *tx = &wifi->native_tx;
	struct tg1_rx_queue *rx = &wifi->data_rx;

	if (tx->active) {
		void __iomem *common = wifi->peri + TG1_MAC_COMMON_BASE;
		u32 complete = TG1_MAC_TX_COMPLETE << tx->band;

		writel(masked ? ~0U : ~complete, common + TG1_COMMON_IRQ_MASK);
	}
	if (rx->rpu && rx->irq_driven)
		writel(masked ? ~0U : ~TG1_MAC_RX_COMPLETE, rx->mac + TG1_MAC_IRQ_MASK);
}

static irqreturn_t tg1_data_irq(int irq, void *data)
{
	struct tg1_wifi *wifi = data;
	struct tg1_native_tx *tx = &wifi->native_tx;
	struct tg1_rx_queue *rx = &wifi->data_rx;
	void __iomem *common = wifi->peri + TG1_MAC_COMMON_BASE;
	unsigned long flags;
	u32 complete;
	irqreturn_t result = IRQ_NONE;

	spin_lock_irqsave(&wifi->napi_irq_lock, flags);
	if (!wifi->napi_running)
		goto unlock;
	if (irq == tx->irq) {
		if (!tx->active)
			goto unlock;
		complete = TG1_MAC_TX_COMPLETE << tx->band;
		if (!(readl(common + TG1_COMMON_IRQ_STATUS) & complete))
			goto unlock;
		WRITE_ONCE(tx->irqs, tx->irqs + 1);
	} else {
		if (!(readl(rx->mac + TG1_MAC_IRQ_STATUS) & TG1_MAC_RX_COMPLETE))
			goto unlock;
	}
	if (napi_schedule_prep(&wifi->napi)) {
		tg1_mask_data_irqs(wifi, true);
		if (irq == tx->irq)
			writel(TG1_MAC_TX_COMPLETE << tx->band, common + TG1_COMMON_IRQ_ACK);
		else
			writel(TG1_MAC_RX_COMPLETE, rx->mac + TG1_MAC_IRQ_ACK);
		__napi_schedule_irqoff(&wifi->napi);
	}
	result = IRQ_HANDLED;
unlock:
	spin_unlock_irqrestore(&wifi->napi_irq_lock, flags);
	return result;
}

static int tg1_set_tx_schedule(struct tg1_wifi *wifi, bool enable, u8 band)
{
	u8 message[TG1_HCC_HEADER + 4] = { [1] = 1, [3] = TG1_AP_VAP,
		[4] = sizeof(message), [6] = 41, [12] = enable, [13] = 1,
		[14] = band };

	return tg1_send_sync(wifi, message, sizeof(message));
}

static int tg1_native_start(struct tg1_wifi *wifi, unsigned int band)
{
	struct tg1_native_tx *tx = &wifi->native_tx;
	void __iomem *mac = wifi->peri + TG1_MAC_GLOBAL_BASE + TG1_MAC_BAND_STRIDE * band;
	void __iomem *lut = wifi->peri + TG1_MAC_LUT_BASE;
	void __iomem *common = wifi->peri + TG1_MAC_COMMON_BASE;
	u32 link_offset = sizeof(u32) * band;
	u32 complete = TG1_MAC_TX_COMPLETE << band;
	unsigned long flags;
	int err;

	if (wifi->woe_selected)
		return -EBUSY;
	if (!tx->requested)
		return 0;
	if (tx->irq <= 0 || wifi->native_pending)
		return -EBUSY;
	tx->band = band;
	tx->notify = tg1_fw_memory(wifi, tx->notify_addr + TG1_TX_NOTIFY_OFFSET +
				    band * sizeof(u32), sizeof(u32));
	if (!tx->notify)
		return -EINVAL;
	if (!tx->ba[band]) {
		tx->ba[band] = dmam_alloc_coherent(wifi->dev, TG1_BA_SLOTS * sizeof(*tx->ba[band]),
					     &tx->ba_dma[band], GFP_KERNEL);
		if (!tx->ba[band])
			return -ENOMEM;
	}
	err = tg1_set_tx_schedule(wifi, true, tx->band);
	if (err)
		return err;

	tx->ba_read = readl(lut + TG1_BA_WRITE + link_offset);
	writel(tx->ba_read, lut + TG1_BA_READ + link_offset);
	writel(0, lut + TG1_BA_BASE_HI + link_offset);
	writel(lower_32_bits(tx->ba_dma[band]), lut + TG1_BA_BASE_LO + link_offset);
	writel((readl(lut + TG1_BA_DEPTH + link_offset) & 0xffff0000) | TG1_BA_SLOTS,
	       lut + TG1_BA_DEPTH + link_offset);
	writel((readl(lut + 0x58) | BIT(9)) & ~BIT(11), lut + 0x58);
	dev_info(wifi->dev, "Native TX LUT control %#x BA control %#x\n",
		 readl(lut + 8), readl(lut + 0x58));
	writel(readl(common + 0x7c) | BIT(7), common + 0x7c);
	/* The MAC Global MLO link ID selects the LUT and BA link banks. */
	writel((readl(mac + 0x1c) & ~3U) | band, mac + 0x1c);
	tx->irq_mask = readl(common + TG1_COMMON_IRQ_MASK);
	writel(complete, common + TG1_COMMON_IRQ_ACK);
	tx->paused = false;
	spin_lock_irqsave(&wifi->napi_irq_lock, flags);
	WRITE_ONCE(tx->active, true);
	if (!test_bit(NAPI_STATE_SCHED, &wifi->napi.state))
		writel(~complete, common + TG1_COMMON_IRQ_MASK);
	spin_unlock_irqrestore(&wifi->napi_irq_lock, flags);
	enable_irq(tx->irq);
	dev_info(wifi->dev, "Native TX link %u BA ring %pad read %#x IRQ %d\n", band, &tx->ba_dma[band],
		 tx->ba_read, tx->irq);
	return 0;
}

static void tg1_native_stop(struct tg1_wifi *wifi)
{
	struct tg1_native_tx *tx = &wifi->native_tx;
	void __iomem *common = wifi->peri + TG1_MAC_COMMON_BASE;
	unsigned long flags;

	if (!tx->active)
		return;
	tg1_set_tx_schedule(wifi, false, wifi->native_tx.band);
	spin_lock_irqsave(&wifi->napi_irq_lock, flags);
	WRITE_ONCE(tx->active, false);
	writel(~0U, common + TG1_COMMON_IRQ_MASK);
	spin_unlock_irqrestore(&wifi->napi_irq_lock, flags);
	disable_irq(tx->irq);
	spin_lock_bh(&tx->lock);
	spin_unlock_bh(&tx->lock);
	writel(tx->irq_mask, common + TG1_COMMON_IRQ_MASK);
	/* Outstanding mappings remain valid until the device is reset. */
}

static u32 tg1_native_cell_config(const struct tg1_msdu_ring *ring)
{
	u32 config = (TG1_MSDU_LINK0 << ring->band) | (ring->order << 16);

	if (ring->band)
		config |= TG1_MSDU_AMSDU_LIMIT; /* Maximum from the stock link 1 cell. */
	return config;
}

static int tg1_native_push(struct tg1_wifi *wifi, u16 user, const struct sk_buff *skb)
{
	struct tg1_native_tx *tx = &wifi->native_tx;
	unsigned int peer = user - TG1_FIRST_STATION;
	struct tg1_msdu_ring *ring;
	struct tg1_msdu_slot *slot;
	unsigned int index, len = skb->len + TG1_MSDU_HEADROOM;
	dma_addr_t address;
	void *data;
	int ret = -ENOMEM;

	if (peer >= TG1_MAX_STATIONS)
		return -EINVAL;
	ring = tx->peers[peer];
	if (!ring) {
		ring = devm_kzalloc(wifi->dev, sizeof(*ring), GFP_KERNEL);
		if (!ring)
			goto out;
		ring->cell = tg1_fw_memory(wifi, wifi->tx_table_addr +
			    user * TG1_TX_TID_COUNT * TG1_TX_TABLE_CELL_SIZE, TG1_TX_TABLE_CELL_SIZE);
		if (!ring->cell) {
			ret = -EINVAL;
			goto free_ring;
		}
		ring->order = tx->band ? TG1_MSDU_ORDER_5G : TG1_MSDU_ORDER;
		ring->slots_count = BIT(ring->order);
		ring->band = tx->band;
		ring->entries = dmam_alloc_coherent(wifi->dev, 2 * ring->slots_count * sizeof(__le32),
						   &ring->dma, GFP_KERNEL);
		if (!ring->entries)
			goto free_ring;
		spin_lock_bh(&tx->lock);
		writel(lower_32_bits(ring->dma), ring->cell);
		writel(lower_32_bits(ring->dma) + ring->slots_count * sizeof(__le32), ring->cell + 4);
		writel(0, ring->cell + 12);
		writel(0, ring->cell + 16);
		writel(0, ring->cell + 20);
		writel(0, ring->cell + 24);
		writel(tg1_native_cell_config(ring), ring->cell + 8);
		tx->peers[peer] = ring;
		spin_unlock_bh(&tx->lock);
	}

	data = kzalloc(len, GFP_KERNEL);
	if (!data)
		goto out;
	ret = skb_copy_bits(skb, 0, data + TG1_MSDU_HEADROOM, skb->len);
	if (ret)
		goto free_data;
	/* MAC also writes the MSDU header before reporting completion. */
	address = dma_map_single(wifi->dev, data, len, DMA_BIDIRECTIONAL);
	if (dma_mapping_error(wifi->dev, address)) {
		ret = -EIO;
		goto free_data;
	}
	spin_lock_bh(&tx->lock);
	index = ring->producer & TG1_RX_RING_INDEX;
	slot = &ring->slots[index & (TG1_TX_QUEUE_LIMIT - 1)];
	if (WARN_ON_ONCE(slot->data)) {
		spin_unlock_bh(&tx->lock);
		dma_unmap_single(wifi->dev, address, len, DMA_BIDIRECTIONAL);
		ret = -ENOSPC;
		goto free_data;
	}
	slot->dma = address;
	slot->data = data;
	slot->len = skb->len;
	spin_lock_bh(&wifi->data_tx_queue.lock);
	wifi->native_pending++;
	spin_unlock_bh(&wifi->data_tx_queue.lock);
	WRITE_ONCE(ring->entries[index + ring->slots_count], cpu_to_le32(lower_32_bits(address)));
	WRITE_ONCE(ring->entries[index], cpu_to_le32(TG1_MSDU_FROM_DS | skb->len));
	ring->producer = tg1_ring_advance(ring->producer, ring->slots_count);
	ring->pending++;
	ring->bytes += skb->len;
	ring->unpublished++;
	ring->unpublished_bytes += skb->len;
	if (!ring->band) {
		dma_wmb();
		writel(tg1_native_cell_config(ring) | ring->producer, ring->cell + 8);
		ring->unpublished = 0;
		ring->unpublished_bytes = 0;
		tg1_native_update_txq(wifi, user, ring);
	}
	tx->submitted++;
	tx->pending_peak = max(tx->pending_peak, READ_ONCE(wifi->native_pending));
	spin_unlock_bh(&tx->lock);
	return TG1_MSDU_ASYNC;

free_data:
	kfree(data);
	goto out;
free_ring:
	devm_kfree(wifi->dev, ring);
out:
	return ret;
}

static void tg1_native_kick(struct tg1_wifi *wifi)
{
	struct tg1_native_tx *tx = &wifi->native_tx;
	u32 notify = BIT(0) | ((u32)tx->band << 20) | (TG1_AP_VAP << 22);
	unsigned int i, pending_user = 0, peers = 0;
	bool published = !tx->band;

	if (tx->paused || tg1_radar_pending(wifi))
		return;
	spin_lock_bh(&tx->lock);
	for (i = 0; i < TG1_MAX_STATIONS; i++) {
		struct tg1_msdu_ring *ring = tx->peers[i];
		u16 user = TG1_FIRST_STATION + i;

		if (!ring || !ring->pending)
			continue;
		pending_user = user;
		peers++;
		if (!ring->unpublished)
			continue;
		dma_wmb();
		writel(tg1_native_cell_config(ring) | ring->producer, ring->cell + 8);
		ring->unpublished = 0;
		ring->unpublished_bytes = 0;
		tg1_native_update_txq(wifi, user, ring);
		published = true;
	}
	if (published) {
		/* Supply a TID 0 user hint when only a single peer has queued frames. */
		if (!tx->generic_notify)
			notify |= BIT(15) | (peers == 1 ? pending_user << 5 : 0);
		writel(notify, tx->notify);
		tx->doorbells++;
	}
	spin_unlock_bh(&tx->lock);
	if (published)
		tg1_mailbox_send(wifi, TG1_MAILBOX_TX_SCHEDULE);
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
	if ((events & TG1_MAILBOX_WOE_FEEDBACK) && READ_ONCE(wifi->woe_selected))
		hsan_woe_sched_feedback_irq(wifi->dev);
	if (events & TG1_MAILBOX_TX_DONE) {
		struct tg1_ring *tx = &wifi->rings[0];
		__le32 copied;

		spin_lock(&wifi->hcc_tx_lock);
		copied = READ_ONCE(tx->copied);
		/* Bit 12 returns ownership of the coherent HCC bounce buffer. */
		if (copied == READ_ONCE(tx->posted) && copied != READ_ONCE(tx->consumed)) {
			dma_rmb();
			WRITE_ONCE(tx->consumed, copied);
			complete(&wifi->tx_done);
		}
		spin_unlock(&wifi->hcc_tx_lock);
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

static int tg1_verify_woe_tx_queue(struct tg1_wifi *wifi)
{
	u32 value;
	int err;

	err = readl_poll_timeout(wifi->tcm + TG1_WCPU_HOST_TX_QUEUE, value,
				 value == wifi->woe_wid800, 50, 50000);
	if (err)
		dev_err(wifi->dev, "WCPU WID 800 readback %#x expected %#x\n",
			value, wifi->woe_wid800);
	return err;
}

static int tg1_host_ready(struct tg1_wifi *wifi, bool woe)
{
	u8 frame[16] = { [1] = 1, [4] = 16, [6] = TG1_HCC_HOST_READY, [13] = 4 };
	int err;

	if (!wifi->cal_accepted)
		return -EAGAIN;
	if (wifi->woe_selected || (woe && (wifi->host_ready || wifi->wiphy)))
		return -EBUSY;
	if (woe) {
		u32 wid800;
		__le32 config;

		/* A partial WOE publication requires a cold restart. */
		wifi->woe_selected = true;
		err = hsan_woe_prepare(wifi->dev, wifi->peri, &wid800);
		if (err)
			return err;
		config = cpu_to_le32(wid800);
		err = tg1_configure_vap(wifi, TG1_CFG_VAP, TG1_CFG_HOST_TX_QUEUE,
					(const u8 *)&config, sizeof(config));
		if (err)
			return err;
		wifi->woe_wid800 = wid800;
		err = tg1_verify_woe_tx_queue(wifi);
		if (err)
			return err;
		dev_info(wifi->dev, "WCPU WID 800 readback %#x\n", wid800);
		frame[12] = 1;
	}
	err = tg1_submit(wifi, frame, sizeof(frame));
	if (err)
		return err;
	if (!wait_for_completion_timeout(&wifi->tx_done, msecs_to_jiffies(500)))
		return tg1_command_timeout(wifi);
	if (woe) {
		dev_info(wifi->dev, "WCPU transport completed WID 800 and WOE host-ready\n");
		err = hsan_woe_verify(wifi->dev);
		if (err)
			return err;
	} else {
		dev_info(wifi->dev, "WCPU consumed host-ready notice with the NP path disabled\n");
	}
	wifi->host_ready = true;
	return 0;
}

static int tg1_create_vap(struct tg1_wifi *wifi, u8 vap, u8 mode, u8 band)
{
	/* The firmware uses band and HAL device indices in separate fields. */
	u8 create[52] = { [0] = mode, [1] = TG1_CFG_VAP, [8] = vap,
			  [21] = band, [22] = band, [24] = 1 };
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

static int tg1_set_channel(struct tg1_wifi *wifi, u8 vap, u8 band, u8 channel, u8 width)
{
	const u8 setting[4] = { band, width, channel, 0 };

	return tg1_configure_vap(wifi, vap, TG1_CFG_CHANNEL, setting, sizeof(setting));
}

static int tg1_start_vap(struct tg1_wifi *wifi, u8 vap, u8 protocol, u8 band, u8 width)
{
	const u8 start[12] = { 1, protocol, band, width };
	const u8 state = vap == TG1_AP_VAP ? 1 : 4;
	int err;

	err = tg1_configure_vap(wifi, vap, TG1_CFG_VAP_STATE, &state, sizeof(state));
	if (err)
		return err;
	return tg1_configure_vap(wifi, vap, TG1_CFG_START_VAP, start, sizeof(start));
}

static void tg1_stop_firmware_vap(struct tg1_wifi *wifi, u8 vap, u8 mode);

static int tg1_scan_fw(struct tg1_wifi *wifi, const struct cfg80211_scan_request *request,
		       enum nl80211_band band, bool passive)
{
	u8 frame[TG1_HCC_HEADER + 512] = { [1] = 1, [3] = TG1_STA_VAP, [6] = TG1_HCC_SCAN_REQ };
	u8 *scan = frame + TG1_HCC_HEADER;
	unsigned int i, n_channels = 0;
	u8 radio = band == NL80211_BAND_5GHZ;
	int err;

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

		/* Scan VAP startup lacks a verified silent tuning sequence on DFS. */
		if (chan->flags & IEEE80211_CHAN_RADAR)
			continue;
		if (chan->band != band || needs_passive != passive)
			continue;
		entry[0] = chan->hw_value;
		entry[1] = chan->band == NL80211_BAND_5GHZ;
		if (chan->band == NL80211_BAND_2GHZ)
			entry[3] = chan->hw_value - 1;
		else if (chan->hw_value >= 149)
			entry[3] = 20 + (chan->hw_value - 149) / 4;
		else
			entry[3] = (chan->hw_value - 36) / 4;
		n_channels++;
	}
	if (!n_channels)
		return 0;
	err = tg1_create_vap(wifi, TG1_STA_VAP, 1, radio);
	if (err)
		return err;
	err = tg1_set_channel(wifi, TG1_STA_VAP, radio, scan[320], 0);
	if (!err)
		err = tg1_start_vap(wifi, TG1_STA_VAP, radio ? TG1_PROTOCOL_11A : 3, radio, 0);
	if (err)
		goto stop;

	scan[492] = n_channels;
	put_unaligned_le16(150, scan + 494);
	scan[498] = 8;
	scan[499] = TG1_STA_VAP;
	wifi->scan_bss = 0;
	reinit_completion(&wifi->scan_done);
	err = tg1_send_sync(wifi, frame, sizeof(frame));
	if (!err) {
		if (!wait_for_completion_timeout(&wifi->scan_done,
						 msecs_to_jiffies(1000 + n_channels * 250)))
			err = -ETIMEDOUT;
		else if (wifi->scan_status)
			err = -EIO;
	}
stop:
	tg1_stop_firmware_vap(wifi, TG1_STA_VAP, 1);
	return err;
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
	enum nl80211_band band;
	int err = 0;

	mutex_lock(&wifi->state_lock);
	if (tg1_link_active(wifi) || wifi->dfs_vap ||
	    tg1_radar_pending(wifi) || !netif_running(request->wdev->netdev)) {
		err = -EBUSY;
	} else {
		for (band = NL80211_BAND_2GHZ; band <= NL80211_BAND_5GHZ && !err; band++) {
			err = tg1_scan_fw(wifi, request, band, false);
			if (!err)
				err = tg1_scan_fw(wifi, request, band, true);
		}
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
	if (wifi->ap_vap || wifi->scan_request || wifi->dfs_vap || tg1_radar_pending(wifi))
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
static void tg1_replace_rx_ba(struct tg1_wifi *wifi, struct tg1_station *sta,
			      u8 tid, struct tg1_rx_ba *ba);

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
		return TG1_PROTOCOL_11A;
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

static bool tg1_dfs_target(const struct cfg80211_chan_def *chandef)
{
	return chandef->chan->band == NL80211_BAND_5GHZ &&
	       chandef->chan->hw_value == 36 &&
	       chandef->width == NL80211_CHAN_WIDTH_160 &&
	       chandef->center_freq1 == 5250 &&
	       !chandef->center_freq2 && !chandef->freq1_offset &&
	       !chandef->punctured;
}

/* The firmware encodes the primary position within its bonded channel. */
static int tg1_ap_bandwidth(const struct cfg80211_chan_def *chandef)
{
	int delta = chandef->center_freq1 - chandef->chan->center_freq;

	switch (chandef->width) {
	case NL80211_CHAN_WIDTH_20_NOHT:
	case NL80211_CHAN_WIDTH_20:
		return 0;
	case NL80211_CHAN_WIDTH_40:
		if (delta == 10)
			return 1;
		if (delta == -10)
			return 2;
		return -EINVAL;
	case NL80211_CHAN_WIDTH_80:
		switch (delta) {
		case 30:
			return 3;
		case -10:
			return 4;
		case 10:
			return 5;
		case -30:
			return 6;
		default:
			return -EINVAL;
		}
	case NL80211_CHAN_WIDTH_160:
		return tg1_dfs_target(chandef) ? 7 : -EOPNOTSUPP;
	default:
		return -EOPNOTSUPP;
	}
}

static int tg1_dfs_calibration_mode(struct tg1_wifi *wifi, u8 mode)
{
	return tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_CALIBRATION_MODE,
				 &mode, sizeof(mode));
}

static int tg1_dfs_apply_cn_channels(struct tg1_wifi *wifi)
{
	/* WID 247 uses the firmware's channel indices and 16-byte class records. */
	static const struct {
		u16 first_freq;
		u8 count;
		u8 spacing;
		u8 first_index;
		u8 band;
		u8 width;
		u8 dfs;
	} classes[] = {
		{ 2412, 11,  5,  0, 0, 4, 0 },
		{ 5180,  4, 20,  0, 1, 5, 0 },
		{ 5260,  4, 20,  4, 1, 5, 1 },
		{ 5745,  4, 20, 20, 1, 5, 0 },
	};
	u8 regdomain[8 + 16 * ARRAY_SIZE(classes)] = {
		'C', 'N', 0, TG1_DFS_REGION_CN, ARRAY_SIZE(classes),
	};
	unsigned int i, j;

	for (i = 0; i < ARRAY_SIZE(classes); i++) {
		u8 *record = regdomain + 8 + i * 16;
		u32 channels = 0;
		int power = U8_MAX;

		for (j = 0; j < classes[i].count; j++) {
			unsigned int freq = classes[i].first_freq + classes[i].spacing * j;
			struct ieee80211_channel *chan = ieee80211_get_channel(wifi->wiphy, freq);

			if (!chan || chan->flags & IEEE80211_CHAN_DISABLED)
				continue;
			if (!!(chan->flags & IEEE80211_CHAN_RADAR) != classes[i].dfs ||
			    chan->max_power < 0)
				return -EINVAL;
			channels |= BIT(classes[i].first_index + j);
			power = min(power, chan->max_power);
		}
		if (!channels)
			return -EINVAL;

		record[0] = classes[i].band;
		record[1] = classes[i].width;
		record[2] = classes[i].dfs;
		record[4] = power;
		put_unaligned_le16(power * 10, record + 6);
		put_unaligned_le32(channels, record + 12);
	}
	return tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_REGDOMAIN, regdomain, sizeof(regdomain));
}

static int tg1_dfs_tune(struct tg1_wifi *wifi)
{
	const u8 cn = TG1_DFS_REGION_CN;
	const u8 cac = 1;
	const u8 wait_start = 3;
	u8 msg[TG1_HCC_HEADER + 80] = { [1] = 1, [3] = TG1_AP_VAP,
		[4] = sizeof(msg), [6] = TG1_HCC_CHANNEL_SYNC,
		[TG1_HCC_HEADER + 76] = 1 };
	void __iomem *vap;
	u32 address, channel;
	int err;

	err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_DFS_REGION, &cn,
				sizeof(cn));
	if (!err)
		err = tg1_dfs_apply_cn_channels(wifi);
	if (!err)
		err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_VAP_STATE,
					&wait_start, sizeof(wait_start));
	if (!err)
		err = tg1_factory_trim(wifi);
	if (!err)
		err = tg1_dfs_calibration_mode(wifi, 3);
	if (!err)
		err = tg1_set_channel(wifi, TG1_AP_VAP, 1, 36, 7);
	if (err)
		return err;

	address = tg1_firmware_ap_vap_address(wifi);
	if (!address)
		return -ENODATA;
	vap = tg1_fw_memory(wifi, address, 92);
	if (!vap)
		return -EFAULT;
	/* WID 292 must commit primary 36, band 1, width 7 and index 0. */
	err = readl_poll_timeout(vap + 16, channel, channel == 0x00070124,
				50, 100000);
	if (err)
		return err;
	if (tg1_radar_pending(wifi))
		return -EAGAIN;
	/* HCC 0/27 overwrites the firmware's 76-byte channel and VAP block. */
	memcpy_fromio(msg + TG1_HCC_HEADER, vap + 16, 76);
	err = tg1_dfs_calibration_mode(wifi, 2);
	if (!err && tg1_radar_pending(wifi))
		err = -EAGAIN;
	if (!err)
		err = tg1_send_sync(wifi, msg, sizeof(msg));
	if (!err)
		err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_DFS_CAC, &cac,
					sizeof(cac));
	if (!err)
		err = tg1_radar_detector_ready(wifi);
	return err;
}

static void tg1_cac_abort_locked(struct tg1_wifi *wifi)
{
	struct cfg80211_chan_def *chandef = &wifi->dfs_chandef;
	const u8 cac = 0;

	lockdep_assert_held(&wifi->state_lock);
	lockdep_assert_wiphy(wifi->wiphy);
	if (!wifi->dfs_vap || wifi->ap_vap)
		return;

	wiphy_hrtimer_work_cancel(wifi->wiphy, &wifi->cac_work);
	wifi->cac_started = false;
	wifi->cac_complete = false;
	wifi->dfs_vap = false;
	if (!tg1_radar_watchdog_ready(wifi)) {
		tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_DFS_CAC, &cac, sizeof(cac));
		tg1_dfs_calibration_mode(wifi, 0);
	}
	tg1_stop_firmware_vap(wifi, TG1_AP_VAP, 2);
	tg1_radar_disarm(wifi);
	if (wifi->wdev.links[0].cac_started) {
		dev_info(wifi->dev, "DFS CAC listen aborted: primary %u MHz center %u MHz\n",
			 chandef->chan->center_freq, chandef->center_freq1);
		cfg80211_cac_event(wifi->wdev.netdev, chandef, NL80211_RADAR_CAC_ABORTED,
				   GFP_KERNEL, 0);
	}
}

static void tg1_cac_work(struct wiphy *wiphy, struct wiphy_work *work)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	struct cfg80211_chan_def *chandef = &wifi->dfs_chandef;
	struct wireless_dev *wdev = &wifi->wdev;
	unsigned long cfg_deadline, ticks;
	ktime_t now, remains;

	mutex_lock(&wifi->state_lock);
	if (!wifi->cac_started || tg1_radar_pending(wifi))
		goto unlock;
	if (!READ_ONCE(wifi->dfs_cn) || !wdev->links[0].cac_started ||
	    !netif_running(wdev->netdev) ||
	    !cfg80211_chandef_identical(chandef, &wdev->links[0].ap.chandef) ||
	    !cfg80211_chandef_dfs_usable(wiphy, chandef))
		goto abort;

	now = ktime_get();
	remains = ktime_sub(ktime_add_ms(wifi->cac_listen_start,
					wifi->cac_time_ms), now);
	cfg_deadline = wdev->links[0].cac_start_time +
		msecs_to_jiffies(wdev->links[0].cac_time_ms);
	ticks = jiffies;
	if (time_before(ticks, cfg_deadline))
		remains = max_t(ktime_t, remains, jiffies_to_nsecs(cfg_deadline - ticks + 1));
	if (remains > 0) {
		wiphy_hrtimer_work_queue(wiphy, &wifi->cac_work, remains);
		goto unlock;
	}
	if (tg1_radar_detector_ready(wifi) || tg1_radar_tx_snapshot(wifi, false))
		goto abort;
	now = ktime_get();
	if (tg1_radar_finish_cac(wifi, chandef)) {
		wifi->cac_started = false;
		wifi->cac_complete = true;
		dev_info(wifi->dev, "DFS CAC listen completed: elapsed_ms=%lld end_ns=%lld\n",
			 ktime_ms_delta(now, wifi->cac_listen_start), ktime_to_ns(now));
	}
	goto unlock;

abort:
	tg1_cac_abort_locked(wifi);
unlock:
	mutex_unlock(&wifi->state_lock);
}

static int tg1_start_radar_detection(struct wiphy *wiphy, struct net_device *netdev,
				     struct cfg80211_chan_def *chandef,
				     u32 cac_time_ms, int link_id)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	int err;

	if (link_id || wifi->wdev.iftype != NL80211_IFTYPE_AP ||
	    !tg1_dfs_target(chandef))
		return -EOPNOTSUPP;
	if (tg1_radar_nop_active(wifi))
		return -EBUSY;
	mutex_lock(&wifi->state_lock);
	if (!READ_ONCE(wifi->dfs_cn)) {
		err = -EACCES;
		goto unlock;
	}
	if (wifi->woe_fault) {
		err = -EIO;
		goto unlock;
	}
	if (!netif_running(netdev) || tg1_link_active(wifi) || wifi->scan_request ||
	    wifi->dfs_vap || tg1_radar_pending(wifi)) {
		err = -EBUSY;
		goto unlock;
	}
	err = tg1_radar_watchdog_ready(wifi);
	if (err)
		goto unlock;
	err = tg1_create_vap(wifi, TG1_AP_VAP, 2, 1);
	if (err)
		goto unlock;

	wifi->dfs_chandef = *chandef;
	wifi->dfs_vap = true;
	err = tg1_radar_arm(wifi);
	if (!err)
		err = tg1_dfs_tune(wifi);
	if (!err)
		err = tg1_radar_tx_snapshot(wifi, true);
	if (err) {
		dev_err(wifi->dev, "WCPU DFS tuning failed: %d\n", err);
		tg1_cac_abort_locked(wifi);
		goto unlock;
	}
	if (tg1_radar_pending(wifi)) {
		err = -EAGAIN;
		goto unlock;
	}
	/* nl80211 sets its own CAC start time immediately after we return. */
	wifi->cac_listen_start = ktime_get();
	wifi->cac_time_ms = max(cac_time_ms, (u32)IEEE80211_DFS_MIN_CAC_TIME_MS);
	wifi->cac_started = true;
	wiphy_hrtimer_work_queue(wiphy, &wifi->cac_work, ms_to_ktime(wifi->cac_time_ms));
	dev_info(wifi->dev, "DFS CAC listen started: primary %u MHz center %u MHz duration_ms=%u start_ns=%lld\n",
		 chandef->chan->center_freq, chandef->center_freq1, wifi->cac_time_ms,
		 ktime_to_ns(wifi->cac_listen_start));
unlock:
	mutex_unlock(&wifi->state_lock);
	return err;
}

static void tg1_end_cac(struct wiphy *wiphy, struct net_device *netdev,
		       unsigned int link_id)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);

	if (link_id)
		return;
	mutex_lock(&wifi->state_lock);
	tg1_cac_abort_locked(wifi);
	mutex_unlock(&wifi->state_lock);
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
	const u8 cac = 0;
	const struct cfg80211_crypto_settings *crypto = &settings->crypto;
	u8 beacon[sizeof(wifi->beacon)] = {};
	u8 rate[4] = { 1 };
	bool dfs = tg1_dfs_target(&settings->chandef);
	int width, err;

	if (!settings->ssid_len || settings->ssid_len > IEEE80211_MAX_SSID_LEN)
		return -EINVAL;
	if (!settings->he_cap && settings->chandef.width != NL80211_CHAN_WIDTH_20_NOHT)
		return -EOPNOTSUPP;
	width = tg1_ap_bandwidth(&settings->chandef);
	if (width < 0)
		return width;
	if (!band && width)
		return -EOPNOTSUPP;
	err = cfg80211_chandef_dfs_required(wiphy, &settings->chandef,
					    NL80211_IFTYPE_AP);
	if (err < 0)
		return err;
	if ((err > 0) != dfs)
		return -EOPNOTSUPP;
	if (dfs && tg1_radar_nop_active(wifi))
		return -EBUSY;
	if (wifi->woe_selected && (!band || !settings->privacy))
		return -EOPNOTSUPP;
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
	if (wifi->woe_fault) {
		err = -EIO;
		goto unlock;
	}
	if (tg1_link_active(wifi) || wifi->scan_request || wifi->cac_started ||
	    tg1_radar_pending(wifi)) {
		err = -EBUSY;
		goto unlock;
	}
	if (dfs && (!READ_ONCE(wifi->dfs_cn) || !wifi->dfs_vap || !wifi->cac_complete ||
	    !cfg80211_chandef_identical(&wifi->dfs_chandef, &settings->chandef) ||
	    !cfg80211_reg_can_beacon(wiphy, &settings->chandef, NL80211_IFTYPE_AP))) {
		err = -EAGAIN;
		goto unlock;
	}
	if (!dfs && wifi->dfs_vap)
		tg1_cac_abort_locked(wifi);
	if (wifi->woe_selected) {
		err = hsan_woe_verify(wifi->dev);
		if (err)
			goto unlock;
	}
	if (dfs) {
		err = tg1_radar_detector_ready(wifi);
		if (!err)
			err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_DFS_CAC,
						&cac, sizeof(cac));
		if (!err)
			err = tg1_dfs_calibration_mode(wifi, 0);
	} else {
		err = tg1_create_vap(wifi, TG1_AP_VAP, 2, band);
		if (err)
			goto unlock;
		err = tg1_set_channel(wifi, TG1_AP_VAP, band, chan->hw_value, width);
		if (!err)
			err = tg1_factory_trim(wifi);
	}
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
	if (!err && dfs && (!READ_ONCE(wifi->dfs_cn) || tg1_radar_pending(wifi)))
		err = -EAGAIN;
	if (!err)
		err = tg1_start_vap(wifi, TG1_AP_VAP, protocol, band, width);
	if (!err && wifi->woe_selected) {
		err = tg1_verify_woe_tx_queue(wifi);
		if (!err)
			err = hsan_woe_verify(wifi->dev);
	}
	if (!err && !wifi->woe_selected) {
		err = tg1_set_host_tx_schedule(wifi);
		if (!err)
			err = tg1_start_data_rx(wifi, band);
		if (!err)
			err = tg1_native_start(wifi, band);
	}
	if (!err) {
		memcpy(wifi->beacon, beacon, sizeof(beacon));
		wifi->ap_chandef = settings->chandef;
		wifi->protected_ap = settings->privacy;
		wifi->woe_eapol_tx_traces = 0;
		if (dfs) {
			if (!tg1_radar_start_ap(wifi, netdev))
				err = -EAGAIN;
			wifi->cac_complete = false;
		} else {
			smp_store_release(&wifi->ap_vap, true);
			netif_carrier_on(netdev);
			netif_wake_queue(netdev);
		}
	}
	if (err) {
		if (wifi->data_rx.rpu) {
			tg1_native_stop(wifi);
			tg1_stop_data_rx(wifi);
		}
		wifi->protected_ap = false;
		if (dfs)
			tg1_cac_abort_locked(wifi);
		else
			tg1_stop_firmware_vap(wifi, TG1_AP_VAP, 2);
	} else {
		dev_info(wifi->dev, "WCPU consumed AP start on %u MHz, center %u MHz, bandwidth code %u, protocol %u\n",
			 chan->center_freq, settings->chandef.center_freq1, width, protocol);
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

static int tg1_quiesce_station_flows(struct tg1_wifi *wifi, struct net_device *netdev)
{
	int ret;

	lockdep_assert_held(&wifi->state_lock);
	/* The wiphy serializes configuration while Netfilter drains its workqueue. */
	mutex_unlock(&wifi->state_lock);
	ret = hsan_woe_ft_quiesce(netdev);
	mutex_lock(&wifi->state_lock);
	return ret;
}

static int tg1_del_sta_fw(struct tg1_wifi *wifi, u16 id, const u8 *mac);

static int tg1_delete_station(struct tg1_wifi *wifi, struct tg1_station *sta)
{
	int err;

	lockdep_assert_held(&wifi->state_lock);
	if (wifi->woe_selected) {
		err = hsan_woe_sta_remove(wifi->dev, sta->id);
		if (err)
			return err;
	}
	err = tg1_del_sta_fw(wifi, sta->id, sta->address);
	if (!err && wifi->woe_selected)
		err = hsan_woe_sta_fw_deleted(wifi->dev, sta->id, sta->address);
	return err;
}

static int tg1_stop_ap_locked(struct tg1_wifi *wifi, struct net_device *netdev,
			      bool radar)
{
	unsigned int i, tid;
	int err = 0;

	lockdep_assert_held(&wifi->state_lock);
	if (!wifi->ap_vap) {
		tg1_cac_abort_locked(wifi);
		return 0;
	}
	if (wifi->woe_selected) {
		err = tg1_quiesce_station_flows(wifi, netdev);
		if (err && !radar)
			return err;
	}

	spin_lock_bh(&wifi->data_tx_queue.lock);
	WRITE_ONCE(wifi->ap_vap, false);
	netif_stop_queue(netdev);
	spin_unlock_bh(&wifi->data_tx_queue.lock);
	skb_queue_purge(&wifi->data_tx_queue);
	netif_carrier_off(netdev);
	if (wifi->woe_selected && !err) {
		for (i = 0; i < TG1_MAX_STATIONS; i++) {
			struct tg1_station *sta = &wifi->stations[i];

			if (!sta->id)
				continue;
			/* Forced DFS stop can precede hostapd's DEL_STATION callbacks. */
			if (wifi->dfs_vap)
				err = tg1_delete_station(wifi, sta);
			else
				err = hsan_woe_sta_remove(wifi->dev, sta->id);
			if (err)
				break;
		}
	}
	if (err)
		wifi->woe_fault = true;
	tg1_native_stop(wifi);
	tg1_stop_firmware_vap(wifi, TG1_AP_VAP, 2);
	if (wifi->dfs_vap) {
		wifi->dfs_vap = false;
		tg1_radar_disarm(wifi);
	}
	WRITE_ONCE(wifi->data_wait_id, U8_MAX);
	if (wifi->data_rx.rpu)
		tg1_stop_data_rx(wifi);
	for (i = 0; i < TG1_MAX_STATIONS; i++)
		for (tid = 0; tid < TG1_TX_TID_COUNT; tid++)
			tg1_replace_rx_ba(wifi, &wifi->stations[i], tid, NULL);
	skb_queue_purge(&wifi->ba_actions);
	spin_lock_bh(&wifi->rx_sta_lock);
	wifi->protected_ap = false;
	wifi->group_keys = 0;
	wifi->group_key_index = 0;
	memset(wifi->stations, 0, sizeof(wifi->stations));
	spin_unlock_bh(&wifi->rx_sta_lock);
	return err;
}

static int tg1_stop_ap(struct wiphy *wiphy, struct net_device *netdev, unsigned int link_id)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	int err;

	mutex_lock(&wifi->state_lock);
	err = tg1_stop_ap_locked(wifi, netdev, false);
	mutex_unlock(&wifi->state_lock);
	return err;
}

static bool tg1_dfs_radar_stop(struct tg1_wifi *wifi,
			       struct cfg80211_chan_def *chandef)
{
	int err;

	lockdep_assert_wiphy(wifi->wiphy);
	mutex_lock(&wifi->state_lock);
	*chandef = wifi->dfs_chandef;
	if (wifi->dfs_vap) {
		err = tg1_stop_ap_locked(wifi, wifi->wdev.netdev, true);
		if (err)
			dev_err(wifi->dev, "DFS AP offload teardown failed: %d\n", err);
	}
	mutex_unlock(&wifi->state_lock);
	return chandef->chan != NULL;
}

static void tg1_dfs_reg_work(struct wiphy *wiphy, struct wiphy_work *work)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);

	mutex_lock(&wifi->state_lock);
	if (wifi->dfs_vap && !READ_ONCE(wifi->dfs_cn)) {
		bool active = wifi->ap_vap;
		int err;

		err = tg1_stop_ap_locked(wifi, wifi->wdev.netdev, true);
		if (err)
			dev_err(wifi->dev, "DFS regulatory shutdown failed: %d\n", err);
		if (active)
			cfg80211_stop_iface(wiphy, &wifi->wdev, GFP_KERNEL);
	}
	mutex_unlock(&wifi->state_lock);
}

static void tg1_dfs_reg_notifier(struct wiphy *wiphy, struct regulatory_request *request)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	bool cn = !request->intersect && request->dfs_region == NL80211_DFS_FCC &&
		  request->alpha2[0] == 'C' && request->alpha2[1] == 'N';

	if (READ_ONCE(wifi->dfs_cn) == cn)
		return;
	WRITE_ONCE(wifi->dfs_cn, cn);
	if (!cn)
		wiphy_work_queue(wiphy, &wifi->dfs_reg_work);
}

static int tg1_get_channel(struct wiphy *wiphy, struct wireless_dev *wdev,
			   unsigned int link_id, struct cfg80211_chan_def *chandef)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);

	/* cfg80211 serializes these calls with start_ap and stop_ap. */
	if (!tg1_link_active(wifi))
		return -ENODATA;
	*chandef = wifi->sta_link.connected ? wifi->sta_link.chandef : wifi->ap_chandef;
	return 0;
}

static int tg1_change_iface(struct wiphy *wiphy, struct net_device *netdev,
			    enum nl80211_iftype type, struct vif_params *params)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	int err = 0;

	mutex_lock(&wifi->state_lock);
	if (type != NL80211_IFTYPE_AP && type != NL80211_IFTYPE_STATION)
		err = -EOPNOTSUPP;
	else if (wifi->woe_selected && type != NL80211_IFTYPE_AP)
		err = -EOPNOTSUPP;
	else if (type != wifi->wdev.iftype &&
		 (tg1_link_active(wifi) || wifi->dfs_vap || tg1_radar_pending(wifi)))
		err = -EBUSY;
	else
		wifi->wdev.iftype = type;
	mutex_unlock(&wifi->state_lock);
	return err;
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

static void tg1_receive_woe(void *context, struct sk_buff *skb, u16 main_peer,
			    enum hsan_woe_rx_protection protection, u32 ptk_generation)
{
	struct tg1_wifi *wifi = context;
	struct net_device *netdev = wifi->wdev.netdev;
	const struct ethhdr *ether;
	struct tg1_station *sta;
	bool protected_rx = protection == HSAN_WOE_RX_RAW_CCMP;
	bool accept = false;

	if (!netdev || !smp_load_acquire(&wifi->ap_vap) ||
	    !pskb_may_pull(skb, ETH_HLEN))
		goto drop;
	ether = (const void *)skb->data;
	spin_lock_bh(&wifi->rx_sta_lock);
	sta = tg1_find_sta(wifi, ether->h_source);
	if (smp_load_acquire(&wifi->ap_vap) && !READ_ONCE(wifi->woe_fault) &&
	    sta && sta->id == main_peer) {
		if (protection == HSAN_WOE_RX_FERMION_ETH)
			protected_rx = READ_ONCE(wifi->protected_ap) && ptk_generation &&
				       ptk_generation == READ_ONCE(sta->woe_ptk_generation);
		accept = ether->h_proto == htons(ETH_P_PAE) ||
			 (protected_rx && sta->pairwise_key &&
			  sta->flags & BIT(NL80211_STA_FLAG_AUTHORIZED));
		if (accept && protected_rx && is_unicast_ether_addr(ether->h_dest) &&
		    (ether->h_proto == htons(ETH_P_IP) ||
		     ether->h_proto == htons(ETH_P_IPV6)))
			WRITE_ONCE(sta->protected_ip_rx, true);
	}
	spin_unlock_bh(&wifi->rx_sta_lock);
	if (!accept)
		goto drop;
	if (ether->h_proto == htons(ETH_P_PAE))
		dev_info_ratelimited(wifi->dev, "WOE RX EAPOL peer %u length %u CCMP %u\n",
				     main_peer, skb->len, protection == HSAN_WOE_RX_RAW_CCMP);
	netdev->stats.rx_packets++;
	netdev->stats.rx_bytes += skb->len;
	skb->protocol = eth_type_trans(skb, netdev);
	netif_receive_skb(skb);
	return;

drop:
	if (netdev)
		dev_core_stats_rx_dropped_inc(netdev);
	dev_kfree_skb_any(skb);
}

int hsan_woe_decode_raw_rx(struct sk_buff *skb, u16 main_peer, bool *ccmp_verified)
{
	u8 bssid[ETH_ALEN] __aligned(2);
	const struct ethhdr *ether;
	const u8 *descriptor;
	u16 len;
	u8 format, cipher;
	__le16 fc;

	*ccmp_verified = false;
	if (!pskb_may_pull(skb, TG1_RX_DESC_SIZE))
		return -EINVAL;
	descriptor = skb->data;
	len = get_unaligned_le16(descriptor + 30);
	format = (descriptor[35] >> 2) & 3;
	cipher = FIELD_GET(TG1_RX_CIPHER_MASK, descriptor[TG1_RX_TID]);
	fc = get_unaligned((const __le16 *)(descriptor + 22));
	if ((descriptor[11] >> 4) != 1 || (descriptor[9] & BIT(6)) ||
	    (get_unaligned_le16(descriptor + 24) & GENMASK(11, 0)) != main_peer ||
	    len < ETH_HLEN || len > skb->len - TG1_RX_DESC_SIZE ||
	    !ieee80211_is_data_present(fc) || !ieee80211_has_tods(fc) ||
	    ieee80211_has_fromds(fc) || ieee80211_has_morefrags(fc) ||
	    (get_unaligned_le16(descriptor + TG1_RX_SEQ_CTRL) & IEEE80211_SCTL_FRAG))
		return -EBADMSG;
	skb_pull(skb, TG1_RX_DESC_SIZE);
	if (pskb_trim(skb, len))
		return -ENOMEM;
	if (format == 3) {
		const struct ieee80211_hdr *hdr;
		unsigned int hdrlen = ieee80211_hdrlen(fc);

		if (!pskb_may_pull(skb, hdrlen))
			return -EBADMSG;
		hdr = (const void *)skb->data;
		if (hdr->frame_control != fc)
			return -EBADMSG;
		ether_addr_copy(bssid, hdr->addr1);
		if (ieee80211_data_to_8023(skb, bssid, NL80211_IFTYPE_AP))
			return -EBADMSG;
	}
	if (!pskb_may_pull(skb, ETH_HLEN))
		return -EBADMSG;
	ether = (const void *)skb->data;
	if (ntohs(ether->h_proto) < ETH_P_802_3_MIN)
		return -EBADMSG;
	*ccmp_verified = ieee80211_has_protected(fc) && cipher == TG1_RX_CIPHER_CCMP;
	return 0;
}

static void tg1_rx_ba_release(struct tg1_rx_ba *ba, u16 end, struct sk_buff_head *ready)
{
	while (ba->pending && ba->head != end) {
		unsigned int slot = ba->head & (TG1_BA_MPDU_WINDOW - 1);

		if (ba->frames[slot]) {
			__skb_queue_tail(ready, ba->frames[slot]);
			ba->frames[slot] = NULL;
			ba->pending--;
		}
		ba->head = (ba->head + 1) & 0xfff;
	}
	ba->head = end;
}

static void tg1_rx_ba_release_ready(struct tg1_rx_ba *ba, struct sk_buff_head *ready)
{
	while (ba->frames[ba->head & (TG1_BA_MPDU_WINDOW - 1)])
		tg1_rx_ba_release(ba, (ba->head + 1) & 0xfff, ready);
}

static void tg1_rx_ba_buffer(struct tg1_rx_ba *ba, u16 seq, struct sk_buff *skb,
			    struct sk_buff_head *ready)
{
	unsigned int slot = seq & (TG1_BA_MPDU_WINDOW - 1);
	unsigned int distance = (seq - ba->head) & 0xfff;

	if (distance >= 2048) {
		dev_kfree_skb(skb);
		return;
	}
	if (distance >= ba->window)
		tg1_rx_ba_release(ba, (seq - ba->window + 1) & 0xfff, ready);
	if (ba->frames[slot]) {
		dev_kfree_skb(skb);
		return;
	}
	ba->frames[slot] = skb;
	ba->arrival[slot] = jiffies;
	ba->pending++;
	tg1_rx_ba_release_ready(ba, ready);
}

static void tg1_rx_ba_expire(struct tg1_wifi *wifi, struct sk_buff_head *ready)
{
	unsigned long delay = msecs_to_jiffies(TG1_BA_REORDER_MS);
	unsigned long next = jiffies + delay;
	struct tg1_rx_ba *ba;
	bool buffered = false;

	spin_lock(&wifi->rx_sta_lock);
	list_for_each_entry(ba, &wifi->rx_ba_sessions, list) {
		u16 seq = ba->head;
		unsigned int distance;

		for (distance = 0; ba->pending && distance < ba->window; distance++, seq = (seq + 1) & 0xfff) {
			unsigned int slot = seq & (TG1_BA_MPDU_WINDOW - 1);
			unsigned long expires = ba->arrival[slot] + delay;

			if (!ba->frames[slot])
				continue;
			if (time_before(jiffies, expires)) {
				buffered = true;
				if (time_before(expires, next))
					next = expires;
				break;
			}
			tg1_rx_ba_release(ba, (seq + 1) & 0xfff, ready);
			tg1_rx_ba_release_ready(ba, ready);
		}
	}
	spin_unlock(&wifi->rx_sta_lock);
	if (buffered)
		mod_delayed_work(system_wq, &wifi->rx_ba_timeout,
				 max_t(long, (long)(next - jiffies), 1));
}

static void tg1_free_rx_ba(struct tg1_rx_ba *ba)
{
	unsigned int i;

	if (!ba)
		return;
	for (i = 0; i < ARRAY_SIZE(ba->frames); i++)
		dev_kfree_skb(ba->frames[i]);
	kfree(ba);
}

static void tg1_replace_rx_ba(struct tg1_wifi *wifi, struct tg1_station *sta,
			      u8 tid, struct tg1_rx_ba *ba)
{
	struct tg1_rx_ba *previous = sta->rx_ba[tid];

	spin_lock_bh(&wifi->rx_sta_lock);
	if (previous)
		list_del(&previous->list);
	if (ba)
		list_add(&ba->list, &wifi->rx_ba_sessions);
	sta->rx_ba[tid] = ba;
	spin_unlock_bh(&wifi->rx_sta_lock);
	tg1_free_rx_ba(previous);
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
	unsigned long flags;
	int err;

	if (wifi->woe_selected)
		return -EBUSY;
	err = tg1_alloc_data_rx(wifi);
	if (err)
		return err;
	rx->band = band;
	rx->irq_driven = band && rx->irq[band] > 0;
	rx->rpu = wifi->peri + TG1_RPU_BASE + TG1_MAC_BAND_STRIDE * band;
	rx->mac = wifi->peri + TG1_MAC_GLOBAL_BASE + TG1_MAC_BAND_STRIDE * band;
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
	napi_enable(&wifi->napi);
	spin_lock_irqsave(&wifi->napi_irq_lock, flags);
	WRITE_ONCE(wifi->napi_running, true);
	if (rx->irq_driven) {
		rx->irq_mask = readl(rx->mac + TG1_MAC_IRQ_MASK);
		writel(TG1_MAC_RX_COMPLETE, rx->mac + TG1_MAC_IRQ_ACK);
		writel(~TG1_MAC_RX_COMPLETE, rx->mac + TG1_MAC_IRQ_MASK);
	}
	spin_unlock_irqrestore(&wifi->napi_irq_lock, flags);
	if (rx->irq_driven)
		enable_irq(rx->irq[band]);
	else
		schedule_delayed_work(&wifi->data_rx_work, msecs_to_jiffies(20));
	return 0;
}

static void tg1_stop_data_rx(struct tg1_wifi *wifi)
{
	struct tg1_rx_queue *rx = &wifi->data_rx;
	unsigned int i;
	unsigned long flags;

	spin_lock_irqsave(&wifi->napi_irq_lock, flags);
	WRITE_ONCE(wifi->napi_running, false);
	tg1_mask_data_irqs(wifi, true);
	spin_unlock_irqrestore(&wifi->napi_irq_lock, flags);
	if (rx->irq_driven) {
		disable_irq(rx->irq[rx->band]);
		writel(rx->irq_mask, rx->mac + TG1_MAC_IRQ_MASK);
	} else {
		cancel_delayed_work(&wifi->data_rx_work);
	}
	napi_disable(&wifi->napi);
	cancel_delayed_work_sync(&wifi->rx_ba_timeout);
	for (i = 0; i < ARRAY_SIZE(tg1_rx_pools); i++)
		tg1_rx_write_size(rx->rpu + tg1_rx_pools[i].size_reg, 0);
	tg1_rx_write_size(rx->rpu + TG1_RPU_COMPLETION_SIZE, 0);
	rx->rpu = NULL;
}

static void tg1_receive_data(struct tg1_wifi *wifi, const u8 *buffer, u16 capacity,
			     struct sk_buff_head *ready, bool napi)
{
	struct net_device *netdev = wifi->wdev.netdev;
	const u8 *data = buffer + TG1_RX_DESC_SIZE;
	u16 len = get_unaligned_le16(buffer + 30);
	u8 format = (buffer[35] >> 2) & 3;
	u8 status = buffer[11] >> 4;
	u8 tid = buffer[TG1_RX_TID] & IEEE80211_QOS_CTL_TID_MASK;
	__le16 fc = get_unaligned((__le16 *)(buffer + 22));
	const struct ethhdr *ether;
	struct tg1_station *sta;
	struct sk_buff *skb;

	dev_info_ratelimited(wifi->dev, "RPU RX status %u format %u len %u FC %#06x user %u\n",
			     status, format, len, get_unaligned_le16(buffer + 22),
			     get_unaligned_le16(buffer + 24) & 0xfff);
	if (status != 1 || len < ETH_HLEN || len > capacity - TG1_RX_DESC_SIZE ||
	    (buffer[9] & BIT(6)))
		goto drop;
	if (buffer[11] & BIT(0))
		wifi->data_rx.ampdu_mpdus++;
	skb = napi ? napi_alloc_skb(&wifi->napi, len) : netdev_alloc_skb_ip_align(netdev, len);
	if (!skb)
		goto drop;
	skb_put_data(skb, data, len);
	if (format == 3 && ieee80211_data_to_8023(skb, netdev->dev_addr, wifi->wdev.iftype))
		goto free;
	if (skb->len < ETH_HLEN)
		goto free;
	ether = (const void *)skb->data;
	spin_lock_bh(&wifi->rx_sta_lock);
	sta = wifi->sta_link.connected ? &wifi->stations[0] : tg1_find_sta(wifi, ether->h_source);
	if (!tg1_link_active(wifi) || !sta || (!(sta->flags & BIT(NL80211_STA_FLAG_AUTHORIZED)) &&
		     ether->h_proto != htons(ETH_P_PAE)))
		goto unlock;
	if (wifi->protected_ap && ether->h_proto != htons(ETH_P_PAE)) {
		bool group = wifi->sta_link.connected && is_multicast_ether_addr(ether->h_dest);

		if ((group ? !wifi->group_keys : !sta->pairwise_key) ||
		    !ieee80211_has_protected(fc))
			goto unlock;
		if (wifi->native_tx.replay_sta_caps && wifi->ap_vap &&
		    is_unicast_ether_addr(ether->h_dest) &&
		    (ether->h_proto == htons(ETH_P_IP) || ether->h_proto == htons(ETH_P_IPV6)))
			WRITE_ONCE(sta->protected_ip_rx, true);
	}
	if (tid < TG1_TX_TID_COUNT && sta->rx_ba[tid] && ieee80211_is_data_qos(fc))
		tg1_rx_ba_buffer(sta->rx_ba[tid], IEEE80211_SEQ_TO_SN(get_unaligned_le16(buffer + TG1_RX_SEQ_CTRL)),
				 skb, ready);
	else
		__skb_queue_tail(ready, skb);
	spin_unlock_bh(&wifi->rx_sta_lock);
	return;

unlock:
	spin_unlock_bh(&wifi->rx_sta_lock);
free:
	dev_kfree_skb(skb);
drop:
	dev_core_stats_rx_dropped_inc(netdev);
}

static void tg1_rx_complete(struct tg1_wifi *wifi, dma_addr_t address, struct sk_buff_head *ready,
			    bool napi)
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
		tg1_receive_data(wifi, buffer, cfg->length, ready, napi);
		memset(buffer, 0, TG1_RX_DESC_SIZE);
		pool->entries[pool->cursor & TG1_RX_RING_INDEX] = cpu_to_le64(address);
		pool->cursor = tg1_rx_next(pool->cursor, cfg->slots);
		return;
	}
	dev_warn_ratelimited(wifi->dev, "RPU RX invalid buffer DMA address %pad\n", &address);
}

static int tg1_poll_rx(struct tg1_wifi *wifi, int budget, bool napi)
{
	struct tg1_rx_queue *rx = &wifi->data_rx;
	struct net_device *netdev = wifi->wdev.netdev;
	struct sk_buff_head ready;
	struct sk_buff *skb;
	u16 cursors[ARRAY_SIZE(tg1_rx_pools)];
	unsigned int i;
	int done = 0;
	u16 producer;

	producer = readl(rx->rpu + TG1_RPU_COMPLETION_WRITE);
	if ((producer & TG1_RX_RING_INDEX) >= TG1_RX_COMPLETIONS)
		return 0;
	__skb_queue_head_init(&ready);
	for (i = 0; i < ARRAY_SIZE(tg1_rx_pools); i++)
		cursors[i] = rx->pools[i].cursor;
	dma_rmb();
	while (rx->cursor != producer && done < budget) {
		__le64 *entry = &rx->completion[rx->cursor & TG1_RX_RING_INDEX];
		u64 address = le64_to_cpu(READ_ONCE(*entry)) & ~3ULL;

		if (!address)
			break;
		WRITE_ONCE(*entry, 0);
		rx->cursor = tg1_rx_next(rx->cursor, TG1_RX_COMPLETIONS);
		done++;
		if (address <= DMA_BIT_MASK(32))
			tg1_rx_complete(wifi, address, &ready, napi);
	}
	if (done) {
		dma_wmb();
		for (i = 0; i < ARRAY_SIZE(tg1_rx_pools); i++)
			if (cursors[i] != rx->pools[i].cursor)
				writel(rx->pools[i].cursor, rx->rpu + tg1_rx_pools[i].post_reg);
		writel(rx->cursor, rx->rpu + TG1_RPU_COMPLETION_READ);
	}
	if (napi)
		tg1_rx_ba_expire(wifi, &ready);
	while ((skb = __skb_dequeue(&ready))) {
		netdev->stats.rx_packets++;
		netdev->stats.rx_bytes += skb->len;
		skb->protocol = eth_type_trans(skb, netdev);
		if (napi)
			napi_gro_receive(&wifi->napi, skb);
		else
			netif_rx(skb);
	}
	return done;
}

static int tg1_data_poll(struct napi_struct *napi, int budget)
{
	struct tg1_wifi *wifi = container_of(napi, struct tg1_wifi, napi);
	unsigned long flags;
	bool tx_more;
	int done;

	tx_more = tg1_poll_tx(wifi, budget ? budget : NAPI_POLL_WEIGHT);
	if (!budget)
		return 0;
	done = wifi->data_rx.irq_driven ? tg1_poll_rx(wifi, budget, true) : 0;
	if (tx_more || done == budget)
		return budget;
	if (napi_complete_done(napi, done)) {
		spin_lock_irqsave(&wifi->napi_irq_lock, flags);
		if (wifi->napi_running && !test_bit(NAPI_STATE_SCHED, &napi->state))
			tg1_mask_data_irqs(wifi, false);
		spin_unlock_irqrestore(&wifi->napi_irq_lock, flags);
	}
	return done;
}

static void tg1_schedule_data_poll(struct tg1_wifi *wifi)
{
	unsigned long flags;

	spin_lock_irqsave(&wifi->napi_irq_lock, flags);
	if (wifi->napi_running && napi_schedule_prep(&wifi->napi)) {
		tg1_mask_data_irqs(wifi, true);
		__napi_schedule_irqoff(&wifi->napi);
	}
	spin_unlock_irqrestore(&wifi->napi_irq_lock, flags);
}

static void tg1_data_rx_work(struct work_struct *work)
{
	struct tg1_wifi *wifi = container_of(to_delayed_work(work), struct tg1_wifi, data_rx_work);

	mutex_lock(&wifi->state_lock);
	if (wifi->data_rx.rpu && tg1_link_active(wifi)) {
		tg1_poll_rx(wifi, 128, false);
		schedule_delayed_work(&wifi->data_rx_work, msecs_to_jiffies(20));
	}
	mutex_unlock(&wifi->state_lock);
}

static void tg1_ba_timeout_work(struct work_struct *work)
{
	struct tg1_wifi *wifi = container_of(to_delayed_work(work), struct tg1_wifi, rx_ba_timeout);

	tg1_schedule_data_poll(wifi);
}

static int tg1_del_sta_fw(struct tg1_wifi *wifi, u16 id, const u8 *mac)
{
	u8 frame[24] = { [1] = 1, [3] = TG1_AP_VAP, [4] = 24, [6] = TG1_HCC_DEL_STA };

	put_unaligned_le16(id, frame + 12);
	ether_addr_copy(frame + 14, mac);
	return tg1_send_sync(wifi, frame, sizeof(frame));
}

static u8 tg1_two_stream_nss(u16 rx_map, u16 tx_map)
{
	return ((rx_map >> 2) & 3) != 3 && ((tx_map >> 2) & 3) != 3 ? 2 : 1;
}

static int tg1_sta_rates(const struct link_station_parameters *link,
			 const struct cfg80211_chan_def *chandef, u8 *rates)
{
	const struct ieee80211_ht_cap *ht = link->ht_capa;
	const struct ieee80211_vht_cap *vht = link->vht_capa;
	const struct ieee80211_he_cap_elem *he = link->he_capa;

	if (link->supported_rates_len > 12)
		return -EINVAL;
	if (link->supported_rates_len) {
		rates[184] = link->supported_rates_len;
		memset(rates + 185, 0, 12);
		memcpy(rates + 185, link->supported_rates, link->supported_rates_len);
	}
	if (chandef->chan->band != NL80211_BAND_5GHZ) {
		if (he) {
			if (!ieee80211_he_capa_size_ok((const u8 *)he, link->he_capa_len))
				return -EINVAL;
			rates[2] = 1;
			put_unaligned_le16(TG1_HE_MCS_1SS_0_7, rates + 21);
			put_unaligned_le16(TG1_HE_MCS_1SS_0_7, rates + 23);
			memset(rates + 25, 0xff, 8);
			rates[197] = TG1_PROTOCOL_HE;
		}
		return 0;
	}
	if (ht) {
		u8 *handle = rates + 140;
		u16 cap = le16_to_cpu(ht->cap_info);
		u8 smps = FIELD_GET(IEEE80211_HT_CAP_SM_PS, cap);

		memset(handle, 0, 44);
		put_unaligned_le16(cap & IEEE80211_HT_CAP_MAX_AMSDU ? 7935 : 3839, handle);
		handle[2] = 1;
		handle[3] = FIELD_GET(IEEE80211_HT_AMPDU_PARM_FACTOR, ht->ampdu_params_info);
		handle[4] = FIELD_GET(IEEE80211_HT_AMPDU_PARM_DENSITY, ht->ampdu_params_info);
		handle[5] = !!(le16_to_cpu(ht->extended_ht_cap_info) & BIT(10));
		cap = (cap & ~IEEE80211_HT_CAP_SM_PS) |
		      FIELD_PREP(IEEE80211_HT_CAP_SM_PS, min_t(u8, smps + 1, 3));
		put_unaligned_le16(cap, handle + 6);
		memcpy(handle + 8, ht->mcs.rx_mask, sizeof(ht->mcs.rx_mask));
		put_unaligned_le16(le32_to_cpu(ht->tx_BF_cap_info) & 0x7fff, handle + 20);
		put_unaligned_le16((le32_to_cpu(ht->tx_BF_cap_info) >> 15) & 0x3fff, handle + 22);
	}
	if (vht) {
		static const u16 mpdu[] = { 3839, 7935, 11398, 3839 };
		u8 *handle = rates + 116;
		u32 cap = le32_to_cpu(vht->vht_cap_info);

		memset(handle, 0, 24);
		put_unaligned_le16(mpdu[cap & 3], handle);
		put_unaligned_le32(cap, handle + 4);
		put_unaligned_le16(le16_to_cpu(vht->supp_mcs.tx_mcs_map) | 0xfff0, handle + 12);
		put_unaligned_le16(le16_to_cpu(vht->supp_mcs.rx_mcs_map) | 0xfff0, handle + 14);
		put_unaligned_le16(le16_to_cpu(vht->supp_mcs.rx_highest) & 0x1fff, handle + 16);
		put_unaligned_le16(le16_to_cpu(vht->supp_mcs.tx_highest) & 0x1fff, handle + 18);
		handle[20] = 1;
	}
	if (he) {
		const u8 *raw = (const u8 *)he;
		const u8 *mcs = raw + sizeof(*he);
		const u8 *ppe = mcs + ieee80211_he_mcs_nss_size(he);
		u16 rx_map, tx_map;

		if (!ieee80211_he_capa_size_ok(raw, link->he_capa_len))
			return -EINVAL;
		rx_map = get_unaligned_le16(mcs) | 0xfff0;
		tx_map = get_unaligned_le16(mcs + 2) | 0xfff0;
		if ((rx_map & 3) == 3 || (tx_map & 3) == 3)
			return -EINVAL;
		memset(rates + 2, 0, 62);
		rates[2] = 1;
		memcpy(rates + 4, he, sizeof(*he));
		rates[10] &= IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_40MHZ_80MHZ_IN_5G;
		put_unaligned_le16(rx_map, rates + 21);
		put_unaligned_le16(tx_map, rates + 23);
		memset(rates + 25, 0xff, 8);
		if (chandef->width == NL80211_CHAN_WIDTH_160 &&
		    (he->phy_cap_info[0] & IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G)) {
			rx_map = get_unaligned_le16(mcs + 4) | 0xfff0;
			tx_map = get_unaligned_le16(mcs + 6) | 0xfff0;
			if ((rx_map & 3) != 3 && (tx_map & 3) != 3) {
				rates[10] |= IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G;
				put_unaligned_le16(rx_map, rates + 25);
				put_unaligned_le16(tx_map, rates + 27);
			}
		}
		if (he->phy_cap_info[6] & IEEE80211_HE_PHY_CAP6_PPE_THRESHOLD_PRESENT) {
			size_t len = ieee80211_he_ppe_size(*ppe, he->phy_cap_info);

			if (len <= 8)
				memcpy(rates + 33, ppe, len);
			else
				rates[16] &= ~IEEE80211_HE_PHY_CAP6_PPE_THRESHOLD_PRESENT;
		}
		put_unaligned_le16(get_unaligned_le16(rates + 116) ?: 3839, rates + 52);
		rates[197] = TG1_PROTOCOL_HE;
	}
	return 0;
}

static u8 tg1_sta_bandwidth(const struct cfg80211_chan_def *chandef, const u8 *rates)
{
	if (chandef->width == NL80211_CHAN_WIDTH_160 &&
	    (rates[10] & IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G))
		return 3;
	if (!rates[10])
		return 0;
	return chandef->width == NL80211_CHAN_WIDTH_80 ||
	       chandef->width == NL80211_CHAN_WIDTH_160 ? 2 : 1;
}

static int tg1_sync_sta_rates(struct tg1_wifi *wifi, const u8 *rates)
{
	u8 user_info[16] = {};
	u8 nss[8] = {};
	u8 bw, streams, factor;
	int err;

	if (rates[2] && wifi->ap_chandef.chan->band == NL80211_BAND_5GHZ) {
		unsigned int mcs;

		bw = tg1_sta_bandwidth(&wifi->ap_chandef, rates);
		mcs = bw == 3 ? 25 : 21;
		streams = tg1_two_stream_nss(get_unaligned_le16(rates + mcs),
					     get_unaligned_le16(rates + mcs + 2));
		factor = max_t(u8, rates[143],
			       FIELD_GET(IEEE80211_VHT_CAP_MAX_A_MPDU_LENGTH_EXPONENT_MASK,
					 get_unaligned_le32(rates + 120)));
		memcpy(user_info, rates, sizeof(u16));
		user_info[2] = rates[143];
		user_info[3] = rates[144];
		user_info[4] = rates[197];
		user_info[5] = rates[197];
		user_info[6] = rates[197];
		user_info[7] = bw;
		user_info[8] = bw;
		user_info[9] = bw;
		user_info[11] = 1;
		user_info[15] = 1;
		memcpy(nss, rates, sizeof(u16));
		nss[2] = streams - 1;
		nss[3] = streams - 1;
		nss[4] = factor;
		err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_STA_INFO, user_info, sizeof(user_info));
		if (err)
			return err;
		err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_STA_NSS, nss, sizeof(nss));
		if (err)
			return err;
	}
	return tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_STA_RATES, rates, TG1_STA_RATE_LEN);
}

static int tg1_register_sta_scheduler(struct tg1_wifi *wifi, u16 id, const u8 *rates)
{
	unsigned int peer = id - TG1_FIRST_STATION;
	u8 frame[TG1_HCC_HEADER + 264] = { [1] = 1, [3] = TG1_AP_VAP,
					  [6] = TG1_HCC_STA_SCHED };
	u8 bw = tg1_sta_bandwidth(&wifi->ap_chandef, rates);
	int err;

	if (!wifi->peer_context[peer]) {
		wifi->peer_context[peer] = dmam_alloc_coherent(wifi->dev, TG1_PEER_CONTEXT_SIZE,
							     &wifi->peer_context_dma[peer],
							     GFP_KERNEL);
		if (!wifi->peer_context[peer])
			return -ENOMEM;
	}

	if (wifi->native_tx.active) {
		u8 depth[4] = { [2] = wifi->native_tx.band ? TG1_MSDU_ORDER_5G : TG1_MSDU_ORDER };

		put_unaligned_le16(id, depth);
		err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_STA_TX_DEPTH, depth, sizeof(depth));
		if (err)
			return err;
	}

	put_unaligned_le16(sizeof(frame), frame + 4);
	put_unaligned_le16(id, frame + TG1_HCC_HEADER);
	/* The scheduler event and WID 2005 carry the same PHY handles. */
	memcpy(frame + 28, rates + 116, 24);
	memcpy(frame + 52, rates + 140, 44);
	memcpy(frame + 96, rates + 2, 62);
	memcpy(frame + 158, rates + 64, 50);
	/* HCC 0/12 also installs the bandwidth for a peer with the override set. */
	if (bw >= 2)
		frame[229] = bw;
	/* WCPU pages the station's hardware context through this DMA buffer. */
	put_unaligned_le32(lower_32_bits(wifi->peer_context_dma[peer]), frame + 224);
	dma_wmb();
	err = tg1_send_sync(wifi, frame, sizeof(frame));
	if (wifi->woe_selected)
		dev_info(wifi->dev, "WOE HCC 0/%u scheduler peer %u DMA context %pad (%u bytes) status %d\n",
			 TG1_HCC_STA_SCHED, id, &wifi->peer_context_dma[peer],
			 TG1_PEER_CONTEXT_SIZE, err);
	return err;
}

static int tg1_add_sta(struct wiphy *wiphy, struct net_device *netdev, const u8 *mac,
			struct station_parameters *params)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	const struct link_station_parameters *link = &params->link_sta_params;
	struct tg1_station *sta;
	u8 frame[TG1_HCC_HEADER + 264] = { [1] = 1, [3] = TG1_AP_VAP, [6] = TG1_HCC_ADD_STA };
	u8 rates[TG1_STA_RATE_LEN] = {}, state[4] = {};
	unsigned int i;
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
	if (wifi->ap_chandef.chan->band == NL80211_BAND_5GHZ) {
		spin_lock(&wifi->assoc_signal_lock);
		for (i = 0; i < TG1_MAX_STATIONS; i++) {
			unsigned int slot = (wifi->assoc_signal_next - 1 - i) & (TG1_MAX_STATIONS - 1);

			if (ether_addr_equal(mac, wifi->assoc_signal[slot].mac)) {
				if (wifi->assoc_signal[slot].dbm < 0)
					frame[228] = wifi->assoc_signal[slot].dbm;
				break;
			}
		}
		spin_unlock(&wifi->assoc_signal_lock);
	}
	put_unaligned_le16(id + TG1_LINK_PEER_OFFSET, frame + 240);
	put_unaligned_le16(id, rates);
	rates[197] = wifi->ap_chandef.chan->band == NL80211_BAND_5GHZ ? TG1_PROTOCOL_11A : TG1_PROTOCOL_11G;
	err = tg1_sta_rates(link, &wifi->ap_chandef, rates);
	if (err)
		return err;
	put_unaligned_le16(id, state);
	state[2] = 3;

	mutex_lock(&wifi->state_lock);
	err = tg1_send_sync(wifi, frame, sizeof(frame));
	if (!err) {
		err = tg1_sync_sta_rates(wifi, rates);
		if (!err)
			err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_STA_STATE, state, sizeof(state));
		if (!err && (wifi->native_tx.active || wifi->woe_selected))
			err = tg1_register_sta_scheduler(wifi, id, rates);
		if (!err && wifi->woe_selected)
			err = hsan_woe_sta_prepare(wifi->dev, mac, id, id + TG1_LINK_PEER_OFFSET);
		if (err)
			tg1_del_sta_fw(wifi, id, mac);
	}
	if (!err) {
		spin_lock_bh(&wifi->rx_sta_lock);
		ether_addr_copy(sta->address, mac);
		sta->id = id;
		sta->flags = params->sta_flags_set;
		sta->associated_at = jiffies;
		memcpy(sta->rates, rates, sizeof(rates));
		spin_unlock_bh(&wifi->rx_sta_lock);
		if (wifi->woe_selected)
			dev_info_ratelimited(wifi->dev,
					     "WOE association VAP %u HCC 0/%u main peer %u link peer %u WID %u state %u authorized %u\n",
					     TG1_AP_VAP, TG1_HCC_ADD_STA, id, id + TG1_LINK_PEER_OFFSET,
					     TG1_CFG_STA_STATE, state[2],
					     !!(params->sta_flags_set & BIT(NL80211_STA_FLAG_AUTHORIZED)));
		if (rates[2])
			dev_info(wifi->dev, "WCPU HE peer %u RX/TX maps %04x/%04x\n", id,
				 get_unaligned_le16(rates + 21), get_unaligned_le16(rates + 23));
	}
	mutex_unlock(&wifi->state_lock);
	return err;
}

static int tg1_del_sta(struct wiphy *wiphy, struct net_device *netdev,
			struct station_del_parameters *params)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	unsigned int i, tid;
	int err = 0;

	mutex_lock(&wifi->state_lock);
	for (i = 0; i < TG1_MAX_STATIONS; i++) {
		struct tg1_station *sta = &wifi->stations[i];

		if (!sta->id || (params->mac && !ether_addr_equal(sta->address, params->mac)))
			continue;
		if (wifi->woe_selected) {
			err = tg1_quiesce_station_flows(wifi, netdev);
			if (err)
				break;
		}
		err = tg1_delete_station(wifi, sta);
		if (err)
			break;
		for (tid = 0; tid < TG1_TX_TID_COUNT; tid++)
			tg1_replace_rx_ba(wifi, sta, tid, NULL);
		spin_lock_bh(&wifi->rx_sta_lock);
		memset(sta, 0, sizeof(*sta));
		spin_unlock_bh(&wifi->rx_sta_lock);
	}
	mutex_unlock(&wifi->state_lock);
	return err;
}

static int tg1_change_sta(struct wiphy *wiphy, struct net_device *netdev, const u8 *mac,
			   struct station_parameters *params)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	const u32 authorized = BIT(NL80211_STA_FLAG_AUTHORIZED);
	const struct link_station_parameters *link = &params->link_sta_params;
	u8 rates[TG1_STA_RATE_LEN];
	struct tg1_station *sta = tg1_find_sta(wifi, mac);
	unsigned int flags;
	int err = 0;

	if (!sta)
		return -ENOENT;
	if (params->vlan && params->vlan != netdev)
		return -EOPNOTSUPP;
	mutex_lock(&wifi->state_lock);
	flags = (sta->flags & ~params->sta_flags_mask) |
		(params->sta_flags_set & params->sta_flags_mask);
	if (wifi->woe_selected && (sta->flags & authorized) && !(flags & authorized)) {
		err = tg1_quiesce_station_flows(wifi, netdev);
		if (!err)
			err = hsan_woe_sta_block(wifi->dev, sta->id);
		if (err)
			goto unlock;
	}
	if (link->ht_capa || link->vht_capa || link->he_capa || link->supported_rates_len) {
		memcpy(rates, sta->rates, sizeof(rates));
		err = tg1_sta_rates(link, &wifi->ap_chandef, rates);
		if (!err)
			err = tg1_sync_sta_rates(wifi, rates);
		if (!err)
			memcpy(sta->rates, rates, sizeof(rates));
	}
	if (!err && (wifi->native_tx.active || wifi->woe_selected) &&
	    !(sta->flags & authorized) && (flags & authorized)) {
		u8 frame[TG1_HCC_HEADER + 3] = { [1] = 1, [3] = TG1_AP_VAP,
					       [4] = sizeof(frame), [6] = TG1_HCC_STA_SCHED_READY };

		/* Clear the algorithm's pending authorization gate after WPA. */
		put_unaligned_le16(sta->id, frame + TG1_HCC_HEADER);
		err = tg1_send_sync(wifi, frame, sizeof(frame));
		if (!err && wifi->woe_selected && sta->pairwise_key)
			err = hsan_woe_sta_enable(wifi->dev, sta->id, sta->woe_ptk_generation);
	}
	if (!err) {
		spin_lock_bh(&wifi->rx_sta_lock);
		if (!(flags & authorized))
			WRITE_ONCE(sta->protected_ip_rx, false);
		sta->flags = flags;
		spin_unlock_bh(&wifi->rx_sta_lock);
		if (wifi->woe_selected && sta->pairwise_key && (flags & authorized))
			hsan_woe_ft_resume(netdev);
	}
unlock:
	mutex_unlock(&wifi->state_lock);
	return err;
}

static int tg1_ba_send_addba(struct tg1_wifi *wifi, struct tg1_station *sta, u8 action,
			    u8 dialog, u8 tid, u16 window, u16 ssn, u16 status)
{
	enum { header_len = 24, mpdu_len = 33, offset = TG1_HCC_HEADER + TG1_TX_METADATA };
	u8 message[offset + mpdu_len + 32] = { [1] = 1, [3] = TG1_AP_VAP,
		[4] = sizeof(message), [6] = TG1_HCC_TX_MGMT };
	u8 *control = message + TG1_HCC_HEADER;
	u8 *mpdu = message + offset;
	u8 *body = mpdu + header_len;
	u8 *context = mpdu + mpdu_len;
	u16 parameters = IEEE80211_ADDBA_PARAM_POLICY_MASK |
		FIELD_PREP(IEEE80211_ADDBA_PARAM_TID_MASK, tid) |
		FIELD_PREP(IEEE80211_ADDBA_PARAM_BUF_SIZE_MASK, window);

	put_unaligned_le16(mpdu_len + 8, control);
	control[2] = header_len;
	control[4] = 1;
	control[5] = action;
	put_unaligned_le16(sta->id, control + 9);
	put_unaligned_le16(IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_ACTION, mpdu);
	ether_addr_copy(mpdu + 4, sta->address);
	ether_addr_copy(mpdu + 10, wifi->address);
	ether_addr_copy(mpdu + 16, wifi->address);
	body[0] = WLAN_CATEGORY_BACK;
	body[1] = action;
	body[2] = dialog;
	context[0] = WLAN_CATEGORY_BACK;
	context[1] = action;
	put_unaligned_le16(sta->id, context + 2);
	put_unaligned_le16(mpdu_len, context + 4);
	context[6] = header_len;
	context[7] = tid;
	put_unaligned_le16(window, context + 12);
	context[21] = 1; /* Immediate Block Ack. */
	if (action == WLAN_ACTION_ADDBA_REQ) {
		parameters |= IEEE80211_ADDBA_PARAM_AMSDU_MASK;
		put_unaligned_le16(parameters, body + 3);
		put_unaligned_le16(ssn << 4, body + 7);
		context[20] = dialog;
	} else {
		put_unaligned_le16(status, body + 3);
		put_unaligned_le16(parameters, body + 5);
		put_unaligned_le16(status, context + 8);
		put_unaligned_le16(ssn, context + 10);
		context[19] = 2;
	}
	return tg1_send_sync(wifi, message, sizeof(message));
}

static int tg1_ba_sync(struct tg1_wifi *wifi, struct tg1_station *sta, u8 action, u8 tid,
		       u16 window, u16 timeout, u8 dialog, u8 status, bool amsdu, bool initiator)
{
	u8 message[TG1_HCC_HEADER + 32] = { [1] = 1, [3] = TG1_AP_VAP,
		[4] = sizeof(message), [6] = TG1_HCC_BA_SYNC, [12] = WLAN_CATEGORY_BACK };

	message[13] = action;
	put_unaligned_le16(sta->id, message + 14);
	message[19] = tid;
	message[20] = initiator;
	message[21] = status;
	put_unaligned_le16(window, message + 24);
	put_unaligned_le16(timeout, message + 28);
	message[30] = amsdu;
	message[32] = dialog;
	message[33] = 1;
	return tg1_send_sync(wifi, message, sizeof(message));
}

static int tg1_start_tid_agg(struct tg1_wifi *wifi, struct tg1_station *sta, u8 tid, u16 window)
{
	u8 message[TG1_HCC_HEADER + 8] = { [1] = 1, [3] = TG1_AP_VAP,
		[4] = sizeof(message), [6] = TG1_HCC_TID_AGG };

	message[13] = tid;
	put_unaligned_le16(window, message + 14);
	put_unaligned_le16(sta->id, message + 16);
	return tg1_send_sync(wifi, message, sizeof(message));
}

static bool tg1_retire_data_tx(struct tg1_wifi *wifi)
{
	if (READ_ONCE(wifi->data_wait_id) == U8_MAX)
		return true;
	if (!try_wait_for_completion(&wifi->data_done))
		return false;
	WRITE_ONCE(wifi->data_wait_id, U8_MAX);
	return true;
}

static bool tg1_prepare_sta_caps(struct tg1_wifi *wifi, struct tg1_station *sta, __be16 protocol)
{
	/* Reference single-link AX211 HE capability word. */
	u8 caps[24] = { 0x03, 0x54, 0x00, 0x0a };
	unsigned int mcs;
	u8 bw;
	int err;

	if ((!wifi->native_tx.replay_sta_caps && !wifi->woe_selected) ||
	    !wifi->ap_vap || !wifi->protected_ap)
		return true;
	if (!sta->pairwise_key || !(sta->flags & BIT(NL80211_STA_FLAG_AUTHORIZED)) ||
	    !READ_ONCE(sta->protected_ip_rx) || !tg1_retire_data_tx(wifi))
		return false;
	bw = tg1_sta_bandwidth(&wifi->ap_chandef, sta->rates);
	mcs = bw == 3 ? 25 : 21;
	if (!sta->rates[2] || wifi->ap_chandef.chan->band != NL80211_BAND_5GHZ || bw < 2 ||
	    get_unaligned_le16(sta->rates + mcs) != TG1_HE_MCS_2SS_0_11 ||
	    get_unaligned_le16(sta->rates + mcs + 2) != TG1_HE_MCS_2SS_0_11 ||
	    sta->sta_caps_sent)
		return true;
	if (protocol != htons(ETH_P_IP) && protocol != htons(ETH_P_IPV6))
		return false;

	put_unaligned_le16(sta->id, caps + 16);
	err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_STA_CAPS, caps, sizeof(caps));
	if (err) {
		dev_warn_ratelimited(wifi->dev, "WID 2007 submission failed for peer %u: %d\n",
				     sta->id, err);
		return false;
	}
	sta->sta_caps_sent = true;
	dev_info(wifi->dev, "WID 2007 submitted after CCMP data RX for peer %u\n", sta->id);
	return true;
}

static bool tg1_tx_maybe_addba(struct tg1_wifi *wifi, struct tg1_station *sta)
{
	u16 window = sta->rates[2] ? TG1_BA_MPDU_WINDOW : 64;

	if ((!wifi->native_tx.band && !wifi->woe_selected) ||
	    (wifi->native_tx.rx_ba_only && !wifi->woe_selected) ||
	    (!sta->rates[2] && !sta->rates[142]) || sta->tx_ba_window ||
	    sta->tx_ba_attempts >= 3 || (sta->tx_ba_attempts && time_before(jiffies, sta->tx_ba_retry)))
		return false;
	if (!++wifi->ba_dialog)
		wifi->ba_dialog++;
	sta->tx_ba_dialog = wifi->ba_dialog;
	sta->tx_ba_attempts++;
	sta->tx_ba_retry = jiffies + msecs_to_jiffies(TG1_BA_RETRY_MS);
	if (tg1_ba_send_addba(wifi, sta, WLAN_ACTION_ADDBA_REQ, sta->tx_ba_dialog, 0, window, 0, 0)) {
		dev_warn_ratelimited(wifi->dev, "TX ADDBA request failed for %pM\n", sta->address);
		return false;
	}
	return true;
}

static void tg1_ba_handle_action(struct tg1_wifi *wifi, const u8 *mpdu)
{
	const u8 *body = mpdu + 24;
	struct tg1_station *sta;
	u16 param, requested, window, status;
	u8 tid;

	if (!wifi->ap_vap || (wifi->woe_selected ? wifi->woe_fault :
			     !wifi->native_tx.active || !wifi->native_tx.band))
		return;
	sta = tg1_find_sta(wifi, mpdu + 10);
	if (!sta || !(sta->flags & BIT(NL80211_STA_FLAG_AUTHORIZED)))
		return;
	if (body[1] == WLAN_ACTION_DELBA) {
		bool initiator;
		int err;

		param = get_unaligned_le16(body + 2);
		tid = FIELD_GET(IEEE80211_DELBA_PARAM_TID_MASK, param);
		if (tid >= TG1_TX_TID_COUNT)
			return;
		if (wifi->woe_selected) {
			err = tg1_quiesce_station_flows(wifi, wifi->wdev.netdev);
			if (!err)
				err = hsan_woe_sta_block(wifi->dev, sta->id);
			if (err) {
				wifi->woe_fault = true;
				return;
			}
		}
		initiator = !!(param & IEEE80211_DELBA_PARAM_INITIATOR_MASK);
		if (initiator) {
			if (wifi->woe_selected) {
				if (hsan_woe_rx_ba(wifi->dev, sta->id, tid, 0, 0))
					return;
			} else {
				tg1_replace_rx_ba(wifi, sta, tid, NULL);
			}
		} else if (!tid) {
			sta->tx_ba_window = 0;
			sta->tx_ba_dialog = 0;
			sta->tx_ba_retry = jiffies + msecs_to_jiffies(TG1_BA_RETRY_MS);
		}
		if (!tg1_ba_sync(wifi, sta, WLAN_ACTION_DELBA, tid, 0, 0, 0, 0, false, initiator) &&
		    wifi->woe_selected && sta->pairwise_key) {
			err = hsan_woe_sta_enable(wifi->dev, sta->id, sta->woe_ptk_generation);
			if (err && err != -EINPROGRESS)
				wifi->woe_fault = true;
			if (!err)
				hsan_woe_ft_resume(wifi->wdev.netdev);
		}
		dev_info(wifi->dev, "DELBA peer %u TID %u initiator %u\n", sta->id, tid, initiator);
		return;
	}
	param = get_unaligned_le16(body + (body[1] == WLAN_ACTION_ADDBA_REQ ? 3 : 5));
	tid = FIELD_GET(IEEE80211_ADDBA_PARAM_TID_MASK, param);
	if (tid >= TG1_TX_TID_COUNT)
		return;
	requested = FIELD_GET(IEEE80211_ADDBA_PARAM_BUF_SIZE_MASK, param);
	window = min_t(u16, requested ?: TG1_BA_MPDU_WINDOW, sta->rates[2] ? TG1_BA_MPDU_WINDOW : 64);
	if (body[1] == WLAN_ACTION_ADDBA_REQ) {
		struct tg1_rx_ba *ba = NULL;
		u16 ssn = IEEE80211_SEQ_TO_SN(get_unaligned_le16(body + 7));

		status = WLAN_STATUS_REQUEST_DECLINED;
		if (param & IEEE80211_ADDBA_PARAM_POLICY_MASK) {
			if (wifi->woe_selected) {
				if (!hsan_woe_rx_ba(wifi->dev, sta->id, tid, ssn, window))
					status = WLAN_STATUS_SUCCESS;
			} else {
				ba = kzalloc(sizeof(*ba), GFP_KERNEL);
				if (ba)
					status = WLAN_STATUS_SUCCESS;
			}
		}
		if (ba) {
			ba->head = ssn;
			ba->window = window;
			tg1_replace_rx_ba(wifi, sta, tid, ba);
		}
		if (tg1_ba_send_addba(wifi, sta, WLAN_ACTION_ADDBA_RESP, body[2], tid, window, ssn, status)) {
			if (ba)
				tg1_replace_rx_ba(wifi, sta, tid, NULL);
			else if (wifi->woe_selected && status == WLAN_STATUS_SUCCESS &&
				 hsan_woe_rx_ba(wifi->dev, sta->id, tid, 0, 0))
				wifi->woe_fault = true;
			return;
		}
		dev_info(wifi->dev,
			 "RX ADDBA peer %u TID %u SSN %u window %u status %u requested %u parameter %#x HE %u\n",
			 sta->id, tid, ssn, window, status, requested, param, !!sta->rates[2]);
		return;
	}
	if (tid || !sta->tx_ba_dialog || body[2] != sta->tx_ba_dialog || sta->tx_ba_window)
		return;
	status = get_unaligned_le16(body + 3);
	if (!status && !(param & IEEE80211_ADDBA_PARAM_POLICY_MASK))
		status = WLAN_STATUS_REQUEST_DECLINED;
	if (!tg1_ba_sync(wifi, sta, WLAN_ACTION_ADDBA_RESP, tid, window,
			 get_unaligned_le16(body + 7), body[2], min_t(u16, status, 255),
			 !!(param & IEEE80211_ADDBA_PARAM_AMSDU_MASK), false)) {
		if (!status)
			sta->tx_ba_window = window;
		if (!status && tg1_start_tid_agg(wifi, sta, tid, window))
			dev_warn(wifi->dev, "TX aggregation update failed for peer %u TID %u\n", sta->id, tid);
		sta->tx_ba_dialog = 0;
		dev_info(wifi->dev, "TX ADDBA peer %u TID %u window %u status %u\n",
			 sta->id, tid, window, status);
	}
}

static void tg1_queue_woe_tx_ba(void *context, u16 peer, u32 generation, u8 tid)
{
	struct tg1_wifi *wifi = context;
	struct wiphy *wiphy = READ_ONCE(wifi->wiphy);

	if (!wiphy || tid || !generation || peer < TG1_FIRST_STATION ||
	    peer >= TG1_FIRST_STATION + TG1_MAX_STATIONS)
		return;

	/* The WOE owner holds its mutex while forwarding the request. */
	spin_lock_bh(&wifi->ba_actions.lock);
	wifi->woe_ba_generation = generation;
	wifi->woe_ba_peer = peer;
	spin_unlock_bh(&wifi->ba_actions.lock);
	wiphy_work_queue(wiphy, &wifi->ba_work);
}

static void tg1_ap_ba_work(struct wiphy *wiphy, struct wiphy_work *work)
{
	struct tg1_wifi *wifi = container_of(work, struct tg1_wifi, ba_work);
	struct tg1_station *sta;
	struct sk_buff *skb;
	u32 generation;
	u16 peer;

	mutex_lock(&wifi->state_lock);
	while ((skb = skb_dequeue(&wifi->ba_actions))) {
		tg1_ba_handle_action(wifi, skb->data);
		dev_kfree_skb(skb);
	}
	spin_lock_bh(&wifi->ba_actions.lock);
	generation = wifi->woe_ba_generation;
	peer = wifi->woe_ba_peer;
	wifi->woe_ba_generation = 0;
	spin_unlock_bh(&wifi->ba_actions.lock);
	if (!generation || !wifi->ap_vap || !wifi->woe_selected || wifi->woe_fault)
		goto unlock;
	sta = &wifi->stations[peer - TG1_FIRST_STATION];
	if (sta->id != peer || sta->woe_ptk_generation != generation || !sta->pairwise_key ||
	    !(sta->flags & BIT(NL80211_STA_FLAG_AUTHORIZED)))
		goto unlock;
	if (tg1_tx_maybe_addba(wifi, sta))
		dev_info_ratelimited(wifi->dev, "WOE N2H TX ADDBA request sent peer %u TID 0 PTK %u\n",
				     peer, generation);
unlock:
	mutex_unlock(&wifi->state_lock);
}

static void tg1_log_sta_rate_sample(struct tg1_wifi *wifi, const struct tg1_station *sta)
{
	u8 query[TG1_STA_RATE_SAMPLE_LEN] = {};
	bool ready;
	int err;

	put_unaligned_le16(sta->id, query + 2);
	mutex_lock(&wifi->state_lock);
	spin_lock_bh(&wifi->sta_rate_lock);
	reinit_completion(&wifi->sta_rate_done);
	wifi->sta_rate_peer = sta->id;
	spin_unlock_bh(&wifi->sta_rate_lock);
	err = tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_STA_RATE_SAMPLE, query, sizeof(query));
	ready = !err && wait_for_completion_timeout(&wifi->sta_rate_done, msecs_to_jiffies(100));
	spin_lock_bh(&wifi->sta_rate_lock);
	wifi->sta_rate_peer = 0;
	spin_unlock_bh(&wifi->sta_rate_lock);
	if (ready)
		dev_info_ratelimited(wifi->dev,
				     "WID 489 peer %u rate cache: TX %u RX %u kb/s, TX MCS raw %#x RX MCS raw %#x\n",
				     sta->id, wifi->sta_rate_kbps[0], wifi->sta_rate_kbps[1],
				     wifi->sta_rate_mcs[0], wifi->sta_rate_mcs[1]);
	mutex_unlock(&wifi->state_lock);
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
	if (wifi->ap_chandef.width == NL80211_CHAN_WIDTH_160 &&
	    sta->flags & BIT(NL80211_STA_FLAG_AUTHORIZED))
		tg1_log_sta_rate_sample(wifi, sta);
	return 0;
}

static int tg1_add_key(struct wiphy *wiphy, struct net_device *netdev, int link_id,
		       u8 index, bool pairwise, const u8 *mac, struct key_params *params)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	struct tg1_station *sta = pairwise && mac ? tg1_find_sta(wifi, mac) : NULL;
	u8 key[68] = { index, pairwise };
	u8 digest[SHA256_DIGEST_SIZE];
	bool woe_ptk = pairwise && READ_ONCE(wifi->woe_selected);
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
	if (!tg1_link_active(wifi) || !wifi->protected_ap) {
		err = -ENETDOWN;
	} else {
		if (woe_ptk) {
			sha256(params->key, params->key_len, digest);
			if (sta->woe_tk_seen && !crypto_memneq(sta->woe_tk_digest, digest, sizeof(digest))) {
				err = sta->pairwise_key ? 0 : -EKEYREJECTED;
				goto unlock;
			}
		}
		if (woe_ptk && sta->pairwise_key) {
			err = tg1_quiesce_station_flows(wifi, netdev);
			if (!err)
				err = hsan_woe_sta_block(wifi->dev, sta->id);
			if (!err)
				err = hsan_woe_sta_rekey_ready(wifi->dev, sta->id);
			if (err)
				goto unlock;
			spin_lock_bh(&wifi->rx_sta_lock);
			sta->pairwise_key = false;
			sta->woe_ptk_generation = 0;
			WRITE_ONCE(sta->protected_ip_rx, false);
			spin_unlock_bh(&wifi->rx_sta_lock);
		}
		err = tg1_configure_vap(wifi, tg1_active_vap(wifi), TG1_CFG_ADD_KEY, key, sizeof(key));
		if (!err && woe_ptk) {
			if (!++wifi->woe_ptk_generation)
				++wifi->woe_ptk_generation;
			sta->woe_ptk_generation = wifi->woe_ptk_generation;
			if (sta->woe_tk_seen)
				err = hsan_woe_sta_rekey(wifi->dev, sta->id, sta->woe_ptk_generation);
			memcpy(sta->woe_tk_digest, digest, sizeof(digest));
			sta->woe_tk_seen = true;
			if (!err && sta->flags & BIT(NL80211_STA_FLAG_AUTHORIZED))
				err = hsan_woe_sta_enable(wifi->dev, sta->id, sta->woe_ptk_generation);
			if (err) {
				tg1_configure_vap(wifi, TG1_AP_VAP, TG1_CFG_DEL_KEY, key, 8);
				sta->woe_ptk_generation = 0;
			}
		}
		if (!err) {
			spin_lock_bh(&wifi->rx_sta_lock);
			if (pairwise) {
				sta->pairwise_key = true;
				WRITE_ONCE(sta->protected_ip_rx, false);
				if (wifi->sta_link.connected)
					sta->flags |= BIT(NL80211_STA_FLAG_AUTHORIZED);
			} else {
				wifi->group_keys |= BIT(index);
			}
			spin_unlock_bh(&wifi->rx_sta_lock);
			if (pairwise && wifi->woe_selected &&
			    (sta->flags & BIT(NL80211_STA_FLAG_AUTHORIZED)))
				hsan_woe_ft_resume(netdev);
		}
	}
unlock:
	mutex_unlock(&wifi->state_lock);
	memzero_explicit(digest, sizeof(digest));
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
	if (tg1_link_active(wifi) && (pairwise ? sta->pairwise_key : wifi->group_keys & BIT(index))) {
		if (pairwise && wifi->woe_selected) {
			err = tg1_quiesce_station_flows(wifi, netdev);
			if (!err)
				err = hsan_woe_sta_block(wifi->dev, sta->id);
			if (!err)
				err = hsan_woe_sta_rekey_ready(wifi->dev, sta->id);
			if (err)
				goto unlock;
		}
		err = tg1_configure_vap(wifi, tg1_active_vap(wifi), TG1_CFG_DEL_KEY, key, sizeof(key));
		if (!err) {
			spin_lock_bh(&wifi->rx_sta_lock);
			if (pairwise) {
				sta->pairwise_key = false;
				sta->woe_ptk_generation = 0;
				WRITE_ONCE(sta->protected_ip_rx, false);
			} else {
				wifi->group_keys &= ~BIT(index);
			}
			spin_unlock_bh(&wifi->rx_sta_lock);
		}
	}
unlock:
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
	if (!tg1_link_active(wifi) || !(wifi->group_keys & BIT(index))) {
		err = -ENOENT;
	} else {
		err = tg1_configure_vap(wifi, tg1_active_vap(wifi), TG1_CFG_DEFAULT_KEY, key, sizeof(key));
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

static int tg1_sta_mgmt_tx(struct tg1_wifi *wifi, struct ieee80211_mgmt *mgmt,
			   size_t len, u16 subtype)
{
	const size_t offset = TG1_HCC_HEADER + TG1_TX_METADATA;
	u8 *frame, *ctl;
	int err;

	if (len < 24 || len > TG1_RING_MAX_FRAME - offset)
		return -EINVAL;
	frame = kzalloc(offset + len, GFP_KERNEL);
	if (!frame)
		return -ENOMEM;
	frame[1] = 1;
	frame[3] = TG1_STA_VAP;
	put_unaligned_le16(offset + len, frame + 4);
	put_unaligned_le16(TG1_HCC_TX_MGMT, frame + 6);
	ctl = frame + TG1_HCC_HEADER;
	put_unaligned_le16(len - 24, ctl);
	ctl[2] = 24;
	put_unaligned_le16(TG1_FIRST_STATION, ctl + 9);
	mgmt->frame_control = cpu_to_le16(IEEE80211_FTYPE_MGMT | subtype);
	mgmt->seq_ctrl = cpu_to_le16((wifi->data_seq++ & 0xfff) << 4);
	ether_addr_copy(mgmt->da, wifi->sta_link.bssid);
	ether_addr_copy(mgmt->sa, wifi->address);
	ether_addr_copy(mgmt->bssid, wifi->sta_link.bssid);
	memcpy(frame + offset, mgmt, len);
	err = tg1_send_sync(wifi, frame, offset + len);
	kfree(frame);
	return err;
}

static int tg1_sta_set_state(struct tg1_wifi *wifi, u8 state)
{
	return tg1_configure_vap(wifi, TG1_STA_VAP, TG1_CFG_VAP_STATE, &state, sizeof(state));
}

static int tg1_sta_exchange(struct tg1_wifi *wifi, struct ieee80211_mgmt *mgmt, size_t len,
			    u16 tx_subtype, u16 rx_subtype, u8 wait_state)
{
	struct tg1_sta_link *link = &wifi->sta_link;
	int err;

	spin_lock_bh(&link->reply_lock);
	reinit_completion(&link->reply_done);
	link->reply_len = 0;
	link->expected_subtype = rx_subtype;
	spin_unlock_bh(&link->reply_lock);
	err = tg1_sta_mgmt_tx(wifi, mgmt, len, tx_subtype);
	if (!err)
		err = tg1_sta_set_state(wifi, wait_state);
	if (!err && !wait_for_completion_timeout(&link->reply_done, msecs_to_jiffies(950)))
		err = -ETIMEDOUT;
	spin_lock_bh(&link->reply_lock);
	link->expected_subtype = U16_MAX;
	spin_unlock_bh(&link->reply_lock);
	return err;
}

static int tg1_connect(struct wiphy *wiphy, struct net_device *netdev,
		       struct cfg80211_connect_params *params)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	struct tg1_sta_link *link = &wifi->sta_link;
	const size_t assoc_len = offsetof(struct ieee80211_mgmt, u.assoc_req.variable);
	const size_t resp_len = offsetof(struct ieee80211_mgmt, u.assoc_resp.variable);
	struct tg1_station *peer = &wifi->stations[0];
	struct ieee80211_mgmt auth = {};
	struct ieee80211_mgmt *assoc, *reply = (void *)link->reply;
	struct cfg80211_bss *bss;
	struct ieee80211_channel *chan;
	u8 join[28] = { [1] = 1, [3] = TG1_STA_VAP, [4] = 28, [6] = TG1_HCC_JOIN };
	u8 user[TG1_HCC_HEADER + 264] = { [1] = 1, [3] = TG1_STA_VAP, [6] = TG1_HCC_ADD_STA };
	u8 rates[200] = {}, nv[4] = {}, state[4] = { [2] = 3 };
	u8 ssid[36] = { params->ssid_len }, *ies, *end;
	unsigned int band, i, rate_count, protocol;
	u16 status, aid, capability;
	int err;

	if ((params->auth_type != NL80211_AUTHTYPE_OPEN_SYSTEM &&
	     params->auth_type != NL80211_AUTHTYPE_AUTOMATIC) ||
	    params->mfp == NL80211_MFP_REQUIRED || params->key_len || params->want_1x ||
	    params->ie_len > 512 || params->ssid_len > IEEE80211_MAX_SSID_LEN)
		return -EOPNOTSUPP;
	if (params->privacy &&
	    (params->crypto.wpa_versions != NL80211_WPA_VERSION_2 ||
	     params->crypto.cipher_group != WLAN_CIPHER_SUITE_CCMP ||
	     params->crypto.n_ciphers_pairwise != 1 ||
	     params->crypto.ciphers_pairwise[0] != WLAN_CIPHER_SUITE_CCMP ||
	     params->crypto.n_akm_suites != 1 ||
	     params->crypto.akm_suites[0] != WLAN_AKM_SUITE_PSK))
		return -EOPNOTSUPP;

	bss = cfg80211_get_bss(wiphy, params->channel, params->bssid, params->ssid, params->ssid_len,
			      IEEE80211_BSS_TYPE_ESS, params->privacy ?
			      IEEE80211_PRIVACY_ON : IEEE80211_PRIVACY_OFF);
	if (!bss)
		return -ENOENT;
	assoc = kzalloc(assoc_len + 3 * 2 + IEEE80211_MAX_SSID_LEN + 12 + params->ie_len,
			GFP_KERNEL);
	if (!assoc) {
		err = -ENOMEM;
		goto put_bss;
	}
	chan = bss->channel;
	band = chan->band == NL80211_BAND_5GHZ;
	protocol = band ? TG1_PROTOCOL_11A : TG1_PROTOCOL_11G;
	memcpy(ssid + 3, params->ssid, params->ssid_len);
	ies = (u8 *)assoc + assoc_len;
	*ies++ = WLAN_EID_SSID;
	*ies++ = params->ssid_len;
	memcpy(ies, params->ssid, params->ssid_len);
	ies += params->ssid_len;
	rate_count = wiphy->bands[chan->band]->n_bitrates;
	for (i = 0; i < rate_count; i++)
		rates[185 + i] = wiphy->bands[chan->band]->bitrates[i].bitrate / 5;
	*ies++ = WLAN_EID_SUPP_RATES;
	*ies++ = min(rate_count, 8U);
	memcpy(ies, rates + 185, min(rate_count, 8U));
	ies += min(rate_count, 8U);
	if (rate_count > 8) {
		*ies++ = WLAN_EID_EXT_SUPP_RATES;
		*ies++ = rate_count - 8;
		memcpy(ies, rates + 193, rate_count - 8);
		ies += rate_count - 8;
	}
	if (params->ie_len)
		memcpy(ies, params->ie, params->ie_len);
	end = ies + params->ie_len;
	auth.u.auth.auth_transaction = cpu_to_le16(1);
	capability = bss->capability & (WLAN_CAPABILITY_ESS | WLAN_CAPABILITY_PRIVACY |
				       WLAN_CAPABILITY_SHORT_PREAMBLE | WLAN_CAPABILITY_SHORT_SLOT_TIME);
	assoc->u.assoc_req.capab_info = cpu_to_le16(capability);
	assoc->u.assoc_req.listen_interval = cpu_to_le16(10);

	mutex_lock(&wifi->state_lock);
	if (tg1_link_active(wifi) || wifi->scan_request || wifi->dfs_vap ||
	    tg1_radar_pending(wifi)) {
		err = -EBUSY;
		goto unlock;
	}
	ether_addr_copy(link->bssid, bss->bssid);
	err = tg1_create_vap(wifi, TG1_STA_VAP, 1, band);
	if (err)
		goto unlock;
	err = tg1_set_channel(wifi, TG1_STA_VAP, band, chan->hw_value, 0);
	if (!err)
		err = tg1_configure_vap(wifi, TG1_STA_VAP, TG1_CFG_SSID, ssid, sizeof(ssid));
	if (!err)
		err = tg1_start_vap(wifi, TG1_STA_VAP, protocol, band, 0);
	if (!err)
		err = tg1_sta_set_state(wifi, 7); /* Join complete. */
	put_unaligned_le32(band, join + 12);
	put_unaligned_le32(chan->hw_value, join + 16);
	ether_addr_copy(join + 20, link->bssid);
	put_unaligned_le16(1, join + 26);
	if (!err)
		err = tg1_send_sync(wifi, join, sizeof(join));
	put_unaligned_le16(sizeof(user), user + 4);
	put_unaligned_le16(TG1_FIRST_STATION, user + 12);
	put_unaligned_le16(TG1_FIRST_LINK_STATION, user + 240);
	ether_addr_copy(user + 14, link->bssid);
	user[208] = 2;
	user[209] = 12;
	user[228] = 100;
	if (!err)
		err = tg1_send_sync(wifi, user, sizeof(user));
	if (err)
		goto stop;

	err = tg1_sta_exchange(wifi, &auth, offsetof(struct ieee80211_mgmt, u.auth.variable),
			       IEEE80211_STYPE_AUTH, IEEE80211_STYPE_AUTH, 8);
	if (err) {
		dev_info(wifi->dev, "WCPU STA authentication exchange failed %d\n", err);
		goto stop;
	}
	if (link->reply_len < offsetof(struct ieee80211_mgmt, u.auth.variable) ||
	    le16_to_cpu(reply->u.auth.auth_transaction) != 2 ||
	    le16_to_cpu(reply->u.auth.auth_alg) != WLAN_AUTH_OPEN) {
		err = -EPROTO;
		goto stop;
	}
	status = le16_to_cpu(reply->u.auth.status_code);
	if (status)
		goto rejected;
	dev_info(wifi->dev, "WCPU STA authenticated on channel %u\n", chan->hw_value);

	err = tg1_sta_set_state(wifi, 10); /* Authentication complete. */
	if (err)
		goto stop;
	err = tg1_sta_exchange(wifi, assoc, end - (u8 *)assoc, IEEE80211_STYPE_ASSOC_REQ,
			       IEEE80211_STYPE_ASSOC_RESP, 11);
	if (err) {
		dev_info(wifi->dev, "WCPU STA association exchange failed %d\n", err);
		goto stop;
	}
	if (link->reply_len < resp_len) {
		err = -EPROTO;
		goto stop;
	}
	status = le16_to_cpu(reply->u.assoc_resp.status_code);
	if (status)
		goto rejected;
	aid = le16_to_cpu(reply->u.assoc_resp.aid) & 0x3fff;
	put_unaligned_le16(aid, nv);
	err = tg1_configure_vap(wifi, TG1_STA_VAP, TG1_CFG_STA_VAP_INFO, nv, sizeof(nv));
	put_unaligned_le16(TG1_FIRST_STATION, rates);
	rates[184] = rate_count;
	rates[197] = protocol;
	if (!err)
		err = tg1_configure_vap(wifi, TG1_STA_VAP, TG1_CFG_STA_RATES, rates, sizeof(rates));
	put_unaligned_le16(TG1_FIRST_STATION, state);
	if (!err)
		err = tg1_configure_vap(wifi, TG1_STA_VAP, TG1_CFG_STA_STATE, state, sizeof(state));
	if (!err)
		err = tg1_sta_set_state(wifi, 1); /* Associated and up. */
	if (!err)
		err = tg1_start_data_rx(wifi, band);
	if (err)
		goto stop;
	peer->id = TG1_FIRST_STATION;
	peer->associated_at = jiffies;
	peer->flags = BIT(NL80211_STA_FLAG_AUTHENTICATED) | BIT(NL80211_STA_FLAG_ASSOCIATED);
	if (!params->privacy)
		peer->flags |= BIT(NL80211_STA_FLAG_AUTHORIZED);
	ether_addr_copy(peer->address, link->bssid);
	wifi->protected_ap = params->privacy;
	cfg80211_chandef_create(&link->chandef, chan, NL80211_CHAN_NO_HT);
	WRITE_ONCE(link->connected, true);
	netif_carrier_on(netdev);
	netif_wake_queue(netdev);
	dev_info(wifi->dev, "WCPU STA associated with %pM AID %u\n", link->bssid, aid);
	cfg80211_connect_result(netdev, link->bssid, (u8 *)assoc + assoc_len,
				end - ((u8 *)assoc + assoc_len), link->reply + resp_len,
				link->reply_len - resp_len, WLAN_STATUS_SUCCESS, GFP_KERNEL);
	goto unlock;

rejected:
	cfg80211_connect_result(netdev, link->bssid, NULL, 0, NULL, 0, status, GFP_KERNEL);
	err = 0;
stop:
	if (wifi->data_rx.rpu)
		tg1_stop_data_rx(wifi);
	tg1_stop_firmware_vap(wifi, TG1_STA_VAP, 1);
	dev_info(wifi->dev, "WCPU STA connection ended with status %d\n", err);
unlock:
	mutex_unlock(&wifi->state_lock);
	kfree(assoc);
put_bss:
	cfg80211_put_bss(wiphy, bss);
	return err;
}

static int tg1_disconnect(struct wiphy *wiphy, struct net_device *netdev, u16 reason)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	struct ieee80211_mgmt frame = {};

	mutex_lock(&wifi->state_lock);
	if (wifi->sta_link.connected) {
		frame.u.deauth.reason_code = cpu_to_le16(reason);
		tg1_sta_mgmt_tx(wifi, &frame, offsetof(struct ieee80211_mgmt, u.deauth) +
				 sizeof(frame.u.deauth), IEEE80211_STYPE_DEAUTH);
		WRITE_ONCE(wifi->sta_link.connected, false);
		netif_stop_queue(netdev);
		skb_queue_purge(&wifi->data_tx_queue);
		netif_carrier_off(netdev);
		tg1_stop_firmware_vap(wifi, TG1_STA_VAP, 1);
		tg1_stop_data_rx(wifi);
		WRITE_ONCE(wifi->data_wait_id, U8_MAX);
		wifi->protected_ap = false;
		wifi->group_keys = 0;
		wifi->group_key_index = 0;
		memset(&wifi->stations[0], 0, sizeof(wifi->stations[0]));
		cfg80211_disconnected(netdev, reason, NULL, 0, true, GFP_KERNEL);
	}
	mutex_unlock(&wifi->state_lock);
	return 0;
}

static int tg1_set_txq_params(struct wiphy *wiphy, struct net_device *netdev,
			      struct ieee80211_txq_params *params)
{
	static const u8 ac[] = { [NL80211_AC_VO] = 3, [NL80211_AC_VI] = 2,
				 [NL80211_AC_BE] = 0, [NL80211_AC_BK] = 1 };
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	unsigned int min = params->cwmin + 1, max = params->cwmax + 1;
	unsigned int values[] = { ilog2(min), ilog2(max), params->aifs, params->txop };
	__le32 payload[3];
	unsigned int i;
	int err = 0;

	if (params->ac >= ARRAY_SIZE(ac) || !params->aifs || params->aifs > 15 ||
	    min > max || max > BIT(10) || !is_power_of_2(min) || !is_power_of_2(max))
		return -EINVAL;
	payload[1] = cpu_to_le32(ac[params->ac]);
	mutex_lock(&wifi->state_lock);
	if (!wifi->ap_vap) {
		err = -ENETDOWN;
		goto unlock;
	}
	for (i = 0; i < ARRAY_SIZE(values) && !err; i++) {
		u16 wid = TG1_CFG_EDCA_CWMIN + i;

		payload[0] = cpu_to_le32(wid);
		payload[2] = cpu_to_le32(values[i]);
		err = tg1_configure_vap(wifi, TG1_AP_VAP, wid, (const u8 *)payload, sizeof(payload));
	}
unlock:
	mutex_unlock(&wifi->state_lock);
	return err;
}

static const struct cfg80211_ops tg1_cfg80211_ops = {
	.change_virtual_intf = tg1_change_iface,
	.connect = tg1_connect,
	.disconnect = tg1_disconnect,
	.scan = tg1_scan,
	.abort_scan = tg1_abort_scan,
	.start_ap = tg1_start_ap,
	.start_radar_detection = tg1_start_radar_detection,
	.end_cac = tg1_end_cac,
	.change_beacon = tg1_change_beacon,
	.set_txq_params = tg1_set_txq_params,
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

static bool tg1_ap_has_group_recipient(struct tg1_wifi *wifi)
{
	unsigned int i;

	for (i = 0; i < TG1_MAX_STATIONS; i++) {
		const struct tg1_station *sta = &wifi->stations[i];

		if (sta->id && (sta->flags & BIT(NL80211_STA_FLAG_AUTHORIZED)) &&
		    (!wifi->protected_ap || sta->pairwise_key))
			return true;
	}
	return false;
}

static int tg1_data_tx(struct tg1_wifi *wifi, struct sk_buff *skb,
		       u32 *completion_us, u32 *woe_generation)
{
	static const u8 llc[] = { 0xaa, 0xaa, 0x03, 0, 0, 0 };
	const size_t control = TG1_HCC_HEADER + TG1_TX_METADATA;
	const size_t header = 24;
	const struct ethhdr *ether = (const void *)skb->data;
	struct tg1_station *sta = NULL;
	struct ieee80211_hdr_3addr *wlan;
	size_t body_len, length;
	u16 user, fc = IEEE80211_FTYPE_DATA | IEEE80211_FCTL_FROMDS;
	u8 *frame, *ctl, *body;
	bool encrypt, key_installed;
	const u8 *echo = NULL;
	unsigned int echo_ip_len = 0;
	unsigned int echo_len = 0;
	int err;

	if (tg1_radar_pending(wifi))
		return -ENETDOWN;
	if (unlikely(!tg1_link_active(wifi) || skb_headlen(skb) < ETH_HLEN ||
		     skb->len > ETH_FRAME_LEN))
		return -EINVAL;
	encrypt = wifi->protected_ap && ether->h_proto != htons(ETH_P_PAE);
	if (wifi->sta_link.connected) {
		sta = &wifi->stations[0];
		user = sta->id;
		key_installed = sta->pairwise_key;
		fc = IEEE80211_FTYPE_DATA | IEEE80211_FCTL_TODS;
	} else if (is_multicast_ether_addr(ether->h_dest)) {
		/* No peer can consume a group MPDU before the first station is ready. */
		if (!tg1_ap_has_group_recipient(wifi))
			return -ENOLINK;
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
	if (wifi->woe_selected && encrypt && sta) {
		if (wifi->woe_fault)
			return -ESHUTDOWN;
		/* CPU-generated ARP replies also share the station's WOE PN owner. */
		if (ether->h_proto != htons(ETH_P_IP) && ether->h_proto != htons(ETH_P_IPV6) &&
		    ether->h_proto != htons(ETH_P_ARP))
			return -EOPNOTSUPP;
		if (!sta->woe_ptk_generation || (*woe_generation &&
		    *woe_generation != sta->woe_ptk_generation))
			return -ESTALE;
		*woe_generation = sta->woe_ptk_generation;
		if (tg1_prepare_sta_caps(wifi, sta, ether->h_proto))
			tg1_tx_maybe_addba(wifi, sta);
		err = hsan_woe_xmit(wifi->dev, skb, user, *woe_generation,
				   ether->h_proto == htons(ETH_P_ARP) ? 7 : 0);
		if (err && err != -EAGAIN)
			dev_info_ratelimited(wifi->dev, "WOE TX peer %u EtherType %#x submission failed: %d\n",
					     user, ntohs(ether->h_proto), err);
		return err;
	}
	if (wifi->native_tx.active && !is_multicast_ether_addr(ether->h_dest) &&
	    ether->h_proto != htons(ETH_P_PAE)) {
		if (wifi->native_tx.paused)
			return -ESHUTDOWN;
		if (tg1_prepare_sta_caps(wifi, sta, ether->h_proto))
			tg1_tx_maybe_addba(wifi, sta);
		return tg1_native_push(wifi, user, skb);
	}
	/* A timed-out transfer may still reach the MAC. Retire it before
	 * reusing its token or submitting another data MPDU.
	 */
	if (!tg1_retire_data_tx(wifi))
		return -EAGAIN;
	body_len = skb->len - ETH_HLEN + sizeof(llc) + sizeof(ether->h_proto);
	length = control + header + body_len;
	frame = kzalloc(length, GFP_KERNEL);
	if (!frame)
		return -ENOMEM;
	frame[1] = 1;
	frame[3] = tg1_active_vap(wifi);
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
	if (wifi->sta_link.connected) {
		ether_addr_copy(wlan->addr1, wifi->sta_link.bssid);
		ether_addr_copy(wlan->addr3, ether->h_dest);
	} else {
		ether_addr_copy(wlan->addr1, ether->h_dest);
		ether_addr_copy(wlan->addr3, ether->h_source);
	}
	ether_addr_copy(wlan->addr2, wifi->address);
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
		ktime_t submitted = ktime_get();
		bool trace_eapol = wifi->woe_selected && ether->h_proto == htons(ETH_P_PAE) &&
				   wifi->woe_eapol_tx_traces < TG1_WOE_EAPOL_TRACE_MAX;
		int mac_status = -1;

		/* HCC completion frees the DMA buffer. Wait for MAC completion before
		 * feeding another MPDU into the firmware's management TX queue. Give
		 * firmware time for contention and retries on the active channel.
		 */
		reinit_completion(&wifi->data_done);
		WRITE_ONCE(wifi->data_wait_id, wifi->data_token);
		if (trace_eapol) {
			wifi->woe_eapol_tx_traces++;
			dev_info(wifi->dev, "WOE EAPOL TX HCC 0/%u VAP %u peer %u slot %u FC %#06x length %zu\n",
				 TG1_HCC_TX_MGMT, frame[3], user, wifi->data_token, fc, length);
		}
		err = tg1_send_sync(wifi, frame, length);
		if (!err) {
			if (!wait_for_completion_timeout(&wifi->data_done,
							 msecs_to_jiffies(TG1_DATA_TX_TIMEOUT_MS))) {
				dev_warn_ratelimited(wifi->dev,
						     "HCC data MAC timeout peer %u slot %u ethertype %#06x\n",
						     user, wifi->data_token, ntohs(ether->h_proto));
				err = -ETIMEDOUT;
			} else {
				*completion_us = ktime_us_delta(ktime_get(), submitted);
				mac_status = wifi->data_status;
				if (mac_status != 1)
					err = -EIO;
			}
		} else if (err == -ETIMEDOUT) {
			dev_warn_ratelimited(wifi->dev,
					     "HCC data transport timeout peer %u slot %u ethertype %#06x\n",
					     user, wifi->data_token, ntohs(ether->h_proto));
		}
		if (err != -ETIMEDOUT)
			WRITE_ONCE(wifi->data_wait_id, U8_MAX);
		if (trace_eapol)
			dev_info(wifi->dev, "WOE EAPOL TX peer %u slot %u returned %d MAC status %d after %lld us\n",
				 user, wifi->data_token, err, mac_status,
				 ktime_us_delta(ktime_get(), submitted));
	}
	if (echo)
		dev_info_ratelimited(wifi->dev,
				     "WLAN echo request TX user %u status %u result %d IP checksum %#x ICMP checksum %#x\n",
				     user, wifi->data_status, err,
				     (__force u16)ip_fast_csum(echo - echo_ip_len, echo_ip_len / 4),
				     (__force u16)ip_compute_csum(echo, echo_len));
	kfree(frame);
	return err;
}

static void tg1_data_tx_work(struct work_struct *work)
{
	struct tg1_wifi *wifi = container_of(work, struct tg1_wifi, data_tx_work);
	struct sk_buff_head *queue = &wifi->data_tx_queue;
	struct net_device *netdev = wifi->wdev.netdev;
	struct sk_buff *skb;
	unsigned int batch = 0;

	for (;;) {
		u32 woe_generation = 0;
		u32 completion_us = 0;
		unsigned int retries = 0;
		int err;

		spin_lock_bh(&queue->lock);
		skb = __skb_dequeue(queue);
		if (skb)
			wifi->data_tx_inflight = true;
		spin_unlock_bh(&queue->lock);
		if (!skb) {
			mutex_lock(&wifi->state_lock);
			if (batch && wifi->native_tx.active)
				tg1_native_kick(wifi);
			mutex_unlock(&wifi->state_lock);
			return;
		}

		/* One MPDU at a time on the firmware management queue. HCC
		 * transfer completion alone does not return the MAC credit.
		 */
		mutex_lock(&wifi->state_lock);
		err = tg1_data_tx(wifi, skb, &completion_us, &woe_generation);
		while (err == -EAGAIN && woe_generation && retries++ < TG1_WOE_TX_RETRIES) {
			mutex_unlock(&wifi->state_lock);
			usleep_range(500, 1000);
			mutex_lock(&wifi->state_lock);
			err = tg1_data_tx(wifi, skb, &completion_us, &woe_generation);
		}
		if (err == TG1_MSDU_ASYNC)
			batch++;
		if (batch == (wifi->native_tx.band ? TG1_TX_PUBLISH_BATCH : 8) ||
		    (batch && err != TG1_MSDU_ASYNC)) {
			tg1_native_kick(wifi);
			batch = 0;
		}
		mutex_unlock(&wifi->state_lock);

		spin_lock_bh(&queue->lock);
		wifi->data_tx_inflight = false;
		if (completion_us > TG1_DATA_TX_SLOW_MS * USEC_PER_MSEC)
			wifi->data_tx_slow++;
		wifi->data_tx_max_us = max(wifi->data_tx_max_us, completion_us);
		if (err < 0) {
			if (err == -ETIMEDOUT)
				wifi->data_tx_timeout++;
			else
				wifi->data_tx_failed++;
			dev_core_stats_tx_dropped_inc(netdev);
		} else if (err == 0) {
			wifi->data_tx_ok++;
			netdev->stats.tx_packets++;
			netdev->stats.tx_bytes += skb->len;
		}
		tg1_tx_maybe_wake(wifi);
		spin_unlock_bh(&queue->lock);
		dev_kfree_skb(skb);
	}
}

static netdev_tx_t tg1_start_xmit(struct sk_buff *skb, struct net_device *netdev)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(netdev->ieee80211_ptr->wiphy);
	struct sk_buff_head *queue = &wifi->data_tx_queue;
	unsigned int used;
	bool high_band = wifi->native_tx.band || wifi->woe_selected;
	unsigned int limit = high_band ? TG1_TX_QUEUE_LIMIT : TG1_TX_QUEUE_LIMIT_2G;
	bool kick = !high_band || !netdev_xmit_more();

	spin_lock(&queue->lock);
	if (!tg1_link_active(wifi) || tg1_radar_pending(wifi)) {
		spin_unlock(&queue->lock);
		dev_core_stats_tx_dropped_inc(netdev);
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}
	used = queue->qlen + wifi->data_tx_inflight + wifi->native_pending;
	if (used >= limit) {
		netif_stop_queue(netdev);
		spin_unlock(&queue->lock);
		schedule_work(&wifi->data_tx_work);
		return NETDEV_TX_BUSY;
	}
	__skb_queue_tail(queue, skb);
	if (used + 1 == limit) {
		wifi->data_tx_stops++;
		netif_stop_queue(netdev);
		kick = true;
	}
	spin_unlock(&queue->lock);
	if (kick)
		schedule_work(&wifi->data_tx_work);
	return NETDEV_TX_OK;
}

static int tg1_netdev_stop(struct net_device *netdev)
{
	struct wireless_dev *wdev = netdev->ieee80211_ptr;
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wdev->wiphy);

	wiphy_lock(wdev->wiphy);
	if (wdev->iftype == NL80211_IFTYPE_AP)
		tg1_stop_ap(wdev->wiphy, netdev, 0);
	else
		tg1_disconnect(wdev->wiphy, netdev, WLAN_REASON_DEAUTH_LEAVING);
	tg1_abort_scan(wdev->wiphy, wdev);
	wiphy_work_flush(wdev->wiphy, &wifi->mgmt_report_work);
	wiphy_work_flush(wdev->wiphy, &wifi->ba_work);
	wiphy_unlock(wdev->wiphy);
	cancel_work_sync(&wifi->data_tx_work);
	skb_queue_purge(&wifi->data_tx_queue);
	return 0;
}

static const struct net_device_ops tg1_netdev_ops = {
	.ndo_setup_tc = hsan_woe_setup_tc,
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

static const struct ieee80211_sband_iftype_data tg1_he_5g[] = {
	{
		.types_mask = BIT(NL80211_IFTYPE_AP),
		.he_cap = {
			.has_he = true,
			.he_cap_elem.phy_cap_info[0] =
				IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_40MHZ_80MHZ_IN_5G |
				IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G,
			.he_mcs_nss_supp = {
				.rx_mcs_80 = cpu_to_le16(TG1_HE_MCS_2SS_0_11),
				.tx_mcs_80 = cpu_to_le16(TG1_HE_MCS_2SS_0_11),
				.rx_mcs_160 = cpu_to_le16(TG1_HE_MCS_2SS_0_11),
				.tx_mcs_160 = cpu_to_le16(TG1_HE_MCS_2SS_0_11),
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

static const struct ieee80211_iface_limit tg1_dfs_limit[] = {
	{ .max = 1, .types = BIT(NL80211_IFTYPE_AP) },
};

static const struct ieee80211_iface_combination tg1_dfs_combination = {
	.limits = tg1_dfs_limit,
	.n_limits = ARRAY_SIZE(tg1_dfs_limit),
	.max_interfaces = 1,
	.num_different_channels = 1,
	.radar_detect_widths = BIT(NL80211_CHAN_WIDTH_160),
	.radar_detect_regions = BIT(NL80211_DFS_FCC),
};

static void tg1_set_band(struct wiphy *wiphy, struct ieee80211_supported_band *band,
			 enum nl80211_band id, struct ieee80211_channel *channels, unsigned int count)
{
	static const u8 channels_5g[] = { 36, 40, 44, 48, 52, 56, 60, 64, 149, 153, 157, 161 };
	unsigned int i, rate_start = id == NL80211_BAND_5GHZ ? 4 : 0;

	for (i = 0; i < count; i++) {
		unsigned int channel = id == NL80211_BAND_2GHZ ? i + 1 : channels_5g[i];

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
	band->ht_cap.ht_supported = true;
	band->ht_cap.mcs.rx_mask[0] = 0xff;
	band->ht_cap.mcs.tx_params = IEEE80211_HT_MCS_TX_DEFINED;
	if (id == NL80211_BAND_2GHZ) {
		ieee80211_set_sband_iftype_data(band, tg1_he_2g);
	} else {
		band->ht_cap.cap = IEEE80211_HT_CAP_SUP_WIDTH_20_40;
		band->ht_cap.mcs.rx_mask[1] = 0xff;
		band->ht_cap.ampdu_factor = IEEE80211_HT_MAX_AMPDU_64K;
		band->vht_cap.vht_supported = true;
		band->vht_cap.cap = IEEE80211_VHT_CAP_MAX_MPDU_LENGTH_11454 |
			IEEE80211_VHT_CAP_SUPP_CHAN_WIDTH_160MHZ |
			FIELD_PREP(IEEE80211_VHT_CAP_MAX_A_MPDU_LENGTH_EXPONENT_MASK, 7);
		band->vht_cap.vht_mcs.rx_mcs_map = cpu_to_le16(TG1_VHT_MCS_2SS_0_9);
		band->vht_cap.vht_mcs.tx_mcs_map = cpu_to_le16(TG1_VHT_MCS_2SS_0_9);
		ieee80211_set_sband_iftype_data(band, tg1_he_5g);
	}
	wiphy->bands[id] = band;
}

static void tg1_radar_work(struct wiphy *wiphy, struct wiphy_work *work)
{
	struct tg1_wifi *wifi = tg1_wiphy_to_wifi(wiphy);
	struct cfg80211_chan_def chandef;
	u32 status = 0;
	int err;

	if (!tg1_radar_pending(wifi))
		return;
	/* Reassert after any WCPU operation already in flight when HCC arrived. */
	err = tg1_radar_watchdog_ready(wifi);
	if (!err)
		err = tg1_radar_suspend_tx(wifi);
	if (!err)
		err = readl_poll_timeout(wifi->peri + TG1_BAND1_TX_STATUS, status,
					 status != U32_MAX && (status & TG1_BAND1_TX_IDLE),
					 10, 20000);
	if (err)
		dev_err(wifi->dev, "DFS Band 1 TX idle wait failed: %d status=%#x\n",
			err, status);
	else
		dev_info(wifi->dev, "DFS Band 1 MAC suspended, TX idle status=%#x\n", status);
	skb_queue_purge(&wifi->data_tx_queue);
	if (tg1_dfs_radar_stop(wifi, &chandef)) {
		cfg80211_radar_event(wiphy, &chandef, GFP_KERNEL);
		dev_info(wifi->dev, "cfg80211_radar_event reported DFS stop on %u/%u MHz\n",
			 chandef.chan->center_freq, chandef.center_freq1);
	}
	spin_lock_bh(&wifi->radar_lock);
	WRITE_ONCE(wifi->radar_armed, false);
	WRITE_ONCE(wifi->radar_pending, false);
	spin_unlock_bh(&wifi->radar_lock);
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
	wiphy_hrtimer_work_init(&wifi->cac_work, tg1_cac_work);
	wiphy_work_init(&wifi->dfs_reg_work, tg1_dfs_reg_work);
	wiphy->reg_notifier = tg1_dfs_reg_notifier;
	wiphy_work_init(&wifi->mgmt_report_work, tg1_mgmt_report_work);
	wiphy_work_init(&wifi->ba_work, tg1_ap_ba_work);
	wiphy_work_init(&wifi->radar_work, tg1_radar_work);
	INIT_LIST_HEAD(&wifi->mgmt_reports);
	set_wiphy_dev(wiphy, wifi->dev);
	wiphy->interface_modes = BIT(NL80211_IFTYPE_AP) | BIT(NL80211_IFTYPE_STATION);
	if (wifi->woe_selected)
		wiphy->interface_modes = BIT(NL80211_IFTYPE_AP);
	wiphy->iface_combinations = &tg1_dfs_combination;
	wiphy->n_iface_combinations = 1;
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
	netif_napi_add(netdev, &wifi->napi, tg1_data_poll);
	if (wifi->woe_selected) {
		void __iomem *request = tg1_fw_memory(wifi, wifi->native_tx.notify_addr +
					     TG1_TX_REQUEST_OFFSET + sizeof(u32), sizeof(u32));

		err = hsan_woe_ap_attach(wifi->dev, netdev, tg1_receive_woe,
					 tg1_woe_schedule_peer, tg1_queue_woe_tx_ba, request, wifi);
		if (err)
			goto free_netdev;
	}
	WRITE_ONCE(wifi->wiphy, wiphy);
	dev_notice(wifi->dev, "Registering wlan netdev\n");
	err = register_netdev(netdev);
	if (err) {
		WRITE_ONCE(wifi->wiphy, NULL);
		if (wifi->woe_selected)
			hsan_woe_ap_detach(wifi->dev);
		goto free_netdev;
	}
	return 0;

free_netdev:
	wifi->wdev.netdev = NULL;
	netif_napi_del(&wifi->napi);
	free_netdev(netdev);
unregister_wiphy:
	wiphy_unregister(wiphy);
free_wiphy:
	wiphy_free(wiphy);
	return err;
}

static int tg1_query_tx_queue(struct tg1_wifi *wifi, const u8 *address, bool *empty,
			      u8 *matched_cookie)
{
	struct tg1_queue_query *query = &wifi->queue_query;
	u8 frame[20] = { [1] = 1, [3] = TG1_AP_VAP, [4] = 20,
			 [6] = TG1_HCC_QUERY_TX_QUEUE };
	const struct tg1_station *sta;
	u8 mac[ETH_ALEN] __aligned(2);
	u64 start_ns;
	int err;

	lockdep_assert_held(&wifi->state_lock);
	memcpy(mac, address, ETH_ALEN);
	if (!is_valid_ether_addr(mac))
		return -EINVAL;
	sta = tg1_find_sta(wifi, mac);
	if (!sta)
		return -ENOENT;
	if (query->timed_out)
		return -EIO;

	spin_lock_bh(&query->lock);
	ether_addr_copy(query->address, mac);
	memcpy(frame + TG1_HCC_HEADER, mac, ETH_ALEN);
	/* Firmware copies the final request byte to its reply. */
	frame[19] = ++query->cookie;
	reinit_completion(&query->done);
	query->pending = true;
	spin_unlock_bh(&query->lock);

	start_ns = ktime_get_ns();
	err = tg1_send_sync(wifi, frame, sizeof(frame));
	if (!err && !wait_for_completion_timeout(&query->done, msecs_to_jiffies(250)))
		err = -ETIMEDOUT;

	spin_lock_bh(&query->lock);
	query->pending = false;
	*empty = query->empty;
	spin_unlock_bh(&query->lock);

	/* An unretired response could otherwise match again after cookie wrap. */
	if (err == -ETIMEDOUT)
		query->timed_out = true;
	if (!err) {
		if (matched_cookie)
			*matched_cookie = frame[19];
		dev_info(wifi->dev,
			 "WCPU TX software queue VAP %u STA %pM peer %u cookie %u empty %u time_ns %llu..%llu\n",
			 TG1_AP_VAP, mac, sta->id, frame[19], *empty, start_ns, ktime_get_ns());
	}
	return err;
}

int hsan_woe_wcpu_query_empty(struct device *wlan, const u8 *mac, u8 *matched_cookie)
{
	struct tg1_wifi *wifi = dev_get_drvdata(wlan);
	bool empty;
	int err;

	lockdep_assert_held(&wifi->state_lock);
	if (!wifi->woe_selected || !wifi->host_ready)
		return -ENETDOWN;
	err = tg1_query_tx_queue(wifi, mac, &empty, matched_cookie);
	if (err)
		return err;
	return empty ? 0 : -EAGAIN;
}

static int tg1_woe_notify_band1_tx(struct tg1_wifi *wifi)
{
	u16 peer;
	u8 tid;
	int ret;

	lockdep_assert_held(&wifi->state_lock);
	if (!wifi->ap_chandef.chan || wifi->ap_chandef.chan->band != NL80211_BAND_5GHZ)
		return -EOPNOTSUPP;
	ret = hsan_woe_pending_band1_tx(wifi->dev, &peer, &tid);
	if (ret)
		return ret;
	ret = tg1_woe_schedule_peer(wifi, peer, tid);
	if (!ret)
		dev_info(wifi->dev, "WOE Band 1 scheduler notification peer=%u TID=%u\n", peer, tid);
	return ret;
}

static int tg1_woe_enable_band1_schedule(struct tg1_wifi *wifi)
{
	void __iomem *gate;
	u16 peer;
	u8 state, tid;
	int ret;

	lockdep_assert_held(&wifi->state_lock);
	if (!wifi->ap_chandef.chan || wifi->ap_chandef.chan->band != NL80211_BAND_5GHZ)
		return -EOPNOTSUPP;
	gate = tg1_fw_memory(wifi, TG1_BAND1_SCHED_GATE, sizeof(u8));
	if (!gate)
		return -EINVAL;
	ret = hsan_woe_pending_band1_tx(wifi->dev, &peer, &tid);
	if (ret)
		return ret;
	state = readb(gate);
	dev_info(wifi->dev, "WOE Band 1 scheduler gate before switch=%u peer=%u TID=%u\n",
		 state, peer, tid);
	if (state)
		return state == 1 ? 0 : -EIO;
	ret = tg1_set_tx_schedule(wifi, true, 1);
	if (!ret)
		ret = readb_poll_timeout(gate, state, state == 1, 1000, 100000);
	dev_info(wifi->dev, "WOE Band 1 scheduler gate after switch=%u status=%d\n", state, ret);
	return ret;
}

static int tg1_woe_static_add(struct tg1_wifi *wifi, const char *args)
{
	char host_text[3 * ETH_ALEN], router_text[3 * ETH_ALEN];
	u8 host[ETH_ALEN], router[ETH_ALEN];
	unsigned long long cookie;
	unsigned int port;
	int consumed = 0;

	if (sscanf(args, "%llu %u %17s %17s %n", &cookie, &port, host_text,
		   router_text, &consumed) != 4 || !sysfs_streq(args + consumed, "") ||
	    port > U16_MAX || !mac_pton(host_text, host) || !mac_pton(router_text, router))
		return -EINVAL;
	return hsan_woe_static_add(wifi->dev, cookie, port, wifi->wdev.netdev->dev_addr,
				   host, router);
}

static int tg1_radar_rx_selftest(struct tg1_wifi *wifi)
{
	u8 frame[TG1_HCC_HEADER + TG1_RADAR_EVENT_LEN] = {
		[0] = TG1_HCC_INIT_RSP, [1] = 1, [3] = TG1_AP_VAP,
		[4] = sizeof(frame), [6] = TG1_HCC_RADAR_DETECTED,
		[TG1_HCC_HEADER] = 1, [TG1_HCC_HEADER + 3] = 1,
		[TG1_HCC_HEADER + 4] = 36, [TG1_HCC_HEADER + 5] = 7,
	};

	lockdep_assert_held(&wifi->state_lock);
	if ((wifi->ap_vap && !READ_ONCE(wifi->radar_armed)) || wifi->sta_link.connected ||
	    wifi->scan_request || tg1_radar_pending(wifi))
		return -EBUSY;

	if (tg1_receive_frame(wifi, frame, sizeof(frame) - 1, true) != -EMSGSIZE)
		return -EIO;
	frame[4]--;
	if (tg1_receive_frame(wifi, frame, sizeof(frame) - 1, true) != -EMSGSIZE)
		return -EIO;
	frame[4]++;
	frame[1] |= BIT(4);
	if (tg1_receive_frame(wifi, frame, sizeof(frame), true) != -EPROTO)
		return -EIO;
	frame[1] &= ~BIT(4);
	frame[3] = TG1_STA_VAP;
	if (tg1_receive_frame(wifi, frame, sizeof(frame), true) != -ENOENT)
		return -EIO;
	frame[3] = TG1_AP_VAP;
	if (tg1_receive_frame(wifi, frame, sizeof(frame), true))
		return -EIO;

	dev_info(wifi->dev, "HCC 1/26 RX selftest passed: valid frame, bad lengths, chip and VAP\n");
	return 0;
}

static ssize_t bringup_store(struct device *dev, struct device_attribute *attr,
			     const char *buf, size_t count)
{
	static const char queue_query[] = "query-wcpu-tx-empty ";
	static const char static_add[] = "woe-static-add ";
	static const char static_remove[] = "woe-static-remove ";
	static const char canary_arm[] = "woe-canary-arm ";
	static const char canary_remove[] = "woe-canary-remove ";
	struct tg1_wifi *wifi = dev_get_drvdata(dev);
	int err;

	mutex_lock(&wifi->state_lock);
	if (!strncmp(buf, queue_query, sizeof(queue_query) - 1)) {
		const char *address = buf + sizeof(queue_query) - 1;
		size_t len = count - (sizeof(queue_query) - 1);
		u8 mac[ETH_ALEN] __aligned(2);
		bool empty;

		if ((len != 17 && (len != 18 || address[17] != '\n')) ||
		    !mac_pton(address, mac))
			err = -EINVAL;
		else if (!wifi->ap_vap)
			err = -ENETDOWN;
		else
			err = tg1_query_tx_queue(wifi, mac, &empty, NULL);
	} else if (sysfs_streq(buf, "start")) {
		err = wifi->running ? -EALREADY : tg1_boot(wifi);
	} else if (sysfs_streq(buf, "radar-rx-selftest") && wifi->host_ready) {
		err = tg1_radar_rx_selftest(wifi);
	} else if (sysfs_streq(buf, "version") && wifi->running) {
		err = tg1_version(wifi);
	} else if (sysfs_streq(buf, "calibrate") && wifi->running) {
		err = wifi->woe_selected ? -EBUSY : tg1_load_calibration(wifi);
	} else if (sysfs_streq(buf, "host-ready") && wifi->running) {
		err = tg1_host_ready(wifi, false);
	} else if (sysfs_streq(buf, "woe-host-ready") && wifi->running) {
		err = tg1_host_ready(wifi, true);
	} else if (sysfs_streq(buf, "woe-verify") && wifi->woe_selected) {
		err = hsan_woe_verify(wifi->dev);
	} else if (sysfs_streq(buf, "woe-cpu-queues") && wifi->woe_selected && wifi->host_ready) {
		err = hsan_woe_dump_cpu_queues(wifi->dev);
	} else if (sysfs_streq(buf, "woe-empty") && wifi->woe_selected &&
		   wifi->host_ready && !wifi->wiphy) {
		err = hsan_woe_probe_empty(wifi->dev);
	} else if (sysfs_streq(buf, "woe-observe-retirement") && wifi->woe_selected &&
		   wifi->host_ready && wifi->ap_vap) {
		err = hsan_woe_observe_retirement(wifi->dev);
	} else if (sysfs_streq(buf, "woe-notify-band1-tx") && wifi->woe_selected &&
		   wifi->host_ready && wifi->ap_vap) {
		err = tg1_woe_notify_band1_tx(wifi);
	} else if (sysfs_streq(buf, "woe-enable-band1-schedule") && wifi->woe_selected &&
		   wifi->host_ready && wifi->ap_vap) {
		err = tg1_woe_enable_band1_schedule(wifi);
	} else if (!strncmp(buf, static_add, sizeof(static_add) - 1) && wifi->woe_selected &&
		   wifi->host_ready && wifi->ap_vap) {
		err = tg1_woe_static_add(wifi, buf + sizeof(static_add) - 1);
	} else if (!strncmp(buf, static_remove, sizeof(static_remove) - 1) && wifi->woe_selected &&
		   wifi->host_ready && wifi->ap_vap) {
		u64 cookie;

		err = kstrtou64(buf + sizeof(static_remove) - 1, 10, &cookie);
		if (!err)
			err = hsan_woe_static_remove(wifi->dev, cookie);
	} else if (!strncmp(buf, canary_arm, sizeof(canary_arm) - 1) && wifi->woe_selected &&
		   wifi->host_ready && wifi->ap_vap) {
		u64 cookie;

		err = kstrtou64(buf + sizeof(canary_arm) - 1, 10, &cookie);
		if (!err)
			err = hsan_woe_canary_arm(wifi->dev, cookie);
	} else if (!strncmp(buf, canary_remove, sizeof(canary_remove) - 1) && wifi->woe_selected &&
		   wifi->host_ready && wifi->ap_vap) {
		u64 cookie;

		err = kstrtou64(buf + sizeof(canary_remove) - 1, 10, &cookie);
		if (!err)
			err = hsan_woe_canary_remove(wifi->dev, cookie);
	} else if (sysfs_streq(buf, "sta-mlme") && wifi->host_ready && !wifi->wiphy) {
		/* Older bench clients request the callbacks before registration. */
		err = 0;
	} else if (sysfs_streq(buf, "register") && wifi->host_ready) {
		err = wifi->woe_selected ? -EOPNOTSUPP : tg1_register_wlan(wifi);
	} else if (sysfs_streq(buf, "woe-register") && wifi->woe_selected &&
		   wifi->host_ready && !wifi->woe_fault) {
		err = tg1_register_wlan(wifi);
	} else if (sysfs_streq(buf, "native-tx") && wifi->host_ready &&
		   !wifi->ap_vap && !wifi->woe_selected) {
		wifi->native_tx.requested = true;
		err = 0;
	} else if (sysfs_streq(buf, "generic-tx-notify") && !wifi->ap_vap) {
		wifi->native_tx.generic_notify = true;
		err = 0;
	} else if (sysfs_streq(buf, "rx-ba-only") && !wifi->ap_vap) {
		wifi->native_tx.rx_ba_only = true;
		err = 0;
	} else if (sysfs_streq(buf, "replay-sta-caps-2007") && !wifi->ap_vap) {
		wifi->native_tx.replay_sta_caps = true;
		err = 0;
	} else if (sysfs_streq(buf, "pause-native-tx") && wifi->native_tx.active) {
		wifi->native_tx.paused = true;
		err = tg1_set_tx_schedule(wifi, false, wifi->native_tx.band);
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

static ssize_t tx_flow_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct tg1_wifi *wifi = dev_get_drvdata(dev);
	struct tg1_ring *ring = &wifi->rings[0];
	u32 posted = le32_to_cpu(READ_ONCE(ring->posted));
	ssize_t len;

	spin_lock_bh(&wifi->native_tx.lock);
	spin_lock_bh(&wifi->data_tx_queue.lock);
	len = sysfs_emit(buf,
			 "queued %u inflight %u sent %llu failed %llu timeouts %llu stops %llu wakes %llu\n"
			 "hcc_posted %u hcc_consumed %u hcc_copied %u hcc_wraps %u\n"
			 "hcc_mac_slow %llu hcc_mac_max_us %u\n",
			 wifi->data_tx_queue.qlen, wifi->data_tx_inflight,
			 wifi->data_tx_ok, wifi->data_tx_failed, wifi->data_tx_timeout,
			 wifi->data_tx_stops, wifi->data_tx_wakes, posted,
			 le32_to_cpu(READ_ONCE(ring->consumed)),
			 le32_to_cpu(READ_ONCE(ring->copied)), posted / TG1_RING_SLOTS,
			 wifi->data_tx_slow, wifi->data_tx_max_us);
	spin_unlock_bh(&wifi->data_tx_queue.lock);
	len += sysfs_emit_at(buf, len, "native active %u pending %u posted %llu reclaimed %llu irqs %u reports %llu bad %llu ba_read %#x no_progress %llu\n",
			     wifi->native_tx.active, wifi->native_pending, wifi->native_tx.submitted,
			     wifi->native_tx.reclaimed, READ_ONCE(wifi->native_tx.irqs), wifi->native_tx.reports,
			     wifi->native_tx.bad_reports, wifi->native_tx.ba_read,
			     wifi->native_tx.no_progress_reports);
	len += sysfs_emit_at(buf, len, "native peak %u doorbells %llu single %llu bitmap %llu bitmap_acked %llu\n",
			     wifi->native_tx.pending_peak, wifi->native_tx.doorbells,
			     wifi->native_tx.single_reports, wifi->native_tx.bitmap_reports,
			     wifi->native_tx.bitmap_acked);
	len += sysfs_emit_at(buf, len, "rx ampdu_mpdus %u\n", READ_ONCE(wifi->data_rx.ampdu_mpdus));
	spin_unlock_bh(&wifi->native_tx.lock);
	return len;
}
static DEVICE_ATTR_RO(tx_flow);

static struct attribute *tg1_attrs[] = {
	&dev_attr_bringup.attr,
	&dev_attr_tx_flow.attr,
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
	spin_lock_init(&wifi->queue_query.lock);
	init_completion(&wifi->queue_query.done);
	mutex_init(&wifi->state_lock);
	mutex_init(&wifi->mailbox_lock);
	spin_lock_init(&wifi->native_tx.lock);
	spin_lock_init(&wifi->napi_irq_lock);
	spin_lock_init(&wifi->rx_sta_lock);
	spin_lock_init(&wifi->assoc_signal_lock);
	spin_lock_init(&wifi->sta_link.reply_lock);
	init_completion(&wifi->sta_link.reply_done);
	wifi->sta_link.expected_subtype = U16_MAX;
	spin_lock_init(&wifi->hcc_tx_lock);
	spin_lock_init(&wifi->radar_lock);
	INIT_WORK(&wifi->data_tx_work, tg1_data_tx_work);
	INIT_DELAYED_WORK(&wifi->data_rx_work, tg1_data_rx_work);
	INIT_DELAYED_WORK(&wifi->rx_ba_timeout, tg1_ba_timeout_work);
	skb_queue_head_init(&wifi->data_tx_queue);
	skb_queue_head_init(&wifi->ba_actions);
	INIT_LIST_HEAD(&wifi->rx_ba_sessions);
	init_completion(&wifi->traffic);
	init_completion(&wifi->report);
	init_completion(&wifi->cal_done);
	init_completion(&wifi->tx_done);
	init_completion(&wifi->mgmt_done);
	init_completion(&wifi->data_done);
	init_completion(&wifi->factory_done);
	init_completion(&wifi->sta_rate_done);
	spin_lock_init(&wifi->sta_rate_lock);
	wifi->mgmt_id = U8_MAX;
	wifi->data_wait_id = U8_MAX;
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
	wifi->radar_watchdog = devm_ioremap(dev, TG1_WATCHDOG_BASE, 12);
	if (!wifi->radar_watchdog)
		return -ENOMEM;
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
	err = devm_request_threaded_irq(dev, wifi->irq_ack, NULL, tg1_mailbox_ack,
					IRQF_ONESHOT | IRQF_NO_AUTOEN, "tg1-wifi-ack", wifi);
	if (err)
		return err;
	for (unsigned int band = 0; band < ARRAY_SIZE(wifi->data_rx.irq); band++) {
		const char *name = band ? "mac-rx-1" : "mac-rx-0";
		int irq = platform_get_irq_byname_optional(pdev, name);

		if (irq == -ENXIO)
			continue;
		if (irq < 0)
			return irq;
		wifi->data_rx.irq[band] = irq;
		err = devm_request_irq(dev, irq, tg1_data_irq, IRQF_NO_AUTOEN, name, wifi);
		if (err)
			return err;
	}
	wifi->native_tx.irq = platform_get_irq_byname_optional(pdev, "mac-tx-ba");
	if (wifi->native_tx.irq == -ENXIO)
		return 0;
	if (wifi->native_tx.irq < 0)
		return wifi->native_tx.irq;
	wifi->native_tx.requested = true;
	return devm_request_irq(dev, wifi->native_tx.irq, tg1_data_irq, IRQF_NO_AUTOEN,
				"tg1-wifi-ba", wifi);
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

	if (wiphy) {
		wiphy_lock(wiphy);
		tg1_radar_disarm(wifi);
		wiphy_work_flush(wiphy, &wifi->radar_work);
		wiphy_unlock(wiphy);
		unregister_netdev(wifi->wdev.netdev);
		if (wifi->woe_selected)
			hsan_woe_ap_detach(wifi->dev);
	}
	cancel_delayed_work_sync(&wifi->data_rx_work);
	cancel_delayed_work_sync(&wifi->rx_ba_timeout);
	skb_queue_purge(&wifi->ba_actions);
	if (wifi->running) {
		disable_irq(wifi->irq_rx);
		disable_irq(wifi->irq_ack);
		writel(readl(wifi->peri + TG1_CPU_RESET) & ~BIT(0), wifi->peri + TG1_CPU_RESET);
	}
	if (wiphy) {
		netif_napi_del(&wifi->napi);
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
