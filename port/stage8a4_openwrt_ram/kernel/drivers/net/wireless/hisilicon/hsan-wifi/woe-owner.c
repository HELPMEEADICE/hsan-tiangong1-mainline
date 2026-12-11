// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bitops.h>
#include <linux/bitfield.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/etherdevice.h>
#include <linux/firmware.h>
#include <linux/hsan-woe-static.h>
#include <linux/hsan-woe.h>
#include <linux/in.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of_address.h>
#include <linux/platform_device.h>
#include <linux/random.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/skbuff.h>
#include <linux/swab.h>
#include <linux/unaligned.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>

#include "hsan-fermion-prepare.h"
#include "hsan-fermion-reloc.h"
#include "hsan-fermion-start.h"
#include "hsan-woe-cop-mailbox.h"
#include "hsan-woe-flush.h"
#include "hsan-woe-pool-canary.h"
#include "hsan-woe-ring.h"
#include "hsan-woe-tx.h"
#include "woe-station.h"

#if IS_BUILTIN(CONFIG_HSAN_TG1_WIFI) && IS_BUILTIN(CONFIG_NF_FLOW_TABLE)
#include "hsan-flow-rule.h"
#include "hsan-ft.h"
#endif

#define HBMB_WOE_FIRMWARE	"hsan/fermion-woe.bin"
#define HBMB_LSW_CRG_STATUS	0x14980024
#define HBMB_WATCHDOG		0x10128000
#define HBMB_WATCHDOG_MIN_COUNT	0x72000000
#define QUARK_SCRATCH0		0x0630
#define QUARK_SCRATCH1		0x0634
#define QUARK_IRQ_STATUS	0x0700
#define QUARK_IRQ_ENABLE	0x0704
#define QUARK_IRQ_ENABLE_LO	0x0824
#define QUARK_IRQ_ENABLE_HI	0x0854
#define QUARK_COLD_STATUS	0x000c7fff
#define QUARK_THREAD_WAIT_MASK	0x000c7fff
#define QUARK_REFILL_WAIT	0x000814fe
#define WOE_MAC_BA_PRODUCER	0x44504
#define WOE_MAC_BA_CONSUMER	0x44088
#define WOE_MQOE_TIMEOUT_STATUS	0x800
#define WOE_MQOE_TIMEOUT_MASK	0x808
#define WOE_MQOE_TIMEOUT_BIT	BIT(0)
#define WOE_SCHED_BATCH		5
#define WOE_SCHED_MAX_BATCHES	64
#define WOE_SCHED_BAND1		1
#define WOE_SCHED_AP_VAP	2
#define WOE_SCHED_N2H_TX_BA	0x10
#define WOE_SCHED_N2H_HAVE_DATA	0x11
#define WOE_SCHED_TXQ_TABLE	1033
#define WOE_SCHED_TXQ_ACTIVE	0x10
#define WOE_SCHED_REARM_BAND1	0x000c0100
#define WOE_SCHED_REARM_BAND0	0x000c0000
#define WOE_SCHED_FEEDBACK_VALID BIT(0)
#define WOE_SCHED_FEEDBACK_STATE GENMASK(19, 16)
#define WOE_SCHED_FEEDBACK_BAND	GENMASK(21, 20)
#define WOE_SCHED_FEEDBACK_VAP	GENMASK(27, 22)
#define WOE_CANARY_PHASE	BIT(15)
#define WOE_CANARY_BA_PEER	GENMASK(11, 0)
#define WOE_CANARY_BA_TID	GENMASK(15, 12)
#define WOE_CANARY_WAIT_MS	500
#define WOE_REUSE_LINK_TABLE	777
#define WOE_REUSE_USER_TABLE	778
#define WOE_REUSE_TX_PN_TABLE	780
#define WOE_REUSE_TX_SEQ_TABLE	781
#define WOE_REUSE_REORDER_TABLE	789
#define WOE_REUSE_BLOCKED_LINK	0xa8000100
#define WOE_REUSE_CLEAR_RX_PN	0x000e0000
#define WOE_REUSE_N2H_LIMIT	64
#define WOE_RAW_PEER_OFFSET	24
#define WOE_RAW_PEER_MASK	GENMASK(11, 0)

struct hsan_woe_canary_arm {
	struct hsan_woe_retire_sample before;
	u64 cookie;
	u32 generation;
	u16 peer;
	u16 link;
	u8 mac[ETH_ALEN];
};

struct hsan_woe_reconnect {
	u64 cookie;
	u32 generation;
	u16 ba_cursor;
	u16 msdu_producer[HSAN_WOE_TIDS];
	bool generic;
	bool waiting_fw_delete;
};

struct hsan_woe_band0 {
	struct hsan_woe_station station;
	hsan_woe_receive_t receive;
	int (*schedule_notify)(void *context, u16 peer, u8 tid);
	void (*tx_ba_request)(void *context, u16 peer, u32 ptk_generation, u8 tid);
	void *context;
	void __iomem *schedule_request;
	u32 retired_generation;
	bool bound;
	bool used;
	bool flushed;
	bool waiting_fw_delete;
	bool rekey_verified;
	bool rearm_pending;
	bool fault;
};

#if IS_BUILTIN(CONFIG_HSAN_TG1_WIFI) && IS_BUILTIN(CONFIG_NF_FLOW_TABLE)
struct hsan_ft_hw_flow {
	struct list_head list;
	u64 cookie;
	u64 packets[2];
	u64 bytes[2];
	u32 generation;
	u8 first_direction;
	bool withdrawn;
};

struct hsan_woe;
static const struct hsan_ft_backend hsan_woe_ft_backend;
static int hsan_woe_ft_wait_quiet(struct hsan_woe *owner,
				  struct hsan_woe_retire_sample *after, const char *phase);
#endif

struct hsan_woe {
	struct device *wlan;
	void __iomem *watchdog;
	void __iomem *pfe_vap;
	struct hsan_fermion_imem imem;
	struct hsan_woe_region sram;
	struct hsan_woe_region ddr;
	struct hsan_woe_pool pool;
	struct hsan_woe_rings rings;
	struct hsan_woe_cop_mailbox cop;
	struct hsan_woe_mailbox mailbox;
	struct hsan_woe_station station;
	struct hsan_woe_band0 band0;
	hsan_woe_receive_t receive;
	int (*schedule_notify)(void *context, u16 peer, u8 tid);
	void (*tx_ba_request)(void *context, u16 peer, u32 ptk_generation, u8 tid);
	void *rx_context;
	void __iomem *schedule_request;
	struct work_struct schedule_work;
	struct work_struct feedback_work;
	int mqoe_irq;
	unsigned int schedule_batches;
	u32 schedule_irqs;
	u32 schedule_messages;
	u32 schedule_tx_ba;
	u32 schedule_wakes;
	u32 schedule_rearms;
	u32 schedule_idle_acks;
	u32 schedule_ignored;
	u64 static_cookie;
	u32 static_ptk_generation;
	struct hsan_woe_canary_arm canary;
	struct hsan_woe_reconnect reconnect;
	u32 retired_generation;
	u32 rekey_generation;
	bool rekey_verified;
	bool static_used;
	bool reused_station;
#if IS_BUILTIN(CONFIG_HSAN_TG1_WIFI) && IS_BUILTIN(CONFIG_NF_FLOW_TABLE)
	struct hsan_ft ft;
	struct list_head ft_flows;
	bool ft_tx_pending;
	struct net_device *ft_wlan;
	bool ft_initialized;
	bool ft_wlan_closed;
	bool ft_lan_closed;
#endif
	u32 rx_samples;
	u32 rx_ethernet_samples;
	bool running;
	bool host_verified;
	bool mailbox_verified;
	bool station_used;
	bool station_flushed;
	bool ap_bound;
	bool scheduler_online;
	bool schedule_rearm_pending;
	bool quarantined;
};

static DEFINE_MUTEX(woe_lock);
static DEFINE_MUTEX(woe_cop_lock);
static struct hsan_woe woe;

static irqreturn_t hsan_woe_schedule_irq(int irq, void *context);
static void hsan_woe_schedule_work(struct work_struct *work);
static void hsan_woe_feedback_work(struct work_struct *work);
static void hsan_woe_scheduler_stop(struct hsan_woe *owner);
static void hsan_woe_scheduler_update(struct hsan_woe *owner);
static int hsan_woe_msg_high(struct hsan_woe *owner, u32 command,
			     const u32 payload[HSAN_WOE_TIDS]);
static int hsan_woe_clear_words(u16 id, unsigned int byte_offset, unsigned int count);
static bool hsan_woe_queues_empty(const struct hsan_woe_retire_sample *sample, bool cancelled);
static bool hsan_woe_canary_same_queues(const struct hsan_woe_retire_sample *a,
				       const struct hsan_woe_retire_sample *b);

/* The serial qualification feeds through dw_wdt before every operation. */
static int hsan_woe_watchdog_ready(void *context)
{
	struct hsan_woe *owner = context;
	u32 control = readl(owner->watchdog);
	u32 timeout = readl(owner->watchdog + 4);
	u32 count = readl(owner->watchdog + 8);

	if (!(control & BIT(0)) || timeout != 0xf ||
	    count < HBMB_WATCHDOG_MIN_COUNT || count > BIT(31)) {
		dev_err(owner->wlan, "WOE watchdog gate CR=%#x TORR=%#x CCVR=%#x\n",
			control, timeout, count);
		return -EAGAIN;
	}
	return 0;
}

static int hsan_woe_map(struct hsan_woe *owner, void __iomem *wlan_regs)
{
	struct device *dev = owner->wlan;
	struct platform_device *pdev = to_platform_device(dev);
	struct device_node *node;
	struct resource ddr, *sram;
	int ret;

	node = of_parse_phandle(dev->of_node, "hisilicon,woe-memory-region", 0);
	if (!node)
		return -ENODEV;
	ret = of_address_to_resource(node, 0, &ddr);
	if (!ret && !of_property_present(node, "no-map"))
		ret = -EINVAL;
	of_node_put(node);
	if (ret)
		return ret;
	if (ddr.start != 0x99800000 || resource_size(&ddr) != 0x400000)
		return -EINVAL;
	sram = platform_get_resource_byname(pdev, IORESOURCE_MEM, "cop-sram");
	if (!sram || sram->start != 0x17500000 || resource_size(sram) != 0x25800)
		return -EINVAL;

	owner->ddr = (struct hsan_woe_region) {
		.base = devm_ioremap(dev, ddr.start, resource_size(&ddr)),
		.physical = ddr.start,
		.length = resource_size(&ddr),
	};
	owner->sram = (struct hsan_woe_region) {
		.base = devm_ioremap_resource(dev, sram),
		.physical = sram->start,
		.length = resource_size(sram),
	};
	owner->watchdog = devm_ioremap(dev, HBMB_WATCHDOG, 12);
	owner->imem.lsw_crg = devm_ioremap(dev, HBMB_LSW_CRG_STATUS, 8);
	if (!owner->ddr.base || !owner->watchdog || !owner->imem.lsw_crg)
		return -ENOMEM;
	if (IS_ERR(owner->sram.base))
		return PTR_ERR(owner->sram.base);

	owner->imem.quark_regs = devm_platform_ioremap_resource_byname(pdev, "quark");
	if (IS_ERR(owner->imem.quark_regs))
		return PTR_ERR(owner->imem.quark_regs);
	owner->imem.quark_mem = devm_platform_ioremap_resource_byname(pdev, "quark-imem");
	if (IS_ERR(owner->imem.quark_mem))
		return PTR_ERR(owner->imem.quark_mem);
	owner->rings.cop_regs = devm_platform_ioremap_resource_byname(pdev, "cop");
	if (IS_ERR(owner->rings.cop_regs))
		return PTR_ERR(owner->rings.cop_regs);
	owner->rings.mqoe_regs = devm_platform_ioremap_resource_byname(pdev, "mqoe");
	if (IS_ERR(owner->rings.mqoe_regs))
		return PTR_ERR(owner->rings.mqoe_regs);
	owner->rings.eps_map = devm_platform_ioremap_resource_byname(pdev, "woe-eps");
	if (IS_ERR(owner->rings.eps_map))
		return PTR_ERR(owner->rings.eps_map);
	owner->rings.pub = devm_platform_ioremap_resource_byname(pdev, "woe-pub");
	if (IS_ERR(owner->rings.pub))
		return PTR_ERR(owner->rings.pub);
	owner->pfe_vap = devm_platform_ioremap_resource_byname(pdev, "woe-vap");
	if (IS_ERR(owner->pfe_vap))
		return PTR_ERR(owner->pfe_vap);

	owner->pool.owner_lock = &woe_lock;
	owner->imem.owner_lock = &woe_lock;
	owner->imem.watchdog_ready = hsan_woe_watchdog_ready;
	owner->imem.watchdog_context = owner;
	owner->rings.pool = &owner->pool;
	owner->rings.wlan_regs = wlan_regs;
	owner->rings.watchdog_ready = hsan_woe_watchdog_ready;
	owner->rings.watchdog_context = owner;
	return 0;
}

static int hsan_woe_request_mqoe_irq(struct hsan_woe *owner)
{
	struct platform_device *pdev = to_platform_device(owner->wlan);
	int irq;

	irq = platform_get_irq_byname(pdev, "woe-mqoe");
	if (irq < 0)
		return irq;
	owner->mqoe_irq = irq;
	INIT_WORK(&owner->schedule_work, hsan_woe_schedule_work);
	INIT_WORK(&owner->feedback_work, hsan_woe_feedback_work);
	return devm_request_threaded_irq(&pdev->dev, irq, NULL, hsan_woe_schedule_irq,
					 IRQF_ONESHOT | IRQF_NO_AUTOEN, "hsan-woe-mqoe", owner);
}

static int hsan_woe_quark_cold(void *context)
{
	struct hsan_woe *owner = context;
	struct hsan_fermion_imem_status status;
	unsigned int thread;
	int ret;

	ret = hsan_fermion_imem_snapshot(&owner->imem, &status);
	if (ret)
		return ret;
	if (!status.threads_sampled ||
	    readl(owner->imem.quark_regs + QUARK_SCRATCH1))
		return -EBUSY;
	for (thread = 0; thread < HSAN_FERMION_THREADS; thread++)
		if (status.status[thread] != QUARK_COLD_STATUS || status.pc[thread])
			return -EBUSY;
	return 0;
}

static int hsan_woe_launch_ready(void *context)
{
	struct hsan_woe *owner = context;
	int ret = hsan_woe_quark_cold(owner);

	return ret ? ret : hsan_woe_ring_verify(&owner->rings);
}

static int hsan_woe_load_imem(struct hsan_woe *owner, u8 *image,
			     const struct hsan_fermion_symbol_map *symbols)
{
	unsigned int offset;
	int ret;

	ret = hsan_fermion_relocate(image, HSAN_FERMION_WOE_IMEM_BYTES, symbols);
	if (ret)
		return ret;
	ret = hsan_fermion_verify_imem(image, HSAN_FERMION_WOE_IMEM_BYTES);
	if (ret)
		return ret;
	ret = hsan_woe_quark_cold(owner);
	if (ret)
		return ret;

	for (offset = 0; offset < HSAN_FERMION_WOE_IMEM_BYTES; offset += sizeof(u32))
		writel_relaxed(get_unaligned_be32(image + offset), owner->imem.quark_mem + offset);
	wmb();
	for (offset = 0; offset < HSAN_FERMION_WOE_IMEM_BYTES; offset += sizeof(u32)) {
		u32 expected = get_unaligned_be32(image + offset);
		u32 observed = readl(owner->imem.quark_mem + offset);

		if (offset % 32 == 28)
			expected &= ~GENMASK(8, 0);
		if (observed != expected) {
			dev_err(owner->wlan, "WOE IMEM mismatch offset=%#x want=%#x got=%#x\n",
				offset, expected, observed);
			return -EIO;
		}
	}
	dev_info(owner->wlan, "WOE IMEM 2268 rows verified\n");
	return 0;
}

static int hsan_woe_setup(struct hsan_woe *owner, u8 *image)
{
	struct hsan_fermion_prepare_trace prepare;
	struct hsan_fermion_symbol_map symbols;
	struct hsan_fermion_thread_sample threads;
	struct hsan_woe_free_sample cold;
	const char *step = "Quark cold init";
	unsigned int i;
	int ret;

	ret = hsan_fermion_prepare(&owner->imem, true, &prepare);
	if (ret)
		goto fail;
	/* The bench polls Quark status and uses no interrupt consumer. */
	writel(0, owner->imem.quark_regs + QUARK_IRQ_ENABLE);
	writel(0, owner->imem.quark_regs + QUARK_IRQ_ENABLE_LO);
	writel(0, owner->imem.quark_regs + QUARK_IRQ_ENABLE_HI);
	step = "COP/MQOE reset";
	ret = hsan_woe_ring_reset(&owner->rings, &owner->ddr);
	if (ret)
		goto fail;
	step = "XOE pools";
	ret = hsan_woe_pool_prepare(&owner->pool, &owner->sram, &owner->ddr,
				    hsan_woe_quark_cold, owner, &symbols);
	if (ret)
		goto fail;
	step = "MAC and MQOE ring alignment";
	ret = hsan_woe_ring_publish(&owner->rings);
	if (ret)
		goto fail;
	ret = hsan_woe_ring_sample_band1(&owner->rings, &cold);
	if (ret)
		goto fail;
	dev_info(owner->wlan, "WOE Band 1 cold normal=%#x/%#x %08x:%08x small=%#x/%#x %08x:%08x\n",
		 cold.producer[0], cold.consumer[0], cold.first_word[0][0], cold.first_word[0][1],
		 cold.producer[1], cold.consumer[1], cold.first_word[1][0], cold.first_word[1][1]);
	step = "Fermion image";
	ret = hsan_woe_load_imem(owner, image, &symbols);
	if (ret)
		goto fail;
	step = "Fermion entry publication";
	ret = hsan_fermion_start(&owner->imem, hsan_woe_launch_ready, owner, &threads);
	for (i = 0; i < HSAN_FERMION_THREADS; i++)
		dev_info(owner->wlan, "WOE entry thread=%u launch=%04x status=%08x npc=%04x\n",
			 i, threads.launch_npc[i], threads.status[i], threads.npc[i]);
	dev_info(owner->wlan, "WOE published=%#x live=%#x\n", threads.published, threads.live);
	if (ret)
		goto fail;
	return 0;

fail:
	dev_err(owner->wlan, "WOE %s failed: %d\n", step, ret);
	return ret;
}

int hsan_woe_prepare(struct device *wlan, void __iomem *wlan_regs, u32 *wid800)
{
	const struct firmware *fw;
	void *group;
	u8 *image = NULL;
	int ret;

	mutex_lock(&woe_lock);
	if (woe.wlan) {
		ret = -EBUSY;
		goto out;
	}
	ret = request_firmware_direct(&fw, HBMB_WOE_FIRMWARE, wlan);
	if (ret)
		goto out;
	if (fw->size == HSAN_FERMION_WOE_IMEM_BYTES) {
		image = kvmalloc(fw->size, GFP_KERNEL);
		if (image)
			memcpy(image, fw->data, fw->size);
		ret = image ? hsan_fermion_verify_imem(image, fw->size) : -ENOMEM;
	} else {
		ret = -EINVAL;
	}
	release_firmware(fw);
	if (ret)
		goto out;
	group = devres_open_group(wlan, NULL, GFP_KERNEL);
	if (!group) {
		ret = -ENOMEM;
		goto out;
	}
	woe.wlan = wlan;
	ret = hsan_woe_map(&woe, wlan_regs);
	if (!ret)
		ret = hsan_woe_watchdog_ready(&woe);
	if (!ret)
		ret = hsan_woe_request_mqoe_irq(&woe);
	if (ret) {
		devres_release_group(wlan, group);
		woe.wlan = NULL;
		goto out;
	}

	/* Published DMA storage and its mappings survive any later error. */
	devres_remove_group(wlan, group);
	__module_get(THIS_MODULE);
	ret = hsan_pie_woe_prepare(hsan_woe_watchdog_ready, &woe);
	if (!ret)
		ret = hsan_woe_setup(&woe, image);
	if (ret) {
		woe.quarantined = true;
		goto out;
	}
	woe.running = true;
#if IS_BUILTIN(CONFIG_HSAN_TG1_WIFI) && IS_BUILTIN(CONFIG_NF_FLOW_TABLE)
	INIT_LIST_HEAD(&woe.ft_flows);
	ret = hsan_ft_init(&woe.ft, &hsan_woe_ft_backend, &woe);
	if (ret) {
		woe.quarantined = true;
		goto out;
	}
	smp_store_release(&woe.ft_initialized, true);
#endif
	*wid800 = woe.pool.wid800_physical;
	dev_info(wlan, "WOE owner DDR=%#x COP=%#x WID800=%#x\n",
		 woe.ddr.physical, woe.sram.physical, *wid800);
out:
	kvfree(image);
	mutex_unlock(&woe_lock);
	return ret;
}

int hsan_woe_dump_cpu_queues(struct device *wlan)
{
	int ret = -ENODEV;

	mutex_lock(&woe_lock);
	if (woe.wlan == wlan && woe.running)
		ret = hsan_pie_woe_dump_cpu_queues(hsan_woe_watchdog_ready, &woe);
	mutex_unlock(&woe_lock);
	return ret;
}

int hsan_woe_verify(struct device *wlan)
{
	struct hsan_fermion_imem_status sample;
	struct hsan_woe_free_sample buffers;
	unsigned int i;
	int ret = -ENODEV;

	mutex_lock(&woe_lock);
	if (woe.wlan != wlan || !woe.running || woe.quarantined)
		goto out;
	ret = hsan_woe_ring_verify(&woe.rings);
	if (ret)
		goto out;
	ret = hsan_fermion_imem_snapshot(&woe.imem, &sample);
	if (ret)
		goto out;
	if (!sample.threads_sampled) {
		ret = -EIO;
		goto out;
	}
	for (i = 0; i < HSAN_FERMION_THREADS; i++)
		dev_info(wlan, "WOE steady thread=%u status=%08x npc=%04x\n",
			 i, sample.status[i], sample.pc[i]);
	ret = hsan_woe_ring_sample_band1(&woe.rings, &buffers);
	if (ret)
		goto out;
	dev_info(wlan, "WOE Band 1 normal=%#x/%#x %08x:%08x small=%#x/%#x %08x:%08x IRQ=%08x\n",
		 buffers.producer[0], buffers.consumer[0], buffers.first_word[0][0], buffers.first_word[0][1],
		 buffers.producer[1], buffers.consumer[1], buffers.first_word[1][0], buffers.first_word[1][1],
		 readl(woe.imem.quark_regs + QUARK_IRQ_STATUS));
	if ((sample.status[2] & QUARK_THREAD_WAIT_MASK) == QUARK_REFILL_WAIT &&
	    buffers.producer[0] && buffers.producer[1] &&
	    buffers.first_word[0][0] >= 0x90400000 && buffers.first_word[0][0] < 0x92400000 &&
	    buffers.first_word[1][0] >= 0x90000000 && buffers.first_word[1][0] < 0x90400000)
		woe.host_verified = true;
out:
	mutex_unlock(&woe_lock);
	return ret;
}

static int hsan_woe_payload(void *context, u16 slot, const u32 words[8])
{
	struct hsan_woe *owner = context;

	return hsan_woe_cop_write_payload(&owner->cop, slot, words);
}

int hsan_woe_probe_empty(struct device *wlan)
{
	struct hsan_woe_flush_trace trace[HSAN_WOE_FLUSH_COMMANDS];
	const u32 unused_tid[HSAN_WOE_TIDS] = {};
	int ret = -ENODEV;

	mutex_lock(&woe_lock);
	if (woe.wlan != wlan || !woe.host_verified || woe.quarantined)
		goto out;
	ret = hsan_woe_watchdog_ready(&woe);
	if (ret)
		goto out;
	if (!woe.mailbox.scratch1) {
		woe.cop = (struct hsan_woe_cop_mailbox) {
			.regs = woe.rings.cop_regs, .pool = &woe.pool,
			.request_lock = &woe_cop_lock, .watchdog_context = &woe,
			.watchdog_ready = hsan_woe_watchdog_ready,
		};
		woe.mailbox.scratch1 = woe.imem.quark_regs + QUARK_SCRATCH1;
		woe.mailbox.context = &woe;
		woe.mailbox.watchdog_ready = hsan_woe_watchdog_ready;
		woe.mailbox.write_payload = hsan_woe_payload;
		mutex_init(&woe.mailbox.lock);
	}
	/* The bring-up AP admits no stations, and no TX producer is enabled. */
	ret = hsan_woe_flush_user(&woe.mailbox, 0, 0, unused_tid, trace);
	dev_info(wlan, "WOE empty 2/5 ret=%d cmd=%08x/%08x final=%08x/%08x consumed_ns=%llu/%llu\n",
		 ret, trace[0].notification, trace[1].notification,
		 trace[0].final_scratch, trace[1].final_scratch,
		 trace[0].consumed_ns, trace[1].consumed_ns);
	if (ret)
		woe.quarantined = true;
	else
		woe.mailbox_verified = true;
out:
	mutex_unlock(&woe_lock);
	return ret;
}

static bool hsan_woe_band0_rx(struct hsan_woe *owner, struct sk_buff *skb,
			      const struct hsan_pie_woe_rx *meta)
{
	struct hsan_woe_band0 *band0 = &owner->band0;
	struct hsan_woe_station *station = &band0->station;
	const struct ethhdr *eth;

	if (!smp_load_acquire(&band0->bound) || !smp_load_acquire(&station->valid) ||
	    READ_ONCE(band0->fault))
		return false;
	/* Full-buffer completions have an explicit PFE route. */
	if (!meta->inline_prefix)
		return !meta->chip && meta->woe_user == HSAN_WOE_BAND0_USER &&
		       meta->vport == HSAN_WOE_BAND0_VPORT;
	/* The inline 16 bytes are payload. Raw frames still identify the peer. */
	if (meta->reason == HSAN_WOE_RX_REASON_RAW)
		return pskb_may_pull(skb, WOE_RAW_PEER_OFFSET + sizeof(u16)) &&
		       (get_unaligned_le16(skb->data + WOE_RAW_PEER_OFFSET) & WOE_RAW_PEER_MASK) ==
		       READ_ONCE(station->main_peer);
	if (!pskb_may_pull(skb, ETH_HLEN))
		return false;
	eth = (const struct ethhdr *)skb->data;
	return ether_addr_equal(eth->h_source, station->mac) &&
	       (!smp_load_acquire(&owner->station.valid) ||
		!ether_addr_equal(eth->h_source, owner->station.mac));
}

static void hsan_woe_receive(void *context, struct sk_buff *skb,
			      const struct hsan_pie_woe_rx *meta)
{
	struct hsan_woe *owner = context;
	struct hsan_woe_station *station = &owner->station;
	enum hsan_woe_rx_protection protection = HSAN_WOE_RX_UNVERIFIED;
	const struct ethhdr *eth;
	const char *decision = "metadata";
	u32 ptk_generation = 0;
	bool ccmp_verified = false;
	bool sample = ++owner->rx_samples <= 8;
	bool band0;

	if (meta->source_port != HSAN_WOE_BAND1_PORT || READ_ONCE(owner->quarantined))
		goto drop;
	band0 = hsan_woe_band0_rx(owner, skb, meta);
	if (band0)
		station = &owner->band0.station;
	else if (!smp_load_acquire(&owner->ap_bound) ||
		 (!meta->inline_prefix && (meta->woe_user || meta->chip || meta->vport)))
		goto drop;
	if (!smp_load_acquire(&station->valid))
		goto drop;
	decision = "raw format";
	if (meta->reason == HSAN_WOE_RX_REASON_RAW &&
	    hsan_woe_decode_raw_rx(skb, station->main_peer, &ccmp_verified))
		goto drop;
	if (unlikely(skb->len < ETH_HLEN))
		goto drop;
	eth = (const struct ethhdr *)skb->data;
	decision = "source or security";
	if (!ether_addr_equal(eth->h_source, station->mac))
		goto drop;
	if (meta->reason == HSAN_WOE_RX_REASON_NAPT_MISS && eth->h_proto != htons(ETH_P_IP))
		goto drop;
	if (meta->reason == HSAN_WOE_RX_REASON_TCP_CTRL &&
	    eth->h_proto != htons(ETH_P_IP) && eth->h_proto != htons(ETH_P_IPV6))
		goto drop;
	if (ccmp_verified)
		protection = HSAN_WOE_RX_RAW_CCMP;
	if (eth->h_proto != htons(ETH_P_PAE)) {
		if (band0 ? !smp_load_acquire(&station->tx_enabled) :
		    READ_ONCE(owner->rekey_generation))
			goto drop;
		if (hsan_woe_ethernet_reason(meta->reason) &&
		    ntohs(eth->h_proto) >= ETH_P_802_3_MIN &&
		    is_valid_ether_addr(eth->h_dest) &&
		    smp_load_acquire(&station->tx_enabled)) {
			/*
			 * Fermion checks the controlled port and crypto status
			 * before stripping the WLAN header.
			 */
			ptk_generation = READ_ONCE(station->ptk_generation);
			if (ptk_generation)
				protection = HSAN_WOE_RX_FERMION_ETH;
		}
		if (protection == HSAN_WOE_RX_UNVERIFIED)
			goto drop;
	}
	if (protection == HSAN_WOE_RX_FERMION_ETH && owner->rx_ethernet_samples < 4) {
		owner->rx_ethernet_samples++;
		sample = true;
	}
	if (sample)
		dev_info(owner->wlan,
			 "WOE RX peer=%u EtherType=%#x reason=%u CCMP=%u protection=%u PTK=%u\n",
			 station->main_peer, ntohs(eth->h_proto), meta->reason, ccmp_verified,
			 protection, ptk_generation);
	if (band0)
		owner->band0.receive(owner->band0.context, skb, station->main_peer, protection, ptk_generation);
	else
		owner->receive(owner->rx_context, skb, station->main_peer, protection, ptk_generation);
	return;

drop:
	if (sample)
		dev_info(owner->wlan, "WOE RX drop %s reason=%u len=%u user=%u chip=%u vport=%u\n",
			 decision, meta->reason, skb->len, meta->woe_user, meta->chip, meta->vport);
	dev_kfree_skb_any(skb);
}

static int hsan_woe_pfe_vap_set(struct hsan_woe *owner, u8 vport, bool enabled)
{
	const u32 control = enabled ? 0x0010bc00 : 0;
	void __iomem *vap = owner->pfe_vap + 16 * vport;
	int ret = hsan_woe_watchdog_ready(owner);

	if (ret)
		return ret;
	/* PFE table 292, in original PUB write_tab128 order. */
	writel(0, vap + 12);
	writel(0, vap + 8);
	writel(control, vap + 4);
	writel(0, vap);
	if (readl(vap) || readl(vap + 4) != control || readl(vap + 8) || readl(vap + 12))
		return -EIO;
	dev_info(owner->wlan, "WOE PFE VAP %u readback %#x\n", vport, control);
	return 0;
}

int hsan_woe_ap_attach(struct device *wlan, struct net_device *netdev, hsan_woe_receive_t receive,
		       int (*notify)(void *context, u16 main_peer, u8 tid),
		       void (*tx_ba_request)(void *context, u16 main_peer, u32 ptk_generation, u8 tid),
		       void __iomem *band1_request, void *context)
{
	int ret = -ENODEV;

	if (!netdev || !receive || !notify || !tx_ba_request || !band1_request)
		return -EINVAL;
	mutex_lock(&woe_lock);
	if (woe.wlan != wlan || !woe.host_verified || !woe.mailbox_verified || woe.quarantined)
		goto out;
	if (woe.ap_bound) {
		ret = -EBUSY;
		goto out;
	}
	ret = hsan_woe_pfe_vap_set(&woe, 0, true);
	if (ret)
		goto out;
	woe.receive = receive;
	woe.schedule_notify = notify;
	woe.tx_ba_request = tx_ba_request;
	woe.schedule_request = band1_request;
	woe.rx_context = context;
	ret = woe.band0.bound ? 0 : hsan_pie_woe_bind_rx(hsan_woe_receive, &woe);
	if (!ret) {
		smp_store_release(&woe.ap_bound, true);
#if IS_BUILTIN(CONFIG_HSAN_TG1_WIFI) && IS_BUILTIN(CONFIG_NF_FLOW_TABLE)
		woe.ft_wlan = netdev;
#endif
	} else if (hsan_woe_pfe_vap_set(&woe, 0, false))
		woe.quarantined = true;
out:
	mutex_unlock(&woe_lock);
	return ret;
}

void hsan_woe_ap_detach(struct device *wlan)
{
	mutex_lock(&woe_lock);
	if (woe.wlan == wlan && woe.ap_bound) {
#if IS_BUILTIN(CONFIG_HSAN_TG1_WIFI) && IS_BUILTIN(CONFIG_NF_FLOW_TABLE)
		woe.ft_wlan = NULL;
		woe.ft_wlan_closed = true;
#endif
		smp_store_release(&woe.ap_bound, false);
		WRITE_ONCE(woe.station.tx_enabled, false);
		woe.schedule_rearm_pending = false;
		hsan_woe_scheduler_update(&woe);
		smp_store_release(&woe.station.valid, false);
		if (!woe.band0.bound)
			hsan_pie_woe_unbind_rx(&woe);
		else
			synchronize_rcu();
		if (hsan_woe_pfe_vap_set(&woe, 0, false))
			woe.quarantined = true;
		woe.schedule_notify = NULL;
		woe.tx_ba_request = NULL;
		woe.schedule_request = NULL;
		/* Queued work checks scheduler_online under this lock before any I/O. */
		if (!woe.scheduler_online) {
			cancel_work(&woe.schedule_work);
			cancel_work(&woe.feedback_work);
		}
	}
	mutex_unlock(&woe_lock);
}

int hsan_woe_band0_attach(struct device *wlan, struct net_device *netdev, hsan_woe_receive_t receive,
			  int (*notify)(void *context, u16 main_peer, u8 tid),
			  void (*tx_ba_request)(void *context, u16 main_peer, u32 ptk_generation, u8 tid),
			  void __iomem *band0_request, void *context)
{
	struct hsan_woe_band0 *band0 = &woe.band0;
	int ret = -ENODEV;

	if (!netdev || !receive || !notify || !tx_ba_request || !band0_request)
		return -EINVAL;
	mutex_lock(&woe_lock);
	if (woe.wlan != wlan || !woe.host_verified || !woe.mailbox_verified ||
	    woe.quarantined || band0->fault)
		goto unlock;
	if (band0->bound) {
		ret = -EBUSY;
		goto unlock;
	}
	ret = hsan_woe_pfe_vap_set(&woe, HSAN_WOE_BAND0_VPORT, true);
	if (ret)
		goto unlock;
	ret = hsan_pie_woe_band0_trap(netdev->dev_addr, hsan_woe_watchdog_ready, &woe);
	if (ret)
		goto disable_vap;
	band0->receive = receive;
	band0->schedule_notify = notify;
	band0->tx_ba_request = tx_ba_request;
	band0->schedule_request = band0_request;
	band0->context = context;
	ret = woe.ap_bound ? 0 : hsan_pie_woe_bind_rx(hsan_woe_receive, &woe);
	if (!ret) {
		smp_store_release(&band0->bound, true);
		goto unlock;
	}
	if (hsan_pie_woe_band0_trap(NULL, hsan_woe_watchdog_ready, &woe))
		WRITE_ONCE(band0->fault, true);
disable_vap:
	if (hsan_woe_pfe_vap_set(&woe, HSAN_WOE_BAND0_VPORT, false))
		WRITE_ONCE(band0->fault, true);
unlock:
	mutex_unlock(&woe_lock);
	return ret;
}

void hsan_woe_band0_detach(struct device *wlan)
{
	struct hsan_woe_band0 *band0 = &woe.band0;

	mutex_lock(&woe_lock);
	if (woe.wlan == wlan && band0->bound) {
		smp_store_release(&band0->bound, false);
		WRITE_ONCE(band0->station.tx_enabled, false);
		band0->rearm_pending = false;
		hsan_woe_scheduler_update(&woe);
		smp_store_release(&band0->station.valid, false);
		if (!woe.ap_bound)
			hsan_pie_woe_unbind_rx(&woe);
		else
			synchronize_rcu();
		if (hsan_woe_pfe_vap_set(&woe, HSAN_WOE_BAND0_VPORT, false))
			WRITE_ONCE(band0->fault, true);
		if (hsan_pie_woe_band0_trap(NULL, hsan_woe_watchdog_ready, &woe))
			WRITE_ONCE(band0->fault, true);
		band0->schedule_request = NULL;
	}
	mutex_unlock(&woe_lock);
}

static int hsan_woe_band0_sta_prepare(const u8 *mac, u16 main_peer, u16 link_peer)
{
	const u32 clear_pn[HSAN_WOE_TIDS] = {};
	struct hsan_woe_band0 *band0 = &woe.band0;
	struct hsan_woe_station *sta = &band0->station;
	int ret;

	if (!band0->bound || band0->fault)
		return -ENODEV;
	if (band0->used || (woe.station_used && woe.station.main_peer == main_peer))
		return -EBUSY;
	ret = hsan_woe_watchdog_ready(&woe);
	if (ret)
		return ret;
	*sta = (struct hsan_woe_station) {
		.main_peer = main_peer,
		.link_peer = link_peer,
		.band0 = true,
	};
	ether_addr_copy(sta->mac, mac);
	band0->used = true;
	band0->flushed = false;
	band0->rekey_verified = false;
	ret = hsan_woe_clear_words(WOE_REUSE_TX_SEQ_TABLE,
				   main_peer * HSAN_WOE_TIDS * sizeof(u16), 4);
	if (!ret)
		ret = hsan_woe_station_publish(&woe.cop, &woe.ddr, sta);
	if (!ret && band0->retired_generation)
		ret = hsan_woe_msg_high(&woe, WOE_REUSE_CLEAR_RX_PN | HSAN_WOE_BAND0_USER,
					clear_pn);
	if (ret) {
		WRITE_ONCE(band0->fault, true);
		dev_err(woe.wlan, "WOE Band 0 user publication failed: %d\n", ret);
		return ret;
	}
	smp_store_release(&sta->valid, true);
	dev_info(woe.wlan, "WOE Band 0 user %u bound to main peer %u link peer %u\n",
		 HSAN_WOE_BAND0_USER, main_peer, link_peer);
	return 0;
}

int hsan_woe_sta_prepare(struct device *wlan, const u8 *mac, u16 main_peer, u16 link_peer, u8 band)
{
	const u32 clear_pn[HSAN_WOE_TIDS] = {};
	int ret = -ENODEV;

	if (!is_valid_ether_addr(mac) || band > 1 || main_peer >= 128 ||
	    link_peer != main_peer + 160)
		return -EINVAL;
	mutex_lock(&woe_lock);
	if (woe.wlan != wlan || woe.quarantined)
		goto out;
	if (!band) {
		ret = hsan_woe_band0_sta_prepare(mac, main_peer, link_peer);
		goto out;
	}
	if (!woe.ap_bound)
		goto out;
	if (woe.station_used || (woe.band0.used && woe.band0.station.main_peer == main_peer)) {
		ret = -EBUSY;
		goto out;
	}
	ret = hsan_woe_watchdog_ready(&woe);
	if (ret)
		goto out;
	woe.station.main_peer = main_peer;
	woe.station.link_peer = link_peer;
	woe.station.ptk_generation = 0;
	WRITE_ONCE(woe.rekey_generation, 0);
	woe.rekey_verified = false;
	woe.static_used = false;
	ether_addr_copy(woe.station.mac, mac);
	woe.station_used = true;
	woe.station_flushed = false;
	if (woe.reused_station) {
		ret = hsan_woe_clear_words(WOE_REUSE_TX_SEQ_TABLE,
					   main_peer * HSAN_WOE_TIDS * sizeof(u16), 4);
		if (ret)
			goto quarantine;
	}
	ret = hsan_woe_station_publish(&woe.cop, &woe.ddr, &woe.station);
	if (ret)
		goto quarantine;
	if (woe.reused_station) {
		ret = hsan_woe_msg_high(&woe, WOE_REUSE_CLEAR_RX_PN, clear_pn);
		if (ret)
			goto quarantine;
		dev_info(wlan, "WOE fresh association peer %u reset TX sequence and RX PN after PTK %u\n",
			 main_peer, woe.retired_generation);
	}
	smp_store_release(&woe.station.valid, true);
	dev_info(wlan, "WOE user 0 bound to main peer %u link peer %u\n", main_peer, link_peer);
	goto out;

quarantine:
	woe.quarantined = true;
	dev_err(wlan, "WOE user table publication failed: %d\n", ret);
out:
	mutex_unlock(&woe_lock);
	return ret;
}

static bool hsan_woe_band0_peer(struct device *wlan, u16 main_peer)
{
	lockdep_assert_held(&woe_lock);
	return woe.wlan == wlan && woe.band0.used && woe.band0.station.main_peer == main_peer;
}

static int hsan_woe_band0_sta_enable(u32 generation)
{
	struct hsan_woe_band0 *band0 = &woe.band0;
	struct hsan_woe_station *sta = &band0->station;
	int ret;

	if (!sta->valid || !band0->bound || band0->fault || woe.quarantined)
		return -ENODEV;
	if (!generation || generation == band0->retired_generation ||
	    (sta->ptk_generation && generation != sta->ptk_generation))
		return -ESTALE;
	ret = hsan_woe_station_authorize(&woe.cop, sta->main_peer, HSAN_WOE_BAND0_USER, true);
	if (ret)
		return ret;
	sta->ptk_generation = generation;
	band0->flushed = false;
	band0->rekey_verified = false;
	smp_store_release(&sta->tx_enabled, true);
	hsan_woe_scheduler_update(&woe);
	dev_info(woe.wlan, "WOE Band 0 admitted main peer %u PTK generation %u\n",
		 sta->main_peer, generation);
	return 0;
}

int hsan_woe_sta_enable(struct device *wlan, u16 main_peer, u32 ptk_generation)
{
	int ret = -ENODEV;

	mutex_lock(&woe_lock);
	if (hsan_woe_band0_peer(wlan, main_peer)) {
		ret = hsan_woe_band0_sta_enable(ptk_generation);
		goto unlock;
	}
	if (woe.wlan == wlan && woe.station.valid && !woe.quarantined &&
	    woe.station.main_peer == main_peer && woe.reconnect.cookie &&
	    ptk_generation == woe.reconnect.generation) {
		ret = -EINPROGRESS;
		goto unlock;
	}
	if (woe.wlan == wlan && woe.station.valid && !woe.quarantined &&
	    woe.station.main_peer == main_peer && ptk_generation &&
	    ptk_generation != woe.retired_generation && !woe.reconnect.cookie &&
	    ptk_generation != woe.rekey_generation &&
	    (!woe.station.ptk_generation || woe.station.ptk_generation == ptk_generation)) {
		ret = hsan_woe_station_authorize(&woe.cop, main_peer, 0, true);
		if (!ret) {
			woe.station.ptk_generation = ptk_generation;
			woe.station_flushed = false;
			WRITE_ONCE(woe.rekey_generation, 0);
			woe.rekey_verified = false;
			smp_store_release(&woe.station.tx_enabled, true);
			hsan_woe_scheduler_update(&woe);
			dev_info(wlan, "WOE admitted main peer %u PTK generation %u\n", main_peer, ptk_generation);
		}
	}
unlock:
	mutex_unlock(&woe_lock);
	return ret;
}

static int hsan_woe_msg_high(struct hsan_woe *owner, u32 command,
			     const u32 payload[HSAN_WOE_TIDS])
{
	void __iomem *scratch = owner->imem.quark_regs + QUARK_SCRATCH0;
	u32 value;
	int ret;

	ret = hsan_woe_watchdog_ready(owner);
	if (ret)
		return ret;
	ret = readl_poll_timeout(scratch, value, !value, 100, 100000);
	if (ret) {
		dev_err(owner->wlan, "WOE high command %#x pre-idle scratch=%#x err=%d\n",
			command, value, ret);
		return ret;
	}
	ret = hsan_woe_cop_write_table(&owner->cop, 1536, 0, payload, HSAN_WOE_TIDS);
	if (ret) {
		dev_err(owner->wlan, "WOE high command %#x COP write scratch=%#x err=%d\n",
			command, readl(scratch), ret);
		return ret;
	}
	writel(BIT(31) | command << 8, scratch);
	ret = readl_poll_timeout(scratch, value, !value, 100, 100000);
	if (ret)
		dev_err(owner->wlan, "WOE high command %#x post-submit scratch=%#x err=%d\n",
			command, value, ret);
	return ret;
}

static void hsan_woe_scheduler_stop(struct hsan_woe *owner)
{
	lockdep_assert_held(&woe_lock);
	if (!owner->scheduler_online)
		return;
	smp_store_release(&owner->scheduler_online, false);
	disable_irq_nosync(owner->mqoe_irq);
	owner->schedule_batches = 0;
	owner->schedule_rearm_pending = false;
	owner->band0.rearm_pending = false;
	if (!hsan_woe_watchdog_ready(owner))
		writel(WOE_MQOE_TIMEOUT_BIT, owner->rings.mqoe_regs + WOE_MQOE_TIMEOUT_MASK);
	dev_info(owner->wlan, "WOE scheduler stopped irq=%u n2h=%u tx_ba=%u wakes=%u rearms=%u idle_acks=%u ignored=%u\n",
		 owner->schedule_irqs, owner->schedule_messages, owner->schedule_tx_ba,
		 owner->schedule_wakes, owner->schedule_rearms, owner->schedule_idle_acks,
		 owner->schedule_ignored);
}

static void hsan_woe_scheduler_update(struct hsan_woe *owner)
{
	lockdep_assert_held(&woe_lock);
	if (owner->quarantined || (!owner->station.tx_enabled && !owner->band0.station.tx_enabled)) {
		hsan_woe_scheduler_stop(owner);
		return;
	}
	if (!owner->scheduler_online) {
		smp_store_release(&owner->scheduler_online, true);
		enable_irq(owner->mqoe_irq);
	}
	schedule_work(&owner->feedback_work);
	schedule_work(&owner->schedule_work);
}

static void hsan_woe_scheduler_fault(struct hsan_woe *owner, const char *step, int error)
{
	int ret;

	lockdep_assert_held(&woe_lock);
	WRITE_ONCE(owner->station.tx_enabled, false);
	WRITE_ONCE(owner->band0.station.tx_enabled, false);
	owner->quarantined = true;
	hsan_woe_scheduler_stop(owner);
	dev_err(owner->wlan, "WOE scheduler %s err=%d, admission blocked\n", step, error);
	if (owner->static_cookie && !hsan_woe_watchdog_ready(owner)) {
		ret = hsan_pie_woe_static_tcp_remove(owner->static_cookie,
						     hsan_woe_watchdog_ready, owner);
		if (ret)
			dev_err(owner->wlan, "WOE scheduler static cookie=%llu removal err=%d\n",
				owner->static_cookie, ret);
	}
#if IS_BUILTIN(CONFIG_HSAN_TG1_WIFI) && IS_BUILTIN(CONFIG_NF_FLOW_TABLE)
	if (!list_empty(&owner->ft_flows) && !hsan_woe_watchdog_ready(owner)) {
		struct hsan_ft_hw_flow *hw;

		list_for_each_entry(hw, &owner->ft_flows, list) {
			if (hw->withdrawn)
				continue;
			ret = hsan_pie_woe_flow_remove(hw->cookie, hsan_woe_watchdog_ready, owner);
			if (ret)
				dev_err(owner->wlan, "WOE scheduler flowtable cookie=%llu removal err=%d\n",
					hw->cookie, ret);
			else
				hw->withdrawn = true;
		}
	}
#endif
}

static int hsan_woe_scheduler_rearm(struct hsan_woe *owner, u8 band, const char *source)
{
	const u32 payload[HSAN_WOE_TIDS] = {};
	int ret;

	if (band)
		owner->schedule_rearm_pending = false;
	else
		owner->band0.rearm_pending = false;
	ret = hsan_woe_msg_high(owner, band ? WOE_SCHED_REARM_BAND1 : WOE_SCHED_REARM_BAND0, payload);
	if (!ret) {
		owner->schedule_rearms++;
		if (owner->schedule_rearms <= 4)
			dev_info(owner->wlan, "WOE scheduler rearmed Band %u after %s\n", band, source);
	}
	return ret;
}

static int hsan_woe_schedule_message(struct hsan_woe *owner, const u8 *message)
{
	const struct hsan_woe_table *txq = hsan_woe_pool_table(&owner->pool, WOE_SCHED_TXQ_TABLE);
	struct hsan_woe_band0 *band0 = &owner->band0;
	struct hsan_woe_station *sta;
	u16 tag = get_unaligned_le16(message + 10);
	u16 hint = FIELD_GET(GENMASK(11, 3), tag);
	u16 peer;
	u8 selector = message[11] >> 4;
	u8 type = message[8], active, tid = tag & 7;
	int ret;

	owner->schedule_messages++;
	if (owner->schedule_messages <= 8)
		dev_info(owner->wlan, "WOE N2H channel=%u type=%#x selector=%u peer=%u tid=%u\n",
			 message[15] & 7, type, selector, hint, tid);
	if (message[15] & 7) {
		owner->schedule_ignored++;
		return 0;
	}
	if (type == WOE_SCHED_N2H_TX_BA) {
		/* TX BA carries a chip and WLAN peer; have-data carries a band. */
		if (selector || tid)
			goto ignore;
		sta = &band0->station;
		if (band0->bound && sta->tx_enabled &&
		    (hint == sta->main_peer || hint == sta->link_peer)) {
			band0->tx_ba_request(band0->context, sta->main_peer, sta->ptk_generation, tid);
		} else {
			sta = &owner->station;
			if (!owner->ap_bound || !sta->tx_enabled ||
			    (hint != sta->main_peer && hint != sta->link_peer))
				goto ignore;
			owner->tx_ba_request(owner->rx_context, sta->main_peer, sta->ptk_generation, tid);
		}
		owner->schedule_tx_ba++;
		return 0;
	}
	if (type != WOE_SCHED_N2H_HAVE_DATA || selector > WOE_SCHED_BAND1)
		goto ignore;
	sta = selector ? &owner->station : &band0->station;
	if (!sta->tx_enabled)
		goto ignore;
	peer = sta->main_peer;
	if (!txq || txq->physical + WOE_SCHED_TXQ_ACTIVE != owner->pool.wid800_physical ||
	    2 * WOE_SCHED_TXQ_ACTIVE + peer >= txq->depth * txq->stride)
		return -EIO;
	active = readb(txq->base + 2 * WOE_SCHED_TXQ_ACTIVE + peer);
	if (!active)
		return hsan_woe_scheduler_rearm(owner, selector, "have-data without an active peer");
	tid = fls(active) - 1;
	ret = selector ? owner->schedule_notify(owner->rx_context, peer, tid) :
			band0->schedule_notify(band0->context, peer, tid);
	if (ret == -ENETDOWN || ret == -ENODEV)
		goto ignore;
	if (!selector && ret) {
		/* A failed host notification has not submitted a Quark command. */
		WRITE_ONCE(band0->station.tx_enabled, false);
		WRITE_ONCE(band0->fault, true);
		band0->rearm_pending = false;
		dev_err(owner->wlan, "WOE Band 0 notify failed: %d\n", ret);
		hsan_woe_scheduler_update(owner);
		goto ignore;
	}
	if (!ret) {
		if (selector)
			owner->schedule_rearm_pending = true;
		else
			band0->rearm_pending = true;
		owner->schedule_wakes++;
		if (owner->schedule_wakes <= 4)
			dev_info(owner->wlan, "WOE N2H schedule peer=%u TID=%u active=%#x PTK=%u\n",
				 peer, tid, active, sta->ptk_generation);
	}
	return ret;

ignore:
	owner->schedule_ignored++;
	return 0;
}

static irqreturn_t hsan_woe_schedule_irq(int irq, void *context)
{
	struct hsan_woe *owner = context;
	void __iomem *mqoe = owner->rings.mqoe_regs;
	int ret;

	mutex_lock(&woe_lock);
	if (!owner->scheduler_online)
		goto unlock;
	if (owner->quarantined) {
		hsan_woe_scheduler_stop(owner);
		goto unlock;
	}
	ret = hsan_woe_watchdog_ready(owner);
	if (ret) {
		hsan_woe_scheduler_fault(owner, "IRQ watchdog gate", ret);
		goto unlock;
	}
	writel(WOE_MQOE_TIMEOUT_BIT, mqoe + WOE_MQOE_TIMEOUT_MASK);
	writel(WOE_MQOE_TIMEOUT_BIT, mqoe + WOE_MQOE_TIMEOUT_STATUS);
	owner->schedule_irqs++;
	owner->schedule_batches = 0;
	schedule_work(&owner->schedule_work);
unlock:
	mutex_unlock(&woe_lock);
	return IRQ_HANDLED;
}

static int hsan_woe_service_n2h(struct hsan_woe *owner)
{
	u8 message[HSAN_WOE_N2H_BYTES];
	unsigned int i;
	int ret;

	lockdep_assert_held(&woe_lock);
	for (i = 0; i < WOE_SCHED_BATCH; i++) {
		ret = hsan_woe_cop_pop_n2h(&owner->cop, message);
		if (ret == -ENODATA)
			return 0;
		if (ret)
			return ret;
		ret = hsan_woe_schedule_message(owner, message);
		if (ret)
			return ret;
	}
	return 1;
}

static void hsan_woe_schedule_work(struct work_struct *work)
{
	struct hsan_woe *owner = container_of(work, struct hsan_woe, schedule_work);
	int ret;

	mutex_lock(&woe_lock);
	if (!owner->scheduler_online)
		goto unlock;
	if (owner->quarantined) {
		hsan_woe_scheduler_stop(owner);
		goto unlock;
	}
	ret = hsan_woe_service_n2h(owner);
	if (ret < 0) {
		hsan_woe_scheduler_fault(owner, "N2H service", ret);
		goto unlock;
	}
	if (!owner->scheduler_online)
		goto unlock;
	if (!ret) {
		ret = hsan_woe_watchdog_ready(owner);
		if (ret)
			hsan_woe_scheduler_fault(owner, "IRQ unmask watchdog gate", ret);
		else
			writel(0, owner->rings.mqoe_regs + WOE_MQOE_TIMEOUT_MASK);
		owner->schedule_batches = 0;
		goto unlock;
	}
	if (++owner->schedule_batches < WOE_SCHED_MAX_BATCHES)
		schedule_work(&owner->schedule_work);
	else
		hsan_woe_scheduler_fault(owner, "N2H batch limit", -EOVERFLOW);
unlock:
	mutex_unlock(&woe_lock);
}

static int hsan_woe_service_feedback(struct hsan_woe *owner, u8 band)
{
	const u32 allowed = WOE_SCHED_FEEDBACK_VALID | WOE_SCHED_FEEDBACK_STATE |
			    WOE_SCHED_FEEDBACK_BAND | WOE_SCHED_FEEDBACK_VAP;
	void __iomem *slot = band ? owner->schedule_request : owner->band0.schedule_request;
	bool pending = band ? owner->schedule_rearm_pending : owner->band0.rearm_pending;
	u8 ap_vap = band ? WOE_SCHED_AP_VAP : HSAN_WOE_BAND0_AP_VAP;
	u32 request, vap;
	int ret;

	lockdep_assert_held(&woe_lock);
	if (!slot)
		return 0;
	ret = hsan_woe_watchdog_ready(owner);
	if (ret)
		return ret;
	request = readl(slot);
	if (!request)
		return 0;
	vap = FIELD_GET(WOE_SCHED_FEEDBACK_VAP, request);
	if ((request & ~allowed) || !(request & WOE_SCHED_FEEDBACK_VALID) ||
	    FIELD_GET(WOE_SCHED_FEEDBACK_BAND, request) != band ||
	    FIELD_GET(WOE_SCHED_FEEDBACK_STATE, request) > 2 ||
	    (vap && vap != ap_vap)) {
		owner->schedule_ignored++;
		dev_warn_ratelimited(owner->wlan, "WOE ignored scheduler feedback %#x\n", request);
		return 0;
	}
	/* Firmware also reports VAP 0 for an idle scheduler. */
	writel(0, slot);
	if (!pending) {
		owner->schedule_idle_acks++;
		if (owner->schedule_idle_acks <= 4)
			dev_info(owner->wlan, "WOE WCPU feedback %#x acknowledged without pending have-data\n",
				 request);
		return 0;
	}
	ret = hsan_woe_scheduler_rearm(owner, band, "WCPU feedback");
	if (!ret && owner->schedule_rearms <= 4)
		dev_info(owner->wlan, "WOE WCPU feedback %#x rearmed Band %u\n", request, band);
	return ret;
}

static void hsan_woe_feedback_work(struct work_struct *work)
{
	struct hsan_woe *owner = container_of(work, struct hsan_woe, feedback_work);
	int ret;

	mutex_lock(&woe_lock);
	if (owner->scheduler_online && !owner->quarantined) {
		ret = hsan_woe_service_feedback(owner, WOE_SCHED_BAND1);
		if (!ret)
			ret = hsan_woe_service_feedback(owner, 0);
		if (ret)
			hsan_woe_scheduler_fault(owner, "feedback service", ret);
	}
	mutex_unlock(&woe_lock);
}

void hsan_woe_sched_feedback_irq(struct device *wlan)
{
	/* The mailbox RX thread must remain available for WCPU completion replies. */
	if (smp_load_acquire(&woe.scheduler_online) && READ_ONCE(woe.wlan) == wlan)
		schedule_work(&woe.feedback_work);
}

int hsan_woe_rx_ba(struct device *wlan, u16 main_peer, u8 tid, u16 ssn, u16 window)
{
	u32 payload[HSAN_WOE_TIDS] = {};
	u32 command;
	u16 user = 0;
	int ret = -ENODEV;

	if (tid >= HSAN_WOE_TIDS || window > 256 || ssn >= 4096)
		return -EINVAL;
	mutex_lock(&woe_lock);
	if (woe.wlan != wlan || woe.quarantined)
		goto out;
	if (hsan_woe_band0_peer(wlan, main_peer)) {
		if (!woe.band0.station.valid || woe.band0.fault)
			goto out;
		user = HSAN_WOE_BAND0_USER;
	} else if (!woe.station.valid || woe.station.main_peer != main_peer) {
		goto out;
	}
	if (window) {
		command = 0x10000;
		/* The stock XOE transport reverses the host mailbox words. */
		payload[0] = ssn;
		payload[1] = (u32)window << 16 | (u32)user << 7 | (u32)tid << 4;
	} else {
		command = 0x11000 | (u32)tid << 9 | user;
	}
	ret = hsan_woe_msg_high(&woe, command, payload);
	if (ret)
		woe.quarantined = true;
out:
	mutex_unlock(&woe_lock);
	return ret;
}

static void hsan_woe_log_queues(struct hsan_woe *owner, const char *phase,
				const struct hsan_woe_retire_sample *sample)
{
	struct device *wlan = owner->wlan;
	unsigned int tid;

	dev_info(wlan,
		 "WOE retirement %s time=%llu STA=%pM peer=%u link=%u PTK=%u MAC BA=%#llx MQOE BA=%#llx depth=%u prod=%#x cons=%#x slot=%u %16phN\n",
		 phase, sample->sampled_ns, owner->station.mac, owner->station.main_peer,
		 owner->station.link_peer, owner->station.ptk_generation, sample->ba_mac,
		 sample->ba_mqoe, sample->ba_depth, sample->ba_producer, sample->ba_consumer,
		 sample->ba_slot, sample->ba_row);
	dev_info(wlan,
		 "WOE retirement %s MQOE BA=%08x/%08x/%08x/%08x RX=%08x/%08x/%08x MAC RX=%08x/%08x PPDU=%08x/%08x MSDU=%#x\n",
		 phase, sample->mqoe_ba[0], sample->mqoe_ba[1], sample->mqoe_ba[2],
		 sample->mqoe_ba[3], sample->mqoe_rx[0], sample->mqoe_rx[1], sample->mqoe_rx[2],
		 sample->rpu_rx[0], sample->rpu_rx[1], sample->ppdu[0], sample->ppdu[1], sample->msdu_mac);
	for (tid = 0; tid < ARRAY_SIZE(sample->tid); tid++)
		dev_info(wlan,
			 "WOE retirement %s TID %u release=%08x/%08x/%08x/%08x MSDU=%08x/%08x\n",
			 phase, tid, sample->tid[tid].release[0], sample->tid[tid].release[1],
			 sample->tid[tid].release[2], sample->tid[tid].release[3],
			 sample->tid[tid].msdu_tx, sample->tid[tid].msdu_link1);
}

static int hsan_woe_observe_queues(struct hsan_woe *owner, const char *phase, u16 slot,
				   struct hsan_woe_retire_sample *sample)
{
	int ret;

	ret = hsan_woe_ring_sample_retirement(&owner->rings, owner->station.main_peer, 0,
					     slot, sample);
	if (ret)
		dev_info(owner->wlan, "WOE retirement %s queue sampling returned %d\n", phase, ret);
	else
		hsan_woe_log_queues(owner, phase, sample);
	return ret;
}

int hsan_woe_pending_band1_tx(struct device *wlan, u16 *peer, u8 *tid)
{
	struct hsan_woe_retire_sample sample;
	int index, ret = -ENODEV;

	mutex_lock(&woe_lock);
	if (woe.wlan != wlan || !woe.station.valid || !woe.station.tx_enabled ||
	    woe.quarantined)
		goto out;
	ret = hsan_woe_ring_sample_retirement(&woe.rings, woe.station.main_peer, 0,
					     HSAN_WOE_BA_NEXT_SLOT, &sample);
	if (ret)
		goto out;
	ret = -ENODATA;
	for (index = ARRAY_SIZE(sample.tid) - 1; index >= 0; index--) {
		if ((u16)sample.tid[index].msdu_tx == (u16)sample.tid[index].msdu_link1)
			continue;
		*peer = woe.station.main_peer;
		*tid = index;
		ret = 0;
		break;
	}
out:
	mutex_unlock(&woe_lock);
	return ret;
}

int hsan_woe_observe_retirement(struct device *wlan)
{
	struct hsan_woe_retire_sample before, after;
	u8 cookie;
	int ret = -ENODEV;

	mutex_lock(&woe_lock);
	if (woe.wlan != wlan || !woe.station.valid || woe.quarantined)
		goto unlock;
	ret = hsan_woe_observe_queues(&woe, "before-0x13de", HSAN_WOE_BA_NEXT_SLOT, &before);
	if (ret)
		goto unlock;
	ret = hsan_woe_wcpu_query_empty(wlan, woe.station.mac, &cookie);
	if (ret && ret != -EAGAIN)
		goto unlock;
	dev_info(wlan, "WOE retirement WCPU 0x13de cookie=%u result=%d observation follows\n",
		 cookie, ret);
	if (hsan_woe_observe_queues(&woe, "after-0x13de", before.ba_slot, &after) && !ret)
		ret = -EAGAIN;
unlock:
	mutex_unlock(&woe_lock);
	return ret;
}

static int hsan_woe_sta_block_locked(struct device *wlan, u16 main_peer,
				    u8 *retired_cookie)
{
	struct hsan_woe_flush_trace trace[HSAN_WOE_FLUSH_COMMANDS];
	struct hsan_woe_retire_sample before, after;
	u64 static_cookie = woe.static_cookie;
	unsigned int attempt;
	u32 producer;
	u16 slot = HSAN_WOE_BA_NEXT_SLOT;
	u8 cookie;
	int ret = 0;

	lockdep_assert_held(&woe_lock);
	if (woe.wlan != wlan || !woe.station.valid || woe.station.main_peer != main_peer)
		return 0;
#if IS_BUILTIN(CONFIG_HSAN_TG1_WIFI) && IS_BUILTIN(CONFIG_NF_FLOW_TABLE)
	if (!list_empty(&woe.ft_flows))
		return -EBUSY;
	if (woe.ft_tx_pending) {
		ret = hsan_woe_watchdog_ready(&woe);
		if (ret)
			goto quarantine;
		ret = hsan_woe_ft_wait_quiet(&woe, &after, "station flowtable drain deadline");
		/*
		 * A departed peer cannot ACK the remaining frames. The station
		 * flush below cancels those frames after all NAPT slots are gone.
		 */
		if (ret && ret != -EBUSY)
			goto quarantine;
		ret = 0;
		woe.ft_tx_pending = false;
	}
#endif
	if (woe.station_flushed && !woe.static_used)
		return 0;
	woe.canary.cookie = 0;
	WRITE_ONCE(woe.station.tx_enabled, false);
	woe.schedule_rearm_pending = false;
	hsan_woe_scheduler_update(&woe);
	if (!hsan_woe_observe_queues(&woe, "pre-flush", slot, &before))
		slot = before.ba_slot;
	if (static_cookie) {
		ret = hsan_pie_woe_static_tcp_remove(static_cookie, hsan_woe_watchdog_ready, &woe);
		if (ret)
			goto quarantine;
	}
	ret = hsan_woe_station_authorize(&woe.cop, main_peer, 0, false);
	if (ret)
		goto quarantine;
	ret = hsan_woe_flush_user(&woe.mailbox, 0, 0, woe.station.msdu_addr, trace);
	if (ret)
		goto quarantine;
	for (attempt = 0; attempt < 5; attempt++) {
		ret = hsan_woe_wcpu_query_empty(wlan, woe.station.mac, &cookie);
		if (ret != -EAGAIN)
			break;
		usleep_range(10000, 20000);
	}
	if (ret)
		goto quarantine;
	ret = hsan_woe_watchdog_ready(&woe);
	if (ret)
		goto quarantine;
	ret = readl_poll_timeout(woe.rings.wlan_regs + WOE_MAC_BA_PRODUCER, producer,
		producer == readl(woe.rings.wlan_regs + WOE_MAC_BA_CONSUMER), 100, 100000);
	if (!ret) {
		woe.station_flushed = true;
		dev_info(wlan,
			 "WOE retirement peer %u Quark 2 cmd=%08x final=%08x consumed=%llu Quark 5 cmd=%08x final=%08x consumed=%llu WCPU 0x13de cookie=%u\n",
			 main_peer, trace[0].notification, trace[0].final_scratch, trace[0].consumed_ns,
			 trace[1].notification, trace[1].final_scratch, trace[1].consumed_ns, cookie);
		hsan_woe_observe_queues(&woe, "post-flush", slot, &after);
		if (static_cookie) {
			dev_info(wlan,
				 "WOE static cookie=%llu peer=%u PTK=%u retired with WCPU cookie=%u\n",
				 static_cookie, main_peer, woe.static_ptk_generation, cookie);
			woe.static_cookie = 0;
			woe.static_ptk_generation = 0;
			if (retired_cookie)
				*retired_cookie = cookie;
		}
	}
quarantine:
	if (ret)
		woe.quarantined = true;
	return ret;
}

static int hsan_woe_band0_quiet(void)
{
	struct hsan_woe_retire_sample before, after;
	u16 peer = woe.band0.station.main_peer;
	unsigned int attempt;
	int ret;

	for (attempt = 0; attempt < 5; attempt++) {
		ret = hsan_woe_ring_sample_peer(&woe.rings, peer, HSAN_WOE_BAND0_USER,
						HSAN_WOE_BA_NEXT_SLOT, 0, &before);
		if (ret && ret != -EAGAIN)
			return ret;
		usleep_range(1000, 2000);
		if (ret)
			continue;
		ret = hsan_woe_ring_sample_peer(&woe.rings, peer, HSAN_WOE_BAND0_USER,
						before.ba_slot, 0, &after);
		if (ret && ret != -EAGAIN)
			return ret;
		if (!ret && hsan_woe_queues_empty(&after, true) &&
		    hsan_woe_canary_same_queues(&before, &after))
			return 0;
	}
	return -EBUSY;
}

static int hsan_woe_band0_block(void)
{
	struct hsan_woe_flush_trace trace[HSAN_WOE_FLUSH_COMMANDS];
	struct hsan_woe_band0 *band0 = &woe.band0;
	struct hsan_woe_station *sta = &band0->station;
	unsigned int attempt;
	u8 cookie;
	int ret;

	if (band0->fault || woe.quarantined)
		return -EIO;
	if (band0->flushed)
		return 0;
	WRITE_ONCE(sta->tx_enabled, false);
	band0->rearm_pending = false;
	hsan_woe_scheduler_update(&woe);
	ret = hsan_woe_station_authorize(&woe.cop, sta->main_peer, HSAN_WOE_BAND0_USER, false);
	if (!ret)
		ret = hsan_pie_woe_fence(true, hsan_woe_watchdog_ready, &woe);
	if (!ret)
		ret = hsan_woe_flush_user(&woe.mailbox, 0, HSAN_WOE_BAND0_USER, sta->msdu_addr, trace);
	if (ret)
		goto fault;
	for (attempt = 0; attempt < 5; attempt++) {
		ret = hsan_woe_wcpu_query_empty_vap(woe.wlan, sta->mac, &cookie, HSAN_WOE_BAND0_AP_VAP);
		if (ret != -EAGAIN)
			break;
		usleep_range(10000, 20000);
	}
	if (!ret)
		ret = hsan_woe_band0_quiet();
	if (!ret) {
		band0->flushed = true;
		dev_info(woe.wlan, "WOE Band 0 peer %u retired with WCPU cookie=%u\n", sta->main_peer, cookie);
		return 0;
	}
fault:
	WRITE_ONCE(band0->fault, true);
	dev_err(woe.wlan, "WOE Band 0 peer %u retirement failed: %d\n", sta->main_peer, ret);
	return ret;
}

int hsan_woe_sta_block(struct device *wlan, u16 main_peer)
{
	int ret;

	mutex_lock(&woe_lock);
	if (hsan_woe_band0_peer(wlan, main_peer))
		ret = hsan_woe_band0_block();
	else
		ret = hsan_woe_sta_block_locked(wlan, main_peer, NULL);
	mutex_unlock(&woe_lock);
	return ret;
}

int hsan_woe_static_add(struct device *wlan, u64 cookie, u16 sta_port,
			const u8 *ap, const u8 *lan_host, const u8 *lan_router)
{
	struct hsan_woe_static_tcp flow = { .cookie = cookie, .sta_port = sta_port };
	int cleanup, ret = -ENODEV;

	if (!cookie || !ap || !lan_host || !lan_router || !is_valid_ether_addr(ap) ||
	    !is_valid_ether_addr(lan_host) || !is_valid_ether_addr(lan_router))
		return -EINVAL;
	mutex_lock(&woe_lock);
	if (woe.wlan != wlan || !woe.running || !woe.host_verified || !woe.mailbox_verified ||
	    !woe.ap_bound || !woe.station.valid || !woe.station.tx_enabled ||
	    !woe.station.ptk_generation || woe.quarantined)
		goto unlock;
	if (woe.static_cookie) {
		ret = -EBUSY;
		goto unlock;
	}
#if IS_BUILTIN(CONFIG_HSAN_TG1_WIFI) && IS_BUILTIN(CONFIG_NF_FLOW_TABLE)
	if (!list_empty(&woe.ft_flows)) {
		ret = -EBUSY;
		goto unlock;
	}
#endif
	ret = hsan_woe_watchdog_ready(&woe);
	if (ret)
		goto unlock;
	ether_addr_copy(flow.sta, woe.station.mac);
	ether_addr_copy(flow.ap, ap);
	ether_addr_copy(flow.lan_host, lan_host);
	ether_addr_copy(flow.lan_router, lan_router);
	woe.static_cookie = cookie;
	woe.static_ptk_generation = woe.station.ptk_generation;
	ret = hsan_pie_woe_static_tcp_add(&flow, hsan_woe_watchdog_ready, &woe);
	if (ret) {
		cleanup = hsan_pie_woe_static_tcp_remove(cookie, hsan_woe_watchdog_ready, &woe);
		if (cleanup && cleanup != -ENOENT && cleanup != -ENODEV) {
			WRITE_ONCE(woe.station.tx_enabled, false);
			woe.quarantined = true;
			hsan_woe_scheduler_stop(&woe);
			dev_err(wlan, "WOE static cookie=%llu add err=%d cleanup err=%d\n",
				cookie, ret, cleanup);
			goto unlock;
		}
		woe.static_cookie = 0;
		woe.static_ptk_generation = 0;
		goto unlock;
	}
	dev_info(wlan, "WOE static cookie=%llu STA=%pM peer=%u link=%u PTK=%u port=%u\n",
		 cookie, flow.sta, woe.station.main_peer, woe.station.link_peer,
		 woe.static_ptk_generation, sta_port);
	woe.static_used = true;
unlock:
	mutex_unlock(&woe_lock);
	return ret;
}

int hsan_woe_static_remove(struct device *wlan, u64 cookie)
{
	int ret = -ENOENT;

	if (!cookie)
		return -EINVAL;
	mutex_lock(&woe_lock);
	if (woe.wlan == wlan && woe.station.valid && woe.static_cookie == cookie &&
	    woe.static_ptk_generation == woe.station.ptk_generation)
		ret = hsan_woe_sta_block_locked(wlan, woe.station.main_peer, NULL);
	mutex_unlock(&woe_lock);
	return ret;
}

static u16 hsan_woe_canary_next(u16 cursor, u16 depth)
{
	if ((cursor & (depth - 1)) == depth - 1)
		return (cursor ^ WOE_CANARY_PHASE) & WOE_CANARY_PHASE;
	return cursor + 1;
}

static bool hsan_woe_queues_empty(const struct hsan_woe_retire_sample *sample,
				  bool station_cancelled)
{
	u32 ba = sample->ba_producer, rx = sample->rpu_rx[0];
	unsigned int tid;

	/* MQOE read indices omit the phase. Its query writer and MAC include it. */
	if (sample->ba_consumer != ba || sample->mqoe_ba[3] >> 16 != ba ||
	    (u16)sample->mqoe_ba[1] != (ba & ~WOE_CANARY_PHASE) ||
	    (u16)sample->mqoe_ba[2] != (ba & ~WOE_CANARY_PHASE) ||
	    sample->rpu_rx[1] != rx || sample->mqoe_rx[0] >> 16 != rx ||
	    (u16)sample->mqoe_rx[1] != (rx & ~WOE_CANARY_PHASE) ||
	    (u16)sample->mqoe_rx[2] != (rx & ~WOE_CANARY_PHASE) ||
	    sample->ppdu[0] || sample->ppdu[1])
		return false;
	for (tid = 0; tid < ARRAY_SIZE(sample->tid); tid++) {
		const struct hsan_woe_retire_tid *row = &sample->tid[tid];
		u16 producer = row->msdu_tx;

		/* XOE 776 stores the COP release word first in the SRAM alias. */
		if ((!station_cancelled && (u16)row->msdu_link1 != producer) ||
		    (u16)swab32(row->release[0]) != producer ||
		    (u16)swab32(row->release[1]) != producer)
			return false;
	}
	return true;
}

static bool hsan_woe_canary_same_tx(const struct hsan_woe_retire_sample *a,
				   const struct hsan_woe_retire_sample *b)
{
	return a->ba_mac == b->ba_mac && a->ba_mqoe == b->ba_mqoe &&
	       a->msdu_mac == b->msdu_mac && a->ba_depth == b->ba_depth &&
	       a->ba_producer == b->ba_producer && a->ba_consumer == b->ba_consumer &&
	       !memcmp(a->mqoe_ba, b->mqoe_ba, sizeof(a->mqoe_ba)) &&
	       !memcmp(a->ppdu, b->ppdu, sizeof(a->ppdu)) &&
	       !memcmp(a->tid, b->tid, sizeof(a->tid));
}

static bool hsan_woe_canary_same_queues(const struct hsan_woe_retire_sample *a,
				       const struct hsan_woe_retire_sample *b)
{
	return hsan_woe_canary_same_tx(a, b) &&
	       !memcmp(a->mqoe_rx, b->mqoe_rx, sizeof(a->mqoe_rx)) &&
	       !memcmp(a->rpu_rx, b->rpu_rx, sizeof(a->rpu_rx));
}

int hsan_woe_sta_rekey_ready(struct device *wlan, u16 main_peer)
{
	struct hsan_woe_retire_sample before, after;
	int ret = -ENODEV;

	mutex_lock(&woe_lock);
	if (hsan_woe_band0_peer(wlan, main_peer)) {
		struct hsan_woe_band0 *band0 = &woe.band0;

		if (band0->fault || woe.quarantined || !band0->station.valid ||
		    !band0->station.ptk_generation || !band0->flushed)
			goto unlock;
		ret = hsan_pie_woe_fence(false, hsan_woe_watchdog_ready, &woe);
		if (!ret)
			ret = hsan_woe_band0_quiet();
		if (!ret)
			band0->rekey_verified = true;
		goto unlock;
	}
	if (woe.wlan != wlan || !woe.station.valid || !woe.station.ptk_generation ||
	    woe.station.main_peer != main_peer || woe.quarantined)
		goto unlock;
	ret = -EBUSY;
	if (woe.station.tx_enabled || woe.static_cookie ||
	    woe.reconnect.cookie)
		goto unlock;
#if IS_BUILTIN(CONFIG_HSAN_TG1_WIFI) && IS_BUILTIN(CONFIG_NF_FLOW_TABLE)
	if (!woe.ft_wlan_closed || !list_empty(&woe.ft_flows))
		goto unlock;
#endif
	WRITE_ONCE(woe.rekey_generation, woe.station.ptk_generation);
	woe.rekey_verified = false;
	synchronize_rcu();
	ret = hsan_woe_ring_sample_retirement(&woe.rings, main_peer, 0,
					     HSAN_WOE_BA_NEXT_SLOT, &before);
	if (ret)
		goto unlock;
	ret = woe.band0.station.tx_enabled ?
		hsan_pie_woe_fence(false, hsan_woe_watchdog_ready, &woe) :
		hsan_pie_woe_rx_drained(hsan_woe_watchdog_ready, &woe);
	if (ret)
		goto unlock;
	ret = hsan_woe_ring_sample_retirement(&woe.rings, main_peer, 0, before.ba_slot, &after);
	if (!ret && (!hsan_woe_queues_empty(&after, false) ||
		     !hsan_woe_canary_same_queues(&before, &after)))
		ret = -EBUSY;
	if (!ret)
		woe.rekey_verified = true;
unlock:
	mutex_unlock(&woe_lock);
	return ret;
}

/* The caller has installed a distinct pairwise key on the closed station. */
int hsan_woe_sta_rekey(struct device *wlan, u16 main_peer, u32 generation)
{
	const u32 clear_rx[HSAN_WOE_TIDS] = {};
	const u32 start_tx[] = { 0, 1 };
	const struct hsan_woe_table *table;
	unsigned int offset = main_peer * sizeof(start_tx);
	int ret = -ESTALE;

	mutex_lock(&woe_lock);
	if (hsan_woe_band0_peer(wlan, main_peer)) {
		struct hsan_woe_band0 *band0 = &woe.band0;
		struct hsan_woe_station *sta = &band0->station;

		if (woe.quarantined || band0->fault || !sta->valid || sta->tx_enabled ||
		    !band0->rekey_verified || !generation || generation == sta->ptk_generation ||
		    generation == band0->retired_generation)
			goto unlock;
		table = hsan_woe_pool_table(&woe.pool, WOE_REUSE_TX_PN_TABLE);
		if (!table || table->stride != sizeof(start_tx) || main_peer >= table->depth)
			goto unlock;
		ret = hsan_woe_cop_write_table(&woe.cop, WOE_REUSE_TX_PN_TABLE, offset, start_tx,
					       ARRAY_SIZE(start_tx));
		if (!ret && (ioread32be(table->base + offset) || ioread32be(table->base + offset + 4) != 1))
			ret = -EIO;
		if (!ret)
			ret = hsan_woe_msg_high(&woe, WOE_REUSE_CLEAR_RX_PN | HSAN_WOE_BAND0_USER,
						clear_rx);
		if (ret)
			WRITE_ONCE(band0->fault, true);
		else
			sta->ptk_generation = generation;
		band0->rekey_verified = false;
		goto unlock;
	}
	if (woe.wlan != wlan || !woe.station.valid || woe.station.main_peer != main_peer ||
	    woe.quarantined || woe.station.tx_enabled || !woe.rekey_generation ||
	    !woe.rekey_verified ||
	    woe.rekey_generation != woe.station.ptk_generation || !generation ||
	    generation == woe.rekey_generation || generation == woe.retired_generation)
		goto unlock;
	table = hsan_woe_pool_table(&woe.pool, WOE_REUSE_TX_PN_TABLE);
	if (!table || table->stride != sizeof(start_tx) || main_peer >= table->depth)
		goto quarantine;
	ret = hsan_woe_cop_write_table(&woe.cop, WOE_REUSE_TX_PN_TABLE, offset, start_tx,
				       ARRAY_SIZE(start_tx));
	if (ret)
		goto quarantine;
	if (ioread32be(table->base + offset) || ioread32be(table->base + offset + 4) != 1) {
		ret = -EIO;
		goto quarantine;
	}
	ret = hsan_woe_msg_high(&woe, WOE_REUSE_CLEAR_RX_PN, clear_rx);
	if (ret)
		goto quarantine;
	woe.station.ptk_generation = generation;
	woe.rekey_verified = false;
	dev_info(wlan, "WOE peer %u PTK %u to %u TX/RX PN reset\n",
		 main_peer, woe.rekey_generation, generation);
	goto unlock;

quarantine:
	woe.quarantined = true;
unlock:
	mutex_unlock(&woe_lock);
	return ret;
}

#if IS_BUILTIN(CONFIG_HSAN_TG1_WIFI) && IS_BUILTIN(CONFIG_NF_FLOW_TABLE)
static bool hsan_woe_ft_ready(void *context)
{
	struct hsan_woe *owner = context;
	bool ready;

	mutex_lock(&woe_lock);
	ready = owner->running && owner->host_verified && owner->mailbox_verified &&
		owner->ap_bound && !owner->quarantined && !owner->static_cookie &&
		(!list_empty(&owner->ft_flows) || !hsan_pie_woe_tcp_ready());
	mutex_unlock(&woe_lock);
	return ready;
}

static bool hsan_woe_ft_supports(void *context, const struct net_device *dev)
{
	struct hsan_woe *owner = context;
	bool supported;

	mutex_lock(&woe_lock);
	supported = dev && (dev == owner->ft_wlan || hsan_pie_woe_endpoint(dev));
	mutex_unlock(&woe_lock);
	return supported;
}

static bool hsan_woe_ft_pair_ports(const struct hsan_woe *owner,
				   const struct net_device *ingress,
				   const struct net_device *egress)
{
	if (ingress == owner->ft_wlan)
		return hsan_pie_woe_endpoint(egress);
	return egress == owner->ft_wlan && hsan_pie_woe_endpoint(ingress);
}

static bool hsan_woe_ft_admission(const struct hsan_woe *owner)
{
	return owner->ap_bound && owner->scheduler_online && owner->station.valid &&
	       owner->station.tx_enabled && owner->station.ptk_generation &&
	       !owner->quarantined && !owner->ft_wlan_closed && !owner->ft_lan_closed &&
	       !owner->static_cookie && !owner->static_used && !owner->reconnect.cookie;
}

static bool hsan_woe_ft_admit(void *context, const struct net_device *ingress,
			      const struct net_device *egress)
{
	struct hsan_woe *owner = context;
	bool admitted;

	mutex_lock(&woe_lock);
	admitted = hsan_woe_ft_admission(owner) && hsan_woe_ft_pair_ports(owner, ingress, egress);
	mutex_unlock(&woe_lock);
	return admitted;
}

static void hsan_woe_ft_direction(struct hsan_woe_ipv4_direction *direction,
				 const struct hsan_flow_ipv4_rule *rule,
				 const struct hsan_flow_ipv4_rule *reverse)
{
	direction->match = (struct hsan_woe_ipv4_tuple) {
		.src_addr = rule->match.src_addr, .dst_addr = rule->match.dst_addr,
		.src_port = rule->match.src_port, .dst_port = rule->match.dst_port,
	};
	direction->edit = (struct hsan_woe_ipv4_tuple) {
		.src_addr = rule->edit.src_addr, .dst_addr = rule->edit.dst_addr,
		.src_port = rule->edit.src_port, .dst_port = rule->edit.dst_port,
	};
	ether_addr_copy(direction->ingress_mac, reverse->src_mac);
	ether_addr_copy(direction->src_mac, rule->src_mac);
	ether_addr_copy(direction->dst_mac, rule->dst_mac);
}

static int hsan_woe_ft_add_pair(void *context, const struct hsan_ft_path paths[2],
			       struct hsan_ft_hw_flow **hw)
{
	struct hsan_woe *owner = context;
	struct hsan_woe_ipv4_pair pair = {};
	struct hsan_ft_hw_flow *flow;
	const struct hsan_flow_ipv4_rule *down, *up;
	unsigned int first;
	bool owned = false;
	int ret = -EBUSY;

	*hw = NULL;
	mutex_lock(&woe_lock);
	if (!hsan_woe_ft_admission(owner))
		goto unlock;
	ret = -EOPNOTSUPP;
	if (!hsan_woe_ft_pair_ports(owner, paths[0].ingress, paths[0].egress) ||
	    paths[0].ingress != paths[1].egress || paths[0].egress != paths[1].ingress)
		goto unlock;
	first = paths[0].ingress == owner->ft_wlan;
	down = paths[first].rule;
	up = paths[!first].rule;
	if (down->protocol != up->protocol ||
	    !ether_addr_equal(down->dst_mac, owner->station.mac) ||
	    !ether_addr_equal(down->src_mac, owner->ft_wlan->dev_addr) ||
	    !ether_addr_equal(up->src_mac, paths[first].ingress->dev_addr))
		goto unlock;
	hsan_woe_ft_direction(&pair.dir[0], down, up);
	hsan_woe_ft_direction(&pair.dir[1], up, down);
	flow = kzalloc(sizeof(*flow), GFP_KERNEL);
	if (!flow) {
		ret = -ENOMEM;
		goto unlock;
	}
	pair.protocol = down->protocol;
	pair.cookie = get_random_u64() ?: 1;
	ret = hsan_pie_woe_flow_add(&pair, &owned, hsan_woe_watchdog_ready, owner);
	if (!owned) {
		kfree(flow);
		goto unlock;
	}
	flow->cookie = pair.cookie;
	flow->generation = owner->station.ptk_generation;
	flow->first_direction = first;
	list_add_tail(&flow->list, &owner->ft_flows);
	*hw = flow;
	if (!ret) {
		owner->ft_tx_pending = true;
		dev_info(owner->wlan, "WOE flowtable cookie=%llu peer=%u PTK=%u pair installed\n",
			 pair.cookie, owner->station.main_peer, flow->generation);
	}
unlock:
	mutex_unlock(&woe_lock);
	return ret;
}

static int hsan_woe_ft_wait_quiet(struct hsan_woe *owner,
				  struct hsan_woe_retire_sample *after, const char *phase)
{
	struct hsan_woe_retire_sample before;
	ktime_t deadline = ktime_add_ms(ktime_get(), 80);
	int ret;

	while (ktime_before(ktime_get(), deadline)) {
		/* Retirement holds woe_lock against new A9 submissions. Service
		 * already queued hardware work while its workers wait on that lock.
		 */
		if (owner->scheduler_online && !owner->quarantined) {
			ret = hsan_woe_service_feedback(owner, WOE_SCHED_BAND1);
			if (!ret)
				ret = hsan_woe_service_feedback(owner, 0);
			if (ret)
				return ret;
			ret = hsan_woe_service_n2h(owner);
			if (ret < 0)
				return ret;
		}
		ret = hsan_woe_ring_sample_retirement(&owner->rings, owner->station.main_peer,
						     0, HSAN_WOE_BA_NEXT_SLOT, &before);
		if (ret && ret != -EAGAIN)
			return ret;
		usleep_range(1000, 2000);
		if (ret)
			continue;
		ret = hsan_woe_ring_sample_retirement(&owner->rings, owner->station.main_peer,
						     0, before.ba_slot, after);
		if (ret == -EAGAIN)
			continue;
		if (ret)
			return ret;
		if (hsan_woe_queues_empty(&before, false) && hsan_woe_queues_empty(after, false) &&
		    hsan_woe_canary_same_tx(&before, after))
			return 0;
	}
	hsan_woe_observe_queues(owner, phase, HSAN_WOE_BA_NEXT_SLOT, after);
	return -EBUSY;
}

static int hsan_woe_ft_remove_pair(void *context, struct hsan_ft_hw_flow *hw)
{
	struct hsan_woe *owner = context;
	int ret = 0;

	mutex_lock(&woe_lock);
	if (!hw->withdrawn)
		ret = hsan_pie_woe_flow_remove(hw->cookie, hsan_woe_watchdog_ready, owner);
	if (ret) {
		hsan_woe_scheduler_fault(owner, "flowtable retirement", ret);
		goto unlock;
	}
	dev_info(owner->wlan, "WOE flowtable cookie=%llu PTK=%u pair retired\n",
		 hw->cookie, hw->generation);
	list_del(&hw->list);
	kfree(hw);
unlock:
	mutex_unlock(&woe_lock);
	return ret;
}

static int hsan_woe_ft_stats(void *context, struct hsan_ft_hw_flow *hw,
			     unsigned int direction, struct hsan_ft_stats *stats)
{
	struct hsan_woe *owner = context;
	u64 packets, bytes;
	int ret = -ENOENT;

	if (direction > 1)
		return -EINVAL;
	mutex_lock(&woe_lock);
	if (hw->withdrawn || owner->quarantined ||
	    hw->generation != owner->station.ptk_generation)
		goto unlock;
	ret = hsan_pie_woe_flow_stats(hw->cookie, direction ^ hw->first_direction, &packets,
				     &bytes, hsan_woe_watchdog_ready, owner);
	if (!ret) {
		*stats = (struct hsan_ft_stats) {
			.packets = packets - hw->packets[direction],
			.bytes = bytes - hw->bytes[direction],
		};
		if (stats->packets)
			dev_dbg(owner->wlan,
				"WOE flowtable cookie=%llu stats direction=%u frames=%llu raw_octets=%llu delta_frames=%llu delta_raw_octets=%llu\n",
				 hw->cookie, direction ^ hw->first_direction, packets, bytes,
				 stats->packets, stats->bytes);
		hw->packets[direction] = packets;
		hw->bytes[direction] = bytes;
	}
unlock:
	mutex_unlock(&woe_lock);
	return ret;
}

static const struct hsan_ft_backend hsan_woe_ft_backend = {
	.ready = hsan_woe_ft_ready,
	.supports = hsan_woe_ft_supports,
	.admit = hsan_woe_ft_admit,
	.add_pair = hsan_woe_ft_add_pair,
	.remove_pair = hsan_woe_ft_remove_pair,
	.stats = hsan_woe_ft_stats,
};

int hsan_woe_setup_tc(struct net_device *dev, enum tc_setup_type type, void *data)
{
	if (!smp_load_acquire(&woe.ft_initialized))
		return -EOPNOTSUPP;
	return hsan_ft_setup_tc(&woe.ft, dev, type, data);
}

static bool hsan_woe_ft_gate(struct net_device *dev, bool closed)
{
	bool handled = false;

	mutex_lock(&woe_lock);
	if (dev == woe.ft_wlan) {
		woe.ft_wlan_closed = closed;
		handled = true;
	} else if (hsan_pie_woe_endpoint(dev)) {
		woe.ft_lan_closed = closed;
		handled = true;
	}
	mutex_unlock(&woe_lock);
	return handled;
}

int hsan_woe_ft_quiesce(struct net_device *dev)
{
	if (!dev || !smp_load_acquire(&woe.ft_initialized) || !hsan_woe_ft_gate(dev, true))
		return 0;
	return hsan_ft_quiesce(&woe.ft, dev);
}

void hsan_woe_ft_resume(struct net_device *dev)
{
	if (dev && smp_load_acquire(&woe.ft_initialized))
		hsan_woe_ft_gate(dev, false);
}
#endif

static void hsan_woe_canary_hw_sample(const struct hsan_woe_retire_sample *sample,
				    struct hsan_woe_ba_hw_sample *ba)
{
	/* On HBMB, the DDR-backed XOE command and MQOE DMA address coincide. */
	*ba = (struct hsan_woe_ba_hw_sample) {
		.mac_base = sample->ba_mac,
		.quark_base = sample->ba_mqoe,
		.depth = sample->ba_depth,
		.producer = sample->ba_producer,
		.consumer = sample->ba_consumer,
	};
}

static bool hsan_woe_canary_identity(const struct hsan_woe_canary_arm *arm)
{
	return woe.station.valid && woe.station.main_peer == arm->peer &&
	       woe.station.link_peer == arm->link && woe.station.ptk_generation == arm->generation &&
	       ether_addr_equal(woe.station.mac, arm->mac);
}

int hsan_woe_canary_arm(struct device *wlan, u64 cookie)
{
	struct hsan_woe_canary_arm *arm = &woe.canary;
	int ret = -ENOENT;

	if (!cookie)
		return -EINVAL;
	mutex_lock(&woe_lock);
	if (woe.wlan != wlan || !woe.station.valid || !woe.station.tx_enabled ||
	    !woe.scheduler_online || woe.quarantined || woe.static_cookie != cookie ||
	    !woe.static_ptk_generation || woe.static_ptk_generation != woe.station.ptk_generation)
		goto unlock;
	arm->cookie = 0;
	ret = hsan_woe_observe_queues(&woe, "canary-arm", HSAN_WOE_BA_NEXT_SLOT, &arm->before);
	if (ret)
		goto unlock;
	if (!hsan_woe_queues_empty(&arm->before, false)) {
		ret = -EBUSY;
		goto unlock;
	}
	arm->cookie = cookie;
	arm->generation = woe.static_ptk_generation;
	arm->peer = woe.station.main_peer;
	arm->link = woe.station.link_peer;
	ether_addr_copy(arm->mac, woe.station.mac);
	dev_info(wlan, "WOE canary armed cookie=%llu peer=%u link=%u PTK=%u TID=0 slot=%u producer=%#x\n",
		 cookie, arm->peer, arm->link, arm->generation, arm->before.ba_slot,
		 arm->before.ba_producer);
unlock:
	mutex_unlock(&woe_lock);
	return ret;
}

static bool hsan_woe_canary_one_submission(const struct hsan_woe_retire_sample *before,
					  const struct hsan_woe_retire_sample *after)
{
	u32 tx = before->tid[0].msdu_tx;
	u16 depth = BIT(FIELD_GET(GENMASK(19, 16), tx));
	unsigned int tid;

	if (depth < 2 || ((u16)tx & ~(WOE_CANARY_PHASE | (depth - 1))) ||
	    (u16)after->tid[0].msdu_tx != hsan_woe_canary_next(tx, depth))
		return false;
	for (tid = 1; tid < ARRAY_SIZE(before->tid); tid++)
		if ((u16)before->tid[tid].msdu_tx != (u16)after->tid[tid].msdu_tx)
			return false;
	return true;
}

static int hsan_woe_canary_capture(const struct hsan_woe_canary_arm *arm,
				  struct hsan_woe_ba_completion *completion)
{
	const struct hsan_woe_retire_sample *before = &arm->before;
	struct hsan_woe_retire_sample after;
	u32 info;
	int ret;

	ret = hsan_woe_observe_queues(&woe, "canary-completion", before->ba_slot, &after);
	if (ret)
		return ret;
	info = le32_to_cpu(after.ba_row[3]);
	if (after.ba_producer != hsan_woe_canary_next(before->ba_producer, before->ba_depth) ||
	    !hsan_woe_canary_one_submission(before, &after) ||
	    (FIELD_GET(WOE_CANARY_BA_PEER, info) != arm->peer &&
	     FIELD_GET(WOE_CANARY_BA_PEER, info) != arm->link) ||
	    FIELD_GET(WOE_CANARY_BA_TID, info) ||
	    !memcmp(before->ba_row, after.ba_row, sizeof(after.ba_row)))
		return -ESTALE;
	hsan_woe_canary_hw_sample(before, &completion->before);
	hsan_woe_canary_hw_sample(&after, &completion->after);
	completion->ptk_generation = arm->generation;
	completion->link_peer = arm->link;
	completion->tid = 0;
	memcpy(completion->old_row, before->ba_row, sizeof(completion->old_row));
	memcpy(completion->dma_row, after.ba_row, sizeof(completion->dma_row));
	return 0;
}

struct hsan_woe_canary_retirement {
	const struct hsan_woe_canary_arm *arm;
	struct hsan_woe_retire_sample quiet;
	u64 retired_flow;
	u8 last_wcpu_cookie;
};

static int hsan_woe_canary_check_retired(void *context,
					const struct hsan_woe_ba_completion *completion,
					struct hsan_woe_ba_hw_sample *hardware)
{
	struct hsan_woe_canary_retirement *proof = context;
	const struct hsan_woe_canary_arm *arm = proof->arm;
	struct hsan_woe_retire_sample before, after;
	u16 slot = arm->before.ba_slot;
	u8 cookie;
	int ret;

	lockdep_assert_held(&woe_lock);
	if (!proof->retired_flow || woe.static_cookie || woe.station.tx_enabled ||
	    woe.scheduler_online || woe.quarantined || !hsan_woe_canary_identity(arm) ||
	    completion->ptk_generation != arm->generation || completion->link_peer != arm->link)
		return -ESTALE;
	ret = hsan_woe_observe_queues(&woe, "canary-before-0x13de", slot, &before);
	if (ret)
		return ret;
	ret = hsan_woe_wcpu_query_empty(woe.wlan, arm->mac, &cookie);
	if (ret)
		return ret;
	if (cookie == proof->last_wcpu_cookie)
		return -ESTALE;
	ret = hsan_woe_observe_queues(&woe, "canary-after-0x13de", slot, &after);
	if (ret)
		return ret;
	if (!hsan_woe_queues_empty(&after, false) ||
	    !hsan_woe_canary_one_submission(&arm->before, &after) ||
	    !hsan_woe_canary_same_queues(&before, &after))
		return -EBUSY;
	/* RX has its own completion pool and can drain between the two checks. */
	if (proof->quiet.ba_depth && !hsan_woe_canary_same_tx(&proof->quiet, &after))
		return -EBUSY;
	proof->quiet = after;
	proof->last_wcpu_cookie = cookie;
	hsan_woe_canary_hw_sample(&after, hardware);
	dev_info(woe.wlan, "WOE canary cookie=%llu slot=%u PTK=%u stable WCPU 0x13de cookie=%u\n",
		 proof->retired_flow, slot, arm->generation, cookie);
	return 0;
}

int hsan_woe_canary_remove(struct device *wlan, u64 cookie)
{
	struct hsan_woe_canary_arm *arm = &woe.canary;
	struct hsan_woe_canary_retirement proof = { .arm = arm };
	struct hsan_woe_ba_completion completion;
	struct hsan_woe_ba_canary_trace trace = {};
	unsigned int tid;
	int captured, ret = -ENOENT;

	if (!cookie)
		return -EINVAL;
	mutex_lock(&woe_lock);
	if (woe.wlan != wlan || woe.quarantined || cookie != woe.static_cookie ||
	    cookie != arm->cookie || woe.static_ptk_generation != arm->generation ||
	    !woe.station.tx_enabled || !hsan_woe_canary_identity(arm))
		goto unlock;
	captured = hsan_woe_canary_capture(arm, &completion);
	ret = hsan_woe_sta_block_locked(wlan, arm->peer, &proof.last_wcpu_cookie);
	if (ret)
		goto unlock;
	if (captured) {
		ret = captured;
		dev_info(wlan, "WOE canary cookie=%llu completion evidence err=%d\n", cookie, ret);
		goto unlock;
	}
	proof.retired_flow = cookie;
	ret = hsan_woe_pool_canary(&woe.pool, &completion, hsan_woe_canary_check_retired,
				  &proof, WOE_CANARY_WAIT_MS, &trace);
	if (woe.pool.quarantined)
		woe.quarantined = true;
	if (!ret) {
		woe.reconnect.cookie = cookie;
		woe.reconnect.generation = arm->generation;
		woe.reconnect.ba_cursor = completion.after.producer;
		for (tid = 0; tid < ARRAY_SIZE(woe.reconnect.msdu_producer); tid++)
			woe.reconnect.msdu_producer[tid] = proof.quiet.tid[tid].msdu_tx;
	}
	dev_info(wlan,
		 "WOE canary cookie=%llu PTK=%u slot=%u result=%d wrote=%llu checked=%llu original=%16phN pattern=%16phN immediate=%16phN delayed=%16phN\n",
		 cookie, arm->generation, trace.slot, ret, trace.written_ns, trace.checked_ns,
		 trace.original, trace.canary, trace.immediate, trace.delayed);
unlock:
	mutex_unlock(&woe_lock);
	return ret;
}

static int hsan_woe_clear_words(u16 id, unsigned int byte_offset, unsigned int count)
{
	const struct hsan_woe_table *table = hsan_woe_pool_table(&woe.pool, id);
	const u32 zero[4] = {};
	unsigned int word;
	int ret;

	if (!table || !count || count > ARRAY_SIZE(zero))
		return -EINVAL;
	ret = hsan_woe_cop_write_table(&woe.cop, id, byte_offset, zero, count);
	if (ret)
		return ret;
	for (word = 0; word < count; word++)
		if (readl(table->base + byte_offset + word * sizeof(u32)))
			return -EIO;
	return 0;
}

static int hsan_woe_reconnect_quiet(const char *phase)
{
	struct hsan_woe_retire_sample before, after;
	unsigned int tid, attempt;
	int ret;

	for (attempt = 0; attempt < 5; attempt++) {
		ret = hsan_woe_ring_sample_retirement(&woe.rings, woe.station.main_peer, 0,
						     HSAN_WOE_BA_NEXT_SLOT, &before);
		if (ret && ret != -EAGAIN)
			return ret;
		usleep_range(1000, 2000);
		if (ret)
			continue;
		ret = hsan_woe_ring_sample_retirement(&woe.rings, woe.station.main_peer, 0,
						     before.ba_slot, &after);
		if (ret == -EAGAIN)
			continue;
		if (ret)
			return ret;
		if (after.ba_producer != woe.reconnect.ba_cursor)
			return -ESTALE;
		for (tid = 0; tid < ARRAY_SIZE(after.tid); tid++)
			if ((u16)after.tid[tid].msdu_tx != woe.reconnect.msdu_producer[tid])
				return -ESTALE;
		if (hsan_woe_queues_empty(&after, woe.reconnect.generic) &&
		    hsan_woe_canary_same_queues(&before, &after)) {
			hsan_woe_log_queues(&woe, phase, &after);
			return 0;
		}
	}
	return -EBUSY;
}

static int hsan_woe_reconnect_discard_n2h(void)
{
	u8 message[HSAN_WOE_N2H_BYTES];
	unsigned int count;
	int ret;

	/* No old station notification may cross into the next use of this peer. */
	for (count = 0; count < WOE_REUSE_N2H_LIMIT; count++) {
		ret = hsan_woe_cop_pop_n2h(&woe.cop, message);
		if (ret == -ENODATA) {
			dev_info(woe.wlan, "WOE retired generation discarded %u residual N2H notifications\n",
				 count);
			return 0;
		}
		if (ret)
			return ret;
		/* The shared mailbox can still contain a live Band 0 notification. */
		if (woe.band0.station.tx_enabled) {
			ret = hsan_woe_schedule_message(&woe, message);
			if (ret)
				return ret;
		}
	}
	return -EBUSY;
}

#if IS_BUILTIN(CONFIG_HSAN_TG1_WIFI) && IS_BUILTIN(CONFIG_NF_FLOW_TABLE)
static int hsan_woe_stage_generic_reconnect(void)
{
	struct hsan_woe_retire_sample sample;
	unsigned int tid, attempt;
	int ret;

	if (!woe.station_flushed || woe.station.tx_enabled ||
	    !list_empty(&woe.ft_flows) || hsan_pie_woe_tcp_ready())
		return -EBUSY;
	ret = woe.band0.station.tx_enabled ?
		hsan_pie_woe_fence(true, hsan_woe_watchdog_ready, &woe) :
		hsan_pie_woe_tx_drained(hsan_woe_watchdog_ready, &woe);
	if (ret)
		return ret;
	for (attempt = 0; attempt < 5; attempt++) {
		ret = hsan_woe_ring_sample_retirement(&woe.rings, woe.station.main_peer, 0,
						     HSAN_WOE_BA_NEXT_SLOT, &sample);
		if (ret && ret != -EAGAIN)
			return ret;
		/*
		 * Quark 5 releases the cancelled tail. MAC does not fetch those
		 * MSDUs. Keep the old ring intact until DEL_STA has completed;
		 * station publication initializes the persistent ring on reuse.
		 */
		if (!ret && hsan_woe_queues_empty(&sample, true)) {
			woe.reconnect.generic = true;
			woe.reconnect.generation = woe.station.ptk_generation;
			woe.reconnect.ba_cursor = sample.ba_producer;
			for (tid = 0; tid < ARRAY_SIZE(sample.tid); tid++)
				woe.reconnect.msdu_producer[tid] = sample.tid[tid].msdu_tx;
			return 0;
		}
		usleep_range(1000, 2000);
	}
	return -EBUSY;
}
#endif

static int hsan_woe_band0_remove(void)
{
	struct hsan_woe_band0 *band0 = &woe.band0;
	struct hsan_woe_station *sta = &band0->station;
	int ret;

	if (band0->waiting_fw_delete)
		return 0;
	ret = hsan_woe_band0_block();
	if (ret)
		return ret;
	smp_store_release(&sta->valid, false);
	synchronize_rcu();
	ret = hsan_pie_woe_station_remove(sta->mac, HSAN_WOE_BAND0_VPORT, BIT(0), HSAN_WOE_BAND0_USER,
					  hsan_woe_watchdog_ready, &woe);
	if (ret)
		WRITE_ONCE(band0->fault, true);
	else
		band0->waiting_fw_delete = true;
	return ret;
}

int hsan_woe_sta_remove(struct device *wlan, u16 main_peer)
{
	int ret = 0;

	mutex_lock(&woe_lock);
	if (hsan_woe_band0_peer(wlan, main_peer)) {
		ret = hsan_woe_band0_remove();
		goto unlock;
	}
	if (woe.wlan != wlan || !woe.station.valid || woe.station.main_peer != main_peer)
		goto unlock;
	ret = hsan_woe_sta_block_locked(wlan, main_peer, NULL);
	if (ret)
		goto quarantine;

	smp_store_release(&woe.station.valid, false);
	synchronize_rcu();
#if IS_BUILTIN(CONFIG_HSAN_TG1_WIFI) && IS_BUILTIN(CONFIG_NF_FLOW_TABLE)
	if (!woe.reconnect.cookie && !woe.static_used && woe.ft_wlan_closed) {
		ret = hsan_woe_stage_generic_reconnect();
		if (ret)
			goto quarantine;
	}
#endif
	if (!woe.reconnect.cookie && !woe.reconnect.generic) {
		ret = hsan_woe_clear_words(WOE_REUSE_USER_TABLE, 0, 4);
		if (ret)
			goto quarantine;
		goto unlock;
	}
	if (woe.quarantined || woe.static_cookie ||
	    woe.reconnect.generation != woe.station.ptk_generation) {
		ret = -ESTALE;
		goto quarantine;
	}
	ret = hsan_pie_woe_station_remove(woe.station.mac, 0, BIT(1), 0,
					  hsan_woe_watchdog_ready, &woe);
	if (ret)
		goto quarantine;
	ret = hsan_woe_reconnect_quiet("reconnect-before-fw-delete");
	if (ret)
		goto quarantine;
	woe.reconnect.waiting_fw_delete = true;
	dev_info(wlan, "WOE peer %u PTK %u cookie=%llu generic=%u awaiting HCC DEL_STA acknowledgement\n",
		 main_peer, woe.reconnect.generation, woe.reconnect.cookie, woe.reconnect.generic);
	goto unlock;

quarantine:
	woe.quarantined = true;
	dev_err(wlan, "WOE peer %u delete preparation failed: %d\n", main_peer, ret);
unlock:
	mutex_unlock(&woe_lock);
	return ret;
}

static int hsan_woe_band0_fw_deleted(const u8 *mac)
{
	struct hsan_woe_band0 *band0 = &woe.band0;
	struct hsan_woe_station *sta = &band0->station;
	u16 user_tid = HSAN_WOE_BAND0_USER * HSAN_WOE_TIDS;
	unsigned int tid;
	int ret;

	if (!band0->waiting_fw_delete || band0->fault || sta->valid || sta->tx_enabled ||
	    !ether_addr_equal(sta->mac, mac))
		return -ESTALE;
	ret = hsan_woe_band0_quiet();
	if (!ret)
		ret = hsan_pie_woe_fence(false, hsan_woe_watchdog_ready, &woe);
	if (!ret)
		ret = hsan_woe_clear_words(WOE_REUSE_LINK_TABLE, sta->main_peer * sizeof(u32), 1);
	if (!ret)
		ret = hsan_woe_clear_words(WOE_REUSE_USER_TABLE, HSAN_WOE_BAND0_USER * 4 * sizeof(u32), 4);
	for (tid = 0; !ret && tid < HSAN_WOE_TIDS; tid++)
		ret = hsan_woe_clear_words(WOE_REUSE_REORDER_TABLE, (user_tid + tid) * 4 * sizeof(u32), 4);
	if (ret) {
		WRITE_ONCE(band0->fault, true);
		return ret;
	}
	band0->retired_generation = sta->ptk_generation;
	band0->waiting_fw_delete = false;
	band0->used = false;
	return 0;
}

int hsan_woe_sta_fw_deleted(struct device *wlan, u16 main_peer, const u8 *mac)
{
	const struct hsan_woe_table *links;
	unsigned int tid, link_offset = main_peer * sizeof(u32);
	int ret = 0;

	if (!mac)
		return -EINVAL;
	mutex_lock(&woe_lock);
	if (hsan_woe_band0_peer(wlan, main_peer)) {
		ret = hsan_woe_band0_fw_deleted(mac);
		goto unlock;
	}
	if (woe.wlan != wlan || (!woe.reconnect.cookie && !woe.reconnect.generic))
		goto unlock;
	if (!woe.reconnect.waiting_fw_delete || woe.quarantined ||
	    !woe.station_used || woe.station.valid || woe.station.tx_enabled ||
	    woe.station.main_peer != main_peer || !ether_addr_equal(woe.station.mac, mac) ||
	    woe.station.ptk_generation != woe.reconnect.generation) {
		ret = -ESTALE;
		goto quarantine;
	}
	ret = hsan_woe_reconnect_quiet("reconnect-after-fw-delete");
	if (ret)
		goto quarantine;
	links = hsan_woe_pool_table(&woe.pool, WOE_REUSE_LINK_TABLE);
	if (!links || links->stride != sizeof(u32) || main_peer >= links->depth ||
	    ioread32be(links->base + link_offset) != WOE_REUSE_BLOCKED_LINK) {
		ret = -ESTALE;
		goto quarantine;
	}
	if (woe.reconnect.cookie) {
		ret = hsan_pie_woe_static_tcp_finalize(woe.reconnect.cookie,
						       hsan_woe_watchdog_ready, &woe);
		if (ret)
			goto quarantine;
	}
	ret = hsan_woe_clear_words(WOE_REUSE_LINK_TABLE, link_offset, 1);
	if (ret)
		goto quarantine;
	ret = hsan_woe_clear_words(WOE_REUSE_USER_TABLE, 0, 4);
	if (ret)
		goto quarantine;
	for (tid = 0; tid < HSAN_WOE_TIDS; tid++) {
		ret = hsan_woe_clear_words(WOE_REUSE_REORDER_TABLE, tid * 4 * sizeof(u32), 4);
		if (ret)
			goto quarantine;
	}
	ret = woe.band0.station.tx_enabled ?
		hsan_pie_woe_fence(false, hsan_woe_watchdog_ready, &woe) :
		hsan_pie_woe_rx_drained(hsan_woe_watchdog_ready, &woe);
	if (ret)
		goto quarantine;
	ret = hsan_woe_reconnect_quiet("reconnect-before-release");
	if (ret)
		goto quarantine;
	ret = hsan_woe_reconnect_discard_n2h();
	if (ret)
		goto quarantine;
	if (!woe.scheduler_online) {
		cancel_work(&woe.schedule_work);
		cancel_work(&woe.feedback_work);
	}
	synchronize_rcu();
	woe.retired_generation = woe.reconnect.generation;
	woe.reused_station = true;
	WRITE_ONCE(woe.rekey_generation, 0);
	woe.rekey_verified = false;
	dev_info(wlan, "WOE HCC DEL_STA acknowledged peer %u PTK %u cookie=%llu resources available\n",
		 main_peer, woe.retired_generation, woe.reconnect.cookie);
	woe.reconnect = (struct hsan_woe_reconnect) {};
	woe.station_used = false;
	goto unlock;

quarantine:
	woe.quarantined = true;
	dev_err(wlan, "WOE peer %u reuse quarantine after HCC DEL_STA: %d\n", main_peer, ret);
unlock:
	mutex_unlock(&woe_lock);
	return ret;
}

int hsan_woe_xmit(struct device *wlan, struct sk_buff *skb,
		   u16 main_peer, u32 ptk_generation, u8 tid)
{
	const struct hsan_woe_tx_peer band0_peer = {
		.woe_user = HSAN_WOE_BAND0_USER,
		.pfe_vap = HSAN_WOE_BAND0_VPORT,
		.band0 = true,
	};
	const struct hsan_woe_tx_peer band1_peer = {};
	const struct hsan_woe_station *sta;
	bool band0;
	int ret = -ENODEV;

	mutex_lock(&woe_lock);
	band0 = hsan_woe_band0_peer(wlan, main_peer);
	sta = band0 ? &woe.band0.station : &woe.station;
	if (woe.wlan == wlan && sta->valid && sta->tx_enabled && !woe.quarantined &&
	    (!band0 || !woe.band0.fault) && sta->main_peer == main_peer &&
	    sta->ptk_generation == ptk_generation)
		ret = hsan_pie_woe_xmit(skb, band0 ? &band0_peer : &band1_peer, tid);
	mutex_unlock(&woe_lock);
	return ret;
}

MODULE_FIRMWARE(HBMB_WOE_FIRMWARE);
