// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bitops.h>
#include <linux/debugfs.h>
#include <linux/hwmon.h>
#include <linux/i2c.h>
#include <linux/int_log.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/math64.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/of_address.h>
#include <linux/pinctrl/consumer.h>
#include <linux/seq_file.h>
#include <linux/unaligned.h>

#include "hsan-bosa.h"
#include "hsan-gpon-mac.h"
#include "hsan-gpon-serdes.h"

#define PON_NNI_MODE		0x168
#define PON_NNI_MODE_MASK	GENMASK(7, 4)
#define PON_NNI_RESET		0x1018
#define PON_RESET_MAC		(BIT(0) | BIT(1))
#define PON_RESET_SDS_RX	(BIT(10) | BIT(11))
#define PON_RESET_SDS_TX	BIT(12)
#define PON_RESET_RX_DIV	BIT(25)
#define PON_RESET_RX		(PON_RESET_MAC | PON_RESET_SDS_RX | PON_RESET_RX_DIV)
#define PON_CLOCK_SET		0x0
#define PON_CLOCK_CLEAR		0x4
#define PON_CLOCK_STATUS	0x8
#define PON_CLOCKS		(BIT(0) | BIT(28) | BIT(29))
#define PON_SDSIF_RX_POLARITY	BIT(12)

#define BOSA_A0_ADDR		0x50
#define BOSA_A2_ADDR		0x51
#define BOSA_A0_OPTIONS		0x41
#define BOSA_LOS_INVERTED	BIT(2)
#define BOSA_LOS_NORMAL		BIT(1)
#define BOSA_DIAG_TYPE		0x5c
#define BOSA_DDM_PRESENT	BIT(6)
#define BOSA_DDM_INTERNAL	BIT(5)
#define BOSA_DDM_EXTERNAL	BIT(4)
#define BOSA_RX_AVERAGE		BIT(3)
#define BOSA_CC_BASE		0x3f
#define BOSA_CC_EXT		0x5f
#define BOSA_CC_DMI		0x5f
#define BOSA_DDM_START		0x60
#define BOSA_TX_MONITOR_START	0x64
#define BOSA_STATUS		0x6e
#define BOSA_TX_DISABLE_PIN	BIT(7)
#define BOSA_SOFT_DISABLED	BIT(6)
#define BOSA_TX_FAULT		BIT(2)
#define BOSA_RX_LOS		BIT(1)
#define BOSA_DATA_NOT_READY	BIT(0)
#define BOSA_PASSWORD		0x7b
#define BOSA_PAGE_SELECT	0x7f
#define BOSA_CONTROL_PAGE	2
#define BOSA_T2_REV_CANDIDATE	0x91
#define BOSA_T2_ACCESS_PROBE	0xa0
#define BOSA_T2_RX_CONTROLS	0xb6
#define BOSA_T2_RX_CONTROLS_LEN	12
#define BOSA_T2_LEGACY_SIGNATURE	0xd1
#define BOSA_T2_ADC_TEMP	0xe8
#define BOSA_T2_ADC_RSSI	0xf0
#define BOSA_T2_ADC_VCC_RX	0xf6

enum bosa_ddm_word {
	BOSA_TEMP,
	BOSA_VCC,
	BOSA_TX_BIAS,
	BOSA_TX_POWER,
	BOSA_RX_POWER,
	BOSA_DDM_WORDS,
};

struct hsan_bosa {
	struct i2c_client *a2;
	struct i2c_client *a0;
	struct mutex page_lock;
	bool cold_adc_available;
	void __iomem *nni;
	void __iomem *clocks;
	void __iomem *sdsif;
	struct hsan_gpon_serdes serdes;
	struct hsan_gpon_mac mac;
	bool pon_rx_active;
	bool mac_configured;
	u32 new_clocks;
};

struct bosa_adc {
	u8 revision_candidate;
	u8 signature_candidate;
	u8 access_probe[2];
	u8 rx_controls[BOSA_T2_RX_CONTROLS_LEN];
	u16 temp;
	u16 vcc;
	u16 rssi;
};

struct bosa_sample {
	u8 a0[BOSA_CC_EXT + 1];
	u8 a2[BOSA_DDM_START + BOSA_DDM_WORDS * sizeof(u16)];
	u8 status;
	bool ddm_ready;
	bool a0_valid;
	bool a2_valid;
	bool internal;
	bool average;
	int a0_error;
	int a2_error;
	struct bosa_adc adc;
	int adc_error;
};

static int bosa_read(struct i2c_client *client, u8 reg, u8 *data, u16 len)
{
	struct i2c_msg msgs[] = {
		{ .addr = client->addr, .len = 1, .buf = &reg },
		{ .addr = client->addr, .flags = I2C_M_RD, .len = len,
		  .buf = data },
	};
	int ret;

	/* The write message sets only the pointer for the repeated-start read. */
	ret = i2c_transfer(client->adapter, msgs, ARRAY_SIZE(msgs));
	if (ret < 0)
		return ret;

	return ret == ARRAY_SIZE(msgs) ? 0 : -EIO;
}

static int bosa_read_status(struct i2c_client *client)
{
	u8 status;
	int ret;

	ret = bosa_read(client, BOSA_STATUS, &status, sizeof(status));
	return ret ?: status;
}

static int bosa_locked_status(struct i2c_client *client)
{
	int ret;

	ret = hsan_bosa_guard(&client->dev, false);
	if (ret)
		return ret;
	ret = bosa_read_status(client);
	if (ret < 0)
		return ret;

	return (ret & BOSA_SOFT_DISABLED) ? ret : -EIO;
}

static int bosa_check_tx_gates(struct i2c_client *client, u8 *status)
{
	u8 monitor[2 * sizeof(u16)];
	int ret;

	ret = bosa_locked_status(client);
	if (ret < 0)
		return ret;
	ret = bosa_read(client, BOSA_TX_MONITOR_START, monitor, sizeof(monitor));
	if (ret)
		return ret;
	if (get_unaligned_be32(monitor))
		return -EIO;
	ret = bosa_locked_status(client);
	if (ret < 0)
		return ret;
	*status = ret;
	return 0;
}

static int bosa_probe_tx_check(struct i2c_client *client, const char *phase)
{
	u8 status;
	int ret;

	ret = bosa_check_tx_gates(client, &status);
	if (ret)
		return dev_err_probe(&client->dev, ret, "TX gate check failed (%s)\n", phase);
	dev_info(&client->dev,
		 "TX gates %s: GPIO A[2] mux=1 input high, A2 0x6e=0x%02x, bias=0000, power=0000\n",
		 phase, status);
	return 0;
}

static int bosa_check_page(struct i2c_client *client, u8 expected)
{
	u8 actual;
	int ret;

	ret = bosa_read(client, BOSA_PAGE_SELECT, &actual, 1);
	if (ret)
		return ret;
	return actual == expected ? 0 : -EIO;
}

static int bosa_select_page(struct i2c_client *client, bool control)
{
	u8 value = control ? BOSA_CONTROL_PAGE : 0;
	int ret;

	ret = bosa_locked_status(client);
	if (ret < 0)
		return ret;
	ret = i2c_smbus_write_byte_data(client, BOSA_PAGE_SELECT, value);
	return ret ?: bosa_check_page(client, value);
}

static int bosa_password(struct i2c_client *client, const u8 (*key)[4])
{
	int byte, ret;

	ret = bosa_locked_status(client);
	if (ret < 0)
		return ret;
	for (byte = 0; byte < ARRAY_SIZE(*key); byte++) {
		ret = i2c_smbus_write_byte_data(client, BOSA_PASSWORD + byte, (*key)[byte]);
		if (ret)
			return ret;
	}
	ret = bosa_locked_status(client);
	return ret < 0 ? ret : 0;
}

static const u8 bosa_oem_key[4] = { 0x0a, 0x0d, 0x0f, 0x0d };
static const u8 bosa_por_key[4] = { 0xff, 0xff, 0xff, 0xff };
static const u8 bosa_pw0[4];

static int bosa_open_control(struct i2c_client *client, const u8 (*key)[4],
			    struct bosa_adc *adc)
{
	int ret;

	ret = bosa_password(client, key);
	if (!ret)
		ret = bosa_select_page(client, true);
	if (!ret)
		ret = bosa_read(client, BOSA_T2_ACCESS_PROBE, adc->access_probe,
				sizeof(adc->access_probe));
	if (ret)
		return ret;
	return get_unaligned_be16(adc->access_probe) == 0xffff ? -EACCES : 0;
}

static int bosa_adc_word(struct i2c_client *client, u8 reg, u16 *value)
{
	u8 data[2];
	int ret;

	ret = bosa_read(client, reg, data, sizeof(data));
	if (!ret)
		*value = get_unaligned_be16(data);
	return ret;
}

static int bosa_collect_adc(struct i2c_client *client, struct bosa_adc *adc)
{
	int ret, restore, relock, status;

	status = bosa_locked_status(client);
	if (status < 0)
		return status;
	ret = bosa_check_page(client, 0);
	if (ret)
		return ret;
	ret = bosa_open_control(client, &bosa_oem_key, adc);
	if (ret == -EACCES)
		ret = bosa_open_control(client, &bosa_por_key, adc);
	if (!ret)
		ret = bosa_read(client, BOSA_T2_REV_CANDIDATE, &adc->revision_candidate, 1);
	if (!ret)
		ret = bosa_read(client, BOSA_T2_RX_CONTROLS, adc->rx_controls,
				sizeof(adc->rx_controls));
	if (!ret)
		ret = bosa_read(client, BOSA_T2_LEGACY_SIGNATURE, &adc->signature_candidate, 1);
	if (!ret)
		ret = bosa_adc_word(client, BOSA_T2_ADC_TEMP, &adc->temp);
	if (!ret)
		ret = bosa_adc_word(client, BOSA_T2_ADC_RSSI, &adc->rssi);
	if (!ret)
		ret = bosa_adc_word(client, BOSA_T2_ADC_VCC_RX, &adc->vcc);

	restore = bosa_select_page(client, false);
	relock = bosa_password(client, &bosa_pw0);
	status = bosa_locked_status(client);
	if (restore || relock || status < 0) {
		dev_err(&client->dev,
			"table 2 cleanup failed: selector=%d PW0=%d shutdown=%d\n",
			restore, relock, status < 0 ? status : 0);
		return restore ?: relock ?: status;
	}
	return ret;
}

/* Semtech GN25L95 family ADC code layout and nominal transfer functions. */
static bool bosa_adc_temp_valid(const struct bosa_adc *adc)
{
	return !(adc->temp & 0x803f);
}

static bool bosa_adc_vcc_valid(const struct bosa_adc *adc)
{
	return !(adc->vcc & 0x007f) && adc->vcc;
}

static void __iomem *bosa_pon_map(struct device *dev, struct device_node *node,
				const char *name)
{
	struct resource res;
	int index;

	index = of_property_match_string(node, "reg-names", name);
	if (index < 0 || of_address_to_resource(node, index, &res))
		return NULL;
	return devm_ioremap(dev, res.start, resource_size(&res));
}

/* All NNI reset controls are active low, including the TX gate. */
static int bosa_pon_reset(struct hsan_bosa *bosa, u32 release)
{
	u32 before = readl(bosa->nni + PON_NNI_RESET);
	u32 mask = PON_RESET_RX | PON_RESET_SDS_TX;
	u32 after;

	writel((before & ~mask) | release, bosa->nni + PON_NNI_RESET);
	after = readl(bosa->nni + PON_NNI_RESET);
	return (after & mask) == release ? 0 : -EIO;
}

static void bosa_pon_stop(void *data)
{
	struct hsan_bosa *bosa = data;

	bosa->pon_rx_active = false;
	if (bosa->mac_configured) {
		hsan_gpon_mac_stop(&bosa->mac);
		bosa->mac_configured = false;
	}
	if (bosa_pon_reset(bosa, 0))
		dev_err(&bosa->a2->dev, "PON reset assertion did not read back\n");
	hsan_gpon_serdes_stop(&bosa->serdes);
	if (bosa->new_clocks) {
		writel(bosa->new_clocks, bosa->clocks + PON_CLOCK_CLEAR);
		readl(bosa->clocks + PON_CLOCK_STATUS);
		bosa->new_clocks = 0;
	}
}

static int bosa_pon_prepare(struct hsan_bosa *bosa)
{
	struct device *dev = &bosa->a2->dev;
	struct device_node *node __free(device_node) = NULL;
	int ret;

	if (!of_property_present(dev->of_node, "hisilicon,gpon-rx"))
		return 0;
	node = of_parse_phandle(dev->of_node, "hisilicon,gpon-rx", 0);
	if (!of_device_is_available(node) ||
	    !of_device_is_compatible(node, "hisilicon,hsan-gpon-rx"))
		return -EINVAL;

	/* The parent already required dw_wdt to be bound and observed CCVR reload. */
	ret = hsan_bosa_guard(dev, false);
	if (ret)
		return ret;
	bosa->nni = bosa_pon_map(dev, node, "nni-crg");
	if (!bosa->nni)
		return -ENOMEM;

	/* U-Boot can leave these resets released. Assert them before any RX setup. */
	ret = bosa_pon_reset(bosa, 0);
	if (ret)
		return dev_err_probe(dev, ret, "initial PON reset assertion failed\n");
	bosa->clocks = bosa_pon_map(dev, node, "nni-clock");
	bosa->sdsif = bosa_pon_map(dev, node, "sdsif");
	if (!bosa->clocks || !bosa->sdsif)
		return -ENOMEM;
	ret = hsan_gpon_serdes_map(dev, node, &bosa->serdes);
	if (ret)
		return ret;
	ret = hsan_gpon_mac_map(dev, node, &bosa->mac);
	if (ret)
		return ret;
	return devm_add_action_or_reset(dev, bosa_pon_stop, bosa);
}

static int bosa_pon_gates(struct hsan_bosa *bosa, const char *phase)
{
	u32 reset = readl(bosa->nni + PON_NNI_RESET);
	u8 status = 0;
	int ret;

	ret = bosa_check_tx_gates(bosa->a2, &status);
	if (ret || status != BOSA_SOFT_DISABLED || (reset & PON_RESET_SDS_TX))
		return dev_err_probe(&bosa->a2->dev, ret ?: -EIO,
				     "PON TX gate %s failed: A2=0x%02x NNI=0x%08x\n",
				     phase ?: "runtime", status, reset);
	if (phase)
		dev_info(&bosa->a2->dev,
			 "PON TX gates %s: GPIO A[2] mux=1 input high, A2 0x6e=0x%02x, bias=0000, power=0000, NNI reset=0x%08x sds_tx=asserted\n",
			 phase, status, reset);
	return 0;
}

static int bosa_pon_start(struct hsan_bosa *bosa)
{
	struct pinctrl *pins;
	u32 clocks, mode, polarity;
	int ret;

	ret = bosa_pon_gates(bosa, "pre");
	if (ret)
		return ret;
	/* A[0] and A[3] carry SD on HBMB. A[2] remains a GPIO input. */
	pins = devm_pinctrl_get_select(&bosa->a2->dev, "pon-rx");
	if (IS_ERR(pins))
		return PTR_ERR(pins);
	mode = readl(bosa->nni + PON_NNI_MODE);
	writel(mode & ~PON_NNI_MODE_MASK, bosa->nni + PON_NNI_MODE);
	if (readl(bosa->nni + PON_NNI_MODE) & PON_NNI_MODE_MASK)
		return -EIO;

	bosa->new_clocks = PON_CLOCKS & ~readl(bosa->clocks + PON_CLOCK_STATUS);
	writel(PON_CLOCKS, bosa->clocks + PON_CLOCK_SET);
	ret = readl_poll_timeout(bosa->clocks + PON_CLOCK_STATUS, clocks,
				 (clocks & PON_CLOCKS) == PON_CLOCKS, 10, 1000);
	if (ret)
		return ret;
	ret = bosa_pon_gates(bosa, "mid");
	if (ret)
		return ret;

	ret = hsan_gpon_serdes_start(&bosa->serdes);
	if (ret)
		return ret;
	ret = bosa_pon_gates(bosa, "after SerDes");
	if (ret)
		return ret;

	ret = bosa_pon_reset(bosa, PON_RESET_MAC | PON_RESET_SDS_RX);
	if (ret)
		return ret;
	udelay(10);
	ret = bosa_pon_reset(bosa, PON_RESET_RX);
	if (ret)
		return ret;
	polarity = readl(bosa->sdsif);
	writel(polarity & ~PON_SDSIF_RX_POLARITY, bosa->sdsif);
	if (readl(bosa->sdsif) & PON_SDSIF_RX_POLARITY)
		return -EIO;

	ret = bosa_pon_gates(bosa, "before MAC");
	if (ret)
		return ret;
	bosa->mac_configured = true;
	ret = hsan_gpon_mac_configure(&bosa->mac);
	if (ret)
		return ret;
	ret = bosa_pon_gates(bosa, "before IRQ");
	if (ret)
		return ret;
	ret = hsan_gpon_mac_start(&bosa->mac);
	if (ret)
		return ret;
	ret = bosa_pon_gates(bosa, "post");
	if (ret)
		return ret;
	bosa->pon_rx_active = true;
	dev_info(&bosa->a2->dev, "GPON RX active at 2.48832 Gb/s\n");
	return 0;
}

static int bosa_adc_temp_mc(const struct bosa_adc *adc)
{
	return (int)DIV_ROUND_CLOSEST_ULL((u64)adc->temp * 192300, 32768) - 53700;
}

static unsigned int bosa_adc_vcc_uv(const struct bosa_adc *adc)
{
	return DIV_ROUND_CLOSEST_ULL((u64)adc->vcc * 4000000, 65536);
}

static u8 bosa_checksum(const u8 *data, size_t len)
{
	u8 sum = 0;
	size_t i;

	for (i = 0; i < len; i++)
		sum += data[i];
	return sum;
}

static int bosa_collect(struct hsan_bosa *bosa, struct bosa_sample *sample)
{
	u8 mode;
	int status;

	guard(mutex)(&bosa->page_lock);
	status = bosa_locked_status(bosa->a2);
	if (status < 0)
		return status;
	sample->ddm_ready = !(status & BOSA_DATA_NOT_READY);
	sample->a2_error = bosa_read(bosa->a2, 0, sample->a2,
				    sample->ddm_ready ? sizeof(sample->a2) : BOSA_DDM_START);
	sample->a0_error = bosa_read(bosa->a0, 0, sample->a0, sizeof(sample->a0));
	sample->adc_error = bosa->cold_adc_available ? bosa_collect_adc(bosa->a2, &sample->adc)
						   : -ENODATA;
	status = bosa_locked_status(bosa->a2);
	if (status < 0)
		return status;
	sample->status = status;
	sample->ddm_ready &= !(status & BOSA_DATA_NOT_READY);
	sample->a0_valid = !sample->a0_error && sample->a0[0] && sample->a0[0] != 0xff &&
		bosa_checksum(sample->a0, BOSA_CC_BASE) == sample->a0[BOSA_CC_BASE] &&
		bosa_checksum(sample->a0 + BOSA_CC_BASE + 1,
			      BOSA_CC_EXT - BOSA_CC_BASE - 1) == sample->a0[BOSA_CC_EXT];
	sample->a2_valid = !sample->a2_error &&
		bosa_checksum(sample->a2, BOSA_CC_DMI) == sample->a2[BOSA_CC_DMI];
	if (sample->a0_valid) {
		mode = sample->a0[BOSA_DIAG_TYPE];
		sample->internal = (mode & (BOSA_DDM_PRESENT | BOSA_DDM_INTERNAL |
					    BOSA_DDM_EXTERNAL)) ==
				   (BOSA_DDM_PRESENT | BOSA_DDM_INTERNAL);
		sample->average = sample->internal && (mode & BOSA_RX_AVERAGE);
	}
	return 0;
}

static u16 bosa_word(const struct bosa_sample *sample, enum bosa_ddm_word word)
{
	return get_unaligned_be16(sample->a2 + BOSA_DDM_START + word * sizeof(u16));
}

static void bosa_print_power(struct seq_file *s, const char *name, u16 raw)
{
	seq_printf(s, "%s_power_nanowatts=%u\n", name, raw * 100U);
	if (raw)
		seq_printf(s, "%s_power_millidbm=%lld\n", name,
			   div_s64(((s64)intlog10(raw) - (4LL << 24)) * 10000,
				   BIT(24)));
	else
		seq_printf(s, "%s_power_millidbm=below_floor\n", name);
}

static void bosa_print_adc(struct seq_file *s, const struct bosa_sample *sample)
{
	const struct bosa_adc *adc = &sample->adc;
	u8 bb = adc->rx_controls[0xbb - BOSA_T2_RX_CONTROLS];
	bool sd = sample->status & BOSA_RX_LOS;

	if (sample->adc_error) {
		seq_printf(s, "table2_adc_error=%d\n", sample->adc_error);
		return;
	}
	seq_printf(s, "table2_revision_candidate=0x%02x\ntable2_access_probe=%2phN\n",
		   adc->revision_candidate, adc->access_probe);
	seq_printf(s, "table2_d1_candidate=0x%02x\n", adc->signature_candidate);
	seq_printf(s, "table2_b6_c1=%12phN\ntemperature_adc=0x%04x\nvcc_rx_adc=0x%04x\n"
		   "rx_rssi_adc=0x%04x\n",
		   adc->rx_controls, adc->temp, adc->vcc, adc->rssi);
	seq_puts(s, "adc_scaling=gn25l95_family_nominal\n");
	if (bosa_adc_temp_valid(adc))
		seq_printf(s, "temperature_adc_millicelsius=%d\n", bosa_adc_temp_mc(adc));
	if (bosa_adc_vcc_valid(adc))
		seq_printf(s, "vcc_rx_adc_microvolts=%u\n", bosa_adc_vcc_uv(adc));
	seq_printf(s, "rx_sd_raw=%u\nlos_board_active_low=%u\n", sd, !sd);
	if (!sample->a0_error && bb == 0x89 &&
	    (sample->a0[BOSA_A0_OPTIONS] & (BOSA_LOS_INVERTED | BOSA_LOS_NORMAL)) ==
	    BOSA_LOS_INVERTED && !sample->a0_valid)
		seq_printf(s, "los=%u\nlos_source=hbmb_fac_matching_bb_and_a0_polarity\n", !sd);
}

static int bosa_ddm_show(struct seq_file *s, void *unused)
{
	struct hsan_bosa *bosa = s->private;
	struct bosa_sample sample = {};
	u16 bias, tx, rx, vcc;
	int ret;
	u8 los;
	s16 temp;

	ret = bosa_collect(bosa, &sample);
	if (ret)
		return ret;

	seq_puts(s, "board_optic_profile=GN25L95D\nsilicon_id=unavailable\n");
	seq_printf(s, "gpio_a2_mux=1\ngpio_a2_direction=input\ngpio_a2_level=1\n"
		   "soft_tx_disable=1\na2_status=0x%02x\n",
		   sample.status);
	seq_printf(s, "tx_disable_pin_raw=%u\nrx_los_pin_raw=%u\ntx_fault_pin_raw=%u\n",
		   !!(sample.status & BOSA_TX_DISABLE_PIN),
		   !!(sample.status & BOSA_RX_LOS), !!(sample.status & BOSA_TX_FAULT));
	seq_printf(s, "ddm_ready=%u\n", sample.ddm_ready);
	bosa_print_adc(s, &sample);
	if (sample.a0_error) {
		seq_printf(s, "a0_error=%d\n", sample.a0_error);
	} else {
		seq_printf(s, "module_identifier=0x%02x\na0_checksum_valid=%u\n"
			   "a0_diagnostic_type=0x%02x\na0_vendor_oui=%3phN\n",
			   sample.a0[0], sample.a0_valid, sample.a0[BOSA_DIAG_TYPE],
			   sample.a0 + 0x25);
		los = sample.a0[BOSA_A0_OPTIONS] & (BOSA_LOS_INVERTED | BOSA_LOS_NORMAL);
		if (sample.a0_valid && hweight8(los) == 1)
			seq_printf(s, "los=%u\nlos_source=a2_pin_with_a0_polarity\n",
				   !!(sample.status & BOSA_RX_LOS) ^ (los == BOSA_LOS_INVERTED));
	}
	if (sample.a2_error) {
		seq_printf(s, "a2_calibration_error=%d\n", sample.a2_error);
		if (sample.ddm_ready)
			seq_printf(s, "ddm_error=%d\n", sample.a2_error);
		return 0;
	}
	seq_printf(s, "a2_cc_dmi=0x%02x\na2_cc_dmi_valid=%u\n",
		   sample.a2[BOSA_CC_DMI], sample.a2_valid);
	if (!sample.ddm_ready)
		return 0;

	temp = bosa_word(&sample, BOSA_TEMP);
	vcc = bosa_word(&sample, BOSA_VCC);
	bias = bosa_word(&sample, BOSA_TX_BIAS);
	tx = bosa_word(&sample, BOSA_TX_POWER);
	rx = bosa_word(&sample, BOSA_RX_POWER);
	seq_printf(s, "raw_ddm=%04x %04x %04x %04x %04x\n",
		   (u16)temp, vcc, bias, tx, rx);
	if (!bias && !tx)
		seq_puts(s, "tx_bias_zero_code=1\ntx_power_zero_code=1\n");
	if (!sample.internal || !sample.a2_valid) {
		seq_puts(s, "conversion=unverified_calibration\n");
		return 0;
	}

	seq_printf(s, "temperature_millicelsius=%d\nvcc_microvolts=%u\ntx_bias_microamps=%u\n",
		   DIV_ROUND_CLOSEST((int)temp * 1000, 256), vcc * 100U, bias * 2U);
	bosa_print_power(s, "tx", tx);
	if (sample.average)
		bosa_print_power(s, "rx", rx);
	else
		seq_puts(s, "rx_power_millidbm=not_average_power\n");
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(bosa_ddm);

static int bosa_show_tx_gates(struct seq_file *s, struct hsan_bosa *bosa)
{
	u8 status;
	int ret;

	if (bosa->nni) {
		ret = bosa_pon_gates(bosa, NULL);
		if (ret) {
			if (bosa->pon_rx_active)
				bosa_pon_stop(bosa);
			return ret;
		}
		status = BOSA_SOFT_DISABLED;
		seq_puts(s, "sds_tx_reset=1\n");
	} else {
		ret = bosa_check_tx_gates(bosa->a2, &status);
	}
	if (ret)
		return ret;

	seq_printf(s, "gpio_a2_mux=1\ngpio_a2_direction=input\ngpio_a2_level=1\n"
		   "tx_bias_raw=0x0000\ntx_power_raw=0x0000\nsoft_tx_disable=1\n"
		   "a2_status=0x%02x\n", status);
	return 0;
}

static int bosa_tx_gates_show(struct seq_file *s, void *unused)
{
	struct hsan_bosa *bosa = s->private;

	guard(mutex)(&bosa->page_lock);
	return bosa_show_tx_gates(s, bosa);
}
DEFINE_SHOW_ATTRIBUTE(bosa_tx_gates);

static int bosa_gpon_rx_show(struct seq_file *s, void *unused)
{
	struct hsan_bosa *bosa = s->private;
	int ret;

	guard(mutex)(&bosa->page_lock);
	ret = bosa_show_tx_gates(s, bosa);
	if (ret)
		return ret;
	seq_printf(s, "pon_rx_active=%u\nnni_reset=0x%08x\nnni_clock=0x%08x\n"
		   "nni_mode=0x%08x\n",
		   bosa->pon_rx_active, readl(bosa->nni + PON_NNI_RESET),
		   readl(bosa->clocks + PON_CLOCK_STATUS),
		   readl(bosa->nni + PON_NNI_MODE));
	if (bosa->pon_rx_active) {
		hsan_gpon_serdes_show(s, &bosa->serdes);
		hsan_gpon_mac_show(s, &bosa->mac);
	}
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(bosa_gpon_rx);

static int bosa_dump(struct seq_file *s, struct i2c_client *client)
{
	struct hsan_bosa *bosa = s->private;
	u8 data[256];
	int status, ret, offset;

	guard(mutex)(&bosa->page_lock);
	status = bosa_locked_status(bosa->a2);
	if (status < 0)
		return status;

	/* Diagnostic snapshots restore page 0 under the same lock. */
	ret = bosa_read(client, 0, data, 128);
	if (ret)
		return ret;
	ret = bosa_read(client, 128, data + 128, 128);
	if (ret)
		return ret;
	if (client == bosa->a2 && !(data[BOSA_STATUS] & BOSA_SOFT_DISABLED))
		return -EIO;
	status = bosa_locked_status(bosa->a2);
	if (status < 0)
		return status;

	for (offset = 0; offset < sizeof(data); offset += 16)
		seq_printf(s, "%02x: %16ph\n", offset, data + offset);
	return 0;
}

static int bosa_a0_show(struct seq_file *s, void *unused)
{
	struct hsan_bosa *bosa = s->private;

	return bosa_dump(s, bosa->a0);
}
DEFINE_SHOW_ATTRIBUTE(bosa_a0);

static int bosa_a2_show(struct seq_file *s, void *unused)
{
	struct hsan_bosa *bosa = s->private;

	return bosa_dump(s, bosa->a2);
}
DEFINE_SHOW_ATTRIBUTE(bosa_a2);

static umode_t bosa_hwmon_visible(const void *data, enum hwmon_sensor_types type,
				 u32 attr, int channel)
{
	return 0444;
}

static int bosa_hwmon_read(struct device *dev, enum hwmon_sensor_types type,
			  u32 attr, int channel, long *value)
{
	struct hsan_bosa *bosa = dev_get_drvdata(dev);
	struct bosa_sample sample = {};
	int ret;

	ret = bosa_collect(bosa, &sample);
	if (ret)
		return ret;
	if (!sample.adc_error && type == hwmon_temp && bosa_adc_temp_valid(&sample.adc)) {
		*value = bosa_adc_temp_mc(&sample.adc);
		return 0;
	}
	if (!sample.adc_error && type == hwmon_in && bosa_adc_vcc_valid(&sample.adc)) {
		*value = DIV_ROUND_CLOSEST(bosa_adc_vcc_uv(&sample.adc), 1000);
		return 0;
	}
	if (!sample.a2_error && sample.ddm_ready &&
	    ((type == hwmon_curr && !bosa_word(&sample, BOSA_TX_BIAS)) ||
	     (type == hwmon_power && !channel && !bosa_word(&sample, BOSA_TX_POWER)))) {
		*value = 0;
		return 0;
	}
	if (sample.a2_error || sample.a0_error)
		return sample.a2_error ?: sample.a0_error;
	if (!sample.ddm_ready || !sample.internal || !sample.a2_valid)
		return -ENODATA;

	switch (type) {
	case hwmon_temp:
		*value = DIV_ROUND_CLOSEST((int)(s16)bosa_word(&sample, BOSA_TEMP) * 1000, 256);
		return 0;
	case hwmon_in:
		*value = DIV_ROUND_CLOSEST(bosa_word(&sample, BOSA_VCC), 10);
		return 0;
	case hwmon_curr:
		*value = DIV_ROUND_CLOSEST(bosa_word(&sample, BOSA_TX_BIAS), 500);
		return 0;
	case hwmon_power:
		if (channel && !sample.average)
			return -ENODATA;
		*value = DIV_ROUND_CLOSEST(bosa_word(&sample,
					channel ? BOSA_RX_POWER : BOSA_TX_POWER), 10);
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

static const struct hwmon_ops bosa_hwmon_ops = {
	.is_visible = bosa_hwmon_visible,
	.read = bosa_hwmon_read,
};

static const struct hwmon_channel_info * const bosa_hwmon_channels[] = {
	HWMON_CHANNEL_INFO(temp, HWMON_T_INPUT),
	HWMON_CHANNEL_INFO(in, HWMON_I_INPUT),
	HWMON_CHANNEL_INFO(curr, HWMON_C_INPUT),
	HWMON_CHANNEL_INFO(power, HWMON_P_INPUT, HWMON_P_INPUT),
	NULL,
};

static const struct hwmon_chip_info bosa_hwmon_chip = {
	.ops = &bosa_hwmon_ops,
	.info = bosa_hwmon_channels,
};

static void bosa_remove_debugfs(void *entry)
{
	debugfs_remove(entry);
}

static int bosa_add_file(struct hsan_bosa *bosa, const char *suffix,
			 const struct file_operations *ops)
{
	struct device *dev = &bosa->a2->dev;
	struct dentry *entry;
	char name[32];

	snprintf(name, sizeof(name), "%s%s", dev_name(dev), suffix);
	entry = debugfs_create_file(name, 0444, NULL, bosa, ops);
	if (IS_ERR(entry))
		return PTR_ERR(entry);
	return devm_add_action_or_reset(dev, bosa_remove_debugfs, entry);
}

static void bosa_unregister_a0(void *client)
{
	i2c_unregister_device(client);
}

static int hsan_bosa_probe(struct i2c_client *client)
{
	struct device *dev = &client->dev;
	struct hsan_bosa *bosa;
	struct device *hwmon;
	struct bosa_adc adc = {};
	int ret;

	if (client->addr != BOSA_A2_ADDR ||
	    !i2c_check_functionality(client->adapter, I2C_FUNC_I2C))
		return -EOPNOTSUPP;
	bosa = devm_kzalloc(dev, sizeof(*bosa), GFP_KERNEL);
	if (!bosa)
		return -ENOMEM;
	bosa->a2 = client;
	mutex_init(&bosa->page_lock);
	ret = bosa_pon_prepare(bosa);
	if (ret)
		return dev_err_probe(dev, ret, "PON resource preparation failed\n");
	ret = bosa_probe_tx_check(client, "before DDM");
	if (ret)
		return ret;
	ret = bosa_collect_adc(client, &adc);
	if (ret)
		dev_warn(dev, "table 2 cold ADC unavailable: %d\n", ret);
	else {
		bosa->cold_adc_available = true;
		dev_info(dev,
			 "table 2 restored to page 0/PW0, GPIO A[2] input high, soft TX_DISABLE=1, revision candidate=%#04x\n",
			 adc.revision_candidate);
	}
	ret = bosa_probe_tx_check(client, "after table 2");
	if (ret)
		return ret;
	bosa->a0 = i2c_new_ancillary_device(client, "a0", BOSA_A0_ADDR);
	if (IS_ERR(bosa->a0))
		return dev_err_probe(dev, PTR_ERR(bosa->a0), "A0 client unavailable\n");
	ret = devm_add_action_or_reset(dev, bosa_unregister_a0, bosa->a0);
	if (ret)
		return ret;
	if (bosa->a0->addr != BOSA_A0_ADDR)
		return -EINVAL;
	ret = bosa_probe_tx_check(client, "before publishing telemetry");
	if (ret)
		return ret;
	if (bosa->nni) {
		if (!bosa->cold_adc_available || adc.rssi != 0x0001)
			return dev_err_probe(dev, -EIO,
					     "PON no-light check failed (RSSI=0x%04x)\n",
					     adc.rssi);
		ret = bosa_pon_start(bosa);
		if (ret)
			return dev_err_probe(dev, ret, "PON RX initialization failed\n");
	}

	ret = bosa_add_file(bosa, "", &bosa_ddm_fops);
	if (!ret)
		ret = bosa_add_file(bosa, "-a0", &bosa_a0_fops);
	if (!ret)
		ret = bosa_add_file(bosa, "-a2", &bosa_a2_fops);
	if (!ret)
		ret = bosa_add_file(bosa, "-tx-gates", &bosa_tx_gates_fops);
	if (!ret && bosa->nni)
		ret = bosa_add_file(bosa, "-gpon-rx", &bosa_gpon_rx_fops);
	if (ret)
		return dev_err_probe(dev, ret, "debugfs registration failed\n");

	hwmon = devm_hwmon_device_register_with_info(dev, "gn25l95d", bosa,
						   &bosa_hwmon_chip, NULL);
	if (IS_ERR(hwmon))
		return dev_err_probe(dev, PTR_ERR(hwmon), "hwmon registration failed\n");
	i2c_set_clientdata(client, bosa);
	return 0;
}

static void hsan_bosa_shutdown(struct i2c_client *client)
{
	struct hsan_bosa *bosa = i2c_get_clientdata(client);

	if (!bosa || !bosa->nni)
		return;
	guard(mutex)(&bosa->page_lock);
	bosa_pon_stop(bosa);
}

static const struct of_device_id hsan_bosa_of_match[] = {
	{ .compatible = "hisilicon,tiangong1-gn25l95d-monitor" },
	{ }
};

static struct i2c_driver hsan_bosa_driver = {
	.driver = {
		.name = "hsan-bosa-ro",
		.of_match_table = hsan_bosa_of_match,
		.suppress_bind_attrs = true,
	},
	.probe = hsan_bosa_probe,
	.shutdown = hsan_bosa_shutdown,
};
builtin_i2c_driver(hsan_bosa_driver);
