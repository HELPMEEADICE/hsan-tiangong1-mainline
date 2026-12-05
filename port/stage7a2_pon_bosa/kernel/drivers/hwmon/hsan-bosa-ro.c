// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bitops.h>
#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/gpio/consumer.h>
#include <linux/i2c.h>
#include <linux/int_log.h>
#include <linux/math64.h>
#include <linux/of.h>
#include <linux/pinctrl/consumer.h>
#include <linux/seq_file.h>
#include <linux/unaligned.h>

#define BOSA_A0_ADDR		0x50
#define BOSA_A2_ADDR		0x51
#define BOSA_DIAG_TYPE		0x5c
#define BOSA_DDM_START		0x60
#define BOSA_STATUS		0x6e
#define BOSA_TX_DISABLE_PIN	BIT(7)
#define BOSA_SOFT_DISABLED	BIT(6)
#define BOSA_TX_FAULT		BIT(2)
#define BOSA_RX_LOS		BIT(1)
#define BOSA_DATA_NOT_READY	BIT(0)

struct hsan_bosa {
	struct i2c_client *a2;
	struct i2c_client *a0;
	struct gpio_desc *tx_off;
	struct gpio_desc *power;
};

static int bosa_read(struct i2c_client *client, u8 reg, u8 *data, u16 len)
{
	struct i2c_msg msgs[] = {
		{ .addr = client->addr, .len = 1, .buf = &reg },
		{ .addr = client->addr, .flags = I2C_M_RD, .len = len,
		  .buf = data },
	};
	int ret;

	/* Only the register pointer precedes the repeated-start read. */
	ret = i2c_transfer(client->adapter, msgs, ARRAY_SIZE(msgs));
	if (ret < 0)
		return ret;

	return ret == ARRAY_SIZE(msgs) ? 0 : -EIO;
}

static int bosa_status(struct hsan_bosa *bosa)
{
	u8 status;
	int ret;

	ret = gpiod_get_direction(bosa->tx_off);
	if (ret)
		return ret < 0 ? ret : -EIO;
	ret = gpiod_get_value_cansleep(bosa->tx_off);
	if (ret <= 0)
		return ret ?: -EIO;
	ret = gpiod_get_value_cansleep(bosa->power);
	if (ret <= 0)
		return ret ?: -EIO;

	ret = bosa_read(bosa->a2, BOSA_STATUS, &status, 1);
	return ret ?: status;
}

static int bosa_assert_soft_off(struct hsan_bosa *bosa)
{
	u8 command[] = { BOSA_STATUS, 0 };
	int status, ret;

	status = bosa_status(bosa);
	if (status < 0 || (status & BOSA_SOFT_DISABLED))
		return status;

	/* Preserve the neighbouring writable status bits. Never select a page. */
	command[1] = status | BOSA_SOFT_DISABLED;
	ret = i2c_master_send(bosa->a2, command, sizeof(command));
	if (ret != sizeof(command))
		return ret < 0 ? ret : -EIO;

	/* The family data sheet allows 100 ms for the disable to take effect. */
	msleep(100);
	status = bosa_status(bosa);
	if (status < 0)
		return status;
	return (status & BOSA_SOFT_DISABLED) ? status : -EIO;
}

static u8 bosa_checksum(const u8 *data, size_t len)
{
	u8 sum = 0;
	size_t i;

	for (i = 0; i < len; i++)
		sum += data[i];
	return sum;
}

static int bosa_ddm_show(struct seq_file *s, void *unused)
{
	struct hsan_bosa *bosa = s->private;
	u8 ddm[10], a0[96], a2_cal[96];
	u16 bias, tx, rx, vcc;
	bool a0_valid, internal, average, a2_cal_valid;
	int status, tx_raw, ret, a0_ret, a2_cal_ret;
	s16 temp;

	status = bosa_status(bosa);
	if (status < 0)
		return status;
	if (!(status & BOSA_SOFT_DISABLED))
		return -EIO;
	tx_raw = gpiod_get_raw_value_cansleep(bosa->tx_off);
	if (tx_raw < 0)
		return tx_raw;

	seq_puts(s, "board_optic_profile=GN25L95D\nsilicon_id=unavailable\n");
	seq_printf(s, "gpio_tx_off_raw=%d\nsoft_tx_disable=1\na2_status=0x%02x\n",
		   tx_raw, status);
	seq_printf(s, "tx_disable_pin_raw=%u\nrx_los_pin_raw=%u\ntx_fault_pin_raw=%u\n",
		   !!(status & BOSA_TX_DISABLE_PIN), !!(status & BOSA_RX_LOS),
		   !!(status & BOSA_TX_FAULT));
	if (status & BOSA_DATA_NOT_READY) {
		seq_puts(s, "ddm_ready=0\n");
		return 0;
	}
	seq_puts(s, "ddm_ready=1\n");
	ret = bosa_read(bosa->a2, BOSA_DDM_START, ddm, sizeof(ddm));
	if (ret) {
		seq_printf(s, "ddm_error=%d\n", ret);
		return 0;
	}
	a0_ret = bosa->a0 ? bosa_read(bosa->a0, 0, a0, sizeof(a0)) : -ENODEV;
	a2_cal_ret = bosa_read(bosa->a2, 0, a2_cal, sizeof(a2_cal));
	temp = get_unaligned_be16(ddm);
	vcc = get_unaligned_be16(ddm + 2);
	bias = get_unaligned_be16(ddm + 4);
	tx = get_unaligned_be16(ddm + 6);
	rx = get_unaligned_be16(ddm + 8);
	a0_valid = !a0_ret && a0[0] && a0[0] != 0xff &&
		   bosa_checksum(a0, 63) == a0[63] &&
		   bosa_checksum(a0 + 64, 31) == a0[95];
	a2_cal_valid = !a2_cal_ret && bosa_checksum(a2_cal, 95) == a2_cal[95];
	internal = a0_valid &&
		   (a0[BOSA_DIAG_TYPE] & (BIT(6) | BIT(5) | BIT(4))) ==
		   (BIT(6) | BIT(5));
	average = internal && (a0[BOSA_DIAG_TYPE] & BIT(3));

	if (a0_ret)
		seq_printf(s, "a0_error=%d\n", a0_ret);
	else
		seq_printf(s, "module_identifier=0x%02x\na0_checksum_valid=%u\n"
			   "a0_diagnostic_type=0x%02x\n", a0[0], a0_valid,
			   a0[BOSA_DIAG_TYPE]);
	if (a0_valid && hweight8(a0[0x41] & (BIT(2) | BIT(1))) == 1)
		seq_printf(s, "los=%u\nlos_source=a2_pin_with_a0_polarity\n",
			   !!(status & BOSA_RX_LOS) ^ !!(a0[0x41] & BIT(2)));
	if (a2_cal_ret)
		seq_printf(s, "a2_calibration_error=%d\n", a2_cal_ret);
	else
		seq_printf(s, "a2_cc_dmi=0x%02x\na2_cc_dmi_valid=%u\n",
			   a2_cal[95], a2_cal_valid);
	seq_printf(s, "raw_ddm=%04x %04x %04x %04x %04x\n",
		   (u16)temp, vcc, bias, tx, rx);
	if (!internal || !a2_cal_valid) {
		seq_puts(s, "conversion=unverified_calibration\n");
		return 0;
	}

	seq_printf(s, "temperature_millicelsius=%d\nvcc_microvolts=%u\n",
		   DIV_ROUND_CLOSEST((int)temp * 1000, 256), vcc * 100U);
	seq_printf(s, "tx_bias_microamps=%u\ntx_power_nanowatts=%u\n",
		   bias * 2U, tx * 100U);
	if (!average) {
		seq_puts(s, "rx_power_millidbm=not_average_power\n");
		return 0;
	}

	seq_printf(s, "rx_power_nanowatts=%u\n", rx * 100U);
	if (rx)
		seq_printf(s, "rx_power_millidbm=%lld\n",
			   div_s64(((s64)intlog10(rx) - (4LL << 24)) * 10000,
				   BIT(24)));
	else
		seq_puts(s, "rx_power_millidbm=below_floor\n");
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(bosa_ddm);

static int bosa_dump(struct seq_file *s, struct i2c_client *client)
{
	struct hsan_bosa *bosa = s->private;
	u8 data[128];
	int status, ret, offset;

	status = bosa_status(bosa);
	if (status < 0)
		return status;
	if (!(status & BOSA_SOFT_DISABLED))
		return -EIO;

	/* Read both halves independently. A2 upper is the current page only. */
	for (offset = 0; offset < 256; offset += sizeof(data)) {
		ret = bosa_read(client, offset, data, sizeof(data));
		if (ret)
			return ret;
		for (int i = 0; i < sizeof(data); i += 16)
			seq_printf(s, "%02x: %16ph\n", offset + i, data + i);
	}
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

static int hsan_bosa_probe(struct i2c_client *client)
{
	struct device *dev = &client->dev;
	struct gpio_desc *tx_off;
	struct pinctrl_state *pins;
	struct pinctrl *pinctrl;
	struct hsan_bosa *bosa;
	int status, ret;

	tx_off = devm_gpiod_get(dev, "tx-off", GPIOD_OUT_HIGH);
	if (IS_ERR(tx_off))
		return dev_err_probe(dev, PTR_ERR(tx_off), "A[2] burst gate unavailable\n");

	/* Keep ownership of the asserted line even if diagnostics fail. */
	pinctrl = devm_pinctrl_get(dev);
	if (IS_ERR(pinctrl)) {
		ret = PTR_ERR(pinctrl);
		goto locked_error;
	}
	pins = pinctrl_lookup_state(pinctrl, "optical-lock");
	if (IS_ERR(pins)) {
		ret = PTR_ERR(pins);
		goto locked_error;
	}
	ret = pinctrl_select_state(pinctrl, pins);
	if (ret)
		goto locked_error;

	bosa = devm_kzalloc(dev, sizeof(*bosa), GFP_KERNEL);
	if (!bosa) {
		ret = -ENOMEM;
		goto locked_error;
	}
	bosa->tx_off = tx_off;
	bosa->a2 = client;
	if (client->addr != BOSA_A2_ADDR ||
	    !i2c_check_functionality(client->adapter, I2C_FUNC_I2C)) {
		ret = -EOPNOTSUPP;
		goto locked_error;
	}

	bosa->power = devm_gpiod_get(dev, "bob-power", GPIOD_ASIS);
	if (IS_ERR(bosa->power)) {
		ret = PTR_ERR(bosa->power);
		goto locked_error;
	}
	/* Preserve the bootloader's supply state. Confirm the active-low level. */
	status = bosa_assert_soft_off(bosa);
	if (status < 0) {
		ret = status;
		goto locked_error;
	}
	dev_info(dev, "TX locks verified: GPIO A[2] burst gate off; A2 0x6e=0x%02x\n",
		 status);

	bosa->a0 = devm_i2c_new_dummy_device(dev, client->adapter, BOSA_A0_ADDR);
	if (IS_ERR(bosa->a0)) {
		dev_warn(dev, "A0 metadata unavailable: %ld\n", PTR_ERR(bosa->a0));
		bosa->a0 = NULL;
	}

	ret = bosa_add_file(bosa, "", &bosa_ddm_fops);
	if (!ret && bosa->a0)
		ret = bosa_add_file(bosa, "-a0", &bosa_a0_fops);
	if (!ret)
		ret = bosa_add_file(bosa, "-a2", &bosa_a2_fops);
	if (!ret)
		return 0;

locked_error:
	dev_err(dev, "Optical diagnostics incomplete, retaining the A[2] GPIO: %d\n",
		ret);
	return 0;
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
};
builtin_i2c_driver(hsan_bosa_driver);
