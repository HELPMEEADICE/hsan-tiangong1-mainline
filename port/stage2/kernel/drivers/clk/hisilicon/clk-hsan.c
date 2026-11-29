// SPDX-License-Identifier: GPL-2.0-only
#include <dt-bindings/clock/hisilicon,hsan-crg.h>
#include <dt-bindings/reset/hisilicon,hsan-crg.h>

#include <linux/clk-provider.h>
#include <linux/delay.h>
#include <linux/io.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/reboot.h>
#include <linux/reset-controller.h>
#include <linux/slab.h>
#include <linux/spinlock.h>

#define HSAN_RESTART_REG		0x27c
#define HSAN_RESTART_KEY0	0x51162100
#define HSAN_RESTART_KEY1	0xaee9deff

enum hsan_crg_bank {
	HSAN_PERI,
	HSAN_ITF,
	HSAN_FASTIO_N,
	HSAN_GLOBAL,
};

struct hsan_crg {
	void __iomem *base[4];
	spinlock_t lock;
	struct reset_controller_dev rcdev;
};

struct hsan_clock {
	const char *name;
	const char *parent;
	enum hsan_crg_bank bank;
	u16 offset;
	u8 bit;
};

static const struct hsan_clock hsan_clocks[] = {
	[HSAN_CLK_WDT_PCLK] = { "hsan-wdt-pclk", "ref50m", HSAN_PERI, 0x230, 1 },
	[HSAN_CLK_NFC] = { "hsan-nfc", "apb", HSAN_PERI, 0x218, 0 },
	[HSAN_CLK_SFC] = { "hsan-sfc", "apb", HSAN_PERI, 0x218, 1 },
	[HSAN_CLK_PIE] = { "hsan-pie", "ref50m", HSAN_PERI, 0x254, 0 },
	[HSAN_CLK_GEMAC2] = { "hsan-gemac2", "ref50m", HSAN_ITF, 0x1020, 7 },
	[HSAN_CLK_PCIE0_AUX] = { "hsan-pcie0-aux", "apb", HSAN_FASTIO_N, 0x20c, 6 },
	[HSAN_CLK_PCIE0_MST_AXI] = { "hsan-pcie0-mst-axi", "apb", HSAN_FASTIO_N, 0x20c, 4 },
	[HSAN_CLK_PCIE0_SLV_AXI] = { "hsan-pcie0-slv-axi", "apb", HSAN_FASTIO_N, 0x20c, 5 },
	[HSAN_CLK_PCIE0_APB] = { "hsan-pcie0-apb", "apb", HSAN_FASTIO_N, 0x20c, 2 },
	[HSAN_CLK_PCIE0_RX] = { "hsan-pcie0-rx", "apb", HSAN_FASTIO_N, 0x20c, 1 },
	[HSAN_CLK_PCIE0_PIPE] = { "hsan-pcie0-pipe", "apb", HSAN_FASTIO_N, 0x20c, 0 },
	[HSAN_CLK_PCIE0] = { "hsan-pcie0", "apb", HSAN_PERI, 0x20, 22 },
};

struct hsan_reset {
	enum hsan_crg_bank bank;
	u16 offset;
	u8 bit;
};

static const struct hsan_reset hsan_resets[] = {
	[HSAN_RST_WDT] = { HSAN_PERI, 0x430, 1 },
	[HSAN_RST_FMC_PHY] = { HSAN_PERI, 0x418, 1 },
	[HSAN_RST_FMC_SFC] = { HSAN_PERI, 0x418, 0 },
	[HSAN_RST_PIE] = { HSAN_PERI, 0x454, 0 },
	[HSAN_RST_GEMAC2_LOGIC] = { HSAN_ITF, 0x101c, 7 },
	[HSAN_RST_GEMAC2] = { HSAN_ITF, 0x101c, 6 },
	[HSAN_RST_PCIE0_APB] = { HSAN_FASTIO_N, 0x40c, 2 },
	[HSAN_RST_PCIE0_PCS] = { HSAN_FASTIO_N, 0x40c, 1 },
	[HSAN_RST_PCIE0_CTRL] = { HSAN_FASTIO_N, 0x40c, 0 },
};

static void hsan_set_bit(struct hsan_crg *crg, void __iomem *reg, u32 mask,
			 bool set)
{
	unsigned long flags;
	u32 val;

	spin_lock_irqsave(&crg->lock, flags);
	val = readl_relaxed(reg);
	writel(set ? val | mask : val & ~mask, reg);
	spin_unlock_irqrestore(&crg->lock, flags);
}

struct hsan_gate {
	struct clk_hw hw;
	struct hsan_crg *crg;
	const struct hsan_clock *clock;
};

#define to_hsan_gate(_hw) container_of(_hw, struct hsan_gate, hw)

static int hsan_gate_enable(struct clk_hw *hw)
{
	struct hsan_gate *gate = to_hsan_gate(hw);
	const struct hsan_clock *clock = gate->clock;

	hsan_set_bit(gate->crg, gate->crg->base[clock->bank] + clock->offset,
		     BIT(clock->bit), true);
	return 0;
}

static void hsan_gate_disable(struct clk_hw *hw)
{
	struct hsan_gate *gate = to_hsan_gate(hw);
	const struct hsan_clock *clock = gate->clock;
	void __iomem *reg = gate->crg->base[clock->bank] + clock->offset;

	if (clock->bank == HSAN_ITF)
		hsan_set_bit(gate->crg, reg + 4, BIT(clock->bit), true);
	else
		hsan_set_bit(gate->crg, reg, BIT(clock->bit), false);
}

static int hsan_gate_is_enabled(struct clk_hw *hw)
{
	struct hsan_gate *gate = to_hsan_gate(hw);
	const struct hsan_clock *clock = gate->clock;
	void __iomem *reg = gate->crg->base[clock->bank] + clock->offset;

	/* ITF uses successive enable, disable and status registers. */
	if (clock->bank == HSAN_ITF)
		reg += 8;

	return !!(readl_relaxed(reg) & BIT(clock->bit));
}

static const struct clk_ops hsan_gate_ops = {
	.enable = hsan_gate_enable,
	.disable = hsan_gate_disable,
	.is_enabled = hsan_gate_is_enabled,
};

static int hsan_reset_set(struct reset_controller_dev *rcdev,
			  unsigned long id, bool assert)
{
	struct hsan_crg *crg = container_of(rcdev, struct hsan_crg, rcdev);
	const struct hsan_reset *reset = &hsan_resets[id];

	hsan_set_bit(crg, crg->base[reset->bank] + reset->offset,
		     BIT(reset->bit), assert);
	return 0;
}

static int hsan_reset_assert(struct reset_controller_dev *rcdev, unsigned long id)
{
	return hsan_reset_set(rcdev, id, true);
}

static int hsan_reset_deassert(struct reset_controller_dev *rcdev, unsigned long id)
{
	return hsan_reset_set(rcdev, id, false);
}

static const struct reset_control_ops hsan_reset_ops = {
	.assert = hsan_reset_assert,
	.deassert = hsan_reset_deassert,
};

static int hsan_restart(struct sys_off_data *data)
{
	struct hsan_crg *crg = data->cb_data;
	void __iomem *reg = crg->base[HSAN_GLOBAL] + HSAN_RESTART_REG;

	pr_emerg("HSAN CRG system reset\n");
	writel(HSAN_RESTART_KEY0, reg);
	writel(HSAN_RESTART_KEY1, reg);
	mdelay(100);

	/* Let the DesignWare watchdog try if the CRG did not reset the SoC. */
	return NOTIFY_DONE;
}

static int hsan_crg_probe(struct platform_device *pdev)
{
	static const char *const bank_names[] = {
		[HSAN_PERI] = "peri", [HSAN_ITF] = "itf",
		[HSAN_FASTIO_N] = "fastio-n", [HSAN_GLOBAL] = "global",
	};
	struct device *dev = &pdev->dev;
	struct clk_hw_onecell_data *clks;
	struct hsan_crg *crg;
	unsigned int i;
	int ret;

	crg = devm_kzalloc(dev, sizeof(*crg), GFP_KERNEL);
	clks = devm_kzalloc(dev, struct_size(clks, hws, ARRAY_SIZE(hsan_clocks)),
			    GFP_KERNEL);
	if (!crg || !clks)
		return -ENOMEM;

	spin_lock_init(&crg->lock);
	for (i = 0; i < ARRAY_SIZE(bank_names); i++) {
		crg->base[i] = devm_platform_ioremap_resource_byname(pdev, bank_names[i]);
		if (IS_ERR(crg->base[i]))
			return PTR_ERR(crg->base[i]);
	}

	clks->num = ARRAY_SIZE(hsan_clocks);
	for (i = 0; i < clks->num; i++) {
		const struct hsan_clock *clock = &hsan_clocks[i];
		const struct clk_parent_data parent = { .fw_name = clock->parent };
		const struct clk_init_data init = {
			.name = clock->name,
			.ops = &hsan_gate_ops,
			/* Preserve firmware-owned peripheral clocks at boot. */
			.flags = CLK_IGNORE_UNUSED,
			.parent_data = &parent,
			.num_parents = 1,
		};
		struct hsan_gate *gate;

		gate = devm_kzalloc(dev, sizeof(*gate), GFP_KERNEL);
		if (!gate)
			return -ENOMEM;
		gate->crg = crg;
		gate->clock = clock;
		gate->hw.init = &init;
		ret = devm_clk_hw_register(dev, &gate->hw);
		if (ret)
			return ret;
		clks->hws[i] = &gate->hw;
	}

	ret = devm_of_clk_add_hw_provider(dev, of_clk_hw_onecell_get, clks);
	if (ret)
		return ret;

	crg->rcdev.owner = THIS_MODULE;
	crg->rcdev.ops = &hsan_reset_ops;
	crg->rcdev.of_node = dev->of_node;
	crg->rcdev.nr_resets = ARRAY_SIZE(hsan_resets);
	ret = devm_reset_controller_register(dev, &crg->rcdev);
	if (ret)
		return ret;

	return devm_register_sys_off_handler(dev, SYS_OFF_MODE_RESTART,
					     SYS_OFF_PRIO_HIGH, hsan_restart, crg);
}

static const struct of_device_id hsan_crg_of_match[] = {
	{ .compatible = "hisilicon,hsan-crg" },
	{}
};

static struct platform_driver hsan_crg_driver = {
	.probe = hsan_crg_probe,
	.driver = {
		.name = "hsan-crg",
		.of_match_table = hsan_crg_of_match,
		.suppress_bind_attrs = true,
	},
};
builtin_platform_driver(hsan_crg_driver);
