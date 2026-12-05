// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bits.h>
#include <linux/delay.h>
#include <linux/io.h>
#include <linux/jiffies.h>
#include <linux/of.h>
#include <linux/of_platform.h>
#include <linux/platform_device.h>

#include "hsan-bosa.h"

#define HBMB_WDT_CR		0x10128000
#define HBMB_WDT_TORR		0x04
#define HBMB_WDT_CCVR		0x08
#define HBMB_WDT_TOP15		0x0f
#define HBMB_GPIO_A_DDR		0x10109004
#define HBMB_GPIO_A_EXT		0x4c
#define HBMB_A1_MUX		0x11815004
#define HBMB_A2_MUX		0x04
#define HBMB_MUX_FN		GENMASK(2, 0)
#define HBMB_MUX_GPIO		1

static int hsan_bosa_watchdog_bound(void)
{
	struct platform_device *watchdog;
	struct device_node *node;
	bool bound;

	node = of_find_node_by_path("/watchdog@10128000");
	if (!node)
		return -ENODEV;
	watchdog = of_find_device_by_node(node);
	of_node_put(node);
	if (!watchdog)
		return -EPROBE_DEFER;

	device_lock(&watchdog->dev);
	bound = device_is_bound(&watchdog->dev) &&
		!strcmp(watchdog->dev.driver->name, "dw_wdt");
	device_unlock(&watchdog->dev);
	put_device(&watchdog->dev);

	return bound ? 0 : -EPROBE_DEFER;
}

static int hsan_bosa_watchdog(struct device *dev, bool verify_reload)
{
	unsigned long deadline = jiffies + msecs_to_jiffies(25000);
	u32 cr, torr, count, previous = 0;
	int ret = -EIO;
	void __iomem *wdt;

	wdt = ioremap(HBMB_WDT_CR, HBMB_WDT_CCVR + sizeof(u32));
	if (!wdt)
		return -ENOMEM;

	do {
		cr = readl(wdt);
		torr = readl(wdt + HBMB_WDT_TORR);
		count = readl(wdt + HBMB_WDT_CCVR);
		if (!(cr & BIT(0)) || torr != HBMB_WDT_TOP15 || !count)
			break;
		if (!verify_reload || (previous && count > previous)) {
			ret = 0;
			break;
		}
		previous = count;
		/* The watchdog core feeds at half the approximately 45 s period. */
		msleep(50);
	} while (time_before(jiffies, deadline));

	iounmap(wdt);
	if (verify_reload && !ret)
		dev_info(dev, "watchdog CR=%#x TORR=%#x CCVR reload %#x -> %#x\n",
			 cr, torr, previous, count);
	if (ret)
		dev_err(dev, "watchdog gate failed: CR=%#x TORR=%#x CCVR=%#x\n",
			cr, torr, count);
	return ret;
}

int hsan_bosa_guard(struct device *dev, bool verify_reload)
{
	void __iomem *mux, *gpio;
	u32 a1, a2, ddr, ext;
	int ret;

	ret = hsan_bosa_watchdog(dev, verify_reload);
	if (ret)
		return ret;

	mux = ioremap(HBMB_A1_MUX, HBMB_A2_MUX + sizeof(u32));
	if (!mux)
		return -ENOMEM;
	a2 = readl(mux + HBMB_A2_MUX) & HBMB_MUX_FN;
	a1 = readl(mux) & HBMB_MUX_FN;
	iounmap(mux);

	gpio = ioremap(HBMB_GPIO_A_DDR, HBMB_GPIO_A_EXT + sizeof(u32));
	if (!gpio)
		return -ENOMEM;
	ddr = readl(gpio);
	ext = readl(gpio + HBMB_GPIO_A_EXT);
	iounmap(gpio);

	if (a2 != HBMB_MUX_GPIO || (ddr & BIT(2)) || !(ext & BIT(2)) ||
	    a1 != HBMB_MUX_GPIO || (ext & BIT(1))) {
		dev_err(dev, "GPIO gate failed: A[2] mux=%u A[1] mux=%u DDR=%#x EXT=%#x\n",
			a2, a1, ddr, ext);
		return -EIO;
	}
	if (verify_reload)
		dev_info(dev, "GPIO A[2] mux=%u input level=%u; GPIO A[1] mux=%u %s level=0 (BOB supply enabled)\n",
			 a2, !!(ext & BIT(2)), a1, ddr & BIT(1) ? "output" : "input");
	return 0;
}

static int hsan_bosa_bus_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	int ret;

	ret = hsan_bosa_watchdog_bound();
	if (ret)
		return dev_err_probe(dev, ret, "waiting for DesignWare watchdog\n");
	ret = hsan_bosa_guard(dev, true);
	if (ret)
		return ret;

	return devm_of_platform_populate(dev);
}

static const struct of_device_id hsan_bosa_bus_of_match[] = {
	{ .compatible = "hisilicon,tiangong1-bosa-diagnostics" },
	{ }
};

static struct platform_driver hsan_bosa_bus_driver = {
	.probe = hsan_bosa_bus_probe,
	.driver = {
		.name = "hsan-bosa-bus",
		.of_match_table = hsan_bosa_bus_of_match,
		.suppress_bind_attrs = true,
	},
};
builtin_platform_driver(hsan_bosa_bus_driver);
