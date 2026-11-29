// SPDX-License-Identifier: GPL-2.0-only
#include <linux/io.h>
#include <linux/of_address.h>
#include <linux/smp.h>

#include <asm/smp_plat.h>
#include <asm/smp_scu.h>

#define HSAN_CPU1_ENTRY		0xc54
#define HSAN_CPU_RESUME		0xedc
#define HSAN_CPU1_RESET		(BIT(15) | BIT(17))

static void __iomem *hsan_cpu1_entry;
static void __iomem *hsan_cpu_resume;

static void __init hsan_smp_prepare_cpus(unsigned int max_cpus)
{
	void __iomem *scu, *sysctrl, *crg;
	struct device_node *np;

	if (max_cpus < 2)
		return;

	np = of_find_compatible_node(NULL, NULL, "arm,cortex-a9-scu");
	scu = np ? of_iomap(np, 0) : NULL;
	of_node_put(np);
	if (!scu) {
		pr_err("HSAN SMP: failed to map SCU\n");
		return;
	}
	scu_enable(scu);
	iounmap(scu);

	np = of_find_compatible_node(NULL, NULL, "hisilicon,hsan-sysctrl");
	sysctrl = np ? of_iomap(np, 0) : NULL;
	of_node_put(np);
	np = of_find_compatible_node(NULL, NULL, "hisilicon,hsan-crg");
	crg = np ? of_iomap(np, 0) : NULL;
	of_node_put(np);
	if (!sysctrl || !crg) {
		pr_err("HSAN SMP: failed to map CPU1 boot registers\n");
		if (sysctrl)
			iounmap(sysctrl);
		if (crg)
			iounmap(crg);
		return;
	}

	hsan_cpu1_entry = sysctrl + HSAN_CPU1_ENTRY;
	hsan_cpu_resume = crg + HSAN_CPU_RESUME;
}

static int hsan_boot_secondary(unsigned int cpu, struct task_struct *idle)
{
	u32 resume;

	if (cpu_logical_map(cpu) != 1 || !hsan_cpu1_entry)
		return -ENODEV;

	/* The firmware pen loads a physical address from the Sysctrl mailbox. */
	writel_relaxed(__pa_symbol(secondary_startup), hsan_cpu1_entry);
	readl(hsan_cpu1_entry);
	resume = readl_relaxed(hsan_cpu_resume);
	writel(resume & ~HSAN_CPU1_RESET, hsan_cpu_resume);
	readl(hsan_cpu_resume);
	arch_send_wakeup_ipi_mask(cpumask_of(cpu));

	return 0;
}

static const struct smp_operations hsan_smp_ops __initconst = {
	.smp_prepare_cpus = hsan_smp_prepare_cpus,
	.smp_boot_secondary = hsan_boot_secondary,
};

CPU_METHOD_OF_DECLARE(hsan_smp, "hisilicon,hsan_smp", &hsan_smp_ops);
