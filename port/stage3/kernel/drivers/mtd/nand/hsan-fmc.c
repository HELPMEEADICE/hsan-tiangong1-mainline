// SPDX-License-Identifier: GPL-2.0-only
/* Read-only HSAN FMC SPI-NAND controller for the HBMB boot flash. */
#include <linux/bitfield.h>
#include <linux/clk.h>
#include <linux/dma-mapping.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/module.h>
#include <linux/mtd/mtd.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/sizes.h>

#define FMC_CFG			0x00
#define  FMC_CFG_GEOMETRY	GENMASK(9, 0)
#define  FMC_CFG_ECC		GENMASK(7, 5)
#define  FMC_CFG_NAND_2K_64P	(BIT(6) | BIT(1) | BIT(0))
#define FMC_INT			0x18
#define  FMC_INT_DONE		BIT(0)
#define  FMC_INT_ECC_INVALID	BIT(3)
#define  FMC_INT_BUS_ERRORS	(BIT(7) | BIT(5) | BIT(1))
#define FMC_INT_EN		0x1c
#define FMC_INT_CLR		0x20
#define  FMC_INT_ALL		(GENMASK(5, 0) | BIT(7))
#define FMC_CMD			0x24
#define FMC_ADDRH		0x28
#define FMC_ADDRL		0x2c
#define FMC_OP_CFG		0x30
#define  FMC_OP_CS		GENMASK(12, 11)
#define  FMC_OP_IFACE		GENMASK(9, 7)
#define  FMC_OP_ADDR_BYTES	GENMASK(6, 4)
#define  FMC_OP_DUMMY_BYTES	GENMASK(3, 0)
#define  FMC_QUAD_OUT		3
#define FMC_DATA_NUM		0x38
#define FMC_OP			0x3c
#define  FMC_OP_DUMMY_EN	BIT(8)
#define  FMC_OP_CMD_EN		BIT(7)
#define  FMC_OP_ADDR_EN		BIT(6)
#define  FMC_OP_READ_EN		BIT(2)
#define  FMC_OP_START		BIT(0)
#define FMC_DMA_LEN		0x40
#define FMC_DMA_DATA0		0x4c
#define FMC_DMA_DATA1		0x50
#define FMC_DMA_OOB		0x5c
#define FMC_OP_CTRL		0x68
#define  FMC_DMA_RD_OPCODE	GENMASK(23, 16)
#define  FMC_DMA_START		BIT(0)
#define FMC_FLASH_INFO		0xac
#define  FMC_FLASH_INFO_BBM	GENMASK(23, 16)
#define FMC_VERSION		0xbc
#define FMC_ECC_COUNTS		0xc0

#define SPINAND_READ_ID		0x9f
#define SPINAND_GET_FEATURE	0x0f
#define SPINAND_READ_QUAD	0x6b
#define SPINAND_FEATURE_CFG	0xb0
#define SPINAND_CFG_ECC_EN	BIT(4)

#define HSAN_PAGE_SIZE		SZ_2K
#define HSAN_ERASE_SIZE		SZ_128K
#define HSAN_CHIP_SIZE		SZ_256M
#define HSAN_OOB_SIZE		128
#define HSAN_OOB_CTRL_SIZE	8
#define HSAN_DMA_SLOT_SIZE	SZ_4K
#define HSAN_ECC_STEP		SZ_1K
#define HSAN_ECC_STRENGTH	16
#define HSAN_TIMEOUT_US		20000

struct hsan_fmc {
	struct mtd_info mtd;
	struct mutex lock;
	void __iomem *regs;
	void __iomem *io;
	u8 *buf;
	dma_addr_t dma;
	u32 cfg;
	u32 cs;
	bool timed_out;
};

static int hsan_fmc_identify(struct hsan_fmc *fmc, u16 *id, u8 *feature)
{
	void __iomem *regs = fmc->regs;
	u32 val;
	int ret;

	/* The only commands issued through the PIO window are register reads. */
	writel(fmc->cfg & ~FMC_CFG_ECC, regs + FMC_CFG);
	writel(FMC_INT_ALL, regs + FMC_INT_CLR);
	writel(SPINAND_READ_ID, regs + FMC_CMD);
	writel(fmc->cs | FIELD_PREP(FMC_OP_DUMMY_BYTES, 1), regs + FMC_OP_CFG);
	writel(2, regs + FMC_DATA_NUM);
	writel(FMC_OP_DUMMY_EN | FMC_OP_CMD_EN | FMC_OP_READ_EN | FMC_OP_START,
	       regs + FMC_OP);
	ret = readl_poll_timeout(regs + FMC_OP, val, !(val & FMC_OP_START),
				0, HSAN_TIMEOUT_US);
	if (ret)
		return ret;
	*id = readb(fmc->io) << 8 | readb(fmc->io + 1);

	writel(FMC_INT_ALL, regs + FMC_INT_CLR);
	writel(SPINAND_GET_FEATURE, regs + FMC_CMD);
	writel(SPINAND_FEATURE_CFG, regs + FMC_ADDRL);
	writel(fmc->cs | FIELD_PREP(FMC_OP_ADDR_BYTES, 1), regs + FMC_OP_CFG);
	writel(1, regs + FMC_DATA_NUM);
	writel(FMC_OP_CMD_EN | FMC_OP_ADDR_EN | FMC_OP_READ_EN | FMC_OP_START,
	       regs + FMC_OP);
	ret = readl_poll_timeout(regs + FMC_OP, val, !(val & FMC_OP_START),
				0, HSAN_TIMEOUT_US);
	if (ret)
		return ret;
	*feature = readb(fmc->io);
	writel(fmc->cfg, regs + FMC_CFG);
	return 0;
}

static int hsan_fmc_read_page(struct hsan_fmc *fmc, u32 page, bool raw,
			      u32 *status)
{
	void __iomem *regs = fmc->regs;
	u32 val;
	int ret;

	if (fmc->timed_out)
		return -ETIMEDOUT;

	if (raw) {
		/* A short DMA transfer must not validate an erased page. */
		memset(fmc->buf, 0, HSAN_PAGE_SIZE);
		memset(fmc->buf + 2 * HSAN_DMA_SLOT_SIZE, 0, HSAN_OOB_SIZE);
		writel(fmc->cfg & ~FMC_CFG_ECC, regs + FMC_CFG);
		writel(HSAN_OOB_SIZE, regs + FMC_DMA_LEN);
	}
	writel(FMC_INT_ALL, regs + FMC_INT_CLR);
	writel(page >> 16, regs + FMC_ADDRH);
	writel(page << 16, regs + FMC_ADDRL);
	writel(fmc->cs | FIELD_PREP(FMC_OP_IFACE, FMC_QUAD_OUT) |
	       FIELD_PREP(FMC_OP_ADDR_BYTES, 2) | FIELD_PREP(FMC_OP_DUMMY_BYTES, 1),
	       regs + FMC_OP_CFG);
	/* The direction bit and write-opcode field are zero on every start. */
	writel(FIELD_PREP(FMC_DMA_RD_OPCODE, SPINAND_READ_QUAD) | FMC_DMA_START,
	       regs + FMC_OP_CTRL);
	ret = readl_poll_timeout(regs + FMC_OP_CTRL, val, !(val & FMC_DMA_START),
				0, HSAN_TIMEOUT_US);
	if (ret) {
		fmc->timed_out = true;
		dev_err(fmc->mtd.dev.parent, "DMA timed out at page %#x\n", page);
		return ret;
	}

	*status = readl(regs + FMC_INT);
	if (raw) {
		writel(0, regs + FMC_DMA_LEN);
		writel(fmc->cfg, regs + FMC_CFG);
	}
	if (!(*status & FMC_INT_DONE) || (*status & FMC_INT_BUS_ERRORS)) {
		dev_err_ratelimited(fmc->mtd.dev.parent,
				    "DMA read failed at page %#x (status %#x)\n",
				    page, *status);
		return -EIO;
	}
	return 0;
}

static int hsan_fmc_read_ecc(struct hsan_fmc *fmc, u32 page, bool *failed)
{
	u8 *oob = fmc->buf + 2 * HSAN_DMA_SLOT_SIZE;
	struct mtd_info *mtd = &fmc->mtd;
	unsigned int first, second;
	u32 status, counts;
	int ret;

	ret = hsan_fmc_read_page(fmc, page, false, &status);
	if (ret)
		return ret;

	if (status & FMC_INT_ECC_INVALID) {
		/* An erased page may have no parity. Confirm in ECC0 mode. */
		ret = hsan_fmc_read_page(fmc, page, true, &status);
		if (ret)
			return ret;
		if (!memchr_inv(fmc->buf, 0xff, HSAN_PAGE_SIZE) &&
		    !memchr_inv(oob, 0xff, HSAN_OOB_SIZE))
			return 0;

		/* Return the controller's logical data for a real ECC failure. */
		ret = hsan_fmc_read_page(fmc, page, false, &status);
		if (ret)
			return ret;
		if (status & FMC_INT_ECC_INVALID) {
			mtd->ecc_stats.failed++;
			*failed = true;
			return 0;
		}
	}

	counts = readl(fmc->regs + FMC_ECC_COUNTS);
	first = FIELD_GET(GENMASK(7, 0), counts);
	second = FIELD_GET(GENMASK(15, 8), counts);
	if (first > HSAN_ECC_STRENGTH || second > HSAN_ECC_STRENGTH)
		return -EIO;
	mtd->ecc_stats.corrected += first + second;
	return max(first, second);
}

static int hsan_fmc_oob_free(struct mtd_info *mtd, int section,
			     struct mtd_oob_region *region)
{
	if (section)
		return -ERANGE;

	/* Two bytes each for the bad-block and erased-page markers. */
	region->offset = 2;
	region->length = HSAN_OOB_CTRL_SIZE - 4;
	return 0;
}

static int hsan_fmc_oob_ecc(struct mtd_info *mtd, int section,
			    struct mtd_oob_region *region)
{
	/* Parity is interleaved on flash and is absent from the logical OOB. */
	return -ERANGE;
}

static const struct mtd_ooblayout_ops hsan_fmc_ooblayout = {
	.free = hsan_fmc_oob_free,
	.ecc = hsan_fmc_oob_ecc,
};

static int hsan_fmc_mtd_read(struct mtd_info *mtd, loff_t from,
			     struct mtd_oob_ops *ops)
{
	struct hsan_fmc *fmc = container_of(mtd, struct hsan_fmc, mtd);
	u8 *oob = fmc->buf + 2 * HSAN_DMA_SLOT_SIZE;
	unsigned int offset = from % HSAN_PAGE_SIZE;
	unsigned int ooboffs = ops->ooboffs;
	unsigned int max_bitflips = 0;
	unsigned int ooblimit = HSAN_OOB_SIZE;
	struct mtd_ecc_stats before;
	u32 page = from / HSAN_PAGE_SIZE;
	bool raw = ops->mode == MTD_OPS_RAW;
	bool failed = false;
	int ret = 0;

	if (ops->mode == MTD_OPS_PLACE_OOB && ops->ooblen) {
		/* The corrected view only exposes the FMC's control bytes. */
		if (ooboffs >= HSAN_OOB_CTRL_SIZE ||
		    min_t(size_t, ops->ooblen, HSAN_OOB_SIZE - ooboffs) >
		    HSAN_OOB_CTRL_SIZE - ooboffs)
			return -EOPNOTSUPP;
		ooblimit = HSAN_OOB_CTRL_SIZE;
	} else if (ops->mode == MTD_OPS_AUTO_OOB) {
		ooblimit = mtd->oobavail;
	}

	mutex_lock(&fmc->lock);
	before = mtd->ecc_stats;
	while (ops->retlen < ops->len || ops->oobretlen < ops->ooblen) {
		size_t len = min_t(size_t, ops->len - ops->retlen,
				   HSAN_PAGE_SIZE - offset);
		size_t spare = min_t(size_t, ops->ooblen - ops->oobretlen,
				     ooblimit - ooboffs);
		u32 status;

		if (raw)
			ret = hsan_fmc_read_page(fmc, page, true, &status);
		else
			ret = hsan_fmc_read_ecc(fmc, page, &failed);
		if (ret < 0)
			break;
		max_bitflips = max(max_bitflips, (unsigned int)ret);

		if (len)
			memcpy(ops->datbuf + ops->retlen, fmc->buf + offset, len);
		if (spare) {
			u8 *dst = ops->oobbuf + ops->oobretlen;

			if (ops->mode == MTD_OPS_AUTO_OOB) {
				ret = mtd_ooblayout_get_databytes(mtd, dst, oob,
								ooboffs, spare);
				if (ret)
					break;
			} else {
				memcpy(dst, oob + ooboffs, spare);
			}
		}
		ops->retlen += len;
		ops->oobretlen += spare;
		offset = 0;
		ooboffs = 0;
		page++;
		cond_resched();
	}
	if (ops->stats) {
		ops->stats->uncorrectable_errors += mtd->ecc_stats.failed - before.failed;
		ops->stats->corrected_bitflips += mtd->ecc_stats.corrected - before.corrected;
	}
	mutex_unlock(&fmc->lock);

	if (ret < 0)
		return ret;
	if (failed)
		return -EBADMSG;
	return max_bitflips;
}

static int hsan_fmc_block_isbad(struct mtd_info *mtd, loff_t ofs)
{
	struct hsan_fmc *fmc = container_of(mtd, struct hsan_fmc, mtd);
	u32 page = round_down(ofs, HSAN_ERASE_SIZE) / HSAN_PAGE_SIZE;
	u32 status;
	int ret;

	mutex_lock(&fmc->lock);
	ret = hsan_fmc_read_page(fmc, page, false, &status);
	if (!ret)
		ret = FIELD_GET(FMC_FLASH_INFO_BBM,
				readl(fmc->regs + FMC_FLASH_INFO)) != 0xff;
	mutex_unlock(&fmc->lock);
	return ret;
}

static int hsan_fmc_mtd_write(struct mtd_info *mtd, loff_t to,
			      struct mtd_oob_ops *ops)
{
	return -EROFS;
}

static int hsan_fmc_mtd_erase(struct mtd_info *mtd, struct erase_info *instr)
{
	return -EROFS;
}

static int hsan_fmc_probe(struct platform_device *pdev)
{
	static const char * const parsers[] = { "ofpart", NULL };
	struct device *dev = &pdev->dev;
	struct clk_bulk_data *clks;
	struct hsan_fmc *fmc;
	struct mtd_info *mtd;
	u32 chip_select;
	u8 feature;
	u16 id;
	int ret;

	ret = of_property_read_u32(dev->of_node, "hisilicon,chip-select", &chip_select);
	if (ret || chip_select > 1)
		return dev_err_probe(dev, -EINVAL, "missing or invalid chip select\n");

	fmc = devm_kzalloc(dev, sizeof(*fmc), GFP_KERNEL);
	if (!fmc)
		return -ENOMEM;
	fmc->cs = FIELD_PREP(FMC_OP_CS, chip_select);
	fmc->regs = devm_platform_ioremap_resource(pdev, 0);
	if (IS_ERR(fmc->regs))
		return PTR_ERR(fmc->regs);
	fmc->io = devm_platform_ioremap_resource(pdev, 1);
	if (IS_ERR(fmc->io))
		return PTR_ERR(fmc->io);

	ret = devm_clk_bulk_get_all_enabled(dev, &clks);
	if (ret < 0)
		return dev_err_probe(dev, ret, "cannot enable FMC clocks\n");
	if (ret != 2)
		return dev_err_probe(dev, -EINVAL, "two FMC clocks are required\n");

	/* Firmware has already trained the bus and configured the flash. */
	fmc->cfg = readl(fmc->regs + FMC_CFG);
	if (readl(fmc->regs + FMC_VERSION) != 0x100 ||
	    (fmc->cfg & FMC_CFG_GEOMETRY) != FMC_CFG_NAND_2K_64P ||
	    (readl(fmc->regs + FMC_OP_CTRL) & FMC_DMA_START) ||
	    (readl(fmc->regs + FMC_OP) & FMC_OP_START))
		return dev_err_probe(dev, -ENODEV,
				     "unexpected FMC handoff (cfg %#x)\n", fmc->cfg);

	writel(0, fmc->regs + FMC_INT_EN);
	ret = hsan_fmc_identify(fmc, &id, &feature);
	if (ret)
		return dev_err_probe(dev, ret, "SPI-NAND identification timed out\n");
	if (id != 0xb024 || (feature & SPINAND_CFG_ECC_EN))
		return dev_err_probe(dev, -ENODEV,
				     "unsupported SPI-NAND ID %02x:%02x or feature %#x\n",
				     id >> 8, id & 0xff, feature);

	ret = dma_set_mask_and_coherent(dev, DMA_BIT_MASK(32));
	if (ret)
		return dev_err_probe(dev, ret, "cannot set 32-bit DMA mask\n");
	fmc->buf = dmam_alloc_coherent(dev, 3 * HSAN_DMA_SLOT_SIZE, &fmc->dma,
				       GFP_KERNEL);
	if (!fmc->buf)
		return -ENOMEM;
	writel(fmc->dma, fmc->regs + FMC_DMA_DATA0);
	writel(fmc->dma + HSAN_DMA_SLOT_SIZE, fmc->regs + FMC_DMA_DATA1);
	writel(fmc->dma + 2 * HSAN_DMA_SLOT_SIZE, fmc->regs + FMC_DMA_OOB);

	mutex_init(&fmc->lock);
	mtd = &fmc->mtd;
	mtd->dev.parent = dev;
	mtd_set_of_node(mtd, dev->of_node);
	mtd->type = MTD_NANDFLASH;
	/* Clear writeability on the master before parsing any partitions. */
	mtd->flags = MTD_CAP_NANDFLASH & ~MTD_WRITEABLE;
	mtd->size = HSAN_CHIP_SIZE;
	mtd->erasesize = HSAN_ERASE_SIZE;
	mtd->writesize = HSAN_PAGE_SIZE;
	mtd->writebufsize = HSAN_PAGE_SIZE;
	mtd->oobsize = HSAN_OOB_SIZE;
	mtd->oobavail = HSAN_OOB_CTRL_SIZE - 4;
	mtd->ecc_step_size = HSAN_ECC_STEP;
	mtd->ecc_strength = HSAN_ECC_STRENGTH;
	mtd->_read_oob = hsan_fmc_mtd_read;
	mtd->_write_oob = hsan_fmc_mtd_write;
	mtd->_erase = hsan_fmc_mtd_erase;
	mtd->_block_isbad = hsan_fmc_block_isbad;
	mtd_set_ooblayout(mtd, &hsan_fmc_ooblayout);
	platform_set_drvdata(pdev, fmc);

	ret = mtd_device_parse_register(mtd, parsers, NULL, NULL, 0);
	if (ret)
		return dev_err_probe(dev, ret, "cannot register SPI-NAND partitions\n");
	dev_info(dev, "UNIM UM19A1HISW %02x:%02x, CS%u, config feature %#02x\n",
		 id >> 8, id & 0xff, chip_select, feature);
	dev_info(dev, "256 MiB SLC, 2048 B page, 128 B OOB, 128 KiB block, hardware ECC 8 bit/512 B (16 bit/1024 B), read-only\n");
	return 0;
}

static void hsan_fmc_remove(struct platform_device *pdev)
{
	struct hsan_fmc *fmc = platform_get_drvdata(pdev);

	WARN_ON(mtd_device_unregister(&fmc->mtd));
}

static const struct of_device_id hsan_fmc_of_match[] = {
	{ .compatible = "hisilicon,hsan-fmc-spinand" },
	{ }
};
MODULE_DEVICE_TABLE(of, hsan_fmc_of_match);

static struct platform_driver hsan_fmc_driver = {
	.probe = hsan_fmc_probe,
	.remove = hsan_fmc_remove,
	.driver = {
		.name = "hsan-fmc-spinand",
		.of_match_table = hsan_fmc_of_match,
		.suppress_bind_attrs = true,
	},
};
module_platform_driver(hsan_fmc_driver);

MODULE_DESCRIPTION("Read-only HSAN FMC SPI-NAND controller");
MODULE_LICENSE("GPL");
