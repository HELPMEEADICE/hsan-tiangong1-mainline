# HSAN Tiangong1 HBMB Stage 3

## 构建与回退

服务器复用 Linux 6.18.65、ARM GCC 14.2.0、BusyBox 1.37.0 和 Stage 2 的内核配置、initramfs 清单。Stage 2 的增量构建通过，产出的 zImage 与完整内存 DTB 均与原 Stage 2 产物逐字节一致。本地 6 项 Stage 2 产物和 `backup/SHA256SUMS.txt` 中 12 项备份文件均通过 SHA-256 校验。

Stage 3 源码与构建输出在 `build/stage3/` 下隔离。构建脚本以现有 Stage 2 Linux 树生成源码副本，再接入 Stage 3。DTS 使用独立的 `hsan-tiangong1-hbmb-stage3.dts`，直接继承 Stage 2 完整内存 DTS。uImage 在 `0x86000000` 下载、`0x85000000` 启动，DTB 以 `fdt_high=0xffffffff` 原位交接于 `0x85800000`。TFTP 文件经过主机 SHA-256 和 U-Boot RAM CRC32 双重校验。U-Boot 环境设置仅存于 RAM。

| 内核路径 | 改动 |
|---|---|
| `drivers/mtd/nand/hsan-fmc.c` | CS1 识别、只读 DMA、硬件 ECC、原始 OOB、坏块标记读取 |
| `drivers/mtd/nand/{Kconfig,Makefile}` | `CONFIG_MTD_HSAN_FMC` 接入 |
| `arch/arm/boot/dts/hisilicon/hsan-tiangong1-hbmb-stage3.dts` | FMC 资源及 11 个 `read-only` 固定分区 |
| `arch/arm/boot/dts/hisilicon/Makefile` | Stage 3 DTB 构建目标 |

启用了 `CONFIG_MTD`、`CONFIG_MTD_BLOCK_RO`、`CONFIG_MTD_UBI`、`CONFIG_SQUASHFS` 和 `CONFIG_SQUASHFS_XZ`。BusyBox 增加 `sha256sum`。initramfs 中的 `stage3-mtd-check` 用于读取几何信息、全盘坏块标记、`pstore` CRC32、RAW 样本及文件系统头，并用 `O_WRONLY` 测试字符设备权限。辅助程序在意外成功打开时立即关闭描述符。

## 控制器证据

| 项目 | 依据和实现 |
|---|---|
| MMIO 与中断 | 板号 600 的原厂 DTS 给出控制区 `0x102a0000/0x1000`、PIO 窗口 `0x10800000/0x100000`，FMC 节点无 GIC IRQ 描述。U-Boot `0x39748` 轮询启动位，本驱动同样轮询完成位与 `FMC_INT` 状态。物理 GIC 线路编号未证实 |
| 时钟与复位 | 原厂 CRG PERI `0x218[1:0]` 为 SFC/NFC 两路门控，`0x418[1:0]` 为 PHY/SFC 两路复位。U-Boot 提示符下两寄存器均为 `0x3`，FMC `CFG=0x1843`、`GLOBAL_CFG=0xc0`、`TIMING_SPI_CFG=0x6f`、版本 `0x100`。Linux 使能两路时钟，沿用板上已完成的复位、时序、驱动能力和闪存配置 |
| PIO 识别 | U-Boot `0x3afe8` 的 READ ID 使用 `0x9f` 和一个 dummy 字节，`0x3ac70` 通过 `0x0f` 读取 feature。芯片表 `0x59ba0` 对应 `b0:24`、2 KiB 页、128 KiB 块、128 B OOB 和 256 MiB 容量 |
| 整页读取 | U-Boot `0x3a878` 编程页地址和 DMA，整页读启动值 `0x006b0001`，`OP_CFG=0x9a1` 为 CS1、四线输出、两字节列地址和一个 dummy 字节。页号写入 `0x28` 的高位和 `0x2c[31:16]`。U-Boot RAM 快照确认两个 1024 字节数据段连续位于 `DMA_DATA0`，OOB 由独立的 `0x5c` 地址接收 |
| ECC | `CFG[7:5]=2` 启用原厂所称 `8 bit/512 B`，对应控制器 `16 bit/1024 B` BCH。MTD 使用硬件纠错单元大小，`0xc0` 两个低字节分别记录两个单元的纠错数。`FMC_INT[3]` 指示不可纠正，`[5]` 和 `[7]` 用于识别 DMA 与 AHB 错误。Linux 在看到 ECC 失败时以 ECC0 重读并核对完整 2048+128 字节，只有全 `0xff` 才视为已擦除页 |
| OOB 与坏块 | 物理 OOB 为 128 B。带 ECC 的 FMC 视图提供 8 B 管理区，含两字节坏块标记及尾部两字节空页标记，另外 4 B 为 `AUTO_OOB` 可读空间。RAW 读取保留片上数据与校验码交错布局。坏块查询使用 `FMC_FLASH_INFO[23:16]` 中的未纠错标记 |

解压的原厂 5.10 Image 中，内嵌配置启用了 `CONFIG_MTD_RAW_NAND`，关闭 `CONFIG_MTD_SPI_NAND`。已提取的原厂模块清单未发现独立 FMC 驱动。控制器的 DMA 单次完成页读取、重组和 ECC 解码，Stage 3 因此以只读平台 MTD 驱动接入标准分区及统计接口。`spi-mem` 分立传输模式难以表达该组合事务，raw NAND 命令模型则针对并行 NAND。寄存器位域及两个纠错单元的布局对照了 HiSilicon 同系列手册。[HiSilicon FMC 寄存器和 SPI-NAND 数据结构](https://docs.hisilicon.com/projects/Hi3516CV610/main/overall-architecture/Hi3516CV610%20%E8%B6%85%E9%AB%98%E6%B8%85%E6%99%BA%E6%85%A7%E8%A7%86%E8%A7%89%20SoC%20%E7%94%A8%E6%88%B7%E6%8C%87%E5%8D%97/01-4%20%E5%AD%98%E5%82%A8%E5%99%A8%E6%8E%A5%E5%8F%A3.html)

MTD 主设备清除 `MTD_WRITEABLE`，写页、写 OOB 与擦除回调直接返回 `-EROFS`。PIO 发命令的路径固定为 READ ID 和 GET FEATURE。DMA 启动值固定为读方向，并将写 opcode 字段清零。编译后用 `fdtget` 核对全部 11 个分区的 `reg` 和 `read-only`。串口会话只使用 NAND 读取、RAM 校验、临时环境设置、RAM 启动及重启命令。

`kernela` 首个物理页的 2176 B RAW 样本印证了实际布局。按 `[0,0x404)`、`[0x420,0x800)`、`[0x802,0x81e)` 顺序拼接，得到与基准逐字节相同的 2048 B 数据。两段 28 B 校验码起始于 `0x404` 和 `0x81e`，坏块标记在 `0x800`，6 B 控制区在 `0x83a`，`0x840` 之后的 64 B 均为 `0xff`。`pstore` 首个物理页的 2048+128 B 也均为 `0xff`。

## 实机验收

2026-11-29 21:06 CST，最终镜像成功识别 UNIM `b0:24`。`GET FEATURE 0xb0` 读取到 `0x01`，四线功能启用、片内 ECC 关闭。`clk_summary` 中 NFC/SFC 均已启用，频率显示为 100 MHz。实机 `/proc/mtd` 和 sysfs 确认 11 个分区的尺寸和偏移。下表 SHA-256 在板上直接读取 `/dev/mtdXro` 计算，与重新校验过的本地备份逐项比较。累计覆盖 268,435,456 字节的全片数据区。

| MTD | 分区 | 偏移 | 大小 | 实机 SHA-256（与备份一致） | 纠正位数 | 不可纠正 |
|---|---|---:|---:|---|---:|---:|
| `mtd0` | `esbc0_a` | `0x0` | `0x80000` | `002961568c057e9c8c8c06a7c488ab0ac2c4e944c475d73661ab3f6651245224` | 0 | 0 |
| `mtd1` | `uboota` | `0x80000` | `0x100000` | `ddef57e30f1b797e2ef8ede60e3d75e1b3a42b6b6ee343ca1e96b2fc2e260a3d` | 0 | 0 |
| `mtd2` | `ubootb` | `0x180000` | `0x100000` | `ddef57e30f1b797e2ef8ede60e3d75e1b3a42b6b6ee343ca1e96b2fc2e260a3d` | 2 | 0 |
| `mtd3` | `enva` | `0x280000` | `0x80000` | `a2eb84e16635415853315f1524c5b36f8efd577e40719c6c7b0a6f42f99fccb6` | 0 | 0 |
| `mtd4` | `envb` | `0x300000` | `0x80000` | `a2eb84e16635415853315f1524c5b36f8efd577e40719c6c7b0a6f42f99fccb6` | 0 | 0 |
| `mtd5` | `kernela` | `0x380000` | `0x800000` | `158cc59ccd78a3080f82ef9817cc5cfac867a0a6bca954c127cc632fe992f30e` | 9 | 0 |
| `mtd6` | `kernelb` | `0xb80000` | `0x800000` | `158cc59ccd78a3080f82ef9817cc5cfac867a0a6bca954c127cc632fe992f30e` | 17 | 0 |
| `mtd7` | `rootfsa` | `0x1380000` | `0x2000000` | `02da82992726d1c3ee59dd1256dc97893634471e02ee44c70d4edc8107139e57` | 49 | 0 |
| `mtd8` | `rootfsb` | `0x3380000` | `0x2000000` | `02da82992726d1c3ee59dd1256dc97893634471e02ee44c70d4edc8107139e57` | 50 | 0 |
| `mtd9` | `pstore` | `0x5380000` | `0x80000` | `043e238a765f7cfbc62596a50e53c8ffb6b188a99357b0ebede251725d67589f` | 0 | 0 |
| `mtd10` | `exapp` | `0x5400000` | `0xac00000` | `5a0a27c1a7de6e88ff59d6fd15e1543f6a88ef7431418f6f8a96ae57d04bb070` | 60 | 0 |

- 所有分区的 ECC 计数初始均为 0，读取后累计纠正 187 位，未出现不可纠正错误。`dmesg` 未出现 FMC、DMA、总线或时钟故障。`mtdblock` 打印其标准 NAND 提示，校验使用 MTD 字符设备。
- `MEMGETBADBLOCK` 扫描 2,048 个物理擦除块，坏块为 0。11 个 `/dev/mtdX` 均可读打开，`MEMGETINFO` 的 flags 均为 `0`。对这些普通字符设备的 `O_WRONLY` 打开均得到 MTD 字符层的 `EACCES (13)`。
- `pstore` 524,288 字节逐字节检查均为 `0xff`，板上计算 CRC32 为 `504bf849`。
- 直接读 `/dev/mtd7ro`，UBI EC/VID 在 `0x0` 和 `0x800` 的 magic 与头部 CRC32 均正确。`0x41000` 的 SquashFS 超级块为 4.0、XZ、128 KiB 块、2,378 个 inode，头部与本地备份相同。本轮验证停在文件系统头读取。
- CPU0/CPU1 均在线，7 个保留区与 Stage 2 布局一致。新增 MTD、块设备和文件系统后，启动可用 `444820 KiB`，比 Stage 2 少 `1152 KiB`。运行时 `MemTotal` 为 `448064 KiB`，比 Stage 2 少 `16 KiB`。
- `reboot -f` 经 `HSAN CRG system reset` 和 `Hard Global soft reset` 返回 `tiangong1 #`，COM4 已释放。

首次 RAM 启动时，Linux 6.18.65 MTD 核心要求具有 `erasesize` 的设备提供 `_erase` 回调，缺少该回调导致注册返回 `-EINVAL`。最终驱动实现了直接返回 `-EROFS` 的拒绝回调，重建后完成上表验收。以下为最终启动的串口摘录。

```text
Using Device Tree in place at 85800000, end 85803fe0
SMP: Total of 2 processors activated (1150.00 BogoMIPS).
hsan-fmc-spinand 102a0000.fmc: UNIM UM19A1HISW b0:24, CS1, config feature 0x1
hsan-fmc-spinand 102a0000.fmc: 256 MiB SLC, 2048 B page, 128 B OOB, 128 KiB block, hardware ECC 8 bit/512 B (16 bit/1024 B), read-only
pstore bytes=524288 all_ff=yes crc32=504bf849
reboot: Restarting system
HSAN CRG system reset
Hard Global soft reset
tiangong1 #
```

## Stage 4 前置观察

- 原厂 `gemac2@2` 的 MMIO 为 `0x14400000/0x10000`，数据面端口 10，GMII 连接 `mdio0` 的 PHY 地址 3。GEMAC2 门控为 ITF `0x1020[7]`，逻辑和 MAC 复位为 ITF `0x101c[7:6]`。本轮 U-Boot TFTP 再次报告 `1000/full`。
- PIE MMIO 为 `0x12080000/0x10000`，GIC SPI 58–61，`hwver=0x310`。PIE 门控为 PERI `0x254[0]`，复位为 PERI `0x454[0]`。`hi_kpie.ko` 反汇编显示 RX IRQ 状态为 `0x300 + 4 × 通道` 的位 0，RX 读指针为 `0x300c + 0x10 × 通道` 的低 16 位，TX 写指针用 `0x2008 + 0x10 × 通道`。写 TX 指针前有 DMA 写屏障。
