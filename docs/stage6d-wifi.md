# HBMB Stage 6d TX 环、DMA 与 MAC 寄存器差分

2026-11-30 在同一块 HBMB 600 和 Intel AX211 上对照原厂 RAM Linux 5.10 的 WOE、CPU 模式与 Linux 6.18.65 的原生 TX 诊断。原厂两种模式均完成 1 KiB 与 4 MiB 下行 TCP。主线故障范围仍在 WCPU 发布数据 PPDU 与 MAC 更新链路 0 MSDU 消费字之间。现有报告没有给出取包拒绝原因，具体门控条件仍待证实。 [Stage 6c 实机对照](stage6c-wifi.md)

## MSDU 游标与 DMA

原厂 CPU 模式的 peer 0/TID 0 位于 `0x2720b360`，主线 peer 32/TID 0 位于同一 LUT 的 `0x2720d360`。CPU 模式在开 AP 前和关联后短测前均读到全零表项。

| 原厂 CPU 模式采样 | 表项 `+0x08` 生产字 | 表项 `+0x10` 消费字 |
| --- | --- | --- |
| 开 AP 前 | `00000000` | `00000000` |
| AX211 收齐 1 KiB，环推进 5 槽 | `10fc0005` | `00050005` |
| 后续 4 MiB 排空 | `10fc800b` | `000b800b` |
| 独立轮次的 4 MiB 排空 | `10fc8006` | `00068006` |

原厂 `hmac_tx_msdu_ring_push` 用低 15 位索引槽，索引归零时翻转 bit 15。发布函数写生产字的低半字，消费者用消费字的低半字。两游标同索引同相位时为空，同索引异相位时为满。主线 `tg1_ring_advance()` 与 `tg1_ring_count()` 使用相同编码。原厂与主线环深分别为 4,096 和 2,048，Stage 6c 已单独测试匹配原厂深度。 [主线环实现](../port/stage6b_wifi/kernel/drivers/net/wireless/hisilicon/hsan-wifi/boot.c)

原厂 CPU 环的成功样本使用 `0x85708000/0x8570c000` 两列 DMA 数组，载荷地址覆盖 `0x82xxxxxx`、`0x84xxxxxx`、`0x85xxxxxx` 与 `0x86xxxxxx`。这些地址位于普通 DDR。LUT 使用 Wi-Fi 保留区的 ACP 别名。原厂平台地址转换对普通 DDR 保持原地址。主线实测环数组位于 `0x82xxxxxx`，原生路径的数组本来就使用 `dmam_alloc_coherent()`。隔离补丁把载荷也改为 `dma_alloc_coherent()`，并在 `dma_wmb()` 发布后回读表项、槽、零头和 Ethernet 帧头。独立偏移试验复现原厂成功样本中的载荷地址低两位 `2`。 [coherent 补丁](../port/stage6d_wifi/native-coherent.patch) · [载荷偏移补丁](../port/stage6d_wifi/native-coherent-offset.patch)

## 寄存器对照

每种模式读取并复读 15,383 个 DWORD，覆盖 Wi-Fi 子系统 `0x26040000`、MAC Common/LUT/PPU/Crypto `0x26043000`–`0x26046fff`、双频段 MAC/TX/RX `0x26053000`–`0x26057fff` 与 `0x26063000`–`0x26067fff`，另含确认过的桥接寄存器和共享信箱。原厂在成功传输后读取，主线在短测并暂停 WCPU 原生调度后读取。

| 复读对照 | 首遍变化字数 | 有可识别动态差异 | 有复读稳定差异 |
| --- | ---: | ---: | ---: |
| WOE 对 CPU | 102 | 75 | 52 |
| CPU 对主线 | 136 | 85 | 81 |

同一 DWORD 可同时包含动态位和稳定差异位。差分工具保留原始读值、复读值、XOR 和对应位号。 [差分工具](../port/stage6d_wifi/diff-registers.py)

| 地址 | 核对结果 |
| --- | --- |
| `0x26043074/78` | WOE 的 LUT 位于 Fermion DDR，原厂 CPU 与主线均使用 `0x2720b360`。 |
| `0x26044008[6]` | 原厂 WOE 与 CPU 的 BA 报告有效模式位不同。CPU 与主线同为 `0x34`。 |
| `0x260430b8`、`0x26053408` / `0x26063408` | Common 及频段中断掩码。主线链路 0 的 BA 完成 IRQ 正常确认。 |
| `0x26044064/70` | 第二路 BA 环深度及基址。此前单独补齐主线第二路 BA 环，链路 0 仍为零消费。 |
| `0x26045134/3c`、`0x2604524c/54` | WCPU 用 PPU 地址和区间长度给 HCC 报告选择所属频段。 |
| `0x2605333c[11]`、`0x26053340[7]` | 两个 WCPU 读改写位在原厂两种模式同值。主线对齐后分别读回 `c0731b01` 和 `00000059`，短测后仍为同值。 |
| `0x26040108`、`0x26040250/54/84` | DDR 基址、重映射边界及偏移一致。 |

## 主线短测与板级回归

主线短测使用原版 hostapd 2.12、WPA2-PSK/CCMP、2.4 GHz 信道 6。计数取自暂停调度前，四轮链路 0 消费者均为 `0x0000`。

| 主线对照 | 提交 / 回收 | SPI 75 IRQ | 无进展 BA |
| --- | ---: | ---: | ---: |
| Stage 6b 原始诊断 | 24 / 0 | 56,311 | 57,319 |
| coherent 环与载荷 | 24 / 0 | 53,682 | 55,493 |
| coherent 加两字节载荷偏移 | 24 / 0 | 57,747 | 58,795 |
| 对齐两个原厂 MAC Global 位 | 27 / 0 | 52,669 | 54,773 |

原生短测未达到进入双频长测的条件。默认 HCC 路径在 Stage 6b 完成双向各 50 MiB TCP 与 SHA-256。2.4 GHz HE20 的上行／下行为 2.612／0.717 Mb/s，5 GHz HE80 为 21.021／4.537 Mb/s。 [Stage 6b 吞吐基线](stage6b-wifi.md)

实机通过双核 SMP、7 个保留区、11 个 SPI-NAND 分区只读标志、双千兆 PHY 及四路 LED 复验。LAN1 双向各 112 MiB TCP 的 SHA-256 通过，上行 440.53 Mb/s，下行 218.87 Mb/s。原厂从禁用 FMC 的 DTB 与纯 RAM initramfs 启动。末轮主线只读抽检 `enva`、`rootfsa`、`pstore`、`exapp`，均与备份 SHA-256 一致。最后经 `reboot -f` 回到 `tiangong1 #` 并释放串口。Stage 7 可基于 HCC 路径进行 OpenWrt 打包。

## 构建和复测

先构建 Stage 6b 镜像和 Stage 6c 原厂 RAM 产物。以下构建命令使用 ARM EABI 工具链。若系统采用其他工具链，指定 `CROSS_COMPILE`，并用 `BUSYBOX_CC` 指定静态用户态编译器。 [原厂 RAM 构建步骤](stage6c-wifi.md#构建和采样)

```sh
bash port/stage6d_wifi/build-coherent.sh coherent
bash port/stage6d_wifi/build-coherent.sh coherent-offset

mkdir -p tftp/stage6d_wifi/baseline tftp/stage6d_wifi/stock
cp -a build/stage6b_wifi/artifacts/. tftp/stage6d_wifi/baseline/
cp -a build/stage6c_wifi/artifacts/. tftp/stage6d_wifi/stock/
python3 port/stage6c_wifi/package-mainline-probe.py \
  tftp/stage6d_wifi/baseline tftp/stage6d_wifi/stock/tx-peek tftp/stage6d_wifi/mainline
for variant in coherent coherent-offset; do
  python3 port/stage6c_wifi/package-mainline-probe.py \
    tftp/stage6d_wifi/baseline tftp/stage6d_wifi/stock/tx-peek "tftp/stage6d_wifi/$variant" \
    --kernel-dir "build/stage6d_wifi/$variant"
done
```

MAC Global 对照需要将固定掩码探针编入独立 RAM initrd。探针在每次寄存器写入前核验 42 秒 `dw_wdt`，并打印写入前值与回读值。

```sh
"${BUSYBOX_CC:-arm-linux-gnueabi-gcc}" -march=armv7-a -mtune=cortex-a9 -static -Os \
  -Wall -Wextra -Werror port/stage6d_wifi/mac-global-probe.c -o build/stage6d_wifi/mac-global-probe
python3 port/stage6d_wifi/package-mac-global-probe.py \
  tftp/stage6d_wifi/mainline build/stage6d_wifi/mac-global-probe tftp/stage6d_wifi/mainline-stock-global
```

将 `tftp/stage6d_wifi/` 和对应的本机 `backup/SHA256SUMS.txt` 放到 Windows AX211 台架的仓库目录，安装 `requirements.txt`，从 U-Boot 提示符运行。命令中的串口和地址按台架修改。

```powershell
$bench = @('--serial-port', 'COM4', '--host-ip', '192.0.2.1', '--board-ip', '192.0.2.2')
foreach ($mode in 'cpu', 'woe', 'mainline', 'coherent', 'coherent-offset') {
  python port/stage6d_wifi/capture.py $mode @bench
  if ($LASTEXITCODE -ne 0) { throw "Capture failed for $mode" }
}
python port/stage6d_wifi/capture.py mainline --stock-global-control @bench
python port/stage6d_wifi/capture.py regression @bench
python port/stage6d_wifi/diff-registers.py analysis/stage6d_wifi stock-woe stock-cpu
python port/stage6d_wifi/diff-registers.py analysis/stage6d_wifi stock-cpu mainline
```

原始日志和转储输出至 `analysis/stage6d_wifi/`。可用 `audit` 单独执行主线只读 NAND 核验。若持有从本机备份生成的 IDA 数据库，可对副本用 `idat -A -pARM:ARMv7-A -S...` 运行导出脚本。 [原厂主机导出](../port/stage6d_wifi/export-tx-registers.py) · [WCPU MMIO 导出](../port/stage6d_wifi/export-wcpu-mmio.py)
