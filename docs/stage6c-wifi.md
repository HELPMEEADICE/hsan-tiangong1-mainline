# HBMB Stage 6c 原厂与主线 TX 实机对照

2026-11-30 在同一块 HBMB 600 和同一台 Intel AX211 上采样。原厂 Linux 5.10 的 WOE 和 CPU TX 两种路径各完成一次 4 MiB 下行 TCP。CPU 模式使用 `g_close_np_flag=1`，实测单播 peer 0、TID 0 的 MAC 消费字推进。主线 Linux 6.18.65 以原版 hostapd 2.12 启动 AP，打开原生 TX 诊断后提交 17 项 MSDU，回收 0 项，记录 23,408 次 SPI 75 和 24,031 条无消费进展的 BA 报告。两侧均使用 2.4 GHz HE20、信道 6、WPA2-PSK/CCMP。原厂用限速 TCP 维持采样窗口，主线用双向 ICMP 触发入队，包长和瞬时负载有差异。

## MAC 与 MSDU 实测

| 字段 | 原厂 5.10 CPU | 主线 6.18.65 原生 TX |
| --- | --- | --- |
| MAC Common LUT 基址 `0x26043074/78` | `2720b360/00000000` | `2720b360/00000000` |
| MAC Common `0x26043070`、`0x2604307c` | `0bab4108`、`00000ab3` | `0bab4108`、`00000ab3` |
| 活动期间 `0x26043200`、`0x26043274` | `00050020`、`00080808` | `00010020`、`00080800` |
| 活跃 peer/TID，32 字节表项地址 | `0/0`，`0x2720b360` | `32/0`，`0x2720d360` |
| 活动生产字 | `10fc01fc` | `100b0010` |
| 四路活动消费字 | `01fc01fc 00000000 00000000 00000000` | `00000000 00000000 00000000 00000000` |
| 排空或暂停后，生产字 / 链路 0 消费字 | `10fc8006` / `00068006` | `100b0013` / `00000000` |
| 环深度指数、A-MSDU 数量字段 | `12`、`0xf` | `11`、`0` |
| WCPU 调度 `0x27295d8c` | `00000a01` | `00000101` |

原厂 WOE 另使用 Fermion DDR 地址 `0x998b8380`。原厂 CPU 入队探针记录到 1078 字节 TCP 帧，发布控制槽前缓冲区头 20 字节全为零。两侧使用字节地址，Ethernet 帧均位于 DMA 地址 `+20`。原厂完成后的控制槽采样值为 `0x10200436`，其 bit 28 的所有权语义仍待确认。MAC 寄存器和可重用 PPDU 槽随调度变化，逐字节差异需结合各快照采样时刻解释。

## 原生 TX 实验

| 改动 | 实机结果 |
| --- | --- |
| 环指数 `12`、A-MSDU 字段 `0xf`、调度数量 `10`，并预置控制 bit 28 | 18 项提交、0 项回收、22,476 条无进展 BA |
| 使用原厂单站 peer 编号 `0/128` | 关联响应失败，未执行数据入队 |
| HCC `0/12` 使用 VAP `0` 与载荷 `+4 = 0x20` | 18 项提交、0 项回收、0 次 SPI 75，消费字为零 |
| 保留关联的 VAP `2`，只设置 `0/12` 载荷 `+4 = 0x20` | 18 项提交、0 项回收、23,589 次 SPI 75、24,402 条无进展 BA |

原厂和主线 CPU 模式的 HCC `0/59` 就绪参数均为 `0x400`。已复现的故障边界在 WCPU 提交数据 PPDU 到 MAC 更新 MSDU 消费字之间。原厂 CPU 实测表明当前 LUT 地址视图和初始化为零的缓冲头均可工作。最终取包条件仍待确认，四个实验补丁各自独立应用于诊断构建。

## 吞吐及板级回归

| 模式 | Stage 6b AX211 → 光猫 | Stage 6b 光猫 → AX211 | Stage 6c 主线原生 TX |
| --- | ---: | ---: | --- |
| 2.4 GHz HE20，信道 6 | 2.612 Mb/s | 0.717 Mb/s | 消费及 DMA 回收仍为零 |
| 5 GHz HE80，信道 149 | 21.021 Mb/s | 4.537 Mb/s | 双向 50 MiB 资格压测待原生机制通过 |

Stage 6b 速率来自每方向各 50 MiB TCP 和 SHA-256 校验。默认路径继续使用 Stage 6b 的 HCC 完成事件。 [Stage 6b 基线](stage6b-wifi.md)

原厂试验禁用 FMC，并在 RAM DTB 的 11 个分区节点保留 `read-only`。原厂 `/proc/mtd` 只有标题。回到主线后，从 11 个 `/dev/mtd*ro` 读取共 256 MiB 数据，逐分区 SHA-256 均与备份一致，`MTD_WRITEABLE` 全部清除。双核 SMP、7 个保留区、双千兆 PHY 及四路 LED 通过回归。已接线 LAN1 双向各 112 MiB TCP 与 SHA-256 通过，上行 441.18 Mb/s，下行 220.29 Mb/s。试验结束后回到 `tiangong1 #` 并释放串口。

## 构建和采样

先完成 Stage 6b 的构建。使用本机备份的 `kernela.bin` 和 `SHA256SUMS.txt`，按仓库说明合并 HBMB 600 原厂 DTB，把离线提取的 `rootfsa-squashfs.squashfs` 解包到 `analysis/rootfsa-squashfs/`，再准备无线固件及工厂校准文件。构建支持 `HSAN_STOCK_BACKUP_DIR`、`HSAN_STOCK_DTB`、`HSAN_STOCK_ROOTFS` 和 `HSAN_WIFI_FIRMWARE_DIR`，另需 `fdtget`、`fdtput`、`cpio` 和 `mkimage`。原厂镜像和采样文件保存在本地的 Git 忽略目录。 [DTB 提取](../README.md#原厂资料复核) · [固件与校准](stage6-wifi.md#固件与驱动) · [Stage 6b 构建](stage6b-wifi.md#构建)

```sh
bash port/stage6c_wifi/build-stock.sh
python3 port/stage6c_wifi/package-mainline-probe.py build/stage6b_wifi/artifacts build/stage6c_wifi/artifacts/tx-peek build/stage6c_wifi/mainline-diagnostic
```

原厂构建校验备份摘要、legacy uImage 头和载荷 CRC，使用隔离后的 DTB 及 `rdinit=/bin/sh`。模块从原厂内嵌与新建的外置 initramfs 手动加载，采样期间仅挂载 RAM 根和内核伪文件系统。主线采样在每次读取未知无线寄存器前确认 `dw_wdt` 已激活且为 42 秒。 [原厂 RAM 构建](../port/stage6c_wifi/build-stock.sh) · [模块加载链](../port/stage6c_wifi/stock-wifi.sh) · [只读采样器](../port/stage6c_wifi/tx-peek.c)

在 Windows 台架安装 `requirements.txt`，将 Stage 6b 的 `artifacts/` 内容复制到 `tftp/stage6b_wifi/`、原厂 5.10 的 `build/stage6c_wifi/artifacts/` 内容复制到 `tftp/stage6c_wifi/`，将 `mainline-diagnostic/` 复制为 `tftp/stage6c_wifi/mainline-diagnostic/`。每个镜像目录须保留对应的 `SHA256SUMS`。从 U-Boot 提示符运行，按台架网络替换下方示例地址。

```powershell
python port/stage6c_wifi/stock-probe.py --serial-port COM4 --host-ip 192.0.2.1 --board-ip 192.0.2.2 --capture --cpu --all-partitions
python port/stage6c_wifi/mainline-snapshot.py tftp/stage6c_wifi/mainline-diagnostic --reader tftp/stage6c_wifi/tx-peek --serial-port COM4 --host-ip 192.0.2.1 --board-ip 192.0.2.2
python port/stage6c_wifi/diff-tx.py analysis/stage6c_wifi/stock510-cpu-snapshot.txt analysis/stage6c_wifi/mainline618-snapshot.txt analysis/stage6c_wifi/tx-byte-diff.tsv
```

原厂采样去掉 `--cpu` 可捕获 WOE 模式。`--boot-only` 只检查原厂隔离后切回主线核验，`--trace-control` 和 `--trace-ipc` 可单独与 `--capture --cpu` 使用。差异程序按采样阶段、peer 与 TID 对齐 32 字节 LUT 表项和描述符，并报告每个不同字节的相对位置、两侧物理地址、值、XOR 与变化位号。 [原厂采样](../port/stage6c_wifi/stock-probe.py) · [主线采样](../port/stage6c_wifi/mainline-snapshot.py) · [差异程序](../port/stage6c_wifi/diff-tx.py)

需要复测某个实验时，可构建独立探针内核，并将 `build/stage6c_wifi/<补丁名去掉 .patch>` 作为 `package-mainline-probe.py --kernel-dir` 的参数。用单独的输出目录保留基准与实验镜像。 [实验内核构建](../port/stage6c_wifi/build-native-probe.sh)

```sh
bash port/stage6c_wifi/build-native-probe.sh native-ring-probe.patch
```
