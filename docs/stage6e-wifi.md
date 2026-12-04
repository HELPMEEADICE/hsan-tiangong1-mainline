# HBMB Stage 6e 原生 MAC TX

2026-12-04 在 HBMB 600 上完成 Linux 6.18.65 原生 MAC TX 的短测和双频验收。发布内核在提供 BA IRQ 的设备上默认启用原生 AP TX。管理帧继续通过 HCC，数据缓冲用 `DMA_BIDIRECTIONAL` 覆盖 MAC 对缓冲头的写回，并保留发布屏障和发送队列流控。 [Stage 6b 基线](stage6b-wifi.md) · [Stage 6d 对照](stage6d-wifi.md) · [默认启用补丁](../port/stage6e_wifi/native-default.patch)

## 取包门控

WCPU 用 `link_peer - 160` 换算链路 peer，再按 `LUT + 32 × (8 × main_peer + TID)` 取主机 MSDU 环。原厂 CPU 首站使用 `0/160`。旧主线登记 `32/160`，使链路路径查到 peer 0，而主机条目提交在 peer 32。单变量补丁改用 `32/192`，保留旧主线的环深、DMA 分配、调度消息与中断配置，恢复链路 0 消费。 [索引补丁](../port/stage6e_wifi/link-peer-offset.patch)

| 2.4 GHz 对照 | 主 / 链路 peer | 环生产 / 消费 | DMA 提交 / 回收 | SPI 75 / 无进展 BA | AX211 TCP |
| --- | --- | --- | ---: | ---: | --- |
| 6.18.65 原生诊断 | `32/160` | `000f/0000` | 15 / 0 | 49,650 / 50,266 | 超时 |
| 6.18.65 单变量修复 | `32/192` | `0005/0005` | 5 / 5 | 5 / 0 | 1 KiB 完整 |

5 GHz 还需把调度消息、通知字、LUT、消费字和 BA 路由统一设为硬件链路 1。该配置使用 HCC `0/41` 的 byte 2 为 1，通知地址 `0x2401094c`，MAC Global `+0x1c[1:0]` 为 1，LUT 属性 bit 29、消费字 `+0x14` 及 Common BA bit 3。2.4 GHz 继续用链路 0、消费字 `+0x10` 和 Common BA bit 2。发布镜像的 5 GHz 短测读回生产字 `200b0005`、消费字 `00400005`，五次提交均经 SPI 75 回收。 [调度补丁](../port/stage6e_wifi/native-band.patch) · [硬件链路补丁](../port/stage6e_wifi/native-band-link.patch)

## WCPU 地址、内存与 IPC 对照

WCPU 为 ARM 小端，TCM 裸镜像基址 `0`，向量从 `0x20` 读出复位入口 `0xe4`，数据路径含 Thumb-2。DDR 镜像基址 `0x800000`，A9 ACP 别名为 `0x27000000`。WCPU 上的 LUT `0xa0b360` 对应 A9 `0x2720b360`，MAC 表基址低字和高字在 `0x26043074/78`。PPDU 构建由 `sub_3C148`、`sub_3A328` 完成，门铃发布经 `sub_3BF40` 和 `sub_8E6F58`。队列 0 在 Band 0 和 Band 1 的门铃地址分别为 `0x2605409c`、`0x2606409c`。 [IDA 导出脚本](../port/stage6e_wifi/export-ida.py)

原厂 CPU 模式 1 KiB 短测以两段 512 字节写入，链路 0 生产者与消费者均为 `0005`。主线故障对照为 `000f/0000`。两侧采集了相同的 4 MiB 无线 DDR ACP 窗口、TCM、Packet RAM、完整 LUT、队列 0 PPDU、槽 0–4 的控制列与地址列，以及可读的帧缓冲。224 字节的 PPDU 采样中有 34 字节不同，首个用户索引位于 `+0x84[11:0]`，原厂为 0，主线为 32。已排空的 DMA 缓冲可以重用，原厂入队跟踪另外保存了发布时的缓冲头。 [内存采集](../port/stage6e_wifi/snapshot.sh) · [逐字节差分](../port/stage6e_wifi/diff-sram.py)

从 WCPU Ready 到关联及首轮 TCP，原厂在 ETE DMA 映射前捕获 146 条 HCC 消息，主线在 `tg1_submit` 捕获 67 条，两侧 trace buffer 均无 overrun 或丢失。两侧都有 WID 800 的队列地址注册，WCPU TCM `0x8ef80` 读回原厂 `0x85c78000`、主线 `0x82d54000`。HCC `0/59` 的负载低半字均为 `0x0400`。取包差异可通过 `0/9` 里的主 peer 和链路 peer 复现。 [IPC 采集](../port/stage6e_wifi/ipc-trace.sh) · [序列差分](../port/stage6e_wifi/diff-ipc.py)

## 实机验收

原版 hostapd 2.12，WPA2-PSK/CCMP，客户端为 Intel AX211。上行为 AX211 → 光猫，下行为光猫 → AX211。四个 TCP 方向各传送 52,428,800 字节，收发端独立计算的 SHA-256 均一致。

| 频段 | Stage 6b 上行 / 下行（Mb/s） | Stage 6e 上行 / 下行（Mb/s） | DMA 提交 / 回收 | SPI 75 增量 | TX 超时 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 2.4 GHz HE20，信道 6 | 2.612 / 0.717 | 3.472 / 6.813 | 51,498 / 51,498 | 51,482 | 0 |
| 5 GHz HE80，信道 149 | 21.021 / 4.537 | 17.944 / 19.914 | 49,642 / 49,642 | 49,147 | 0 |

两频段短测均交付 1 KiB，生产与消费游标到达 `0005`，每轮五次提交、回收及 BA IRQ，无进展 BA 为 0。长测后待回收、软件队列和在途计数均归零。2.4 GHz 的队列停止和唤醒各 13 次，5 GHz 各 1,094 次。长测的无进展报告分别为 16 和 503，DMA 在两轮中均已全部回收。`free` 和 `/proc/slabinfo` 的压测前后采样保存在台架。

双核 SMP、7 个保留区、11 个 SPI-NAND 只读分区、双千兆 PHY 与四路 LED 通过回归。LAN1 双向各 112 MiB TCP 及 SHA-256 通过，上行 367.51 Mb/s，下行 220.44 Mb/s。`enva`、`rootfsa`、`pstore` 和 `exapp` 只读摘要与备份一致。原厂阶段从禁用 FMC 的 DTB 及 RAM initramfs 启动，`rdinit=/bin/sh`。主线实机探测使用已激活的 42 秒 `dw_wdt`。全程零 Flash/NAND 擦写，结束后回到 `tiangong1 #` 并释放串口。

## 构建与复测

先完成 Stage 6b 内核、板级 DTB 和无线 RAM initramfs，以及 Stage 6c 的原厂隔离 RAM 镜像。使用从本机 NAND 备份提取的固件及校准数据。仓库的 `build/`、`tftp/`、`backup/` 和 `analysis/` 保留在本地。交叉编译器可用 `CROSS_COMPILE` 指定，静态用户态编译器可用 `BUSYBOX_CC` 单独指定。 [Stage 6b 构建](stage6b-wifi.md#构建) · [原厂 RAM 准备](stage6c-wifi.md#构建和采样)

```sh
bash port/stage6e_wifi/build-diagnostic.sh tools
bash port/stage6e_wifi/build-diagnostic.sh kernel
bash port/stage6e_wifi/build-diagnostic.sh link-peer
bash port/stage6e_wifi/build-diagnostic.sh release

mkdir -p tftp/stage6d_wifi/baseline tftp/stage6d_wifi/stock tftp/stage6e_wifi
cp -a build/stage6b_wifi/artifacts/. tftp/stage6d_wifi/baseline/
cp -a build/stage6c_wifi/artifacts/. tftp/stage6d_wifi/stock/
python3 port/stage6c_wifi/package-mainline-probe.py \
  tftp/stage6d_wifi/baseline tftp/stage6d_wifi/stock/tx-peek tftp/stage6d_wifi/mainline
cp build/stage6e_wifi/tools/wcpu-mem build/stage6e_wifi/tools/wcpu-transfer tftp/stage6e_wifi/
python3 port/stage6e_wifi/package-diagnostic.py \
  --trace-kernel build/stage6e_wifi/trace/uImage-hbmb-stage6b-wifi \
  --link-peer-kernel build/stage6e_wifi/link-peer/uImage-hbmb-stage6b-wifi \
  --release-kernel build/stage6e_wifi/release/uImage-hbmb-stage6b-wifi
```

把生成的 `tftp/` 和本机备份的 `SHA256SUMS.txt` 准备到 Windows 串口台架，安装 `requirements.txt`，从 U-Boot 提示符启动。示例地址需换为台架的有线地址。末三轮均使用同一个 Stage 6e 发布镜像。原厂和主线故障快照输出到 `analysis/stage6e_wifi/`。`tftp/stage6e_wifi/release/SHA256SUMS` 对应本次构建，仓库另存本次实机所用镜像的摘要。 [实机镜像 SHA-256](stage6e-release.sha256)

```powershell
$bench = @('--serial-port', 'COM4', '--host-ip', '192.0.2.1', '--board-ip', '192.0.2.2')
foreach ($mode in 'both', 'link-peer', 'release-2g', 'release-5g', 'regression') {
    python port/stage6e_wifi/capture.py $mode @bench
    if ($LASTEXITCODE -ne 0) { throw "Stage 6e failed for $mode" }
}
python port/stage6e_wifi/diff-sram.py
python port/stage6e_wifi/diff-ipc.py
```
