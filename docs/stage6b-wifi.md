# HBMB Stage 6b 无线 AP、STA 与 TX 诊断

2026-11-30 在 HBMB 600、Linux 6.18.65 和 Intel AX211 台架验证。原版 hostapd 2.12 进入 `AP-ENABLED`，AX211 以 802.11ax、WPA2-PSK/CCMP 关联。驱动通过真实 STA 连接和断开回调声明 nl80211 能力。独立的 2.4 GHz STA 试验用原版 wpa_supplicant 2.12 完成认证、关联、WPA2 四次握手和主动断开。 [驱动](../port/stage6b_wifi/kernel/drivers/net/wireless/hisilicon/hsan-wifi/boot.c)

## 实机结果

| 模式 | 信道 | 每方向校验载荷 | AX211 → 光猫 | 光猫 → AX211 | AX211 PHY / RSSI |
| --- | ---: | ---: | ---: | ---: | --- |
| 2.4 GHz HE20 | 6 | 50 MiB | 3.490 Mb/s | 0.777 Mb/s | 287 Mb/s / −18 dBm¹ |
| 5 GHz HE20 | 149 | 1 MiB | 19.196 Mb/s | 4.401 Mb/s | 287 Mb/s / −21 dBm |
| 5 GHz HE40 | 149 | 1 MiB | 14.122 Mb/s | 4.438 Mb/s | 574 Mb/s / −22 dBm |
| 5 GHz HE80 | 149 | 50 MiB | 21.406 Mb/s | 4.518 Mb/s | 1201 Mb/s / −22 dBm |

¹ PHY 和 RSSI 来自同模式的另一次实机测试。

各方向均独立比对发送端与接收端的长度及 SHA-256。使用 CN 签名监管域验证了 5 GHz 信道 149。原厂代码和实机 RX 路径显示两频段使用独立 MAC 设备。当前端口使用单 `wiphy` 和单 `wlan0`，双频同时广播待验证。

移除了 HCC 数据发送的固定 20 ms 帧间隔，队列根据 MAC 完成事件和占用量停止与唤醒。2.4 GHz 含并行 TCP 压力的早轮增加 38 次 TX 超时，原版 hostapd 复验增加 16 次，其中双向 50 MiB 传输区间增加 15 次。5 GHz HE80 双向 50 MiB 测量区间 TX 超时无增量。

板级回归核对双核 SMP、7 个保留内存区和 11 个只读 SPI-NAND 分区。经 `/dev/mtd3ro` 抽检 `enva` 与备份 SHA-256 一致。两颗 PHY 均被探测，已接线的 `eth0` 以千兆全双工完成双向各 112 MiB 有线 TCP 校验。四路 LED 与 S1/S2 按键事件已复验。

## 原生 TX MSDU 仍待验收

原厂主机写入 MAC Common `0x26043074/78` 的表基址，WCPU 读取同一低地址寄存器。实机读回 ACP 基址 `0x2720b360`，对应 WCPU 地址 `0x00a0b360`。原厂软件按 `base + 32 × (8 × user + TID)` 计算表项。队列 0 的数据 PPDU 使用 peer 32、TID 0，对应 ACP `0x2720d360`。

最后一轮 2.4 GHz 短测发布 28 项，SPI 75 收到 80,288 次中断，BA FIFO 写回 81,397 条报告。四个链路消费指针均为零，DMA 回收为零。改变 MAC Global `+0x3e4` bit 4、BA 有效位模式、表初始化时序及链路 1 BA 环配置，均未恢复取包。切换 BA 有效位模式会改变报告尾字，前三字仍为零。

当前证据将故障收窄到 WCPU 提交 PPDU 之后、MAC 推进 MSDU 消费指针之前。MAC 实际读表及触发空 BA 的硬件条件仍待确认。原生 TX 路径须显式启用，真实出帧短测尚未通过，原版 hostapd 的原生 TX 双向各 50 MiB 资格长测仍待执行。

## 构建

先完成 [Stage 1–5 构建](../README.md#构建)。按 [Stage 6 固件提取说明](stage6-wifi.md#固件与驱动) 准备本机固件与校准数据。默认从 `port/stage6_wifi/firmware/` 读取，也可设置 `HSAN_WIFI_FIRMWARE_DIR`。

将 `iw-6.17.tar.xz`、`hostapd-2.12.tar.gz` 和 `libnl-3.11.0.tar.gz` 放入 `build/stage6_wifi/downloads/`。脚本会校验归档及签名监管数据库，并从独立目录构建原版 hostapd。支持 `CROSS_COMPILE`、`BUSYBOX_CC` 和 `QEMU_ARM`。

```sh
bash port/stage6b_wifi/build-tools.sh
bash port/stage6b_wifi/build.sh
```

需要独立 STA 试验时，运行以下命令。构建脚本可下载并校验原版 wpa_supplicant 2.12，也可接受本地归档作为参数。

```sh
bash port/stage6b_wifi/build-sta-tools.sh
WPA_STATION_BENCH=1 bash port/stage6b_wifi/build.sh
```

镜像、DTB 和 `SHA256SUMS` 生成在 `build/stage6b_wifi/artifacts/`。构建核对 FMC 驱动与 Stage 5 一致，并检查 7 个保留区与 11 个只读分区。

## Windows RAM/TFTP 台架

安装 [Python 依赖](../requirements.txt)。用实际串口和有线地址替换示例值。5 GHz 台架配置使用 CN 和信道 149，需要设备在该监管域内。

```powershell
python port/stage6b_wifi/bench.py build/stage6b_wifi/artifacts --serial-port COM4 --host-ip 192.0.2.1 --board-ip 192.0.2.2 --ap-only
python port/stage6b_wifi/bench.py build/stage6b_wifi/artifacts --serial-port COM4 --host-ip 192.0.2.1 --board-ip 192.0.2.2 --band 5g --width 80 --mib 50
```

无线数据默认使用 HCC 路径。`--native-tx --mib 1` 在 2.4 GHz 启用原生 TX 短测，检查发送、IRQ、回收、超时和队列排空。`--sta-join` 在独立 RAM 启动中使用带原版 wpa_supplicant 的镜像。`--regression` 从 `--backup` 指定目录读取本机 `enva.bin` 的摘要。`--log` 可指定串口日志。

台架在 WCPU 和无线 DMA 探测前检查生效的 42 秒 `dw_wdt`。内核、initramfs 和 DTB 经 TFTP 进入 RAM，以 `bootm` 原位交接 DTB。试验使用只读 NAND 分区，结束后软复位到 `tiangong1 #` 并释放串口。
