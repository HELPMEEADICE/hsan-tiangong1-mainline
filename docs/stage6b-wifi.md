# HBMB Stage 6b 无线 AP、STA 与 TX 诊断

2026-11-30 在 HBMB 600、Linux 6.18.65 和 Intel AX211 台架验证。原版 hostapd 2.12 进入 `AP-ENABLED`，四个 EDCA 队列均配置成功，AX211 以 802.11ax、WPA2-PSK/CCMP 关联。驱动默认注册 AP 和 STA 模式，并提供实际的 nl80211 STA 连接和断开回调。此前独立的 2.4 GHz STA 试验用原版 wpa_supplicant 2.12 完成认证、关联、WPA2 四次握手和主动断开。 [驱动](../port/stage6b_wifi/kernel/drivers/net/wireless/hisilicon/hsan-wifi/boot.c)

## 实机结果

| 模式 | 信道 | 每方向校验载荷 | AX211 → 光猫 | 光猫 → AX211 | AX211 PHY / RSSI |
| --- | ---: | ---: | ---: | ---: | --- |
| 2.4 GHz HE20 | 6 | 50 MiB | 2.612 Mb/s | 0.717 Mb/s | 287 Mb/s / −18 dBm |
| 5 GHz HE20 | 149 | 1 MiB | 13.422 Mb/s | 4.401 Mb/s | 287 Mb/s / −22 dBm |
| 5 GHz HE40 | 149 | 1 MiB | 13.774 Mb/s | 4.401 Mb/s | 574 Mb/s / −22 dBm |
| 5 GHz HE80 | 149 | 50 MiB | 21.021 Mb/s | 4.537 Mb/s | 1201 Mb/s / −23 dBm |

各方向均独立比对发送端与接收端的长度及 SHA-256。使用 CN 签名监管域验证了 5 GHz 信道 149。原厂代码和实机 RX 路径显示两频段使用独立 MAC 设备。当前端口使用单 `wiphy` 和单 `wlan0`，双频同时广播待验证。

HCC 数据队列在 MAC 完成事件到达时归还发送名额，在占用 64/32 槽时停队和唤醒。完成等待上限为 200 ms，发送无固定帧间隔。2.4 GHz 长测观察到 85 次完成等待超过之前的 40 ms 上限，最长 138 ms。四轮无线传输的 TX 超时和 SPI 75 计数均无增量。2.4 GHz 长测另有 27 次非超时发送失败，HE80 有 1 次。两轮长测结束时软件队列与在途帧均归零，HCC 提交、消费和复制计数一致。长期内存泄漏仍缺少稳态复测。

板级回归核对双核 SMP、7 个保留内存区和 11 个只读 SPI-NAND 分区。经 `/dev/mtd3ro` 抽检 `enva` 与备份 SHA-256 一致。两颗 PHY 均被探测，已接线的 LAN1（`eth0`）以千兆全双工完成双向各 112 MiB 有线 TCP 校验。四路 LED 亮灭回读及 GPIO 按键输入注册通过。LAN2 流量和 S1/S2 实际按放沿用历史实机记录。

## 原生 TX MSDU 仍待验收

原厂主机写入 MAC Common `0x26043074/78` 的表基址，WCPU 读取同一低地址寄存器。实机读回 ACP 基址 `0x2720b360`，对应 WCPU 地址 `0x00a0b360`。原厂软件按 `base + 32 × (8 × user + TID)` 计算表项。队列 0 的数据 PPDU 使用 peer 32、TID 0，对应 ACP `0x2720d360`。

首次发布后通过 A9 ACP 窗口回读表项。前三个 DWORD 为 `82748000 8274a000 100b0001`，分别是控制数组、地址数组和生产指针字，四个链路消费指针均为零。前五次 SPI 75 的 Common 状态均为 `00000004`，写一清除后为 `00000000`。BA 的 WR 依次从 `00000001` 到 `00000005`，RD 写回值每次与 WR 相同。五次均读到新的 16 字节报告 `00000000 00000000 00000000 90000020`。原厂解析从尾字取出 peer 32、TID 0、valid 1 和 mode 1。

第二轮经 HCC 0/41 关闭 WCPU 调度后，调度配置从 `0x101` 变为 `0x100`。其后两次采样的 WCPU 选中计数、SPI 75 和 BA 报告分别停在 71,181、70,413 与 71,300。24 个已提交 MSDU 的消费与 DMA 回收仍为零。反复提交 PPDU 并写出空 BA 产生了中断风暴。故障边界位于 WCPU 提交数据 PPDU 之后、MAC 推进 MSDU 消费指针之前。MAC 取包的具体条件仍待定位。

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
python port/stage6b_wifi/bench.py build/stage6b_wifi/artifacts --serial-port COM4 --host-ip 192.0.2.1 --board-ip 192.0.2.2 --band 2g --mib 50 --timeout 700
python port/stage6b_wifi/bench.py build/stage6b_wifi/artifacts --serial-port COM4 --host-ip 192.0.2.1 --board-ip 192.0.2.2 --band 5g --width 80 --mib 50
```

无线数据默认使用 HCC 路径。每方向至少 50 MiB 的测试同时检查零 TX 超时、SPI 75 计数和环是否排空。`--native-tx --mib 1` 在 2.4 GHz 启用原生 TX 短测，可加 `--pause-native-tx` 比较 WCPU 调度停用前后的 BA 与 IRQ 计数。`--sta-join` 使用带原版 wpa_supplicant 的镜像。`--regression` 从 `--backup` 指定目录读取本机 `enva.bin` 的摘要。`--physical-regression` 另验收实际按放和双口流量。`--log` 可指定串口日志。

台架在 WCPU 和无线 DMA 探测前检查生效的 42 秒 `dw_wdt`。内核、initramfs 和 DTB 经 TFTP 进入 RAM，以 `bootm` 原位交接 DTB。试验使用只读 NAND 分区，结束后软复位到 `tiangong1 #` 并释放串口。
