# HSAN Tiangong1 Mainline Linux

海思 HSAN Tiangong1 HBMB（板号 600）的主线 Linux 移植。已在实机上通过 U-Boot TFTP 启动 Linux 6.18.65 与 BusyBox 1.37.0。Stage 3 接入只读 FMC SPI-NAND、硬件 ECC 和原厂 11 个分区，全片读回的分区 SHA-256 均与原厂备份一致。Stage 5 接入 GEMAC2/GEMAC3 双千兆、面板 LED 和 S1/S2 侧键，并在两个网口完成双向 TCP 校验。

Mainline Linux bring-up for the HSAN Tiangong1 HBMB board (ID 600). Stage 3 adds read-only FMC SPI-NAND with hardware ECC and verifies all 11 factory partitions against the U-Boot backup. Stage 5 validates both gigabit ports, four panel LEDs, and both side buttons.

Stage 6 在 HBMB 600 实机验证了 2.4 GHz、20 MHz 的 802.11ax AP。开放式和 WPA2-PSK/CCMP 均通过 AX211 的 802.11ax 关联、双向各 50 包 ping 和 10 MiB 无线 TCP SHA-256 校验。双千兆口、S1/S2 和 NAND 只读保护均通过回归。

Stage 6b 默认支持原版 hostapd 2.12。AX211 通过 2.4 GHz HE20 和 5 GHz HE20/40/80 的 WPA2-PSK/CCMP 验证。2.4 GHz HE20 与 5 GHz HE80 均完成双向各 50 MiB TCP SHA-256 校验，TX 超时增量为零。原生 TX MSDU 取包仍待定位，默认数据路径使用 HCC 完成事件驱动。

Stage 6c 从 RAM 启动原厂 Linux 5.10，在真实下行流量中记录了 MAC TX 消费指针推进，并与主线 6.18.65 的原生 TX 故障现场对照。主线取包条件仍待确认，当前默认数据路径继续使用 Stage 6b 的 HCC 完成事件。

Stage 6d 在实机确认 TX 环游标 bit 15 为绕回相位，并完成原厂 WOE、原厂 CPU 与主线原生 TX 的寄存器对照。coherent DMA、载荷地址偏移和 MAC Global 控制位试验均未恢复主线取包。交付镜像采用已验收的 HCC 完成路径。

Stage 6e 修正 WCPU 链路 peer 索引与双频硬件链路映射，发布镜像默认采用原生 MAC TX。原版 hostapd 2.12 在 2.4 GHz HE20 和 5 GHz HE80 均通过双向各 50 MiB TCP 与 SHA-256 校验，DMA 提交与回收计数一致，TX 超时为零。

Stage 6f 在 5 GHz HE80 加入 STA 能力同步、RX A-MPDU、NAPI/GRO 和原生 TX 批量提交。AX211 双向各 100 MiB 实测上行 128.129 Mb/s、下行 22.435 Mb/s，SHA-256 一致。TX ADDBA 可以建立会话，硬件多帧 TX 聚合与下行百兆仍待验证。已验收镜像仍为 Stage 6e。

Stage 6g 在原厂 5.10 纯 RAM 环境验证了 5 GHz HE80 ↔ 千兆 LAN 双向 IFC 硬件转发，实测 174.211 / 307.370 Mb/s。主线 6.18.65 的可选 WID 2007 诊断将 5 GHz CPU 模式下行从 12.274 Mb/s 提高到 247.452–279.620 Mb/s。主线硬件卸载推进到 IFC 只读预检。

Stage 6h–6m 推进主线静态 NAPT／IFC／WOE 转发：5 GHz HE80 双向各 100 MiB 的一次实测为上行 97.296、下行 491.587 Mb/s，双向 SHA-256 一致。标准 nftables 动态硬件卸载尚未完成实机验收。

Stage 6n–6o 实现标准 nftables 动态硬件流，并修正 RX BA 邮箱字序及普通流退役对站点重排状态的影响。5 GHz HE80 动态卸载连续三轮上行 274.356–296.403 Mb/s、下行 373.814–456.431 Mb/s；生命周期严格验收仍有一项命令消费条件待闭环。

Stage 6p–6u 记录 HE80 性能对照、DFS 门控、雷达消息处理和 HE160 实验。Stage 6u open-3 在 AX211 上取得双向 2402 Mb/s 关联；open-4 验证软件雷达注入后的停发和同次启动内重新准入限制，真实雷达及跨重启停用期限仍待验收。

Stage 6v 将动态硬件卸载扩展至最多 64 对 IPv4 TCP／UDP 流，并验证多流生命周期和满表回退。HE160 P8 下行一次实测 739.077 Mb/s；吞吐波动、真实雷达及跨重启停用期限仍待进一步验证。

Stage 7a–7b-2 推进 PON/BOSA 只读诊断与 GPON 接收：无光纤 RAM 台架完成冷态门控、接收初始化及无线卸载回归；插纤接收、实时 CDR 锁定和发射安全仍待独立验证。

Stage 8a 完成 OpenWrt 25.12.0 纯 RAM 启动，并在实机验证 UCI 无线、firewall4 硬件卸载与只读 NAND 审计。构建和复测依赖此前封存的构建输入及台架环境。

Stage 8a-2–8a-5 增加 LuCI、VLAN 和双射频支持，并开展无线及有线性能实验。Stage 8a-5 的候选仍是 RAM 测试镜像：CH6 下行、有线接收零丢包及双口场景尚未完成验收。

- [Stage 8a-2–8a-5 实验进展与限制](docs/stage8a2-8a5.md)
- [Stage 8a OpenWrt RAM 构建与实机结果](docs/stage8a-openwrt.md)
- [Stage 7 PON/BOSA 与 GPON 接收实验](docs/stage7-pon.md)
- [Stage 6v 多流硬件卸载与实机结果](docs/stage6v-multiflow.md)
- [Stage 6p–6u 性能与 HE160 实验](docs/stage6u-he160.md)
- [Stage 6n–6o 动态卸载与实机结果](docs/stage6o-hw-offload.md)
- [Stage 6h–6m 硬件转发进展与限制](docs/stage6m-hw-offload.md)
- [Stage 6g 原厂 WOE 对照、WID 2007 与主线 IFC 预检](docs/stage6g-hw-offload.md)
- [Stage 6f 5 GHz 性能、ADDBA 对照与复测](docs/stage6f-wifi.md)
- [Stage 6e 原生 MAC TX 根因、构建与双频验收](docs/stage6e-wifi.md)
- [Stage 6d TX 环、DMA 与 MAC 寄存器差分](docs/stage6d-wifi.md)
- [Stage 6c 原厂与主线 TX 实机对照](docs/stage6c-wifi.md)
- [Stage 6b 无线 AP、STA 和原生 TX 诊断](docs/stage6b-wifi.md)
- [Stage 6 无线 AP、构建与实机验收](docs/stage6-wifi.md)
- [Stage 5 双千兆、GPIO 与无线摸底](docs/stage5.md)
- [Stage 4 GEMAC2 千兆以太网与 PIE DMA](docs/stage4.md)
- [Stage 3 只读 SPI-NAND、ECC 与全盘校验](docs/stage3.md)
- [Stage 2 里程碑与实机日志摘录](docs/stage2.md)
- [Stage 1 板级参数、实机结果与外设计划](docs/bringup.md)

## 构建

在无空格的路径下准备 Linux 构建环境。需要 ARM EABI 交叉工具链、能静态链接软浮点 ARM 用户态的 C 库、QEMU ARM 用户态、Kbuild 依赖、GNU `patch` 和 U-Boot 的 `mkimage`。脚本默认查找 `arm-linux-gnueabi-gcc`，可通过 `CROSS_COMPILE` 指定工具链前缀，通过 `BUSYBOX_CC` 指定独立的用户态编译器。实机基线使用 GCC 14.2.0 和 musl。

将源码发布包解压到 `src/linux-6.18.65/` 和 `src/busybox-1.37.0/`，然后运行构建脚本。源码发布入口为 [Linux 6.x](https://cdn.kernel.org/pub/linux/kernel/v6.x/) 和 [BusyBox](https://busybox.net/downloads/)。

```sh
bash port/build.sh
bash port/stage2/build.sh
bash port/stage3/build.sh
bash port/stage4/build.sh
bash port/stage5/build.sh
```

第一个脚本生成 Stage 1 基线和 `build/artifacts/` 回退产物。第二个脚本复用基线配置与 initramfs，在 `build/stage2/artifacts/` 生成 `uImage-hbmb-stage2`、完整内存和低内存 DTB，以及 SHA-256 清单。构建时会通过 Cortex-A9 QEMU 检查静态 BusyBox 的必需 applet。默认使用 `qemu-arm`，也支持 `qemu-arm-static` 或通过 `QEMU_ARM` 指定路径。

第三个脚本在 `build/stage3/` 构建独立的内核源码副本，并将 Stage 3 镜像、DTB 和 SHA-256 清单存入 `build/stage3/artifacts/`。编译实机校验工具需要用户态工具链的 `<mtd/mtd-user.h>` 提供 `MEMREAD` 接口。

Stage 4 和 Stage 5 分别在 `build/stage4/artifacts/` 和 `build/stage5/artifacts/` 生成镜像、DTB 和 SHA-256 清单。

Stage 6 复用 Stage 5 构建结果，再组装独立的无线 RAM initramfs。原厂文件从本机备份提取，工具依赖和生成步骤见 [Stage 6 构建说明](docs/stage6-wifi.md#构建)。

Stage 6b 使用独立内核构建目录，原版 hostapd 与可选 STA 测试工具见 [Stage 6b 构建说明](docs/stage6b-wifi.md#构建)。

Stage 6e 在独立内核构建目录应用原生 TX 补丁，复用 Stage 6b 的原版 hostapd 和板级 DTB。发布镜像与故障对照的生成步骤见 [Stage 6e 构建说明](docs/stage6e-wifi.md#构建与复测)。

## RAM 启动

Stage 5 可通过 LAN1 或 LAN2 启动。双口 TCP、LED 与按键的验收步骤见 [Stage 5 文档](docs/stage5.md)。

Stage 4 从 LAN2 启动，使用 Windows 串口主机执行双向 ICMP 与 DMA 负载验证。完整命令见 [Stage 4 文档](docs/stage4.md)。

对于 Stage 3，准备该设备的 11 个分区备份和记录 SHA-256 的 `backup/SHA256SUMS.txt`。以下命令从 U-Boot 提示符启动，在板上比对分区摘要并读取 ECC、坏块和只读保护状态，最后软重启回到 U-Boot。验证脚本需要 Python 3.11 或更新版本，串口输出保存到 `stage3.log`。

```sh
python -m pip install -r requirements.txt
python tools/stage3.py --serial-port COM4 --host-ip 192.0.2.1 --board-ip 192.0.2.2 --directory build/stage3/artifacts --backup backup
```

将 `build/stage2/artifacts/` 中的 uImage 和两份 DTB 放到串口主机的镜像目录。用本地串口、IPv4 地址和镜像目录替换下方示例。

```sh
python -m pip install -r requirements.txt
python tools/stage2.py --serial-port COM4 --host-ip 192.0.2.1 --board-ip 192.0.2.2 --directory build/stage2/artifacts
```

脚本以 115200 8N1、关闭流控监听串口，连接已有的 U-Boot 提示符或在上电时自动发送 `ty` 加回车。它先用低内存 DTB 验证 SMP 和重启，再用完整内存 DTB 验证保留区、双核中断及并发校验，最后回到 `tiangong1 #`。串口输出保存到 `stage2.log`。已确认低内存配置时可用 `--full-only`。

使用 Stage 1 回退产物时，先在设备上电倒计时输入 `ty`，再运行原有脚本。

```sh
python tools/ram_boot.py --serial-port COM4 --host-ip 192.0.2.1 --board-ip 192.0.2.2 --directory build/artifacts
```

脚本会临时配置 U-Boot 网络、启动支持下载的本地 TFTP 服务、校验 RAM 中的两份镜像并执行 `bootm`，将串口结果保存到 `bringup_log.txt`。`--preflight-only` 在 U-Boot 验证镜像后停住。启动测试仅使用 RAM，内核关闭 MTD。

## 原厂资料复核

拥有本机固件备份时，可以在本地提取 FDT 和 UBI 中的 SquashFS。`backup/`、`analysis/` 与生成物目录均由 Git 忽略。

```sh
python tools/extract_firmware.py backup analysis
fdtoverlay -i analysis/base.dtb -o analysis/stock_600.dtb analysis/kernela-005ab570.dtb
dtc -E no-node_name_not_empty -I dtb -O dts -o analysis/stock_600.dts analysis/stock_600.dtb
```

板级 DTS 的 SPDX 许可证为 `GPL-2.0-only`，许可证正文见 [GPL v2](LICENSES/GPL-2.0-only.txt)。
