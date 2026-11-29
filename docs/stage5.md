# HBMB Stage 5 验收

验收日期 2026-11-29。板号 600，U-Boot 板名 HBMB，Linux 6.18.65，Stage 4 基线 `fdea3ce`。镜像以 U-Boot `tftpboot` 装入 RAM，由 `bootm` 原位交接 DTB。内核和 DTB 的 TFTP 字节数均匹配，RAM CRC32 校验通过。Stage 5 的 FMC 源文件与 Stage 4 逐字节相同，编译后 DTB 保留 11 个 `read-only` 分区。

## 双千兆网口

| 物理口 | Linux | GEMAC / MMIO | PIE 端口 | MDIO0 |
| --- | --- | --- | --- | --- |
| LAN1 | `eth0` | GEMAC3 / `0x14480000` | 11 | C22 地址 4 |
| LAN2 | `eth1` | GEMAC2 / `0x14400000` | 10 | C22 地址 3 |

Linux 实机读取两个 PHY ID 均为 `0x20669a22`。GEMAC3 时钟为 ITF CRG `0x14000000 + 0x1020` bit 8，逻辑复位和核心复位为 `+0x101c` bit 9 和 8，均低有效。初版在 PHY 已协商时出现 GEMAC MMIO 返回 `0x89abcdef`，更正复位极性后可访问。主线 PHY 回调逐口设置 GMII 速率和双工。PIE v300 两口共享 channel 0 的 128 槽收发 DMA 环，每个描述符 32 B。TX 使用描述符 word 3 的端口位图，端口 10/11 分别是 bit 20/21。RX 取 word 2 的 bits 15:11，按源端口分流。环和数据缓冲使用 ARM DMA coherent allocator，门铃和归还使用 DMA 屏障。PIE 中断保持屏蔽，由 125 µs hrtimer 调度 NAPI。 [驱动](../port/stage5/kernel/drivers/net/ethernet/hisilicon/hsan-pie.c)

`eth1` 使用 U-Boot 交接地址，`eth0` 从它派生独立的本地管理单播地址。此次台架 U-Boot 在冷启动生成临时地址，OpenWrt 设备长期地址仍需定位可信的工厂数据来源。

### 112 MiB TCP 实测

每个方向各发送 117,440,512 字节随机数据，双方独立计算 SHA‑256。接收方向吞吐计入宿主机轮询板端退出状态所需时间。脚本同时采集逐口软件计数、MAC MIB、共享 PIE 计数、IRQ、free，以及 SKB/TCP slab。 [台架脚本](../tools/stage5.py)

| 端口 | 宿主机 → 光猫 | 光猫 → 宿主机 | TX / RX 环回绕 | TX / RX 软件错误或丢弃 |
| --- | --- | --- | --- | --- |
| LAN2 | 450.36 Mb/s，SHA‑256 一致 | 229.10 Mb/s，SHA‑256 一致 | 796 / 885 | 0 / 0 |
| LAN1 | 442.36 Mb/s，SHA‑256 一致 | 236.70 Mb/s，SHA‑256 一致 | 771 / 860 | 0 / 0 |

LAN1 以 1000 Mb/s 全双工运行，两种 down/up 均重新协商并通过双向 ping。LAN1 的驱动坏描述符、未知来源、MAC FCS/对齐/队列及 IPv6 启用时的 RX drop 增量均为 0，未接线的 LAN2 接收计数无增长。

LAN2 用同一最终镜像重跑，以 1000 Mb/s 全双工运行。本口 down/up 与两个口都关闭后再开本口均重新协商并通过双向 ping。未接线的 LAN1 在压测窗口无接收增长。LAN2 的坏描述符、未知来源、MAC FCS/对齐/队列错误和软件 RX drop 增量均为 0。两口压测前后的 `/proc/interrupts` 均为 `Err: 0`。TWD 在 LAN2 最终轮增加 226,319 次，约 8 kHz，与 PIE 定时轮询相符，GPIO IRQ 在压测段无增长。

最终镜像观测到共享 TX/RX 的最大环占用分别为 2/97 槽，两个方向均经过数百次描述符回绕。112 MiB TCP 验证了持续收发和数据一致性，环满 127 槽及其反压仍缺少直接实测。LAN1 压测前 `MemAvailable` 为 425,312 KiB，LAN2 压测并恢复链路后为空闲的 428,368 KiB。三个 SKB slab 的对象计数有增有减，整个台架窗口未观察到持续累积。

## GPIO、LED 与按键

| 原厂 GPIO | MMIO、数量与 IRQ | Stage 5 状态 |
| --- | --- | --- |
| Port A | `0x10109000`，32 条，GIC SPI 13 | 原生 `gpio-dwapb`，承载当前 LED/按键 |
| Port B | `0x1010a000`，32 条，GIC SPI 14 | 原生 `gpio-dwapb`，当前无板级消费者 |
| Port C | `0x26006000`，32 条，无声明 IRQ | 原厂带 WLAN 域复位与硬件锁，DTS 本轮暂未接入 |

GPIO0/1 复位为 PERI CRG `0x10108000 + 0x42c` bit 0/1，低有效。首版误按高有效处理，板子在 GPIO probe 发生外部总线异常。冷启动后 U-Boot 的两个 bank 均能读取，且 `0x1010842c=3`。更正后 Linux 正常初始化，

| 原厂功能 | Port A GPIO | 有效 | HGPIO mux 寄存器 | Linux 节点或键码 |
| --- | --- | --- | --- | --- |
| 电源 LED | 20 | 低 | `0x11915020` | `hbmb:power` |
| PON LED | 23 | 低 | `0x1191502c` | `hbmb:pon` |
| LOS LED | 24 | 低 | `0x11915030` | `hbmb:los` |
| WLAN LED | 25 | 低 | `0x11915034` | `hbmb:wlan` |
| Reset | 12 | 低 | `0x11815030` | `KEY_RESTART` 408 |
| WPS | 22 | 低 | `0x11915028` | `KEY_WPS_BUTTON` 529 |
| WLAN | 26 | 低 | `0x11915038` | `KEY_WLAN` 238 |

以上 HGPIO 都用 `pinctrl-single` 写入低 3 位的 GPIO 功能值 1。四个 LED 的 sysfs 亮/灭均通过读回，debugfs 的 GPIO20/23/24/25 输出也分别从高翻为低。操作者在同步循环中目视确认四颗 LED 均点亮。已按用户确认的动作顺序识别侧键。先按的 S2 产生 `KEY_WPS_BUTTON` 529 按下和松开，后按的 S1 产生 `KEY_RESTART` 408 按下和松开。GPIO26 没有本次物理按键事件。L3 的丝印与逻辑通道未独立对应。原厂 XML 未指定额外的 L3 或 LAN 活动 GPIO。GEPHY LED0–3 的候选为 HGPIO13–16、`0x11915000` 至 `0x1191500c`，低 3 位复用值 3，活动灯的 PCB 路由仍未实测。原厂 LEDPWM 独立声明两个实例，板号 600 的四路面板 LED 由原厂 `libhi_led.so` 的 GPIO line-handle 路径控制。

## 全量回归和 OpenWrt 就绪

- 已正常拉起 Cortex‑A9 双核，online 为 `0-1`，Linux 可见 `445952 KiB`，启动日志列出 7 个原厂保留区。SPI-NAND UNIM `b0:24` 仍为只读，`/proc/mtd` 的 11 项布局匹配。全部分区运行时均未设置 `MTD_WRITEABLE`。抽检 `/dev/mtd3ro`（`enva`）的 SHA‑256 与 Stage 3 备份一致。
- 最终镜像执行 `reboot -f`，串口记录 Linux 重启与 HSAN CRG 复位，随后回到 `tiangong1 #`。进程退出后 COM4 已释放。全程 RAM 启动，未擦写 Flash/NAND 或保存 U-Boot 环境。
- OpenWrt 有线 RAM Target 可复用 ARMv7/SMP、PL011、时钟/复位与 watchdog、只读 FMC、PIE/MDIO、DW APB GPIO、pinctrl-single、gpio-leds、gpio-keys 和 evdev。尚需在 OpenWrt 中接入目标、内核补丁、配置和 initramfs 镜像规则，固定工厂 MAC 来源，按实测物理口及键码绑定板级默认配置。 [OpenWrt 官方快照目标](https://downloads.openwrt.org/snapshots/targets/)
- PON 数据面与原厂 Wi‑Fi 仍待独立适配。原厂无线是海思 Tiangong 片内方案，PCIe0 保持关闭，条件触发的枚举未执行。 [PCIe 与 Wi‑Fi 摸底](pcie-wifi-audit.md)

## 构建与台架

按项目说明构建 Stage 1–4，再运行 `bash port/stage5/build.sh`。Stage 5 使用独立内核树，输出位于 `build/stage5/artifacts/`。如用户态与内核工具链分开，通过 `BUSYBOX_CC` 指定能静态链接 ARM 用户态且提供 Linux UAPI 头文件的编译器。

在 Windows 串口主机上安装 `requirements.txt`，准备镜像目录及本板的 `backup/SHA256SUMS.txt`，其中应有 `enva.bin` 的摘要。将以下示例替换为台架的串口和 IPv4 地址，两端使用同一 /24。先连接 LAN2 在 U-Boot 启动，LAN2 压测通过后，换线到 LAN1 并按下和松开 S1/S2，观察 LED，再运行第二条命令。第二阶段完成后软重启到 U-Boot。串口记录默认写入 `stage5.log`。

```powershell
python tools/stage5.py lan2 --serial-port COM4 --host-ip 192.0.2.1 --board-ip 192.0.2.2 --directory build/stage5/artifacts --backup backup
python tools/stage5.py lan1 --serial-port COM4 --host-ip 192.0.2.1 --board-ip 192.0.2.2 --directory build/stage5/artifacts --backup backup
```
