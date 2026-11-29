# HBMB Stage 4 千兆以太网

Stage 4 在 Linux 6.18.65 接入板号 600 的 LAN2。板上的 GEMAC2 位于 `0x14400000`，数据面端口为 10，GMII 接 MDIO0 地址 3 的 Clause 22 PHY。Stage 4 只创建一个 Linux 网卡，命名为 `eth0`。原厂给 LAN2 的接口名是 `eth1`。

## 交接与数据面

- U-Boot 的 `bootm` 交接会断言交换模块复位。在台架上，COMM `0x10113810` 从 `0x30` 变为 `0x20`，LSW `0x14980028` 从 `0x3f` 变为零。Linux 先解除这两组低有效复位，再使能 PIE、GEMAC2 和 MDIO0 的时钟。PHY 使用 U-Boot 已加载的固件。
- U-Boot 使用 16 B PIE 描述符，Linux 使用 32 B。Linux 在接管前复位 PIE，以丢弃原先缓存的描述符，随后用 Stage 2 保留的交换队列内存恢复 FAM、EQM、IFC 和 OPP。EPS 将 CPU 端口的接收流量送到 PIE 通道 0。
- 两个 DMA 环各有 8 个槽。描述符和收发缓冲区通过 DMA API 分配，使用 32 位 DMA 地址。TX 在门铃前发布描述符，硬件读指针推进后计入完成。RX 在硬件交回所有权后读取数据，用源端口字段与 DMA 地址核对槽归属。接收数据的前 16 字节位于描述符的第 5、4、7、6 个零基编号字，按高字节先出组合，其余字节来自 DMA 缓冲区。软件采用单通道轮询。
- MDIO0 使用 phylib 管理链路，MAC 根据协商结果设置速率和双工。Stage 3 的 11 个 MTD 分区继续继承只读保护。

## 构建与 RAM 验收

先按项目说明构建 Stage 1–3，再构建独立的 Stage 4 镜像。脚本沿用项目的 `CROSS_COMPILE`、`BUSYBOX_CC`、`QEMU_ARM` 和 `JOBS` 环境变量。

```sh
bash port/stage4/build.sh
```

在 Windows 串口主机上连接 LAN2，用主机和板子的临时 IPv4 地址替换下方示例。验证脚本检查产物 SHA-256 和 U-Boot RAM CRC32，确认 PHY 与链路，再执行 56 B 和 1,400 B 两种负载的双向 ICMP。主机逐字节比较回包，通过收发统计验证超过环深的流量，最后重启回 U-Boot。连接参数只写入 U-Boot RAM 环境。

```sh
python tools/stage4.py --serial-port COM4 --host-ip 192.0.2.1 --board-ip 192.0.2.2 --directory build/stage4/artifacts
```

## 板号 600 实机结果

2026-11-29，原厂 U-Boot 通过 LAN2 将 Linux 6.18.65 和 DTB 下载到 RAM，主机与板上 CRC32 一致。Linux 识别到 MDIO0 地址 3 的 PHY（ID `20669a22`），LAN2 协商为 1000 Mb/s 全双工。

| IPv4 ICMP 负载 | 板 → 主机 | 主机 → 板 |
|---|---:|---:|
| 56 B | 12/12 | 12/12，回包负载逐字节匹配 |
| 1,400 B | 12/12 | 12/12，回包负载逐字节匹配 |

实机日志确认了端口 10 的 TX 与 RX、32 B 描述符和 RX 的 16 B 前缀。验收窗口内 RX 增加 108 帧 / 54,003 B，TX 增加 49 帧 / 37,020 B，收发错误均为零。双核在线，7 个内存保留区和 11 个只读 NAND 分区通过启动回归检查。验收完成后软重启回到 U-Boot 提示符，期间无 NAND 擦写。

最小验收镜像只启用 IPv4。诊断镜像重跑双向 ICMP 时，`rx_dropped` 增加 37，Linux 网络栈记录的同批 37 次丢弃均为 IPv6（EtherType `0x86dd`）。

## 板型速率

板号 600 的原厂配置列出 LAN1 和 LAN2 两个千兆电口。LAN1 为 GEMAC3，经 GMII 接 MDIO0 地址 4。GEMAC3 的 `2500base-x` 和 `sgmii` 为备选路径，所对应的 MDIO1 地址 2 的 Clause 45 PHY 在板号 600 禁用。GEMAC8 和它的 MDIO1 地址 1 的 Clause 45 PHY 同样禁用。PON 的 SerDes 速率独立于这两个电口。板型编号来自原厂配置。
