# HBMB 600 Stage 6g 硬件转发调查

2026-12-04 在板号 600 上实测原厂 Linux 5.10 的 WOE 转发，并在主线 Linux 6.18.65 验证 IFC 只读预检及可选 WID 2007。5 GHz 测试使用信道 149、HE80、WPA2-PSK/CCMP 和 Intel AX211。主线使用原版 hostapd 2.12。 [Stage 6f 基线](stage6f-wifi.md)

## 原厂 WOE 实测

原厂内核从备份提取，通过禁用 FMC 的 DTB 和 `/bin/sh` initramfs 启动。以太网端点在独立 Linux 主机，光猫桥接 `eth1` 与 `wlan0`。预热网桥 FDB 后，双向各接收 100 MiB，发送端与接收端的 SHA-256 一致。台架的有线连接为 GEMAC2，PIE 端口 10，1000/Full。

| 方向 | TCP Mb/s | IFC 硬件计数增量 | CPU0 / CPU1 占用 | PIE channel 0 / 1 IRQ 增量 |
| --- | ---: | ---: | ---: | ---: |
| AX211 → LAN | **174.211** | 71,825 | 0.85% / 2.53% | 169 / 99 |
| LAN → AX211 | **307.370** | 71,825 | 0.52% / 2.31% | 22 / 6 |

原厂学习的 IFC 14 转至 NHP 2、有线端口 10。IFC 12 转至 NHP 1、WOE 端口 1。计数取自 IFC 硬件计数项 3 与 1，CPU 占用取压测前后 `/proc/stat` 的非空闲增量。结果为该台架的单 TCP 流参考，LAN1 ↔ LAN2 吞吐仍待测量。 [IFC 动作字节对照](stage6g-ifc-diff.tsv)

## 硬件架构

- PIE `0x12080000` 负责 A9 主机 DMA。LSW DP `0x15xxxxxx` 管理 FAM/EQM 队列及包缓冲，使用 `0x90000000` 的 36 MiB 保留区。PFE `0x16xxxxxx` 负责 IFC 分类、L2 动作和 NAPT。
- 原厂 NAPT 寄存器 `0x16280130/134/138/13c` 分别读到 `0x99000000/0x991aa000/0x99010000/0x991ba000`。IPv4/IPv6 主机表记录为 40/64 字节。插入由 NAPT 命令引擎执行，成功后返回 21 位硬件 slot。原厂软件去重使用 Jenkins `jhash`，硬件桶算法和完整 NAT 动作仍待实流验证。
- 原厂 Fermion WOE 镜像有大端节、符号和重定位表，加载器将指令字写入 Quark IMEM。原厂在 WCPU 就绪 HCC `0/59` 发送 `0x0401`，之前已配置 384 字节资源表、20 字节回调表、WID 800 及双频数据环。主线 CPU 模式发送 `0x0400`。Fermion 区内的原厂 WOE TX 表读回 `0x998b8380`，两频段 BA 环读回 `0x998c2380` 和 `0x998c3380`。
- 主线在 42 秒 `dw_wdt` active 时读回 IFC CPU 默认动作 0/1 的首字 `0x00100800/0x0c101000`，四个 NAPT 表和数据基址均为零。对照 TSV 保存两条原厂活动规则及主线同地址在安装前的全部 64 字节。主线试验流写入前仍需确认动态 IFC 槽的归属、与 CPU 默认规则的优先级，以及 NHP 与缓冲池的生命周期。 [只读探针](../port/stage6_hw_offload/ifc-preflight.c) · [IFC 动作字节对照](stage6g-ifc-diff.tsv)

主线硬件卸载仍待实现。路由/NAT 的标准入口为 `ndo_setup_tc(TC_SETUP_FT)`，有线和无线入口需共享 PFE 后端。L2 桥接回调、WOE 队列与密钥所有权、流表拆除及 STA 重连仍需独立验证。 [Linux 6.18.65 flowtable 接入设计](stage6g-flowtable.md)

## 主线 CPU 模式 WID 2007

原厂 5 GHz 关联捕获的 WID 2007 负载为六个 LE32 字 `0x0a005403 0 0 0 0 0xc4000000`。诊断补丁用本机主 peer 填写 `+16`，固件在该处理器中忽略末尾字节。重放要求显式启用，并限于本次验证的 5 GHz HE80 与 `fffa/fffa` MCS/NSS map。 [WID 2007 补丁](../port/stage6_hw_offload/wid2007.patch)

| 主线模式 | 每方向 | AX211 → 光猫 Mb/s | 光猫 → AX211 Mb/s |
| --- | ---: | ---: | ---: |
| 5 GHz HE80，关闭重放，同一镜像 TX/RX BA | 100 MiB | 117.735 | **12.274** |
| 5 GHz HE80，开启重放 | 100 MiB | 159.783 | **279.620** |
| 5 GHz HE80，开启重放，独立复测 | 100 MiB | 175.457 | **247.452** |
| 2.4 GHz HE20，默认回退 | 50 MiB | 4.664 | 14.332 |

四轮双向 SHA-256 均一致。WID 重放后，同一 peer 的 PPDU 用户描述符聚合位从 0 变为 1，允许的窗口从 1 变为 256。下行 DMA 回收 71,824 项由 1,244 条 BA 完成报告驱动，对照是 71,861 项对应 71,861 条。bitmap 计数为零，空口每个 PPDU 的 MPDU 个数仍待独立捕获。队列与 DMA 待回收归零，TCP 压测无新增 TX 超时。独立复测在关联阶段已有一次 TX 超时。

## 回归与归档

复验双核 SMP、7 个保留区、11 个只读 SPI-NAND 分区、两个千兆 PHY、四路 LED 和 42 秒看门狗。有线 CPU 模式最终以 446.62 / 218.70 Mb/s 完成双向各 112 MiB，SHA-256 一致。全部测试使用 RAM。最终只读校验 `enva`、`rootfsa`、`pstore`、`exapp` 均与备份一致，随后以 `reboot -f` 返回并独立复核 `tiangong1 #`。

公开归档包含源码、实测摘要、IFC 字节对照和镜像摘要。原厂模块、固件、镜像和原始台架日志保存在本地，复现所需的原厂输入由本机备份提供。 [实机镜像 SHA-256](stage6g-images.sha256)

## 构建

按 Stage 6e 说明准备独立的内核源码、发布配置和 RAM initramfs。WID 2007 镜像使用 Stage 6f `compat` 驱动作为输入，通过补丁增加可选重放。构建核对 FMC 源文件、内核配置和 DTB 的已验摘要。 [Stage 6e 构建](stage6e-wifi.md#构建与复测) · [WID 2007 构建脚本](../port/stage6_hw_offload/build-wid2007.sh)

```sh
bash port/stage6_hw_offload/build-wid2007.sh
python3 port/stage6_hw_offload/package-ifc-preflight.py --cc /path/to/arm-musl-gcc
```

WID 2007 RAM 镜像与加入只读探针的变体分别输出到 `tftp/stage6_hw_offload/wid2007/` 和 `tftp/stage6_hw_offload/wid2007-preflight/`。原厂 LAN 参考镜像需要先生成 `tftp/stage6e_wifi/stock/`，并从本机备份提取 `analysis/rootfsa-squashfs.squashfs`。

```sh
python3 port/stage6_hw_offload/package-stock-lan.py
```

原厂扩展保留 FMC 禁用的 DTB 和内核源镜像，只在 RAM initramfs 中添加模块及网桥工具。 [原厂纯 RAM 构建](stage6c-wifi.md#构建和采样) · [原厂 LAN 打包脚本](../port/stage6_hw_offload/package-stock-lan.py)

## 主线复测

将构建好的 TFTP 目录和本机备份摘要准备到 Windows 台架。示例地址需要替换为台架的实际有线地址。`--ifc-preflight` 使用带嵌入式探针的镜像，在验证 42 秒看门狗 active 之后读取指定寄存器。`--regression` 使用本机 `backup/SHA256SUMS.txt` 核对 NAND。

```powershell
$bench = @('--serial-port', 'COM4', '--host-ip', '192.0.2.1', '--board-ip', '192.0.2.2')
python port/stage6_hw_offload/mainline-radio.py control @bench
python port/stage6_hw_offload/mainline-radio.py replay @bench --ifc-preflight --regression
python port/stage6_hw_offload/mainline-radio.py fallback-2g @bench --regression
```

各轮均从 U-Boot 通过 TFTP 启动，测量和串口记录写入 `analysis/stage6_hw_offload/`。 [主线复测脚本](../port/stage6_hw_offload/mainline-radio.py)
