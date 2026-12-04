# HBMB Stage 6f 无线性能

2026-12-04 在 `hsan-tiangong1` HBMB 600 上测试 Linux 6.18.65。5 GHz HE80 信道 149 与 2.4 GHz HE20 信道 6 均使用未打补丁的 hostapd 2.12、WPA2-PSK/CCMP 和 Intel AX211。上行为 AX211 → 光猫，下行为光猫 → AX211。各完成方向的 TCP 字节数与两端 SHA-256 均一致。 [Stage 6e 验收](stage6e-wifi.md)

| 频段和镜像 | 每方向数据 | 上行 Mb/s | 下行 Mb/s |
| --- | ---: | ---: | ---: |
| 5 GHz Stage 6e 验收 | 50 MiB | 17.944 | 19.914 |
| 5 GHz Stage 6e 本轮复测 | 50 MiB | 22.463 | 19.914 |
| 5 GHz 原厂 5.10 CPU 模式，定向 IPC 追踪 | 50 MiB | 167.772 | 237.503 |
| 5 GHz 原厂 5.10 CPU 模式，活跃 MAC 快照 | 100 MiB | 146.270 | 172.641 |
| 5 GHz Stage 6f 双向 BA | 100 MiB | 110.916 | 12.271 |
| 5 GHz Stage 6f `compat`，RX BA、RX IRQ CPU1 | 100 MiB | **128.129** | **22.435** |
| 2.4 GHz Stage 6e 验收 | 50 MiB | 3.472 | 6.813 |
| 2.4 GHz Stage 6e 本轮分方向复测 | 50 MiB | 2.751 | 8.306 |
| 2.4 GHz Stage 6f `compat` | 50 MiB | 2.794 | 8.772 |

5 GHz `compat` 相对 Stage 6e 验收值上行为 7.14 倍，下行提高 12.7%。AX211 关联后 PHY 接收与发送均读到 1201 Mb/s，信号 99%。上行结束时为 1201/576 Mb/s，下行结束时为 961/1201 Mb/s。RX 路径累计收到 72,851 个带 A-MPDU 标记的 MPDU。DMA 提交与回收均为 77,846，软件队列、待回收和在途全部归零。关联阶段有一次 TX 超时计数，TCP 阶段的增量为零。2.4 GHz 提交和回收均为 47,573，超时计数为零，内存采样的时长不足以判断长期 slab 增长。

| 5 GHz `compat` 方向 | SPI 75 | SPI 73 | CPU0 user / sys / sirq / irq | CPU1 user / sys / sirq / irq |
| --- | ---: | ---: | --- | --- |
| 上行 100 MiB | 6,059 | 12,879 | 0.28 / 8.67 / 0.84 / 0.00% | 1.38 / 19.28 / 21.90 / 0.00% |
| 下行 100 MiB | 72,010 | 54,987 | 0.16 / 5.37 / 1.04 / 0.00% | 0.03 / 4.10 / 8.26 / 0.00% |

CPU 用量按方向起止的 `/proc/stat` 差计算。主线未启用 `CONFIG_IRQ_TIME_ACCOUNTING`，硬中断负荷另见 SPI 次数。`compat` 下行每 MiB 约触发 720 次 SPI 75，原厂 50 MiB IPC 追踪轮约为 26 次。原厂从禁用 FMC 的 DTB 和纯 RAM initramfs 启动，挂载表未出现 MTD、UBI。

## STA 与 Block Ack

- `WID 2005` 同步 200 字节的 HE/VHT/HT 与 legacy rate set，80 MHz HE RX/TX MCS/NSS map 位于载荷 `+21/+23`。AX211 的原厂记录为 `0xfffa/0xfffa`。`WID 2001` 同步频宽及 HT A-MPDU 参数，`WID 524` 同步空间流，`WID 2003` 同步环深。原厂还发送 `WID 2007`，其用户能力载荷仍待解析。
- 主机经 HCC `0/8` 发送 Category 3 Action，WCPU 负责过空口发送。主机消费 AX211 的 ADDBA Response，经 `0/15` 安装 TX BA。主机响应 AX211 的 ADDBA Request 时，`0/8` 的 32 字节尾部携带 peer、TID、SSN、窗口和 BA policy。当前 TX 会话覆盖 TID 0，RX 覆盖 TID 0–7 并在主机侧重排。
- 双向 BA 轮的 TID 0 协商窗口为 256，WCPU 的 TX BA 状态读回 `0x0201`。TX 完成仍逐帧报告，`bitmap_reports=0`，因此无法从 bitmap 计算平均聚合帧数或确认多 MPDU TX。将 5 GHz 环从 2,048 扩为 4,096 项、同步 A-MSDU 上限、试验 HCC `0/16` 和 `WID 475`、合并门铃均未解除该限制。`fixed-count` 使用 `WID 475` 设置最多 64 帧，8 MiB 短测上行 76.696 Mb/s、下行 12.377 Mb/s。 [原厂主机 IDA 导出脚本](../port/stage6f_wifi/export-ida.py) · [WCPU IDA 导出脚本](../port/stage6f_wifi/export-wcpu.py)
- 5 GHz RX 和 TX 完成回收共用预算 64 的 NAPI 实例，RX 接入 GRO，RX free ring 游标按批回写。原生 TX 支持 `netdev_xmit_more()` 批量发布，沿用 `main_peer + 160` 和 Band 0/link 0、Band 1/link 1。2.4 GHz `compat` 保留 20 ms RX 轮询与 64 项在途水位。 [compat 驱动](../port/stage6f_wifi/compat/boot.c) · [fixed-count 补丁](../port/stage6f_wifi/fixed-count.patch)

## 板级回归

两核 SMP、7 个保留区、11 个只读 SPI-NAND 分区、双千兆 PHY、四路 LED 和 42 秒 `dw_wdt` 通过复验。LAN1 `eth1` 为 1000/Full，双向各 112 MiB，SHA-256 一致。上行为 438.77 Mb/s，下行为 210.83 Mb/s，错误和丢包均无增量。全部负载结束后，`enva`、`rootfsa`、`pstore` 和 `exapp` 的只读 SHA-256 与备份一致。测试仅从 RAM 启动，FMC 驱动与 Stage 6e 相同。最后执行 `reboot -f` 并独立读回 `tiangong1 #`，随后释放串口。

## 构建与复测

先按 Stage 6e 的流程生成 `build/stage6e_wifi/link-peer-source/`、`build/stage6e_wifi/release/kernel-hbmb-stage6e-release.config` 和 `tftp/stage6e_wifi/release/`。Stage 6f 在独立的源码副本中验证 FMC 文件与只读基线逐字节一致，并检验内核配置。可用 `CROSS_COMPILE` 和 `JOBS` 指定编译器前缀和并发。 [Stage 6e 构建](stage6e-wifi.md#构建与复测)

```sh
bash port/stage6f_wifi/build.sh
mkdir -p tftp/stage6f_wifi/compat
cp build/stage6f_wifi/images/* tftp/stage6f_wifi/compat/
python3 port/stage6f_wifi/package.py tftp/stage6f_wifi/compat
```

`build.sh` 默认构建已跑完双频长测的 `compat`。运行 `bash port/stage6f_wifi/build.sh fixed-count` 可构建固定聚合帧数的对照镜像，然后把输出复制到独立的 TFTP 子目录再运行打包脚本。打包脚本核验 Stage 6e RAM initramfs，生成镜像目录和整个 Stage 6f TFTP 目录的两层 `SHA256SUMS`。随本次公开提交保存实机镜像摘要。构建用固件和板级校准数据从本机备份取得，台架的原厂文件、快照、日志和镜像均留在本地。 [实机镜像校验清单](stage6f-images.sha256)

在 Windows 串口台架安装 `requirements.txt`，从 U-Boot 提示符开始。将示例 IP 替换成台架有线地址。完整回归或 NAND 复核读取 `--backup` 所指目录中的 `SHA256SUMS.txt`。

```powershell
$bench = @('--serial-port', 'COM4', '--host-ip', '192.0.2.1', '--board-ip', '192.0.2.2')
python port/stage6f_wifi/profile.py candidate @bench --directory tftp/stage6f_wifi/compat --mib 100 --diagnostic rx-ba-only --split-irq --regression
python port/stage6f_wifi/profile.py candidate @bench --directory tftp/stage6f_wifi/compat --band 2g --mib 50
python port/stage6f_wifi/profile.py stock @bench --mib 50 --trace-stock
python port/stage6f_wifi/profile.py candidate @bench --directory tftp/stage6f_wifi/compat --nand-only
```

原厂模式需要 Stage 6e 打包生成的独立 `tftp/stage6e_wifi/stock/`。复测输出写入 `analysis/stage6f_wifi/`，包括串口日志、PHY 读数、各方向耗时、CPU/IRQ 快照和重复校验。 [测量脚本](../port/stage6f_wifi/profile.py)
