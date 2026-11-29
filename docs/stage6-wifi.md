# HBMB Stage 6 无线 AP

2026-11-30，HSAN Tiangong1 HBMB 板号 600，Linux 6.18.65。Windows Intel AX211 实机发现并关联 `Tiangong1-Mainline-AP`。测试使用信道 6、2437 MHz、20 MHz legacy AP 与 6 Mbps Beacon。板端通过 `cfg80211` 暴露 `wlan0`，由 `hostapd` 2.12 经标准 `nl80211` 管理。驱动收到原厂 WCPU Ready、心跳、校准回包和 WID 709 版本 `HiSmartHub_1.2.9`，也通过 `iw dev wlan0 scan` 扫到了周边网络。[内核驱动](../port/stage6_wifi/kernel/drivers/net/wireless/hisilicon/hsan-wifi/boot.c) · [台架工具](../tools/stage6_wifi.py)

## 实机结果

| AP 模式 | 发现与关联 | Windows → 板端 IPv4 ping | 板端 → Windows IPv4 ping | 板端 → Windows 10 MiB TCP |
| --- | --- | ---: | ---: | --- |
| 开放式 | 通过 | 50/50 | 0/50 | 通过，248.70 秒 |
| WPA2-PSK/CCMP | 通过，完成 EAPOL 四次握手 | 50/50 | 0/50 | 通过，247.76 秒 |

开放式与 WPA2 的 10 MiB 测试均由两端独立计算 SHA-256，摘要分别为 `34b689863bb71dd9f2ef31f6a221c4ba40f8d3a7df6cafca74a4d23b2876c78d` 和 `3914213727d059692c5045b0fd978a189f09499074c130ee19f0162acdd20769`。独立的板端主动 TCP 测试验证了双向应用载荷。隔离执行反向 50 包时，AX211 单播计数从 13 增至 65，Windows 的 IPv4 Echo Request 与 Echo Reply 计数均保持 159。具体丢弃组件尚未确认，Stage 6 尚未通过完整验收。

实测复验双核 SMP、445936 KiB Linux 内存、7 处保留区、11 个 NAND 只读分区、四路 LED、按键枚举及两颗 PHY。接线的 LAN2/`eth1` 通过千兆全双工、链路重协商、双向 ping 和双向 112 MiB TCP SHA-256 校验。LAN1 接线和 S1/S2 机械按压有 Stage 5 记录。Stage 6 收尾执行 `reboot -f`，经 `ty` 回到 U-Boot。当前驱动使用本地管理 MAC，只支持 legacy AP 模式，5 GHz AP 尚无实机验收。[Stage 5 基线](stage5.md)

## 固件与驱动

| 接口 | 已用参数 |
| --- | --- |
| WCPU 下载 | TCM 主机窗口 `0x20000000`，ACP 别名 `0x23000000`。DDR 保留区 `0x8e000000–0x8e3fffff`，WCPU 地址 `0x00800000`，ACP 别名 `0x27000000`。 |
| Mailbox | 主机 TX/RX `0x26040110` / `0x26040114`，GIC SPI 101/102，WCPU reset 位于 `0x2600a300[0]`。 |
| HCC 控制 | 消息头 12 字节。WID 709 查询版本，WID 800 注册主机 TXQ。WID 100/101/115 配置 VAP，WID 295/657 配置 Beacon，WID 120/121/122 管理 CCMP 密钥。 |
| 数据 | TX 经 CPU 构造三地址帧并通过 HCC 提交，RX 从 RPU coherent DMA 环读取。在驱动中对数据 TX 保持 20 ms 帧间隔，与管理帧共享固件队列。 |

协议的帧偏移、站点索引、RX 描述符和原厂 TX MSDU 环的调试状态见 [WCPU 协议记录](stage6-wifi-protocol.md)。

`request_firmware()` 从 RAM initramfs 读取本机原厂固件与校准数据。将自己的 HBMB 600 备份解包后，把以下文件放入 `port/stage6_wifi/firmware/`，或用 `TG1_FIRMWARE_DIR` 指向一个无空格的绝对路径。

| 文件 | 原厂来源 |
| --- | --- |
| `FIRMWARE.bin`、`WCPU_DDR.bin` | `rootfsa` 的 `/lib/firmware/hi_wifi/` |
| `cfg_tg1_6w22c_ipa_6w25c_epa_layer4.ini`、`wifi_cali_data.kv`、`wifi.cal` | `exapp` 的 UBI `fac` 卷 |

可用 [现有备份提取脚本](../tools/extract_firmware.py) 提取 `rootfsa` 的 SquashFS，再用 `unsquashfs` 读取文件。工厂卷用支持 UBI/UBIFS 的离线提取器读取。构建会将 INI 编码为 5336 字节的 WCPU 参数区，并检查格式和末尾魔数。[RF 参数打包脚本](../port/stage6_wifi/pack-rf-config.py)

## 构建

先完成 [Stage 1–5 构建](../README.md#构建)。将以下三个发布包放入 `build/stage6_wifi/downloads/`：`iw-6.17.tar.xz`、`hostapd-2.12.tar.gz`、`libnl-3.11.0.tar.gz`。脚本按固定清单校验。工具链配置与 Stage 5 相同，支持 `CROSS_COMPILE`、`BUSYBOX_CC` 和 `QEMU_ARM`。[iw 下载](https://www.kernel.org/pub/software/network/iw/) · [hostapd 发布包](https://w1.fi/releases/) · [libnl 3.11.0](https://github.com/thom311/libnl/releases/tag/libnl3_11_0) · [源码校验清单](../port/stage6_wifi/userspace-sources.sha256)

```sh
bash port/stage6_wifi/build-tools.sh
bash port/stage6_wifi/build.sh
```

`build-tools.sh` 静态构建 `iw`、`hostapd` 与 `hostapd_cli`。AP-only 能力探测补丁允许 `hostapd` 接受仅声明 AP 的 `wiphy`。第二个脚本使用独立的 Linux 树，并比较 Stage 5 的 FMC 驱动。它检查 DTB 的保留区和分区只读标志，生成 `build/stage6_wifi/artifacts/` 下的 uImage、DTB、独立 initramfs、内核配置及 SHA-256 清单。[hostapd 补丁](../port/stage6_wifi/hostapd-ap-only.patch) · [Stage 6 构建脚本](../port/stage6_wifi/build.sh)

## RAM/TFTP 实机验证

在 Windows 串口主机安装 Python 依赖，将构建产物和 `SHA256SUMS` 放在同一目录。下方地址是示例，需使用实际 LAN 地址。板端 WLAN 地址为 `192.168.77.1/24`，Windows 通过板端临时 DHCP 获取 `192.168.77.2`。WLAN 抓包需要本机 Npcap，抓包可用性不影响实际 TCP 校验。

```powershell
python -m pip install -r requirements.txt
python tools/stage6_wifi.py --serial-port COM4 --host-ip 192.0.2.1 --board-ip 192.0.2.2 --skip-scan --try-join --ofdm --channel 6 --security open --qualify --tcp-interval-ms 1 --probe-reverse
python tools/stage6_wifi.py --serial-port COM4 --host-ip 192.0.2.1 --board-ip 192.0.2.2 --skip-scan --try-join --ofdm --channel 6 --security wpa2 --qualify --tcp-interval-ms 1 --probe-reverse --regression
```

`--directory` 指定镜像目录，`--log` 指定本地串口日志。回归测试通过 `--backup` 读取本机 `SHA256SUMS.txt` 中的 `enva.bin` 摘要。默认日志为 `stage6-wifi.log`。已知反向 ICMP 失败会使 `--qualify` 返回失败状态。

台架以 115200 8N1 连接 `tiangong1 #`，通过 `tftpboot` 和 CRC32 核验加载三份镜像，再以 `bootm` 原位交接 DTB。脚本在启用 WCPU 之前核验 42 秒 `dw_wdt` 已生效。测试全程使用 RAM，NAND 分区保持只读。
