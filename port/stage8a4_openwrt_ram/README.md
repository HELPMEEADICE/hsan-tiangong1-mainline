# HBMB 600 Stage 8a-4 纯 RAM 候选镜像

构建沿用 Linux 6.18.65、OpenWrt 25.12.0 和 Cortex-A9 soft-float EABI。构建脚本用封存源码及 Stage 8a-3 overlay 重建 `initramfs-7` 的输入，再应用 AP 生命周期、CH6 工厂校准保留、XOE 777 站点及 RX ADDBA 修订。数据面插桩默认关闭。PON 门控和双射频 UCI 配置沿用 Stage 8a-3。 [构建记录](../../analysis/stage8a4_openwrt_ram/milestone.md)

| 射频 | Linux 接口 | 固件 VAP / Band | 默认信道 | BSSID | 转发 |
| --- | --- | --- | --- | --- | --- |
| 5 GHz | `phy0` / `wlan0` | 2 / 1 | CH149 HE80 | `ae:8a:60:4b:25:e8` | firewall4 / PIE / WOE |
| 2.4 GHz | `phy1` / `wlan1` | 3 / 0 | CH6 HE20 | `ae:8a:60:4b:25:e9` | Linux 路由，WOE 接收、加密 HCC 发包 |

两套 AP 默认关闭。UCI 分别配置 `radio0` / `default_radio0` 和 `radio1` / `default_radio1`，验收程序在 RAM 中配置临时密钥。CH36 HE160 在 CN 监管域使用中心信道 50，并等待 Band 1 DFS CAC 完成。

## 构建

在构建机的 `~/tiangong1-mainline` 下，将本目录中的 `build-kernel.sh`、`build-openwrt.sh`、`kernel/`、`kernel-patches/`、`openwrt/`、`openwrt-patches/` 放入 `build/stage8a4_openwrt_ram/input/`。

```sh
bash build/stage8a4_openwrt_ram/input/build-kernel.sh 30
bash build/stage8a4_openwrt_ram/input/build-openwrt.sh
```

生成目录为 `build/stage8a4_openwrt_ram/openwrt-hsan-tiangong1-initramfs-8`。分件包括 `uImage`、`hsan-tiangong1.dtb` 和 `uInitrd`。构建时复核封存的输入、七个预留区、内核配置、soft-float ABI 和九份 Wi-Fi 固件。

在已产生 `kernel-output` 的同一构建目录运行 `bash build/stage8a4_openwrt_ram/input/build-openwrt.sh 9`，生成并保留并列的 `initramfs-9`。它沿用 `initramfs-8` 的内核与 DTB。OpenWrt 用户态跳过由 HSAN 固件管理的默认射频控制，对实际变更的固定 AP 配置直接执行 hostapd 的完整接口重启。

## 台架验收

```powershell
python -B port/stage8a4_openwrt_ram/bench/stage8a4-uart.py inspect
python -B port/stage8a4_openwrt_ram/bench/stage8a4-uart.py boot --baseline --no-fiber-confirmed --log analysis/stage8a4_openwrt_ram/baseline-boot.log
python -B port/stage8a4_openwrt_ram/bench/run-dbdc.py --mode ch6-bisect --baseline --run 1
python -B port/stage8a4_openwrt_ram/bench/stage8a4-uart.py audit-return --baseline --log analysis/stage8a4_openwrt_ram/baseline-audit.log
python -B port/stage8a4_openwrt_ram/bench/stage8a4-uart.py boot --no-fiber-confirmed --require-cold-recovery --wait-for-power-on --log analysis/stage8a4_openwrt_ram/cold-boot.log
python -B port/stage8a4_openwrt_ram/bench/run-dbdc.py --mode full --run 2
python -B port/stage8a4_openwrt_ram/bench/stage8a4-uart.py audit-return --log analysis/stage8a4_openwrt_ram/nand-audit-and-uboot.log
```

确认光纤已拔除后再启动镜像。冷启命令等待外部上电，用 `ty` 截停并检查 `Hard Power-on reset`，再执行 TFTP、RAM CRC 和启动。`audit-return` 使用四个 `/dev/mtd*ro` 与本地备份校对，随后复位截停并独立重开 COM4，复核提示符、PON GPIO 和看门狗。

## Linux 直连台架

GEMAC2 直连构建机 `enp5s0` 时，SSH 管理由 `enp6s0` 保持。直连口的 NetworkManager DHCP 重试会清除测试地址。验收期间暂设 `enp5s0` 为 unmanaged，在该口的 `198.18.8.2/24` 上启动只读 TFTP，供 U-Boot `198.18.8.253` 使用。测试结束撤销临时地址及 unmanaged 设置。 [直连实测](../../analysis/stage8a4_openwrt_ram/bench-recovery.md)

```powershell
python -B port/stage8a4_openwrt_ram/bench/stage8a4-uart.py boot --no-fiber-confirmed --require-cold-recovery --wait-for-power-on --tftp-server 198.18.8.2 --tftp-client 198.18.8.253 --log analysis/stage8a4_openwrt_ram/cold-boot-direct.log
python -B port/stage8a4_openwrt_ram/bench/run-dbdc.py --mode ch6-he160 --wired-interface enp5s0 --run 11
python -B port/stage8a4_openwrt_ram/bench/run-dbdc.py --mode reload --wired-interface enp5s0 --run 12
python -B port/stage8a4_openwrt_ram/bench/run-dbdc.py --mode he160-5g --wired-interface enp5s0 --run 13
python -B port/stage8a4_openwrt_ram/bench/run-dbdc.py --mode luci --wired-interface enp5s0 --run 14
```

各次运行使用未占用的 `--run` 编号。`ch6-he160` 在 CH36 HE160 同时起播的条件下完成 CH6 跟踪、卸载 A/B 和双向 16 MiB 校验。

`stage8a4-uart.py` 和 `run-dbdc.py` 均接收 `--candidate 9`。全量模式 `--mode full` 按 CH6、三次双频重载、HE160 完整性与卸载、LuCI/VLAN 的顺序执行。若 CH6 已有实测记录，`--mode reload-he160` 可单独复验三次连续双频重载及紧随其后的并发 HE160 流量、完整性与卸载。

诊断候选的 CH6 流量时，使用 `--mode ch6-bisect --trace-band0`。重测时加 `--no-rx-ba`，在新关联时隔离 RX Block Ack。两次运行分别使用未占用的 `--run` 编号。 [诊断说明](../../analysis/stage8a4_openwrt_ram/ch6-source-diagnostics.md)
