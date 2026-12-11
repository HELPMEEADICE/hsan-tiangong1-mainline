# HBMB 600 Stage 8a-3 纯 RAM 镜像

本轮从 `openwrt-hsan-tiangong1-initramfs-6` 的内核输入、配置与 OpenWrt 25.12.0 soft-float EABI 用户态构建。`kernel-patches/pon-cold-boot.patch` 在冷启时恢复 GN25L95D A2 易失软关断。`kernel/` 覆盖双射频驱动和对应板级资源。`openwrt/` 提供双射频 UCI、独立 2.4 GHz 子网和 RAM 启动配置，`openwrt-patches/` 扩展固定 BSSID 支持。

| 射频 | Linux 接口 | 固件 VAP / Band | 默认信道 | BSSID | 转发 |
| --- | --- | --- | --- | --- | --- |
| 5 GHz | `phy0` / `wlan0` | 2 / 1 | CH149 HE80 | `ae:8a:60:4b:25:e8` | firewall4 / PIE / WOE |
| 2.4 GHz | `phy1` / `wlan1` | 3 / 0 | CH6 HE20 | `ae:8a:60:4b:25:e9` | Linux 路由，WOE 接收、加密 HCC 发包 |

两套 AP 默认关闭。UCI 分别配置 `radio0` / `default_radio0` 和 `radio1` / `default_radio1`，验收程序在 RAM 中配置临时密钥。CH36 HE160 在 CN 监管域使用中心信道 50，并等待 Band 1 DFS CAC 完成。

## 构建

在构建机的 `~/tiangong1-mainline` 下，将本目录中的 `build-kernel.sh`、`build-openwrt.sh`、`kernel/`、`kernel-patches/`、`openwrt/`、`openwrt-patches/` 放入 `build/stage8a3_openwrt_ram/input/`。

```sh
bash build/stage8a3_openwrt_ram/input/build-kernel.sh 30
bash build/stage8a3_openwrt_ram/input/build-openwrt.sh
```

生成目录为 `build/stage8a3_openwrt_ram/openwrt-hsan-tiangong1-initramfs-7`。分件包括 `uImage`、`hsan-tiangong1.dtb` 和 `uInitrd`。构建时复核封存的输入、七个预留区、内核配置、soft-float ABI 和九份 Wi-Fi 固件。

## 台架验收

```powershell
python -B port/stage8a3_openwrt_ram/bench/stage8a3-uart.py inspect
python -B port/stage8a3_openwrt_ram/bench/stage8a3-uart.py boot --no-fiber-confirmed --require-cold-recovery --log analysis/stage8a3_openwrt_ram/cold-boot-1.log
python -B port/stage8a3_openwrt_ram/bench/run-dbdc.py
python -B port/stage8a3_openwrt_ram/bench/stage8a3-uart.py audit-return --log analysis/stage8a3_openwrt_ram/nand-audit-and-uboot.log
```

对已断电设备添加 `--wait-for-power-on` 可在 COM4 上捕获首次上电并输入 `ty`。`audit-return` 从四个 `/dev/mtd*ro` 校对备份，然后复位、截停自动启动并独立重开 COM4 复核提示符、PON GPIO 和看门狗。
