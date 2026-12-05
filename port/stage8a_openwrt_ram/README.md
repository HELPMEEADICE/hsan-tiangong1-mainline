# HSAN Tiangong1 HBMB 600 OpenWrt 纯 RAM 构建

Stage 8a 使用 OpenWrt 25.12.0 `4da53efc2fe744601e6189492dbd06b8930d72b8` 与该发布版 `feeds.conf.default` 固定的 packages 提交。`openwrt/target/linux/hsan` 提供 `hsan_tiangong1` Profile，`diffconfig` 提供构建选择。GEMAC2 使用 `eth1`，管理地址为 `192.168.6.253/24`，台架流量从 `192.0.2.0/24` 路由到独立的 `192.168.77.0/24` 无线网段。

## 远端构建

从远端 `~/tiangong1-mainline` 运行。将本目录的构建输入放到 `build/stage8a_openwrt_ram/input/`，将封板的 `uInitrd-hbmb-stage6b-wifi` 放到 `build/stage8a_openwrt_ram/`。需要 OpenWrt 常规 Linux 构建依赖和 `mkimage`。`build-kernel.sh` 使用台架已有 ARM 交叉编译器，也可通过 `CROSS_COMPILE` 指定前缀。

```sh
bash build/stage8a_openwrt_ram/input/build-kernel.sh 24
export STAGE8A_OPENWRT_TREE="$PWD/build/stage8a_openwrt_ram/openwrt-soft"
bash build/stage8a_openwrt_ram/input/seed-openwrt-sdk.sh
bash build/stage8a_openwrt_ram/input/build-openwrt.sh prepare
bash build/stage8a_openwrt_ram/input/build-openwrt.sh packages 24
bash build/stage8a_openwrt_ram/input/build-openwrt.sh image
```

内核脚本在 Stage 8a 目录重建封板源码，校验完整 `kernel-inputs.sha256` 和 `hsan-fmc.c`，并要求新 DTB 与封板 DTB 字节一致。配置增量启用标准 firewall4 所需的 nftables 与 conntrack 功能、RAM 配置 OverlayFS 和网口 LED 触发器，关闭 UBI 和 JFFS2。OpenWrt 用户态复用已校验的同版本 Cortex-A9 SDK 工具链，按 HSAN Profile 从源码编译软件包。已编入内核的功能记录在对应 kmod 包元数据中。无线沿用内核 cfg80211 和 HSAN FullMAC，使用 UCI 无线脚本、打过 AP-only 兼容补丁的 `wpad-openssl` 和已封板的 RF 数据及签名监管域数据库。

镜像生成于 `build/stage8a_openwrt_ram/openwrt-hsan-tiangong1-initramfs-5/`。HBMB 实机报告 VFP 不可用，用户态采用 Cortex-A9 soft-float EABI 与 `/lib/ld-musl-arm.so.1`。台架使用同目录的 `uImage`、`hsan-tiangong1.dtb`、`uInitrd` 和 `SHA256SUMS`。`build-openwrt.sh` 只安装 OpenWrt 软件包并生成 RAM 启动分件。`/overlay` 挂载为 `tmpfs`，`/etc/config` 使用 RAM 中的可写层。默认无线关闭，启测时通过 UCI 写入临时密钥。hostapd 对该板主 AP 使用驱动预置的 `wlan0` MAC 地址。

## 实机证据

`bench/stage8a-uart.py` 检查镜像、执行 TFTP、验证板级与 PON 门控，并从只读 MTD 字符设备审计 NAND。`bench/run-network.py` 调用 AX211 和有线端点的双向测试，支持 `--he160`。`audit-archives.py` 对照 Stage 7b-2 封板记录复核旧归档，并生成及复核 Stage 8a 三个归档的清单。
