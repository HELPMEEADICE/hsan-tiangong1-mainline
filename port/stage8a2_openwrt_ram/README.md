# HBMB 600 Stage 8a-2 纯 RAM 候选镜像

`openwrt-hsan-tiangong1-initramfs-6` 基于封板的 OpenWrt 25.12.0 和 Linux 6.18.65。内核增加 Linux bridge、VLAN filtering 和 802.1Q，复用原有 HSAN 无线与 PIE/WOE 源码、固件和 DTB。用户态保留 Cortex-A9 soft-float EABI。LuCI 使用发布版锁定的 `luci-light` 集合，包含 uhttpd、管理模块、Bootstrap 和防火墙页面。uhttpd 只绑定 `192.168.6.253:80`。

| 板级设备 | Linux 设备 | 默认配置 |
| --- | --- | --- |
| LAN2 / GEMAC2 / PIE 10 / PHY 3 | `eth1` | `br-lan` 的 VLAN 1 PVID 无标签口。`br-lan.1` 持有 `192.168.6.253/24` 和台架 `192.0.2.1/24` |
| LAN1 / GEMAC3 / PIE 11 / PHY 4 | `eth0` | 独立 DHCP WAN。fw4 按设备匹配 WAN 区域，使其不进入仅支持 GEMAC2 和 WLAN 的硬件流表 |
| 5 GHz AP | `wlan0` | 独立路由子网 `192.168.77.1/24`，保留固定 MAC。默认关闭，验收脚本写入临时密钥 |

## 在封板构建服务器上重建

从 `~/tiangong1-mainline` 运行。将本目录的 `build-kernel.sh`、`build-openwrt.sh`、`diffconfig` 和 `openwrt/` 放入 `build/stage8a2_openwrt_ram/input/`。脚本从已有 Stage 8a 构建目录复制源码、工具链和缓存，并在独立 Stage 8a-2 目录编译。LuCI feed 由 `v25.12.0` 的 `feeds.conf.default` 固定。

```sh
bash build/stage8a2_openwrt_ram/input/build-kernel.sh 26
bash build/stage8a2_openwrt_ram/input/build-openwrt.sh prepare
bash build/stage8a2_openwrt_ram/input/build-openwrt.sh packages 26
bash build/stage8a2_openwrt_ram/input/build-openwrt.sh image
```

候选镜像目录中的 `SHA256SUMS` 列出归档分件和构建元数据。Windows 台架从工程根目录用 `python -B port/stage8a2_openwrt_ram/bench/stage8a2-uart.py inspect` 复核 SHA-256、legacy CRC32 和 RAM 地址。`boot --no-fiber-confirmed --log` 执行 RAM TFTP 启动及板级门控检查。`audit-return --log` 从只读 MTD 字符设备校对四个备份哈希，再复位并独立重开 COM4 检查 U-Boot。

`bench/run-luci-vlan.py --wired-password-stdin` 执行认证后的 LuCI 读回和 VLAN 重载期间连续 HTTP 探测，借助有线端点主动检查标签 VLAN 隔离。`bench/run-dbdc.py --5ghz-only --password-stdin` 复测单频 HE80/HE160 和 firewall4 逐流硬件卸载。完整 DBDC 验收需要驱动提供第二个可并发的 AP。 [驱动与固件接口诊断](../../analysis/stage8a2_openwrt_ram/dbdc-offload-verified.md)

实机诊断中，`bench/run-dbdc.py --path-ab --password-stdin` 在同一次 HE160 关联内比较 VLAN 1、直连 GEMAC2 和恢复后的 VLAN 1。`bench/probe-dbdc.py` 给出 CH6 HE20 的单 PHY 驱动回调返回值并清理临时跟踪。封板镜像可通过 `stage8a2-uart.py boot --baseline-control` 只读加载，配合无线脚本的 `--baseline-control` 记录同期 HE160 P1 控制测量，日志仍写入 Stage 8a-2。

`initramfs-6` 的原驱动要求 A2 软关断位已断言。若读到 `0x00`，单独的 `build-pon-recovery.sh` 和 `prepare-pon-recovery.py` 生成可审计的 RAM 恢复内核。它在 NNI TX 复位、GPIO 输入高且 TX 监测为零的条件下只恢复易失的 `0x40`，复核完整门控后可热复位回原始候选镜像。 [PON 恢复实测](../../analysis/stage8a2_openwrt_ram/pon-soft-disable-recovery.md)
