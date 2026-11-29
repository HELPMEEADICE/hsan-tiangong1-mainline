# HSAN Tiangong1 Mainline Linux

海思 HSAN Tiangong1 HBMB（板号 600）的主线 Linux 移植。已在实机上将 Linux 6.18.65 与 BusyBox 1.37.0 通过 U-Boot TFTP 加载到 RAM，并验证 earlycon、`ttyAMA0` 和交互式 initramfs Shell。当前基线启用一个 Cortex-A9 核心。

Mainline Linux bring-up for the HSAN Tiangong1 HBMB board (ID 600). Stage 1 verified RAM boot and an interactive serial shell on hardware.

- [板级参数、实机结果与外设计划](docs/bringup.md)
- [主线 DTS](port/hsan-tiangong1-hbmb.dts)
- [本地构建脚本](port/build.sh)

## 构建

在无空格的路径下准备 Linux 构建环境。需要 ARM EABI 交叉工具链、能静态链接软浮点 ARM 用户态的 C 库、QEMU ARM 用户态、Kbuild 依赖和 U-Boot 的 `mkimage`。脚本默认查找 `arm-linux-gnueabi-gcc`，可通过 `CROSS_COMPILE` 指定工具链前缀，通过 `BUSYBOX_CC` 指定独立的用户态编译器。实机基线使用 GCC 14.2.0 和 musl。

将源码发布包解压到 `src/linux-6.18.65/` 和 `src/busybox-1.37.0/`，然后运行构建脚本。源码发布入口为 [Linux 6.x](https://cdn.kernel.org/pub/linux/kernel/v6.x/) 和 [BusyBox](https://busybox.net/downloads/)。

```sh
bash port/build.sh
```

脚本在本地 Linux 源码树中安装板级 DTS，并在 `build/artifacts/` 生成 `uImage-hbmb`、独立 DTB 和 SHA-256 清单。构建时会通过 Cortex-A9 QEMU 检查静态 BusyBox 的必需 applet。默认使用 `qemu-arm`，也支持 `qemu-arm-static` 或通过 `QEMU_ARM` 指定路径。

## RAM 启动

将 `uImage-hbmb` 和 `hsan-tiangong1-hbmb.dtb` 复制到串口主机。设备上电时输入 `ty` 停在 `tiangong1 #`，串口参数为 115200 8N1，关闭流控。用本地实际的串口、IPv4 地址和镜像目录替换下方示例。

```sh
python -m pip install -r requirements.txt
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
