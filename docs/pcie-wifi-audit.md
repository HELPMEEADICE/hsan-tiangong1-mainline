# HBMB 600 PCIe 与 Wi‑Fi 摸底

## 板上无线

板号 600 的 XML 配置为 `tiangong1;hisi`、Wi‑Fi 6、2.4 GHz 和 5 GHz 各 8 个 VAP。原厂实机日志记录 `wifi_version tiangong1&2`、`wlan_pm_open chip_id[0]` 成功、`wifi_init SUCC`，随后 `vap0` 与 `vap8` 分别进入 `AP-ENABLED`。因此这一台 HBMB 600 在原厂系统启用了海思双频无线。

原厂 DTS 启用 `hsan,wifi_dev` 平台设备，寄存器窗口为 `0x20000000`，声明 10 个 SPI 中断。原厂 `wifi_plat.ko` 有 `hsan,wifi_dev`、`hsan,wifi_reserved`、`WIFI_PERI` 和 `WIFI_GLB_CTL` 字符串。实机运行时映射的后两块区域分别从 `0x26000000` 和 `0x18200000` 开始。结合 PCIe0 禁用和两个原厂 USB 端口数量均为 0，证据指向 Tiangong1 SoC 片内平台总线上的 WCPU/WLAN，而外置 RF 前端型号仍需 PCB 实物或 BOM 确认。

实机日志的 RF 配置文件名是 `cfg_tg1_6w22c_ipa_6w25c_epa_layer4.ini`，其配置注释出现 `HI6W51V200`，同时日志报告 `chip_type = 2, fem_model = 1`。同批原厂文件还带有多个 6W22/6W25、6W51 和其他厂商 FEM 配置变体，因此这些名字只能定位射频配置系列。没有独立 PCI VID:DID 或射频器件丝印证据可以据此确定具体封装。

## 原厂软件与主线可行性

- 板上原厂启动实际载入 `/lib/firmware/hi_wifi/FIRMWARE.bin` 和 `WCPU_DDR.bin`。解包后文件约 324 KiB 和 1.5 MiB，另有 RF INI 变体及 `wifi_cfg`。
- 原厂 `wifi_init.sh` 的 Tiangong 分支依次加载 `hi_khslink.ko`、`wifi_plat.ko`、`wifi_host.ko`。模块清单另有 `wifi_adpt`、`hi_woe_wifi_tg` 和调试模块。原厂脚本把 `hi_pcie.ko`、`hi5622v100_plat.ko`、`hi5622v100_wifi.ko` 放在其他分支，`wlan_init` 则根据工厂覆盖、`rf_type` 和 FEM 参数选择 Tiangong 配置。
- 查阅构建服务器的 Linux 6.18.65 `drivers/net/wireless`，未发现 `tiangong1`、`hsan`、`6w22` 或 `6w25` 平台驱动匹配。原厂平台驱动、固件加载和射频校准接口均需要专门移植。没有证据表明可套用 mt76、ath11k 或 rtw89。OpenWrt 首个有线 RAM 镜像可以独立使用 PIE，Wi‑Fi 保持缺口。 [主线无线驱动树](https://github.com/torvalds/linux/tree/master/drivers/net/wireless) · [OpenWrt 内核包树](https://github.com/openwrt/openwrt/tree/main/package/kernel)

## PCIe0 控制器

| 项目 | 原厂 DTS 证据 |
| --- | --- |
| 绑定 | `hsan,pcie`、`hsan,acp-pcie0`，hwver `0x20`，Gen2 ×1，domain 0，3 viewport |
| MMIO | DBI `0x11900000`、misc `0x11901000`、config `0x70000000`、iATU `0x11904000`，窗口各 4 KiB |
| 中断 | GIC SPI 29、35、33，分别为 INT A、MSI、link-down |
| Host 窗口 | I/O `0x62000000` / 8 MiB，MMIO `0x60000000` / 64 MiB |
| CRG | FASTIO-N `0x1191b000 + 0x20c` 的 bit 6/4/5/2/1/0 对应 aux/mst_axi/slv_axi/apb/rx/pipe，`+0x40c` bit 2/1/0 对应 APB/PCS/controller reset。另有 PERI `0x10108000 + 0x20` bit 22 的 PCIe0 gate |
| PHY | `upsphy1`，控制偏移 `0x500`，FASTIO-N `+0x410` bit 0/1/2 的 PHY/APB/test reset，PCS syscon `0x11920000`。亦被 GEMAC3 备选串行链引用 |
| 板级 GPIO | Port A GPIO17、DT flags 0、`gpio-delay=50`。DTS 属性名 `pcie-gpios`，PERST# 或供电的接线与电平时序未证实 |
| 状态 | 600 合并 DTS 标为 `disabled`。未发现本板有 PCIe endpoint 的正面证据 |

[主线 DesignWare PCIe 绑定](https://github.com/torvalds/linux/blob/master/Documentation/devicetree/bindings/pci/snps,dw-pcie.yaml)

DBI、iATU 和 viewport 布局符合 DesignWare 风格。原厂 ARM Image 导出 `dw_pcie_host_init`、`dw_pcie_setup_rc` 和 `dw_pcie_read_dbi`，印证同一原厂软件包含 DesignWare 核心。HSAN glue 的实际 IP 版本、LTSSM、PHY 和板级电源时序仍未实测确认。无线走片内路径，也没有第二个板载 endpoint 的证据，本轮不触发 RC 枚举。保持 PCIe0 关闭可以避免无依据地切换共用 PHY 或拉动板级 GPIO17。
