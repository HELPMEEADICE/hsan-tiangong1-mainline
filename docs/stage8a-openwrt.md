# Stage 8a：OpenWrt 纯 RAM 启动

Stage 8a 在 HBMB 600 实机启动 OpenWrt 25.12.0，使用 Linux 6.18.65 和 Stage 7b-2 的封存内核输入及设备树。镜像由 TFTP 加载 uImage、DTB 和 uInitrd，配置覆盖层位于 RAM。构建输入、固定版本及脚本见 [Stage 8a 构建说明](../port/stage8a_openwrt_ram/README.md)。

实机记录显示 procd 持有并喂养看门狗；双核、预留内存、11 个只读 MTD、双 PHY、GEMAC2、LED 与 PON 冷态门控通过检查。HE80 和 HE160 下，AX211 使用 WPA2-PSK 关联，firewall4 动态硬件卸载通过双向 P1/P4 测试。HE160 下行 P1/P4 分别测得 936.846/941.457 Mb/s；双向 100 MiB TCP 数据通过 SHA-256 校验。网络测试后审计的四个 NAND 分区与原厂备份摘要一致。以上为一次台架验收记录，实际性能依环境变化。

## 复现前提

构建脚本依赖先前封存的 Stage 7b-2 内核输入、镜像和 Stage 6 的构建树及固件；这些本地构建产物和原厂固件不包含在本仓库中。验收脚本还依赖对应的台架设备、串口、网络端点及本地归档，默认地址是原台架配置，使用前应按环境核对。归档审计脚本仅适用于具备完整历史归档的工作环境。
