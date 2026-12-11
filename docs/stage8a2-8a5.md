# Stage 8a-2–8a-5：OpenWrt 双频与性能实验

这些阶段均为 HBMB 600 的纯 RAM 实验，基于 OpenWrt 25.12.0 和 Linux 6.18.65。构建依赖此前封存的构建树、工具链及本机固件；本仓库不包含镜像、原厂固件、完整台架日志或设备备份。各阶段目录中的 `SHA256SUMS` 校验其输入快照，台架脚本依赖相应设备、网络和本地归档。部分说明中指向 `analysis/` 的链接仅在完整本地工作区可用。

- [Stage 8a-2](../port/stage8a2_openwrt_ram/README.md)：增加 LuCI、bridge/VLAN 和单频验证。
- [Stage 8a-3](../port/stage8a3_openwrt_ram/README.md)：增加双射频配置及冷启 PON 门控。
- [Stage 8a-4](../port/stage8a4_openwrt_ram/README.md)：改进 AP 生命周期、CH6 数据路径和双频重载。一次测试连续完成三次重载、HE160 双向完整性及硬件卸载检查；另一次测试出现 DFS CAC 中止，不能据此宣称重载问题完全消除。
- [Stage 8a-5](../port/stage8a5_perf_max/README.md)：记录多组无线和有线性能候选。一次 45 秒有线 CPU 发送测试 TCP P1/P4 为 941.47/941.46 Mb/s；HE160 与 CH6 上行也取得性能进展。结果依赖台架和测量条件。

2026 年 12 月 12 日的实机记录仍将阶段验收列为开放：CH6 持续下行、完整性和零重放未通过，有线 CPU 接收尚未达到线速零丢包。R42 出现持续停流和 CCMP 重放；R43 的 UDP 接收仍有丢包。现场只有单条 GEMAC2 连线和一台无线客户端，双口桥接或路由及双客户端同时满载尚未验收。候选镜像不应视为已完成验收的发布版本。
