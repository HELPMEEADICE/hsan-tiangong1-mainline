# HBMB 600 Stage 8a-5 RAM 性能台架

构建从 Stage 8a-4 `initramfs-9` 的封存 Linux 6.18.65 源码和 `.config` 开始。每个候选单独校验 `kernel-inputs.sha256`，再应用对应补丁。未改设备树的候选要求重编 DTB 后与封板逐字节一致。改设备树的候选在 `uart inspect` 中核对精确节点、属性和源码差异。OpenWrt 25.12.0 soft-float `uInitrd` 直接复用原件，所以其中的发行标识仍为 `initramfs-9`。镜像及子清单保存于 `tftp/stage8a5_perf_max/`，与旧档隔离。

| 候选 | 启动选择 | 唯一实验变化 |
| --- | --- | --- |
| R1 | `--r1 on` | VAP 3 的已授权 CCMP 单播改用 WOE TX，TID 0，关联内保持单一 PN 所有者。 |
| R2 | `--r2 512` | PIE CPU RX 环从 128 扩至 512 槽。可用 `512@75` 单独比较 75 µs 定时器。 |
| R3 | `--r3 on` | HE160 WOE 的 TID 0 在成功接收 ADDBA 时回送对端请求的 A-MSDU 位。 |
| R4 | `--r4 on` | CPU TX 达到高水位才立即读取回收游标，低水位由 NAPI 回收。 |
| R5 | `--r5 on` | CPU TX 在 `netdev_xmit_more()` 情况下批量通知，保留 NAPI、停止及 WOE 发布点。 |
| R6 | `--r6 on` | 保持 R1 生效，对已授权 CH6 HE20 对端执行显式 `iw station get` 时只读查询 WCPU 速率缓存。 |
| R7 | `--r7 on` | 整合 R1 与 R6，修复 cfg80211 在前台 CAC 期间判断全局空闲的错误；`--r7 off` 仅关闭速率采样。 |
| R8 | `--r8 on` | CPU RX 最多批量归还四个已重新备好的描述符，保留 WOE 的即时通知。 |
| R9 | `--r9 on` | CPU0 启动并固定 PIE 轮询定时器，沿用原有软中断上下文和轮询周期。 |
| R10 | `--r10 on` | 在 R7 基础上测试原厂 CH6 HE20 的 2SS 能力，只使用以对端能力约束后的速率图，并开启速率读回。 |
| R11 | `--r11 on` | 对符合原厂描述符约束的 CPU 直发 IPv4 TCP/UDP 开启发送校验和，在 E5 用 `--wire-checksum` 检验。 |
| R12 | `--r12 on` | 在 R10 上仅对本台架 AX211 的匹配 CH6 HE20 关联重放已核对的原厂 WID 2007。 |
| R13 | `--r13 on` | 在 R11 上允许含页片段的 skb 进入既有 `skb_copy_bits()` 路径，用 `--tcp-zerocopy` 比较上层线性化开销。 |
| R14 | `--r14 on` | 在 R7 上加入 R3 的 HE160 RX A-MSDU 协商，使用同一镜像检验双频重载、CH6 数据路径及 HE160。`--r14 off` 关闭 A-MSDU 协商变化，可作同镜像 A/B。 |
| R15 | `--r15 on` | 延续 R10 的 AP 与 WID 2005 能力图，仅撤销新增的 Band 0 WID 524 提交，用来区分能力图与固件 NSS 状态写入的影响。 |
| R16 | `--r16 on` | 在 R14 的双频配置上启用 R9 的 PIE 轮询定时器 Core 0 亲和性。用 `--wireless-irq-cpu 1` 同步约束 WLAN/WOE IRQ，验证两核分工。 |
| R17 | `--r17 on` | 在 R7 上仅把 VAP 3 的 AP HE20 能力图改为 2×2 MCS 0–11。与 R15 对照可区分 AP 宣告与 WID 2005 对端能力写入。 |
| R18 | `--r18 on` | 在 R13 上保留符合条件的 IPv4 TCP GSO 校验和种子，继续用软件切分并逐段检查 DMA 提交条件。 |
| R19 | `--r19 on` | 在能走通 DHCP 的 R15 基础上再应用 R12 的受限 WID 2007 提交，核对 CH6 下行速率选择。 |
| R20 | `--r20 on` | 在 R15 上为同一台架 AX211 的 CH6 HE20 关联增加原厂 WID 2001，提交时点位于 WID 2005 与最终 WID 2002 之前。 |
| R21 | `--r21 on` | 在符合检查条件的 GEMAC CPU RX 路径中融合载荷复制与软件校验和计算，保留内核的协议校验。`--r21 off` 使用相同镜像作对照。 |
| R22 | `--r22 on` | 原样沿用 R16 `uImage` 和 initramfs，只在设备树声明 PL310 和两核的缓存关系。对照为 `--r16 on`。 |
| R23 | `--r23 on` | 在 R20 的已验证 CH6 关联中，避免 WID 2005 和 HCC 0/12 将本机 AX211 的原厂 HT A-MPDU 指数及密度覆盖为零。`--r23 off` 保留 R20 行为。 |
| R24 | `--r24 on` | 在 R16 上用原厂拓扑的 SPI 58 唤起 PIE 通道 0 NAPI，同时保留 125 µs 轮询。`--r24 off` 使用同一镜像进行对照。 |
| R25 | `--r25 on` | 在 R18 的内核与 initramfs 上使用和 R22 完全相同的 PL310 DTB。`--r18 on` 为 PL310 对照。 |
| R26 | `--r26 on` | 在 R15 的关联协议下，只通过 WID 2005 和 HCC 0/12 保留本机 AX211 的 HT A-MPDU 指数及密度。两个 A/B 分支均禁用 WID 2001，`--r26 off` 恢复 R15 速率载荷。 |
| R27 | `--r27 on` | 在 R22 的 PL310 配置下复用 R8 的四槽 CPU RX 归还批处理，保留每次发布原有的 DMA/ARM 屏障。`--r27 off` 使用同一镜像对照。 |
| R28 | `--r28 on` | 沿用 R27 内核、initramfs 和四槽批处理，在 DTB 中仅启用原厂 PL310 `arm,shared-override`。`--r27 on` 为对照。 |
| R29 | `--r29 on` | 在 R27 DTB 增加无 IRQ 配置的 Cortex-A9 PMU 节点，用于有线满载计数。 |
| R30 | `--r30 on` | 沿用 R28 设备树及接收路径，加入 R18 的 IPv4 校验和、分页 SKB 与 GSO 种子保留路径。 |
| R31 | `--r31 on` | 沿用 R16 RAM 配置，增加 GEMAC2 EQM 表 81 的 QID 81–88 计数采样。 |
| R32 | `--r32 on` | 同一 R30 镜像增加 `hsan_pie.woe_rx_align=1`，用 `--r30 on` 作同镜像对照。 |
| R33 | `--r33 on` | 在 R31 中对首次 WOE refill 等待态增加最多 20 ms 的采样窗口，保留原始缓冲区和 mailbox 门控。 |
| R34 | `--r34 off` / `--r34 on` | 在 R33 中对 CH6 固定 AX211 试验站开放其请求的 RX A-MSDU，BA 窗口保持 64。 |
| R35 | `--r35 off` / `--r35 on` | 合并 R32 有线配置和 R34 无线路径。开关只选择 CH6 RX A-MSDU。 |
| R36 | `--r36 off` / `on` / `align` / `both` | 依次选择对照、64 B 标量拷贝循环、全长 IPv4 skb 目标对齐或两项同时开启。 |
| R37 | `--r37 off` / `--r37 on` | 在 R35 中对符合原厂 HE 图的 CH6 夹具站，在当前 PTK 的受保护 WOE 单播 IP 后提交一次 WID 2007。 |
| R38 | `--r38 on` | 在 R35 上只读取 GEMAC2 QID 81 的活动 EQM profile、占用和队尾计数。 |
| R39 | `--r39 off` / `--r39 on` | 保持 R36 两项设置，单独切换 30 B 前缀拷贝，让后续 DMA 源和 skb 目标同时在 32 B 边界。 |
| R40 | `--r40 off` / `--r40 on` | 保持 R35 拷贝路径，仅验证通道 0 的槽 0 是否遵循其独立地址。槽地址最多轮换 64 次，两个缓冲保留在同一 DMA 区域。 |

E5 构建目录为 `~/tiangong1-mainline/build/stage8a5_perf_max`。将 `build-kernel.sh` 及相应补丁放入该目录的 `input/`，从项目根运行 `bash build/stage8a5_perf_max/input/build-kernel.sh 14 r3`，按需要替换候选编号。`tftp` 中的候选仍是测试镜像，验收状态见分析目录的里程碑。

R22 使用同一 `input/` 下的 `build-pl310-dtb.sh` 和 `board-pl310.patch`。从 E5 项目根执行 `bash build/stage8a5_perf_max/input/build-pl310-dtb.sh 8`。构建先重现封板 DTB，再核对 R16 与新镜像的差异。启用前先在 R16 读取 PL310 `ID=0x410000c9`、`CONTROL=0`、`AUX=0x02030000`。`sealed-bench.py uart inspect --r22 on --candidate 9` 校验两张设备树的结构差异及全部镜像哈希。[PL310 源证据](../../analysis/stage8a5_perf_max/pl310-source.md)

将构建脚本第二个参数设为 `r25` 可测试 R18 发送路径。构建从原始封板源重现 DTB，并要求实际编译结果与 R22 的 PL310 DTB 逐字节一致。R27 用 `build-kernel.sh 8 r27`，只在 R16 内核上叠加 R8 的描述符批处理与 PL310 DTB。构建脚本的 `r28` 模式使用额外的 `board-pl310-shared.patch`，验证 PL310 中间产物与 R22、R27 完全一致后再加属性。实机须读回原厂 `AUX_CTRL=0x46430001`。[PL310 有线对照](../../analysis/stage8a5_perf_max/wired-candidate-evidence.md)

R29 通过 `build-pl310-dtb.sh 18 r29` 构建，实机诊断加 `run-wired.py --r29 on --pmu-count`。每次新开两组计数器，测量 100 ms 即关闭。`build-kernel.sh 18 r30` 核对 R28 内核输入，要求仅 `hsan-pie.c` 改变且 DTB 字节完全相同。[R29 计数来源和实机判据](../../analysis/stage8a5_perf_max/r29-pmu-source.md)

R31 用 `build-kernel.sh 10 r31` 构建。HE160 启用 `dbdc --profile --he160-udp-p4 --he160-eqm-queues` 时，在 UDP 前后通过 WOE 所有者和 PIE 锁读取 QID 81–88 的计数。R32 使用已核验的 R30 TFTP 目录，启动参数将每槽 DMA 基址偏移 130 字节。实机核验仍使用通道 0，`RX_CONTROL` 低两位为 3、`RX_FORMAT=0`、`RX_SIZE=16`。[R31 镜像核验](../../analysis/stage8a5_perf_max/r31-image-verified.log)

R33 用 `build-kernel.sh 10 r33` 构建，核对 R31 设备树及除 `woe-owner.c` 之外的内核输入。只有在首次验证采到运行态且两组缓冲区符合范围时才等待线程 2，成功仍需复核相同的等待态和缓冲区。[R33 镜像核验](../../analysis/stage8a5_perf_max/r33-image-inspect.log)

`build-kernel.sh 10 r34` 在相同 DTB 及 initramfs 上仅改变 `boot.c`。`build-kernel.sh 10 r35` 以 R30 为输入参考，用 R34 复核三个无线相关文件，并单独核验合并后的 `hsan-pie.c` 与 R30 DTB。R35 的 CH6 开关保留同镜像对照，两个设置均启用 R32 通道 0 对齐、PL310 共享属性及 R30 的 GEMAC2 发送参数。[R34 镜像核验](../../analysis/stage8a5_perf_max/r34-image-inspect.log)

R36 的命中数分别见 `pie_rx_copy_unrolled_packets` 和 `pie_rx_skb_align_packets`。拷贝按实际长度结束，skb 对齐仅作用于满足首部、长度和尾部空间检查的普通有线 IPv4 帧。R37 以 R35 为对照，CH6 侧同步记录 peer `+0x44..+0x53` 和 TXQ0 调度配置。[R36 标量拷贝](kernel-patches/wired-rx-arm-unroll64-experiment-rev2.patch) · [R36 skb 对齐](kernel-patches/wired-rx-skb-align-experiment-rev2.patch) · [R37](kernel-patches/wifi-band0-wid2007-ptk-once-experiment.patch)

`build-kernel.sh 18 r39` 和 `build-kernel.sh 18 r40` 分别核对 R36、R35 的内核输入及同一 DTB。R39 只作用于有线普通全长帧，记录 `pie_rx_copy_peel32_packets`。R40 验证槽内 DMA 地址及两块缓冲的代际标记，保留原有从 DMA 到 skb 的复制。三个异常计数 `pie_rx_slot0_old_touched`、`pie_rx_slot0_bad_address`、`pie_rx_slot0_stale` 在有效轮换中必须保持零。[R39 前缀拷贝](../../analysis/stage8a5_perf_max/r39-peel32-offline.md) · [R40 地址轮换](../../analysis/stage8a5_perf_max/r40-slot0-rotation-offline.md)

`run-wired.py --no-active-snapshots --sample-cpu 0 --case udp-p1-e5-to-cpu` 可在 R30、R32 或 R39 上用软件 `cpu-clock` 事件采样 2 秒。采样器需要板端 root，仅读取正在执行的内核地址。离线用 `symbolize-cpu-clock.py` 关联同构建的 `System.map`，并用 `--anchors` 核对实机地址。`--udp-pacing-us` 用于切换 iperf3 的 UDP 发送节拍，每轮同时记录实际发速。[iperf3 发送节拍](https://software.es.net/iperf/invoking.html)

确认 PON 光纤持续物理拔除、COM4 停在 `tiangong1 #`，且 E5 `enp5s0` 直连 GEMAC2，`enp6s0` 保持管理链路。下例用 R1 进行双 AP 验证。省略 `--r1 on` 可启动和测试封板基线。脚本交互读取 E5 密码。

```powershell
python -B port/stage8a5_perf_max/bench/boot-baseline.py --no-fiber-confirmed --r1 on analysis/stage8a5_perf_max/r1-reproduction-boot.log
python -B port/stage8a5_perf_max/bench/sealed-bench.py dbdc --r1 on --profile --ch6-load --candidate 9 --mode full --wired-interface enp5s0 --run 101
python -B port/stage8a5_perf_max/bench/sealed-bench.py uart audit-return --r1 on --candidate 9 --log analysis/stage8a5_perf_max/r1-reproduction-audit.log
```

`--profile` 保存 PIE 与无线窗口读回，HE160 附加 AX211 逐 PHY 统计。`--ch6-load --ch6-p4` 测 CH6 两向 P1/P4 TCP。`--ch6-wcpu-peer` 在 CH6 关联速率采样后，以池元数据和记录 ID 为前置检查，额外只读采集对端协议、带宽和聚合预算字段。HE160 对照可用 `--mode he160-5g`，无线 IRQ 试验可加 `--wireless-irq-cpu 1`。`--he160-udp-uplink` 在最后一个 TCP 用例后增加 700、850、930 Mb/s 单流上行 UDP，`--he160-udp-p4` 增加总请求速率 930 Mb/s 四流上行 UDP 及原厂 EQM 分类寄存器快照。脚本分别记录发送和接收实测速率、接收端丢包、E5 全局 UDP 计数及各数据流卸载标志。每轮使用新的运行编号。

R38 配合 `--he160-udp-p4 --he160-eqm-queues --he160-eqm-active` 在四流 UDP 的约第 7 秒增加一次有界只读采样。活动项包含原有队列读回及八次紧邻占用读数，首尾各读一次 QID 81 尾丢字。该轮用于确定读回与丢弃是否重叠，正式吞吐对比用无活动采样的窗口。[R38 源码](kernel-patches/r38-eqm-tail-profile-read-only.patch)

当候选启动命令超过板上 U-Boot 的 16 参数上限时，启动脚本生成独立的 RAM DTB，验证唯一属性变化为 `/chosen/bootargs`。E5 回读字节与本地一致，板端清除易失 `bootargs` 后核验 TFTP CRC32，Linux 启动资格仍要求命令行及每个模块参数精确匹配。[启动日志](../../analysis/stage8a5_perf_max/r35-integrated-dtb-on-ram-boot-process.log#L116) · [结构核对及 SHA-256](../../analysis/stage8a5_perf_max/uboot-bootargs-dtb-check.log)

`--ch6-downlink-udp` 在 CH6 双向完整性通过后，从 E5 向 AX211 做 25 和 100 Mb/s 请求速率的 UDP 单流对照。日志保留两端实际速率、序号丢包、端点包数差及抖动。

`--he160-link-settle` 在 HE160 正式关联已完成 WPA、地址与路由验证后短时采样 AX211。若首样未到双向 2402 Mb/s，从 AX211 向该测试网关发送受限数量的 ICMP，保留逐次速率记录与原有压测前门槛。

`--he160-reassociate-on-rate-miss` 可与 `--he160-link-settle` 一起用于重载后检查。仅当探测证实同一 BSSID 可通但未达到双向 2402 Mb/s 时，彻底断开并重连同一 AP 一次。原关联数据保留，重连后重新验证 WPA2/CCMP、DHCP 和两向速率。

`--he160-integrity-load` 在普通双向 100 MiB SHA-256 对照后，另起一组上行 P4 TCP 并复做双向校验。两端分别归档真实负载窗口、四条数据流的连接信息和 SHA-256。两次文件传输都需与检出的有效负载重叠。

`--he160-integrity-p4` 用四条连接直接传输校验载荷，依次测试上行和下行。每条连接每方向发送 100 MiB，两端分别计算 SHA-256，并保存接收端总吞吐、源端口及每 250 ms 每流收到的字节数。实际接收速率应与相同关联上的 P4 吞吐对照一并阅读。

`--he160-integrity-p4-headers` 可在独立诊断轮上归档 AX211 Npcap 和 E5 libpcap 的上行校验流 TCP 头。只采集本轮监听端口对应的流量，以核验的源端口、握手和两端序列覆盖标记证据有效性。抓包探针与文件 SHA-256 判据独立。[双端头采集](bench/he160-p4-headers.py)

`--ch6-wcpu-rate-context` 与 `--profile --ch6-load --ch6-wcpu-peer` 配合，只在 CH6 活跃下行采样时读一次经双重一致性核验的 WCPU 速率上下文。探针核对主 peer、速率池、VAP 及表项边界，记录调度器已选模板的类别。若 AX211 的一次主动扫描缺任一 BSSID 或频率，最多重扫两次，继续执行两个 BSSID 的原始核验。[探针源码](bench/ch6-wcpu-rate-context.sh) · [原厂选择路径和离线用例](../../analysis/stage8a5_perf_max/ch6-wcpu-rate-context-source.md)

CPU 终止的有线试验使用 `run-wired.py --run 101`，默认包括各方向 TCP P1/P4、955 Mb/s UDP 和空载 RTT。可显式选择 `udp-p4-cpu-to-e5` 或 `udp-p4-e5-to-cpu`，每流约 238.75 Mb/s。使用 `--udp-offered-mbps` 调整各用例的 UDP 总请求速率，并用接收端实际吞吐及丢包验收。硬件校验和及 `sendfile` 对照分别使用 `--wire-checksum` 和 `--tcp-zerocopy`。`--bare-eth1-tx` 只在需要绕过 VLAN 上层设备时用于 CPU 发送诊断，运行后核对临时路由、邻居和原桥接关系。实际候选需传入对应的 `--rN` 设置，以核验板端内核命令行和参数。

`--no-active-snapshots` 保留用例前后板端快照和安全检查，压测中间省略完整寄存器及统计快照。验收用全部接收秒窗，CPU 使用压测前后窗口。`--gemac2-mib` 在前后快照增加 GEMAC2 硬件收发帧总数。活跃快照和 MAC 计数模式见各轮 `summary.json`。

`run-wired-integrity.py --r18 on --run 101 --mib 16 --tcp-sendfile port/stage8a5_perf_max/bench/wired-sendfile.arm` 用 ARMv7 `sendfile64` 从板端 RAM 发送真实载荷，并核验相应 PIE 分页 skb 和校验和描述符计数，以及两个方向各自的双端 SHA-256。逆向使用原有 TCP 发送器。使用 `--password-stdin` 时由 stdin 提供 E5 凭据。

追加 `--tcp-recv-mmap port/stage8a5_perf_max/bench/wired-recv-mmap.arm --recv-cpu 1 --rx-rps-cpu 1` 可使用板端接收试验。接收程序预分配私有 tmpfs 文件，直收字节并核对精确 EOF。接收方向的计时窗口排除生成载荷和计算 SHA-256 的耗时，完成后比较两端哈希。脚本复核原 RPS 掩码已恢复。[接收程序](bench/wired-recv-mmap.c)

CH6 的 `--profile --mode ch6-bisect --ch6-link-local` 保留 WPA2/CCMP 授权检查，使用 AX211 已有的 IPv6 链路本地地址和临时 RAM 监听器检查路由器本地 TCP。它适用于 DHCP 停在 Offer 的诊断，独立于跨 GEMAC2 的性能验收。Windows 端使用接口索引限定 IPv6 作用域。[Winsock 链路本地作用域](https://learn.microsoft.com/en-us/windows/win32/winsock/link-local-and-site-local-addresses-2)

从 `analysis/stage8a5_perf_max/audit-archives.py` 执行 `before`、`final`、`seal`、`verify`，依次记录历史档案基线、核验旧档完整性、生成新档清单及复算。续跑已开始的档案时使用不同的证据文件名，完成后重新封存新档。

## R41 收口候选

在 E5 的 `build/stage8a5_perf_max/r41-input/` 放入 `build-r41.sh`、`pack-ram-root.py`、`openwrt/packet-steering.sh` 和构建脚本所列补丁。从 `~/tiangong1-mainline` 运行 `bash build/stage8a5_perf_max/r41-input/build-r41.sh 28`。脚本校验 R39 的组合内核输入，重新构建内核，要求 DTB 与 R39 一致，并保留已封存 newc 的条目，只加入 OpenWrt 板级 packet-steering hook。R41 的本地镜像归档仍使用 `initramfs-9` 子目录及发行标识。`sealed-bench.py uart inspect --r41 on --candidate 9` 复核完整镜像、固件清单、SHA-256、CRC32 和装载窗口。

R41 把 GEMAC2 RX 队列的 RPS 掩码设为 `2`，全局及队列 RFS 表各保留 4096 项。RFS 命中时随接收套接字所在 CPU 调度，台架将压力进程固定 Core 1。`--rx-rps-static` 只保留固定掩码，`--rx-rps-off` 同时清除 GEMAC2 的 RPS 和队列表。两个对照都在退出时复核原值恢复。PIE 已发布缓冲的消费、重备与归还仍在 Core 0 的 NAPI 路径。[Linux RPS/RFS](https://docs.kernel.org/networking/scaling.html)

首先用 `run-wired-integrity.py --r41 on --mib 64 --run <新编号>` 核对地址轮换及双向 SHA-256。`run-dma-stop.py --no-fiber-confirmed --log <新日志>` 只在 GEMAC2 为 PIE 的最后一个活动端口时执行，核验 RX/TX 游标和专用 PIE 复位读回，再重新启用 GEMAC2。随后在恢复后的端口运行 `sealed-bench.py dbdc --r41 on --profile --candidate 9 --mode full`。以 `sealed-bench.py uart audit-return --r41 on --candidate 9 --log <新日志>` 执行只读审计并返回 U-Boot。续轮用 `audit-archives.py reseal` 更新 Stage 8a-5 的三份顶层清单，再用 `verify` 复算。

R42 是独立的 CH6 关联能力实验。将同一构建脚本与 `wifi-ch6-negotiated-link-caps-experiment.patch` 放入 `build/stage8a5_perf_max/r42-input/`，从 E5 项目根运行 `bash build/stage8a5_perf_max/r42-input/build-r41.sh 24 r42`。镜像继承 R41 的 RAM 根文件系统与设备树，只改 Wi-Fi 的 `boot.c`。`--r42 on` 打开 CH6、VAP 3、匹配 AX211 的 WID 2001 和关联 HT/HE 能力传递。`--r42 off` 关闭该实验，两个设置都保留 WID 2007 取证。用 `dbdc --profile --mode ch6-he160 --candidate 9 --ch6-load --ch6-p4 --ch6-wcpu-peer --ch6-wcpu-rate-context` 复验运行态模板、描述符和双向完整性。[源证据](../../analysis/stage8a5_perf_max/ch6-wcpu-rate-context-source.md#r41-woe-和-wcpu-tx-完成观察点)

R42 实板取得类别 10、模式 3 和聚合开启。该轮发生持续下行停流及 AX211 CCMP 重放，镜像用于诊断。[R42 实板记录](../../analysis/stage8a5_perf_max/milestone.md#r42-ch6-协商能力实验)

R43 是独立的 PIE RX 描述符批量归还实验。将同一构建脚本与 `wired-rx-refill-batch8-experiment.patch` 放入 `build/stage8a5_perf_max/r43-input/`，运行 `bash build/stage8a5_perf_max/r43-input/build-r41.sh 24 r43`。镜像以 R41 为基线，默认批次仍为 4。用 `run-wired.py --r43 on --rx-refill-batch 4` 和 `--rx-refill-batch 8` 在同一次 RAM 启动中比较。每个 NAPI poll 开始时采一次开关，既有 DMA 屏障、异常和 WOE 即时通知均保留。窗前后以 PIE 归还增量除以门铃增量复核实际批次，并比较 MAC 收帧差额。[批次补丁](kernel-patches/wired-rx-refill-batch8-experiment.patch)
