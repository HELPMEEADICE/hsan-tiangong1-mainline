# Stage 6g 的 Linux 6.18.65 flowtable 接入设计

Linux v6.18.65 标签指向稳定版提交 `4700e3adf3b24b39dd4929e9c6d62811ba3ccea8`。本文核对该版本的软件接口，供 PIE/NP 和 WOE 硬件表项通过实机验证后接入。当前证据范围为内核源码和本地 Stage 5、6e、6f 归档。 [对应的稳定版提交](https://github.com/gregkh/linux/commit/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8)

## 主线接口

- `table inet` 的 `flow add` 只在 IPv4、IPv6、inet 的 `forward` 链有效。规则命中时，`nft_flow_offload_eval()` 检查已确认的 conntrack、TCP 已建立、排除 FIN/RST、helper 和序列号调整，随后用路由信息构造软件 flow，并设置 `NF_FLOW_HW_BIDIRECTIONAL`。硬件 `REPLACE` 由 workqueue 异步执行。这个过程需要经光猫路由的端到端转发流量，光猫本地终结的 Stage 6f TCP 基线只用于回归。 [nft flow 表达式](https://github.com/gregkh/linux/blob/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8/net/netfilter/nft_flow_offload.c#L49-L148) · [Netfilter flowtable 文档](https://docs.kernel.org/6.18/networking/nf_flowtable.html)
- `flags offload` 使 `nf_flow_table_offload_setup()` 为每个 hook 设备发出 `ndo_setup_tc(TC_SETUP_FT, &bo)`。直接路径使用 `FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS` 和 `FLOW_BLOCK_BIND` / `FLOW_BLOCK_UNBIND`。设备已有 `ndo_setup_tc` 时，直接返回的错误会向上传播。设备缺少该 NDO 时由 indirect block 尝试绑定。显式列入的任意设备绑定失败会中止安装 flowtable hook。两端的 HSAN netdev 因此都需可绑定，单条流的接纳由后续回调判断。 [Netfilter 绑定实现](https://github.com/gregkh/linux/blob/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8/net/netfilter/nf_flow_table_offload.c#L1190-L1273) · [nft hook 安装](https://github.com/gregkh/linux/blob/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8/net/netfilter/nf_tables_api.c#L9003-L9062)
- `flow_block_cb` 在 `TC_SETUP_CLSFLOWER` 上收 `FLOW_CLS_REPLACE`、`FLOW_CLS_DESTROY` 和 `FLOW_CLS_STATS`。`cookie` 是内核给单方向 tuple 的 opaque 标识。每个方向会遍历该表所有已绑定回调，因此 `REPLACE` 先对比 `FLOW_DISSECTOR_KEY_META.ingress_ifindex` 与回调入口设备。`DESTROY` 和 `STATS` 没有 `rule`，按 cookie 和入口绑定上下文查已登记的记录。内核回调完成后释放临时 rule 及重定向设备引用，驱动需复制所需字段，对留存的设备或端点另有明确的生命周期管理。 [动作生成与回调分派](https://github.com/gregkh/linux/blob/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8/net/netfilter/nf_flow_table_offload.c#L842-L1007)
- `IPS_HW_OFFLOAD_BIT` 的判据是正反向合计至少有一个回调成功。`conntrack` 的 `[HW_OFFLOAD]` 可确认硬件回调获得成功返回，双向是否实际转发由两个方向各自的表项及命中差值验证。 [硬件标记条件](https://github.com/gregkh/linux/blob/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8/net/netfilter/nf_flow_table_offload.c#L955-L987)
- MediaTek 参考代码将 Ethernet 端口回调路由至共享 PPE，查找软件 cookie 表，通过 mutex 串行化三个命令，并在处理带 Wi-Fi 的输出动作时获取和释放 WED 引用。HSAN 可复用回调形态和所有权原则。MediaTek 的 FOE 编码、缓存提交及 WED IPC 属于它自己的硬件 ABI。MediaTek 回调还用 `tc_can_offload()` 检查 `NETIF_F_HW_TC`，HSAN 如采用同一个开关需配套设备特性管理，特性关闭前同步撤销现有硬件流。 [MediaTek 回调及资源管理](https://github.com/gregkh/linux/blob/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8/drivers/net/ethernet/mediatek/mtk_ppe_offload.c#L475-L665) · [tc 特性检查](https://github.com/gregkh/linux/blob/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8/include/net/pkt_cls.h#L705-L718)

## HSAN 接入点

| 位置 | 可复用的基线证据 | 接入点 |
| --- | --- | --- |
| 有线 | `struct hsan_pie` 由两个 `struct hsan_port` 共享，现有 `hsan_netdev_ops` 处理原生 TX/RX，PHY 和 GEMAC 按端口配置。 [Stage 5 驱动](../port/stage5/kernel/drivers/net/ethernet/hisilicon/hsan-pie.c#L93) | 在 `hsan_netdev_ops` 下处理 `TC_SETUP_FT`，两个入口委托同一硬件管理对象。端口归属用 `net_device` 对应的 PIE port ID，实机按 PHY 地址及接线复核。Stage 6g 的有线台架使用 GEMAC2 和 PIE 端口 10。 [Stage 5 端口映射](stage5.md) · [Stage 6g 台架](stage6g-hw-offload.md#原厂-woe-实测) |
| 无线 | Stage 6f `compat` 通过 cfg80211 注册 `tg1_netdev_ops`，已有 `tg1_host_ready()` 和 VAP、STA、密钥、BA 生命周期。已验证 `link_peer = main_peer + 160`。 [Stage 6f 兼容驱动](../port/stage6f_wifi/compat/boot.c#L3994) · [Stage 6e peer 证据](stage6e-wifi.md) | 在 Wi-Fi netdev 分配自己的入口回调上下文，委托同一个 PIE/NP 管理对象。WOE 可用并验证 peer、VAP、TID、密钥代次后，才允许该方向提交硬件表项。无线端口和 peer 的硬件编码来自 Milestone 1–3 的实机证据。 |
| 构建 | Stage 6f `compat` 配置关闭 `CONFIG_NETFILTER`、`CONFIG_BRIDGE`、`CONFIG_VLAN_8021Q` 和 `CONFIG_NET_SWITCHDEV`。原构建脚本逐字比对 Stage 6e 发布配置并检查 FMC。 [基线镜像摘要](stage6f-images.sha256) · [构建脚本](../port/stage6f_wifi/build.sh) | Stage 6g 用单独 RAM 构建配置启用 `NETFILTER`、`NETFILTER_INGRESS`、`NF_CONNTRACK`、`NF_TABLES`、`NF_TABLES_INET`、`NF_FLOW_TABLE`、`NF_FLOW_TABLE_INET` 和 `NFT_FLOW_OFFLOAD`。测试规则的 `ct state` 需要 `NFT_CT`，`conntrack -L` 需要 `NF_CT_NETLINK`，NAT 需要 `NFT_NAT` 和其选择的 `NF_NAT`，masquerade 另需 `NFT_MASQ`。随后核对 `olddefconfig` 的实际结果和 RAM initramfs 的 nft/conntrack 工具。 [内核 Kconfig](https://github.com/gregkh/linux/blob/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8/net/netfilter/Kconfig) |

## 表项提交与慢路径

先按硬件已证实的能力支持无标签单播 IPv4 TCP/UDP。完整解析 `META`、`BASIC`、`CONTROL`、IPv4 地址与 L4 端口的值和掩码，对 TCP 保留源规则的 FIN/RST 排除语义。按动作读取 MAC `MANGLE`、已验证的 IPv4 与端口 NAT `MANGLE`、`CSUM` 和唯一 `REDIRECT`，逐项验证 header、offset、mask、value 与动作顺序。路由类型还要保证 TTL 递减、IP/L4 校验和正确，TTL 到限、分片和超 MTU 帧继续由 CPU 处理。首次未验证的 VLAN、IPv6、隧道、GRE、PPPoE 和其他动作返回 `-EOPNOTSUPP`。ARP、ICMP、广播、EAPOL、管理帧及未命中流量走原有 CPU 路径。 [分类键及动作](https://github.com/gregkh/linux/blob/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8/net/netfilter/nf_flow_table_offload.c#L92-L229) · [IPv4 动作组装](https://github.com/gregkh/linux/blob/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8/net/netfilter/nf_flow_table_offload.c#L681-L768) · [软件流检查](https://github.com/gregkh/linux/blob/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8/net/netfilter/nf_flow_table_ip.c)

硬件接受前明确 ingress 和 egress 都归同一 HSAN 数据面及同一可支持的网络命名空间。软件登记以入口绑定和 cookie 标识方向，另保存硬件桶槽、表项最终编码、端点引用或代次和统计快照。按实际硬件手册或逆向实测确认写表顺序、DMA 内存屏障、门铃和读回。提交时检查空槽及冲突，完成记录和 DMA 所有权准备后才发布有效位。表满或保留槽冲突保留现有条目，当前流回软件。部分失败撤销新资源和硬件有效位。对于策略改变后的 `REPLACE`，旧硬件动作可能已经失效，处理失败时应让该方向回 CPU。删除时核对槽位仍属于该记录，撤销匹配、确认硬件不再使用描述符或缓冲后释放资源。处理已删除记录和表项老化须可重复执行。

单纯的 L2 透明桥接走 Linux bridge 的 FDB 语义。标准 inet flowtable 依赖 IP conntrack 和 forward，允许经过 bridge 端口的 IP 路由拓扑。若 PIE 硬件验证支持纯 L2 FDB 并可同步端口状态、VLAN、学习和老化，使用 switchdev 的 FDB 通知和转发标记接口。Milestone 2 的 L2 单项试验只能证明硬件按该表项转发。 [桥端口上的 IP flowtable](https://docs.kernel.org/6.18/networking/nf_flowtable.html#bridge-and-ip-forwarding) · [Linux switchdev FDB](https://docs.kernel.org/6.18/networking/switchdev.html#l2-forwarding-offload)

## 锁序与回收

- `TC_SETUP_FT` 的 BIND/UNBIND 调用点持 `flowtable->flow_block_lock` 写锁，具体流回调持读锁且运行在工作队列。用引擎自己的 mutex 串行化 cookie 索引、绑定注册表、硬件槽位和 stats。多张 flowtable 的锁互不相同，驱动自己的索引仍需单独保护。回调不得依赖 RTNL 或 netdev 实例锁已持有，也不得在引擎持锁时反向等待 nftables 或清理 workqueue。 [Netfilter 锁与队列](https://github.com/gregkh/linux/blob/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8/net/netfilter/nf_flow_table_offload.c#L899-L927) · [netdev 同步规则](https://github.com/gregkh/linux/blob/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8/Documentation/networking/netdevices.rst#L302-L306)
- 为每个 `(flow_block, ingress netdev)` 保留回调所有者。可参考 MediaTek 用 `flow_block_cb_lookup()`、`flow_block_cb_alloc()`、refcount、`flow_block_cb_add()` 和 `flow_block_cb_remove()` 管理生命周期。`flow_block_cb_setup_simple()` 会拒绝同一 driver list 上重复的 `(cb, cb_ident)`，且不会帮驱动清理硬件条目。`nf_tables` 删除 flowtable 时会先注销 hook 并发 UNBIND，再延迟销毁表。最终 UNBIND 应阻止该绑定增加条目，清除其全部硬件记录并等待硬件停止引用，再摘除回调。删除 flowtable、移除其入口端口和匹配规则失效的 netdev 更名均经过解绑。仅移除 `flow add` 规则后，已缓存的流仍由原 flowtable 管理。绑定能力和暂时没有活动载波、STA、密钥是独立状态，后者由 `REPLACE` 判断。 [回调辅助函数](https://github.com/gregkh/linux/blob/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8/net/core/flow_offload.c#L337-L375) · [flowtable 注销](https://github.com/gregkh/linux/blob/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8/net/netfilter/nf_tables_api.c#L11149-L11170)
- 物理掉链、端口停用、路由/邻居改写、无线 deauth、key 替换和 BA 状态变化均需要及时消除对应硬件动作。无线侧从 `tg1_change_sta()`、`tg1_del_sta()`、`tg1_add_key()`、`tg1_del_key()`、`tg1_stop_ap()` 和 `tg1_disconnect()` 发布状态。`REPLACE` 在引擎锁下只读端点快照并校验代次，避免形成 `state_lock` 与引擎锁的反向依赖。失效时先阻止该端点被新流引用，清除两方向条目并排空，再允许 peer、TID 队列或密钥槽复用。CPU 模式的 PN 和重放保护顺序要求 WOE 同一密钥上下文的所有权经过验证。`NETDEV_DOWN` 的 Netfilter 清理覆盖接口关闭，STA 重连通常保持同一个 netdev，因此需要驱动级 peer 失效。 [Stage 6f STA 删除](../port/stage6f_wifi/compat/boot.c#L2976) · [密钥生命周期](../port/stage6f_wifi/compat/boot.c#L3246) · [Netfilter netdev notifier](https://github.com/gregkh/linux/blob/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8/net/netfilter/nft_flow_offload.c#L242-L257)
- 成功执行 `STATS` 时报告硬件包数和字节数增量及真实的 `lastused`，单位为 jiffies。处理计数器位宽、清零语义和硬件槽复用，避免把累计值反复计入 conntrack，也避免无命中流被轮询续命。若只验证了 hit counter，单独记录原始 hit 值，准确的 byte stats 留待硬件证实。对 FIN/RST 保持硬件控制包上送，由 CPU 标记关闭并触发删除。硬件先行老化、路由失效和内核 `DESTROY` 的交错均须通过。 [内核 stats 和 GC](https://github.com/gregkh/linux/blob/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8/net/netfilter/nf_flow_table_offload.c#L999-L1032) · [MediaTek 计数器读法](https://github.com/gregkh/linux/blob/4700e3adf3b24b39dd4929e9c6d62811ba3ccea8/drivers/net/ethernet/mediatek/mtk_ppe_offload.c#L543-L560)

## 验收口径

在隔离 RAM 镜像中，用一个有线端点与一个 AX211 无线端点，经板上两个不同 IPv4 子网路由。两端使用独立网络栈。若共用同一台宿主机，先确认端点隔离及物理口均有对应报文，避免 Windows 对本机地址的本地交付绕过被测板。LAN1/LAN2 走同样的双端拓扑。下例接口名按实机确认后替换，适用于隔离测试规则集。配置 `net.ipv4.ip_forward=1` 并用 `nft -c` 检查语法及设备绑定后再加载。firewall4 使用相同的 ingress flowtable 和 `flags offload`，需要用实际发布版确认其解析出的设备集合。 [内核硬件配置示例](https://docs.kernel.org/6.18/networking/nf_flowtable.html#hardware-offload) · [firewall4 规则模板](https://github.com/openwrt/firewall4/blob/master/root/usr/share/firewall4/templates/ruleset.uc)

```nft
table inet hsan_stage6g {
    flowtable ft {
        hook ingress priority 0;
        devices = { eth0, wlan0 };
        flags offload;
        counter;
    }

    chain forward {
        type filter hook forward priority filter; policy drop;
        iifname "eth0" oifname "wlan0" meta nfproto ipv4 ct state established meta l4proto { tcp, udp } flow add @ft
        iifname "wlan0" oifname "eth0" meta nfproto ipv4 ct state established meta l4proto { tcp, udp } flow add @ft
        iifname "eth0" oifname "wlan0" meta nfproto ipv4 ct state { new, established, related } accept
        iifname "wlan0" oifname "eth0" meta nfproto ipv4 ct state { new, established, related } accept
    }
}
```

| 检查 | 通过证据 |
| --- | --- |
| 无硬件与硬件模式 | 同一拓扑先用普通 `forward` 规则测 CPU 慢路径，再启用 flowtable、`flow add` 和 `flags offload`。只有去掉 `flags offload` 时会保留软件 flowtable 快路径。两方向各传至少 100 MiB TCP，端点 SHA-256 相同。记录吞吐和双核 `/proc/stat` 差值，标注 HE80 信道 149、速率及每轮角色。 |
| 硬件命中与 CPU 旁路 | 两方向分别取得流表槽、有效位、开始和结束 hit counter，核对转发端 MAC 包数及对应 CPU 数据 RX/TX 环的描述符增量。对比同一时间窗的 Wi-Fi IRQ、PIE NAPI CPU 数据包和 `sirq`/`irq`。现有有线保留每 125 µs 的定时 NAPI 调度，定时器 IRQ 可持续增加。Stage 6f 若沿用未开启 IRQ time accounting 的配置，`/proc/stat` 的 `irq` 时间还需联读 `/proc/interrupts`。 [有线轮询](../port/stage5/kernel/drivers/net/ethernet/hisilicon/hsan-pie.c#L363) · [Stage 6f 计时口径](stage6f-wifi.md) |
| 连接生命周期 | 交叉验证 TCP FIN/RST、空闲老化、两端分别掉链、AX211 重连和密钥重装、删除 flowtable/reload firewall4。观察双向硬件条目失效、在途队列归零、新会话恢复和零新增 TX 超时。 |
| 板级与慢路径 | 复验 2.4 GHz HE20 信道 6、本机终结路径、ARP/EAPOL/管理帧和不支持的流量。采样 `free`、`/proc/slabinfo`、驱动队列和超时计数，核对双核、7 个保留区、42 秒 watchdog、双 PHY、四 LED 和 11 个只读 NAND 分区及指定的四份 SHA-256。 |

真实双向快转仍需来自 NP/WOE 的表项、缓冲池和队列归属证据。`nft` 成功提交、conntrack 状态、较低 CPU 占用和高吞吐分别只能验证各自的观测点。
