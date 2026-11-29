# HSAN Tiangong1 HBMB Stage 2

## 构建与回退

Stage 2 复用 Linux 6.18.65、BusyBox 1.37.0、Stage 1 的内核和 BusyBox 配置、initramfs 清单及 ARM 工具链。构建输出位于 `build/stage2/artifacts/`，包含 uImage、两份 DTB 和 SHA-256 清单。

六项 Stage 2 产物均通过 SHA-256 校验。Stage 1 产物可从 `build/artifacts/` 回退。Stage 2 使用 `fdt_high=0xffffffff` 将独立 DTB 原位交接在 `0x85800000`，避开首轮 `bootm` 的 DTB 搬移分配失败。U-Boot 环境修改均为临时值。内核禁用 MTD，全程 Flash/NAND 擦写为 0。

| 内核路径 | 改动 |
|---|---|
| `arch/arm/mach-hisi/platsmp-hsan.c` | SCU 初始化、CPU1 邮箱、复位释放及 IPI |
| `drivers/clk/hisilicon/clk-hsan.c` | CCF 门控、复位控制器与 CRG 重启处理 |
| `include/dt-bindings/{clock,reset}/hisilicon,hsan-crg.h` | 时钟与复位 ID |
| `arch/arm/boot/dts/hisilicon/hsan-tiangong1-hbmb-stage2{,-lowmem}.dts` | 双核、TWD、CRG、WDT 和两套 RAM 范围 |
| `arch/arm/mach-hisi/{Kconfig,Makefile}`、`arch/arm/boot/dts/hisilicon/Makefile`、`drivers/clk/hisilicon/Makefile` | Kbuild 接入 |

## CPU1 和重启证据

- 原厂 `kernela.bin` 的 LZMA 流始于 `0x26b1`，解压后 ARM Image 虚拟基址为 `0xc0008000`。`hisilicon,hsan_smp` 方法表位于 `0xc0ce6968`，启动回调位于 `0xc0957ed0`。初始化代码 `0xc0c9ca4c–0xc0c9ce00` 解析原厂 `core-info` 与寄存器地址。回调将物理入口写入 `0x10100c54`，清除 `0x10108edc` 的位 15、17，随后发送唤醒 IPI。
- SCU 位于 `0x11300000`。GIC Distributor/CPU Interface 为 `0x11301000`/`0x11300100`。Global Timer 和 TWD 各用 PPI 11、13，时钟均为 287.5 MHz。Stage 2 启用启动时双核，CPU 热插拔暂未启用。
- 原厂 Linux 重启回调 `0xc0021f60` 与 U-Boot 镜像偏移 `0x347ec` 的复位例程交叉印证。依次向 `0x1820027c` 写入 `0x51162100` 和 `0xaee9deff`。Stage 2 注册高优先级 CRG 重启处理，DesignWare WDT 提供后备。

## 内存核对

物理 DRAM 为 `0x80000000–0x9fffffff`。完整 DTB 从 `0x80200000` 开始交给内核，实机 `/proc/iomem` 中的内核代码起点为 `0x80408000`。用于分步 SMP 验证的 DTB 保留 Stage 1 的 `0x80400000–0x8c5fffff` 范围。表中区间的结束地址均不包含在内。

| 用途 | 起点 | 结束 | 属性 |
|---|---:|---:|---|
| 启动固件及监控 | `0x80000000` | `0x80200000` | `no-map`，并排除在 usable-memory 外 |
| Flash 启动信息 | `0x80200000` | `0x80204000` | 静态保留，原厂 ATAG 位于其中 |
| Wi-Fi | `0x8e000000` | `0x8e400000` | `no-map` |
| 交换队列 | `0x90000000` | `0x92400000` | `no-map` |
| 数据面流表 | `0x99000000` | `0x99410000` | `no-map` |
| Fermion | `0x99800000` | `0x99c00000` | `no-map` |
| NPU | `0x99c00000` | `0x9a100000` | `no-map`，原厂 NPU 节点引用 |

原厂启动日志将 `0x80204000–0x803fffff` 和 U-Boot 临时占用的 `0x8c6e4130–0x8dffffff` 纳入 Linux 内存。Stage 2 按原厂布局恢复这两段。原厂 VoIP 节点另有 `dsp-phyaddr = 0x88900000` 和用户态 DSP 镜像路径，未将其声明为固件常驻保留区。Stage 2 不加载 VoIP 或 DSP 固件。原厂启动时报告 `446336 KiB / 467904 KiB`，分别约为 435.9 MiB 和 456.9 MiB。

## CRG 核对

门控和复位偏移来自板号 600 合并设备树。U-Boot `uboota.bin` 的门控函数 `0x387a0`、`0x38820` 使用相应版本的寄存器布局，复位函数 `0x38a04`、`0x38a44` 使用置位断言和清位释放。原厂 `hi_kpie.ko`、`hi_kmac.ko` 引用 CCF 和 Linux reset API。FMC、PIE、GEMAC2 和 PCIe 只注册资源，实际设备探测留给各自阶段。

| 资源 | 时钟门控 | 复位 |
|---|---|---|
| UART1 SBSA | 原厂声明 100 MHz，继续采用 U-Boot 设置的 115200 固定波特率 | 原厂 SBSA 节点未声明 |
| WDT | 固定 50 MHz `tclk`，PERI `0x230[1]` 为 50 MHz `pclk` | PERI `0x430[1]` |
| FMC | PERI `0x218[0:1]`，NFC/SFC | PERI `0x418[1:0]`，PHY/SFC |
| PIE | PERI `0x254[0]` | PERI `0x454[0]` |
| GEMAC2 | ITF `0x1020[7]` | ITF `0x101c[7:6]`，逻辑/MAC |
| PCIe0 | FASTIO-N `0x20c[6,4,5,2,1,0]`，PERI `0x020[22]` | FASTIO-N `0x40c[2:0]`，APB/PCS/控制器 |

PERI、ITF、FASTIO-N、GLOBAL 的基址分别为 `0x10108000`、`0x14000000`、`0x1191b000`、`0x18200000`。实机 `clk_summary` 中 WDT、PIE、GEMAC2 按 50 MHz 显示，FMC 和 PCIe 按 100 MHz 显示。

首轮接入 WDT 的 CRG 门控和复位后，`dw_wdt` 探测期间发生非精确外部总线异常。最终 DTB 继承 Stage 1 的 50 MHz 固定时钟和固件启动状态。CRG 保留 WDT 门控和复位的资源定义，当前由内核接管固件已启用的硬件计数器。用户态可打开、喂狗和释放设备，硬件复位线及看门狗后备重启仍待独立验证。

## 实机验收

2026-11-29 20:48 CST，低内存和完整内存配置均通过串口 RAM 启动。完整配置的验收结果如下。

| 验收项 | 实机结果 |
|---|---|
| CPU | `/proc/cpuinfo` 列出 CPU0 和 CPU1，`cpu/online` 为 `0-1` |
| 中断 | 双核 TWD 为 `5556 / 4241`，重调度 IPI 为 `40 / 108`，函数调用 IPI 为 `445 / 649`，`Err: 0` |
| 内存 | 启动可用 `445972 KiB`，距原厂 `446336 KiB` 差 `364 KiB`。`MemTotal` 为 `448080 KiB`。OF 日志列出七个保留区，memblock 核对了高地址 `NOMAP` 区间和低端 Flash 信息保留。CMA 为 0 |
| 并发 | 两个进程分别绑核 0、1，连续复核 300 MiB 随机数据的 MD5。`/proc/uptime` 从 `19.82` 到 `57.43` 秒，退出码 `0,0`。期间无卡死、RCU stall 或意外看门狗复位 |
| 看门狗 | `/dev/watchdog` 与 `/dev/watchdog0` 均存在，驱动为 `dw_wdt`。保活将 `timeleft` 从 40 秒恢复到 42 秒，释放后用户态状态为 `inactive` |
| 软重启 | 三次 `reboot -f` 均依次出现 `HSAN CRG system reset`、`Hard Global soft reset` 和 `tiangong1 #` |

设备最终停在 `tiangong1 #`，COM4 已释放。下面是完整内存配置的串口摘录。

```text
CPU1: thread -1, cpu 1, socket 0, mpidr 80000001
SMP: Total of 2 processors activated (1150.00 BogoMIPS).
Memory: 445972K/522240K available (8192K kernel code, 1592K rwdata, 4352K rodata, 1024K init, 273K bss, 75184K reserved, 0K cma-reserved, 0K highmem)
MemTotal:         448080 kB
                           CPU0       CPU1
 25:       5556       4241 GIC-0  29 Edge      twd
IPI2:        40        108  Rescheduling interrupts
IPI3:       445        649  Function call interrupts
Err:          0
watchdog_timeleft=40,42
stress_status=0,0
reboot: Restarting system
HSAN CRG system reset
Hard Global soft reset
tiangong1 #
```
