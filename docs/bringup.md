# HBMB（600）Stage 1 实机记录

| 资源 | HBMB 定义 |
|---|---|
| SoC | 双核 ARMv7 Cortex-A9，MIDR `0x414fc091` |
| 控制台 | SBSA UART `0x10119000`，GIC INTID 42，`ttyAMA0`，115200 8N1 |
| 另一串口 | PL011 UART0 `0x10118000`，GIC INTID 41，原厂时钟 192 MHz |
| GIC | Distributor `0x11301000`，CPU Interface `0x11300100` |
| 定时器 | Cortex-A9 Global Timer `0x11300200`，PPI 11 / INTID 27，287.5 MHz |
| 看门狗 | DesignWare `0x10128000`，INTID 80，50 MHz，U-Boot 使用约 43 秒周期 |
| CRG 和 Sysctrl | `0x10108000`、`0x10100000`。原厂 DTS 的 SMP 偏移为 `0xc54` |
| SPI-NAND | FMC 寄存器 `0x102a0000`、数据窗口 `0x10800000`。256 MiB，128 KiB 擦除块、2048 字节页、128 字节 OOB、8 bit/512 B ECC |
| 千兆口 | PIE `0x12080000`，GEMAC2 `0x14400000`，MDIO0 `0x14600000`，PHY 地址 3 |

## DTB 与内存

板级 DTBO 位于 `kernela.bin` 偏移 `0x5ab570`，其 `board_id` 为 `0x258`。基础 DTB 位于 `uboota.bin` 偏移 `0x664f4`，与 `kernela.bin` 偏移 `0x5836a0` 的 DTB 一致。

原厂声明 512 MiB DRAM，U-Boot 可见 224 MiB。首版内核只使用 `0x80400000–0x8c5fffff`，避开低端固件区、高端 U-Boot 内存及原厂外设预留区。独立 DTB 让 zImage 从 `linux,usable-memory` 计算解压地址。

| 地址 | 用途 |
|---|---|
| `0x86000000` | TFTP 暂存 Legacy uImage |
| `0x85800000` | TFTP 暂存独立 DTB |
| `0x85000000` | `bootm` 搬运后的 zImage 入口 |
| `0x80408000` | 解压后的内核入口 |

## 2026-11-29 实机验证

- U-Boot 2022.07 的 `bootm` 验证了 Legacy uImage 校验和并启动了 Linux `6.18.65-hbmb`。
- earlycon 在 `0x10119000` 开始输出，Linux 随后启用 SBSA `ttyAMA0`。BusyBox 1.37.0 挂载了 proc、sysfs 与 devtmpfs，并接受串口命令。
- `/proc/cpuinfo` 列出 CPU0。Global Timer 和 UART 的中断计数递增，`Err: 0`。精简版 `free` 以 KiB 显示，共 181,568 KiB。
- `dw_wdt` 已绑定，内核开启了对启动时已运行的看门狗的接管。启动后 116.69 秒仍可执行串口命令。
- 首版同时启用 earlycon 和 earlyprintk，早期日志会重复。交互 Shell 的作业控制关闭。

## 外设计划

1. CPU1、基础 CRG/复位控制、完整内存和软重启已实机验证，见 [Stage 2 里程碑](stage2.md)。
2. 实现只读 SPI-NAND，核对坏块处理、ECC 计数和原厂分区。
3. 先为 GEMAC2 打通 PIE、MDIO 和 DMA 收发，再验证 ping 与 iperf3。
4. 核对 LED 与按键 GPIO。原厂 HBMB DTS 中 PCIe0 为禁用状态，后续根据实板配置验证。
