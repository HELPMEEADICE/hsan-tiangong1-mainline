"""Compare Stage 6e binary Wi-Fi windows, including semantically paired TX objects."""

from dataclasses import dataclass
import gzip
from hashlib import sha256
from pathlib import Path
import re
from struct import unpack, unpack_from


OUT = Path(__file__).resolve().parents[2] / "analysis/stage6e_wifi"
LUT = 0x2720B360
POOL = 0x23061628 + 2628
QUEUE0 = "ppdu-2605409c.bin"


@dataclass(frozen=True)
class Region:
    base: int
    raw: bytes

    def read(self, address, length):
        offset = address - self.base
        if offset < 0 or offset + length > len(self.raw):
            raise ValueError(f"{address:#x}+{length:#x} is outside {self.base:#x}+{len(self.raw):#x}")
        return Region(address, self.raw[offset:offset + length])


def file_region(path, base, length=None):
    raw = path.read_bytes()
    if length is not None and len(raw) != length:
        raise ValueError(f"{path.name} has size {len(raw):#x}, expected {length:#x}")
    return Region(base, raw)


def words(path):
    return {int(address, 16): int(value, 16)
            for address, value in re.findall(r"(?m)^([a-f\d]{8}) ([a-f\d]{8})$", path.read_text())}


def record(mode, peer, link):
    directory = OUT / f"sram-{mode}.sections"
    ddr = file_region(OUT / f"sram-{mode}.bin", 0x27000000, 0x400000)
    tcm = file_region(directory / "tcm.bin", 0x23000000, 0xB0000)
    packet = file_region(directory / "packet-ram.bin", 0x24000000, 0xA0000)
    windows = {"无线 DDR ACP": ddr, "TCM ACP": tcm, "Packet RAM ACP": packet}
    table_size = 320 * 8 * 32
    objects = {"完整 MSDU LUT": ddr.read(LUT, table_size),
               "LUT 前 256 字节": ddr.read(LUT - 256, 256),
               "LUT 后 256 字节": ddr.read(LUT + table_size, 256),
               "调度字段": ddr.read(0x27295D3C, 0x54),
               "Peer 资源池头": tcm.read(POOL, 24),
               "WCPU Peer/TID 算法记录": tcm.read(0x23050E04 + 96 * peer, 96)}
    cell = LUT + peer * 256
    lut = file_region(directory / "active-cell.bin", cell, 32)
    after = file_region(directory / "active-cell-after.bin", cell, 32)
    objects["活跃 Peer/TID0 LUT 项"] = lut
    active_control, active_pointer, metadata, _, consumer, *_ = unpack("<8I", lut.raw)
    queue_before = words(directory / "mac-queue-before.txt")
    queue_after = words(directory / "mac-queue-after.txt")
    if (directory / QUEUE0).exists() and (directory / QUEUE0).stat().st_size:
        objects["MAC 队列 0 PPDU"] = file_region(directory / QUEUE0, queue_before[0x2605409C], 224)
    pool = objects["Peer 资源池头"]
    count = unpack_from("<H", pool.raw)[0]
    stride = unpack_from("<I", pool.raw, 4)[0]
    base = unpack_from("<I", pool.raw, 20)[0]
    for label, index in (("主 Peer 上下文", peer), ("链路 Peer 上下文", link)):
        address = base + index * stride
        for window, local, size in ((tcm, 0, 0xB0000), (ddr, 0x800000, 0x400000),
                                     (packet, 0x21000000, 0xA0000)):
            if 0 < stride <= 0x10000 and index < count and local <= address <= local + size - stride:
                objects[label] = window.read(window.base + address - local, stride)
                break
    if (directory / "slot-control.bin").exists():
        ctl = objects["MSDU 槽 0–4 控制列"] = file_region(directory / "slot-control.bin", active_control, 20)
        ptr = objects["MSDU 槽 0–4 地址列"] = file_region(directory / "slot-address.bin", active_pointer, 20)
        for index, (value, address) in enumerate(zip(unpack("<5I", ctl.raw), unpack("<5I", ptr.raw), strict=True)):
            path = directory / f"frame-{index}.bin"
            if path.exists():
                raw = path.read_bytes()
                start, length = address & 3, (value & 0xfff) + 20
                if len(raw) < start + length:
                    raise ValueError(f"Truncated {mode} slot {index}")
                objects[f"MSDU 槽 {index} 数据"] = Region(address, raw[start:start + length])
    description = (f"Peer {peer}/TID 0，生产者 `{metadata & 0xffff:04x}`，"
                   f"链路 0 消费者 `{consumer & 0xffff:04x}`，"
                   f"活跃表项首尾一致 `{lut == after}`，"
                   f"队列 0 门铃指针首尾一致 `{queue_before.get(0x2605409C) == queue_after.get(0x2605409C)}`。")
    return windows, objects, description


def diff(out, label, a, b):
    altered = 0
    for offset, (old, new) in enumerate(zip(a.raw, b.raw)):
        if old != new:
            changed = old ^ new
            bits = ",".join(str(bit) for bit in range(8) if changed & (1 << bit))
            out.write(f"{label}\t{offset:06x}\t{a.base + offset:08x}\t{b.base + offset:08x}\t"
                      f"{old:02x}\t{new:02x}\t{changed:02x}\t{bits}\n")
            altered += 1
    return altered


def main():
    a_windows, a_objects, a_info = record("stock510", 0, 160)
    b_windows, b_objects, b_info = record("mainline618", 32, 160)
    stock, mainline = a_windows | a_objects, b_windows | b_objects
    report = ["# Stage 6e WCPU 内存差分", "", f"原厂 CPU 模式。{a_info}", "",
              f"主线原生 TX。{b_info}", "",
              "大窗口在板端顺序读取。队列描述符可能重用，已消费的主机 DMA 缓冲可能被释放。",
              "PPDU、MAC 门铃和 MSDU 条目先于大窗口留档。双侧长度不同的区间仅比较共同长度。",
              "", "[逐字节及异或位 TSV](sram-diff.tsv.gz)", "",
              "| 区间 | 原厂地址 / 字节 | 主线地址 / 字节 | 不同字节 |",
              "| --- | --- | --- | ---: |"]
    with gzip.open(OUT / "sram-diff.tsv.gz", "wt", encoding="utf-8", newline="\n") as rows:
        rows.write("region\toffset\tstock_phys\tmainline_phys\tstock_byte\tmainline_byte\txor\tbits\n")
        for label in sorted(stock.keys() | mainline.keys()):
            a, b = stock.get(label), mainline.get(label)
            addresses = [f"`{area.base:#010x}` / {len(area.raw)}" if area else "缺少采样" for area in (a, b)]
            altered = diff(rows, label, a, b) if a and b else "—"
            report.append(f"| {label} | {addresses[0]} | {addresses[1]} | {altered} |")
    report += ["", "## 整窗 SHA-256", ""]
    for label in a_windows:
        report.append(f"- {label}。原厂 `{sha256(stock[label].raw).hexdigest()}`，"
                      f"主线 `{sha256(mainline[label].raw).hexdigest()}`。")
    if "MAC 队列 0 PPDU" in a_objects and "MAC 队列 0 PPDU" in b_objects:
        a, b = [objects["MAC 队列 0 PPDU"].raw for objects in (a_objects, b_objects)]
        report += ["", "## 队列 0 PPDU", "",
                   "| 相对门铃地址 | 原厂 LE32 | 主线 LE32 | 来源 |",
                   "| --- | --- | --- | --- |"]
        for offset, source in ((0x0C, "PPDU 控制"), (0x14, "固件调度参数"),
                               (0x44, "sub_3C148，字段组"), (0x48, "可选关联描述符"),
                               (0x84, "首个用户索引低 12 位"), (0x94, "sub_3A328，首个用户"),
                               (0x98, "首个用户调度字段"), (0xD0, "首个用户低 14 位计数字段")):
            report.append(f"| `+{offset:#04x}` | `{unpack_from('<I', a, offset)[0]:08x}` | "
                          f"`{unpack_from('<I', b, offset)[0]:08x}` | {source} |")
    report += ["", "逐字节差异用于定位。取包门控需要同一条件下的控制变量实机验证。", ""]
    (OUT / "sram-diff.md").write_text("\n".join(report), encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
