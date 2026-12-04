"""Compare control-message ordinals, WIDs and preview fields from the bench traces."""

from collections import Counter
from difflib import SequenceMatcher
from pathlib import Path
import re
from struct import unpack_from


OUT = Path(__file__).resolve().parents[2] / "analysis/stage6e_wifi"
TXQ_WCPU = 575184 + 10416  # sub_88F70C with chip index 0.
EVENT = re.compile(r"^\s*(.+?)\s+\[(\d+)\]\s+\S+\s+(\d+\.\d+): (\w+): (.*)$")
FIELD = re.compile(r"\b(\w+)=(0x[0-9a-fA-F]+|\d+)\b")


def sections(mode):
    directory = OUT / f"sram-{mode}.sections"
    if mode == "stock510-ete" and not directory.exists():
        return OUT / "sram-stock510.sections"
    return directory


def load(mode):
    path = OUT / f"ipc-{mode}.txt"
    trace = path.read_text(encoding="utf-8", errors="replace")
    entries = re.search(r"entries-in-buffer/entries-written:\s*(\d+)/(\d+)", trace)
    stats = (sections(mode) / "trace-stats.txt").read_text()
    lost = sum(int(value) for value in re.findall(r"(?m)^\s*(?:commit overrun|overrun|dropped events)\s*:\s*(\d+)", stats))
    if not entries or lost or entries[1] != entries[2]:
        raise ValueError(f"Missing or lossy trace in {path.name}")
    messages, details, sideband = [], [], []
    phase = "采集开启"
    for line in trace.splitlines():
        if not (event := EVENT.fullmatch(line)):
            continue
        task, cpu, time, kind, payload = event.groups()
        if kind == "tracing_mark_write" and payload.strip():
            phase = payload.strip()
        elif kind == "hcc":
            messages.append((task, cpu, time, phase, dict(FIELD.findall(payload))))
        elif kind.startswith("hcc_"):
            details.append((task, cpu, time, dict(FIELD.findall(payload))))
        elif kind in ("msdu", "mailbox"):
            sideband.append((time, phase, kind, payload))
    if not messages:
        raise ValueError(f"No HCC records in {path.name}")
    # Probes at the same address may be invoked in either registration order.
    for task, cpu, time, fields in details:
        candidates = [(abs(float(time) - float(row[2])), index)
                      for index, row in enumerate(messages) if row[:2] == (task, cpu) and
                      all(row[4].get(field) == fields.get(field) for field in ("kind", "vap", "id", "len"))]
        if candidates:
            distance, index = min(candidates)
            if distance <= 0.002:
                messages[index][4].update(fields)
    return messages, sideband


def identity(row):
    fields = row[4]
    kind, message = int(fields["kind"], 0) & 15, int(fields["id"])
    wid = fields.get("wid", "—") if message == 3 else "—"
    return kind, message, wid


def key_fields(mode, messages):
    controls = {identity(row): row[4] for row in messages if identity(row) in ((0, 9, "—"), (0, 59, "—"))}
    peer = controls[(0, 9, "—")]
    ready = controls[(0, 59, "—")]
    txq = unpack_from("<I", (sections(mode) / "tcm.bin").read_bytes(), TXQ_WCPU)[0]
    return (int(peer["w0"], 0) & 0xffff, int(peer["link"], 0) & 0xffff,
            int(ready["w0"], 0) & 0xffff, txq)


def main():
    stock_mode = "stock510-ete" if (OUT / "ipc-stock510-ete.txt").exists() else "stock510"
    stock, stock_side = load(stock_mode)
    mainline, main_side = load("mainline618")
    stock_keys, main_keys = [identity(row) for row in stock], [identity(row) for row in mainline]
    stock_counts, main_counts = Counter(stock_keys), Counter(main_keys)
    lines = ["# Stage 6e Host → WCPU 控制 IPC", "", f"原厂 {len(stock)} 条，主线 {len(mainline)} 条。" +
             ("原厂在 ETE TX 映射前采样。" if stock_mode.endswith("-ete") else
              "原厂在通用 HCC 入队点采样，包含主机内投递和入站转投。") +
             "主线在 `tg1_submit` 入口采样。",
             f"伴随事件包含原厂 MSDU 入队 {len(stock_side)} 条和主线 mailbox {len(main_side)} 条。",
             "同类消息的数量差异可能来自轮询频率、关联耗时和路径差异。", "",
             f"[原厂追踪](ipc-{stock_mode}.txt) · [主线追踪](ipc-mainline618.txt) · [顺序与字段 TSV](ipc-sequence.tsv)",
             "", "| 类型 / ID | WID | 原厂次数 | 主线次数 |", "| --- | --- | ---: | ---: |"]
    for kind, message, wid in sorted(stock_counts.keys() | main_counts.keys(),
                                     key=lambda key: (*key[:2], int(key[2]) if key[2].isdigit() else -1)):
        key = kind, message, wid
        lines.append(f"| {kind}/{message} | {wid} | {stock_counts[key]} | {main_counts[key]} |")
    a = key_fields(stock_mode, stock)
    b = key_fields("mainline618", mainline)
    lines += ["", "## 取包相关字段", "", "| 字段 | 原厂 CPU | 主线故障对照 |", "| --- | --- | --- |",
              f"| HCC 0/9 主 peer / 链路 peer | `{a[0]} / {a[1]}` | `{b[0]} / {b[1]}` |",
              f"| HCC 0/59 负载低半字 | `{a[2]:#06x}` | `{b[2]:#06x}` |",
              f"| WID 800 的 WCPU TCM 注册表读回 | `{a[3]:#010x}` | `{b[3]:#010x}` |",
              "", "TCM 的注册表地址由 `sub_88F70C` 的 chip 0 分支计算为 `0x0008ef80`。",
              "[索引变更的单变量验证](root-cause.md)",
              "", "## 顺序差异", "", "| 变化 | 原厂序号 | 主线序号 |", "| --- | --- | --- |"]
    match = SequenceMatcher(a=stock_keys, b=main_keys, autojunk=False)
    for op, a, b, c, d in match.get_opcodes():
        if op != "equal":
            lines.append(f"| {op} | {a + 1}–{b} | {c + 1}–{d} |")
    (OUT / "ipc-diff.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    with (OUT / "ipc-sequence.tsv").open("w", encoding="utf-8", newline="\n") as out:
        out.write("mode\tordinal\ttime\tphase\tkind\tid\twid\tfields\n")
        for name, messages in (("stock510", stock), ("mainline618", mainline)):
            for ordinal, row in enumerate(messages, 1):
                kind, message, wid = identity(row)
                text = " ".join(f"{key}={value}" for key, value in row[4].items())
                out.write(f"{name}\t{ordinal}\t{row[2]}\t{row[3]}\t{kind}\t{message}\t{wid}\t{text}\n")


if __name__ == "__main__":
    main()
