"""Collect a common physical-address snapshot and follow populated TX LUT entries."""

import re
import time


COMMON = 0x26043000
TX_TABLE = 0x2720b360
WIFI_DDR = range(0x27000000, 0x27400000)
FERMION_DDR = range(0x99800000, 0x99c00000)
DDR = range(0x80200000, 0xa0000000)
LINE = re.compile(rb"(?m)^([0-9a-f]{8}) ([0-9a-f]{8})\r?$")
WINDOWS = (
    ("MAC Common", COMMON, 0x400),
    ("MAC LUT configuration", 0x26044000, 0x8c),
    ("MAC LUT BA write pointer", 0x26044500, 4),
    ("MAC Global", 0x26053000, 0x28),
    ("MAC Global control", 0x260533e4, 4),
    ("MAC Global IRQ", 0x26053404, 8),
    ("MAC Global status", 0x26053504, 0x7c),
    ("MAC Control PPDU queues", 0x2605409c, 0x60),
    ("MAC Control queue occupancy", 0x26054528, 8),
    ("TPU outstanding", 0x26055300, 4),
    ("WCPU mailbox", 0x26040110, 4),
    ("WCPU schedule events", 0x2305f8c0, 16),
    ("WCPU peer state", 0x23055104, 4),
    ("WCPU selector", 0x23057338, 4),
    ("WCPU scheduler callback", 0x2305faac, 8),
    ("WCPU shared ready and doorbell", 0x24010924, 0x30),
    ("WCPU band scheduler fields", 0x27295d3c, 0x54),
)


def read_words(handle, console, command, label, address, size, scan=False):
    handle.write(f"\n[{label}] base=0x{address:08x} size=0x{size:x}\n")
    handle.flush()
    output = command(console, f"/bin/tx-peek 0x{address:x} 0x{size:x}" + (" lut" if scan else ""))
    words = {int(a, 16): int(x, 16) for a, x in LINE.findall(output)}
    if not scan and list(words) != list(range(address, address + size, 4)):
        raise RuntimeError(f"Incomplete {label} range at 0x{address:08x}")
    for item, value in words.items():
        handle.write(f"{item:08x} {value:08x}\n")
    handle.flush()
    return words


def capture(handle, console, command, phase):
    handle.write(f"\n=== {phase} {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n")
    common = read_words(handle, console, command, *WINDOWS[0])
    base = common[0x26043074] | common[0x26043078] << 32
    read_words(handle, console, command, "LUT reference head", TX_TABLE, 0x100)
    peers = {}
    table_size = 0
    if base in WIFI_DDR and base + 0xffff in WIFI_DDR:
        table_size = 0x10000
    elif base in FERMION_DDR and base + 0x9fff in FERMION_DDR:
        table_size = 0xa000
    if table_size:
        read_words(handle, console, command, "Active LUT head", base, 0x100)
        cells = read_words(handle, console, command, "Populated peer/TID cells", base, table_size, scan=True)
        for offset in range(0, table_size, 32):
            cell = base + offset
            if cell not in cells:
                continue
            user, tid = divmod(offset // 32, 8)
            ctl, pointers, metadata = (cells[cell + delta] for delta in (0, 4, 8))
            readback = [cells[cell + delta] for delta in (16, 20, 24, 28)]
            handle.write(f"peer={user} tid={tid} control={metadata:08x} "
                         f"consumer={' '.join(f'{value:08x}' for value in readback)}\n")
            peers[user, tid] = metadata & 0xffff, tuple(value & 0xffff for value in readback)
            order = (metadata >> 16) & 0xf
            producer = metadata & 0x7fff
            if not metadata & 0xffff or not 1 <= order <= 14 or ctl & 3 or pointers & 3:
                continue
            for slot in dict.fromkeys(((producer - 1) & ((1 << order) - 1),
                                       (producer - 2) & ((1 << order) - 1))):
                control, pointer = ctl + slot * 4, pointers + slot * 4
                if control not in DDR or pointer not in DDR:
                    continue
                read_words(handle, console, command, f"peer {user} tid {tid} slot {slot} control", control, 4)
                addresses = read_words(handle, console, command, f"peer {user} tid {tid} slot {slot} pointer", pointer, 4)
                buffer = addresses[pointer]
                if buffer in DDR and buffer + 67 in DDR:
                    aligned = buffer & ~3
                    handle.write(f"buffer_pointer={buffer:08x} offset={buffer - aligned}\n")
                    read_words(handle, console, command, f"peer {user} tid {tid} slot {slot} buffer",
                               aligned, 64 if buffer == aligned else 68)
                read_words(handle, console, command, f"peer {user} tid {tid} slot {slot} pointer recheck", pointer, 4)
            read_words(handle, console, command, f"peer {user} tid {tid} cell recheck", cell, 32)

    for window in WINDOWS[1:]:
        values = read_words(handle, console, command, *window)
        if window[1] == 0x26044000:
            ba_base = values[0x2604406c] | values[0x26044078] << 32
            ba_depth = values[0x26044060] & 0xffff
        if window[1] == 0x26044500 and ba_base in DDR and 1 < ba_depth <= 1024:
            producer = values[0x26044500] & 0x7fff
            for number in (1, 2):
                address = ba_base + (producer - number) % ba_depth * 16
                if address + 15 in DDR and not address & 3:
                    read_words(handle, console, command, f"MAC BA report before producer -{number}", address, 16)
        if window[1] == 0x2605409c:
            for queue in range(14):
                pointer = values[window[1] + queue * 4]
                if not pointer & 3 and (0x23000000 <= pointer <= 0x230aff2c or
                                        0x27000000 <= pointer <= 0x273fff2c):
                    read_words(handle, console, command, f"MAC queue {queue} last PPDU", pointer, 212)
    return peers
