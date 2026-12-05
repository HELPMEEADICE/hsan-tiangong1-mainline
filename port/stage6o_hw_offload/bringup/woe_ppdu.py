"""Read a bounded set of Band 1 WOE transmit descriptors during a TCP run."""

from concurrent.futures import ThreadPoolExecutor, wait
import re


DOORBELLS = range(0x2606409C, 0x260640B4, 4)
RANGE_BYTES = 212
WCPU_WINDOWS = ((0x23000000, 0x230B0000), (0x27000000, 0x27400000))
PEER = 32
SNAPSHOT = re.compile(rb"(?m)^([0-9a-f]{8}) ([0-9a-f]{8})\r?$")


def read_words(output):
    return [(int(address, 16), int(value, 16)) for address, value in SNAPSHOT.findall(output)]


def sample_ppdu(board, console, phase):
    """Log current queue, peer and configured A-MPDU window without changing MAC state."""
    guard = board.control.guarded
    console.note(f"WOE Band 1 PPDU sample {phase}")
    first = read_words(guard(console, "cat /proc/uptime && /bin/tx-peek 0x2606409c 0x18 && "
                                     "/bin/tx-peek 0x26064528 8 && /bin/tx-peek 0x26044504 4 && "
                                     "/bin/tx-peek 0x26044088 4"))
    doors = {reg: address for reg, address in first if reg in DOORBELLS}
    if set(doors) != set(DOORBELLS):
        raise RuntimeError("Incomplete guarded Band 1 doorbell readback")
    seen = set()
    for reg, address in doors.items():
        if address in seen or address % 4 or not any(
                start <= address <= end - RANGE_BYTES for start, end in WCPU_WINDOWS):
            continue
        seen.add(address)
        peer_address = address + 132
        control_address = address + 148
        window_address = address + 164
        output = guard(console, f"/bin/tx-peek {peer_address:#x} 4 && "
                                f"/bin/tx-peek {control_address:#x} 4 && "
                                f"/bin/tx-peek {window_address:#x} 4 && "
                                f"/bin/tx-peek {peer_address:#x} 4 && /bin/tx-peek {reg:#x} 4")
        words = read_words(output)
        if [offset for offset, _ in words] != [peer_address, control_address, window_address,
                                               peer_address, reg]:
            raise RuntimeError("Incomplete guarded WOE descriptor readback")
        _, peer_before = words[0]
        _, control = words[1]
        _, window_word = words[2]
        _, peer_after = words[3]
        _, door_after = words[4]
        if door_after != address or (peer_before & 0xFFF) != PEER or (peer_after & 0xFFF) != PEER:
            continue
        enabled = bool(control & (1 << 31))
        window = ((window_word >> 4) & 0x3FF) + 1 if enabled else None
        queue = (reg - DOORBELLS.start) // 4
        console.note(f"WOE Band 1 PPDU queue={queue} descriptor={address:#010x} peer={PEER} "
                     f"ampdu={int(enabled)} configured_window={window}")
        return
    console.note("WOE Band 1 PPDU sampled no stable peer 32 descriptor in the verified windows")


def measure_active_downlink(board, console, function, *args):
    """Take two bounded samples while the inherited Windows TCP receiver is active."""
    with ThreadPoolExecutor(max_workers=1) as worker:
        transfer = worker.submit(function, *args)
        for index in range(2):
            if wait([transfer], timeout=0.35).done:
                return transfer.result()
            sample_ppdu(board, console, f"active downlink {index + 1}")
        while not wait([transfer], timeout=5).done:
            board.stock.shell(console, "printf . >&9")
        return transfer.result()
