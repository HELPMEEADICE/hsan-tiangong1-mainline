"""Sample the Fermion clock and pre-thread state on the mainline RAM bench."""

import argparse
from hashlib import file_digest, sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
TFTP = ROOT / "tftp"
OUT = ROOT / "analysis/stage6k_hw_offload"

spec = spec_from_file_location("stage6j_ifc", ROOT / "port/stage6j_hw_offload/qualify-ifc.py")
control = module_from_spec(spec)
spec.loader.exec_module(control)
stock, previous = control.bench.stock, control.bench.previous

def verify_fixture(console, image, name):
    filename = f"/bin/{name}"
    with (image / name).open("rb") as local:
        digest = file_digest(local, "sha256").hexdigest().encode()
    remote_sha = stock.shell(console, f"sha256sum {filename}")
    if not re.search(rb"(?m)^" + digest + rb"  " + filename.encode() + rb"\r?$", remote_sha):
        raise RuntimeError(f"{name} differs from the archived RAM payload")
    return digest


def sample(console):
    output = control.guarded(console, "/bin/fermion-status")
    result = re.search(rb"(?m)^FERMION_PREFLIGHT (CLOCK_OR_RESET|INIT_INCOMPLETE|THREADS_SAMPLED)\r?$", output)
    if not result:
        raise RuntimeError("Fermion preflight did not return an end marker")
    if result[1] != b"THREADS_SAMPLED":
        return result[1]
    threads = tuple(0x17001010 + thread * 0x20 for thread in range(8))
    words = [(int(a, 16), int(v, 16)) for a, v in re.findall(
        rb"(?m)^FERMION (0x170010[0-9a-f]{2}) (0x[0-9a-f]{8})\r?$", output)]
    if tuple(address for address, _ in words) != threads * 2:
        raise RuntimeError("Fermion thread sample incomplete")
    first = tuple(value for _, value in words[:8])
    second = tuple(value for _, value in words[8:])
    states = tuple((word >> 18) & 3 for word in second)
    console.note(f"Fermion thread states={states}; raw samples agree={first == second}")
    return result[1]


def verify_imem(console, image):
    name = "fermion-unrelocated-imem.bin"
    verify_fixture(console, image, name)
    projection = bytearray((image / name).read_bytes())
    hidden = 0
    for end in range(32, len(projection) + 1, 32):
        hidden += bool(projection[end - 2] & 1 or projection[end - 1])
        projection[end - 2] &= 0xfe
        projection[end - 1] = 0
    output = control.guarded(console, "/bin/fermion-prepare --load-verified-imem")
    marker = f"FERMION_IMEM_VISIBLE_READBACK bytes=72576 lines=2268 ecc_hidden={hidden}".encode()
    if not re.search(rb"(?m)^" + marker + rb"\r?$", output):
        raise RuntimeError("Fermion instruction/parity readback did not match with the ECC read-port mask")
    board_copy = b"/tmp/stage6k-fermion-imem.bin"
    hashes = control.guarded(console, f"sha256sum {board_copy.decode()}")
    digest = sha256(projection).hexdigest().encode()
    if not re.search(rb"(?m)^" + digest + rb"  " + board_copy + rb"\r?$", hashes):
        raise RuntimeError("Fermion readback SHA-256 differed from the expected bus-visible image")
    console.note("2,268 IMEM rows match the expected instruction/parity projection; unused NPC words are unchanged")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, type=int)
    parser.add_argument("--revision", type=int, default=1)
    variant = parser.add_mutually_exclusive_group()
    variant.add_argument("--prepare", action="store_true", help="arm the cold Quark initialization diagnostic")
    variant.add_argument("--imem", action="store_true", help="verify complete unrelocated IMEM load without starting threads")
    args = parser.parse_args()
    if args.revision < 1:
        parser.error("use a positive archive revision")
    label = "fermion-imem" if args.imem else "fermion-prepare" if args.prepare else "fermion-preflight"
    suffix = f"-v{args.revision}" if args.revision > 1 else ""
    image = TFTP / f"stage6k_hw_offload/{label}{suffix}"
    stem = f"{label}-{args.run}"
    board_log = OUT / f"{stem}-board.log"
    uboot_log = OUT / f"{stem}-uboot-confirmed.log"
    if args.run < 1 or board_log.exists() or uboot_log.exists():
        parser.error("use a positive, unused run number")
    control.verify_backups()
    stock.verify_manifest(image, "SHA256SUMS")
    try:
        with (stock.ram_session(TFTP, board_log) as console,
              patch.object(previous, "TFTP", TFTP)):
            previous.return_to_bootloader(console)
            console.transfer = lambda address, image: previous.transfer(console, address, image)
            stock.boot(console, image, previous.MAIN_FILES, rb"(?m)^" + stock.SHELL)
            try:
                stock.watchdog_open(console)
                stock.shell(console, "dmesg -n 4")
                verify_fixture(console, image, "fermion-status")
                state = sample(console)
                if args.prepare or args.imem:
                    if state != b"INIT_INCOMPLETE":
                        raise RuntimeError("The cold-init diagnostic requires initialized clock/reset and inactive Quark")
                    verify_fixture(console, image, "fermion-prepare")
                    prepared = control.guarded(console, "/bin/fermion-prepare --cold-prepare")
                    if not re.search(rb"(?m)^FERMION_INIT_READY_ALL\r?$", prepared):
                        raise RuntimeError("Quark did not acknowledge all three initialization requests")
                    if sample(console) != b"THREADS_SAMPLED":
                        raise RuntimeError("Quark initialization acknowledgement was not sustained")
                    if args.imem:
                        verify_imem(console, image)
            finally:
                try:
                    stock.nand_audit(console)
                finally:
                    previous.return_to_bootloader(console)
    finally:
        with stock.ram_session(TFTP, uboot_log) as console:
            console.send(b"\x03", "Independently verify the U-Boot prompt")
            console.wait_for(stock.UBOOT, 5, stop_autoboot=True)


if __name__ == "__main__":
    main()
