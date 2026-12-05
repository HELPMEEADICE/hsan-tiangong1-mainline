"""Qualify the running RAM image through its dedicated serial console."""

from argparse import ArgumentParser
from getpass import getpass
from pathlib import Path
from runpy import run_path
import sys
from unittest.mock import patch


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    bench = Path(__file__).resolve().parent
    uart = run_path(str(bench / "stage8a-uart.py"))
    network = run_path(str(bench / "network/qualify.py"))
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, default=1)
    parser.add_argument("--he160", action="store_true")
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    if args.run < 1:
        parser.error("use a positive run number")
    stem = f"wifi-offload-run-{args.run}"
    out = uart["OUT"]
    if (out / stem).exists() or (out / f"{stem}-uart.log").exists():
        parser.error("choose an unused run number")
    password = (sys.stdin.readline().rstrip("\r\n") if args.password_stdin
                else getpass("Wired endpoint SSH password: "))
    ram = uart["load"]("stage8a_network_uart", "tools/ram_boot.py")
    optical = uart["load"]("stage8a_network_optics", "port/stage7a3_pon_bosa/qualify-stage7a3.py")
    stage7 = uart["load"]("stage8a_network_cold", "port/stage7b2_pon_rx/qualify-pon-gpon-rx.py")

    with uart["uart"](ram, out / f"{stem}-uart.log") as console:
        uart["linux_prompt"](console)
        uart["verify_identity"](console)
        uart["mounts"](console)

        def guard(command, timeout=20):
            return uart["shell"](console, command, timeout)

        def secret_command(command):
            # The minimal BusyBox image can echo input and has no stty applet.
            # Suppress the entire exchange so partial UART reads cannot expose the key.
            with patch.object(console, "record", lambda _: None):
                uart["shell"](console, command, secret=True)
            console.note("Ephemeral test key installed in RAM")

        uart["check_cold"](stage7, optical, stage7.collect_cold(optical, guard))
        try:
            network["qualify"](guard, password, out / stem, secret_command=secret_command,
                               he160=args.he160, port_base=5220 + (args.run - 1) * 12)
        finally:
            uart["check_cold"](stage7, optical, stage7.collect_cold(optical, guard))
            uart["pie_isolation"](console)
