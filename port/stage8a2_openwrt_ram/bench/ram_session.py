"""Reuse the sealed serial transport and gates for Stage 8a-2 checks."""

from contextlib import contextmanager
from pathlib import Path
from runpy import run_path
from secrets import token_hex
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "analysis/stage8a2_openwrt_ram"
BASELINE = ROOT / "port/stage8a_openwrt_ram/bench"


@contextmanager
def session(stem):
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"{stem}-uart.log"
    path.touch(exist_ok=False)
    uart = run_path(str(BASELINE / "stage8a-uart.py"))
    ram = uart["load"]("stage8a2_bench_uart", "tools/ram_boot.py")
    optical = uart["load"]("stage8a2_bench_optics", "port/stage7a3_pon_bosa/qualify-stage7a3.py")
    stage7 = uart["load"]("stage8a2_bench_cold", "port/stage7b2_pon_rx/qualify-pon-gpon-rx.py")
    with uart["uart"](ram, path, append=True) as console:
        uart["linux_prompt"](console)
        uart["verify_identity"](console)
        uart["mounts"](console)
        uart["mtd"](console)

        def guard(command, timeout=20):
            return uart["shell"](console, command, timeout)

        def secret_command(command):
            with patch.object(console, "record", lambda _: None):
                uart["shell"](console, command, secret=True)
            console.note("Ephemeral test key installed in RAM")

        def safety_check():
            uart["check_cold"](stage7, optical, stage7.collect_cold(optical, guard))
            uart["pie_isolation"](console)

        safety_check()
        try:
            yield guard, secret_command
        finally:
            safety_check()


@contextmanager
def ram_config_backup(guard, *names, reload_command):
    """Restore the named OpenWrt configuration files after transient RAM changes."""
    backup = f"/tmp/stage8a2-{token_hex(5)}"
    files = " ".join(f"/etc/config/{name}" for name in names)
    clean = " && ".join(f'test -z "$(uci changes {name})"' for name in names)
    guard(f"{clean} && umask 077 && mkdir {backup} && cp -p {files} {backup}/")
    try:
        yield backup
    finally:
        revert = "; ".join(f"uci -q revert {name}" for name in names)
        verify = " && ".join(f"cmp -s {backup}/{name} /etc/config/{name}" for name in names)
        guard(f"{revert}; cp -p {backup}/* /etc/config/ && {verify} && rm -r {backup} && "
              f"{reload_command}", timeout=35)
