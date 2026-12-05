"""RAM-boot the Stage 6t candidate and verify the HCC receive dispatcher."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys
from unittest.mock import patch


sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT / 'analysis' / HERE.name
TFTP = ROOT / 'tftp'
IMAGE = TFTP / HERE.name / 'he160-radar-rx-1'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=int, required=True)
    args = parser.parse_args()
    tag = f'{IMAGE.name}-selftest-{args.run}'
    if args.run < 1 or any(OUT.glob(f'{tag}-*')):
        parser.error('use a fresh positive selftest run number')

    spec = spec_from_file_location('stage6t_regression', HERE / 'qualify-regression.py')
    regression = module_from_spec(spec)
    spec.loader.exec_module(regression)
    board = regression.load('stage6t_radar_board', 'port/stage6m_hw_offload/bringup/qualify-stage6m.py')
    board.stock.verify_manifest(IMAGE, 'SHA256SUMS')
    if regression.digest(IMAGE / regression.KERNEL) == regression.digest(regression.BASELINE / regression.KERNEL):
        raise RuntimeError('The radar selftest requires the new Stage 6t kernel')

    ready = False
    try:
        with (board.stock.ram_session(TFTP, OUT / f'{tag}-board.log') as console,
              patch.object(board.previous, 'TFTP', TFTP), board.pace_console(console)):
            console.send(b'\r', 'Confirm U-Boot before Stage 6t RAM boot')
            console.wait_for(board.stock.UBOOT, 5)
            ready = True
            try:
                boot = board.boot_image(console, IMAGE, False, False)
                board.stock.watchdog_open(console)
                board.stock.shell(console, 'printf . >&9; dmesg -n 3')
                board.common_checks(console, boot, False, False)
                for command in ('start', 'calibrate', 'host-ready', 'register', 'radar-rx-selftest'):
                    board.control.guarded(console, f"printf '%s\\n' {command} >{board.BRINGUP}")
                checks = board.control.guarded(console,
                    "dmesg | grep -E 'hmac_dfs_radar_detect_event|HCC 1/26 RX selftest'; "
                    "printf '\\n'; iw dev wlan0 info; iw phy phy0 info")
                if (b'HCC 1/26 selftest VAP 2 class 1 channel 36 width 7 chain 0: no DFS session' not in checks
                        or b'HCC 1/26 RX selftest passed:' not in checks):
                    raise RuntimeError('Missing the synthetic radar dispatch evidence')
                if b'5260 MHz' in checks or b'radar detect widths:' in checks:
                    raise RuntimeError('The radar-only revision exposed DFS capabilities')
                snapshot = OUT / f'{tag}-dmesg.log'
                regression.capture_dmesg(console, board.stock.shell, snapshot)
                if any(word in snapshot.read_bytes() for word in (b'Kernel panic', b'Internal error: Oops')):
                    raise RuntimeError('Kernel error during radar RX selftest')
            except BaseException as failure:
                regression.capture_failure(console, board, tag, failure)
                raise
            finally:
                failure = sys.exception()
                try:
                    board.previous.return_to_bootloader(console)
                except Exception as error:
                    if failure is None:
                        raise
                    failure.add_note(f'COM4 reset failed: {error}')
    finally:
        if ready:
            failure = sys.exception()
            try:
                regression.confirm_uboot(board.stock, tag)
            except Exception as error:
                if failure is None:
                    raise
                failure.add_note(f'Independent U-Boot verification failed: {error}')
    print(f'Radar RX selftest passed on {IMAGE.name}; COM4 released at U-Boot')


if __name__ == '__main__':
    main()
