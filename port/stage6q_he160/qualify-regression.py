"""Run the inherited HE80, HE20 and board fixtures with Stage 6q evidence paths."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import patch


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
STAGE = Path(__file__).resolve().parent.name
OUT = ROOT / 'analysis' / STAGE
BASE = ROOT / 'tftp/stage6p_wifi_perf/rx-ba-order-1'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('board', 'perf', 'reconnect', 'cpu2g'))
    parser.add_argument('--image', choices=('rx-ba-order-1', 'dfs-guard-1'), default=BASE.name)
    parser.add_argument('--run', type=int, required=True)
    parser.add_argument('--password-stdin', action='store_true')
    args = parser.parse_args()
    image = BASE if args.image == BASE.name else ROOT / 'tftp' / STAGE / args.image
    tag = f'{args.image}-{args.mode}-{args.run}'
    if args.run < 1 or any(OUT.glob(f'{tag}-*')) or (
            args.mode == 'cpu2g' and any(OUT.glob(f'cpu-2g-{args.run}-*'))):
        parser.error('use a fresh positive run number')

    script = ROOT / 'port/stage6p_wifi_perf/qualify-perf.py'
    spec = spec_from_file_location('stage6q_inherited_regression', script)
    fixture = module_from_spec(spec)
    spec.loader.exec_module(fixture)
    fixture.OUT = fixture.bench.OUT = OUT
    if args.mode == 'board':
        fixture.bench.qualify_board(SimpleNamespace(mode='board', audit=True), image, tag, None, None)
    elif args.mode == 'cpu2g':
        he20 = fixture.load('stage6q_he20', 'port/stage6j_hw_offload/qualify-cpu.py')
        he20.control.verify_backups()
        he20.legacy.stock.verify_manifest(image, 'SHA256SUMS')
        keepalive = he20.legacy.max_watchdog
        torr_verified = False

        def watchdog(console):
            nonlocal torr_verified
            if torr_verified:
                return keepalive(console)
            # Release the temporary mount so the inherited board check can mount it.
            result = he20.control.guarded(console, 'umount /sys/kernel/debug')
            torr_verified = True
            return result

        with (patch.object(he20, 'OUT', OUT),
              patch.object(he20.legacy, 'max_watchdog', watchdog)):
            he20.he20(SimpleNamespace(image=image, run=args.run))
    else:
        fixture.IMAGE = image
        argv = [str(script), args.mode, '--image', image.name, '--run', str(args.run), '--matrix', 'single']
        if args.password_stdin:
            argv.append('--password-stdin')
        with patch.object(sys, 'argv', argv):
            fixture.main()


if __name__ == '__main__':
    main()
