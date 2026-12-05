"""Run the sealed HE80/HE20 and board fixtures with Stage 6r evidence paths."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import socket
import sys
import time
from unittest.mock import patch


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
STAGE = 'stage6r_he160'
OUT = ROOT / 'analysis' / STAGE
IMAGES = {
    'dfs-guard-1': ROOT / 'tftp' / STAGE / 'dfs-guard-1',
    'rx-ba-order-1': ROOT / 'tftp/stage6p_wifi_perf/rx-ba-order-1',
}
FEM_READ = '/bin/tx-peek 0x260c795c 4 && /bin/tx-peek 0x260c7998 4'


def load(name, source):
    spec = spec_from_file_location(name, source)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_he20(regression):
    sys.path.insert(0, str(ROOT / 'tools'))
    from ram_boot import Console

    send = Console.send
    create_connection = socket.create_connection

    def paced(console, data, label):
        if len(data) <= 120:
            return send(console, data, label)
        console.note(f'TX {label}')
        for start in range(0, len(data), 48):
            console.port.write(data[start:start + 48])
            console.port.flush()
            time.sleep(.015)

    def connect(address, *args, **kwargs):
        try:
            return create_connection(address, *args, **kwargs)
        except OSError as error:
            if (getattr(error, 'winerror', None) == 10049 and address[0] == '192.168.77.1'
                    and kwargs.get('source_address') == ('192.168.77.2', 0)):
                raise TimeoutError('AX211 test address is not ready') from error
            raise

    # Pace long lines after an HE20 result command echoed only a prefix.
    # Let the existing TCP connect loop wait for the Windows DHCP lease.
    with patch.object(Console, 'send', paced), patch.object(socket, 'create_connection', connect):
        regression.main()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('board', 'perf', 'reconnect', 'cpu2g'))
    parser.add_argument('--image', choices=IMAGES, default='rx-ba-order-1')
    parser.add_argument('--run', type=int, required=True)
    parser.add_argument('--password-stdin', action='store_true')
    args = parser.parse_args()

    if args.mode in ('board', 'cpu2g'):
        regression = load('stage6q_regression', ROOT / 'port/stage6q_he160/qualify-regression.py')
        regression.STAGE, regression.OUT = STAGE, OUT
        if args.mode == 'cpu2g':
            run_he20(regression)
        else:
            regression.main()
        return

    source = ROOT / 'port/stage6p_wifi_perf/qualify-perf.py'
    perf = load('stage6p_perf', source)
    perf.IMAGE = IMAGES[args.image]
    perf.OUT = OUT
    reconnect = perf.run_reconnect

    def reconnect_with_fem(console, guard, report, *params):
        result = reconnect(console, guard, report, *params)
        # WCPU reads both table words during ordinary 5 GHz FEM setup.
        perf.routed.save(report, 'HE80 FEM PA control table readback', guard(FEM_READ))
        return result

    argv = [str(source), args.mode, '--image', args.image, '--run', str(args.run), '--matrix', 'single']
    if args.password_stdin:
        argv.append('--password-stdin')
    with patch.object(sys, 'argv', argv), patch.object(perf, 'run_reconnect', reconnect_with_fem):
        perf.main()


if __name__ == '__main__':
    main()
