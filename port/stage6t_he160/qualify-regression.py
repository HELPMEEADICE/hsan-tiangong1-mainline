"""Qualify a new Stage 6t RAM image on the CH149 and CH6 bench."""

import argparse
from contextlib import nullcontext
from hashlib import file_digest
from importlib.util import module_from_spec, spec_from_file_location
from io import StringIO
from pathlib import Path
import re
import sys
from types import SimpleNamespace
from unittest.mock import patch


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
STAGE = 'stage6t_he160'
OUT = ROOT / 'analysis' / STAGE
TFTP = ROOT / 'tftp'
BASELINE = TFTP / 'stage6s_he160/dfs-guard-1'
KERNEL = 'uImage-hbmb-stage6b-wifi'
SHELL_KEEPALIVE = 'if test -e /proc/$$/fd/9; then printf . >&9; fi; '


def load(name, relative_path):
    spec = spec_from_file_location(name, ROOT / relative_path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def digest(path):
    with path.open('rb') as handle:
        return file_digest(handle, 'sha256').hexdigest()


def capture_dmesg(console, shell, destination):
    snapshot = '/tmp/stage6t-regression-dmesg'
    length = shell(console, SHELL_KEEPALIVE + f'dmesg >{snapshot} && wc -c <{snapshot}')
    size, = re.findall(rb'(?m)^\s*(\d+)\r?$', length)
    size = int(size)
    block = 8192
    with destination.open('xb') as output:
        for index, start in enumerate(range(0, size, block)):
            data = shell(console, SHELL_KEEPALIVE +
                         "printf '\\nHBMB_%s\\n' DMESG_START && "
                         f'dd if={snapshot} bs={block} skip={index} count=1 2>/dev/null && '
                         "printf '\\nHBMB_%s\\n' DMESG_END", timeout=16)
            chunk = re.search(rb'\r?\nHBMB_DMESG_START\r?\n(.*?)\r?\nHBMB_DMESG_END\r?\n',
                              data, re.S)
            if not chunk:
                raise RuntimeError(f'UART dmesg snapshot is missing block {index}')
            payload = chunk[1].replace(b'\r\n', b'\n')
            if len(payload) != min(block, size - start):
                raise RuntimeError(f'UART dmesg snapshot has a truncated block {index}')
            output.write(payload)


def capture_failure(console, board, tag, failure):
    try:
        board.sync_linux_prompt(console)
        capture_dmesg(console, board.stock.shell, OUT / f'{tag}-failure-dmesg.log')
    except Exception as error:
        failure.add_note(f'Full dmesg capture failed before reboot: {error}')


def confirm_uboot(stock, tag):
    with stock.ram_session(TFTP, OUT / f'{tag}-uboot-confirmed.log') as console:
        console.send(b'\r', 'Independent COM4 U-Boot prompt verification')
        console.wait_for(stock.UBOOT, 5)


def qualify_board(bench, config, image, tag, client, password, audit_after_traffic=False):
    board = bench.load('stage6t_board', bench.LEGACY / 'qualify-stage6m.py')
    board.OUT = OUT
    board.control.verify_backups()
    woe = config.mode == 'nft'
    preflight = False
    try:
        with (board.stock.ram_session(TFTP, OUT / f'{tag}-board.log') as console,
              patch.object(board.previous, 'TFTP', TFTP), board.pace_console(console)):
            console.send(b'\r', 'Confirm U-Boot before RAM boot')
            console.wait_for(board.stock.UBOOT, 5)
            preflight = True
            boot = b''
            try:
                boot = board.boot_image(console, image, woe, False)
                board.stock.watchdog_open(console)
                board.stock.shell(console, 'printf . >&9; dmesg -n 3')
                board.common_checks(console, boot, woe, False)
                flags = board.control.guarded(console,
                    'for n in 0 1 2 3 4 5 6 7 8 9 10; do cat /sys/class/mtd/mtd$n/flags || exit; done')
                values = re.findall(rb'(?m)^0x([0-9a-f]+)\r?$', flags, re.I)
                if len(values) != 11 or any(int(value, 16) & 0x400 for value in values):
                    raise RuntimeError('Expected eleven read-only MTD partitions')
                if woe:
                    version = board.control.guarded(console, '/bin/nft --version')
                    if not re.search(rb'(?m)^nftables v1\.1\.7(?:[ \r\n]|$)', version):
                        raise RuntimeError('Expected nftables 1.1.7')
                    board.qualify_woe(console, False)
                    fixture = bench.load('stage6n_nft', bench.HERE / 'qualify-ft-lifecycle.py')
                    fixture.qualify.OUT = OUT
                    fixture.qualify_nft_ap(console, image, tag, client, password,
                                           receive_window_mib=config.receive_window_mib)
                else:
                    board.qualify_baseline(console)
                if not woe or audit_after_traffic:
                    board.stock.nand_audit(console)
            except BaseException as failure:
                if boot:
                    capture_failure(console, board, tag, failure)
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
        if preflight:
            failure = sys.exception()
            try:
                confirm_uboot(board.stock, tag)
            except Exception as error:
                if failure is None:
                    raise
                failure.add_note(f'Independent U-Boot verification failed: {error}')


def run_he80(args, image, mode):
    source = 'port/stage6p_wifi_perf/qualify-perf.py'
    perf = load('stage6t_he80', source)
    inherited_perf = perf.run_perf
    inherited_case = perf.run_case
    inherited_snapshot = perf.snapshot

    def run_case(console, guard, report, client, link, guid, tag, port_index, direction, streams):
        def snapshot(guard, report, label, port):
            result = inherited_snapshot(guard, report, label, port)
            if label.startswith('active '):
                perf.ft.log_json(report, f'AX211 rate during {label.removeprefix("active ")}', link.sample())
            return result

        with patch.object(perf, 'snapshot', snapshot):
            return inherited_case(console, guard, report, client, link, guid, tag, port_index, direction, streams)

    def require_perf(*params):
        rows = inherited_perf(*params)
        if {row['direction'] for row in rows} != {'down', 'up'}:
            raise RuntimeError('Incomplete CH149 HE80 P1 results')
        for row in rows:
            if (row['data_ports'] != row['hw_ports'] or row['tx_timeout_delta'] != 0 or
                    row['ax211_delta'].get('ccmp_replays') != 0 or
                    row['ax211_delta'].get('ccmp_decrypt_errors') != 0):
                raise RuntimeError(f"CH149 HE80 hardware offload or error counters failed: {row['direction']}")
        return rows

    argv = [str(ROOT / source), mode, '--image', image.name, '--run', str(args.run), '--matrix', 'single']
    if args.password_stdin and mode != 'board':
        argv.append('--password-stdin')
    with (patch.multiple(perf, IMAGE=image, OUT=OUT, run_perf=require_perf, run_case=run_case),
          patch.object(perf.bench, 'qualify_board',
                       lambda *params: qualify_board(perf.bench, *params, audit_after_traffic=args.audit)),
          patch.object(sys, 'argv', argv)):
        perf.main()


def run_he20(args, image):
    fixture = load('stage6t_he20', 'port/stage6j_hw_offload/qualify-cpu.py')
    serial_fixture = load('stage6t_serial_pacing', 'port/stage6r_he160/qualify-regression.py')
    board = load('stage6t_he20_board', 'port/stage6m_hw_offload/bringup/qualify-stage6m.py')
    fixture.control.verify_backups()
    legacy = fixture.legacy
    watchdog = legacy.max_watchdog
    reboot = legacy.previous.return_to_bootloader
    audit = legacy.previous.audit_and_regress
    tag = f'cpu-2g-{args.run}'
    guarded = False

    def watchdog_gate(console):
        nonlocal guarded
        if not guarded:
            # The inherited board checks mount debugfs after the radio test.
            fixture.control.guarded(console, 'umount /sys/kernel/debug')
            guarded = True
        return watchdog(console)

    def reboot_after_capture(console):
        failure = sys.exception()
        if failure is not None and guarded:
            capture_failure(console, board, tag, failure)
        try:
            return reboot(console)
        except Exception as error:
            if failure is None:
                raise
            failure.add_note(f'COM4 reset failed: {error}')

    def check_board_after_traffic(console, boot, full):
        audit(console, boot, full)
        fixture.control.guarded(console,
            'cat /sys/class/net/eth1/carrier /sys/class/net/eth1/speed /sys/class/net/eth1/duplex && '
            'test "$(cat /sys/class/net/eth1/carrier)" = 1 && '
            'test "$(cat /sys/class/net/eth1/speed)" = 1000 && '
            'test "$(cat /sys/class/net/eth1/duplex)" = full')

    def run():
        fixture.he20(SimpleNamespace(image=image, run=args.run))

    with (patch.object(fixture, 'OUT', OUT), patch.object(legacy, 'max_watchdog', watchdog_gate),
          patch.object(legacy.previous, 'return_to_bootloader', reboot_after_capture),
          patch.object(legacy.previous, 'audit_and_regress', check_board_after_traffic)):
        serial_fixture.run_he20(SimpleNamespace(main=run))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('all', 'board', 'perf', 'reconnect', 'cpu2g'))
    parser.add_argument('--image', required=True)
    parser.add_argument('--run', type=int, required=True)
    parser.add_argument('--password-stdin', action='store_true')
    parser.add_argument('--audit', action='store_true', help='read four NAND hashes after the HE80 trial')
    args = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,31}', args.image) or not 1 <= args.run <= 350:
        parser.error('use a Stage 6t revision and a run number from 1 to 350')
    if args.audit and args.mode not in ('perf', 'reconnect'):
        parser.error('--audit is for an individual HE80 trial')
    image = TFTP / STAGE / args.image
    if not (image / 'SHA256SUMS').is_file() or not (image / KERNEL).is_file():
        parser.error(f'missing sealed Stage 6t RAM image {args.image}')
    if digest(image / KERNEL) == digest(BASELINE / KERNEL):
        parser.error('the candidate kernel is byte-identical to the sealed Stage 6s kernel')
    sys.path.insert(0, str(ROOT / 'tools'))
    from stage3 import verify_manifest
    verified = verify_manifest(image, 'SHA256SUMS')
    boot_files = {KERNEL, 'hsan-tiangong1-hbmb-stage6b-wifi.dtb', 'uInitrd-hbmb-stage6b-wifi'}
    if not boot_files <= verified.keys():
        parser.error('the candidate manifest must cover the kernel, DTB, and initrd')
    modes = ('perf', 'reconnect', 'cpu2g') if args.mode == 'all' else (args.mode,)
    use_stdin = args.password_stdin and any(mode in ('perf', 'reconnect') for mode in modes)
    credential = sys.stdin.readline() if use_stdin else ''
    if use_stdin and not credential.strip():
        parser.error('missing Linux fixture SSH credential on stdin')
    OUT.mkdir(parents=True, exist_ok=True)
    for mode in modes:
        if mode == 'cpu2g':
            run_he20(args, image)
        else:
            with (patch.object(sys, 'stdin', StringIO(credential)) if use_stdin else nullcontext()):
                run_he80(args, image, mode)


if __name__ == '__main__':
    main()
