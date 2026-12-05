"""Qualify CH36/50 CAC, radar linkage, and HE160 on the HBMB RAM bench."""

import argparse
from contextlib import contextmanager, nullcontext
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
from secrets import token_hex
from shlex import quote
import subprocess
import sys
import time
from unittest.mock import patch

sys.dont_write_bytecode = True
stage_spec = spec_from_file_location('stage6u_regression', Path(__file__).with_name('qualify-regression.py'))
stage = module_from_spec(stage_spec)
stage_spec.loader.exec_module(stage)
BASELINE, OUT, ROOT, STAGE, TFTP = stage.BASELINE, stage.OUT, stage.ROOT, stage.STAGE, stage.TFTP


SCAN = ROOT / 'port/stage6s_he160/scan-bssid.py'
FILETIME_EPOCH = 11644473600
BOARD_FIXTURE = 'port/stage6m_hw_offload/bringup/qualify-stage6m.py'
WLAN = '/sys/bus/platform/devices/20000000.wifi'
AP_CONFIG = '/tmp/hostapd.conf'
AP_LOG = '/tmp/hostapd.log'
NOP_LOG = '/tmp/stage6u-hostapd-nop.log'
EVENTS = '/tmp/stage6u-iw-events.log'
HE160 = rb'channel 36 \(5180 MHz\), width: 160 MHz, center1: 5250 MHz'
WINDOW_START = rb'\[\s*(\d+\.\d+)\].*DFS CAC listen started'
WINDOW_END = rb'\[\s*(\d+\.\d+)\].*DFS CAC listen completed'
RADAR_DELIVERED = rb'\[\s*\d+\.\d+\].*cfg80211_radar_event'
RX_SELFTEST_PASS = rb'\[\s*\d+\.\d+\].*HCC 1/26 RX selftest passed'
TX_WINDOW = (rb'DFS CAC TX window (start|end): beacon_sent=(\d+) beacon_failed=(\d+)'
             rb'(?: ba_producer=(0x[0-9a-f]+))? host_data_tx_ok=(\d+)')
CHANNELS = ((5180, 36), (5200, 40), (5220, 44), (5240, 48),
            (5260, 52), (5280, 56), (5300, 60), (5320, 64))


def check_regulatory(board, console):
    reg = board.control.guarded(console, 'iw reg set CN && sleep 1 && iw reg get')
    if not re.search(rb'(?m)^country CN:', reg):
        raise RuntimeError('Signed CN regulatory domain did not become active')
    if not re.search(rb'5250\s*-\s*5350.*\bDFS\b', reg):
        raise RuntimeError('Signed CN rules do not mark 5250–5350 MHz for DFS')
    phy = board.control.guarded(console, 'iw phy phy0 info; iw dev wlan0 info')
    for frequency, channel in CHANNELS:
        match = re.search(rb'(?m)^\s*\* ' + str(frequency).encode() + rb'(?:\.0)? MHz \['
                          + str(channel).encode() + rb'\][^\r\n]*', phy)
        if not match or b'disabled' in match[0].lower():
            raise RuntimeError(f'Channel {channel} is unavailable under signed CN rules')
        if channel >= 52 and b'radar' not in match[0].lower():
            raise RuntimeError(f'Channel {channel} is missing its DFS restriction')
    mac = re.search(rb'(?mi)^\s*addr ([0-9a-f:]{17})\s*$', phy)
    if not mac:
        raise RuntimeError('Board WLAN interface address is absent')
    return mac[1].decode().lower()


def prepare_ap(board, console, ssid):
    version = board.stock.shell(console, 'printf . >&9; hostapd -v 2>&1; test $? -eq 1')
    if not re.search(rb'(?m)^hostapd v2\.12\r?$', version):
        raise RuntimeError('Expected the initramfs hostapd 2.12')
    bssid = check_regulatory(board, console)
    base = (ROOT / 'port/stage6b_wifi/hostapd-5g.conf').read_text(encoding='ascii').splitlines()
    settings = [line for line in base if not line.startswith(('ssid=', 'channel='))]
    settings.extend((f'ssid={ssid}', 'channel=36', 'ieee80211h=1', 'ht_capab=[HT40+]',
                     'vht_capab=[VHT160]', 'vht_oper_chwidth=2',
                     'vht_oper_centr_freq_seg0_idx=50', 'he_oper_chwidth=2',
                     'he_oper_centr_freq_seg0_idx=50'))
    board.control.guarded(console, f"umask 077; printf '%s\\n' {' '.join(map(quote, settings))} >{AP_CONFIG}")
    password = token_hex(12)
    board.stock.shell(console, 'printf . >&9; stty -echo')
    console.send((f"printf '%s\\n' wpa_passphrase={password} >>{AP_CONFIG}; "
                  "result=$?; stty echo; printf 'HBMB_%s:%d\\n' STAGE2_STATUS \"$result\"\r").encode(),
                 'Append ephemeral Stage 6u WPA2 passphrase')
    done = console.wait_for(rb'HBMB_STAGE2_STATUS:(\d+)\r?\n' + board.stock.SHELL, 5,
                            stop_autoboot=True)
    if b'HBMB_STAGE2_STATUS:0' not in done:
        raise RuntimeError('Unable to install the ephemeral WPA2 passphrase')
    return bssid, password


@contextmanager
def ap_process(board, console):
    guard = lambda command: board.control.guarded(console, command)
    guard(f'iw event -t </dev/null >{EVENTS} 2>&1 & echo $! >/tmp/stage6u-iw.pid; '
          f'hostapd -d {AP_CONFIG} </dev/null >{AP_LOG} 2>&1 & echo $! >/tmp/stage6u-ap.pid')
    try:
        yield guard
    finally:
        failure = sys.exception()
        try:
            guard(f"grep -E 'DFS-|AP-(ENABLED|DISABLED)|nl80211:.*(start|beacon)|failed|Failed' {AP_LOG} || true; "
                  f"cat {EVENTS}; dmesg | grep -Ei 'DFS CAC|DFS Band 1|non-occupancy|HCC 1/26|cfg80211_radar_event|watchdog|rf error'; "
                  "for unit in ap iw; do kill \"$(cat /tmp/stage6u-$unit.pid)\" 2>/dev/null || true; done")
        except Exception as error:
            if failure is None:
                raise
            failure.add_note(f'Stage 6u AP log collection failed: {error}')


def read_status(guard):
    return guard(f"grep -E 'DFS-|AP-(ENABLED|DISABLED)|failed|Failed' {AP_LOG}; "
                 "dmesg | grep -Ei 'DFS CAC|HCC 1/26|cfg80211_radar_event'; "
                 "printf 'STAGE6U_UPTIME '; cat /proc/uptime; "
                 "printf 'STAGE6U_HOST_TX '; cat /sys/class/net/wlan0/statistics/tx_packets")


def wait_for(guard, predicate, seconds, description):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        before = time.monotonic()
        output = read_status(guard)
        after = time.monotonic()
        if re.search(rb'HCC 1/26 WCPU VAP .*DFS TX stop latched', output):
            raise RuntimeError('Genuine WCPU radar indication. Observe the 30-minute non-occupancy period.')
        if predicate(output):
            return output, before, after
        fatal = re.search(rb'(?m)^(?:\d+\.\d+: )?.*Failed to start radar detection[^\r\n]*', output)
        if fatal:
            raise RuntimeError(fatal[0].decode(errors='replace'))
        time.sleep(0.5)
    raise RuntimeError(f'Missing {description}')


def start_window(guard):
    return wait_for(guard, lambda data: b'DFS-CAC-START' in data and re.search(WINDOW_START, data),
                    15, 'hostapd DFS-CAC-START and the driver listener start')


def complete_window(guard):
    return wait_for(guard, lambda data: b'DFS-CAC-COMPLETED success=1' in data and b'AP-ENABLED' in data,
                    75, 'hostapd CAC success and AP-ENABLED')


def start_scan(guid, bssid, duration, output):
    return subprocess.Popen((sys.executable, str(SCAN), '--guid', str(guid), '--bssid', bssid,
                             '--duration', str(duration)), stdout=output, stderr=subprocess.STDOUT,
                            creationflags=subprocess.CREATE_NO_WINDOW)


def scan_rows(path):
    return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines()]


def seen_after(row, earliest):
    return (row.get('visible') is True and row.get('bss_cache_frequency_khz') == 5180000 and
            row['bss_cache_host_timestamp'] / 10_000_000 - FILETIME_EPOCH >= earliest)


def verify_window(guard, guid, bssid, tag):
    first, first_sent, first_received = start_window(guard)
    wall_offset = time.time() - time.monotonic()
    wlan_log = OUT / f'{tag}-ax211-cac.jsonl'
    with wlan_log.open('xb') as output:
        launched = time.monotonic()
        with start_scan(guid, bssid, 60, output) as scanner:
            try:
                last, _, _ = complete_window(guard)
                if scanner.wait(timeout=10):
                    raise RuntimeError('Windows CAC visibility scan failed')
            finally:
                if scanner.poll() is None:
                    scanner.terminate()
    started = float(re.search(WINDOW_START, first)[1])
    completed = re.search(WINDOW_END, last)
    if not completed or float(completed[1]) - started < 60:
        raise RuntimeError('The measured driver listener window was below 60 seconds')
    uptime = float(re.search(rb'STAGE6U_UPTIME (\d+\.\d+)', first)[1])
    start_earliest = first_sent + wall_offset - (uptime - started) - 0.01
    start_latest = first_received + wall_offset - (uptime - started) + 0.01
    rows = scan_rows(wlan_log)
    scans = [row for row in rows if 'visible' in row]
    with (OUT / f'{tag}-cac-clock.json').open('x', encoding='ascii') as report:
        json.dump({'board_started_s': started, 'board_finished_s': float(completed[1]),
                   'board_uptime_at_sample_s': uptime, 'host_monotonic_before_sample_s': first_sent,
                   'host_monotonic_after_sample_s': first_received,
                   'host_monotonic_scan_spawn_s': launched, 'cac_start_utc_earliest': start_earliest,
                   'cac_start_utc_latest': start_latest}, report, indent=2)
    if len(scans) != 12 or any(row['visible'] is None or seen_after(row, start_earliest) for row in scans):
        raise RuntimeError('Expected 12 completed scans with no fresh CH36 BSSID sighting during CAC')
    if rows[-1].get('event') != 'window-end' or rows[-1].get('elapsed_s', 0) < 60:
        raise RuntimeError('The Windows scan fixture did not cover a full 60-second period')
    transmit = {match[1]: match.groups()[1:] for match in re.finditer(TX_WINDOW, first + last)}
    if transmit.keys() != {b'start', b'end'} or transmit[b'start'] != transmit[b'end']:
        raise RuntimeError('Missing or nonzero WCPU Beacon and host data TX deltas during CAC')
    status = guard(f'iw dev wlan0 info; hostapd_cli -p /tmp/hostapd status; cat {EVENTS}')
    if not re.search(HE160, status) or b'state=ENABLED' not in status:
        raise RuntimeError('AP did not start on CH36 at 160 MHz with center 5250 MHz')
    if not re.search(rb'(?m)^\d+\.\d+: .*5180 MHz: CAC (?:was )?finished', status):
        raise RuntimeError('The nl80211 monitor did not receive CAC completion on the target')
    after_log = OUT / f'{tag}-ax211-post-cac.jsonl'
    post_scan_start = time.time()
    with after_log.open('xb') as output:
        with start_scan(guid, bssid, 1, output) as scanner:
            if scanner.wait(timeout=8):
                raise RuntimeError('Windows post-CAC visibility scan failed')
    if not any(seen_after(row, post_scan_start) for row in scan_rows(after_log)):
        raise RuntimeError('The AX211 scan did not discover the BSSID on 5180 MHz after CAC')
    counters = re.search(rb'DFS CAC MAC TX beacon_sent=(\d+)/(\d+) data_mpdu=(\d+)/(\d+)', last)
    if counters and (counters[1] != counters[2] or counters[3] != counters[4]):
        raise RuntimeError('Observed TX during the DFS CAC listener window')
    if not counters:
        print('CAC duration and BSSID discovery verified. Full MAC business TX counter unavailable.', flush=True)
    return bool(counters)


def inject_radar(guard, active):
    guard(f"printf '%s\\n' radar-rx-selftest >{WLAN}/bringup")
    detail, _, _ = wait_for(guard, lambda data: b'DFS-RADAR-DETECTED' in data and
                           re.search(RADAR_DELIVERED, data) and re.search(RX_SELFTEST_PASS, data),
                           12, 'radar dispatch, cfg80211 event, and hostapd radar notice')
    if not active and b'DFS-CAC-COMPLETED success=0' not in detail:
        raise RuntimeError('hostapd did not receive CAC abort')
    inspected = guard(f'iw dev wlan0 info; iw phy phy0 channels; cat {EVENTS}; '
                      'hostapd_cli -p /tmp/hostapd status || true')
    if b'state=ENABLED' in inspected and re.search(HE160, inspected):
        raise RuntimeError('The DFS AP is still operating on the radar-affected channel')
    if not re.search(rb'(?m)^\d+\.\d+: phy #\d+: 5180 MHz: radar detected', inspected):
        raise RuntimeError('The nl80211 monitor did not receive radar detection on the target')
    if not active and not re.search(rb'(?m)^\d+\.\d+: .*5180 MHz: CAC was aborted', inspected):
        raise RuntimeError('The nl80211 monitor did not receive CAC abort on the target')


def verify_active_nop(guard):
    guard('pid=$(cat /tmp/stage6u-ap.pid) && kill "$pid" && '
          'for i in 1 2 3 4 5; do test ! -d /proc/$pid && break; sleep 1; done; test ! -d /proc/$pid')
    guard(f'hostapd -d {AP_CONFIG} </dev/null >{NOP_LOG} 2>&1 & echo $! >/tmp/stage6u-ap.pid')
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        result = guard(f"grep -E 'DFS-|AP-(ENABLED|DISABLED)|failed|Failed' {NOP_LOG} || true; "
                       "dmesg | grep -Ei 'non-occupancy active|DFS CAC listen started' || true")
        if re.search(rb'(?m)^nl80211: Failed to start radar detection: -16\b', result):
            if b'wlan0: DFS-CAC-START freq=5180' not in result or b'wlan0: AP-ENABLED' in result:
                raise RuntimeError('The hostapd NOP retry did not target CH36 or attempted to start a BSS')
            if len(re.findall(WINDOW_START, result)) != 1:
                raise RuntimeError('An unexpected listener was established inside the radar NOP')
            remaining = re.search(rb'non-occupancy active: (\d+) ms remaining', result)
            if not remaining or int(remaining[1]) <= 0:
                raise RuntimeError('The driver did not confirm an active CH36/50 NOP deadline')
            guard('iw phy phy0 channels; iw dev wlan0 info')
            return
        if len(re.findall(WINDOW_START, result)) > 1 or b'wlan0: AP-ENABLED' in result:
            raise RuntimeError('The channel was restarted during its active radar non-occupancy period')
        time.sleep(0.5)
    raise RuntimeError('The same-boot hostapd retry did not confirm driver NOP rejection')


def board_preflight(board, console, boot, woe=False):
    board.stock.watchdog_open(console)
    board.stock.shell(console, 'printf . >&9; dmesg -n 3')
    board.common_checks(console, boot, woe, False)
    flags = board.control.guarded(console,
        'for n in 0 1 2 3 4 5 6 7 8 9 10; do cat /sys/class/mtd/mtd$n/flags || exit; done')
    values = re.findall(rb'(?m)^0x([0-9a-f]+)\r?$', flags, re.I)
    if len(values) != 11 or any(int(value, 16) & 0x400 for value in values):
        raise RuntimeError('Expected eleven read-only MTD partitions')


def run_board(fixture, board, image, mode, guid, tag):
    ready = False
    try:
        with (board.stock.ram_session(TFTP, OUT / f'{tag}-board.log') as console,
              patch.object(board.previous, 'TFTP', TFTP), board.pace_console(console)):
            console.send(b'\r', 'Confirm U-Boot before Stage 6u RAM boot')
            console.wait_for(board.stock.UBOOT, 5)
            ready = True
            try:
                boot = board.boot_image(console, image, False, False)
                board_preflight(board, console, boot)
                for command in ('start', 'calibrate', 'host-ready', 'register'):
                    board.control.guarded(console, f"printf '%s\\n' {command} >{WLAN}/bringup")
                if mode in ('idle-radar', 'cac-radar'):
                    output = board.control.guarded(console, f"printf '%s\\n' radar-rx-selftest >{WLAN}/bringup; "
                                                         "dmesg | grep -E 'HCC 1/26 RX selftest passed'")
                    if not re.search(RX_SELFTEST_PASS, output):
                        raise RuntimeError('The idle HCC valid/invalid frame test did not pass')
                if mode != 'idle-radar':
                    bssid, _ = prepare_ap(board, console, 'Tiangong1-Mainline-5G-160')
                    with ap_process(board, console) as guard:
                        if mode == 'cac-radar':
                            start_window(guard)
                            inject_radar(guard, active=False)
                        else:
                            full_mac_counters = verify_window(guard, guid, bssid, tag)
                            if mode in ('active-radar', 'active-radar-nop'):
                                inject_radar(guard, active=True)
                                if mode == 'active-radar-nop':
                                    verify_active_nop(guard)
                            elif not full_mac_counters:
                                raise RuntimeError('The board did not supply the full CAC MAC TX counter proof')
                fixture.capture_dmesg(console, board.stock.shell, OUT / f'{tag}-dmesg.log')
            except BaseException as failure:
                fixture.capture_failure(console, board, tag, failure)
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
                fixture.confirm_uboot(board.stock, tag)
            except Exception as error:
                if failure is None:
                    raise
                failure.add_note(f'Independent U-Boot verification failed: {error}')


def setup_dhcp(console, profile):
    wlan = profile.bench
    profile.stage6b.shell(console, f"printf . >&9; ip addr add {wlan.AP_ADDRESS}/24 dev wlan0; "
                         f"printf '%s\\n' 'interface wlan0' 'start {wlan.CLIENT_ADDRESS}' "
                         f"'end {wlan.CLIENT_ADDRESS}' 'max_leases 1' 'option subnet 255.255.255.0' "
                         "'option lease 600' 'lease_file /tmp/wlan.leases' "
                         "'pidfile /tmp/wlan-dhcp.pid' >/tmp/wlan-dhcp.conf; "
                         ": >/tmp/wlan.leases; udhcpd -f /tmp/wlan-dhcp.conf </dev/null "
                         ">/tmp/wlan-dhcp.log 2>&1 & true")


def run_traffic(fixture, board, image, args, tag):
    perf = fixture.load('stage6u_perf', 'port/stage6p_wifi_perf/qualify-perf.py')
    profile = perf.routed.profile
    ssid = 'Tiangong1-Mainline-5G-160'
    he80 = args.mode == 'he80-regression'
    repeat_matrix = args.mode in ('all-he160', 'he80-regression')

    def test_ap(console, ap_args):
        bssid, passphrase = prepare_ap(board, console, ssid)
        with ap_process(board, console) as guard:
            verify_window(guard, args.guid, bssid, tag)
            setup_dhcp(console, profile)
            with (patch.object(profile.bench, 'SSID', ssid),
                  patch.object(perf.ft.wifi, 'SSID', ssid.encode())):
                return profile.bench.associate_windows(console, bssid.encode(), ap_args,
                                                       password=passphrase)

    inherited_case = perf.run_case
    inherited_snapshot = perf.snapshot

    def collect_case(console, guard, report, client, link, guid, case_tag, index, direction, streams):
        station = None if he80 else re.search(rb'(?mi)^([0-9a-f:]{17})\r?$',
                                               guard('hostapd_cli -p /tmp/hostapd all_sta'))

        def snapshot(read, log, label, port):
            payload = inherited_snapshot(read, log, label, port)
            if label.startswith('active '):
                perf.ft.log_json(log, f'AX211 rate during {label}', link.sample())
                if station:
                    command = 'iw dev wlan0 station get ' + station[1].decode()
                    perf.routed.save(log, f'AP station rate during {label}',
                                     read(f"{command}; dmesg | grep 'WID 489 peer' || true"))
            return payload

        with patch.object(perf, 'snapshot', snapshot):
            return inherited_case(console, guard, report, client, link, guid, case_tag,
                                  index, direction, streams)

    inherited_perf = perf.run_perf

    def require_perf(cases, *parameters):
        rows = inherited_perf(cases, *parameters)
        if repeat_matrix:
            repeat = parameters[-1] + f'-repeat-{args.run + 1}'
            rows.extend(inherited_perf(cases, *parameters[:-1], repeat))
        expected_rounds = 2 if repeat_matrix else 1
        counts = {(direction, parallel): 0 for direction, parallel in cases}
        for row in rows:
            counts[(row['direction'], row['parallel'])] += 1
        failed = [row['case'] for row in rows if (not row['hw_ports'] or row['tx_timeout_delta'] != 0 or
                  row['ax211_delta'].get('ccmp_replays') != 0 or
                  row['ax211_delta'].get('ccmp_decrypt_errors') != 0)]
        complete = all(count == expected_rounds for count in counts.values())
        if repeat_matrix:
            _, guard, report = parameters[:3]
            perf.ft.log_json(report, 'Matrix coverage and offload validation',
                             {'complete': complete, 'failed_offload_or_error_counters': failed})
            if he80:
                with patch.object(perf.fixture, 'MEASURE_ONLY', True):
                    integrity = perf.fixture_body(*parameters)['initial']
                if any(not row['napt_ifc_equal'] for row in integrity['measurements'].values()):
                    raise RuntimeError('The HE80 integrity transfer NAPT/IFC counters differ')
                if not complete or failed:
                    raise RuntimeError(f'HE80 regression matrix incomplete or offload errors: {failed}')
                return {'performance': rows, 'integrity': integrity}
            with patch.object(perf.fixture, 'QUIET_FLOW_RETIREMENT', True):
                integrity = perf.run_reconnect(*parameters)
            perf.require_reconnect(integrity, guard, report)
            inject_radar(guard, active=True)
            return {'performance': rows, 'ptk_integrity': integrity}
        if not complete or failed:
            raise RuntimeError(f'HE160 performance matrix incomplete or offload errors: {failed}')
        return rows

    def qualify_board(config, candidate, case_tag, client, credential):
        fixture.qualify_board(perf.bench, config, candidate, case_tag, client, credential)

    mode = 'perf' if repeat_matrix else args.mode
    argv = [str(perf.__file__), mode, '--image', image.name, '--run', str(args.run), '--matrix', 'full']
    if args.password_stdin:
        argv.append('--password-stdin')
    ap_fixture = nullcontext() if he80 else patch.object(profile.stage6b, 'test_ap', test_ap)
    with (patch.multiple(perf, OUT=OUT, IMAGE=image, CASES=perf.CASES[:2 if he80 else 4],
                         run_perf=require_perf, run_case=collect_case),
          patch.object(perf.bench, 'qualify_board', qualify_board),
          ap_fixture, patch.object(sys, 'argv', argv)):
        perf.main()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('idle-radar', 'cac-radar', 'verify', 'active-radar', 'active-radar-nop', 'perf',
                                         'reconnect', 'all-he160', 'he80-regression'))
    parser.add_argument('--image', required=True)
    parser.add_argument('--run', type=int, required=True)
    parser.add_argument('--guid', default='6475ea7e-b9b7-498a-be71-42009ecac369')
    parser.add_argument('--password-stdin', action='store_true')
    args = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,31}', args.image) or not 1 <= args.run <= 350:
        parser.error('use a Stage 6u revision and a run number from 1 to 350')
    if not re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', args.guid, re.I):
        parser.error('supply the AX211 interface GUID')
    image = TFTP / STAGE / args.image
    log_mode = 'perf' if args.mode in ('all-he160', 'he80-regression') else args.mode
    tag = f'{args.image}-{log_mode}-{args.run}'
    if any(OUT.glob(f'{tag}-*')):
        parser.error('use a fresh run number')
    fixture = stage.inherited_fixture()
    board = fixture.load('stage6u_board', BOARD_FIXTURE)
    board.stock.verify_manifest(image, 'SHA256SUMS')
    if fixture.digest(image / fixture.KERNEL) == fixture.digest(BASELINE / fixture.KERNEL):
        parser.error('the candidate kernel is byte-identical to Stage 6t')
    OUT.mkdir(parents=True, exist_ok=True)
    with patch.object(fixture, 'OUT', OUT):
        if args.mode in ('perf', 'reconnect', 'all-he160', 'he80-regression'):
            run_traffic(fixture, board, image, args, tag)
        else:
            run_board(fixture, board, image, args.mode, args.guid, tag)


if __name__ == '__main__':
    main()
