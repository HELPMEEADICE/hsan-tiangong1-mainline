"""Qualify Stage 6v with the sealed Stage 6u RAM, watchdog, and DFS fixtures."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from datetime import datetime
import json
from shlex import join
import socket
import struct
import subprocess
import time
from contextlib import contextmanager, ExitStack, nullcontext, suppress
from pathlib import Path
import re
import sys
from unittest.mock import patch

from importlib.util import module_from_spec, spec_from_file_location

sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
OUT = ROOT / 'analysis' / STAGE.name
TFTP = ROOT / 'tftp'
BASE = TFTP / 'stage6u_he160/he160-cac-open-4'
CASES = (('down', 4), ('up', 4), ('down', 8), ('up', 8))


def load(name, relative_path):
    spec = spec_from_file_location(name, ROOT / relative_path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def hardware_rows(sample):
    rows = []
    for line in sample.splitlines():
        if not line.startswith(b'WOE_FLOW cookie='):
            continue
        fields = dict(item.decode().split('=', 1) for item in line.split()[1:])
        if fields['valid'] == '1' and fields['err'] == '0':
            rows.append(fields)
    return rows


def transfer_half(connection, digest):
    connection.sendall(b'G')
    remaining = 50 * 1024 * 1024
    while remaining:
        batch = connection.recv(min(remaining, 256 * 1024))
        if not batch:
            raise RuntimeError('TCP stream ended before its 50 MiB barrier')
        digest.update(batch)
        remaining -= len(batch)


def flow_records(snapshot, expected):
    by_port = {}
    ct = set()
    for row in hardware_rows(snapshot):
        port = int((row['src'] if row['direction'] == '1' else row['dst']).rsplit(':', 1)[1])
        if port in expected:
            by_port.setdefault(port, []).append(row)
    for line in snapshot.splitlines():
        if line.startswith(b'ipv4 ') and b'[HW_OFFLOAD]' in line:
            match = re.search(rb'\bsport=(\d+) dport=', line)
            if match and int(match[1]) in expected:
                ct.add(int(match[1]))
    return ct, {port: tuple((row['cookie'], row['slot']) for row in sorted(rows, key=lambda row: row['direction']))
                for port, rows in by_port.items() if len(rows) == 2 and
                {row['direction'] for row in rows} == {'0', '1'} and
                all(int(row['frames']) for row in rows)}


def wait_flows(snapshot, guard, report, label, endpoint, ports, live, previous=None):
    deadline = time.monotonic() + 16
    while time.monotonic() < deadline:
        raw = snapshot(guard, report, label, endpoint)
        ct, rows = flow_records(raw, ports)
        if ct == live == rows.keys():
            if previous and any(previous[p] != rows[p] for p in live):
                raise RuntimeError(f'{label} changed a sibling cookie or physical slot')
            if not live and not re.search(rb'(?m)^WOE_FLOW_TABLE used=0 .* ifc_keys=(?:0x)?0 slot0=0 fault=0', raw):
                time.sleep(.25)
                continue
            return rows
        time.sleep(.25)
    raise RuntimeError(f'{label} did not reach {sorted(live)} simultaneously')


def lifecycle(perf, snapshot, parameters, aging_only=False):
    _, guard, report, client, _, _, disconnect, rejoin, guid, *_ = parameters
    tag = parameters[-1]
    # Four peers rendezvous at exactly 50 MiB before each lifecycle operation.
    def scenario(index, name):
        with ExitStack() as stack:
            sockets = bound_sockets(stack, perf.tcp.WLAN_ADDRESS, 4, tcp_only=True)
            return trial(index, name, sockets)

    def trial(index, name, sockets):
        endpoint = 5440 + index
        ports = set(sockets)
        ranges = '{ ' + ', '.join(map(str, sorted(ports))) + ' }'
        ruleset = perf.ft.RULESET.replace(perf.ft.TABLE, perf.TABLE).replace('42778', str(endpoint))
        ruleset, changed = re.subn(r'\{ 42779, 42780(?:, 42781)? \}', ranges, ruleset)
        if changed != 2:
            raise RuntimeError('The lifecycle ruleset must cover exactly the selected four TCP ports')
        source = (STAGE / 'wired-multiflow.py').read_text(encoding='utf-8-sig')
        command = join(('timeout', '55', 'python3', '-u', '-c', source, perf.tcp.LAN_ADDRESS,
                        perf.tcp.WLAN_ADDRESS, str(endpoint), *(str(port) for port in sorted(ports))))
        with (patch.multiple(perf.ft, TABLE=perf.TABLE, PRESENT=rb'(?m)^table inet hsan_stage6p\r?$',
                             RULESET=ruleset), perf.ft.nft_table(guard, report),
              client.get_transport().open_session(timeout=5) as channel,
              ThreadPoolExecutor(max_workers=4) as workers):
            channel.set_combine_stderr(True)
            channel.exec_command(command)
            wire = channel.makefile('rb')
            channel.settimeout(38)
            if wire.readline().strip() != b'READY':
                raise RuntimeError('The wired TCP fixture did not start')
            digests = {port: sha256() for port in ports}
            try:
                for connection in sockets.values():
                    connection.settimeout(32)
                    connection.connect((perf.tcp.LAN_ADDRESS, endpoint))
                before_ax = perf.static.ax211.query_stats(guid)
                before = snapshot(guard, report, f'{tag} {name} before data', endpoint)
                quark_command = "dmesg | grep -E 'WOE retirement peer .* Quark 2 .* Quark 5' || true"
                quark_before = re.findall(rb'(?m)^(?:<\d+>)?\[[^\r\n]* Quark 2 .* Quark 5 .*$', guard(quark_command))
                first_half = [workers.submit(transfer_half, sockets[p], digests[p]) for p in sorted(ports)]
                for job in first_half:
                    job.result()
                active = wait_flows(snapshot, guard, report, f'{name} 50 MiB barrier', endpoint, ports, ports)
                survivors = set(ports)
                if name == 'destroy-one':
                    target = min(ports)
                    survivors.remove(target)
                    second_half = [workers.submit(transfer_half, sockets[p], digests[p])
                                   for p in survivors]
                    dropped = sockets.pop(target)
                    dropped.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('HH', 1, 0))
                    dropped.close()
                    wait_flows(snapshot, guard, report, 'target RST retired', endpoint, ports, survivors, active)
                    quark_after = re.findall(rb'(?m)^(?:<\d+>)?\[[^\r\n]* Quark 2 .* Quark 5 .*$', guard(quark_command))
                    if quark_after != quark_before:
                        raise RuntimeError('Single-flow destroy changed the station Quark retirement log')
                elif name == 'age-one':
                    target = min(ports)
                    survivors.remove(target)
                    age = time.monotonic() + 21
                    while time.monotonic() < age:
                        for port in survivors:
                            sockets[port].sendall(b'K')
                            if sockets[port].recv(1) != b'K':
                                raise RuntimeError(f'Keepalive payload failed on {port}')
                        sample = snapshot(guard, report, 'aging target with live sibling TCP flows', endpoint)
                        ct, rows = flow_records(sample, ports)
                        if not survivors <= ct or any(rows.get(port) != active[port] for port in survivors):
                            raise RuntimeError('Natural aging disturbed an active sibling')
                        if survivors == ct == rows.keys():
                            break
                        time.sleep(.35)
                    else:
                        raise RuntimeError('Idle target did not naturally retire')
                    sockets.pop(target).close()
                    second_half = [workers.submit(transfer_half, sockets[p], digests[p]) for p in survivors]
                elif name == 'disconnect':
                    for port in survivors:
                        workers.submit(transfer_half, sockets[port], digests[port])
                    disconnect(int(active[min(ports)][0][0]))
                    wait_flows(snapshot, guard, report, 'old PTK removed', endpoint, ports, set())
                    retired = guard("dmesg | grep -E 'WOE retirement peer .* Quark 2 .* Quark 5 |WOE HCC DEL_STA'")
                    perf.routed.save(report, 'Station-only Quark consumption and DEL_STA', retired)
                    quark_after = re.findall(rb'(?m)^(?:<\d+>)?\[[^\r\n]* Quark 2 .* Quark 5 .*$', retired)
                    if len(quark_after) <= len(quark_before) or b'PTK 1' not in retired:
                        raise RuntimeError('Missing station Quark consumption or PTK 1 retirement')
                    result = {'live_before_disconnect': active}
                    perf.ft.log_json(report, 'Stage 6v disconnect result', result)
                    return result
                else:
                    second_half = [workers.submit(transfer_half, sockets[p], digests[p]) for p in survivors]

                for job in second_half:
                    job.result()
                wait_flows(snapshot, guard, report, f'{name} 100 MiB barrier', endpoint, ports, survivors, active)
                for port in survivors:
                    sockets[port].sendall(b'V')
                rows = {item['port']: item for item in (json.loads(line) for line in wire if line.strip())}
                if channel.recv_exit_status() != 0:
                    raise RuntimeError('The wired TCP fixture exited unsuccessfully')
                for port in survivors:
                    if rows[port]['bytes'] != 100 * 1024 * 1024 or rows[port]['sha256'] != digests[port].hexdigest():
                        raise RuntimeError(f'{name} TCP {port} failed end-to-end SHA-256')
                after = snapshot(guard, report, f'{name} counters after data', endpoint)
                errors = perf.static.ax211_delta(before_ax, perf.static.ax211.query_stats(guid))
                timeout = perf.fixture.base.tx_timeouts(after) - perf.fixture.base.tx_timeouts(before)
                if errors.get('ccmp_replays') != 0 or errors.get('ccmp_decrypt_errors') != 0 or timeout:
                    raise RuntimeError(f'{name} CCMP or TX timeout counter changed')
                result = {'sha256': {p: digests[p].hexdigest() for p in survivors}, 'offload': active,
                          'tx_timeout_delta': timeout, 'ax211_delta': errors}
                perf.ft.log_json(report, f'Stage 6v {name} result', result)
                return result
            finally:
                for connection in sockets.values():
                    with suppress(OSError):
                        connection.shutdown(socket.SHUT_RDWR)
                    connection.close()

    # The inherited disconnect code verifies hostapd and Windows state. Give it
    # the complete Stage 6v table instead of its historical single-cookie view.
    def disconnect_state(read, output, label, port):
        raw = snapshot(read, output, label, 5443)
        return {'active': bool(hardware_rows(raw)), 'hw_offload': b'[HW_OFFLOAD]' in raw}

    if aging_only:
        path = '/proc/sys/net/netfilter/nf_flowtable_tcp_timeout'
        value, = re.findall(rb'(?m)^(\d+)\r?$', guard(f'cat {path}'))
        guard(f'echo 10 >{path}')
        try:
            result = scenario(5, 'age-one')
            perf.ft.log_json(report, 'Stage 6v natural aging result', result)
        finally:
            guard(f'echo {int(value)} >{path}')
        return result

    results = {'complete': scenario(1, 'complete'), 'destroy': scenario(2, 'destroy-one')}
    with patch.object(perf.ft, 'snapshot', disconnect_state):
        results['disconnect'] = scenario(3, 'disconnect')
    rejoin()
    results['rejoin'] = scenario(4, 'rejoin')
    generations = guard("dmesg | grep -E 'WOE flowtable cookie=.* pair installed|WOE HCC DEL_STA'")
    perf.routed.save(report, 'PTK generations of qualified flows', generations)
    for pairs, generation in ((results['disconnect']['live_before_disconnect'], 1),
                              (results['rejoin']['offload'], 2)):
        for entries in pairs.values():
            cookie = entries[0][0]
            if not re.search(rb'WOE flowtable cookie=' + cookie.encode() + rb' peer=\d+ PTK=' +
                             str(generation).encode() + rb' pair installed', generations):
                raise RuntimeError(f'No driver evidence for cookie {cookie} under PTK {generation}')
    perf.ft.log_json(report, 'Stage 6v lifecycle result', results)
    return results


def capacity(perf, snapshot, parameters, replay=False):
    _, guard, report, client = parameters[:4]
    endpoint = 5450
    preferred = ()
    if replay:
        preferred = tuple(map(int, (OUT / 'preflight/ddr-replay-ports.txt').read_text().splitlines()))
        if len(preferred) != 66 or len(set(preferred)) != 66:
            raise RuntimeError('Expected 66 distinct TCP/UDP replay ports')
    with ExitStack() as stack:
        sockets = bound_sockets(stack, perf.tcp.WLAN_ADDRESS, 66, preferred=preferred)
        return capacity_echo(perf, snapshot, guard, report, client, endpoint, sockets)


def bound_sockets(stack, address, count, tcp_only=False, preferred=()):
    sockets = {}
    for index in range(count):
        protocol = socket.SOCK_STREAM if index == 0 or tcp_only else socket.SOCK_DGRAM
        connection = stack.enter_context(socket.socket(socket.AF_INET, protocol))
        while True:
            connection.bind((address, preferred[index] if preferred else 0))
            port = connection.getsockname()[1]
            if port not in sockets:
                break
            connection.close()
            connection = stack.enter_context(socket.socket(socket.AF_INET, protocol))
        sockets[port] = connection
    return sockets


def capacity_echo(perf, snapshot, guard, report, client, endpoint, sockets):
    ports = set(sockets)
    first = next(iter(sockets))
    ranges = '{ ' + ', '.join(map(str, sorted(ports))) + ' }'
    match = f'meta l4proto {{ tcp, udp }} th sport {ranges} th dport {endpoint}'
    reply = f'meta l4proto {{ tcp, udp }} th sport {endpoint} th dport {ranges}'
    rules = perf.ft.RULESET.replace(perf.ft.TABLE, perf.TABLE)
    rules = re.sub(r'tcp sport \{ 42779, 42780(?:, 42781)? \} tcp dport 42778', match, rules)
    rules = re.sub(r'tcp sport 42778 tcp dport \{ 42779, 42780(?:, 42781)? \}', reply, rules)
    source = (STAGE / 'wired-multiflow.py').read_text(encoding='utf-8')
    command = join(('timeout', '65', 'python3', '-u', '-c', source, 'echo', perf.tcp.LAN_ADDRESS,
                    perf.tcp.WLAN_ADDRESS, str(endpoint)))
    with (patch.multiple(perf.ft, TABLE=perf.TABLE, PRESENT=rb'(?m)^table inet hsan_stage6p\r?$',
                         RULESET=rules), perf.ft.nft_table(guard, report),
          client.get_transport().open_session(timeout=5) as channel):
        channel.set_combine_stderr(True)
        channel.exec_command(command)
        channel.settimeout(10)
        if channel.makefile('rb').readline().strip() != b'READY':
            raise RuntimeError('The mixed TCP/UDP echo endpoint did not listen')
        for connection in sockets.values():
            connection.settimeout(2)
            connection.connect((perf.tcp.LAN_ADDRESS, endpoint))

        for round_number in range(6):
            for port, connection in sockets.items():
                payload = b'HBMB' + struct.pack('!HH', port, round_number)
                connection.sendall(payload)
                try:
                    reply_data = connection.recv(32)
                except TimeoutError as error:
                    raise RuntimeError(f'Capacity echo timeout on source port {port}') from error
                if reply_data != payload:
                    raise RuntimeError(f'Capacity echo payload mismatch on source port {port}')
            time.sleep(.12)
        raw = snapshot(guard, report, 'TCP/UDP coexistence and table-full echo readback', endpoint)
        ct, rows = flow_records(raw, ports)
        if ct != rows.keys() or first not in rows or not 16 <= len(rows) <= 64:
            raise RuntimeError('Mixed TCP/UDP table below 16 pairs or missing hardware counter evidence')
        details = {'tcp_pairs': 1, 'udp_pairs': len(rows) - 1, 'offloaded_ports': sorted(rows),
                   'echo_ports': sorted(ports), 'echo_only_ports': sorted(ports - ct),
                   'full_64_observed': len(rows) == 64}
        perf.ft.log_json(report, 'Stage 6v mixed capacity result', details)
    wait_flows(snapshot, guard, report, 'table empty after mixed capacity', endpoint, ports, set())
    return details


def verify_he160_window(cac, guard, guid, bssid, tag):
    first, sent, received = cac.start_window(guard)
    wall_offset = time.time() - time.monotonic()
    path = OUT / f'{tag}-ax211-cac.jsonl'
    with path.open('xb') as output, cac.start_scan(guid, bssid, 60, output) as scanner:
        try:
            last, _, _ = cac.complete_window(guard)
            if scanner.wait(timeout=10):
                raise RuntimeError('Windows CAC visibility scan failed')
        finally:
            if scanner.poll() is None:
                scanner.terminate()

    started = float(re.search(cac.WINDOW_START, first)[1])
    completed = float(re.search(cac.WINDOW_END, last)[1])
    elapsed = completed - started
    if elapsed < 60:
        raise RuntimeError('The measured driver listener window was below 60 seconds')
    uptime = float(re.search(rb'STAGE6U_UPTIME (\d+\.\d+)', first)[1])
    earliest = sent + wall_offset - (uptime - started) - .01
    latest = received + wall_offset - (uptime - started) + .01
    rows = cac.scan_rows(path)
    scans = [row for row in rows if 'visible' in row]
    during = []
    for row in scans:
        asked = datetime.fromisoformat(row['requested_at']).timestamp()
        finished = asked + row['elapsed_s'] - row['request_elapsed_s']
        if finished < earliest + elapsed and row['visible'] is not None:
            during.append(row)
        if cac.seen_after(row, earliest):
            observed = row['bss_cache_host_timestamp'] / 10_000_000 - cac.FILETIME_EPOCH
            if observed <= latest + elapsed:
                raise RuntimeError('A fresh CH36 BSSID sighting can fall within the CAC window')
    result = {'board_start_s': started, 'board_end_s': completed, 'board_elapsed_s': elapsed,
              'cac_start_utc_earliest': earliest, 'cac_start_utc_latest': latest,
              'cac_end_utc_earliest': earliest + elapsed, 'cac_end_utc_latest': latest + elapsed,
              'completed_cac_scans': len(during), 'total_scans': len(scans)}
    with (OUT / f'{tag}-cac-time.json').open('x', encoding='ascii') as evidence:
        json.dump(result, evidence, indent=2)
    if len(during) < 12 or rows[-1].get('event') != 'window-end' or rows[-1]['elapsed_s'] < 60:
        raise RuntimeError('Expected twelve in-CAC scans and at least 60 seconds of coverage')
    tx = {item[1]: item.groups()[1:] for item in re.finditer(cac.TX_WINDOW, first + last)}
    if tx.keys() != {b'start', b'end'} or tx[b'start'] != tx[b'end']:
        raise RuntimeError('Missing or nonzero WCPU Beacon and host data TX deltas during CAC')
    status = guard(f'iw dev wlan0 info; hostapd_cli -p /tmp/hostapd status; cat {cac.EVENTS}')
    if not re.search(cac.HE160, status) or b'state=ENABLED' not in status:
        raise RuntimeError('AP did not start on CH36 at 160 MHz with center 5250 MHz')
    if not re.search(rb'(?m)^\d+\.\d+: .*5180 MHz: CAC (?:was )?finished', status):
        raise RuntimeError('The nl80211 monitor did not receive CAC completion')
    post_scan_start = time.time()
    after = OUT / f'{tag}-ax211-post-cac.jsonl'
    with after.open('xb') as output, cac.start_scan(guid, bssid, 1, output) as scanner:
        if scanner.wait(timeout=8):
            raise RuntimeError('Windows post-CAC visibility scan failed')
    if not any(cac.seen_after(row, post_scan_start) for row in cac.scan_rows(after)):
        raise RuntimeError('AX211 did not discover the BSSID after CAC')
    counters = re.search(rb'DFS CAC MAC TX beacon_sent=(\d+)/(\d+) data_mpdu=(\d+)/(\d+)', last)
    if counters and (counters[1] != counters[2] or counters[3] != counters[4]):
        raise RuntimeError('Observed MAC TX during the DFS CAC listener window')
    print(f'CAC {elapsed:.6f} s, {len(during)} in-window scans, BSSID detected after CAC', flush=True)


def nop_observed(cac, result, original_start):
    if any(float(when) > original_start for when in re.findall(cac.WINDOW_START, result)):
        raise RuntimeError('A second listener appeared in the radar non-occupancy window')
    if b'wlan0: AP-ENABLED' in result:
        raise RuntimeError('The AP enabled during the radar non-occupancy window')
    if not re.search(rb'(?m)^nl80211: Failed to start radar detection: -16\b', result):
        return False
    remaining = re.search(rb'non-occupancy active: (\d+) ms remaining', result)
    if b'wlan0: DFS-CAC-START freq=5180' not in result or not remaining or int(remaining[1]) <= 0:
        raise RuntimeError('The retry did not demonstrate active CH36/50 non-occupancy')
    return True


def verify_he160_nop(cac, guard, tag):
    clock_path = OUT / f'{tag}-cac-time.json'
    original_start = json.loads(clock_path.read_text(encoding='ascii'))['board_start_s']
    guard('pid=$(cat /tmp/stage6u-ap.pid) && kill "$pid" && '
          'for i in 1 2 3 4 5; do test ! -d /proc/$pid && break; sleep 1; done; test ! -d /proc/$pid')
    guard(f'hostapd -d {cac.AP_CONFIG} </dev/null >{cac.NOP_LOG} 2>&1 & echo $! >/tmp/stage6u-ap.pid')
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        result = guard(f"grep -E 'DFS-|AP-(ENABLED|DISABLED)|failed|Failed' {cac.NOP_LOG} || true; "
                       "dmesg | grep -Ei 'non-occupancy active|DFS CAC listen started' || true")
        # Busy WOE runs can push the already recorded first CAC line out of dmesg.
        if nop_observed(cac, result, original_start):
            guard('iw phy phy0 channels; iw dev wlan0 info')
            return
        time.sleep(.5)
    raise RuntimeError('The same-boot hostapd retry did not confirm driver NOP rejection')


def traffic(args, image, cac, regression, board):
    perf = load('stage6v_perf', 'port/stage6p_wifi_perf/qualify-perf.py')
    profile = perf.routed.profile
    ssid = 'Tiangong1-Mainline-5G-160'
    he160 = args.mode == 'he160'
    tag = f'{image.name}-perf-{args.run}'
    guard_label = f'{tag}-ch36' if he160 else f'{tag}-ch149'
    inherited_run_perf = perf.run_perf
    inherited_table = perf.ft.nft_table
    inherited_counts = perf.counts
    inherited_routes = perf.routed.windows_routes

    def windows_routes(report, verify=False, reuse=False):
        # The AX211 may retain its exact DHCP route while disconnected.
        if not verify:
            return inherited_routes(report, reuse=True)
        deadline = time.monotonic() + 8
        while True:
            try:
                return inherited_routes(report, verify=True)
            except RuntimeError:
                if time.monotonic() >= deadline:
                    break
                time.sleep(.5)
        # Renew only the isolated test interface and require the inherited route gate.
        guid = str(args.guid)
        if not re.fullmatch(r'[0-9a-fA-F-]{36}', guid):
            raise RuntimeError('Invalid test AX211 GUID')
        command = (
            f"$a = @(Get-NetAdapter | Where-Object {{ $_.InterfaceGuid -eq '{{{guid}}}' "
            "-and $_.Status -eq 'Up' -and $_.InterfaceDescription -match 'AX211' }); "
            "if ($a.Count -ne 1) { exit 1 }; "
            "$ip = @(Get-NetIPAddress -InterfaceIndex $a[0].ifIndex -AddressFamily IPv4 "
            "-IPAddress '192.168.77.2' -ErrorAction SilentlyContinue); "
            "if ($ip.Count -ne 1) { exit 1 }; "
            "& ipconfig.exe /renew $a[0].Name; exit $LASTEXITCODE"
        )
        renewal = subprocess.run(('powershell.exe', '-NoProfile', '-NonInteractive', '-Command', command),
                                 capture_output=True, timeout=15)
        perf.routed.save(report, 'Renew the isolated AX211 DHCP route', renewal.stdout + renewal.stderr)
        renewal.check_returncode()
        return inherited_routes(report, verify=True)

    def test_ap(console, config):
        bssid, passphrase = cac.prepare_ap(board, console, ssid)
        with cac.ap_process(board, console) as guard:
            verify_he160_window(cac, guard, args.guid, bssid, guard_label)
            cac.setup_dhcp(console, profile)
            with (patch.object(profile.bench, 'SSID', ssid),
                  patch.object(perf.ft.wifi, 'SSID', ssid.encode())):
                return profile.bench.associate_windows(console, bssid.encode(), config,
                                                       password=passphrase)

    def snapshot(guard, report, label, port):
        output = guard(f"cat /proc/uptime; grep '^cpu[01] ' /proc/stat; cat {perf.FLOW}; "
                       f"awk '/^(NAPT_PIPE|WOE_FLOW_TABLE|WOE_IFC|WOE_FLOW) /' {perf.PIE}; "
                       "grep -F 'src=192.168.77.2 dst=192.0.2.2' /proc/net/nf_conntrack | "
                       f"grep -F 'dport={port} ' || true")
        perf.routed.save(report, label, output)
        return output

    def counts(samples, links):
        results = inherited_counts(samples, links)
        expected = set(results['data_ports'])
        simultaneous = []
        for sample in samples:
            ports = set(inherited_counts([sample], links)['hw_ports'])
            rows = hardware_rows(sample)
            by_port = {}
            for row in rows:
                port = int((row['dst'] if row['direction'] == '0' else row['src']).rsplit(':', 1)[1])
                if port in expected:
                    by_port.setdefault(port, []).append(row)
            live = {port for port, entries in by_port.items()
                    if {row['direction'] for row in entries} == {'0', '1'} and
                    len({row['cookie'] for row in entries}) == 1 and
                    all(int(row['frames']) > 0 for row in entries)}
            if ports == expected == live:
                simultaneous.append([row for port in sorted(by_port) for row in by_port[port]])
        results['simultaneous_samples'] = len(simultaneous)
        results['last_simultaneous_napt'] = simultaneous[-1] if simultaneous else []
        return results

    @contextmanager
    def admit_established_flows(guard, report):
        rules = perf.ft.RULESET.replace('ct original packets >= 4 ', '')
        with patch.object(perf.ft, 'RULESET', rules), inherited_table(guard, report):
            yield

    def qualify(cases, *parameters):
        rows = [] if args.lifecycle_only or args.capacity_only else inherited_run_perf(cases, *parameters)
        _, guard, report = parameters[:3]
        failed = [row['case'] for row in rows if not row['simultaneous_samples'] or
                  row['tx_timeout_delta'] != 0 or row['ax211_delta'].get('ccmp_replays') != 0 or
                  row['ax211_delta'].get('ccmp_decrypt_errors') != 0]
        complete = args.lifecycle_only or args.capacity_only or {(row['direction'], row['parallel']) for row in rows} == set(cases)
        perf.ft.log_json(report, 'Stage 6v simultaneous offload gate',
                         {'complete': complete, 'failed': failed})
        try:
            if args.capacity or args.capacity_only:
                capacity(perf, snapshot, parameters, replay=args.ddr_replay)
            if args.lifecycle or args.lifecycle_only:
                lifecycle(perf, snapshot, parameters)
            if args.aging:
                lifecycle(perf, snapshot, parameters, aging_only=True)
        finally:
            if he160:
                cac.inject_radar(guard, active=True)
                if args.nop:
                    verify_he160_nop(cac, guard, guard_label)
        if not complete or failed:
            raise RuntimeError(f'Incomplete Stage 6v P4/P8 matrix or flow gate failure: {failed}')
        return rows

    def qualify_board(bench_config, candidate, case_tag, client, password):
        regression.qualify_board(perf.bench, bench_config, candidate, case_tag, client, password,
                                 audit_after_traffic=args.audit)

    argv = [str(perf.__file__), 'perf', '--image', image.name, '--run', str(args.run), '--matrix', 'full']
    if args.password_stdin:
        argv.append('--password-stdin')
    ap_fixture = patch.object(profile.stage6b, 'test_ap', test_ap) if he160 else nullcontext()
    with (patch.multiple(perf, OUT=OUT, IMAGE=image, CASES=CASES, run_perf=qualify,
                         counts=counts, snapshot=snapshot),
          patch.object(perf.bench, 'qualify_board', qualify_board),
          patch.object(perf.static, 'parse_hardware_stats', hardware_rows),
          patch.object(perf.ft, 'nft_table', admit_established_flows),
          patch.object(perf.routed, 'windows_routes', windows_routes),
          ap_fixture, patch.object(sys, 'argv', argv)):
        perf.main()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('he80', 'he160', 'cpu2g', 'radar-nop'))
    parser.add_argument('--image', default='multiflow-woe-6')
    parser.add_argument('--run', type=int, required=True)
    parser.add_argument('--guid', default='6475ea7e-b9b7-498a-be71-42009ecac369')
    parser.add_argument('--audit', action='store_true')
    parser.add_argument('--ddr-replay', action='store_true')
    parser.add_argument('--nop', action='store_true')
    parser.add_argument('--aging', action='store_true')
    parser.add_argument('--capacity', action='store_true')
    parser.add_argument('--capacity-only', action='store_true')
    parser.add_argument('--lifecycle', action='store_true')
    parser.add_argument('--lifecycle-only', action='store_true')
    parser.add_argument('--password-stdin', action='store_true')
    args = parser.parse_args()
    if not re.fullmatch(r'multiflow-woe-[1-9][0-9]*', args.image) or not 1 <= args.run <= 350:
        parser.error('choose an archived image and a fresh run number')
    image = TFTP / STAGE.name / args.image
    cac = load('stage6v_cac', 'port/stage6u_he160/qualify-cac.py')
    regression = cac.stage.inherited_fixture()
    board = regression.load('stage6v_board', cac.BOARD_FIXTURE)
    hashes = board.stock.verify_manifest(image, 'SHA256SUMS')
    baseline = board.stock.verify_manifest(BASE, 'SHA256SUMS')
    unchanged = hashes.keys() - {regression.KERNEL, 'kernel-inputs.sha256'}
    if hashes.keys() != baseline.keys() or any(hashes[name] != baseline[name] for name in unchanged):
        raise RuntimeError('The RAM image does not preserve the sealed board fixtures')
    if hashes[regression.KERNEL] == baseline[regression.KERNEL]:
        raise RuntimeError('The Stage 6v kernel matches the Stage 6u image')
    with patch.object(regression, 'OUT', OUT), patch.object(cac, 'OUT', OUT):
        if args.mode == 'cpu2g':
            regression.run_he20(args, image)
        elif args.mode == 'radar-nop':
            cac.run_board(regression, board, image, 'active-radar-nop', args.guid,
                          f'{image.name}-radar-nop-{args.run}')
        else:
            traffic(args, image, cac, regression, board)


if __name__ == '__main__':
    main()
