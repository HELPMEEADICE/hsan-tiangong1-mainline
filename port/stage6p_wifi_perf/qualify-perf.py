"""Measure the Stage 6o WOE image on the isolated HBMB RAM bench."""

import argparse
from contextlib import contextmanager, nullcontext
from getpass import getpass
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'analysis/stage6p_wifi_perf'
IMAGE = ROOT / 'tftp/stage6o_hw_offload/rx-ba-order-1'
TABLE = 'inet hsan_stage6p'


def load(name, path):
    spec = spec_from_file_location(name, ROOT / path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fixture = load('perf_ap', 'port/stage6o_hw_offload/bringup/qualify-ft-lifecycle.py')
bench = load('perf_ram', 'port/stage6n_hw_offload/bringup/qualify-stage6n.py')
ppdu = load('perf_ppdu', 'port/stage6o_hw_offload/bringup/woe_ppdu.py')
remote = load('perf_remote', 'tools/remote.py')
ax211_link = load('perf_link', 'port/stage6p_wifi_perf/bringup/ax211_link.py')
ax211_retrans = load('perf_retrans', 'port/stage6p_wifi_perf/bringup/ax211_retrans.py')
ft, routed, static, tcp = fixture.ft, fixture.routed, fixture.static, fixture.tcp
PIE = static.PIE_STATUS
FLOW = routed.profile.stage6b.FLOW
CASES = (('down', 1), ('up', 1), ('down', 4), ('up', 4), ('down', 8), ('up', 8))
DFX_NAMES = {19: 'mpdu', 21: 'complete_msdu', 26: 'pn_errors', 34: 'reorder_in_window',
             36: 'reorder_right_window'}
DFX_BASE = 0x998ac380


def snapshot(guard, report, label, port):
    output = guard(f"cat /proc/uptime; grep '^cpu[01] ' /proc/stat; cat {FLOW}; "
                   f"awk '/^(NAPT_PIPE|WOE_STATIC) /' {PIE}; "
                   "grep -F 'src=192.168.77.2 dst=192.0.2.2' /proc/net/nf_conntrack | "
                   f"grep -F 'dport={port} ' || true")
    routed.save(report, label, output)
    return output


def pipe_values(sample):
    row, = re.findall(rb'(?m)^NAPT_PIPE (.+)\r?$', sample)
    return {key.decode(): int(value) for key, value in re.findall(rb'(\w+)=(\d+)', row)}


def rx_dfx(guard, report, phase):
    value = guard('/bin/tx-peek 0x998ac380 0x94')
    routed.save(report, phase, value)
    words = dict(ppdu.read_words(value))
    return {name: words[DFX_BASE + index * 4] for index, name in DFX_NAMES.items()}


def counts(samples, links):
    pattern = re.compile(rb'\bsport=(\d+) dport=\d+\b')
    expected = {link['local_port'] for link in links}
    observed = set()
    software = set()
    seen = set()
    for sample in samples:
        for row in sample.splitlines():
            if not row.startswith(b'ipv4 ') or b'src=192.168.77.2 dst=192.0.2.2' not in row:
                continue
            match = pattern.search(row)
            if not match or int(match[1]) not in expected:
                continue
            port = int(match[1])
            seen.add(port)
            if b'[HW_OFFLOAD]' in row:
                observed.add(port)
            elif b'[OFFLOAD]' in row:
                software.add(port)
    return {'data_ports': sorted(expected), 'seen_ports': sorted(seen), 'hw_ports': sorted(observed),
            'sw_only_ports': sorted(software - observed)}


@contextmanager
def iperf_server(client, report, port):
    # The existing wired fixture owns the test address and removes it on exit.
    command = (f'/usr/bin/timeout -k 2 44 /usr/bin/iperf3 -s -1 -B {tcp.LAN_ADDRESS} '
               f'-p {port} --json-stream --forceflush')
    with client.get_transport().open_session(timeout=5) as channel:
        channel.set_combine_stderr(True)
        channel.exec_command(command)
        _, stdout, _ = client.exec_command(
            f"for _ in $(seq 1 30); do ss -H -ltn 'sport = :{port}' | "
            f"grep -F '{tcp.LAN_ADDRESS}:{port}' && exit 0; sleep .1; done; exit 1", timeout=6)
        listening = stdout.read()
        if stdout.channel.recv_exit_status() != 0:
            raise RuntimeError(f'iperf3 did not listen on the wired test address, port {port}')
        routed.save(report, 'Linux iperf3 listening', listening)
        yield channel


def read_server(channel, destination):
    deadline = time.monotonic() + 14
    with destination.open('xb') as stream:
        while time.monotonic() < deadline:
            if channel.recv_ready():
                stream.write(channel.recv(65536))
            elif channel.exit_status_ready():
                return channel.recv_exit_status()
            else:
                time.sleep(.1)
    return None


def parse_stream(path):
    document = {'intervals': [], 'messages': []}
    for line in path.read_bytes().splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            document['messages'].append(line.decode(errors='replace'))
            continue
        event = entry.get('event')
        if event == 'interval':
            document['intervals'].append(entry['data'])
        elif event in ('start', 'end'):
            document[event] = entry['data']
        else:
            document['messages'].append(entry)
    return document


def steady_intervals(document):
    # Keep complete receiver intervals contained in [2 s, 15 s], with timer rounding tolerance.
    selected = [interval for interval in document['intervals']
                if interval['sum']['start'] >= 1.95 and interval['sum']['end'] <= 15.10
                and interval['sum']['seconds'] >= .75 and not interval['sum'].get('omitted')]
    if len(selected) != 13:
        raise IncompleteMeasurement(f'Expected thirteen receiver intervals, observed {len(selected)}')
    total = sum(row['sum']['bytes'] for row in selected)
    seconds = sum(row['sum']['seconds'] for row in selected)
    ports = {entry['socket']: entry['local_port'] if entry['local_host'] == tcp.WLAN_ADDRESS else entry['remote_port']
             for entry in document['start']['connected']}
    per_port = dict.fromkeys(ports.values(), 0)
    for interval in selected:
        for stream in interval['streams']:
            per_port[ports[stream['socket']]] += stream['bytes']
    return {'receiver_mbps': 8 * total / seconds / 1e6, 'receiver_bytes': total,
            'receiver_seconds': seconds, 'interval_mbps': [row['sum']['bits_per_second'] / 1e6 for row in selected],
            'receiver_stream_mbps': {port: 8 * size / seconds / 1e6 for port, size in per_port.items()}}


class IncompleteMeasurement(RuntimeError):
    pass


def run_case(console, guard, report, client, link, guid, tag, port_index, direction, streams):
    name = f'{tag}-{direction}-p{streams}'
    port = 5200 + port_index
    source_port = 43000 + port_index * 8
    last_port = source_port + streams - 1
    ruleset = ft.RULESET.replace(ft.TABLE, TABLE).replace('42778', str(port))
    ranges = str(source_port) if streams == 1 else f'{source_port}-{last_port}'
    ruleset, changes = re.subn(r'\{ 42779, 42780(?:, 42781)? \}', ranges, ruleset)
    if changes != 2:
        raise RuntimeError('Could not scope the inherited nftables rules to the iperf data sockets')
    if streams > 1:
        # The first three original packets are SYN, ACK and the iperf stream cookie.
        # Defer acquisition of the single hardware pair until payload traffic begins.
        ruleset = ruleset.replace('ct state established counter', 'ct state established ct original packets >= 4 counter')
    present = rb'(?m)^table inet hsan_stage6p\r?$'
    command = ['iperf3', '-4', '-c', tcp.LAN_ADDRESS, '-B', tcp.WLAN_ADDRESS, '--cport', str(source_port),
               '-p', str(port), '-P', str(streams), '-t', '15', '-i', '1', '--json-stream', '--forceflush']
    if direction == 'down':
        command.append('-R')
    client_path = OUT / f'{name}-client.jsonl'
    server_path = OUT / f'{name}-server.jsonl'
    live = []
    telemetry = []
    capture = (ax211_retrans.capture(guid, tcp.WLAN_ADDRESS, (tcp.LAN_ADDRESS, port),
                                    range(source_port, last_port + 1), seconds=30)
               if direction == 'up' else nullcontext())
    withdrew_at = None
    with (patch.multiple(ft, TABLE=TABLE, PRESENT=present, RULESET=ruleset), ft.nft_table(guard, report),
          iperf_server(client, report, port) as server, client_path.open('xb') as output):
        routed.save(report, name, subprocess.list2cmdline(command).encode())
        effective = guard(f'/bin/nft list chain {TABLE} forward')
        if effective.count(f'tcp sport {ranges} tcp dport {port}'.encode()) != 1:
            raise RuntimeError('Installed iperf ingress rule does not match its data source sockets')
        if effective.count(f'tcp sport {port} tcp dport {ranges}'.encode()) != 1:
            raise RuntimeError('Installed iperf egress rule does not match its data destination sockets')
        before_ax = static.ax211.query_stats(guid)
        dfx_before = rx_dfx(guard, report, 'RX DFX before ' + name)
        before = snapshot(guard, report, 'before ' + name, port)
        with capture as uplink_trace, subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT) as process:
            began = time.monotonic()
            schedule = iter((2.15, 5.0, 8.0, 11.0, 13.2))
            next_board = next(schedule)
            try:
                while process.poll() is None:
                    elapsed = time.monotonic() - began
                    if elapsed >= 31:
                        break
                    if elapsed >= 18 and withdrew_at is None:
                        # Some offloaded sockets stall iperf's end-of-test exchange.
                        # Close the isolated flowtable only after the measurement window.
                        after = snapshot(guard, report, 'before tail recovery ' + name, port)
                        withdrew_at = round(time.monotonic() - began, 3)
                        guard(f'/bin/nft delete table {TABLE}')
                    if elapsed >= next_board:
                        live.append(snapshot(guard, report, f'active {name} +{elapsed:.2f}s', port))
                        if streams in (1, 4) and direction == 'down' and next_board in (5.0, 8.0):
                            ppdu.sample_ppdu(static.qualify, console, f'{name} +{elapsed:.2f}s')
                        next_board = next(schedule, float('inf'))
                    if streams == 4:
                        telemetry.append(dict(link.sample(), elapsed_s=round(time.monotonic() - began, 3)))
                    time.sleep(.20)
            finally:
                if process.poll() is None:
                    process.kill()
        if withdrew_at is None:
            after = snapshot(guard, report, 'after ' + name, port)
        dfx_after = rx_dfx(guard, report, 'RX DFX after ' + name)
        after_ax = static.ax211.query_stats(guid)
        server_exit = read_server(server, server_path)
    if telemetry:
        with (OUT / f'{name}-ax211.json').open('x', encoding='utf-8') as saved:
            json.dump(telemetry, saved, indent=2)
    if uplink_trace is not None:
        with (OUT / f'{name}-ax211-tcp.json').open('x', encoding='utf-8') as saved:
            json.dump(uplink_trace, saved, indent=2)
    windows = parse_stream(client_path)
    linux = parse_stream(server_path)
    sender, receiver = (linux, windows) if direction == 'down' else (windows, linux)
    if len(windows.get('start', {}).get('connected', [])) != streams or not live:
        raise IncompleteMeasurement(f'iperf3 data streams or live samples are missing in {name}')
    result = {'case': name, 'direction': direction, 'parallel': streams, **steady_intervals(receiver),
              **counts(live, windows['start']['connected'])}
    end = sender.get('end', {})
    result['client_exit'] = process.returncode
    result['server_exit'] = server_exit
    result['client_final'] = 'end' in windows
    result['server_final'] = 'end' in linux
    result['nft_tail_withdraw_s'] = withdrew_at
    result['sender_retransmits'] = [row['sender'].get('retransmits') for row in end.get('streams', [])]
    if not result['sender_retransmits']:
        retransmits = {}
        for interval in sender['intervals']:
            for row in interval['streams']:
                if 'retransmits' in row:
                    retransmits[row['socket']] = retransmits.get(row['socket'], 0) + row['retransmits']
        result['sender_retransmits'] = [retransmits.get(entry['socket']) for entry in sender['start']['connected']]
    if uplink_trace is not None:
        result['sender_npcap_complete'] = uplink_trace['complete']
        result['sender_npcap_overlapping_records'] = {
            port: flow['overlapping_records'] for port, flow in uplink_trace['flows'].items()}
    result['sender_mbps'] = end['sum_sent']['bits_per_second'] / 1e6 if 'sum_sent' in end else None
    result['cpu_percent'] = [cpu for cpu, _ in routed.cpu_usage(before, after)]
    result['cpu_active_sample_percent'] = [cpu for cpu, _ in routed.cpu_usage(live[0], live[-1])] if len(live) > 1 else None
    result['tx_timeout_delta'] = fixture.base.tx_timeouts(after) - fixture.base.tx_timeouts(before)
    result['ax211_delta'] = static.ax211_delta(before_ax, after_ax)
    result['rx_dfx_delta'] = {key: (dfx_after[key] - old) % (1 << 32) for key, old in dfx_before.items()}
    result['woe_pair_end'] = static.parse_hardware_stats(after)
    result['woe_pair_start'] = static.parse_hardware_stats(before)
    start, end = pipe_values(before), pipe_values(after)
    result['napt_pipeline_delta'] = {key: end[key] - value if end[key] >= value else None
                                     for key, value in start.items()}
    ft.log_json(report, 'iperf3 summary', result)
    print(f"{name}: {result['receiver_mbps']:.2f} Mb/s, HW {len(result['hw_ports'])}/{streams}, "
          f"CPU {result['cpu_percent']}", flush=True)
    return result


def run_perf(cases, console, guard, report, client, _password, _session, _disconnect, _rejoin,
             guid, sta, _timeout, _receive_window, _sample_queues, _warmup, _cut_only, tag):
    routed.windows_routes(report, verify=True)
    config = guard("iw dev wlan0 info && hostapd_cli -p /tmp/hostapd status && "
                   f"iw dev wlan0 station get {sta} && "
                   "grep -Ev '^wpa_(passphrase|psk)=' /tmp/hostapd.conf && "
                   "(dmesg | grep -Ei 'factory|radio-ready|WLAN trim|WID 2007|ADDBA' || true) && "
                   "/bin/tx-peek 0x2309e840 0x20 && /bin/tx-peek 0x2309e864 0x0c && /bin/tx-peek 0x2309fd14 4 && "
                   "/bin/tx-peek 0x2309f6a4 0x120")
    routed.save(report, 'DUT AP configuration and calibration', config)
    results = []
    with ax211_link.LinkSampler(guid) as link:
        initial = link.sample()
        ft.log_json(report, 'AX211 association before iperf3', initial)
        if initial.get('bssid'):
            ft.log_json(report, 'AX211 cached BSS before iperf3', link.cached_bss(initial['bssid']))
        run_number = int(tag.rsplit('-', 1)[1])
        for index, (direction, streams) in enumerate(cases, 1):
            try:
                results.append(run_case(console, guard, report, client, link, guid,
                                        tag, run_number * 8 + index, direction, streams))
            except IncompleteMeasurement as error:
                ft.log_json(report, 'Incomplete interval set', {'direction': direction, 'parallel': streams,
                                                               'reason': str(error)})
                print(str(error), flush=True)
        routed.save(report, 'DUT RX BA and radio observations after iperf3', guard(
            "(dmesg | grep -Ei 'factory|radio-ready|WLAN trim|WID 2007|ADDBA' || true) && "
            '/bin/tx-peek 0x1750fc80 0x10 && /bin/tx-peek 0x998ac380 0x94'))
    return results


def run_reconnect(console, guard, report, client, password, session, disconnect, rejoin,
                  guid, sta, timeout, receive_window, sample_queues, warmup, cut_only, tag):
    params = (console, guard, report, client, password, session, disconnect, rejoin, guid, sta, timeout,
              receive_window, sample_queues, warmup, cut_only, tag)
    with patch.object(fixture, 'MEASURE_ONLY', True):
        initial = fixture_body(*params)['initial']
        routed.release_test_lease(report)
        disconnect(initial['cookie'])
        rejoin()
        with patch.object(fixture.base, 'INITIAL_PORT', tcp.RECONNECT_PORT):
            reconnected = fixture_body(*params)['initial']
    return {'initial': initial, 'reconnected': reconnected}


def require_reconnect(result, guard, report):
    first, last = result['initial'], result['reconnected']
    if first['cookie'] == last['cookie'] or (first['ptk_generation'], last['ptk_generation']) != (1, 2):
        raise RuntimeError('AX211 did not rebuild hardware offload with PTK 2')
    for flow in (first, last):
        for direction, row in flow['measurements'].items():
            if not row['napt_ifc_equal'] or not row['cpu_single_digit']:
                raise RuntimeError(f"PTK {flow['ptk_generation']} {direction} NAPT/IFC or CPU gate failed")
    retired = guard(f"dmesg | grep -F 'WOE HCC DEL_STA acknowledged peer {first['peer']} PTK 1 '")
    routed.save(report, 'PTK 1 firmware station retirement', retired)


fixture_body = fixture.perform_lifecycle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('perf', 'reconnect', 'board', 'cpu2g'))
    parser.add_argument('--run', type=int, required=True)
    parser.add_argument('--image', default=IMAGE.name)
    parser.add_argument('--matrix', choices=('full', 'multi', 'p4', 'up', 'single', 'rx-amsdu'), default='full')
    parser.add_argument('--password-stdin', action='store_true')
    args = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,31}', args.image):
        parser.error('choose an archived Stage 6p revision directory')
    image = IMAGE if args.image == IMAGE.name else ROOT / 'tftp/stage6p_wifi_perf' / args.image
    tag = f'{args.image}-{args.mode}-{args.run}'
    if not 1 <= args.run <= 350 or any(OUT.glob(f'{tag}-*')):
        parser.error('choose a fresh run number from 1 to 350')
    bench.OUT = OUT
    config = SimpleNamespace(mode='nft', receive_window_mib=8, reuse_test_route=False, sample_queues=False,
                             cut_only=False, warmup_down_mib=0, audit=False)
    if args.mode == 'board':
        config.mode, config.audit = 'board', True
        bench.qualify_board(config, image, tag, None, None)
        return
    if args.mode == 'cpu2g':
        config.mode, config.run = 'cpu2g', args.run
        bench.qualify_cpu(config, image)
        return
    original_load = bench.load

    def load_fixture(name, path):
        return fixture if name == 'stage6n_nft' else original_load(name, path)

    cases = {'full': CASES, 'multi': CASES[2:], 'p4': (('down', 4), ('up', 4)),
             'up': (('up', 1), ('up', 4), ('up', 8)), 'single': CASES[:2],
             'rx-amsdu': (('up', 1), ('up', 4))}[args.matrix]
    password = sys.stdin.readline().rstrip('\r\n') if args.password_stdin else getpass('Linux fixture SSH password: ')
    with (remote.connect(password) as client, patch.object(bench, 'load', load_fixture),
          patch.object(fixture, 'perform_lifecycle',
                       (lambda *params: run_perf(cases, *params)) if args.mode == 'perf' else run_reconnect),
          patch.object(fixture, 'require_results', (lambda *_: None) if args.mode == 'perf' else require_reconnect)):
        remote.PinnedHostKey().missing_host_key(client, remote.HOST, client.get_transport().get_remote_server_key())
        fixture.QUIET_FLOW_RETIREMENT = args.mode == 'reconnect'
        bench.qualify_board(config, image, tag, client, password)


if __name__ == '__main__':
    main()
