"""Record visibility of one BSSID during repeated Windows Native Wi-Fi scans."""

import argparse
import ctypes
from ctypes import wintypes
from datetime import datetime
import json
from pathlib import Path
import re
import sys
from threading import Event
import time
from uuid import UUID


sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'stage6p_wifi_perf/bringup'))
from ax211_link import LinkSampler


ACM = 0x00000008  # WLAN_NOTIFICATION_SOURCE_ACM
SCAN_COMPLETE = 7
SCAN_FAIL = 8


class Notification(ctypes.Structure):
    _fields_ = [('source', wintypes.DWORD), ('code', wintypes.DWORD),
                ('guid', ctypes.c_ubyte * 16), ('size', wintypes.DWORD),
                ('data', ctypes.c_void_p)]


def scan_bssid(sampler, bssid, duration, interval):
    dword, pointer = wintypes.DWORD, ctypes.c_void_p
    callback_type = ctypes.WINFUNCTYPE(None, ctypes.POINTER(Notification), pointer)
    register = sampler.wlan.WlanRegisterNotification
    register.argtypes = (pointer, dword, wintypes.BOOL, callback_type, pointer, pointer, pointer)
    register.restype = dword
    scan = sampler.wlan.WlanScan
    scan.argtypes = (pointer, pointer, pointer, pointer, pointer)
    scan.restype = dword
    done = Event()
    last_code = None

    @callback_type
    def notify(address, _context):
        nonlocal last_code
        item = address.contents
        if (item.source == ACM and bytes(item.guid) == sampler.guid.raw
                and item.code in (SCAN_COMPLETE, SCAN_FAIL)):
            last_code = item.code
            done.set()

    status = register(sampler.handle, ACM, False, notify, None, None, None)
    if status:
        raise ctypes.WinError(status)
    try:
        begin = time.monotonic()
        completed = 0
        while (requested := time.monotonic()) < begin + duration:
            done.clear()
            last_code = None
            stamp = datetime.now().astimezone().isoformat(timespec='milliseconds')
            status = scan(sampler.handle, sampler.guid, None, None, None)
            complete = not status and done.wait(4) and last_code == SCAN_COMPLETE
            row = {'requested_at': stamp, 'request_elapsed_s': round(requested - begin, 3),
                   'elapsed_s': round(time.monotonic() - begin, 3), 'scan_status': status,
                   'notification': last_code, 'bssid': bssid, 'visible': None}
            if complete:
                result = sampler.cached_bss(bssid)
                row.update(result)
                if result['bss_cache_status'] == 0:
                    row['visible'] = 'bss_cache_host_timestamp' in result
            print(json.dumps(row), flush=True)
            if row['visible'] is None:
                raise RuntimeError('Windows did not return a complete BSS scan result')
            completed += 1
            next_scan = min(begin + duration, requested + interval)
            time.sleep(max(0, next_scan - time.monotonic()))
        print(json.dumps({'event': 'window-end', 'elapsed_s': round(time.monotonic() - begin, 3),
                          'completed_scans': completed}), flush=True)
    finally:
        register(sampler.handle, 0, False, callback_type(), None, None, None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--guid', type=UUID, required=True)
    parser.add_argument('--bssid', required=True)
    parser.add_argument('--duration', type=int, default=60)
    parser.add_argument('--interval', type=int, default=5)
    args = parser.parse_args()
    if not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', args.bssid):
        parser.error('supply a colon-separated BSSID')
    if args.duration <= 0 or args.interval < 4:
        parser.error('use a positive duration and a scan interval of at least four seconds')
    with LinkSampler(args.guid) as sampler:
        scan_bssid(sampler, args.bssid.lower(), args.duration, args.interval)


if __name__ == '__main__':
    main()
