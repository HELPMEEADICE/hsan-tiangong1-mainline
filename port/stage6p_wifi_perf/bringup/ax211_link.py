"""Sample AX211 association and link telemetry through Windows Native Wi-Fi."""

import argparse
import ctypes
from datetime import datetime
import json
import struct
import time
from uuid import UUID


CURRENT_CONNECTION = 7
REALTIME_QUALITY = 19
RSSI = 0x10000102
CONNECTION_HEADER = 520  # State, connection mode and WCHAR[256] profile name.
ASSOCIATION = struct.Struct("<I32sI6s2x5I")
REALTIME_HEADER = struct.Struct("<6I")
LINK_HEADER = struct.Struct("<B3xIIi")
WMM_PARAMETER_OUI = b"\x00\x50\xf2\x02\x01\x01"


class WlanBssEntry(ctypes.Structure):
    _fields_ = [
        ("ssid_length", ctypes.c_uint32), ("ssid", ctypes.c_ubyte * 32), ("phy_id", ctypes.c_uint32),
        ("bssid", ctypes.c_ubyte * 6), ("bss_type", ctypes.c_int32), ("phy_type", ctypes.c_int32),
        ("rssi", ctypes.c_int32), ("link_quality", ctypes.c_uint32), ("in_regdomain", ctypes.c_ubyte),
        ("beacon_interval", ctypes.c_uint16), ("timestamp", ctypes.c_uint64), ("host_timestamp", ctypes.c_uint64),
        ("capabilities", ctypes.c_uint16), ("frequency", ctypes.c_uint32), ("rate_count", ctypes.c_uint32),
        ("rates", ctypes.c_uint16 * 126), ("ie_offset", ctypes.c_uint32), ("ie_size", ctypes.c_uint32),
    ]


def advertised_wmm(ies):
    offset = 0
    while offset + 2 <= len(ies):
        element, length = ies[offset:offset + 2]
        start = offset + 2
        offset = start + length
        if offset > len(ies):
            break
        payload = ies[start:offset]
        if element == 221 and length == 24 and payload.startswith(WMM_PARAMETER_OUI):
            parameters = {}
            for aci_aifsn, ecw, txop in struct.iter_unpack("<BBH", payload[8:]):
                ac = ("BE", "BK", "VI", "VO")[(aci_aifsn >> 5) & 3]
                parameters[ac] = {
                    "aifsn": aci_aifsn & 15, "acm": bool(aci_aifsn & 16),
                    "ecwmin": ecw & 15, "ecwmax": ecw >> 4, "txop_units_32us": txop,
                }
            return parameters
    return None


class LinkSampler:
    def __init__(self, interface_guid):
        self.guid = ctypes.create_string_buffer(UUID(str(interface_guid)).bytes_le, 16)
        self.wlan = ctypes.WinDLL("wlanapi")
        pointer, uint = ctypes.c_void_p, ctypes.c_uint32
        self.wlan.WlanOpenHandle.argtypes = (uint, pointer, ctypes.POINTER(uint), ctypes.POINTER(pointer))
        self.wlan.WlanOpenHandle.restype = uint
        self.wlan.WlanQueryInterface.argtypes = (
            pointer, pointer, uint, pointer, ctypes.POINTER(uint), ctypes.POINTER(pointer), pointer,
        )
        self.wlan.WlanQueryInterface.restype = uint
        self.wlan.WlanGetNetworkBssList.argtypes = (
            pointer, pointer, pointer, ctypes.c_int32, ctypes.c_int32, pointer, ctypes.POINTER(pointer),
        )
        self.wlan.WlanGetNetworkBssList.restype = uint
        self.wlan.WlanFreeMemory.argtypes = (pointer,)
        self.wlan.WlanFreeMemory.restype = None
        self.wlan.WlanCloseHandle.argtypes = (pointer, pointer)
        self.wlan.WlanCloseHandle.restype = uint
        self.handle = pointer()

    def __enter__(self):
        version = ctypes.c_uint32()
        status = self.wlan.WlanOpenHandle(2, None, ctypes.byref(version), ctypes.byref(self.handle))
        if status:
            raise ctypes.WinError(status)
        return self

    def __exit__(self, *exc):
        self.wlan.WlanCloseHandle(self.handle, None)

    def query(self, opcode):
        pointer, size = ctypes.c_void_p(), ctypes.c_uint32()
        status = self.wlan.WlanQueryInterface(
            self.handle, self.guid, opcode, None, ctypes.byref(size), ctypes.byref(pointer), None,
        )
        try:
            return status, ctypes.string_at(pointer, size.value) if not status and pointer else b""
        finally:
            if pointer:
                self.wlan.WlanFreeMemory(pointer)

    def sample(self):
        stamp = datetime.now().astimezone().isoformat(timespec="milliseconds")
        connection_status, connection = self.query(CURRENT_CONNECTION)
        quality_status, quality = self.query(REALTIME_QUALITY)
        rssi_status, rssi = self.query(RSSI)
        result = {
            "time": stamp,
            "connection_status": connection_status,
            "realtime_status": quality_status,
            "rssi_status": rssi_status,
        }
        if len(connection) >= CONNECTION_HEADER + ASSOCIATION.size:
            length, ssid, _, bssid, phy, _, signal, rx, tx = ASSOCIATION.unpack_from(
                connection, CONNECTION_HEADER,
            )
            result.update(
                ssid=ssid[:length].decode("utf-8", errors="replace"),
                bssid=bssid.hex(":"), association_phy=phy, signal_percent=signal,
                association_rx_rate=rx, association_tx_rate=tx,
            )
        if len(quality) >= REALTIME_HEADER.size:
            phy, signal, rx, tx, mlo, links = REALTIME_HEADER.unpack_from(quality)
            result.update(
                realtime_phy=phy, realtime_rx_rate=rx, realtime_tx_rate=tx,
                realtime_signal_percent=signal, mlo=bool(mlo), links=links,
            )
            if links == 1 and len(quality) >= REALTIME_HEADER.size + LINK_HEADER.size:
                _, frequency, bandwidth, signal_dbm = LINK_HEADER.unpack_from(quality, REALTIME_HEADER.size)
                result.update(link_frequency_raw=frequency, link_bandwidth_raw=bandwidth, link_rssi_dbm=signal_dbm)
        if len(rssi) == 4:
            result["rssi_opcode_raw"], = struct.unpack("<i", rssi)
        return result

    def cached_bss(self, bssid):
        """Read the last cached beacon/probe RSSI for the exact BSSID without initiating a scan."""
        target = bytes.fromhex(bssid.replace(":", ""))
        results = ctypes.c_void_p()
        status = self.wlan.WlanGetNetworkBssList(self.handle, self.guid, None, 3, False, None,
                                                 ctypes.byref(results))
        data = {"bss_cache_status": status, "bss_cache_bssid": bssid}
        try:
            if status or not results:
                return data
            size, count = struct.unpack("<II", ctypes.string_at(results, 8))
            entry_size = ctypes.sizeof(WlanBssEntry)
            if size < 8 or count > (size - 8) // entry_size:
                raise ValueError("Windows returned an invalid WLAN_BSS_LIST size")
            for index in range(count):
                entry = WlanBssEntry.from_address(results.value + 8 + index * entry_size)
                if bytes(entry.bssid) == target:
                    data.update(
                        bss_cache_rssi_raw=entry.rssi, bss_cache_frequency_khz=entry.frequency,
                        bss_cache_host_timestamp=entry.host_timestamp,
                    )
                    if -110 <= entry.rssi < 0:
                        data["bss_cache_rssi_dbm"] = entry.rssi
                    ie = 8 + index * entry_size + entry.ie_offset
                    if entry.ie_offset >= entry_size and entry.ie_size <= size - ie:
                        parameters = advertised_wmm(ctypes.string_at(results.value + ie, entry.ie_size))
                        if parameters:
                            data["bss_cache_advertised_wmm"] = parameters
                    break
            return data
        finally:
            if results:
                self.wlan.WlanFreeMemory(results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guid", type=UUID, required=True)
    parser.add_argument("--duration", type=float, default=15)
    parser.add_argument("--interval", type=float, default=0.25)
    args = parser.parse_args()
    if args.duration <= 0 or args.interval < 0.05:
        parser.error("use a positive duration and an interval of at least 0.05 s")

    with LinkSampler(args.guid) as sampler:
        scheduled = time.monotonic()
        stop = scheduled + args.duration
        while scheduled < stop:
            print(json.dumps(sampler.sample()), flush=True)
            scheduled += args.interval
            now = time.monotonic()
            if now > scheduled:
                scheduled = now
            if scheduled < stop:
                time.sleep(max(0, scheduled - now))


if __name__ == "__main__":
    main()
