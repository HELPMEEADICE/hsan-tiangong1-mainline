"""Read Windows WLAN statistics for a supplied wireless interface GUID."""

import argparse
import ctypes
import json
import os
import struct
from uuid import UUID


WLAN_INTF_OPCODE_STATISTICS = 0x10000101
UNKNOWN_COUNTER = (1 << 64) - 1
MAC_COUNTERS = struct.Struct("<12Q")
FIXED_HEADER_SIZE = 3 * 8
PHY_COUNT_OFFSET = FIXED_HEADER_SIZE + 2 * MAC_COUNTERS.size


def decode_statistics(data):
    """Decode the fixed WLAN_STATISTICS header, leaving PHY entries untouched."""
    if len(data) < PHY_COUNT_OFFSET + 4:
        raise ValueError(f"Short WLAN_STATISTICS data ({len(data)} bytes)")

    def counters(offset):
        values = MAC_COUNTERS.unpack_from(data, offset)
        fields = {
            "received_frames": values[1],
            "ccmp_replays": values[6],
            "ccmp_decrypt_errors": values[7],
            "decrypt_successes": values[10],
            "decrypt_failures": values[11],
        }
        return {name: None if value == UNKNOWN_COUNTER else value for name, value in fields.items()}

    return {
        "unicast": counters(FIXED_HEADER_SIZE),
        "multicast": counters(FIXED_HEADER_SIZE + MAC_COUNTERS.size),
        "phy_count": struct.unpack_from("<I", data, PHY_COUNT_OFFSET)[0],
    }


def query_stats(interface_guid):
    interface_guid = UUID(str(interface_guid))
    if os.name != "nt":
        raise RuntimeError("The WLAN statistics query requires Windows")
    wlan = ctypes.WinDLL("wlanapi.dll")
    handle_type = ctypes.c_void_p
    uint = ctypes.c_uint32

    wlan.WlanOpenHandle.argtypes = (uint, handle_type, ctypes.POINTER(uint), ctypes.POINTER(handle_type))
    wlan.WlanOpenHandle.restype = uint
    wlan.WlanCloseHandle.argtypes = (handle_type, handle_type)
    wlan.WlanCloseHandle.restype = uint
    wlan.WlanQueryInterface.argtypes = (
        handle_type, handle_type, uint, handle_type, ctypes.POINTER(uint),
        ctypes.POINTER(handle_type), ctypes.POINTER(uint),
    )
    wlan.WlanQueryInterface.restype = uint
    wlan.WlanFreeMemory.argtypes = (handle_type,)
    wlan.WlanFreeMemory.restype = None

    guid = (ctypes.c_ubyte * 16).from_buffer_copy(interface_guid.bytes_le)
    negotiated, handle = uint(), handle_type()
    identity = {"interface_guid": str(interface_guid)}
    status = wlan.WlanOpenHandle(2, None, ctypes.byref(negotiated), ctypes.byref(handle))
    if status:
        return {**identity, "status": status, "operation": "WlanOpenHandle"}

    size, data = uint(), handle_type()
    try:
        status = wlan.WlanQueryInterface(
            handle, ctypes.byref(guid), WLAN_INTF_OPCODE_STATISTICS, None, ctypes.byref(size),
            ctypes.byref(data), None,
        )
        result = {**identity, "status": status, "operation": "WlanQueryInterface", "size": size.value}
        if status:
            return result
        if not data.value or size.value < PHY_COUNT_OFFSET + 4:
            return {**result, "decode_error": "Missing or short WLAN_STATISTICS data"}
        fixed = ctypes.string_at(data, PHY_COUNT_OFFSET + 4)
        return {**result, **decode_statistics(fixed)}
    finally:
        if data.value:
            wlan.WlanFreeMemory(data)
        wlan.WlanCloseHandle(handle, None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guid", required=True, type=UUID, help="AX211 InterfaceGuid")
    args = parser.parse_args()
    result = query_stats(args.guid)
    print(json.dumps(result, sort_keys=True))
    return 1 if result["status"] or "decode_error" in result else 0


if __name__ == "__main__":
    raise SystemExit(main())
