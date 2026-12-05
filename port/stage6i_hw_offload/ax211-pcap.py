"""Receive the isolated stock AX211 test pulse through Npcap Ethernet capture."""

from contextlib import contextmanager
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import socket
from struct import pack, unpack_from
import subprocess
import time
from uuid import UUID


LAN = "192.168.77.3"
AX211 = "192.168.77.2"
PORT = 42778
SNAPLEN = 2048
DLT_EN10MB = 1
PULSE_BYTES = 917


class BpfProgram(ctypes.Structure):
    _fields_ = (("length", ctypes.c_uint32), ("instructions", ctypes.c_void_p))


class PacketHeader(ctypes.Structure):
    _fields_ = (("seconds", ctypes.c_int32), ("microseconds", ctypes.c_int32),
                ("captured_length", ctypes.c_uint32), ("wire_length", ctypes.c_uint32))


def mac_bytes(value):
    if isinstance(value, bytes):
        value = value.decode("ascii")
    compact = value.replace(":", "").replace("-", "")
    if not re.fullmatch(r"[a-fA-F0-9]{12}", compact):
        raise ValueError(f"Invalid Ethernet address {value!r}")
    address = bytes.fromhex(compact)
    if not any(address) or address[0] & 1:
        raise ValueError(f"The test requires an individual Ethernet address, got {value!r}")
    return address


def capture_filter(client_mac, sender_mac):
    return (f"ether src {sender_mac.hex(':')} and ether dst {client_mac.hex(':')} and ip "
            f"and src host {LAN} and dst host {AX211} and udp src port {PORT} and udp dst port {PORT} "
            "and (ip[6:2] & 0x3fff) = 0")


def verify_association(guid, mac, ssid, bssid):
    status = subprocess.check_output(("netsh", "wlan", "show", "interfaces"), timeout=8)
    blocks = re.split(rb"(?mi)^\s*Name\s*:", status)
    selected = []
    for block in blocks[1:]:
        fields = {key.strip().lower(): value.strip() for key, value in
                  re.findall(rb"(?m)^\s*([^:\r\n]+?)\s*:\s*([^\r\n]*)", block)}
        candidate = fields.get(b"guid", b"").lower().strip(b"{}")
        if candidate == str(guid).encode("ascii"):
            selected.append(fields)
    if len(selected) != 1:
        raise RuntimeError("The verified WLAN GUID is missing or ambiguous in Windows association state")
    fields = selected[0]
    active_bssid = fields.get(b"bssid", fields.get(b"ap bssid", b""))
    if (b"ax211" not in fields.get(b"description", b"").lower() or fields.get(b"state") != b"connected" or
            fields.get(b"ssid") != ssid.encode("ascii") or mac_bytes(fields.get(b"physical address", b"")) != mac or
            mac_bytes(active_bssid) != bssid):
        raise RuntimeError("The associated AX211 MAC, SSID or BSSID is outside the isolated test")
    return {
        "guid": str(guid), "mac": mac.hex(":"), "ssid": ssid, "bssid": bssid.hex(":"),
    }


def load_npcap():
    if os.name != "nt":
        raise RuntimeError("The AX211 receive-only capture requires Windows Npcap")
    pathname = Path(os.environ["SystemRoot"]) / "System32" / "Npcap" / "wpcap.dll"
    # Search only the trusted DLL directory and System32 for Npcap dependencies.
    pcap = ctypes.CDLL(str(pathname), winmode=0x00000100 | 0x00000800)
    handle = ctypes.c_void_p
    int_result = ctypes.c_int
    signatures = {
        "pcap_open_live": ((ctypes.c_char_p, int_result, int_result, int_result, ctypes.c_char_p), handle),
        "pcap_close": ((handle,), None),
        "pcap_datalink": ((handle,), int_result),
        "pcap_compile": ((handle, ctypes.POINTER(BpfProgram), ctypes.c_char_p,
                          int_result, ctypes.c_uint32), int_result),
        "pcap_freecode": ((ctypes.POINTER(BpfProgram),), None),
        "pcap_setfilter": ((handle, ctypes.POINTER(BpfProgram)), int_result),
        "pcap_setmintocopy": ((handle, int_result), int_result),
        "pcap_setnonblock": ((handle, int_result, ctypes.c_char_p), int_result),
        "pcap_geterr": ((handle,), ctypes.c_char_p),
        "pcap_next_ex": ((handle, ctypes.POINTER(ctypes.POINTER(PacketHeader)),
                          ctypes.POINTER(handle)), int_result),
    }
    for name, (args, result) in signatures.items():
        function = getattr(pcap, name)
        function.argtypes = args
        function.restype = result
    return pcap


def pcap_error(pcap, handle, operation):
    message = (pcap.pcap_geterr(handle) or b"no details").decode("utf-8", "replace")
    return RuntimeError(f"{operation}: {message}")


class Capture:
    def __init__(self, library, handle, mac, sender_mac):
        self.library = library
        self.handle = handle
        self.mac = mac
        self.sender_mac = sender_mac
        self.header = ctypes.POINTER(PacketHeader)()
        self.data = ctypes.c_void_p()

    def next_frame(self):
        result = self.library.pcap_next_ex(self.handle, ctypes.byref(self.header), ctypes.byref(self.data))
        if result == 0:
            return None
        if result != 1:
            raise pcap_error(self.library, self.handle, "pcap_next_ex")
        if not self.header or not self.data.value:
            raise RuntimeError("Npcap returned a missing packet header or data pointer")
        captured = self.header.contents.captured_length
        if not 0 < captured <= SNAPLEN or captured > self.header.contents.wire_length:
            raise RuntimeError("Npcap returned an invalid captured length")
        return ctypes.string_at(self.data, captured)


@contextmanager
def capture_ax211(guid, mac, ssid, bssid, sender_mac, report):
    """Open the exact stock test adapter in Ethernet mode without an IP address."""
    guid = UUID(guid.decode("ascii") if isinstance(guid, bytes) else str(guid))
    ssid = ssid.decode("ascii") if isinstance(ssid, bytes) else ssid
    if not re.fullmatch(r"Tiangong1-Stock510-[0-9a-f]{4}", ssid):
        raise ValueError("The capture requires the temporary stock test SSID")
    mac, bssid, sender_mac = map(mac_bytes, (mac, bssid, sender_mac))
    if sender_mac == mac or sender_mac == bssid:
        raise ValueError("The isolated wired fixture requires a distinct source MAC")
    identity = verify_association(guid, mac, ssid, bssid)
    device = f"\\Device\\NPF_{{{str(guid).upper()}}}"
    description = capture_filter(mac, sender_mac)
    pcap = load_npcap()
    error = ctypes.create_string_buffer(256)
    handle = pcap.pcap_open_live(device.encode("ascii"), SNAPLEN, 0, 50, error)
    if not handle:
        raise RuntimeError(f"Npcap could not open the verified AX211 adapter: {error.value.decode('utf-8', 'replace')}")
    try:
        if pcap.pcap_datalink(handle) != DLT_EN10MB:
            raise RuntimeError("The AX211 adapter did not expose the expected Npcap Ethernet link type")
        program = BpfProgram()
        if pcap.pcap_compile(handle, ctypes.byref(program), description.encode("ascii"), 1, 0xFFFFFFFF):
            raise pcap_error(pcap, handle, "pcap_compile")
        try:
            if pcap.pcap_setfilter(handle, ctypes.byref(program)):
                raise pcap_error(pcap, handle, "pcap_setfilter")
        finally:
            pcap.pcap_freecode(ctypes.byref(program))
        if pcap.pcap_setmintocopy(handle, 1):
            raise pcap_error(pcap, handle, "pcap_setmintocopy")
        if pcap.pcap_setnonblock(handle, 1, error):
            raise RuntimeError(f"Npcap nonblocking capture could not be enabled: {error.value.decode('utf-8', 'replace')}")
        report.write((json.dumps({**identity, "capture": "Npcap Ethernet", "filter": description}) + "\n").encode())
        report.flush()
        yield Capture(pcap, handle, mac, sender_mac)
    finally:
        pcap.pcap_close(handle)
        report.write(b"AX211_NPCAP_CAPTURE_CLOSED\n")
        report.flush()


def pulse_sequence(frame, mac, sender_mac, command, count):
    # Only canonical untagged Ethernet + IPv4 without options + UDP is used by the fixture.
    if (len(frame) < 42 or frame[:14] != mac + sender_mac + b"\x08\x00" or frame[14] != 0x45 or
            frame[23] != 17 or frame[26:34] != socket.inet_aton(LAN) + socket.inet_aton(AX211)):
        return None
    total, _, fragment = unpack_from("!HHH", frame, 16)
    source, destination, udp_length = unpack_from("!HHH", frame, 34)
    if (fragment & 0x3FFF or frame[22] == 0 or source != PORT or destination != PORT or
            udp_length != 8 + PULSE_BYTES or total != 20 + udp_length or len(frame) < total + 14):
        return None
    data = frame[42:total + 14]
    if not data.startswith(command):
        return None
    sequence = unpack_from("!I", data, len(command))[0]
    header = command + pack("!I", sequence)
    if sequence >= count or data[len(header):] != sha256(header).digest() * 28:
        raise RuntimeError("Invalid test pulse sequence or SHA-256 body")
    return sequence


def receive_pulse(capture, nonce, burst, count, *, timeout=12, on_active=None):
    """Count verified payloads. An active callback runs after 32 distinct packets."""
    if len(nonce) != 16 or not 0 <= burst < 256 or not 1 <= count <= 4096 or not 0 < timeout <= 20:
        raise ValueError("Invalid test pulse bounds")
    if on_active is not None and count < 32:
        raise ValueError("The active callback requires at least 32 packets")
    command = nonce + bytes((burst,))
    received = set()
    deadline = time.monotonic() + timeout
    while len(received) < count and time.monotonic() < deadline:
        frame = capture.next_frame()
        if frame is None:
            time.sleep(0.005)
            continue
        sequence = pulse_sequence(frame, capture.mac, capture.sender_mac, command, count)
        if sequence is None:
            continue
        received.add(sequence)
        if on_active is not None and len(received) >= 32:
            return len(received), on_active()
    if not received or on_active is not None:
        raise RuntimeError(f"AX211 captured {len(received)}/{count} verified test packets for pulse {burst}")
    return len(received), None
