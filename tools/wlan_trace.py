"""Count lab ICMP and TCP frames on the Windows WLAN interface."""
from collections import Counter
import ctypes
import os
from pathlib import Path
import socket
import struct
from threading import Event, Thread


class PacketHeader(ctypes.Structure):
    _fields_ = [("seconds", ctypes.c_long), ("microseconds", ctypes.c_long),
                ("captured", ctypes.c_uint), ("length", ctypes.c_uint)]


class BpfProgram(ctypes.Structure):
    _fields_ = [("length", ctypes.c_uint), ("instructions", ctypes.c_void_p)]


class WlanTrace:
    def __init__(self, guid, board, host, tcp_port):
        npcap = Path(os.environ["SystemRoot"]) / "System32" / "Npcap"
        with os.add_dll_directory(npcap):
            self.lib = ctypes.CDLL(str(npcap / "wpcap.dll"))
        self.lib.pcap_open_live.argtypes = (ctypes.c_char_p, ctypes.c_int, ctypes.c_int,
                                           ctypes.c_int, ctypes.c_char_p)
        self.lib.pcap_open_live.restype = ctypes.c_void_p
        self.lib.pcap_datalink.argtypes = (ctypes.c_void_p,)
        self.lib.pcap_close.argtypes = (ctypes.c_void_p,)
        self.lib.pcap_compile.argtypes = (ctypes.c_void_p, ctypes.POINTER(BpfProgram),
                                          ctypes.c_char_p, ctypes.c_int, ctypes.c_uint)
        self.lib.pcap_setfilter.argtypes = (ctypes.c_void_p, ctypes.POINTER(BpfProgram))
        self.lib.pcap_freecode.argtypes = (ctypes.POINTER(BpfProgram),)
        self.lib.pcap_next_ex.argtypes = (ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(PacketHeader)),
                                          ctypes.POINTER(ctypes.c_void_p))
        self.board = socket.inet_aton(board)
        self.host = socket.inet_aton(host)
        self.adapter = rf"\Device\NPF_{{{guid.upper()}}}".encode("ascii")
        self.expression = f"host {board} and host {host} and (icmp or tcp port {tcp_port})".encode()
        self.counts = Counter()
        self.stopped = Event()
        self.reader = Thread(target=self.capture, name="stage6-wlan-trace", daemon=True)
        self.handle = None

    def __enter__(self):
        error = ctypes.create_string_buffer(256)
        self.handle = self.lib.pcap_open_live(self.adapter, 128, 0, 100, error)
        if not self.handle:
            raise OSError(error.value.decode(errors="replace"))
        try:
            if self.lib.pcap_datalink(self.handle) != 1:
                raise OSError("The WLAN capture adapter does not expose Ethernet frames")
            program = BpfProgram()
            if self.lib.pcap_compile(self.handle, ctypes.byref(program), self.expression, 1, 0xffffffff):
                raise OSError("Could not compile the WLAN benchmark capture filter")
            try:
                if self.lib.pcap_setfilter(self.handle, ctypes.byref(program)):
                    raise OSError("Could not install the WLAN benchmark capture filter")
            finally:
                self.lib.pcap_freecode(ctypes.byref(program))
            self.reader.start()
        except Exception:
            self.lib.pcap_close(self.handle)
            raise
        return self

    def __exit__(self, *_):
        self.stopped.set()
        self.reader.join(timeout=2)
        if not self.reader.is_alive():
            self.lib.pcap_close(self.handle)

    def capture(self):
        header = ctypes.POINTER(PacketHeader)()
        data = ctypes.c_void_p()
        while not self.stopped.is_set():
            result = self.lib.pcap_next_ex(self.handle, ctypes.byref(header), ctypes.byref(data))
            if result < 0:
                break
            if result == 1:
                self.count(ctypes.string_at(data, header.contents.captured))

    def count(self, packet):
        if len(packet) < 34 or packet[12:14] != b"\x08\x00":
            return
        src, dest = packet[26:30], packet[30:34]
        if (src, dest) == (self.board, self.host):
            direction = "board->host"
        elif (src, dest) == (self.host, self.board):
            direction = "host->board"
        else:
            return
        offset = 14 + (packet[14] & 0xf) * 4
        if packet[23] == socket.IPPROTO_ICMP and len(packet) >= offset + 8:
            self.counts[f"{direction} ICMP type {packet[offset]}"] += 1
        if packet[23] == socket.IPPROTO_TCP and len(packet) >= offset + 20:
            flags = packet[offset + 13]
            length, = struct.unpack_from("!H", packet, 16)
            payload = max(0, length - (offset - 14) - (packet[offset + 12] >> 4) * 4)
            self.counts[f"{direction} TCP flags 0x{flags:02x}"] += 1
            self.counts[f"{direction} TCP payload bytes"] += payload
