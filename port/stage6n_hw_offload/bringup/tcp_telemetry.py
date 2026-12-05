"""Add socket and Linux TCP_INFO diagnostics to the isolated TCP fixture."""

import ast
from contextlib import contextmanager
from inspect import getsource
from select import select
import socket
from struct import unpack_from
import sys
from time import monotonic
from unittest.mock import patch


if sys.platform == "win32":
    import ctypes
    from ctypes.wintypes import DWORD

    class WindowsTcpInfo(ctypes.Structure):
        # TCP_INFO_v1 in the Windows SDK mstcpip.h, including its v0 prefix.
        _fields_ = [
            ("state", DWORD), ("mss", DWORD), ("connection_ms", ctypes.c_uint64),
            ("timestamps_enabled", ctypes.c_ubyte), ("rtt_us", DWORD), ("min_rtt_us", DWORD),
            ("bytes_in_flight", DWORD), ("snd_cwnd_bytes", DWORD), ("snd_wnd_bytes", DWORD),
            ("rcv_wnd_bytes", DWORD), ("rcvbuf_current_bytes", DWORD),
            ("bytes_sent", ctypes.c_uint64), ("bytes_received", ctypes.c_uint64),
            ("bytes_reordered", DWORD), ("bytes_retrans", DWORD), ("fast_retrans", DWORD),
            ("dup_acks_in", DWORD), ("timeout_episodes", DWORD), ("syn_retrans", ctypes.c_ubyte),
            ("rwnd_limited_transitions", DWORD), ("rwnd_limited_ms", DWORD),
            ("rwnd_limited_bytes", ctypes.c_uint64),
            ("cwnd_limited_transitions", DWORD), ("cwnd_limited_ms", DWORD),
            ("cwnd_limited_bytes", ctypes.c_uint64),
            ("send_limited_transitions", DWORD), ("send_limited_ms", DWORD),
            ("send_limited_bytes", ctypes.c_uint64),
        ]

    winsock_ioctl = ctypes.WinDLL("Ws2_32.dll").WSAIoctl
    winsock_ioctl.argtypes = (ctypes.c_size_t, DWORD, ctypes.c_void_p, DWORD, ctypes.c_void_p,
                            DWORD, ctypes.POINTER(DWORD), ctypes.c_void_p, ctypes.c_void_p)
    winsock_ioctl.restype = ctypes.c_int


def windows_tcp_info(connection):
    # _WSAIORW(IOC_VENDOR, 39), a read-only Winsock query on this socket.
    sio_tcp_info = 0xD8000027
    fields = WindowsTcpInfo()
    returned = DWORD()
    for version in (1, 0):
        requested = DWORD(version)
        result = winsock_ioctl(connection.fileno(), sio_tcp_info, ctypes.byref(requested),
                               ctypes.sizeof(requested), ctypes.byref(fields), ctypes.sizeof(fields),
                               ctypes.byref(returned), None, None)
        if result == 0:
            return {name: getattr(fields, name) for name, kind in fields._fields_
                    if getattr(WindowsTcpInfo, name).offset + ctypes.sizeof(kind) <= returned.value}
    return {}


def tcp_info(connection):
    fields = {}
    for label, option in (("sndbuf_bytes", socket.SO_SNDBUF),
                          ("rcvbuf_bytes", socket.SO_RCVBUF)):
        try:
            fields[label] = connection.getsockopt(socket.SOL_SOCKET, option)
        except OSError:
            pass
    if sys.platform == "win32":
        fields.update(windows_tcp_info(connection))
        return fields
    if not sys.platform.startswith("linux") or not hasattr(socket, "TCP_INFO"):
        return fields

    try:
        raw = connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 236)
    except OSError:
        return fields
    if hasattr(socket, "TCP_CONGESTION"):
        try:
            algorithm = connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 32)
            fields["congestion_control"] = algorithm.rstrip(b"\x00").decode("ascii")
        except (OSError, UnicodeDecodeError):
            pass

    # Linux include/uapi/linux/tcp.h appends fields. Shorter kernels return a prefix.
    layout = {
        "snd_mss": ("I", 16), "rcv_mss": ("I", 20),
        "unacked": ("I", 24), "lost": ("I", 32), "retrans": ("I", 36),
        "rtt_us": ("I", 68), "snd_cwnd": ("I", 80), "total_retrans": ("I", 100),
        "pacing_bytes_per_sec": ("Q", 104),
        "bytes_acked": ("Q", 120), "bytes_received": ("Q", 128),
        "segs_out": ("I", 136), "segs_in": ("I", 140),
        "notsent_bytes": ("I", 144), "min_rtt_us": ("I", 148),
        "data_segs_in": ("I", 152), "data_segs_out": ("I", 156),
        "delivery_bytes_per_sec": ("Q", 160), "busy_time_us": ("Q", 168),
        "rwnd_limited_us": ("Q", 176), "sndbuf_limited_us": ("Q", 184),
        "delivered": ("I", 192), "bytes_sent": ("Q", 200), "bytes_retrans": ("Q", 208),
        "dsack_dups": ("I", 216), "reord_seen": ("I", 220), "rcv_ooopack": ("I", 224),
        "snd_wnd_bytes": ("I", 228), "rcv_wnd_bytes": ("I", 232),
    }
    for label, (kind, offset) in layout.items():
        size = 8 if kind == "Q" else 4
        if offset + size <= len(raw):
            fields[label] = unpack_from("=" + kind, raw, offset)[0]
    if len(raw) >= 8:
        app_limited_bit = 1 if sys.byteorder == "little" else 0x80
        fields["delivery_app_limited"] = bool(raw[7] & app_limited_bit)
    return fields


@contextmanager
def capture_tcp_info(tcp, routed):
    original_peer_command = routed.peer_command
    original_windows_send = tcp.windows_send
    original_read_ack = tcp.read_ack
    telemetry = getsource(tcp_info)

    def peer_command(length):
        source = routed.PEER_SCRIPT
        definitions = [node for node in ast.parse(source).body
                       if isinstance(node, ast.FunctionDef) and node.name == "tcp_info"]
        if len(definitions) != 1:
            raise RuntimeError("Cannot locate the isolated Linux fixture's TCP_INFO reader")
        reader = definitions[0]
        lines = source.splitlines(keepends=True)
        lines[reader.lineno - 1:reader.end_lineno] = [telemetry]
        source = "".join(lines)
        compile(source, "stage6n-tcp-wired-peer", "exec")
        with patch.object(routed, "PEER_SCRIPT", source):
            return original_peer_command(length)

    def windows_send(connection, payload, progress):
        def read_ack(ack_connection):
            deadline = monotonic() + tcp.ACK_TIMEOUT
            while True:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise TimeoutError("The TCP payload acknowledgment timed out")
                readable, _, _ = select((ack_connection,), (), (), min(0.5, remaining))
                if readable:
                    original_read_ack(ack_connection)
                    progress.emit("transport-complete")
                    return
                progress.emit("transport-checkpoint")

        # Windows can queue the whole payload before most bytes reach the wire.
        with patch.object(tcp, "read_ack", read_ack):
            return original_windows_send(connection, payload, progress)

    with (patch.object(tcp, "tcp_info", tcp_info),
          patch.object(tcp, "windows_send", windows_send),
          patch.object(routed, "peer_command", peer_command)):
        yield
