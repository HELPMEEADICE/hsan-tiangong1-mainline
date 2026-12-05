"""Query Npcap for a Windows adapter's monitor capability without changing its mode."""

import ctypes as ct
import os
from pathlib import Path
import sys
from uuid import UUID


def main():
    guid = str(UUID(sys.argv[1])).upper()
    adapter = fr'\Device\NPF_{{{guid}}}'.encode('ascii')
    dll_dir = Path(os.environ['SystemRoot']) / 'System32' / 'Npcap'
    with os.add_dll_directory(str(dll_dir)):
        pcap = ct.CDLL(str(dll_dir / 'wpcap.dll'))
        pcap.pcap_lib_version.restype = ct.c_char_p
        pcap.pcap_create.argtypes = (ct.c_char_p, ct.POINTER(ct.c_char))
        pcap.pcap_create.restype = ct.c_void_p
        pcap.pcap_can_set_rfmon.argtypes = (ct.c_void_p,)
        pcap.pcap_can_set_rfmon.restype = ct.c_int
        pcap.pcap_geterr.argtypes = (ct.c_void_p,)
        pcap.pcap_geterr.restype = ct.c_char_p
        pcap.pcap_close.argtypes = (ct.c_void_p,)
        pcap.pcap_close.restype = None
        err = ct.create_string_buffer(256)
        print(pcap.pcap_lib_version().decode(errors='replace'))
        print(adapter.decode())
        handle = pcap.pcap_create(adapter, err)
        if not handle:
            raise RuntimeError(err.value.decode(errors='replace'))
        try:
            result = pcap.pcap_can_set_rfmon(handle)
            print(f'pcap_can_set_rfmon={result}')
            if result < 0:
                print(pcap.pcap_geterr(handle).decode(errors='replace'))
        finally:
            pcap.pcap_close(handle)


if __name__ == '__main__':
    main()
