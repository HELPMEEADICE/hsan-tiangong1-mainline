"""Wired endpoint for parallel, independently verifiable 100 MiB TCP transfers."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import select
import socket
import sys

MIB = 1024 * 1024


def send_flow(sock, peer, source, ports):
    host, port = peer
    with sock:
        if host != source or port not in ports:
            raise RuntimeError(f'Unexpected peer {peer}')
        sock.settimeout(35)
        seed = sha256(str(port).encode('ascii')).digest()
        block = seed * (MIB // len(seed))
        digest = sha256()
        sent = 0
        try:
            for _ in range(2):
                request = sock.recv(1)
                while request == b'K':
                    sock.sendall(request)
                    request = sock.recv(1)
                if request != b'G':
                    break
                for _ in range(50):
                    sock.sendall(block)
                    digest.update(block)
                    sent += len(block)
            if sent == 100 * MIB:
                if sock.recv(1) != b'V':
                    raise RuntimeError(f'Peer {peer} did not verify the full transfer')
        except (ConnectionError, TimeoutError):
            pass
        return {'port': port, 'bytes': sent, 'sha256': digest.hexdigest()}


def echo(bind, source, port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, socket.socket() as tcp:
        udp.bind((bind, port))
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp.bind((bind, port))
        tcp.listen(1)
        print('READY', flush=True)
        with tcp.accept()[0] as client:
            if client.getpeername()[0] != source:
                raise RuntimeError('Unexpected TCP echo client')
            while True:
                ready, _, _ = select.select((udp, client), (), (), 35)
                if not ready:
                    return
                if udp in ready:
                    payload, peer = udp.recvfrom(256)
                    if peer[0] == source:
                        udp.sendto(payload, peer)
                if client in ready:
                    payload = client.recv(256)
                    if not payload:
                        return
                    client.sendall(payload)


def main():
    if sys.argv[1] == 'echo':
        echo(sys.argv[2], sys.argv[3], int(sys.argv[4]))
        return
    bind, source = sys.argv[1:3]
    server_port, *expected_ports = map(int, sys.argv[3:])
    ports = set(expected_ports)
    count = len(ports)
    with socket.socket() as listener, ThreadPoolExecutor(max_workers=count) as workers:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((bind, server_port))
        listener.listen(count)
        listener.settimeout(18)
        print('READY', flush=True)
        jobs = []
        for _ in ports:
            connection, peer = listener.accept()
            jobs.append(workers.submit(send_flow, connection, peer, source, ports))
        for job in jobs:
            print(json.dumps(job.result(), sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
