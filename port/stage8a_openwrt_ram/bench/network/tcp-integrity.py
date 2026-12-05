"""Hash exactly 100 MiB at each end in both directions over one TCP flow."""

import argparse
from hashlib import sha256
import json
from secrets import token_bytes
import socket


SIZE = 100 * 1024 * 1024
BLOCK = 256 * 1024


def sender(connection):
    digest = sha256()
    for _ in range(SIZE // BLOCK):
        data = token_bytes(BLOCK)
        connection.sendall(data)
        digest.update(data)
    return {"bytes": SIZE, "sha256": digest.hexdigest()}


def receiver(connection):
    digest = sha256()
    remaining = SIZE
    while remaining:
        data = connection.recv(min(BLOCK, remaining))
        if not data:
            raise RuntimeError(f"TCP closed with {remaining} bytes remaining")
        digest.update(data)
        remaining -= len(data)
    return {"bytes": SIZE, "sha256": digest.hexdigest()}


def exchange(connection, wired):
    connection.settimeout(20)
    if wired:
        up = receiver(connection)
        down = sender(connection)
    else:
        up = sender(connection)
        down = receiver(connection)
    connection.shutdown(socket.SHUT_WR)
    if connection.recv(1):
        raise RuntimeError("TCP delivered extra bytes after the test payload")
    return {"wlan_to_wired": up, "wired_to_wlan": down}


def server(address, peer, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((address, port))
        listener.listen(1)
        listener.settimeout(25)
        print("STAGE8A_INTEGRITY_READY", flush=True)
        connection, source = listener.accept()
        with connection:
            if source[0] != peer:
                raise RuntimeError(f"Unexpected TCP peer {source}")
            return exchange(connection, wired=True)


def client(address, peer, port):
    with socket.create_connection((peer, port), timeout=15, source_address=(address, 0)) as connection:
        return exchange(connection, wired=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("server", "client"))
    parser.add_argument("address")
    parser.add_argument("peer")
    parser.add_argument("port", type=int)
    args = parser.parse_args()
    transfer = server if args.role == "server" else client
    print(json.dumps(transfer(args.address, args.peer, args.port), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
