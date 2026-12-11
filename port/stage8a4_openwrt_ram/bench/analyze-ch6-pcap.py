#!/usr/bin/env python3
"""Read a Stage 8a-3 tcpdump radiotap pcap and print probe metadata as CSV.

Optional WPA2-PSK/CCMP verification uses Python cryptography. The passphrase,
derived keys and decrypted payload stay in memory. Start the capture before
association and use the exact SSID and client MAC from the probe.
"""

import argparse
import csv
import hashlib
import hmac
import struct
import sys
from collections import Counter


PCAP_FORMATS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1000),
    b"\xa1\xb2\xc3\xd4": (">", 1000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),
    b"\xa1\xb2\x3c\x4d": (">", 1),
}
LLC_SNAP = b"\xaa\xaa\x03\x00\x00\x00"
MGMT = {0: "assoc-request", 1: "assoc-response", 2: "reassoc-request",
        3: "reassoc-response", 10: "disassoc", 11: "auth", 12: "deauth", 13: "action"}


def mac_address(value):
    try:
        octets = bytes.fromhex(value.replace(":", "").replace("-", ""))
    except ValueError:
        octets = b""
    if len(octets) != 6:
        raise argparse.ArgumentTypeError("expected a six-byte MAC address")
    return octets


def le16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def be16(data, offset):
    return struct.unpack_from("!H", data, offset)[0]


def pcap_packets(path):
    with open(path, "rb") as capture:
        header = capture.read(24)
        if len(header) != 24 or header[:4] not in PCAP_FORMATS:
            raise ValueError("expected classic tcpdump pcap, with a radiotap link header")
        endian, subsec_ns = PCAP_FORMATS[header[:4]]
        _, major, minor, _, _, snaplen, linktype = struct.unpack(endian + "4sHHIIII", header)
        if (major, minor) != (2, 4) or linktype & 0xffff != 127:
            raise ValueError("expected pcap v2.4 and DLT_IEEE802_11_RADIO (127)")
        number = 0
        while packet_header := capture.read(16):
            if len(packet_header) != 16:
                raise ValueError("incomplete pcap packet header")
            seconds, subsec, captured, original = struct.unpack(endian + "IIII", packet_header)
            if captured > min(snaplen, 16 * 1024 * 1024) or captured > original:
                raise ValueError("invalid pcap packet length")
            packet = capture.read(captured)
            if len(packet) != captured:
                raise ValueError("incomplete pcap packet")
            number += 1
            yield number, seconds * 10**9 + subsec * subsec_ns, captured < original, packet


def radiotap(packet):
    if len(packet) < 8 or packet[0] != 0:
        raise ValueError("invalid radiotap header")
    length = le16(packet, 2)
    if not 8 <= length <= len(packet):
        raise ValueError("invalid radiotap length")
    present = struct.unpack_from("<I", packet, 4)[0]
    word = present
    offset = 8
    while word & 0x80000000:
        if offset + 4 > length:
            raise ValueError("incomplete radiotap presence bitmap")
        word = struct.unpack_from("<I", packet, offset)[0]
        offset += 4
    tsft = None
    if present & 1:
        offset = (offset + 7) & ~7
        if offset + 8 > length:
            raise ValueError("incomplete radiotap TSFT")
        tsft = struct.unpack_from("<Q", packet, offset)[0]
        offset += 8
    flags = 0
    if present & 2:
        if offset == length:
            raise ValueError("incomplete radiotap flags")
        flags = packet[offset]
        offset += 1
    if present & 4:
        offset += 1
    frequency = None
    if present & 8:
        offset = (offset + 1) & ~1
        if offset + 4 > length:
            raise ValueError("incomplete radiotap channel")
        frequency = le16(packet, offset)
    end = len(packet) - 4 if flags & 0x10 else len(packet)
    return tsft, flags, frequency, packet[length:end]


def internet_checksum_ok(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(word for word, in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return total == 0xffff


def network_metadata(body):
    if len(body) < 8 or body[:6] != LLC_SNAP:
        return "non-SNAP"
    ethertype = be16(body, 6)
    payload = body[8:]
    if ethertype == 0x0806 and len(payload) >= 8:
        return f"ARP op={be16(payload, 6)}"
    if ethertype == 0x86dd:
        return "IPv6"
    if ethertype != 0x0800 or len(payload) < 20 or payload[0] >> 4 != 4:
        return f"EtherType=0x{ethertype:04x}"
    header_length = (payload[0] & 15) * 4
    length = be16(payload, 2)
    if not 20 <= header_length <= length <= len(payload):
        return "IPv4 invalid length"
    ip_check = "valid" if internet_checksum_ok(payload[:header_length]) else "invalid"
    transport = payload[header_length:length]
    if be16(payload, 6) & 0x3fff:
        return f"IPv4 fragment ip-checksum={ip_check}"
    protocol = payload[9]
    if protocol == 1 and len(transport) >= 8:
        valid = internet_checksum_ok(transport)
        return f"ICMPv4 type={transport[0]} ip-checksum={ip_check} checksum-ok={valid}"
    if protocol in (6, 17) and len(transport) >= (20 if protocol == 6 else 8):
        ports = f"{be16(transport, 0)}>{be16(transport, 2)}"
        if protocol == 17:
            return f"UDP {ports} ip-checksum={ip_check}"
        pseudoheader = payload[12:20] + struct.pack("!BBH", 0, protocol, len(transport))
        valid = internet_checksum_ok(pseudoheader + transport)
        return f"TCP {ports} flags=0x{transport[13]:02x} ip-checksum={ip_check} checksum-ok={valid}"
    return f"IPv4 protocol={protocol} ip-checksum={ip_check}"


class PairwiseKey:
    def __init__(self, ap, client, pmk):
        self.addresses = b"".join(sorted((ap, client)))
        self.pmk = pmk
        self.reset()

    def reset(self):
        self.m1 = None
        self.m2 = None
        self.m3 = None
        self.completed = None
        self.tk = None

    @staticmethod
    def valid_mic(kck, eapol):
        masked = eapol[:81] + bytes(16) + eapol[97:]
        return hmac.compare_digest(hmac.digest(kck, masked, "sha1")[:16], eapol[81:97])

    def observe(self, direction, eapol):
        if len(eapol) < 99 or eapol[1] != 3 or eapol[4] != 2:
            return "EAPOL", False
        length = 4 + be16(eapol, 2)
        if not 99 <= length <= len(eapol) or 99 + be16(eapol, 97) != length:
            return "EAPOL invalid length", False
        eapol = eapol[:length]
        info = be16(eapol, 5)
        if not info & 8 or info & 0x0c00:
            return "EAPOL other key", False
        replay = int.from_bytes(eapol[9:17], "big")
        nonce = eapol[17:49]
        ack = bool(info & 0x80)
        mic = bool(info & 0x100)
        secure = bool(info & 0x200)
        if direction == "down" and ack and not mic:
            if self.m1 != (replay, nonce):
                self.m1 = replay, nonce
                self.m2 = self.m3 = None
            return "EAPOL M1", False
        if direction == "up" and not ack and mic and not secure:
            if self.pmk is None or info & 7 != 2 or not self.m1 or self.m1[0] != replay:
                return "EAPOL M2", False
            seed = self.addresses + b"".join(sorted((self.m1[1], nonce)))
            label = b"Pairwise key expansion\0" + seed
            ptk = b"".join(hmac.digest(self.pmk, label + bytes([n]), "sha1") for n in range(3))
            if self.valid_mic(ptk[:16], eapol):
                self.m2 = ptk[:16], ptk[32:48]
                return "EAPOL M2 MIC valid", False
            return "EAPOL M2 MIC invalid", False
        if direction == "down" and ack and mic and info & 0x40:
            if info & 7 == 2 and self.m1 and self.m2 and self.m1[1] == nonce and replay > self.m1[0]:
                if self.valid_mic(self.m2[0], eapol):
                    self.m3 = replay
                    return "EAPOL M3 MIC valid", False
                return "EAPOL M3 MIC invalid", False
            return "EAPOL M3", False
        if direction == "up" and not ack and mic and secure:
            epoch = self.m1, replay
            if self.pmk is None:
                switched = self.completed != epoch
                self.completed = epoch
                return "EAPOL M4", switched
            if info & 7 == 2 and self.m2 and replay == self.m3:
                if self.valid_mic(self.m2[0], eapol):
                    switched = self.completed != epoch
                    self.completed = epoch
                    self.tk = self.m2[1]
                    return "EAPOL M4 MIC valid", switched
                return "EAPOL M4 MIC invalid", False
            return "EAPOL M4, handshake incomplete", False
        return "EAPOL other key", False


def verify_ccmp(cipher, invalid_tag, frame, fc, tid, pn, body, amsdu, alternate_ap):
    # Infrastructure data uses three addresses. Retry, PM, more-data, sequence
    # number and most subtype bits are masked from authenticated frame control.
    masked_fc = (fc & ~0x3870) | 0x4000
    aad = struct.pack("<H", masked_fc & (~0x8000 if tid is not None else 0xffff))
    aad += frame[4:22] + bytes([frame[22] & 15, 0])
    priority = tid or 0
    transmitter = frame[10:16]
    aad_variants = [aad if tid is None else aad + bytes([tid, 0])]
    if amsdu:
        aad_variants.append(aad + bytes([tid | 0x80, 0]))
    nonce_pn = pn.to_bytes(6, "big")
    for masked_aad in aad_variants:
        try:
            nonce = bytes([priority]) + transmitter + nonce_pn
            plaintext = cipher.decrypt(nonce, body[8:], masked_aad)
            return "valid", "A-MSDU" if amsdu else network_metadata(plaintext)
        except invalid_tag:
            continue
    if alternate_ap:
        for address in (transmitter, alternate_ap):
            for alternate_priority in range(8):
                if address == transmitter and alternate_priority == priority:
                    continue
                nonce = bytes([alternate_priority]) + address + nonce_pn
                try:
                    plaintext = cipher.decrypt(nonce, body[8:], aad_variants[0])
                except invalid_tag:
                    continue
                metadata = "A-MSDU" if amsdu else network_metadata(plaintext)
                return ("alternate-nonce-match",
                        f"nonce-priority={alternate_priority} nonce-addr2={address.hex(':')} {metadata}")
    return "invalid", ""


def direction_of(ra, ta, ap, client, allow_group=False):
    if ta == ap and ra == client:
        return "down"
    if ta == client and ra == ap:
        return "up"
    if ta == ap and ra[0] & 1 and allow_group:
        return "group-down"
    return ""


def analyze(args, pmk, aesccm, invalid_tag):
    keys = PairwiseKey(args.ap, args.client, pmk)
    rows = []
    totals = Counter()
    high_pn = {}
    used_pn = {}
    previous = None
    epoch = 0
    alternate_ap = args.ap[:-1] + bytes([args.ap[-1] ^ 1]) if args.diagnose_ccmp_nonce else None
    alternate_checks = 0
    for number, time_ns, truncated, packet in pcap_packets(args.pcap):
        totals["pcap_packets"] += 1
        last_frame, previous = previous, None
        try:
            tsft, flags, freq, frame = radiotap(packet)
        except ValueError:
            totals["malformed_radiotap"] += 1
            continue
        if freq is not None and freq != 2437:
            totals["other_frequency"] += 1
            continue
        if truncated or flags & 0x40 or len(frame) < 10:
            totals["truncated_bad_fcs_or_short"] += 1
            continue
        fc = le16(frame, 0)
        if fc & 3:
            continue
        frame_type = (fc >> 2) & 3
        subtype = (fc >> 4) & 15
        ra = frame[4:10]
        ta = frame[10:16]
        timestamp = f"{time_ns // 10**9}.{time_ns % 10**9:09d}"
        if frame_type == 1:
            if subtype == 13 and last_frame:
                previous_ta, previous_ns, previous_tsft, row = last_frame
                if row and ra == previous_ta:
                    use_tsft = tsft is not None and previous_tsft is not None
                    delta = tsft - previous_tsft if use_tsft else (time_ns - previous_ns) / 1000
                    if 0 <= delta <= args.ack_window_us:
                        clock = "tsft" if use_tsft else "pcap"
                        row[13] = f"short-ACK-candidate frame={number} delta_us={delta:g} clock={clock}"
                        totals["short_ack_candidates"] += 1
            if subtype == 9 and len(frame) >= 20:
                direction = direction_of(ra, ta, args.ap, args.client)
                if direction:
                    control = le16(frame, 16)
                    tid = control >> 12 if not control & 2 else "multi"
                    message = f"BA control=0x{control:04x}"
                    if control & 6 == 4 and len(frame) >= 28:
                        bitmap = int.from_bytes(frame[20:28], "little")
                        message += f" start={le16(frame, 18) >> 4} bitmap=0x{bitmap:016x}"
                    rows.append([number, timestamp, epoch, direction, "block-ack", tid,
                                 "", "", "", "", "", "", "", "", message,
                                 freq, ra.hex(":"), ta.hex(":"), ""])
                    totals["block_ack_frames"] += 1
            continue
        if frame_type not in (0, 2) or len(frame) < 24:
            continue
        if not ra[0] & 1:
            previous = ta, time_ns, tsft, None
        direction = direction_of(ra, ta, args.ap, args.client, frame_type == 2)
        ds = (fc >> 8) & 3
        if not direction or (frame_type == 2 and ds != (1 if direction == "up" else 2)):
            continue
        retry = bool(fc & 0x800)
        protected = bool(fc & 0x4000)
        seq, frag = divmod(le16(frame, 22), 16)
        kind = "data"
        tid = key_id = pn = ""
        packet_metadata = pn_note = crypto = ""
        ack_eligible = direction != "group-down"
        if frame_type == 0:
            kind = MGMT.get(subtype, f"mgmt-{subtype}")
            associated = subtype in (1, 3) and len(frame) >= 28 and le16(frame, 26) == 0
            if not retry and (subtype in (10, 12) or associated):
                keys.reset()
                high_pn.clear()
                used_pn.clear()
                epoch += 1
        else:
            header_length = 24
            amsdu = False
            if subtype & 8:
                if len(frame) < 26:
                    continue
                kind = "qos-data"
                qos = frame[24]
                tid = qos & 15
                amsdu = bool(qos & 0x80)
                ack_eligible &= not qos & 0x60
                header_length += 6 if fc & 0x8000 else 2
            if flags & 0x20:
                header_length = (header_length + 3) & ~3
            body = frame[header_length:]
            if subtype & 4:
                kind = "qos-null" if subtype & 8 else "null"
            elif not protected and body.startswith(LLC_SNAP + b"\x88\x8e"):
                kind = "eapol"
                packet_metadata, switched = keys.observe(direction, body[8:])
                if switched:
                    high_pn.clear()
                    used_pn.clear()
                    epoch += 1
            elif not protected:
                packet_metadata = network_metadata(body)
            elif len(body) >= 16 and body[2] == 0 and body[3] & 0x3f == 0x20:
                key_id = body[3] >> 6
                pn = int.from_bytes(body[:2] + body[4:8], "little")
                # Non-QoS and TID 0 use the same priority in the CCMP nonce.
                lane = direction, key_id, tid or 0
                identity = seq, frag, tid
                seen = used_pn.get((lane, pn))
                if seen and seen != identity:
                    pn_note = "same-PN-different-frame"
                elif seen:
                    pn_note = "repeat-PN"
                elif pn <= high_pn.get(lane, -1):
                    pn_note = "older-PN-retry" if retry else "PN-regression-candidate"
                high_pn[lane] = max(pn, high_pn.get(lane, -1))
                used_pn[lane, pn] = identity
                if pn_note:
                    totals[pn_note] += 1
                if aesccm and keys.tk and direction != "group-down" and key_id == 0:
                    diagnostic_ap = alternate_ap if direction == "down" and alternate_checks < 16 else None
                    crypto, packet_metadata = verify_ccmp(aesccm(keys.tk, tag_length=8), invalid_tag,
                                                           frame, fc, tid if tid != "" else None,
                                                           pn, body, amsdu, diagnostic_ap)
                    if diagnostic_ap and crypto != "valid":
                        alternate_checks += 1
                    totals[f"ccmp_mic_{crypto}"] += 1
                elif aesccm:
                    crypto = "group-or-other-key" if direction == "group-down" or key_id else "no-verified-PTK"
            elif protected:
                crypto = "no-complete-CCMP-header"
        row = [number, timestamp, epoch, direction, kind, tid, seq, frag, int(retry),
               int(protected), key_id, pn, pn_note, "", f"{crypto} {packet_metadata}".strip(),
               freq, ra.hex(":"), ta.hex(":"), frame[16:22].hex(":")]
        rows.append(row)
        totals[f"{direction}_{kind}"] += 1
        if retry:
            totals[f"{direction}_retry"] += 1
        if ack_eligible:
            previous = ta, time_ns, tsft, row
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["frame", "epoch_seconds", "association_epoch", "direction", "kind", "tid",
                     "sequence", "fragment", "retry", "protected", "key_id", "ccmp_pn",
                     "pn_observation", "ack_observation", "verification_and_packet_metadata",
                     "capture_frequency_mhz", "ra", "ta", "addr3"])
    writer.writerows(rows)
    print("Capture summary:", dict(sorted(totals.items())), file=sys.stderr)
    print("Short ACK candidates use the immediately preceding captured transmitter and timing. "
          "ACK has only RA, and a missing ACK is inconclusive.", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", help="classic tcpdump pcap with radiotap, full snaplen and CH6")
    parser.add_argument("--ap", type=mac_address, default="ae:8a:60:4b:25:e9")
    parser.add_argument("--client", type=mac_address, default="70:1a:b8:e7:15:3a")
    parser.add_argument("--ack-window-us", type=int, default=2000)
    parser.add_argument("--ssid", help="exact temporary WPA2-PSK probe SSID")
    parser.add_argument("--passphrase-stdin", action="store_true", help="read a passphrase line from stdin")
    parser.add_argument("--diagnose-ccmp-nonce", action="store_true",
                        help="test alternate nonce priority and the other fixed AP MAC for up to 16 failed downlink frames")
    args = parser.parse_args()
    if args.passphrase_stdin != bool(args.ssid):
        parser.error("use --ssid and --passphrase-stdin together")
    if args.diagnose_ccmp_nonce and not args.passphrase_stdin:
        parser.error("--diagnose-ccmp-nonce requires WPA2 verification")
    if args.ack_window_us <= 0:
        parser.error("ACK window must be positive")
    pmk = aesccm = invalid_tag = None
    if args.passphrase_stdin:
        try:
            from cryptography.exceptions import InvalidTag as invalid_tag
            from cryptography.hazmat.primitives.ciphers.aead import AESCCM as aesccm
        except ImportError:
            parser.error("optional CCMP verification requires Python cryptography")
        passphrase = sys.stdin.buffer.readline().rstrip(b"\r\n")
        ssid = args.ssid.encode("utf-8")
        if not 8 <= len(passphrase) <= 63 or not 1 <= len(ssid) <= 32:
            parser.error("expected an 8–63 byte passphrase and a 1–32 byte SSID")
        pmk = hashlib.pbkdf2_hmac("sha1", passphrase, ssid, 4096, 32)
        del passphrase
    try:
        analyze(args, pmk, aesccm, invalid_tag)
    except (ValueError, OSError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
