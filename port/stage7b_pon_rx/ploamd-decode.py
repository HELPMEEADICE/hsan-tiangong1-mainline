"""Decode an offline GPON PLOAMd broadcast supplied as hexadecimal octets."""

import argparse
import json


def crc8(data):
    """ITU-T G.984.3 (2014) Amd.1 §9.1.4, MSB first, init/xorout zero."""
    remainder = 0
    for octet in data:
        remainder ^= octet
        for _ in range(8):
            polynomial = 0x07 if remainder & 0x80 else 0
            remainder = ((remainder << 1) ^ polynomial) & 0xFF
    return remainder


def decode(frame, *, mac_record=False):
    length = 12 if mac_record else 13
    if len(frame) != length:
        raise ValueError(f"expected {length} octets, received {len(frame)}")
    if frame[0] != 0xFF:
        raise ValueError("broadcast destination 0xff required")

    result = {
        "format": "mac-record" if mac_record else "wire-ploamd",
        "raw": frame.hex(" "),
        "onu_id": "0xff",
        "message_id": f"0x{frame[1]:02x}",
        "message_data": frame[2:12].hex(" "),
        "crc8": "unavailable" if mac_record else "valid",
    }
    if not mac_record:
        expected = crc8(frame[:12])
        if frame[12] != expected:
            raise ValueError(f"invalid CRC-8 (received 0x{frame[12]:02x}, expected 0x{expected:02x})")
        result["crc8_received"] = f"0x{frame[12]:02x}"

    # G.984.3 (2014) Amd.1 §9.2.3.1. Field units follow the wire definition.
    if frame[1] == 0x01:
        flags = frame[9]
        result["message"] = "Upstream_Overhead"
        result["fields"] = {
            "guard_bits": frame[2],
            "type1_preamble_bits": frame[3],
            "type2_preamble_bits": frame[4],
            "type3_preamble_pattern": f"0x{frame[5]:02x}",
            "delimiter": frame[6:9].hex(" "),
            "reserved_flag_bits": flags >> 6,
            "preassigned_delay_enabled": bool(flags & 0x20),
            "sn_mask_flag": bool(flags & 0x10),
            "extra_sn_transmissions": (flags >> 2) & 0x03,
            "power_mode": flags & 0x03,
            "preassigned_delay_32byte_units": int.from_bytes(frame[10:12], "big"),
        }
    return result


def self_check():
    # ITU-T G.984.3 (2014) Amd.1 Annex A.7.1 downstream CRC example.
    reference = bytes.fromhex("01 08 03 00 10 00 00 00 00 00 00 00 2a")
    if crc8(reference[:12]) != reference[12]:
        raise RuntimeError("ITU-T CRC example mismatch")
    print("PASS ITU-T Annex A.7.1 downstream CRC-8 0x2a")

    # Synthetic broadcast, with the Annex A.6.3 example overhead pattern.
    wire = bytes.fromhex("ff 01 20 08 08 aa ab 59 83 21 01 23 e7")
    expected_fields = {
        "guard_bits": 32,
        "type1_preamble_bits": 8,
        "type2_preamble_bits": 8,
        "type3_preamble_pattern": "0xaa",
        "delimiter": "ab 59 83",
        "reserved_flag_bits": 0,
        "preassigned_delay_enabled": True,
        "sn_mask_flag": False,
        "extra_sn_transmissions": 0,
        "power_mode": 1,
        "preassigned_delay_32byte_units": 291,
    }
    full = decode(wire)
    if full["crc8_received"] != "0xe7" or full["fields"] != expected_fields:
        raise RuntimeError("synthetic Upstream_Overhead decode mismatch")
    print("PASS synthetic 13-octet broadcast CRC and Upstream_Overhead fields")

    stripped = decode(wire[:12], mac_record=True)
    if (stripped["crc8"] != "unavailable" or "crc8_received" in stripped
            or stripped["raw"] != wire[:12].hex(" ") or stripped["fields"] != expected_fields):
        raise RuntimeError("12-octet MAC record mismatch")
    print("PASS synthetic 12-octet MAC record retains bytes with CRC unavailable")

    for frame, mode, reason in (
        (wire[:-1] + b"\xe6", False, "invalid CRC-8"),
        (wire[:12], False, "expected 13 octets"),
        (wire, True, "expected 12 octets"),
        (reference, False, "broadcast destination"),
    ):
        try:
            decode(frame, mac_record=mode)
        except ValueError as error:
            if reason not in str(error):
                raise
        else:
            raise RuntimeError(f"case unexpectedly accepted ({reason})")
        print(f"PASS rejected input ({reason})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("octets", nargs="?", help="hex octets in wire order, quoted if spaced")
    parser.add_argument("--mac-record", action="store_true", help="decode a 12-octet MAC record without CRC")
    parser.add_argument("--self-check", action="store_true", help="run offline reference and synthetic checks")
    args = parser.parse_args()
    if args.self_check:
        if args.octets or args.mac_record:
            parser.error("--self-check takes no input record")
        self_check()
        return
    if args.octets is None:
        parser.error("supply a record or use --self-check")
    try:
        result = decode(bytes.fromhex(args.octets), mac_record=args.mac_record)
    except ValueError as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
