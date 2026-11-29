"""Pack the factory HBMB 600 RF INI into the TG1 WCPU customization layout."""
import argparse
from pathlib import Path
import re
import struct


SIZE = 5336
PLAIN_SECTIONS = ("PUBLIC_WIFI_INI", "DEVICE_WIFI_INI")
POWER_SECTIONS = ("HOST_WIFI_POWER_COMM", "HOST_WIFI_PWR_LIMIT_99")
TAIL_SECTIONS = ("DEVICE_WIFI_DTS", "INI_MAGIC_NUM")
NEEDED = set(PLAIN_SECTIONS + POWER_SECTIONS + TAIL_SECTIONS)


def read_sections(path):
    sections = {}
    section = None
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = re.split(r"[#;]", line, maxsplit=1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            if section in NEEDED:
                if section in sections:
                    raise ValueError(f"{path}:{number}: repeated section {section}")
                sections[section] = []
            continue
        if section not in NEEDED:
            continue
        key, sep, value = line.partition("=")
        if not sep:
            raise ValueError(f"{path}:{number}: expected key=value")
        key = key.strip()
        fields = [item.strip() for item in value.split(",")]
        # The HBMB factory INI has a trailing dot in this one hexadecimal zero.
        if key == "smartant_5g_ant_comb1":
            fields = [item.removesuffix(".") for item in fields]
        *values, width = (int(item, 0) for item in fields)
        if not values or width not in {1, 2, 4, 8}:
            raise ValueError(f"{path}:{number}: invalid {key} field width")
        sections[section].append((values, width))
    if any(not sections.get(name) for name in NEEDED):
        raise ValueError("Factory RF INI is missing a WCPU customization section")
    return sections


def align_word(data):
    data.extend(bytes(-len(data) % 4))


def append_section(data, records, previous_width=4, band=None):
    for values, width in records:
        if width != previous_width:
            align_word(data)
            previous_width = width
        if band is not None:
            if len(values) != 3:
                raise ValueError("Each power record requires a value for each of three bands")
            values = (values[band],)
        for value in values:
            data.extend((value % (1 << (8 * width))).to_bytes(width, "little"))
    return previous_width


def pack(path):
    sections = read_sections(path)
    data = bytearray()
    for name in PLAIN_SECTIONS:
        append_section(data, sections[name])
        align_word(data)
    power = bytearray()
    width = 4
    for name in POWER_SECTIONS:
        for band in range(3):
            width = append_section(power, sections[name], width, band)
    align_word(power)
    data.extend(power)
    for name in TAIL_SECTIONS:
        append_section(data, sections[name])
        align_word(data)
    if len(data) != SIZE or data[-4:] != struct.pack("<I", 0xDEADBEEF):
        raise ValueError(f"Invalid TG1 customization size or magic ({len(data)} bytes)")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ini", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.write_bytes(pack(args.ini))


if __name__ == "__main__":
    main()
