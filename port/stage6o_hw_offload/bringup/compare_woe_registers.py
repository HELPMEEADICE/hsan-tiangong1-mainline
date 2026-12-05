"""Compare watchdog-gated static WOE register readbacks in board UART logs."""

import argparse
import csv
from pathlib import Path
import re
import sys


PHASES = ("after-add", "before-remove", "after-remove")
PHASE = re.compile(r"^\[\d{2}:\d{2}:\d{2} Static WOE hardware state ([a-z-]+)\]$")
WORD = re.compile(r"^([a-f0-9]{8}) ([a-f0-9]{8})$")
WATCHDOG = re.compile(r"^dw_wdt CR=0x00000001 TORR=0x0000000f timeleft=(\d+),(\d+)$")


def read_phases(path):
    samples = {}
    phase = None
    for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if match := PHASE.fullmatch(line):
            name, = match.groups()
            if phase is not None or name not in PHASES or name in samples:
                raise ValueError(f"{path}:{lineno} unexpected register snapshot {name}")
            phase = name
            samples[phase] = {}
            transactions = 0
            watchdog_ok = False
        if phase is None:
            continue
        if match := WATCHDOG.fullmatch(line):
            before, after = map(int, match.groups())
            watchdog_ok = after >= max(40, before)
        if line.startswith("HBMB_STAGE2_STATUS:"):
            if line != "HBMB_STAGE2_STATUS:0" or not watchdog_ok:
                raise ValueError(f"{path}:{lineno} failed register transaction")
            transactions += 1
            watchdog_ok = False
            if transactions == 5:
                phase = None
        if match := WORD.fullmatch(line):
            address, value = match.groups()
            if not watchdog_ok or address in samples[phase]:
                raise ValueError(f"{path}:{lineno} unguarded or repeated register readback")
            samples[phase][address] = (value, lineno)
    if phase is not None or tuple(samples) != PHASES or any(len(rows) != 50 for rows in samples.values()):
        raise ValueError(f"{path} does not contain three complete static WOE snapshots")
    return samples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", nargs="+", type=Path)
    args = parser.parse_args()
    if len(args.logs) < 2:
        parser.error("provide the baseline and at least one comparison log")
    names = [f"{path.parent.name}/{path.name}" for path in args.logs]
    if len(set(names)) != len(names):
        parser.error("provide distinct logs")

    samples = [read_phases(path) for path in args.logs]
    writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    writer.writerow(["phase", "address", *[column for name in names for column in (name, name + " line")],
                     "first-to-last"])
    for phase in PHASES:
        rows = [log[phase] for log in samples]
        if any(rows[0].keys() != row.keys() for row in rows[1:]):
            raise ValueError(f"Readback addresses differ for {phase}")
        for address in rows[0]:
            entries = [row[address] for row in rows]
            writer.writerow([phase, f"0x{address}", *[field for entry in entries for field in entry],
                             "same" if entries[0][0] == entries[-1][0] else "changed"])


if __name__ == "__main__":
    main()
