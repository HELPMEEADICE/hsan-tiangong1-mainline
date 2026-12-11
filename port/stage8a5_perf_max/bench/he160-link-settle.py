"""Wait for the authorized AX211 connection to report full HE160 rates."""

from argparse import ArgumentParser
import json
from pathlib import Path
import re
from runpy import run_path
import subprocess
import sys
import time
from uuid import UUID


WLAN = "192.168.77.2"
ROUTER = "192.168.77.1"
HE_RATE = 2_402_000
WARMUP_SECONDS = 6.0
PARENT_TIMEOUT = 8.0
POLL_SECONDS = 0.2
PING = ("ping.exe", "-4", "-S", WLAN, "-n", "1", "-l", "1200", "-w", "300", ROUTER)
ECHO_REPLY = re.compile(rb"(?im)^.*\b192\.168\.77\.1:\s+[^\r\n]*\bTTL=")
RATE_MISS = "The HE160 rate check did not settle before the deadline"


class RateMiss(RuntimeError):
    """The authorized test link carried traffic but did not reach the required rates."""


def record(event, **fields):
    print(json.dumps({"event": event, **fields}, sort_keys=True), flush=True)


def settle(sampler_type, guid, ssid, bssid):
    start = time.monotonic()
    deadline = start + WARMUP_SECONDS
    sample = None
    attempts = replies = 0
    ready = False
    failure = RATE_MISS
    record("begin", guid=str(guid), ssid=ssid, bssid=bssid, deadline_seconds=WARMUP_SECONDS,
           required_kbps=HE_RATE, ping=list(PING))
    try:
        with sampler_type(guid) as sampler:
            while time.monotonic() < deadline:
                sample = sampler.sample()
                record("sample", attempt=attempts, elapsed_seconds=round(time.monotonic() - start, 3), link=sample)
                if (sample.get("connection_status") != 0 or sample.get("ssid") != ssid or
                        sample.get("bssid") != bssid or sample.get("association_phy") != 10):
                    failure = "The AX211 is no longer connected to the verified HE test BSSID"
                    break
                if (sample.get("association_rx_rate") == sample.get("association_tx_rate") == HE_RATE
                        and (attempts == 0 or replies) and time.monotonic() < deadline):
                    ready = True
                    failure = None
                    break
                remaining = deadline - time.monotonic()
                if remaining < 0.35:
                    break
                attempts += 1
                try:
                    ping = subprocess.run(PING, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                          timeout=min(1.0, remaining))
                    reply = ping.returncode == 0 and ECHO_REPLY.search(ping.stdout) is not None
                    replies += int(reply)
                    record("ping", attempt=attempts, echo_reply=reply, exit_code=ping.returncode,
                           output=ping.stdout.decode("utf-8", "backslashreplace"))
                except subprocess.TimeoutExpired as error:
                    record("ping", attempt=attempts, echo_reply=False, error="ping timed out",
                           output=(error.output or b"").decode("utf-8", "backslashreplace"))
                time.sleep(max(0, min(POLL_SECONDS, deadline - time.monotonic())))
    except (OSError, RuntimeError, ValueError) as error:
        failure = str(error)
        ready = False
    record("end", ready=ready, ping_attempts=attempts, echo_replies=replies, failure=failure, link=sample)
    return ready


def confirmed_rate_miss(output, ssid, bssid):
    try:
        final = json.loads(output.splitlines()[-1])
    except (IndexError, UnicodeError, ValueError):
        return False
    if not isinstance(final, dict) or not isinstance(final.get("link"), dict):
        return False
    link = final["link"]
    return (final.get("event") == "end" and final.get("ready") is False and
            final.get("failure") == RATE_MISS and isinstance(final.get("echo_replies"), int) and
            final["echo_replies"] > 0 and link.get("connection_status") == 0 and
            link.get("association_phy") == 10 and link.get("ssid") == ssid and
            link.get("bssid") == bssid and
            any(isinstance(link.get(name), int) and 0 < link[name] < HE_RATE
                for name in ("association_rx_rate", "association_tx_rate")))


def probe(save, report, guid, ssid, bssid):
    """Isolate potentially blocking Native Wi-Fi calls behind a process deadline."""
    command = (sys.executable, "-I", "-B", "-u", str(Path(__file__)), str(guid), ssid, bssid.decode("ascii"))
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=PARENT_TIMEOUT)
    except subprocess.TimeoutExpired as error:
        save(report, "HE160 AX211 link settle", (error.output or b"") + b"\nAX211 link settle process timed out\n")
        raise RuntimeError("HE160 link settle exceeded its process deadline") from error
    except OSError as error:
        save(report, "HE160 AX211 link settle", str(error).encode())
        raise
    save(report, "HE160 AX211 link settle", result.stdout)
    if result.returncode == 1 and confirmed_rate_miss(result.stdout, ssid, bssid.decode("ascii")):
        raise RateMiss("AX211 carried probe traffic below the required bidirectional 2402 Mb/s")
    if result.returncode:
        raise RuntimeError("HE160 link settle did not confirm bidirectional 2402 Mb/s")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("guid", type=UUID)
    parser.add_argument("ssid")
    parser.add_argument("bssid")
    args = parser.parse_args()
    if (not re.fullmatch(r"Tiangong1-[0-9a-f]{6}-5G-160(?:-r[123])?", args.ssid) or
            not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", args.bssid)):
        parser.error("Expected the temporary Stage 8a HE160 SSID and verified BSSID")
    implementation = Path(__file__).resolve().parents[3] / "port/stage6p_wifi_perf/bringup/ax211_link.py"
    return 0 if settle(run_path(str(implementation))["LinkSampler"], args.guid, args.ssid, args.bssid) else 1


if __name__ == "__main__":
    raise SystemExit(main())
