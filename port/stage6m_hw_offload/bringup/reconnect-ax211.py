"""Disconnect and rejoin the active Stage 6m AX211 profile on the same AP."""

import re
import subprocess
import time
from uuid import UUID


SSID = b"Tiangong1-Mainline-5G-80"
STA_RE = rb"(?:[a-f0-9]{2}:){5}[a-f0-9]{2}"
DHCP_ACK = rb"(?m)^udhcpd: sending ACK to 192\.168\.77\.2\r?$"


def station_fields(output, guid=None):
    interfaces = []
    for block in re.split(rb"(?mi)^(?=[ \t]*Name[ \t]*:)", output):
        fields = {key.strip().lower(): value.strip() for key, value in
                  re.findall(rb"(?m)^[ \t]*([^:\r\n]+):[ \t]*([^\r\n]*)", block)}
        if b"ax211" not in fields.get(b"description", b"").lower():
            continue
        current = UUID(fields[b"guid"].decode("ascii"))
        if guid is None or current == guid:
            interfaces.append(fields)
    if len(interfaces) != 1:
        raise RuntimeError("Expected one AX211 interface matching the recorded GUID")
    return interfaces[0]


def match_profile(current, original):
    return (current.get(b"state") == b"connected" and
            all(current.get(key) == original[key] for key in (b"name", b"profile", b"ssid", b"bssid",
                                                               b"physical address")) and
            current.get(b"authentication") == b"WPA2-Personal" and current.get(b"cipher") == b"CCMP")


def reconnect(console, routed, guard, report, initial_status):
    """Return the netsh status for a fresh, authorized WPA2 and DHCP session."""
    original = station_fields(initial_status)
    guid = UUID(original[b"guid"].decode("ascii"))
    if (original.get(b"ssid") != SSID or
            not re.fullmatch(rb"Tiangong1-stage6-[a-f0-9]{8}", original.get(b"profile", b"")) or
            any(not re.fullmatch(STA_RE, original.get(key, b"").lower())
                for key in (b"bssid", b"physical address")) or
            not match_profile(original, original)):
        raise RuntimeError("The existing AX211 association is outside the temporary WPA2 test profile")
    station = original[b"physical address"].decode("ascii").lower()
    adapter = original[b"name"].decode("ascii")

    def wlan(*args):
        result = subprocess.run(("netsh", "wlan", *args), timeout=8, capture_output=True, check=True)
        return result.stdout

    def status():
        output = wlan("show", "interfaces")
        return output, station_fields(output, guid)

    def save(label, output):
        routed.save(report, label, output)

    def capture_events():
        return guard(f"(grep -F 'wlan0: STA {station} WPA: pairwise key handshake completed (RSN)' "
                     "/tmp/hostapd.log || true); cat /tmp/wlan-dhcp.log")

    live, state = status()
    if not match_profile(state, original):
        raise RuntimeError("The AX211 association changed before active disconnection")
    save("AX211 before active disconnect", live)
    baseline = capture_events()
    handshake = rb"(?m)^wlan0: STA " + station.encode() + rb" WPA: pairwise key handshake completed \(RSN\)\r?$"
    routed.release_test_lease(report)
    save("AX211 active disconnect", wlan("disconnect", f"interface={adapter}"))

    deadline = time.monotonic() + 20
    while True:
        live, state = status()
        deleted = guard("hostapd_cli -p /tmp/hostapd ping; "
                        f"hostapd_cli -p /tmp/hostapd sta {station}; "
                        f"iw dev wlan0 station get {station} 2>&1 || true")
        if (state.get(b"state") == b"disconnected" and re.search(rb"(?m)^PONG\r?$", deleted) and
                re.search(rb"(?m)^FAIL\r?$", deleted) and re.search(rb"\(-2\)\r?$", deleted, re.M)):
            save("AX211 disconnected", live)
            save("Old STA absent from hostapd and nl80211", deleted)
            break
        if time.monotonic() >= deadline:
            save("AX211 disconnect timeout", live)
            save("Old STA deletion timeout", deleted)
            raise RuntimeError("AX211 disconnection and DUT station deletion were not both observed")
        time.sleep(0.5)
    routed.windows_routes(report)

    save("Reconnect the same AX211 profile",
         wlan("connect", f"interface={adapter}", f"name={original[b'profile'].decode('ascii')}",
              f"ssid={SSID.decode('ascii')}"))
    deadline = time.monotonic() + 25
    while True:
        live, state = status()
        board = guard(f"hostapd_cli -p /tmp/hostapd sta {station}")
        if (match_profile(state, original) and
                re.search(rb"(?m)^flags=.*\[ASSOC\].*\[AUTHORIZED\]", board)):
            save("AX211 reconnected to the same GUID, profile and BSSID", live)
            save("New DUT station authorized", board)
            break
        if time.monotonic() >= deadline:
            save("AX211 reconnect timeout", live)
            save("New STA authorization timeout", board)
            raise RuntimeError("The same AX211 profile and BSSID did not regain WPA2 authorization")
        time.sleep(0.5)

    routed.previous.wait_for_lease(console, lambda _, command: guard(command))
    routed.windows_routes(report, verify=True)
    renewed = capture_events()
    save("Fresh WPA2 handshake and DHCP lease evidence", renewed)
    if any(len(re.findall(pattern, renewed)) <= len(re.findall(pattern, baseline))
           for pattern in (handshake, DHCP_ACK)):
        raise RuntimeError("The DUT did not record both a new WPA2 handshake and a new DHCP ACK")
    return live
