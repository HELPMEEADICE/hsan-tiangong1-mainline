"""Run the sealed Stage 8a-4 bench tools with Stage 8a-5 output paths."""

from contextlib import contextmanager, nullcontext
from gzip import compress
from hashlib import sha256
from pathlib import Path
import re
from runpy import run_path
from secrets import token_hex
from shlex import join, quote
from shutil import copyfile
from struct import pack, pack_into, unpack_from
from subprocess import TimeoutExpired
import sys
from unittest.mock import patch
from uuid import UUID


ROOT = Path(__file__).resolve().parents[3]
SEALED = ROOT / "port/stage8a4_openwrt_ram/bench"
RESULTS = ROOT / "analysis/stage8a5_perf_max"
TOOLS = {"uart": "stage8a4-uart.py", "dbdc": "run-dbdc.py"}
CH6_PEER_EVENTS = ("dmesg | grep -E 'WID (2001|2007) (submitted|peer [0-9]+ skipped|submission failed)"
                   "|Band 0 CH6 link caps WID 2001|preserving HT A-MPDU' || true")
BUNDLES = {"r1": "hsan_tg1_wifi.band0_woe_tx", "r3": "hsan_tg1_wifi.he160_rx_amsdu",
           "r4": "hsan_pie.tx_defer_reclaim", "r5": "hsan_pie.tx_batch_doorbell",
           "r6": "hsan_tg1_wifi.band0_rate_sample", "r7": "hsan_tg1_wifi.band0_rate_sample",
           "r8": "hsan_pie.rx_batch_doorbell", "r9": "hsan_pie.poll_cpu0",
           "r10": "hsan_tg1_wifi.band0_he20_2ss", "r11": "hsan_pie.tx_ipv4_csum",
           "r12": "hsan_tg1_wifi.band0_sta_caps", "r13": "hsan_pie.tx_sg_skb",
           "r14": "hsan_tg1_wifi.he160_rx_amsdu", "r15": "hsan_tg1_wifi.band0_he20_2ss",
           "r16": "hsan_pie.poll_cpu0", "r17": "hsan_tg1_wifi.band0_he20_2ss",
           "r18": "hsan_pie.tx_gso_csum", "r19": "hsan_tg1_wifi.band0_sta_caps",
           "r20": "hsan_tg1_wifi.band0_sta_info", "r21": "hsan_pie.rx_copy_csum",
           "r22": "hsan_pie.poll_cpu0", "r23": "hsan_tg1_wifi.band0_sta_ampdu",
           "r24": "hsan_pie.rx_irq", "r25": "hsan_pie.tx_gso_csum",
           "r26": "hsan_tg1_wifi.band0_sta_ampdu_only", "r27": "hsan_pie.rx_batch_doorbell",
           "r28": "hsan_pie.rx_batch_doorbell", "r29": "hsan_pie.rx_batch_doorbell",
           "r30": "hsan_pie.tx_gso_csum", "r31": "hsan_pie.poll_cpu0", "r32": "hsan_pie.woe_rx_align",
           "r33": "hsan_pie.poll_cpu0", "r34": "hsan_tg1_wifi.band0_rx_amsdu",
           "r35": "hsan_tg1_wifi.band0_rx_amsdu", "r36": "hsan_pie.rx_copy_unroll64",
           "r37": "hsan_tg1_wifi.band0_sta_caps", "r38": "hsan_pie.poll_cpu0",
           "r39": "hsan_pie.rx_copy_peel32", "r40": "hsan_pie.rx_slot0_rotate",
           "r42": "hsan_tg1_wifi.band0_link_caps"}
ALIGNED_PIE = ("r30", "r32", "r35", "r36", "r37", "r38", "r39", "r40", "r41", "r42", "r43")
EQM_QUEUES = ("r31", "r33", "r34", "r35", "r36", "r37", "r38", "r39", "r40", "r41", "r42", "r43")


def inspect_changed_board_bundle(context, directory, variant):
    reference = {"r25": "r18", "r28": "r27", "r29": "r27", "r30": "r28", "r33": "r31",
                 "r34": "r33", "r35": "r30", "r36": "r35", "r37": "r35", "r38": "r35",
                 "r39": "r36", "r40": "r35", "r41": "r40", "r42": "r41", "r43": "r41"}.get(variant, "r16")
    parent = directory.parents[1] / reference / directory.name
    sealed = context["SEALED"]
    manifest = sealed["hashes"]
    parent_files = manifest(parent / "SHA256SUMS")
    child_files = manifest(directory / "SHA256SUMS")
    changed = {"hsan-tiangong1.dtb", "kernel-inputs.sha256"}
    allowed = changed.copy()
    same_dtb = variant in ("r30", *EQM_QUEUES)
    if same_dtb:
        changed.remove("hsan-tiangong1.dtb")
        allowed.remove("hsan-tiangong1.dtb")
    if same_dtb or variant in ("r24", "r27"):
        changed.add("uImage")
        allowed.update({"uImage", "kernel-image.bytes"})
    if variant == "r41":
        initrd_changes = {"uInitrd", "initramfs-cpio.bytes"}
        changed.update(initrd_changes)
        allowed.update(initrd_changes)
    if (set(parent_files) != set(child_files) or
            any(sealed["sha256"](directory / name) != child_files[name] for name in child_files)):
        raise ValueError(f"Candidate manifest differs from the expected {reference.upper()} file inventory")
    actual = {name for name in parent_files if parent_files[name] != child_files[name]}
    if not changed <= actual <= allowed:
        raise ValueError(f"Unexpected image file changes relative to {reference.upper()}: {sorted(actual)}")
    if variant == "r41":
        packer = run_path(str(Path(__file__).parents[1] / "pack-ram-root.py"))
        hook = Path(__file__).parents[1] / "openwrt/packet-steering.sh"
        original = packer["unpack_image"]((parent / "uInitrd").read_bytes())[1]
        actual_archive = packer["unpack_image"]((directory / "uInitrd").read_bytes())[1]
        expected_archive = packer["add_hook"](original, hook.read_bytes().replace(b"\r\n", b"\n"))
        if actual_archive != expected_archive or len(actual_archive) != int((directory / "initramfs-cpio.bytes").read_text()):
            raise ValueError("The R41 initramfs differs from the sealed archive plus the packet steering hook")
        print("Initramfs matches the sealed archive plus the HBMB packet steering hook")
    parent_inputs = manifest(parent / "kernel-inputs.sha256")
    child_inputs = manifest(directory / "kernel-inputs.sha256")
    expected_inputs = {"arch/arm/boot/dts/hisilicon/hsan-tiangong1-hbmb-stage6m.dts"}
    if same_dtb:
        expected_inputs.clear()
    if variant in ("r24", "r27", "r30", "r31", "r35", "r36", "r38", "r39", "r40", "r41", "r43"):
        expected_inputs.add("drivers/net/ethernet/hisilicon/hsan-pie.c")
    if variant in ("r31", "r35"):
        expected_inputs.update({"drivers/net/wireless/hisilicon/hsan-wifi/boot.c",
                                "drivers/net/wireless/hisilicon/hsan-wifi/woe-owner.c",
                                "include/linux/hsan-woe.h"})
    if variant == "r33":
        expected_inputs.add("drivers/net/wireless/hisilicon/hsan-wifi/woe-owner.c")
    if variant in ("r34", "r37", "r42"):
        expected_inputs.add("drivers/net/wireless/hisilicon/hsan-wifi/boot.c")
    if variant == "r41":
        expected_inputs.update({"drivers/net/wireless/hisilicon/hsan-wifi/boot.c",
                                "drivers/net/wireless/hisilicon/hsan-wifi/hsan-woe-ring.c",
                                "drivers/net/wireless/hisilicon/hsan-wifi/hsan-woe-ring.h",
                                "drivers/net/wireless/hisilicon/hsan-wifi/woe-owner.c",
                                "include/linux/hsan-woe.h"})
    actual_inputs = {name for name in parent_inputs if parent_inputs[name] != child_inputs.get(name)}
    if set(parent_inputs) != set(child_inputs) or actual_inputs != expected_inputs:
        raise ValueError(f"The candidate changes unexpected kernel inputs relative to {reference.upper()}")

    read_fdt = run_path(str(ROOT / "port/stage7a_pon_bosa/verify-images.py"))["read_fdt"]
    dtb = directory / "hsan-tiangong1.dtb"
    old_reservations, old_nodes = read_fdt(parent / dtb.name)
    reservations, nodes = read_fdt(dtb)
    if variant == "r28":
        old_nodes["/cache-controller@7f000000"]["arm,shared-override"] = b""
        change = "the stock PL310 shared-attribute override"
    elif variant == "r29":
        old_nodes["/pmu"] = {"compatible": b"arm,cortex-a9-pmu\0"}
        change = "the Cortex-A9 counter-only PMU node"
    elif same_dtb:
        change = None
    elif variant in ("r22", "r25", "r27"):
        phandle = pack(">I", 0x13)
        old_nodes["/cache-controller@7f000000"] = {
            "compatible": b"arm,pl310-cache\0", "reg": pack(">II", 0x7f000000, 0x1000),
            "cache-unified": b"", "cache-level": pack(">I", 2), "phandle": phandle,
        }
        for index in (0, 1):
            old_nodes[f"/cpus/cpu@{index}"]["next-level-cache"] = phandle
        change = "the PL310 controller and CPU cache links"
    else:
        old_nodes["/ethernet@12080000"].update({
            "interrupts": pack(">III", 0, 58, 4), "interrupt-names": b"pie-rx0\0",
        })
        change = "the PIE RX channel 0 interrupt"
    if reservations != old_reservations or nodes != old_nodes:
        raise ValueError(f"Unexpected device tree change relative to {reference.upper()}")
    if change:
        print(f"DTB differs from {reference.upper()} only in {change}")
    else:
        print(f"DTB matches {reference.upper()} byte for byte; checked {len(actual_inputs)} changed source files")
    inspect = context["PREVIOUS"]["inspect"]
    with patch.dict(inspect.__globals__, {"TFTP": directory.parent}), \
            patch.dict(sealed["images"].__globals__, {"SEALED_DTB": dtb}):
        return inspect(directory)


def upload_shell_script(guard, source, target):
    payload = source.read_bytes()
    packed = compress(payload, mtime=0)
    staging = f"{target}.gz"
    guard(f": > {staging}")
    try:
        # Keep each upload command below the interactive serial staging threshold.
        for start in range(0, len(packed), 50):
            escaped = "".join(f"\\0{value:03o}" for value in packed[start:start + 50])
            guard(f"printf '%b' '{escaped}' >> {staging}")
        raw = guard(f"gzip -dc {staging} > {target} && sh -n {target} && sha256sum {target}")
    finally:
        guard(f"rm -f {staging}")
    if not re.search(rb"(?m)^" + sha256(payload).hexdigest().encode() + rb" ", raw):
        raise RuntimeError("On-target snapshot script SHA-256 differs")


@contextmanager
def isolate_e5(client, credential, log_path):
    script = r"""set -eu
exec 9>/run/lock/hsan-stage8a5-enp5s0.lock
flock -n 9
test "$(cat /sys/class/net/enp5s0/carrier)" = 1
test -z "$(ip -4 -o addr show dev enp5s0)"
ip -4 -o addr show dev enp6s0 | grep -F '192.168.6.160/'
status=$(nmcli -g GENERAL.STATE device show enp5s0)
managed=yes
case "$status" in 10\ *) managed=no;; esac
cleanup() {
    rc=$?
    trap - EXIT
    nmcli dev set enp5s0 managed "$managed" || rc=1
    current=$(nmcli -g GENERAL.STATE device show enp5s0) || rc=1
    case "$current" in 10\ *) restored=no;; *) restored=yes;; esac
    test "$managed" = "$restored" || rc=1
    if test "$rc" = 0; then echo STAGE8A5_NM_CLEAN; fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
nmcli dev set enp5s0 managed no
nmcli -g GENERAL.STATE device show enp5s0 | grep '^10 '
echo STAGE8A5_NM_READY
read -rt 1200 action
test "$action" = CLOSE
"""
    with client.get_transport().open_session(timeout=5) as channel, log_path.open("xb") as log:
        channel.settimeout(15)
        channel.set_combine_stderr(True)
        channel.exec_command(join(("sudo", "-k", "-S", "-p", "", "bash", "-c", script)))
        channel.sendall((credential + "\n").encode())
        with channel.makefile("rb") as stream:
            ready = False
            while line := stream.readline():
                log.write(line)
                log.flush()
                if line.strip() == b"STAGE8A5_NM_READY":
                    ready = True
                    break
            if not ready:
                raise RuntimeError(f"Direct E5 test NIC isolation failed. See {log_path}")
            failure = None
            try:
                yield
            except BaseException as error:
                failure = error
                raise
            finally:
                try:
                    channel.sendall(b"CLOSE\n")
                    channel.shutdown_write()
                    output = stream.read()
                    log.write(output)
                    if channel.recv_exit_status() or b"STAGE8A5_NM_CLEAN" not in output.splitlines():
                        raise RuntimeError(f"Direct E5 test NIC cleanup unconfirmed. See {log_path}")
                except (EOFError, OSError, RuntimeError) as error:
                    if failure is None:
                        raise
                    failure.add_note(str(error))


@contextmanager
def wireless_affinity(guard, cpu):
    saved = []
    try:
        if cpu is not None:
            data = guard("awk '/(tg1-wifi-rx|tg1-wifi-ack|mac-rx-[01]|tg1-wifi-ba|hsan-woe-mqoe)$/ "
                         "{sub(/:$/, \"\", $1); print \"S8IRQ\", $1, $NF}' /proc/interrupts")
            irqs = re.findall(rb"(?m)^S8IRQ (\d+) ([-\w]+)\r?$", data)
            if len(irqs) != 6:
                raise RuntimeError("Expected six WLAN/WOE IRQs in the running kernel")
            for irq, _ in irqs:
                proc = f"/proc/irq/{irq.decode()}/smp_affinity_list"
                old = re.search(rb"(?m)^([0-9,-]+)\r?$", guard(f"cat {proc}"))
                if old is None:
                    raise RuntimeError(f"Could not read existing IRQ affinity at {proc}")
                saved.append((proc, old[1].decode()))
                guard(f"echo {cpu} > {proc} && grep -Fx {cpu} {proc}")
        yield
    finally:
        if saved:
            commands = [f"echo {value} > {proc} && grep -Fx {value} {proc}" for proc, value in saved]
            guard("ok=0; " + "; ".join(f"{{ {cmd}; }} || ok=1" for cmd in commands) + "; test $ok = 0")


@contextmanager
def radio_events(guard, target, evidence):
    raw = guard(f"iw event -t > {target} 2>&1 </dev/null & echo STAGE8A5_IW_PID $!")
    marker = re.search(rb"(?m)^STAGE8A5_IW_PID ([0-9]+)\r?$", raw)
    if marker is None:
        raise RuntimeError("Could not identify the iw event capture process")
    pid = marker[1].decode()
    try:
        guard(f"test \"$(tr '\\000' ' ' < /proc/{pid}/cmdline)\" = 'iw event -t '")
        yield
    finally:
        guard(f"if test -r /proc/{pid}/cmdline && "
              f"test \"$(tr '\\000' ' ' < /proc/{pid}/cmdline)\" = 'iw event -t '; "
              f"then kill -TERM {pid}; fi")
        evidence.write_bytes(guard(f"cat {target}", timeout=30))
        guard(f"rm -f {target}")


@contextmanager
def snapshot_window(guard, directory, device, label, save, report, offsets, wcpu_peer=False,
                    eqm_detail=False, eqm_queues=False):
    path = f"{directory}/{token_hex(4)}"
    guard(f"mkdir {path} && : > {path}/active")
    args = f"{device} eth1 --station --registers"
    if wcpu_peer:
        args += " --wcpu-peer"
    if eqm_detail:
        args += " --eqm-detail"
    if eqm_queues:
        args += " --eqm-queues"
    guard(f"sh {directory}/snapshot.sh {quote(label + '-before')} {args} > {path}/before")
    workers = []
    for offset in offsets:
        sample = f"{label}+{offset}s"
        guard(f"(sleep {offset}; if test -f {path}/active; then "
              f"sh {directory}/snapshot.sh {quote(sample)} {args} > {path}/at-{offset}; fi) "
              f"</dev/null >/dev/null 2>&1 & true")
        workers.append(offset)
    try:
        yield
    finally:
        guard(f"rm -f {path}/active")
        guard(f"sh {directory}/snapshot.sh {quote(label + '-after')} {args} > {path}/after")
        for sample in ("before", *(f"at-{offset}" for offset in offsets), "after"):
            raw = guard(f"if test -s {path}/{sample}; then cat {path}/{sample}; "
                        "else echo SNAPSHOT_UNAVAILABLE; fi", timeout=35)
            save(report, f"Stage 8a-5 {label} {sample}", raw)
        guard(f"rm -f {path}/before {path}/after {path}/at-* && rmdir {path}")


def with_wireless_profiles(context, ch6_load, ch6_p4, irq_cpu, isolate_direct,
                           link_local=False, udp_uplink=False, wcpu_peer=False, udp_p4=False,
                           he160_link_settle=False, he160_integrity_load=False, he160_reassociate=False,
                           he160_integrity_p4=False, ch6_downlink_udp=False, eqm_queues=False,
                           ch6_eqm_queues=False, he160_eqm_active=False, he160_integrity_p4_headers=False,
                           ch6_rate_context=False):
    qualify = context["qualify"]
    integrity = context["he20_integrity"]
    phy_stats = run_path(str(Path(__file__).with_name("ax211-phy-stats.py")))
    probe = run_path(str(Path(__file__).with_name("ch6-link-local.py")))["probe"] if link_local else None
    udp_probe = (run_path(str(Path(__file__).with_name("he160-uplink-udp.py")))["probe"]
                 if udp_uplink or udp_p4 else None)
    link_settle = (run_path(str(Path(__file__).with_name("he160-link-settle.py")))
                   if he160_link_settle else None)
    loaded_integrity = (run_path(str(Path(__file__).with_name("he160-integrity-load.py")))["probe"]
                        if he160_integrity_load else None)
    p4_integrity = (run_path(str(Path(__file__).with_name("he160-sha-p4.py")))["probe"]
                    if he160_integrity_p4 else None)
    p4_headers = (run_path(str(Path(__file__).with_name("he160-p4-headers.py")))["run"]
                  if he160_integrity_p4_headers else None)
    ch6_udp_probe = (run_path(str(Path(__file__).with_name("ch6-downlink-udp.py")))["probe"]
                     if ch6_downlink_udp else None)

    def profiled(guard, secret, directory, wired_password, luci_password, port, tools, **options):
        _, _, legacy, perf, multi, windows = tools
        iperf = legacy.iperf_case
        associate = legacy.associate
        save_json = legacy.save_json
        scan = context["scan"]
        path = f"/tmp/s8a5-wifi-{token_hex(5)}"
        wired_path = perf.fixture.wired_path
        wired_active = False
        he160_guid = None

        @contextmanager
        def tracked_wired_path(*args):
            nonlocal wired_active
            with wired_path(*args) as channel:
                wired_active = True
                try:
                    yield channel
                finally:
                    wired_active = False

        def profiled_iperf(guard, perf, multiflow, client, report, result_dir, guid,
                           name, port, direction, streams):
            def phy_sample(bssid):
                try:
                    with perf.ax211_link.LinkSampler(guid) as sampler:
                        return phy_stats["snapshot"](sampler, bssid)
                except (OSError, RuntimeError, ValueError) as error:
                    return {"sample_error": str(error)}

            def active_eqm(guard):
                return guard(
                    "bringup=/sys/bus/platform/devices/20000000.wifi/bringup; "
                    "pattern='WOE EQM tail (profile|occupancy) qid=81 '; "
                    "before=$(dmesg | grep -E \"$pattern\" | tail -n 1); "
                    "printf '%s\\n' woe-gemac2-queues > \"$bringup\" && "
                    "after=$(dmesg | grep -E \"$pattern\" | tail -n 2) && "
                    "test \"$(printf '%s\\n' \"$after\" | tail -n 1)\" != \"$before\" && "
                    "printf '%s\\n' \"$after\" | grep -F 'WOE EQM tail profile qid=81 ' && "
                    "printf '%s\\n' \"$after\" | grep -F 'WOE EQM tail occupancy qid=81 '"
                )

            fields = windows.station_fields(legacy.wlan_command("show", "interfaces"), guid)
            bssid = fields.get(b"bssid", b"")
            with snapshot_window(guard, path, "wlan0", name, perf.routed.save, report, (6,)):
                before = phy_sample(bssid)
                result = iperf(guard, perf, multiflow, client, report, result_dir, guid,
                               name, port, direction, streams)
                after = phy_sample(bssid)
            save_json(perf.routed.save, report, f"AX211 per-PHY counters {name}",
                      {"before": before, "after": after, "delta": phy_stats["delta"](before, after)})
            if udp_probe and name == "dbdc-he160-down-p4":
                try:
                    with snapshot_window(guard, path, "wlan0", "he160-udp-uplink", perf.routed.save, report, (),
                                         eqm_detail=udp_p4, eqm_queues=eqm_queues):
                        result["udp_uplink_diagnostic"] = udp_probe(
                            guard, perf, client, report, result_dir, port + 12, p1=udp_uplink, p4=udp_p4,
                            observe_p4=active_eqm if he160_eqm_active else None)
                except (OSError, RuntimeError, ValueError) as error:
                    result["udp_uplink_diagnostic"] = {"error": str(error)}
            return result

        def profiled_integrity(guard, legacy, perf, client, report, port, address, **options):
            device = options.get("device", "wlan1")
            if (loaded_integrity or p4_integrity) and device == "wlan0" and options.get("size") == 100 * 1024 * 1024:
                # The sealed HE160 gate has already verified the CAC, BSSID and actual link rates.
                control = integrity(guard, legacy, perf, client, report, port, address, **options)
                if p4_integrity:
                    with snapshot_window(guard, path, device, "he160-integrity-p4", perf.routed.save, report, ()):
                        try:
                            def four_flow_sha():
                                return p4_integrity(guard, legacy, perf, client, report, port + 26,
                                                    address, directory=directory)

                            control["p4_payload"] = (p4_headers(four_flow_sha, client.get_transport(), wired_password,
                                                               he160_guid, port + 26, address, directory)
                                                     if p4_headers else four_flow_sha())
                        except (KeyError, OSError, RuntimeError, TimeoutExpired, ValueError) as error:
                            control["p4_payload"] = {"pass": False, "failure": str(error)}
                            perf.routed.save(report, "HE160 P4 payload integrity failure", str(error).encode())
                if loaded_integrity:
                    with snapshot_window(guard, path, device, "he160-integrity-load", perf.routed.save, report, ()):
                        control["under_load"] = loaded_integrity(
                            integrity, guard, legacy, perf, client, report, directory, port, address)
                return control
            if device != "wlan1" or options.get("size", 16 * 1024 * 1024) < 1024 * 1024:
                return integrity(guard, legacy, perf, client, report, port, address, **options)
            if ch6_load:
                fields = windows.station_fields(legacy.wlan_command("show", "interfaces"))
                guid = UUID(fields[b"guid"].decode())
                with patch.object(legacy, "WLAN", address):
                    for streams in (1, 4) if ch6_p4 else (1,):
                        for index, direction in enumerate(("up", "down")):
                            label = f"ch6-{direction}-p{streams}"
                            with snapshot_window(guard, path, "wlan1", label, perf.routed.save, report, (6,), wcpu_peer):
                                test_port = port - 9 + (0 if streams == 1 else 2) + index
                                iperf(guard, perf, multi, client, report, directory, guid,
                                      label, test_port, direction, streams)
            with snapshot_window(guard, path, device, "ch6-tcp", perf.routed.save, report, (2, 20, 90), wcpu_peer):
                control = integrity(guard, legacy, perf, client, report, port, address, **options)
            if ch6_udp_probe and control.get("pass"):
                def udp_window(label):
                    return snapshot_window(guard, path, device, label, perf.routed.save, report, (), wcpu_peer,
                                           eqm_detail=ch6_eqm_queues, eqm_queues=ch6_eqm_queues)

                with (nullcontext() if ch6_eqm_queues else udp_window("ch6-udp-down")):
                    try:
                        control["udp_downlink_diagnostic"] = ch6_udp_probe(
                            perf, client, report, directory, port + 18, window=udp_window if ch6_eqm_queues else None)
                    except (OSError, RuntimeError, TimeoutExpired, ValueError) as error:
                        control["udp_downlink_diagnostic"] = {"error": str(error)}
                        perf.routed.save(report, "CH6 UDP downlink diagnostic failure", str(error).encode())
            return control

        def profiled_associate(guard, perf, fields, report, adapter, guid, profile, ssid, bssid):
            nonlocal he160_guid
            args = (adapter, guid, profile, ssid, bssid)
            try:
                if link_local:
                    with patch.object(perf.routed, "windows_routes", lambda *_args, **_kwargs: None):
                        return associate(guard, perf, fields, report, *args)
                station = associate(guard, perf, fields, report, *args)
            except RuntimeError:
                diagnostic = guard("iw dev wlan1 station dump; cat /sys/bus/platform/devices/20000000.wifi/tx_flow; "
                                   "ip neigh show dev wlan1; logread -l 80", timeout=25)
                perf.routed.save(report, "Association failure before RAM fixture cleanup", diagnostic)
                raise
            if p4_headers and ssid.endswith("-5G-160"):
                he160_guid = guid
            # CH6 overrides this address. Reload association checks have no active wired fixture.
            if link_settle and wired_active and perf.tcp.WLAN_ADDRESS == "192.168.77.2":
                try:
                    link_settle["probe"](perf.routed.save, report, guid, ssid, bssid)
                except link_settle["RateMiss"]:
                    if not he160_reassociate:
                        raise
                    perf.routed.save(report, "HE160 AX211 rate-miss recovery",
                                     b"One disconnect and renewed WPA2/CCMP association to the same test BSSID.\n")
                    legacy.disconnect(guard, perf.routed, fields, report, adapter, guid, station)
                    station = associate(guard, perf, fields, report, *args)
                    link_settle["probe"](perf.routed.save, report, guid, ssid, bssid)
            if wcpu_peer and ssid.endswith("-2G"):
                perf.routed.save(report, "CH6 WCPU association events", guard(CH6_PEER_EVENTS))
            return station

        def ipv6_bisect(guard, dbdc, legacy, perf, client, report, port):
            fields = windows.station_fields(legacy.wlan_command("show", "interfaces"))
            guid = UUID(fields[b"guid"].decode())
            evidence = guard("devmem 0x2305fab0 32; devmem 0x2305fab4 32")
            perf.routed.save(report, "Read-only WCPU scheduler callback words", evidence)
            with snapshot_window(guard, path, "wlan1", "ch6-link-local", perf.routed.save, report, ()):
                return probe(guard, perf.routed.save, report, guid, port)

        def ipv6_report(save, report, label, value):
            if label == "DBDC and offload measurements":
                value["measurements"]["he20_addressing"] = "IPv6 link-local diagnostic"
            return save_json(save, report, label, value)

        def scan_for_rate_context(dbdc, perf, report, guid, bssids, channel):
            for attempt in range(3):
                try:
                    return scan(dbdc, perf, report, guid, bssids, channel)
                except RuntimeError as error:
                    if (attempt == 2 or str(error) !=
                            "AX211 did not report both BSSIDs on their configured frequencies after scanning"):
                        raise
                    perf.routed.save(report, "AX211 BSS cache retry",
                                     f"Requesting native scan {attempt + 2}/3.\n".encode())

        guard(f"umask 077; mkdir {path}")
        try:
            upload_shell_script(guard, Path(__file__).with_name("wifi-snapshot.sh"), f"{path}/snapshot.sh")
            if ch6_rate_context:
                upload_shell_script(guard, Path(__file__).with_name("ch6-wcpu-rate-context.sh"),
                                    f"{path}/rate-context.sh")
            legacy.iperf_case = profiled_iperf
            legacy.associate = profiled_associate
            context["he20_integrity"] = profiled_integrity
            with wireless_affinity(guard, irq_cpu), radio_events(guard, f"{path}/events", directory / "iw-events.log"), \
                    (patch.object(perf.fixture, "wired_path", tracked_wired_path) if link_settle else nullcontext()), \
                    (patch.dict(context, {"ch6_bisect": ipv6_bisect}) if link_local else nullcontext()), \
                    (patch.dict(context, {"scan": scan_for_rate_context}) if ch6_rate_context else nullcontext()), \
                    (patch.object(legacy, "save_json", ipv6_report) if link_local else nullcontext()):
                if isolate_direct:
                    with perf.remote.connect(wired_password) as e5, \
                            isolate_e5(e5, wired_password, directory / "e5-networkmanager.log"):
                        return qualify(guard, secret, directory, wired_password, luci_password, port, tools, **options)
                return qualify(guard, secret, directory, wired_password, luci_password, port, tools, **options)
        finally:
            legacy.iperf_case = iperf
            legacy.associate = associate
            context["he20_integrity"] = integrity
            guard(f"rm -f {path}/snapshot.sh {path}/rate-context.sh && rmdir {path}")

    context["qualify"] = profiled


def candidate_parameters(variant, selection):
    if variant == "r43":
        if selection != "on":
            raise SystemExit("--r43 on selects the PIE RX refill batch candidate")
        return candidate_parameters("r41", "on")
    if variant == "r42":
        if selection not in ("off", "on"):
            raise SystemExit("--r42 requires 'off' or 'on'")
        boot_parameters, expected = candidate_parameters("r41", "on")
        boot_parameters[BUNDLES[variant]] = int(selection == "on")
        expected[BUNDLES[variant]] = "Y" if selection == "on" else "N"
        return boot_parameters, expected
    if variant == "r41":
        if selection != "on":
            raise SystemExit("--r41 on selects the Stage 8a-5 finish candidate")
        boot_parameters, expected = candidate_parameters("r39", "on")
        for name in (BUNDLES["r34"], BUNDLES["r37"], BUNDLES["r40"]):
            boot_parameters[name] = 1
            expected[name] = "Y"
        return boot_parameters, expected
    if variant == "r33":
        return candidate_parameters("r31", selection)
    if variant == "r40":
        if selection not in ("off", "on"):
            raise SystemExit("--r40 requires 'off' or 'on'")
        boot_parameters, expected = candidate_parameters("r35", "off")
        boot_parameters[BUNDLES[variant]] = int(selection == "on")
        expected[BUNDLES[variant]] = "Y" if selection == "on" else "N"
        return boot_parameters, expected
    if variant == "r39":
        if selection not in ("off", "on"):
            raise SystemExit("--r39 requires 'off' or 'on'")
        boot_parameters, expected = candidate_parameters("r36", "both")
        boot_parameters[BUNDLES[variant]] = int(selection == "on")
        expected[BUNDLES[variant]] = "Y" if selection == "on" else "N"
        return boot_parameters, expected
    if variant == "r38":
        if selection != "on":
            raise SystemExit("--r38 on selects the read-only EQM diagnostic image")
        return candidate_parameters("r35", "off")
    if variant == "r36":
        if selection not in ("off", "on", "align", "both"):
            raise SystemExit("--r36 requires 'off', 'on', 'align' or 'both'")
        boot_parameters, expected = candidate_parameters("r35", "off")
        for name, enabled in ((BUNDLES[variant], selection in ("on", "both")),
                              ("hsan_pie.rx_skb_align", selection in ("align", "both"))):
            boot_parameters[name] = int(enabled)
            expected[name] = "Y" if enabled else "N"
        return boot_parameters, expected
    if variant in ("r34", "r35", "r37"):
        if selection not in ("off", "on"):
            raise SystemExit(f"--{variant} requires 'off' or 'on'")
        reference, mode = {"r34": ("r33", "on"), "r35": ("r32", "on"), "r37": ("r35", "off")}[variant]
        boot_parameters, expected = candidate_parameters(reference, mode)
        boot_parameters[BUNDLES[variant]] = int(selection == "on")
        expected[BUNDLES[variant]] = "Y" if selection == "on" else "N"
        return boot_parameters, expected
    if variant == "r32":
        if selection != "on":
            raise SystemExit("--r32 on selects stock RX buffer alignment on the R30 image; --r30 on selects its control")
        boot_parameters, expected = candidate_parameters("r30", "on")
        boot_parameters[BUNDLES[variant]] = 1
        expected[BUNDLES[variant]] = "Y"
    elif variant == "r2":
        ring, _, poll = selection.partition("@")
        poll = poll or "125"
        if ring not in ("128", "256", "512", "1024") or not poll.isdigit() or not 50 <= int(poll) <= 250:
            raise SystemExit("--r2 requests 128, 256, 512 or 1024 RX slots, optionally followed by @POLL_US")
        boot_parameters = {"hsan_pie.rx_ring_slots": ring, "hsan_pie.poll_usecs": poll}
        expected = boot_parameters
    else:
        if selection not in ("off", "on"):
            raise SystemExit(f"--{variant} requires 'off' or 'on'")
        if variant == "r22" and selection != "on":
            raise SystemExit("--r22 on selects the PL310 DTB; --r16 on selects its control")
        if variant == "r28" and selection != "on":
            raise SystemExit("--r28 on selects the shared-override DTB; --r27 on selects its control")
        if variant == "r29" and selection != "on":
            raise SystemExit("--r29 on selects the counter-only PMU DTB; --r27 on selects its control")
        if variant == "r30" and selection != "on":
            raise SystemExit("--r30 on combines R28 with the R18 TX path; --r28 on selects its control")
        parameter = BUNDLES[variant]
        boot_parameters = {parameter: int(selection == "on")}
        expected = {parameter: "Y" if selection == "on" else "N"}
        if variant in ("r6", "r7", "r10", "r12", "r14", "r15", "r16", "r17", "r19", "r20", "r22", "r23", "r24", "r26", "r27", "r28", "r29", "r30", "r31"):
            boot_parameters = {BUNDLES["r1"]: 1, **boot_parameters}
            expected[BUNDLES["r1"]] = "Y"
        if variant in ("r10", "r12", "r14", "r15", "r16", "r17", "r19", "r20", "r22", "r23", "r24", "r26", "r27", "r28", "r29", "r30", "r31"):
            boot_parameters[BUNDLES["r6"]] = 1
            expected[BUNDLES["r6"]] = "Y"
        if variant in ("r12", "r19", "r20", "r23", "r26"):
            boot_parameters[BUNDLES["r10"]] = 1
            expected[BUNDLES["r10"]] = "Y"
        if variant in ("r13", "r18", "r25", "r30"):
            boot_parameters[BUNDLES["r11"]] = 1
            expected[BUNDLES["r11"]] = "Y"
        if variant in ("r18", "r25", "r30"):
            boot_parameters[BUNDLES["r13"]] = 1
            expected[BUNDLES["r13"]] = "Y"
        if variant in ("r16", "r22", "r24", "r27", "r28", "r29", "r30", "r31"):
            boot_parameters[BUNDLES["r14"]] = 1
            expected[BUNDLES["r14"]] = "Y"
        if variant in ("r24", "r27", "r28", "r29", "r30"):
            boot_parameters[BUNDLES["r16"]] = 1
            expected[BUNDLES["r16"]] = "Y"
        if variant == "r30":
            boot_parameters[BUNDLES["r27"]] = 1
            expected[BUNDLES["r27"]] = "Y"
        if variant == "r23":
            boot_parameters[BUNDLES["r20"]] = 1
            expected[BUNDLES["r20"]] = "Y"
        if variant == "r26":
            boot_parameters.update({BUNDLES["r20"]: 0, BUNDLES["r23"]: 1})
            expected.update({BUNDLES["r20"]: "N", BUNDLES["r23"]: "Y"})
    return boot_parameters, expected


def configure_bootargs(context, parameters):
    context["UBOOT_ARGS"] += "".join(f" {name}={value}" for name, value in parameters.items())


def boot_dtb(source, variant, selection, args):
    # This U-Boot's setenv parser accepts at most 16 total arguments.
    if len(args.split()) + 2 <= 16:
        return source
    value = args.encode("ascii") + b"\0"
    if len(value) > 1024 or not re.fullmatch(r"[A-Za-z0-9_.,/=: -]+", args):
        raise ValueError("Candidate bootargs exceed the supported format")
    read_fdt = run_path(str(ROOT / "port/stage7a_pon_bosa/verify-images.py"))["read_fdt"]
    reservations, nodes = read_fdt(source)
    old_value = nodes["/chosen"]["bootargs"]
    nodes["/chosen"]["bootargs"] = value
    original = source.read_bytes()
    structure, strings = unpack_from(">II", original, 8)
    old_padding = old_value + bytes(-len(old_value) % 4)
    new_padding = value + bytes(-len(value) % 4)
    offset = original.index(old_padding, structure, strings)
    length, = unpack_from(">I", original, offset - 8)
    if length != len(old_value) or original.find(old_padding, offset + 1, strings) != -1:
        raise ValueError("The template bootargs property is ambiguous")
    delta = len(new_padding) - len(old_padding)
    derived = bytearray(original[:offset] + new_padding + original[offset + len(old_padding):])
    pack_into(">I", derived, offset - 8, len(value))
    pack_into(">I", derived, 4, len(derived))
    pack_into(">I", derived, 12, strings + delta)
    pack_into(">I", derived, 36, unpack_from(">I", original, 36)[0] + delta)

    target = ROOT / "tftp/stage8a5_perf_max/bootargs" / f"hsan-stage8a5-{variant}-{selection}-boot.dtb"
    target.parent.mkdir(exist_ok=True)
    try:
        with target.open("xb") as out:
            out.write(derived)
    except FileExistsError:
        if target.read_bytes() != derived:
            raise ValueError(f"The existing RAM boot DTB differs from the derived bytes: {target}")
    if read_fdt(target) != (reservations, nodes):
        raise ValueError("The derived RAM DTB changes properties outside /chosen/bootargs")
    return target


def verify_rx_geometry(shell, alignment, *, require_carrier):
    no_carrier = ("echo 'GEMAC2 has no carrier for the PIE RX geometry check' && false" if require_carrier
                  else "echo 'PIE RX geometry will be checked after GEMAC2 has carrier'")
    shell("if grep -Fxq 1 /sys/class/net/eth1/carrier 2>/dev/null; then "
          "ctl=$(devmem 0x12083200 32) && fmt=$(devmem 0x12083404 32) && "
          "size=$(devmem 0x12083504 32) && "
          f"printf 'PIE RX align={alignment} channel=0 control=%s format=%s size=%s\\n' \"$ctl\" \"$fmt\" \"$size\" && "
          "test \"$((ctl & 3))\" -eq 3 && test \"$((fmt))\" -eq 0 && test \"$((size))\" -eq 16; "
          f"else {no_carrier}; fi")


def verify_gemac2_rps(shell):
    return shell(
        "set -e; "
        "t=$(cat /proc/sys/net/core/rps_sock_flow_entries); "
        "test \"$t\" -ge 4096; "
        "printf 'GEMAC2_RFS %s\\n' \"$t\"; "
        "for q in /sys/class/net/eth1/queues/rx-*; do "
        "    mask=$(cat \"$q/rps_cpus\"); "
        "    count=$(cat \"$q/rps_flow_cnt\"); "
        "    test \"$((0x$mask))\" -eq 2; "
        "    test \"$count\" -eq 4096; "
        "    printf 'GEMAC2_RPS %s %s %s\\n' \"${q##*/}\" \"$mask\" \"$count\"; "
        "done"
    )


def verify_parameters(shell, expected, variant):
    commands = ["cat /proc/cmdline"]
    for parameter, value in expected.items():
        driver, setting = parameter.split(".")
        commands.append(f"grep -Fx {value} /sys/module/{driver}/parameters/{setting}")
    shell(" && ".join(commands))
    if expected.get(BUNDLES["r19"]) == "Y" or expected.get(BUNDLES["r20"]) == "Y":
        shell(CH6_PEER_EVENTS)
    if variant == "r43":
        shell("grep -Ex '[NY]' /sys/module/hsan_pie/parameters/rx_refill_batch8")
    if variant in ("r22", "r25", "r27", "r28", "r29", *ALIGNED_PIE):
        shell("test -d /proc/device-tree/cache-controller@7f000000 && "
              "id=$(devmem 0x7f000000 32) && control=$(devmem 0x7f000100 32) && "
              "aux=$(devmem 0x7f000104 32) && printf 'PL310 ID=%s CONTROL=%s AUX=%s\\n' \"$id\" \"$control\" \"$aux\" && "
              "test \"$((id))\" -eq \"$((0x410000c9))\" && test \"$((control & 1))\" -eq 1 && "
              "test \"$((aux & 0xf0000))\" -eq \"$((0x30000))\" && "
              "( dmesg | grep -E 'L2C-310.*(enabled|CACHE_ID)' || true )")
    if variant in ("r28", *ALIGNED_PIE):
        shell("test -r /proc/device-tree/cache-controller@7f000000/arm,shared-override && "
              "word=$(devmem 0x7f000104 32) && test \"$((word))\" -eq \"$((0x46430001))\"")
    if variant in ALIGNED_PIE:
        alignment = expected.get(BUNDLES["r32"], "N")
        shell("test -e /sys/bus/platform/drivers/hsan-pie/12080000.ethernet && "
              f"grep -Fx {alignment} /sys/module/hsan_pie/parameters/woe_rx_align && "
              "grep -Fx N /sys/module/hsan_pie/parameters/woe_rx_ch1 && "
              "grep -Fx N /sys/module/hsan_pie/parameters/woe_rx_full")
        verify_rx_geometry(shell, alignment, require_carrier=False)
    if variant == "r29":
        shell("pmu_node=/sys/firmware/devicetree/base/pmu; "
              "compatible=$(tr -d '\\000' < \"$pmu_node/compatible\") && "
              "test \"$compatible\" = 'arm,cortex-a9-pmu' && "
              "test ! -e \"$pmu_node/interrupts\" && test ! -e \"$pmu_node/secure-reg-access\" && "
              "printf 'Counter-only PMU DT compatible=%s\\n' \"$compatible\"")
    if variant == "r24":
        shell("test -r /proc/device-tree/ethernet@12080000/interrupt-names && "
              "( grep -F hsan-pie-rx0 /proc/interrupts || true )")


@contextmanager
def candidate_session(session, variant, selection):
    boot_parameters, expected = candidate_parameters(variant, selection)
    context = session.__wrapped__.__globals__
    load = context["run_path"]

    def load_candidate(path, *args, **kwargs):
        module = load(path, *args, **kwargs)
        if Path(path).name == "stage8a-uart.py":
            configure_bootargs(module["verify_identity"].__globals__, boot_parameters)
            verify = module["verify_identity"]

            def check(console):
                verify(console)
                verify_parameters(lambda command: module["shell"](console, command), expected, variant)

            module["verify_identity"] = check
        return module

    with patch.dict(context, {"run_path": load_candidate}):
        yield


def select_bundle(context, variant, selection):
    boot_parameters, expected = candidate_parameters(variant, selection)
    sealed = context["SEALED"]
    env = sealed["boot"].__globals__
    configure_bootargs(env, boot_parameters)
    original_boot = sealed["boot"]
    original_identity = context["verify_identity"]
    original_radios = context["check_radios"]
    original_return = sealed["return_to_uboot"]

    def verify(console, image):
        original_identity(console, image)
        verify_parameters(lambda command: context["SEALED"]["shell"](console, command), expected, variant)

    def boot(console, files):
        uboot = console.uboot
        prefix = "setenv bootargs "
        kernel, original_dtb, initrd = files
        args = env["UBOOT_ARGS"]
        dtb = boot_dtb(original_dtb, variant, selection, args)
        using_dtb = dtb != original_dtb
        if using_dtb and not original_dtb.is_relative_to(ROOT / "tftp"):
            dtb = Path(copyfile(dtb, original_dtb.with_name(dtb.name)))

        def set_bootargs(command, timeout=5):
            if not command.startswith(prefix):
                return uboot(command, timeout)
            uboot("setenv bootargs" if using_dtb else command, timeout)
            output = uboot("printenv bootargs", timeout)
            if using_dtb:
                if b'"bootargs" not defined' not in output:
                    raise RuntimeError("U-Boot still has bootargs that could override the RAM DTB")
            elif f"bootargs={args}".encode() not in output.splitlines():
                raise RuntimeError("U-Boot did not retain the exact candidate bootargs in RAM")
            return output

        with patch.object(console, "uboot", set_bootargs):
            original_boot(console, (kernel, dtb, initrd))

    def return_to_uboot(console, ram):
        # Cancel a partial interactive line before issuing the reboot command.
        sealed["linux_prompt"](console)
        original_return(console, ram)

    def check_radios(console):
        try:
            original_radios(console)
        except RuntimeError:
            # qualify has already verified RAM mounts, read-only MTD, PON and watchdog.
            # Phase 4 with no empty-mailbox probe leaves both radios unregistered.
            command = (
                "phase=$(cat /tmp/hsan-wifi-phase) && printf 'WLAN bring-up phase=%s\\n' \"$phase\" && "
                "test ! -e /sys/class/net/wlan0/phy80211 && "
                "test ! -e /sys/class/net/wlan1/phy80211 && "
                "test ! -e /tmp/.hsan-wifi-bringup-lock && "
                "grep -Fxq 1 /sys/class/net/eth1/carrier && "
                "grep -Fxq 1000 /sys/class/net/eth1/speed && "
                "grep -Fxq full /sys/class/net/eth1/duplex || exit 1; "
                "case \"$phase\" in 4) "
                "dmesg | grep -F 'WOE empty 2/5 ret=' && exit 1; "
                "bringup=/sys/bus/platform/devices/20000000.wifi/bringup; "
                "for attempt in 1 2 3 4 5 6 7 8 9 10; do "
                "printf '%s\\n' woe-verify > \"$bringup\" || exit 1; "
                "word=$(dmesg | sed -n 's/.*WOE steady thread=2 status=\\([0-9a-f]\\{8\\}\\).*/\\1/p' | tail -n 1); "
                "test \"${#word}\" -eq 8 || exit 1; "
                "if [ \"$((0x$word & 0x000c7fff))\" -eq \"$((0x000814fe))\" ]; then "
                "printf 'WLAN refill waiter=%s sample=%s\\n' \"$word\" \"$attempt\"; break; fi; "
                "test \"$attempt\" -lt 10 || exit 1; sleep 0.05; done ;; "
                "5) ;; *) exit 1 ;; esac; /etc/init.d/hsan-wifi start"
            )
            context["SEALED"]["shell"](console, command, timeout=30)
            original_radios(console)
        if variant in ALIGNED_PIE:
            verify_rx_geometry(lambda command: sealed["shell"](console, command),
                               expected.get(BUNDLES["r32"], "N"), require_carrier=True)
        if variant in ("r41", "r42", "r43"):
            verify_gemac2_rps(lambda command: sealed["shell"](console, command))
        if variant == "r43":
            sealed["shell"](console, "grep -Fx N /sys/module/hsan_pie/parameters/rx_refill_batch8")

    image = "r30" if variant == "r32" else variant
    context.update(TFTP=ROOT / "tftp/stage8a5_perf_max" / image, verify_identity=verify, check_radios=check_radios)
    sealed["boot"] = boot
    sealed["return_to_uboot"] = return_to_uboot
    if image in ("r22", "r24", "r25", "r27", "r28", "r29", "r30", *EQM_QUEUES):
        context["inspect"] = lambda directory: inspect_changed_board_bundle(context, directory, image)


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in TOOLS:
        raise SystemExit(f"Usage: {Path(sys.argv[0]).name} {{uart,dbdc}} [options]")
    mode = sys.argv.pop(1)
    for option in ("--he160-link-settle", "--he160-integrity-load", "--he160-integrity-p4",
                   "--he160-integrity-p4-headers",
                   "--he160-reassociate-on-rate-miss", "--ch6-downlink-udp", "--he160-eqm-queues",
                   "--ch6-eqm-queues", "--he160-eqm-active", "--ch6-wcpu-rate-context"):
        if option in sys.argv and (mode != "dbdc" or "--profile" not in sys.argv):
            raise SystemExit(f"{option} requires dbdc --profile")
    tool = SEALED / TOOLS[mode]
    invoke = run_path(str(tool))["main"]
    context = invoke.__globals__
    context["OUT"] = RESULTS
    choices = [bundle for bundle in (*BUNDLES, "r2", "r41", "r43") if f"--{bundle}" in sys.argv]
    variant = selection = None
    if choices:
        if len(choices) != 1:
            raise SystemExit("Select one RAM candidate")
        variant = choices[0]
        index = sys.argv.index(f"--{variant}")
        if index + 1 == len(sys.argv) or "--baseline" in sys.argv:
            raise SystemExit(f"Specify --{variant} with a value and --candidate 9")
        selection = sys.argv[index + 1]
        del sys.argv[index:index + 2]
        if mode == "uart":
            select_bundle(context, variant, selection)
    if mode == "dbdc" and "--profile" in sys.argv:
        sys.argv.remove("--profile")
        link_local = "--ch6-link-local" in sys.argv
        udp_uplink = "--he160-udp-uplink" in sys.argv
        udp_p4 = "--he160-udp-p4" in sys.argv
        eqm_queues = "--he160-eqm-queues" in sys.argv
        he160_eqm_active = "--he160-eqm-active" in sys.argv
        he160_link_settle = "--he160-link-settle" in sys.argv
        he160_integrity_load = "--he160-integrity-load" in sys.argv
        he160_integrity_p4 = "--he160-integrity-p4" in sys.argv
        he160_integrity_p4_headers = "--he160-integrity-p4-headers" in sys.argv
        he160_reassociate = "--he160-reassociate-on-rate-miss" in sys.argv
        wcpu_peer = "--ch6-wcpu-peer" in sys.argv
        if wcpu_peer:
            sys.argv.remove("--ch6-wcpu-peer")
        mode_index = sys.argv.index("--mode") if "--mode" in sys.argv else len(sys.argv)
        test_mode = next(iter(sys.argv[mode_index + 1:mode_index + 2]), "full")
        if link_local:
            sys.argv.remove("--ch6-link-local")
            if test_mode != "ch6-bisect" or "--he20-static" in sys.argv:
                raise SystemExit("--ch6-link-local requires --mode ch6-bisect and DHCP-independent addressing")
        if udp_uplink:
            sys.argv.remove("--he160-udp-uplink")
            if test_mode not in ("full", "he160-5g", "reload-he160"):
                raise SystemExit("--he160-udp-uplink requires a HE160 throughput mode")
        if udp_p4:
            sys.argv.remove("--he160-udp-p4")
            if test_mode not in ("full", "he160-5g", "reload-he160"):
                raise SystemExit("--he160-udp-p4 requires a HE160 throughput mode")
        if eqm_queues:
            sys.argv.remove("--he160-eqm-queues")
            if variant not in EQM_QUEUES or not udp_p4:
                raise SystemExit("--he160-eqm-queues requires an EQM diagnostic image with --he160-udp-p4")
        if he160_eqm_active:
            sys.argv.remove("--he160-eqm-active")
            if variant != "r38" or not eqm_queues:
                raise SystemExit("--he160-eqm-active requires --r38 and --he160-eqm-queues")
        if he160_link_settle:
            sys.argv.remove("--he160-link-settle")
            if test_mode not in ("full", "he160-5g", "reload-he160"):
                raise SystemExit("--he160-link-settle requires a HE160 throughput mode")
        if he160_integrity_load:
            sys.argv.remove("--he160-integrity-load")
            if test_mode not in ("full", "he160-5g", "reload-he160"):
                raise SystemExit("--he160-integrity-load requires a HE160 throughput mode")
        if he160_integrity_p4:
            sys.argv.remove("--he160-integrity-p4")
            if test_mode not in ("full", "he160-5g", "reload-he160"):
                raise SystemExit("--he160-integrity-p4 requires a HE160 throughput mode")
        if he160_reassociate:
            sys.argv.remove("--he160-reassociate-on-rate-miss")
            if not he160_link_settle or test_mode not in ("full", "reload-he160"):
                raise SystemExit("--he160-reassociate-on-rate-miss requires --he160-link-settle and reloads")
        ch6_load = "--ch6-load" in sys.argv
        if ch6_load:
            sys.argv.remove("--ch6-load")
        ch6_p4 = "--ch6-p4" in sys.argv
        if ch6_p4:
            if not ch6_load:
                raise SystemExit("--ch6-p4 requires --ch6-load")
            sys.argv.remove("--ch6-p4")
        ch6_rate_context = "--ch6-wcpu-rate-context" in sys.argv
        if ch6_rate_context:
            sys.argv.remove("--ch6-wcpu-rate-context")
            if not (ch6_load and wcpu_peer and test_mode in ("he20", "ch6-he160", "full")):
                raise SystemExit("--ch6-wcpu-rate-context requires routed CH6 load and --ch6-wcpu-peer")
        ch6_downlink_udp = "--ch6-downlink-udp" in sys.argv
        if ch6_downlink_udp:
            sys.argv.remove("--ch6-downlink-udp")
            if test_mode not in ("he20", "full"):
                raise SystemExit("--ch6-downlink-udp requires a routed CH6 throughput mode")
        ch6_eqm_queues = "--ch6-eqm-queues" in sys.argv
        if ch6_eqm_queues:
            sys.argv.remove("--ch6-eqm-queues")
            if not ch6_downlink_udp:
                raise SystemExit("--ch6-eqm-queues requires --ch6-downlink-udp")
        irq_cpu = None
        if "--wireless-irq-cpu" in sys.argv:
            index = sys.argv.index("--wireless-irq-cpu")
            if index + 1 == len(sys.argv) or sys.argv[index + 1] not in ("0", "1"):
                raise SystemExit("--wireless-irq-cpu requires 0 or 1")
            irq_cpu = int(sys.argv[index + 1])
            del sys.argv[index:index + 2]
        index = sys.argv.index("--wired-interface") if "--wired-interface" in sys.argv else len(sys.argv)
        isolate_direct = index + 1 < len(sys.argv) and sys.argv[index + 1] == "enp5s0"
        if he160_integrity_p4_headers:
            sys.argv.remove("--he160-integrity-p4-headers")
            if not he160_integrity_p4 or not isolate_direct:
                raise SystemExit("--he160-integrity-p4-headers requires --he160-integrity-p4 --wired-interface enp5s0")
        with_wireless_profiles(invoke.__globals__, ch6_load, ch6_p4, irq_cpu, isolate_direct,
                               link_local, udp_uplink, wcpu_peer, udp_p4, he160_link_settle,
                               he160_integrity_load, he160_reassociate, he160_integrity_p4,
                               ch6_downlink_udp, eqm_queues, ch6_eqm_queues, he160_eqm_active,
                               he160_integrity_p4_headers, ch6_rate_context)
    if mode == "dbdc" and variant:
        with candidate_session(context["sealed_session"], variant, selection):
            invoke()
    else:
        invoke()


if __name__ == "__main__":
    main()
