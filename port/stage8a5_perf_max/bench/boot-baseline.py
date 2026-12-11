"""Serve an SHA-256-verified HBMB RAM image over the E5 direct link."""

from argparse import ArgumentParser
from getpass import getpass
from hashlib import sha256
from pathlib import Path
from runpy import run_path
from shlex import join, quote
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[3]
IMAGE = "openwrt-hsan-tiangong1-initramfs-9"
REMOTE_BUILD = "/home/hedc/tiangong1-mainline/build"
TFTP_DEP = f"{REMOTE_BUILD}/stage8a4_openwrt_ram/direct-tftp"
RESULTS = ROOT / "analysis/stage8a5_perf_max"
SERVER = "198.18.8.3"
CLIENT = "198.18.8.253"
NIC = "enp5s0"
PARTS = ("uImage", "hsan-tiangong1.dtb", "uInitrd")
TFTP_CLEAN = b"STAGE8A5_TFTP_CLEAN"
SWITCHABLE = (
    "r1", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31", "r32", "r33", "r34", "r35", "r36", "r37", "r38", "r39", "r40", "r41", "r42", "r43",
)


def root_command(client, password, script):
    channel = client.get_transport().open_session(timeout=10)
    channel.set_combine_stderr(True)
    channel.settimeout(15)
    channel.exec_command(join(["sudo", "-k", "-S", "-p", "", "bash", "-c", script]))
    channel.sendall((password + "\n").encode())
    return channel


def check_remote_parts(client, local_image, remote_image):
    command = "sha256sum " + join([f"{remote_image}/{part}" for part in PARTS])
    _, out, err = client.exec_command(command, timeout=30)
    actual = [line.split()[0] for line in out.read().decode().splitlines()]
    if out.channel.recv_exit_status() != 0:
        raise RuntimeError(err.read().decode().strip())
    expected = [sha256((local_image / part).read_bytes()).hexdigest() for part in PARTS]
    if actual != expected:
        raise RuntimeError("Remote image parts differ from local SHA-256 digests")
    print(f"E5 matches the three local SHA-256 digests in {local_image}", flush=True)


def stage_boot_dtb(client, local_image, remote_image, variant, selection):
    bench = run_path(str(Path(__file__).with_name("sealed-bench.py")))
    original = local_image / "hsan-tiangong1.dtb"
    parameters, _ = bench["candidate_parameters"](variant, selection)
    base = run_path(str(ROOT / "port/stage8a_openwrt_ram/bench/stage8a-uart.py"))
    bench["configure_bootargs"](base, parameters)
    derived = bench["boot_dtb"](original, variant, selection, base["UBOOT_ARGS"])
    if derived == original:
        return

    remote_dtb = f"{remote_image}/{derived.name}"
    payload = derived.read_bytes()
    with client.open_sftp() as sftp:
        try:
            with sftp.open(remote_dtb, "rb") as handle:
                remote_payload = handle.read()
        except FileNotFoundError:
            with sftp.open(remote_dtb, "wx") as handle:
                handle.write(payload)
            with sftp.open(remote_dtb, "rb") as handle:
                remote_payload = handle.read()
    if payload != remote_payload:
        raise RuntimeError(f"E5 RAM boot DTB differs from local bytes: {derived.name}")
    print(f"RAM boot DTB {derived.name}: SHA-256 {sha256(payload).hexdigest()}, /chosen/bootargs delta only",
          flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--password-stdin", action="store_true")
    parser.add_argument("--no-fiber-confirmed", required=True, action="store_true")
    bundle_arg = parser.add_mutually_exclusive_group()
    for variant in SWITCHABLE:
        modes = ("off", "on", "align", "both") if variant == "r36" else ("off", "on")
        if variant in ("r41", "r43"):
            modes = ("on",)
        bundle_arg.add_argument(f"--{variant}", choices=modes)
    bundle_arg.add_argument("--r2", metavar="RX_SLOTS[@POLL_US]")
    parser.add_argument("log", type=Path)
    args = parser.parse_args()
    if not args.log.resolve().is_relative_to(RESULTS) or args.log.exists():
        parser.error(f"log must be a new path under {RESULTS}")
    credential = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("E5 password: ")
    remote = run_path(str(ROOT / "tools/remote.py"))
    candidates = [(variant, getattr(args, variant)) for variant in (*SWITCHABLE, "r2") if getattr(args, variant)]
    variant = candidates[0][0] if candidates else None
    image_variant = "r30" if variant == "r32" else variant
    stage = f"stage8a5_perf_max/{image_variant}" if image_variant else "stage8a4_openwrt_ram"
    local_image = ROOT / "tftp" / stage / IMAGE
    remote_image = f"{REMOTE_BUILD}/{stage}/{IMAGE}"
    server_code = (
        "import logging,tftpy; logging.basicConfig(level=logging.INFO); "
        f"tftpy.TftpServer({remote_image!r}, upload_open=lambda *_:None, flock=False)"
        f".listen({SERVER!r},69,timeout=4)"
    )
    with remote["connect"](credential) as client:
        check_remote_parts(client, local_image, remote_image)
        if candidates:
            stage_boot_dtb(client, local_image, remote_image, *candidates[0])
        script = f"""set -eu
exec 9>/run/lock/hsan-stage8a5-enp5s0.lock
flock -n 9
state=$(nmcli -g GENERAL.STATE device show {NIC})
test "$(cat /sys/class/net/{NIC}/carrier)" = 1
test -z "$(ip -4 -o addr show dev {NIC})"
test -z "$(ss -Hlun 'sport = :69')"
saved_managed=yes
case "$state" in 10\ *) saved_managed=no;; esac
server_pid=
addr_added=no
cleanup() {{
    result=$?
    trap - EXIT
    if test -n "$server_pid"; then
        kill -TERM "$server_pid" 2>/dev/null || true
        wait "$server_pid" || true
    fi
    if test "$addr_added" = yes; then ip addr del {SERVER}/24 dev {NIC} || result=1; fi
    nmcli dev set {NIC} managed "$saved_managed" || result=1
    test -z "$(ip -4 -o addr show dev {NIC} to {SERVER}/32)" || result=1
    test -z "$(ss -Hlun 'sport = :69')" || result=1
    restored=$(nmcli -g GENERAL.STATE device show {NIC}) || result=1
    case "$restored" in 10\ *) now_managed=no;; *) now_managed=yes;; esac
    test "$saved_managed" = "$now_managed" || result=1
    if test "$result" = 0; then printf '%s\n' {TFTP_CLEAN.decode()}; fi
    exit "$result"
}}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
nmcli dev set {NIC} managed no
ip addr add {SERVER}/24 dev {NIC}
addr_added=yes
timeout -k 2 200 env PYTHONPATH={quote(TFTP_DEP)} python -B -u -c {quote(server_code)} &
server_pid=$!
read -rt 195 action
test "$action" = CLOSE
"""
        tftp_log = args.log.with_name(args.log.stem + "-e5-tftp.log")
        with tftp_log.open("xb") as log:
            channel = root_command(client, credential, script)
            received = b""
            failure = None
            try:
                while b"Starting receive loop" not in received:
                    output = channel.recv(4096)
                    if not output:
                        raise RuntimeError(f"E5 TFTP rejected the setup. See {tftp_log}")
                    received += output
                    log.write(output)
                    log.flush()
                candidate_arg = [f"--{candidates[0][0]}", candidates[0][1]] if candidates else []
                result = subprocess.run([
                    sys.executable, "-B", str(Path(__file__).with_name("sealed-bench.py")),
                    "uart", "boot", "--candidate", "9", "--no-fiber-confirmed",
                    *candidate_arg,
                    "--tftp-server", SERVER, "--tftp-client", CLIENT, "--log", str(args.log),
                ], check=False)
                return result.returncode
            except BaseException as error:
                failure = error
                raise
            finally:
                try:
                    channel.sendall(b"CLOSE\n")
                    channel.shutdown_write()
                    while output := channel.recv(65536):
                        received += output
                        log.write(output)
                    if channel.recv_exit_status() or TFTP_CLEAN not in received.splitlines():
                        raise RuntimeError(f"E5 TFTP endpoint cleanup unconfirmed. See {tftp_log}")
                except (EOFError, OSError, RuntimeError) as error:
                    if failure is None:
                        raise
                    failure.add_note(str(error))
                finally:
                    channel.close()


if __name__ == "__main__":
    raise SystemExit(main())
