"""Build a revisioned ARMv7 Linux 6.18.65 RAM image without changing prior stages."""

import argparse
from getpass import getpass
from hashlib import file_digest, sha256
from importlib.util import module_from_spec, spec_from_file_location
import io
from pathlib import Path
import re
import shlex
import shutil
import sys
import tarfile
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
STAGE = HERE.parent
ROOT = STAGE.parents[1]
INHERITED = ROOT / "port/stage6m_hw_offload"
INHERITED_BRINGUP = INHERITED / "bringup"
BASE = ROOT / "tftp/stage6k_hw_offload/netfilter-musl"
COP = ROOT / "tftp/stage6l_hw_offload/mainline-cop-v6"
STAGE6K_WOE = ROOT / "port/stage6k_hw_offload/woe"
STAGE6J_FLOW_RULE = ROOT / "port/stage6j_hw_offload/flow"
TARGETS = ROOT / "tftp/stage6n_hw_offload"
REMOTE_REVISIONS = "build/stage6n_hw_offload/revisions"
KERNEL = "uImage-hbmb-stage6b-wifi"
DTB = "hsan-tiangong1-hbmb-stage6b-wifi.dtb"
CONFIG = "kernel-hbmb-stage6f.config"
RAMDISK = "uInitrd-hbmb-stage6b-wifi"
ARP_HELPER = "stage6m-arp"
WIFI = Path("drivers/net/wireless/hisilicon/hsan-wifi")
PIE = Path("drivers/net/ethernet/hisilicon")
PINNED = {
    CONFIG: "836641cd8d12454c62525d7d39401701c62b3841acf89eedd4b1febbcb3113cd",
    DTB: "5ddd612a8fd2eca136a5b6eced1bbcd5ba238422c1b2419dc75d9a48d40171f7",
    RAMDISK: "8340f7c007d3c66b3989d32b941c6187ac5b18640cda4c7ee2fbc5af3628ef2f",
    "fermion-unrelocated-imem.bin": "7d743bd201b5755c9bbde3866ce12a044745232b755c2bf36425579af8636f2b",
    "fermion-status": "623a9f08d7bc4d9e9bdd3de5c4deb808b9c4c5bc39ec942e351a2c719f4b72b1",
}

sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
import remote
from stage3 import verify_manifest


def check_pin(path):
    with path.open("rb") as stream:
        actual = file_digest(stream, "sha256").hexdigest()
    if actual != PINNED[path.name]:
        raise RuntimeError(f"Archived SHA-256 differs for {path}")


def kernel_inputs(directory):
    local = INHERITED / "kernel"
    inputs = {path.relative_to(local): path for path in local.rglob("*") if path.is_file()}
    components = (
        (INHERITED_BRINGUP, WIFI, ("hsan-fermion-start", "hsan-woe-pool", "hsan-woe-ring",
                     "hsan-woe-cop-mailbox", "hsan-woe-pool-canary")),
        (INHERITED / "reloc", WIFI, ("hsan-fermion-reloc",)),
        (STAGE6K_WOE, WIFI, ("hsan-fermion-imem", "hsan-fermion-prepare", "hsan-woe-mqoe",
                            "hsan-woe-flush")),
        (INHERITED / "queues", PIE, ("hsan-woe-fam",)),
        (INHERITED / "woe", PIE, ("hsan-woe-tx",)),
        (INHERITED / "flow", WIFI, ("hsan-ft",)),
        (STAGE6J_FLOW_RULE, WIFI, ("hsan-flow-rule",)),
    )
    for origin, target, names in components:
        for name in names:
            for suffix in (".c", ".h"):
                filename = name + suffix
                inputs[target / filename] = origin / filename
    for folder, name in ((INHERITED_BRINGUP, "hsan-woe-pool-layout.h"),
                         (STAGE6K_WOE, "hsan-woe-ba-ring.h"),
                         (INHERITED / "woe", "hsan-woe-tx.h"),
                         (INHERITED / "reloc", "hsan-fermion-reloc-data.h"),
                         (INHERITED / "reloc", "hsan-fermion-reloc-symbols.h")):
        inputs[WIFI / name] = folder / name

    override = STAGE / "kernel"
    inputs.update({path.relative_to(override): path for path in override.rglob("*") if path.is_file()})
    missing = [source for source in inputs.values() if not source.is_file()]
    if missing:
        raise FileNotFoundError("Candidate source is incomplete:\n" + "\n".join(map(str, missing)))
    if any(path.name == "hsan-fmc.c" for path in inputs):
        raise RuntimeError("The stage overlay must preserve the audited FMC driver")
    archive = directory / "kernel-inputs.tar"
    manifest = directory / "kernel-inputs.sha256"
    files = directory / "overlay.files"
    names = [name.as_posix() for name in sorted(inputs, key=Path.as_posix)]

    with tarfile.open(archive, "w") as package, manifest.open("w", encoding="ascii", newline="\n") as hashes:
        for name in names:
            relative = Path(name)
            if not re.fullmatch(r"[a-zA-Z0-9_./-]+", name) or ".." in relative.parts:
                raise ValueError(f"Unexpected kernel input path {name!r}")
            data = inputs[relative].read_bytes().replace(b"\r\n", b"\n")
            member = tarfile.TarInfo(name)
            member.size = len(data)
            member.mode = 0o644
            package.addfile(member, io.BytesIO(data))
            hashes.write(f"{sha256(data).hexdigest()}  {name}\n")
    files.write_text("\n".join(names) + "\n", encoding="ascii", newline="\n")
    return archive, manifest, files


def pack_ramdisk(destination, baseline, arp_helper=None):
    original = BASE / RAMDISK
    check_pin(original)
    if baseline:
        shutil.copyfile(original, destination)
        return

    spec = spec_from_file_location("ramdisk_format", ROOT / "port/stage6_hw_offload/package-stock-lan.py")
    pack = module_from_spec(spec)
    spec.loader.exec_module(pack)
    header, archive = pack.unpack_image(original.read_bytes())
    entries = list(pack.unpack_entries(archive))
    firmware = COP / "fermion-unrelocated-imem.bin"
    status = COP / "fermion-status"
    for fixture in (firmware, status):
        check_pin(fixture)
    arp = arp_helper.read_bytes()
    if not arp.startswith(b"\x7fELF\x01\x01\x01") or int.from_bytes(arp[18:20], "little") != 40:
        raise RuntimeError("The candidate ARP helper must be a little-endian ELF32 ARM executable")
    additions = {
        "lib/firmware/hsan": (b"", 0o040755),
        "lib/firmware/hsan/fermion-woe.bin": (firmware.read_bytes(), 0o100444),
        "bin/fermion-status": (status.read_bytes(), 0o100755),
        f"bin/{ARP_HELPER}": (arp, 0o100755),
    }
    existing = {path for path, _, _ in entries}
    required = {"lib/firmware", "bin/hostapd", "bin/nft", "bin/iw"}
    if existing & additions.keys() or not required <= existing:
        raise RuntimeError("The inherited Netfilter initrd has unexpected entries")
    trailer = entries[-1][1]
    inode = max(int(archive[offset + 6:offset + 14], 16) for _, offset, _ in entries) + 1
    overlay = b"".join(pack.newc_file(path, data, index, mode)
                       for index, (path, (data, mode)) in enumerate(additions.items(), inode))
    result = pack.pack_image(header, archive[:trailer] + overlay + archive[trailer:])
    _, rebuilt = pack.unpack_image(result)
    if rebuilt[:trailer] != archive[:trailer] or rebuilt[trailer + len(overlay):] != archive[trailer:]:
        raise RuntimeError("An inherited initrd member changed")
    indexed = {path: (offset, data) for path, offset, data in pack.unpack_entries(rebuilt)}
    for path, (payload, mode) in additions.items():
        offset, data = indexed[path]
        if data != payload or int(rebuilt[offset + 14:offset + 22], 16) != mode:
            raise RuntimeError(f"The RAM initrd readback differs for {path}")
    destination.write_bytes(result)


def build(args, password):
    destination = TARGETS / args.revision
    variant = "baseline" if args.baseline else "candidate"
    remote_run = f"{REMOTE_REVISIONS}/{args.revision}"
    script = HERE / "build-stage6n.sh"
    files = [KERNEL, DTB, CONFIG, "flash-layout.tsv", "reserved-memory.txt", "config.diff"]
    if not args.baseline:
        files.extend(("kernel-inputs.sha256", ARP_HELPER))

    TARGETS.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="stage6n-") as name, TemporaryDirectory(dir=TARGETS) as staging:
        inputs = Path(name)
        upload_script = inputs / script.name
        upload_script.write_bytes(script.read_bytes().replace(b"\r\n", b"\n"))
        sources = [upload_script, BASE / CONFIG, BASE / DTB]
        for source in sources[1:]:
            check_pin(source)
        if not args.baseline:
            sources.extend(kernel_inputs(inputs))
            arp_source = INHERITED_BRINGUP / f"{ARP_HELPER}.c"
            upload_arp = inputs / arp_source.name
            upload_arp.write_bytes(arp_source.read_bytes().replace(b"\r\n", b"\n"))
            sources.append(upload_arp)
        image = Path(staging) / "image"
        image.mkdir()
        with remote.connect(password) as client:
            remote.PinnedHostKey().missing_host_key(client, remote.HOST, client.get_transport().get_remote_server_key())
            setup = f"cd ~/{remote.REMOTE_ROOT} && mkdir -p -- {REMOTE_REVISIONS} && mkdir -- {remote_run}"
            if remote.run(client, setup):
                raise RuntimeError(f"Unable to create a new remote revision {remote_run}")
            remote.upload(client, sources, remote_run)
            build_command = shlex.join(("bash", f"{remote_run}/{script.name}", args.revision, variant, str(args.jobs)))
            if remote.run(client, f"cd ~/{remote.REMOTE_ROOT} && {build_command}"):
                raise RuntimeError(f"ARM kernel build or DTB audit failed for {args.revision}")
            remote.download(client, [f"{remote_run}/images/{file}" for file in (*files, "SHA256SUMS")], image)
        hashes = verify_manifest(image, "SHA256SUMS")
        if hashes.keys() != set(files):
            raise RuntimeError("Remote build manifest contains an unexpected file set")
        pack_ramdisk(image / RAMDISK, args.baseline, image / ARP_HELPER)
        with (image / RAMDISK).open("rb") as stream:
            hashes[RAMDISK] = file_digest(stream, "sha256").hexdigest()
        (image / "SHA256SUMS").write_text(
            "".join(f"{digest}  {file}\n" for file, digest in sorted(hashes.items())),
            encoding="ascii", newline="\n")
        verify_manifest(image, "SHA256SUMS")
        if destination.exists():
            raise FileExistsError(destination)
        image.rename(destination)
    print(f"Verified Stage 6n RAM image: {destination}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--baseline", action="store_true", help="use the untouched Stage 6m ARM source seed")
    parser.add_argument("--jobs", type=int, default=16)
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", args.revision):
        parser.error("use a fresh revision name with 1 to 32 lowercase letters, digits or hyphens")
    if args.jobs < 1 or (TARGETS / args.revision).exists():
        parser.error("use a positive job count and an unused revision")
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("Build server SSH password: ")
    build(args, password)


if __name__ == "__main__":
    main()
