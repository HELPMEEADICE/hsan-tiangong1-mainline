"""Install only the sealed Stage 7b-2 board firmware files into a RAM image root."""

from argparse import ArgumentParser
import gzip
from hashlib import file_digest, sha256
from pathlib import Path


SEALED_INITRD = "8a93359737e88cffa2da22c1a70d1d4c9f1abaaeb6e9bd2640bc8e8a404aea6d"
FIRMWARE = {
    "regulatory.db": "7e236caecd939c8ec98be4870bf30422f28ffef2565a38aaaa2d9ddabd0c2641",
    "regulatory.db.p7s": "50332f0db09b8bcc719235ec4985c27377f2cc2f42abb7b5dcf951866c5a888a",
    "hi_wifi/FIRMWARE.bin": "efa939f5ebbcd386474d9a07e918cd8f993c680a3b457f706762f471f385f307",
    "hi_wifi/WCPU_DDR.bin": "c8a574dc0c9f80dd7096306817f7ce90c5d93d45eb2cf0d3b9c11438f258bf9f",
    "hi_wifi/wifi_cali_data.kv": "57427c5b10e50498e8e2102492a953ba8a85bd7835f1d13456df100880dcbfe5",
    "hi_wifi/wifi.cal": "cc8c8b8c4a639ab9417f64cfd19d03085b91d813c2aae3b10d1bc55a30ffbc89",
    "hi_wifi/tg1-rf-config.bin": "72874f37daa4c1f495e55295abc951ebed2dd608aa34d09a69baacb84a7a7c19",
    "hi_wifi/cfg_tg1_6w22c_ipa_6w25c_epa_layer4.ini": "abc7d96f0948f370b683a450fef51ef7317d1d4f9140312f3504687ca4a06e79",
    "hsan/fermion-woe.bin": "7d743bd201b5755c9bbde3866ce12a044745232b755c2bf36425579af8636f2b",
}


def files(image):
    result = {}
    with image.open("rb") as source:
        if file_digest(source, "sha256").hexdigest() != SEALED_INITRD:
            raise ValueError("The source initrd differs from the sealed Stage 7b-2 archive")
        source.seek(64)
        with gzip.GzipFile(fileobj=source) as archive:
            while prefix := archive.read(4):
                if not any(prefix):
                    continue
                header = prefix + archive.read(106)
                if len(header) != 110 or header[:6] != b"070701":
                    raise ValueError("Invalid newc member header")
                size = int(header[54:62], 16)
                length = int(header[94:102], 16)
                full_path = archive.read(length).rstrip(b"\0").decode()
                archive.read(-(110 + length) % 4)
                if full_path == "TRAILER!!!":
                    continue
                relative = full_path.removeprefix("lib/firmware/")
                if full_path.startswith("lib/firmware/") and relative in FIRMWARE:
                    data = archive.read(size)
                    if sha256(data).hexdigest() != FIRMWARE[relative] or relative in result:
                        raise ValueError(f"Invalid firmware member: {full_path}")
                    result[relative] = data
                else:
                    archive.seek(size, 1)
                archive.read(-size % 4)
    if result.keys() != FIRMWARE.keys():
        raise ValueError("The sealed archive is missing required firmware files")
    return result


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("sealed_initrd", type=Path)
    parser.add_argument("rootfs", type=Path)
    args = parser.parse_args()
    for name, data in files(args.sealed_initrd).items():
        path = args.rootfs / "lib/firmware" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(data)
        print(f"{FIRMWARE[name]}  lib/firmware/{name}")
