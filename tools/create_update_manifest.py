"""Create a bounded manifest for the current platform release archives."""
import argparse
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import struct

PLATFORMS = {
    "windows-x86_64": "monario-testnet-update-windows-x86_64.monupd",
    "linux-x86_64": "monario-testnet-update-linux-x86_64.monupd",
    "macos-x86_64": "monario-testnet-update-macos-x86_64.monupd",
    "macos-arm64": "monario-testnet-update-macos-arm64.monupd",
}
MAX_PACKAGE = 512 * 1024 * 1024
MAX_FILE = 256 * 1024 * 1024


def verify_bundle(path, version, platform):
    suffix = ".exe" if platform.startswith("windows") else ""
    expected = sorted(f"{name}{suffix}" for name in (
        "monario-wallet-gui", "monario-wallet", "monario-node", "monario-launch"
    ))
    with path.open("rb") as source:
        if source.read(8) != b"MONUPD01":
            raise SystemExit("Asset is not a Monario update bundle")
        version_length = source.read(2)
        if len(version_length) != 2:
            raise SystemExit("Update bundle is truncated")
        version_length = struct.unpack("<H", version_length)[0]
        if not 1 <= version_length <= 64:
            raise SystemExit("Update bundle has an invalid version field")
        try:
            embedded_version = source.read(version_length).decode("ascii")
        except UnicodeDecodeError as error:
            raise SystemExit("Update bundle version is not ASCII") from error
        if embedded_version != version:
            raise SystemExit("Bundle version must match the manifest version")
        count = source.read(2)
        if len(count) != 2 or struct.unpack("<H", count)[0] != len(expected):
            raise SystemExit("Update bundle must contain exactly four executables")
        seen = []
        for _ in expected:
            record = source.read(42)
            if len(record) != 42:
                raise SystemExit("Update bundle entry is truncated")
            name_length, size = struct.unpack("<HQ", record[:10])
            expected_hash = record[10:]
            if not 1 <= name_length <= 64 or not 1 <= size <= MAX_FILE:
                raise SystemExit("Update bundle entry exceeds its size limit")
            try:
                name = source.read(name_length).decode("ascii")
            except UnicodeDecodeError as error:
                raise SystemExit("Update bundle filename is not ASCII") from error
            if name not in expected or name in seen:
                raise SystemExit("Update bundle contains an unknown or duplicate filename")
            seen.append(name)
            payload_hash = sha256()
            remaining = size
            while remaining:
                chunk = source.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise SystemExit("Update bundle payload is truncated")
                payload_hash.update(chunk)
                remaining -= len(chunk)
            if payload_hash.digest() != expected_hash:
                raise SystemExit("Update bundle executable hash is invalid")
        if seen != expected or source.read(1):
            raise SystemExit("Update bundle is not canonical or has trailing data")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--asset", action="append", required=True, metavar="PLATFORM=FILE")
    parser.add_argument("--output", type=Path, default=Path("update-manifest.json"))
    args = parser.parse_args()
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?", args.version):
        raise SystemExit("Version must be a semantic version")

    now = int(datetime.now(timezone.utc).timestamp())
    assets = []
    seen = set()
    for entry in args.asset:
        platform, separator, filename = entry.partition("=")
        if not separator or platform not in PLATFORMS or platform in seen:
            raise SystemExit("Asset must use a supported, unique PLATFORM=FILE")
        path = Path(filename)
        if path.name != PLATFORMS[platform] or path.is_symlink() or not path.is_file():
            raise SystemExit("Asset filename must match the selected platform update bundle")
        size = path.stat().st_size
        if not 1 <= size <= MAX_PACKAGE:
            raise SystemExit("Asset size is outside the wallet limit")
        verify_bundle(path, args.version, platform)
        digest = sha256()
        with path.open("rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
        assets.append({
            "platform": platform,
            "name": path.name,
            "sha256": digest.hexdigest(),
            "size": size,
        })
        seen.add(platform)

    manifest = {
        "schema": 1,
        "channel": "testnet",
        "version": args.version,
        "issued_unix": now,
        "expires_unix": int((datetime.now(timezone.utc) + timedelta(days=30)).timestamp()),
        "assets": sorted(assets, key=lambda asset: asset["platform"]),
    }
    raw = (json.dumps(manifest, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
    if len(raw) > 64 * 1024:
        raise SystemExit("Manifest exceeds the wallet limit")
    with args.output.open("xb") as output:
        output.write(raw)
    print("Update manifest created. Sign these exact bytes before publishing.")


if __name__ == "__main__":
    main()
