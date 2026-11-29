"""Sign the exact release update manifest with the current user's DPAPI key."""
import argparse
import ctypes
import ctypes.wintypes
import json
import os
from pathlib import Path
import re
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

MAX_MANIFEST = 64 * 1024
EXPECTED_PUBLIC_KEY = bytes.fromhex(
    "2444b0bf1d89d905d48066051049e0255161d7dcf7c63d13cc4f8562d05e0774"
)
PLATFORMS = {
    "windows-x86_64": "monario-testnet-update-windows-x86_64.monupd",
    "linux-x86_64": "monario-testnet-update-linux-x86_64.monupd",
    "macos-x86_64": "monario-testnet-update-macos-x86_64.monupd",
    "macos-arm64": "monario-testnet-update-macos-arm64.monupd",
}


class DataBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def read_private_key():
    encrypted_path = Path(os.environ["APPDATA"]) / "Monario" / "update-signing-key.dpapi"
    encrypted = encrypted_path.read_bytes()
    source = ctypes.create_string_buffer(encrypted)
    input_blob = DataBlob(len(encrypted), ctypes.cast(source, ctypes.POINTER(ctypes.c_ubyte)))
    output_blob = DataBlob()
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    if not crypt32.CryptUnprotectData(
        ctypes.byref(input_blob), None, None, None, None, 1, ctypes.byref(output_blob)
    ):
        raise OSError(ctypes.get_last_error(), "Could not unlock the update signing key")
    try:
        raw = ctypes.string_at(output_blob.pbData, output_blob.cbData)
    finally:
        ctypes.WinDLL("kernel32", use_last_error=True).LocalFree(output_blob.pbData)
    if len(raw) != 32:
        raise ValueError("The protected update signing key has an invalid size")
    key = Ed25519PrivateKey.from_private_bytes(raw)
    public = key.public_key().public_bytes_raw()
    if public != EXPECTED_PUBLIC_KEY:
        raise ValueError("The protected key does not match this wallet's pinned update key")
    return key


def validate_manifest(value):
    if not isinstance(value, dict) or set(value) != {
        "schema", "channel", "version", "issued_unix", "expires_unix", "assets"
    }:
        raise SystemExit("Manifest fields do not match the signed update schema")
    if (value["schema"] != 1
            or isinstance(value["schema"], bool)
            or value["channel"] != "testnet"
            or not isinstance(value["version"], str)
            or not re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?", value["version"])
            or not isinstance(value["issued_unix"], int)
            or isinstance(value["issued_unix"], bool)
            or not isinstance(value["expires_unix"], int)
            or isinstance(value["expires_unix"], bool)
            or value["issued_unix"] > int(time.time()) + 300
            or value["expires_unix"] <= int(time.time())
            or value["expires_unix"] <= value["issued_unix"]
            or value["issued_unix"] > 0xffffffffffffffff
            or value["expires_unix"] > 0xffffffffffffffff
            or value["expires_unix"] - value["issued_unix"] > 90 * 24 * 60 * 60):
        raise SystemExit("Manifest version or validity interval is invalid")
    assets = value["assets"]
    if not isinstance(assets, list) or not 1 <= len(assets) <= 4:
        raise SystemExit("Manifest must contain one to four platform update bundles")
    platforms = set()
    for asset in assets:
        if not isinstance(asset, dict) or set(asset) != {"platform", "name", "sha256", "size"}:
            raise SystemExit("Asset fields do not match the signed update schema")
        platform = asset["platform"]
        if (platform not in PLATFORMS
                or platform in platforms
                or asset["name"] != PLATFORMS[platform]
                or not isinstance(asset["sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", asset["sha256"])
                or not isinstance(asset["size"], int)
                or isinstance(asset["size"], bool)
                or not 1 <= asset["size"] <= 512 * 1024 * 1024):
            raise SystemExit("Asset platform, name, digest, size or uniqueness is invalid")
        platforms.add(platform)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SystemExit("Manifest contains a duplicate JSON field")
        result[key] = value
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest", type=Path)
    parser.add_argument("signature", type=Path)
    args = parser.parse_args()
    raw = args.manifest.read_bytes()
    if not raw or len(raw) > MAX_MANIFEST:
        raise SystemExit("Manifest is empty or exceeds the size limit")
    value = json.loads(raw, object_pairs_hook=unique_object)
    validate_manifest(value)
    signature = read_private_key().sign(raw).hex().encode("ascii")
    with args.signature.open("xb") as output:
        output.write(signature)
    print("Signed update manifest written.")


if __name__ == "__main__":
    main()
