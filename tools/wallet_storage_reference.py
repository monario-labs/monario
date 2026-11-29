"""Independent libsodium/PyNaCl storage envelope vector. PUBLIC test material only.

Requires an existing PyNaCl installation; never installs packages, reads user
wallets, accepts secrets as arguments or generates wallet material.
"""
from pathlib import Path
import struct
import sys
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt
from nacl.pwhash import argon2id


def vector():
    password = b"public storage interoperability password"
    salt = bytes(range(16, 32))
    nonce = bytes(range(24))
    header = struct.pack("<8sBBBBIII16sBBIQ16s24s", b"MNRVAULT", 1, 0, 1, 1,
                         65536, 3, 1, bytes(range(16)), 0, 1, 0x004F5645, 9, salt, nonce)
    assert len(header) == 94
    plaintext = bytes([0, 32]) + bytes([7]) * 32 + struct.pack("<H", 1)
    plaintext += struct.pack("<IQQ", 0, 3, 1) + (2).to_bytes(16, "little") + (4).to_bytes(16, "little")
    plaintext += bytes(8192 - len(plaintext))
    # libsodium Argon2id uses one lane and version 0x13, matching the fixed profile.
    key = argon2id.kdf(32, password, salt, opslimit=3, memlimit=64 * 1024 * 1024)
    return header + crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, header, nonce, key)


if __name__ == "__main__":
    if sys.argv[1:] not in (["--write"], ["--check"]):
        raise SystemExit("Usage: wallet_storage_reference.py --write|--check")
    expected = vector()
    path = Path(__file__).resolve().parents[1] / "crates/wallet/tests/storage-v1.bin"
    if sys.argv[1:] == ["--write"]:
        path.write_bytes(expected)
    elif path.read_bytes() != expected:
        raise SystemExit("Wallet storage reference vector differs")
    else:
        print("Verified independent libsodium encrypted-wallet vector")
