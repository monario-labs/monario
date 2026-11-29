"""Independent public address vectors; no keys, entropy or network operations.

Checksum specification: BIP-350 (BSD-2-Clause). Public raw receiver: orchard
0.16.0 src/test_vectors/keys.rs, first default_d/default_pk_d pair, originating
in zcash-test-vectors/orchard/key_components.py (MIT OR Apache-2.0 upstream).
"""
from pathlib import Path
import sys

ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
PRIVATE = bytes.fromhex(
    "8ff3386971cb64b8e77899"
    "08dd8ebd7de92a68e586a34db8fea999efd2016fae76750afae7ee941646bcb9"
)


def encode(hrp, payload):
    bits = "".join(f"{byte:08b}" for byte in payload)
    bits += "0" * (-len(bits) % 5)
    data = [int(bits[index:index + 5], 2) for index in range(0, len(bits), 5)]
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    checksum = 1
    for symbol in expanded + data + [0] * 6:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ symbol
        for bit, generator in enumerate([0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]):
            if (top >> bit) & 1:
                checksum ^= generator
    checksum ^= 0x2BC830A3
    suffix = [(checksum >> shift) & 31 for shift in range(25, -1, -5)]
    return hrp + "1" + "".join(ALPHABET[n] for n in data + suffix)


def vectors():
    lines = ["# network type payload_hex bech32m; public receiver vectors only"]
    for network, prefix in [("main", ""), ("test", "test"), ("regtest", "r")]:
        for kind in range(3):
            raw = PRIVATE if kind == 2 else bytes(range(20))
            payload = bytes([1, kind]) + raw
            text = encode(prefix + ("monz" if kind == 2 else "mont"), payload)
            assert len(text) <= 90
            lines.append(f"{network} {kind} {payload.hex()} {text}")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    path = Path(__file__).resolve().parents[1] / "crates/address/tests/vectors.txt"
    generated = vectors()
    if sys.argv[1:] == ["--check"]:
        if path.read_text(encoding="ascii") != generated:
            raise SystemExit("Address reference vectors differ")
        print("Verified 9 independent public address vectors")
    elif sys.argv[1:] == ["--write"]:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(generated, encoding="ascii", newline="\n")
    elif not sys.argv[1:]:
        print(generated, end="")
    else:
        raise SystemExit("Usage: address_reference.py [--check|--write]")
