"""Independent arbitrary-integer ASERT fixture generator; never mines.

Equation/rounding reference:
https://documentation.cash/protocol/forks/2020-11-15-asert.html
Uses 90-second spacing and explicit fixture half-lives, not network defaults.
Run from the repository root: python tools/asert_reference.py
"""
from pathlib import Path


def decode(bits):
    size, mantissa = bits >> 24, bits & 0x7fffff
    return mantissa >> (8 * (3 - size)) if size <= 3 else mantissa << (8 * (size - 3))


def encode(target):
    size = (target.bit_length() + 7) // 8
    word = target << (8 * (3 - size)) if size <= 3 else target >> (8 * (size - 3))
    if word & 0x800000:
        word >>= 8
        size += 1
    return size << 24 | word


def reference(anchor, limit, half_life, height, timestamp):
    numerator = (timestamp - 90 * height) * 65536
    exponent = abs(numerator) // half_life
    if numerator < 0:
        exponent = -exponent
    shifts, fraction = divmod(exponent, 65536)
    factor = 65536 + (195766423245049 * fraction + 971821376 * fraction**2
                      + 5127 * fraction**3 + 2**47) // 2**48
    result = decode(anchor) * factor
    result = result << shifts if shifts >= 0 else result >> -shifts
    return encode(min(decode(limit), max(1, result >> 16)))


rows = ["anchor,limit,half_life,height,time,expected"]
for anchor, limit in [(0x1d00ffff, 0x207fffff), (0x207fffff, 0x2100ffff),
                      (0x01010000, 0x207fffff)]:
    for half_life in [1800, 3600, 10800, 43200, 172800]:
        for error in [-45000, -3601, -3600, -3599, -2, -1, 0, 1, 2, 3599, 3600, 3601, 45000]:
            height, timestamp = 1001, 90 * 1001 + error
            expected = reference(anchor, limit, half_life, height, timestamp)
            rows.append(f"{anchor},{limit},{half_life},{height},{timestamp},{expected}")
path = Path(__file__).resolve().parents[1] / "crates/pow/tests/asert_vectors.csv"
path.write_text("\n".join(rows) + "\n", encoding="ascii")
print(f"Wrote {len(rows)-1} independent ASERT vectors")
