"""Public recovery vectors only. Non-constant-time Python is NOT wallet code.

Uses hashlib/hmac, independent integer secp256k1 arithmetic, BIP32/BIP44 and
ZIP32 Orchard master/child PRFs. Never accepts a user seed or generates entropy.
"""
from functools import lru_cache
from pathlib import Path
import hashlib
import hmac
import sys
from address_reference import encode

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
COIN = 0x004F5645


def add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x, y = a
    u, v = b
    if x == u and (y + v) % P == 0:
        return None
    slope = ((3 * x * x) * pow(2 * y, -1, P) if a == b
             else (v - y) * pow(u - x, -1, P)) % P
    out = (slope * slope - x - u) % P
    return out, (slope * (x - out) - y) % P


@lru_cache(maxsize=None)
def public(k):
    assert 0 < k < N
    out, point, remaining = None, G, k
    while remaining:
        if remaining & 1:
            out = add(out, point)
        point = add(point, point)
        remaining >>= 1
    return bytes([2 + (out[1] & 1)]) + out[0].to_bytes(32, "big")


def mac(key, message):
    return hmac.new(key, message, hashlib.sha512).digest()


@lru_cache(maxsize=None)
def transparent(seed, path):
    if not path:
        output = mac(b"Bitcoin seed", seed)
        k, chain = int.from_bytes(output[:32], "big"), output[32:]
        assert 0 < k < N
        return k, chain
    k, chain = transparent(seed, path[:-1])
    child = path[-1]
    data = b"\0" + k.to_bytes(32, "big") if child >= 1 << 31 else public(k)
    output = mac(chain, data + child.to_bytes(4, "big"))
    tweak = int.from_bytes(output[:32], "big")
    assert tweak < N
    k = (k + tweak) % N
    assert k != 0
    return k, output[32:]


@lru_cache(maxsize=None)
def private(seed, account):
    output = hashlib.blake2b(seed, person=b"ZcashIP32Orchard").digest()
    sk, chain = output[:32], output[32:]
    for child in [32, COIN, account]:
        data = chain + b"\x81" + sk + (child | 1 << 31).to_bytes(4, "little")
        output = hashlib.blake2b(data, person=b"Zcash_ExpandSeed").digest()
        sk, chain = output[:32], output[32:]
    return sk


def vectors():
    lines = ["# PUBLIC TEST SEEDS/SECRETS ONLY. Never use for funds.",
             "# seed network account scope index t_domain key chain pub address p_domain private_key"]
    for seed in [bytes(range(32)), bytes(range(64))]:
        for network, name, prefix in [(0, "main", ""), (1, "test", "test"), (2, "regtest", "r")]:
            td = mac(b"Monario/wallet-seed/v1\0", bytes([network, 0]) + seed)
            pd = mac(b"Monario/wallet-seed/v1\0", bytes([network, 1]) + seed)
            for account in [0, 1]:
                for scope in [0, 1]:
                    for index in [0, 1]:
                        path = tuple([44 | 1 << 31, COIN | 1 << 31, account | 1 << 31, scope, index])
                        k, chain = transparent(td, path)
                        pk = public(k)
                        hash160 = hashlib.new("ripemd160", hashlib.sha256(pk).digest()).digest()
                        address = encode(prefix + "mont", b"\x01\x00" + hash160)
                        fields = [seed.hex(), name, str(account), str(scope), str(index), td.hex(),
                                  k.to_bytes(32, "big").hex(), chain.hex(), pk.hex(), address,
                                  pd.hex(), private(pd, account).hex()]
                        lines.append(" ".join(fields))
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    if sys.argv[1:] not in (["--write"], ["--check"]):
        raise SystemExit("Usage: wallet_reference.py --write|--check")
    expected = vectors()
    path = Path(__file__).resolve().parents[1] / "crates/wallet/tests/vectors.txt"
    if sys.argv[1:] == ["--write"]:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(expected, encoding="ascii", newline="\n")
    elif path.read_text(encoding="ascii") != expected:
        raise SystemExit("Wallet recovery vectors differ")
    else:
        print("Verified 48 independent public wallet recovery vectors")
