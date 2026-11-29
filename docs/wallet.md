# Wallet key and address derivation, version 1

`monario-wallet` derives transparent signing keys and Ironwood private accounts
and produces the network-bound addresses in addresses.md. Its storage module
adds authenticated encryption, transactional index reservation and backup/recovery;
see wallet-storage.md. It performs no network operations, genesis generation or mining. Tests use fixed
public seeds only. No real user seed was generated while implementing this code.

This is an explicitly versioned Monario recovery scheme, not a claim that a seed
can be imported unchanged into a Bitcoin/Zcash wallet. Protocol and independent
security review are required before using it for funds.

## Seed and domain contract

`Seed::from_bytes` imports exactly 32 or 64 high-entropy bytes. It does not parse
passwords, mnemonics or hex text. `Seed::generate` obtains 32 bytes from the OS
CSPRNG using pinned getrandom 0.4.3. Entropy errors fail closed, including partial
fills: there is no time-based, deterministic or weak-RNG fallback. Tests exercise
the generation path through a private injected source without generating real
wallet material. Importing bytes cannot establish their entropy quality.

For HMAC-SHA512(key, message), define the 64-byte domain seed:

    HMAC-SHA512(
        ASCII("Monario/wallet-seed/v1") || 00,
        network_byte || pool_byte || imported_seed
    )

Network bytes are Main=0, Test=1, Regression=2. Pool bytes are transparent=0 and
Ironwood=1. The prefix's final 00 is one NUL byte. The two namespace bytes have
fixed width; seed length is exactly 32 or 64. All networks use the same paths
below on distinct domain seeds. Reusing a seed on another namespace therefore
derives different keys, rather than merely encoding identical keys differently.

This construction is a domain-separated HMAC expansion of high-entropy input,
not password hashing or an entropy source. HMAC and hashes use pinned RustCrypto
implementations; it does not introduce a new primitive. The scheme was selected
explicitly for Monario/network/pool separation and must be retained for recovery.

## Transparent derivation

Use the transparent domain seed as BIP32 input. The path is:

    m / 44' / 5199429' / account' / scope / index

5199429 is `0x004f5645`, a provisional numeric coin type. It is not a
SLIP-44 registration, nor a claim that this number is globally
reserved. Hardened indices use their high bit, with big-endian child serialization
as specified by [BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki).
The hierarchy follows [BIP44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki).

`account` and `index` must be below 2^31. External scope is non-hardened 0;
internal/change scope is non-hardened 1. No arbitrary path or scope string is
accepted. The implementation applies standard BIP32 HMAC master/child rules with
owned zeroizing key and chain-code buffers; libsecp256k1 performs curve operations.
An invalid master scalar, out-of-range tweak or zero-result child returns an error.
The requested index is never silently incremented, wrapped or replaced. A zero
tweak is valid when the resulting scalar is valid, as required by BIP32.

`Seed::transparent_key` returns a redacted `TransparentKey`. Its `public_key()`
is the canonical 33-byte compressed secp256k1 point. `address()` applies
HASH160 = RIPEMD160(SHA256(compressed_public_key)) and encodes an Monario P2PKH
receiver on the same network used for derivation. P2SH addresses represent script
hashes, not a separate single-key derivation path; address encoding supports them
but this key API does not invent a multisig/redeem-script wallet policy.

## Private derivation

Use the private domain seed with orchard 0.16.0's actual
`SpendingKey::from_zip32_seed` at:

    m / 32' / 5199429' / account'

This uses upstream [ZIP32](https://zips.z.cash/zip-0032) Orchard-family hardened
derivation, with a separate Monario Ironwood root domain. It does not enable the
old Orchard value pool. Upstream spending-key validity checks remain mandatory.
The zeroize feature is enabled for orchard and zip32.

`Seed::private_account` returns a redacted `PrivateAccount`. `address(scope,index)`
derives its full viewing key and applies the exact external/internal scope and
88-bit diversifier index through upstream code. Values from 0 to 2^88-1 are valid;
larger values fail. The resulting validated raw receiver is encoded as an Monario
private address on the account's network. There is no transparent fallback.

## Secret ownership and recovery

Seed, transparent-key and private-account wrappers provide no implicit Clone,
Copy, Display, serialization or file persistence. Debug is exactly redacted.
Owned seed/key/chain/tweak/HMAC-output buffers use zeroize; upstream spending-key
and hardened-key types use their enabled zeroizing drop implementations. Controlled native secp256k1
key/scalar instances are additionally erased on scope exit. The native types are
Copy, and upstream temporary viewing material/compiler/register copies cannot be guaranteed erased. This
is best-effort memory hygiene, not protection against memory compromise, swap,
core dumps, hibernation or malicious hardware. No memory-locking claim is made.

Secret access is explicit: `expose_for_backup`, `expose_secret` and
`expose_spending_key` return borrowed material for backup/signing integration.
Callers remain responsible for imported originals and any copies/exports they
create. The library never prints or writes secret material.

Recovering addresses requires the raw seed **and** derivation version 1, network,
account, scope and exact address/diversifier index. The address-format version is
separate from the derivation version. No automatic fallback to another domain,
coin type, network or version is provided. A future wallet must persist and
authenticate its recovery metadata and address issuance state; this stateless
library does not track used indices, discover balances or prevent address reuse.

Mnemonic processing, backup UX, signing policy,
watch-only wallet interfaces, signed replacement/abandonment, account discovery and
independent hardware-wallet interoperability remain separate implementation work.
Encrypted password-based storage and backup/recovery are specified in wallet-storage.md.
Offline explicit-input signing/proving through the scanner is specified in
transaction-construction.md; it does not provide automatic coin selection or broadcast.

## Verification

`tools/wallet_reference.py --check` verifies 48 committed public recovery vectors.
The independent Python uses hashlib/hmac, integer secp256k1 point arithmetic,
BIP32 and the ZIP32 master/child PRFs. It is deliberately non-constant-time,
accepts no user seed, and must never be used as wallet software. The vectors
contain public test secrets and must never receive funds.

Vectors cover 32/64-byte seeds, all networks, accounts 0/1, both scopes and
indices 0/1. Tests compare domain seeds, transparent secrets/chain codes/public
keys/addresses and private account secrets. Private viewing keys recognize the
generated receiver and its scope. Other tests cover upstream BIP32 agreement,
published leading-zero cases, signing and wrong-key rejection, maximum/invalid
indices, namespace isolation, partial entropy failure, zero-tweak/invalid-child
behavior, zeroization traits and debug redaction. A transaction signed with a
public-test-seed-derived key and its decoded P2PKH address passes the actual v6
backend; changing the referenced input value invalidates its signature.

The dev-only bip32 0.6.0 oracle is compared via raw key bytes and chain codes.
Its local extended-private-key Eq routine uses self's secret bytes for both
buffers, so those comparisons intentionally do not use Eq. Production wallet
derivation does not depend on that type, and upstream code was not modified.

Release builds use the existing remap/strip/scan pipeline. Passing these tests
does not establish a complete production wallet or replace independent review.
