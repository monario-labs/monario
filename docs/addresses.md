# Monario address format, version 1

`monario-address` implements single-receiver transparent and Ironwood payment
addresses. It handles public receiver data only, with no wallet/key generation,
genesis, mining or network activity. These are project-selected development
identifiers requiring protocol review before production freeze.

## Namespaces

| Network | Transparent | Private |
|---|---|---|
| Main | `mont1...` | `monz1...` |
| Test | `testmont1...` | `testmonz1...` |
| Regression | `rmont1...` | `rmonz1...` |

`1` is the Bech32 separator, not part of the human-readable prefix. Transparent
addresses are 47 characters on Main and 51 on Test, or 48 on Regression. Private addresses
are 83 characters on Main, 87 on Test and 84 on Regression. Naming these namespaces does not create
or activate any chain. Wallets must map their authenticated chain profile to the
correct `Network`; callers cannot supply a prefix to the parser to bypass that.

## Exact encoding

Use generic [Bech32m](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki),
with checksum constant `0x2bc830a3`, and convert the entire byte payload below from
8-bit bytes to 5-bit symbols with zero padding. Append the six checksum symbols.
Do not use Bech32's older checksum constant. This is not the SegWit address
grammar: there is no separate 5-bit witness version, witness program or SegWit
script semantics. Bech32m is used as a generic checksummed encoding.

| Receiver | HRP family | Byte payload before 8-to-5 conversion |
|---|---|---|
| P2PKH | transparent | `01 00 || hash160[20]` |
| P2SH | transparent | `01 01 || script_hash160[20]` |
| Ironwood | private | `01 02 || diversifier[11] || pk_d[32]` |

The leading `01` is a full version byte. The following byte is the receiver type.
Hash and raw receiver bytes are copied in their upstream order without reversal.
All payload lengths are exact: 22 transparent bytes or 45 private bytes.

P2PKH/P2SH retain the pinned upstream output-script semantics. Ironwood uses the
canonical 43-byte Orchard-family raw payment receiver from orchard 0.16.0, carried
under Monario's explicit Ironwood type/HRP. The legacy Orchard pool is not enabled.
No Bitcoin, Zcash, Unified Address, Sapling, Base58Check, payment URI or multi-receiver
address is accepted as an Monario address. Unknown versions/types fail rather than
being ignored, truncated or treated as another receiver type.

## API and validation

- `Address::new(network, Receiver::Transparent(...))` binds a P2PKH/P2SH hash
  to a namespace. `TransparentReceiver` re-exports the pinned upstream receiver
  type; it does not inherit upstream textual address prefixes.
- `PrivateReceiver::from_raw([u8; 43])` validates canonical point encoding and
  rejects identity transmission keys using upstream parsing. The wrapper's inner
  value is private, so malformed raw keys cannot be encoded through the typed API.
- `Address::new(network, Receiver::Private(receiver))` binds that validated
  Ironwood receiver. `PrivateReceiver::to_upstream()` supplies it to the existing
  Ironwood builder, without derivation or creation of private keys.
- `Address::decode(text, expected_network)` requires the caller's expected
  network. There is no implicit FromStr implementation that accepts any network.
- `encode()` emits lowercase. Uniform uppercase is accepted and normalizes to
  the same lowercase encoding. Mixed case, whitespace, Unicode/homoglyphs,
  appended URI parameters and trailing data are rejected without repair.
- `script_pubkey()` produces the upstream P2PKH/P2SH script. Private receivers
  return `None` and must use the explicit Ironwood payment path.

Parsing is bounded before checksum work: at most 90 ASCII bytes. The Bech32
crate's general decoder does not enforce this application limit. Monario selects
Bech32m exclusively, validates residual padding bits explicitly, checks the exact
network/family, payload length, version and type, then validates the receiver.
Decoding uses a fixed 45-byte payload buffer. Successful encoding only allocates
the bounded output string. Checksum failures never trigger typo correction.

Checksums detect transcription errors; they are not signatures or authentication.
A valid destination does not prove ownership, availability of spending keys or
correct private receiver derivation. As with the upstream raw receiver parser,
the diversifier/transmission-key relationship cannot be established from the
address alone. Actual spending authorization and conservation remain transaction
and block validation responsibilities.

## Public vectors and tests

`crates/address/tests/vectors.txt` has nine public vectors covering both transparent
types and the private type on all namespaces. `tools/address_reference.py` generates
the Bech32m strings with an independent Python implementation; run it with `--check`
to verify the committed vectors. The private raw receiver is the first published
default_d/default_pk_d pair in orchard 0.16.0's key-component vectors, originating
from [Zcash test vectors](https://github.com/zcash/zcash-test-vectors/blob/master/zcash_test_vectors/orchard/key_components.py).
It contains no newly generated wallet material. Never use test vectors for funds.

Tests check exact strings, scripts, expected-network rejection, uppercase handling,
checksum-variant rejection, unknown versions/types, family mismatches, invalid
points, all truncations, excessive lengths, whitespace/Unicode, and padding aliases
with valid recomputed checksums. Every data-alphabet single-symbol substitution, distinct adjacent
transposition and tested single-character insertion/deletion is rejected for all
nine vectors. Another 1,536 transparent round trips preserve network, type and hash.

The v6 integration test accepts a P2SH spend using the decoded address script and
rejects an incorrect script hash; a decoded private receiver is accepted by the
current Ironwood output builder. These are address/script/builder interoperability
checks, not new proof of complete private-spend wallet compatibility.

Versioned wallet key/address derivation is implemented separately in wallet.md.
Wallet storage, payment URIs, address ownership checks, user payment confirmation
flows and independent protocol/security review remain separate work.
Address implementation does not change subsidy, difficulty or consensus parameters.
