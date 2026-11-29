# Canonical block payloads and validated submission

This offline format implements the size accounting already used by the chain
engine. It does not activate a network, select genesis or freeze a reviewed
production protocol. P2P message envelopes and transport are not implemented.

## Payload grammar

    header[144] || CompactSize(transaction_count) || transaction_0 || ...

The header is the version-1 encoding in chain.md. Transactions are self-delimiting
Monario v6 encodings, with the MON7 signing branch and only transparent/Ironwood
pools. There are no per-transaction length prefixes, padding or trailing bytes.
SQLite's separate u32-length-prefixed database encoding remains unchanged.

CompactSize uses one byte for 0..252, 0xfd plus a little-endian u16 for
253..65535, 0xfe plus a little-endian u32 for 65536..4294967295, and 0xff plus a
little-endian u64 above that. Nonminimal forms fail. The block transaction count
must be positive and within the authenticated profile's limits. The exact payload
length, including header and count, must fit `Limits::block_bytes`; each framed
transaction must fit `Limits::transaction_bytes`. Counts cannot cause allocation
or iteration beyond the bounded input and configured limits.

## API and validation boundary

- `wire::decode(bytes, limits, backend)` returns a structurally framed `Block`.
- `wire::encode(block, limits, backend)` checks header encoding, exact transaction
  boundaries and resource limits before producing canonical framing.
- `Chain::submit_encoded(bytes, now)` decodes against its own configured profile,
  then performs the same actual RandomX, ASERT, contextual transaction, proof,
  signature, commitment and monetary checks as `submit`.
- `DurableChain::submit_encoded(bytes, now)` uses that full validation and the
  existing atomic database-before-memory commit. A poisoned handle rejects before
  decoding. Malformed input alone does not poison storage or change state.

Successful decoding is not an acceptance result. It does not establish valid
curve encodings, signatures, proofs, transaction IDs, Merkle roots, monetary
effects or ancestry. Those checks remain in the real v6 backend and chain engine.
Only a successful consensus submission returns `Accepted`.

`TransactionVerifier::transaction_length` is a trusted framing-code boundary,
not a peer-supplied length or a verification receipt. Its default implementation
rejects encoded submission. Custom backends must supply bounded, deterministic
framing with no proof/signature verification or unchecked count allocations.
The codec rejects a backend returning zero or an out-of-bounds transaction length.
Synthetic accepting framers exist only in private tests.

## V6 preflight

The real backend first scans transaction structure without allocating. It checks
the v6 version/group/branch, minimal CompactSize counts, input/output and script
lengths, empty Sapling/old-Orchard slots, Ironwood action lengths/flag grammar,
canonical proof length and authorization widths. It uses upstream action/signature
width constants and `Proof::expected_proof_size` from pinned dependencies.

The existing backend limits of 2,000,000 transaction bytes, 10,000 transparent
inputs/outputs and 4,096 Ironwood actions are enforced before upstream parsing.
Per-profile transaction byte limits can be smaller. Full verification also uses
this preflight for typed submissions and storage replay, then performs canonical
upstream parsing/reserialization and all existing cryptographic checks. No proof
is verified merely to discover a transaction boundary.

The codec takes an already received bounded byte slice. A future transport must
bound message buffers before reading them, plus pending jobs and verification
work. Incremental network reads, peer quotas and synchronization remain separate
work; this library opens no sockets.

## Evidence and limits

Tests cover CompactSize boundaries/nonminimal forms, every truncation of
transparent and real signed/private fixtures, exact resource limits, 253-entry
count framing, impossible counts/scripts, forbidden pools, branch/version errors,
padded proof lengths, trailing bytes and invalid backend lengths. Deterministic
mutations across every byte of a signed/private block payload require byte-exact
reserialization whenever structural decoding succeeds.

A fixed-header test, with no nonce search, exercises actual RandomX and v6
validation through encoded submission and durable restart. A structurally decoded
but changed transaction fails Merkle validation without changing ledger/tip.
Existing signature/proof tampering, subsidy/cap, ASERT, checkpoint, crash and reorg
tests remain in the workspace suite. These checks do not replace independent
protocol review, sustained fuzzing, cross-platform or production-scale validation.
