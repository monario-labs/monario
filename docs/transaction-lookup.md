# Authenticated confirmed transaction lookup

`monario_node::lookup::confirmed(source, transaction_id)` returns the exact
canonical transaction bytes, current inclusion block/height/depth and validated
tip, or `None` for no current confirmed inclusion. It includes coinbase and private
transactions. Mempool-only transactions and retained detached branches are never
reported as confirmed. A new lookup after a reorg resolves the selected branch
again; a previously returned receipt has no lasting validity or finality promise.

The active ledger's derived confirmation locator selects the block. Before reading
transaction bytes, lookup calls `authenticated_block_bytes`, which checks disk
integrity and the validated archive summary for the complete canonical body,
including authorization data. It then frames the block and derives canonical
transaction IDs, rejecting missing or duplicate matches as storage errors. It
reads at most one bounded historical block and does not rerun historical RandomX,
signature or private-proof validation. Trust follows full replay or the caller's
independently pinned authenticated checkpoint, never a peer's effects-ID claim.

The new `monario_v6::transaction_id` helper is framing/identity only. Canonical
coinbase data is supported, but the helper does not authenticate signatures,
proofs, expiry, inputs or inclusion. Different authorization bytes can have the
same effects ID. The lookup's whole-block archive authentication, not ID parsing,
permits exact historical bytes to be returned.

## Offline command

    monario-node transaction-get --directory DIR --profile HEX --password-stdin \
      --public-key HEX --revision N --manifest NAME.json --transaction HEX \
      [--checkpoint TRUSTED_HEX]

Use the ordinary protected non-terminal stdin password frame. Existing node
identity authentication and existing-chain/manifest guards run before lookup.
No database/root/identity is created by this command. It constructs no `Node`,
installs no signal handler, opens no transport and accepts no network/inbox/export
flags. Full replay is the default; a bad checkpoint pin never silently falls back.
The chain database requires exclusive ownership, so stop its writer or use a
separate independently validated local copy.

The JSON receipt includes `transaction_hex`, `confirmation_block`,
`confirmation_height`, `confirmations`, `validated_tip` and checkpoint/replay
scope. A missing current inclusion returns `confirmed:false`, null bytes/block/
height and zero depth. This does not distinguish unknown, pending or detached
transactions. A successful lookup binds exact returned bytes to locally validated
historical data; it is not a portable inclusion proof or a signature on the receipt.
Confirmation lookup is by effects ID, not a caller-specified authorization payload.
It establishes neither mempool membership, network delivery nor finality.

Hex output can approach twice the configured transaction-byte limit and reveals
transaction linkage and public ciphertexts. Protect stdout. Reads, errors, partial
receipt output and process death never release wallet claims, change chainwork
selection or add transactions. A failed/partial receipt can be discarded and the
same read-only query repeated; its new depth is computed from the current branch.

Tests cover canonical ID/truncation handling, coinbase and mempool exclusion,
exact signed/private payloads, reorg removal/relocation and restart, checkpoint
history tampering with unchanged effects IDs, forged disk digests, CLI pins and
authentication, failed output and abrupt exit before authentication/mid-receipt.
They use fixed-nonce verification and synthetic external root metadata, never
genesis creation, nonce search or live network launch.

## Qualification

277 targeted tests passed on Windows and 274 on isolated Linux: 98 chain,
158/155 OS-specific node-library, 19 verifier and two node executable tests. All
eight new test entries passed, including the abrupt-exit worker exercised by
its parent. The existing real signed/private payment test additionally checks
exact retrieved bytes against independently validated chain copies. Two existing
expensive verifier fixture generators remained ignored; other workspace targets
compiled but were not executed in this qualification.

Formatting, strict Windows workspace Clippy, 156 pinned RandomX checks and final
local-path scans of 183 release artifacts per platform passed. All ten changed
Rust files match byte-for-byte across the validation copies. Component tests do
not establish production readiness, independent audit or production load limits.
