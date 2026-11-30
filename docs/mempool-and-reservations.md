# Mempool and durable wallet reservations

`monario_chain::mempool::Mempool` is a bounded, first-seen, in-memory package pool.
It has no listener, broadcaster, miner or background worker. Its caller supplies
trusted policy limits: transaction count, bytes, input claims and minimum absolute
fee. Hard ceilings are 10,000 transactions, 64 MiB of raw bytes, 131,072 input
claims and 131,072 conservatively counted state effects. These are operational
ceilings, not consensus rules or a full-node RAM guarantee.
[Per-transaction family limits](mempool-topology.md) additionally cap unconfirmed
ancestors and descendants at 64 each, including self, with atomic admission and
full rebuilding on removal, confirmation and reorg.

Admission of new payloads uses the same transaction staging and service checks as
blocks. [Exact current payload recognition](verified-payloads.md) can reject a
live duplicate without repeating verification; IDs and digests alone never
authorize different bytes. Real
v6 signatures/proofs, canonical encoding, fees, maturity, private anchors,
nullifiers, balances and duplicates are checked. Transparent children may spend
earlier admitted parents. Private anchors must be confirmed on the parent chain;
pending commitments do not become accepted anchors. Failed admission publishes no
partial state. Cached overlays contain only pending changes, not cloned chain
ledgers. Existing signatures/proofs are not reverified on every ordinary admission.

Service registration/proof collateral references also claim the referenced
outpoint, excluding pending withdrawals. This prevents a package that looks valid
in sequential admission order but fails canonical block service ordering. Conflicts
can be reported by the verifier before the pool's explicit conflict index sees
them; callers must handle both Invalid and Conflict rejections.

There is no replacement-by-fee, orphan queue, negative cache, implicit eviction or
fee-rate estimator. Full pools reject admission. Removing a transaction rebuilds
and revalidates survivors; unavailable descendants are dropped. On tip changes,
cached reads/admissions fail Stale until `synchronize(DurableChain)` revalidates the
new branch. Confirmed parents are removed while still-valid children can survive.
Disconnected transactions are independently reverified in oldest-block order.
Existing missing-input entries get one deferred retry after detached parents are
validated, preserving pending descendants without unbounded retries. See
[reorg package recovery](reorg-packages.md) for ordering, limits and crash behavior.
Resurrection is capped; `resurrection_limited` reports truncation instead of leaving
the pool permanently unusable after a large reorg. Known transaction IDs and
unverified payload digests have distinct rejection-ID types.

`select(chain, coinbase_reserve)` adds deterministic bounded ancestor-package
fee/byte selection, atomic full revalidation and exact block/count budgeting. See
[package selection](package-selection.md) for marginal scores and work limits. Admission
remains first-seen; selection does not replace or evict transactions. See
[offline mining work](offline-mining.md) for the policy, job format and limits.

The runtime separately offers [bounded orphan recovery](orphan-transactions.md).
Its quarantined bytes are unverified, never pool members, and must pass complete
admission after their transparent inputs become available. The mempool itself
retains its immediate fail-closed admission contract.

The pool is ephemeral. Restart creates an empty pool, and initial recovered
admissions are fully reverified. Exact live duplicates can subsequently be
recognized without applying effects again. It never trusts an on-disk validation receipt. Durable wallet
bytes provide local rebroadcast recovery. Pool iteration preserves dependency
order, but selected transactions must still pass the block template builder's
5 MB, count, service-record, miner-claim and full contextual validation checks.

## Wallet signing contract

`build::construct` now always reserves selected public outpoints or private note
nullifiers in the unlocked encrypted wallet after intent/ownership preflight and
before change issuance, signing or proving. All construction paths enforce this;
there is no unreserved signing flag. The resulting authenticated input identities
must exactly match the reservation. The exact signed transaction ID AND canonical
bytes are encrypted and committed before `Constructed` returns bytes.
Shielded padding contributes dummy nullifiers, which are not owned note inputs.
Wallet matching checks owned note spends; consensus and mempool conflict checks
still cover every nullifier, including padding.

`Constructed::reservation` identifies the claim; its checkpoint is now always Some,
even without change. Save the fresh receipt independently. A crash after unsigned
reservation can leave an unused claim. `cancel_unsigned_reservation` permits
explicit cancellation only while no signed transaction has been bound. Failures
after change issuance never rewind the change index. Ambiguous writes poison the
wallet handle and require reopening, following the existing storage contract.

Signed claims do not automatically disappear on confirmation, expiry, reorg,
wall-clock passage or mempool removal. There is deliberately no signed-abandonment
or replacement API in this version. This prevents a deep reorg from silently
exposing a formerly spent input for a different payment, but also means expired
signed transactions keep their inputs reserved. A future explicit cancellation/
replacement design must address that usability limit before production deployment.

`Reservation::expose_transaction()` allows recovery/rebroadcast after reopening.
Never log these bytes or reservation metadata. `wallet_scan::pending::statuses`
recomputes Unsigned/Confirmed/Expired/Pending/Unavailable/NeedsBytes against the
current validated branch, including full verification of available signed bytes.
Status is diagnostic and never releases a claim. Missing/immature/spent inputs,
stale private anchors and invalid service deadlines can make bytes Unavailable.
Scanner balances remain views of the confirmed chain; an application must label
or exclude reserved inputs when displaying an available-to-spend balance.

After independently archiving bytes (for example in a retained confirmed block),
`compact_reservation_bytes` can discard only the wallet's raw copy. It preserves
transaction IDs and every input claim. A reorg may then report NeedsBytes until
the application's archive or retained block log supplies the transaction. No
automatic pruning or loss of a rebroadcast source is implied.

## Encrypted format and recovery

Wallet writes use envelope version 2, with 2,097,152 bytes of fixed padded
plaintext and a 2,097,262-byte envelope. The cipher/KDF, authenticated header
layout, seed domains and database schema are unchanged. Version-1 envelopes remain
readable; the next successful write migrates atomically to version 2. Earlier
applications reject the new format. Preserve backups before updating software.

The authenticated plaintext appends `MNRPEND1`, a u32 reservation count and records
ordered by 16-byte random reservation token. Each record stores token, profile hash,
validated tip, finite expiry, signed-ID presence/ID, u32 raw-byte length/raw bytes,
input count and tagged outpoints/nullifiers. Integers are little-endian. Absent
transaction IDs are all zero; unsigned records have no signed bytes. Unknown tags,
noncanonical flags/order, duplicate tokens/inputs, oversized data and nonzero
padding fail closed. All metadata and raw bytes are inside AEAD, including backups.

Capacity is explicit: 10,000 retained records, 16,384 input claims, 512 transparent
or 32 private inputs per record, 2,000,000 bytes per transaction and the fixed
total plaintext byte budget.
The byte budget may be exhausted earlier than record limits. Compaction/archive
and a reviewed future format expansion are required before exhaustion; claims are
never silently discarded to make room. Owned signed-byte buffers and plaintext
encryption buffers use zeroization; caller exports remain the caller's responsibility.

Backup recovery keeps saved claims and stays blocked until trusted account
high-water progress AND pending history are attested. Build the existing
`RecoveryPlan::from_trusted_scan(...)`, then call `with_trusted_reservations(...)`
with independently trusted complete history, including post-backup activity. An
empty map explicitly attests none. Saved claims are merged without dropping or
rewriting signed identities. A chain scan alone cannot discover every unconfirmed
transaction from another wallet copy. Seed-only recovery, stale backups and
multiple copies still require independent freshness coordination.

## Verification scope

Tests cover first-seen conflicts, transparent dependencies/removal, confirmed
parent survival, invalid/oversized/low-fee admission, collateral claims, real
private nullifier conflicts, reorg resurrection and restart revalidation. Wallet
tests cover duplicate claims, exact signed-byte recovery, backup recovery, raw
compaction without unlocking, legacy migration, malformed records and explicit
recovery attestations. Child processes exit on both sides of the encrypted wallet
COMMIT; reopening must recover the old state or the complete reservation and bytes.
Real signed wallet transactions are confirmed, reorganized out and re-admitted
while their durable claims remain held. Existing chain/wallet crash tests continue
to exercise the same durability and validation code.

The [runtime/P2P library](node-runtime.md) now integrates this pool with explicitly
activated transport. RPC, replacement policy, transaction selection, user-facing
pending controls, large-load qualification and independent review
remain release work. No genesis, nonce search, mining or network launch is performed.
