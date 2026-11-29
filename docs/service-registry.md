# Collateral registry and accumulated archival service

Implemented in `monario_chain::service`, transaction validation, reversible ledger
deltas and durable/checkpoint recovery. Registration and proof records are consensus
checked. Coinbase consensus is independent of this registry.

## Registration and ownership

A registration is an ordinary fee-funded Monario v6 transaction carrying exactly
one canonical reserved zero-valued OP_RETURN record. Its registration ID is the
transaction ID. The record identifies a parent-state unspent P2PKH output of
exactly 1000 MONAR, its compressed owner public key, a DIFFERENT compressed operator
public key. An owner ECDSA signature binds
every field to the chain ID and provisioned root ID. Signatures must be low-S.

Only the owner signature authorizes registration. The operator signs service
responses and does not gain any collateral-spending privilege. Duplicate collateral
or operator keys are rejected, including banned registrations. Collateral remains
an ordinary spendable UTXO, not an escrow or burn. A valid spend removes the entry
before ANY service records in that block are applied, regardless of transaction
ordering. Registering and spending the collateral in the same block is invalid.
The referenced collateral must already exist in the parent state.

`registration_script` creates the owner-authorized record. The wallet constructor
supports `Request::service_record`, including fee-only service transactions. It
checks reserved encoding, wallet/chain state, intent and final verified effects.
Preflight is read-only and is not a transferable acceptance receipt. The real
block validator independently repeats all checks. No node/key/wallet is created
by loading this library; operators must protect their private keys separately.
The wallet CLI now provides [offline operator tools](operator-tools.md) for key
issuance, status, fee-funded registration and archival-proof transaction creation.

Reserved records are provably unspendable and zero-valued, so their outputs are
NOT inserted into the spendable UTXO set. Their original output indices and raw
transaction bytes are preserved. This avoids a new UTXO for every daily proof.

## Bounded daily schedule

Reserved scripts are OP_RETURN followed by one minimal data push, with no trailing
operations. Payloads begin with the seven bytes `MONAR-SVC`, version byte 2 and a
kind byte (0 registration, 1 response, 2 rotation, 3 reactivation). Fields appear in this order:

| Kind | Fields after the prefix |
|---|---|
| Registration | collateral transaction ID (32 bytes), output index (u32 LE), owner compressed key (33), operator compressed key (33), owner signature (64) |
| Response | registration ID (32), period start (u64 LE), challenge-end block ID (32), four samples, operator signature (64) |
| Each sample | data length (u16 LE), chunk data, sibling count (u8), sibling hashes (32 bytes each) |

Signatures use compact ECDSA with low-S enforcement. Their digest is SHA256d of
`Monario/service-signature/v1\0`, chain ID, root ID and the complete payload before
the signature. Unknown versions/kinds, nonminimal reserved pushes and extra bytes
are rejected. Other unrelated OP_RETURN data is not a service record.

These are the chosen version-2 service rules, not runtime peer preferences:

| Rule | Value |
|---|---:|
| Registration confirmations in parent state | 100 |
| Service period | 1,920 blocks, nominally 24 hours |
| Proof response window after period end | 160 blocks, nominally 2 hours |
| Samples per response | 4 |
| Historical chunk bytes | 1,024 |
| Maximum payload | 8,192 bytes |
| Maximum service records in a block | 64 |
| Registry cap | 84,000 identities |
| Identities in one schedule slot | 44 |
| Qualification credit cap | 604,800 seconds |
| Canonical block hard ceiling | 5,000,000 bytes |

If registration is included at height r, the parent at r+99 has 100 confirmations;
the earliest candidate block using that maturity is r+100. Period starts are
aligned at or after the maturity boundary. Registrations take the least-loaded
of 1,920 slots, with slot-number tie-breaking. This can delay the first interval's
start by up to 1,919 blocks; it prevents an adversarial registration burst from
placing all proof deadlines together. Slot assignment is deterministic and is NOT
random reward selection. At most 44 responses are due in one slot, below the
64-record block limit. Inclusion is still subject to miner behavior and fees.

One completed interval earns min(end median time - start median time, 86,400)
seconds ONLY after a timely valid archival response. Median time is the chain's
11-block median, never an operator clock. Faster blocks earn less real-time credit;
a slow interval or timestamp jump cannot grant more than one day at once. Missed
intervals earn zero and preserve earlier credit. At least seven full-credit
intervals are required; more may be needed when observed intervals are shorter.

For start height s, the interval ends at e=s+1,920. Responses are accepted in blocks
e+1 through e+160 inclusive. At e+161 an unfulfilled interval is marked missed.
The cursor advances exactly one interval on success or timeout. Duplicate,
overlapping, late, future and cross-fork responses cannot retroactively earn credit.
The record explicitly binds the challenge block at height e, even if pre-fork
sample bytes happen to be identical. Reorgs reverse both credits and cursor changes.

## Historical-data verification

After full block verification, the engine derives a domain-separated binary Merkle
commitment to the exact canonical block wire bytes, including its header and
transaction authorizations. Leaves bind index, actual chunk length and data. Missing
leaves pad to a power of two using a separate padding domain; the final root also
binds total byte length. Each non-root block retains this derived summary.

For each of four sample positions, challenge hashing binds the chain/root IDs,
registration ID, period start and accepted period-end block ID. Bounded rejection
sampling chooses an old block uniformly from heights 1 through s, then one of its
real chunks. The virtual zero-supply root is never sampled. There is no peer-supplied
choice of historical block or chunk. Response encoding carries the data and exact
Merkle path, with a separate operator signature over the complete response.

Validation needs only authenticated historical summaries and branch ancestry,
not historical bodies. A pruned validator can therefore check the same records.
Summaries must originate from full validation or an independently authenticated
state checkpoint, never from an unauthenticated peer root. Explicit opt-in
[body pruning](pruning.md) now exists; it fails sample reads below the retained
boundary with a clear error rather than treating them as corruption. The response producer reads retained
bodies, checks them against their accepted summaries and fails on missing/corrupt
data. Historical ancestry uses derived skip links rather than a linear walk per
sample. Only one candidate body and small Merkle buffers are needed at a time.

This proves TIMELY ACCESS TO SAMPLES, not uninterrupted physical storage of an
independent complete replica. Refetching, outsourcing, shared archives and miner
challenge grinding/censorship remain limitations. Four samples do not establish
certainty of complete retention. No claim is made that operator software really
performed every validation step merely because it answered a storage challenge.
These are the explicit low-memory sampling tradeoffs selected for this project.

## Scoring, freshness and resource limits

Each established timeout incurs the selected Dash-style floor(66% * max(100,N))
penalty, where N is the parent branch's total registered population. Non-banned
scores decay by one per block; this is stored lazily with a score height, not by
rewriting the entire registry every block. Use `penalty_at(height)` for the decayed
value. Bans are sticky. No subjective pings, peer votes or collateral-node quorum
determine validity. Owner-authorized reactivation and operator-key rotation are
implemented in [service controls](service-controls.md).

An owner can always spend collateral and later register a new output from scratch.

Credit alone is not permanent eligibility. `qualified(height)` also checks
registration maturity, state height, no active ban and proof freshness. Freshness
expires after the next period's response deadline, preventing stale service
records from remaining qualified. Spending collateral removes the entry entirely.

## Coinbase independence

Collateral registrations and archival proofs are validated service metadata. Coinbase consensus does not consult registration eligibility or service scores: a miner may claim the full scheduled subsidy and every validated fee, subject to the ordinary coinbase ceiling. Coinbase maturity is 240 blocks.

At most 64 records are parsed per block, each at most 8 KiB. A proof has four chunks
and at most 12 sibling hashes per chunk. Registry state/index updates are deltas;
there is no full-registry clone or all-node score sweep per block. Deadlines and
slot occupancy are indexed. These bounds do not establish a 1 GB full-node guarantee:
RandomX alone uses a 256 MiB light cache, other chain state remains in memory, and
the existing native build is not qualified for Raspberry Pi/ARM. Large-population
CPU/RAM/bandwidth benchmarks and independent security review remain release work.

## Durable state and compatibility

Validated block-log commits include registrations/proofs before memory publication.
Ledger deltas reverse registration insertion, collateral-spend removal, timeouts,
credits and score updates across branches. Trusted checkpoints contain entries,
historical byte summaries and service undo state. Indexes/skip links rebuild from
validated metadata. Bounds, duplicate identities, impossible credit totals and
future service-state timestamps are checked on restore. Corrupt checkpoints fail
closed; full replay remains available for a valid event log.

The storage-profile fingerprint is now version 3. Old development databases with
the earlier fingerprint are rejected rather than silently reinterpreted. No live
network/database migration is provided; no network has been launched. Encrypted
wallet formats, seed domains, v6 signature domain and linear/tail supply
schedule are unchanged. Payment heights are serialized with service entries and undo state;
the ordered index rebuilds on restore. Future/decreasing/fabricated payment
heights and inconsistent payment-only deltas are rejected. A payment transition
must correspond to a positive exact final-slot coinbase UTXO, with its fee share
independently reconstructed from coinbase value and the ledger supply change.
The existing Config still explicitly selects coinbase maturity and
other chain parameters; the real registration test uses the selected 100-block
coinbase maturity. The 2,000,000-byte individual v6 transaction cap is unchanged.

## Verification scope

Tests cover actual 1000 MONAR funding from normal subsidies, real wallet-derived v6
registration/signatures, owner spending, checkpoint-tail replay and reorg restoration
through the real RandomX/v6 backend. Longer seven-day simulations use explicit
test-only transaction/PoW fixtures, with the production registration signatures,
Merkle sampling, time accounting, ledger and storage code. They cover paused
credit, valid deadline boundaries, late/duplicate/cross-fork proofs, operator-signed
bad data, malformed registration/ownership/domain/amount errors and spent collateral.

Child processes terminate before and after the actual block database COMMIT. Reopen
must recover zero or exactly one period's credit. Checkpoint restore, collateral
reorgs, corruption and impossible-credit snapshots are also checked. These tests
are not an audit or production qualification. No genesis, nonce search, mining or
network service is launched.

Payment tests cover deterministic rotation/ties, bans, stale proofs, zero shares,
post-subsidy fee rounding, invalid mandatory outputs, coinbase maturity and
same-block collateral withdrawal. Long simulations establish seven valid service
periods through the real service accounting. Process
termination tests cover both sides of a payment COMMIT, checkpoint reconstruction,
future-height corruption and a reorg undoing qualification and payment history.
Queue ordering and terminal-height arithmetic also have isolated unit fixtures;
those fixtures do not pretend to be independently validated live chains.
