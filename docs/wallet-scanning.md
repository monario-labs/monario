# Offline wallet scanning

`monario-wallet-scan` derives wallet balances and spending witnesses from a
`DurableChain<V6Verifier>`. It accepts no remote blocks, claimed wallet effects,
balance receipts or alternative accepting transaction backend. It does not create
a wallet, genesis, miner, node or network connection.

## Contract

- A `WatchAccount` derives a private full viewing key and a finite, explicit
  P2PKH address window in each transparent scope from the existing version-1
  wallet derivation. The temporary spending keys are dropped. Both private scopes
  and all 88-bit private diversifiers are scanned, not just preissued addresses.
- The scanner binds to the source's full consensus-profile/root identity. It
  rejects duplicate account IDs, duplicate viewing keys, overlapping watched
  scripts, mixed address namespaces, oversized windows and zero capacities.
  The supplied address namespace must be selected by the application alongside
  the chain profile: the existing chain config has no address-network field.
- Sync processes at most the requested number of blocks. All changes in that
  batch are staged; a malformed body, capacity failure or storage error leaves
  the previous projection unchanged. Capacity exhaustion never discards funds.
- Historical bodies are size-bounded and checksummed by the durable reader.
  The scanner also frames/parses the exact Monario v6 transactions, computes
  their effects IDs and authorization digests, and verifies the transaction
  merkle root, resulting Ironwood root and accepted block commitment. A changed
  proof or signature cannot hide behind an unchanged transaction ID. This is
  essential when a trusted checkpoint skipped historical body verification.
  It relies on prior consensus validation and commitment collision resistance;
  it is not an independent replacement for full validation or checkpoint trust.
- Transparent inputs remove watched coins. Outputs record ownership, amounts,
  scripts, creation heights and coinbase status. Balance separates coinbase
  outputs that cannot be spent in the next block under the configured maturity.
- Private trial decryption uses the upstream Ironwood bundle implementation.
  Nonzero received notes retain their scope, diversifier index, memo and derived
  nullifier. Seen spends remove notes. The scanner appends EVERY action's note
  commitment, including other wallets' outputs and padding, and updates all
  retained unspent-note witnesses. Exported paths must reproduce the current
  validated root. Zero-value private outputs are not retained as funds.
- Balances, notes, coins, progress observations and witnesses require the same
  validated best tip. Partial or stale projections fail closed with `NotSynced`.
  Witnesses are not reservations: transaction construction must recheck
  inputs and anchors when constructing/submitting a spend.
- A best-chain reorg restores the retained state at the common ancestor and scans
  only replacement-branch bodies. Outside retained history it replays from the
  root, in bounded batches. There is no fixed undo-depth finality. Side branches
  that do not become best do not disturb the projection.
- A source opened with bounded history (see `storage.md`) may no longer retain the
  header history a cursor needs. If the cursor height is below the source floor,
  or a route would cross evicted ancestry, `sync` fails with `SourceHistory`
  instead of projecting a stale balance. The only recovery is a scan against a
  source that retains the required history; the scanner keeps no per-height state.

## Persistence, privacy and recovery limits

The CLI persists a bounded, authenticated encrypted scan projection inside the
wallet database. Restart restores its frontier, unspent transparent outputs,
private notes/memos/witnesses and observed address lower bounds, then reads only
the appended best-chain bodies. A matching current cache reads no historical
bodies. Chain consensus validation is separate: full replay remains its default;
an independently trusted `--checkpoint` can shorten that validation step.

The cache binds the wallet identity, chain profile/root, account viewing keys,
exact transparent discovery windows, capacities and selected chain-checkpoint
context. A changed scope, absent cache or tip unknown to the validated chain is a
cache miss and starts from the root. A known orphan tip uses retained common-
ancestor state when available; orphaned outputs, spends and observations cannot
survive. Outside the retained window it uses full best-chain replay.
An older authentic cache safely replays its missing tail. It is never a source of
issuance counters, pending claims, recovery completion or global chain freshness.
The current cache format also authenticates each shielded note's creation height
and transaction id for bounded Receive receipts. Caches without that metadata are
a miss and rebuild once from validated blocks; wallet keys, counters, revisions,
claims and signed bytes are unaffected.

Corrupt or malformed cache data fails closed. `--rescan` explicitly bypasses it,
authenticates all selected best-chain bodies and replaces it only after reaching
the validated local tip. Incomplete scans emit no balance and preserve the old
cache. SQLite commits leave old or new authenticated state across process death;
an unchanged successful scan does not rewrite the cache. A successful cache commit
followed by lost stdout is safe to retry. Wallet revision, seed, counters, exact
signed bytes, pending claims and recovery locks are unchanged by cache operations.
Backups omit this disposable state and recovery rebuilds it.

Encryption uses seed-derived, wallet-identity-separated XChaCha20-Poly1305 keys and
fresh OS-random nonces. Only ciphertext enters SQLite and its journals; plaintext
serialization and derived keys use zeroizing buffers. Password rotation preserves
the seed-derived cache key. This does not revoke old copies of a wallet or a seed.
The cache stores one scan scope at a time; switching accounts/windows replaces it
after a complete scan. See [storage format](wallet-storage.md).

With a restored wallet cache, old bodies are intentionally not read again. The
wallet GUI can adopt the local node's one-time `--write-checkpoint` commitment and
pass it to balance, inputs and node startup. That removes repeated historical
consensus replay from ordinary scans: the chain opens from the authenticated
snapshot and validates the later tail, while the encrypted scan cache resumes the
wallet projection. The first node start that creates the checkpoint still performs
full validation, and changing the checkpoint context rebuilds the scan cache once.
When chain validation also uses a trusted checkpoint, corruption confined to a
skipped old body may therefore be discovered only by `--rescan` or a full chain
replay.
Cache authentication attests to the prior local scan; it is not an independent
consensus verifier or evidence that historical disk sectors remain intact.

Full viewing keys and notes are sensitive. Debug output is redacted and owned
memo buffers are zeroized. Upstream key/note objects and compiler-generated copies
have the memory-erasure limitations documented in wallet.md. Memos are untrusted
bytes; applications must not interpret them as markup or executable content.

Observed address progress is only a lower bound from confirmed, non-orphaned
activity. Unused issued addresses, unlisted accounts and addresses beyond the
transparent windows cannot be discovered this way. An empty scan does not prove
that no such addresses exist. The scanner deliberately does NOT manufacture a
complete `RecoveryPlan` or clear the encrypted wallet's recovery gate. Trusted
issuance records and a defined account/window discovery policy are still needed.

Operational limits bound accounts, transparent windows and unspent entries.
The frontier/witness representation does not retain every historical leaf, but
witness updates cost work proportional to the number of unspent private notes.
Staging duplicates the current projection and bounded rollback buffers. First
scan, scope changes and reorgs outside retention are linear in chain history;
ordinary append-only restarts scan the tail. Retained reorgs scan only replacement
bodies, including after process restart.
Serialized cache plaintext is limited to 4 MiB, with checked entry/blob bounds,
strict canonical decoding, note ownership/nullifier and witness-root checks.
Cache capacity exhaustion returns an error without losing the prior projection or
claims. This can bind before the in-memory entry limits. Production-scale
benchmarking and more efficient witness storage remain work
for large wallets; there is no 1 GB peak-memory guarantee.
Account discovery, arbitrary imported scripts/P2SH ownership, transaction history,
outgoing memo recovery and wallet UI are separate work. The scanner's `build`
module adds offline explicit-input construction; see transaction-construction.md.

## Compact scan pages (transport primitive)

`monario_wallet_scan::page` defines a bounded, transport-independent page format
for moving a contiguous best-chain range to a scanner. It creates no socket,
listener, node or chain database.

- `Page::from_chain(source, start_height, max_blocks, max_bytes)` assembles a page
  from a validated `DurableChain<V6Verifier>`. At most 16 blocks and 8 MiB are
  returned; a page is shortened at the tip or byte budget instead of exceeding it.
  Pruned or non-retained history fails closed.
- `encode`/`decode` use the `MONPAGE1` magic and a strict binary layout. Counts,
  lengths, contiguous heights, zero identifiers and trailing bytes are checked
  before allocation or return.
- `verify(chain_id, profile, root, start_height, expected_parent, limits)` checks
  the profile/root/start binding, canonical block decoding, block identity and
  parent linkage, and returns the decoded blocks. `digest()` is a
  domain-separated integrity identifier for a trusted channel or checkpoint.
- `Cursor` is a transport-agnostic client state machine. The first page must start
  at the trusted height and descend from the trusted parent (the root id for a
  fresh scan); every later page must start exactly at the next height and extend
  the previous page. Replays, gaps, reordering, wrong bindings and tampered pages
  leave the cursor unchanged.
- `PageSource` is the transport boundary; the only stream implementation is the
  explicit `TcpPageSource`. `pull` requests single-block pages, verifies each page
  before submission, fully validates and durably commits it through
  `DurableChain::submit_encoded`, and only then advances the cursor. The local
  chain must be exactly at the cursor parent. The source can withhold or censor,
  but cannot forge a block; a failed page leaves cursor and chain unchanged.
  Single-block pages are deliberate because the durable API commits one block at
  a time, and a partial multi-block commit must never advance scan progress.

### Binary page transport

`monario_wallet_scan::page::transport` defines the wire format without opening a
listener in tests:

- a connection starts with exactly 32 token bytes, then one or more 10-byte
  `(start_height, max_blocks)` requests;
- each response is `status u8 || length u32 LE || page bytes`, with `Ok` requiring
  a nonempty page and `AtTip`/`Unavailable` requiring an empty one;
- unknown statuses, oversized lengths, truncation, zero tokens and payload/status
  mismatches fail closed before a page is allocated;
- the token is compared in constant time and no wallet address is part of any
  request.

`TcpPageSource::connect(address, token, timeout)` is the explicit legacy
plaintext client; it performs no connection on construction unless called.
`handle_page_request` and the blocking `serve` helper are the server-side
primitives. The node's own scan server always wraps each accepted socket in an
authenticated Noise session pinned to its published `scan_public_key`; the node
crate also provides `scan_client::SecurePageSource` for the encrypted client.
Use the encrypted, key-pinned path for every endpoint; the plaintext framing in
this crate is a library primitive with no CLI caller.

This is still not a light client: `pull` performs full local validation. It is a
trustless bootstrap transport, not a trustless bandwidth-light scanner.

This is **framing plus a transport core, not a light-client trust model**.
`verify` does not check proof of work, ASERT, signatures, proofs, state transitions
or finality. `pull` closes that gap by fully validating and durably committing
every block locally before the cursor advances; it is a trustless **bootstrap**
path, not a bandwidth-light scanner. A caller must still run `Scanner::sync` after
pulling. The node CLI exposes `--enable-scan`/`--scan-bind`/`--scan-token-file`,
and the wallet CLI exposes `pull-remote` with an optional `--remote-public-key`;
the GUI exposes the endpoint, token file and pinned key. No wallet addresses are
sent: the request carries only a height range. Do not describe this as trustless
remote scanning or as a replacement for full validation.

## Bounded incremental reorg recovery

For each accepted block, the scanner retains a compact reverse delta that exactly
reconstructs the prior frontier, coins, private notes/memos/witnesses and observed
address lower bounds. Deltas are zeroizing buffers in memory and part of the existing
encrypted cache on disk. They contain no signing keys. They cannot roll back
authoritative issuance counters, wallet revisions, recovery locks or pending claims.

Retention is capped at 128 prior blocks and 2 MiB of serialized rollback deltas
(including four-byte record lengths), within the unchanged 4 MiB aggregate cache
plaintext limit. Oldest records are evicted first. Large projections retain fewer
blocks and may retain none; this is not a promise of 128-block coverage for every
wallet or of a particular peak RAM footprint. Unchanged coins, notes, memos and
watch descriptors are reused rather than copied into every retained record.
Witness changes retain only the old bytes needed to reverse the changed portion
of their canonical record. Spent entries retain their previous bytes because they
are no longer available in the child projection.

The encoder aligns the canonical projection's header, collection counts, coins,
notes and address observations by their stable record identities. It trims common
prefixes/suffixes within changed records and merges adjacent reverse edits. Each
delta binds both block IDs, both canonical projection lengths and domain-separated
SHA-256 hashes of both full projections. The hash domain is
`Monario/wallet-rollback/v2\0` (ending in a NUL byte). An edit gives a child-byte
offset, removed child-byte length and length-prefixed bytes to restore. Hashes
include the watch descriptors/profile, so a patch cannot move between scopes.

Application checks child identity/hash/length and the validated parent link,
rejects overlapping/out-of-order/out-of-range edits and bounds output allocation
before copying. The reconstructed parent must match its length/hash and pass the
existing canonical state decoder, including private ownership/nullifier/witness
checks. Regenerating the delta rejects alternate nonminimal encodings even when
they would reconstruct the same bytes. These hashes bind local cache projections;
they do not replace cache AEAD authentication or consensus validation.

Preparing deltas still serializes/hashes the complete projection. Restore and
reorg validation work grows with retained depth and projection size; this is a
storage reduction, not a constant-time recovery claim. Scratch buffers avoid
cloning all wallet maps for each newly scanned block. Production-scale CPU/RAM
and private-witness benchmarks remain necessary.

Restoration reuses each decoded parent's owned canonical bytes, record spans and
computed projection hash as the next delta's child. These are local scratch
values created during the current operation; no validation flags or trusted
hashes are loaded from disk. Every delta still checks both IDs, parent membership,
both lengths, the child hash, a freshly computed parent hash, edit bounds/order,
the full parent decoder and canonical delta regeneration. The parent decoder
still checks every coin owner, private ownership/diversifier/nullifier, witness,
frontier, amount, height and canonical encoding. Reorg rollback uses the same
verified reuse. Cache format, trust requirements, limits and atomicity are unchanged.

The validation walk no longer deep-clones the current wallet maps. Canonical
regeneration reuses already checked byte buffers/spans/hashes instead of repeatedly
serializing both projections. A cache with no retained history performs no delta
hashing or span preparation. Validation still scales with projection size and
history depth; private cryptographic checks are deliberately not skipped.

A test-only pre-optimization restore oracle compares exact state/history bytes,
acceptance/rejection and semantic/witness validation counts. In the synthetic
40,000-output, 16-delta case, both paths fully validate 17 states. Full-state
serialization falls from 66 to 19 passes, and projection hashing from 64 to 17.
A focused Windows release run measured 1,585 ms for the reference path and
1,049 ms for the optimized path. These timings are illustrative, not a performance
guarantee; regression tests assert validation/work counts and exact results rather
than timing thresholds. The fixture uses authenticated synthetic map data with
known validated block metadata; it is not a consensus/UTXO throughput benchmark.

A retention-only synthetic test uses 40,000 watched outputs: its canonical
projection exceeds 2 MiB, so a single old full snapshot would exceed the history
budget. It retains all 128 compact records in less than 64 KiB and keeps the total
cache below 4 MiB. This measures serialized storage, not live-chain throughput or
a production memory guarantee.

On restore, every reconstructed retained state passes the same canonical decoder, scope,
height, note-ownership/nullifier and witness-root checks as the current projection.
Its block must be known to the validated chain. Parent links must form one
contiguous oldest-first sequence ending at the current cached tip's parent.
Malformed, missing-middle, duplicated, reordered or unrelated-branch records fail
closed; they are never silently treated as unavailable history. Authentic legacy
snapshot histories are validated and converted to compact deltas under the same
bounds. The CLI commits that migration even at an unchanged tip, without advancing
the authoritative wallet revision. A legacy cache without history remains readable
and builds history as scanning continues. Older scanners reject the new trailer.

Sync finds the common ancestor using the validated chain's route, restores that
exact retained state and discards orphaned rollback entries. It then authenticates
replacement bodies normally and records their prior states. Projection and
rollback buffers are staged together: a bad replacement body or capacity failure
preserves both original buffers. Partial batches authorize no current balance,
and the CLI never persists an incomplete projection. Reorgs back to a previously
orphaned branch follow the same rules; a retained witness is rechecked against the
current validated shielded root before use.

`Progress.rolled_back` reports the number of orphaned blocks reversed using a
retained ancestor. `Progress.restarted` remains true only for root-replay fallback.
`--max-blocks` counts replacement bodies for a retained reorg, or all replayed
bodies after fallback. `--rescan` still deliberately bypasses all cached state.
Reorgs outside retention remain valid and safely rebuild from history.

Current state and rollback history share one authenticated SQLite cache record.
A process dying before persistence or after a partial branch scan leaves the old
cache. A complete committed replacement survives lost output acknowledgment;
reopening sees either old or new authenticated state and can retry safely. The
existing SQLite transaction crash tests cover both sides of the cache commit;
reorg subprocess tests also check before-scan, partial-scan and committed recovery,
private witnesses and retained exact signed transaction claims. Migration crash
cases exercise both an uncommitted legacy cache and the committed compact format.
Additional subprocesses die after validating the first retained parent, during
both compact-cache restoration and legacy migration. The previous encrypted cache
and authoritative signed claims must survive intact for retry.

### Private-wallet restore work

One restore, legacy migration or retained reorg walk may reuse successful
deterministic private predicates. Note identity keys include the chain profile,
full viewing key and every serialized identity field (nullifier, account, scope,
diversifier index, receiver, value, rho, randomness and version). Witness keys
include the profile, expected validated root, note commitment and complete witness
bytes. Frontier keys include the profile, expected root and complete tree bytes.
Hash indexes only locate candidates: exact key-byte equality is mandatory.
Changed inputs recompute validation; a cache hash is never a validation flag.
Memos are read afresh, and each reconstructed state still checks canonical bytes,
collection bounds, duplicates, scope, height, chain links and deterministic deltas.

These temporary maps share a 2 MiB serialized comparison-key budget and allow at
most 4,096 entries of each kind. Typed note/tree/witness copies and map overhead
are additional memory. At capacity, misses fully recompute; capacity never causes
a successful check to be assumed or funds to be discarded. The maps are dropped
on completion or failure and are not shared across operations or persisted.
Comparison-key buffers are zeroizing; upstream typed objects retain the existing
memory-erasure limitations. Disk formats, cache/history limits and authoritative
wallet state are unchanged.

Before legacy upstream tree/witness decoding, a bounded shape pass rejects invalid
optional tags, oversized vectors, impossible empty witness trees, trailing bytes
and unsafe cursor shapes. Upstream field decoding and root verification remain
required on every distinct input. A fresh restore recomputes its first occurrence
of each predicate even if the same wallet was restored earlier in the process.

A 128-note, 16-pass cryptographic fixture reduces identity and witness-root
evaluations from 2,048 to 128 each. This is a predicate microbenchmark, not complete
cache or consensus throughput. A separate 16-block cache fixture with one private
note checks all 17 reconstructed states and all 14 note records: identity and
witness-root evaluations fall from 14 to one, frontier evaluations from 17 to two,
with byte-identical restored caches. Timings are illustrative; tests assert exact
results and work counts rather than wall-clock thresholds. Large wallets with
changing witnesses benefit less, and the serialized-cache limit still applies.
A Windows release regression run measured 33,567 ms versus 1,713 ms for the
128-note predicate fixture, and 590 ms versus 286 ms for the separate one-note
full-cache fixture. Concurrent test load and hardware affect these timings.

## Verification

Tests connect fixed public private-spend fixtures to the real RandomX/v6 durable
chain. They cover transparent funding, maturity, shielding, private transfer,
withdrawal, current witnesses, nullifier removal, incremental batches, stale-state
refusal, durable restart, heavier conflicting branches and orphaned payout removal.
Negative tests cover capacity atomicity, descriptor/profile errors, altered binding
authorization with unchanged txid and corruption of a checkpoint-skipped body.
An additional projection-kernel test advances an unspent witness over an unrelated
wallet's output. Child processes terminate without destructors before scanning,
after a partial batch and after a complete scan; reopening and replay reproduce
the correct private balance and witness in each case.
These checks do not constitute an independent security audit.

Incremental tests restore actual private witnesses, construct and independently
validate private spends from cached state, compare appended/reorg balances with
full scans, reject scope/key/root/height/format mismatches and authenticate cache
bytes. Storage crash tests terminate before and after initial cache creation and
replacement, preserving the authoritative encrypted vault and signed input claims.

Incremental reorg tests cover restoring a spent private note and witness,
repeated switches between validated branches, malformed/duplicate/reordered/gapped
history, retention count/byte limits, legacy fallback and replacement-body failure
after rollback staging. A CLI test constructs a real private spend using a witness
recovered through a reorg, independently admits it to the mempool and validates
its inclusion in a fixed-nonce block. Reorg subprocess tests exit before scanning,
after partial branch projection and after committing the recovered cache;
reopening preserves correct balances/witnesses and exact signed input claims.

Compact-delta tests include 300 seeded record-change cases, malformed/overlapping/
out-of-range/nonminimal edits, parent/child hash and descriptor binding, exact
witness reconstruction without repeated note plaintext, the 40,000-output
retention case and validated snapshot-to-delta migration. CLI tests verify that
an unchanged-tip upgrade is persisted without changing wallet revision, and reorg
subprocess tests cover crashes around legacy-cache upgrade as well as normal
compact-cache recovery with exact signed claims retained.

Restore optimization tests compare the previous per-delta validation walk with
the optimized path, including exact cache equality and unchanged semantic/witness
validation counts. Correctly authenticated/hash-bound parents with invalid private
ownership, diversifiers, witnesses, nullifiers, frontiers, scripts or address
progress remain errors. Noncanonical edits remain errors even when their output
hashes are valid. Empty-history caches avoid unnecessary delta preparation.

Private reuse tests cover changed identities, viewing keys, profiles, roots,
witnesses, frontiers, preserved memo changes, malformed/truncated encodings and
capacity fallback. Real-chain tests require fresh checks after reopening. Reorg
subprocesses also die after reusing private predicates during compact restore and
legacy migration; retry preserves exact signed claims and removes orphaned funds.

Validation on Windows and rootless isolated Linux passed all 96 targeted
regressions: 29 wallet/storage, 35 scanner/construction, 30 wallet CLI and two
executable tests, including the existing SQLite cache-commit crash cases.
All 183 final release artifacts per platform passed local UTF-8/UTF-16 path scans;
strict workspace Clippy, formatting and all 156 pinned RandomX source checks passed.
The previously qualified unrelated 102-block full CLI construction case was
filtered out; unrelated consensus suites were not repeated. Tests use public
seeds/passwords, synthetic root metadata and fixed nonces; no nonce search, live
listener or peer connection was used.
