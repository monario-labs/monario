# Validated offline block transfer

`monario_chain::transfer` exports and imports portable pages between existing,
explicitly selected durable chains. It starts no transport, selects no launch
parameters and creates no root or database. The node's authenticated
[offline commands](block-transfer-cli.md) expose this core streaming API.
Library callers supply local `Read`/`Write` streams and
exclusive ownership of the destination `DurableChain`.

## Export

`export(source, after, output)` emits at most 128 best-chain successors of the
validated cursor `after`. It authenticates historical canonical bytes, including
authorizations, against the archive summaries recorded during validation. A local
checksum alone cannot authorize changed history, including after trusted checkpoint
restore. The source is immutably borrowed throughout export.

The returned `Page` contains `end` and `blocks`. Use `end` as the next page's cursor;
at the current tip an empty page is valid. If a reorg removes the cursor from the
best chain, export fails rather than silently substituting another anchor. Select
a validated common ancestor before continuing. A page does not attest to network
freshness, chain completeness or an independently trusted checkpoint.

Output failures can leave partial bytes and produce no successful page result.
Export flushes the writer; filesystem durability/atomic publication still belong
to the caller. The API opens no paths and supplies no automatic file replacement.

## Import and trust

`import(destination, input, trusted_now)` checks the exact selected profile and a
locally accepted anchor before allocating a block body. Every record must follow
the previous record's header ID. Each new block goes through the existing canonical
decoder and durable full-validation path: RandomX, ASERT, timestamps, signatures,
proofs, ledger transitions, service records and monetary rules remain mandatory.
Time comes from the caller, never from the page. Work-based selection determines
whether imported side branches become best; the page has no fork-choice privilege.

Already accepted IDs are skipped only after a complete byte comparison with the
locally authenticated canonical body. A matching header ID alone cannot authorize
new signatures/proofs or repair corrupted local storage. Accepted local history
comes from full validation or an independently pinned state checkpoint; the page
cannot establish that checkpoint trust.

On success, `Imported` reports `accepted`, `known` and `end`. The last contiguous
record is not necessarily the selected best tip. No imported bytes become a
transferable validation receipt. Reconcile a separately maintained mempool/wallet
against the final validated chain before using it; this offline API owns neither.

## Format and limits

Each page is a separate stream, ending at EOF. Do not concatenate pages without
separately delimiting their readers. Integers are little-endian and hashes raw:

| Field | Bytes |
|---|---:|
| Magic/version `MONBLK01` | 8 |
| Expected validation profile/root identity | 32 |
| Accepted anchor ID | 32 |
| Record count, 0..128 | 2 |
| For each record: canonical byte length | 4 |
| For each record: canonical block body | bounded length |

Lengths are checked before allocation against the selected block limit and the
5,000,000-byte hard wire ceiling, with a minimum header plus transaction-count
byte. Unknown magic/profile/anchor, excessive counts, discontinuities, truncation,
trailing bytes, malformed encoding and invalid blocks fail closed. The maximum
page body is 128 bounded records, but the implementation processes one block at a
time rather than buffering the page. Existing validation working memory and chain
retention limits still apply. Synchronous I/O and proof work are not preempted;
the caller controls its stream and operational time budget.

## Crashes and partial progress

Import commits each valid new block independently. An input, validation, storage
or trailing-data error may occur **after** a valid prefix has committed. There is
no whole-page rollback. Existing durable storage poisoning rules still apply to
ambiguous writes. Reopen after a storage/process failure, inspect validated state,
and retry the same complete page: exact known records are authenticated and
skipped, while remaining records receive full validation. This cannot duplicate
subsidy or apply transaction effects twice. No wallet claim is released.

## Verification

Memory-only tests cover exact retry after checkpoint restoration, every truncation
of a one-block page, profile/count/length bounds, invalid body commitments,
known-body mutation, noncontiguous records, trailing data after committed progress,
write/flush failure, heavier-fork reorgs and stale export cursors. Child processes
die midway through the first body or after its commit; reopening and full-page
retry recover the validated prefix without double rewards. Real ECDSA-signed
shielding, private transfer and withdrawal blocks are independently imported and
compared for tip, supply and shielded state.

Qualification passed 239 targeted tests on Windows and 236 on rootless isolated
Linux: 91 chain, 128/125 OS-specific node-library, 18 verifier and two node
executable tests per platform. Two existing verifier fixture generators remained
ignored while stored fixtures were verified. Other workspace targets were compiled,
not all rerun. Formatting, strict Windows workspace Clippy and all 156 pinned
RandomX source checks passed. Final scans checked 183 release artifacts per
platform for local UTF-8/UTF-16 paths. All five changed source files matched
byte-for-byte.

Tests use fixed-nonce validation; no genesis creation, nonce search or live network
is performed. Production-scale transfer throughput and independent review remain
outstanding.
