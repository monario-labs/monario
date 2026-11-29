# Validated wallet transaction status

`monario-wallet transaction-status` inspects one authenticated wallet reservation
against an existing, validated local chain. It performs no address scan, signing,
submission or network operation, and never changes a wallet claim or revision.
It closes the gap between historical inbox observations and current chain state.

Use the normal wallet directory/name/network, independently preserved wallet
ID/revision receipt and current password through protected framed stdin, plus:

```text
--chain-directory DIR --manifest NAME --profile HEX --reservation HEX
[--checkpoint TRUSTED_HEX]
```

The reservation is 32 lowercase hex characters. Profile and checkpoint commitments
are 64 lowercase hex characters. Address windows, accounts, rescan switches and
inbox flags are not accepted. Chain opening uses the same existing-file, manifest,
schema, ownership and checkpoint validation as the balance CLI. It does not create
a missing chain. Full replay is the default; a wrong checkpoint never triggers
silent fallback. A checkpoint pin must come from independently validated state.

The chain database needs exclusive ownership: pause its owner or supply a fresh,
separately validated offline copy. A stale local chain can produce a stale
observation. This command does not establish global freshness or finality.

## States and receipts

| State | Meaning at the returned validated tip |
|---|---|
| `unsigned` | No signed transaction ID has been bound to this reservation |
| `confirmed` | The stored transaction effects ID exists in the active ledger |
| `expired` | Not confirmed, and its finite expiry excludes the next block |
| `valid-for-next-block` | Available stored bytes pass the real standalone pending-transaction checks against this tip and match the stored transaction ID |
| `unavailable` | Available bytes cannot currently pass those checks, including spent/immature/missing inputs, private-anchor changes or invalid service context |
| `needs-bytes` | Unconfirmed, unexpired signed record whose raw bytes were explicitly compacted |

Confirmation takes precedence over expiry and missing raw bytes: an already
included transaction does not become unconfirmed because its expiry passes or its
wallet copy is compacted. Reorgs can change any observed state. `unavailable` is
not a permanent invalidity verdict. `valid-for-next-block` does not establish
mempool membership, transaction ordering, relay or future inclusion.

Receipts include the wallet checkpoint/recovery-lock flag, validation profile,
validated tip and height, reservation and transaction ID, expiry height, claim
count, stored-byte availability, checkpoint context and replay mode. Heights are
decimal strings. `chain_confirmation_proven` is true only for `confirmed`;
`confirmation_scope` is explicitly `transaction-effects-id`. It does not attest
that the wallet's exact authorization payload appears in a block.
`mempool_membership_proven` and
`network_delivery_proven` remain false.

## Active-branch confirmation depth

`confirmations` is a decimal string. The inclusion block counts as **one**;
confirmed depth is `validated_tip_height - confirmation_height + 1`.
`confirmation_height` is a decimal string and `confirmation_block` is the
validated inclusion block's hash. Every unconfirmed state reports `"0"` with
both inclusion fields null. These fields are derived together at the returned
tip, never accepted as caller-supplied flags or copied from an earlier receipt.

Only the selected active branch contributes depth. Retained orphan blocks and
database event-row counts do not. A heavier reorg can reset depth to zero, change
the confirming block/height or reduce depth after the same effects ID is included
later. No confirmation count establishes irreversible finality.

`Chain::transaction_confirmation` uses an inclusion-height locator attached to
existing transaction membership keys, then resolves that height on the active
branch through engine-derived skip links. It rechecks the exact transaction's
validated inclusion delta, parent/height consistency and arithmetic bounds.
Invalid locators fail closed, rather than inventing a depth or treating a known
transaction as unconfirmed. No block bodies or wallet transaction bytes are read.

The optimization adds one eight-byte height value to each existing membership
entry, with normal collection allocation overhead. It does not duplicate the
transaction-ID keys or store a second block-hash index. Validated ledger commits
alone control membership; locator maintenance only changes existing height values.
Reorg updates include transactions whose membership stays true but whose inclusion
height changes. Updates occur after the durable event commit, under exclusive
chain ownership; failed writes cannot publish staged locator changes.

Snapshot rows retain the exact v5 membership-key format: no locator height or saved
confirmation count is serialized. After independently authenticating a checkpoint
and validating its metadata, recovery rebuilds heights from the active branch and
requires exact membership coverage with unique inclusion. Full replay derives
heights incrementally. Old checkpoints remain readable and their commitments do
not change merely because locator values are rebuilt.

Lookups use an indexed membership lookup and skip-link traversal instead of a
linear history walk. Startup still has upfront work to load/validate metadata and
rebuild locations; a cold one-shot CLI call includes that cost. This is not an
end-to-end startup latency guarantee. Checkpoint recovery still skips historical
body/proof replay, and checkpoint pins do not establish tail freshness.

The JSON is a local observation, not a transferable inclusion proof or a signed
attestation. Another party must validate its own chain state.

No signed bytes, private notes, nullifiers, seed or password are printed. Returned
IDs and linkage metadata are still privacy-sensitive; protect stdout. Unknown
reservations and wrong-profile records fail instead of borrowing another record's
status. Malformed/unknown flags and failed authentication produce no status output.

## Claims, recovery and bounds

`wallet_scan::pending::status` inspects exactly one selected record and performs
at most one pending verification, within existing transaction limits. Other
reservations cannot force extra proof checks or cross-profile failure of the
selected query. The existing batch `statuses` API retains its behavior. The command
does not persist a status cache or create a new wallet/storage format.

Every state retains all input claims and service-attempt metadata. There is no
abandonment, replacement or automatic expiry/confirmation cleanup. Reading a
recovered wallet is permitted, but does not attest complete pending history,
release its recovery lock or authorize spending.

An output failure or process death can leave a truncated receipt. Discard partial
JSON and repeat the read with trusted pins. The retry reports the current chain
state, which may have changed; it never promises the same observation after a
reorg. It neither recreates a signature nor changes the saved transaction bytes.

## Security, reorg and crash coverage

Tests use public deterministic wallets and real transparent/private v6 signatures
and proofs. They exercise confirmation, heavier reorgs, competing spends, restored
availability, the exact expiry boundary, restart, missing bytes, malformed pending
bytes, unsigned/foreign/unknown records and preservation of recovery locks.
CLI boundary cases cover password/ID/profile/selection errors, rejected extra
flags, checkpoint pins and broken output. Child processes die during partial
output and after complete output while holding the real chain/wallet owners;
reopening preserves exact encrypted state, signed bytes, claims and usable storage.
Depth tests additionally cover spent-output transactions, orphan exclusion,
reinclusion at a different height, checkpoint/full-replay equivalence, forged
checkpoint heights, inconsistent in-memory deltas/heights, cycles and arithmetic
extremes. Confirmed-output crash tests recover exact inclusion fields, then
reorganize the transaction out and require a fresh zero-depth observation.
Index regressions additionally cover forged/stale locations, malformed skip
links, same-height reinclusion, unchanged net membership after relocation, failed
record callbacks, non-serialized locator values and cold checkpoint lookups.
The 4,096-block synthetic metadata fixture's old lookup visited 4,096 nodes; the indexed regression
requires at most 128 visited nodes for sampled old/recent inclusions. A cold
512-block checkpoint lookup requires at most 64, with no historical PoW replay.
These are deterministic work bounds for the tested cases, not timing benchmarks.

These are read-only lifecycle observations, not an independent security audit or
production-readiness certification. Following the previously reported host
compromise, independently review and rebuild on a trusted clean system before
using real secrets or distributing release artifacts.

## Executed validation

Indexed-lookup release validation on 2026-11-01 passed **170 targeted tests
on each platform**: 85 chain tests, 35 scanner tests, 48 wallet CLI library tests
and two standalone wallet-executable tests on Windows x86_64 MSVC and rootless
isolated Ubuntu WSL2. This includes the deterministic lookup bounds, metadata and
checkpoint security cases, real private/transparent depth cases, and storage/output
crashes. Linux used separate filesystem/PID/network
namespaces, verified only loopback/no routes, and the pinned Rust 1.96.0 toolchain
with locked offline dependencies.

The existing 242-block production-maturity construction and 3,840-block archival
CLI cases were filtered; unrelated workspace suites were compiled but not rerun.
Real positive signing/reorg fixtures use the existing two-block test maturity;
the CLI argument/authentication/checkpoint boundary uses production maturity 240.
No production consensus or wallet/storage format changed.

Formatting, strict Windows workspace/all-target release Clippy and verification
of all 156 pinned RandomX source files passed. All 183 final release artifacts on
each platform passed local UTF-8/UTF-16 path scans. Both checkouts used identical
changed source files. No genesis, nonce search, mining or live network was launched.
