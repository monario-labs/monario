# Monario (MONAR)

This repository implements the monetary core, offline RandomX v2/ASERT primitives,
and a header/chain engine with atomic in-memory reorgs. It is
not a complete operational node/wallet application or production release.
No genesis or network has been created. Research copies remain in `../upstream`.

Website: `monario.org`. Pool mining takes an explicit custom endpoint.
Ownership and deployment have not been verified. The pool default is authenticated by the configured pool
public key; naming it here does not make DNS, a certificate, or a service
operator a trust anchor. See [docs/rebrand.md](docs/rebrand.md) for identifier
and wallet compatibility information.

## Monetary contract

- Target mean block interval: 90 seconds.
- Atomic precision: 100,000,000 atoms per MONAR.
- Exact main-era issuance of 21,000,000 MONAR through block 5,256,000; no
  lifetime ceiling because the 0.2 MONAR tail continues forever.
- Genesis subsidy: zero.
- Initial subsidy: 7.7 MONAR.
- Main emission era: 5,256,000 blocks (15 years at 90 seconds), with a gently
  curved decline from 7.7 to 0.2 MONAR and no halvings.
- Block 5,256,000 reaches the 0.2 MONAR tail; every later block pays 0.2 MONAR.
- Integer atom rounding is consensus-defined; main-era issuance is exactly
  **21,000,000 MONAR**. The tail adds **700,800 MONAR per decade**.
- Miners receive 100% of the block subsidy and 100% of validated transaction fees
  during both main and tail emission.
- Coinbase outputs mature after 240 blocks.
- Maximum serialized block: 5,000,000 bytes (fixed, including the header).
- Collateral registrations and sampled service accounting remain available for
  archival-service verification.

Genesis issues zero. The main-era curve and its exact integer rounding are
specified in [the consensus profile](docs/consensus-profile.md). The cumulative
subsidy is exactly 2,100,000,000,000,000 atoms through block 5,256,000; each
subsequent block adds 20,000,000 atoms. Lifetime issuance therefore grows beyond
21 million MONAR.

`Amount` is nonnegative over the full `u64` atomic range, with checked
addition/subtraction and exact
decimal parsing. It is not a signed shielded-pool balance. Decimal parsing is an
application boundary. The v6 backend limits each encoded transparent value and
the absolute shielded value balance to 2,100,000,000,000,000 atoms (21 million
MONAR). This is a per-value encoding limit, not a total-supply cap. Larger
individual transparent outputs or shielded net value transfers must be split.
This bound is part of the consensus profile.

Block timestamps use an eight-byte Unix-seconds encoding with a maximum of
`i64::MAX` for durable storage. Aggregate issued supply and shielded pool balance
use checked 128-bit accounting, bounded by maximum scheduled issuance. Transaction
expiry uses eight-byte absolute heights; durable block heights remain bounded by
signed 64-bit storage. The format and cryptographic integration remain unaudited.
Existing development databases, checkpoints and block data from an incompatible
consensus profile require separate recovery.

## Shielded verification limits

Block size does not bound proof-verification work, so shielded complexity is
limited independently by consensus: at most 64 Ironwood actions per transaction,
70 per block, and a deterministic per-block budget of 1,500 units where a
shielded bundle costs 100 and each action 20. The rules are functions of the
canonical bytes, not of hardware or measured time. The numerical constants are
provisional pending a modest-hardware benchmark. See
[docs/shielded-limits.md](docs/shielded-limits.md).

## Consensus profile

Rules enforced by the binary (monetary schedule, 90-second spacing, block and
transaction limits, shielded limits, smartnode constants and header format) are
versioned and hashed into the network identity together with the per-network
manifest and root. A node, database, checkpoint, wallet or peer with a different
profile fails closed instead of silently diverging. The full list, the recommended
launch values and the rules hash are in
[docs/consensus-profile.md](docs/consensus-profile.md). The trusted root, chain id
and difficulty bits remain explicit launch inputs; no genesis is created here.
The offline `monario-launch template|check` helper emits the recommended manifest
and validates a completed one without touching a database or network.

## Validation

Using the inspected Rust 1.96 toolchain:

    cargo test --workspace --offline --locked
    cargo test --workspace --offline --locked --release
    cargo fmt --all --check
    cargo clippy --workspace --offline --locked --all-targets -- -D warnings

The monetary crate has no third-party dependencies. The PoW crates use pinned
num-bigint and vendored RandomX with a reviewed native build script. No network
services are started by builds/tests. An opt-in TCP driver is implemented. The lockfile is retained. Monetary tests cover subsidy transitions, perpetual tail
emission, an independent u128 issuance accumulator, malformed decimal inputs, the
full atomic amount range, and deterministic arithmetic/decimal round-trip
properties.

## Unimplemented security-critical components

A native [desktop wallet](docs/wallet-gui.md) is implemented as a subprocess front
end for the offline wallet and node CLIs, including explicit node start/stop,
local mining, encrypted backup recovery and bounded account discovery. Complete
recovery of unused issued addresses is impossible from chain data alone. A bounded
historical fee estimator and a one-hop operator-reviewed peer candidate exchange
are implemented; automatic dialing/discovery, wallet RPC, mempool policy and
pruning remain unimplemented. A read-only, token-authenticated
[management RPC](docs/rpc.md) is available through explicit `run`/`mine` flags;
it never exposes wallet or signing operations. [Finality and 51% resistance](docs/finality-and-51.md)
are a design space only: no enforcement or finality rule exists. A bounded
[CPU worker API](docs/cpu-worker.md) uses the existing validated work interface;
it requires an external caller and scheduler. The offline mining-work API adds
portable validated jobs, bounded ancestor-aware fee selection and solved-nonce submission
without performing a nonce search. The node runtime and bounded P2P
synchronization/TCP driver are implemented as explicitly activated APIs and CLI;
discovery and daemonization remain unimplemented. The separate offline wallet CLI
provides encrypted creation, receiving addresses, validated transparent/private
balance scanning, [unsigned transparent/private funding plans](docs/payment-planning.md),
explicit transparent/private transaction construction, stored
signed-byte export, password rotation and encrypted backup/recovery with issuance
and spending locked until trusted recovery verification. Explicit stored signed-byte
submission through a pinned private local inbox feeds the node's real mempool;
publication and historical admission receipts do not prove network delivery.
[Local dependency recovery](docs/inbox-dependencies.md) retries retained
missing-input requests after bounded same-tip mempool growth without signing again.
[Bounded transaction catch-up](docs/transaction-relay.md) retries send pressure and
feeds late peers from the validated pool after chain synchronization.
[Session reannouncement](docs/transaction-reannouncement.md) reoffers retained
transactions after ten minutes under the same budgets, without trusting delivery hints.
[Bounded orphan recovery](docs/orphan-transactions.md) quarantines missing-input
peer transactions and retries them through full validation after state changes.
[Secure parent fetching](docs/parent-fetching.md) requests missing dependencies
from the originating peer with bounded, nonce-matched version-2 messages.
[Verified-payload recognition](docs/verified-payloads.md) suppresses exact live
replays under bounded fingerprint work without trusting transaction IDs alone.
[Reorg package recovery](docs/reorg-packages.md) restores detached parents before
one bounded revalidation pass over their still-pending descendants.
[Offline block transfer](docs/block-transfer.md) streams bounded, profile-bound
history pages through full durable validation with idempotent crash recovery.
[Authenticated known-block synchronization](docs/known-block-sync.md) checks exact
received bodies even when local submission validated the header first.
Authenticated [node CLI import/export](docs/block-transfer-cli.md) adds jailed
files, export no-overwrite rules and per-block recovery without starting a network.
Offline [transaction-status](docs/transaction-status.md) separately reports the
current validated lifecycle state and confirmation depth of one stored transaction,
preserving its claims across expiry, reorg and process death.
[Confirmed transaction lookup](docs/transaction-lookup.md) authenticates exact
historical bytes and exposes an offline node command with current branch depth.
[Bounded archive audits](docs/archive-audit.md) scrub sixteen canonical bodies per
page after checkpoint recovery without saving a blanket archive-trust flag.
Offline validated block assembly is available
through `Chain::build_template`; it performs no nonce search or submission.
A bounded first-seen package mempool and durable encrypted wallet input claims
are implemented; signed replacement/abandonment remains unimplemented.
[Unconfirmed family limits](docs/mempool-topology.md) bound each transaction to
64 ancestors and descendants during local admission, with reorg-safe rebuilding.
[Ancestor-aware selection](docs/package-selection.md) lets admitted high-fee
children lift parents' priority with bounded scoring and atomic revalidation.
`monario-wallet` implements versioned,
network/pool-separated transparent BIP32 and private ZIP32 key/address derivation
with explicit secret exports and zeroizing owned buffers. Its storage module adds
authenticated encrypted files/backups, atomic index reservation, password rotation
and recovery gated on trusted high-water progress.
`monario-wallet-scan` adds bounded offline scanning of a real validated durable
chain, transparent/private balances, spend tracking and current note witnesses.
It restores an authenticated encrypted incremental cache, recovers retained reorgs
and rejects stale/partial balances. Private restoration reuses exact validated
predicates within a bounded operation. Its explicit account/address windows and
observed payment indices are not complete recovery discovery.
Its `build` module constructs self-verified transparent/private v6 payments from
explicit owned inputs, with real signatures/proofs, exact fees and durable owned
change, durable input reservations and encrypted signed-byte recovery.
[Bounded wallet rebroadcast](docs/wallet-rebroadcast.md) revalidates up to eight
retained reservations per explicit local-inbox step, preserving all claims.
Autonomous scheduling and hardware signing are not implemented.
`monario-address` implements network-bound Bech32m P2PKH/P2SH and Ironwood
addresses with strict receiver, checksum and padding validation. Durable storage
uses a validated SQLite event log with full replay
recovery and authenticated state checkpoints. Fast restore requires an independently
trusted checkpoint commitment and fully validates subsequent blocks; production-scale
recovery qualification remains outstanding.
Node and wallet CLIs expose explicit trusted-checkpoint startup; offline
`checkpoint-create` always fully replays before emitting a commitment. See
[checkpoint CLI trust and limits](docs/checkpoint-cli.md).
`monario-v6::V6Verifier` now
provides canonical v6 parsing, script/signature checks, corrected-key Ironwood
proof and authorization checks. The chain ledger maintains reversible note-tree,
anchor, nullifier and pool-balance state. This integration still needs independent
review and broader interoperability qualification before production use. Positive
ECDSA-signed transparent, Ironwood shielding, real private-transfer and withdrawal
fixtures are included and tested through the real verifier and checkpoint/reorg path.

Difficulty parameters remain unresolved. Address identifiers are specified in
the address contract and require protocol review before production freeze. No claims of production
readiness, complete inflation resistance, or audited privacy are made.

See [the PoW contract](docs/pow.md) for implemented verification, exact ASERT
arithmetic, native build requirements, tests and remaining integration boundaries.

See [the chain contract](docs/chain.md) for headers, work-based selection and
reorg handling. Construct `Chain` with `monario_v6::V6Verifier` for actual validation.
See [block assembly](docs/block-assembly.md) for read-only candidate construction,
validated fee/node payment plans, ASERT/seed selection and template limitations.
See [offline mining work](docs/offline-mining.md) for portable job exchange,
transaction selection, stale-work rejection, submission and crash recovery.
See [mempool and reservations](docs/mempool-and-reservations.md) for admission,
reorg/restart handling, wallet version-2 migration and pending recovery requirements.
See [node runtime and P2P](docs/node-runtime.md) for the draft protocol, quotas,
transport activation, memory-only tests, trust boundaries and remaining release work.
See [encrypted transport](docs/encrypted-transport.md) for mandatory Noise framing,
outbound identity pins, deadlines, security tests and operational limits.
See [persistent peers](docs/persistent-peers.md) for encrypted transport identities,
strict trusted-peer JSON, atomic updates, rollback receipts and crash recovery.
See [node CLI](docs/node-cli.md) for offline identity administration, framed
credential input, trusted manifests, existing-chain checks and explicit activation.
See [isolated Linux validation](docs/linux-signal-validation.md) for executed Unix
signal/crash cases, the offline sandbox runner and cross-platform release checks.
`UnavailableV6` remains an explicitly rejecting diagnostic backend, never a fallback.
See [v6 integration](docs/v6.md) for protocol adaptations and test limitations.
See [durable storage](docs/storage.md) for database identity, commits and recovery.
See [block payloads](docs/wire.md) for bounded canonical encoding, v6 preflight and
full validation of encoded submissions, including durable restart.
See [address formats](docs/addresses.md) for prefixes, payloads, expected-network
validation, public reference vectors and receiver interoperability.
See [wallet derivation](docs/wallet.md) for exact recovery domains/paths, seed
handling, public vectors, memory-hygiene limits and remaining wallet work.
See [encrypted wallet storage](docs/wallet-storage.md) for the encryption/file
format, backups, crash behavior and recovery/freshness trust requirements.
See [offline wallet CLI](docs/wallet-cli.md) for receiving/admin commands, validated
scoped balances, explicit offline payments, signed-byte recovery, credential frames
and independent receipt/recovery-lock requirements.
See [local submission](docs/local-submission.md) for private-inbox provisioning,
real mempool admission, retained signed-byte replay, explicit cleanup/rotation
and local authority limits.
See [wallet scanning](docs/wallet-scanning.md) for encrypted incremental restart,
authenticated bodies, private-note witnesses, compact rollback deltas, bounded
private validation reuse during restoration and reorg recovery
and deep-reorg fallback limits.
See [transaction construction](docs/transaction-construction.md) for payment/input
selection, signatures/proofs, fee/change checks and application responsibilities.
See [collateral registry and service accounting](docs/service-registry.md) for
1000 MONAR registration, accumulated qualification, historical sampling, reorg/crash
recovery, service validation and remaining operational limits.
See [offline operator tools](docs/operator-tools.md) for encrypted operator-key
issuance, validated status, registration/proof requests and reorg/crash recovery.
For distribution, use `python tools/build_private.py --test`; this remaps Rust/native
paths, strips native debug metadata, and scans the current runtime dependency
libraries and test executables for local paths, account and workspace names.
It then runs the security suite against that build. Local caches and logs are not release
artifacts and must not be distributed.

## Permission boundary

Implementation does not authorize genesis generation, mining, wallet/key creation,
network launch, blockchain synchronization, publishing, or system-wide installs.
Independent review is required before monetary use.
