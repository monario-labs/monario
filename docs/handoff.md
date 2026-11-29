# Monario (MONAR) — pre-launch Rust cryptocurrency: project handoff

This file is a self-contained briefing for a new agent or reviewer. It records
what exists, what was finished most recently, what is missing, the hard
constraints, and the exact validation workflow. It is not a release note and it
does not establish production readiness or an audit.

## 1. Project identity

- **Name:** Monario, ticker **MONAR**.
- **Repository path:** the `monario` project directory.
- **Status:** pre-launch, feature-complete v1 in code, **not production-ready**.
  No genesis has been created, no real chain has run, no audit exists.
- **No Git repository exists.** Do not initialize one, and do not claim an
  independent pre-incident baseline or audit was established.
- **Public domain:** `monario.org`. The miner takes an explicit custom pool endpoint.
- **Design influences:** Monero (tail emission, privacy, CPU mining) and
  Zcash/Orchard (shielded transactions), with Bitcoin-style transparent UTXOs,
  ASERT difficulty and RandomX proof of work.

## 2. Hard constraints for any agent working here

1. **Do not create genesis, search real nonces, mine, bind a listener, or start a
   live network** in tests or tooling. Tests use fake hashers, in-memory streams,
   synthetic externally supplied root metadata, and fixed-nonce validation.
2. **Surgical changes only.** Match existing style and patterns. Do not refactor
   adjacent code.
3. **Fail closed.** Security > performance > behavior > features.
4. **Never claim** the code is bug-free, inflation-proof, secure against all
   attacks, audited, finality-protected, 51%-protected, Stratum V2 compatible,
   launch-ready, or that shares are payouts.
5. Consensus changes require an explicit version bump and frozen identity pins.
   Present current values directly; do not imply an existing public chain history.
6. **Keep local paths out of release builds.** `tools/build_private.py` remaps
   paths and scans artifacts; do not embed absolute paths (for example
   `env!("CARGO_BIN_EXE_*")` fails the scan).
7. Terminal `cd` must be a project-relative path such as `monario`.

## 3. Frozen consensus parameters (v5)

| Item | Value |
|---|---|
| `CONSENSUS_VERSION` | **5** |
| Target block time | **90 seconds** |
| Maximum block size | **5,000,000 bytes exactly** (not 5 MiB) |
| Tail emission | **20,000,000 atoms = 0.2 MONAR per block, forever** |
| Supply model | **21,000,000 MONAR through main-era end; tail continues without a lifetime cap.** |
| Initial subsidy / main era | **7.7 MONAR / 5,256,000 blocks** (15 years) |
| Tail starts | height **5,256,000** (endpoint and every later block pay 0.2 MONAR) |
| Primary issuance through main-era end | **exactly 21,000,000 MONAR** |
| Miner coinbase claim | **100% of subsidy and validated fees in every era** |
| Coinbase maturity | **240 blocks** |
| Transactions per block | 10,000 |
| Transaction size cap | 2,000,000 bytes |
| Inputs/outputs per transaction | 10,000 each |
| Script size cap | 10,000 bytes |
| Retained blocks | 10,000 |
| Shielded actions per tx / block | **64 / 70** |
| Shielded verification cost | `100 + 20 × actions` per tx, **1,380/tx**, **1,500/block** |
| Frozen rules hash | `6a59a1aebeedc1f607ca245b688d9f85ac6436acc3326be22ac1d9dfb6dcff05` |
| Frozen fixture profile | `faa90ed78b0e1c187c9bd781c3cd3ee05f5616c6b3628faf8b0f4474ee929bcb` |

Subsidy model: zero at genesis, 7.7 MONAR at block 1, a gently curved 16-segment
decline to 0.2 MONAR at block 5,256,000, then 0.2 MONAR forever. Integer atom
rounding yields exactly 21,000,000 MONAR through the main-era endpoint; each
later 3,504,000-block decade adds 700,800 MONAR.

Shielded limits are consensus rules, not wall-clock checks. They are still
**provisional** pending a modest-hardware re-benchmark.

## 4. Architecture

Workspace crates:

- root `monario-monetary` — monetary policy, curved issuance and exact supply arithmetic.
- `crates/pow` — ASERT difficulty, PoW checks, fixed test vectors.
- `crates/randomx` — RandomX v2 light-mode integration.
- `crates/chain` — blocks, headers, storage, reorg, mempool, pruning.
- `crates/v6` — transaction format and validation (transparent + Orchard-style
  shielded).
- `crates/address` — `rmonar...` address formats and vectors.
- `crates/wallet` — wallet keys, encrypted storage, scanning/construction.
- `crates/wallet-scan` — validated-chain wallet scanning and bounded page
  transport.
- `crates/node` — node runtime, P2P, RPC, mining, pool, submission inbox, scan
  server.
- `crates/wallet-cli` — offline wallet CLI and `pull-remote`.
- `crates/wallet-gui` — branded desktop wallet with node/mining/smartnode
  controls.

Key node modules:

- `transport/encrypted.rs` — mandatory Noise XX
  (`Noise_XX_25519_ChaChaPoly_SHA256`) P2P and pool transport, bounded records,
  deadlines, key pinning.
- `scan_server.rs` — nonblocking read-only wallet bootstrap server, **now always
  encrypted**.
- `scan_client.rs` — `SecurePageSource`, the key-pinned blocking client for the
  scan transport.
- `mining/cpu.rs` — bounded RandomX light-mode worker, cancellation, inclusive
  nonce ranges, max 4,096 hashes/batch, one shared 256 MiB mining cache per seed.
- `mining/refresh.rs` — polling job manager (not an autonomous loop).
- `mining/pool/{wire,session,link,tcp,ledger}.rs` — encrypted pool protocol,
  share verification, durable share ledger.
- `rpc.rs` — read-only, token-authenticated management RPC.
- `submission/` — local signed-transaction inbox.
- `cli/root.rs` — launch/root-ceremony tooling (`monario-launch template|check
  --strict|root-preimage|root-check|finality-check`).

## 5. What is implemented

### Consensus and chain

- RandomX v2 PoW with ASERT difficulty.
- Full block/transaction validation, signatures, proofs, state transitions,
  durable commit.
- Reorg handling, orphan handling, pruning, trusted checkpoint recovery.
- Mempool, reservations, fee sampling, transaction relay.
- Finality pins as **local operator policy only** (operator or signed-source
  pins, warn/refuse modes), plus a deep checkpoint anchor. **Not consensus
  finality.**

### Privacy and transactions

- Transparent P2PKH and Orchard-style shielded transactions.
- Shielded action/cost limits enforced as consensus rules.
- Encrypted wallet storage and encrypted incremental scan projections.

### Network

- Noise-encrypted P2P with pinned peer keys, bounded framing, quotas, deadlines.
- Read-only management RPC
  (status/block/transaction/mempool/peers/candidates/ping), loopback by default.
- Encrypted, key-pinned wallet page server and client.
- Operator-reviewed one-hop peer candidates; no automatic dialing.

### Mining and pool

- Standalone CPU miner with explicit activation, hardware-bounded workers and a shared light cache,
  cancellation, clean shutdown.
- Automatic job refresh keyed to validated tip, timestamp and ordered mempool
  payloads; old workers cancelled.
- Solo mining over an existing validated chain.
- Pool client mode: custom endpoint, encrypted and authenticated using an
  operator-issued credential.
- Pool server-side library: bounded wire protocol, per-client sessions,
  independent share verification, stale-job handling, per-IP limits, durable
  share ledger.
- **No Stratum V2 interoperability claim.** Shares are policy units, not
  payouts.

### Wallet / GUI

- CLI: create/info/address/service-key/service-status/service-authorize/
  service-step/balance/discover/pull-remote/fee-estimate/inputs/plan-payment/
  construct/transaction-export/transaction-status/rebroadcast-step/submit/
  submission-status/password-change/backup/recover.
- GUI: wallet, send/receive, balance, Node screen (start/stop node, start local
  miner, solo/official/custom pool, remote page bootstrap), Smartnode screen
  (1000 MONAR collateral selection, registration, service
  status/authorization/step), settings.
- `pull-remote` is chain-only, passwordless, full local validation, and
  **requires `--remote-public-key`** (no plaintext fallback).

### Launch and operational tooling

- Launch manifest template and strict checker.
- Root preimage/root check tooling with placeholders that are deliberately not
  valid.
- Repro-build helper `tools/build_private.py` (locked/offline build, local-path
  remap, artifact path scan, runs scanned harnesses).
- Linux signal validation helper `tools/test_unix_signals.py`.

### Latest completed work (this session)

End-to-end 5,000,000-byte block validation harness:

- Added `crates/v6/tests/full_block.rs`, an ignored release-mode harness that
  builds a real durable chain (synthetic externally supplied root, fixed zero
  nonce, easiest supported target, 90-second timestamps) and submits a block of
  **exactly 5,000,000 bytes and 10,000 transactions** through
  `DurableChain::submit_encoded`.
- Funding is a real fixture chain: the height-1 subsidy matures at height 101,
  one fan-out transaction turns it into 9,999 coins of 75,000 atoms, and height
  102 spends every coin in a distinct signed v6 transaction with 9-10 transparent
  outputs.
- Size targeting is exact and deterministic: 6,037 transactions are widened by
  one fixed-size output to fill the size cap and the remaining 80 bytes ride in
  the coinbase's public extra data, so no signature is affected.
- Measured on Windows (i9-14900K, 64 GiB), two runs: assembly plus full body
  validation ~3.9-4.8 s, `submit_encoded` (decode + full revalidation + SQLite
  commit) ~3.1-3.5 s, and full replay after reopening ~68-70 s. Recorded in
  `docs/validation-benchmark.md`.
- No nonce is searched, nothing is mined, no listener or network is opened, and
  no genesis is created. A fixed zero nonce can miss the easiest target with
  probability about 2^-16 per block; the harness fails closed instead of
  searching.
- `monario-node pool-server` now exists: it opens the validated chain, derives a
  stable pool identity, opens or creates the share ledger and runs the
  authenticated listener inside the node loop from a strict `--pool-config`
  manifest. `TcpPool` exposes `poll` (caller clock), `tick` (poll plus node tick)
  and `run` (paced wrapper).
- `monario-node pool-payout` records an exact proportional settlement of an
  operator-declared pot over available units, at most once per period, in one
  transaction. It holds no key, signs nothing and broadcasts nothing; paying the
  listed addresses stays manual.
- `monario-wallet service-supervise` repeats the bounded smartnode step with a
  password read once from protected stdin and dropped after the store unlocks, a
  1..3600 s interval, an optional step cap and an optional stop file. A step error stops
  supervision; there is no timer service or credential persistence. An optional
  `--health-file` writes a bounded public record of steps, stop reason and last
  result for external monitoring. The loop is
  injectable for tests (max-step, stop-file and step-error cases); supervised runs
  cover both an unregistered step and the full archival fixture's real signing and
  publication path.

## 6. Validation status

Authoritative command:

```sh
cd "monario"
cargo fmt --all -- --check
python tools/build_private.py --test
```

The private build:

- compiles locked/offline in release mode,
- remaps local paths,
- scans every release artifact for local UTF-8/UTF-16 paths,
- runs doc tests,
- executes the exact scanned harnesses (never re-link afterward).

Latest recorded full private run (previous session): **successful**, including
chain ~132 tests, node ~250 lib tests, wallet-scan 53, wallet-cli 72+ (4
pull-remote), wallet-gui 22+ (1 pull-remote), monetary 6, rewards 5, pow 7+1, v6
19.

This session re-ran only the focused checks for the new harness:

- `cargo fmt --all -- --check` — clean.
- `cargo clippy -p monario-v6 --all-targets --offline --release -- -D warnings` —
  clean.
- `cargo test -p monario-v6 --offline --release --lib` — 19 passed, 4 ignored.
- `cargo test -p monario-v6 --release --test full_block -- --ignored` — passes and
  reports a 5,000,000-byte, 10,000-transaction block.

The authoritative `python tools/build_private.py --test` was **not** re-run after
adding the harness, so the release artifact path scan and the full scanned test
set still need one run before any distribution.

Focused loop pattern:

```sh
env CARGO_TARGET_DIR=target/<fresh> cargo test -p <crate> --offline --release --lib <filter>
env CARGO_TARGET_DIR=target/<fresh> cargo clippy -p <crate> --all-targets --offline --release -- -D warnings
```

**Never run `cargo test` after `build_private.py`** — it relinks unscanned
binaries and invalidates the artifact scan.

## 7. What is missing

### A. Launch blockers

**Long-term consensus limitation:** block heights and timestamps are bounded by
`i64::MAX`; transaction expiry uses eight bytes. Aggregate issued
supply and shielded pool balance use checked 128-bit values. These changes do not
make the software literally perpetual or remove the need for protocol review.

The backend limits each transparent value and absolute shielded value balance to
2,100,000,000,000,000 atoms. This is not a total-supply cap, and it is now bound
to the consensus profile.

1. **Genesis / root ceremony** — real root timestamp, commitment, initial
   bits/pow limit and PoW seed are still placeholders; no genesis is created.
2. **Deployable mainnet/testnet manifests** — none shipped; manifests must be
   externally selected and authenticated.
3. **Public testnet** — no long-lived testnet, no partition/reorg/upgrade
   drills, no exercised bootstrap.
4. **DNS seeds, seed nodes and deployed pool infrastructure**.
5. **Release engineering** — no signed/reproducible installers, no macOS
   packaging, no upgrade path, no published checksums.
6. **Independent security audit, fuzzing, second implementation, formal spec.**
7. **Unresolved launch/difficulty parameters** — the difficulty candidate is not
   confirmed as an audited mainnet value.

### B. Protocol / network

1. **Automatic peer discovery** — only operator-pinned peers and one-hop
   untrusted candidates; no addrman or DNS seeds; no eclipse-resistance
   analysis.
2. **Privacy networking** — no Tor/I2P transport; no Dandelion++-style
   transaction propagation; IPs/timing/message lengths visible.
3. **No RBF/fee bumping** (no replacement/CPFP policy found).
4. **No consensus finality or 51% protection** — finality pins and checkpoints
   are local recovery policy, not finality; a heavier chain can still reorg.
5. **No formal upgrade/governance signaling process.**

### C. Mining / pool / smartnode

1. **Pool server is an operator product with a documented runbook, not an
   automated deployment** — `pool-server`, `pool-status`, `pool-payout`,
   `pool-verify` and `pool-pay` are wired and `docs/pool-operations.md` covers the
   full cycle, but there is no dashboard, abuse handling, credential rotation
   tooling, or automatic payout execution.
2. **Settlement is recorded, not executed** — `pool-payout` plans and durably
   records an exact proportional payout per period, `pool-verify` re-derives
   agreement from the ledger and `pool-pay` writes bounded unsigned payment
   requests for the wallet, and `monario-wallet payout-execute` plans, signs and
   publishes one reviewed batch in a single authenticated invocation. The node
   holds no key: broadcasting and confirmation tracking remain with the wallet,
   and a receipt is ledger-bound rather than signed or transferable.
3. **CPU RandomX light-mode only** — no optimized/GPU miner. Worker counts are hardware-bounded.
4. **No Stratum V2 interoperability.**
5. **Smartnode supervision is bounded, not a managed service** —
   `service-supervise` repeats the step with an in-memory password, a bounded
   interval, an optional step cap, a stop file and an optional health file, but
   there is no system service unit or restart-on-boot; unattended startup would
   require persisting the password, which this credential model forbids. Alerting
   is external to the supervisor and reads the health file.

### D. Wallet / product

1. **No light client/SPV** — `pull-remote` fully validates full blocks; not
   bandwidth-light.
2. **Account discovery is bounded** — gap-limit transparent discovery only; no
   exhaustive account recovery.
3. **No hardware wallet, multisig, mobile wallet, or remote wallet backend.**
4. **No wallet RPC/server** — node RPC is read-only management only.
5. **No block explorer, status page, monitoring/alerting, or seed-node
   operations.**

### E. Performance / assurance

1. **End-to-end 5 MB validation covers transparent traffic only** —
   `crates/v6/tests/full_block.rs` now submits a block of exactly 5,000,000 bytes
   and 10,000 real signed transparent transactions through `submit_encoded`. It is
   ignored by default, measured on one machine, and mixes no shielded actions,
   smartnode service records, fork or reorg traffic into the measured block.
2. **Shielded limits not re-benchmarked on modest hardware** — still
   provisional.
3. **No production-scale load/soak tests**, no adversarial network testing, no
   macOS qualification.
4. **No fuzzing or third-party consensus vectors.**

### F. Operational / economic

1. **No live monetary/difficulty monitoring** — invariants are unit-tested, not
   observed.
2. **Pruning exists but requires an externally trusted checkpoint**; no
   automatic pruning policy/UX.
3. **No deployment automation for nodes, pool, or smartnodes.**

## 8. Recommended next work

Highest-value code tasks, in order:

1. Modest-hardware re-benchmark of shielded limits; update provisional constants
   only with measured evidence.
2. Repeat and extend the 5 MB harness on the intended reference hardware, adding
   shielded actions and smartnode service records to the measured block.
3. Pool payout execution: one-batch execution now exists as
   `monario-wallet payout-execute` (plan, sign and inbox publish). Remaining:
   explicit multi-batch orchestration, network broadcast and consolidated
   confirmation/reorg reporting; the node deliberately holds no payout key.
4. Smartnode operations: service units and restart-on-boot are blocked by the
   protected-stdin password model; health reporting now exists as
   `--health-file`, so the remaining work is external alert integration and a
   supervised startup design that persists no secret.
5. Light-client scanning design (bandwidth-light), without weakening trust
   assumptions.
6. RBF/CPFP policy if desired; this is a consensus/mempool design decision.
7. Genesis/root ceremony and testnet manifests — only when explicitly
   authorized, never implicitly.

**Do not do without explicit sign-off:** launch genesis, mine real nonces, bind
public listeners, start a live network, add consensus finality/51% rules, or
claim an audit.

## 9. Pitfalls learned (important)

- `cargo ... --target-dir` is not accepted by the test runner; use
  `env CARGO_TARGET_DIR=...`.
- `LNK1104` means a previous test binary is locked; use a fresh target
  directory.
- `env!("CARGO_BIN_EXE_*")` embeds an absolute path and fails the release path
  scan; find sibling binaries via `std::env::current_exe()`.
- `taskset` from the SageMath runtime cannot wrap the cargo/rustup shim; build
  with `--no-run` and run the printed `.exe` directly.
- Benchmarks that read fixtures from the cwd must use `include_bytes!`.
- Changing consensus constants requires updating **two** frozen pin arrays: the
  test panics with `left` (new) and `right` (old); update `RULES` first, rerun,
  then `PROFILE`.
- `edit_file` chokes on very long escaped strings such as the CLI `HELP`; use a
  small Python patcher.
- Fixture timestamps must stay spaced at the target interval or ASERT hardens
  zero-nonce headers (`InsufficientWork` / `MedianTime` / `FutureTime`).
- Do not present pre-launch consensus edits as version bumps or as "changed from
  X"; present v1 as current.
- No Git repository exists; do not initialize one or claim a baseline.
- The per-block transaction cap includes the coinbase, so a "10,000-transaction"
  block carries 9,999 payments.
- A minimal 1-input/1-output v6 transaction is about 184 bytes and each extra
  transparent output adds about 35, so reaching 5,000,000 bytes under the
  10,000-transaction cap needs roughly 9-10 outputs per transaction. The size cap
  binds before the count cap.
- `wire::decode` returns the coinbase as `transactions[0]`; a harness that means
  "the transaction I added" must read the last entry.
- A fixed zero nonce satisfies the easiest supported target with probability
  about 1 - 2^-16 per block, so a long fixed-nonce fixture chain can abort. Fail
  closed; never retry with a different nonce in a test or benchmark.
- A driver that owns its own blocking loop (`TcpPool::run` used to) cannot share a
  process with the node runtime. Expose `tick` first; keep new blocking drivers
  out of runtime paths.

## 10. Honest bottom line

The v1 code is essentially complete for the features above, and there are no
`TODO`/`unimplemented!` markers in non-test code. What is missing is not mostly
"more code": it is the **genesis/launch ceremony**, **deployable network and pool
infrastructure**, **automatic discovery and privacy networking**, **a runnable
pool service with payouts**, **an always-on smartnode deployment**, **light-client
scanning**, **RBF**, **consensus finality/51% design**, **modest-hardware and
adversarial performance validation** (a transparent 5 MB end-to-end harness now
exists), **release engineering**, and **an independent audit**. Nothing here
establishes that the code is bug-free, inflation-proof, or secure against all
attacks.
