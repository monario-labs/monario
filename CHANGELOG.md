# Changelog

## Less chrome, less text, faster rendering

- Removed the reservation counter from Overview entirely. The one-action Send
  flow no longer exposes reservation or inbox concepts in the normal screen.
- Removed the duplicate balance card from Receive. The newly generated address
  appears directly under the generation buttons with a copy action and index;
  queued buttons now identify the queued address type instead of both saying
  "Address request queued".
- Automatic balance scans are now capped at one per minute instead of one per
  block. They are skipped while an address request is queued and on the Receive
  page, so generating an address no longer waits behind a constant scan loop.
- Shortened helper copy across Overview, Send and Receive; removed repeated
  scan, delivery and maturity explanations while keeping the privacy and
  recovery facts.
- Send now stops cloning the full coin list, balance and signed transaction hex
  every frame. Receive and Overview no longer clone receipt lists, and the
  manual input list is virtualized so only visible rows are built.
- Delivery now shows only funding, transaction id, fee, change and expiry.

## Wallet switching, address labels, and large sends

- The top bar now shows the active wallet name again with a menu of recently
  opened wallets plus **Open another wallet…** and **Create a new wallet…**.
  Only public selectors are saved; passwords are never stored there.
- Address labels can be edited, searched by label/address/type/index, and
  exported or imported as a small JSON file so they survive a move to another
  computer. Receive explains derivation indices and what the encrypted wallet
  backup restores.
- Raised the transparent-input policy from 512 to 2048. Payments above 512
  inputs, including a 7,000 MONAR send from 817 rewards, now select successfully
  instead of reporting insufficient selected funds.
- Manual input selection is now a full-width list below the payment form with a
  360 px scroll area and selected-input count.
- Overview now calls the reservation counter **Signed transaction records** and
  explains that it is retry/status metadata, not a second locked balance.

## Receive, tools, and appearance cleanup

- The top bar no longer shows the wallet name or an appearance picker. Appearance
  now lives in Settings, with System, Light and Dark choices.
- Overview no longer issues addresses. Its Receive card copies the latest address
  and links to the Receive page.
- Receive now starts with explicit **Generate transparent address** and
  **Generate private address** actions. Incoming receipts have All, Transparent
  and Private filters, newest-first ordering and paged rows. The duplicate
  private-note list was removed.
- Tools now uses sections: Wallet, Message, Sign, Verify, Result and Console.
  Only the selected section is shown instead of one long page.

## Send balances, simpler controls, and mining polish

- Send now shows the confirmed balance for both funding pools next to the pool
  selector. The separate spendable-funds status card and its manual refresh
  button are gone; the node's automatic scans keep the view current.
- Input selection remains automatic. The complete input list is now an optional
  **Choose inputs manually** disclosure with a one-click return to automatic
  selection.
- Removed the Send fee-estimator panel and its compact-window tab. The CLI
  `fee-estimate` command remains available for explicit use.
- Send no longer carries the generic "move funds between..." explanation;
  recipient privacy cues remain where they matter.
- Mining can fill the payout address from the wallet's transparent address,
  shows the wallet's transparent balance and maturing rewards, removes duplicated
  height/peer rows, and offers a **Stop node** action when the ordinary node is
  blocking mining.
- User-facing pool labels are now consistently **Transparent** and **Private**.

## Warm Send-page worker

- Opening Send starts a short-lived helper that opens the chain, restores the
  incremental scan cache, warms the Orchard proving key and emits the normal
  spendable-output inventory. Clicking Send then only reopens the wallet store,
  constructs/signs with the already-open chain and submits. It does not reopen
  the chain or rebuild the proving key on the click path.
- The helper releases the exclusive wallet store while waiting so background
  balance scans and other wallet operations are not blocked. It is killed on
  lock, wallet/network change, node stop, leaving Send and application exit. If
  it fails, the GUI falls back to the existing one-shot construct path.

## Parallel shielded proving and overlapped key generation

- Enable Orchard/Halo2 multicore proving. On the local 32-thread test machine,
  proving-key generation dropped from about 10.0s to 4.5s; a two-action private
  proof dropped from about 11.7s to 2.1s. Proof time still scales with the number
  of private actions.
- The wallet CLI starts proving-key generation as soon as the bounded request
  shows that a proof is needed, before password KDF and chain open, so key
  generation overlaps scanning instead of adding to the send latency.
- Transparent-only payments remain proof-free and therefore avoid this cost.

## Incremental wallet scans from a local validated checkpoint

- `monario-node run` and `mine` accept `--write-checkpoint`. After their normal
  full validation, they persist a trusted state checkpoint and write its public
  commitment to `wallet-scan-checkpoint.json` in the node directory. Reusing an
  explicitly supplied `--checkpoint` remains mutually exclusive with this option.
- The wallet GUI asks for that checkpoint once when no checkpoint is configured,
  then saves it for both node startup and wallet scans. Balance and spend scans
  now open the chain from the snapshot and validate only the tail instead of
  replaying every historical block on each request.
- The wallet scan cache is still authenticated and incremental. Adopting a new
  checkpoint changes its context, so the first scan rebuilds the wallet cache
  once; later scans read only new blocks. The startup that creates the checkpoint
  still performs one full chain replay, and the GUI waits for it before the first
  fast scan.

## One-action wallet send and faster node stop

- The wallet GUI now has one primary **Send payment** action. It builds and signs
  the transaction, then immediately hands the exact stored bytes to the local
  node inbox. A failed hand-off shows **Retry send** and reuses the same signed
  transaction instead of signing another one. The separate sign/queue buttons
  and the "Signed" step are gone; delivery and chain state remain separate,
  honest observations.
- The local miner can now attach the existing submission inbox (`mine
  --submission-inbox`), so sending does not require stopping mining to free the
  chain runtime. The GUI passes the configured inbox to both run and mine.
- The node stop file is checked every 50 ms instead of 250 ms. The GUI shows the
  elapsed clean-shutdown time, bounds a pre-activation startup stop to one second,
  and otherwise forces after five seconds; the chain database keeps its crash-safe
  WAL semantics.

## Validated incoming receipts and Receive view

- Extend the normal wallet balance scan with up to 50 confirmed unspent incoming
  receipts from the same validated projection. Transparent entries include the
  output index; shielded entries never expose a sender and only render a memo
  after bounded UTF-8/printability validation. Spent items are not complete
  history.
- Authenticate each shielded note's creation height and transaction id in the
  scan cache, and add metadata to the `inputs` inventory so Receive can show
  confirmation depth and derivation scope without another scan. Older caches
  without this metadata rebuild once from validated blocks.
- Add the read-only `monario-wallet addresses` listing for the newest 20
  already-reserved private and transparent external addresses. It reserves no
  index and scans no chain. The GUI lists them asynchronously after unlock.
- Receive now shows transparent/shielded balances, confirmed incoming funds,
  issued addresses and unspent shielded notes, with compact section tabs for
  small windows.
- Automatic Send selection now prefers the smallest single mature, unreserved
  output covering amount plus fee, then the largest outputs, and never presents
  a partial selection. The wallet transparent input policy is 512 inputs; the
  optional manual selector remains under Advanced settings.
- Clarify why mining and the normal node runtime are mutually exclusive: both
  open the same node identity and chain storage, and `mine` is the explicit
  node-plus-CPU-miner mode.

## Exact 21-million main emission and 0.2 MONAR tail

- Replace the linear 0.25 MONAR tail schedule with a deterministic, mildly
  curved 16-segment decline from 7.7 to 0.2 MONAR over 5,256,000 blocks.
- Define integer interpolation and distributed rounding explicitly; cumulative
  subsidy through the main-era endpoint is exactly 21,000,000 MONAR. The 0.2
  MONAR tail then continues forever, so lifetime supply is uncapped.
- Bump consensus version to 5 and pin the new rules/profile identities. No
  genesis, mining, network or launch manifest is created.

## Linear emission monetary model

- Replace the 7.5 MONAR halving schedule with the chosen model: 7.7 MONAR for the
  first block, a smooth linear decrease over 5,256,000 blocks (15 years at 90
  seconds), then 0.25 MONAR per block forever. There are no halvings or upward
  jumps; the atom-rounded decrement is 141 or 142 atoms per block.
- Add closed-form cumulative issuance using a `u128` floor-sum. The linear era
  issues 20,892,600.02627999 MONAR (2,089,260,002,627,999 atoms); each subsequent
  decade of 3,504,000 blocks adds exactly 876,000 MONAR.
- Refresh the frozen v1 rules hash and fixture profile for this pre-genesis
  monetary revision, and update the monetary, consensus and operations docs. No
  genesis, mining, network, storage or wallet-format change.

## Pool payout execution

- Add `monario-wallet payout-execute`: one reviewed pool payout batch is planned
  against the validated chain, signed through the ordinary fixed-input
  construction path and published to the pinned local inbox in one authenticated
  invocation. It never prints signed bytes, never broadcasts, estimates no fee,
  loops over no files and releases no claim on failure; the node still holds no
  key. Signed bytes remain in the wallet reservation for `submit`/status retry.
- Add a real production-profile test that mines coinbase maturity, executes a
  batch, re-exports the reservation and re-verifies the signed transaction, plus
  a parse-table row for the new command.

## Bounded smartnode supervisor

- Add `monario-wallet service-supervise`: repeats the unchanged authenticated
  `service-step` in one process with `--interval-seconds 1..3600`, optional
  `--max-steps` and optional `--stop-file NAME.stop`.
- The password keeps the existing protected-stdin framing, is dropped after the
  store unlocks, and is never accepted from argv, the environment or a file. The
  stop file must already exist as a regular non-symlink inside the wallet
  directory; it is checked before each step and at least every 250 ms while
  waiting.
- Waiting/unregistered/banned/missed-window/no-funding/fee-budget remain
  successful step results; any step error stops supervision instead of retrying
  blindly. No timer service, daemonization, socket, credential persistence,
  automatic inbox switching or extra fee authority.
- Add `--health-file NAME.json`: after each successful step and at stop the
  supervisor atomically replaces a bounded public record (`healthy`, `steps`,
  `reason` and the last step result) for external monitoring; a failed step
  records `healthy:false` and still stops supervision. It contains no password,
  seed or signed bytes, and a failed write stops supervision on both the success
  and step-error paths. No service unit or restart-on-boot is added.
- Options are validated with unit tests (interval bounds, step cap, stop-file
  basename and suffix). The loop itself is driven through an injected step, so
  max-step, stop-file-before-start, stop-during-wait and step-error behavior are
  tested without a wallet, chain or schedule. Still unaudited.
- Fix `service-supervise` CLI parsing: it now consumes the same scan flags as
  `service-step`, which were previously left unconsumed so every valid invocation
  was rejected as `invalid arguments`.
- Add real-run tests for both paths: one supervised step with an unknown
  registration reports `unregistered` and records `steps:1`, and one supervised
  step on the full archival fixture signs, publishes and credits 86400 seconds
  once the proof is accepted.
- Add a table-driven CLI test that every wallet action parses its documented
  flags, including `service-supervise`'s scan, step, interval, cap and stop-file
  flags.

## Read-only ledger access and pool runbook

- Add `Ledger::open_read_only`, which validates identity, schema version and
  recorded bounds through `SQLITE_OPEN_READ_ONLY` and cannot write. A test proves
  a read-only handle reads totals and refuses `settle`.
- `pool-status`, `pool-verify` and `pool-pay` now use the read-only handle, so
  every observation command is safe to run beside a live server; only
  `pool-payout` can write.
- Add `docs/pool-operations.md`: roles, manifest, token rules, preflight, start
  and stop, the settlement and wallet cycle, failure handling, security limits
  and monitoring. Not audited; no deployment automation.

## Pool payment request bridge

- Add `monario-node pool-pay`. It re-verifies a settlement receipt against the
  ledger, then writes new `plan-payment` requests of at most 32 recipients each,
  bound to the current validated tip and a 1..100 block expiry, with transparent
  funding and change.
- Files are created with `create_new` and never overwritten; a partially written
  batch set is reported by the files that exist. The receipt reports batches,
  total atoms, per-batch fee and total cost.
- No wallet input is selected, nothing is signed or broadcast, and the node holds
  no key. Regenerate after a new block or reorg. Still unaudited.

## Settlement receipt verification

- Add `monario-node pool-verify --pool-config POOL.json --receipt NAME.json`. It
  re-reads the recorded settlement for the receipt's period and requires exact
  agreement on pool identity, client IDs, units, atoms, payout addresses and
  totals, rejecting receipts that claim signing, broadcast or on-chain payment.
- The ledger is the authority, so an edited, replayed or stale receipt fails
  closed without needing a receipt signature. Receipts stay ledger-bound and are
  not third-party payment proof.
- Add `Ledger::settlement(period)`, ordered recorded payouts, with a test.
- Read-only: no chain, socket, key or mutation. Still unaudited.

## Pool operator preflight

- Add `monario-node pool-status --pool-config POOL.json`: read-only validation of
  every client token file, the existing ledger, the pool identity and per-client
  credited/settled/available units, including credits held by clients no longer
  in the manifest.
- Add `Ledger::clients`, a bounded ordered enumeration of credited clients, with
  a test that it matches credited units.
- `pool-server` accepts `--stop-file NAME.stop`, polled at most every 250 ms, for
  a clean shutdown without signals. The file must already exist as a regular
  non-symlink inside the identity directory; the node never creates it.
- It binds no socket and mutates nothing; it does not prove a client can
  authenticate. Still unaudited.

## Pool settlement records

- Add `monario-node pool-payout --pool-config POOL.json --pool-period N
  --pool-pot ATOMS`. It splits the declared pot over available share units with
  exact integer remainders (ties by lower client ID) and records the period in
  one SQLite transaction.
- Ledger schema version 2 adds `settlements(period, client_id, units, atoms)`.
  A period settles once, each entry rechecks `credited - settled`, and any
  invalid entry rolls back the whole period, so a retried command cannot pay the
  same units twice. Version-1 ledgers are refused, not migrated.
- `pool_config` client entries gain a required transparent `payout_address`.
- No key is held, no transaction is signed or broadcast; the receipt records
  authorization only. Still unaudited.

## Pool server command

- Add `monario-node pool-server`, which opens the existing validated chain,
  derives a stable pool transport identity, opens or creates the durable share
  ledger and drives the authenticated pool listener inside the node runtime.
- Add a strict `--pool-config` manifest: closed fields, bounded poll/timestamp
  values, a transparent payout address, a `.sqlite` ledger, and per-client
  `client`/`token_file`/`prefix`/`start`/`end`/`share_target` entries. Duplicate
  IDs, overlapping same-prefix ranges, inline secrets, path escapes and a
  mismatched ledger fail closed.
- `TcpPool` gains `poll` for callers that already own the node clock; `tick` is
  poll plus the node tick and `run` is the paced wrapper. The CLI prints the pool
  public key before activating the listener. Share units are still accounting,
  not payouts. Still unaudited.

## Tick-driven pool server driver

- `mining::pool::tcp::TcpPool` now exposes `tick`, one non-blocking server step
  that binds once, refreshes work, accepts at most four connections, polls every
  client once and ticks the node. `run` is a 10 ms-paced wrapper around it.
- The stop flag and node shutdown return `false` without binding, so a node
  runtime can own the pool beside the existing P2P, RPC and scan ticks instead of
  handing the process to a blocking loop.
- All 31 existing pool tests pass unchanged, including the pre-stopped path that
  proves construction and a stopped tick bind no listener. No protocol, ledger,
  quota or consensus behavior changes, and there is still no pool CLI command.
  Still unaudited.

## End-to-end 5,000,000-byte block harness

- Add `crates/v6/tests/full_block.rs`, an ignored release-mode harness that builds
  a real durable chain from a synthetic externally supplied root and submits a
  block of exactly 5,000,000 bytes and 10,000 transactions through
  `DurableChain::submit_encoded`.
- Funding is a real 102-block fixture chain: the height-1 subsidy matures at
  height 101, one fan-out transaction turns it into 9,999 coins of 75,000 atoms,
  and height 102 spends every coin in a distinct signed v6 transaction with 9-10
  transparent outputs.
- Size targeting is exact: one fixed-size output is added to 6,037 transactions
  and the remaining 80 bytes ride in the coinbase's public extra data, so no
  signature is affected. The harness times construction, assembly plus full body
  validation, encoded submission with durable commit, and full replay after
  reopening the database.
- No nonce is searched, nothing is mined, no listener or network is opened, and
  no genesis is created. A fixed zero nonce against the easiest supported target
  can miss with probability about 2^-16 per block; the harness fails closed
  instead of searching.
- Measured numbers and block shape are recorded in
  [validation-benchmark.md](docs/validation-benchmark.md). Still unaudited;
  repeat on modest reference hardware.

## v1 consensus parameters

- Pre-genesis consensus remains **version 1**. The final v1 parameters are:
  90-second target spacing, 0.25 MONAR perpetual tail emission from era 5,
  5,000,000-byte maximum serialized block, 99/1 subsidy split and 95/5 fee split.
- Frozen rules hash
  `6d93388f8dc59495bea1fa8ef69464a90875033556780e6fdcea56e697c1e643`; frozen
  fixture profile
  `3b9379c57d0b34859e3279a0c34b89fab26025c2a8ddbead5845b7664ba09ab7`. The
  independent ASERT reference vectors are generated at 90-second spacing.
- Documentation and the README use the v1 values directly. Still unaudited; no
  genesis, mining or network.

## Remote scan transport integration

- Add a nonblocking node scan server (`monario_node::scan_server`) behind
  `--enable-scan --scan-bind IP:PORT --scan-token-file NAME.token`
  (`--scan-allow-remote` for non-loopback). It is read-only, loopback by default,
  has no TLS, serves at most four connections, 1,024 requests per connection and
  8 MiB pages, and shares the runtime stop lifecycle.
- Add `monario-wallet pull-remote`: a chain-only bootstrap that opens or creates
  the named local chain, pulls single-block pages, fully validates and durably
  commits each block, and advances only after the commit. It needs no wallet or
  password, sends no watched-address query and can be repeated past
  `--max-blocks`.
- Document the protocol, flags, trust limits and no-TLS constraint in
  `docs/scan-transport.md`, `docs/node-cli.md` and `docs/wallet-cli.md`.
- The wallet GUI Node screen now drives `pull-remote` with explicit endpoint,
  token-file and per-pull block fields; it opens no wallet or password. The
  existing status/settings paths remain the only persistence for these public
  selectors.
- Tests: nonblocking in-memory server framing/auth/limits, a real-chain in-memory
  exchange, CLI flag acceptance/rejection, `pull-remote` parsing and fail-closed
  bounds. No listener is bound and no live network is opened.

## Binary page transport core

- Add `monario_wallet_scan::page::transport`: token-authenticated, length-prefixed
  page requests/responses over any `Read + Write` stream. Requests are 10 bytes;
  responses are a status plus a bounded page. Unknown statuses, bad lengths,
  truncation, zero tokens and status/payload mismatches fail closed.
- Add `Client`, `TcpPageSource` (explicit connect, read/write timeouts, no TLS),
  `handle_page_request` and a blocking `serve` helper. No listener is created by
  the library; tests use in-memory streams only.
- The client sends no wallet addresses. There is no TLS, so remote use requires a
  protected tunnel. No node CLI flag binds the server yet, and `serve` is not the
  node's nonblocking runtime loop.
- Add `Error::Transport` for fail-closed transport failures.
- Tests: request/response round-trip, bad token, truncated/oversized/mismatched
  frames, client tip handling, request/client bounds, and a real-chain in-memory
  `serve` exchange.

## Compact scan page primitive

- Add `monario_wallet_scan::page`: a bounded (`MONPAGE1`, at most 16 blocks and
  8 MiB) transport-independent page over a contiguous best-chain range.
- `Page::from_chain` assembles canonical block bytes from a validated
  `DurableChain<V6Verifier>` and fails closed on pruned or non-retained history.
  `encode`/`decode` strictly validate magic, version, counts, lengths, contiguous
  heights and trailing data.
- `Page::verify` checks the profile/root/start binding, canonical decoding, block
  identity and parent linkage; `Page::digest` is a domain-separated integrity
  identifier. It does not verify PoW, ASERT, signatures, proofs, state transitions
  or finality, and no transport/RPC/wallet loop is wired.
- Add `Cursor`, a transport-agnostic client state machine that accepts only
  contiguous, correctly bound pages; replays, gaps, reordering and tampering leave
  it unchanged.
- Add `PageSource` and `pull`: single-block pages are verified before submission,
  fully validated and durably committed through `DurableChain::submit_encoded`,
  and only then advance the cursor. The local chain must be exactly at the cursor
  parent; a failed page leaves cursor and chain unchanged. This is a trustless
  remote **bootstrap** path, not a light client: the source can withhold or censor
  but cannot forge a block, and no transport/RPC/CLI/GUI loop is wired.
- Expose `Chain::ancestor` as a read-only public lookup for range assembly.
- Tests: round-trip, short pages at the tip, cross-page linkage, wrong
  profile/root/start/parent, tampered id/bytes/height, empty/oversized/too-many
  blocks and malformed encodings. No socket, listener or nonce search.

## Offline finality-pin verifier

- Add `monario_node::cli::verify_finality_pin` and
  `monario-launch finality-check NAME.json`: strict, bounded parsing and threshold
  signature verification of a public finality-pin file, with no chain, database,
  socket or password access.
- Finality-pin files now reject unknown fields. The verdict includes the pin,
  source, mode, signer/threshold counts and domain-separated signing digest, and
  always reports `enforced: false` and `consensus: false`.
- This is offline local-policy tooling. It does not prove freshness, bind a pin to
  a validated tip or add 51% protection; `run`/`mine` keep the existing chain-bound
  checks before installing a policy.
- Tests: operator-pin acceptance, unknown-field/empty/signed-without-signatures
  rejection, oversized input and missing-file failure.

## Bounded per-IP retry backoff

- Add `transport::policy::RetryPolicy`: a deterministic, in-memory exponential
  retry schedule (10 s, 20 s, 40 s, 80 s, 160 s, 320 s, then 600 s) keyed by the
  kernel-supplied peer IP. A completed application handshake clears the entry;
  a failed connect, I/O error or protocol violation records one failure.
- The driver now refuses a backed-off IP at accept and delays outbound dials,
  instead of retrying every ten seconds. The table is bounded to 1,024 entries,
  prunes expired entries before eviction and never persists or promotes a peer.
- This is local connection hygiene, not peer discovery, a persistent ban list or
  eclipse protection. No new dial target, trust root or listener default is added.
- Tests: delay progression and cap, deadline boundaries, success reset,
  independent IPv4/IPv6 entries, bounded eviction and clock saturation.

## Deterministic root ceremony record

- Add `monario_node::cli::root`: a bounded, strictly parsed public root preimage
  and a deterministic identifier,
  `SHA-256("Monario/root-ceremony/v1\0" || version || chain_id || timestamp ||
  commitment)`. A supplied `root_id` must match; placeholders and zero fields
  fail closed.
- `monario-launch root-preimage` emits the placeholder record and
  `root-check ROOT.json [NODE.json]` derives or verifies the identifier. The
  optional manifest argument also requires exact `chain_id`, timestamp, root id
  and commitment agreement and prints the computed profile.
- `monario-launch check` now reports `recommended_parameters` and
  `parameter_mismatches` for the ASERT, RandomX, future-time, retention and payload
  values; `check --strict` fails closed when any differ. Root, chain id and
  difficulty bits stay explicit launch inputs and are excluded.
- This is launch tooling, not a consensus rule: no root, genesis, allocation,
  database or network is created, and no allocation format is defined. The
  commitment preimage still has to be published by the ceremony.
- Tests: template rejection, field-binding and reproducibility of the identifier,
  wrong or malformed records, oversized input, and manifest cross-check failure.
  Still unaudited.

## Versioned consensus profile and launch parameters

- Add `monario_chain::consensus` with `VERSION = 1`, a rules hash over every
  binary-enforced constant (monetary, 90-second spacing, block/transaction,
  shielded, smartnode and header rules), and a frozen `rules_hash` test.
- `validation_profile()` now hashes the consensus version and rules hash in
  addition to the configuration and root, under the new domain
  `Monario/storage-profile/v6`. A binary with different hard-coded rules now
  produces a different database identity, checkpoint profile, wallet source and
  P2P magic/handshake, so mixed versions fail closed instead of splitting.
- Publish recommended per-network values in one place: ASERT half-life 21,600 s,
  RandomX seed interval/lag 2,048/64 (Monero), 10-minute future bound (Monero),
  2,000,000-byte transactions (Zcash), 10,000 inputs/outputs, 10,000-byte scripts,
  100-block maturity, 10,000-block reorg window. `candidate_config` builds a valid
  `Config` from them.
- Remaining launch inputs stay explicit and external: chain id, trusted root and
  difficulty bits. The candidate pow limit/initial target is the easiest supported
  target (`0x2100ffff`) so a new chain cannot be unmineable; it is not an audited
  mainnet value. No genesis, nonce search, mining or network was added.
- `docs/consensus-profile.md` lists the identity inputs, the frozen rules hash, all
  recommended values with provenance, and the upgrade policy. Reward split
  denominators are now named constants included in the rules hash.
- Add an offline launch-ceremony helper: `monario-launch template` emits the
  recommended manifest, and `monario-launch check FILE` parses and validates a
  completed manifest and prints its profile and rules hash. It never creates a
  root, genesis, database or network, and reads no password. `manifest::profile`
  exposes the same preflight to callers.
- Tests: the launch binary rejects unedited placeholders, missing/oversized files
  and bad arguments; the template substitutes into a valid profile.
- Tests: frozen rules hash and fixture profile, a valid candidate launch config,
  and internal consistency of the recommended limits. Still unaudited.

## Shielded verification limits

- **Consensus-enforced shielded verification limits** (`crates/chain/src/shielded.rs`,
  `docs/shielded-limits.md`): at most 64 actions per transaction, 70 per block,
  and a deterministic per-block verification budget of 1,500 units where a
  shielded bundle costs 100 and each action 20. Applied at staging (also mempool
  admission), template assembly, selection and `validate_body`; a new
  `Error::ShieldedLimit` fails closed.
- A release-mode benchmark in `monario-v6` on two pinned cores (Intel Core
  i9-14900K) measured 1, 2, 4, 8, 16, 32 and 64 actions: about 86 ms at 1 action
  rising to 997 ms at 64, fit `74.3 ms + 14.64 ms/action`. The fitted 70-action
  block is about 1.10 s. A real signed transparent fixture verifies in about
  18 µs; 10,000 transactions (the count cap) are about 0.18 s. See
  [validation-benchmark.md](validation-benchmark.md). The verifier is
  single-threaded, so the second core only removes scheduling noise. Still
  provisional pending modest-hardware repetition and an end-to-end 5 MB block
  harness.
- Tests: tail-era subsidy and 99/1 split, full-range amounts and decimal parse,
  regenerated ASERT vectors, shielded per-transaction and per-block limits, and
  updated 90-second fixtures. Still unaudited; no genesis, mining or network.

## Scaling phase 2d: explicit bounded-history activation

- Add `DurableChain::enable_bounded_history(window)`, `required_history_window()`
  and `history_floor()`. The operator picks how many headers stay resident; the
  consensus minimum is a hard lower bound (`StorageError::HistoryWindow`
  otherwise). Activation advances the floor to `height - window`, evicts older
  in-memory headers and returns the count. It is explicit, idempotent, not
  persisted, and does not change consensus.
- The window is maintained as the selected tip advances: `Chain` stores the chosen
  window and recomputes `tip - window` after each accepted block, evicting only the
  newly excluded headers. Maintenance is clamped to a configured pin/anchor and
  never fails a committed submission.
- The node manifest accepts an optional `history_blocks` integer (1..100,000,000,
  and at least the consensus minimum), applied only to `run`/`mine` after any
  finality policy is installed. Its absence means full history, and offline
  one-shot commands remain full-history.
- `Chain::advance_history_floor` now fails with `Error::Finality` when the new
  floor would pass a configured pin or shipped anchor. Otherwise the pin would
  become unresolvable and reject every later best-chain transition.
- `stored_block` accepts a block that is resident **or** present in the verified
  index, and `authenticated_block_bytes` falls back to the indexed archive summary.
  Stored historical bodies stay readable on a bounded node.
- The node peer-sync skip uses `DurableChain::block_info`, so evicted headers are
  still recognised as already known and are not re-requested.
- `wallet_scan::Error::SourceHistory` (CLI `ScanHistory`) marks a wallet cursor
  below the source floor. `Scanner::sync` fails closed instead of reporting a
  stale balance; the only recovery is a scan against a source retaining history.
- Tests: 2,100-block eviction with deep header/confirmation/body reads and forward
  progress; a below-minimum window refused with nothing evicted; a larger window
  retaining more headers and a later tightening evicting only the new surplus;
  floor advancement refused past a finality pin; the window following the tip; and
  maintenance stalling at a pin instead of failing the submission. Manifest opt-in
  parsing and the wallet cursor policy are covered too. Header eviction is still
  off by default, and the code remains unaudited with no genesis, mining or
  network.

## Scaling phase 2c: snapshots and wallet scanner on the durable index

- State checkpoint format is now version 3. Row 0 is the authenticated retention
  floor and the manifest hashes it (`Monario/state-checkpoint/v3\0`). The
  `state_checkpoints` table gains a nullable-compatible `floor` column, added by
  an in-place migration for older databases. Version-2 checkpoints are rejected
  rather than reinterpreted.
- `create_state_checkpoint` serializes the **complete** header chain. Headers
  evicted from the in-memory window are read from the verified `headers` index with
  `delta: None`; undo deltas are emitted only for resident nodes. The record-count
  check no longer assumes `records == nodes.len() - 1`.
- Restore reconstructs the full chain, runs the existing structural/inflation
  validation, then re-applies the producer's floor through
  `Chain::advance_history_floor`, so memory matches the authenticated bound.
- Index verification (`index_matches`/`ensure_index`) is floor-aware: resident rows
  are fully compared and rewritten, while below-floor header/txid rows are retained
  because they cannot be re-derived without the evicted window.
- `confirmation_ancestor` checks whether the current node is the target before
  requiring a resident parent, so the retained floor itself resolves without
  `StateMismatch`.
- The wallet scanner now reads historical block metadata from
  `DurableChain::block_info` (cache restore, cache reads, rollback deltas and
  `sync`), instead of `Chain::block_info`.
- Header eviction is still **not** enabled in `DurableChain` (floor stays 0); this
  change removes the blockers and is exercised by a bounded-history round-trip
  test. Still unaudited; no genesis, mining or network.

## Scaling phase 2b: bounded-history invariants

- Add `Chain::required_history_window()` (seed schedule, median window, smartnode
  sampling window, undo window; minimum 12), `history_floor()`,
  `advance_history_floor()` and `shrink_history()`.
- Advancing the floor drops older header metadata and rewrites every retained
  skip link by walking parent links only, clamped to
  `max(height & (height - 1), floor)`; the floor block has no skip target.
- `ancestor`, `median_time`, routing, locators and `confirmation_ancestor` no
  longer index a missing node: below-floor ancestry returns the new
  `Error::HistoryUnavailable`. Locators end at the retained floor instead of the
  root, and a finality pin below the floor is refused.
- `DurableChain` does **not** enable header eviction yet: snapshots, the wallet
  scanner and remaining deep `Chain::block_info` readers must move to the durable
  index first. Consensus rules and validation outcomes with floor 0 are unchanged.
- Tests: floor-guarded lookbacks and normalized skip links across power-of-two
  heights, stale skip/parent links failing closed without panics, and a
  below-floor finality pin rejected.
- Still unaudited; no genesis, mining or network.

## Scaling phase 2a: disk-backed deep lookups

- `txids` now stores the active containing **block id** alongside height, so a
  confirmation can be served without the block being in memory. Reorgs update
  height and block id atomically with the block append; an older `txids` schema
  is dropped and rebuilt (the index is disposable).
- Add `DurableChain::block_info`, `DurableChain::transaction_confirmation` and
  `indexed_transaction_block`, which serve from memory or the verified index.
  Node `transaction-get`, RPC `block`/`transaction` and wallet transaction status
  use them; confirmations cross-check index position against authoritative
  in-memory membership and fail closed on disagreement.
- The index is still fully verified/rebuilt on open; consensus, chainwork, reorg
  rules and the undo window are unchanged.
- **Not yet done:** evicting headers/txids from RAM. `Chain` still holds all
  headers and transaction ids, and the wallet scanner still uses
  `Chain::block_info`. That eviction requires the bounded-window invariant work
  (skip pointers, service-proof window, snapshot/restore node set, wallet scan)
  and is the remaining phase 2 step.
- Still unaudited; no genesis, mining or network.

## Scaling phase 1: durable header/txid index and checkpoint GC

- Add a durable, reorg-correct `headers` + `txids` index written in the **same**
  atomic transaction as each accepted block. `headers` stores every accepted
  header (including side branches) with parent, height, timestamp, commitment,
  shielded root, cumulative work and archive summary. `txids` stores the active
  transaction -> inclusion-height mapping, updated for reorgs in the same commit.
- The index is derived and rebuildable, never consensus input. On every open it
  is fully verified against reconstructed state and transactionally rebuilt if a
  single row is missing, extra or modified. New read APIs:
  `DurableChain::indexed_header`, `indexed_transaction_height`, `index_counts`.
- Add `DurableChain::prune_checkpoints(keep)` and the offline
  `monario-node checkpoint-prune --keep N` command (1..=1024). A removed
  checkpoint can no longer restore, so preserve needed commitments.
- This is the substrate for evicting headers/txids from RAM. That eviction is
  **not** implemented yet: `Chain` still keeps all headers and transaction ids
  in memory. Memory still scales with the header index, UTXO set and txid set.
- Consensus, chainwork, reorg rules and the undo window are unchanged.
- Still unaudited; no genesis, mining or network.

## Long-running node storage: bounded undo data

- Remove the hard block-count stop (`retained_blocks`) that made a node reject
  every new block once its in-memory node map reached the configured size (about
  5.2 days at 45 s with the default 10,000). Accepted headers, chainwork, archive
  summaries and shielded state roots are now retained for every height.
- Undo deltas (`Node.delta`) are retained only for the most recent
  `retained_blocks` blocks and evicted after each accepted block. `retained_blocks`
  is now an operational **undo/reorg window**; changing it never rejects an
  existing chain.
- A fork that needs evicted undo data is refused locally with `Error::ReorgTooDeep`
  before any state mutation. Reorgs inside the window are unchanged. Consensus,
  chainwork and the existing reorg comparison rules are unchanged.
- `block_info().shielded_root` is now stored per node instead of being derived from
  undo data, so historical block metadata stays correct after eviction.
- State snapshots use commitment version 2: each transaction row carries its
  engine-derived inclusion height and each node row carries its shielded root.
  Restore therefore no longer needs historical undo deltas. Version-1 snapshots are
  rejected; none exist outside development.
- `transaction_confirmation` keeps its delta cross-check while a block's undo data
  is retained. For older blocks it relies on the authenticated inclusion height
  and header; byte-level proof still comes from the authenticated body and fails
  clearly if pruned.
- Remove the node runtime's capacity early-stop and `Chain::has_block_capacity`.
  Memory still grows with the header index, UTXO set and transaction-membership
  set (global transaction-ID uniqueness is consensus); a disk-backed index remains
  future work. See [docs/storage.md](docs/storage.md).
- Still unaudited and not a launch.

## Service-record offsets and block body pruning

- Fix `wallet-cli` rotation/reactivation scripts: they still used the pre-rename
  record offsets (`kind` at byte 8, operator key at `73..106`). `MONAR-SVC` is
  nine bytes, so the checks always failed. The offsets now come from
  `monario_chain::service::{KIND, RECORD_HEADER_LEN}`. This also fixes the
  previously failing `wallet-cli`
  `real_registration_archival_proof_reorg_and_crash_recovery` test (whose
  crash-worker harness also truncated multi-chunk JSON and exited inside
  `write`).
- Add explicit, opt-in block body pruning: `DurableChain::prune_below`,
  `PruneReceipt`, `StorageError::{Pruned, CheckpointRequired, PruneRange}` and
  the offline `monario-node prune` command. A state snapshot is committed first;
  blanking bodies and writing the prune marker then commit **atomically**, so a
  crash can never leave bodies missing without a marker.
- A pruned database requires the emitted `chain_checkpoint` to reopen; ordinary
  full replay returns `CheckpointRequired` instead of trusting a local checksum.
  Pruned body reads return `Pruned`, and a pruned node refuses reorgs that drop
  the retained boundary while allowing reorgs above it. Consensus, chainwork and
  the existing reorg rules are unchanged. This is **not** finality and **not**
  51% protection.
- See [docs/pruning.md](docs/pruning.md). Pruning does not shrink the in-memory
  node graph (`retained_blocks` still bounds it) and this remains unaudited.

## Monario identity and compatibility

- Monario uses project-specific consensus domains, address prefixes, file
  formats and storage identifiers. Existing data from incompatible development
  versions requires separate recovery; no migration is provided.
- The transaction signing branch is `MON6` (`0x364e4f4d`).
- See [docs/rebrand.md](docs/rebrand.md) for compatibility details.

## Opt-in finality anchors and pins (local policy, not consensus)

- Add `monario_chain::finality`: append-only shipped deep anchors, an operator
  pin with `warn`/`refuse`, and a threshold-signed pin with operator precedence.
- Disabled by default. With no policy installed, chainwork and reorg rules are
  unchanged. A pin bounds reorg depth and protects long syncs; it is not
  guaranteed finality and does not stop a majority miner from reorging recent
  blocks.
- `run`/`mine` accept `--finality-pin NAME.json` and
  `--no-checkpoint-anchor`. Pins must be on the validated tip and at least
  `max(1000, coinbase_maturity + 100)` deep.
- Node status exposes `finality_warning`; the GUI displays it. Pin files contain
  public header data only; privacy and emission behavior are unchanged.
- Known unresolved test: `wallet-cli`
  `real_registration_archival_proof_reorg_and_crash_recovery` failed on a
  reservation overlap in its crash-injection flow. It reproduced with the
  coin-type change reverted and was not related to finality. It is fixed by the
  service-record offset correction in the newest entry above.

## Native desktop wallet, explicit node lifecycle and stop-file control

- Add `crates/wallet-gui`, a native `eframe`/`egui` desktop wallet that is a strict
  subprocess front end for `monario-wallet` and `monario-node`. It never links
  consensus, storage, signing, RandomX or transport internals and never creates
  genesis, a chain database, a listener or a network by itself.
- Implement onboarding (create/open/recover), confirmed balance, receive addresses,
  transparent send with durable reservations and submission, transaction state,
  encrypted backup, password rotation and recovery from an encrypted backup with
  the saved receipt. Recovery keeps the issuance lock until trusted verification.
- Implement the 250 MONAR smartnode operator-key, collateral and separate fee-coin
  registration flow, service status, one bounded proof step and public control
  authorization, plus local mining controls and node identity/runtime controls.
- Add offline bounded gap-limit account discovery to `monario-wallet discover` and
  the GUI. It grows a transparent window from issued progress up to an explicit
  maximum, reports observed indices and balances, and labels the result a lower
  bound. It issues nothing, writes no cache and opens no socket.
- Add bounded historical fee estimation. The chain records public per-transaction
  fee/byte samples for accepted blocks, `recent_fee_samples` walks only the active
  branch, and `monario-wallet fee-estimate` returns a deterministic median/p75
  suggestion. Below eight valid samples it returns no suggestion. The GUI can apply
  it to the Send fee. This is a heuristic, not mempool policy or an inclusion
  guarantee.
- Add a bounded one-hop peer candidate exchange (`CANDIDATES`, wire kind 15). A
  ready peer receives only the sender's already-pinned peers. Received candidates
  are untrusted, in-memory, capped at 128, never persisted as trust and never
  dialed. The status snapshot and GUI expose them for explicit operator review.
  DNS, automatic dialing and multi-hop discovery are not implemented.
- Add an explicit read-only management RPC for `run`/`mine`
  (`--enable-rpc --rpc-bind --rpc-token-file [--rpc-allow-remote]`). It uses a
  32-byte token handshake with constant-time comparison, loopback by default,
  bounded connections/requests/responses, and exposes only status, block,
  transaction, mempool, peers, candidates and ping. It never exposes wallet keys,
  signing, mutation or P2P trust changes.
- Add a validated pinned-peers manifest editor to the GUI. It accepts only explicit
  IP:port addresses and 32-byte keys, rejects DNS/unknown fields/duplicates, and
  refuses to overwrite an existing file. Automatic peer discovery is not implied.
- Document the finality/51% design space in `docs/finality-and-51.md`. No finality
  rule, reorg-limit change or signed-checkpoint enforcement is implemented.
- Passwords remain in zeroizing memory, never enter `argv` or the environment, and
  are sent only as bounded `u16` length-prefixed stdin frames. Public selectors and
  UI settings are persisted privately; no secret is written.
- Add `--stop-file NAME.stop` to `monario-node run|mine`. The loop ignores a
  symlinked or non-regular marker, checks at most every 250 ms and requests the
  existing clean shutdown path. The GUI waits, then kills only if needed and says so.
- The GUI status snapshot is read from the existing bounded `--status-file` JSON;
  missing or malformed snapshots are surfaced, never guessed. The generated peers
  manifest is offline (`listen:off`, no peers), and node launch requires an existing
  validated chain.
- Add 21 GUI library tests for framing, validation, request/recovery/discovery/
  fee-estimate encoding, coin filtering, checkpoint parsing, program resolution,
  private file helpers, peer-manifest validation and settings sanitization, plus
  node stop-file tests, wallet discovery/fee parse tests and pure fee estimator
  tests. The debug and scanned release GUI harnesses passed 21/21; the chain suite
  passed 103/103; the node library suite passed 226/226 in debug and in the scanned
  release harness; the scanned wallet-cli harness passed 71/71. Strict workspace
  Clippy and formatting pass, and the private release build scanned 270 artifacts
  with no local paths. The GUI does not claim Stratum V2 compatibility, pool
  payouts, finality or 51% protection.

## Authenticated pool session, bounded framing and durable share credits

- Add a project-specific bounded pool codec (`MONP` v1), not Stratum V2: exact
  payloads, 4 KiB control limit, one work-packet job limit, incremental reader,
  bounded writer and token-redacted debug output.
- Add an explicit client/server session state machine with constant-time token
  authentication, indistinguishable failures, lockout, per-window quotas,
  non-overlapping nonce partitions, assignment expiry/replacement, stale-tip and
  reorg rejection, and independent client-side work-packet validation.
- Add a pool-bound SQLite ledger that atomically records `(job_id, nonce)` and
  credits share units in one transaction, rejecting duplicates across overlapping
  assignments, second connections and restarts; interrupted commits roll back.
  Credits are not on-chain MONARIO or block receipts.
- Reuse the hardened Noise record layer through `SecureStream` with a separate
  pool prologue domain; add `PoolLink` for bounded encrypted framing. Tests prove
  pool frames traverse Noise.
- 27 pool tests, 48 total mining tests, 27 encrypted-transport tests and the prior
  CLI/operator tests passed on Windows. Formatting and strict workspace Clippy
  passed. Pool deployment, live interoperability, payout conversion and
  independent audit remain open; no 51% finality rule was added.

## Shared-ownership pool sessions and explicit TCP drivers

- `Server` now owns a cloned `Work` per session and takes `&mut Ledger` on each
  `handle` call, so independent connections can share one durable ledger when the
  caller serializes access. `ClientPolicy` objects are shared through `Arc` so
  tokens are not duplicated per connection and are zeroized when the last owner
  drops.
- Add `mining::pool::tcp::TcpPool` and `TcpClient`. Construction binds/connects
  nothing; `run` and `connect` are explicit activation points. The server caps 16
  connections (four per IP), accepts only control frames inbound (a client cannot
  make it buffer a job packet), refreshes work through `Manager`, and closes
  sessions on fatal errors. The client pins the pool key, authenticates inside the
  encrypted channel, and decodes jobs against the caller's validated node.
- Add a control-reader allocation test, a multi-session shared-ledger test, and
  pre-stopped TCP construction/run tests. No listener is bound or live connection
  opened in tests; no `monario-node` pool CLI command exists yet.
- 31 pool tests and 217 total node-library tests passed on Windows in both debug
  and the scanned release harness. Formatting and strict workspace Clippy passed;
  183 release artifacts passed local-path scans. The full workspace debug run was
  not completed inside the one-hour tool limit; the changed crate's full suite
  and release harness passed.

## Explicit standalone local miner and operator loop

- Add `mining::operator::Operator`, connecting validated job refresh, bounded
  RandomX workers and `Node::submit_solution` on the node-owning thread. It starts
  no thread, search or transport until explicitly ticked or run, derives work
  timestamps from median-time-past, and cancels/joins every old worker on a job.
- Add `monario-node mine` with explicit `--enable-mining`, a transparent payout
  address, 1..=4 workers and an explicit address network. Without
  `--enable-network` it runs a local-only loop and opens no socket; it never
  creates a chain or genesis. Add `TcpDriver::run_with`/`PersistentDriver::run_with`
  so mining ticks run inside the existing node loop rather than disconnected.
- Five fake-backend operator tests, three driver-loop tests, CLI parse tests and a
  pre-stopped `mine` test passed on Windows. Workspace formatting and strict
  Clippy passed; the release build passed local-path scans of 183 artifacts.
  The full workspace suites and scanned release harnesses were not rerun. Pool
  transport, authentication, durable replay protection and payout accounting
  remain unimplemented.

## Pool share-verification primitive

- Add bounded job/partition/target checks and independent RandomX share hashing,
  rejecting stale and duplicate shares; cache immutable job ID and target.
- Seven focused fake-hasher tests passed per platform, including reorg and process
  death. Strict Windows Clippy and 183 release path scans per platform passed.
- Replay state is ephemeral; transport, durable accounting and miner CLI remain open.

## Explicit miner job refresh

- Add a job manager that rebuilds validated work when tip, timestamp or exact
  mempool contents change and discards cached work before a failed rebuild.
- Three targeted tests passed per platform, including reorg and process death.
  Strict Windows Clippy and 183 release path scans per platform passed. Full
  suites were not rerun. An operator loop and pool transport remain missing.

## Pool-oriented CPU worker partition

- Accept an explicit 24-byte nonce prefix, 64-bit range and share target no
  harder than the block target. Return job-bound share candidates; full node
  validation remains mandatory for block acceptance.
- Seven targeted fake-hasher test entries passed on Windows and isolated Linux;
  strict Windows Clippy and 183 release-artifact path scans per platform passed.
  Full suites were not rerun. Pool connectivity and a standalone miner remain open.

## Explicit CPU worker API

- Add bounded RandomX v2 light-mode nonce batches with cancellation, explicit
  ranges and job-ID binding to the existing full-validation submission path.
- Six focused fake-hasher test entries passed per platform; the existing work
  reorg/restart test passed on Windows. Strict Windows Clippy and 183 release
  artifact path scans per platform passed. No real nonce search was performed.
- A standalone miner, automatic job refresh and operator controls remain missing.

## Shared mempool topology index

- Reuse one pending transaction index for parent detection and ancestor traversal,
  checking index identity before use. The existing family limits and atomic
  admission behavior are unchanged.
- Seven targeted topology test entries passed on both Windows and isolated Linux,
  including reorg and crash cases. Strict Windows workspace Clippy and scans of
  183 release artifacts per platform passed. Other workspace tests were not run.

## Bounded mempool dependency families

- Enforce fixed local 64-ancestor/64-descendant limits, counting each transaction
  itself. Deduplicate shared ancestors and check every affected descendant count.
- Commit family counts only after successful admission; rebuild them on removal,
  confirmation and reorg. Keep longer valid blocks acceptable under consensus.
- Add boundary, union, diamond, atomic-rejection, slot-recovery and real-v6
  reorg/crash tests. See [the family-limit contract](docs/mempool-topology.md).

Validation: 290 targeted tests passed on Windows and 287 on isolated Linux: 102
chain, 167/164 OS-specific node-library, 19 verifier and two node executable tests
per platform. Two existing verifier fixture generators stayed ignored. Formatting,
strict Windows workspace Clippy, 156 pinned RandomX checks and final scans of 183
release artifacts per platform passed. All six changed Rust files match
byte-for-byte. No genesis, nonce search or live network was launched.

## Bounded canonical archive audit

- Add a reusable sixteen-block archive scrub and authenticated offline
  `archive-audit --after HEX`, with explicit range, tip and byte-count receipts.
- Authenticate complete historical bodies, including private authorizations,
  against validated summaries. Reject detached cursors and partial failed pages;
  save no progress/trust flag and never equate an empty tip page with full coverage.
- Add bounded-page, reorg, corruption-prefix and interrupted-output/crash tests.
  See [the audit contract](docs/archive-audit.md). No consensus/storage formats change.

Validation: 283 targeted tests passed on Windows and 280 on isolated Linux: 98
chain, 164/161 OS-specific node-library, 19 verifier and two node executable tests
per platform. Two existing verifier fixture generators stayed ignored. Formatting,
strict Windows workspace Clippy, 156 pinned RandomX checks and final scans of 183
release artifacts per platform passed. All ten changed Rust files match
byte-for-byte. No genesis, nonce search or live network was launched.

## Authenticated confirmed transaction lookup

- Add a reusable bounded current-branch lookup and authenticated offline
  `transaction-get` command returning exact canonical bytes and current depth.
- Authenticate the whole historical body before extracting canonical transaction
  IDs, including coinbase; never treat ID parsing, mempool entries or detached
  blocks as confirmation. No signing, wallet-claim or consensus changes.
- Add signed/private lookup, corrupt-history, checkpoint, reorg relocation and
  interrupted-output/restart tests. See [the lookup contract](docs/transaction-lookup.md).

Validation: 277 targeted tests passed on Windows and 274 on isolated Linux: 98
chain, 158/155 OS-specific node-library, 19 verifier and two node executable tests
per platform. Two existing verifier fixture generators stayed ignored. Formatting,
strict Windows workspace Clippy, 156 pinned RandomX checks and final scans of 183
release artifacts per platform passed. All ten changed Rust files match
byte-for-byte. No genesis, nonce search or live network was launched.

## Bounded validated wallet rebroadcast

- Add offline `rebroadcast-step` with a fixed eight-record page and explicit resume
  cursor. Revalidate current transparent/private signed transactions before queuing
  exact retained bytes to the pinned active local inbox.
- Preserve every claim and signature; skip confirmed, expired, unavailable, unsigned,
  other-profile and compacted records. Never sign, replace or follow inbox rotation.
- Add pagination, authorization, recovery-lock, reorg, expiry and publication-prefix
  crash/failed-receipt tests. See [the rebroadcast contract](docs/wallet-rebroadcast.md).

Validation: 248 targeted tests passed on each of Windows and isolated Linux: 98
chain, 31 wallet, 37 wallet-scan, 62 wallet-CLI library, 18 verifier and two wallet
executable tests. Two existing long CLI fixtures were filtered and two verifier
proof generators stayed ignored. Formatting, strict Windows workspace Clippy,
156 pinned RandomX checks and final scans of 183 release artifacts per platform
passed. All five changed Rust source files match byte-for-byte. No genesis,
nonce search or live network was launched.

## Authenticated known-block synchronization

- Authenticate exact known-block response bodies against validated archive summaries
  before advancing the peer cursor; reject altered, truncated and extended bodies.
- Fail closed on local archive corruption; preserve chainwork selection and durable
  state across detached-branch replies and abrupt process death.
- See [the known-block response contract](docs/known-block-sync.md). No wire,
  consensus, storage or wallet-claim format changes are introduced.

Validation: 269 targeted tests passed on Windows and 266 on isolated Linux:
98 chain, 151/148 OS-specific node-library, 18 verifier and two node executable
tests per platform. Two existing verifier fixture generators remained ignored.
Formatting, strict Windows workspace Clippy, 156 pinned RandomX checks and final
scans of 183 release artifacts per platform passed. All three changed Rust source
files match byte-for-byte. No genesis, nonce search or live network was launched.

## Bounded session transaction reannouncement

- Track per-peer/per-live-ID monotonic hints and reoffer exact current pool bytes
  after ten minutes. Refresh hints only on queue success or validated receipt.
- Prioritize never-offered entries, then oldest due hints; preserve peer turns,
  pacing, byte/queue budgets, block priority and bounded live-pool memory.
- Prune hints on reconciliation and discard them on disconnect/restart. Add timing,
  fairness, forged-authorization, quota-drop recovery, reorg and mid-retry crash tests.
- See [the reannouncement contract](docs/transaction-reannouncement.md). No wire,
  consensus, wallet-claim or persistent-storage format changes are introduced.

Validation: 264 targeted tests passed on Windows and 261 on isolated Linux:
98 chain, 146/143 OS-specific node-library, 18 verifier and two node executable
tests per platform. Two existing verifier fixture generators remained ignored.
Formatting, strict Windows workspace Clippy, 156 pinned RandomX checks and final
scans of 183 release artifacts per platform passed. All nine changed source files
match byte-for-byte. No genesis, nonce search or live network was launched.

## Bounded ancestor-aware transaction selection

- Rank admitted ancestor packages by exact marginal fee/byte, deduplicate shared
  ancestors and reprice remaining candidates after ancestors are selected.
- Stage packages atomically; reject invalid effects/fees without partially
  selecting ancestors. Keep exact block/count/service/miner-claim checks.
- Cap package scoring at 25 entries, retain individual fallback for larger sets
  and bound transaction staging at 2N attempts per selection call.
- Add fee, dependency, rollback, work-budget, real-v6 reorg and process-death
  tests. See [the package-selection contract](docs/package-selection.md).

Validation: 256 targeted tests passed on Windows and 253 on isolated Linux:
98 chain, 138/135 OS-specific node-library, 18 verifier and two node executable
tests per platform. Two existing verifier fixture generators remained ignored.
Formatting, strict Windows workspace Clippy, 156 pinned RandomX checks and final
scans of 183 release artifacts per platform passed. All seven changed source files
match byte-for-byte. No genesis, nonce search or live network was launched.

## Secure offline node CLI block import/export

- Add authenticated `blocks-import` / `blocks-export` for existing manifests and
  initialized chains, with explicit `.monb` basenames and export cursors.
- Keep identity/profile pins, framed credentials, optional trusted checkpoints,
  metadata guards, file bounds/link checks and no-overwrite output. Sync successful
  transfers before printing receipts; retain ambiguous files/progress for inspection.
- Reject activation flags and return before node/transport construction. Add
  security, heavier-fork, checkpoint, receipt-failure and process-death tests.
  See [the CLI contract](docs/block-transfer-cli.md).

Validation: 246 targeted tests passed on Windows and 243 on isolated Linux:
91 chain, 135/132 OS-specific node-library, 18 verifier and two node executable
tests per platform. Two existing verifier fixture generators remained ignored.
Formatting, strict Windows workspace Clippy, 156 pinned RandomX checks and final
scans of 183 release artifacts per platform passed. All four changed source files
match byte-for-byte. No genesis, nonce search or live network was launched.

## Validated offline block transfer pages

- Add streaming export/import for existing durable chains, with exact profile and
  anchor binding, at most 128 records and block lengths checked before allocation.
- Authenticate exported/known bytes, fully validate every new block and retain
  ordinary work-based selection. No page supplies root, checkpoint or fork authority.
- Commit valid prefixes per block; retry known records by complete authenticated
  comparison. Cover malformed streams, output faults, checkpoints, heavier forks,
  stale cursors and process death. Independently copy real signed/private blocks.
- See [the transfer contract](docs/block-transfer.md); no CLI or network activation
  is introduced.

Validation: 239 targeted tests passed on Windows and 236 on isolated Linux:
91 chain, 128/125 OS-specific node-library, 18 verifier and two node executable
tests per platform. Two existing verifier fixture generators remained ignored.
Formatting, strict Windows workspace Clippy, 156 pinned RandomX source checks and
final scans of 183 release artifacts per platform passed. All five changed source
files match byte-for-byte. No genesis, nonce search or live network was launched.

## Bounded same-tip dependency recovery for local submissions

- Retry retained missing-input requests after mempool growth; revalidate exact
  bytes and stop same-tip retries after other rejection classes.
- Cap missing-input attempts at eight per record generation per tip, including
  under busy observation writes. Preserve time/global-work/block-priority limits.
- Seal remaining budget on admission or terminal rejection, so a busy observation
  writer and later missing inputs cannot reset an earlier attempt budget.
- Prune transient tracking on cleanup, reset it on reorg/restart and preserve
  wallet claims. Add authorization, quota, generation, reorg and crash tests.
  See [local dependency recovery](docs/inbox-dependencies.md).

Validation: final suites passed 181 targeted tests on Windows and 178 on isolated
Linux: 121/118 OS-specific node-library, 56 wallet CLI and four executable tests
per platform. Two existing long wallet fixtures were filtered. Both complete
selected suites were rerun after the terminal-budget seal. Formatting, strict
Windows workspace Clippy, 156 pinned RandomX checks and final scans of 183 release
artifacts per platform passed. All four changed source files match byte-for-byte.
No genesis, nonce search or live network was launched.

## Recover pending descendants after detached-parent resurrection

- Defer existing missing-input entries until detached transactions have passed
  ordinary admission; retry once in original dependency order.
- Preserve ready-entry priority and existing capacity/resurrection bounds. Invalid
  authorizations and winning-branch conflicts never gain cached validity.
- Add bounded verifier-call, multi-generation package, conflict and process-death
  coverage. See [reorg package recovery](docs/reorg-packages.md).

Validation: 225 targeted tests passed on Windows and 222 on isolated Linux:
91 chain, 114/111 OS-specific node-library, 18 verifier and two node executable
tests per platform. Two existing verifier fixture generators remained ignored.
Formatting, strict Windows workspace Clippy, 156 pinned RandomX source checks and
final scans of 183 release artifacts per platform passed. The five changed source
files match byte-for-byte. No genesis, nonce search or live network was launched.

## Exact current-payload recognition against transaction replay floods

- Recognize live accepted bytes with a derived payload digest plus complete byte
  comparison, bound to the current pool tip/profile and non-poisoned state.
- Reject duplicate admission without re-running the verifier; preserve capacity
  policy and require normal validation/rejection for new authorization bytes.
- Suppress peer replay proof/quarantine work and complete exact known-parent
  responses without spending another proof slot or bypassing request matching.
- Bound fingerprint work globally with backpressure and monotonic window reset.
- Add call-count, collision, authorization, quota, reorg and crash coverage; use
  real signed/private fixtures. See [the recognition contract](docs/verified-payloads.md).

Validation: final node-library suites passed 111 tests on Windows and 108 on
isolated Linux, plus two node executable tests per platform. The chain suite
passed 88 tests per platform. Formatting, strict Windows workspace Clippy,
156 pinned RandomX source checks and final scans of 183 release artifacts per
platform passed. All nine changed source files match byte-for-byte between
platforms. No genesis, nonce search or live network was launched.


## Secure parent-transaction fetching for orphan recovery

- Introduce fail-closed pre-launch application wire version 2 with nonce/ID-bound
  parent requests, responses and not-found replies; no version-1 fallback.
- Fetch only from orphan origins, suppress known/duplicate requests, and cap
  in-flight work, request/serving rates, ancestry depth and lifetime attempts.
- Inherit root expiry for fetched unverified ancestors. Verify new parent bytes
  against current state; matching effects IDs never substitute for authorization.
- Serve current validated mempool bytes only, honor upload/verification budgets,
  preserve block-buffer reserve, and discard transient requests after a crash.
- Add security, recursive recovery, reorg and crash coverage; document bounds and
  protocol migration in [the parent-fetch contract](docs/parent-fetching.md).


Validation: 267 targeted tests passed on Windows and 264 on isolated Linux:
85 chain, 104/101 OS-specific node, 18 v6 verifier, 56 wallet CLI and four executable
tests. Two existing long wallet fixtures were filtered; two fixture generators
remained ignored while stored fixtures were verified. Formatting, strict Windows
workspace Clippy, 156 pinned RandomX checks and scans of 183 release artifacts
per platform passed. Qualified changed sources match byte-for-byte. No genesis,
nonce search or live network was launched.

## Bounded recovery of out-of-order peer transactions

- Classify canonical missing-transparent-input failures without returning verified
  effects or changing successful consensus validity rules.
- Quarantine at most 64 peer payloads / 1 MiB, two per session, for an absolute
  60 seconds; exact duplicates never refresh retention or change ownership.
- Wake retries only after verified admission or a durable best-chain change.
  Share existing global/peer verification budgets and the single heavy-job slot.
- Revalidate every candidate, discard invalid authorization/context, and keep
  quarantined bytes outside mempool, relay and acceptance receipts.
- Add security, reorg and process-death tests; document limits and qualification
  in [the orphan recovery contract](docs/orphan-transactions.md).


Validation: 253 targeted tests passed on Windows and 250 on isolated Linux:
85 chain, 91/88 OS-specific node, 17 v6 verifier, 56 wallet CLI and four executable
tests. Two existing long wallet fixtures were filtered and two fixture generators
remained ignored. Formatting, strict Windows workspace Clippy, 156 pinned RandomX
checks and local-path scans of 183 release artifacts per platform passed. No
genesis, nonce search or live network was launched.

## Bounded mempool catch-up for ready peers

- Relay validated pending transactions to peers connected after admission, in
  dependency order, using existing frames and explicit transport activation.
- Retry queue pressure, rotate successful send turns, pace per-peer sends and
  preserve block-sync priority. Bound session hints by live pool membership.
- Retry tip notifications, including to a block-download source; forget confirmed
  or removed candidates so reorg-resurrected transactions can be offered again.
- Preflight the transaction-frame cap, pausing an oversized parent without failing
  maintenance or sending its dependents before confirmation/removal.
- Test late-peer synchronization, no echoes, queue/rate bounds, peer fairness,
  handshake/tip gates, block priority, reorgs and partial-send process death.
- Document best-effort delivery semantics and conservative current CLI throughput
  in [the relay contract](docs/transaction-relay.md).


Validation: 228 unique targeted tests passed on Windows and 225 on isolated
Linux: 85 chain tests per platform, 83/80 platform-specific node tests, 56 wallet
CLI tests and four executable tests. Node/wallet suites were rerun after the
oversized-parent guard; the unchanged chain suite had already passed. Formatting,
strict Windows workspace Clippy, 156 pinned RandomX checks and local-path scans
of 183 release artifacts per platform passed. Two existing long wallet fixtures
were filtered. No genesis, nonce search or live networking was started.

## Unsigned transparent/private payment funding plans

- Add `plan-payment` with explicit funding/change pools, recipients, exact fee and
  an independent fee ceiling. Return a reviewed fixed-input `construct` request;
  never sign, issue addresses, claim funds or submit from the planner.
- Bind selection to the validated scanner and wallet account, preserve all claims
  across profiles, and exclude immature coins and registered collateral. Validate
  selected private nullifiers and current witnesses.
- Prefer the smallest single covering input, otherwise largest values first with
  canonical tie-breaking and checked bounded totals.
- Add real-verifier interoperability, malformed input, authentication/file guards,
  owner/account binding, cross-profile claims, maturity, recovery, registration,
  reorg and interrupted-output/reopen checks. Document signing-retry risks and
  targeted qualification in [the planning guide](docs/payment-planning.md).


Validation: 95 targeted scanner/wallet CLI/executable tests passed per platform
on Windows and rootless isolated Linux. Formatting, strict Windows workspace
Clippy, 156 pinned RandomX source checks and path scans of 183 release artifacts
per platform passed. Two existing long CLI fixtures were filtered; the remaining
workspace targets were compiled. No genesis, mining or live network was started.

## Indexed confirmation lookup without duplicate transaction keys

- Attach derived inclusion heights to existing active transaction membership keys;
  use validated skip links and exact inclusion-delta checks for fast lookup.
- Preserve consensus membership semantics and atomic durable updates, including
  reorgs that relocate a transaction without changing net membership.
- Rebuild locators from authenticated checkpoint metadata with exact active-path
  coverage. Keep v5 snapshot rows, profiles and commitments unchanged; do not
  serialize locator hints or duplicate historical transaction-ID keys.
- Add deterministic large-chain work bounds, stale/forged locator and skip-link
  checks, same-height reinclusion, failed-write atomicity, checkpoint compatibility
  and recovery/crash regressions.

Validation: 170 targeted chain/scanner/wallet CLI/executable tests passed per
platform on Windows and rootless isolated Linux. The old 4,096-node lookup failed
the new work bound; indexed sampled lookups pass with at most 128 node visits.
Formatting, strict Windows workspace Clippy, 156 pinned RandomX source checks and
local-path scans of 183 release artifacts per platform passed. Two existing long
CLI fixtures were filtered; [qualification and startup costs](docs/transaction-status.md)
are documented.

## Validated active-branch confirmation depth

- Add `confirmations`, `confirmation_height` and `confirmation_block` to wallet
  `transaction-status`. Inclusion counts as one; unconfirmed states report zero
  and null inclusion fields. Derive counts from active validated block deltas.
- Exclude retained orphans and stored event counts; follow reinclusion at a new
  height after reorgs. Support compacted wallet bytes and authenticated checkpoint
  restoration without adding a persistent index or changing consensus/storage.
- Add metadata corruption, overflow/cycle, checkpoint tampering, real private and
  transparent reinclusion/restart and confirmed-output crash/reorg regressions.

Validation: 129 targeted chain/wallet CLI/executable tests passed per platform on
Windows and rootless isolated Linux. Formatting, strict Windows workspace Clippy,
156 pinned RandomX source checks and local-path scans of 183 release artifacts
per platform passed. Two existing long CLI fixtures were filtered; see
[confirmation-depth qualification and limits](docs/transaction-status.md).

## Validated wallet transaction lifecycle status

- Add authenticated offline `transaction-status` for one reservation, with explicit
  chain/profile/checkpoint pins and no address scan or inbox dependency.
- Recompute confirmation, expiry and current standalone validity against the
  validated active branch. Bound pending verification to the selected record and
  distinguish effects-ID confirmation from exact payload inclusion or finality.
- Preserve wallet revisions, signed bytes, all input claims and recovery locks;
  add real transparent/private conflict, reorg, expiry, restart and output-crash
  tests with pinned CLI authentication/argument failures.

See [transaction status and trust limits](docs/transaction-status.md).

Validation: 83 targeted scanner/wallet CLI/executable tests per platform passed
on Windows and rootless isolated Linux, including all new lifecycle cases.
Formatting, strict Windows workspace Clippy, 156 pinned RandomX source checks and
local-path scans of 183 release artifacts per platform passed. The two existing
long CLI fixtures were filtered; see the guide for exact qualification scope.

## Windows signal-test exit status and burst coordination

- Retain the owned Windows worker handle so an already-exited crash worker's
  status remains available; reject missing status rather than reporting success.
- Replace the receiver's fixed 250 ms burst sleep with a bounded completion
  handshake on Windows and Unix. A delayed sender must finish before exit.
- Acknowledge helper broadcast delivery before detaching, preserve private-console
  ownership checks, and capture bounded native helper/worker failure diagnostics.
- Add regressions for delayed bursts, repeated exit-83 workers, rapid notifications
  and forged readiness PIDs. Keep exact committed-state and shutdown assertions.

See [reproduction and security/crash coverage](docs/windows-signal-validation.md).

Validation: 77 Windows and 74 isolated Linux node unit/integration tests passed.
The seven-test Windows signal suite passed twice more after the full run.
Formatting, strict Windows workspace Clippy, 156 pinned RandomX source checks
and local-path scans of 183 final release artifacts per platform passed.

## Bounded operator proof scheduling and automatic local submission

- Add authenticated one-shot `service-step` with strict private policy files, an
  explicit transparent fee-input whitelist, per-proof fee ceiling and cumulative
  period budget. Start no timer, daemon, genesis, miner or network.
- Persist automatic proof metadata atomically with fee-input claims before spending
  signatures. Enforce three attempts per registration/period/profile across expiry,
  key and challenge changes, including unfinished and compacted attempts.
- Revalidate and republish exact signed bytes through the pinned active local inbox
  before considering another input. Preserve all previous claims and fail closed
  on inactive destinations, missing bytes, capacity and invalid current state.
- Support legacy pending records and authenticated `MNRPEND2` tags; older binaries
  reject the new subformat. Consensus and chain storage profile v5 are unchanged.
- Extend real v6/RandomX archival fixtures with waiting, crash boundaries, exact
  rebroadcast, expiry, Node inbox consumption, heavier reorgs and attempt exhaustion.
  Add malformed metadata/policy and authenticated CLI boundary regressions.

Validation: 260 distinct targeted release tests per platform passed on Windows
and isolated Linux, plus both RandomX compile-fail checks. This includes the real
3,840-block archival/scheduler fixture and a final focused collateral/maturity
regression. Windows native signal validation passed separately after an initial
broad-run failure; the remaining node tests passed in a fresh run. See the
[validation scope and qualifications](docs/service-scheduling.md#validation).
Formatting, strict workspace Clippy, all 156 pinned RandomX source checks and
local-path scans of 183 release artifacts per platform passed.


## Owner-authorized service reactivation and operator rotation

- Add two-party signed controls binding registration, chain/root and the previous
  accepted control transaction. Require possession of the new operator key for
  rotation and fresh current-operator archival evidence for reactivation.
- Preserve collateral ownership and earned credit. Rotation cannot heal
  bans or reset obligations. Reactivation awards no credit, sets half-maximum
  population penalty and moves the separate queue-height floor to inclusion.
- Add offline `service-authorize` and strict owner construct intents, maintaining
  independent seeds, encrypted keys and durable signed input claims. Authorizations
  require an already-issued external key index.
- Extend reversible state and authenticated checkpoint checks under storage profile
  v4; older profiles fail closed. No silent conversion or network launch occurs.
- Add authorization, malformed-input, archive, replay, reorg and process-death
  regressions. Reactivation crash fixtures explicitly seed a synthetic ban; they
  execute real signatures, archive checks, authenticated recovery and commits.


Validation: 251 distinct targeted tests per platform passed on Windows and
rootless isolated Linux, plus both RandomX compile-fail checks. The expanded v6
fixture covers separate-wallet rotation and retained signed claims. Focused final
checks cover issued-key bounds and qualified reactivation with same-block proof inclusion,
crash recovery, checkpoint restore and reorg rollback. Earlier intentionally
stopped fixture runs are not counted; the older 102-block CLI construction test
was filtered. Other workspace suites were compiled but not repeated. Formatting,
strict workspace Clippy, 156 pinned RandomX source checks and local-path scans of
all 183 final release artifacts per platform passed.

## Offline collateral-node operator workflow

- Add authenticated `service-key` issuance with durable external-index reservation
  and public-key-only output, plus `service-status` from an independently pinned,
  validated local chain without a wallet scan or counter changes.
- Extend strict version-1 construct requests with structured registration/proof
  intents. Check actual 250 MONAR collateral ownership, separate operator keys,
  registration field and existing fee/expiry/input constraints. Derive
  signing keys inside the encrypted wallet; accept no secret-key request fields.
- Produce archival responses through the existing authenticated branch/body/Merkle
  pipeline and normal self-verified v6 construction. Persist exact signed bytes
  before output and retain all prior claims across crashes, expiry and reorgs.
- Add real 100-block-maturity funding, full archival-period, cross-fork rejection,
  fresh-proof recovery, lost-output/key-issuance and registration/proof crash tests.
  Owner and operator fixtures use independent public seeds and fixed zero nonces.
- Add the approved explicit `DurableChain::set_verification_mode` option for the
  existing W^X secure JIT. Preserve interpreter defaults, consensus identity and
  stored formats. Drop the prior VM/cache on a switch and reject poisoned owners;
  check both modes against pinned RandomX v2 vectors.
- No genesis, nonce searching, mining or live networking is launched. A clean-system
  rebuild remains a release requirement after the reported host compromise.

Validation: 170 targeted tests per platform passed on Windows and rootless
isolated Linux, including the full 3,840-block archival workflow, plus both
RandomX compile-fail type-safety checks. The Windows long operator fixture ran
separately against the same final code. The older 102-block CLI construction
fixture was filtered; other workspace suites were compiled but not repeated.
Formatting, strict workspace Clippy and 156 pinned RandomX source checks passed.
All 183 final release artifacts per platform passed local UTF-8/UTF-16 path scans.

## Offline mining work and deterministic transaction selection

- Add `Mempool::select` with validated transparent dependencies, exact fee/byte
  comparison, transaction-ID tie-breaking, skipped-parent exclusion, disposable
  candidate overlays, service validation and complete block/count budgeting.
  Preserve first-seen admission, pool contents and chain state.
- Add explicit `Node::prepare_work` and `submit_work` APIs, network-validated
  transparent coinbase destinations, immutable portable zero-nonce jobs,
  chain-derived RandomX v2 preimages/seeds/targets and canonical job identifiers.
  Decode exported jobs with full candidate revalidation. Require the current tip
  for new solved blocks; recognize exact known blocks after lost acknowledgments.
- Reuse ordinary consensus verification, atomic storage, mempool
  reconciliation and existing peer announcement queues. Launch no miner, genesis
  or transport. This is a library work interface, not an RPC/Stratum server.
- Add exact byte/count-boundary, fee/dependency ordering, malformed job/context,
  real shielding/private-transfer/withdrawal, fixed-nonce insufficient-work,
  reorg/restart and process-death tests. Preserve monetary and consensus constants,
  wallet claim rules and existing storage formats.

Validation: all 142 targeted regressions passed on Windows and rootless isolated
Linux: 68 chain, 72 node and two executable tests per platform, including OS signal
and storage/identity/submission crash cases. Formatting, strict workspace Clippy
and 156 pinned RandomX source checks passed. All 183 final release artifacts per
platform passed local UTF-8/UTF-16 path scans. Other wallet suites were compiled
but not repeated for this change. No genesis, nonce search or live socket was used.

## Bounded private-wallet restore validation reuse

- Reuse successful note-identity, witness-root and frontier-root predicates within
  one cache restore, legacy migration or reorg rollback. Require exact comparison
  keys binding every relevant byte and chain/viewing-key/root context. Read memos
  afresh and keep canonical decoding, duplicate/bounds checks, links and deltas.
- Bound temporary serialized keys to 2 MiB total and each map to 4,096 entries;
  fully recompute on misses after capacity is reached. Drop maps after each
  operation; persist no trust flags and change no wallet/cache formats or claims.
- Preflight legacy witness/tree shapes before upstream construction. Reject
  oversized vectors, invalid tags, truncated fields and unsafe cursor shapes.
- Add private predicate equivalence, changed-context/malformed-input and capacity
  tests, real-v6 restore/reopen coverage and process death after private reuse
  during compact restore and legacy migration, with signed claims retained.
- The 128-note, 16-pass predicate fixture reduces identity and witness-root
  evaluations from 2,048 to 128 each. A separate real-block cache with one note
  validates all 17 states, reducing identity/root evaluations from 14 to one and
  frontier evaluations from 17 to two, with identical cache bytes. These are
  bounded fixtures, not production throughput or memory guarantees.
- No genesis, mining or live network is launched.

Validation: all 96 targeted regressions passed on Windows and rootless isolated
Linux: 29 wallet/storage, 35 scanner/construction, 30 wallet CLI and two executable
tests. Strict workspace Clippy, formatting and 156 pinned RandomX source checks
passed. All 183 final release artifacts per platform passed local UTF-8/UTF-16
path scans. The previously qualified unrelated 102-block full CLI construction
case was filtered out; unrelated consensus suites were not repeated.

## Validated large-wallet cache restoration

- Reuse owned canonical projection bytes, spans and computed hashes across the
  validated reverse walk and reorg rollback. Avoid repeated state serialization,
  repeated hashing and the current-map clone during cache history validation.
- Keep all ID/link/length/hash/edit checks, full parent semantic decoding,
  ownership/nullifier/witness/frontier validation and canonical delta regeneration.
  Stored hashes never become trusted flags. Formats, limits, wallet revision,
  recovery locks and signed input claims are unchanged.
- Add a pre-optimization test oracle, deterministic work/validation counters,
  authenticated bad-parent cases and crashes during compact/legacy restoration.
  The synthetic 40,000-output, 16-delta case still validates all 17 states while
  reducing state encodes from 66 to 19 and projection hashes from 64 to 17.
  A focused Windows release comparison measured 1,585 ms versus 1,049 ms;
  timing is illustrative and not a test threshold or production guarantee.
- No genesis, mining or live network is launched.

Validation: all 91 targeted regressions passed on Windows and rootless isolated
Linux: 29 wallet/storage, 30 scanner/construction, 30 wallet CLI and two executable
tests. New coverage includes exact reference equivalence, unchanged semantic and
witness check counts, authenticated bad historical fields, zero-history restore
and process death during compact/legacy restoration without releasing signed
claims. Strict workspace Clippy, formatting and 156 pinned RandomX source checks
passed. All 183 final release artifacts per platform passed UTF-8/UTF-16 local-path
scans. The previously qualified unrelated 102-block full CLI construction case was
filtered out; unrelated consensus suites were not repeated.

## Compact wallet rollback deltas

- Replace repeated prior projections with record-aligned reverse byte edits.
  Reuse unchanged outputs, notes, memos and descriptors; retain only necessary
  witness changes and previous bytes of removed entries.
- Bind parent/child block IDs, lengths and domain-separated SHA-256 hashes;
  enforce edit ordering, bounds, canonical parent decoding and deterministic
  regeneration. Keep the 128-block, 2 MiB history and 4 MiB aggregate cache limits.
- Validate/migrate legacy snapshot histories to deltas, including CLI persistence
  at an unchanged tip. Preserve wallet revisions, seed/counters, recovery locks
  and signed input claims. Cache replacement remains one encrypted atomic record.
- Add seeded codec, malformed/nonminimal edit, private witness, migration and
  retention stress tests; extend crash cases to cover legacy-format migration.
  No genesis, mining or live network is launched.

Validation: all 89 targeted regressions passed on Windows and rootless isolated
Linux: 29 wallet/storage, 28 scanner/construction, 30 wallet CLI and two executable
tests. The retention-only 40,000-output case keeps all 128 deltas below 64 KiB,
within the existing 4 MiB cache bound; one prior full snapshot exceeds 2 MiB.
Coverage includes 300 seeded codec cases, exact private witnesses, real private
spends after reorgs, malformed/nonminimal patches and migration/crash recovery
with signed claims retained. Strict workspace Clippy, formatting and 156 pinned
RandomX source checks passed. All 183 final release artifacts per platform passed
local UTF-8/UTF-16 path scans. The previously qualified unrelated 102-block full
CLI construction case was filtered out; unrelated consensus suites were not repeated.

## Bounded incremental wallet reorg recovery

- Retain exact prior projections and private witnesses, restore the validated
  common ancestor and scan only replacement-branch bodies. Repeated reorgs discard
  orphaned rollback entries. Preserve full replay for ancestors outside retention.
- Keep at most 128 prior states and 2 MiB of serialized rollback records within
  the existing 4 MiB encrypted-cache limit; evict oldest entries first. Large
  wallets retain fewer states. This changes local resource use, not consensus or
  reorg validity, and does not establish finality.
- Validate canonical rollback records, scope/root/height, note ownership,
  nullifiers, witnesses and contiguous parent links. Read legacy caches without
  history; reject malformed history instead of silently treating it as a miss.
- Stage projection and history together, persist only completed scans and retain
  authoritative wallet revision, counters, recovery locks and exact signed claims
  across failure and process death. No genesis, mining or live network is launched.

Validation: all 83 targeted regressions passed on Windows and rootless isolated
Linux: 29 wallet/storage, 23 scanner/construction, 29 wallet CLI and two executable
tests. Coverage includes repeated retained-ancestor reorgs, private-spend admission
and block validation using recovered witnesses, malformed history, legacy/deep
fallback, replacement-body failure atomicity and process death with signed claims.
Strict workspace Clippy, formatting and 156 pinned RandomX source checks passed;
all 183 final release artifacts per platform passed local UTF-8/UTF-16 path scans.
The previously qualified unrelated 102-block full CLI construction test was
filtered out; unrelated consensus suites were not repeated.

## Encrypted incremental wallet scanning

- Persist a wallet-authenticated encrypted scan projection and resume ordinary
  balance/input/construction scans from its validated tip. Restore private notes
  and authentication witnesses; scan only appended bodies at unchanged scope.
- Bind the cache to wallet identity, exact watch descriptors, chain profile/root,
  capacities and selected chain checkpoint. Reject tampering and malformed state;
  changed scopes/unknown tips rebuild, while known orphan tips trigger full reorg
  replay. Older authentic caches replay their missing tails.
- Add `--rescan` for explicit full projection rebuilding and corrupt-cache repair.
  Commit only complete projections; preserve seed, wallet revision, counters,
  recovery locks, pending claims and exact signed bytes. Backups omit the cache.
- Bound serialized cache plaintext to 4 MiB and strictly allow only the optional
  cache table alongside the existing authoritative vault. Older binaries reject
  cache-bearing files. No genesis, mining or live network is launched.

Validation: 77 distinct targeted regressions passed on Windows and isolated Linux:
29 wallet/storage, 17 scanner/construction, 29 wallet CLI and two executable tests.
The broad 76-test run passed before the final SQLite page-size bound; the final
33-test rerun included all 29 wallet/storage tests (including the new bound case),
both incremental scanner tests, cached private construction and CLI incremental
reorg/rescan coverage. All 183 final release artifacts per platform passed local
UTF-8/UTF-16 path scans. Strict workspace Clippy, formatting and 156 pinned RandomX
source checks passed. The previously qualified unrelated 102-block full CLI
construction test was filtered; unrelated consensus suites were not repeated.

## Explicit trusted-checkpoint CLI startup

- Added authenticated offline `checkpoint-create`: fully validate the existing
  chain, atomically create/refresh its state cache and emit an independently
  preservable commitment without accepting another cache pin as a shortcut.
- Added opt-in `--checkpoint TRUSTED_HEX` to node check/run and wallet scan/input/
  construction commands. Authenticate cached state, fully validate the later tail,
  and reject missing/corrupt pins without fallback. Full replay remains default.
- Report checkpoint provenance in pinned startup/balance/input/construction
  receipts. Historical signed-byte exports do not claim a retained trust anchor.
- Reuse bounded snapshot restoration and authenticated historical wallet bodies;
  preserve wallet claims, recovery locks and reorg behavior. No genesis, mining,
  nonce search or live network launch is performed.

Validation: 108 targeted node/wallet/snapshot unit/executable regressions passed
on Windows and isolated Linux, including real private construction, reorgs,
corruption rejection and process death. The previously qualified unrelated
102-block construction flow was filtered out. All 183 final release artifacts per
platform passed UTF-8/UTF-16 local-path scans. Formatting, strict workspace Clippy
and all 156 pinned RandomX source checks passed.

## Submission inbox cleanup and rotation

- Added authenticated `submission-forget` and `submission-rotate` node commands,
  requiring explicit acknowledgment that maintenance does not cancel transactions.
  Wallet claims and signed bytes are never changed.
- Added generation-safe deletion/republication and bounded consumer-cache pruning,
  preventing stale jobs or observations from masking new delivery requests.
- Added staged copy/retire/activate rotation, instance binding, inactive-writer/
  consumer rejection, retry recovery and protection against unrelated destination
  replacement. Retained requests reset to queued observations for revalidation.
- Added atomic strict-schema v1-to-v2 migration and lifecycle visibility in wallet
  status. No automatic forwarding, historical-status pruning, secure erasure or
  cancellation is claimed.
- Added security, process-crash, lost-receipt and real transparent/private reorg
  tests. No genesis, mining, nonce search or live network is launched.

Validation: 91 node/wallet regressions passed on Windows and isolated Linux,
excluding the previously qualified unrelated 102-block construction flow. All
six maintenance tests passed again after final malformed-legacy migration
hardening, including seven process-death windows. All 183 final release artifacts
per platform passed UTF-8/UTF-16 local-path scans. Formatting, strict workspace
Clippy and all 156 pinned RandomX source integrity checks passed.

## Wallet-to-node local signed submission

- Added explicit identity-authenticated node inbox provisioning, opt-in runtime
  consumption and wallet `submit`/`submission-status` commands pinned to the node
  public key and validation profile. No socket, key sharing or implicit chain/
  inbox creation is added to the wallet.
- Publish only exact authenticated stored signed bytes, atomically and idempotently
  by whole-payload digest. Node maintenance uses real v6/Ironwood mempool validation,
  the existing proof budget and block priority, with bounded storage/work.
- Preserve wallet claims and distinguish queued publication from historical local
  admission; neither proves network delivery or confirmation. Restart/tip changes
  revalidate retained requests, including previously admitted transactions.
- Added pin/schema/permission/capacity/busy-writer/forged-authorization tests,
  transparent/private confirmation/reorg/conflict tests and process-death recovery
  around publication and admission observations. No genesis, mining, nonce search
  or live network launch is performed.

Validation: 83 node/wallet unit/executable regressions passed on Windows and
isolated Linux; the previously qualified unrelated 102-block construction test
was filtered out. Final provisioning, lost-response and executable checks passed
again on both platforms. All 183 final release artifacts per platform passed
UTF-8/UTF-16 local-path scans. Strict workspace Clippy, formatting and all 156
pinned RandomX source integrity checks passed.

## Offline wallet CLI transaction construction

- Added validated `inputs`, explicit `construct` and exact stored
  `transaction-export` commands. Requests pin the validated tip, select one funding
  pool, specify network-bound recipients/amounts, finite expiry and change pool,
  and enforce a separately supplied fee ceiling.
- Reused full validated local chain replay and the real v6/Ironwood builder.
  Input claims precede signing; exact signed bytes are encrypted before output.
  Exports never sign again, release claims or assert current network acceptance.
- Added bounded, strict request JSON/file validation, protected credential reuse,
  recovery gating, and tests for ownership, fees, expiry, maturity, malformed input,
  proof/signature verification, reorgs and process death before credentials/after
  signed-byte binding. Full command-dispatch flows cover transparent shielding
  and private withdrawal after production 100-block maturity.
- No genesis, nonce search, mining, sockets or live network is launched. Automatic
  coin selection, fee estimation, memos, submission and reservation release remain
  outside these commands.

Validation: all 22 wallet CLI unit/executable tests passed on Windows and isolated
Linux, including real signatures/proofs, reorgs, four construction crash cases and
the full 102-block CLI flow with production maturity. All 183 release artifacts
per platform passed UTF-8/UTF-16 local-path scans. Formatting, strict workspace
Clippy and all 156 pinned RandomX source checks passed. Unrelated node/consensus
test suites were not repeated for this CLI change.

## Node CLI metadata-existence guard

- Require the chain's integer `singleton=1` metadata row during read-only
  preflight, before the create-capable storage API. Forged application/version
  markers alone can no longer cause an empty database to be initialized.
- Add security tests for absent/malformed metadata in `check` and `run`, asserting
  no mutation, receipt, signal installation or transport activation on rejection.
- Add process-death tests around WAL metadata deletion commits: interrupted
  uncommitted changes recover; committed missing metadata stays rejected without
  automatic replacement. No genesis, mining or live network is launched.

Validation: reproduced the forged-header bypass before the fix. All 15 node CLI
security, crash and signal/shutdown tests passed on Windows and isolated Linux.
All 183 release artifacts per platform passed UTF-8/UTF-16 local-path scans.
Formatting, strict workspace Clippy and pinned RandomX source checks passed.

## Validated wallet CLI balances

- Added `monario-wallet balance` with an independently pinned consensus manifest,
  existing-chain preflight and full RandomX/ASERT/v6/Ironwood replay before scanning.
- Report confirmed transparent, immature coinbase and private amounts as atom
  strings, tied to the validated local tip and an explicit account/address window.
  Reject incomplete scans and windows below authenticated issued counters.
- Preserve encrypted wallet state, input reservations and recovery locks. Pending
  effects are excluded; confirmed amounts do not claim availability for spending.
- Added signed/private spend, reorg, restart, corruption, link, exclusive-owner,
  recovery-lock and subprocess crash tests. No genesis, mining or live network
  launch is performed. Automatic discovery, fast CLI scans and payment submission
  remain separate work.

Validation: 213 unit/integration tests plus two compile-fail type-safety checks
passed on Windows and isolated Linux, including all 15 wallet CLI tests. Two
existing fixture generators remain ignored per platform. All 183 release artifacts
per platform passed UTF-8/UTF-16 local-path scans. Formatting, strict workspace
Clippy and all 156 pinned RandomX source integrity checks passed.

## Offline wallet CLI

- Added the separate `monario-wallet` executable for encrypted wallet creation,
  authenticated info, private/transparent external receiving addresses, password
  rotation and encrypted backup/recovery. Node code does not gain wallet keys.
- Added strict names/network/receipt/account parsing and bounded, confirmed,
  zeroizing credential frames from non-terminal stdin. No secret argv/environment,
  plaintext key export, address-index override or networking command is exposed.
- Address indices commit before public JSON output; revisions and indices use
  decimal strings. Output failure/crash leaves gaps rather than reusing indices.
  Recovery preserves its lock until independently trusted scan/history verification.
- Added wallet/sidecar type, size, link and Unix permission guards. Nine unit/
  executable tests cover twelve process-death cases, address derivation, output
  loss, password changes, backups, restored keys and locked recovery.
- Fixed release scanning to include extensionless standalone Linux executables,
  covering the actual node and wallet binaries as well as test executables/libraries.
- No genesis, mining, listener bind, live connection or real user wallet was launched.
  Balance/discovery, transaction submission and graphical wallet workflows remain
  subsequent usability work; production readiness is not claimed.

Validation: 207 unit/integration tests and two compile-fail type-safety checks passed
on both Windows and isolated Linux; two existing fixture generators remain ignored
per platform. After the final filesystem guards, all nine wallet CLI tests passed
again from the exact scanned artifacts on both platforms. All 183 final release
artifacts per platform passed local UTF-8/UTF-16 path checks, including the actual
standalone Linux node/wallet executables. Formatting, Windows strict Clippy and all
156 pinned RandomX source checks passed.

## Isolated Linux Unix-signal qualification

- Executed native Linux SIGINT/SIGTERM/SIGHUP, repeated-stop, forced-termination
  and graceful/error shutdown cases in rootless bubblewrap under Ubuntu WSL2,
  with isolated PID/filesystem/network namespaces, no routes and offline Cargo.
- Added a reusable Linux runner using a dedicated cache and the pinned Rust 1.96.0
  toolchain; no non-isolated fallback or production transport override is exposed.
- Fixed Unix identity/CLI fixtures to request mode 0700 explicitly. Added a 0750
  rejection assertion before credential consumption. Production permission checks
  remain unchanged; Windows fixtures retain their existing inherited permissions.
- Fixed the path scanner's already-normalized `/tmp` self-match, enabled GNU
  objcopy fallback on Linux, and preserved compiler diagnostics in artifact builds.
  Identifying-path checks and mandatory scans remain enabled.

Validation: all 198 unit/integration tests and two compile-fail type-safety checks
passed on both Linux and Windows. Two existing fixture generators remained ignored
per platform. All 177 Linux and 178 Windows release artifacts passed local UTF-8/
UTF-16 path scanning. Formatting, Windows strict workspace Clippy and all 156 pinned
RandomX source checks passed. No genesis, mining, listener bind or live connection
was launched. See docs/linux-signal-validation.md for reproduction and limits.

## CLI signal handling and graceful-shutdown tests

- Added a private CLI activation seam and a shared TCP/memory-loop lifecycle so
  signal handling can be tested without constructing a socket. No production flag
  or environment variable can select the isolated transport.
- Added four tests covering registration/output failure, startup stop races and
  owned subprocess signals/crashes. The Windows helper creates a hidden console,
  checks that only its worker/helper are attached and sends real Ctrl-Break events.
  Unix cases target only the owned worker PID with SIGINT/SIGTERM/SIGHUP.
- Exercised graceful and repeated stops, transport errors, abrupt exit before
  checkpointing, forced termination and duplicate registration. Tests retain
  fragmented encrypted peer state and a committed fixed-nonce validated block.
- Verified queue/peer cleanup, transport-owner destruction, database-lock release,
  and chain/identity/pin recovery. Registration failure now explicitly shuts down
  the opened node before returning; the normal signal callback remains atomic-only.
- No genesis, nonce search, mining, listener bind or live connection was launched.
  Live TCP behavior and other platform/event qualification remain release work.

Validation: 198 unit/integration tests and two compile-fail type-safety checks passed
in the full private release suite; two existing fixture generators remain ignored.
After hiding the helper process itself, all six owned subprocess signal/crash cases
passed again in the final scanned executable. All 178 release artifacts passed
local UTF-8/UTF-16 path scanning. Strict workspace Clippy, formatting and all 156
pinned RandomX source integrity checks passed. Windows Ctrl-Break was exercised;
Unix signal cases and other Windows console/service events need platform qualification.

## Secure node CLI

- Added the `monario-node` executable with strict command-specific parsing and
  offline identity provisioning/inspection, trusted-pin updates, password rotation
  and existing-chain validation. There is no default activation or launch profile.
- Credentials use bounded non-terminal stdin frames, never argv/environment variables.
  Public receipts are flushed explicitly; diagnostics do not echo inputs or paths.
- Runtime startup requires authenticated identity checkpoints and a strict manifest
  whose computed consensus profile matches the independently trusted argument.
  Missing/uninitialized chain databases are rejected rather than created.
- `run` requires `--enable-network` and retains the persistent identity owner. Pinned
  signal handling requests atomic-stop shutdown only after startup validation and
  successful public output. Tests exercise only offline and pre-stopped paths.
- Added ten CLI security/crash/executable tests covering malformed flags, unsafe
  files, framed credentials, profile mismatches, offline administration, incomplete
  credential input, post-commit receipt loss and recovered identity/pin/password state.
  Test binaries locate the executable at runtime without embedded local build paths.
- No genesis, mining, listener bind or live peer connection was launched. Operational
  manifests remain externally provisioned; activated TCP/signal behavior, independent
  review and multi-platform/load qualification remain separate release work.

Validation: 194 unit/integration tests and two compile-fail type-safety checks passed
in the private release suite; two existing fixture generators remain ignored.
All 178 release artifacts, including the CLI and its tests, passed local UTF-8/UTF-16
path scanning. Strict workspace Clippy, formatting and all 156 pinned RandomX
source integrity checks passed.

## Wallet schema-filter hardening

- Fixed the previously reported SQLite schema-filter bypass. Wallet open and backup
  recovery now count every schema object and require exactly the expected vault
  table, including its exact SQL, application ID and schema version.
- Added rejection tests for prefixed/mixed-case table names, views, indexes,
  triggers and analysis metadata. Rejected opens preserve the file/envelope;
  rejected backups create no recovery destination.
- Added process-exit tests before/after committing injected tables and triggers.
  Uncommitted schema changes recover to the original seed, checkpoint and issuance
  index; committed unexpected schemas fail closed without changing the envelope.
  Crash files/journals are checked for public test secrets.
- No genesis, mining, listener bind or live connection was launched. The wallet
  envelope format, derivation, monetary/consensus parameters and backups are unchanged.

Validation: the previously failing regression now passes. All 184 unit/integration
tests and two compile-fail type-safety checks passed in the private release suite;
two existing fixture generators remain ignored. All 171 release artifacts passed
the local UTF-8/UTF-16 path scan. Strict workspace Clippy and formatting passed.

## Persistent P2P identities and trusted peer configuration

- Added a dedicated encrypted transport-identity store with an atomic trusted peer
  set, fixed Argon2id cost, XChaCha20-Poly1305 authenticated encryption and zeroizing
  owned secret/plaintext/KDF-workspace buffers. Wallet keys are never loaded.
- Bound profile, public identity and revision into the envelope; trusted external
  checkpoints reject identity substitution and revisions below an acknowledged floor.
- Added strict bounded JSON configuration with required fields, numeric addresses,
  validated identity pins and rejection of duplicates, self pins, unknown fields,
  unsupported versions and cross-profile updates. No peer message can change trust.
- Added atomic configuration/password updates, checked revisions, exclusive ownership,
  exact SQLite schema validation, bounded files/sidecars and write-error poisoning.
  A persistent driver retains the database owner and checks the runtime profile.
- Open never creates/replaces a missing, corrupt or wrong-password identity. Interrupted
  provisioning fails closed rather than silently rotating a previously trusted key.
- Added twelve security/crash tests, including before/after-commit process termination,
  authenticated malformed payloads, rollback, corrupted envelopes/files, schema-object
  prefix attacks, memory-only Noise interoperability and stopped-driver construction.
- No genesis, mining, listener bind or live peer connection was launched. Windows ACL
  provisioning, independently protected freshness receipts and operational review
  remain explicit requirements; this is not a production-readiness claim.

Validation: 181 unit/integration tests and two compile-fail type-safety checks passed
in the private release suite; two existing fixture generators remain ignored.
After strengthening the crash-journal password assertions, all twelve identity
security tests passed again in the exact final scanned executable. All 171 final
release artifacts passed local UTF-8/UTF-16 path scanning. Strict workspace Clippy,
formatting and all 156 pinned RandomX source integrity checks passed.

Separate review finding, unchanged: the existing wallet's schema metadata count
uses the same weak `sqlite_%` LIKE prefix filter. It needs a separately scoped
hardening change; the new identity store requires exactly its expected schema.

## Mandatory encrypted P2P transport

- Added pinned Snow 0.10.0 Noise XX/X25519/ChaCha20-Poly1305 transport, with the
  consensus profile and transport version bound into the handshake prologue.
- The TCP driver requires a separate static identity and trusted public key for
  every outbound target. There is no plaintext fallback or automatic pin replacement.
- Added bounded authenticated records, strict handshake lengths, low-order key
  rejection, directional nonce limits and absolute handshake/read/write/session deadlines.
- Partial I/O retains bytes exactly; stalled outgoing traffic cannot block incoming
  authenticated traffic. Errors permanently close sessions, and owned plaintext
  buffers are wiped on errors and normal drop.
- Added eleven memory-only security/integration tests covering tampering, replay,
  reordering/reflection, cross-session replay, pin/profile failures, low-order keys,
  downgrade attempts, truncation, partial I/O, deadlines, nonce limits, invalid
  configuration, direct Snow interoperability and encrypted chain sync/reorg/reopen.
- Removed an unnecessary native crypto dependency after the release path scan
  rejected it. The transport uses the minimal RustCrypto feature set.
- No genesis, mining, listener bind or live peer connection was launched. IP/timing
  privacy, trusted pin provisioning, live TCP qualification and independent review
  remain explicit operational/release work; this is not a production-readiness claim.

Validation: 169 unit/integration tests and two compile-fail type-safety checks passed
in the full private release suite; two existing fixture generators remain ignored.
After adding normal-disconnect buffer wiping, all 23 node tests passed again in
the exact final scanned executable. All 167 final release artifacts passed local
UTF-8/UTF-16 path scanning. Strict workspace Clippy, formatting and all 156 pinned
RandomX source checks passed. All transport tests remained memory-only.

## Explicit node runtime and bounded P2P synchronization

- Added a fixed-v6-verifier runtime owning durable state, peers and mempool on one
  validation thread, with atomic block imports, reorg reconciliation and shutdown.
- Added versioned bounded framing, profile-bound Hello/Ack, indexed locators,
  requested-body synchronization, periodic probes, session yielding and deadlines.
- Added receive/send quotas, backpressure, global bulk-serving budgets and one
  expensive job per tick. Historical serving authenticates complete canonical
  bytes against validated archive summaries, not just local checksums.
- Added an explicitly activated nonblocking TCP driver with partial-I/O handling,
  numeric static peers, retry limits, outbound-slot reservation and per-IP limits.
- Security tests use memory transport, real fixed-nonce consensus validation,
  heavier-fork reorgs, partial I/O, malformed traffic and abrupt process exits.
- No genesis, nonce search, mining, listener bind or live connection was launched.
  Transport encryption, discovery, CLI/RPC and production qualification remain pending.

Validation: 158 unit/integration tests and 2 compile-fail type-safety checks passed
in the private release suite; two existing fixture generators remain ignored.
Strict workspace Clippy, formatting and all 156 pinned RandomX source checks passed.
All 154 release artifacts passed the local UTF-8/UTF-16 path scan. Networking tests
used memory transport only; actual TCP operation and production-scale qualification
remain untested. No live network activation occurred.

## Bounded mempool and durable pending wallet claims

- Added first-seen package admission using shared full transaction/service checks,
  cached pending overlays, explicit resource/fee limits and collateral exclusion.
- Added stale-tip gating, survivor revalidation, confirmed-parent handling,
  bounded disconnected-transaction resurrection and restart revalidation.
- Wallet construction commits input claims before signing and exact signed IDs/
  bytes before export. Claims survive confirmation, expiry, reorg and restart;
  signed replacement/abandonment is intentionally not implemented.
- Wallet envelope version 2 holds encrypted pending history and signed bytes.
  Version 1 remains readable and migrates on successful write. Recovery now
  requires trusted pending-history attestation as well as account high-water marks.
- Added real signed/private conflict/reorg/restart tests, encryption and legacy
  migration tests, plus process-death tests around reservation COMMIT.
- No genesis, mining or network launch; no new runtime dependencies.

Validation: the final private release suite passed 144 unit/integration tests and
2 compile-fail checks; two existing fixture generators remain ignored. Strict
workspace Clippy, formatting and all 156 pinned RandomX source checks passed.
All 152 release artifacts passed local UTF-8/UTF-16 path scans. The suite includes
real padded shielded construction and distinguishes owned note reservations from
consensus-wide nullifier uniqueness. Independent review remains outstanding.

## Offline validated block templates

- Added read-only candidate assembly for retained validated parent branches,
  with ordered transactions, checked coinbase plans and full miner coinbase amounts.
- Shared transaction staging with normal block validation; templates calculate
  fees, Merkle/authorization/private-state commitments, ASERT bits and RandomX seeds.
  Final normal body validation independently checks the callback's coinbase.
- Added dependency, branch isolation, callback, resource and payment tests, plus
  real v6 private-flow reference comparisons and durable restart coverage.
- Added canonical transparent v6 coinbase encoding from checked payment plans,
  with minimal height encoding, single miner output and bounded public data.
  Boundary and real template/submission/restart tests cover the encoder.
- No genesis, RandomX invocation during assembly, nonce search or network service.
  Mempool, transaction selection, wallet reservations and operational node work
  remain separate requirements.

Validation: 134 unit/integration tests and 2 compile-fail checks passed in the
final private release suite; two existing fixture generators remain ignored.
Strict workspace Clippy, formatting and pinned native source verification passed.
All 152 release artifacts passed local UTF-8/UTF-16 path scans. Independent review
and production qualification remain outstanding.


## Collateral registration and accumulated archival service

- Added owner-signed 250 MONAR registrations, separate operator keys, 100-confirmation
  maturity and bounded historical-byte Merkle challenges bound to the branch.
- Added 604,800-second accumulated service accounting: misses pause credit,
  collateral spending removes registration and ledger deltas reverse every change.
- Integrated durable commits, checkpoint restore validation, wallet construction
  and security, reorg, crash and corruption tests, including real v6 transactions.
- Enforced the 3,000,000-byte canonical block ceiling. Reserved zero-valued service
  records do not create spendable UTXOs. Storage profile version 2 rejects earlier
  development databases instead of silently reinterpreting them.
- Sampling
  demonstrates timely access, not continuous independent storage. No launch.

Validation: 123 unit/integration tests and 2 compile-fail checks passed in the
private release build; two existing expensive fixture generators remain ignored.
Strict workspace Clippy, formatting and pinned RandomX source verification passed.
All 152 release artifacts passed the local UTF-8/UTF-16 path scan. This is not
independent security review or production qualification.

## Qualification timing decision

- Recorded the owner's choice of 604,800 seconds of accumulated proven service
  after registration maturity: missed periods pause credit without erasing it.
- Specified no retroactive credit for missed intervals, no duplicate/overlapping
  credit, a capped qualification counter and reorg reversal requirements.
- Documentation only. Service-time accounting, proof scheduling and collateral
  payout enforcement remain unimplemented; no executable consensus rules changed.


## Secure offline transparent/private transaction construction

- Added explicit-input, multi-recipient v6 construction with P2PKH signing,
  transparent/P2SH/private recipients, real corrected Ironwood proofs, private
  spends/binding signatures, encrypted memos and owned internal change.
- Bound funding to the current validated scanner/ledger and matching encrypted
  wallet keys. Added maturity, duplicate/spent input, expiry, fee, checked amount,
  witness, recovery-gate and resource checks before durable change reservation.
- Added OS-seeded cryptographic randomness with entropy failure, default private
  padding, real final verifier checks and independent exact fee reconciliation.
- Added connected encrypted-wallet multi-input/output payment/shielding/private/
  withdrawal tests, internal-note spends and invalid-intent/authorization tests.
- No genesis, nonce search, mining, network or real user wallet creation. Consensus
  parameters are unchanged. Pending-input coordination/broadcast remain separate work.

Validation on Windows x86_64 MSVC / Rust 1.96.0: 110 unit/integration tests and
2 compile-fail checks passed against the scanned release build, including normal-run
generation of real multi-input/output private proofs. Two older fixture generators
remain intentionally ignored. Strict workspace Clippy, formatting, all 156 pinned
RandomX checksums and 151 release-artifact local-path scans passed.

## Offline wallet scanning and authenticated durable-body reads

- Added bounded wallet projection of the real validated durable best chain,
  private trial decryption, nullifier spend tracking, transparent coin/maturity
  balances, observed address indices and current root-checked note witnesses.
- Added atomic scan batches, stale/partial-state refusal, profile binding and
  restart/deep-reorg reconstruction without a plaintext wallet cache.
- Added accepted-block metadata/routes and bounded checksummed body reads. The
  wallet scanner additionally authenticates transaction effects, authorizations
  and resulting state against accepted header commitments, including old bodies
  skipped during trusted chain checkpoint recovery.
- Added real private-flow/reorg/restart, authorization-tampering, skipped-body
  corruption and capacity/descriptor/profile tests. See wallet-scanning.md for
  limits: no automatic complete account discovery or encrypted fast scan cache.
- No consensus parameter changes, genesis, mining, network or real user wallet.

Validation on Windows x86_64 MSVC / Rust 1.96.0: 107 unit/integration tests and
2 compile-fail checks passed against the scanned release build; the two existing
expensive proof generators remain intentionally ignored in normal runs. Strict
workspace Clippy, formatting, 156 pinned RandomX checksums and 151 release-artifact
local-path scans passed. This is not a full node or an audited production wallet.

## Real private-input interoperability and connected block validation

- Added deterministic public wallet-derived deposit, private transfer, withdrawal
  and distinct competing-spend fixtures with corrected Ironwood proofs and real
  authorizations. The expensive generator is separate from normal tests.
- Added real RandomX/V6Verifier encoded-block and durable restart tests, proving
  connected monetary conservation, duplicate-nullifier rejection and checkpoint-
  crossing reorg reversal with actual private proofs, witnesses and note decryption.
- Added payout/context/anchor/value-balance/proof/spend/binding tampering checks.
  No accepting transaction or PoW mock is used in these integration tests.
- No genesis, nonce search, mining, real user wallet or network launch. Production
  consensus code and monetary/PoW parameters are unchanged.

Validation on Windows x86_64 MSVC / Rust 1.96.0: 100 unit/integration tests and
2 compile-fail checks passed against the scanned release build. The new four-proof
fixture generator was explicitly executed successfully; both expensive generators
remain ignored in normal runs. Strict Clippy, formatting, independent storage/key/
address vectors, all 156 RandomX checksums and 149 release-artifact path scans passed.
Broader multi-input/output, independent-wallet and crypto review remain release gates.

## Encrypted wallet storage and backup/recovery

- Added fixed-profile Argon2id and authenticated XChaCha20-Poly1305 storage with
  an explicitly zeroized KDF workspace, bounded padded state and fresh nonces.
- Added exclusive SQLite DELETE/EXTRA transactions, atomic index-before-address
  issuance, password rotation, independent rollback receipts and poisoned owners.
- Added separately password-protected portable backups, no-overwrite recovery and
  persisted recovery-required gating until trusted high-water progress is supplied.
- Added public-seed encryption/tampering/rollback tests, process death around all
  three commit paths and an independent libsodium interoperability fixture.
- No genesis, mining, network launch or real user wallet creation. No plaintext
  seed/password is sent to SQLite. See wallet-storage.md for scope and limitations.

Validation on Windows x86_64 MSVC / Rust 1.96.0: 98 unit/integration tests and
2 compile-fail checks passed against the scanned release build. Independent
libsodium storage interoperability, 48 wallet vectors, 9 address vectors, strict
Clippy, formatting and all 156 RandomX source checksums passed. All 149 release
artifacts passed the local-path scan. The unchanged expensive fixture generator
remains ignored. Independent review and hardware/cross-platform qualification remain.

## Domain-separated wallet key and address derivation

- Added monario-wallet with 32/64-byte seed import, fail-closed OS seed generation,
  explicit secret exports, redacted debug output and zeroizing owned buffers.
- Added transparent BIP32/BIP44 and upstream Ironwood ZIP32 account derivation,
  distinct network/pool seed domains, exact bounded indices and address generation.
  Provisional coin type and recovery version/metadata are specified in wallet.md.
- Enabled upstream private-key zeroization and added independent public recovery
  vectors, invalid-child/entropy/boundary tests, signing and address-control checks.
- Verification uses public test seeds only. No real wallet seed, genesis, mining
  or network was launched; no secret wallet file was written.

Validation on Windows x86_64 MSVC / Rust 1.96.0: 88 unit/integration tests and
2 compile-fail checks passed against the scanned release build. All 48 wallet
recovery vectors, 9 address vectors, strict Clippy, formatting, 156 RandomX
checksums and the local-path scan of 146 release artifacts passed. The unchanged
expensive fixture generator remains ignored. Wallet encryption/storage and
independent protocol/crypto review remain release gates.

## Network-bound transparent and private addresses

- Added the monario-address crate with Bech32m P2PKH/P2SH and Ironwood encodings,
  explicit Main/Test/Regression namespaces and version/type payload tags.
- Added bounded expected-network parsing, strict checksum/padding/case/length
  checks, fail-closed unknown formats and upstream non-identity point validation.
- Added exact upstream script conversion without a private-to-transparent fallback,
  independent Python reference vectors, deterministic mutation/round-trip security
  tests and v6 script/Ironwood-builder interoperability checks.
- No wallet key generation, genesis, mining or network launch. The monetary and
  PoW rules are unchanged. See docs/addresses.md for exact format and review scope.

Validation on Windows x86_64 MSVC / Rust 1.96.0: 79 unit/integration tests and
2 compile-fail checks passed against the scanned release build. All 9 independent
address vectors, formatting, strict Clippy, 156 RandomX source checksums and the
local-path scan of 143 release artifacts passed. The unchanged expensive fixture
generator remains ignored. Independent address/protocol review remains a release gate.

## Canonical block payloads and bounded v6 preflight

- Added exact header/CompactSize/raw-v6 block payload encoding and bounded
  decoding, rejecting nonminimal counts, malformed boundaries and trailing bytes.
- Added encoded submission to Chain and DurableChain using the existing complete
  validation and durable commit paths. The database encoding is unchanged.
- Added an allocation-free v6 framing pass before upstream parsing, enforcing
  existing backend resource/pool rules and canonical proof length.
- Added truncation, count/size, malformed script/pool/branch, mutation, boundary
  and real RandomX/v6 durable restart coverage. Monetary, halving, 45-second ASERT
  and pinned RandomX v2 rules are unchanged. No network or mining was launched.

Validation on Windows x86_64 MSVC / Rust 1.96.0: 70 unit/integration tests and
2 compile-fail checks passed against the scanned release build. Formatting,
strict workspace Clippy, all 156 pinned RandomX checksums and the local-path
scan of 141 release artifacts passed. The unchanged fixture generator is ignored
in normal runs. Independent review and broader production qualification remain.

## Authenticated state checkpoints

- Added atomic, versioned checkpoints of the ledger, Ironwood frontier/state,
  chainwork, fork index and undo history. Restore requires an independently
  authenticated commitment, bounded decoding and structural/conservation checks.
- Added a covering prefix index and fully validated tail replay. Historical
  bodies and proofs are skipped only on explicit trusted-checkpoint recovery;
  ordinary open retains full replay. Reorgs can cross checkpoint boundaries.
- Added crash-before/after-commit, SQL failure, corruption, decoder/resource,
  inflation/undo, tail-validation and 512-block recovery tests. Older checkpoints
  remain usable after newer snapshots commit.

Validation on Windows x86_64 MSVC / Rust 1.96.0: 61 unit/integration tests and
2 compile-fail tests passed, with strict Clippy, formatting, all 156 pinned
RandomX source checksums and a scan of 141 release artifacts for local paths.
The expensive unchanged fixture generator remains ignored in normal runs.
Production-scale performance qualification and independent review remain.
No genesis, mining or network service was started.

## Durable event storage and positive interoperability fixtures

- Added SQLite WAL/FULL commits before in-memory publication and full validated
  recovery replay, including side forks, chainwork, UTXOs and Ironwood state.
- Bound stores to schema/application and consensus-profile identities; added
  record checksums/counts, bounded decoding, exclusive ownership and poisoned
  handles after ambiguous write failures. Bundled SQLite is pinned at 3.53.2.
- Added process-exit tests around COMMIT, failed-write atomicity, corruption,
  checksum-independent consensus revalidation and shielded reorg/restart tests.
- Added public deterministic ECDSA-signed transparent and valid Ironwood shielding
  fixtures produced by upstream builders, plus signature/proof/value tampering tests.
- Expanded the private release pipeline to the current runtime dependency graph
  and test executables. Native dependency debug records are stripped if needed,
  every artifact is scanned, and the exact scanned test executables are run.

Validation on Windows x86_64 MSVC / Rust 1.96.0: 50 unit/integration tests and
2 compile-fail tests passed. Fixture regeneration was separately executed and
passed (ignored in normal runs). Strict workspace Clippy, formatting, all 156
RandomX source checksums and the scan of 141 release artifacts passed.

Recovery currently performs full replay; indexed checkpoints, large-chain
recovery performance, cross-platform qualification and independent review remain.
No genesis, mining or network service was started.

## Real v6 verification and shielded state

- Added pinned v6 parsing, canonicality, script/ECDSA authorization, and corrected
  NU6.3 Ironwood proof/spend/binding-signature verification through upstream code.
- Isolated the Monario signing branch conversion patch in vendored
  zcash_protocol. Legacy shielded pools, Zcash branch IDs and future versions fail.
- Added signed pool conservation, actual commitment frontiers, parent anchors,
  nullifier uniqueness and reversible shielded-state deltas.
- Added forged-proof/padding rejection, real public submission, v6 malformed-data
  checks and cross-pool inflation/reorg tests using explicitly public fixtures.
- Added release path remapping and native metadata stripping; the release artifact
  scanner now checks paths, account and workspace names in UTF-8/UTF-16LE.
- No genesis, nonce search, mining, wallet/key creation or network service launch.

Release qualification still requires positive signed/shielded interoperability
fixtures, independent review and durable state. See docs/v6.md for exact scope.

Validation: 42 unit/integration tests plus 2 compile-fail checks passed in the
final optimized workspace suite. Debug suites and the added public-submission/
cross-pool tests also passed. Final workspace Clippy (warnings denied), formatting
and all 156 RandomX source checksums passed. Private release builds were scanned
for local path/account/workspace patterns; do not distribute local caches or logs.

## Offline header and chain engine

- Added exact 140-byte header encoding, chain-separated block IDs/PoW preimages,
  and ancestor-derived RandomX seeds. Connected public submission to real PoW
  verification and branch-context ASERT, median time and future-time checks.
- Added contextual transparent UTXO, maturity, coinbase, fee and subsidy checks,
  transaction Merkle mutation detection and required authorization commitments.
- Added exact cumulative-work fork choice, stable equal-work ties and reversible
  ledger overlays. Side-branch failures do not alter active state. Reorganizations
  have no inherited 1,000-block finality shortcut.
- Added a required transaction-verifier boundary. The bundled UnavailableV6
  backend rejects all transactions; private accepting fixtures are test-only.
  Actual v6 scripts/signatures, Ironwood proofs/state and durable storage remain
  unimplemented. This is not complete production block validation.
- Added 19 chain security tests, including independent Python header/hash vectors,
  shorter-heavier fork choice, deep reorgs, corrupted undo, failure atomicity,
  branch-specific difficulty/seeds, fee underclaims and independent replay.

Validation on Windows x86_64 MSVC, Rust 1.96.0:

- All 19 chain tests passed in debug and release; the existing 15 monetary/PoW
  tests and 2 compile-fail tests also passed in both workspace configurations.
- Final workspace Clippy (warnings denied) and formatting checks passed.
- All 156 vendored RandomX source checksums still match.
- No genesis generation, nonce search, mining, wallet creation or network launch.

## Offline PoW components

- Added isolated RandomX v2.0.1 native integration, pinned vendored source and
  SHA-256 inventory. The v2 flag is mandatory; interpreter and secure JIT modes
  use light verification without allocating the full mining dataset.
- Added exact 45-second ASERT, canonical compact targets, exact per-block work,
  expected-target validation, seed-height calculation and seed-bound verification.
- Bounded shifts and arithmetic handle full u64 time/height inputs and easy
  RandomX targets above the original BCH arithmetic assumptions.
- Added 195 Python-generated ASERT reference vectors, native v2 vectors,
  interpreter/JIT agreement, malformed-target/extreme-input checks, seed and
  insufficient-work rejection, and compile-fail VM thread-safety checks.
- Kept network half-life, initial target, seed parameters and header/ancestry
  integration explicitly unresolved. No genesis, mining or network launch.

Validation on Windows x86_64 MSVC, Rust 1.96.0:

- Debug and release workspace suites: 15 integration tests plus 2 compile-fail
  documentation tests passed in each configuration.
- Workspace Clippy with warnings denied and formatting checks passed.
- SHA-256 verification passed for all 156 vendored source files after builds.
- Linux runtime agreement, economic simulations and independent review remain
  outstanding; see docs/pow.md for the exact integration contract.

## 0.1.0 — monetary core

- Established Monario (MONAR) project identity.
- Added bounded atomic amounts and exact decimal conversion.
- Added zero-genesis subsidy schedule and cumulative issuance calculation.
- Added monetary boundary and deterministic property tests.
- Kept upstream research unchanged; no chain or wallet state created.

Validation on Windows x86_64 MSVC with Rust 1.96.0:

- `cargo test --offline`: 6 integration tests passed.
- `cargo test --offline --release`: 6 integration tests passed.
- `cargo clippy --offline --all-targets -- -D warnings`: passed.
- `cargo fmt --check`: passed.

Cross-platform consensus verification and independent review remain outstanding.
