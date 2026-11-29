# Bounded Monario pool protocol and durable share ledger

This is a project-specific pool extension, **not Bitcoin Stratum V2**. No
interoperability with Stratum V2, its extensions or its mining hardware is
claimed. Both drivers are implemented and exposed: `monario-node mine
--pool-mode` is the client and `monario-node pool-server` is the server. The primitives are tested with in-memory encrypted
transports, synthetic root metadata and fixed-digest/fake-hash checkers; no real
nonce search, listener bind or live connection is performed in tests.

## Framing

`mining::pool::wire` uses:

```text
magic "MONP" (4) || version 1 (1) || kind (1) || payload length (4, LE) || payload
```

Each kind has an exact payload shape. Unknown kinds, wrong versions, truncated
frames, trailing bytes, invalid boolean flags and lengths beyond the kind limit
are rejected. Control payloads are capped at 4 KiB. A job carries at most one
canonical zero-nonce `Work` packet (3,000,072 bytes), so `MAX_BUFFER` is bounded.
`wire::Reader` never allocates from an unvalidated peer length, retains at most
one bounded frame buffer, and returns at most 32 messages per feed.
`wire::Writer` bounds queued output and treats `WouldBlock`/`Interrupted` as
retryable. `Message::Auth` redacts its token from `Debug`; reader/writer buffers
are zeroized when the link closes or drops.

Message kinds: `Auth`, `AuthOk`, `Error`, `Job`, `Submit`, `Accepted`, `Rejected`.
Codes distinguish malformed, unauthenticated, unauthorized, stale, duplicate,
invalid, quota, busy and shutdown conditions.

## Authentication and encryption

`mining::pool::link::PoolLink` drives `transport::SecureStream`, which reuses the
existing Noise XX record layer with a separate `Monario/pool-transport/v1` prologue
domain, the consensus profile in the prologue, pinned initiator keys, bounded
records, absolute deadlines, session/nonce limits and zeroization. Tests prove
that pool frames traverse this encrypted stream and that malformed framing closes
the link.

## Explicit TCP drivers

`mining::pool::tcp::TcpPool` is a single-threaded TCP server driver. Construction
opens no listener; `poll` is one non-blocking server step for a caller that
already owns the node clock, `tick` adds the node tick, `run` is a 10 ms paced
wrapper, and an already-set stop flag binds nothing. It accepts at most 16 connections (four per IP), uses a
control-frame-only inbound reader so a client cannot make the server buffer a job
packet, refreshes work through `refresh::Manager`, replaces each session's owned
work on a job change, and closes sessions on fatal handshake/refresh errors.
`TcpClient` also opens no socket in construction; `connect` is explicit, pins the
pool key, sends the auth token only inside the encrypted channel, decodes jobs
against the caller's validated node, and exposes the assigned work/range to the
caller's miner. `monario-node pool-server` drives the server inside the node
runtime; `monario-node mine --pool-mode` drives the client.

Authentication is an explicit `Auth { client_id, token }` message inside the
encrypted channel. Tokens are 32 bytes, compared in constant time, zeroized on
drop and never printed. Unknown client IDs and wrong tokens produce the same
`Unauthorized` rejection. Repeated failures close the session after a configured
bound. The responder authenticates the client by this token; it does not claim
that a Noise responder proves an authorized static-key identity by itself.

## Pool server command

`monario-node pool-server --directory DIR --profile HEX --password-stdin
--manifest CHAIN.json --pool-config POOL.json [--enable-network]` is the
explicit activation point. It opens the existing validated chain, derives a
stable pool transport identity from the node identity under a pool domain, opens
or creates the share ledger and binds the pool listener only inside the node
runtime loop. Without `--enable-network` it serves pool clients without P2P
syncing. The startup receipt prints the public pool key that clients pin.
`--stop-file NAME.stop` asks the same loop for a clean shutdown: the file is
observed at most every 250 ms, must be a regular non-symlink file inside the
identity directory, and is never created by the node.

The pool manifest is closed to unknown fields and contains: `version` (1),
`listen` (HOST:PORT), `network` (main|test|regtest), `payout_address`, `ledger`
(a `NAME.sqlite` file inside the directory), `poll_ms` (100..60000),
`timestamp_seconds` (1..3600), `units_per_share`, `units_per_block_candidate`,
and a non-empty `clients` array. Each client entry has `client` (16-byte
lowercase hex), `token_file` (a private `NAME.token`), `prefix` (24-byte hex),
an inclusive `start`/`end` nonce range and `share_target` (32-byte
little-endian hex, at least as easy as the current block target).

Validation fails closed on duplicate client IDs, overlapping same-prefix ranges,
path or extension violations, a shielded payout address, zero units, and a
missing or mismatched ledger. The ledger is bound to the pool's public key, so a
replaced identity refuses credits earned under the old one. Units remain server
accounting: there is no payout, maturity, fee or on-chain settlement step.

## Server-side assignment policy

`session::Server` binds the authenticated client to trusted server policy:

- a 24-byte high-order nonce prefix;
- an inclusive 64-bit low-order range;
- a share target no harder than the validated block target;
- a share-unit policy distinct from on-chain value.

Same-prefix ranges must not overlap, client IDs must be unique and at most 1,024
clients are accepted. The server issues an assignment ID derived from job, client
and epoch, plus a bounded expiry. It enforces per-window message, byte and submit
quotas and rejects clock regressions. An assignment is retired on expiry, explicit
work replacement, stale tip or a competing-branch reorg. Only the RandomX cache is
shared per seed; each session still owns a cloned `Work`. A replacement that is
unchanged keeps every client's existing assignment and checker; only changed work
is rebuilt. Lease expiry rotates the assignment and resends it without rebuilding
the checker, and miners may restart their partitions at that point.

`session::Client` requires `AuthOk` before accepting a `Job`. It independently
decodes the work packet with `Work::decode` against its own validated chain, then
requires the exact job ID and parent, a valid nonce range and a valid share
target. A tampered or forged job is rejected without storing work. A replacement
job may replace the current assignment; the caller must stop any old worker.
Workers keep their nonce cursor only between shares on the same assignment and can
restart their partitions when the assignment rotates, while bounded queues apply
backpressure instead of growing without limit.

## Verification and durable credits

Production server verification uses `RandomXChecker` (`pool::Verifier` with an
independent RandomX VM) and `verify_durable`:

1. Cheap checks: current tip/profile, job ID, assigned prefix and range.
2. Durable pre-hash lookup: `(job_id, nonce)` already recorded? Reject duplicate.
3. Independent RandomX hash and share-target check.
4. A block candidate has a bounded credit reserved before submission, so exhausted
   capacity refuses the candidate and the block is never submitted. Otherwise the
   candidate goes to the full node, and node acceptance alone is not the credit:
   the server reconciles the exact durable block hash, parent and height on
   startup and about every 30 seconds while the candidate is unresolved, then
   credits the share exactly once when that evidence matches. Unmatched evidence
   stays pending. A retried submission is not treated as the recovery path.
5. One SQLite transaction rechecks uniqueness, inserts the share, finalizes the
   reserved credit and credits the client's share units; capacity, overflow and
   client limits fail closed.

`mining::pool::ledger::Ledger` is bound to a 32-byte pool identity and refuses a
mismatched pool. It validates the schema version/application ID, rejects symlinks
and hard links on Unix, creates with `create_new`, sets 0600 on Unix and uses
`SQLITE_OPEN_NOFOLLOW` plus a bounded busy timeout. The share key is
`(job_id, nonce)`, not an assignment key, so overlapping assignments, a second
connection or a restarted process cannot double-credit. The share row and credit
row commit together; an interrupted commit rolls both back. Credits are share
units under server policy, **not** spendable MONARIO, a block receipt or a final
payout.

A block candidate still goes through `Node::submit_solution`; only full node
validation accepts a block. Its share credit follows reconciled durable block
evidence rather than the submission attempt, so a rejected candidate is never
credited. Payout conversion, maturity, fee accounting and double-spend handling
remain outside this module.

## Settlement

`monario-node pool-payout --pool-config POOL.json --pool-period N --pool-pot
ATOMS` opens the existing ledger, computes an exact proportional split of the
operator-declared pot over each client's available share units, and records the
whole period in one SQLite transaction. Integer remainders go to the largest
fractional remainders, ties broken by lower client ID, so the awarded atoms sum
to the pot exactly; a client whose share rounds to zero atoms keeps its units for
the next period.

A period can settle at most once and every entry rechecks `credited - settled`
inside the transaction, so a retried or duplicated command cannot pay the same
units twice. The receipt lists the client, transparent payout address, consumed
units and exact atoms. The command opens no chain, binds no socket, holds no key,
signs nothing and broadcasts nothing: paying the listed addresses is a separate
operator action, and the ledger records authorization, not an on-chain payment.

The ledger schema is version 3. A version-2 ledger stays readable and is migrated
atomically to version 3 when the ledger is opened writable and verified. A
version-1 ledger is refused rather than migrated; no deployed ledger exists.

### Receipt verification

`monario-node pool-verify --pool-config POOL.json --receipt NAME.json` re-reads
the settlement recorded for the receipt's period and requires exact agreement on
pool identity, client IDs, units, atoms, payout addresses and totals. It also
rejects a receipt claiming signing, broadcast or an on-chain payment. The ledger
is the authority: an edited, replayed or stale receipt fails closed even though
the file itself is unsigned. Receipts are therefore meaningful only next to the
ledger that produced them and are not third-party proof that a payment happened.

### Payment requests

`monario-node pool-pay --pool-config POOL.json --receipt NAME.json --manifest
CHAIN.json --pool-fee-atoms N --pool-expiry-blocks 1..100 --pool-batch-prefix
NAME` re-verifies the receipt, then writes new `plan-payment` requests of at most
32 recipients each. Every file is bound to the current validated tip and a
near-term expiry, names transparent funding and transparent change, and never
overwrites an existing file. The receipt reports batches, total atoms, per-batch
fee and total cost.

Signing, input selection, broadcast and confirmation stay with the wallet:
`monario-wallet plan-payment`, then `construct`, then `submit`. A request is only
valid while the wallet's tip equals `validated_tip`; regenerate after a new block
or a reorg. Each batch is a separate transaction with its own fee, and the node
still holds no key.

## Operator preflight

`monario-node pool-status --pool-config POOL.json` is read-only: it reads every
client token file without printing it, opens the existing ledger through a
read-only SQLite handle, checks the pool identity, and reports the share count,
per-client credited/settled/available units and any credits held by clients no
longer in the manifest. It binds no
socket and mutates nothing, so it can run before starting the server or while it
is stopped. It does not prove the listener accepts connections or that a client
can authenticate; only a real session does that.

## Limits and open work

- The server and client CLIs exist, but neither has an operator dashboard, abuse
  handling, automated credential rotation, or a deployment recipe. The server
  runs one listener inside the node process; `TcpClient` is driven by `mine
  --pool-mode`.
- `Server::handle` takes `&mut Ledger` per message; a multi-connection driver must
  serialize or lock that ledger itself. Each session owns a cloned `Work`; only the
  RandomX cache is shared per seed.
- Pool tokens are shared through `Arc<ClientPolicy>` and zeroized when the last
  owner drops; token provisioning/rotation is not automated.
- No automated difficulty/target policy, share weighting, miner authentication
  rotation, payout scheduling, automatic signing/broadcast, audit or independent
  security review.
- The in-memory `pool::Verifier` replay set remains for non-durable callers; the
  durable path is the ledger-backed `verify_durable`/`Server` path.
- No 51% finality or checkpoint enforcement was added. Existing chainwork/reorg
  rules are unchanged.

## Test coverage

`cargo test -p monario-node --lib mining::pool::` covers bounded round-trips,
malformed/oversized frames, control-only server readers, token redaction, framing
fragmentation and partial writes, Noise traversal, authentication failure/lockout,
tampered jobs, duplicate partitions, duplicate shares before hashing, restart
replay, interrupted commits, capacity/overflow, job replacement, stale
assignments, competing-branch reorgs, quota/clock failures, encrypted-link
shutdown, independent sessions sharing one ledger, and pre-stopped TCP
construction/run paths. The tests use fixed digests and in-memory transports;
they do not mine, bind a listener or open a live connection.
