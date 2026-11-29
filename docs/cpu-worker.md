# Explicit CPU work search API

`monario_node::mining::cpu::Miner` is a single-threaded, explicitly invoked
RandomX v2 light-mode worker for an existing validated `Work`. Construction
allocates one 256 MiB cache and a VM, but starts no threads or search. The caller
selects interpreter or secure JIT mode and an inclusive 64-bit nonce range. The
other 24 nonce bytes are zero. Separate workers require non-overlapping ranges
and independent VMs. The operator shares one initialized cache for the active
seed and cancels workers between hashes.

`search_batch` executes at most 4,096 hashes per call, reports found, pending,
cancelled or exhausted, and never advances a nonce on a hashing error. A returned
solution contains the job ID and nonce, not a validation receipt. Use
`Node::submit_solution` with the original retained work; the job ID is checked,
then the existing full stale-tip, RandomX, consensus and durable-commit path runs.
The caller must monitor tip changes and stop obsolete workers. Progress is
ephemeral; a process crash can repeat work, and a repeated solution cannot bypass
the existing duplicate-block checks.

This worker API is not itself a standalone miner executable, pool client, RPC
service, or automatic job scheduler. The explicit operator loop and `mine` command
are described below. Work decoding requires an existing independently
trusted chain profile and root. No launch defaults are selected. Tests use only
deterministic fake hashers and synthetic external root metadata; they do not
search real RandomX nonces, generate genesis, or start a network. Production
performance and independent security review are still required.

Qualification: six focused fake-hasher test entries passed on Windows and
isolated Linux; the existing work-interface reorg/restart test passed on Windows.
Strict Windows workspace Clippy and release local-path scans of 183 artifacts
per platform passed. The full workspace test suites were not run.

## Pool-oriented worker partition

`Miner::new_pool` accepts a 24-byte high-order nonce prefix, an inclusive 64-bit
low-order range, and a share target at least as easy as the validated block
target. The returned `Found` result is a share candidate; the pool must bind it
to the job and independently verify its RandomX hash and assigned range. Only
full node validation can accept a block. Pool operators must assign non-overlapping
partitions and enforce authentication, transport security, quotas, replay
protection, stale jobs and payout accounting. This worker API does not implement
those services, pool connectivity or automatic job refresh; the operator loop
below supplies bounded refresh and local worker orchestration, not pool service.

Seven targeted fake-hasher test entries passed on Windows and isolated Linux;
strict Windows Clippy and final scans of 183 release artifacts per platform passed.
The full workspace suites were not rerun, and no real nonce search was performed.

## Explicit job refresh

`mining::refresh::Manager` fixes the payout address, network and coinbase data.
Each call to `refresh` checks the validated tip, requested timestamp and a hash
of the current ordered mempool IDs and exact bytes. It rebuilds work when any
change, including a same-count replacement. Failed rebuilds return no cached job.
The caller must invoke it, replace any old worker and drive network polling;
this is not an automatic background loop or standalone executable.

Three targeted refresh test entries passed on Windows and isolated Linux,
including competing-branch reorg and process-death recovery. Strict Windows
Clippy and final local-path scans of 183 release artifacts per platform passed.
No real nonce search was performed and the full suites were not run.

## Pool-side share-verification primitive

`mining::pool::Verifier` uses a separate RandomX VM and independently hashes
share candidates. Its assignment binds a validated job, nonce prefix and range,
and a share target no harder than the block target. It checks the current tip
and profile, job ID, partition, replay set and target, and reports whether the
hash is a block candidate. Full node submission is still required for consensus
acceptance. Immutable job ID and block target are cached per assignment.

This is not pool transport, authentication or payout accounting. The caller must
choose assignment and target from trusted server policy, authenticate clients,
rate-limit before hashing, retire old assignments on job refresh, cap VM memory,
and atomically persist replay protection keyed by job and full nonce before
crediting any payout. The 4,096-entry per-assignment replay set is in memory only;
process death or another overlapping assignment can repeat a share. A share
observation is not an authorization or durable credit.

Seven focused pool test entries passed per platform using fake hashers, including
forged assignments, stale tips, competing-branch reorg, limits and process death.
Strict Windows workspace Clippy and scans of 183 release artifacts per platform
passed. Full suites and live pool interoperability tests were not run.

## Standalone local operator and `mine` command

`mining::operator::Operator` connects `refresh::Manager`, bounded `cpu::Miner`
workers and `Node::submit_solution` on the node-owning thread. Construction starts
no thread, search or transport and validates a transparent payout address, worker
count 1..=128, poll interval, timestamp hold and extra-data bound. `tick` is a
bounded non-blocking step: it rate-limits validated refreshes, replaces every
worker after a job-ID change (including a same-height competing-branch reorg),
and drains at most one candidate per worker slot. Work timestamps are derived
from the validated median-time-past so a block accepted within the same second
does not make the next template unbuildable. `run` is a local-only loop; it opens
no socket and never creates a chain. `shutdown`/`Drop` cancel and join workers.

`monario-node mine` is the explicit operator entry point. It requires
`--enable-mining --miner-workers auto|1..128 --miner-network main|test|regtest`
plus `--miner-address ADDRESS` for solo mining and the existing authenticated directory, profile, checkpoint
and manifest inputs. It never creates genesis or a chain database. Networking is
not implied: `--enable-network` opts in to the existing persistent driver, whose
`run_with` hook invokes the operator between node polls. Without that flag a
local-only loop is used. Workers share a 256 MiB cache and each has a 2 MiB scratchpad.
The local policy reserves 4 MiB per worker for scratchpad and overhead, limits
workers to available logical CPUs and 128, and keeps at least half the memory
budget available for the rest of the system. `auto` selects the current limit.
Windows and Linux use available memory; Linux also clamps it to the headroom of
every enclosing cgroup v1 or v2 memory scope. macOS samples the kernel's live
free-page count through Mach host statistics. A host whose memory figure cannot
be read falls back to a single worker.
Ctrl-C/SIGTERM sets the shared stop flag and joins workers.

Fake-backend tests cover fixed-nonce acceptance followed by automatic refresh on
the new tip, cancellation and joining of every old worker on a tip change,
pre-stopped activation with no worker, bounded configuration and backend-error
fail-closed behavior, and disjoint 64-bit partitions. Driver tests show the caller
step runs inside the node-owning loop and that a step error requests shutdown.
These tests use synthetic/easy fixed-nonce fixtures and fake hashers; they do not
search real nonces, create genesis, bind a listener or open a live connection.

## Pool protocol, encryption and durable share credits

`mining::pool::wire` defines a bounded, project-specific MONARIO pool framing
(`MONP`, version 1): a 10-byte header, exact payload lengths, a 4 KiB control
limit, one work-packet job limit and no trailing bytes. It is not Bitcoin Stratum
V2 and no interoperability is claimed. `wire::Reader` and `wire::Writer` cap
buffers, parse at most 32 frames per feed and survive partial/nonblocking I/O.

`mining::pool::session` provides an authenticated server and client state machine.
A 16-byte client ID and 32-byte token are checked in constant time; failures are
indistinguishable and bounded by a lockout. Tokens are zeroized and redacted from
`Debug`. The server binds each client to a trusted nonce prefix, non-overlapping
64-bit range and share target, issues an assignment with an expiry, enforces
message/byte/submit quotas and retires assignments on replacement, expiry, stale
tip or a competing-branch reorg. The client independently decodes the supplied
work packet against its own validated chain and checks the job ID, parent, range
and target before mining. Production verification uses an independent RandomX VM.

`mining::pool::ledger` is a pool-bound SQLite ledger. Uniqueness is keyed by
`(job_id, nonce)`, so overlapping assignments, another connection or a restarted
process cannot credit the same share twice. Share insert and per-client credit
commit in one `BEGIN IMMEDIATE` transaction; capacity and overflow are checked
before commit; an interrupted transaction rolls back both rows. Credits are share
units under server policy, not on-chain MONARIO and not a block receipt.

`mining::pool::link` combines the existing hardened Noise record layer with the
bounded reader/writer. `SecureStream` uses the pool-specific prologue domain,
key pinning, absolute deadlines and record limits; tests prove pool frames
traverse Noise and that malformed framing closes the link. Library TCP drivers
(`TcpPool`/`TcpClient`) exist with explicit `run`/`connect` activation; their
constructors bind/connect nothing, and tests exercise only pre-stopped paths.

`mining::operator::PoolOperator` drives a bounded client loop over `TcpClient`
and the same `cpu::Miner` threads. It cancels and rejoins every worker when the
pool assignment ID changes or the session closes, splits the assigned inclusive
range across the configured workers, submits share candidates to the pool, and never
submits blocks to the local node. Construction opens no socket; `connect` or
`run`/`run_with` is the explicit activation point. The local node validates the
assigned work packet before hashing.

For a custom Monario pool, use `--pool-mode custom --pool-address HOST:PORT`
and `--pool-credential-stdin`. Send the operator-issued
`monp1:POOL_KEY:CLIENT_ID:TOKEN` credential as the second length-prefixed frame,
after the node password. Each frame is a little-endian u16 length followed by
the exact bytes. Close stdin after the credential. The wallet uses the same
framing and keeps the credential out of saved settings and arguments. Obtain
the credential from the operator through a trusted channel. The server credits
the payout address registered for that client. Existing custom clients can
still use `--pool-public-key`, `--pool-client` and `--pool-token-file` together
instead. Resolution and authentication failures stop pool startup.
No Stratum V2 interoperability is
claimed, shares are not payouts, and multi-connection pools must serialize ledger
access externally. These primitives are not audited or a substitute for a
complete payout system. See [the pool protocol](pool-protocol.md).
