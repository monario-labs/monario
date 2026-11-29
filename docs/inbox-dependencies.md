# Bounded dependency recovery for local submissions

A retained local submission may be checked before its transparent parent arrives.
The node now retries that exact request after mempool growth at the same tip, if
its previous failure was specifically a missing input. Previously it waited for
a tip change even after the parent had entered the pool.

## Validation and bounds

The inbox still authenticates its profile, node key, schema, lifecycle and private
directory before work. It checks canonical framing and the complete payload
digest on every read. Matching effects IDs, historical observations and retry
metadata grant no validity. Every new admission uses the real mempool validator,
including signatures, proofs, expiry, maturity, conflicts, service records and
balance checks. Successful insertion wakes ordinary orphan recovery.

Transient tracking is keyed by the monotonically allocated inbox sequence AND
the digest of the complete bytes. Only missing-input failures are eligible for
same-tip retries. Once full validation reports another failure, mempool growth
does not retry it. Different authorization bytes remain independent requests.

The node remembers the previous pool size. At an unchanged tip, normal runtime
admission only grows the pool; block-driven reconciliation resets tracking when
the tip changes. Growth permits another check, not assumed parent availability.
Time passage or idempotent publication alone does not earn a retry.

Each record generation has at most eight missing-input admission attempts per
tip, including the initial attempt. Exhaustion waits for a tip change or explicit
authorized cleanup/republication; parent arrival after exhaustion does not
guarantee immediate recovery. Existing limits remain: one inbox job per second,
one heavy job per tick, shared global verification quota and priority for pending
block work. This is bounded best-effort local recovery, not automatic signing or
an unbounded wallet rebroadcast daemon.

A busy observation writer cannot bypass the admission-attempt cap. After the cap,
the node may retry recording the rejection without repeating admission. In-memory
budget history is sealed on admission or a non-missing-input rejection, even when
its observation cannot commit yet. Later missing inputs cannot reset that budget.
This retains an exhausted marker, not a transferable validation receipt. In-memory
tracking is pruned against the active queue's at most 256 records. Explicit
forget/republication creates a fresh sequence; stale generations cannot suppress
the new request or grow tracking indefinitely. No duplicate transaction bodies are
retained by the retry map.

## Reorgs and process death

Any validated best-tip change clears processed/missing-input tracking. Retained
requests must pass current validation again; old observations never authorize
spends that conflict with the winning branch. Confirmed transactions need not be
admissible as fresh pending spends.

The retry map and mempool are ephemeral. After a crash, the durable inbox keeps its
exact bytes and historical observations, while a restarted owner starts with an
empty pool and rechecks requests. Child-before-parent order can recover again at
the same tip. No wallet is opened, no password is retained, no transaction is
signed again and no input claim is released. Storage schema, wire protocol and
consensus parameters are unchanged.

## Verification

The initial regression retained the child's rejection after parent admission;
it passes with both transactions pending at the same tip. Real-v6 tests cover
quota exhaustion, time without growth, the retry cap with and without busy writes,
altered authorization with the same effects ID, cleanup generations, confirmation,
winning-branch conflicts and process death before/after dependency recovery.
Recovered historical acceptance still requires fresh full admission.

Final qualification passed 181 targeted tests on Windows and 178 on rootless
isolated Linux: 121/118 OS-specific node-library, 56 wallet CLI and four executable
tests per platform. Both selected suites were rerun after sealing terminal
budgets. The existing production-maturity construction and 3,840-block archival
wallet fixtures were filtered; other workspace targets were compiled, not all
rerun. Formatting, strict Windows workspace Clippy and all 156 pinned RandomX
source checks passed. Final scans checked 183 release artifacts per platform for
local UTF-8/UTF-16 paths. All four changed source files matched byte-for-byte.

Tests use fixed-nonce validation and memory-only node operations. No genesis,
nonce search or live network is launched. Load qualification and independent
production review remain outstanding.
