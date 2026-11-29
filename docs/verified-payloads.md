# Bounded recognition of already-admitted transaction bytes

The node recognizes exact payloads already in its current validated mempool before
charging another transaction-verification slot for ordinary gossip or a requested
parent response. This prevents repeats of accepted bytes from exhausting proof
budgets or being mistaken for missing-input orphans. It does not cache acceptance
of arbitrary transaction IDs, rejected data, or historical transactions.

## Trust boundary

`Mempool::known_transaction(chain, bytes)` first checks the pool's tip, validation
profile and poison state. It then looks for a domain-separated SHA256d payload
fingerprint **and compares the entire byte string**, including signatures and
proof data, with an accepted live entry. The fingerprint is an accelerator, never
sufficient evidence by itself. Each entry adds 32 bytes of derived metadata;
no duplicate raw payload or separate unbounded index is allocated. Lookup scans
the bounded live entry list. Empty pools and out-of-bound lengths avoid hashing.

Only successful ordinary admission creates an entry and its fingerprint. A new
payload must follow existing validation and rejection rules, even if its effects
ID matches an existing transaction. Altered authorizations cannot replace stored
bytes or use the exact-byte path. A returned ID identifies an existing pool member;
it is not a transferable verification receipt, permission to apply effects again,
or evidence of blockchain inclusion, standalone spendability or finality.

`admit` stays first-seen: an exact duplicate is rejected without re-running the
verifier. Existing capacity checks still precede this rejection and may report
capacity instead of conflict. Read-only recognition works even at full capacity.
Block selection, template construction and block acceptance keep their ordinary
contextual verification rules; they do not apply effects based on this lookup.

## Network scheduling and CPU bounds

An ordinary transaction replay recognized from current accepted bytes refreshes
the originating session's hint for that ID, then completes without re-admission, orphan
creation or proof-quota consumption. It does not wake orphan retries: membership
has not changed. Existing ingress byte/message limits, one heavy frame per tick,
block-buffer reservation and peer round-robin scheduling still apply.
That validated receipt refreshes the per-ID [reannouncement](transaction-reannouncement.md)
suppression time. Altered authorization bytes cannot inherit that refresh by ID alone.

Requested-parent handling first checks session, token, requested ID and deadline.
An exact current-pool body can complete that request without another proof slot,
including while the proof budget is exhausted. Its recognized ID must still match
the requested ID. Other bodies keep the normal canonical-ID and admission/rejection
path; an ID-only match never substitutes new authorization bytes into the pool.

Fingerprint work has a separate global ten-second raw-byte allowance, shared by
all peers and both receive paths. Its limit is the greater of the configured
byte-window allowance and the transaction-frame cap, so one maximum-sized frame
can always fit in a fresh window. With current runtime bounds this is at most
64 MiB of candidate raw bytes per window. Message limits also bound fixed hashing
overhead. Empty pools need no fingerprint work. Exhaustion holds one bounded inbox
frame under ordinary backpressure, rather than falling back to repeated proof
work. The allowance resets on the existing monotonic window boundary.

This does not eliminate all validation DoS risks: novel or altered data still uses
ordinary validation budgets, and historical/removed transactions are not live
recognition hits. Quarantine/inbox maintenance retains its existing attempt limits.
Throughput and low-memory hardware still need operational/load qualification.

## Reorgs and crash recovery

A tip/profile mismatch or poisoned pool returns an error instead of a cached hit.
Chain synchronization rebuilds and fully revalidates surviving/resurrected entries
before recognition is available on the new branch. Confirmation, removal and
descendant removal discard the corresponding metadata. A confirmed transaction
is not recognized merely because its ID exists in the ledger.

Fingerprints and peer hints are ephemeral. Restart constructs an empty pool and
requires fresh ordinary admission of recovered signed bytes. Disk receipts,
backups and prior observations cannot restore a validation bypass. No storage
schema, wire format, wallet claim or signing behavior changes here. The application
wire protocol remains version 2; no new listener, worker or activation flag is added.

## Tests and qualification

The initial replay regression consumed all four fixture peer verification slots;
it passes after filtering with no proof-slot consumption or orphan accumulation.
Verifier-call counters check repeated recognition and duplicate admission without
reverification. Core tests cover capacity, forced digest collisions with different
bytes, tip/profile mismatch, poison, confirmation and removal. Real signed/private
fixtures exercise exact recognition and reject mutated payloads as cache hits.

Node tests cover changed authorization with the same effects ID, known and wrong-ID
parent replies at exhausted proof budget, global fingerprint backpressure/reset,
reorg resurrection and process death. A child exits after accepted-byte replay;
reopening restores only the validated chain, and resubmission consumes a fresh
ordinary verification slot.

Qualification uses scanned release harnesses on Windows and rootless isolated
Linux, without sockets or network routes. Two existing long wallet fixtures are
filtered and two expensive fixture generators remain ignored while their stored
fixtures are verified. Other workspace targets are compiled, not all rerun.
The final node-library suites passed 111 tests on Windows and 108 on Linux,
plus two node executable tests on each platform. The chain suite passed 88 tests
on each platform. Both complete node suites were rerun after adding the global
fingerprint-work allowance. Formatting, strict Windows workspace Clippy and all
156 pinned RandomX source checks passed. Final scans covered 183 release artifacts
per platform; all nine changed source files matched byte-for-byte.
Release artifacts are checked for local UTF-8/UTF-16 paths. No genesis creation,
nonce search or live network launch is performed. Independent production audit,
clean-system release rebuilds and load qualification remain outstanding.
