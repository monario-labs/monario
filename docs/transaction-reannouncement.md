# Bounded transaction reannouncement

The node periodically reoffers exact bytes retained in its current validated
mempool to an existing ready peer. Previously, a queued transaction was never
offered again on that session. A peer that temporarily dropped it because of proof
quota or pool pressure could remain without it until reconnection or a state change.

## Timers and fairness

Each peer holds one monotonic timestamp per live transaction ID. Successful queueing
records the send time. A received transaction refreshes the hint only after full
admission or exact-byte recognition in the current validated pool. Requested-parent
responses still need matching session/token/ID/deadline checks. Successful orphan
admission records the current time; unverified quarantine entries create no hints.
Different authorization bytes with the same effects ID cannot refresh the timer.

An entry becomes eligible again after at least 600,000 monotonic milliseconds
(ten minutes) since that hint. No peer timestamp or advertised height controls this
clock. Existing clock-regression checks still apply. There is no periodic clearing
of the whole hint set: recently received data keeps its own full suppression period.

Never-offered entries come first in the pool's dependency order. Among eligible
retries, the oldest hint comes first, with dependency order retained for equal
times. Updating a successful send's timestamp moves it behind older due entries,
so early pool entries cannot repeatedly starve later retries in a stable pool.
New catch-up work, congestion and priority work can delay retries; ten minutes is
a minimum interval, not a delivery deadline. Continuous load has no liveness guarantee.

## Validation and resource bounds

The sender still requires a complete handshake, the peer's matching best-tip
advertisement, current pool profile/tip and a non-poisoned pool. It sends only exact
stored admitted bytes. Tip advertisements and hint timestamps are not evidence of
remote validation, retention, delivery or confirmation.

Reoffers share all ordinary scheduling bounds: at most one transaction frame per
tick globally, rotating peer turns, per-peer ten-second relay quota and spacing,
global bulk-byte/send-buffer budgets, the 32-frame peer queue and wire transaction
size cap. Block sync and pending block work retain priority. Queue failures leave
the timestamp unchanged. Full queues/exhausted global budgets avoid scanning for
another candidate. No new listener, worker, protocol message, activation flag or
consensus rule is introduced; the application protocol stays at version 2.

Hint IDs remain bounded by the active pool (at most 1,024 per peer in the runtime),
with one u64 timestamp added per hint and no duplicate raw bodies retained. Candidate
selection scans this bounded pool and its hint map. Receivers independently admit
new data with full signature/proof/state checks. Exact already-accepted bytes use
the bounded existing fingerprint path without spending another proof-verification
slot; matching IDs alone never substitute for those bytes.

This remains best-effort gossip without acceptance acknowledgments. Reoffers reveal
continued local retention to that peer; traffic-analysis protection is not added.
Autonomous wallet rebroadcast, signing, replacement and claim release remain separate
work. This component never opens a wallet or treats an inbox observation as delivery.

## Reorgs and process death

Confirmation, expiry and conflicts remove entries through ordinary full mempool
reconciliation, which also removes their hints. A reorg-resurrected transaction
needs current validation and can receive a fresh offer under ordinary pacing;
an old removed timestamp cannot suppress it for another ten minutes.

Hints, timestamps and queued frames are session-local. Disconnect or process death
discards them. Restart restores the validated durable chain with an empty mempool
and requires ordinary admission of recovered bytes before new sessions can relay.
A partial retry write creates no persistent delivery receipt or acceptance shortcut.

## Verification

The initial regression had no second offer at the retry deadline. Tests cover the
exact interval boundary, fresh validated receipts, forged authorization with the
same effects ID, oldest-hint fairness, shared budgets/pacing/peer turns, block
priority and unchanged timestamps under backpressure. Two memory-only nodes
exercise a real quota drop, recovery on the same session/tip and a later known-byte
retry with no proof-slot consumption. Reorg tests check confirmation removal and
fresh resurrection. A child dies midway through a retry frame; reopening preserves
the chain while discarding hints and requiring fresh pool admission.

Qualification passed 264 targeted tests on Windows and 261 on rootless isolated
Linux: 98 chain, 146/143 OS-specific node-library, 18 verifier and two node
executable tests per platform. Two existing verifier fixture generators remained
ignored while stored fixtures were verified. Other workspace targets were compiled,
not all rerun. Formatting, strict Windows workspace Clippy and all 156 pinned
RandomX source checks passed. Final scans checked 183 release artifacts per
platform for local UTF-8/UTF-16 paths; all nine changed source files matched
byte-for-byte.

Tests use fixed-nonce validation. No genesis, nonce search or live network is
launched. Operational/load qualification and independent production review remain
outstanding.
