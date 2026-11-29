# Bounded orphan transaction recovery

The node can temporarily quarantine peer transactions that arrive before their
transparent inputs are available. This supports out-of-order unconfirmed packages
without admitting or relaying unverified bytes. The quarantine is separate from
the validated mempool and its balances, fees, template selection and relay hints.
The quarantine creates no disk format, CLI flag or background worker.
[Bounded parent fetching](parent-fetching.md) extends the application wire protocol
and can retrieve missing parents from the originating session.

## Classification and trust

The v6 backend returns `TransactionError::MissingInput` when canonical bytes with
the expected version/signing domain and acceptable expiry/locktime reference an
unavailable transparent coin. This is a failure, not a signature/proof receipt:
signatures, proofs and other contextual checks can still fail once inputs arrive.
No effects are returned or applied. Successful transaction validity rules remain
unchanged; only this failure's diagnostic classification is more specific.

The runtime quarantines only a mempool missing-input failure, including the
chain staging equivalent. Generic malformed encoding, expired transactions,
signature/proof rejection, invalid private anchors, conflicts and service-policy
failures do not independently authorize quarantine. A transaction with both a
missing transparent input and an invalid signature/proof can enter quarantine
because authorization is not yet checkable; it must fail full verification later.
Private-only transactions with unavailable private anchors are not treated as
transparent orphans.

Only ready peer messages passing the existing ingress and verification budgets
reach this path. Local `submit_transaction` and inbox submission still require
immediate full mempool admission; they never report an orphan as accepted.

## Fixed resource bounds

| Resource | Limit |
|---|---:|
| Total quarantine entries | 64 |
| Total retained raw bytes | 1,048,576 |
| Entries owned by one peer session | 2 |
| Absolute retention from initial insertion | 60,000 monotonic milliseconds |
| Retry verification jobs per maintenance tick | At most one, sharing the existing heavy-job slot |
| Retry verification budget | Existing global and originating-peer transaction-check budgets |

Capacity exhaustion drops the new candidate without evicting an existing entry.
Transactions larger than the total byte allowance cannot be quarantined. Exact
payload digests use domain-separated SHA-256; duplicate bytes do not extend the
lifetime or transfer session ownership. Digesting the exact bytes avoids trusting
an unverified effects ID or treating different authorization payloads as equal.

Quarantine storage is additional to the runtime's reported receive/send byte
buffers and validated mempool. One retry temporarily copies at most one retained
transaction for the normal owning admission API. These bounds do not establish
a full-node 1 GB RAM guarantee or a production throughput claim.

## Retry scheduling

A successful mempool admission or a validated best-chain change wakes retained
entries. Mere time passage, a duplicate, a rejected parent, a tip advertisement or
an unselected side block does not wake them. Idle maintenance never repeatedly
verifies the same unresolved bytes without a relevant state change.

Incoming heavy jobs, local inbox work and block synchronization retain priority.
When that slot is free, the runtime chooses one woken entry whose originating
session is still ready and has verification budget. It charges both the global
and that peer's allowance before trying full ordinary admission against the
current best chain and pending overlay. A still-missing input or full pool leaves
the entry dormant until another state change; every other non-storage rejection
drops it. Storage/stale-state failures stop the runtime rather than granting
acceptance.

Successful retry inserts the transaction through the real mempool verifier,
marks it known to its originating session, and wakes the remaining entries so
children can follow parents. Normal bounded relay and block-template validation
then apply. No orphan response is an acceptance or confirmation acknowledgment.

## Reorgs, expiry and crashes

Reorgs wake entries only after durable best-chain validation and mempool
reconciliation. Every retry uses the new branch; old inputs, anchors or earlier
failures grant no authorization. A parent confirmed on the replacement branch
can make a child admissible, while a changed script, expiry or proof context can
make it invalid. Retention time never restarts on a reorg.

Disconnects and protocol teardown discard that session's entries. Absolute expiry
is enforced during maintenance even without new input. Shutdown and process death
discard all quarantine state. Restart validates the durable chain and creates an
empty quarantine; no unverified payload or validation receipt is restored from
disk. A peer must resend candidates, and wallet claims/signed-byte recovery retain
their existing independent rules.

This is bounded best-effort recovery, now complemented by
[parent fetching](parent-fetching.md). There is no orphan acceptance acknowledgment,
durable orphan journal, automatic claim release or
guarantee of delivery. Congestion, filled capacity, disconnects, budget contention
or expiry can require resubmission. Current conservative relay/check limits still
require load qualification before production deployment.

## Tests and qualification

Real v6 fixtures cover child-before-parent recovery, no retries without state
change, no second heavy job during parent admission, peer/global retry limits,
deferred invalid signatures, noncanonical input, reorg wake-up, expiry while the
session remains connected, and disconnect cleanup. A child process exits while
holding an orphan; reopening preserves the validated tip and restores no orphan,
peer or mempool acceptance. Separate storage-kernel tests cover count/byte/peer
bounds, exact duplicates, non-refreshing lifetimes and oversize rejection. Backend
tests distinguish missing-input failure from canonicality, expiry and authorization
rejection.

Qualification runs chain, v6, node, wallet CLI and executable release suites on
Windows and in a rootless Linux filesystem/PID/network sandbox. Two existing long
wallet fixtures (102-block full CLI construction and 3,840-block archival proofs)
are excluded; other workspace targets are compiled, not all rerun. Release
artifacts are scanned for local UTF-8/UTF-16 paths. No genesis generation, nonce
search, socket binding or live network launch is performed. Independent review,
clean-system release rebuilds and operational/load qualification remain necessary.

Final qualification passed 253 tests on Windows and 250 on Linux: 85 chain,
91/88 OS-specific node, 17 v6 verifier, 56 wallet CLI and four executable checks.
The two long wallet fixtures above were filtered; two existing expensive fixture
regeneration tests remained ignored. Stored signed/private fixtures were verified.
Formatting, strict Windows workspace Clippy and all 156 pinned RandomX source
checks passed. All 183 release artifacts per platform passed the final local-path
scans. Qualified source files match byte-for-byte across both platforms.
