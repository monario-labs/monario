# Local signed transaction submission

The wallet CLI can publish its authenticated stored signed transactions to an
explicitly provisioned private inbox. The node's normal owner-thread maintenance
revalidates each request through its real mempool before
[bounded transaction catch-up](transaction-relay.md) through already authorized,
ready peer sessions, including sessions connected after admission. The wallet
opens no socket and supplies no claimed balance, verified effects, spending key
or wallet file to the node.

## Provisioning and authority

`monario-node submission-create` uses the existing node directory, profile,
public-key/revision receipt and framed identity password. It additionally requires
`--submission-inbox NAME`, creating `NAME.mons` without overwriting existing files.
This offline command creates no chain database, genesis or transport. Names are
1..64 ASCII alphanumeric/underscore/hyphen characters; traversal, extensions and
device names fail. Failed/interrupted creation never authorizes automatic overwrite
or repair; inspect it and explicitly provision another name if necessary.

An operator who is independently authorized to run the node may add
`--submission-inbox NAME` to its normal `run` or `mine` command. This opens only an existing
inbox pinned to the authenticated identity's public key and validation profile.
An inbox is opt-in, not a default side effect of node startup. A pre-stopped run
never activates a transport or processes submissions. Tests exercise this path
with isolated drivers; this task did not execute a live run command.

The node and wallet must share a trusted private **local** directory. Access to
that directory is authority to publish requests and read observations. Unix roots
must exclude group/other access, normally 0700; inbox files/sidecars must normally
be 0600, regular and singly linked. Symlinks and Windows reparse points fail.
Windows restrictive inherited ACLs and protection against hostile ancestor/directory
replacement remain operator preconditions; Windows hard-link detection is not
implemented. Network filesystems are not qualified.

This is a same-operator local channel, not remote RPC or multi-user authorization.
Pin the profile and node key from independently trusted receipts, not the inbox
being inspected. Someone who can alter the private directory can forge local
observations or deny service. The inbox does not turn those observations into
cryptographic network receipts. Signed transactions and their linkage metadata
are privacy-sensitive even though they contain no wallet seed/password. The inbox
is protected by filesystem permissions, not wallet-password encryption. Protect
its backups and do not log its transaction bodies.

## Wallet commands

`monario-wallet submit` and `submission-status` take the existing wallet directory,
name, network, wallet-ID/revision receipt and one current-password frame. Both also
require:

```
--node-directory DIR --submission-inbox NAME --node-public-key HEX
--profile HEX --reservation HEX
```

The profile and node key are 64 lowercase hex characters; the wallet reservation
is 32 lowercase hex characters. Neither command imports arbitrary raw transactions
or signs again. The selected record must match the profile and contain completed
signed bytes. Publishing from a recovery-locked wallet fails; historical status
inspection is allowed. Wallet revisions, counters, reservations and signed bytes
remain unchanged on publication, rejection, confirmation, expiry and reorg.

`submit` atomically publishes the **exact** stored bytes. Repeating it is idempotent
by a domain-separated SHA-256 digest of the complete payload, including authorization
data. Matching effects IDs with different signatures/proofs are distinct payloads
and cannot inherit another payload's admission observation. `submission-status`
only inspects that signed payload's inbox record. Missing/wrong-key/wrong-profile
inboxes are refused; the wallet never creates one implicitly.
Status also includes `inbox_phase` (`active`, `staged` or `retired`) and an
informational `inbox_peer` basename. A staged inbox points to its source; a retired
one points to its destination. The wallet never follows these names automatically.
Select the active destination explicitly, retaining independent profile/key pins.

Receipts include the wallet checkpoint, profile, pinned node key, reservation,
transaction ID, `submission` payload digest, `published`, `last_observation`,
`checked_tip`, `network_delivery_proven: false` and
`chain_confirmation_proven: false`. No raw signed bytes are printed by these
commands. Observations mean:

| Observation | Meaning |
|---|---|
| `absent` | No record for those exact bytes; returned only by status inspection |
| `queued` | Publication committed; no node admission observation yet |
| `admitted-at-tip` | The node observed those exact bytes in its mempool after validation at `checked_tip` |
| `not-admitted-at-tip` | Admission did not succeed at `checked_tip`; this is not a permanent-invalidity verdict |

An admission observation is **historical**. It does not establish that the node is
running, that a restarted mempool is already restored, or that the transaction is
currently pending, relayed or confirmed. A confirmed transaction is no longer
admissible as a fresh spend, so a later observation can be `not-admitted-at-tip`.
Do not interpret that as evidence of loss or cancellation.

Use [transaction-status](transaction-status.md) with an independently pinned,
validated local chain to inspect current confirmation or standalone validity.
Inbox observations never substitute for that chain-backed query.

An output/write failure may follow a committed publication or admission. Inspect
status and retry publication of the same stored bytes if appropriate. Never
blindly construct a replacement spend or release a wallet claim. This channel has
no abandonment, cancellation or replacement semantics. Separate authenticated node
maintenance can remove delivery history as described below.

## Node policy, recovery and limits

Every new admission goes through the current real
v6/Ironwood mempool rules, including signatures, proofs, expiry, maturity, input/
nullifier conflicts, amounts, fees, service records and pool capacity. Queued
data is untrusted. Framing and the payload digest are checked again before work;
an inbox header or previous acceptance state cannot substitute for validation.

Maintenance handles at most one inbox job per second and shares the existing
one-heavy-job-per-tick and global transaction-validation quota. Pending block
work retains priority. A round-robin cursor avoids starving later records when
new tips reset eligibility for rechecking. Only one proof job runs at a time on
the node owner thread. Busy writers defer work; malformed/corrupt storage fails
closed and stops the owner rather than granting admission.

On restart, the in-memory processed set is empty: all retained requests are checked
again, including previously admitted ones. A crash after mempool insertion but
before its observation commits leaves a safely replayable request. A crash after
the observation commits still requires replay because the mempool is not durable.
Tip changes also permit rechecks; the existing mempool reconciler handles
confirmation, orphan resurrection and conflicts on the new best chain. Duplicate
publication does not repeatedly force proof work at an unchanged tip.
Missing-input requests also receive bounded retries after mempool growth at the
same tip. Each record generation has at most eight missing-input attempts per tip;
busy observation writes cannot bypass the cap. Other rejection classes do not
gain same-tip retries. See [dependency recovery](inbox-dependencies.md) for limits,
cleanup generations and security/reorg/crash behavior.

SQLite uses the pinned WAL-reset-fixed engine, WAL, synchronous FULL, short
transactions and a 250 ms busy timeout. Schema/version, profile/key binding and
resource bounds are checked; unexpected schema objects are rejected before writes.
Publication and observation commits are atomic. Bodies are bounded to 2,000,000
bytes; the active inbox retains at most 256 requests and 8 MiB of payloads. Files
and sidecars are bounded at open, and the main database has a page-count ceiling.
Capacity exhaustion fails without eviction or discarding wallet claims. Retained
history is not automatically pruned. Explicit cleanup reclaims logical capacity;
rotation copies retained requests and therefore does not bypass these limits.
Neither operation cancels accepted/relayed transactions. Automatic retention
administration remains separate work.

## Explicit cleanup and rotation

These are offline node administration commands. Both require the normal node
directory, public-key/profile/revision receipt and one framed identity password.
Stop the node first: its persistent identity owner excludes a concurrent CLI
administrator. Maintenance never opens a wallet, signs, removes a transaction from
the mempool, revokes a signature or releases an input claim.

Remove one exact delivery record with `submission-forget` and:

```
--submission-inbox NAME --submission PAYLOAD_DIGEST --acknowledge-not-cancellation
```

The digest is the 64-character lowercase `submission` value from the wallet receipt,
not its reservation token or transaction ID. Removal is atomic and idempotent;
`removed: false` means it was already absent. Any record, including an unprocessed
one, requires this explicit choice. Historical admission/rejection never grants
automatic pruning permission. The receipt includes the unchanged identity
checkpoint, `not_cancellation: true` and `wallet_claims_released: false`.
Cleanup requires an active inbox; staged and retired histories are not mutable
through this command.

Deletion removes local delivery history only. An already admitted, relayed or
orphaned transaction can still confirm or resurrect after a reorg. A validation
job already in progress can finish after a library caller deletes its record.
The wallet retains its claim and exact signed bytes and can explicitly republish
them without signing again. Monotonically allocated delivery generations prevent
the old consumer cache or a late observation from masking/overwriting that new
publication. Consumer caches are pruned against live jobs and remain bounded.
Cleanup is not secure erasure of SQLite pages, WAL files, backups or other copies.

Rotate all retained requests with `submission-rotate` and:

```
--submission-inbox SOURCE --new-submission-inbox DESTINATION --acknowledge-not-cancellation
```

Both names stay under the same trusted directory. Names that differ only in ASCII
case are refused as source/destination aliases; retries use the exact original
spelling. An unrelated existing destination is never overwritten. Three durable
stages avoid assuming cross-database WAL atomicity:

1. Create a disabled staged destination bound to the source's instance ID. Copy
   retained requests under the source's write lock and commit the snapshot.
   Payloads are framed/digest-checked; observations reset to `queued`.
2. Commit the source's retired marker, bound to that destination instance. Old
   publishers and consumers are now refused.
3. Activate the destination and acknowledge completion. Select that basename
   explicitly in the wallet and on the next authorized node run.

If rotation crashes before retirement, the source remains active after its lock
is released. Retry re-copies the **current** source under lock, including any late
publications. Between retirement and activation, neither inbox accepts new
publications. Retrying the same pair completes activation. After completion, retry
does not re-copy or overwrite requests newly published at the destination. Missing
or mismatched destination instances fail closed rather than being silently
replaced. Source files remain as retired history. Rotation produces a new database
containing retained requests; it does not erase old files or cancel transactions.

Schema version 2 adds lifecycle/instance binding and a monotonic generation counter.
Strict version-1 inboxes migrate atomically on first open, preserving request
bytes and observations. Failed migration leaves version 1 intact; process death
recovers either complete version. Update node and wallet binaries together while
the node is stopped: older binaries refuse version 2. Rotation assigns a new
instance and ordered generations, preserves payload digests and requires fresh
node validation. Metadata peer names are never automatic forwarding instructions.
Legacy framing, whole-payload digests and observation shape are validated before
changing the schema; malformed legacy records remain untouched and are refused.

## Verification

Tests use temporary private directories, public seeds/passwords, real signed
transparent/private transactions and fixed-nonce validated blocks. They cover
wrong pins, missing inboxes, malformed credentials, unsigned records, recovery
locks, forged authorization, idempotence, capacity, busy writers, malformed schema,
links/permissions and changed-payload digests. They drive real node admission,
confirmation, reorg resurrection and competing spends without a live transport.
Subprocesses terminate before/after publication commits and before/after node
admission observations; reopening must recover complete rows and revalidate signed
bytes without changing wallet claims. Existing node signal/transport tests use
isolated memory streams. No task/test command creates genesis, searches nonces,
mines, binds a listener or connects to a live peer.

Earlier submission qualification: 83 node/wallet unit/executable regressions passed on Windows and
isolated Linux (55 node unit, 24 wallet unit and four executable tests). The
previously qualified unrelated 102-block construction test was filtered out of
this targeted run. After final command-help and lost-response assertions, explicit
provisioning, publication retry and all four executable tests passed again on
both platforms. All 183 final release artifacts per platform passed UTF-8/UTF-16
local-path scans. Strict workspace Clippy, formatting and all 156 pinned RandomX
source checks passed. Other consensus suites were not repeated for this change.

Maintenance validation: 91 node/wallet regressions passed on Windows and isolated
Linux (62 node unit, 25 wallet unit and four executable tests), excluding only
the previously qualified unrelated 102-block construction flow. Seven new process-
death windows cover cleanup, migration and all rotation stages. Real transparent/
private tests verify that deletion, republishing, rotation, confirmation and reorgs
preserve wallet claims and exact signed bytes. After reproducing malformed-legacy
acceptance, all six maintenance tests passed again with framing/digest/observation
validation before migration. All 183 final release artifacts per platform passed
UTF-8/UTF-16 local-path scans. Formatting, strict workspace Clippy and all 156
pinned RandomX source checks passed; unrelated consensus suites were not repeated.
