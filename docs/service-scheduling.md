# Bounded proof scheduling and automatic local submission

`monario-wallet service-step` performs one authenticated operator step. An external
supervisor supplies credentials through protected stdin and invokes it after new
validated blocks. The command stores no password, installs no timer or daemon,
creates no node identity/inbox, and opens no socket. No genesis or miner is started.

It checks the validated chain's registration and proof window, constructs a due
archival proof within explicit fee authority, commits its exact signed transaction
and then publishes those bytes to the existing pinned local node inbox. Publication
is not network delivery, mempool acceptance or blockchain confirmation. A node
runtime can subsequently consume the inbox through the existing submission API.

## Provisioning and authority

Use an independent operator seed, separate from the collateral owner. Issue the
registered external key through `service-key`, and prefund separate transparent
fee outputs. The selected `--account` and configured `operator_index` must derive
an already-issued key matching the current registered operator. Recovery-locked
wallets cannot sign or publish.

Provision the private local inbox explicitly using the existing offline node
`submission-create` workflow. Independently preserve its node-key/profile pins.
The scheduler checks them and the active inbox phase before claiming any new input.
It never follows a rotation peer or changes inbox configuration automatically.

The chain database must be exclusively owned for validation. Coordinate a graceful
node pause or supply a fresh, separately validated offline copy. The wallet does
not read through a running node's exclusive database owner or trust inbox status
as chain state. A stale copy can miss the real response window; supplying current
validated state remains the caller's responsibility.

Place a private basename-only JSON file, such as `service.json`, in the wallet
directory (0600 on Unix):

```json
{
  "version": 1,
  "registration": "REGISTRATION_ID_HEX",
  "operator_index": 0,
  "fee_atoms": "1000",
  "period_fee_budget_atoms": "3000",
  "fee_inputs": [
    {"transaction": "EXPLICIT_FEE_TRANSACTION_HEX", "index": 0},
    {"transaction": "ANOTHER_EXPLICIT_FEE_TRANSACTION_HEX", "index": 1}
  ]
}
```

The strict schema rejects unknown fields, malformed IDs, invalid indices, duplicate
inputs and invalid amounts. The file is bounded to 65,536 bytes and 256 distinct
transparent outpoints. No passwords, keys, arbitrary payments, scripts, URLs or
private-input selectors are accepted. Fees must be positive, fit the CLI's separate
per-proof ceiling and fit the configured cumulative period budget.

Invoke one step with the existing authenticated wallet and scan flags:

```text
monario-wallet service-step --directory OPERATOR_DIR --name operator --network main --wallet-id WALLET_ID --revision REVISION --password-stdin --chain-directory CHAIN_DIR --manifest NAME.json --profile PROFILE_HEX --external N --internal N --schedule service.json --max-fee-atoms 1000 --node-directory NODE_DIR --submission-inbox INBOX --node-public-key NODE_PUBLIC_KEY_HEX
```

Optional `--account`, `--max-blocks`, `--checkpoint TRUSTED_HEX` and `--rescan` retain
their existing meanings. Checkpoint commitments must come from independently
validated state. The scan window must cover existing counters and the next change
address. Passwords retain the non-terminal binary stdin framing; never put them
in arguments, environment variables or the schedule file. This change installs no
credential source or external supervisor. Preserve public wallet receipts separately.

## Scheduling and bounded retries

Scheduling uses chain heights and the accepted service cursor, not wall-clock time
or peer claims. Waiting, missing registrations, bans and missed response windows do
not create transactions. Reactivation and owner controls remain explicit operations.
The existing 1,920-block interval and 160-block response window are unchanged.

When due, the scheduler chooses the lexicographically first authorized outpoint
that is owned by the selected account, unclaimed, unspent, mature and sufficient
for the exact configured fee. Registered collateral is excluded, including on
rebroadcast after a reorg. Only one transparent input is spent; remaining value
returns to a durably reserved internal transparent change address. Change outputs
are not automatically added to the input list. Fees are never estimated or raised.

Every automatic attempt records its registration, period start, challenge block,
operator key and fee inside the encrypted wallet, atomically with its input claim
before spending signatures. There is a fixed maximum of **three attempts per
registration/period/profile in that wallet**, across challenge and key changes.
Unsigned, orphaned, expired and compacted attempts all count. Their authorized
fees also count toward the configured cumulative budget; this is potential fee
authority, not a claim that those fees were confirmed or actually paid.

A valid current signed attempt is rechecked and republished byte-for-byte before
considering another fee input. Its ID, input identity, exact fee, proof context,
signatures and service effects are checked against the validated current branch.
Retries read the stored proof rather than regenerating its archive samples.
The expiry is at most 100 blocks beyond the signing candidate height and never
beyond the response deadline. After expiry, a changed challenge/operator, unavailable
input or changed authorization policy, one fresh input can be used if limits allow.
The third attempt cannot be followed by a fourth merely because another reorg occurs.

An unsigned attempt left by a crash remains claimed and counts toward the limit;
the next invocation can use another authorized input within the remaining budget.
Automatic-attempt claims cannot be deleted through ordinary unsigned cancellation.
Existing signed claims are never released, even after expiry, confirmation or reorg.
Manual transactions and other wallet copies are outside this local scheduling
policy; this is not a consensus-wide spending limit.

## Bounded supervisor

`monario-wallet service-supervise` repeats the same authenticated `service-step`
in one process: `--interval-seconds 1..3600`, optional `--max-steps N`
(1..1,000,000) and optional `--stop-file NAME.stop`. It reads the password once
through the existing protected stdin framing, drops the raw password after the
store unlocks, and never accepts a secret from argv, the environment or a file.
Only the unlocked wallet store stays in memory. The stop file must already exist
as a regular non-symlink inside the wallet directory; it is checked before each
step and at least every 250 ms while waiting, and the supervisor never creates or
removes it. Each iteration runs the unchanged bounded step, emits its JSON result
and then waits.

`--health-file NAME.json` writes a bounded public record into the wallet directory
after every successful step and at stop: `healthy`, `steps`, `stopped`
(`max_steps` or `stop_file`) and the last step result. A step error records
`healthy:false`, `stopped:"error"` and the error text before supervision stops.
The record contains no password, seed or signed bytes and is owner-only on Unix.
Each write goes to a temporary file in the same directory, is synced and renamed
over the previous record, so a monitor never reads a partial document. It is not
a daemon or a watchdog: an external monitor owns staleness checks, alert delivery
and restart policy. A failed health write on either the success or the step-error
path stops supervision rather than running without the report; on the error path
that output failure takes precedence over the step error.

A step error stops supervision instead of retrying blindly: `waiting`,
`unregistered`, `banned`, `missed_window`, `no_funding` and `fee_budget` are
successful step results, while storage, signing, submission and clock failures
are not. The supervisor adds no timer service, no daemonization, no socket, no
credential persistence, no automatic inbox switching and no fee authority; every
existing step limit still applies, including three attempts per period.

The loop is driven through an injected step in tests, covering the max-step cap,
a stop file present before start, a stop file created during the wait and a step
error. A separate test runs one supervised step against a real wallet, chain and
schedule and observes `unregistered`, then the final stopped line. The full
archival fixture is also driven under the supervisor: one due step signs and
publishes a real proof, and the credit appears only after that proof is accepted
into a block.

## Crash recovery, output and limits

Signing and inbox publication use different databases. The encrypted wallet commit
always comes first. A crash after signing but before enqueue is recovered by finding
that record and publishing its exact bytes. A crash after enqueue but before output
retries the same digest/idempotent inbox entry. Busy, full, corrupt or inactive
inboxes cannot cause claim release or automatic identity/inbox switching. Lost output
does not authorize signing the same input again.

Results bind the local validated tip/profile and wallet receipt. `state` is one of
`waiting`, `unregistered`, `banned`, `missed_window`, `no_funding`, `fee_budget`,
`attempt_limit` or `published`. Due evaluations report attempt/fee totals; published
results include the existing historical submission observation and whether a new
transaction was created. Chain inclusion advances the actual service cursor; an
inbox's admitted observation alone does not. Protect stdout as linkage metadata.

The wallet reads legacy `MNRPEND1` claims. Its pending subformat becomes `MNRPEND2`
when automatic-proof tags exist; old claims are preserved. Older binaries reject
this subformat rather than silently dropping it. The existing encryption, backup,
password rotation, recovery locks and independently preserved revision receipts
still apply. Chain consensus/storage profile **v5** is unchanged.

This bounded component does not manage retention or refilling. The existing 2 MiB
encrypted state payload, 10,000 reservation and 16,384 input limits can exhaust;
failure is closed. Explicitly archiving and compacting older signed bytes through
the existing wallet API retains tags and claims. Missing bytes for a still-current
signed attempt cause failure rather than blind replacement. Monitor failures,
available authorized fee outputs, current scan windows and inbox lifecycle.

The low-memory archive-sampling limits remain documented in
[service accounting](service-registry.md). Timely inclusion still depends on fees,
caller invocation frequency, current validated data and miner behavior. Following
the reported host compromise, independently review and rebuild on a trusted clean
system before using real secrets or distributing a release.

## Validation

Targeted release validation passed 260 distinct tests on each of Windows and
rootless Linux, plus both RandomX compile-fail safety checks. Linux ran inside
isolated filesystem, PID and network namespaces with Cargo offline. The real
3,840-block archival fixture covered signed-byte recovery across both publication
crash boundaries, expiry, node inbox admission, changed challenges on heavier
forks, preserved claims and the three-attempt limit. The final collateral/maturity
guard received a separate focused regression run on both platforms.

The initial Windows broad run failed its native signal case and consequently
poisoned a shared test mutex. The same signal case then passed in isolation;
the remaining 71 node tests passed in a fresh run. The initial failed run is not
counted as passing, and its original signal failure's cause was not established.
The older 102-block wallet-construction CLI case was filtered; other workspace
suites were compiled but not repeated beyond the selected chain, wallet, scanner,
node, wallet CLI and RandomX tests.

Formatting, strict workspace/all-target release Clippy and verification of 156
pinned RandomX source files passed. All 183 final release artifacts on each
platform passed the local UTF-8/UTF-16 path scan. These checks do not constitute
an independent security audit or production-readiness certification.
