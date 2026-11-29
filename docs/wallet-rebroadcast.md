# Bounded wallet rebroadcast

`monario-wallet rebroadcast-step` performs one explicit, offline local-inbox step.
It uses the ordinary protected-stdin wallet password, expected wallet ID/revision,
validated existing chain, validation-profile pin and destination node-public-key
pin. It starts no timer, transport or node. An external scheduler must invoke it
with authorized access to the wallet password; no password is retained.

Arguments are the usual wallet credentials plus:

    --chain-directory DIR --manifest NAME.json --profile HEX
    --node-directory DIR --submission-inbox NAME --node-public-key HEX
    [--checkpoint TRUSTED_HEX] [--after-reservation HEX]

Full chain replay is the default. A supplied independently trusted checkpoint
uses the existing authenticated restore path; a bad pin never falls back. Startup
replay/restore costs are separate from the per-step publication bound.
The existing durable-chain reader takes exclusive ownership of its database.
Use a stopped chain writer or a separate independently validated local copy;
this command does not query the live node's in-memory state.

Each step examines at most eight authenticated reservation records in ascending
reservation-ID order, strictly after the optional cursor. At most eight pending
transactions undergo full current-chain validation. Unsigned, other-profile,
confirmed, expired, unavailable and compacted records without bytes are reported
and skipped. Unavailable can include unconfirmed package dependencies: this
command validates against confirmed state and does not build a package mempool.
Only a `valid-for-next-block` record publishes its exact stored signed bytes.
There is no new signing, fee replacement, transaction mutation or claim release.
Recovered wallets remain locked until their existing trusted recovery checks.

`next_after_reservation` resumes the pass when non-null. When null, the pass is
complete; a later invocation without a cursor starts a fresh pass. New records
inserted before the current cursor are picked up on that next pass. The cursor is
an iteration hint, never a saved validity decision: every visited transaction is
checked against that invocation's validated branch. Each receipt identifies the
validated tip. Confirmation is by transaction effects ID, with the same scope as
`transaction-status`; it does not prove exact authorization bytes or finality.

Publication uses the existing atomic, exact-byte idempotent inbox enqueue. It
does not clear existing admission observations or force a same-tip node retry.
A node restart rechecks retained requests; inbox cleanup permits republishing a
missing record with a fresh queue generation. The node's existing relay and
reannouncement policies handle current admitted transactions. Neither publication
nor historical admission proves mempool membership or network delivery.

Each publication commits independently. A full/busy inbox, process death or failed
stdout may follow a committed prefix. Retry the same page: existing records are
idempotent, and wallet claims/signatures remain intact. No cursor is durably
advanced. An inactive/retired inbox fails closed and its replacement is never
followed automatically. The existing private-directory and host integrity
preconditions still apply. Receipts reveal wallet transaction linkage and must be
protected.

Tests cover bounded pagination, malformed bytes, skipped profiles/unsigned records,
strict arguments, authentication and destination/checkpoint pins, recovery locks,
inactive inboxes, transparent/private signatures, confirmation, conflicting reorgs,
expiry, cleanup, abrupt exit after a publication prefix and failed receipt output.
They use synthetic external root metadata and fixed-nonce verification only;
they create no genesis, search no nonces and launch no live network.

## Qualification

248 targeted tests passed per platform on Windows and isolated Linux: 98 chain,
31 wallet, 37 wallet-scan, 62 wallet-CLI library, 18 verifier and two wallet
executable tests. All six new test entries passed, including the abrupt-exit
worker exercised by its parent test. Two existing long CLI integration fixtures
were filtered: `full_cli_constructs_and_validates_after_production_coinbase_maturity`
and `real_registration_archival_proof_reorg_and_crash_recovery`. Two existing
expensive verifier proof generators remained ignored. Other workspace test targets
compiled but were not executed in this qualification.

Formatting, strict Windows workspace Clippy, 156 pinned RandomX checks and final
local-path scans of 183 release artifacts per platform passed. The five changed
Rust source files match byte-for-byte across the validation copies. This is
component qualification; it does not establish production readiness or load limits.
