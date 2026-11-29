# Bounded canonical archive audit

Fast state-checkpoint restoration avoids replaying every old body. A later disk
error can therefore remain unnoticed until a historical body is needed. The new
`monario_chain::audit::page(source, after)` API and offline `archive-audit` command
provide an explicit bounded scrub against already validated archive summaries.
They do not create an independent consensus verdict or an archival-service proof.

## Verification and limits

The caller supplies an exclusive canonical starting cursor. A page checks up to
16 successors on the current selected branch, returning `after`, `end`,
`validated_tip`, profile, authenticated block/byte counts and `at_tip`. Every body
passes through `authenticated_block_bytes`: bounded disk decoding, local digest,
header identity and full canonical-byte archive-summary authentication. This
includes transaction authorization bytes and private payloads, not only IDs.
Only one block is processed at a time; at most 48,000,000 canonical body bytes are
authenticated per page under the absolute 5,000,000-byte block limit. Existing
chain state and temporary reconstruction buffers have separate memory costs.
Historical signatures/proofs/RandomX are not rerun by this page operation.

Unknown or detached starting cursors fail closed. If a reorg detaches a saved
cursor, resume from an independently established canonical common ancestor or
restart from the trusted root; the API never silently skips to another branch.
A surviving common-prefix cursor can continue along the new selected branch.
Each receipt describes only its returned range at its bound validated tip.

The starting cursor's own body and all earlier bodies are excluded. `at_tip:true`
means only that this page ends at the snapshot's tip. An empty page at the tip
authenticates zero bodies, even if an earlier body is damaged. For whole current
canonical history coverage, begin at the independently trusted external root and
retain contiguous successful page receipts while accounting for reorgs. Side
branches, future blocks and later disk damage are not covered by an earlier pass.
The external root is metadata, not a generated genesis body.

Any body failure returns an error without a partial success receipt. No audit
flag, progress cursor, repair, pruning decision or trust marker is persisted.
Retrying a page repeats its reads and authentication, including after restart or
lost/partial stdout. Such receipts cannot authorize collateral-node payments or
replace the protocol's scheduled archival challenges. They are not signed proofs.

## Offline command

    monario-node archive-audit --directory DIR --profile HEX --password-stdin \
      --public-key HEX --revision N --manifest NAME.json --after HEX \
      [--checkpoint TRUSTED_HEX]

Use the existing protected-stdin password frame and independently authenticated
identity/profile pins. Existing-chain and jailed manifest checks apply. No command
creates a chain/root/identity. Optional state-checkpoint startup requires an
independently trusted commitment and never falls back on a bad pin. Without a
pin, ordinary full replay still occurs first; startup costs are separate from
the 16-body page bound. The chain database needs exclusive ownership, so stop its
writer or use a separate independently validated local copy.

Resume with the successful receipt's `end`. Protect receipts and external progress
records if they are used to track coverage. The command constructs no node,
installs no signals, opens no transport and accepts no network, inbox or export
file authority. It changes neither chain selection nor wallet claims. If stdout
fails, discard the incomplete receipt and repeat the same cursor.

Tests exercise page boundaries and byte counts, empty/exclusive-cursor scope,
restart, unknown/detached cursors and reorg recovery, corrupted checkpoint-era
history after a valid prefix, pinned CLI authentication, failed/partial output and
abrupt process exit. Existing real signed/private flows additionally audit their
independently validated chain copy. All use fixed-nonce verification and synthetic
external root metadata: no genesis, nonce search or live network launch.

## Qualification

283 targeted tests passed on Windows and 280 on isolated Linux: 98 chain,
164/161 OS-specific node-library, 19 verifier and two node executable tests. All
six new test entries passed, including the abrupt-exit worker exercised by its
parent. Existing corrupted-history and real signed/private flow tests were also
strengthened to check audit failures and independently validated archive pages.
Two existing expensive verifier fixture generators remained ignored; other
workspace targets compiled but were not executed in this qualification.

Formatting, strict Windows workspace Clippy, 156 pinned RandomX checks and final
local-path scans of 183 release artifacts per platform passed. All ten changed
Rust files match byte-for-byte across the validation copies. These component
checks do not establish production readiness, independent audit or load limits.
