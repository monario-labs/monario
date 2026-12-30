# Explicit trusted chain checkpoints in the CLIs

Full replay remains the default. An optional independently trusted checkpoint pin
lets node/wallet startup restore authenticated state and fully validate the later
event-log records, instead of repeating historical RandomX/signature/proof work.
This does not start genesis, mine, initialize a missing chain, or activate a network.

## Creating a commitment

`monario-node checkpoint-create` requires the normal private node directory,
profile, public-key/revision receipt, one framed identity password, and
`--manifest NAME.json`. Stop the node first for exclusive identity/chain ownership.
The existing-chain file/metadata/link checks still apply. The command accepts no
`--checkpoint`: it always validates the complete stored history with the real
v6/RandomX backend before creating the state cache.

Creation commits inside the existing chain database and checkpoints its WAL
before printing one JSON receipt. This contains the unchanged node identity
fields plus `chain_checkpoint`, `validated_tip`, decimal-string `height`, and
`full_chain_replay: true`. Preserve the commitment independently. The commitment
binds the consensus profile/root, validated state, historical prefix index, tip,
record count and snapshot rows. It is not a wallet checkpoint or wallet revision.

Reading a commitment from the same untrusted database or download does **not**
establish trust. Use a receipt from your own previously validated state or another
independently authenticated source. These local receipts are not signed network
certificates. They do not establish freshness relative to a future live network.

## Selecting a checkpoint

Node `check`, offline `blocks-import`/`blocks-export` and explicitly authorized `run` accept:

```
--checkpoint TRUSTED_HEX
```

Wallet `balance`, `inputs` and `construct` accept the same optional flag alongside
their existing explicit chain directory, manifest, profile/account/window flags.
The value is exactly 64 lowercase hexadecimal characters, supplied independently
by the operator. It is never auto-selected from cached metadata. Other commands,
including `checkpoint-create`, reject it. No missing/incorrect/corrupt checkpoint
silently falls back to a different checkpoint or full replay. Omit the flag
explicitly if a fresh full replay is wanted.

Pinned node startup receipts identify `chain_checkpoint`, `validated_tip`,
decimal-string `height` and `full_chain_replay: false`; unpinned check/run retain
their existing identity receipt. Wallet balances include `chain_checkpoint`
(`null` without a pin) and `full_chain_replay`. Input inspection and new
construction responses include `chain_checkpoint` too. Historical transaction
exports return `null` for this field because the old construction trust anchor
is not separately retained in the encrypted reservation format. A `null` on an
export does not attest to historical full replay.

The restored prefix is trusted because of the independently retained commitment.
Its proof/signature/PoW checks are not repeated. Snapshot bytes, row order, profile,
prefix index, ledger consistency, amounts and undo state are checked by the
existing authenticated snapshot backend before use. Every later stored record,
including side branches, receives normal full validation. Reorgs across the
checkpoint use the restored branch/undo state; the pin is not a finality rule.

Wallet scanning authenticates each newly scanned body against accepted block
commitments, derives balances/nullifiers and reconstructs witnesses. An encrypted
[incremental wallet cache](wallet-scanning.md) can resume that previously
authenticated projection. Cached historical bodies are intentionally not reread;
use `--rescan` to authenticate them again. A fresh scan cannot hide a changed
proof/signature behind a preserved effects ID. `--max-blocks` limits projection work,
not state restore or later consensus replay. Full wallet recovery verification,
address counters, reservations and issuance/spending locks are unchanged.

## One-time local scan checkpoint

`monario-node run` and `mine` also accept `--write-checkpoint`, mutually
exclusive with `--checkpoint`. It performs the normal full validation of the
opened chain, then creates and checkpoints the current state and writes a bounded
public record named `wallet-scan-checkpoint.json` inside the node directory. The
record contains the version, `chain_checkpoint`, `validated_tip`, and `height`;
it contains no key material.

The wallet GUI passes this flag only when it has no saved checkpoint. It reads
the record after the exact managed node reports a live status, saves the
commitment as both the node and wallet chain checkpoint, and uses it on later
node starts and wallet balance/inputs scans. While running, the node refreshes
the public record after each 256 accepted blocks and after a detected reorg. The
GUI adopts each newer record while the managed node is live, so subsequent
starts validate only the newer tail. Supplying the flag does not skip the
initial full replay. The wallet scan cache remains authenticated and
context-bound, so adopting a checkpoint rebuilds the wallet projection once and
then resumes incrementally.

## Bounds and failures

Both CLIs use the same local cache limits: 1,000,000 entries, 8 MiB per row and
256 MiB aggregate serialized row data. These do not change consensus. They are
not a promise of a particular peak RAM footprint or production-scale capacity.
An oversized or unsupported cache fails closed without a partial balance or
transaction. The library API retains caller-selected limits for other applications.

The cache does not replace the chain event log or its historical bodies. Do not
delete bodies by hand; use the explicit node [`prune`](pruning.md) command when
that is intended, and preserve the emitted checkpoint. A stale authentic chain can
still be stale; inspect the local tip/height independently. Old valid commitments
can restore their prefix and validate a newer tail, but do not prove that no tail
records have been omitted by rollback. Wallet revision-floor checks are separate.

Creation/re-creation is atomic and does not overwrite wallet/node keys. If a cache
commit succeeds but its receipt is lost, retry full creation or use an independently
preserved commitment. Never promote an untrusted database value into a new pin to
recover an ambiguous operation. Re-creating the same validated state refreshes
identical cached rows; a later state can produce a different commitment. An
explicit full replay can repair a corrupt cache only when history itself remains
valid. Corrupt historical wallet bodies remain errors when freshly scanned, even
with a valid pin. An existing wallet cache may skip those previously scanned bodies.

## Verification

CLI tests cover explicit pin scope/format, missing-pin refusal without fallback,
full-replay-only creation, cache corruption/refresh, identity preservation and
process death before credentials and after a committed cache but before its
receipt is acknowledged. Wallet tests cover corrupt skipped bodies, real private
flows, validated tails, reorg/restart state and self-verified private construction
with durable claims. Existing snapshot backend tests cover resource bounds,
malformed decoding, inflation/undo consistency, forged prefixes, rejected tail
PoW, larger histories and crash recovery. Fixed fixture nonces are verified only;
no nonce search, live listener or peer connection is used.

Validation: 108 targeted unit/executable regressions passed on Windows and
isolated Linux: 65 node unit, 28 wallet unit, 11 snapshot backend and four executable
tests. This includes real private construction from restored state and CLI process-
death cases. The previously qualified unrelated 102-block full-construction flow
was filtered out; other consensus suites were not repeated. All 183 final release
artifacts per platform passed UTF-8/UTF-16 local-path scans. Formatting, strict
workspace Clippy and all 156 pinned RandomX source integrity checks passed.
