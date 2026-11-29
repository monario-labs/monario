# Offline collateral-node operator tools

The wallet CLI issues operator public keys, reports validated registration/service
status and constructs fee-funded registration and archival-proof transactions.
Commands use the existing encrypted wallet, authenticated chain manifest, optional
independently trusted checkpoint and durable signed-transaction reservations.
They create no genesis, search no nonces and activate no network or scheduler.
Publishing the signed bytes still uses the existing explicit local submission
workflow; constructing a proof does not establish inclusion or earned credit.
Run against an exclusively owned validated chain database: coordinate a graceful
node shutdown or use a separately validated offline copy.

## Separate collateral ownership and operation

Use an owner wallet for the 1000 MONAR collateral and a separate operator wallet
with an independent seed for the service key and fee inputs. The operator needs
its own wallet password, not the collateral owner's seed or password. Merely using
different indices of one seed does not isolate the collateral from compromise of
that seed. Consensus enforces distinct public keys, not independent seed custody.

Create/back up wallets through the existing commands. On the operator wallet run:

```text
monario-wallet service-key --directory OPERATOR_DIR --name operator --network main --wallet-id WALLET_ID --revision REVISION --password-stdin
```

All command examples contain placeholders. Credentials use the existing protected
non-terminal binary stdin framing; never put passwords or signing keys in arguments,
environment variables or request JSON. Preserve the returned public checkpoint
independently. `service-key` commits a normal transparent external address index
before returning its compressed 33-byte public key, address, account and index.
`--account N` selects an explicit account (default zero). No new derivation domain
or secret format is introduced. Keep the returned index for proof requests.
Lost output can skip an index but cannot rewind it. Recovery-locked wallets cannot
issue service keys or sign service transactions. Backups preserve the seed/counters
under the existing recovery rules; there is no new recovery bypass.

## Registration

First create a confirmed, unspent P2PKH output of exactly **100,000,000,000 atoms**
(1000 MONAR) controlled by the owner's selected account and external `owner_index`.
The registration transaction must use separate fee inputs: spending the collateral
in that transaction is invalid. The CLI independently checks the output's actual
value and owner script against the validated ledger. Amounts and ownership are not
taken on trust from the request. The operator key must be a valid compressed
secp256k1 key distinct from the collateral owner's key.

Add `service` to the existing version-1 `construct` request. For example:

```json
{
  "version": 1,
  "validated_tip": "CURRENT_VALIDATED_TIP_HEX",
  "funding": {
    "pool": "transparent",
    "inputs": [{"transaction": "FEE_INPUT_TRANSACTION_HEX", "index": 0}]
  },
  "payments": [],
  "fee_atoms": "1000",
  "expiry_height": 12345,
  "change": "transparent",
  "service": {
    "kind": "registration",
    "collateral_transaction": "COLLATERAL_TRANSACTION_HEX",
    "collateral_index": 0,
    "owner_index": 0,
    "operator_public_key": "COMPRESSED_PUBLIC_KEY_66_LOWERCASE_HEX"
  }
}
```

Run `construct` with its existing authenticated-wallet and validated-chain flags,
including `--request NAME.json --max-fee-atoms N`. The selected `--account` applies
to both fee funding and the owner's external key. The normal request-file jail,
private permissions, strict JSON fields, 65,536-byte bound, tip binding, fee ceiling,
expiry and ownership checks remain. Empty `payments` are allowed only with a
recognized service intent; additional explicit payments still use normal checks.
Raw private keys and arbitrary service-script injection are not accepted.

The owner signs the chain/root-separated registration record; the standard v6
builder funds/signs the transaction and independently verifies its actual effects.
The resulting transaction ID is the registration ID. Exact signed bytes and input
claims are committed before output. On uncertainty, inspect/export the existing
reservation rather than constructing another transaction. Collateral registration
needs 100 confirmations; seven accumulated proven days are a separate condition.

## Status and archival proofs

`service-status` reads public service state from a validated local chain:

```text
monario-wallet service-status --directory WALLET_DIR --name wallet --network main --wallet-id WALLET_ID --revision REVISION --password-stdin --chain-directory CHAIN_DIR --manifest NAME.json --profile PROFILE_HEX --registration REGISTRATION_HEX
```

An optional `--checkpoint TRUSTED_HEX` retains the existing checkpoint trust
requirements. This command needs no wallet scan-window flags and changes no
wallet counters or claims. Output binds the local validated tip/profile and
reports whether the registration exists, confirmation count, accumulated credit,
effective penalty, ban state, next period's first response height/deadline and
whether a proof is due for the next block. Service qualification is labelled
`qualified_before_next_block_transactions`. It does not imply transaction
inclusion, network freshness, or continuous independent full-history storage.

During the accepted response window, use the operator wallet with independent
spendable fee inputs. An ordinary construct request can use:

```json
"service": {
  "kind": "proof",
  "registration": "REGISTRATION_TRANSACTION_HEX",
  "operator_index": 0
}
```

The rest of the request remains mandatory, with `payments: []` permitted and a
fresh `validated_tip`. `--account` plus the external `operator_index` must derive
the registered operator key. The existing archival producer derives challenges
from the validated branch, reads the selected retained block bodies, authenticates
their canonical bytes against accepted summaries, builds the bounded Merkle samples
and signs the response. Wrong keys, absent/spent/banned registrations, out-of-window
proofs and missing/corrupt archive data fail closed. A heartbeat cannot substitute
for archive data. No entire archive is copied into the response.

After a reorg, refresh status and regenerate a proof for the current challenge.
An old response must not be replayed across a changed challenge block. Previously
signed fee-input claims remain reserved, including after orphaning/expiry. Keep
independent fee inputs for replacement proofs; this change introduces no automatic
claim release, signed abandonment or fee replacement. If there is no unclaimed
funding, construction fails rather than silently reusing an already signed input.
Credit is awarded only after timely valid inclusion, not after local signing.

## Validation and limits

The operator integration fixture uses production maturity 240, the 5 MB block cap,
real v6 signatures and RandomX validation with fixed zero nonces. It funds actual
1000 MONAR collateral, uses independently seeded owner/operator wallets, reaches a
complete archival period, constructs a real proof transaction, rejects a stale
cross-fork response and restores credit using a fresh response after a heavier
reorg. Child processes die before credentials and after signed bytes have committed;
retry recovers exact bytes and preserves claims. Key issuance tests also cover
lost output, authentication, recovery lock and process death.

Long fixtures explicitly select the already-supported W^X secure JIT using
`DurableChain::set_verification_mode(VerificationMode::SecureJit)`. The default
remains the software interpreter. Selecting a mode drops the old VM/cache and
affects subsequent real PoW checks only. It changes no consensus identity, ledger,
stored format, target, seed or RandomX version; the choice is not persisted or
accepted from a peer. Initial database opening/replay precedes this explicit
choice; trusted checkpoint restore remains a separate policy. Both modes have
pinned known-answer checks, and poisoned storage owners cannot change mode.

Validation passed on Windows and rootless isolated Linux: 170 targeted tests per
platform (69 chain, 29 wallet, 35 scanner, 34 wallet CLI and two executable tests,
plus one RandomX vector test), and both RandomX compile-fail type-safety checks.
The long operator fixture passed separately on Windows against the same final
code. The older 102-block CLI construction fixture was filtered from these runs;
other workspace suites were compiled but not repeated. Formatting, strict
workspace Clippy and all 156 pinned RandomX source checks passed. All 183 final
release artifacts per platform passed local UTF-8/UTF-16 path scans.

The low-memory sampling limits in [service accounting](service-registry.md) remain:
proofs demonstrate timely access to samples, not an exclusive, continuously stored
full replica. [Owner-authorized reactivation and operator-key rotation](service-controls.md)
are available through a two-wallet authorization handoff.
[Bounded proof scheduling and automatic local submission](service-scheduling.md)
are available through `service-step`; no daemon is installed. Native key temporaries follow existing best-effort erasure rules,
with upstream/compiler-copy limits documented in the wallet guide.

Following the reported host compromise, tests on this machine/WSL remain local
development evidence. Independently review and rebuild on a trusted clean system
before using real secrets or distributing a release.
