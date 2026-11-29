# Offline collateral-node reactivation and operator rotation

These owner-authorized controls extend the existing service registry. Reactivation
and rotation preserve collateral ownership. Spending collateral still
removes the registration before any service record in that block is processed.
No genesis, miner, scheduler or network is started by these tools.

## Separate operator and owner signing

The operator first creates a **public authorization**, using its own encrypted
wallet and an exclusively owned, validated local chain database:

```text
monario-wallet service-authorize --directory OPERATOR_DIR --name operator --network main --wallet-id WALLET_ID --revision REVISION --password-stdin --chain-directory CHAIN_DIR --manifest NAME.json --profile PROFILE_HEX --registration REGISTRATION_HEX --purpose rotation --operator-index INDEX
```

Use `--purpose reactivation` for reactivation. `--account N` selects the account;
keys use its existing transparent external derivation. Reserve the key first
with `service-key`; authorization accepts only already-issued external indices.
Rotation uses the **new**
operator's key; reactivation uses the **current registered** operator's key.
`--checkpoint TRUSTED_HEX` supports the existing independently authenticated
checkpoint policy. No scan-window flags are needed. Current wallet authentication
and recovery locks apply. Signing authorization changes no wallet counters or
input claims; lost output can be regenerated against the same control state.

Output includes the purpose, registration, previous control transaction, selected
operator public key, validated tip/profile and `authorization` hex. Transfer this
public output to the owner. Independently check the intended key and registration;
protect the linkage metadata. No seed, private key or operator password is shared.

The owner adds a service intent to the ordinary version-1 `construct` request:

```json
{
  "kind": "rotation",
  "registration": "REGISTRATION_HEX",
  "owner_index": 0,
  "operator_public_key": "EXPECTED_NEW_COMPRESSED_PUBLIC_KEY_HEX",
  "authorization": "OPERATOR_AUTHORIZATION_HEX"
}
```

For reactivation the intent is:

```json
{
  "kind": "reactivation",
  "registration": "REGISTRATION_HEX",
  "owner_index": 0,
  "authorization": "CURRENT_OPERATOR_AUTHORIZATION_HEX"
}
```

These objects are the request's `service` field, not standalone transactions.
Keep the existing `validated_tip`, explicit fee funding, expiry, change and fee
ceiling fields. `payments` may be empty. The selected owner account and external
`owner_index` must derive the collateral owner's registered key. The CLI verifies
the operator signature and complete intent before reserving inputs, then uses
normal self-verified v6 transaction construction. Use separate fee inputs, never
the collateral. Export/retry through existing reservations after uncertainty;
signed claims remain reserved across expiry and reorgs.

## Consensus behavior

Each registration stores `control_head`, initially 32 zero bytes. Both operator
and owner signatures bind the chain/root, operation, registration and previous
control head. Successful inclusion replaces the head with the actual transaction
ID. Old authorizations cannot be replayed after another control, including rotation
away from and back to the same key. Reorgs restore the previous head and key.
An unused rotation authorization has no independent expiry; the owner's final
v6 transaction retains its ordinary expiry and input checks.

Rotation requires the owner signature and the new operator's proof of possession.
The old operator cannot veto recovery of a lost/compromised key. The new key must
be a valid compressed secp256k1 key, distinct from the owner and current operator,
and unused by any other registration, including banned ones. Rotation preserves
credit, slot and freshness. Normal expiry
processing and score decay still occur; rotation cannot clear a sticky ban or
avoid a missed obligation. The new key signs subsequent archival responses.

Reactivation requires an existing banned, mature registration, the owner's
signature and a fresh current-operator archival authorization. Its period is the
most recent completed interval aligned to the registration's slot. The interval
must not precede the stored cursor; its end must be at or after the ban state's
score height. Inclusion is accepted only in that interval's usual 160-block
response window. Outside that window, wait for the next completed interval.
The same four authenticated historical samples and branch-bound challenge used
by normal responses are verified; a heartbeat or signature alone is insufficient.

Reactivation preserves earned seconds and adds **zero** qualification credit.
It restarts the cursor at the freshly proven interval end, clears the sticky ban,
and sets the inclusion-height penalty to `floor(max(100, N) / 2)`, where N is the
parent branch's registered population. Later blocks apply normal decay. A separate
Qualification still requires all 604,800 earned seconds and ordinary freshness;
reactivation grants no unearned days.

At most one response or control per registration may appear in a block. Ordinary
collateral spends and scheduled timeouts precede controls. Normal block record,
script, transaction, fee, reward and coinbase maturity limits remain enforced.

## Wire and recovery boundaries

Canonical reserved payload version 2 has kinds 2 (rotation) and 3 (reactivation):

| Kind | Fields after magic/version/kind |
|---|---|
| Rotation | registration ID (32), previous control transaction (32), new compressed operator key (33), new-operator signature (64), owner signature (64) |
| Reactivation | registration ID (32), previous control transaction (32), period start (u64 LE), challenge-end block ID (32), four existing sample encodings, current-operator signature (64), owner signature (64) |

The operator signs every preceding field. The owner signs those fields **and**
the operator signature. Both use the existing chain/root-separated service digest
and compact low-S ECDSA. Minimal outer pushes, exact lengths and no trailing data
are required. Version 1 service records are rejected.

The expanded service state uses checkpoint format version **4**, and the consensus
identity has version **4**. Older
profile databases, manifests and checkpoint pins fail closed. There is no silent
in-place conversion: preserve original canonical blocks and independently replay
them into a fresh database under the updated profile before issuing new pins.
Existing signed wallet claims are not automatically cleared by a profile change.
No live chain or genesis exists here to migrate automatically.

Tests cover wrong parties/domains, malformed/truncated records, replay, duplicate
controls, collateral spends, corrupt archives, credit preservation, key rollback,
v6 two-wallet interoperability, durable signing and process death around storage
commit. Reactivation's sticky-ban fixtures explicitly seed a consistent synthetic
ban checkpoint; they do not claim to reproduce a naturally banned large population.
Actual control signatures, archive verification, checkpoint authentication and
recovery execute normally. The low-memory storage assurance limits remain those
documented in [service accounting](service-registry.md).

Validation passed on Windows and rootless isolated Linux: 251 distinct targeted
regressions per platform (74 chain, 72 node, 29 wallet, 35 scanner, 36 wallet CLI,
four executable and one RandomX vector test), plus both RandomX compile-fail
checks. Runs were batched: the full v6 fixture passed after expanding its explicit
change-address window; the final issued-key guard and qualified-service crash
case were verified separately. Earlier stopped fixture runs are not counted.
The older 102-block CLI construction test was filtered; other workspace suites
were compiled but not repeated. Formatting, strict workspace Clippy and all 156
pinned RandomX source checks passed. All 183 final release artifacts per platform
passed local UTF-8/UTF-16 path scans.

After the reported host compromise, independently review and rebuild on a trusted
clean system before using real secrets or distributing a release.
