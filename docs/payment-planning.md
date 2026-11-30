# Offline payment funding plans

`monario-wallet plan-payment` selects confirmed inputs for an ordinary payment
without signing, proving, reserving inputs, issuing change addresses or submitting
a transaction. It uses the same authenticated encrypted wallet, validated chain,
profile pin, account, scan windows and bounded incremental scanner as `balance`.
The encrypted derived scan cache may be updated; wallet issuance counters and
pending claims are unchanged.

Use all the wallet receipt/password and chain/account scan flags documented in
[the wallet CLI guide](wallet-cli.md), plus `--request payment.json` and a separate
trusted `--max-fee-atoms N`. The request must be a private regular file in the
wallet directory, at most 65,536 bytes, with no traversal, aliases or links. Unix
permissions must exclude group/other access; Windows requires a protected ACL.
Passwords continue to use protected framed stdin, never argv or environment.

The planning request has this shape (placeholders must be replaced):

```json
{
  "version": 1,
  "validated_tip": "<64 lowercase hex characters from the validated balance report>",
  "funding": "private",
  "payments": [{"address": "<recipient address>", "amount_atoms": "10000"}],
  "fee_atoms": "100",
  "expiry_height": 12345,
  "change": "private"
}
```

Choose `transparent` or `private` funding explicitly. Recipients and change may
use either supported address pool; funding pools are never combined. Payments
must be positive decimal atom strings, on the wallet's network, with at most 32
recipients. The fee is exact and must not exceed the independent ceiling. Expiry
must be from the next block height through that height plus 100 inclusive.
Unknown/duplicate fields, service intents, malformed addresses, amounts and stale
tip pins are rejected. No service fee authorization is inferred from a payment
plan; operator commands retain their explicit fee-input policies.

The output includes `required_atoms`, `selected_atoms`, `fee_atoms`,
`change_atoms`, `input_count`, the wallet receipt/account/profile/tip/height and
an unsigned `request` object accepted by the existing `construct` command.
Protect the entire output: input references and recipient linkage are sensitive.
`signed`, `broadcast` and `claims_reserved` are false. Existing claims remain
intact; that last field describes this operation, not the absence of old claims.

1. Review recipients, amounts, fee, change pool and selected references in the
   output. Planning uses the local validated chain, not a network confirmation or
   an externally trusted statement that this chain is the global best chain.
2. Save only the nested `request` object to another private regular JSON file in
   the wallet directory. Keep its exact input references and validated tip.
3. Pass that reviewed file to `construct`, with the same account, chain/profile,
   sufficient scan windows and a trusted fee ceiling. Construction independently
   validates the request, reserves inputs/change and stores exact signed bytes
   before publishing its receipt. It may still reject a changed tip, unavailable
   change window, transaction size/consensus limits or exhausted wallet capacity.
4. After ambiguous signing/output failure, inspect `inputs`, `transaction-export`
   and `transaction-status`. Do not automatically replan and sign: a new plan can
   choose different funds and create another payment. Planning is not a durable
   payment-intent or idempotency journal. A reviewed plan is not a reservation;
   another authorized operation may claim its inputs before signing.

## Selection policy

The library entry point is `monario_wallet_scan::build::selection::select`. It
requires the scanner's exact current validated tip/profile and the unlocked
wallet's matching network/account viewing key. Recovery-locked wallets fail.

- Exclude all retained wallet claims, across every validation profile, including
  unsigned, expired and orphaned records. Planning never releases claims.
- Transparent coins must match the current ledger and be mature for the next
  block. Registered service collateral is excluded even while the node is
  qualifying or banned. An unregistered output of 1000 MONAR is still ordinary money;
  its amount alone does not prove an intent to use it as collateral.
- Private notes must belong to the chosen account, have matching unspent
  nullifiers, and selected notes must have witnesses rooted in the current ledger.
- Prefer the smallest single input that covers payments plus fee. Otherwise take
  descending values until covered. Canonical input identities break ties. Reject
  insufficient funds within the per-pool input bound: 512 transparent inputs or
  32 private notes, or a lower configured consensus bound.
- Never select zero-valued inputs, estimate fees or silently adjust amounts.
  Totals use checked monetary arithmetic. Change also counts toward the 32-output
  application limit.

This bounded deterministic policy reduces input count; it does not solve optimal
subset selection or provide a guarantee of optimal privacy. Transparent input
aggregation can link addresses. Discovery remains limited to the explicitly
chosen account and watched transparent windows. Pending incoming transactions
are not funding candidates. Private proofs are constructed only at signing time.

## Qualification

Security tests cover deterministic ordering and bounds, real transparent/private
construction and mempool verification, cross-profile unsigned claims, owner and
account binding, recovery lock, production maturity, request-file/authentication
guards, malformed intent and reorgs. The real registration fixture checks that
1000 MONAR is selectable before registration and excluded afterward. Child-process
tests terminate during partial output and after complete output before flush,
then reopen the wallet and confirm unchanged claims, issuance and encrypted vault.

The targeted release suites passed 95 tests per platform (37 scanner, 56 wallet
CLI and two executable tests) on Windows and rootless isolated Linux without
network routes. Formatting, strict Windows workspace Clippy and 156 pinned
RandomX source checks passed. All 183 release artifacts per platform passed the
local UTF-8/UTF-16 path scans. The existing 102-block full-CLI construction and
3,840-block archival-proof fixtures are excluded from this targeted run; other
workspace targets are compiled, not all rerun. Release artifacts are scanned for
local paths. These checks do not certify production security or the previously
compromised host: independently audit and rebuild on a clean system before using
real secrets or distributing a release. No genesis, mining or live network is
started by this feature or its qualification.
