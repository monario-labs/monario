# Offline transparent and private transaction construction

`monario_wallet_scan::build::construct` takes a real validated durable chain,
its current scanner, an unlocked encrypted `WalletStore`, a typed `Request` and
a trusted application `Policy`. It returns canonical, signed/proved Monario v6
bytes. It never submits, broadcasts, mines or creates a genesis block.

## Supported payments

`Request::service_record` optionally carries one canonical zero-valued collateral
registration or archival response. A service-only transaction may have no payment
recipients, but still needs funding for its fee. Construction checks encoding and
service intent before reserving change, then checks the verified transaction's
service effects. The block validator independently enforces consensus rules.

- Transparent P2PKH funding to P2PKH/P2SH or private recipients.
- Private funding to private or transparent recipients, including withdrawals.
- Multiple selected inputs and recipients; both internal and external owned
  private notes can be spent together. Recipient pools may be mixed explicitly.
- A caller-selected transparent/private change pool. Change is always owned by
  the spending account, derived in its internal scope and durably reserved by
  the existing encrypted wallet before construction proceeds.
- Exact positive recipient amounts, an explicit exact fee and a separate trusted
  maximum-fee policy. All sums/subtractions use checked `Amount` arithmetic.
- Optional exact 512-byte encrypted private memos. Transparent memos are rejected,
  not dropped. Absent private memos use the conventional 0xf6 no-memo marker.

`Funding` selects exactly one pool. The builder does not link pools automatically,
select coins, estimate fees or silently adjust the requested fee. It can sign
P2PKH inputs; constructing P2SH/multisignature spends is not implemented.

A separate read-only [`build::selection::select` planner](payment-planning.md)
can produce fixed funding for review. Construction still requires explicit inputs
and independently revalidates them before signing.

## Fail-closed boundaries

The scanner must match the validated best tip and consensus profile. The wallet
must be out of recovery mode. Its network and derived account viewing key must
match the watched account. Selected transparent coins must still exist in the
ledger, belong to that account and satisfy next-block coinbase maturity; their
scripts must match the derived signing keys. Selected private notes must belong
to the account, have unspent matching nullifiers and current root-checked paths.
Duplicate, unknown and stale inputs are rejected. No input amounts, scripts or
private witnesses are accepted as caller-supplied transaction effects.
Transparent change must already be inside the scanner's watched internal window;
otherwise construction fails before reserving it. Extend the window and rescan
before retrying. Private change is covered by full-viewing-key scanning.

Requests require 1–32 positive payments and 1–32 selected inputs. Total outputs,
including change, may not exceed 32. The configured chain's input/output/action,
script and transaction-byte limits are also enforced. A conservative serialized
size estimate rejects oversized requests before proving or reserving change.
This local policy can reject a transaction that would fit with a tighter size
estimate; it never relaxes consensus limits. Expiry must be finite, from next
height through next height + 100. Locktime is zero and all transparent signatures
use SIGHASH_ALL, committing to the payment and change outputs.

Private construction uses the pinned upstream Ironwood v3 builder, default
two-action-minimum padding, network-separated wallet keys, real spend/binding
signatures and only the corrected PostNu6_3 proving key. The cached proving key
is not selectable by an external caller. Orchard/Halo2 multicore proving is
enabled, and the CLI starts key generation before password KDF and chain open
when the request already shows that a proof is needed, overlapping it with scan
work. Proof time still scales with the number of private actions.
Proof/signature randomness comes from an OS-seeded cryptographic RNG; entropy
errors have no deterministic fallback.
The upstream builder randomizes private action ordering. Outgoing viewing keys
permit later output recovery; the scanner's outgoing-history interface remains
separate work.

Before returning, the real `V6Verifier` checks the complete serialized transaction
against next-block height, median time and current ledger state. Construction
also independently reconciles transparent inputs, transparent outputs and the
authenticated private value balance against the exact requested fee. Neither
the builder nor its tests replace independent cryptographic review.

## Durability and application responsibilities

Input claims commit before change issuance, signing or proving. Change indices
remain durably reserved as before. Exact authenticated inputs must match the claim,
and the signed transaction ID and bytes commit inside encrypted wallet state
before bytes are returned. Every successful result has a reservation token and a
fresh checkpoint, including transactions without change. Preserve that receipt
independently. Failures after reservation may leave an unsigned claim; explicit
unsigned cancellation never rewinds a change index.

The result records the checked tip but is not mempool/block acceptance. Repeated
construction using claimed inputs is rejected. Claims survive confirmation,
expiry, restart and reorg; signed abandonment/replacement is not implemented.
Use [mempool and reservations](mempool-and-reservations.md) for recovery,
rebroadcast, status checks, capacity and cancellation limits. The scanner must
still catch up to the validated chain before constructing another transaction.

Amounts, fees and pool transitions must be displayed/approved by the application
before invoking this signing API. Private outputs do not conceal public funding,
withdrawal amounts or network metadata. No hardware signer, offline signing
exchange format, dynamic fee estimator or automatic broadcaster is implemented.
Never log seeds, private notes, memos or raw signed transactions. Owned memo/KDF/
seed buffers follow the existing zeroization rules; upstream proof/RNG/signing
internals and compiler copies do not provide a universal memory-erasure guarantee.

## Security tests

Connected tests use public deterministic wallet seeds and real encrypted wallet
files in temporary directories, OS proof randomness, corrected proofs and real
RandomX verification of fixed fixture headers. They exercise transparent payment,
multi-input shielding, private transfer with private change/memo, multi-input
withdrawal and spending internal-scope change. Scanner balances and aggregate
ledger supply reconcile after every connected transaction.

Negative cases cover immature/spent/stale/missing/duplicate inputs, invalid
witnesses, wrong keys/accounts/networks, recovery-gated wallets, expiry, fee caps,
insufficient funds, arithmetic bounds, oversized output lists and transparent
memos. Invalid requests do not reserve change. Signature/context and private
authorization mutations are rejected; entropy failure returns no RNG. The normal
release suite actually generates private proofs; these construction tests are
not ignored fixture generators.
