# Offline validated block assembly

`Chain::build_template(parent, timestamp, now, transactions, make_coinbase)` creates
a candidate for a retained, fully validated parent. It does not search a nonce,
invoke RandomX, submit a block, write storage, create genesis or start a service.
The result is not proof of work or an acceptance receipt.

The caller supplies ordered canonical non-coinbase transaction bytes and a trusted
clock. The builder reconstructs the requested branch with reversible overlays,
then uses the same transaction-staging routine as normal block validation. It
checks real signatures/proofs, input ownership, maturity, conflicts, duplicates,
private anchors/nullifiers, fee conservation, service records and resource limits.
Transparent child transactions can spend outputs of earlier transactions in the
same candidate. Private anchors must originate from the parent branch, following
the existing block rule. The builder itself does not select or sort. The node's
[offline work interface](offline-mining.md) adds bounded ancestor-aware fee selection.

All ordinary spends and service transitions are applied before coinbase construction. The callback receives a `CoinbasePlan` containing the parent, height, validated fees and the full maximum miner claim: scheduled subsidy plus all validated fees. The callback only encodes a coinbase; it cannot authorize new issuance. It may underclaim the miner amount, as allowed by consensus.

`monario_v6::coinbase::encode(plan, miner_receiver, public_extra_data)` provides
the standard encoder: it claims the full miner allocation, then the exact node
payment when present. It uses canonical height encoding, height-bound expiry,
the pinned Monario v6 branch, a null coinbase input and transparent outputs only.
Heights zero and above u32 are rejected; coinbase scripts remain 2..100 bytes.
It supports typed P2PKH/P2SH miner receivers. The receiver is raw and has no address
namespace, so the application must validate the Monario address's expected network
before extracting it. Extra data is public; never put wallet secrets in it.
Fabricated or inconsistent plans grant no acceptance rights and final body
validation independently checks the chain-derived payee and amounts.

The returned coinbase is validated and bounded. The builder calculates transaction
and authorization commitments, the private tree root, ASERT bits and the branch's
RandomX seed. The draft header uses nonce zero. Finally, it re-runs ordinary body
validation in canonical coinbase-first order, including supply
accounting and total block limits. Regular transaction verification therefore runs
twice during assembly; this explicit read-only API is not a high-throughput peer
admission endpoint. It does not accept peer validation receipts or skip proofs.

The complete canonical candidate is capped at 5,000,000 bytes, including the
header, count prefix and coinbase. Selected transaction sizes/counts are checked
before expensive verification, and the completed candidate is bounded before
coinbase verification. A backend must still honor the existing trusted
`TransactionVerifier` contract and bound its internal parsing/verification work.

Neither successful assembly nor callback failure changes the chain's ledger, tip, indexes, durable log or wallets. The callback itself is supplied
application code; its external side effects are outside the builder's control.
Templates can become stale. Timestamp changes, transaction changes, new proofs and
reorgs may require rebuilding. Public submission always performs full contextual
and RandomX verification again. Mutating a returned draft grants no bypass.

Tests compare assembled headers to independently built reference headers, check
transparent dependencies, side-branch state, full miner fee claims, collateral
withdrawal, invalid callbacks and resource boundaries. Real v6 shielding, private
spend and withdrawal fixtures are also assembled, submitted using one fixed test
nonce, and recovered from durable storage. There is no nonce search.

The [mempool and wallet reservations](mempool-and-reservations.md) are implemented.
The [runtime and bounded P2P driver](node-runtime.md) are now implemented.
A read-only management RPC, an explicit CPU miner and explicit opt-in
[block body pruning](pruning.md) now exist; automatic peer dialing and payout
settlement remain unfinished. Independent protocol/security review and
production-scale qualification remain
required; this component is not a complete production node.
