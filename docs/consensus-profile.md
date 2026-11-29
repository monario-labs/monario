# Consensus profile

Monario separates **rules enforced by the binary** from **parameters chosen per
network**. Both are bound into one 32-byte identity, so a node cannot mix them
silently.

## The identity

`validation_profile()` (internal: `storage::identity`) is SHA-256, domain-separated
by `Monario/storage-profile/v6`, over:

1. `CONSENSUS_VERSION` (`5`)
2. the **rules hash** of every binary-enforced constant (below)
3. `chain_id`
4. root id, root timestamp, root commitment
5. `initial_bits`, `pow_limit_bits`, `half_life_seconds`
6. `seed_interval`, `seed_lag`
7. `coinbase_maturity`, `max_future_seconds`
8. `block_bytes`, `transaction_bytes`, `transactions`,
   `inputs_per_transaction`, `outputs_per_transaction`, `script_bytes`

It is used by:

- the chain database (`StorageError::Identity` on mismatch);
- state checkpoints and fast restore;
- the wallet scanner (`WrongChain` on a different profile);
- the P2P magic and handshake, so different profiles cannot peer.

Because the rules hash is included, two binaries with different hard-coded rules
now produce different identities **even with identical manifest and root**. Before
this change they could peer and then diverge on the first changed rule.

`retained_blocks` is deliberately **not** in the identity: it is an operational
undo/reorg window, not a consensus rule.

## Binary-enforced rules (version 5)

Rules hash: `6a59a1aebeedc1f607ca245b688d9f85ac6436acc3326be22ac1d9dfb6dcff05`

| Group | Constant | Value |
|---|---|---|
| Monetary | atoms per MONAR | 100,000,000 |
| | initial subsidy | 7.7 MONAR |
| | main emission era | 5,256,000 blocks (15 years) |
| | exact subsidy through main-era end | 21,000,000 MONAR |
| | tail emission | 0.2 MONAR forever from height 5,256,000 |
| | subsidy and validated transaction fees | 100% to miners in all emission eras |
| Block | coinbase maturity | 240 blocks |
| Transactions | maximum individual value / absolute shielded balance | 2,100,000,000,000,000 atoms |
| | signing branch | `MON7` (`0x374e4f4d`) |
| Time | target spacing (`BLOCK_SECONDS`) | 90 s |
| | median-time window | 11 blocks |
| Block | maximum block height | 9,223,372,036,854,775,807 |
| | maximum serialized block | 5,000,000 bytes |
| | header version / length | 1 / 144 bytes |
| Shielded | actions per transaction | 64 |
| | actions per block | 70 |
| | proof cost / action cost | 100 / 20 |
| | cost per transaction / block | 1,380 / 1,500 |
| Service | collateral | 1000 MONAR |
| | registration confirmations | 100 |
| | qualification | 604,800 s |
| | period / response | 1,920 / 160 blocks |
| | max registrations | 84,000 |
| | slot capacity | 44 |
| | samples / record bytes | 4 / 8,192 |

The coinbase may claim up to the scheduled subsidy plus all validated fees.

The transaction bound above is a per-value encoding rule, not a total-supply
ceiling. The binary checks that its v6 verification backend uses that same
limit. Adding this bound to the profile changes the identity: databases, wallet
scan state and peers bound to an earlier profile are incompatible and require
separate recovery or rebuilding; they must not be silently reused.

## Curved main emission and tail model

Genesis issues nothing. Let `N = 5,256,000`, `D = N - 1`, `S = 16`, and
`z = h - 1`. For segment knots `j = 0..S`, define
`z_j = floor(j*D/S)` and

`y_j = 20,000,000 + floor(750,000,000*(D-z_j)/D) + floor(6,841,796*4*z_j*(D-z_j)/D^2)`.

For `1 <= h < N`, choose the segment `j` where `z_j <= z < z_(j+1)`. Its
subsidy is
`y_j - floor((y_j-y_(j+1))*(z-z_j)/(z_(j+1)-z_j))` atoms, plus one atom at
heights 2 through 516,989. Height zero pays zero. Height `N` and every later
height pay exactly 20,000,000 atoms (0.2 MONAR). This 16-segment interpolation
of a shallow quadratic bump produces a gently curved, monotonic decline without
floating-point arithmetic or halvings.

The consensus-defined one-atom correction and integer interpolation yield an
exact cumulative subsidy of **2,100,000,000,000,000 atoms (21,000,000 MONAR)**
through block 5,256,000. The tail then continues permanently, so 21 million is
the main-era issuance target, not a lifetime cap. Each further decade of
3,504,000 blocks adds exactly **700,800 MONAR**. Miners may claim 100% of subsidy
and validated fees in every era.

`cumulative_subsidy` sums each segment with `u128` Euclidean floor-sum
arithmetic, so it is exact for every `u64` height without replaying millions of
blocks. Tests independently accumulate the full main era and pin its exact
21-million total. A test (`consensus_rules_and_profile_are_frozen`) pins the
rules hash and a fixture profile. Consensus version 5 identifies this
pre-genesis monetary and collateral revision; once a network exists, any rule
change must bump
`CONSENSUS_VERSION`, which changes every network identity.

## Recommended per-network values

These are chosen from the code's `consensus` module and published as one reference,
not silently defaulted. The operator still writes them into the manifest.

| Parameter | Recommended | Basis |
|---|---|---|
| block spacing | 90 s | between Monero's 120 s and Zcash's 75 s |
| ASERT half-life | 21,600 s (6 h) | about 240 blocks at 90 s; faster than BCH's 2-day/600 s, more damped than Zcash's short window |
| RandomX seed interval | 2,048 blocks | Monero's epoch scheme |
| RandomX seed lag | 64 blocks | Monero's advance notice |
| maximum future time | 600 s | Monero's 10-minute bound (tighter than Bitcoin's 2 h) |
| coinbase maturity | 240 blocks | about 6 h at 90-second blocks |
| transaction bytes | 2,000,000 | Zcash `MAX_TX_SIZE` |
| transactions per block | 10,000 | dense-block bound |
| inputs / outputs per tx | 10,000 / 10,000 | matches the v6 verifier's hard bounds |
| script bytes | 10,000 | Bitcoin's default maximum script size |
| retained blocks | 10,000 | operational reorg window, not identity |

`candidate_config(chain_id, initial_bits, pow_limit_bits)` builds a valid
`Config` from these values.

## Remaining launch inputs (not generated here)

- `chain_id`
- the trusted root (id, timestamp, commitment)
- `initial_bits` and `pow_limit_bits`

`CANDIDATE_INITIAL_BITS = CANDIDATE_POW_LIMIT_BITS = 0x2100ffff` is the easiest
target the engine accepts, so a new chain cannot be unmineable and ASERT only moves
difficulty harder. It is a candidate, not an audited mainnet value; confirm it from
expected launch hashrate before release.

No genesis block, nonce search, mining or network is created by this profile.

## Launch ceremony tooling

`monario-launch` is an offline helper in the node crate:

```sh
cargo run -p monario-node --bin monario-launch -- template > node.json
# replace the chain and root placeholders; set root_timestamp from the ceremony and
# confirm initial_bits/pow_limit_bits
cargo run -p monario-node --bin monario-launch -- check node.json
```

`template` prints every recommended value from the `consensus` module.
`check`
parses the completed manifest, builds the `Chain` configuration, and prints the
computed profile and rules hash. It refuses unedited placeholders, symlinks,
oversized files and zero chain/root identifiers. It reads no password, opens no
database, creates no root or genesis and starts no network.

`check` also reports `recommended_parameters` and `parameter_mismatches` for the
ASERT, RandomX, future-time, retention and payload limits. `check --strict` fails
when any of them differ from the recommended launch values. The root, chain id and
difficulty bits remain explicit launch inputs and are not part of that comparison.

A reproducible root ceremony still needs an explicit, reviewed procedure outside
this repository: everyone must be able to recompute the same root fields from the
published preimage, and no premine or hidden allocation may exist. Do not guess the
root, chain id or difficulty from this document.

## Deterministic root ceremony record

`monario-launch` also defines a public **root preimage** so every participant can
recompute the same root id:

```sh
cargo run -p monario-node --bin monario-launch -- root-preimage > root.json
# replace the chain id, timestamp and commitment from the ceremony
cargo run -p monario-node --bin monario-launch -- root-check root.json
cargo run -p monario-node --bin monario-launch -- root-check root.json node.json
```

Schema (strict; unknown fields, trailing data, placeholders and sizes over 1,024
bytes are rejected):

```json
{
  "version": 1,
  "chain_id": "64 lowercase hex characters",
  "root_timestamp": 1700000000,
  "root_commitment": "64 lowercase hex characters",
  "root_id": "optional; required to match when present"
}
```

Derivation:

```text
root_id = SHA-256("Monario/root-ceremony/v1\0" || version_le ||
                  chain_id[32] || timestamp_le || commitment[32])
```

`root-check ROOT.json` derives and prints `root_id`; it accepts a preimage without
`root_id` and verifies one that supplies it. A zero chain id, commitment or
timestamp fails closed. With a second manifest argument, the manifest's
`chain_id`, `root_timestamp`, `root_id` and `root_commitment` must match exactly,
and the computed validation profile is printed.

This is a **ceremony convention, not a consensus rule**. `chain-init` requires a
ceremony record matching the manifest before creating the height-zero database,
but neither the tool nor the node authenticates the commitment's content. No
allocation format or content-verification rule is defined here. Publishing and
independently verifying the commitment preimage remains the responsibility of a
reviewed public ceremony.

## Upgrade policy

- A rule change bumps `CONSENSUS_VERSION` and the frozen pins, regenerates the
  ASERT vectors and shielded benchmark notes, and produces a new network identity.
- Incompatible networks use a different `chain_id` and root; nodes with mismatched
  profiles refuse to peer and wallets refuse to scan them.
- Keep the previous profile documented for anyone auditing historical state.
