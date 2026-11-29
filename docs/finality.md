# Opt-in finality anchors and pins

This is **local policy, not consensus**. When no policy is configured the chain
follows the existing chainwork and reorg rules unchanged. A pin is a public
`(height, hash)` pair; it reveals nothing about shielded notes, addresses,
amounts or mempool contents.

## What it protects

- A new node cannot be fed a fake long-range chain that diverges before a shipped
  deep anchor.
- Nodes enforcing an anchor will not reorganize below it.
- An operator can bound practical finality depth for exchanges/services.

## What it does not do

- It does not stop a majority miner from reorging recent blocks **above** the pin.
- It does not prevent transaction censorship.
- It is not BFT finality and not guaranteed protection. Nodes with different pins
  (or none) may follow another branch.

## Policy (mix of Zcash-style and Monero-style)

| Component | Behaviour | Trust |
| --- | --- | --- |
| Shipped deep anchor (`ANCHORS`) | Append-only compiled `(height, hash)`; always refused unless bypassed | Release maintainers, bounded to deep history |
| Operator pin | Operator loads a fresh `(height, hash)`; `warn` or `refuse` | Operator only |
| Signed pin | Threshold of configured signers signs the pin digest; acts as a pin when no operator pin is supplied | Independent signers |
| Operator precedence | An operator pin overrides a signed pin | Operator |

The shipped anchor is empty until a post-genesis release pins one. Entries are
never edited or removed; a release may only append.

## Enforcement

- A best-chain transition that would drop a pin is checked before any state
  mutation.
- Anchors refuse (unless `--no-checkpoint-anchor`).
- Operator/signed pins follow `mode = warn | refuse`.
- Warn mode records `finality_warning` in the local node status snapshot and the
  wallet GUI; it does not block.
- Minimum pin depth is `max(1000 blocks, coinbase_maturity + 100)`. An operator
  pin must already be on the validated tip.
- Disabled by default; when absent, chainwork and reorg rules are untouched.

At 90-second blocks, 1,000 blocks is about 25 hours and 10,000 blocks is about
10.4 days. Never pin below the 240-block coinbase maturity.

## CLI

`run` and `mine` accept:

```text
--finality-pin NAME.json        # bounded regular file under the identity directory
--no-checkpoint-anchor          # explicit bypass of the shipped anchor
```

`--finality-pin` is rejected by offline commands. The file is bounded to 16 KiB
and must be a regular, single-link file (no symlinks).

A pin file can be parsed and its signatures verified without a chain or network:

```text
monario-launch finality-check NAME.json
```

This prints the pin, mode, source, threshold, signer count and signing digest, and
fails closed on unknown fields, malformed hex or insufficient signatures. It reads
no chain, proves no freshness and enforces nothing; `run`/`mine` still perform the
chain-bound pin checks before installing the local policy.

### Operator pin file

```json
{
  "source": "operator",
  "height": 123456,
  "hash": "64 lowercase hex characters",
  "mode": "warn"
}
```

### Signed pin file

```json
{
  "source": "signed",
  "height": 123456,
  "hash": "64 lowercase hex characters",
  "mode": "refuse",
  "signers": ["66 hex compressed secp256k1 public key"],
  "threshold": 2,
  "signatures": ["128 hex compact ECDSA signature"]
}
```

Signers sign `sha256("Monario/finality-pin/v1\0" || height_le || hash)`.
Duplicate, unknown, malformed or insufficient signatures fail closed. Signer
keys and signatures are public data; the pin file contains no wallet secrets.

## Privacy and smartnodes

- Finality pins operate on public block headers only.
- The 1000 MONAR smartnode collateral and archival proof service are separate from
  checkpoint signing. Signing is not a reward-earning role and does not change
  subsidy or issuance accounting.
- Do not embed wallet keys, notes, addresses or mempool data in a pin file.

## Status

The node status snapshot includes `finality_warning`. The wallet GUI shows it on
the Mining page. No wallet or node command creates genesis or starts a network
because a pin is configured.
