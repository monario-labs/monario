# Monario PQ transparent testnet v2

This is a separate, opt-in testnet identity for the experimental
`pq-testnet-transparent-v2` profile. It does not change the existing Testnet
genesis or database. Existing V6 balances do not carry over.

The profile uses ML-DSA-65 transparent spend authorization, 48-byte SHA-384
receiver/effects commitments, and the PQ-only pinned peer transport when
configured. Chain, transaction, and proof-of-work identifiers are still
32-byte SHA-256/RandomX constructions; the shielded pool remains classical and
unsupported here. This is not a quantum-safe chain and must not be used for
real funds.

## Public root record

The chain id is SHA-256 of the UTF-8 string
`Monario/PQ-testnet-transparent-v2/chain-id`. The root commitment is SHA-256
of `Monario/PQ-testnet-transparent-v2/zero-allocation-root`. The committed
chain state begins empty; issuance can only start with a validated height-one
coinbase. The root id is derived by the version-1 root ceremony rule from the
chain id, timestamp, and commitment in `root.json`.

Recompute both records with the matching feature-enabled release:

```text
monario-launch root-check launch/testnet/pq-v2/root.json launch/testnet/pq-v2/manifest.json
monario-launch check launch/testnet/pq-v2/manifest.json --strict
```

The resulting database file is `pq-testnet-v2.sqlite`, separate from the
existing Testnet file. Operators must exchange and pin PQ peer identities
before enabling network transport. This profile is a test network, not a
mainnet activation decision.
