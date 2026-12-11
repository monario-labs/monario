# Monario PQ transparent testnet v1 (superseded)

This profile is retained as a historical testnet record. Its v1 transaction
and address encodings are no longer accepted by the experimental node build.
Use the new, incompatible v2 chain and manifest in `launch/testnet/pq-v2/`;
v1 chain data cannot be reused or migrated automatically.

This is a separate, opt-in testnet identity for the experimental
`pq-testnet-transparent-v1` profile. It does not change the existing Testnet
genesis or database. Existing V6 balances do not carry over.

The profile uses ML-DSA-65 transparent spend authorization and the PQ-only
pinned peer transport when configured. It still uses RandomX for proof of work
and does not support shielded spends. Do not use it for real funds or describe
it as a complete quantum-safe chain.

## Public root record

The chain id is SHA-256 of the UTF-8 string
`Monario/PQ-testnet-transparent-v1/chain-id`. The root commitment is SHA-256
of `Monario/PQ-testnet-transparent-v1/zero-allocation-root`. The committed
chain state begins empty; issuance can only start with a validated height-one
coinbase. The root id is derived by the version-1 root ceremony rule from the
chain id, timestamp, and commitment in `root.json`.

Recompute both records with the matching feature-enabled release:

```text
monario-launch root-check launch/testnet/pq-v1/root.json launch/testnet/pq-v1/manifest.json
monario-launch check launch/testnet/pq-v1/manifest.json --strict
```

The resulting database file is `pq-testnet-v1.sqlite`, separate from the
existing Testnet file. Operators must exchange and pin PQ peer identities
before enabling network transport. This profile is a test network, not a
mainnet activation decision.
