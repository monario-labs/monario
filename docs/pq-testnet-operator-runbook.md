# PQ Testnet Operator Runbook

This runbook covers two separate, opt-in testnet prototypes: a PQ-only peer
transport selected with `--pq-config`, and the experimental
`pq-testnet-transparent-v1` consensus selected by a chain manifest. The latter
uses post-quantum authorization for transparent transactions and PQ coinbase
encoding. The PQ-enabled wallet CLI can scan transparent balances for this
profile using an encrypted incremental scan cache. Its experimental `pq-send`
command selects mature, unreserved transparent outputs, signs locally, and
queues the exact signed bytes in an explicitly pinned local node inbox. It does
not provide shielded transactions, post-quantum proof of work, or mainnet-ready
consensus. Do not use it for funds. The normal V6 profile remains separate and
unchanged.

## Build and provision

Build both binaries from the same source revision with the experimental
`pq-testnet` feature:

```text
cargo build --locked --release -p monario-node -p monario-wallet-cli -p monario-wallet-gui --features pq-testnet
```

The repository publishes the first shared, zero-allocation PQ testnet root and
manifest at `launch/testnet/pq-v1/`. Validate those exact files before
initializing a node:

```text
monario-launch root-check launch/testnet/pq-v1/root.json launch/testnet/pq-v1/manifest.json
monario-launch check launch/testnet/pq-v1/manifest.json --strict
```

The committed manifest uses `pq-testnet-v1.sqlite`; it does not overwrite the
existing V6 testnet database, migrate balances, or switch the active testnet.
It starts at height zero with no premine. The profile remains experimental,
transparent-only, and RandomX-mined. Keep it separate from real funds.

For a future independent testnet root, generate a blank template and conduct a
public ceremony before using it:

```text
monario-launch pq-testnet-template > pq-testnet-v1.json
monario-launch root-preimage > pq-root.json
monario-launch root-check pq-root.json pq-testnet-v1.json
monario-launch check pq-testnet-v1.json --strict
```

Operators must exchange and pin PQ peer identities before enabling network
transport. See `launch/testnet/pq-v1/README.md` for the root derivation and
profile limitations.

The CI artifact includes `monario-node`, `monario-launch`, the `monario-wallet`
CLI, the `monario-wallet-gui` desktop app, the testnet manifest and root, the
operator runbook, and a SHA-256 checksum file. It is an expiring CI artifact,
not a signed public release, and it does not update an existing wallet through
the in-wallet updater. Existing encrypted node identity stores need a one-time
independent PQ transport key:

```text
monario-node pq-identity-provision --directory NODE_DIR --profile PROFILE_HEX \
  --public-key LEGACY_NODE_PUBLIC_KEY_HEX --revision REVISION --password-stdin
```

This command advances the encrypted store revision. Feed the password through
the documented length-prefixed stdin frame; never put it in arguments or the
environment. Run `identity-info` at the updated revision to get the public
`peer_id`, certificate fingerprint, and transport-profile digest. These values
are public. Do not export the encrypted identity database or private key.

New identities created by a PQ-enabled build already receive a PQ identity.
`identity-info` prints its public pins. Keep the legacy identity checkpoint
values and revision in sync with each command as usual.

## Configure pinned peers

Each operator independently exchanges `peer_id`, `certificate_fingerprint`,
and reachable numeric `HOST:PORT` over a trusted channel. Never accept peer pins
from an unauthenticated discovery response. Create `pq-peers.json` under the
private node identity directory (the CLI requires a simple `.json` filename):

```json
{
  "version": 2,
  "consensus_profile": "<64 lowercase hex characters>",
  "transport_profile": "<64 lowercase hex characters from identity-info>",
  "listen": "0.0.0.0:19444",
  "peers": [
    {
      "address": "203.0.113.8:19444",
      "peer_id": "<64 lowercase hex characters>",
      "certificate_fingerprint": "<64 lowercase hex characters>"
    }
  ]
}
```

Replace every placeholder; `203.0.113.8` is documentation-only. A one-node
local test can use `listen: "127.0.0.1:19444"` and an empty peer list. The
reader rejects unknown fields, invalid/unspecified peer IPs, duplicate peers,
wrong profile pins, oversized files, and zero pins.

## Start

Build with `--features pq-testnet`, initialize the chain from a manifest that
explicitly selects `pq-testnet-transparent-v1`, then use the normal `run` or
`mine` command. `run` requires `--pq-config pq-peers.json`; networked mining
uses it with `--enable-network`. Local-only solo mining does not open a peer
transport. The PQ transport is strict and does not fall back to Noise. Both the
binary and every connecting peer must use the same consensus profile, transport
version, and out-of-band pins. Network access may require the operating system
firewall to allow the selected listen port.

The PQ runtime currently rejects the classical wallet scan endpoint and
off-host RPC listener. Loopback RPC remains available. The PQ-enabled wallet
CLI reads the PQ chain directly and caches its validated transparent scan
projection in the encrypted wallet. A `balance` invocation takes the usual
wallet receipt flags and `--chain-directory DIR --manifest NAME --profile HEX
--external N --internal N`; it incrementally scans through the validated local
tip unless `--rescan` is requested.

Experimental transparent payments can be constructed and queued in one CLI
invocation using the matching `monario-wallet` binary, then use
`pq-send` with the same chain, profile, account and scan flags as `balance`,
plus `--recipient ADDRESS --amount-atoms N --fee-atoms N --expiry-height N
--node-directory DIR --submission-inbox NAME --node-public-key HEX`. The wallet
automatically selects mature, unreserved transparent funds, persists the
reservation and signed transaction, and queues the exact bytes in the active
pinned local inbox. The inbox key must be independently verified. A queued or
admitted inbox record does not prove peer delivery or chain confirmation. The
command requires a testnet wallet and rejects mainnet wallets; private/shielded
payments are not supported by this prototype.

Before any public testnet rollout, operators must test separate node processes
with the intended firewall/NAT topology, confirm peer authentication and
consensus sync, and test mining, restart/key persistence, malformed configs,
and old-peer rejection. Automated tests now include two independent node
processes syncing a locally mined block, relaying a signed PQ transparent
payment, and confirming it in the next block over pinned PQ transport. This
local process test is not evidence of public-network operation. This
transport itself does not change consensus. The PQ transparent-authorization
profile remains testnet-only; shielded proofs and proof of work have no
post-quantum upgrade in this prototype.
