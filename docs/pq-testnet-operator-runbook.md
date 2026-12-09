# PQ Testnet Operator Runbook

This runbook covers two separate, opt-in testnet prototypes: a PQ-only peer
transport selected with `--pq-config`, and the experimental
`pq-testnet-transparent-v1` consensus selected by a chain manifest. The latter
uses post-quantum authorization for transparent transactions and PQ coinbase
encoding. The PQ-enabled wallet CLI can scan transparent balances for this
profile, but replays the chain from genesis on each invocation. It does not
provide shielded transactions, post-quantum proof of work, or mainnet-ready
consensus. Do not use it for funds. The normal V6 profile remains separate and
unchanged.

## Build and provision

Build the node binary with `--features pq-testnet`. Existing encrypted node
identity stores need a one-time independent PQ transport key:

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
CLI scans transparent balances by reading the PQ chain directly; this scan is
experimental and currently replays from genesis on every invocation. PQ spend
construction/submission and shielded transaction construction are not
integrated with this experimental consensus yet.

Before any public testnet rollout, operators must test separate node processes
with the intended firewall/NAT topology, confirm peer authentication and
consensus sync, and test mining, restart/key persistence, malformed configs,
and old-peer rejection. This experimental transport does not upgrade the
chain's consensus rules or protect transaction signatures and shielded proofs
from quantum attacks.
