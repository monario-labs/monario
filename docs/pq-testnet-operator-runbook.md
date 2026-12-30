# PQ Testnet Operator Runbook

This runbook covers opt-in PQ testnet prototypes. The
`pq-testnet-transparent-v2` consensus profile uses post-quantum authorization
for transparent transactions and PQ coinbase encoding. The separate
`pq-testnet-shielded-v5` profile adds an experimental shared shielded pool,
wallet scanning and deposit, private-spend and withdrawal flows. Both may use
the PQ-only peer transport selected with `--pq-config`. Neither PQ profile is
mainnet-ready, neither uses post-quantum proof of work, and neither may be used
for real funds. The normal V6 profile remains separate and unchanged.

## Build and provision

Build both binaries from the same source revision with the experimental
`pq-testnet` feature:

```text
cargo build --locked --release -p monario-node -p monario-wallet-cli -p monario-wallet-gui --features pq-testnet
```

For the experimental shielded v5 profile, build all wallet and node binaries
with `--features pq-shielded-testnet`. This feature includes `pq-testnet`.

The repository publishes the first shared, zero-allocation PQ testnet root and
manifest at `launch/testnet/pq-v2/`. Validate those exact files before
initializing a node:

```text
monario-launch root-check launch/testnet/pq-v2/root.json launch/testnet/pq-v2/manifest.json
monario-launch check launch/testnet/pq-v2/manifest.json --strict
```

The committed manifest selects `pq-testnet-transparent-v2` and uses
`pq-testnet-v2.sqlite`; it does not overwrite the existing V6 testnet database,
migrate balances, or switch the active testnet. It starts at height zero with
no premine. Keep it separate from real funds. It is not a shielded v5 genesis
manifest. No public shielded v5 genesis or activation ceremony is committed.
The shielded v5 process tests use disposable roots, keys and databases only.

For a future independent testnet root, generate a blank template and conduct a
public ceremony before using it:

```text
monario-launch pq-testnet-template > pq-testnet-v2.json
monario-launch root-preimage > pq-root.json
monario-launch root-check pq-root.json pq-testnet-v2.json
monario-launch check pq-testnet-v2.json --strict
```

Operators must exchange and pin PQ peer identities before enabling network
transport. See `launch/testnet/pq-v2/README.md` for the root derivation and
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
explicitly selects `pq-testnet-transparent-v2`, then use the normal `run` or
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
command requires a testnet wallet and rejects mainnet wallets. `pq-send` with
`--private-funds` is available only in builds with `pq-shielded-testnet` and
only for a matching `pq-testnet-shielded-v5` chain source. Its proof helper
must be built from the same revision, installed beside the node, and pinned by
SHA-256 at build time. The desktop wallet also has testnet-only shielded
receive and send flows under this feature. See
`tools/pq-shielded-prototype/README.md` for the exact local test setup and
behavioral limits.

Before any public testnet rollout, operators must test separate node processes
with the intended firewall/NAT topology, confirm peer authentication and
consensus sync, and test mining, restart/key persistence, malformed configs,
and old-peer rejection. Automated tests now include two independent node
processes syncing a locally mined block, relaying a signed PQ transparent
payment, and confirming it in the next block over pinned PQ transport. This
local process test is not evidence of public-network operation. This
transport itself does not change consensus. The shielded v5 profile is a
separate experimental consensus with a SHA-256 commitment/nullifier tree and
an unreviewed Binius64 proof relation. Its wallet/consensus/worker integration
has local two-node and GUI-handler tests, but no public network deployment,
independent cryptographic review, or mainnet readiness. Proof of work remains
RandomX. Do not replace the public testnet with this profile.
