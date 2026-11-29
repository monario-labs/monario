# Pool operations runbook

Scope: `monario-node pool-server`, `pool-status`, `pool-payout`, `pool-verify` and
`pool-pay`, plus the wallet's existing `plan-payment` / `construct` / `submit`
flow. Everything except the pool listener is offline. There is no deployment
automation, dashboard, abuse handling or audit, and the node never holds a payout
key.

## Roles

- **Node operator** runs the validated chain and the pool server, and keeps the
  share ledger.
- **Miner** uses the wallet's Custom pool page or runs `monario-node mine --pool-mode custom`.
- **Payout signer** runs a wallet holding transparent funds; only this wallet can
  sign.

## 1. Prerequisites

- Release binaries built from this tree.
- An existing, fully validated chain database and identity directory. The node
  never creates genesis.
- A chain manifest (`NAME.json`) with the exact consensus profile.
- A pool listen address reachable by miners. The pool protocol is a Noise-pinned
  TCP protocol, not Stratum V2.

## 2. Pool manifest

Place `pool.json` inside the identity directory (basename only, no paths):

```json
{
  "version": 1,
  "listen": "0.0.0.0:19444",
  "network": "main",
  "payout_address": "TRANSPARENT_POOL_ADDRESS",
  "ledger": "pool.sqlite",
  "poll_ms": 1000,
  "timestamp_seconds": 60,
  "units_per_share": 1,
  "units_per_block_candidate": 4,
  "clients": [
    {
      "client": "00112233445566778899aabbccddeeff",
      "token_file": "alice.token",
      "payout_address": "TRANSPARENT_MINER_ADDRESS",
      "prefix": "000000000000000000000000000000000000000000000000",
      "start": 0,
      "end": 4294967295,
      "share_target": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    }
  ]
}
```

Rules that fail closed: unknown fields, duplicate client IDs, overlapping
same-prefix ranges, non-`.token`/non-`.sqlite` names, shielded addresses, zero
units, and a ledger bound to another pool identity. `share_target` must be at
least as easy as the current block target or the client's assignment cannot be
built.

## 3. Client tokens

Each client needs a `NAME.token` file containing exactly 64 lowercase hex
characters plus an optional trailing newline. On Unix it must not be
group/other-readable. Tokens are never accepted from arguments or the
environment and are never printed.

Give the miner the endpoint and a `monp1:POOL_KEY:CLIENT_ID:TOKEN` credential
through a trusted private channel. Use the pool's published 64-character Noise
public key, the client's 32-character ID from the manifest, and the 64-character
secret from its token file. Use lowercase hexadecimal for all three fields.
The miner pastes the credential into the wallet, or sends it as the second
protected stdin frame with `--pool-credential-stdin`. For legacy custom CLI
clients, a private token file and the separate public selectors still work.

## 4. Preflight

```sh
monario-node pool-status --directory DIR --profile PROFILE_HEX \
  --public-key NODE_PUBLIC_KEY --revision N --password-stdin \
  --pool-config pool.json
```

This validates every token file, opens the ledger read-only, checks the pool
identity and reports credited, settled and available units, plus credits held by
clients no longer in the manifest. It binds no socket.

## 5. Start and stop

```sh
monario-node pool-server --directory DIR --profile PROFILE_HEX \
  --public-key NODE_PUBLIC_KEY --revision N --password-stdin \
  --manifest chain.json --pool-config pool.json \
  [--enable-network] [--stop-file pool.stop]
```

- The startup receipt prints `pool_public_key`. Miners pin that key; a restarted
  server keeps it because it is derived from the node identity.
- Without `--enable-network` the pool serves shares but does not sync P2P.
- `--stop-file` is observed at most every 250 ms. The file must already exist as
  a regular non-symlink inside the directory; the node never creates it.
- An unchanged job keeps each miner's assignment and checker. When a lease expires
  the server rotates the assignment and resends it without rebuilding the checker;
  miners may restart their partitions at that point. The nonce cursor continues
  only between shares on the same assignment.

## 6. Settlement cycle

Units are share accounting, not coins. The operator decides the pot from block
rewards actually received in the period.

```sh
# 1. Record an exact proportional payout. Periods can settle once.
monario-node pool-payout ... --pool-config pool.json --pool-period 7 --pool-pot ATOMS > payout-7.json

# 2. Keep the receipt inside the directory and verify it against the ledger.
monario-node pool-verify ... --pool-config pool.json --receipt payout-7.json

# 3. Emit unsigned payment requests, at most 32 recipients each.
monario-node pool-pay ... --pool-config pool.json --receipt payout-7.json \
  --manifest chain.json --pool-fee-atoms N --pool-expiry-blocks 20 \
  --pool-batch-prefix payout-7

# 4. For each emitted file, in the payout wallet, either execute the reviewed
#    batch in one invocation:
monario-wallet payout-execute ... --request payout-7-0.json --max-fee-atoms N \
  --node-directory DIR --submission-inbox NAME --node-public-key HEX

#    or keep the manual three-step flow:
monario-wallet plan-payment ... --request payout-7-0.json --max-fee-atoms N
monario-wallet construct ...
monario-wallet submit ...
```

- Requests are bound to the tip at generation time. After a new block or a reorg,
  regenerate; `plan-payment` rejects a stale `validated_tip`.
- Each batch is a separate transaction with its own fee. Total cost is
  `atoms + fee x batches`.
- Requests are created with `create_new`; existing files are never overwritten.
- `payout-execute` handles exactly one reviewed batch. It plans, signs and
  publishes in one authenticated process, prints no signed bytes, does not
  broadcast, estimate or raise fees, loop over files, or release claims on
  failure. Signed bytes stay in the wallet reservation, so `submit`/
  `submission-status` can retry without re-signing. Confirmation and reorg
  tracking remain the existing `transaction-status` flow.

## 7. Failure handling

| Symptom | Meaning | Action |
|---|---|---|
| `storage unavailable or invalid` on the ledger | corrupt file, or a version-1 ledger | keep the file for inspection; v1 is refused, never migrated. v2 stays readable and migrates atomically to v3 on a writable verified open |
| block candidate stays unresolved | the node has not yet shown the exact block, parent and height | leave it pending; reconciliation reruns on startup and about every 30 seconds, and a retry never credits by itself |
| `invalid or incompatible configuration` from `pool-verify` | receipt does not match the recorded settlement | do not pay; regenerate the receipt from the ledger period |
| `plan-payment` rejects the request | tip moved or expiry passed | rerun `pool-pay` against the current tip |
| payout command fails on the period | period already settled | use the next period number |
| `pool-status` shows unconfigured units | client removed from the manifest | restore the entry or settle those units explicitly |

Partial batch sets are possible if a write fails: the files that exist are
valid, and the receipt lists only what was written.

## 8. Security limits

- Not audited. Do not treat any part of this as production-ready.
- The node holds no payout key and signs nothing; receipts are ledger-bound, not
  signed and not third-party proof of payment.
- Units are not atoms: settlement converts an operator-declared pot, it does not
  discover revenue.
- Fees are never estimated or raised automatically.
- No dashboard, abuse handling, credential rotation or deployment automation.

## 9. Monitoring

Run `pool-status` while the server is live: it opens the ledger read-only, so it
cannot block or mutate the server. Watch for unconfigured units, growing
available balances, and a `pool_public_key` that no longer matches what miners
pin. Block candidates are reconciled on startup and about every 30 seconds while
unresolved; a candidate that stays pending means its exact block, parent and
height have not matched yet. Exhausted credit capacity refuses a candidate before
submission, so it shows up as a refused share rather than a submitted block.
