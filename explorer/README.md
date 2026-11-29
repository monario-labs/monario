# Monario testnet explorer

The explorer shows the validated tip, up to 24 recent blocks from a public
snapshot, estimated network conditions, one node's unconfirmed mempool, a
browsable full indexed block history, and a paginated list of transparent
addresses. It is a testnet inspection tool; it is not production-ready and
holds no wallet or signing authority.

## Network estimates

The node computes these values from validated headers and cumulative chainwork,
not from peer claims or browser arithmetic:

- **Current difficulty** is the work of the tip header's validated target,
  reported as expected hashes per block.
- **Estimated hashrate** is the cumulative work of the last up-to-64 header
  intervals divided by their elapsed header time.
- **Average block interval** is elapsed header time divided by completed
  intervals in the same window.

No estimate is offered until at least two completed intervals exist. The window
starts at height 1 and is clamped to the node's retained history floor. Missing
or non-advancing timestamps and empty work deltas produce an explicit
`available: false` reason instead of a division or a fabricated number. The API
and UI label every value as an estimate. The browser validates the documented
schema and only formats the supplied values; it never derives hashrate,
difficulty or interval from block data.

## Mempool

The node's read-only `explorer-mempool` method returns at most 24 pending
transaction identifiers and encoded sizes, plus a total count and a truncated
flag. Every entry is labeled `status: "pending"` and `unconfirmed: true`, and
the response identifies itself as a local mempool view. Raw transaction bytes,
addresses, amounts, shielded ciphertexts and authorization data are never
returned.

The indexer copies this bounded view into SQLite at most every five seconds. If
the node is unavailable or its mempool is stale, the previous observation is
retained and the UI shows its age; views over two minutes old are marked stale.
The browser refreshes at most every 30 seconds and pauses polling while the tab
is hidden. Unconfirmed entries are never mixed into confirmed search or history
results.

## Indexed history and search

The index stores confirmed blocks atomically and serves confirmed lookups by
exact height, block hash, transaction ID or transparent testnet address.

`/api/blocks` pages the full indexed chain by height with exclusive keyset
cursors (`before` or `after`, at most 25 rows), not offsets. Each page returns
the indexed tip and cursors for older and newer pages. The client resets to the
latest page if the indexed tip changes between page requests, avoiding skipped
or duplicated rows across a reorg.

Address results show transparent amounts and counts:

- **Total transactions**: unique confirmed transactions touching the address.
- **Received transactions**: confirmed transactions with a transparent output
  owned by the address.
- **Sent transactions**: confirmed transactions spending at least one
  transparent output owned by the address.

Counts are unique per transaction. A transaction that both spends from and pays
back to the same address (change or a self-send) is counted once in each
direction, so received plus sent can exceed the total. Amount totals include
change and confirmed rewards that are still maturing. Shielded balances and
shielded metadata are excluded. During a reorg the indexer stops serving,
reverses detached movements and restores spend markers transactionally, then
resumes at the validated tip.

## Addresses view

The **Addresses** tab lists transparent addresses in ascending address order.
Each row shows the confirmed balance, total received and sent, and
total/received/sent unique confirmed transaction counts. Selecting an address
opens it in the existing search detail view. Shielded addresses, pending
balances and private payment details never appear because the index only
records transparent outputs and movements from confirmed blocks.

`/api/addresses` uses an exclusive address keyset cursor and a `limit` of at
most 50 rows (24 by default), so it never scans from an offset. The cursor is a
validated transparent testnet address; the query is ordered by the existing
`id` TEXT primary key. The client reloads the first page if the indexed tip
changes between page requests, which avoids duplicated or skipped rows during a
reorg.

SQLite never stores or sorts a balance. Each address row keeps `received` and
`sent` as exact decimal TEXT, and the displayed balance is computed on read as
Python arbitrary-precision `int(received) - int(sent)`. This stays exact far
beyond signed 64-bit, where SQLite INTEGER arithmetic would overflow. The
confirmed transaction counters are maintained atomically with each indexed
block append and detach. Existing `explorer-index.sqlite` files are upgraded
once by the writer: missing counter columns are added and backfilled from
confirmed movement rows, and nothing else is altered. No monetary value is cast,
no balance is derived in SQL, and no balance index is created; a `balance`
column left by an earlier revision is simply ignored, never read, written or
indexed.

## API

All endpoints are GET-only on the rate-limited Unix socket behind Nginx:

- `/api/search?q=TERM&offset=N&before=HEIGHT:POS` — confirmed lookup; the
  result shape is unchanged apart from the new address count fields.
- `/api/summary` — indexed tip, latest history page, bounded network estimate
  and bounded mempool view.
- `/api/blocks?before=HEIGHT` or `?after=HEIGHT`, with `limit=1..25` — keyset
  block history.
- `/api/addresses?after=ADDRESS`, with `limit=1..50` — confirmed transparent
  addresses in ascending address order; `after` must be a validated transparent
  testnet address.

Parameters, row counts and response sizes are bounded. Responses use
`Cache-Control: no-store`. The browser validates the schema again before
rendering. No endpoint accepts a method name or forwards arbitrary RPC.
Secrets, local paths, identity material and node credentials never enter the
database, API or browser output.

## Data source

Provision a dedicated node identity and database using the verified testnet
release, with the matching manifest and height-zero root. Pin the public key of
the seed from the verified signed peer list. Set the identity's peer-list
`listen` value to `off`. Use `monario-node run --enable-network` with the
usual identity arguments and the following additional options.

```sh
--enable-rpc --rpc-bind 127.0.0.1:9100 --rpc-token-file explorer.token
```

Generate a distinct 32-byte credential encoded as lowercase hexadecimal and
store it under the replica's identity directory with mode 0600. Keep the
credential, password frame, binary and identity directory outside the web root.
The replica needs outbound peer connectivity. It has no mining or wallet flags.

Use a node that supports the `block-transactions`, `explorer-stats` and
`explorer-mempool` management methods. The Compose replica runs the node and
publisher in the same private network namespace. To run the publisher separately
during a check, use the replica's network namespace and set the profile from the
verified release.

```sh
python3 -B publish.py --port 9100 --profile "$MONARIO_TESTNET_PROFILE" \
  --token-file "$REPLICA_IDENTITY/explorer.token" \
  --output "$EXPLORER_SNAPSHOT_DIR/snapshot.json"
```

Each run confirms the profile and reads the tip again after walking the recent
chain. A changing tip or an unavailable replica leaves the last snapshot intact.
The UI shows its age and marks snapshots over two minutes old.

## Serving

Use `compose.yaml` in a dedicated Monario Coolify resource. Set the
`MONARIO_EXPLORER_ROOT`, `MONARIO_EXPLORER_UID` and `MONARIO_EXPLORER_GID`
values for the host staging directory and its unprivileged owner. Put the
static assets in `public/`, the validated node database and manifest in
`private/identity/`, and the verified executable, identity-create receipt,
and private stdin frame in `private/` as `monario-node`, `receipt.json`, and
`credential.frame`. The replica writes to `snapshots/`. Nginx only mounts
`public/`, `snapshots/` and `nginx.conf`, all read-only.
Verify that loopback port 18755 is free, then use it as the upstream for
`explorer.monario.org` in the existing host Caddy once DNS is set. Keep the node
RPC loopback only and out of Caddy.

The replica writes a separate SQLite search index and rebuilds it from the
validated branch. Each indexed block commits atomically. Reorgs reverse
detached spends and address totals before search is available again. Nginx
exposes rate-limited read-only query endpoints on `/api/search`,
`/api/summary`, `/api/blocks` and `/api/addresses`. A Unix socket shared with
Nginx carries lookup requests to the backend.

## Mainnet reuse

The explorer design and data model are intended to be reused for mainnet, but
this deployed instance is deliberately testnet-pinned: its snapshot network,
address prefixes, backend validation and chain profile all expect testnet. Do
not point this service or its index database at mainnet. Before a mainnet
explorer is deployed, give it an isolated node identity and index database, and
make the network name, chain profile and transparent/shielded address prefixes
an explicit validated deployment profile. Use the agreed mainnet prefixes
(`mont1` and `monz1`) only in that mainnet profile. This keeps the same explorer
codebase reusable without mixing testnet and mainnet records or weakening
address validation.

## Offline checks

The tests never start a node, miner, peer connection, container or deployment:

```sh
cargo test -p monario-node --lib rpc::tests
python -m unittest discover -s explorer/tests -p "test_*.py" -v
node --test explorer/tests/validation.test.mjs
```
