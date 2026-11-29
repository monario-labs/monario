# Node runtime and bounded P2P synchronization

`monario-node` provides an explicitly driven runtime and opt-in TCP driver.
`Node::new` consumes an existing `DurableChain<V6Verifier>`, local resource limits
and mempool policy. It opens no sockets, starts no threads, creates no genesis
and performs no mining. Its verifier type is fixed; a permissive test backend
cannot be supplied through this API. Consensus Config and Root remain explicitly
provisioned by the caller, not selected from peer messages.

The explicitly called [offline work interface](offline-mining.md) prepares bounded
fee-selected jobs and submits an externally supplied nonce through normal durable
validation. It starts no worker or transport and never searches a nonce.

## Operation and activation

One owner thread controls durable state, peers, mempool and verification. RandomX
VMs stay on that thread. `receive` consumes at most 65,536 bytes and returns the
consumed count; the transport must retain remaining bytes. Each peer holds at most
one decoded frame. Each `tick` handles at most eight control frames and one
proof-bearing/large-body job, including historical serving. Requested blocks have
priority over transaction gossip. There is no unbounded job queue.

`source()` is read-only. Local transaction submission fully checks mempool admission
before [bounded best-effort catch-up](transaction-relay.md) on subsequent maintenance
ticks. Ready peers advertising the same validated tip receive the current pool in
dependency order, with paced sends and retry under queue pressure. Block imports
use ordinary canonical decoding, RandomX, ASERT, signatures/proofs, full miner coinbase claims
and atomic durable commits. Best-chain changes
revalidate the mempool and resurrect eligible disconnected transactions. Peer
heights never establish validity or chainwork. The local undo/reorg window
(`retained_blocks`) bounds how deep a reorg may go; it no longer blocks new
blocks, and an over-deep fork is refused locally with `ReorgTooDeep` rather than
silently pruning undo data or blaming a valid remote chain.

[Orphan recovery](orphan-transactions.md) can retain missing-input peer payloads
outside the validated mempool under fixed byte/count/session/lifetime bounds.
Retries share the ordinary heavy-job slot and global/originating-peer verification
budgets; every candidate is fully checked against current state before admission.

[Verified-payload recognition](verified-payloads.md) drops exact current-pool
replays without spending proof slots or adding orphan entries. Fingerprint work
shares a separate bounded global byte allowance; ingress limits and block priority
remain in force. IDs alone never authorize changed transaction bytes.

`shutdown` clears peer state and checkpoints SQLite between jobs. Restart rebuilds
the durable chain; sessions and mempool are ephemeral. Wallet keys/files are not
loaded here. No on-disk peer validation receipt grants block/transaction acceptance.

`TcpDriver::new(TcpConfig)` validates configuration without networking. **Calling
`run` explicitly activates sockets.** Tests never call that path with a running
flag. An already-set stop flag shuts down before bind/connect. The driver uses
nonblocking TCP, mandatory [encrypted transport](encrypted-transport.md), fixed
64 KiB decrypted input buffers and partial-write accounting.
WouldBlock/Interrupted preserve bytes; EOF and connection errors close the peer.
Each iteration accepts at most four connections and attempts one numeric static
address with a 200 ms dial timeout. Failed or protocol-violating endpoints get a
per-IP exponential retry delay of 10 s, 20 s, 40 s, 80 s, 160 s, 320 s, then
600 s; the history is cleared only after the application handshake completes. The
in-memory table is bounded to 1,024 IPs and is never persisted, consulted for
discovery or used to promote a candidate. Outbound slots are reserved; incoming
connections are capped at two per IP and a backed-off IP is refused at accept.
Peers supply no dial targets, DNS names or addresses. The [node CLI](node-cli.md)
provides offline administration and explicit activation; discovery, daemonization
and RPC remain absent.
The [persistent identity/configuration owner](persistent-peers.md) supplies validated
static peers and retains its encrypted database lock throughout a driver lifetime.

## Synchronization

Hello exchanges the exact consensus-profile hash, per-connection random nonce,
tip and height; Ack completes negotiation. Profile/flags/version mismatches,
self-connection nonces, repeated negotiation and invalid sequencing close the
session. Nonces are not identity authentication or Sybil resistance.

One global download session requests a locator/inventory, then one block at a
time. Locators contain at most 32 hashes and end at the provisioned root. The
server finds the first locator on its validated best chain using indexed ancestry
and returns at most 128 successors. Reply anchors must occur in the sent locator.
Counts, duplicate IDs, parent relationships and requested IDs are checked. Bodies
then undergo full consensus validation. There is no orphan-body cache, header-only
fork choice, unsolicited block acceptance or peer-trusted checkpoint import.

Locally configured outbound sessions receive scheduling preference. Periodic probes
repair missed tip notifications. Sessions yield between requests after 120 seconds;
outstanding requests have 30-second deadlines. Empty/NotFound replies give that
peer a 30-second sync cooldown. Handshakes expire after ten seconds, incomplete
frames and queued output after 30 seconds, idle peers after 120 seconds. Ping after
30 seconds requires a matching Pong nonce and is NEVER an archival service proof.

Deadlines use trusted monotonic time, checked between synchronous jobs; they do
not preempt native hashing/proof verification. Consensus receives separate trusted
Unix time. Peer timestamps replace neither clock. Slow-host/link behavior still
requires qualification.

## Bounds and flow control

The caller explicitly chooses Limits, subject to these hard bounds:

| Resource | Bound |
|---|---:|
| Connected peers | 1..32 |
| Receive payload budget | 2*(profile block bytes + 32) + 65,536 minimum; 64 MiB maximum |
| Queued output budget | profile block bytes + 65,536 minimum; 64 MiB maximum |
| Frames per peer per ten seconds | 8..1,024 |
| Bytes per peer per ten seconds | profile block bytes + 48 minimum; 64 MiB maximum |
| Global queued block/transaction upload per ten seconds | same configured byte budget |
| Transaction checks per ten seconds | 1..1,024 globally, divided into per-peer shares |
| Outbound frames per peer | 32 |
| Unverified orphan quarantine (additional to receive/send buffers) | 64 entries / 1 MiB, two per peer, absolute 60-second lifetime |
| Runtime mempool | at most 1,024 transactions / 8 MiB, plus existing input/effect limits |

Fixed headers, message phase and kind-specific lengths are checked BEFORE payload
allocation. Unsolicited block/inventory responses are rejected before allocation.
Transaction buffers leave room for a requested block. Rate exhaustion pauses reads
until the next window, preserving stream position. Requested bodies are prioritized
over queued gossip. Upload budget checks precede historical disk reads/hashing.
Serving authenticates all canonical bytes against the archive summary derived in
full validation, so replacing a local checksum alone cannot authorize changed
historical transaction authorizations, including after trusted checkpoint restore.
Storage faults stop the runtime.

These budgets exclude allocator overhead, fixed transport buffers, OS socket
buffers, bounded working copies, ledger state and the RandomX cache. They do not
establish a 1 GB full-node guarantee or a global transaction-rate claim. Timing,
bandwidth and CPU policies need benchmarking before production.

## Draft wire protocol, version 2

This undeployed protocol is Monario-specific. Integers are little-endian; hashes
and nonces are raw bytes. A frame header is exactly 16 bytes: magic[4], kind u8,
flags u8 (0), version u16 (2), payload length u32, checksum[4]. Magic is the first
four bytes of SHA256d(`Monario/p2p-magic/v1\0 || profile`). Checksum is the first
four bytes of SHA256d(`Monario/p2p-frame/v1\0 || magic || kind || length_u32 || payload`).

| Kind | Payload |
|---|---|
| 1 Hello | profile[32], nonce[16], tip[32], height u64: exactly 88 bytes |
| 2 Ack | empty |
| 3 GetBlocks | count u8, 1..32 locator hashes |
| 4 Inventory | anchor[32], count u16, 0..128 successor hashes |
| 5 GetBlock | block ID[32] |
| 6 Block | requested ID[32], canonical block bytes (profile cap, at most 5,000,000) |
| 7 Transaction | canonical bytes (profile cap, at most 2,000,000) |
| 8 Tip | block ID[32], announcement only |
| 9 Ping / 10 Pong | nonce[8] |
| 11 NotFound | requested block ID[32] |
| 12 GetTransaction | request token[16], parent effects ID[32] |
| 13 ParentTransaction | matching token[16], ID[32], canonical parent bytes (transaction cap) |
| 14 TransactionNotFound | matching token[16], ID[32] |
| 15 Candidates | count u8 (1..16), then address_len u8 (1..64), numeric IP:port text, public_key[32]; at most 1,553 bytes. Untrusted and never dialed. |

Version 1 application frames are rejected without fallback. See
[parent fetching](parent-fetching.md) for request correlation, ancestry bounds,
serving quotas, shared verification budgets and reorg/crash behavior.

Counts must match exact payloads. Trailing bytes, unknown kinds/versions and nonzero
flags fail closed. Checksums detect corruption, **not malicious forgery**. Handshake
does not authenticate identity or grant wallet, administrator, collateral-node or
consensus privilege. All peers remain untrusted.

TCP uses profile-bound Noise XX with pinned outbound identities and no plaintext
fallback. IPs, relay timing and peer relationships are not hidden. Tor integration,
automatic dialing, DNS seeds, broader eclipse defenses and independent
interoperability review remain separate work. A bounded one-hop candidate exchange
advertises only already-pinned peers; received candidates are untrusted, never
persisted as trust and never dialed. See [peer discovery](peer-discovery.md).
Inner frame checksums remain corruption checks inside the encrypted stream.
Static peers/nonces do not guarantee Sybil resistance or liveness under partition.

## Verification and remaining release work

Memory-only tests cover fragmented streams, checksums/flags, oversized and
unsolicited messages before allocation, profile/phase checks, quotas/backpressure,
absolute timeouts, malformed inventories, invalid requested blocks and session
yielding. Mock Read/Write tests exercise partial writes and WouldBlock. Two
simulated nodes exchange real fixed-nonce validated blocks/transactions, switch to
a heavier fork, reconcile mempools and reopen storage. Child processes exit after
partial handshake input or a committed block; recovery preserves chain state and
discards peer state. Historical serving has a forged-local-checksum corruption
test; locator tests cross 128-block batch boundaries. Candidate tests cover strict
wire parsing, one-hop advertisement to a ready peer, bounded deduplication,
self/pinned filtering and protocol rejection of invalid keys/addresses; they also
prove a candidate creates no peer and no dial target.

No test binds a socket, connects, generates genesis or searches a nonce. Actual TCP
operation and production-scale liveness have NOT been exercised. Operational
CLI/config loading, automatic dialing/discovery, traffic-analysis protection,
independent review
and multi-platform/load qualification remain required before production release.
The explicit read-only RPC, CPU miner and offline [body pruning](pruning.md)
commands exist, but they are unaudited.
