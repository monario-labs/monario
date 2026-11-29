# Encrypted P2P transport

The TCP driver always wraps its socket in `SecureConnection`. There is no
plaintext negotiation or downgrade. The inner P2P v1 protocol is unchanged,
including Hello/Ack, consensus validation and resource quotas. Tests use memory
streams only; no listener, connection, genesis or mining operation was launched.

## Protocol and authentication

The fixed protocol is `Noise_XX_25519_ChaChaPoly_SHA256`, implemented by pinned
Snow 0.10.0, using its RustCrypto resolver and operating-system entropy. The
Noise prologue is exactly `Monario/encrypted-p2p/v1\0 || consensus_profile[32]`.
There is no algorithm negotiation, handshake payload, early application data,
session resumption or persisted traffic key. See the [Noise specification](https://noiseprotocol.org/noise.html)
and [Snow API](https://docs.rs/snow/0.10.0/snow/struct.Builder.html).

Each peer has a separate X25519 static transport identity. `Identity::generate`
uses a CSPRNG; `Identity::from_secret` accepts a `Zeroizing<[u8;32]>` supplied by
the operator. Wallet secrets must never serve as transport identities. The type
has no Debug, Clone or secret-export implementation. Protect and erase any source
copies. [Persistent peer storage](persistent-peers.md) encrypts a transport identity
and trusted configuration, retains single-owner locking and rejects rollback against
an independently preserved checkpoint. Wallet files are not loaded. Secure provisioning,
backups and intentional identity rotation remain operator work.
Generating a new identity changes its public pin and requires trusted redistribution.

Every outbound `PeerTarget` contains a numeric socket address and an externally
trusted 32-byte public key. XX must prove possession of that key before the
initiator sends its third handshake message or any application data. Never learn
or replace a pin from an unauthenticated peer, failed connection or advertisement.
Key mismatches close the connection without automatic retry under a new identity.
The driver's bounded retry may reconnect using the original configured pin.

Inbound public peers prove possession of their presented static key, but are not
an authorization allowlist. They receive no wallet, administrative, collateral or
consensus privileges. An outbound initiator using a correct trusted pin authenticates
its destination; anonymous inbound identities alone do not establish operator trust
or prevent Sybil attacks. Self identities and all noncontributory X25519 public inputs
are rejected. Ordinary node validation still treats every peer's chain data as untrusted.

## Record encoding and limits

Every Noise message has a two-byte little-endian length prefix. XX messages must
contain exactly 32, 96 and 64 bytes in that order. Application records contain
1..16,384 plaintext bytes and a 16-byte authentication tag; ciphertext length is
17..16,400. Empty application records are forbidden. Prefixes are visible and
bounded before reading a body; altering a prefix cannot produce accepted modified
plaintext. Noise authenticates each record under separate directional keys and
implicit monotonically increasing nonces. Tampering, replay, reordering and
reflection fail closed. Peers must use the same strict ordered stream protocol.

Large inner frames are split across records. Neither a partial read nor a partial
write drops or repeats plaintext. The Node send queue is consumed only after an
encrypted copy is retained in a bounded output buffer. Incoming data can still be
read while a previously established session's outgoing socket is blocked.
Nothing reaches the Node decoder before the Noise handshake and pin check finish.

The whole handshake has a ten-second absolute deadline, including flushing its
final message. A partially received record and a pending outgoing record each
have a ten-second absolute deadline. Progress does not extend deadlines. A
backwards monotonic clock is terminal. Sessions close after 24 hours or before
encrypting/decrypting record number 1,048,576 in either direction (nonces start at
zero). Reconnect with fresh ephemeral keys instead of resetting a nonce. No rekey
coordination or resume protocol is implied.

Per connection, transport byte buffers contain at most 65,536 decrypted inner
bytes, 16,384 record plaintext bytes, 16,400 ciphertext input bytes and 16,402
pending output bytes (114,722 bytes total), plus small headers and Noise state.
These fixed transport buffers are additional to the Node's separately enforced
global frame/queue budgets. Driver connection counts bound aggregate transport
memory. No peer-controlled length can allocate a transport buffer.

Any I/O, authentication, framing, deadline, clock or Node error permanently closes
the cryptographic state. The driver disconnects that peer and releases Node queues;
custom callers must likewise disconnect after `poll` returns an error. Restart
creates fresh handshakes; old-session ciphertext cannot be resumed or replayed.
Identity ownership, plaintext record buffers and closed/dropped connection buffers are
wiped where controlled here. Snow's internal key copies and compiler/OS memory
copies do not carry a complete memory-erasure guarantee.

## Verification and limits

Memory-only tests exercise fragmented bidirectional I/O, WouldBlock/Interrupted,
record-size bounds, tampering, replay, reordering, reflection, fresh-session replay,
wrong pins/profiles, corrupted handshake tags, low-order inputs, plaintext downgrade,
truncation/EOF, absolute deadlines, clock rollback and both nonce limits. A direct
Snow endpoint interoperates without the Monario wrapper on the remote side; this
is not an independent cryptographic implementation or audit. Two encrypted Node
instances synchronize real fixed-nonce validated blocks, follow a heavier fork,
and reopen durable state without recovering a peer session.

Encryption hides P2P content from passive observers; it does not hide socket IPs,
message lengths, timing, node availability or peer relationships. A transport
identity is linkable to its operator's connections. Discovery, Tor support, live
TCP integration tests, fuzzing, independent protocol/cryptographic review and
production load/multi-platform qualification remain release work. This change
does not establish production readiness or change monetary/consensus parameters.

Validation: the full private release suite passed 169 unit/integration tests and
two type-safety rejection checks, with two existing fixture generators ignored.
The final scanned node executable passed all 23 tests again after normal-drop
buffer wiping was added. All 167 final release artifacts passed the local
UTF-8/UTF-16 path scan. Workspace Clippy, formatting and 156 pinned RandomX source
integrity checks also passed. Build caches and logs are local development data;
only the scanned artifacts are distribution candidates.
