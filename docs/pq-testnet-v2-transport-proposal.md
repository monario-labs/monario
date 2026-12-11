# PQ testnet-v2 transport: implementation status and activation gates

**Status: opt-in PQ-only node transport prototype; not production activated.**
With the non-default `pq-testnet` feature and explicit `--pq-config`, the node
driver can use a TLS 1.3 X25519MLKEM768 channel and exporter-bound ML-DSA-65
identity proofs. It provisions/persists an independent ML-DSA-65 peer identity
in the encrypted node identity store and uses strict out-of-band peer pins. The
default binary and default node path remain Noise/X25519. This prototype does
not change consensus, create a genesis, or make the current network
post-quantum secure. A transport migration cannot protect transparent spend
signatures or the current shielded protocol.

## Goal and boundary

Give a future isolated testnet transport hybrid post-quantum/classical session
key establishment, post-quantum peer identity proofs, profile binding, and a
hard no-downgrade rule. Keep transaction consensus and wallet formats unchanged
for this transport experiment. The separate consensus migration must define new
transparent spend authorization and a reviewed replacement private pool before
any claim of whole-chain post-quantum security.

The current P2P transport is profile-bound Noise XX with X25519 and persistent
outbound X25519 pins. It authenticates a configured outbound destination but
does not make an unpinned inbound public peer an authorized operator. The new
transport must preserve that trust distinction: an inbound peer can prove
possession of a post-quantum key while still receiving only ordinary,
quota-limited peer privileges.

## Candidate cryptographic profile

- TLS 1.3 only; disable 0-RTT and session resumption in the first test profile.
- `X25519MLKEM768` hybrid key agreement as specified in [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html).
- ML-DSA-65 (FIPS 204) as the initial testnet peer-identity signature candidate.
  The current prototype uses RustCrypto `ml-dsa` 0.1.3, which is not
  independently audited. This is a test dependency, not a production selection.
- Existing Monario application P2P frames remain behind a new, explicit
  transport version. The TLS layer is not wire-compatible with Noise.

The IETF hybrid TLS framework (RFC 9954) explicitly does not define
post-quantum authentication. The current IETF draft for using ML-DSA in TLS 1.3
is still a draft, while [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)
defines ML-DSA identifiers for X.509. Before production, prefer standardized
TLS ML-DSA authentication if it is finalized and supported by a reviewed TLS
provider. Until then, the prototype's post-handshake exporter-bound proof is
experimental protocol code and requires independent review. Do not claim the
classical certificate in the prototype is post-quantum authenticated.

## Version and downgrade rules

Keep the consensus validation profile distinct from the transport profile. The
consensus profile identifies block and transaction rules; the transport
profile identifies the required secure-channel and peer-authentication rules.
For a draft profile, compute a transport ID as:

```text
SHA-256(
  "Monario/p2p-transport-profile/v2\0" ||
  consensus_profile[32] ||
  tls_version_identifier ||
  hybrid_group_identifier ||
  peer_authentication_identifier ||
  application_wire_version
)
```

The final specification must define each identifier's exact bytes, order,
length, and hash test vector before implementation. A peer configuration and
operator checkpoint must pin both the consensus profile and transport ID.

The PQ transport runs on its own explicit listener/port and protocol identity.
It has no version negotiation with Noise and no fallback path: a missing,
unsupported, altered, or mismatched PQ profile closes the connection. Legacy
Noise peers are not silently admitted to a PQ-only listener. This avoids turning
algorithm support into an attacker-controlled downgrade choice. Rollout uses a
separate testnet profile and separately provisioned node identities; it does
not mutate existing peer pins or identity files in place.

## Peer identity and authentication

Each operator provisions a fresh ML-DSA-65 transport identity independently of
wallet spending keys and the old X25519 transport secret. Its 32-byte peer ID
is `SHA-256("Monario/p2p-peer-id/v2\0" || canonical_ML-DSA_public_key)`. The
profile must pin the key encoding and reject malformed or non-canonical keys.
Private key generation, backup, restore, rotation, and erasure formats are not
selected by this proposal.

The isolated prototype in `tools/pq-prototype/src/transport.rs` implements a
versioned, bounded identity exchange after TLS and before it returns an
application stream. Its current framing is experimental; it is not yet the
finalized consensus/network wire specification. The flow is:

1. Client and server exchange bounded, canonical identity announcements. Each
contains the protocol version, sender role, peer ID, and 1,952-byte ML-DSA-65
public key. The peer ID must equal the domain-separated hash of that exact
canonical key encoding.
2. Both sides validate the key encoding and apply any configured pin. They
construct the same ordered transcript with client/server identity, consensus
profile, transport ID, and a 32-byte TLS exporter obtained with one fixed label
and a context containing both profiles.
3. Each side sends an ML-DSA-65 proof over a fixed domain separator and that
complete transcript. Distinct role tags prevent reflection; the exporter
prevents cross-session replay and binds the proof to this TLS session.
4. Both sides verify the proof and trust policy before advancing the P2P state
machine. Any parse, profile, key, role, signature, or pin mismatch closes the
session. No identity is learned from a failed session.

Configured outbound peers must match an independently provisioned ML-DSA key
pin exactly. Public inbound peers may present a self-asserted key, prove
possession, and be assigned its derived peer ID; this proves continuity of that
key for the session, not operator authorization, uniqueness, or Sybil
resistance. They receive no administrative, wallet, mining-pool, collateral,
finality, or consensus privileges. Existing peer quotas and chain-data
validation still apply.

The prototype sends fixed-size ML-DSA-65 signatures (3,309 bytes) through TLS
and uses 1,952-byte public keys. It pins configured outbound peers; inbound
`Any` policy verifies key possession but does not authorize the operator. The
framing remains an experiment, not a finalized wire format or certificate
strategy.

## Resource and failure policy

The final design must specify maximum ClientHello/server-flight sizes, auth
message length, per-IP pending handshakes, total in-flight handshake memory,
CPU/signature-verification budgets, and absolute handshake deadlines. Reject
lengths before allocation; do not let an untrusted peer select KDF costs,
signature parameters, or larger buffers. Authentication must finish before
expensive chain synchronization or application work is scheduled. Authentication
or transport errors close the connection, release reservations, and use bounded
retry/backoff without trying Noise or another suite on the same peer attempt.

## Prototype evidence and remaining tests

`tools/pq-prototype/src/transport.rs` provides a callable, blocking TCP TLS
transport prototype. Its tests check the negotiated group and ALPN, exchange
versioned ML-DSA-65 identity announcements and exporter-bound signatures,
derive peer IDs, and withhold the application Hello until both sides
authenticate. The node crate's opt-in implementation stores the identity and
certificate persistently, parses bounded profile-bound pinned peer
configuration, and runs application P2P frames through the PQ-only driver
with no Noise fallback. Focused tests cover config tampering/profile mismatch,
identity receipts, persistence, handshake authentication, and no-network
shutdown.

Separate-process interoperability has now been exercised at two levels. The
transport test `pq_tls_authenticates_between_independent_processes` starts a
child server process and checks a pinned authenticated PING/PONG exchange. The
node integration test
`pq_testnet_two_node_processes_relay_a_payment_over_pinned_transport` starts
two independent node processes and checks payment relay over the pinned PQ
transport. Both are automated tests, not a public network activation. On
11 December 2026, the GitHub Actions run for commit
`e2d0938e3b7cccd30ed772cb8a5568e08c58c289` passed the isolated PQ, wallet,
node, transport, and mining tests and built/uploaded Linux and Windows
experimental bundles. At the time of this update, the Intel macOS bundle job
is still running and Apple Silicon was cancelled. The implementation still
needs finalized wire-format review, fuzzing, resource-exhaustion testing,
independent cryptographic review, and broader operator testing before
activation.

Before a transport-v2 testnet is enabled, add and pass at least:

- Wrong consensus profile, transport ID, peer key, role, and network identity.
- Modified, truncated, duplicated, reflected, and replayed auth messages.
- Classical-only peer, old Noise peer, TLS 1.2 peer, and any alternate group:
  all must fail closed without fallback.
- Authentication-before-Hello enforcement, interrupted/partial I/O, timeout,
  bounded memory under many unauthenticated connects, and resource-release tests.
- Reconnects, key rotation, persistent pin updates, process restart, multi-OS
  behavior, fuzzing, interoperability, and independent cryptographic review.
- Measurements for handshake CPU, latency, bytes, and signature verification
  under realistic loss and concurrency. The previous primitive microbenchmarks
  are not transport performance results.

## Activation gate

This proposal is not activation authorization. First publish the exact wire and
identity specs with test vectors; select a TLS provider that supports the
required hybrid group and reviewed peer authentication; implement in an isolated
testnet-only profile; then run multi-node, multi-process, adversarial and
independent-review gates. Only a separately reviewed consensus specification
can migrate transparent and shielded transaction rules. Until all consensus
areas migrate, describe Monario as partially PQ-experimenting, never
post-quantum secure.

## Standards references

- [RFC 10024: PQ/T hybrid key agreement for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)
- [RFC 9954: Hybrid key exchange in TLS 1.3](https://www.rfc-editor.org/rfc/rfc9954.html)
- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [RFC 9881: ML-DSA identifiers for X.509](https://www.rfc-editor.org/rfc/rfc9881.html)
- [IETF draft: Use of ML-DSA in TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/)
