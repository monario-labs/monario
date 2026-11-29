# Scan page transport

This is the bounded transport used by a wallet to bootstrap a **local validated
chain** from a node. It is not a light client and does not turn the node into a
wallet API. The wallet still validates and durably commits every block locally.

## Node activation

```text
monario-node run ... \
  --enable-scan \
  --scan-bind 127.0.0.1:19445 \
  --scan-token-file scan.token
```

- `--enable-scan` is required; without it `--scan-bind`, `--scan-token-file` and
  `--scan-allow-remote` are rejected.
- The bind must be a numeric `IP:port` with a nonzero port. Unspecified and
  multicast addresses are rejected.
- Loopback is the default policy. A non-loopback bind requires
  `--scan-allow-remote`.
- The token file follows the RPC rules: exactly 64 lowercase hex characters,
  optional single newline, regular single-link file, no group/other permissions
  on Unix.
- A pre-stopped process does not bind the listener. The listener is polled in the
  node loop and shares its stop-file/signal lifecycle.
- The startup receipt includes `scan_public_key`: the node's derived,
  domain-separated scan transport key. Derivation is deterministic, so the value
  survives restarts without storing a second secret; it is not the node identity
  and cannot be used as one.

Every accepted connection runs inside the mandatory Noise session
(`Noise_XX_25519_ChaChaPoly_SHA256`, prologue
`Monario/scan-transport/v1\0 || consensus_profile[32]`). There is no plaintext
mode or downgrade. The 32-byte token remains an application-level second factor;
page data and token bytes are encrypted and authenticated. A client pinning
`scan_public_key` authenticates the server, and the server proves possession of
its key before any request is served.

## Protocol

One encrypted connection carries:

1. exactly 32 token bytes, compared in constant time;
2. one or more 10-byte requests: `start_height u64 LE || max_blocks u16 LE`;
3. one response per request: `status u8 || length u32 LE || page bytes`.

`status` is `0` (page), `1` (at tip) or `2` (generic unavailable). A page response
requires a nonempty payload; the other statuses require an empty payload. Unknown
statuses, oversized lengths, truncation and status/payload mismatches close the
connection. Requests contain no wallet address, script, key or balance query.

Limits:

- at most 4 simultaneous connections;
- at most 1,024 requests per connection;
- at most 8 MiB per page;
- 30-second idle timeout;
- one queued response per connection.

## Wallet bootstrap

```text
monario-wallet pull-remote \
  --chain-directory DIR \
  --manifest node.json \
  --profile PROFILE_HEX \
  --remote 127.0.0.1:19445 \
  --token-file scan.token \
  --remote-public-key HEX \
  [--max-blocks 1000] [--timeout-seconds 30] [--checkpoint TRUSTED_HEX]
```

Every `pull-remote` requires `--remote-public-key`, the node's published
`scan_public_key`; the transport is encrypted and key-pinned with no plaintext
fallback. The key is never learned from the peer: a mismatch fails closed with no
retry under a new pin.

`pull-remote` is chain-only: it does not open a wallet, sign, mine or export a
key, and it needs no password. It opens or creates the named chain database,
pulls at most `--max-blocks` single-block pages, fully validates and durably
commits each block, then reports the new height and tip. Repeat the command to
continue past the limit, then run `balance` or another scan command.

The page cursor starts at `height + 1` with the local tip as parent (or height 1
and the root for an empty database). A page is verified before submission and the
cursor advances only after the block commits. A failed page leaves the cursor and
chain at their previous state.

## Trust and failure model

- The source can withhold, censor or lie about its tip, but cannot forge a
  consensus-valid block: PoW, ASERT, signatures, proofs, state transitions and
  durable commit all run locally.
- The source learns the requested height range, not watched addresses. The
  encrypted session hides page and token content from passive observers; it does
  not hide the endpoint, timing or message lengths.
- The source does not prove completeness. A wallet that needs a trusted tip or a
  finality bound must obtain that independently.
- This is not a bandwidth-light scanner, a finality proof or a replacement for an
  independent audit.

## Tests

Transport framing, token rejection, truncation, malformed/oversized responses,
real-chain in-memory server exchange, page linkage, tampering, cursor gaps/replays
and a pull-to-local-scan flow are covered without binding a listener or opening a
live network. Node CLI flags, the receipt key and wallet `pull-remote` parsing are
covered separately. The GUI exposes the endpoint, token file and pinned scan key.
