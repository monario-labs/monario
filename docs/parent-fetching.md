# Secure parent-transaction fetching

The node can request missing transparent parents for its bounded orphan queue.
Requests go only to the orphan's originating session, not every connected peer.
Canonical references are routing hints, never evidence of authorization, ownership,
fees or validity. New parent bytes must pass ordinary current-state mempool
admission before they can contribute inputs, relay hints or block templates.

This adds no listener, worker, CLI option, persistent file or launch default.
Tests use memory transports and fixed-nonce validation; no nonce search or live
network is started.

## Pre-launch wire version 2

All application frames now require header version **2**. Version 1 is rejected
before application-payload allocation; there is no fallback or mixed-version
negotiation. All participating software must be updated together before a launch.
Consensus block/transaction formats, signing domains and stored chain profiles
are unchanged. Noise identity/pinning and its outer transport remain unchanged.

| Kind | Exact payload |
|---|---|
| 12 `GET_TRANSACTION` | request token[16], effects ID[32] |
| 13 `PARENT_TRANSACTION` | the same token[16], ID[32], canonical transaction bytes |
| 14 `TRANSACTION_NOT_FOUND` | the same token[16], ID[32] |

Tokens use the OS CSPRNG. The response must match the current originating peer,
token, ID and deadline. A parent body's independently decoded canonical effects
ID must also match. A valid effects ID alone does not authenticate its script,
signature or proof payload. An invalid authorization with a matching ID grants
no admission receipt.

Unsolicited/expired response kinds are rejected before allocating their advertised
bodies. Malformed lengths, tokens, IDs, canonical bytes and replays fail closed.
Each payload is bounded by the existing transaction cap (at most 2,000,000 bytes)
plus the 48-byte response prefix. Reserved block capacity is retained for all
non-block payloads, including while a requested block is pending. A blocked parent
response retains one bounded inbox frame until verification budget is available.

## Request and serving limits

| Bound | Limit |
|---|---:|
| In-flight requests globally | 4 |
| In-flight requests per originating session | 1 |
| Outgoing requests per ten-second window | 8 globally, 2 per session |
| Served requests per ten-second window | 8 globally, 2 per session |
| Distinct parent attempts per retained orphan lifetime | 8 |
| Automatic ancestry depth | At most 4 links |
| Request deadline from successful queuing | 30,000 monotonic milliseconds |
| Additional requests queued per maintenance tick | At most 1 |

The existing orphan bounds remain 64 entries / 1 MiB, two per session and an
absolute 60-second lifetime. Only up to eight currently unknown parent IDs are
retained per orphan. Reorg retry refreshes missing references without clearing
the lifetime attempt set. A request shared by multiple same-session orphans marks
their attempts together; it never grows an exhausted attempt set beyond its cap.
The same parent is not requested concurrently from multiple peers.

Queue pressure consumes no attempt or request allowance. Successful queuing marks
the attempt, so not-found, timeout or rejection does not create an automatic retry
loop for that ID within that orphan's lifetime. Requests for parents already in
the current pool or active chain are suppressed; an invalid/spent output of a
known transaction is not repaired by downloading that transaction again.

Servers return only exact bytes from the current validated mempool. They do not
scan historical blocks or serve wallet material. Absent, confirmed or transport-
oversized parents receive not-found. Responses share the existing global bulk
upload, send-buffer and per-peer frame limits. Serving is bounded heavy work;
rate or queue exhaustion holds one request under ordinary backpressure rather
than duplicating uploads or consuming an allowance before queuing succeeds.

An [exact already-admitted parent payload](verified-payloads.md) can complete its
matched request without another proof slot. Fingerprint work is globally bounded;
the requested ID must still match and existing bytes are never substituted by
a changed authorization.

Receiving parent bodies shares the existing global and originating-peer
transaction-verification budgets and single heavy-job slot. Block synchronization
retains priority; new fetch requests pause during active sync or pending block
work. Control replies, bounded parent serving and ordinary relay retain their
existing owner-thread scheduling model.

## Ancestry, reorgs and crashes

If a fetched parent itself lacks inputs, it may enter quarantine under the same
count/byte/session caps. It inherits the earliest relevant root birth time and
an increased ancestry depth. Responses cannot manufacture fresh retention periods
to keep an automatic dependency walk alive indefinitely. A valid fetched ancestor
wakes ordinary orphan retries, which still reverify every child.

Requests remain correlated across best-chain changes, but the response is checked
against the current ledger and pending overlay. A nonce does not authorize a
spend invalidated by a reorg. Matched bodies no longer needed, or whose transaction
is already known, are discarded without replacing bytes or granting an acceptance
receipt. Requested responses can remain bounded in flight after an orphan is
removed so honest delayed replies are not treated as unsolicited prematurely;
the request's original deadline still applies.

Disconnect and shutdown discard request state. Crashes preserve only ordinary
durable validated chain state, not request tokens, partial streams or unverified
orphan bytes. A fresh session must establish new requests; stale responses cannot
restore acceptance. Wallet input claims and stored signed bytes are unaffected.

Recovery is best-effort within these limits. Long chains, fan-out, cache pressure,
origin disconnects, timeouts, not-found replies or exhausted verification budgets
may require resubmission. Parent fetching is not peer discovery, historical
transaction retrieval, fee negotiation, confirmation or a delivery guarantee.

## Tests and qualification

Tests cover real memory-transport parent recovery, recursive ancestor fetching,
global/session/in-flight/depth/attempt/lifetime bounds, queue and upload pressure,
not-found and timeout behavior, unsolicited/replayed/wrong-token/wrong-ID replies,
invalid authorization with a matching effects ID, and block-buffer reservation.
Reorg tests spend the parent's funding before its delayed response and ensure
no admission is inferred. A child process dies after partially sending a request;
reopening restores the validated tip without requests, peers, or acceptance.
Canonical-reference tests reject trailing/foreign/coinbase data and demonstrate
that metadata extraction is not verification.

Qualification includes chain, v6, node, wallet CLI and executable release suites
on Windows and rootless isolated Linux with no network routes. Two existing long
wallet fixtures are filtered; two fixture-regeneration tests remain ignored while
stored signed/private fixtures are verified. Other workspace targets are compiled,
not all rerun. Final release artifacts are scanned for local UTF-8/UTF-16 paths.
Independent audit and operational/load qualification remain required before use
in production.

Final qualification passed 267 targeted tests on Windows and 264 on Linux:
85 chain, 104/101 OS-specific node, 18 verifier, 56 wallet CLI and four executable
checks. Two long wallet fixtures were filtered and two fixture generators remained
ignored. Formatting, strict Windows workspace Clippy and 156 pinned RandomX source
checks passed. All 183 release artifacts per platform passed the final local-path
scans. The ten changed source files match byte-for-byte across platforms.
