# Authenticated known-block responses

A block requested from a peer can become known before its reply arrives, for
example through local solved-work submission. The response must still contain
the exact canonical bytes authenticated against the validated archive summary.
A matching header ID alone does not authenticate the transaction body or its
authorizations.

Unknown blocks continue through full durable consensus validation. For known
blocks, the receiver reads `authenticated_block_bytes` and compares the entire
response before advancing the synchronization cursor. A different, truncated or
extended body disconnects the peer and discards its synchronization state. A
local archive authentication failure stops the runtime with a storage error.
An exact response does not reapply transactions, issuance or chain selection.

The same rule applies to a known detached branch. A response can advance that
peer's contiguous branch cursor but cannot select a weaker chain. Chainwork
selection and durable commits remain authoritative. Synchronization state is
ephemeral; process death during or after a reply retains only validated durable
blocks, with no peer cursor restored.

Work remains under the existing frame-size, receive-memory and heavy-message
budgets. Comparison reads at most one bounded historical block per processed
response; it does not rerun RandomX or transaction proofs for authenticated known
bytes. No wire, consensus, database or wallet-claim format changes are involved.
This closes a synchronization input-validation gap; the previous behavior did
not import the altered known-block body into the ledger.

Tests use memory-only peers and fixed-nonce block verification, covering altered
bodies with valid frame checksums, truncation, trailing bytes, exact duplicates,
detached branches and abrupt process exit during and after a reply. They create no genesis, search no nonces and open no sockets.

Qualification: 269 targeted tests passed on Windows and 266 in isolated Linux,
including the five new test entries. Formatting, strict Windows workspace Clippy,
156 pinned RandomX checks and final local-path scans of 183 release artifacts per
platform passed. Two existing expensive verifier fixture generators stayed ignored.
This is component validation, not full production or load qualification.
