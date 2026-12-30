# Offline wallet CLI

`monario-wallet` is a separate executable from `monario-node`. It wraps the existing
encrypted wallet store and domain-separated transparent/private derivation APIs.
It constructs transactions offline without starting services, connecting to a node,
creating genesis, mining, directly broadcasting, importing seeds or exporting private/viewing keys. It also supports explicit local inbox submission. The node
does not gain a wallet-key dependency. All task/test wallets are temporary; no
real user wallet or funds were supplied.

## Commands

All wallet operations require `--directory DIR --name NAME --network NETWORK
--password-stdin`. The directory must already exist. `NETWORK` is explicitly
`main`, `test` or `regtest`; selecting an address namespace does not launch it.

| Command | Additional flags | Result |
|---|---|---|
| `create` | none | New OS-random 32-byte seed, encrypted new wallet and public receipt |
| `info` | `--wallet-id HEX --revision N` | Authenticated public receipt and recovery-lock status |
| `address` | receipt flags plus `--type private` or `--type transparent`; optional `--account N` | Durably reserve and return one external receiving address |
| `addresses` | receipt flags; optional `--account N` | List the newest 20 already-reserved private and newest 20 transparent external receive addresses without reserving an index or scanning the chain |
| `service-key` | receipt flags; optional `--account N` | Durably reserve a transparent external key index and return its operator public key/address, never its secret |
| `service-status` | receipt flags plus `--chain-directory DIR --manifest NAME --profile HEX --registration HEX`; optional `--checkpoint TRUSTED_HEX` | Read validated registration, maturity, service credit, penalty and proof-window status without scanning the wallet |
| `service-authorize` | Same chain/registration flags as `service-status`, plus `--purpose rotation` or `reactivation` and `--operator-index N`; optional `--account N` | Public operator authorization for [service controls](service-controls.md); no input claims or key export |
| `service-step` | Balance scan/account flags plus `--schedule NAME.json --max-fee-atoms N` and the pinned local inbox flags | One [bounded archival-proof scheduling/submission step](service-scheduling.md); no daemon or network |
| `balance` | receipt flags plus `--chain-directory DIR --manifest NAME --profile HEX --external N --internal N`; optional `--account N --max-blocks N --checkpoint TRUSTED_HEX --rescan` | Validated, confirmed transparent/private balances and bounded unspent incoming receipts for one explicit account/window |
| `discover` | receipt flags plus `--chain-directory DIR --manifest NAME --profile HEX --account N`; optional `--gap N [default 20] --start N [default 64] --max N [default 10000] --max-blocks N [default 100000] --checkpoint TRUSTED_HEX` | Bounded transparent gap-limit discovery; observed indices are lower bounds and it issues, caches, signs, broadcasts or exports nothing |
| `pull-remote` | chain-only: `--chain-directory DIR --manifest NAME --profile HEX --remote HOST:PORT --token-file NAME.token --remote-public-key HEX`; optional `--max-blocks N [default 1000] --timeout-seconds N [default 30] --checkpoint TRUSTED_HEX` | Bounded [remote page bootstrap](scan-transport.md) into a local validated chain; no wallet, password, signing or key export |
| `fee-estimate` | receipt flags plus `--chain-directory DIR --manifest NAME --profile HEX`; optional `--blocks N [default 20] --samples N [default 200] --tx-bytes N [default 250] --floor-atoms N [default 0] --checkpoint TRUSTED_HEX` | Historical active-branch fee samples and a deterministic suggestion; no mempool, network or inclusion guarantee |
| `inputs` | same flags as `balance` | Sensitive owned input references, amounts, maturity and retained reservation status |
| `plan-payment` | same flags as `balance`, plus `--request NAME.json --max-fee-atoms N` | [Select eligible funding and return an unsigned fixed-input request](payment-planning.md); no signing or claims |
| `construct` | same flags as `balance`, plus `--request NAME.json --max-fee-atoms N` | Sign/prove, self-verify and durably store one explicit spending intent |
| `pq-send` | `pq-testnet` feature only; testnet wallet and same chain/profile/scan flags as `balance`, plus `--recipient ADDRESS --amount-atoms N --fee-atoms N --expiry-height N --node-directory DIR --submission-inbox NAME --node-public-key HEX` | Experimental transparent ML-DSA testnet payment; automatically selects mature, unreserved inputs, signs and queues exact bytes to an active pinned local inbox |
| `transaction-export` | receipt flags plus `--profile HEX --reservation HEX` | Export the exact stored signed bytes without signing again |
| `transaction-status` | receipt flags plus `--chain-directory DIR --manifest NAME --profile HEX --reservation HEX`; optional `--checkpoint TRUSTED_HEX` | [Current validated lifecycle state and depth](transaction-status.md) for one record, preserving all claims |
| `rebroadcast-step` | Receipt and chain flags without `--reservation`, plus pinned local inbox flags; optional `--after-reservation HEX` | [Revalidate and queue an eight-record page](wallet-rebroadcast.md), preserving all claims/signatures |
| `submit` | receipt flags plus `--node-directory DIR --submission-inbox NAME --node-public-key HEX --profile HEX --reservation HEX` | Publish exact stored signed bytes to a pinned private local node inbox |
| `submission-status` | same flags as `submit` | Inspect historical publication/admission observations for those bytes |
| `password-change` | receipt flags | Re-encrypt atomically with fresh salt/key/nonce, preserving keys/history |
| `backup` | receipt flags plus `--backup-name NAME` | Portable encrypted snapshot using a separately supplied password |
| `recover` | receipt flags plus `--backup-name NAME` | Restore the backup into the NEW `--name`, retaining recovery lock |

Account defaults to zero and must be below 2^31. The `address` command has no caller-selected
address index, arbitrary derivation path, internal/change-address switch or private
to transparent fallback. Addresses use the existing validated Bech32m formats.
The private and transparent index streams remain separate. Address issuance commits
its index before any output is published. `addresses` reads the same persisted
counters and derives a bounded newest-first slice; it does not reserve an index,
scan the chain or treat observed chain activity as the address list.

`balance` also returns up to 50 confirmed unspent incoming receipts from the same
validated scan projection used for the balance. Transparent entries include the
output index; shielded entries never expose a sender identity and include a memo
only after it passes bounded UTF-8/printability validation. Spent outputs leave
the current projection, so this is not a complete transaction history.

`pq-send` is available only in builds with the `pq-testnet` feature and a matching
`pq-testnet-transparent-v2` chain manifest. It rejects mainnet wallets, supports
transparent ML-DSA testnet payments only, and requires an active local inbox whose
published public key is independently verified. The command validates the local
chain, automatically chooses mature unreserved funds, persists the reservation and
signed bytes, and queues those exact bytes to the inbox. A queued or admitted inbox
record does not prove peer delivery or chain confirmation. The experimental PQ
profile does not provide shielded transactions or make existing consensus,
proof-of-work, transport, or mainnet quantum-safe.

Wallet/backup names are 1..64 ASCII alphanumeric, underscore or hyphen characters. They identify
`NAME.monw` files below the trusted directory, not arbitrary paths. Separators,
extensions, traversal, device names and unexpected/duplicate/inappropriate flags
are rejected. Backup names cannot equal the source/destination name, including
ASCII case aliases. Existing destinations are never overwritten. Missing wallets
are never automatically created by an operation that expects one.

`--help` and `--version` require no directory or passwords. All other invocations
have explicit command-specific requirements. Public wallet IDs are exactly 32
lowercase hexadecimal characters. Revision is an unsigned decimal u64 minimum.
Wallet identity, network and revision must come from independently trusted receipts;
reading them from the same untrusted file does not establish identity or freshness.

## Password transport

The executable refuses terminal stdin for credential operations. Use a protected
non-terminal pipe. Every frame is a u16 little-endian length followed by exactly
12..1024 password bytes. Bytes are not trimmed, normalized or NUL-terminated.
No newline delimiter is used, and EOF is mandatory after the final frame before
any wallet operation. Do not put passwords in argv, environment variables, JSON,
shell history, logs or unprotected files.

| Command | Ordered password frames |
|---|---|
| `create` | new wallet password, confirmation |
| `info`, `address`, `addresses`, `balance`, `discover`, `inputs`, `construct`, `pq-send`, `transaction-export`, `submit`, `submission-status` | current wallet password |
| `password-change` | current wallet password, new password, confirmation of new |
| `backup` | current wallet password, backup password, confirmation of backup |
| `recover` | backup password, destination password, confirmation of destination |

New-password confirmations use a constant-time byte comparison. Truncated,
oversized, mismatched or extra input fails before mutation. Password length is
only a policy floor: use strong independent backup credentials. Confirmation does
not establish password strength or prevent reuse. Owned credential buffers are
zeroizing; producer, compiler/provider and OS copies are outside that guarantee.

## Account discovery

`discover` performs an offline, bounded transparent gap-limit search over an
already validated chain. It starts from `max(--start, issued + --gap)` and doubles
the watched window up to `--max` until both transparent scopes have at least
`--gap` unused trailing indices, or until the window saturates. It returns:

- the final window and whether it saturated;
- the highest observed index per scope (transparent and private);
- confirmed transparent/private and immature coinbase amounts;
- the validated tip, profile and public checkpoint receipt.

Important limits:

- Observed progress is a **lower bound**. An address that was issued but never
  received funds leaves no chain trace, so discovery cannot prove that no such
  address exists.
- The returned wallet state is not modified: discovery issues no address and
  writes no cache. Re-running with a larger `--max` is an explicit operator choice.
- The private viewing key already covers all diversifiers; the gap limit applies to
  the transparent windows.
- It opens no socket and performs no network request. A trusted checkpoint pin is
  still an independent recovery input, not finality.

## Remote page bootstrap

`pull-remote` fills an existing or new local chain database from the bounded
[scan page transport](scan-transport.md). It is chain-only: unlike wallet
commands it takes no `--directory`, `--name`, `--password-stdin`, wallet id or
revision, and it opens no wallet or spending key.

- The manifest and profile are the same independently trusted inputs used by
  `balance`; the named chain database is opened or created under
  `--chain-directory`.
- `--remote` is a numeric `HOST:PORT`. `--token-file` names a 64-hex token file
  under the chain directory, following the RPC token-file rules.
- A non-loopback `--remote` requires `--remote-public-key`, the node's published
  `scan_public_key`. The key is mandatory for every pull, the transport is an
  encrypted, authenticated Noise session and a key mismatch fails closed. There is
  no plaintext fallback.
- At most `--max-blocks` single-block pages are pulled per invocation. Each page
  is verified, fully validated and durably committed; the cursor advances only
  after the commit. A failed page leaves the local chain unchanged.
- Repeat the command to continue, then run `balance` to scan the updated chain.
- The source can withhold data but cannot forge a valid block. It learns the
  requested height range, not watched addresses.
- The encrypted remote path hides page and token content; it does not hide the
  endpoint, timing or message lengths. This is not a light client and not a
  finality proof.

## Fee estimation

`fee-estimate` reads validated fee samples from the **active branch only** and
returns a deterministic suggestion:

- `--blocks` bounds how many recent best-branch blocks are inspected;
- `--samples` bounds how many non-coinbase transactions are read;
- `--tx-bytes` is the caller's expected transaction size;
- `--floor-atoms` is an optional minimum suggestion;
- fewer than eight valid samples returns `suggested_fee_atoms: null` with
  `enough_data: false` instead of inventing a rate;
- the rate is ordered atoms per 1,000 canonical transaction bytes, and the
  suggestion rounds up.

This is a **historical heuristic**, not the node mempool policy, a relay
guarantee or an inclusion guarantee. A checkpoint-restored chain only supplies
samples from the validated tail it actually replayed. The command opens no socket
and never signs, submits or exports anything.

## Output and crash behavior

Successful operations print one JSON line. Public receipts contain `wallet_id`,
`network`, `revision` and `recovery_required`. Revisions are decimal strings to avoid
rounding by consumers that represent JSON numbers as floating point. Address
responses contain `checkpoint`, `account`, `index`, `address_type` and `address`;
indices are also decimal strings because private indices are 88-bit values.
No seed, spending key or full viewing key is printed. Balance/input/transaction
commands expose financial amounts, wallet linkage or signed bytes; protect stdout.
Receiving addresses and wallet IDs can still link activity; protect output as
appropriate rather than indiscriminately logging it.

Save acknowledged receipts independently. A stale minimum revision cannot detect
rollback to an older authentic state at or above that floor. A process crash or
output failure after a commit never rolls that commit back or automatically retries
it. After an interrupted address response, the next command reserves a new index;
the lost response may leave a gap, never an automatic reuse. Inspect authenticated
state before deciding how to handle an ambiguous operation.

Creation always uses OS randomness and the store's no-overwrite path. If creation
commits but its receipt is lost, the reserved wallet file remains; no command silently
replaces its seed or promotes untrusted metadata into a trusted receipt. Initial
receipt recovery requires independent operator verification. The CLI offers no
plaintext seed or mnemonic recovery shortcut.

Errors are fixed generic stderr messages and exit status 1; success exits 0.
Arguments, filesystem/SQL diagnostics and secret bytes are not echoed. An error
does not necessarily mean no database commit occurred. Underlying atomic writes,
exclusive ownership, authenticated envelope checks and poisoned-owner behavior
remain those of the [wallet store](wallet-storage.md).

## Directory and file boundary

Use a trusted local directory protected against hostile writers, including ancestor
replacement. Symlinked roots, Windows reparse points and non-directories fail.
Unix directories must have no group/other permissions (normally mode 0700).
Windows restrictive inherited ACLs must be provisioned by the operator; this CLI
does not inspect or install ACLs.

Wallet/backup files and journal/WAL/SHM paths must be regular non-symlink inputs,
bounded to 16 MiB. Windows reparse points are rejected. Unix hard links and
group/other file permissions are rejected (normally mode 0600). Windows hard-link
detection is not implemented. Do not work around these checks by weakening directory
protection. Pathname validation is not protection against an attacker controlling
the directory during filesystem operations. No automatic file repair or schema
stripping is attempted.

## Backup and recovery limits

Backups contain the seed, issuance counters, recovery flag and pending input-claim
history under their own salt, nonce and supplied password. Recovery authenticates
the expected wallet/network/revision and writes a new encrypted destination. Keys
are preserved. Password rotation does not erase or revoke old encrypted copies.

Recovered wallets deliberately report `recovery_required: true`; `address` refuses
issuance. A backup cannot know addresses issued or transactions signed after it
was created. Clearing the lock requires the existing library's trusted scan/high-
water and complete pending-history verification. This CLI does not fabricate that
evidence, clear signed input claims, reset counters or expose a force/unlock switch.
Automatic discovery/recovery verification and payment submission remain separate
work. A successful balance scan does not establish complete pending history or
clear the recovery lock.

## Validated balances

`balance` uses the same version-1 manifest schema as the
[node CLI](node-cli.md), with an independently trusted 64-character lowercase
hexadecimal `--profile`. The profile pins consensus parameters and external root
metadata. The manifest and its named existing chain database must reside under
the explicit trusted private chain directory. Manifest/database/sidecar links and
nonregular files fail. The manifest is bounded to 16 KiB and rejects unknown or
duplicate fields. Missing, empty, foreign or uninitialized databases fail before
the create-capable library open API is called. No chain is bootstrapped by this
command. Production manifest parameters fix maturity at 240 and block size at
5,000,000 bytes.

Stop the local node before scanning: the durable chain takes exclusive ownership.
By default each invocation fully revalidates stored blocks, including RandomX,
ASERT, v6 signatures, Ironwood proofs and inflation rules. An explicit independently
trusted `--checkpoint HEX` can authenticate cached state and validate the later
tail instead; see [checkpoint trust and limits](checkpoint-cli.md). Wallet projection
now resumes from an authenticated encrypted cache and scans only appended bodies.
Changed scopes rebuild it. Reorgs restore a retained common ancestor and scan only
replacement bodies; those outside bounded retention replay from the root.
Interrupted scans preserve the previous committed cache. Corrupt cache data fails
closed; `--rescan` bypasses it
and replaces it only after a complete successful scan. Only the derived cache is
updated: seed, revision, address counters, reservations and recovery lock are
unchanged. See [incremental scan trust and limits](wallet-scanning.md).
Rollback history uses compact deltas under the same 128-block/2 MiB retention
bounds. Legacy snapshot caches are upgraded after successful validation, including
when the chain tip is unchanged; this derived-cache write does not change the
wallet revision or release pending claims.

Account defaults to zero. `--external N` and `--internal N` are required transparent
address counts covering indices `[0,N)` in each scope, each at most 10,000 and at
least one nonzero. A window smaller than that account's authenticated issued
counter is rejected. Private scanning covers both scopes and all diversifiers for
the selected account. Other accounts and transparent addresses beyond those windows
are outside the report. Restored counters may be incomplete: supply independently
verified recovery windows. The chain profile has no address-network field; the
operator must select the wallet namespace and trusted profile together.

`--max-blocks` defaults to 100,000, accepts 1..10,000,000, and limits projection
work after cache/ancestor restoration, or from the root with `--rescan`, a cache miss
or a reorg outside retained history.
If the remaining bodies exceed it, the command emits no balance. This limit does
not bound the preceding consensus replay/state restore, which also validates stored
forks after the selected checkpoint. Projection limits are 100,000
unspent coins and 100,000 private notes, with a 512 MiB serialized cache bound;
exhaustion fails without a partial report. `--rescan` is accepted by `balance`,
`inputs` and `construct` only. No peer or remote balance result is trusted.

The JSON response contains `checkpoint`, `account`, both transparent counts,
`validation_profile`, `validated_tip`, decimal-string `height`,
`complete_to_local_tip: true`, and `units: "atoms"`. Amounts are decimal strings:
`confirmed_transparent_atoms`, `immature_coinbase_atoms` and
`confirmed_private_atoms` (100,000,000 atoms per MONAR). Transparent coinbase outputs
are separated according to whether they can be spent in the next block. Completion
only describes the validated local database; this offline command cannot attest
that its tip is current on a future live network.

`excludes_pending: true` means pending transaction effects are excluded. Confirmed
amounts still include on-chain unspent inputs held by reservations; they are not
an available-to-spend quote. `pending_reservations` counts this profile's retained
claims, including confirmed/orphaned claims that deliberately remain reserved.
No mempool, fee estimation, automatic reservation release or spending is performed.

## Offline transaction construction

`inputs` uses the same validated chain, account and finite windows as `balance`.
It returns `validated_tip`, `validation_profile`, a wallet checkpoint and arrays
`transparent` and `private`. Transparent entries contain `transaction`, `index`,
`amount_atoms`, `mature_next_block` and `reserved`; private entries contain
`nullifier`, `amount_atoms` and `reserved`. Private nullifiers reveal wallet linkage
and must not be logged or shared. Reserved flags reflect all retained claims,
including conservatively conflicting claims from other profiles. A separate
`reservations` array lists this profile's retained tokens and
`signed_bytes_available`, allowing recovery of a lost construction response.
This list spans the wallet's accounts; it does not release any claim.

Review an explicit version-1 request under the private wallet directory, then call
`construct` with the scanning flags, its jailed `--request` filename and a separate
trusted `--max-fee-atoms` ceiling. Request files are regular, non-symlink files,
bounded to 64 KiB; Unix files must have no group/other permissions or hard links.
Windows inherited ACLs and protection from concurrent replacement are operator
preconditions. No request contents, recipients or secrets belong in shell arguments.

Request shape (replace placeholder strings with independently reviewed values):

```json
{
  "version": 1,
  "validated_tip": "<64 lowercase hex characters from inputs>",
  "funding": {
    "pool": "transparent",
    "inputs": [{"transaction": "<64 lowercase hex characters>", "index": 0}]
  },
  "payments": [{"address": "<Monario address on the wallet network>", "amount_atoms": "10000"}],
  "fee_atoms": "100",
  "expiry_height": 12345,
  "change": "private"
}
```

For private funding use `{"pool":"private","inputs":["<nullifier hex>"]}`.
The optional structured `service` field adds collateral registration or archival
proof intents; empty `payments` require such an intent. See
[offline operator tools](operator-tools.md) for the complete schema, key custody,
response-window and signed-claim recovery requirements. Existing ordinary payment
requests remain readable and all signing/fee/reservation checks remain in force.
Use the exact lowercase hexadecimal identifiers returned by `inputs`; do not
reverse their byte order.
Each intent selects exactly one pool, 1..512 transparent inputs or 1..32 private notes, up to 32 nonzero payments and an
explicit `transparent` or `private` change pool. Input duplicates, unknown/duplicate
JSON fields, wrong-network recipients and numeric/fractional amount values fail.
All amounts are unsigned decimal atom strings. Expiry is an integer u64, from the
next block height through next height + 100 inclusive. Obtain the height from a
`balance` report with the same validated tip when choosing expiry. A stale pinned tip fails
before reservation; repeat `inputs` and review the intent again after a reorg or
tip change. Optional [payment planning](payment-planning.md) selects fixed inputs
for review before construction. There is no fee estimation, mixed-pool
funding, raw service-script passthrough or memo option. Private outputs use the builder's
standard empty memo; an unexpected memo field is rejected.

The existing builder enforces ownership, maturity, unspent/nullifier state,
recovery gating, exact conservation and fee ceilings. Change addresses are reserved
in the encrypted wallet; transparent internal scan windows must cover the next
change index. OS-seeded randomness, real signatures/Ironwood proofs and final v6
validation are mandatory. No accepting mock verifier is available. Insufficient
funds, fee limits, expiry and ownership failures do not become caller-authorized
balance adjustments. A concurrent node must be stopped for exclusive chain access.

Construction commits input claims before signing and binds exact signed bytes
before output. Successful JSON contains `checkpoint`, `validation_profile`,
`validated_tip`, `reservation`, `transaction_id`, `expiry_height`, `transaction_hex`,
decimal-string `fee_atoms` and `change_atoms`, and `broadcast: false`. Raw bytes
are intentionally exported only to the caller's protected stdout. This is not
mempool admission, block acceptance or a broadcast receipt.

After failure or a lost response, inspect `inputs` rather than automatically
constructing again. `transaction-export` takes a trusted profile and 32-character
lowercase hex reservation token and returns the exact stored bytes. It does not
need a chain, construct another proof, advance counters or release inputs. Fee
and change fields are `null` on historical export because those intent fields
are not separately stored. The returned tip is the construction tip; exported
bytes may now be expired, confirmed, conflicting or orphaned. No present validity
or network acceptance is claimed. Reservations with no completed signed bytes,
or whose bytes were explicitly compacted by a library caller, cannot be exported.

Crashes after reservation can leave an unfinished claim and safely consumed change
indices. Claims survive confirmation, expiry and reorgs, including when the input
becomes unspent again. This CLI has no abandon, replace, force-release or recovery
unlock command. Recovery scans and backups cannot establish post-backup pending
history by themselves. See [transaction construction](transaction-construction.md)
for the underlying contract and signing/proving memory-hygiene limits.

## Verification

See [local submission](local-submission.md) for private-inbox provisioning, node-key
and profile pins, historical receipt semantics, reorg/restart replay, capacity and
filesystem authority. Publication never releases wallet claims or proves network
delivery/confirmation. A recovery-locked wallet cannot publish.
Authenticated node-side [cleanup and rotation](local-submission.md#explicit-cleanup-and-rotation)
can remove delivery history or change inboxes, but never releases wallet claims or
cancels signed transactions. Status reports inactive lifecycle/peer names for
inspection; the wallet never follows them automatically.

Tests use public passwords and temporary files, including a public test seed and
temporary CSPRNG-generated wallets. They cover strict flags/names/networks/accounts,
framed credentials and confirmation, exact private/transparent address derivation,
wrong receipts, password rotation, encrypted backups, restore locks, output failure,
and Unix root/file permissions, hard links and symlinked journals.

Subprocess tests exit in an incomplete credential frame and after commits but
before stdout acknowledgement for creation, both receiving types, password change,
backup and recovery. They reopen state, check indices/identity/revisions/keys,
confirm backup/recovery outcomes and scan files/journals for public test secrets.
Separate real-executable tests locate the binary at runtime without embedding a
Cargo build path. No test or task command starts genesis, mines or launches any
live peer/network service. Independent security review and operational qualification
remain required before production use.

Balance tests additionally verify real signed/private deposit, transfer and
withdrawal fixtures, maturity, reservations, restart/reorg accounting, incomplete
scan rejection, profile/manifest/database corruption, exclusive chain ownership,
Unix links, issued-window coverage and recovery-lock preservation. Subprocesses
terminate after partial projection and before output acknowledgment; subsequent
scans must reproduce the full result without authoritative wallet-state changes
or plaintext caches.
Fixtures use fixed nonces and external synthetic zero-supply root metadata; no
nonce search or genesis block is performed. Private-spend fixtures use reduced
test maturity; CLI manifest tests enforce production maturity 240. Transaction
adapter tests additionally cover transparent shielding, private withdrawal,
fee/expiry/network/ownership rejection, retained claims across reorgs and exact
stored-byte recovery after process death. A full command-dispatch flow validates
242 fixed-nonce blocks, constructs both pools after production coinbase maturity,
and independently admits the signed transactions through the real mempool before
validating them in blocks. No fixture performs nonce search or broadcasts.

Earlier balance qualification: the full private release suites passed 213 unit/integration tests and
two type-safety rejection checks on Windows and isolated Linux, with two existing
fixture generators ignored per platform. All 15 wallet CLI unit/executable tests
passed on both platforms. All 183 release artifacts per platform passed the local
UTF-8/UTF-16 path scan,
including standalone extensionless Linux executables. Formatting, Windows strict
workspace Clippy and all 156 pinned RandomX source integrity checks passed.

Transaction-construction validation: all 22 wallet CLI unit/executable tests passed
on Windows and isolated Linux, including seven added construction/security tests
and four construction process-death cases across both funding pools. The complete
242-block CLI flow passed with production maturity and real signatures/proofs.
All 183 current release artifacts per platform passed UTF-8/UTF-16 local-path
scans; tests ran from those exact scanned executables. Formatting, strict workspace
Clippy and all 156 pinned RandomX source checks passed. This targeted regression
run did not repeat the unrelated consensus/node suites.
