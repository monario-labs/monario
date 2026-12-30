# Secure node CLI

The `monario-node` executable provides offline administration and explicitly
activated synchronization using the existing real-verifier runtime. Running with
no command fails with usage guidance. `--help` and `--version` do not read files,
credentials or network configuration. There are no compiled launch/root/peer
defaults or automatic discovery. `chain-init` explicitly initializes an empty
height-zero database from a root ceremony and manifest; it creates no block.
`run` and `mine`
can opt in to a bounded, read-only, token-authenticated [management RPC](rpc.md);
it is not a wallet API. `mine`
provides an explicitly activated local CPU miner over an existing validated chain
(no pool transport or payout accounting).

## Commands and trust inputs

`submission-create` authenticates the existing identity and explicitly provisions
`--submission-inbox NAME` for local signed-byte delivery. `run` and `mine` can opt
in to that existing inbox with the same flag, so a wallet can submit while the local
miner owns the chain runtime. Nothing opens or creates an inbox by default.
See [local submission](local-submission.md) for wallet publication, node-key/profile
pins, bounded mempool admission and crash/reorg behavior. Provisioning starts no
chain or transport; actual node execution retains the existing activation rules.

| Command | Behavior | Additional required flags |
|---|---|---|
| `identity-create` | Explicitly provision a new encrypted `node.monp`; refuse existing files | `--peers NAME.json` |
| `identity-info` | Authenticate the existing identity and report its public checkpoint | none |
| `peers-set` | Atomically replace the complete sealed trusted peer configuration | `--peers NAME.json` |
| `password-change` | Atomically re-encrypt with a fresh salt/key/nonce, preserving identity/pins | none |
| `chain-init` | Initialize a new height-zero chain database from a ceremony-verified root; refuses existing files and starts no network | `--manifest NAME.json --root-ceremony NAME.json` |
| `checkpoint-create` | Fully replay an existing chain, atomically create its state cache and emit a commitment | `--manifest NAME.json` |
| `blocks-export` | Stream an authenticated best-chain page into a new local file; offline | `--manifest NAME.json --block-file NAME.monb --after HEX` |
| `blocks-import` | Fully validate a local page with per-block durable commits; offline | `--manifest NAME.json --block-file NAME.monb` |
| `submission-forget` | Remove a delivery record without cancellation or wallet-claim release | `--submission-inbox NAME --submission HEX --acknowledge-not-cancellation` |
| `submission-rotate` | Recoverably copy retained deliveries, retire the source and activate the destination | `--submission-inbox NAME --new-submission-inbox NAME --acknowledge-not-cancellation` |
| `transaction-get` | [Return exact authenticated current confirmed bytes and branch depth](transaction-lookup.md); offline | `--manifest NAME.json --transaction HEX` (optional `--checkpoint TRUSTED_HEX`) |
| `archive-audit` | [Authenticate up to sixteen canonical archive bodies](archive-audit.md); offline, no saved trust flag | `--manifest NAME.json --after HEX` (optional `--checkpoint TRUSTED_HEX`) |
| `prune` | [Remove block bodies below a boundary and emit the checkpoint required to reopen](pruning.md); offline, opt-in | `--manifest NAME.json --below HEIGHT --keep-blocks N` (optional `--checkpoint TRUSTED_HEX`) |
| `checkpoint-prune` | Delete all but the newest state-checkpoint generations; offline, preserve needed commitments | `--manifest NAME.json --keep N` (optional `--checkpoint TRUSTED_HEX`) |
| `check` | Authenticate identity, replay/validate an existing chain and checkpoint shutdown; offline | `--manifest NAME.json` |
| `run` | Start the persistent encrypted TCP driver after successful startup checks | `--manifest NAME.json --enable-network` |
| `mine` | Run the explicit CPU miner over a validated chain. Worker counts are bounded by local hardware. | `--manifest NAME.json --enable-mining --miner-workers auto\|1..128 --miner-network main\|test\|regtest`. For solo, add `--miner-address ADDRESS`. For a pool, use `--pool-mode custom --pool-address HOST:PORT --pool-credential-stdin` and send the pool credential as the second stdin frame. |

Every administration/runtime command requires `--directory DIR`, `--profile HEX`
and `--password-stdin`. Every command except `identity-create` additionally requires
`--public-key HEX` and `--revision N`. Hex values are exactly 64 lowercase ASCII
hexadecimal characters; revision is an unsigned decimal u64 minimum. These public
trust anchors must come from an independently authenticated source, not merely
the current untrusted identity or chain file. An old revision floor cannot detect
a rollback above that floor. See [persistent peers](persistent-peers.md).

`run` and `mine` also accept `--finality-pin NAME.json` and
`--no-checkpoint-anchor`. A pin is an opt-in **local** finality policy (operator
or threshold-signed), not consensus finality; when absent, chainwork and reorg
rules are unchanged. See [finality anchors and pins](finality.md).

`run` and `mine` accept `--write-checkpoint` when no `--checkpoint` is supplied.
After full validation, it persists a state checkpoint and writes the public
commitment to `wallet-scan-checkpoint.json` in the node directory. The GUI uses
this record to make later node starts and wallet scans restore the authenticated
snapshot instead of replaying all history. While running with a status file, the
node refreshes the record every 256 accepted blocks and after a detected reorg,
then keeps only the newest three checkpoint generations. See
[checkpoint CLI](checkpoint-cli.md).

`chain-init` requires an existing encrypted node identity whose profile matches
the manifest. It also requires a root ceremony record whose chain ID, timestamp,
commitment and derived root ID exactly match that manifest. Run the offline
`monario-launch root-check root.json node.json` first, then initialize with
`monario-node chain-init --manifest node.json --root-ceremony root.json ...`.
Initialization is a one-time database operation; it creates the virtual
height-zero anchor only, not a block, and does not bind sockets or enable mining.
The root commitment's meaning still needs a reviewed public ceremony procedure.

See [offline block transfer commands](block-transfer-cli.md) for file limits,
optional checkpoint trust, partial-progress recovery and export no-overwrite rules.

The directory must already exist and satisfy `IdentityDirectory`'s private/trusted
directory preconditions. Protect it and its ancestors from hostile writers; on
Windows, provision restrictive ACLs yourself. Referenced files use bounded ASCII
single-component names, at most 64 bytes. Leading/trailing/consecutive dots,
traversal, separators, device names, symlinks, Windows reparse points and nonregular
files are rejected. Unix hard-linked inputs are rejected. Windows hard-link and
ACL checks are not implemented. Checks do not defeat an attacker who controls
directory replacement while the command executes.

Options are command-specific. Unknown/duplicate flags, extra positionals, missing
values, oversized argument lists/values, malformed numbers and inappropriate
activation flags fail closed. There are no configuration or password environment
variables. Peers cannot import files or change these options. Diagnostics are
fixed generic messages, with exit status 1, and never echo arguments, paths, SQL
details, passwords or private keys. Successful commands exit 0.

An offline validation invocation has this shape (placeholders must be replaced
with independently trusted values; this example is not executed by tests):

```text
monario-node check --directory PRIVATE_DIR --manifest node.json --profile PROFILE --public-key PUBLIC_KEY --revision REVISION --password-stdin
```

`run` additionally requires the explicit `--enable-network` flag. Supplying it
authorizes listening/dialing according to the *sealed* peer configuration and
actually activates networking. It is never an implicit consequence of reading a
peer JSON document. An edited import document has no effect until `peers-set`
successfully commits it. There is no live configuration reload or daemonization.

`run` and `mine` optionally accept
`--enable-rpc --rpc-bind IP:PORT --rpc-token-file NAME.token`
(`--rpc-allow-remote` is required for a non-loopback bind). This starts a separate
read-only listener; it does not alter the P2P configuration. The token file must
contain exactly 64 lowercase hex characters (optional trailing newline), be a
regular single-link file and, on Unix, have no group/other permissions. The
listener uses a 32-byte token handshake, constant-time comparison, 8 connections,
16 KiB requests, 64 KiB responses, 256 requests per connection and a 30-second idle
timeout. See [management RPC](rpc.md).

`run` and `mine` optionally accept
`--enable-scan --scan-bind IP:PORT --scan-token-file NAME.token`
(`--scan-allow-remote` is required for a non-loopback bind). This is the bounded
[scan page transport](scan-transport.md) for wallet bootstrap, not a wallet API.
It is read-only, accepts no wallet query, and uses the same token-file rules as
RPC. Every connection is a mandatory encrypted Noise session pinned to the
`scan_public_key` published in the startup receipt; there is no plaintext mode.
The server serves at most four connections, 1,024 requests per connection, 8 MiB
per page and a 30-second idle timeout.

`mine` requires `--enable-mining`, a transparent payout `--miner-address`, a
`--miner-workers` count from 1 to 4 and `--miner-network main|test|regtest`. Each
worker allocates its own 256 MiB RandomX light cache. `--enable-network` is
optional: without it the operator runs a local-only loop and opens no socket.
The command never creates a chain or genesis; it requires the same existing
database and authenticated identity/checkpoint inputs as `run`. Work is rebuilt
when the validated tip, timestamp or exact ordered mempool payloads change; old
workers are cancelled and joined before replacement. Ctrl-C/SIGTERM requests
clean cancellation and shutdown. This is a local miner, not a pool client; it
provides no authenticated pool transport, share replay database or payout
accounting.

## Credential input and public output

The executable refuses terminal stdin for credential commands. Use a protected
non-terminal pipe; do not put passwords in argv, environment variables, shell
history, JSON, logs or an unprotected file. Each password frame is a u16
little-endian byte length followed by exactly 12..1024 password bytes. There is
no newline delimiter, trimming, Unicode normalization or NUL termination. A
password may contain arbitrary bytes, including newlines. Close the pipe after
the final frame: EOF is required before any mutation or identity unlock.

All commands read one frame except `password-change`, which reads old then new
frames. Missing/truncated frames, unsupported lengths, extra bytes and read errors
fail before storage changes. Password buffers are zeroizing; original producer/OS
copies remain outside that guarantee. Length is a policy floor, not strength.

Success writes a single public JSON checkpoint line with `profile`, `public_key`
and `revision`. Save this receipt in independently protected storage. `check`
prints it only after successful chain validation and shutdown; `run` flushes it
before installing the signal handler or opening any socket. Output failure never
activates networking. A write failure after an administrative database commit
returns an error without rollback or automatic retry: authenticate and inspect
the current state before deciding what to do next. A partially written receipt
must not be treated as complete.

If initial creation commits but its first receipt is lost, the reserved identity
file is still retained and creation will refuse to overwrite it. There is no
automatic trust-on-first-use recovery of its public key from that file. Recovery
requires independent operator verification. A newer authenticated revision can
be reported when opening against an older trusted floor; save the new receipt
before relying on stronger rollback protection. Password rotation does not erase
or revoke old encrypted backups/filesystem versions.

## Existing-chain manifest

`--manifest` selects a strict JSON document of at most 16,384 bytes below the
trusted directory. Every field below is required; unknown/duplicate fields,
unsupported versions and invalid types/values fail. No manifest values are taken
from peers. Its computed consensus-profile hash must equal `--profile` before
the existing chain database is opened. The supplied root is external metadata,
not a generated genesis block.

| Field | Meaning |
|---|---|
| `version` | integer 1 |
| `chain_file` | Existing chain database basename |
| `chain_id` | Trusted 32-byte chain identity in lowercase hex |
| `root_id`, `root_commitment` | Trusted 32-byte root fields in lowercase hex |
| `root_timestamp` | Trusted root time, u64 seconds bounded by i64::MAX |
| `initial_bits`, `pow_limit_bits` | Canonical compact targets, u32 |
| `half_life_seconds` | ASERT half life, u64 |
| `seed_interval`, `seed_lag` | RandomX seed schedule, u64 |
| `max_future_seconds` | Consensus timestamp bound, u32 |
| `retained_blocks` | Local undo/reorg window in blocks, 2..10,000,000; headers and validated state are retained beyond it |
| `history_blocks` | Optional integer 1..100,000,000. When present, `run`/`mine` evict in-memory headers to this window after opening. It must be at least the consensus-required lookback depth (otherwise the command fails with a configuration error). Absent means retain every header. The durable index and stored bodies are unchanged, and the choice is not persisted |
| `transaction_bytes`, `transactions` | Consensus transaction size/count bounds |
| `inputs_per_transaction`, `outputs_per_transaction`, `script_bytes` | Remaining consensus payload bounds |

The CLI selects the requested 5,000,000-byte block cap and 240-block maturity;
these cannot be overridden in its manifest. The existing 90-second RandomX v2/
ASERT and the 21-million main-era/0.2 tail schedule are consensus-bound.
Consensus version 5 enforces the curved emission schedule and full miner subsidy
and fee claims. Other launch constants
must be externally selected and authenticated; no deployable mainnet manifest is
created by this change. Operational capacity does not establish consensus finality.

The chain file and existing WAL/SHM/journal paths must be regular, unlinked inputs
within the trusted directory. A read-only preflight checks the chain application
ID/schema version and requires an integer `singleton=1` metadata row; missing,
empty, uninitialized or foreign databases fail before
the library's create-capable open API is called. These pathname guarantees depend
on the private-directory precondition. The CLI never initializes a chain database.
Normal startup uses full validated replay with `V6Verifier`. Check/run can opt in
to `--checkpoint TRUSTED_HEX`, supplied independently, with no fallback on failure.
See [checkpoint CLI trust and limits](checkpoint-cli.md) for full-replay creation,
receipt provenance, authenticated restore and validated tails. Existing valid
databases keep their monetary and chain identity checks.

The runtime uses fixed bounded policy: 32 peers; 16 MiB global receive and send
queues each; 128 messages, 8 MiB traffic and 16 transaction checks per existing
quota window; mempool 1,024 transactions, 8 MiB and 131,072 inputs with zero local
minimum fee. Consensus validation and all existing proof/conflict rules still
apply. These operational limits do not change consensus or imply load qualification.

## Shutdown, crashes and verification

The persistent identity owner stays locked through chain startup and the driver's
lifetime. `run` installs the pinned shutdown-handler dependency only after reading
credentials, validating startup state and successfully flushing its public receipt.
Ctrl-C and supported termination signals set an atomic stop flag; the synchronous
driver stops between jobs, disconnects peers and checkpoints durable storage.
Windows console signals follow the dependency/OS behavior; Unix termination
handling includes SIGTERM. Before activation, interruption may terminate the
process normally and rely on existing atomic-storage recovery.

Tests use temporary files, public test passwords and externally provisioned test
root metadata. They reject malformed arguments, missing activation, unsafe names,
oversized/malformed configuration and password frames, profile mismatches,
missing/uninitialized chains and bad credentials. They verify offline key/pin/
password administration and both owners' release. A pre-stopped run exercises
shutdown without installing a signal handler or opening sockets. Real executable
tests exercise help, generic errors and offline identity creation/reopening.

Process tests exit while reading an incomplete credential frame and after an
administrative commit but before writing its receipt. Recovery checks identity,
revision, password, exact expected peer set and absence of plaintext test passwords.
The existing store tests separately cover death before/after SQLite commits.
Metadata-guard tests cover forged application/version markers, absent tables,
missing/wrong rows and malformed singleton columns for both `check` and `run`.
Rejected input must leave database/identity bytes unchanged, emit no receipt and
never register signals or activate transport. Child processes terminate with a
metadata-row deletion spilled to WAL, both before and after commit. Uncommitted
deletion recovers the original row; committed deletion remains rejected without
automatic reinitialization. Test-only restoration of the trusted original row
confirms that failure releases the identity and chain owners. These tests create
no genesis block and use no mining or live transport.
Test executables locate the CLI binary at runtime instead of embedding Cargo's
absolute binary path. All release artifacts use the remapping/stripping/path-scan
pipeline; caches/logs are not distribution artifacts.

Signal tests use a private activation seam, inaccessible through CLI arguments or
production environment variables. The production registration callback is unchanged;
the socket loop is replaced with encrypted memory streams. TCP and isolated loops
share the same shutdown lifecycle, including cleanup after a loop error. Registration
failure now explicitly checkpoints/shuts down the opened node before returning an
error; output/registration failures never enter the transport loop. Startup races
test a pre-set stop flag and stop arriving between registration and activation.

Owned child processes hold an established fragmented Noise session, an incomplete
encrypted record header and queued peer frames. They commit a real fixed-nonce
validated fixture block before reporting readiness. Real signals then exercise
ordinary shutdown, repeated notifications, a transport error after stop, abrupt
exit before checkpointing, forced termination and duplicate registration. Graceful
paths assert stopped state, zero peers/buffer budgets, transport-owner destruction
and released identity/chain locks. Every case reopens/revalidates the committed tip,
identity checkpoint and trusted pins. Abrupt termination does not claim buffer wiping.

On Windows, a fixed test-only PowerShell/C# helper runs without a console window
and starts a hidden worker console.
It verifies that the console contains exactly that owned worker and helper before
broadcasting Ctrl-Break. It never broadcasts into the invoking app's console.
Modes are allowlisted, readiness includes the owned PID, waits are bounded and
cleanup kills only the worker it created. The helper uses Windows console APIs;
it introduces no Rust unsafe code or production test mode. Unix tests target only
the owned worker PID with SIGINT/SIGTERM/SIGHUP. The current Windows run exercises
Ctrl-Break. A subsequent [isolated Ubuntu WSL2 run](linux-signal-validation.md)
exercises the real SIGINT/SIGTERM/SIGHUP cases and forced termination. Other
platforms and Windows close/logoff/service-stop events still require qualification.

No test or task run creates genesis, mines, binds a listener or connects to a live
peer. The live TCP path, independent operational/security review,
large-chain startup and multi-platform/load qualification remain release work.

Earlier signal/shutdown qualification: all 198 unit/integration tests and two type-safety rejection checks
passed on both isolated Linux and Windows; two existing fixture generators remained
ignored on each. This includes CLI administration/executable tests and four
signal/shutdown tests. All 177 Linux and 178 Windows release artifacts passed local
UTF-8/UTF-16 path scanning. Strict Windows workspace Clippy, formatting and all 156
pinned RandomX source integrity checks also passed. See the Linux validation record
for isolation controls, permission-fixture fixes and reproduction instructions.

Metadata-guard validation: the forged-header regression failed before the fix.
All 15 node CLI tests passed after it on Windows and isolated Linux, including
security, metadata deletion crashes, administration and signal/shutdown handling.
All 183 release artifacts per platform passed UTF-8/UTF-16 local-path scans.
Formatting, strict workspace Clippy and all 156 pinned RandomX source checks passed.
This targeted regression run did not repeat the unrelated consensus/wallet suites.
