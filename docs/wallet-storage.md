# Encrypted wallet storage and backup/recovery, version 2 (legacy version 1 readable)

`monario_wallet::storage` persists the seed and exact address-issuance metadata
under authenticated encryption. It does not implement wallet UI, chain scanning,
mnemonics, transaction history/coin selection or network services. Tests use
public fixture seeds/passwords and temporary files, never a real user wallet.
The separate [offline wallet CLI](wallet-cli.md) exposes encrypted creation,
receiving-address reservation, password rotation and backup/recovery without
loading wallet keys into the node or bypassing trusted recovery requirements.

## Cryptography and bounded format

Passwords are owned `Password` values with redacted Debug and zeroizing buffers.
Import accepts exactly 12..=1024 bytes, without trimming, Unicode normalization,
NUL termination or other changes. This length floor does not establish password
strength. Use a strong passphrase; the backup API takes a separate password
argument, and callers should choose an independent passphrase. The wallet password
is not retained for reuse comparisons. Callers own any original/copied password bytes outside these wrappers.

The fixed supported KDF is Argon2id, version 0x13, 65,536 KiB memory, three passes,
one lane, 16-byte random salt and 32-byte output. This is an explicit application
profile, not an assertion that it is exactly an RFC-recommended parameter set.
See [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html) for the Argon2 algorithm.
All parameters are checked before KDF work; a hostile file cannot choose larger
costs or negotiate a weaker profile. The 64 MiB workspace is supplied explicitly
as a Zeroizing vector of Argon2 blocks, including failure paths. The inspected
upstream allocating helper frees its workspace without wiping it.

Encryption is pinned XChaCha20-Poly1305 with a fresh OS-random 24-byte nonce on
every seal, a 16-byte authentication tag and the entire header as associated data.
Fresh wallet/backup/password-rotation operations also use a fresh random salt.
The derived key remains in a zeroizing buffer while a wallet is unlocked, avoiding
another password KDF for every address reservation. Passwords are not retained.
There is no weak entropy fallback or user-supplied nonce in the public API.

New envelopes are exactly 2,097,262 bytes. Legacy version-1 envelopes are 8,302
bytes and remain readable; the next successful write migrates to version 2.
See [pending storage](mempool-and-reservations.md) for reservation and recovery rules:

| Offset | Bytes | Meaning |
|---|---|---|
| 0 | 8 | ASCII MNRVAULT |
| 8 | 1 | Storage format 2 (legacy 1) |
| 9 | 1 | Purpose: live wallet 0, backup 1 |
| 10 | 1 | Cipher profile 1: XChaCha20-Poly1305 |
| 11 | 1 | KDF profile 1: Argon2id 0x13 |
| 12 | 12 | Memory KiB, passes, lanes, three little-endian u32 values |
| 24 | 16 | Random wallet identity, preserved on recovery |
| 40 | 1 | Network: Main 0, Test 1, Regression 2 |
| 41 | 1 | Wallet derivation version 1 |
| 42 | 4 | Derivation coin type, little-endian u32 |
| 46 | 8 | Monotonic revision, little-endian u64 |
| 54 | 16 | KDF salt |
| 70 | 24 | Encryption nonce |
| 94 | 2097152 | Encrypted fixed-size padded plaintext (legacy 8192) |
| 2097246 | 16 | Authentication tag (legacy offset 8286) |

Authenticated plaintext contains: recovery-required flag (one canonical byte),
seed length (32/64, one byte), seed bytes, little-endian u16 account count, then
strictly increasing account records. Each record contains account u32, transparent
external/internal next-index counts (two u64) and private external/internal counts
(two u128), all little-endian. Version 2 then includes the canonical pending-history section specified in
mempool-and-reservations.md. Remaining bytes must be zero padding. Up to 128
accounts are supported. Accounts are below 2^31; transparent counts are at most
2^31 and private counts at most 2^88. Maximum counts are exhausted sentinels,
not valid next address indices. Unknown formats, duplicate/unsorted records,
noncanonical flags, padding and out-of-range values fail closed.

No state is parsed until its AEAD authentication succeeds. Seed/plaintext buffers
are zeroizing. Authentication/format/identity/freshness failures return generic
Invalid errors without password or seed diagnostics. Public identity/network/
revision and format metadata are visible; account counters and seed are encrypted.
Ciphertext length does not reveal account count or seed length.

## Durable files and concurrency

A file contains the authoritative encrypted envelope in `vault`, application ID
OVW1 and schema version 1, optionally accompanied by the exact `scan_cache` table
for disposable encrypted projection data. Open and backup recovery require exact
table SQL and exactly one or two matching schema objects. Every object is counted,
including mixed-case or misleading `sqlite...` names and metadata created by
external `ANALYZE` operations;
there is no wildcard-based name exemption. Extra tables, views, triggers and indexes
outside this exact optional-table allowlist are rejected before decrypting the
envelope. Older binaries that require one table safely reject cache-bearing files.
Rejection does not strip objects, rewrite the database or create a recovery
destination. Files altered with
extra schema objects require a separately trusted clean backup/recovery path.
Queries use static SQL with bound blob values.

The scan-cache row is an atomic singleton. Its envelope contains a 32-byte
authenticated context (the selected chain checkpoint, or all zero without one), a
24-byte OS-random nonce, ciphertext and 16-byte Poly1305 tag. Plaintext is at most
512 MiB; SQL checks envelope length before copying. Its 32-byte key is the first half
of the existing HMAC-SHA512 PRF under domain `Monario/wallet-scan-cache/key/v1\0`,
with the seed and wallet identity as inputs. It is independent of the password
encryption key and survives password rotation. Authenticated versioned plaintext
binds profile/root, capacities and exact watch descriptors, then encodes derived
coins, private notes/witnesses and observed counters. An optional `MONWUD02` trailer
adds a little-endian u32 count and u32-length-prefixed rollback records in
oldest-first order. Records now contain compact reverse deltas: parent/child block
IDs and SHA-256 projection hashes (four 32-byte fields), parent/child canonical
lengths and edit count (three u32 fields), then edits consisting of child offset,
removed length and length-prefixed restored bytes (u32 fields, little endian).
At most 128 records and 2 MiB of rollback records fit within the same 512 MiB plaintext
ceiling. Validated parent links, full projection hashes, canonical reconstruction
and output bounds are checked before use; see [delta validation](wallet-scanning.md).
Legacy `MONWUD01` snapshot trailers are validated and migrated without changing
wallet revision or pending claims. Bare caches without history remain readable.
Older scanners reject new trailers rather than ignore their contents.
Restore reuses only locally computed hashes and already canonical byte buffers
between adjacent deltas; stored hashes never bypass semantic decoding or witness
checks. No additional on-disk trust flag or format change is introduced.
Canonical decoding and chain tip/root checks precede use. Ciphertext tampering
fails closed; `--rescan` can
replace a corrupt row after a full successful scan. An authentic older row is safe
to replay, not evidence of freshness. Backups contain only the authoritative vault;
cache writes do not advance its revision or alter pending claims. Cache ciphertext
length and file growth disclose approximate projection size; this derived cache
is not fixed-size padded like the authoritative vault. Cache-enabled
databases set a 16 MiB growth ceiling calculated from the actual SQLite page size,
in addition to the existing database/journal file-size checks.
Only ciphertext is sent to SQLite, including rollback journals. There is no
plaintext seed/password SQL parameter, SQL temporary table or plaintext file.
Oversized blobs are suppressed by a SQL length projection before Rust copies them.

The pinned bundled SQLite uses exclusive ownership, DELETE rollback journals and
synchronous=EXTRA, read back and checked. In this journal mode EXTRA adds a directory
sync after journal removal. A completed backup is a portable single database file;
an interrupted operation may still have its recovery journal and must be opened
with it intact. Opening a live file for a second owner fails. A validated update
is committed before publishing in-memory state. An ambiguous write poisons the
handle, including secret/read/backup APIs; close and reopen with a trusted receipt.
Backup-destination failures do not poison the unchanged source wallet.

Address issuance derives a candidate, advances the exact scope/family counter,
encrypts and commits, then returns `IssuedAddress` with its index and checkpoint.
Death before commit leaves the old index; death after commit can leave a skipped
index but never rolls back that reservation in the same valid file. No address
is returned from a failed write. Counter/revision exhaustion returns an error.
Password rotation uses the same transaction-before-memory contract.

`WalletDirectory::open` canonicalizes an existing trusted directory. Wallet names
are bounded safe ASCII components with an added .monw suffix; traversal, separators,
drive syntax and Windows device names are refused. Creation uses create_new and
never replaces existing files, even incomplete files from interrupted creation.
The main database is opened with SQLite NOFOLLOW; symlink/non-file targets and
oversized database/journal files are refused. New Unix files request mode 0600.
Windows files inherit directory ACLs. Use a local filesystem and a private directory
whose parent/path entries are protected against hostile writers. These checks
are not a defense against another process with equivalent filesystem privileges.

Flush durability depends on the OS/filesystem/device honoring synchronization.
Crash tests terminate processes without destructors; they do not simulate physical
power removal or defective hardware. Do not manually discard recovery journals.
Incomplete files are preserved and rejected, not silently overwritten or repaired.
Raw copying an open database is not the backup API.

## Creation, backup and recovery

- `WalletStore::create` consumes a caller-attested unused Seed. Do not use it to
  reset an already-used seed's counters. Existing seed histories require recovery
  work. The library cannot infer whether arbitrary imported seed bytes were used.
- `checkpoint()` returns wallet identity, network and current revision. Preserve
  this public receipt independently of the wallet file for later verification.
- `open` requires that trusted receipt, a password and a directory/name. It checks
  exact identity/network and a revision at least as new as the receipt. Reading a
  receipt from the same replaceable file does not prove identity or freshness.
- `next_address(account, scope, kind)` atomically reserves an index before returning
  its address and fresh checkpoint. Save the checkpoint and issuance records.
- `backup` writes a new encrypted snapshot under its own password/salt/nonce and
  returns its snapshot checkpoint. Existing destinations are refused. A backup
  cannot be opened as a live wallet just by renaming/copying it.
- `recover` authenticates a backup against its trusted snapshot receipt, decrypts
  it and creates a new encrypted live file with a new password and the same wallet
  identity. Existing destinations are refused. Recovery-required stays persisted.
- A restored wallet refuses address issuance until `finish_recovery` commits a
  `RecoveryPlan::from_trusted_scan`. The caller must supply ALL known accounts,
  including post-backup accounts, and exact high-water counts from trusted scans/
  issuance records. Every saved counter must be present and may only increase.
  The caller also supplies the highest independently known revision. The new
  revision advances beyond it before issuance resumes. No chain scan or network
  connection happens automatically, and merely waiting does not unlock issuance.

The recovered seed preserves both derivation domains and their key material.
An older backup cannot know addresses issued after its creation. A valid scan/
issuance plan is a trusted input, not something the encrypted file can prove.
Without fresh external information, restoring a snapshot cannot guarantee absence
of address reuse or detect a complete valid-file rollback. Duplicating live wallet
files for independent simultaneous use is likewise not safe index coordination.
Checkpoints are identity/revision floors, not proofs of one global history or
protection against same-revision forked copies of a wallet.
Account discovery/gap policies and trustworthy receipt storage remain application
and recovery responsibilities; this API does not pretend to have scanned a chain.

Dropping the owner closes the store and releases its zeroizing seed/key buffers.
`expose_seed` is an explicit secret escape for signing integration; caller copies
remain caller-owned. The memory-hygiene limits in wallet.md still apply. Password
rotation does not revoke older backups or encrypted filesystem versions that can
still be opened with their old passwords. Secure deletion, swap/core-dump protection,
mnemonic recovery and secure backup media/UX are not claimed by this implementation.

## Test evidence

Tests cover encrypted 32/64-byte seed round trips, all address families/scopes,
persisted counters, nonce refresh, wrong passwords/identities/networks, revision
rollback, exclusive ownership, password changes, no-overwrite behavior, unsafe
names, malformed/truncated/oversized data, header/tag tampering, stale/incomplete
recovery plans, capacity/index exhaustion and poisoned handles after SQL failure.

Child processes exit immediately before or after COMMIT for address reservation,
password rotation and backup creation. Reopen reconciles pre/post states, old/new
credentials and incomplete/complete backup files. Raw files/journals are checked
for the public test seed, with no plaintext seed found.

Schema regression tests cover prefixed tables, mixed-case names, views, indexes,
triggers, analysis metadata and rejection of tampered backups without creating a
destination. Process tests exit before/after committing injected table/trigger
schemas: uncommitted schema changes recover to the intact wallet, while committed
unexpected schemas fail closed with the encrypted envelope preserved. The recovered
clean wallet retains its checkpoint and next address index; database/journal scans
check for the public test seed and password. These tests open no sockets.

`tools/wallet_storage_reference.py --check` independently regenerates the committed
public envelope through an existing PyNaCl/libsodium installation. Rust derives
the same key, decrypts and validates its seed, counters and header. The tool never
installs packages or accepts user secrets. Its fixed public passwords, salts,
nonces and seeds must never be used for funds.

Use the existing private release build/scan pipeline. Independent crypto/storage
review, cross-platform and hardware-failure qualification, wallet discovery/UI and
complete transaction/note-state handling remain release work.

Automatic proof attempts use the backward-readable [`MNRPEND2` pending subformat](service-scheduling.md)
inside the existing authenticated envelope. Legacy `MNRPEND1` records remain readable;
older binaries reject tagged wallets. Attempt tags survive byte compaction and
cannot be removed by ordinary unsigned cancellation.
