# Persistent P2P identity and trusted peer configuration

`monario_node::transport::persistent` stores one transport identity and one trusted
configuration in a password-encrypted SQLite database. Constructors open files,
not sockets. The store has no automatic identity generation on open, no pin
learning from peers, no peer discovery, no password reset and no plaintext
fallback. The node runtime may record one-hop untrusted candidates in memory for
operator review, but they are never written into this store or dialed
automatically; see [peer discovery](peer-discovery.md). No wallet key is loaded
or reused. The [node CLI](node-cli.md) provides offline administration and explicit
startup using this API. Daemonization and an operator UI remain separate work.

## Provisioning and startup

Use an existing private local directory with `IdentityDirectory::open`. Names are
single ASCII alphanumeric/underscore/hyphen components, at most 64 bytes. Files
are named `<name>.monp`; traversal, Windows device names, symlinks and Windows
reparse points are rejected. Unix directories/files must have no group/other
permissions; new files use mode 0600. Unix hard-linked files are rejected.

On Windows, provision restrictive inherited ACLs before opening the directory.
This library does not inspect or install Windows ACLs or detect Windows hard links.
The directory and its ancestors must be protected against hostile writers and
replacement: pathname checks are not protection against an attacker controlling
the directory during filesystem operations. Use a local filesystem with reliable
SQLite locking and sync semantics. Administrator access, hardware failure and
filesystem rollback remain outside this storage boundary.

For first provisioning, parse independently trusted operator configuration with
`TrustedPeers::parse(document, expected_profile)`, then explicitly call
`IdentityStore::create(directory, name, password, configuration)`. Creation uses
OS entropy for a new X25519 transport secret and refuses every existing destination.
`TrustedPeers::empty(profile)` provides a configuration with no listening or dialing.
Creating the store never starts either operation.

Save the returned `Checkpoint` independently: it contains the consensus-profile
hash, expected public identity and minimum accepted revision. On restart, call
`IdentityStore::open` with that trusted checkpoint and a `Password` constructed
from 12..1024 exact bytes. Password length is a floor, not a strength guarantee;
use a strong independent passphrase and obtain it through a protected input channel,
not command-line arguments, environment variables, JSON, logs or wallet secrets.
Owned password/key/KDF-workspace/plaintext buffers are zeroized; caller copies,
compiler/provider temporaries, process dumps and OS memory have no full erasure guarantee.

Open authenticates the entire envelope and derives the public key again from its
decrypted secret. Wrong passwords, identity/profile mismatches, malformed data and
revisions below the supplied floor fail closed. A missing file stays missing.
No error replaces the identity, drops a pin, or silently creates a default database.

`IdentityStore::into_driver` consumes the owner and retains its exclusive database
lock for the resulting `PersistentDriver` lifetime. It copies the transport secret
only into another zeroizing identity owner, without a public secret-export API.
`PersistentDriver::run` checks the runtime's exact consensus profile before
delegating to the explicit TCP activation method. A pre-set stop flag cannot open
a socket. Tests exercise only the stopped path and memory transports.

## Configuration format and updates

The UTF-8 JSON document is at most 6,144 bytes. All fields are required; unknown
or duplicate fields, unsupported versions, trailing data and malformed JSON fail.
The following is a schema example: replace the angle-bracket placeholders with
independently trusted 64-character lowercase hexadecimal values before parsing.

```json
{
  "version": 1,
  "profile": "<expected-consensus-profile-hash>",
  "listen": "off",
  "peers": [
    {
      "address": "192.0.2.10:12345",
      "public_key": "<trusted-transport-public-key>"
    }
  ]
}
```

`listen` is exactly `"off"` or a numeric IP/port socket address. An explicit wildcard
listen address is permitted; port zero and multicast listeners are rejected.
`peers` contains at most 32 numeric socket addresses with nonzero ports and
noncontributory-key rejection. DNS, unspecified/multicast targets, IPv6 interface
scope/flow identifiers, repeated targets, repeated identity keys and the local
identity as a target are rejected. IPv6 addresses use bracketed socket notation.
Requiring distinct keys does not establish distinct operators or Sybil resistance.

`document()` exports canonical public JSON, never the private identity. Parsing a
document does not grant trust to its source: only an operator's independently
authenticated pins may be imported. The peer wire protocol cannot import or edit it.

To replace the complete trusted set, call `replace_configuration` on an unlocked
store. Removals, additions and listen changes commit together and increment the
revision with checked arithmetic. The profile and local identity cannot change.
`change_password` likewise commits atomically under a fresh salt, derived key and
nonce, preserving the identity/configuration and incrementing the revision.
Save each returned checkpoint independently before activating the resulting
configuration. Changes are offline operations; there is no live reload.

An old trusted checkpoint cannot detect rollback to an older authenticated state
at or above its floor. A checkpoint read from the same untrusted disk establishes
no freshness. A crash between database commit and saving the new independent
checkpoint leaves that protection window open. Lost passwords/keys cannot be
recovered from public pins. Old file copies remain decryptable with their old
passwords; password changes do not erase old backups. An intentional identity
rotation requires explicit new provisioning and trusted pin redistribution.

## Envelope and durable storage

The envelope is exactly 8,328 bytes:

| Offset | Content |
|---|---|
| 0 | Magic/version `MONPEER1` (8 bytes) |
| 8 | Consensus-profile hash (32 bytes) |
| 40 | Public transport identity (32 bytes) |
| 72 | Revision u64 little-endian |
| 80 | Fresh password salt (16 bytes) |
| 96 | Fresh XChaCha20 nonce (24 bytes) |
| 120 | Encrypted fixed-size 8,192-byte plaintext |
| 8312 | Poly1305 authentication tag (16 bytes) |

The fixed KDF is Argon2id v0x13, 65,536 KiB, three passes, one lane, 32-byte output.
Untrusted headers cannot select another cost or downgrade parameters. The full
120-byte header is AEAD associated data. Plaintext contains the 32-byte secret,
a u16 little-endian document length, validated JSON and zero padding. Invalid
padding, lengths, decoded identities and configurations are rejected even if
the authentication tag is valid. Public identity/profile/revision remain visible;
the secret and trusted peer list are encrypted. Fresh random nonces are used on
each write. KDF workspace consumption is temporary and explicitly wiped.

SQLite contains only this encrypted envelope, with a fixed application ID,
schema version and exactly one expected table/row. Extra schema objects, including
misleading `sqlite...` names, are rejected. Schema/envelope reads, main files and
sidecars are bounded; accepted files are at most 1 MiB. Reads bound BLOB length
before allocating. SQL statements are constant and values use bound parameters.

The owner uses exclusive locking, DELETE journaling, synchronous EXTRA, disabled
trusted schemas and in-memory temporary storage. Both identity and pins share one
transaction; plaintext never enters SQLite or its rollback journal. Changes are
reported only after commit. Any failed/ambiguous database update poisons all owner
APIs until drop and authenticated reopen. This is not a power-loss guarantee for
arbitrary storage hardware or a substitute for separately protected backups.

Process death before an update commit restores the previous complete envelope;
after commit, the new complete envelope is recovered. Interrupted initial creation
can leave an uninitialized reserved file: open rejects it and create refuses to
overwrite it. An operator must investigate and explicitly remove such a file when
appropriate; it never causes automatic identity replacement.

## Tests and remaining qualification

Tests use public secrets and temporary directories. They cover strict schema and
length/address/key bounds; wrong credentials and password rotation; stable pins
after reopening; nonce/salt changes; rollback, substitution and corruption;
missing files; malformed authenticated plaintext; extra SQLite schema objects;
name/sidecar restrictions; write poisoning; exclusive ownership; stopped driver
construction and real memory-only Noise interoperability under a persisted pin.
Process tests exit without destructors before/after creation, configuration and
password commits, reopen state, and inspect database/journal bytes for test secrets.
Unix permission/link checks are platform-specific and not exercised by Windows runs.

No test starts genesis, mines, binds a listener or connects to a live peer. Live
transport operation, independent cryptographic/protocol review, filesystem fault
injection beyond process termination, and multi-platform/production-load qualification
remain required before release. Monetary rules, 90-second ASERT/RandomX consensus,
block limits and reward allocation are unchanged.

Validation: the full private release suite passed 181 unit/integration tests and
two type-safety rejection checks; two existing fixture generators remained ignored.
All twelve identity security tests passed again after strengthening the crash-journal
password assertions. All 171 final release artifacts passed the local UTF-8/UTF-16
path scan. Strict workspace Clippy, formatting and all 156 pinned RandomX source
integrity checks also passed. Development caches/logs remain local data; distribute
only the scanned artifacts, not the whole build directory.
