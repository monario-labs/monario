# Offline node block import/export commands

`monario-node blocks-export` and `blocks-import` expose the validated
[block-transfer API](block-transfer.md) for existing chain databases. They
authenticate the existing persistent identity, hold its exclusive ownership,
validate the manifest/profile and enforce the existing chain-metadata guards.
They never create a chain database, construct genesis, search a nonce, create a
node runtime, install signal handlers or activate a transport.

## Commands

Both require the existing independent identity pins, protected password stdin and
manifest:

```text
monario-node blocks-export --directory PRIVATE_DIR --profile PROFILE --public-key PUBLIC_KEY --revision REVISION --password-stdin --manifest node.json --block-file page.monb --after ANCHOR
monario-node blocks-import --directory PRIVATE_DIR --profile PROFILE --public-key PUBLIC_KEY --revision REVISION --password-stdin --manifest node.json --block-file page.monb
```

These are usage shapes with placeholders, not commands executed by this task.
Use the normal non-terminal framed password input; no password argument or
environment variable is accepted. Stop the active node before administration.
Both commands reject `--enable-network` and submission-inbox flags. Import rejects
`--after`; export requires a 64-character lowercase hexadecimal cursor.

`--block-file` is a single ASCII basename of at most 64 characters with the exact
`.monb` suffix. It is jailed inside the existing private node directory. Traversal,
separators, device names, leading/trailing/consecutive dots and nonregular inputs
fail. The manifest and chain database cannot be used as the block file, including
case-insensitive name matches. Existing trusted-directory/ancestor and Windows ACL
preconditions still apply; this is a same-operator local interface.

Export creates a **new** file without overwrite, including refusal of existing
files, directories and links. Unix output mode is 0600. It streams at most 128
best-chain successors of `--after`, syncs the completed file, syncs the containing
directory on Unix and checkpoints the source before reporting success. The source
chain and encrypted identity are unchanged. At the best tip, an empty page is valid.
An old cursor removed from the best chain is refused.

Import opens an existing regular file read-only. Unix hard links are rejected,
and the opened file's device/inode are compared with the directory entry. Windows
reparse points are rejected; Windows hard-link detection is not implemented.
Input size must be 74..384,000,586 bytes, the fixed maximum page envelope. Reads
also have an absolute ceiling; the core checks each block length before allocation.
It verifies the exact profile/anchor, canonical framing, every new block and all
normal monetary/consensus rules. Known records require authenticated exact-byte
comparison. Imported side branches compete by validated chainwork.

Both optionally accept `--checkpoint TRUSTED_HEX`. As for `check`, this must be an
independently trusted state-cache commitment. It is never taken from the page or
auto-selected; missing/corrupt pins fail without fallback. Omit it for full replay.
See [checkpoint trust](checkpoint-cli.md).

## Receipts and failure recovery

JSON receipts retain `profile`, `public_key` and identity `revision`, and add:

- `operation`, `block_file`, `blocks`, and `end` (the last contiguous record).
- Import-only `accepted` and `known` counters; these are null for export.
- Current `validated_tip`, decimal-string `height`, and `network_started: false`.
- The supplied `chain_checkpoint` (or null) and `full_chain_replay` startup mode.

`end` can differ from the selected best tip. The supplied checkpoint is a startup
trust anchor, not a newly created commitment. Receipts are local observations,
not signed network certificates, freshness guarantees or wallet claim releases.

Imports commit valid blocks individually. A malformed/truncated page or failed
output can follow durable progress; errors do not imply whole-page rollback.
Reopen/check the chain and retry the same complete page: authenticated known
records are skipped without duplicate effects or rewards. On success the chain
WAL is checkpointed before the receipt is printed.

Failed/interrupted exports can leave an empty, partial or complete file. No
cleanup or overwrite is automatic. Preserve/inspect it and use a fresh output
name for a new export. A missing receipt alone does not establish whether the file
completed. Receipt-write failure can follow a fully synced file or committed import.
No operation opens a wallet, signs again, cancels a transaction or releases claims.

## Verification

Focused CLI tests cover command-specific flags, filename jailing, wrong credentials,
no overwrite, bounds, nonregular files, Unix links, missing/forged chain metadata,
heavier-fork import, exact retries, malformed pages with committed prefixes and
explicit checkpoint startup. Test seams panic on any signal/transport activation.
Receipt output failures preserve recoverable files/commits. Child processes die
before credentials and after completed import/export but before acknowledgment;
reopening preserves identity and validated state. Underlying transfer tests cover
mid-body/after-prefix process death and real signed/private block interoperability.
These are process-crash tests, not power-loss certification for every filesystem.

Qualification passed 246 targeted tests on Windows and 243 on rootless isolated
Linux: 91 chain, 135/132 OS-specific node-library, 18 verifier and two node
executable tests per platform. Two existing verifier fixture generators remained
ignored while stored fixtures were verified. Other workspace targets were compiled,
not all rerun. Formatting, strict Windows workspace Clippy and all 156 pinned
RandomX source checks passed. Final scans covered 183 release artifacts per
platform for local UTF-8/UTF-16 paths. The four changed source files matched
byte-for-byte across platforms.

No genesis, nonce search or live network is launched. Independent production
review and operational/load qualification remain outstanding.
