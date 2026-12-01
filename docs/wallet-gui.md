# Monario desktop wallet

`crates/wallet-gui` is a native desktop front end for the existing `monario-wallet`
and `monario-node` command-line tools. It is a **subprocess boundary**, not a second
implementation of the protocol:

- it never links consensus, storage, secret-key or transport internals;
- it never creates genesis, a chain database, a listener or a network on its own;
- it never reimplements signing, scanning, RandomX or transaction validation;
- it passes passwords only through the documented non-terminal stdin frames.

The GUI is pre-launch software. It does not make Monario launch-ready, and it is
not an independent security review. No trusted pre-incident baseline exists.

## Running

See [Desktop testnet preview](desktop-release.md) for native packages and build
instructions. New installations start on Testnet. The top bar switches between
Testnet, Mainnet and Regtest when the wallet jobs and node are idle. The app
locks and restores separate saved settings for the selected network.

Build the helpers and the GUI, then keep the three executables together:

```text
cargo build --offline --release -p monario-wallet-cli -p monario-node -p monario-wallet-gui
```

The GUI resolves `monario-wallet` / `monario-node` in this order:

1. `MONARIO_WALLET_BIN` / `MONARIO_NODE_BIN` (absolute path to a regular file);
2. next to the GUI executable;
3. `PATH`.

No shell is used. A missing helper is a visible error; the GUI does not guess.

## Screens

| Screen | Purpose |
| --- | --- |
| Overview | Confirmed transparent/private balance, validated tip, latest receive address, node status, recent activity. |
| Send | Show the confirmed transparent and private pool balances, automatically select mature unreserved inputs up to 2048 transparent inputs (manual override is optional), build a `version:1` request, sign it and hand the exact bytes to the pinned inbox in one Send action, inspect delivery/chain state, and export signed bytes. A failed hand-off retries the same signed transaction; it never signs a second one. |
| Receive | Generate transparent/private addresses at the top with the new address and copy action directly below, review incoming receipts by type with newest-first paging, label and search issued addresses, export/import labels, and read the derivation/recovery explanation. Balances stay on Overview and Send. No seed or private key is exported. |
| Mining | RandomX mining over a validated chain, with a hardware-bounded worker count, shared 256 MiB cache, solo and custom-pool modes, and live status. |
| Node | Create/verify a local node identity, validate and write an explicit pinned peers manifest, create a pinned submission inbox, start the runtime, stop it cleanly, inspect the live snapshot, review untrusted discovery candidates, pull validated pages from an explicitly configured remote scan endpoint and inspect the stderr tail. |
| Settings | Appearance (System/Light/Dark), active wallet selector, password rotation, encrypted backup, bounded account discovery, helper resolution, honest limitations. |
| Tools | Section tabs for wallet snapshot, message, sign, verify, result and a read-only console. Offline only; no key export or network action. |

Onboarding has three explicit modes: create, open an existing wallet with its public
selector, or recover a new wallet from an encrypted backup plus the backup receipt's
wallet id and revision. Recovery keeps the issuance lock until trusted scan
verification.

Account discovery runs the offline `monario-wallet discover` gap-limit scan with an
explicit gap, start and maximum window. The GUI shows the final window, saturation,
observed transparent indices and confirmed balances, and labels the observation as
a lower bound.

The top-bar wallet menu keeps up to 12 recent public wallet selectors on this
machine. It can switch to a saved wallet, open another wallet file, or start a new
wallet; switching always returns to the lock screen so the password is required
again. Receive labels are keyed by the full receiving address and stored in the
app profile, not in the wallet file. Export labels before moving to another
computer and import them there. The encrypted wallet backup and recovery receipt
restore the wallet store's issued addresses, derivation indices and balances. It issues no address and writes no cache.

After unlock, the Receive screen runs the read-only `monario-wallet addresses`
listing asynchronously. It shows the newest 20 already-issued receive addresses
without reserving a new index. The normal validated balance scan supplies the
transparent/shielded totals and up to 50 confirmed unspent incoming receipts;
spent items are not presented as complete history and shielded entries never show
sender identity. Small windows use explicit section tabs so the balance, incoming
funds, address creation, issued addresses and received notes remain reachable.

When no checkpoint is configured, the managed node starts once with
`--write-checkpoint`; the GUI saves the public commitment it emits for both node
startup and wallet scans. Ordinary balance and spend scans then open the chain from
the authenticated snapshot and read only later blocks. The first start still
performs full chain validation, and adopting the checkpoint rebuilds the
wallet-scan cache once because its context changes.

Opening Send also starts a bounded helper process. It opens the chain, restores
the spendable projection, warms the Orchard proving key and emits the normal
inputs inventory, then waits for one construct request. While waiting it releases
the exclusive wallet store, so background wallet scans remain available. Clicking
Send reopens the store, constructs with the already-open chain and submits; it does
not pay historical chain replay or key generation again. The helper is killed on
lock, wallet or network change, node stop, leaving Send, and application exit. A
helper failure falls back to the normal one-shot construct path.

## Subprocess contract

Every action builds a bounded argument vector and a bounded stdin payload:

- wallet and node arguments are validated in the GUI and again by the CLI;
- passwords are 12–1024 bytes and are encoded as `u16` little-endian length plus
  exact bytes, then EOF; they never appear in `argv` or the environment;
- stdout is parsed as JSON with a 256 KiB bound; stderr is truncated for display;
- helper output and status snapshots are never trusted for consensus decisions.
  The CLIs remain authoritative.

The GUI persists only public selectors and UI settings:

- wallet directory, name, network, wallet id and revision;
- node directory, profile, public key, revision, inbox name and file names;
- chain source paths, profile, optional checkpoint pin and scan windows;
- mining address, workers, network and the explicit-network checkbox.

Passwords are held in `Zeroizing<String>` values, are cleared on lock, and are not
written to the settings file. The settings file is private (`0600` on Unix) and is
written atomically.

## Clean node shutdown

`monario-node run` / `mine` accept `--status-file NAME.json` and
`--stop-file NAME.stop`. Both are bounded names inside the identity directory.

The GUI writes the status snapshot to `gui-status.json` and, on stop, creates the
regular file `gui.stop`. The node loop checks for that regular file at most every
250 ms and requests its existing clean-shutdown path. The GUI waits up to eight
seconds, then kills only if the process does not exit, and reports the distinction.
A stale stop marker is removed before a new launch. Symlinked or non-regular
markers are ignored.

`Ctrl-C` / `SIGTERM` continue to work in a terminal. The stop file is an additional
control channel, not a replacement for signals.

## Remote page bootstrap

The Node screen can fill the local chain from a node started with `--enable-scan`.
The operator enters the numeric `HOST:PORT`, the 64-hex token file name under the
chain directory, the node's published `scan_public_key` and a per-pull block
limit. The GUI runs the chain-only `pull-remote` command; no wallet or password
is opened.

- Every page is fully validated and durably committed before progress advances.
  The remote source can withhold data but cannot forge a block.
- Repeat the pull to continue past the block limit, then run Balance to scan the
  updated chain.
- A non-loopback endpoint requires the pinned scan key; the key is mandatory for
  every pull and uses the encrypted, authenticated Noise transport. There is no
  plaintext fallback, and a key mismatch fails closed.
- The token and watched-address data boundary is the same as the CLI: the request
  contains only a height range, not addresses or scripts.
- This is a full-validation bootstrap, not a bandwidth-light light client or a
  finality proof.

## What the GUI cannot do

- It cannot create a chain or genesis. `run` and `mine` require an existing,
  independently validated chain database and manifest inside the node identity
  directory. After wallet unlock, the GUI can start only the ordinary node runtime
  when auto-start is enabled, the manifest and initialized database exist, and
  the peer source is valid. The signed bundled Testnet list can supply peers for
  its matching profile; other profiles need at least one pinned peer. It stops its
  managed node when the wallet window closes; it does not install a login service
  or add firewall rules. Inbound connections stay off unless explicitly enabled
  in the peers manifest, which may cause Windows to ask for firewall permission.
- It cannot discover peers automatically. The runtime advertises only already-pinned
  peers one hop and records received candidates as untrusted in memory; the GUI
  shows them and can copy them, but never dials or promotes them. The default peers
  manifest is intentionally offline
  (`{"version":1,"profile":"…","listen":"off","peers":[]}`), and the editor
  accepts only explicit pinned IP:port addresses and public keys. Automatic
  dialing, DNS seeds and multi-hop discovery are not implemented.
- It cannot perform complete recovery discovery of unused issued addresses.
  Discovery is a bounded transparent gap-limit observation whose result is a lower
  bound; an address that was issued but never funded leaves no chain trace.
- It cannot provide a QR code; the receive screen shows a deterministic decorative
  identicon. Copy the exact text address instead.
- Custom pool setup takes a hostname or IP, port, and credential received
  directly from a Monario-compatible pool operator. This credential pins the
  pool key and authenticates the pool account. Pool payouts go to the address
  registered with that operator. The credential is passed on protected stdin
  and kept out of saved wallet settings.
- It cannot prevent a heavier-chain reorg. Trusted checkpoints authenticate
  recovery; they are not finality checkpoints and add no 51% protection. An
  optional operator/signed finality pin can refuse a local branch that drops a
  pinned block, but that is local policy, not consensus finality.

## Signed wallet updates

The Settings → Updates panel contacts the fixed Monario GitHub Releases URLs
only after the user clicks **Check for updates**. It accepts a bounded,
time-limited manifest only when its detached Ed25519 signature matches the key
pinned in the wallet. The manifest can name only a supported platform update
bundle; redirects, arbitrary hosts, stale manifests, path-like asset names,
oversized downloads, and checksum mismatches are rejected. The wallet stages
the four allowlisted Monario executables in a private, versioned per-user
directory using an atomic directory rename. It does not overwrite the running
installation or wallet data. **Update now** downloads and verifies the bundle,
then restarts into the staged version. The old process closes only after the new
executable remains alive through its startup check. If that executable exits
during the check, the current wallet stays open. Existing version directories
are retained for recovery. The next
launch from an older shortcut forwards to the newest staged version. This
release channel is explicitly Testnet; update checks are disabled for Mainnet
and Regtest. The local node must be stopped before an update can be staged or
installed.

The wallet queries GitHub Releases and selects the highest published Testnet
preview tag matching `vX.Y.Z-testnet-preview.N`. Draft releases and stable or
non-Testnet releases are ignored. The selected release must contain
`update-manifest.json`, its detached `update-manifest.sig`, and signed platform
update bundles before the wallet will offer an update. Human-readable ZIP/TAR
packages remain separate assets for first-time installation; the wallet updater
accepts only the bounded `.monupd` executable bundles. The release tag is
validated and pinned to the selected bundle download so a later release cannot
change the package between manifest verification and download.

To publish a Testnet update, create a manifest with channel `testnet` from the
four update bundles and sign its exact bytes on the Windows account that holds
the protected release key:

```powershell
python tools/create_update_manifest.py --version 0.2.0 `
  --asset windows-x86_64=monario-testnet-update-windows-x86_64.monupd `
  --asset linux-x86_64=monario-testnet-update-linux-x86_64.monupd `
  --asset macos-x86_64=monario-testnet-update-macos-x86_64.monupd `
  --asset macos-arm64=monario-testnet-update-macos-arm64.monupd
python tools/sign_update_manifest.py update-manifest.json update-manifest.sig
```

The manifest records schema `1`, a semantic version, a 30-day validity window,
the platform package basenames, SHA-256 hashes and exact byte sizes. The private
signing material is DPAPI-protected for the current Windows account and is never
included in source archives, wallet builds, or release assets. This key was
created on the current Windows system; before mainnet use, move release signing
to a clean offline signing device and rotate the pinned public key through a
separately reviewed wallet release.

## Validation performed

- `cargo fmt --all -- --check`
- strict workspace Clippy (`cargo clippy --workspace --all-targets --offline`)
- GUI library tests: command/frame construction, password redaction, amount
  parsing, request/recovery/discovery/fee-estimate encoding,
  registration/schedule encoding, coin filtering, checkpoint parsing, program
  resolution, bounded status parsing, private file helpers, peer-manifest
  validation and settings sanitization — 21/21 in debug and in the scanned
  release harness
- node library suite — 226/226 in debug and in the scanned release harness, now
  including the peer-candidate exchange, RPC and stop-file tests
  including the bounded stop-file test
- scanned wallet-cli release harness — 71/71
- chain library suite — 103/103, including active-branch-only fee samples
- locked private release build with `tools/build_private.py` — 270 artifacts
  scanned for local UTF-8/UTF-16 paths

Tests use no live network, no nonce search, no genesis and no bound listener.

## Known gaps

Automatic peer dialing, DNS seeds and multi-hop discovery are deliberately absent;
address exchange stays one hop and operator-reviewed. Production-scale performance
testing and an independent security audit remain open. The root, chain id and
difficulty bits are still external launch inputs, and no genesis block exists.
Nothing here is a guarantee of launch readiness, bug-freedom, finality or 51%
resistance.
