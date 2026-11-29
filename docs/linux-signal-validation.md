# Isolated Linux signal and shutdown validation

The Unix signal tests were executed, not merely cross-compiled, on x86_64 Ubuntu
under WSL2 (Linux 6.18.40.1-microsoft-standard-WSL2). The native compiler was the
pinned Rust 1.96.0 (`ac68faa20`, 2026-05-25). Official compiler/Cargo/standard-library
archives were checksum-verified during provisioning. Source and cached dependencies
were copied into dedicated Linux build directories; no production wallet or node
identity was supplied. A comparison confirmed all 85 project Rust/config/tool files
matched the workspace copy used for Windows validation.

## Isolation and reproducibility

`tools/test_unix_signals.py` requires an unprivileged Linux user, bubblewrap,
Python 3, a trusted Rust 1.96.0 toolchain and a dedicated populated Cargo cache.
Native prerequisites include GCC/G++, CMake, and LLVM or GNU objcopy. Provision
these dependencies before entering the offline sandbox. The runner does not
download packages, change the user's default toolchain or use a non-isolated fallback.

From a dedicated Linux source copy:

```text
python3 tools/test_unix_signals.py --toolchain /path/to/trusted-rust-1.96.0 --cargo-home /path/to/dedicated-cargo-cache
```

Add `--full` to execute the entire private release suite. The default builds/scans
all release targets and runs the CLI signal tests from the exact scanned binaries.
It does not use a subsequent Cargo test invocation that might relink unscanned code.

Bubblewrap creates separate user, mount, PID, IPC, UTS and network namespaces,
starts a new session and dies with its parent. System binaries/libraries and the
toolchain are read-only. Only the source copy and dedicated Cargo cache are writable;
temporary/run directories are private. The caller's other home files and Windows
filesystem mounts are not exposed. Cargo is forced offline and also receives its
existing `--locked --offline` build flags.

Inside the sandbox, the runner checks that the network namespace differs from
the parent's, only loopback exists, and the routing table is empty. It does not
bring up any interface or open a socket to perform these checks. These controls
isolate the validation process; they are not a general untrusted-code security
certification or a substitute for OS patching.

## Failures found and fixed

- Node identity/CLI test fixtures inherited Unix temporary-directory mode `0755`.
  The production identity-directory validator correctly rejected them. Fixtures
  now explicitly request `0700` on Unix, without changing Windows inheritance.
  A regression check sets a fixture to `0750` and confirms CLI rejection occurs
  before credential consumption or identity creation. Production permission
  checks were not relaxed.
- The release scanner forbade `/tmp` even when it was already the intended
  normalized replacement prefix. This matched generic standard-library defaults,
  not a private source/home/username path. The scanner now skips only a source
  prefix that exactly equals its normalized replacement. Workspace, home,
  username, private parent-directory and nonstandard temp paths remain forbidden.
- The release builder now accepts GNU objcopy on Linux when an unversioned LLVM
  objcopy is unavailable, and prints Cargo's rendered compiler diagnostics instead
  of discarding them with its artifact JSON stream. Neither change skips scanning
  or permits rejected artifacts to be tested/distributed.

## Executed signal/crash cases

All transports were encrypted in-memory streams; the production CLI registration
callback and shared shutdown lifecycle were exercised. The Unix sender targets
only the PID of its own worker process inside the isolated PID namespace.

| Case | Real Unix event | Verified outcome |
|---|---|---|
| Graceful stop | SIGINT | Pending peer/transport state released; storage checkpointed and unlocked |
| Repeated stop | Four SIGINT notifications | Stop remains idempotent; cleanup and committed state preserved |
| Transport error after stop | SIGTERM | Error reported while shutdown still releases buffers/locks |
| Abrupt exit before shutdown | SIGHUP, followed by intentional exit 83 | Committed chain and identity recover without a graceful checkpoint |
| Forced termination | SIGKILL through the owned child handle | Committed WAL state revalidates after process death |
| Registration conflict | A second real handler registration | CLI fails closed without entering the transport loop |

The tests also cover startup stop races, output failure before registration,
partial encrypted input and queued frames. Each worker validates a public
fixed-nonce fixture block before readiness; there is no nonce search or mining
loop. Recovery checks the exact committed chain tip, identity checkpoint and
trusted peer set. Tests inspect owned transport destruction and queue/peer counts
on graceful/error returns; abrupt death makes no memory-erasure claim.

## Results and limits

| Platform | Full unit/integration tests | Type-safety rejection checks | Scanned release artifacts |
|---|---:|---:|---:|
| Isolated Ubuntu WSL2 x86_64 Linux | 198 passed | 2 passed | 177 passed |
| Windows x86_64 MSVC regression | 198 passed | 2 passed | 178 passed |

Two existing expensive fixture generators remained ignored on each platform.
Both UTF-8 and UTF-16 local-path checks passed. Workspace formatting and Windows
strict workspace Clippy passed; all 156 pinned RandomX source checks passed.
No genesis, mining, listener bind or live peer connection was launched.

This qualifies the executed Linux/Windows test environments only. Live TCP,
other Linux distributions/kernels, ARM/Raspberry Pi, Windows close/logoff/service
events, independent security review and production-load qualification remain
separate release work. Development caches/logs can contain local paths; only the
scanned artifacts are distribution candidates.
