# Windows signal-test coordination

The signal fixtures use owned child processes, public test credentials and
encrypted in-memory transports. They do not bind sockets, launch genesis or
search nonces. Production signal registration and shutdown assertions remain
unchanged.

## Reproduced failure and fix

The concurrent Windows run with diagnostic capture reproduced the crash case reporting exit code **0**
instead of **83**, followed by shared-test-mutex poisoning in other node tests.
A lightweight regression then forced the owned receiver to exit before the
helper called `WaitForExit`. It reproduced the same incorrect zero immediately.
The helper had not retained its `Process.Handle`; Windows PowerShell could lose
the child's exit status, and `exit $null` silently became success.

The helper now retains the owned process handle immediately after launch and
keeps it until final disposal. Both early-exit and normal completion paths capture
the exit code and reject a missing value explicitly. The regression repeats eight
real signal-triggered exit-83 workers, with a deliberate delay before waiting;
every iteration must report exactly 83 and leave no shutdown-success marker.

The burst receiver previously slept for 250 ms after observing its stop flag.
That did not guarantee that the sender had finished issuing four notifications.
A new regression deliberately pauses the sender for five seconds after the
first notification and checks that the receiver remains alive before each send.
With the old receiver, the Windows helper failed with `Owned worker exited before
signal burst completed`; the receiver had already completed successfully.

The receiver now waits for a completion marker written only after all sends.
Both Windows and Unix senders follow this protocol. The wait is bounded at
15 seconds; a missing marker fails the test instead of hanging indefinitely.
The delayed case retains the real fixed-nonce block validation, pending encrypted
transport state, shutdown, database ownership and exact durable-tip checks.

The Windows sender also acknowledges its own broadcast notification through a
native callback and `AutoResetEvent` before proceeding. It stays attached until
the owned worker has been reaped and detaches only in final cleanup. This removes
a separate unsafe ordering: Windows broadcasts group-zero notifications to every
process sharing the console, and detaching resets the helper's handler table.
See Microsoft's [event targeting](https://learn.microsoft.com/en-us/windows/console/generateconsolectrlevent)
and [handler reset rules](https://learn.microsoft.com/en-us/windows/console/setconsolectrlhandler).
No extra sleep substitutes for notification acknowledgement.

## Security and crash coverage

- The helper compares the readiness PID with its own child, then checks that
  exactly the child and helper share the attached console before signalling.
  A forged readiness PID is rejected before any signal or completion marker;
  final cleanup terminates and reaps the owned child.
- Four independent lightweight probes each send 128 notifications through the
  production stop-flag handler. The receiver stays alive through the last send.
- The real-chain fixture exercises delayed and ordinary bursts, graceful stop,
  transport error, intentional exit 83, forced process death and conflicting
  handler registration. Recovery reopens the chain and identity, validates the
  exact committed tip and checkpoint, and checks the trusted peer configuration.
- Graceful/error paths still require every tracked transport to be destroyed,
  peer and buffer counts to become zero, and both database owners to be released.
  Crash paths cannot publish a successful shutdown marker.
- Helper and worker output is captured in the private test directory. Failures
  include bounded diagnostic tails and native exit status. Windows diagnostic
  decoding tolerates the active legacy code page without masking test failures.

The original historical failure's full trace was not retained; its exact cause
cannot be established retrospectively. The fresh concurrent failure and the
lightweight exit-status regression provide retained evidence of the current
defect. The delayed-burst regression establishes the separate receiver-lifetime
defect. Passing stress tests does not prove the absence of every possible failure.

## Final validation

On 2026-10-31, the final scanned release binaries passed:

| Platform | Node library tests | Offline CLI integration tests | Release artifacts scanned |
|---|---:|---:|---:|
| Windows x86_64 MSVC | 75 | 2 | 183 |
| Isolated Ubuntu x86_64 WSL2 | 72 | 2 | 183 |

After the full Windows run, the seven-test signal suite passed twice more,
including the real-chain crash/recovery fixture, eight exit-status probes per
run and the private-console burst/security checks. Thus the complete Windows
signal suite passed three consecutive final runs. The failed reproductions and
the earlier poisoned-mutex run are not counted as passing validation.

Linux validation used the existing rootless bubblewrap filesystem/PID/network
sandbox, the pinned Rust 1.96.0 toolchain and locked offline dependencies. It
verified an isolated network namespace with only loopback and no routes. Both
changed source files matched byte for byte between validated checkouts. Other
workspace test suites were compiled but not rerun for this focused change.

Workspace formatting, strict Windows workspace/all-target release Clippy and
verification of all 156 pinned RandomX source files passed. The dedicated Linux
toolchain does not contain Clippy; Linux lint validation is not claimed. All 183
final release artifacts on each platform passed the local UTF-8/UTF-16 path scan.
Development logs/caches are not distribution artifacts.

No genesis, nonce search, mining, listener bind or live peer connection was
launched. This is test-platform qualification, not an independent security audit;
the previously reported host compromise still requires an independently reviewed
clean-system rebuild before real secrets or release distribution.
