# Offline proof-of-work implementation

## Implemented contract

`monario-randomx` builds the vendored v2.0.1 C++ static library and exposes owned
light-mode VMs. The v2 flag is unconditional; callers cannot supply arbitrary
flags. Modes are software-AES interpreter and secure (W^X) JIT. Full datasets,
large pages, mining loops and runtime auto-tuning are absent. One VM owns one
256 MiB cache. Drop destroys the VM before releasing its cache. Constructors
clean up the cache if VM allocation fails. VMs are neither Send nor Sync; hash
calls require exclusive access. Seed length is 1..64 bytes for upstream vectors;
the Monario verification integration requires a 32-byte branch-derived seed.
Inputs over 4096 bytes fail before hashing; this is a wrapper resource bound,
not a finalized header format. No key material is generated.

`monario-pow` implements canonical compact targets, exact work, little-endian
RandomX digest comparison (`hash <= target`), fixed-anchor ASERT, seed-ancestor
height calculation and single-preimage verification. The caller must provide
the expected target, not simply trust a header's target. Use `validate_bits`
against validated parent context before passing its returned target to `verify`.

ASERT fixes spacing at 90 seconds. Half-life, initial/anchor target, PoW limit,
anchor height and anchor-parent time are required constructor arguments. There
are no implicit launch values. For parent height p and anchor height a:

    error = (parent_time - anchor_parent_time) - 45 * (p - a + 1)
    exponent = trunc_toward_zero(error * 65536 / half_life)

The integer/fraction split uses Euclidean division, then the standard ASERT
cubic coefficients. Targets are clamped to [1, pow_limit] before rounding down
to canonical compact encoding. Work is floor(2^256 / (decoded_target + 1)).
The first anchor block itself needs the separately configured initial target.

u64 timestamps/heights are widened before subtraction/multiplication. The
signed schedule calculation fits i128 even at their maximum values. The cubic
uses u128. Target intermediates use pinned num-bigint with default features off.
Large exponents saturate BEFORE shifting; allocations never scale with an
attacker's timestamp. Non-saturated intermediates are at most 528 bits.
Unlike copying BCHN's limited-width intermediates, this handles easy targets
above 2^224. No floating-point operations occur in our ASERT calculation.

Reference: https://documentation.cash/protocol/forks/2020-11-15-asert.html
The 195 committed vectors come from tools/asert_reference.py, a separate Python
arbitrary-integer calculation. They test the shared specified polynomial, not
an independent proof that the ASERT design is economically secure.

## Seed ancestry and reorganization contract

For supplied interval E and lag L, E > 0 and 0 <= L < E:

    seed_height = floor(max(height - L - 1, 0) / E) * E

The chain-state layer resolves that ancestor ON THE CANDIDATE'S BRANCH. The
current Monario candidate derives the expected seed as

    SHA-256("Monario/randomx-seed/v1\0" || chain_id || root_id || ancestor_id)

At height one the seed ancestor is the supplied height-zero root, so this rule
is noncircular and deterministic for every profile. The seed interval and lag
are explicit network parameters bound into that profile. This is implemented
candidate consensus behavior, not an independently reviewed launch decision.
The verifier stores the actual seed bytes, rejects a mismatch before hashing,
and never changes its cache underneath a VM. Equal seed heights on two branches
do not imply equal seeds. The node will need a bounded ancestry-aware cache
manager; this synchronous library does not accept peer jobs itself.

## Tests and security boundaries

- Upstream v2 known-answer vectors, repeated VM use, distinct seeds and drop.
- Interpreter/secure-JIT equality to the same pinned vectors.
- Compile-fail checks prohibit sharing or moving VMs across threads.
- Malformed compact targets, zero/sign/overflow/noncanonical encodings.
- Easy targets, exact half-lives, fractional positive/negative schedule errors.
- u64 extremes, saturation, invalid parameters/heights and wrong claimed bits.
- 50/90/95/99% loss and 10x/100x rise direction checks, timestamp monotonicity.
- Expected-seed mismatch and insufficient-work rejection on fixed preimages.
- Equality/endianness boundaries and exact work, including maximum target.

Tests hash fixed fixture messages only. They do not search nonces, produce blocks,
mine, allocate a full dataset, launch services, or contact a blockchain.

This is not complete header or contextual block validation. The future node must
enforce canonical header bytes, parent/anchor ancestry, median/future timestamp
rules, seed derivation, maximum jobs/caches, peer quotas and cancellation. Invalid
jobs must not trigger unbounded cache creation. Low-level target acceptance does
not imply a valid block. The 90-second target alone does not establish liveness.
No blocks means ASERT receives no new parent timestamp and cannot rescue a chain
with zero miners. Economic simulations, multi-platform qualification, fuzzing
and independent native/consensus review remain necessary before release.

## Build and verification

`DurableChain::set_verification_mode(VerificationMode::SecureJit)` explicitly
selects the existing W^X JIT for subsequent checks. The interpreter remains the
default. Switching drops the prior VM/cache, is not persisted and changes no
consensus parameters or validation profile. Initial database replay occurs before
this explicit selection. Poisoned storage owners refuse mode changes.

Native x86_64 Windows MSVC and Linux GNU are configured; cross compilation and
other targets fail closed. CMake plus a native C/C++ toolchain are required.
Only Windows has been exercised in this development session. Native sources are
copied to Cargo OUT_DIR to keep upstream and vendored files unchanged.

    python tools/verify_vendor.py
    cargo test --workspace --offline --locked
    cargo test --workspace --offline --locked --release
    cargo clippy --workspace --offline --locked --all-targets -- -D warnings
    cargo fmt --all --check

Offline builds require the Cargo.lock dependencies already cached. Nothing in
the build downloads sources or installs system tools. Reproducibility across
different compiler/toolchain versions has not yet been established.
