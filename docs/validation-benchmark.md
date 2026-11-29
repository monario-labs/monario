# Validation cost benchmark

This records the measured verification cost used to judge full 5,000,000-byte
blocks. It is a **component benchmark**, not an end-to-end 5 MB block fixture.

## Environment

- Intel Core i9-14900K, 64 GiB RAM, 32 hardware threads.
- Release profile, two pinned cores (`taskset -c 0,1`).
- The proof verifier is single-threaded, so the second core bounds scheduling
  noise but does not parallelize shielded verification.
- No network, mining or nonce search is involved.

## Shielded verification

Measured with `monario_v6`'s ignored `shielded_verification_cost_benchmark`:
proof verification plus per-action authorization, excluding proof generation.

| Actions | Verify time |
|---|---|
| 1 | ~86 ms |
| 2 | ~97 ms |
| 4 | ~130 ms |
| 8 | ~199 ms |
| 16 | ~289 ms |
| 32 | ~581 ms |
| 64 | ~997 ms |

Least squares: `74.3 ms + 14.64 ms/action`. A 70-action block, the consensus
per-block cap, is about **1.10 s** on this machine.

## Transparent normal transactions

Measured with the real signed v6 fixture (`signed-v6.bin`, 184 bytes) through
`V6Verifier::verify`:

- one transparent transaction: **~0.018 ms** (18 µs);
- 10,000 transactions (the per-block count cap): **~0.18 s**;
- 27,173 transactions would fit by raw 5 MB size, estimated **~0.49 s**, but the
  10,000-transaction consensus cap binds first.

## Full 5 MB block estimate

| Shape | Verification estimate |
|---|---|
| 10,000 normal transparent transactions + 70 shielded actions | ~0.18 s + 1.10 s = **~1.28 s** |
| 5 MB filled by transparent transactions only | ~0.49 s by size; the 10,000-transaction cap reduces the accepted count |
| 70 shielded actions, no normal transactions | **~1.10 s** |

These numbers cover transaction authorization and shielded proof verification.
They exclude block framing, merkle/commitment construction, contextual UTXO and
service-record checks, SQLite commit, disk I/O and peer propagation. The
end-to-end harness below measures those excluded costs for transparent traffic;
the shielded entries remain component measurements.

## End-to-end 5,000,000-byte block (transparent)

`crates/v6/tests/full_block.rs` builds a real durable chain and submits a block of
**exactly 5,000,000 bytes** holding the full **10,000 transactions** allowed by
the count cap (9,999 payments plus the coinbase). Run it explicitly:

```sh
cargo test -p monario-v6 --offline --release --test full_block -- --ignored --nocapture
```

Measured 2026-11-12 on Windows with an Intel Core i9-14900K and 64 GiB RAM,
release profile, no core pinning (the component numbers above used pinned Linux
cores). Two consecutive runs:

| Phase | Run 1 | Run 2 |
|---|---|---|
| 9,999 payments signed (9 outputs, then 10 outputs) | 3,700 ms | 3,758 ms |
| Candidate assembly, full body validation, encode | 3,940 ms | 4,818 ms |
| `submit_encoded`: decode, full revalidation, SQLite commit | 3,142 ms | 3,529 ms |
| Reopen and fully replay all 102 fixture blocks | 70,498 ms | 67,626 ms |

Shape of the measured block:

- 9,999 distinct transparent transactions, one input and 9-10 outputs each, with
  real P2PKH signatures derived from a public constant test seed;
- 6,037 transactions widened from nine to ten outputs to reach the size cap, with
  the remaining 80 bytes carried in the coinbase's public extra data;
- the coinbase occupies the 10,000th transaction slot.

At the transaction-count cap, cryptographic verification is not the dominant
cost. The measured assembly and submission are dominated by framing, UTXO and
overlay bookkeeping for roughly 90,000 created outputs, merkle/commitment
construction and the durable commit. Reopening is dominated by re-validating the
whole fixture chain from scratch.

This is one machine, a pre-launch fixture and transparent traffic only. It is not
an audit, a capacity guarantee or a shielded-block measurement.

## Interpretation

At 90-second spacing, the measured cryptographic work for a maximal shielded
block is about 1.1 s, or roughly 1.2 % of the interval on this desktop. Adding the
10,000-transaction transparent cap gives about 1.3 s. A node roughly 10× slower
than this desktop would still spend about 13 s per maximal block, leaving room
for propagation and storage.

This is pre-launch evidence, not an independent audit or a production capacity
guarantee. It must be repeated on the intended modest reference hardware and with
a full end-to-end block-validation harness before release.
