# Finality, checkpoints and 51% resistance

**Status: no consensus finality and no 51% protection are implemented.**
The chain still follows chainwork and the existing reorg rules. An opt-in **local**
[finality pin policy](finality.md) can warn or refuse a branch that drops a pinned
block; it is local configuration, can be bypassed by the operator, and does not
change what other nodes accept. Trusted checkpoints authenticate state recovery;
they are not finality checkpoints and do not prevent a later heavier-chain reorg.

This document exists so the decision is made explicitly rather than pretending a
recovery checkpoint is a security guarantee.

## Current behavior

- The best chain is selected by accumulated chainwork.
- A reorg replaces a suffix when a heavier valid branch is presented.
- `TrustedCheckpoint` / `--checkpoint` pins an authenticated state commitment for
  recovery. A bad or missing pin fails closed; it never silently falls back.
- An optional `--finality-pin` adds a **local** `(height, hash)` pin in `warn` or
  `refuse` mode. A signed pin needs a threshold of configured signer signatures.
  This policy is not consensus and does not bind other nodes.
- The pin does not vote on-chain, mint a reward or alter chainwork. It constrains
  only a node that explicitly installs it.

## Threat model

| Attack | Current outcome |
| --- | --- |
| Short reorg by a miner with more work | Follows chainwork; the displaced suffix is reversed. |
| Long-range rewrite below a trusted checkpoint | Recovery still authenticates from the pin, but a node without the pin cannot distinguish the branches by trust alone. |
| 51% sustained majority | Can reorg and censor within the existing rules. |
| Eclipse / peer isolation | Out of scope for finality; needs peer diversity and operational controls. |
| Key compromise of a finality-pin signer | Local `refuse` pins could be forged or withheld; thresholds and explicit operator trust roots bound the impact. No consensus signer set exists. |

## Option A — operator-signed checkpoints (weak subjectivity)

A checkpoint is `(height, block_id, chainwork, signer_set, signature)`.

- The trust root is a set of public keys committed to at genesis or configured
  explicitly by the operator.
- A node may be configured to refuse a best chain that does not include a valid
  checkpoint at or below a minimum height.
- This is **weak subjectivity**: a new node must obtain a recent checkpoint from a
  trusted source. It is not trustless.

Tradeoffs:
- A compromised threshold can finalize a wrong branch or halt the node.
- Honest signers can be coerced; the scheme does not remove social trust.
- Key rotation, revocation, checkpoint freshness and clock skew need explicit rules.
- Enforcing it changes consensus behavior and can split the network. It requires a
  coordinated activation height and a genesis-level commitment.

## Option B — depth-based reorg limit

Reject branches that disconnect more than `N` blocks.

- Simple to describe, but unsafe without a global agreement: honest nodes can
  permanently split after a legitimate deep reorg.
- A fixed `N` is not a finality proof and can be gamed near the boundary.
- Not recommended as a standalone rule.

## Option C — threshold attestations without enforcement

Operators publish signed checkpoints; nodes compare and alert, but never reject.

- No consensus change and no new split risk.
- Useful for monitoring and manual incident response.
- Provides no automatic protection against a determined attacker.

## Option D — proof-of-stake finality

Out of scope: it changes issuance, validator selection, slashing and the security
model. It must not be described as a small patch to the current chain.

## Recommended staged path

1. **Phase 0 (today):** keep chainwork and recovery checkpoints exactly as they
   are. Do not claim finality or 51% resistance.
2. **Phase 1:** add signed checkpoint *attestations* that are never enforced.
   Provide offline verification, explicit trust roots, rotation rules and tests.
   Use them for operator alerts and audits only.
3. **Phase 2 (only after review):** add opt-in enforcement at a genesis-committed
   activation height, with a threshold signer set, explicit freshness rules,
   replay domain separation, rotation/revocation and a documented split-risk
   analysis. Default remains off. Fail closed on a missing or invalid required
   checkpoint.

## What any future scheme must specify

- Exact signature domain and chain/profile binding.
- Checkpoint height, block id, chainwork and freshness window.
- Signer set, threshold, rotation and revocation.
- Behaviour on conflicting valid checkpoints (halt vs. choose by height).
- Behaviour for new nodes that have no checkpoint.
- Activation height and upgrade rule.
- Tests for forgery, replay, rollback, conflicting checkpoints, key compromise,
  partial availability and process death.
- An independent review before any enforcement.

Until those decisions are made, no code path in this repository enforces
finality or claims 51% protection.
