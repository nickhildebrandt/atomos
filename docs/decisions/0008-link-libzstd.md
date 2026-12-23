# 0008 — libzstd is linked; we do not write a zstd encoder

**Date:** 2026-09-21 · **Status:** accepted — supersedes
[0006](0006-zstd-encoder.md); the library is Debian's, linked dynamically,
since [0039](0039-linked-against-debian.md) · **Paragraphs:** §3, §4; D-09 ·
**Supersedes:** [0006](0006-zstd-encoder.md)

## Context

[Decision 0006](0006-zstd-encoder.md) required a zstd encoder written in Rust,
with measured bounds on ratio and speed, because §3 forbade linking C. It was
the largest single piece of work in `atomos-image` and the one with the least
certain outcome: measurement 0001 established that no pure-Rust encoder on
crates.io comes close, so it meant writing one.

**§3 was reversed on 2026-09-20.** Linking an established C library is now
permitted; invoking an external command is not. That removes the premise 0006
rested on.

## Decision

**libzstd is linked.** We do not write a zstd encoder.

zstd is an algorithm, and libzstd is the reference implementation of it: a
decade of work on match finding, block splitting and entropy coding, tuned by
the people who designed the format. Rewriting it would cost a season and, on the
evidence of every existing attempt, land somewhere worse. The bounds 0006 set —
single-digit percent on ratio, 50 % on time — were an attempt to bound that
risk. Linking removes the risk instead of bounding it.

The compressor trait from 0005 is **kept where it helps testing**: it makes the
compressor substitutable in a unit test and lets the writer be exercised without
compressing anything. It is no longer a hedge against a missing encoder, and it
should not grow features on that basis.

The C library is linked into our binary, not invoked. §3's other half still
holds: nothing is shelled out.

## What this does not change

The **squashfs container writer stays ours** ([decision 0005](0005-own-squashfs-writer.md)).
The distinction is the whole point of the reversal:

| | Compressor | Container writer |
| --- | --- | --- |
| What it is | An algorithm | A file format and a set of layout decisions |
| What is hard | Matching a decade of tuning | Fidelity, determinism, and the narrow cases we need |
| Mature C implementation | Genuinely hard to beat | Correct, but general where we are specific |
| Therefore | Link it | Own it |

There is also more optimisation headroom in the writer than in the compressor,
precisely because we support one block size, one compressor, no device nodes and
write-once semantics. A general packer cannot make those assumptions; we can,
and we should from the start rather than as a later pass.

## Consequences

- `atomos-image` gains a `*-sys` dependency, which `cargo-deny` and
  `cargo-audit` will see, pin and audit like any other.
- The bounds in 0006 no longer apply: we get the reference implementation's
  ratio and speed directly, and the measurement that would have policed them is
  not needed.
- `Q-007` is answered by the reversal rather than on its own terms.
- Build-time performance work moves to where the headroom actually is: the
  writer, and reusing already-packed output for unchanged parts of the tree
  (master prompt section 25).
