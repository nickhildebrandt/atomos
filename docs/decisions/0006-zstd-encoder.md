# 0006 — The compressor is zstd, written in Rust, under measured bounds

**Date:** 2026-09-20 · **Status:** superseded by [0008](0008-link-libzstd.md) ·
**Paragraphs:** §3, §4, §7, §13; master prompt sections 4.1 and 17; D-09 ·
**Follows:** [0005](0005-own-squashfs-writer.md); `Q-007` · **Superseded
by:** [0008](0008-link-libzstd.md)

> **Superseded.** This decision existed because §3 forbade linking C. That rule
> was reversed on 2026-09-20, so the premise is gone and libzstd is linked —
> see [decision 0008](0008-link-libzstd.md). What remains true below is the
> reasoning about image size being the scarce resource, which is why gzip was
> rejected and still is.

## Context

Decision 0005 removes the C dependency of the squashfs *format*. It does not
answer what compresses the blocks, and that is the larger half of the work: the
container format is small, stable and specified; a competitive zstd encoder is
neither small nor easy.

Measurement 0001 established that no pure-Rust zstd encoder on crates.io clears
§4's bar — `ruzstd` decodes only, and every encoder sits at 0.0.x/0.1.x with a
few thousand downloads against 393 million for the C binding.

## Decision

**zstd.** Not gzip.

Image size is the constraint the whole product lives under: the entire root
filesystem sits inside the `.efi`. Measurement 0001 put gzip at 7.67 % larger
than zstd-15 on a real rootfs. A gzip-first fallback through `miniz_oxide` was
proposed as a way to have something working with no C from day one, and is
**rejected as the shipping target** — a temporary state of that kind becomes
permanent, and the cost is paid in the resource we have least of.

The **compressor trait** from decision 0005 is kept. It exists to make the
encoder independently testable, measurable and swappable. It does not exist to
make gzip an acceptable end state.

### Bounds, measured

Optimisation is a day-one requirement, not a cleanup pass. Both numbers are
measured against a real Debian root filesystem produced by our own build path,
and recorded in `docs/measurements/`:

| Property | Bound |
| --- | --- |
| Compression ratio | Single-digit percent worse than C zstd at the same level is acceptable. **Double-digit is not.** |
| Build wall clock | At most roughly **50 % longer** than the C zstd path for the same rootfs |

The baseline from measurement 0001 on the reference machine: **267.69 MiB in
7.0 s** at zstd-15. So the encoder has to land inside roughly 280 MiB and
roughly 10.5 s on that input and that hardware.

### When the bounds are missed

They are not quietly relaxed. The responses, in order of preference:

1. **Parallelise across blocks.** squashfs compresses 256 KiB blocks
   independently, so this is the cheapest available factor and should be there
   from the start rather than retrofitted.
2. **SIMD where available**, behind runtime detection — the match finder and the
   hashing are where it pays.
3. **Lower the compression level**, and record what was traded away: the level,
   the resulting size, and why the previous two were not enough.

An encoder that is 20 % worse on ratio costs more image size than the rejected
gzip fallback would have. Missing the ratio bound is therefore not a small
failure, and the third response is a last resort with a written justification,
not a knob.

### Evaluating existing work

Existing pure-Rust zstd implementations may be used as a starting point or as a
dependency, subject to §3 — pure Rust, no C, no `-sys` crate, no `cc` build
step — and subject to the same measured bounds. The evaluation is written up in
`docs/measurements/` in the same form as the `backhand` evaluation: what was
measured, on what, with the command lines and the raw numbers.

§4 applies to adopting one as a dependency: a crate at 0.0.x with a few thousand
downloads does not become acceptable because it is convenient. Using one as a
*reference* while writing our own carries no such constraint.

## Alternatives

| Alternative | Why not |
| --- | --- |
| gzip via `miniz_oxide` | 7.67 % larger images, in the resource we have least of. Proven and available, which is exactly what makes it dangerous as a "temporary" state |
| C zstd through `zstd-sys` | The dependency decision 0005 exists to remove; banned by name in `deny.toml` |
| xz / lzma | Better ratio than zstd, far slower to compress, and the pure-Rust situation is no better |
| Adopt a 0.0.x pure-Rust encoder wholesale | §4 rules out the exotic-and-unproven, and this one sits in the trust path of every shipped image |

## Consequences

- `atomos-image` gains a second substantial piece of work beyond the container
  writer, sequenced separately and measured on its own.
- The encoder is the one place in the codebase where performance work is
  required up front rather than after profiling, because the bounds are external
  constraints rather than preferences.
- The differential test has two oracles: `mksquashfs` for the container, and the
  C zstd decoder — or any conforming decoder — for the payload. Our output must
  decode correctly under an implementation that is not ours.
- RFC 8878 is the specification. Unlike the byte-identity goal it replaces, it is
  a fixed, public target.
