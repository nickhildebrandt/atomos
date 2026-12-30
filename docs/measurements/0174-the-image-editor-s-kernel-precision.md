# 0174 -- The image editor's kernel precision: single precision against 16 bits

**Date:** 2026-12-21
**Question:** The research's §7.3 leaves the precision of the image
editor's light and colour steps to a test: "u16 ships if every output
stays within 1 LSB of the 8-bit result; otherwise f32". Does the 16-bit
fixed-point kernel the research timed keep every 8-bit result within one
step of a double-precision reference at the corners of every slider's
range; does the render as built (16-bit kept planes, steps in single
precision) do so; and how should the kept planes code their 16 bits?
**Answer:** The render as built stays within **one step** of the
reference on all 1,558,449 results. The research's 16-bit kernel misses by
up to **41 steps**: 29,568 results are more than one step off. Most of
them, 29,458, come from one edit, exposure +5 with the shadows and blacks
lifted and the whites lowered. The kernel clips linear light at 1.0 before
the tone, so it loses the highlights that lowered whites bring back. The
other 110 misses are of **2 steps**, spread over 18 single-slider edits
and the combined one, so the kernel fails the test even apart from its
clipping. **Single
precision ships.**

Sixteen bits as such are not the cause. Values kept in 16 bits of linear
light between the steps, with the arithmetic exact, stay within one step on
the 8-bit charts. What fails is the kernel's 14-bit range with no headroom
and its tables indexed linearly. Between the 8-bit levels, which kept
planes do have, 16 linear bits cost up to **0.94 of a step** in shadows
that a raised exposure brings up. The square-root coding the render keeps
costs **0.017**. The kept planes stay square-root coded.

---

## Input and hardware

- **Hardware:** the development machine, an AMD Ryzen 7 PRO 8700G (16
  threads), Debian 13. The test counts errors, not time. Its numbers
  depend only on the build target (x86-64-v3) and the C library, and it
  runs in every `cargo test` of the crate.
- **Toolchain:** rustc 1.100.1 (the repository's `rust-toolchain.toml`).
- **The reference:** `crates/atomos-image-viewer-model/tests/common/reference.rs`,
  steps 3 (white balance, exposure, whites, blacks, shadows, highlights,
  contrast) and 4 (saturation, vibrance and the eight-band colour mix in
  OKLCh) written a second time from their definitions, in double
  precision, with the C library's `pow`, `cbrt`, `atan2`, `exp`, `sin` and
  `cos`.
- **The charts** (`tests/precision.rs`, `charts()`): every 8-bit grey, and
  every value of each channel against fixed mid-tones (four rows of 256);
  the sRGB cube at seventeen levels a channel (4,913 colours); the
  synthetic photograph of `tests/common/photo.rs` at 96 by 64 (its grain
  since 2026-12-29 drawn from the workspace's one seeded stream, `Seeded`,
  roadmap M3.248: the photograph's figures below are the earlier grain's).
- **The edits** (`corners()`): 43 in all, each on 12,081 pixels. Neutral; exposure at -5, -2.5,
  +2.5 and +5; each of contrast, highlights, shadows, whites, blacks,
  temperature, tint, saturation and vibrance at -1 and +1; the red, green
  and blue bands' hue, saturation and luminance at -1 and +1. Then two
  combined edits: "shadows lifted from deep under" (exposure +5, shadows
  +1, blacks +1, whites -1) and "everything" (a typical mix of eight
  sliders).
- **The ways of holding a pixel:**
  1. **The render as built:** `pipeline::render` at full scale. The kept
     planes are 16 bits a channel, coded by the square root of linear
     light. The steps run in single precision: the tone through a 65,536
     entry table per channel indexed by that code, the colour step with
     polynomial cube root, exponential and turn.
  2. **The research's 16-bit kernel:** its `u16_chunk`
     (`research/image-editor-strands/bench-src/rbench/src/kernels.rs`)
     modelled exactly. Linear light is in Q14 and the gains in Q12; the
     product is shifted down and clamped to 16,383. The tone and the sRGB
     encoding come from 4,096-entry tables indexed by the value shifted
     right by two. Its colour step is the reference's, in double
     precision, rounded back to Q14. That is kinder than any integer
     colour step, so its misses are the fewest such a kernel can have.
  3. **16 bits linear between the steps:** the reference's arithmetic,
     its values rounded to 16-bit linear light at the input, after the
     tone and after the colour step.
  4. **16 bits square-root coded:** the same, with the kept planes'
     coding.
- **The continuous shadows:** an 8-bit chart has no value between its
  levels. The kept planes do, because a proxy averages its source's
  pixels. The second test therefore runs the tone of every edit over the
  darkest 4 % of linear light in 200,000 steps. It compares each 8-bit
  value before the last rounding: input exact against input kept in 16
  bits, linear or square-root coded.

## Command

```
cargo test --release -p atomos-image-viewer-model --test precision -- \
  --nocapture --test-threads=1
```

## Raw numbers

The run of 2026-12-21, on the tree of this document:

```
1558449 8-bit results compared
the render as built: worst 1 steps, 0 results more than one step off
the research's 16-bit kernel: worst 41 steps, 29568 results more than one step off, worst at shadows lifted from deep under on the ramps, [65, 65, 65, 255] in channel 0
16 bits linear between the steps: worst 1 steps, 0 results more than one step off
16 bits square-root coded, kept alone: worst 1 steps, 0 results more than one step off
```

The research kernel's misses by chart and edit (a temporary breakdown of
the same run; edits with none left out):

| Chart | Edit | Worst | Results more than one step off |
|---|---|---|---|
| ramps | shadows lifted from deep under | 41 | 2,766 |
| cube | shadows lifted from deep under | 41 | 11,271 |
| photograph | shadows lifted from deep under | 41 | 15,421 |
| ramps | shadows +1 | 2 | 6 |
| ramps, cube, photograph | everything | 2 | 2, 1, 15 |
| cube | saturation, vibrance, red, green and blue saturation at +1 | 2 | 1 to 2 each |
| photograph | 17 single-slider corners (saturation, vibrance, shadows and the bands' hue, saturation and luminance) | 2 | 1 to 13 each |

The continuous shadows, worst error before the last rounding, in 8-bit
steps:

| Edit | 16 bits linear | 16 bits square-root coded |
|---|---|---|
| neutral | 0.025 | 0.003 |
| exposure +2.5 | 0.142 | 0.007 |
| exposure +5 | 0.804 | 0.015 |
| shadows lifted from deep under | **0.938** | **0.017** |

## Conclusions

1. **Single precision ships for steps 3 and 4.** The research's 16-bit
   kernel fails §7.3's test, by 2 steps on single sliders and by 41 where
   exposure and lowered whites meet. Its 3x speed is not needed: the
   vectorised single-precision steps meet the 16 ms budget (measurement
   0175).
2. **The failure is the kernel's, not 16 bits'.** Values kept in 16
   bits between exact steps pass. A fixed-point kernel would need
   headroom above 1.0 (whites recover up to 1.25 encoded), tables indexed
   perceptually, and an integer OKLab step whose error is analysed term by
   term. That is a project of its own, for a speed the budget does not
   ask for.
3. **The kept planes stay 16 bits, square-root coded.** This is half the
   memory of single precision: 183 MiB for the four planes at 24
   megapixels, against 366 MiB for the four single-precision planes
   M22.27 kept. In the shadows a raised exposure brings
   up, the coding costs a fiftieth of a step, where linear coding costs
   almost a whole one.
4. **The test stays.** Both tests run in every `cargo test` of the
   crate. A kernel change that loses precision fails them. A change that
   makes 16 linear bits or the research kernel pass removes the reason
   for this choice and fails them too, so the choice is made again.
