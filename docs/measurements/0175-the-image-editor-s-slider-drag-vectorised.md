# 0175 -- The image editor's slider drag, vectorised

**Date:** 2026-12-21
**Question:** Measurement 0167 found that a slider's drag in the Image
Viewer's editor misses its 16 ms a frame, the colour step by far (115 to
240 ms on one thread). Do the light and colour steps (M22.113) keep a
frame within 16 ms once they are fused and vectorised? The vectorisation
must be safe Rust: no `unsafe`, no intrinsics, no unstable `std::simd`.
The time counted is the processor time of the threads that render, not
the wall time of a shared machine.
**Answer:** Yes. On the proxy of a 2560-pixel-wide screen at four
threads, every slider renders a frame in **4.1 to 15.4 ms** of the
busiest thread's processor time, the worst case being every tone and
colour slider at once. Before, it was 4.8 to 66.0 ms. On the half-size
proxy a drag renders (the research's §7.3), one thread suffices for every
slider: **3.9 to 15.3 ms**, and two threads take **2.0 to 8.1 ms**. On one
thread the colour step went down by **4.4 to 6.5 times**: vibrance from
259.7 to 39.9 ms, the colour mix from 256.3 to 49.5 ms. A 24-megapixel
export of vibrance went from 1,504.6 to 342.5 ms on one thread.

---

## Input and hardware

- **Hardware:** Azure build VMs of one size, Standard_D64ads_v7: AMD EPYC
  9V45, 64 vCPUs, 251 GiB, Linux 6.12 (Debian 13 cloud kernel). The
  "before" run was on `atomos-build2` (load per core 0.10), the "after"
  run on `atomos-build8` (load per core 0.15), both warm.
- **Toolchain:** rustc 1.100.1 (the repository's `rust-toolchain.toml`),
  the workspace's release profile: fat LTO, one codegen unit, overflow
  checks on, target `x86-64-v3` (AVX2 and FMA) from `.cargo/config.toml`.
- **Input:** the synthetic photograph of
  `crates/atomos-image-viewer-model/tests/common/photo.rs` at 6000 by 4000
  pixels, as in measurement 0167.
- **The cases** (`tests/measurements.rs`, `drags()`): nothing; exposure
  0.7; temperature 0.4; saturation 0.3; vibrance 0.5; the blue band's hue
  0.4; every tone and colour slider at once (exposure, contrast,
  saturation, vibrance, two bands); sharpening 1.0; a vignette of -0.5.
- **Method** (`a_slider_drag_is_timed_in_the_processor_time_of_its_threads`):
  - The proxy is 2560 by 1707 pixels; the drag proxy is half of that,
    1280 by 853.
  - The renderers keep their planes, as during a drag: the proxy is
    rendered once before the timing, so only steps 3 to 6 and the 8-bit
    encoding are timed.
  - With n threads the frame is cut into n stripes. Each thread has its
    own renderer and writes into its own part of one frame's memory
    (`Renderer::render_into`).
  - **Processor time** is each thread's scheduler count, the first field
    of `/proc/thread-self/schedstat` in nanoseconds. A running thread's
    count is brought up to date only at a tick (4 ms) or a switch, so
    frames are timed in batches of at least 400 ms. A batch's time is
    the mean frame's, taken from the busiest thread. The figure given is
    the median of seven batches.
  - "Wall" is the wall time of the same frames, for comparison.

## Command

Run on a build VM, the release programs built first as [for a QEMU
test](README.md#running-a-records-commands):

```
cargo test --locked --release -p atomos-image-viewer-model \
  --test measurements -- --ignored --nocapture --test-threads=1
```

## Raw numbers

The "before" numbers come from the base tree, 5082315ac. That run used
this test with one difference: it timed `render`, which allocates a new
frame every call, as `render_into` did not exist yet. The "after" numbers
come from the tree of this document, run on 2026-12-21 at 22:30 CET.

**Before** (`atomos-build2`):

| Slider | proxy, 1 thread | proxy, 4 threads (busiest thread) | wall | drag proxy, 1 thread |
|---|---|---|---|---|
| none (the copy and the encoding) | 27.4 ms | 4.8 ms | 4.8 ms | 4.8 ms |
| exposure | 54.5 ms | 11.0 ms | 11.1 ms | 10.8 ms |
| white balance | 53.5 ms | 12.4 ms | 12.5 ms | 10.7 ms |
| saturation | 124.5 ms | 29.7 ms | 29.9 ms | 29.0 ms |
| vibrance | 259.7 ms | 63.5 ms | 63.8 ms | 61.9 ms |
| colour mix | 256.3 ms | 61.8 ms | 62.0 ms | 60.3 ms |
| tone and every colour slider | 261.2 ms | 66.0 ms | 66.3 ms | 62.5 ms |
| sharpen | 57.2 ms | 12.5 ms | 12.8 ms | 11.3 ms |
| vignette | 90.3 ms | 19.5 ms | 19.7 ms | 18.4 ms |

**After** (`atomos-build8`):

| Slider | proxy, 1 thread | proxy, 4 threads (busiest thread) | wall | drag proxy, 1 thread | drag proxy, 2 threads (busiest) |
|---|---|---|---|---|---|
| none (the decoding and the encoding) | 16.5 ms | 4.1 ms | 4.1 ms | 3.9 ms | 2.0 ms |
| exposure | 18.6 ms | 5.0 ms | 5.0 ms | 4.8 ms | 3.2 ms |
| white balance | 18.7 ms | 5.0 ms | 5.0 ms | 4.8 ms | 2.7 ms |
| saturation | 28.6 ms | 7.2 ms | 7.3 ms | 6.9 ms | 3.6 ms |
| vibrance | 39.9 ms | 10.3 ms | 10.3 ms | 9.7 ms | 5.1 ms |
| colour mix | 49.5 ms | 12.5 ms | 12.6 ms | 12.2 ms | 6.3 ms |
| tone and every colour slider | 59.6 ms | **15.4 ms** | 15.5 ms | **15.3 ms** | 8.1 ms |
| sharpen | 23.4 ms | 5.7 ms | 5.7 ms | 4.9 ms | 2.3 ms |
| vignette | 17.7 ms | 4.4 ms | 4.4 ms | 4.3 ms | 2.2 ms |

An earlier run on `atomos-build8` (load per core 0.28), of a tree that
differed only in the automatic white balance, which no drag here runs,
gave the same numbers within 0.6 ms in every cell
(`editor2-measure-after3.log` of the block).

**At 24 megapixels**, the test of measurement 0167 in the same run. The
"0167" column is that document's one-thread export and kept-proxy time:

| Adjustment | 24 MP, 1 thread (0167) | 24 MP, 1 thread | 16 threads | proxy kept, 1 thread (0167) | proxy kept, 1 thread |
|---|---|---|---|---|---|
| none (sampling) | 222.8 ms | 211.6 ms | 22.0 ms | 27.1 ms | 22.3 ms |
| exposure | 293.0 ms | 227.3 ms | 20.4 ms | 46.1 ms | 18.7 ms |
| light (all six) | 295.4 ms | 222.5 ms | 20.7 ms | 85.7 ms | 18.4 ms |
| white balance | 309.1 ms | 225.7 ms | 19.5 ms | 46.3 ms | 18.5 ms |
| curves | 294.9 ms | 223.5 ms | 21.2 ms | 46.5 ms | 18.5 ms |
| saturation | 703.7 ms | 278.8 ms | 30.9 ms | 149.0 ms | 28.9 ms |
| vibrance | 1504.6 ms | 342.5 ms | 26.6 ms | 237.6 ms | 40.4 ms |
| colour mix | 1428.7 ms | 394.5 ms | 31.9 ms | 238.8 ms | 50.5 ms |
| vignette | 333.0 ms | 222.0 ms | 21.9 ms | 53.0 ms | 18.1 ms |
| sharpen | 268.1 ms | 276.3 ms | 36.8 ms | 37.7 ms | 24.0 ms |
| noise reduction | 916.3 ms | 824.7 ms | 274.8 ms | 24.7 ms | 16.5 ms |

0167's times are wall times on `atomos-build7` and this table's on
`atomos-build8`, so only the large changes count. Those are the colour
and tone rows.

## What made the difference

Each change was checked in the compiler's output (`-C
remark=loop-vectorize`, and the disassembly of the release test binary),
then measured:

1. **One pass for steps 3 and 4** (`pipeline/point.rs`). A row of kept
   codes goes through the tone and the colour step pixel by pixel, in
   registers. Before, each step was a pass over whole planes.
2. **A loop the compiler vectorises.** The colour step's functions are
   inlined into the loop (`#[inline(always)]`, each with its reason).
   Each branch became a select. The transcendentals became polynomials:
   - the cube root from Kahan's estimate and two Halley steps;
   - the hue turn, which is at most 30 degrees, from short Taylor series;
   - the exponential with Cody and Waite's reduction.
   The vibrance's Gaussian on the hue angle became a von Mises bell on
   the hue's cosine, which needs no arctangent (within 0.003 of the
   Gaussian near skin). The colour mix's band weights became selects. No
   bounds check is left in the loop. The adjustments that are set choose
   one of four monomorphised loops (`mix::Kind`), so plain saturation
   pays nothing for the mix.
3. **The tone looked up by code.** Each channel has a 65,536-entry table
   indexed by the kept plane's 16-bit code itself (measurement 0174), so
   no decoding and no index arithmetic remain. The x86-64-v3 cost model
   emits no gathers, so the lookups stay scalar loads: three a pixel,
   from tables that stay in the L2 cache.
4. **Rows to the encoder.** Where nothing sharpens, a row goes through
   steps 3 and 4, the vignette and the 8-bit encoding into the frame,
   through one row of working memory. The vignette's column is an
   integer, so its loop vectorises too.
5. **A frame kept by the program** (`Renderer::render_into`). Writing
   into memory the caller keeps avoids the page faults of a new frame
   every call, as a program redrawing a drag would have. The "before"
   rows include those faults, and this document does not separate them
   from the rest.

**Tried and rejected:** the sRGB encoding computed arithmetically, a
logarithm and a power of two in vector lanes instead of the 65,536-entry
table. On the development machine (AMD Ryzen 7 PRO 8700G, proxy at one
thread, the "none" row) it took 48 ms against the table's 16.5 ms. The
table with integer index arithmetic stays (`pipeline/tone.rs`).

**Not used:** `std::simd` is unstable on the repository's stable
toolchain, and `std::arch` intrinsics need `unsafe`, which this crate
does not allow. The safe, autovectorised code meets the budget, so
neither is needed.

## Conclusions

1. **The 16 ms budget holds** on four threads at the full proxy and on
   one thread at the half-size drag proxy, for every slider and for all
   of them at once. The worst case, 15.4 ms, leaves little margin on four
   threads. Two threads at the drag proxy take 8.1 ms, half the budget.
2. **The colour step is no longer the bottleneck.** On one thread at the
   full proxy, all sliders at once cost 59.6 ms against the 16.5 ms of
   decoding and encoding alone. The remaining time is the OKLab
   conversion and its inverse: two cube-root sets and two matrix
   products a pixel.
3. **The budget stays a measurement.** The VMs are shared, so wall-clock
   gates would be noise. The budgets as gates, with a noise model, are
   E12's (M22.121).
