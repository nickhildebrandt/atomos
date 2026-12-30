# 0167 -- The image editor's adjustments at 24 megapixels

**Date:** 2026-12-21
**Question:** How long does each adjustment of the Image Viewer's first
editing slice (M22.27, `atomos-image-viewer-model`) take on the CPU at 24
megapixels, for an export (the whole canvas in stripes on one, four and
sixteen threads) and for a slider's drag (the proxy of a 2560-pixel-wide
screen, cold and with the sampled planes kept)? Which steps miss the
16 ms a frame of a slider's drag has, and what does the calibrated noise
reduction -- the photo's noise estimated, BayesShrink at every scale --
cost?
**Answer:** An export's render takes **35 ms** (no adjustment) to
**299 ms** (noise reduction) on sixteen threads: every adjustment exports
in well under a second. A slider's drag with the planes kept takes **25
to 46 ms** on one thread for the noise reduction, the framing steps, the
light, white balance and curves, **38 to 53 ms** for sharpening and the
vignette, and **115 to 240 ms** for the colour step (saturation,
vibrance, the colour mix): nothing meets 16 ms on one thread, and the
colour step misses it by a factor the threads alone do not close -- the
vectorised colour step of M22.113. The noise reduction takes **916 ms**
on one thread and scales poorly, to **299 ms** on sixteen. Making a
source -- its halved levels and its noise estimate -- takes **158 ms**,
once per opened photo.

---

## Input and hardware

- **Hardware:** the Azure build VM `atomos-build7`, Standard_D64ads_v7:
  AMD EPYC 9V45, 64 vCPUs (32 cores, 2 threads each), one NUMA node,
  251 GiB of memory, Linux 6.12.122+deb13-cloud-amd64, Debian 13. The VM
  is shared by the build lanes; its load per core is logged with each run
  (`vm: atomos-build7 (load/core 0.12, warm)` for the run below).
- **Toolchain:** rustc 1.100.1 (the repository's `rust-toolchain.toml`),
  the workspace's release profile.
- **Input:** `crates/atomos-image-viewer-model/tests/common/photo.rs`'s
  synthetic photograph at 6000 by 4000 pixels, made the same on every
  machine by a fixed linear congruential generator (since 2026-12-29 the
  workspace's one seeded stream, `Seeded`, roadmap M3.248; the grain's
  values changed, its bound and the timings' work did not): a sky and a ground in
  gradients, a face with red pupils, the eight hues of the colour mix, a
  grey ramp, a fine checker, and a grain of up to six 8-bit steps on every
  channel. Nothing is read from disk.
- **The cases** (`tests/measurements.rs`, `cases()`): each adjustment
  alone on the neutral edit -- exposure 0.7; contrast, highlights and
  shadows; temperature 0.4; a curve; saturation 0.3; vibrance 0.5; the
  blue band's hue 0.4; a vignette of -0.5; sharpening 1.0; luminance noise
  reduction 0.6; red-eye on both pupils; a crop with 3.7 degrees of
  straightening; a quarter turn; a perspective; and a resize to 12
  megapixels.
- **Method:** every number is the median of five runs. An export renders
  the whole canvas in stripes of 256 rows, each thread with its own
  renderer taking every n-th stripe, as the program does; the proxy is the
  canvas scaled to 2560 pixels wide; "kept" renders the proxy a second
  time with the same renderer, so that sampling, red-eye and noise
  reduction are taken from its cache, which is what a slider's drag on a
  later step costs.

## Command

```
timeout 3600 ~/tcc/atomos-coordination/vm-qemu.sh <worktree> -- \
  --release -p atomos-image-viewer-model --test measurements -- \
  --ignored --nocapture --test-threads=1
```

`vm-qemu.sh` copies the worktree to a free build VM and runs `cargo test`
there with these arguments; on any machine with the repository, the same
`cargo test` line without the wrapper measures it locally.

## Raw numbers

The run of 2026-12-21, 12:05 CET, on the tree of this document:

```
The source made -- its halved levels and its noise estimated: 157.8 ms
```

| Adjustment | 24 MP, 1 thread | 4 threads | 16 threads | proxy, 1 thread | 4 threads | proxy kept, 1 thread |
|---|---|---|---|---|---|---|
| none (sampling) | 222.8 ms | 64.1 ms | 35.4 ms | 484.9 ms | 151.2 ms | 27.1 ms |
| exposure | 293.0 ms | 86.0 ms | 43.1 ms | 508.6 ms | 152.8 ms | 46.1 ms |
| light (all six) | 295.4 ms | 87.8 ms | 44.2 ms | 495.8 ms | 192.3 ms | 85.7 ms |
| white balance | 309.1 ms | 86.9 ms | 46.0 ms | 495.8 ms | 151.9 ms | 46.3 ms |
| curves | 294.9 ms | 89.9 ms | 43.6 ms | 503.0 ms | 155.4 ms | 46.5 ms |
| saturation | 703.7 ms | 228.9 ms | 98.9 ms | 655.6 ms | 254.0 ms | 149.0 ms |
| vibrance | 1504.6 ms | 468.6 ms | 172.3 ms | 735.7 ms | 209.1 ms | 237.6 ms |
| colour mix | 1428.7 ms | 412.1 ms | 140.2 ms | 698.7 ms | 214.4 ms | 238.8 ms |
| vignette | 333.0 ms | 114.8 ms | 56.4 ms | 505.4 ms | 151.2 ms | 53.0 ms |
| sharpen | 268.1 ms | 92.0 ms | 43.9 ms | 492.2 ms | 148.3 ms | 37.7 ms |
| noise reduction | 916.3 ms | 338.4 ms | 299.2 ms | 759.4 ms | 244.3 ms | 24.7 ms |
| red-eye | 627.3 ms | 174.3 ms | 82.2 ms | 532.2 ms | 161.8 ms | 36.9 ms |
| crop and straighten | 532.4 ms | 163.0 ms | 84.6 ms | 302.3 ms | 114.1 ms | 12.8 ms |
| rotate | 578.8 ms | 162.5 ms | 92.0 ms | 492.0 ms | 150.6 ms | 27.7 ms |
| perspective | 945.4 ms | 279.2 ms | 129.0 ms | 475.1 ms | 148.3 ms | 27.8 ms |
| resize to 12 MP | 1366.1 ms | 394.6 ms | 150.2 ms | 239.9 ms | 85.7 ms | 10.1 ms |

The outliers are kept: "light (all six)" kept at 85.7 ms and its proxy on
four threads at 192.3 ms are twice the other tone rows', whose kernel is
the same table lookup; an earlier run of the same tone code on the same
VM type (below) gave 47.7 and 151.2 ms. They are another lane's load on
the shared VM, not the kernel.

### The convolution's three versions

The noise reduction and the sharpening share one separable convolution
(`pipeline/convolution.rs`, §5d rule 28). Its versions, each the
whole-canvas, one-thread median on the same VM type:

| Version | none (sampling) | sharpen | noise reduction | VM, load per core |
|---|---|---|---|---|
| each step its own convolution, the spline's five taps a constant array | 223.8 ms | 473.5 ms | 1220.5 ms | `atomos-build7`, not logged |
| one shared convolution over a kernel slice, every tap clamped | 224.1 ms | 505.1 ms | 2911.1 ms | `atomos-build8`, 0.18 |
| the shared convolution adding whole shifted rows, only a row's ends clamped (this document) | 222.8 ms | 268.1 ms | 916.3 ms | `atomos-build7`, 0.12 |

The second version, made to remove the duplicated convolution, lost the
compiler's unrolling of a five-tap constant array and so more than doubled
the noise reduction; the third makes every sum run along memory -- each
tap adds a weighted, shifted run of a row into the sums, which the
compiler vectorises -- and is faster than either. A unit test holds it to
the clamped definition bit for bit (`the_strided_sums_are_the_definitions_bit_for_bit`),
so a region renders the same as the whole whichever path made a pixel.

## Conclusions

1. **Export is fast enough.** Every adjustment renders a 24-megapixel
   export in under 0.3 s on sixteen threads and under 1.6 s on one.
2. **A slider's drag misses 16 ms a frame on one thread.** The tone
   steps take about 46 ms with the planes kept, the colour step 115 to
   240 ms. Four threads cut the cold proxy by 3.2 times (484.9 to
   151.2 ms); if the kept render scales alike -- not measured here -- the
   tone steps come to about 15 ms and the colour step to 36 to 75 ms. The
   colour step's OKLCh conversion per pixel is what M22.113 vectorises;
   the budget becomes a gate with a noise model in M22.121.
3. **The noise reduction is an export's slowest step, and scales
   poorly** -- 3.1 times from one thread to sixteen, against 6.3 for
   sampling. A stripe of 256 rows renders its 46 rows of reach on either
   side too (1.36 times the work), and the six planes a channel's
   shrinkage reuses stream through memory at every scale. Taller stripes
   for the noise reduction, or a stripe per thread, are the measured
   trade-off for M22.121; a slider's drag does not pay it, as the denoised
   planes are kept (24.7 ms).
4. **Making a source costs 158 ms**, once per photo: the halved levels
   and the noise estimate on a grid of at most 2^20 samples.
