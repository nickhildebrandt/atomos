# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| libjxl | git+https://github.com/libjxl/libjxl | v0.13.0 | v0.13.0 | BSD-3-Clause |

This crate is atomos's own -- the picture library's reference lab
(roadmap M22.685): its corpus, its engines, its readings, its measures and
its targets -- but for the module `ssimulacra2`.

The module `ssimulacra2` (`src/ssimulacra2.rs`) is adopted code: the
perceptual metric **SSIMULACRA 2** of **libjxl** v0.13.0, the JPEG XL
reference implementation of the JPEG XL Project Authors (repository
<https://github.com/libjxl/libjxl>, tag `v0.13.0`, commit
`5a7da83447212fe4900fc29ce97430b881caa67e`; the release's source archive
<https://github.com/libjxl/libjxl/archive/refs/tags/v0.13.0.tar.gz>,
SHA-256 `24d18c9af2d1f5a17730b3f8d3f70a5c16e5ac303f5d9d5fe9dc00cf7ca82af2`).
The metric was designed by Jon Sneyers (Cloudinary) in July 2022 and
updated in April 2023, as `tools/ssimulacra2.cc` says. Its functions were
rewritten in safe Rust one by one, in upstream's order of floating-point
operations, so that the module gives the score libjxl's `ssimulacra2` tool
prints; libjxl is named here as the origin only. No Rust crate of the
metric was taken: the `ssimulacra2` crate needs `unsafe` through `v_frame`,
`rayon` and others, and the lab computes in its own process.

## Licence

libjxl is under the **3-clause BSD licence** (`LICENSE`). atomos's changes
are licensed Apache-2.0, atomos's own licence (`LICENSES/Apache-2.0.txt`);
the BSD licence permits that, and its notice must travel with the source
and with every binary. It is this, word for word from libjxl's `LICENSE`,
and the module's header names it:

    Copyright (c) the JPEG XL Project Authors.
    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice, this
       list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright notice,
       this list of conditions and the following disclaimer in the documentation
       and/or other materials provided with the distribution.

    3. Neither the name of the copyright holder nor the names of its
       contributors may be used to endorse or promote products derived from
       this software without specific prior written permission.

    THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
    AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
    IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
    DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
    FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
    DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
    SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
    CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
    OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
    OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

libjxl's `PATENTS` adds Google's grant of a licence to the patent claims
Google holds that this implementation of JPEG XL necessarily infringes,
ending for whoever brings patent litigation against it. It asks nothing of
a redistribution; it is named here so that it is not overlooked.

## What was taken

The metric as `tools/ssimulacra2.cc` computes it for an 8-bit sRGB picture
without alpha, read as libjxl's PNG reader and colour management read one,
function by function:

- `ComputeSSIMULACRA2` -> `compute_ssimulacra2`, `Msssim::Score` ->
  `final_score` with the 108 weights, the polynomial and the power;
  `SSIMMap` -> `ssim_map`, `EdgeDiffMap` -> `edge_difference_map`,
  `quartic`, `Downsample` (2 by 2) -> `downsample`, `Multiply` ->
  `multiply`, `MakePositiveXYB` -> `make_positive_xyb`, the blur's use
  (`Blur`) -> `blur`; the tool's refusals (a picture below 8 by 8, sizes
  that differ, `tools/ssimulacra2_main.cc`) -> `Unscored`.
- The 8-bit sample's scaling (`LoadFloatRow`, `lib/jxl/base/float.h`, with
  the scale of `lib/jxl/enc_external_image.cc`) -> `linear_rgb`.
- sRGB to linear sRGB as `lib/jxl/cms/jxl_cms.cc` does it when only the
  transfer differs (its `ExtraTF::kSRGB` path, no colour management
  besides): `TF_SRGB::DisplayFromEncoded`
  (`lib/jxl/cms/transfer_functions-inl.h`) -> `srgb_display_from_encoded`,
  `EvalRationalPolynomial` (`lib/jxl/base/rational_polynomial-inl.h`) ->
  `rational_polynomial`.
- Linear sRGB to XYB (`lib/jxl/enc_xyb.cc`): `ComputePremulAbsorb` ->
  `Opsin::new` (the intensity target of `lib/jxl/base/common.h` and
  `lib/jxl/luminance.cc`), `OpsinAbsorbance`, `LinearRGBToXYB` and
  `StoreXYB` -> `linear_rgb_to_xyb`, with the constants of
  `lib/jxl/cms/opsin_params.h`; `CubeRootAndAdd`
  (`lib/jxl/base/fast_math-inl.h`) -> `cube_root_and_add`.
- The recursive Gaussian (`tools/gauss_blur.cc`, `tools/gauss_blur.h`):
  `CreateRecursiveGaussian` -> `recursive_gaussian` and `recursion_term`,
  with `Inv3x3Matrix` and `Mul3x3Vector` (`lib/jxl/base/matrix_ops.h`) ->
  `invert_3x3` and `multiply_3x3_vector`; `FastGaussian` ->
  `fast_gaussian`; `FastGaussian1D` -> `fast_gaussian_1d` with
  `horizontal_scalar_step` and `horizontal_vector_step` (four outputs at a
  time, as upstream's vectors unroll them); `FastGaussianVertical`,
  `VerticalStrip` and `VerticalBlock` -> `fast_gaussian_vertical` and
  `vertical_step`.

Where upstream's Highway code fuses a multiply and an add (on x86-64 from
AVX2 on, and on Arm), the module fuses it by `f32::mul_add`; everything
else is computed in upstream's order, in `f32` where upstream computes in
`float` and in `f64` where it computes in `double`.

Where upstream returns early on a case its callers never bring -- a
determinant below 1e-10 in `Inv3x3Matrix`, which the fixed recursion
matrices never have -- or where a safe slice's bounds check would add a
branch upstream's loads do not have, the module writes the work under the
condition, or bounds its loop by the slices themselves, so that every
line it keeps runs in its tests.

## What was left out

- The alpha channel: the tool blends a picture with alpha on a dark and a
  bright background and keeps the worse score (`AlphaBlend`, `bg` 0.1 and
  0.9). The lab hands in RGB without alpha.
- Every input but 8-bit sRGB: the PNG, JPEG and other readers of
  `lib/extras`, ICC profiles and colour management (skcms or lcms2) for
  other colour spaces, greyscale, 16-bit and float samples, HDR intensity
  targets. The lab's pictures are 8-bit sRGB.
- libjxl's image types, memory manager, thread pool and Highway's dispatch:
  the module holds three `Vec<f32>` planes and computes on one thread.
- `SSIMULACRA2_OUTPUT_RAW_SCORES_FOR_WEIGHT_TUNING` and the `verbose`
  prints of `Msssim::Score`, which only print.
- The first SSIMULACRA (`tools/ssimulacra.cc`), `tools/benchmark/`, and
  the tool's usage text.

## Upstream tests

libjxl has no test of SSIMULACRA 2 itself. The tests of what it is built
from:

- `tools/gauss_blur_test.cc`, the recursive Gaussian:
  - `GaussBlurTest.ImpulseResponse` -> `ssimulacra2::tests::impulse_response_is_symmetric_and_composes`.
  - `GaussBlurTest.Test2D` -> `ssimulacra2::tests::dirac_matches_the_convolution`.
  - `GaussBlurTest.TestRandom` -> `ssimulacra2::tests::random_matches_the_convolution`,
    with libjxl's test generator (`Rng`, `lib/jxl/base/random.h`) and
    `VerifyRelativeError` (`lib/jxl/image_test_utils.h`) ported, so that
    its inputs are upstream's.
  - `GaussBlurTest.DISABLED_SlowTestDirac1D`: not ported; disabled
    upstream, it prints an error figure and asserts nothing.
  - `GaussBlurTest.TestSign`: not ported; it prints two values and asserts
    nothing.
- `lib/jxl/fast_math_test.cc`, `FastMathTargetTest.TestCubeRoot`
  (`CubeRootAndAdd` against `cbrtf` within 8e-7 from 0 to 20) ->
  `ssimulacra2::tests::cube_root_is_near_cbrt`. Its other tests are of
  functions the module does not take (`FastLog2f`, `FastPowf`,
  `FastLinearToSRGB` and the rest): not ported.
- `lib/jxl/rational_polynomial_test.cc`, `lib/jxl/color_management_test.cc`,
  `lib/jxl/opsin_image_test.cc` and `lib/jxl/opsin_inverse_test.cc`: not
  ported; they test functions or directions the module does not take
  (other polynomials, colour management, XYB to linear, the inverse
  matrix).

The crate's own tests, `tests/ssimulacra2.rs`: identical pictures
score 100; the refusals; a picture against itself above five distortions
of it; and the pairs `ramp` against itself, `ramp` against `ramp-darker`
and `checker` against `checker-shifted` against the figures libjxl
v0.13.0's own `ssimulacra2` prints for them.

## Not taken

What of libjxl the crate did not take, a unit each, and why (CONTRIBUTING
§5d rule 47; the units are `ci/adopted/libjxl.units`: the files the module
is cut from and their siblings it is not). libjxl's sources carry no
documentation examples of these functions.

- `libjxl:lib/extras/` -- the readers and writers of PNG, JPEG and the other formats the tool decodes its inputs with; the lab hands in 8-bit sRGB samples it decoded itself
- `libjxl:tools/benchmark/` -- the benchmark that calls the metric over codecs; the lab's own run measures the codecs
- `libjxl:tools/ssimulacra.cc` -- the first SSIMULACRA, which SSIMULACRA 2 replaces
- `libjxl:tools/ssimulacra.h` -- its interface

## Files

- `libjxl:tools/ssimulacra2.cc` -> `src/ssimulacra2.rs`
- `libjxl:tools/ssimulacra2.h` -> `src/ssimulacra2.rs` -- `MsssimScale` as `ScaleNorms`
- `libjxl:tools/ssimulacra2_main.cc` -> `src/ssimulacra2.rs` -- its refusals as `Unscored`; no file is read
- `libjxl:tools/gauss_blur.cc` -> `src/ssimulacra2.rs`
- `libjxl:tools/gauss_blur.h` -> `src/ssimulacra2.rs` -- `RecursiveGaussian`, its coefficients per recursion as `Term`
- `libjxl:tools/gauss_blur_test.cc` -> `src/ssimulacra2.rs` -- its `#[cfg(test)]` module
- `libjxl:lib/jxl/enc_xyb.cc` -> `src/ssimulacra2.rs` -- linear sRGB to XYB alone
- `libjxl:lib/jxl/base/fast_math-inl.h` -> `src/ssimulacra2.rs` -- `CubeRootAndAdd` alone
- `libjxl:lib/jxl/base/rational_polynomial-inl.h` -> `src/ssimulacra2.rs` -- degree 4 over 4, true division
- `libjxl:lib/jxl/base/matrix_ops.h` -> `src/ssimulacra2.rs` -- `Inv3x3Matrix` and `Mul3x3Vector` in `double`
- `libjxl:lib/jxl/cms/opsin_params.h` -> `src/ssimulacra2.rs` -- the absorbance matrix and bias
- `libjxl:lib/jxl/cms/transfer_functions-inl.h` -> `src/ssimulacra2.rs` -- `TF_SRGB::DisplayFromEncoded` alone
- `libjxl:lib/jxl/cms/jxl_cms.cc` -> `src/ssimulacra2.rs` -- its choice of the sRGB transfer without colour management, alone
- `libjxl:lib/jxl/base/float.h` -> `src/ssimulacra2.rs` -- an 8-bit sample's scaling alone
- `libjxl:lib/jxl/enc_external_image.cc` -> `src/ssimulacra2.rs` -- the scale `1.0f / 255` alone
- `libjxl:lib/jxl/base/common.h` -> `src/ssimulacra2.rs` -- `kDefaultIntensityTarget` alone
- `libjxl:lib/jxl/luminance.cc` -> `src/ssimulacra2.rs` -- the SDR intensity target alone
- `libjxl:lib/jxl/fast_math_test.cc` -> `src/ssimulacra2.rs` -- `TestCubeRoot` alone, in the tests
- `libjxl:lib/jxl/base/random.h` -> `src/ssimulacra2.rs` -- `Rng`, in the tests
- `libjxl:lib/jxl/image_test_utils.h` -> `src/ssimulacra2.rs` -- `VerifyRelativeError` and `RandomFillImage`, in the tests
- own -> `src/deviation.rs`
- own -> `src/engines.rs`
- own -> `src/lib.rs`
- own -> `src/manifest.rs`
- own -> `src/measures.rs`
- own -> `src/readings.rs`
- own -> `src/survey.rs`
- own -> `src/targets.rs`
