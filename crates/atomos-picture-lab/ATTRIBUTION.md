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

## What atomos changed

The module computes the metric as `tools/ssimulacra2.cc` computes it for
an 8-bit sRGB picture without alpha, read as libjxl's PNG reader and
colour management read one, function by function, in safe Rust and on one
thread. Where upstream's Highway code fuses a multiply and an add (on
x86-64 from AVX2 on, and on Arm), the module fuses it by `f32::mul_add`;
everything else is computed in upstream's order, in `f32` where upstream
computes in `float` and in `f64` where it computes in `double`, and the
horizontal blur is unrolled four outputs at a time as upstream's vectors
unroll it, since that changes the rounding.

Where upstream returns early on a case its callers never bring -- a
determinant below 1e-10 in `Inv3x3Matrix`, which the fixed recursion
matrices never have -- or where a safe slice's bounds check would add a
branch upstream's loads do not have, the module writes the work under the
condition, or bounds its loop by the slices themselves, so that every
line it keeps runs in its tests.

What the tool does beyond that the module leaves to the lab: it blends no
alpha channel on a dark and a bright background (`AlphaBlend`), since the
lab hands in RGB without alpha; it reads no file and no format but 8-bit
sRGB samples, with no ICC profile, colour management, greyscale, 16-bit
or float samples and no HDR intensity target, since the lab decodes its
pictures itself and they are 8-bit sRGB; it holds three `Vec<f32>` planes
in place of libjxl's image types, memory manager, thread pool and
Highway's dispatch; and it prints nothing, neither the raw scores for
weight tuning nor `Msssim::Score`'s verbose lines. A picture below 8 by 8
and two pictures of different sizes are refused as `Unscored`, as the
tool refuses them.

## Changes taken

None.

## Upstream tests

libjxl has no test of SSIMULACRA 2 itself; the tests of what it is built
from are below. The crate's own tests, `tests/ssimulacra2.rs`: identical
pictures score 100; the refusals; a picture against itself above five
distortions of it; and the pairs `ramp` against itself, `ramp` against
`ramp-darker` and `checker` against `checker-shifted` against the figures
libjxl v0.13.0's own `ssimulacra2` prints for them.

- `libjxl:tools/gauss_blur_test.cc` `GaussBlurTest.ImpulseResponse` -> `src/ssimulacra2.rs` `impulse_response_is_symmetric_and_composes` -- ported
- `libjxl:tools/gauss_blur_test.cc` `GaussBlurTest.Test2D` -> `src/ssimulacra2.rs` `dirac_matches_the_convolution` -- ported
- `libjxl:tools/gauss_blur_test.cc` `GaussBlurTest.TestRandom` -> `src/ssimulacra2.rs` `random_matches_the_convolution` -- ported, with libjxl's test generator (`Rng`, `lib/jxl/base/random.h`) and `VerifyRelativeError` (`lib/jxl/image_test_utils.h`), so that its inputs are upstream's
- `libjxl:tools/gauss_blur_test.cc` `GaussBlurTest.DISABLED_SlowTestDirac1D` -- not ported: disabled upstream, it prints an error figure and asserts nothing
- `libjxl:tools/gauss_blur_test.cc` `GaussBlurTest.TestSign` -- not ported: it prints two values and asserts nothing
- `libjxl:lib/jxl/fast_math_test.cc` `FastMathTargetTest.TestCubeRoot` -> `src/ssimulacra2.rs` `cube_root_is_near_cbrt` -- ported: `CubeRootAndAdd` against `cbrtf` within 8e-7 from 0 to 20
- `libjxl:lib/jxl/fast_math_test.cc` `FastMathTargetTest` -- not ported: its other tests are of functions the module does not take (`FastLog2f`, `FastPowf`, `FastLinearToSRGB` and the rest)
- `libjxl:lib/jxl/rational_polynomial_test.cc` -- not ported: it tests other polynomials than the sRGB transfer's
- `libjxl:lib/jxl/color_management_test.cc` -- not ported: it tests colour management, which the module does not take
- `libjxl:lib/jxl/opsin_image_test.cc` -- not ported: it tests XYB to linear, a direction the module does not take
- `libjxl:lib/jxl/opsin_inverse_test.cc` -- not ported: it tests the inverse matrix, which the module does not take
- `libjxl` documentation examples: 0 -- libjxl's sources carry no documentation examples of these functions

## Names

- `libjxl:tools/ssimulacra2.cc` `ComputeSSIMULACRA2` -> `src/ssimulacra2.rs` `compute_ssimulacra2`
- `libjxl:tools/ssimulacra2.cc` `SSIMMap` -> `src/ssimulacra2.rs` `ssim_map`
- `libjxl:tools/ssimulacra2.cc` `EdgeDiffMap` -> `src/ssimulacra2.rs` `edge_difference_map`
- `libjxl:tools/ssimulacra2.cc` `Downsample` -> `src/ssimulacra2.rs` `downsample`
- `libjxl:tools/ssimulacra2.cc` `Multiply` -> `src/ssimulacra2.rs` `multiply`
- `libjxl:tools/ssimulacra2.cc` `MakePositiveXYB` -> `src/ssimulacra2.rs` `make_positive_xyb`
- `libjxl:tools/ssimulacra2.cc` `Blur` -> `src/ssimulacra2.rs` `blur`
- `libjxl:tools/ssimulacra2.h` `MsssimScale` -> `src/ssimulacra2.rs` `ScaleNorms`
- `libjxl:tools/ssimulacra2.h` `Msssim::Score` -> `src/ssimulacra2.rs` `final_score`
- `libjxl:tools/gauss_blur.cc` `CreateRecursiveGaussian` -> `src/ssimulacra2.rs` `recursive_gaussian`
- `libjxl:tools/gauss_blur.cc` `FastGaussian` -> `src/ssimulacra2.rs` `fast_gaussian`
- `libjxl:tools/gauss_blur.cc` `FastGaussian1D` -> `src/ssimulacra2.rs` `fast_gaussian_1d`
- `libjxl:tools/gauss_blur.cc` `FastGaussianVertical` -> `src/ssimulacra2.rs` `fast_gaussian_vertical`
- `libjxl:lib/jxl/enc_xyb.cc` `ComputePremulAbsorb` -> `src/ssimulacra2.rs` `Opsin::new`
- `libjxl:lib/jxl/enc_xyb.cc` `LinearRGBToXYB` -> `src/ssimulacra2.rs` `linear_rgb_to_xyb`
- `libjxl:lib/jxl/base/fast_math-inl.h` `CubeRootAndAdd` -> `src/ssimulacra2.rs` `cube_root_and_add`
- `libjxl:lib/jxl/base/rational_polynomial-inl.h` `EvalRationalPolynomial` -> `src/ssimulacra2.rs` `rational_polynomial`
- `libjxl:lib/jxl/base/matrix_ops.h` `Inv3x3Matrix` -> `src/ssimulacra2.rs` `invert_3x3`
- `libjxl:lib/jxl/base/matrix_ops.h` `Mul3x3Vector` -> `src/ssimulacra2.rs` `multiply_3x3_vector`
- `libjxl:lib/jxl/base/float.h` `LoadFloatRow` -> `src/ssimulacra2.rs` `linear_rgb`
- `libjxl:lib/jxl/image_test_utils.h` `VerifyRelativeError` -> `src/ssimulacra2.rs` `verify_relative_error`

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

- `libjxl:tools/ssimulacra2.cc` -> `src/ssimulacra2.rs` -- the metric of an 8-bit sRGB picture without alpha, on one thread: the lab hands in RGB samples it decoded itself
- `libjxl:tools/ssimulacra2.h` -> `src/ssimulacra2.rs` -- `MsssimScale` as `ScaleNorms`, and `Msssim` as a list of them: the module answers the score alone
- `libjxl:tools/ssimulacra2_main.cc` -> `src/ssimulacra2.rs` -- its refusals alone, as `Unscored`: no file is read, the lab hands in samples
- `libjxl:tools/gauss_blur.cc` -> `src/ssimulacra2.rs` -- the recursive Gaussian on one thread, without Highway's dispatch: the lab computes in one process
- `libjxl:tools/gauss_blur.h` -> `src/ssimulacra2.rs` -- `RecursiveGaussian` alone, its coefficients per recursion as `Term`: the steps read a recursion's three together
- `libjxl:tools/gauss_blur_test.cc` -> `src/ssimulacra2.rs` -- its three tests that assert, in the `#[cfg(test)]` module: the other two assert nothing
- `libjxl:lib/jxl/enc_xyb.cc` -> `src/ssimulacra2.rs` -- linear sRGB to XYB alone: the metric takes no other conversion
- `libjxl:lib/jxl/base/fast_math-inl.h` -> `src/ssimulacra2.rs` -- `CubeRootAndAdd` alone: the XYB conversion calls no other
- `libjxl:lib/jxl/base/rational_polynomial-inl.h` -> `src/ssimulacra2.rs` -- degree 4 over 4 alone, by true division: the sRGB transfer is the one polynomial evaluated
- `libjxl:lib/jxl/base/matrix_ops.h` -> `src/ssimulacra2.rs` -- `Inv3x3Matrix` and `Mul3x3Vector` alone, in `double`: the recursion's matrices are all the module inverts
- `libjxl:lib/jxl/cms/opsin_params.h` -> `src/ssimulacra2.rs` -- the absorbance matrix and bias alone: the conversion reads no other constant of it
- `libjxl:lib/jxl/cms/transfer_functions-inl.h` -> `src/ssimulacra2.rs` -- `TF_SRGB::DisplayFromEncoded` alone: the lab's pictures are sRGB
- `libjxl:lib/jxl/cms/jxl_cms.cc` -> `src/ssimulacra2.rs` -- its choice of the sRGB transfer without colour management alone: only the transfer differs between sRGB and linear sRGB
- `libjxl:lib/jxl/base/float.h` -> `src/ssimulacra2.rs` -- an 8-bit sample's scaling alone: the lab's samples are 8-bit
- `libjxl:lib/jxl/enc_external_image.cc` -> `src/ssimulacra2.rs` -- the scale `1.0f / 255` alone: the lab's samples are 8-bit
- `libjxl:lib/jxl/base/common.h` -> `src/ssimulacra2.rs` -- `kDefaultIntensityTarget` alone: the lab's pictures are SDR
- `libjxl:lib/jxl/luminance.cc` -> `src/ssimulacra2.rs` -- the SDR intensity target alone: the lab's pictures are SDR
- `libjxl:lib/jxl/fast_math_test.cc` -> `src/ssimulacra2.rs` -- `TestCubeRoot` alone, in the tests: its other tests are of functions the module does not take
- `libjxl:lib/jxl/base/random.h` -> `src/ssimulacra2.rs` -- `Rng` alone, in the tests: the ported blur test draws its inputs by it
- `libjxl:lib/jxl/image_test_utils.h` -> `src/ssimulacra2.rs` -- `VerifyRelativeError` and `RandomFillImage` alone, in the tests: the ported blur test fills and compares by them
- own -> `src/deviation.rs`
- own -> `src/engines.rs`
- own -> `src/lib.rs`
- own -> `src/manifest.rs`
- own -> `src/measures.rs`
- own -> `src/readings.rs`
- own -> `src/survey.rs`
- own -> `src/targets.rs`
