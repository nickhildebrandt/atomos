// SPDX-License-Identifier: Apache-2.0
//
// From libjxl v0.13.0, Copyright (c) the JPEG XL Project Authors, under the
// BSD-3-Clause licence (its notice is in this crate's ATTRIBUTION.md).
// Adopted and rewritten in Rust for atomos.

//! Follows `libjxl`: `tools/ssimulacra2.cc`, `tools/ssimulacra2.h`, `tools/ssimulacra2_main.cc`,
//! `tools/gauss_blur.cc`, `tools/gauss_blur.h`, `tools/gauss_blur_test.cc`, `lib/jxl/enc_xyb.cc`,
//! `lib/jxl/base/fast_math-inl.h`, `lib/jxl/base/rational_polynomial-inl.h`,
//! `lib/jxl/base/matrix_ops.h`, `lib/jxl/cms/opsin_params.h`,
//! `lib/jxl/cms/transfer_functions-inl.h`, `lib/jxl/cms/jxl_cms.cc`, `lib/jxl/base/float.h`,
//! `lib/jxl/enc_external_image.cc`, `lib/jxl/base/common.h`, `lib/jxl/luminance.cc`,
//! `lib/jxl/fast_math_test.cc`, `lib/jxl/base/random.h`, `lib/jxl/image_test_utils.h`; the metric
//! of an 8-bit sRGB picture without alpha, in safe Rust on one thread, each operation in upstream's
//! order and a fused multiply-add where upstream's vectors fuse one.
//!
//! SSIMULACRA 2, libjxl's perceptual metric of how far a distorted picture
//! is from its reference, computed in this process in safe Rust.
//!
//! The code is adopted: libjxl's (<https://github.com/libjxl/libjxl>), release
//! v0.13.0, under the BSD-3-Clause licence of the JPEG XL Project Authors. It
//! follows `tools/ssimulacra2.cc` function by function, and every function
//! that file calls on the way from an 8-bit sRGB picture to the score: the
//! sample scaling of `lib/jxl/base/float.h`, the sRGB transfer of
//! `lib/jxl/cms/transfer_functions-inl.h` that `lib/jxl/cms/jxl_cms.cc`
//! applies for sRGB to linear sRGB, the XYB conversion of
//! `lib/jxl/enc_xyb.cc` with its cube root from
//! `lib/jxl/base/fast_math-inl.h` and its constants from
//! `lib/jxl/cms/opsin_params.h`, and the recursive Gaussian of
//! `tools/gauss_blur.cc` with the 3x3 algebra of
//! `lib/jxl/base/matrix_ops.h`. Every constant carries its upstream file and
//! line.
//!
//! What it computes: both pictures are taken from 8-bit sRGB to linear RGB,
//! on to XYB, and made positive as the metric does. At up to six scales,
//! each half the size of the one before (averaged in linear RGB), each
//! picture, its square and the product of the two are blurred by a
//! recursive Gaussian of sigma 1.5; from these come an SSIM map without its
//! luminance denominator and two edge-difference maps (edges the distorted
//! picture has where the reference is smooth, and the reverse). Each map of
//! each of the three channels is pooled by its 1-norm and its 4-norm, the
//! 108 numbers are weighed into one sum, and a polynomial and a power turn it
//! into the score: 100 for identical pictures, lower the more they differ,
//! below 0 for very strong distortion. As upstream, a scale is computed only
//! while the scale before it is at least 8 pixels on each side, and the
//! weights are taken in order over the scales there are: a 64 by 64 picture
//! has five scales, the last 4 by 4, and the weights past the 90th unused.
//!
//! Floating point: the order of every operation is upstream's, in `f32`
//! where upstream computes in `float` and in `f64` where it computes in
//! `double`. Upstream's Highway code (the transfer, XYB, cube root and blur)
//! runs on the widest instruction set the processor has; on every x86-64
//! target from AVX2 on, and on Arm, its `MulAdd`, `NegMulAdd` and
//! `NegMulSub` are fused, and this module computes them with
//! [`f32::mul_add`], rounded once, as they are. Its horizontal blur is
//! unrolled four outputs at a time with precomputed coefficients, and this
//! module unrolls it the same way, since that changes the rounding.

#![expect(
    clippy::unreadable_literal,
    clippy::excessive_precision,
    reason = "every constant is upstream's, copied digit for digit so that it can be compared with the line its comment names"
)]

use thiserror::Error;

/// The least width and height of a picture the metric scores
/// (`tools/ssimulacra2_main.cc:95`).
const MINIMUM_SIZE: u32 = 8;

/// The least width and height of the scale before for a scale to be
/// computed (`tools/ssimulacra2.cc:494`).
const MINIMUM_SCALE_SIZE: usize = 8;

/// The number of scales, each half the size of the one before
/// (`tools/ssimulacra2.cc:55`, `kNumScales`).
const NUMBER_OF_SCALES: usize = 6;

/// The SSIM map's stabilising constant (`tools/ssimulacra2.cc:54`, `kC2`).
const SSIM_C2: f32 = 0.0009;

/// The blur's standard deviation (`tools/ssimulacra2.cc:132`,
/// `CreateRecursiveGaussian(1.5)`).
const BLUR_SIGMA: f64 = 1.5;

/// The factor from an 8-bit sample to the range 0 to 1, `1.0f / 255`
/// (`lib/jxl/enc_external_image.cc:75`, applied at `lib/jxl/base/float.h:66`).
const SAMPLE_SCALE: f32 = 1.0 / 255.0;

/// The encoded sRGB value up to which the transfer is linear
/// (`lib/jxl/cms/transfer_functions-inl.h:271`, `kThreshSRGBToLinear`).
const SRGB_THRESHOLD: f32 = 0.04045;

/// The divisor of the transfer's linear part
/// (`lib/jxl/cms/transfer_functions-inl.h:273`, `kLowDiv`).
const SRGB_LOW_DIVISOR: f32 = 12.92;

/// Its reciprocal as upstream computes it, in `float`
/// (`lib/jxl/cms/transfer_functions-inl.h:274`, `kLowDivInv`).
const SRGB_LOW_DIVISOR_INVERSE: f32 = 1.0 / SRGB_LOW_DIVISOR;

/// The numerator of the rational polynomial of sRGB to linear, lowest power
/// first (`lib/jxl/cms/transfer_functions-inl.h:228-230`).
const SRGB_NUMERATOR: [f32; 5] = [
    2.200248328e-04,
    1.043637593e-02,
    1.624820318e-01,
    7.961564959e-01,
    8.210152774e-01,
];

/// Its denominator, lowest power first
/// (`lib/jxl/cms/transfer_functions-inl.h:233-235`).
const SRGB_DENOMINATOR: [f32; 5] = [
    2.631846970e-01,
    1.076976492e+00,
    4.987528350e-01,
    -5.512498495e-02,
    6.521209011e-03,
];

/// Opsin absorbance matrix, row 0 column 2 (`lib/jxl/cms/opsin_params.h:20`, `kM02`).
const OPSIN_M02: f32 = 0.078;
/// Row 0 column 0 (`lib/jxl/cms/opsin_params.h:21`, `kM00`).
const OPSIN_M00: f32 = 0.30;
/// Row 0 column 1, computed in `float` (`lib/jxl/cms/opsin_params.h:22`, `kM01`).
const OPSIN_M01: f32 = 1.0 - OPSIN_M02 - OPSIN_M00;
/// Row 1 column 2 (`lib/jxl/cms/opsin_params.h:24`, `kM12`).
const OPSIN_M12: f32 = 0.078;
/// Row 1 column 0 (`lib/jxl/cms/opsin_params.h:25`, `kM10`).
const OPSIN_M10: f32 = 0.23;
/// Row 1 column 1, computed in `float` (`lib/jxl/cms/opsin_params.h:26`, `kM11`).
const OPSIN_M11: f32 = 1.0 - OPSIN_M12 - OPSIN_M10;
/// Row 2 column 0 (`lib/jxl/cms/opsin_params.h:28`, `kM20`).
const OPSIN_M20: f32 = 0.24342268924547819;
/// Row 2 column 1 (`lib/jxl/cms/opsin_params.h:29`, `kM21`).
const OPSIN_M21: f32 = 0.20476744424496821;
/// Row 2 column 2, computed in `float` (`lib/jxl/cms/opsin_params.h:30`, `kM22`).
const OPSIN_M22: f32 = 1.0 - OPSIN_M20 - OPSIN_M21;

/// The opsin absorbance matrix, rows of the three mixed channels
/// (`lib/jxl/cms/opsin_params.h:41-42`, `kOpsinAbsorbanceMatrix`).
const OPSIN_ABSORBANCE: [[f32; 3]; 3] = [
    [OPSIN_M00, OPSIN_M01, OPSIN_M02],
    [OPSIN_M10, OPSIN_M11, OPSIN_M12],
    [OPSIN_M20, OPSIN_M21, OPSIN_M22],
];

/// The bias added before the cube root, the same for the three channels
/// (`lib/jxl/cms/opsin_params.h:36-38`, `kOpsinAbsorbanceBias0` to `2`).
const OPSIN_BIAS: f32 = 0.0037930732552754493;

/// The intensity target of a standard-dynamic-range picture, in nits
/// (`lib/jxl/base/common.h:104`, `kDefaultIntensityTarget`, which
/// `lib/jxl/luminance.cc:23` gives every picture neither PQ nor HLG).
const INTENSITY_TARGET: f32 = 255.0;

/// What `MakePositiveXYB` adds to B after subtracting Y
/// (`tools/ssimulacra2.cc:242`).
const POSITIVE_B_OFFSET: f32 = 0.55;
/// What it multiplies X by (`tools/ssimulacra2.cc:243`).
const POSITIVE_X_SCALE: f32 = 14.0;
/// What it then adds to X (`tools/ssimulacra2.cc:243`).
const POSITIVE_X_OFFSET: f32 = 0.42;
/// What it adds to Y (`tools/ssimulacra2.cc:244`).
const POSITIVE_Y_OFFSET: f32 = 0.01;

/// The weights of the 108 norms, in the order `Msssim::Score` takes them:
/// channel, then scale, then 1-norm and 4-norm, each of SSIM, ringing and
/// blurring (`tools/ssimulacra2.cc:301-408`).
const WEIGHTS: [f64; 108] = [
    0.0,                    // tools/ssimulacra2.cc:301
    0.0007376606707406586,  // tools/ssimulacra2.cc:302
    0.0,                    // tools/ssimulacra2.cc:303
    0.0,                    // tools/ssimulacra2.cc:304
    0.0007793481682867309,  // tools/ssimulacra2.cc:305
    0.0,                    // tools/ssimulacra2.cc:306
    0.0,                    // tools/ssimulacra2.cc:307
    0.0004371155730107379,  // tools/ssimulacra2.cc:308
    0.0,                    // tools/ssimulacra2.cc:309
    1.1041726426657346,     // tools/ssimulacra2.cc:310
    0.00066284834129271,    // tools/ssimulacra2.cc:311
    0.00015231632783718752, // tools/ssimulacra2.cc:312
    0.0,                    // tools/ssimulacra2.cc:313
    0.0016406437456599754,  // tools/ssimulacra2.cc:314
    0.0,                    // tools/ssimulacra2.cc:315
    1.8422455520539298,     // tools/ssimulacra2.cc:316
    11.441172603757666,     // tools/ssimulacra2.cc:317
    0.0,                    // tools/ssimulacra2.cc:318
    0.0007989109436015163,  // tools/ssimulacra2.cc:319
    0.000176816438078653,   // tools/ssimulacra2.cc:320
    0.0,                    // tools/ssimulacra2.cc:321
    1.8787594979546387,     // tools/ssimulacra2.cc:322
    10.94906990605142,      // tools/ssimulacra2.cc:323
    0.0,                    // tools/ssimulacra2.cc:324
    0.0007289346991508072,  // tools/ssimulacra2.cc:325
    0.9677937080626833,     // tools/ssimulacra2.cc:326
    0.0,                    // tools/ssimulacra2.cc:327
    0.00014003424285435884, // tools/ssimulacra2.cc:328
    0.9981766977854967,     // tools/ssimulacra2.cc:329
    0.00031949755934435053, // tools/ssimulacra2.cc:330
    0.0004550992113792063,  // tools/ssimulacra2.cc:331
    0.0,                    // tools/ssimulacra2.cc:332
    0.0,                    // tools/ssimulacra2.cc:333
    0.0013648766163243398,  // tools/ssimulacra2.cc:334
    0.0,                    // tools/ssimulacra2.cc:335
    0.0,                    // tools/ssimulacra2.cc:336
    0.0,                    // tools/ssimulacra2.cc:337
    0.0,                    // tools/ssimulacra2.cc:338
    0.0,                    // tools/ssimulacra2.cc:339
    7.466890328078848,      // tools/ssimulacra2.cc:340
    0.0,                    // tools/ssimulacra2.cc:341
    17.445833984131262,     // tools/ssimulacra2.cc:342
    0.0006235601634041466,  // tools/ssimulacra2.cc:343
    0.0,                    // tools/ssimulacra2.cc:344
    0.0,                    // tools/ssimulacra2.cc:345
    6.683678146179332,      // tools/ssimulacra2.cc:346
    0.00037724407979611296, // tools/ssimulacra2.cc:347
    1.027889937768264,      // tools/ssimulacra2.cc:348
    225.20515300849274,     // tools/ssimulacra2.cc:349
    0.0,                    // tools/ssimulacra2.cc:350
    0.0,                    // tools/ssimulacra2.cc:351
    19.213238186143016,     // tools/ssimulacra2.cc:352
    0.0011401524586618361,  // tools/ssimulacra2.cc:353
    0.001237755635509985,   // tools/ssimulacra2.cc:354
    176.39317598450694,     // tools/ssimulacra2.cc:355
    0.0,                    // tools/ssimulacra2.cc:356
    0.0,                    // tools/ssimulacra2.cc:357
    24.43300999870476,      // tools/ssimulacra2.cc:358
    0.28520802612117757,    // tools/ssimulacra2.cc:359
    0.0004485436923833408,  // tools/ssimulacra2.cc:360
    0.0,                    // tools/ssimulacra2.cc:361
    0.0,                    // tools/ssimulacra2.cc:362
    0.0,                    // tools/ssimulacra2.cc:363
    34.77906344483772,      // tools/ssimulacra2.cc:364
    44.835625328877896,     // tools/ssimulacra2.cc:365
    0.0,                    // tools/ssimulacra2.cc:366
    0.0,                    // tools/ssimulacra2.cc:367
    0.0,                    // tools/ssimulacra2.cc:368
    0.0,                    // tools/ssimulacra2.cc:369
    0.0,                    // tools/ssimulacra2.cc:370
    0.0,                    // tools/ssimulacra2.cc:371
    0.0,                    // tools/ssimulacra2.cc:372
    0.0,                    // tools/ssimulacra2.cc:373
    0.0008680556573291698,  // tools/ssimulacra2.cc:374
    0.0,                    // tools/ssimulacra2.cc:375
    0.0,                    // tools/ssimulacra2.cc:376
    0.0,                    // tools/ssimulacra2.cc:377
    0.0,                    // tools/ssimulacra2.cc:378
    0.0,                    // tools/ssimulacra2.cc:379
    0.0005313191874358747,  // tools/ssimulacra2.cc:380
    0.0,                    // tools/ssimulacra2.cc:381
    0.00016533814161379112, // tools/ssimulacra2.cc:382
    0.0,                    // tools/ssimulacra2.cc:383
    0.0,                    // tools/ssimulacra2.cc:384
    0.0,                    // tools/ssimulacra2.cc:385
    0.0,                    // tools/ssimulacra2.cc:386
    0.0,                    // tools/ssimulacra2.cc:387
    0.0004179171803251336,  // tools/ssimulacra2.cc:388
    0.0017290828234722833,  // tools/ssimulacra2.cc:389
    0.0,                    // tools/ssimulacra2.cc:390
    0.0020827005846636437,  // tools/ssimulacra2.cc:391
    0.0,                    // tools/ssimulacra2.cc:392
    0.0,                    // tools/ssimulacra2.cc:393
    8.826982764996862,      // tools/ssimulacra2.cc:394
    23.19243343998926,      // tools/ssimulacra2.cc:395
    0.0,                    // tools/ssimulacra2.cc:396
    95.1080498811086,       // tools/ssimulacra2.cc:397
    0.9863978034400682,     // tools/ssimulacra2.cc:398
    0.9834382792465353,     // tools/ssimulacra2.cc:399
    0.0012286405048278493,  // tools/ssimulacra2.cc:400
    171.2667255897307,      // tools/ssimulacra2.cc:401
    0.9807858872435379,     // tools/ssimulacra2.cc:402
    0.0,                    // tools/ssimulacra2.cc:403
    0.0,                    // tools/ssimulacra2.cc:404
    0.0,                    // tools/ssimulacra2.cc:405
    0.0005130064588990679,  // tools/ssimulacra2.cc:406
    0.0,                    // tools/ssimulacra2.cc:407
    0.00010854057858411537, // tools/ssimulacra2.cc:408
];

/// What the weighted sum is first multiplied by (`tools/ssimulacra2.cc:448`).
const SUM_SCALE: f64 = 0.9562382616834844;
/// The polynomial's linear coefficient (`tools/ssimulacra2.cc:449`).
const POLYNOMIAL_LINEAR: f64 = 2.326765642916932;
/// Its quadratic coefficient, subtracted (`tools/ssimulacra2.cc:449`).
const POLYNOMIAL_QUADRATIC: f64 = 0.020884521182843837;
/// Its cubic coefficient (`tools/ssimulacra2.cc:450`).
const POLYNOMIAL_CUBIC: f64 = 6.248496625763138e-05;
/// The power the polynomial's value is raised to (`tools/ssimulacra2.cc:452`).
const SCORE_EXPONENT: f64 = 0.6276336467831387;

/// The lanes of upstream's horizontal blur, `JXL_GAUSS_MAX_LANES`
/// (`tools/gauss_blur.cc:52`): `HWY_CAPPED(float, 4)` has four on every
/// Highway target with vectors, so its outputs come four at a time.
const GAUSS_LANES: usize = 4;

/// Why two pictures were not scored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Unscored {
    /// A picture is narrower or lower than 8 pixels, the least size the
    /// metric scores (`tools/ssimulacra2_main.cc:95`).
    #[error("a picture of {width}x{height} pixels is below the least size of 8x8")]
    TooSmall {
        /// The picture's width in pixels.
        width: u32,
        /// The picture's height in pixels.
        height: u32,
    },
    /// The samples are not three for each pixel, red, green and blue.
    #[error("a picture of {width}x{height} pixels has {samples} samples, not width x height x 3")]
    SampleCount {
        /// The picture's width in pixels.
        width: u32,
        /// The picture's height in pixels.
        height: u32,
        /// The number of samples given.
        samples: usize,
    },
    /// The two pictures differ in size (`tools/ssimulacra2_main.cc:100`).
    #[error(
        "the reference is {reference_width}x{reference_height} pixels, the distorted picture {distorted_width}x{distorted_height}"
    )]
    SizesDiffer {
        /// The reference's width in pixels.
        reference_width: u32,
        /// The reference's height in pixels.
        reference_height: u32,
        /// The distorted picture's width in pixels.
        distorted_width: u32,
        /// The distorted picture's height in pixels.
        distorted_height: u32,
    },
}

/// An 8-bit sRGB picture: its rows from top to bottom, each pixel's red,
/// green and blue sample in turn, with nothing between the rows.
#[derive(Debug, Clone, Copy)]
pub struct Srgb8<'a> {
    /// Its width in pixels.
    width: u32,
    /// Its height in pixels.
    height: u32,
    /// Its width as an index.
    columns: usize,
    /// Its height as an index.
    rows: usize,
    /// Its samples, `columns * rows * 3` of them.
    samples: &'a [u8],
}

impl<'a> Srgb8<'a> {
    /// Takes a picture of `width` by `height` pixels whose `samples` are
    /// red, green and blue for each pixel, row by row.
    ///
    /// # Errors
    ///
    /// [`Unscored::TooSmall`] when the picture is narrower or lower than 8
    /// pixels, and [`Unscored::SampleCount`] when `samples` does not hold
    /// exactly three samples for each pixel.
    pub fn new(width: u32, height: u32, samples: &'a [u8]) -> Result<Self, Unscored> {
        if width < MINIMUM_SIZE || height < MINIMUM_SIZE {
            return Err(Unscored::TooSmall { width, height });
        }
        let count = Unscored::SampleCount {
            width,
            height,
            samples: samples.len(),
        };
        let Some((columns, rows)) = usize::try_from(width)
            .ok()
            .zip(usize::try_from(height).ok())
            .filter(|(columns, rows)| {
                columns
                    .checked_mul(*rows)
                    .and_then(|pixels| pixels.checked_mul(3))
                    == Some(samples.len())
            })
        else {
            return Err(count);
        };
        Ok(Self {
            width,
            height,
            columns,
            rows,
            samples,
        })
    }

    /// The picture's width in pixels.
    #[must_use]
    pub fn width(&self) -> u32 {
        self.width
    }

    /// The picture's height in pixels.
    #[must_use]
    pub fn height(&self) -> u32 {
        self.height
    }
}

/// The SSIMULACRA 2 score of `distorted` against `reference`: 100 for
/// identical pictures, lower the more `distorted` differs; libjxl's tool
/// reads it as 90 visually lossless, 70 high quality, 50 medium and 30 low
/// (`tools/ssimulacra2_main.cc:30-70`).
///
/// # Errors
///
/// [`Unscored::SizesDiffer`] when the pictures differ in size.
pub fn score(reference: &Srgb8<'_>, distorted: &Srgb8<'_>) -> Result<f64, Unscored> {
    if reference.width != distorted.width || reference.height != distorted.height {
        return Err(Unscored::SizesDiffer {
            reference_width: reference.width,
            reference_height: reference.height,
            distorted_width: distorted.width,
            distorted_height: distorted.height,
        });
    }
    let scales = compute_ssimulacra2(linear_rgb(reference), linear_rgb(distorted));
    Ok(final_score(&scales))
}

/// Three planes of `f32` of one size, as upstream's `Image3F`.
struct Image3 {
    /// The width of each plane.
    width: usize,
    /// The height of each plane.
    height: usize,
    /// The planes, each row by row.
    planes: [Vec<f32>; 3],
}

/// The six norms of a scale's SSIM map and the twelve of its edge maps, as
/// upstream's `MsssimScale` (`tools/ssimulacra2.h:14-17`).
struct ScaleNorms {
    /// For each channel, the 1-norm and the 4-norm of the SSIM map.
    ssim: [f64; 6],
    /// For each channel, the 1-norm and 4-norm of the ringing map, then
    /// those of the blurring map.
    edge_difference: [f64; 12],
}

/// The norms of every scale, upstream's `ComputeSSIMULACRA2`
/// (`tools/ssimulacra2.cc:459-532`) for pictures without alpha, after its
/// transform to linear sRGB.
fn compute_ssimulacra2(reference_linear: Image3, distorted_linear: Image3) -> Vec<ScaleNorms> {
    let opsin = Opsin::new();
    let gaussian = recursive_gaussian(BLUR_SIGMA);
    let mut reference_linear = reference_linear;
    let mut distorted_linear = distorted_linear;
    let mut reference_xyb = positive_xyb(&reference_linear, &opsin);
    let mut distorted_xyb = positive_xyb(&distorted_linear, &opsin);
    let mut scales = Vec::with_capacity(NUMBER_OF_SCALES);
    for scale in 0..NUMBER_OF_SCALES {
        // The size checked is the scale before's (tools/ssimulacra2.cc:494).
        if reference_xyb.width < MINIMUM_SCALE_SIZE || reference_xyb.height < MINIMUM_SCALE_SIZE {
            break;
        }
        if scale > 0 {
            reference_linear = downsample(&reference_linear);
            distorted_linear = downsample(&distorted_linear);
            reference_xyb = positive_xyb(&reference_linear, &opsin);
            distorted_xyb = positive_xyb(&distorted_linear, &opsin);
        }
        // Upstream's sigma1_sq, sigma2_sq, sigma12, mu1 and mu2
        // (tools/ssimulacra2.cc:514-524), in its order.
        let reference_square_means = blur(&gaussian, &multiply(&reference_xyb, &reference_xyb));
        let distorted_square_means = blur(&gaussian, &multiply(&distorted_xyb, &distorted_xyb));
        let cross_means = blur(&gaussian, &multiply(&reference_xyb, &distorted_xyb));
        let reference_means = blur(&gaussian, &reference_xyb);
        let distorted_means = blur(&gaussian, &distorted_xyb);
        scales.push(ScaleNorms {
            ssim: ssim_map(
                &reference_means,
                &distorted_means,
                &reference_square_means,
                &distorted_square_means,
                &cross_means,
            ),
            edge_difference: edge_difference_map(
                &reference_xyb,
                &reference_means,
                &distorted_xyb,
                &distorted_means,
            ),
        });
    }
    scales
}

/// The picture in linear sRGB: each sample scaled to 0 to 1 as libjxl reads
/// an 8-bit PNG (`lib/jxl/base/float.h:66`), then the sRGB transfer undone
/// as `lib/jxl/cms/jxl_cms.cc` does it from sRGB to linear sRGB of the same
/// primaries (`:1485-1515`, `BeforeTransform` at `:150-160`), with no colour
/// management besides (`skip_lcms`).
fn linear_rgb(picture: &Srgb8<'_>) -> Image3 {
    let planes = [0, 1, 2].map(|channel| {
        picture
            .samples
            .iter()
            .skip(channel)
            .step_by(3)
            .map(|&sample| srgb_display_from_encoded(f32::from(sample) * SAMPLE_SCALE))
            .collect()
    });
    Image3 {
        width: picture.columns,
        height: picture.rows,
        planes,
    }
}

/// `TF_SRGB::DisplayFromEncoded` (`lib/jxl/cms/transfer_functions-inl.h:218-242`):
/// linear below the threshold, a rational polynomial above it, on the
/// magnitude, the sign kept.
fn srgb_display_from_encoded(encoded: f32) -> f32 {
    let magnitude = encoded.abs();
    let linear = magnitude * SRGB_LOW_DIVISOR_INVERSE;
    let polynomial = rational_polynomial(magnitude, &SRGB_NUMERATOR, &SRGB_DENOMINATOR);
    let display = if magnitude > SRGB_THRESHOLD {
        polynomial
    } else {
        linear
    };
    display.copysign(encoded)
}

/// `EvalRationalPolynomial` of degree 4 over 4
/// (`lib/jxl/base/rational_polynomial-inl.h:60-97`): both polynomials by
/// Horner's scheme, each step one fused multiply-add, then one division.
fn rational_polynomial(x: f32, numerator: &[f32; 5], denominator: &[f32; 5]) -> f32 {
    let [p0, p1, p2, p3, p4] = *numerator;
    let [q0, q1, q2, q3, q4] = *denominator;
    let yp = p4
        .mul_add(x, p3)
        .mul_add(x, p2)
        .mul_add(x, p1)
        .mul_add(x, p0);
    let yq = q4
        .mul_add(x, q3)
        .mul_add(x, q2)
        .mul_add(x, q1)
        .mul_add(x, q0);
    yp / yq
}

/// The constants of the XYB conversion, upstream's `premul_absorb`
/// (`lib/jxl/enc_xyb.cc:214-229`, `ComputePremulAbsorb`).
struct Opsin {
    /// The absorbance matrix times the intensity target over 255.
    absorbance: [[f32; 3]; 3],
    /// The negated cube root of each channel's bias.
    negative_bias_cube_root: [f32; 3],
}

impl Opsin {
    /// `ComputePremulAbsorb` for a standard-dynamic-range picture.
    fn new() -> Self {
        // lib/jxl/enc_xyb.cc:217, `intensity_target / 255.0f`: 1 here.
        let multiplier = INTENSITY_TARGET / 255.0;
        Self {
            absorbance: OPSIN_ABSORBANCE.map(|row| row.map(|entry| entry * multiplier)),
            // lib/jxl/enc_xyb.cc:225-226, `-cbrtf(kOpsinAbsorbanceBias[i])`.
            negative_bias_cube_root: [-OPSIN_BIAS.cbrt(); 3],
        }
    }
}

/// The picture in XYB made positive: upstream's `ToXYB` of a linear sRGB
/// picture (`tools/ssimulacra2.cc:263-272`, `lib/jxl/enc_xyb.cc:257-265`,
/// `LinearSRGBToXYB`), then `MakePositiveXYB`.
fn positive_xyb(linear: &Image3, opsin: &Opsin) -> Image3 {
    let [red, green, blue] = &linear.planes;
    let pixels = linear.width * linear.height;
    let mut planes = [
        Vec::with_capacity(pixels),
        Vec::with_capacity(pixels),
        Vec::with_capacity(pixels),
    ];
    for ((&red_sample, &green_sample), &blue_sample) in red.iter().zip(green).zip(blue) {
        let xyb = make_positive_xyb(linear_rgb_to_xyb(
            red_sample,
            green_sample,
            blue_sample,
            opsin,
        ));
        for (plane, sample) in planes.iter_mut().zip(xyb) {
            plane.push(sample);
        }
    }
    Image3 {
        width: linear.width,
        height: linear.height,
        planes,
    }
}

/// `LinearRGBToXYB` (`lib/jxl/enc_xyb.cc:83-105`): the opsin absorbance
/// with its bias (`OpsinAbsorbance`, `:50-69`), negative values made zero,
/// the cube root with the bias's taken away (`CubeRootAndAdd`), and X, Y, B
/// from the three (`StoreXYB`, `:72-79`).
#[expect(
    clippy::manual_midpoint,
    reason = "upstream halves the float sum, rounded first (lib/jxl/enc_xyb.cc:77); f32::midpoint rounds the exact mean, which can differ"
)]
fn linear_rgb_to_xyb(red: f32, green: f32, blue: f32, opsin: &Opsin) -> [f32; 3] {
    let mixed = opsin.absorbance.map(|[m0, m1, m2]| {
        // lib/jxl/enc_xyb.cc:66-68: MulAdd(m0, r, MulAdd(m1, g, MulAdd(m2, b, bias))).
        let value = m0.mul_add(red, m1.mul_add(green, m2.mul_add(blue, OPSIN_BIAS)));
        // ZeroIfNegative (:93-95). The value is at least the bias for any
        // sRGB input, so this never changes it.
        if value.is_sign_negative() { 0.0 } else { value }
    });
    let [mixed0, mixed1, mixed2] = mixed;
    let [add0, add1, add2] = opsin.negative_bias_cube_root;
    let mixed0 = cube_root_and_add(mixed0, add0);
    let mixed1 = cube_root_and_add(mixed1, add1);
    let mixed2 = cube_root_and_add(mixed2, add2);
    // lib/jxl/enc_xyb.cc:75-78, half = 0.5f.
    [0.5 * (mixed0 - mixed1), 0.5 * (mixed0 + mixed1), mixed2]
}

/// `CubeRootAndAdd` (`lib/jxl/base/fast_math-inl.h:179-214`): an estimate
/// of the inverse cube root from the exponent's bits, three Newton steps and
/// a final one, then the root times nothing but its square and `x`, plus
/// `add`; the input is never negative.
fn cube_root_and_add(x: f32, add: f32) -> f32 {
    // lib/jxl/base/fast_math-inl.h:183, kExpBias.
    const EXPONENT_BIAS: u32 = 0x5480_0000;
    // lib/jxl/base/fast_math-inl.h:184, kExpMul.
    const EXPONENT_MULTIPLIER: u32 = 0x002A_AAAA;
    // lib/jxl/base/fast_math-inl.h:185, `1.0f / 3`.
    const ONE_THIRD: f32 = 1.0 / 3.0;
    // lib/jxl/base/fast_math-inl.h:186, `4.0f / 3`.
    const FOUR_THIRDS: f32 = 4.0 / 3.0;
    let x_third = ONE_THIRD * x;
    let bits = x.to_bits();
    // Upstream's arithmetic shift and 32-bit products and difference; for a
    // value whose sign bit is clear, the unsigned ones are the same bits.
    let estimate = if bits == 0 {
        0
    } else {
        EXPONENT_BIAS.wrapping_sub((bits >> 23).wrapping_mul(EXPONENT_MULTIPLIER))
    };
    let mut root = f32::from_bits(estimate);
    for _ in 0..3 {
        let square = root * root;
        // NegMulAdd(xa_3, r2 * r2, k4_3 * r).
        root = (-x_third).mul_add(square * square, FOUR_THIRDS * root);
    }
    let square = root * root;
    // MulAdd(k1_3, NegMulAdd(xa, r2 * r2, r), r).
    root = ONE_THIRD.mul_add((-x).mul_add(square * square, root), root);
    let square = root * root;
    square.mul_add(x, add)
}

/// `MakePositiveXYB` (`tools/ssimulacra2.cc:236-247`) on one pixel: B less
/// Y, X scaled, each moved into 0 to 1.
fn make_positive_xyb([x, y, b]: [f32; 3]) -> [f32; 3] {
    let b = (b - y) + POSITIVE_B_OFFSET;
    let x = x * POSITIVE_X_SCALE + POSITIVE_X_OFFSET;
    let y = y + POSITIVE_Y_OFFSET;
    [x, y, b]
}

/// `Downsample(in, 2, 2)` (`tools/ssimulacra2.cc:57-81`): each output the
/// mean of a 2 by 2 block, the last row and column repeated where the
/// block reaches past the edge.
fn downsample(image: &Image3) -> Image3 {
    // tools/ssimulacra2.cc:63, `1.0f / (fx * fy)`.
    const NORMALISE: f32 = 1.0 / 4.0;
    let width = image.width.div_ceil(2);
    let height = image.height.div_ceil(2);
    let last_column = image.width.saturating_sub(1);
    let last_row = image.height.saturating_sub(1);
    let planes = image.planes.each_ref().map(|plane| {
        let mut out = Vec::with_capacity(width * height);
        for out_y in 0..height {
            for out_x in 0..width {
                let mut sum = 0.0f32;
                for in_y in 0..2 {
                    for in_x in 0..2 {
                        let x = (out_x * 2 + in_x).min(last_column);
                        let y = (out_y * 2 + in_y).min(last_row);
                        sum += plane.get(y * image.width + x).copied().unwrap_or(0.0);
                    }
                }
                out.push(sum * NORMALISE);
            }
        }
        out
    });
    Image3 {
        width,
        height,
        planes,
    }
}

/// `Multiply` (`tools/ssimulacra2.cc:83-94`): the product of two pictures,
/// sample by sample.
fn multiply(first: &Image3, second: &Image3) -> Image3 {
    let [first0, first1, first2] = &first.planes;
    let [second0, second1, second2] = &second.planes;
    let product = |left_plane: &Vec<f32>, right_plane: &Vec<f32>| {
        left_plane
            .iter()
            .zip(right_plane)
            .map(|(left, right)| left * right)
            .collect()
    };
    Image3 {
        width: first.width,
        height: first.height,
        planes: [
            product(first0, second0),
            product(first1, second1),
            product(first2, second2),
        ],
    }
}

/// One of the three second-order recursions the recursive Gaussian sums,
/// for k = 1, 3, 5 of Charalampidis's paper, with upstream's coefficients
/// in `float` (`tools/gauss_blur.h:23-41`, `RecursiveGaussian`).
#[derive(Clone, Copy, Default)]
struct Term {
    /// The input's coefficient, `n2` (equation 33).
    numerator: f32,
    /// The previous output's coefficient, `d1` (equation 33).
    denominator: f32,
    /// For each of four unrolled outputs, the previous output's
    /// multiplier, `mul_prev`.
    previous_multipliers: [f32; 4],
    /// For each, the output before that's, `mul_prev2`.
    second_previous_multipliers: [f32; 4],
    /// The inputs' multipliers, shifted by a lane per later input, `mul_in`.
    input_multipliers: [f32; 4],
}

/// The recursive Gaussian of one sigma, upstream's `RecursiveGaussian`.
struct RecursiveGaussian {
    /// The three recursions, for k = 1, 3, 5.
    terms: [Term; 3],
    /// The filter's radius, `N`.
    radius: usize,
}

/// The outputs a recursion remembers: the last and the one before.
#[derive(Clone, Copy, Default)]
struct History {
    /// The last output, `prev`.
    previous: f32,
    /// The one before, `prev2`.
    second_previous: f32,
}

/// `CreateRecursiveGaussian` (`tools/gauss_blur.cc:433-524`): "Recursive
/// Implementation of the Gaussian Filter Using Truncated Cosine Functions"
/// by Charalampidis (2016), its equations as upstream numbers them, in
/// `double`, each coefficient then stored in `float`.
fn recursive_gaussian(sigma: f64) -> RecursiveGaussian {
    // tools/gauss_blur.cc:435, kPi = 3.141592653589793238, the same double.
    let pi = std::f64::consts::PI;
    // tools/gauss_blur.cc:437, (57).
    let radius = (3.2795 * sigma + 0.2546).round();
    let omega_unit = pi / (2.0 * radius);
    let omega = [omega_unit, 3.0 * omega_unit, 5.0 * omega_unit];
    // (37), k = 1, 3, 5.
    let p_1 = 1.0 / (0.5 * omega[0]).tan();
    let p_3 = -1.0 / (0.5 * omega[1]).tan();
    let p_5 = 1.0 / (0.5 * omega[2]).tan();
    // (44).
    let r_1 = p_1 * p_1 / omega[0].sin();
    let r_3 = -p_3 * p_3 / omega[1].sin();
    let r_5 = p_5 * p_5 / omega[2].sin();
    // (50).
    let negative_half_sigma_squared = -0.5 * sigma * sigma;
    let radius_reciprocal = 1.0 / radius;
    let rho = omega.map(|w| (negative_half_sigma_squared * w * w).exp() * radius_reciprocal);
    // The second part of (52).
    let d_13 = p_1 * r_3 - r_1 * p_3;
    let d_35 = p_3 * r_5 - r_3 * p_5;
    let d_51 = p_5 * r_1 - r_5 * p_1;
    // (52), k = 5.
    let d_13_reciprocal = 1.0 / d_13;
    let zeta_15 = d_35 * d_13_reciprocal;
    let zeta_35 = d_51 * d_13_reciprocal;
    // (56); upstream ignores whether the inversion succeeded.
    let mut matrix = [[p_1, p_3, p_5], [r_1, r_3, r_5], [zeta_15, zeta_35, 1.0]];
    invert_3x3(&mut matrix);
    // (55).
    let [rho_1, rho_3, rho_5] = rho;
    let gamma = [
        1.0,
        radius * radius - sigma * sigma,
        zeta_15 * rho_1 + zeta_35 * rho_3 + rho_5,
    ];
    // (53).
    let beta = multiply_3x3_vector(&matrix, &gamma);
    let [omega_1, omega_3, omega_5] = omega;
    let [beta_1, beta_3, beta_5] = beta;
    RecursiveGaussian {
        terms: [
            recursion_term(beta_1, omega_1, radius),
            recursion_term(beta_3, omega_3, radius),
            recursion_term(beta_5, omega_5, radius),
        ],
        radius: whole_radius(radius),
    }
}

/// One recursion's coefficients (`tools/gauss_blur.cc:490-522`): `n2` and
/// `d1` of (33), and the multipliers of four outputs unrolled, as upstream
/// expanded (35) for them.
fn recursion_term(beta: f64, omega: f64, radius: f64) -> Term {
    let n2 = -beta * (omega * (radius + 1.0)).cos();
    let d1 = -2.0 * omega.cos();
    let d_2 = d1 * d1;
    Term {
        numerator: narrow(n2),
        denominator: narrow(d1),
        previous_multipliers: [
            -d1,
            d_2 - 1.0,
            -d_2 * d1 + 2.0 * d1,
            d_2 * d_2 - 3.0 * d_2 + 1.0,
        ]
        .map(narrow),
        second_previous_multipliers: [-1.0, d1, -d_2 + 1.0, d_2 * d1 - 2.0 * d1].map(narrow),
        input_multipliers: [n2, -d1 * n2, d_2 * n2 - n2, -d_2 * d1 * n2 + 2.0 * d1 * n2]
            .map(narrow),
    }
}

/// A `double` stored in a `float`, as upstream's assignments and
/// initialisations round them.
#[expect(
    clippy::cast_possible_truncation,
    reason = "upstream stores these doubles in floats (tools/gauss_blur.cc:495-521, tools/ssimulacra2.cc:172); the rounding is the port's to keep"
)]
fn narrow(value: f64) -> f32 {
    value as f32
}

/// The radius as an index, upstream's `static_cast<int>(radius)`
/// (`tools/gauss_blur.cc:486`).
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the radius is round(3.2795 * sigma + 0.2546), a small positive whole number for every sigma this module asks for, so it converts exactly"
)]
fn whole_radius(radius: f64) -> usize {
    radius as usize
}

/// `Inv3x3Matrix` (`lib/jxl/base/matrix_ops.h:49-82`): the inverse by the
/// adjugate, in `double`; the matrix is left as it is when its determinant
/// is below 1e-10 in magnitude.
fn invert_3x3(matrix: &mut [[f64; 3]; 3]) {
    let [[m00, m01, m02], [m10, m11, m12], [m20, m21, m22]] = *matrix;
    let t00 = m11 * m22 - m12 * m21;
    let t01 = m02 * m21 - m01 * m22;
    let t02 = m01 * m12 - m02 * m11;
    let t10 = m12 * m20 - m10 * m22;
    let t11 = m00 * m22 - m02 * m20;
    let t12 = m02 * m10 - m00 * m12;
    let t20 = m10 * m21 - m11 * m20;
    let t21 = m01 * m20 - m00 * m21;
    let t22 = m00 * m11 - m01 * m10;
    let determinant = m00 * t00 + m01 * t10 + m02 * t20;
    // lib/jxl/base/matrix_ops.h:72.
    if determinant.abs() >= 1e-10 {
        let inverse = 1.0 / determinant;
        *matrix = [
            [t00 * inverse, t01 * inverse, t02 * inverse],
            [t10 * inverse, t11 * inverse, t12 * inverse],
            [t20 * inverse, t21 * inverse, t22 * inverse],
        ];
    }
}

/// `Mul3x3Vector` (`lib/jxl/base/matrix_ops.h:37-45`): each row's products
/// summed from zero, left to right.
fn multiply_3x3_vector(matrix: &[[f64; 3]; 3], vector: &[f64; 3]) -> [f64; 3] {
    matrix.map(|row| row.iter().zip(vector).fold(0.0, |sum, (a, b)| sum + a * b))
}

/// The picture blurred, plane by plane (`tools/ssimulacra2.cc:107-124`).
fn blur(gaussian: &RecursiveGaussian, image: &Image3) -> Image3 {
    Image3 {
        width: image.width,
        height: image.height,
        planes: image
            .planes
            .each_ref()
            .map(|plane| fast_gaussian(gaussian, plane, image.width, image.height)),
    }
}

/// `FastGaussian` (`tools/gauss_blur.cc:546-555`): each row blurred, then
/// each column, both with the image's outside taken as zero.
fn fast_gaussian(
    gaussian: &RecursiveGaussian,
    plane: &[f32],
    width: usize,
    height: usize,
) -> Vec<f32> {
    let mut temporary = vec![0.0f32; plane.len()];
    // A plane of no width has no samples, and so no row.
    let width_or_one = width.max(1);
    for (row, out) in plane
        .chunks_exact(width_or_one)
        .zip(temporary.chunks_exact_mut(width_or_one))
    {
        fast_gaussian_1d(gaussian, row, out);
    }
    let mut out = vec![0.0f32; plane.len()];
    fast_gaussian_vertical(gaussian, width, height, &temporary, &mut out);
    out
}

/// `FastGaussian1D` (`tools/gauss_blur.cc:46-207`) on one row: one output
/// at a time up to the first output past the radius rounded up to four,
/// four at a time while their inputs are inside the row, then one at a
/// time again. Upstream's step `n` is here `step - (radius - 1)`, so that
/// its right input `n + N - 1` is `step` and its left `n - N - 1` is
/// `step - 2 * radius`.
fn fast_gaussian_1d(gaussian: &RecursiveGaussian, input: &[f32], output: &mut [f32]) {
    let size = input.len();
    let radius = gaussian.radius;
    let lag = radius.saturating_sub(1);
    let mut history = [History::default(); 3];
    let first_aligned = (radius + 1).next_multiple_of(GAUSS_LANES);
    let mut step = 0;
    let scalar = |step: usize, history: &mut [History; 3], output: &mut [f32]| {
        let right = input.get(step).copied().unwrap_or(0.0);
        let left = step
            .checked_sub(2 * radius)
            .and_then(|index| input.get(index))
            .copied()
            .unwrap_or(0.0);
        let value = horizontal_scalar_step(&gaussian.terms, history, left + right);
        if let Some(slot) = step.checked_sub(lag).and_then(|n| output.get_mut(n)) {
            *slot = value;
        }
    };
    while step < first_aligned.min(size) + lag {
        scalar(step, &mut history, output);
        step += 1;
    }
    // Here the first step is at least the radius rounded up plus the lag,
    // so the left inputs are inside the row, as upstream's loads are.
    // Four at a time while the four right inputs are inside the row.
    loop {
        let left_start = step.saturating_sub(2 * radius);
        let (Some(left), Some(right)) = (
            input.get(left_start..left_start + GAUSS_LANES),
            input.get(step..step + GAUSS_LANES),
        ) else {
            break;
        };
        let sums: [f32; GAUSS_LANES] = std::array::from_fn(|lane| {
            left.get(lane).copied().unwrap_or(0.0) + right.get(lane).copied().unwrap_or(0.0)
        });
        let values = horizontal_vector_step(&gaussian.terms, &mut history, sums);
        for (slot, value) in output.iter_mut().skip(step - lag).zip(values) {
            *slot = value;
        }
        step += GAUSS_LANES;
    }
    while step < size + lag {
        scalar(step, &mut history, output);
        step += 1;
    }
}

/// One output of the horizontal pass computed alone
/// (`tools/gauss_blur.cc:84-105`, lane 0 of upstream's vectors):
/// `sum * mul_in`, then `MulAdd(mul_prev2, prev2, ...)` and
/// `MulAdd(mul_prev, prev, ...)`, the three recursions added as
/// `out_1 + (out_3 + out_5)`.
fn horizontal_scalar_step(terms: &[Term; 3], history: &mut [History; 3], sum: f32) -> f32 {
    let mut outs = [0.0f32; 3];
    for ((term, remembered), out) in terms.iter().zip(history.iter_mut()).zip(outs.iter_mut()) {
        let mut value = sum * term.input_multipliers[0];
        value = term.second_previous_multipliers[0].mul_add(remembered.second_previous, value);
        remembered.second_previous = remembered.previous;
        value = term.previous_multipliers[0].mul_add(remembered.previous, value);
        remembered.previous = value;
        *out = value;
    }
    let [one, three, five] = outs;
    one + (three + five)
}

/// Four outputs of the horizontal pass at once (`tools/gauss_blur.cc:120-176`):
/// for each lane, the first input times its multiplier, each later input
/// added by a fused multiply-add with the multipliers shifted a lane up per
/// input (`ShiftLeftLanes`), then the output before last and the last.
fn horizontal_vector_step(
    terms: &[Term; 3],
    history: &mut [History; 3],
    sums: [f32; GAUSS_LANES],
) -> [f32; GAUSS_LANES] {
    let mut outs = [[0.0f32; GAUSS_LANES]; 3];
    for ((term, remembered), out) in terms.iter().zip(history.iter_mut()).zip(outs.iter_mut()) {
        let multipliers = term.input_multipliers;
        let mut values = multipliers.map(|multiplier| sums[0] * multiplier);
        for (shift, &input) in sums.iter().enumerate().skip(1) {
            for (lane, value) in values.iter_mut().enumerate() {
                let multiplier = lane
                    .checked_sub(shift)
                    .and_then(|source| multipliers.get(source))
                    .copied()
                    .unwrap_or(0.0);
                *value = multiplier.mul_add(input, *value);
            }
        }
        for (value, multiplier) in values.iter_mut().zip(term.second_previous_multipliers) {
            *value = multiplier.mul_add(remembered.second_previous, *value);
        }
        for (value, multiplier) in values.iter_mut().zip(term.previous_multipliers) {
            *value = multiplier.mul_add(remembered.previous, *value);
        }
        // Broadcast<2> and Broadcast<3> of the outputs (:167-172).
        let [_, _, before_last, last] = values;
        remembered.second_previous = before_last;
        remembered.previous = last;
        *out = values;
    }
    let [one, three, five] = outs;
    std::array::from_fn(|lane| one[lane] + (three[lane] + five[lane]))
}

/// `FastGaussianVertical` (`tools/gauss_blur.cc:304-412`): every column
/// on its own, as upstream's vector lanes each take one. Upstream's row `n`
/// is here `step - (radius - 1)`: its bottom input `n + N - 1` is `step`,
/// its top `n - N - 1` is `step - 2 * radius`; a row outside the image
/// reads zero, and while the top is outside it, the bottom is the sum
/// alone (`SingleInput`), else the two are added (`TwoInputs`).
fn fast_gaussian_vertical(
    gaussian: &RecursiveGaussian,
    width: usize,
    height: usize,
    input: &[f32],
    output: &mut [f32],
) {
    let radius = gaussian.radius;
    let lag = radius.saturating_sub(1);
    let mut columns = vec![[History::default(); 3]; width];
    for step in 0..height + lag {
        let row = |index: usize| input.get(index * width..(index + 1) * width);
        let bottom = row(step);
        let top = step.checked_sub(2 * radius).and_then(row);
        let mut target = step
            .checked_sub(lag)
            .and_then(|n| output.get_mut(n * width..(n + 1) * width));
        for (x, history) in columns.iter_mut().enumerate() {
            let below = bottom
                .and_then(|samples| samples.get(x))
                .copied()
                .unwrap_or(0.0);
            let sum = match top.and_then(|samples| samples.get(x)) {
                Some(&above) => above + below,
                None => below,
            };
            let value = vertical_step(&gaussian.terms, history, sum);
            if let Some(slot) = target.as_mut().and_then(|samples| samples.get_mut(x)) {
                *slot = value;
            }
        }
    }
}

/// One output of one column (`tools/gauss_blur.cc:263-300`, `VerticalBlock`):
/// for each recursion `MulAdd(n2, sum, NegMulSub(d1, y[n-1], y[n-2]))`, the
/// three added as `y1 + (y3 + y5)`.
fn vertical_step(terms: &[Term; 3], history: &mut [History; 3], sum: f32) -> f32 {
    let mut outs = [0.0f32; 3];
    for ((term, remembered), out) in terms.iter().zip(history.iter_mut()).zip(outs.iter_mut()) {
        let feedback =
            (-term.denominator).mul_add(remembered.previous, -remembered.second_previous);
        let value = term.numerator.mul_add(sum, feedback);
        remembered.second_previous = remembered.previous;
        remembered.previous = value;
        *out = value;
    }
    let [one, three, five] = outs;
    one + (three + five)
}

/// The number of pixels as a `double`, upstream's
/// `m1.ysize() * m1.xsize()` converted for `1.0 / ...`.
#[expect(
    clippy::cast_precision_loss,
    reason = "upstream converts the size_t product to double the same way (tools/ssimulacra2.cc:144, :191), rounding to nearest"
)]
fn pixel_count(width: usize, height: usize) -> f64 {
    (height * width) as f64
}

/// `std::max(value, 0.0)` as upstream calls it: the value unless it is
/// below zero.
fn at_least_zero(value: f64) -> f64 {
    if value < 0.0 { 0.0 } else { value }
}

/// `quartic` (`tools/ssimulacra2.cc:137-141`): the square of the square.
fn quartic(value: f64) -> f64 {
    let square = value * value;
    square * square
}

/// `SSIMMap` (`tools/ssimulacra2.cc:142-187`): for each channel, the
/// 1-norm and 4-norm of `1 - SSIM'`, SSIM without the denominator of its
/// luminance term, never below zero.
fn ssim_map(
    reference_means: &Image3,
    distorted_means: &Image3,
    reference_square_means: &Image3,
    distorted_square_means: &Image3,
    cross_means: &Image3,
) -> [f64; 6] {
    let one_per_pixels = 1.0 / pixel_count(reference_means.width, reference_means.height);
    let mut averages = [0.0f64; 6];
    for (channel, pair) in averages.as_chunks_mut::<2>().0.iter_mut().enumerate() {
        let mut sums = [0.0f64; 2];
        let samples = reference_means.planes[channel]
            .iter()
            .zip(&distorted_means.planes[channel])
            .zip(&reference_square_means.planes[channel])
            .zip(&distorted_square_means.planes[channel])
            .zip(&cross_means.planes[channel]);
        for (
            (((&reference_mean, &distorted_mean), &reference_square), &distorted_square),
            &cross,
        ) in samples
        {
            // Upstream's mu11, mu22 and mu12 (tools/ssimulacra2.cc:156-158).
            let reference_mean_squared = reference_mean * reference_mean;
            let distorted_mean_squared = distorted_mean * distorted_mean;
            let mean_product = reference_mean * distorted_mean;
            // tools/ssimulacra2.cc:172, num_m: `1.0 - (mu1 - mu2) * (mu1 - mu2)`
            // in double, stored in a float.
            let difference = reference_mean - distorted_mean;
            let luminance = narrow(1.0 - f64::from(difference * difference));
            // tools/ssimulacra2.cc:173-174, num_s and denom_s.
            let structure_numerator = 2.0 * (cross - mean_product) + SSIM_C2;
            let structure_denominator = (reference_square - reference_mean_squared)
                + (distorted_square - distorted_mean_squared)
                + SSIM_C2;
            // tools/ssimulacra2.cc:178-179, d.
            let dissimilarity = at_least_zero(
                1.0 - f64::from(luminance * structure_numerator / structure_denominator),
            );
            sums[0] += dissimilarity;
            sums[1] += quartic(dissimilarity);
        }
        pair[0] = one_per_pixels * sums[0];
        pair[1] = (one_per_pixels * sums[1]).sqrt().sqrt();
    }
    averages
}

/// `EdgeDiffMap` (`tools/ssimulacra2.cc:189-222`): for each channel, how
/// much more (ringing) or less (blurring) the distorted picture differs from
/// its blur than the reference does, each by its 1-norm and 4-norm.
fn edge_difference_map(
    reference: &Image3,
    reference_means: &Image3,
    distorted: &Image3,
    distorted_means: &Image3,
) -> [f64; 12] {
    let one_per_pixels = 1.0 / pixel_count(reference.width, reference.height);
    let mut averages = [0.0f64; 12];
    for (channel, quadruple) in averages.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let mut sums = [0.0f64; 4];
        let samples = reference.planes[channel]
            .iter()
            .zip(&reference_means.planes[channel])
            .zip(&distorted.planes[channel])
            .zip(&distorted_means.planes[channel]);
        for (((&reference_sample, &reference_mean), &distorted_sample), &distorted_mean) in samples
        {
            // tools/ssimulacra2.cc:200-202, d1: row1, rowm1, row2, rowm2.
            let ratio = (1.0 + f64::from((distorted_sample - distorted_mean).abs()))
                / (1.0 + f64::from((reference_sample - reference_mean).abs()))
                - 1.0;
            let artifact = at_least_zero(ratio);
            sums[0] += artifact;
            sums[1] += quartic(artifact);
            let detail_lost = at_least_zero(-ratio);
            sums[2] += detail_lost;
            sums[3] += quartic(detail_lost);
        }
        quadruple[0] = one_per_pixels * sums[0];
        quadruple[1] = (one_per_pixels * sums[1]).sqrt().sqrt();
        quadruple[2] = one_per_pixels * sums[2];
        quadruple[3] = (one_per_pixels * sums[3]).sqrt().sqrt();
    }
    averages
}

/// `Msssim::Score` (`tools/ssimulacra2.cc:299-457`): the norms weighed in
/// upstream's order -- channel, scale, norm; SSIM, ringing, blurring -- the
/// weights taken one after another over the scales there are, then the
/// polynomial and the power.
fn final_score(scales: &[ScaleNorms]) -> f64 {
    let mut norms = Vec::with_capacity(WEIGHTS.len());
    for channel in 0..3 {
        for scale in scales {
            for norm in 0..2 {
                norms.push(scale.ssim[channel * 2 + norm]);
                norms.push(scale.edge_difference[channel * 4 + norm]);
                norms.push(scale.edge_difference[channel * 4 + norm + 2]);
            }
        }
    }
    let mut ssim = 0.0f64;
    for (weight, norm) in WEIGHTS.iter().zip(&norms) {
        ssim += weight * norm.abs();
    }
    ssim *= SUM_SCALE;
    ssim = POLYNOMIAL_LINEAR * ssim - POLYNOMIAL_QUADRATIC * ssim * ssim
        + POLYNOMIAL_CUBIC * ssim * ssim * ssim;
    if ssim > 0.0 {
        100.0 - 10.0 * ssim.powf(SCORE_EXPONENT)
    } else {
        100.0
    }
}

#[cfg(test)]
mod tests {
    //! Upstream's `tools/gauss_blur_test.cc`, ported: the recursive
    //! Gaussian against itself and against a convolution with a sampled
    //! Gaussian kernel; and `TestCubeRoot` of `lib/jxl/fast_math_test.cc`.

    use super::{
        cube_root_and_add, fast_gaussian, fast_gaussian_1d, invert_3x3, recursive_gaussian,
    };

    /// `x5 * 1E-5f`: the step's number in `float`, times the step.
    #[expect(
        clippy::cast_precision_loss,
        reason = "upstream's test converts the step's number to float the same way; below 2^24 it is exact"
    )]
    fn cube_root_input(step: u32) -> f32 {
        step as f32 * 1e-5
    }

    /// Verifies: REQ-FORMAT-267. Technique: boundary. Oracle: specification.
    /// `Inv3x3Matrix`'s definition: a matrix is inverted by its adjugate --
    /// the diagonal 2, 4, 8 into 0.5, 0.25, 0.125 -- and one whose
    /// determinant is below 1e-10 in magnitude is left as it is.
    #[test]
    fn a_matrix_is_inverted_unless_it_is_singular() {
        let mut diagonal = [[2.0, 0.0, 0.0], [0.0, 4.0, 0.0], [0.0, 0.0, 8.0]];
        invert_3x3(&mut diagonal);
        assert_eq!(
            diagonal,
            [[0.5, 0.0, 0.0], [0.0, 0.25, 0.0], [0.0, 0.0, 0.125]]
        );
        let singular = [[1.0, 2.0, 3.0], [2.0, 4.0, 6.0], [0.0, 1.0, 1.0]];
        let mut left = singular;
        invert_3x3(&mut left);
        assert_eq!(left, singular);
    }

    /// Verifies: REQ-FORMAT-267. Technique: boundary. Oracle: reference.
    /// Upstream's test, ported: `FastMathTargetTest.TestCubeRoot`: the
    /// cube root within 8e-7 of `cbrtf` from 0 to 20 in steps of 1e-5.
    #[test]
    fn cube_root_is_near_cbrt() {
        for step in 0..2_000_000 {
            let x = cube_root_input(step);
            let approximate = cube_root_and_add(x, 0.0);
            let expected = x.cbrt();
            assert!(
                (f64::from(approximate) - f64::from(expected)).abs() <= 8e-7,
                "cube root of {x}: {approximate}, cbrtf {expected}"
            );
        }
    }

    /// libjxl's test random numbers, `Rng` (`lib/jxl/base/random.h`),
    /// xorshift128+.
    struct Rng {
        /// The generator's two words.
        state: [u64; 2],
    }

    impl Rng {
        /// `Rng(seed)`.
        fn new(seed: u64) -> Self {
            Self {
                state: [
                    0x94D0_49BB_1331_11EB,
                    0xBF58_476D_1CE4_E5B9_u64.wrapping_add(seed),
                ],
            }
        }

        /// `operator()`: the next 64 bits.
        fn next(&mut self) -> u64 {
            let [mut s1, s0] = self.state;
            let bits = s1.wrapping_add(s0);
            s1 ^= s1 << 23;
            s1 ^= s0 ^ (s1 >> 18) ^ (s0 >> 5);
            self.state = [s0, s1];
            bits
        }

        /// `UniformF(begin, end)`: a float in `begin..end` from 23 bits.
        fn uniform(&mut self, begin: f32, end: f32) -> f32 {
            let mantissa = u32::try_from(self.next() >> (64 - 23)).expect("23 bits fit a u32");
            let one_to_two = f32::from_bits(mantissa | 0x3F80_0000);
            (end - begin) * (one_to_two - 1.0) + begin
        }
    }

    /// `NearEdge`: within ten samples of either end.
    fn near_edge(width: usize, peak: usize) -> bool {
        peak < 10 || peak + 10 > width
    }

    /// `VerifySymmetric`: from the peak outwards, descending and the same
    /// on both sides.
    fn verify_symmetric(width: usize, peak: usize, out: &[f32]) {
        let tolerance = if near_edge(width, peak) { 0.015 } else { 6e-7 };
        let mut distance = 1;
        while distance <= peak && peak + distance < width {
            let outer = f64::from(out[peak + distance]);
            assert!(
                f64::from(out[peak + distance - 1]) + tolerance > outer,
                "not descending at {distance} from peak {peak} of {width}"
            );
            let mirrored = f64::from(out[peak - distance]);
            assert!(
                (mirrored - outer).abs() <= tolerance,
                "not symmetric at {distance} from peak {peak} of {width}: {mirrored} and {outer}"
            );
            distance += 1;
        }
    }

    /// `TestImpulseResponse`: sigma 3, 4 and 5 on a single 1, each
    /// symmetric, the widest the flattest, and 3 after 4 close to 5.
    fn impulse_response(width: usize, peak: usize) {
        let gaussian3 = recursive_gaussian(3.0);
        let gaussian4 = recursive_gaussian(4.0);
        let gaussian5 = recursive_gaussian(5.0);
        let mut input = vec![0.0f32; width];
        input[peak] = 1.0;
        let mut out3 = vec![0.0f32; width];
        let mut out4 = vec![0.0f32; width];
        let mut out5 = vec![0.0f32; width];
        fast_gaussian_1d(&gaussian3, &input, &mut out3);
        fast_gaussian_1d(&gaussian4, &out3, &mut out4);
        fast_gaussian_1d(&gaussian5, &input, &mut out5);
        verify_symmetric(width, peak, &out3);
        verify_symmetric(width, peak, &out4);
        verify_symmetric(width, peak, &out5);
        assert!(f64::from(out5[peak]) + 0.05 < f64::from(out3[peak]));
        let tolerance = if near_edge(width, peak) { 0.04 } else { 0.01 };
        for (index, (&composed, &direct)) in out4.iter().zip(&out5).enumerate() {
            assert!(
                (f64::from(composed) - f64::from(direct)).abs() <= tolerance,
                "sample {index} of {width}, peak {peak}: {composed} and {direct}"
            );
        }
    }

    /// Verifies: REQ-FORMAT-267. Technique: property. Oracle: reference.
    /// Upstream's test, ported: `GaussBlurTest.ImpulseResponse`.
    #[test]
    fn impulse_response_is_symmetric_and_composes() {
        for width in [10, 15, 32, 31, 33] {
            for peak in 0..width {
                impulse_response(width, peak);
            }
        }
    }

    /// `GaussianKernel<float>`: the Gaussian sampled at whole offsets and
    /// normalised by its sum in `double`.
    fn gaussian_kernel(radius: usize, sigma: f32) -> Vec<f32> {
        let scaler = narrow_test(-1.0 / f64::from(2.0 * sigma * sigma));
        let samples: Vec<f32> = (0..=2 * radius)
            .map(|index| {
                let offset = f32::from(u16::try_from(index.abs_diff(radius)).expect("small"));
                (scaler * offset * offset).exp()
            })
            .collect();
        let sum = samples
            .iter()
            .fold(0.0f64, |sum, &value| sum + f64::from(value));
        samples
            .iter()
            .map(|&value| narrow_test(f64::from(value) / sum))
            .collect()
    }

    /// A double stored in a float, as the test's assignments do.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "upstream's test stores doubles in floats"
    )]
    fn narrow_test(value: f64) -> f32 {
        value as f32
    }

    /// `ExtrapolateBorders`: the row in the middle of `padded`, mirrored
    /// `radius` samples past each end.
    fn extrapolate_borders(row: &[f32], padded: &mut [f32], radius: usize) {
        let last = row.len() - 1;
        for distance in 1..=radius {
            padded[radius - distance] = row[distance.min(last)];
        }
        padded[radius..radius + row.len()].copy_from_slice(row);
        for distance in 1..=radius {
            padded[radius + last + distance] = row[last.saturating_sub(distance)];
        }
    }

    /// `ConvolveXAndTranspose`: each row convolved, written as a column;
    /// within the radius of an end the position is clamped to the row and
    /// the sample past its end, as upstream clamps it.
    fn convolve_x_and_transpose(
        input: &[f32],
        width: usize,
        height: usize,
        kernel: &[f32],
    ) -> Vec<f32> {
        let radius = kernel.len() / 2;
        let mut out = vec![0.0f32; width * height];
        let mut padded = vec![0.0f32; width + 2 * radius];
        for (y, row) in input.chunks_exact(width).enumerate() {
            extrapolate_borders(row, &mut padded, radius);
            for x in 0..width {
                let interior = x >= radius && x + radius < width;
                let mut sum = 0.0f32;
                for (index, &weight) in kernel.iter().enumerate() {
                    // The position x + index - radius, clamped to 0..=width
                    // near the ends.
                    let position = (x + index).saturating_sub(radius);
                    let position = if interior {
                        position
                    } else {
                        position.min(width)
                    };
                    sum += padded[radius + position] * weight;
                }
                out[x * height + y] = sum;
            }
        }
        out
    }

    /// `Convolve`: the rows, then the columns.
    fn convolve(input: &[f32], width: usize, height: usize, kernel: &[f32]) -> Vec<f32> {
        let transposed = convolve_x_and_transpose(input, width, height, kernel);
        convolve_x_and_transpose(&transposed, height, width, kernel)
    }

    /// `VerifyRelativeError`: inside the border, every sample within the
    /// absolute or the relative tolerance.
    fn verify_relative_error(
        expected: &[f32],
        actual: &[f32],
        width: usize,
        threshold_l1: f64,
        threshold_relative: f64,
        border: usize,
    ) {
        let height = expected.len() / width;
        for y in border..height.saturating_sub(border) {
            for x in border..width.saturating_sub(border) {
                let wanted = expected[y * width + x];
                let l1 = f64::from((wanted - actual[y * width + x]).abs());
                let bad = if f64::from(wanted.abs()) < 1e-10 {
                    l1 > threshold_l1
                } else {
                    l1 > threshold_l1 && l1 / f64::from(wanted.abs()) > threshold_relative
                };
                assert!(
                    !bad,
                    "({x}, {y}) of {width}x{height}: {wanted} and {}",
                    actual[y * width + x]
                );
            }
        }
    }

    /// The kernel's radius and the border, upstream's `int(4 * sigma)` and
    /// `size_t(k * sigma)`.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "upstream's test truncates these products of small positive sigmas"
    )]
    fn truncated(value: f64) -> usize {
        value as usize
    }

    /// `TestDirac2D`: a single 1 blurred, against the convolution.
    fn dirac_2d(width: usize, height: usize, sigma: f64) {
        let mut input = vec![0.0f32; width * height];
        input[(height / 2) * width + width / 2] = 1.0;
        let out = fast_gaussian(&recursive_gaussian(sigma), &input, width, height);
        let kernel = gaussian_kernel(truncated(4.0 * sigma), narrow_test(sigma));
        let expected = convolve(&input, width, height, &kernel);
        let max_l1 = if sigma < 1.5 { 5e-3 } else { 6e-4 };
        verify_relative_error(&expected, &out, width, max_l1, 1e-8, truncated(2.0 * sigma));
    }

    /// Verifies: REQ-FORMAT-267. Technique: differential. Oracle: reference.
    /// Upstream's test, ported: `GaussBlurTest.Test2D`.
    #[test]
    fn dirac_matches_the_convolution() {
        let dimensions = [6, 15, 17, 64, 50, 49];
        for width in dimensions {
            for height in dimensions {
                for sigma in [1.0, 2.5, 3.6, 7.0] {
                    dirac_2d(width, height, sigma);
                }
            }
        }
    }

    /// `SetBorder`: `thickness` samples at each edge set to zero, clamped
    /// to the image where upstream's would reach past a narrow one.
    fn set_border(thickness: usize, image: &mut [f32], width: usize, height: usize) {
        for (y, row) in image.chunks_exact_mut(width).enumerate() {
            if y < thickness || y + thickness >= height {
                row.fill(0.0);
            } else {
                // Here `height > y + thickness >= 2 * thickness`.
                let left = thickness.min(width);
                row[..left].fill(0.0);
                let right = width.saturating_sub(thickness);
                row[right..].fill(0.0);
            }
        }
    }

    /// `TestRandom`: uniform noise with its border zero, blurred, against
    /// the convolution.
    fn random(
        width: usize,
        height: usize,
        range: (f32, f32),
        sigma: f64,
        max_l1: f64,
        max_relative: f64,
    ) {
        let seed = 65537 + u64::try_from(width * 129 + height).expect("small");
        let mut rng = Rng::new(seed);
        let mut input: Vec<f32> = (0..width * height)
            .map(|_| rng.uniform(range.0, range.1))
            .collect();
        let border = truncated(4.0 * sigma);
        set_border(border, &mut input, width, height);
        let out = fast_gaussian(&recursive_gaussian(sigma), &input, width, height);
        let kernel = gaussian_kernel(truncated(4.0 * sigma), narrow_test(sigma));
        let expected = convolve(&input, width, height, &kernel);
        verify_relative_error(&expected, &out, width, max_l1, max_relative, border);
    }

    /// Verifies: REQ-FORMAT-267. Technique: differential. Oracle: reference.
    /// Upstream's test, ported: `GaussBlurTest.TestRandom`, its
    /// `TestRandomForSizes` for each range and sigma.
    #[test]
    fn random_matches_the_convolution() {
        for range in [(0.0, 10.0), (-4.0, -1.0), (-6.0, 6.0)] {
            for sigma in [3.0, 7.0] {
                let (l1, relative) = (6e-3, 3e-3);
                random(128, 1, range, sigma, l1, relative);
                random(1, 128, range, sigma, l1, relative);
                random(30, 201, range, sigma, l1 * 1.6, relative * 1.2);
                random(201, 30, range, sigma, l1 * 1.6, relative * 1.2);
                random(201, 201, range, sigma, l1 * 2.0, relative * 1.2);
            }
        }
    }
}
