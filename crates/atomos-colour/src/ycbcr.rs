// SPDX-License-Identifier: Apache-2.0

//! Y'CbCr to R'G'B' and back by ITU-T H.273's equations (V4, 07/2024,
//! clause 8.3): the one place the matrices and offsets are made, for the
//! processor's conversions here and for the fragment programs of every
//! renderer, which take theirs from a [`YcbcrConversion`] and are held
//! equal to it by their tests.
//!
//! A conversion is an affine map each way between code values at
//! the depth asked for and R'G'B' from nought to one, the samples still in
//! their transfer: the matrix of KR and KB (equations 45-47) or the
//! identity (48-50), and the scaling of the range (27-38). Decoding leaves
//! R'G'B' unclamped -- a code outside the RGB cube maps outside nought to
//! one, which is what brings it back -- and encoding rounds half away from
//! zero (equation 8) and clips into the depth (equations 2 and 3).
//!
//! A codec converts its samples by the same conversion, in place: Y'CbCr
//! of eight bits interleaved ([`YcbcrConversion::rgb_of_interleaved`]),
//! planes of floats each at its own depth
//! ([`YcbcrConversion::rgb_of_float_planes`]), and Adobe's YCCK, whose
//! first three samples are the complements of cyan, magenta and yellow
//! coded as Y'CbCr, made CMYK by the complement of the same conversion
//! ([`YcbcrConversion::cmyk_of_interleaved_ycck`],
//! [`YcbcrConversion::cmyk_of_float_ycck_planes`]): JPEG's and JPEG 2000's
//! by BT.601's matrix in full range (ITU-T T.871 clause 7, T.801 M.11.7.2).
//! Where only the matrix's linear part is wanted -- JPEG 2000's inverse
//! irreversible component transform (T.800 G.3.2), whose samples are
//! centred by the codec's own level shift -- [`decoding_matrix`] gives it.

use std::sync::LazyLock;

use atomos_raster::{Channels, MatrixCoefficients, Reserved, SampleRange, Subsampling};

/// The fewest bits a sample may have: H.273's equations hold from eight
/// (clause 8.3, note 2).
pub const FEWEST_SAMPLE_BITS: u8 = 8;

/// The most bits a sample may have.
pub const MOST_SAMPLE_BITS: u8 = 16;

/// The height from which a picture whose matrix coefficients are
/// unspecified is taken as high definition, BT.709; below it BT.601.
/// Firefox's `DefaultColorSpace` (`dom/media/VideoUtils.h`, `height <
/// 720`) and Chromium's guess for a container's colours
/// (`media/ffmpeg/ffmpeg_common.cc`, `natural_size.height() < 720`) take
/// the same, so a video is seen here as a browser shows it.
pub const HIGH_DEFINITION_HEIGHT: usize = 720;

/// Why a conversion of Y'CbCr cannot be made.
#[derive(Debug, thiserror::Error)]
pub enum Unconverted {
    /// The number is no code point: H.273 reserves it.
    #[error(transparent)]
    Reserved(#[from] Reserved),
    /// The matrix coefficients are of a kind no conversion here makes:
    /// constant luminance, YCgCo, ICtCp and the others H.273 defines
    /// beside the matrices of KR and KB and the identity.
    #[error("matrix coefficients {code}, {word}, are not converted")]
    Matrix {
        /// The code point.
        code: u8,
        /// Its name in words.
        word: &'static str,
    },
    /// The matrix coefficients are unspecified: [`resolved_matrix`] gives
    /// the ones a picture of its height is taken in.
    #[error(
        "matrix coefficients 2, unspecified, are resolved by the picture's height before a \
         conversion is made"
    )]
    Unspecified,
    /// The depth is outside [`FEWEST_SAMPLE_BITS`] to [`MOST_SAMPLE_BITS`].
    #[error(
        "a depth of {bits} bits is outside the {FEWEST_SAMPLE_BITS} to {MOST_SAMPLE_BITS} converted"
    )]
    Depth {
        /// The bits asked for.
        bits: u8,
    },
    /// The samples given are of another depth than the conversion's.
    #[error("samples of {held} bits are not of the conversion's depth of {bits}")]
    Samples {
        /// The bits a sample holds.
        held: u8,
        /// The depth asked for.
        bits: u8,
    },
    /// The identity's planes are subsampled: G, B and R are coded whole,
    /// and H.265 (clause E.3.1) and AV1 allow the identity with 4:4:4
    /// alone, as H.273 lets a format refuse it (clause 8.3).
    #[error(
        "matrix coefficients 0, the identity, code G, B and R in planes of their own, never \
         subsampled as {}",
        subsampling.word()
    )]
    SubsampledIdentity {
        /// The subsampling of the planes.
        subsampling: Subsampling,
    },
    /// The transform handed over does not take and give RGB.
    #[error("the transform of the frame's colours takes {from} and gives {to}, not RGB into RGB")]
    Layouts {
        /// The channels it takes.
        from: Channels,
        /// The channels it gives.
        to: Channels,
    },
    /// The raster is not of planes of Y'CbCr and their code points, or its
    /// samples are not the conversion's integers.
    #[error("the raster is no planes of Y'CbCr of the conversion's depth: {layout}, {sample}")]
    Raster {
        /// Its layout.
        layout: atomos_raster::Layout,
        /// Its samples.
        sample: atomos_raster::Sample,
    },
    /// The engine refused the samples of the transform: a path kept for
    /// its refusal, which the conversion's own buffers, whole pixels of
    /// one length each, never meet.
    #[error("the engine refused the frame's samples")]
    Engine(#[from] crate::Unusable),
}

/// The matrix coefficients a picture `height` rows high is converted by:
/// `matrix` itself where it is specified; where it is unspecified, BT.601
/// (SMPTE ST 170's code point, whose coefficients are BT.601's) below
/// [`HIGH_DEFINITION_HEIGHT`] and BT.709 from it on.
#[must_use]
pub fn resolved_matrix(matrix: MatrixCoefficients, height: usize) -> MatrixCoefficients {
    match matrix {
        MatrixCoefficients::Unspecified if height < HIGH_DEFINITION_HEIGHT => {
            MatrixCoefficients::Smpte170m
        }
        MatrixCoefficients::Unspecified => MatrixCoefficients::Bt709,
        specified => specified,
    }
}

/// The matrix of R', G' and B' of Y', PB and PR -- equations 45-47 solved
/// for R', G' and B', or the identity's order of G', B' and R' (48-50) --
/// before any range scales or offsets them: the linear part of every
/// [`YcbcrConversion`] of `matrix`, scaled by its range and depth.
///
/// # Errors
///
/// [`Unconverted::Unspecified`] for unspecified coefficients;
/// [`Unconverted::Matrix`] for those of no matrix of KR and KB nor the
/// identity.
pub fn decoding_matrix(matrix: MatrixCoefficients) -> Result<[[f64; 3]; 3], Unconverted> {
    Ok(matrices(matrix)?[1])
}

/// The matrices each way between R'G'B' and Y'PBPR of `matrix`: to Y'PBPR
/// first, back second.
fn matrices(matrix: MatrixCoefficients) -> Result<[[[f64; 3]; 3]; 2], Unconverted> {
    let [red, blue] = match matrix {
        MatrixCoefficients::Identity => {
            return Ok([
                [[0.0, 1.0, 0.0], [0.0, 0.0, 1.0], [1.0, 0.0, 0.0]],
                [[0.0, 0.0, 1.0], [1.0, 0.0, 0.0], [0.0, 1.0, 0.0]],
            ]);
        }
        MatrixCoefficients::Unspecified => return Err(Unconverted::Unspecified),
        kind => weights(kind).ok_or(Unconverted::Matrix {
            code: kind.code(),
            word: kind.word(),
        })?,
    };
    Ok(kr_kb_matrices([red, blue]))
}

/// The scales and offsets of the three codes in `range` at `bits`, and the
/// decoding of `backward`, the matrix of R'G'B' of Y'PBPR of `matrix`, by
/// them.
fn scaled(
    backward: [[f64; 3]; 3],
    matrix: MatrixCoefficients,
    range: SampleRange,
    bits: u8,
) -> ([[f64; 3]; 2], AffineMap) {
    let ([luma_scale, chroma_scale], [luma_offset, chroma_offset]) =
        quantisation(range, bits, matrix == MatrixCoefficients::Identity);
    let scales = [luma_scale, chroma_scale, chroma_scale];
    let offsets = [luma_offset, chroma_offset, chroma_offset];
    let linear = backward.map(|row| [row[0] / scales[0], row[1] / scales[1], row[2] / scales[2]]);
    let shifted = AffineMap {
        linear,
        offset: [0.0; 3],
    }
    .apply(offsets);
    let decoding = AffineMap {
        linear,
        offset: shifted.map(|value| -value),
    };
    ([scales, offsets], decoding)
}

/// The decoding of `backward` of `matrix` in `range` at `bits`.
fn decoding_of(
    backward: [[f64; 3]; 3],
    matrix: MatrixCoefficients,
    range: SampleRange,
    bits: u8,
) -> AffineMap {
    scaled(backward, matrix, range, bits).1
}

/// The matrices each way of KR `red` and KB `blue` (equations 45-47).
fn kr_kb_matrices([red, blue]: [f64; 2]) -> [[[f64; 3]; 3]; 2] {
    let green = 1.0 - red - blue;
    let blue_span = 2.0 * (1.0 - blue);
    let red_span = 2.0 * (1.0 - red);
    [
        [
            [red, green, blue],
            [-red / blue_span, -green / blue_span, 0.5],
            [0.5, -green / red_span, -blue / red_span],
        ],
        [
            [1.0, 0.0, red_span],
            [1.0, -blue * blue_span / green, -red * red_span / green],
            [1.0, blue_span, 0.0],
        ],
    ]
}

/// An affine map of three values: `linear` times them, plus `offset`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AffineMap {
    /// The matrix, row by row: the first row gives the first value.
    pub linear: [[f64; 3]; 3],
    /// What is added after.
    pub offset: [f64; 3],
}

impl AffineMap {
    /// The map applied to `values`.
    #[must_use]
    pub fn apply(&self, values: [f64; 3]) -> [f64; 3] {
        let row = |at: usize| {
            let [a, b, c] = self.linear[at];
            a.mul_add(values[0], b.mul_add(values[1], c * values[2])) + self.offset[at]
        };
        [row(0), row(1), row(2)]
    }
}

/// The conversion of one matrix, range and depth, each way: the
/// constants a renderer's program takes and the processor's conversion
/// applies.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct YcbcrConversion {
    decoding: AffineMap,
    encoding: AffineMap,
    differences: [[f64; 3]; 3],
    matrix: MatrixCoefficients,
    range: SampleRange,
    bits: u8,
    eight: SingleMap,
}

/// BT.601's conversion in full range at eight bits, made once: the one a
/// codec's every decode takes.
static BT601_FULL_RANGE: LazyLock<YcbcrConversion> = LazyLock::new(|| {
    YcbcrConversion::made(
        kr_kb_matrices([0.299, 0.114]),
        MatrixCoefficients::Bt470Bg,
        SampleRange::Full,
        8,
    )
});

impl YcbcrConversion {
    /// The conversion of `matrix` and `range` at `bits` a sample.
    ///
    /// # Errors
    ///
    /// [`Unconverted::Unspecified`] for unspecified coefficients, which
    /// [`resolved_matrix`] resolves first; [`Unconverted::Matrix`] for
    /// those of no matrix of KR and KB nor the identity;
    /// [`Unconverted::Depth`] for a depth outside [`FEWEST_SAMPLE_BITS`] to
    /// [`MOST_SAMPLE_BITS`].
    pub fn new(
        matrix: MatrixCoefficients,
        range: SampleRange,
        bits: u8,
    ) -> Result<Self, Unconverted> {
        let matrices = matrices(matrix)?;
        if !(FEWEST_SAMPLE_BITS..=MOST_SAMPLE_BITS).contains(&bits) {
            return Err(Unconverted::Depth { bits });
        }
        Ok(Self::made(matrices, matrix, range, bits))
    }

    /// BT.601's conversion -- KR 0.299 and KB 0.114, matrix coefficients
    /// 5 -- in full range at eight bits: JPEG's (ITU-T T.871 clause 7),
    /// JPEG 2000's sYCC and YCCK (T.801 M.11.7.2, IEC 61966-2-1's first
    /// amendment) and its irreversible component transform's linear part
    /// (T.800 G.3.2).
    #[must_use]
    pub fn bt601_full_range() -> Self {
        *BT601_FULL_RANGE
    }

    /// The conversion of `matrices`, those of `matrix`, in `range` at
    /// `bits`, a depth within the bounds.
    fn made(
        [forward, backward]: [[[f64; 3]; 3]; 2],
        matrix: MatrixCoefficients,
        range: SampleRange,
        bits: u8,
    ) -> Self {
        let ([scales, offsets], decoding) = scaled(backward, matrix, range, bits);
        let encoding = AffineMap {
            linear: [0, 1, 2].map(|at| forward[at].map(|weight| weight * scales[at])),
            offset: offsets,
        };
        let eight = SingleMap::scaled(
            &decoding_of(backward, matrix, range, 8),
            255.0,
            [1.0; 3],
            [0.0; 3],
        );
        Self {
            decoding,
            encoding,
            differences: backward,
            matrix,
            range,
            bits,
            eight,
        }
    }

    /// The matrix of R', G' and B' of Y', PB and PR, before the range scales
    /// and offsets them ([`decoding_matrix`] of its coefficients).
    #[must_use]
    pub fn colour_differences(&self) -> [[f64; 3]; 3] {
        self.differences
    }

    /// The range of its codes.
    #[must_use]
    pub fn range(&self) -> SampleRange {
        self.range
    }

    /// The map from code values -- Y, Cb and Cr, or G, B and R by the
    /// identity -- to R', G' and B' from nought to one.
    #[must_use]
    pub fn decoding(&self) -> AffineMap {
        self.decoding
    }

    /// The map from R', G' and B' to code values before they are rounded
    /// and clipped.
    #[must_use]
    pub fn encoding(&self) -> AffineMap {
        self.encoding
    }

    /// The matrix coefficients it converts by.
    #[must_use]
    pub fn matrix(&self) -> MatrixCoefficients {
        self.matrix
    }

    /// The bits of a sample.
    #[must_use]
    pub fn bits(&self) -> u8 {
        self.bits
    }

    /// R', G' and B' of the code values `codes`, unclamped.
    #[must_use]
    pub fn rgb(&self, codes: [u16; 3]) -> [f64; 3] {
        self.decoding.apply(codes.map(f64::from))
    }

    /// The code values of R', G' and B' `rgb`: rounded half away from
    /// zero and clipped into the depth.
    #[must_use]
    pub fn ycbcr(&self, rgb: [f64; 3]) -> [u16; 3] {
        let most = f64::from((1_u32 << self.bits) - 1);
        self.encoding
            .apply(rgb)
            .map(|code| quantised(code.round().clamp(0.0, most)))
    }
}

impl YcbcrConversion {
    /// Interleaved samples of eight bits, each pixel three -- Y', Cb and
    /// Cr -- made R', G' and B' in place by the conversion's matrix and
    /// range at eight bits: rounded half away from zero and clipped into
    /// eight bits, as ITU-T T.871 clause 7 does. Samples past the last
    /// whole pixel are left.
    #[inline]
    pub fn rgb_of_interleaved(&self, samples: &mut [u8]) {
        let map = self.eight;
        for pixel in samples.as_chunks_mut::<3>().0 {
            *pixel = map.bytes([pixel[0], pixel[1], pixel[2]]);
        }
    }

    /// Interleaved samples of Adobe's YCCK of eight bits, each pixel four,
    /// made CMYK in place: the first three the complements of R', G' and
    /// B', the inks they code, each 255 less the colour rounded and
    /// clipped as [`YcbcrConversion::rgb_of_interleaved`] rounds and clips
    /// it -- for BT.601 in full range, the codecs', the ink rounded on its
    /// own, by constants the compiler knows, a step apart where the colour
    /// lies at a half; black kept.
    #[inline]
    pub fn cmyk_of_interleaved_ycck(&self, samples: &mut [u8]) {
        let pixels = samples.as_chunks_mut::<4>().0;
        let bt601 = matches!(
            self.matrix,
            MatrixCoefficients::Bt470Bg | MatrixCoefficients::Smpte170m
        );
        if bt601 && self.range == SampleRange::Full {
            // The codecs' conversion, by constants the compiler knows.
            let inks = BT601_INKS;
            for pixel in pixels {
                let [luma, blue, red] = [pixel[0], pixel[1], pixel[2]].map(f32::from);
                pixel[0] = ink(inks.most[0] - luma - inks.red * red);
                pixel[1] = ink(inks.most[1] - luma - inks.green[0] * blue - inks.green[1] * red);
                pixel[2] = ink(inks.most[2] - luma - inks.blue * blue);
            }
            return;
        }
        let map = self.eight;
        for pixel in pixels {
            let [red, green, blue] = map.bytes([pixel[0], pixel[1], pixel[2]]);
            pixel[0] = u8::MAX - red;
            pixel[1] = u8::MAX - green;
            pixel[2] = u8::MAX - blue;
        }
    }

    /// Three planes of floats in full range -- Y', Cb and Cr, codes of
    /// `bits`' depths, a depth of nought taken as one, the chroma centred
    /// on half its range -- made R', G' and B' in place by the conversion's
    /// matrix:
    /// codes of the luma's depth, clamped into it and not rounded. Each
    /// chroma code is taken to the luma's depth as JPEG 2000 takes it
    /// (T.801 M.11.7.2): its distance from its centre scaled by the two
    /// depths' ranges. As many samples are converted as the shortest plane
    /// holds.
    #[inline]
    pub fn rgb_of_float_planes(&self, planes: [&mut [f32]; 3], bits: [u8; 3]) {
        let (map, most) = self.float_map(bits);
        let [luma, cb, cr] = planes;
        for ((y, b), r) in luma.iter_mut().zip(cb.iter_mut()).zip(cr.iter_mut()) {
            let [red, green, blue] = map.floats([*y, *b, *r], most);
            *y = red;
            *b = green;
            *r = blue;
        }
    }

    /// Three planes of floats of Adobe's YCCK -- the first three of its
    /// four, as [`YcbcrConversion::rgb_of_float_planes`] takes them --
    /// made the complements of R', G' and B' in place: cyan, magenta and
    /// yellow; the fourth, black, is the caller's and kept.
    #[inline]
    pub fn cmyk_of_float_ycck_planes(&self, planes: [&mut [f32]; 3], bits: [u8; 3]) {
        let (map, most) = self.float_map(bits);
        let [luma, cb, cr] = planes;
        for ((y, b), r) in luma.iter_mut().zip(cb.iter_mut()).zip(cr.iter_mut()) {
            let [red, green, blue] = map.floats([*y, *b, *r], most);
            *y = most - red;
            *b = most - green;
            *r = most - blue;
        }
    }

    /// The decoding of full-range codes of `bits` -- the luma's, then each
    /// chroma plane's -- to codes of the luma's depth, and that depth's top.
    fn float_map(&self, [luma, blue, red]: [u8; 3]) -> (SingleMap, f32) {
        let range = |bits: u8| 2.0_f64.powi(i32::from(bits.max(1))) - 1.0;
        let most = range(luma);
        // The identity's codes are G', B' and R' about nought (equation
        // 38); every other's chroma about half its range (37).
        let centred = self.matrix != MatrixCoefficients::Identity;
        let half = |bits: u8| {
            if centred {
                2.0_f64.powi(i32::from(bits.max(1)) - 1)
            } else {
                0.0
            }
        };
        let centre = half(luma);
        // A chroma code c of b bits is the code (c - 2^(b-1)) * s + 2^(n-1)
        // of the luma's n bits, s the ratio of the two ranges; the luma's
        // codes are R'G'B' scaled by the luma's range in full range.
        let chroma = |bits: u8| {
            let scale = most / range(bits);
            (scale, centre - half(bits) * scale)
        };
        let ([blue_scale, red_scale], [blue_shift, red_shift]) = {
            let (blue, red) = (chroma(blue), chroma(red));
            ([blue.0, red.0], [blue.1, red.1])
        };
        let decoding = AffineMap {
            linear: self.differences.map(|row| row.map(|weight| weight / most)),
            offset: [0, 1, 2].map(|at| {
                let row = self.differences[at];
                -(row[1] + row[2]) * centre / most
            }),
        };
        let map = SingleMap::scaled(
            &decoding,
            most,
            [1.0, blue_scale, red_scale],
            [0.0, blue_shift, red_shift],
        );
        (map, narrowed(most))
    }
}

/// A decoding as single floats, folded with the scales of its inputs and
/// its outputs, for a codec's loops: by columns of four lanes, the fourth
/// nought, so that the three outputs are one vector's operations.
#[derive(Debug, Clone, Copy, PartialEq)]
struct SingleMap {
    columns: [[f32; 4]; 3],
    offset: [f32; 4],
}

/// BT.601's YCCK made CMYK in full range at eight bits, by constants the
/// compiler knows: each ink 255 less R', G' or B' -- the most of the ink,
/// less Y', less each chroma code times its weight -- the chroma's centre
/// of 128 and the half that rounds folded into the most. Four products and
/// seven sums a pixel. An ink is rounded half up where T.871 rounds the
/// colour half away from nought: the two differ only at a colour of
/// exactly a half.
const BT601_INKS: Inks = Inks::of([0.299, 0.114]);

/// The constants of [`BT601_INKS`].
#[derive(Debug, Clone, Copy, PartialEq)]
struct Inks {
    /// Red's Cr weight.
    red: f32,
    /// Green's Cb and Cr weights.
    green: [f32; 2],
    /// Blue's Cb weight.
    blue: f32,
    /// Each ink's most: 255 and a half, and 128 times its colour's chroma
    /// weights.
    most: [f32; 3],
}

impl Inks {
    /// The constants of the matrix of KR `red` and KB `blue` (equation 47;
    /// [`weights`] names BT.601's).
    const fn of([red, blue]: [f64; 2]) -> Self {
        let green = 1.0 - red - blue;
        // Each colour's weights of the chroma: red's of Cr, blue's of Cb,
        // green's of both.
        let red_of_cr = 2.0 * (1.0 - red);
        let blue_of_cb = 2.0 * (1.0 - blue);
        let greens = [-blue_of_cb * blue / green, -red_of_cr * red / green];
        Self {
            red: single(red_of_cr),
            green: [single(greens[0]), single(greens[1])],
            blue: single(blue_of_cb),
            most: [
                single(255.5 + 128.0 * red_of_cr),
                single(255.5 + 128.0 * (greens[0] + greens[1])),
                single(255.5 + 128.0 * blue_of_cb),
            ],
        }
    }
}

/// An ink of `value`, clipped into a byte: the fraction cut off, `value`
/// already holding the half that rounds.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "from nought to 255 by the clamp, its fraction cut off by the conversion"
)]
#[inline]
fn ink(value: f32) -> u8 {
    value.clamp(0.0, 255.0) as u8
}

/// `value` as a single float, in a constant.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a weight or an ink's most, whose single float differs from it by less than a millionth of its size"
)]
const fn single(value: f64) -> f32 {
    value as f32
}

impl SingleMap {
    /// `decoding`'s outputs times `most`, its inputs each `scales` times
    /// a code plus `shifts`.
    fn scaled(decoding: &AffineMap, most: f64, scales: [f64; 3], shifts: [f64; 3]) -> Self {
        let linear = decoding
            .linear
            .map(|row| [0, 1, 2].map(|at| row[at] * scales[at] * most));
        let offset = [0, 1, 2].map(|at| {
            let row = decoding.linear[at];
            let shifted = row[0].mul_add(shifts[0], row[1].mul_add(shifts[1], row[2] * shifts[2]));
            (shifted + decoding.offset[at]) * most
        });
        let lanes = |three: [f64; 3]| {
            let [first, second, third] = three.map(narrowed);
            [first, second, third, 0.0]
        };
        Self {
            columns: [0, 1, 2].map(|at| lanes(linear.map(|row| row[at]))),
            offset: lanes(offset),
        }
    }

    /// The map applied to `codes`, in four lanes, the fourth nought.
    #[inline]
    fn apply(&self, [first, second, third]: [f32; 3]) -> [f32; 4] {
        // Plain products and sums: a fused multiply-add is a call into
        // the C library on a processor the build does not assume FMA of.
        let [a, b, c] = self.columns;
        let mut lanes = [0.0; 4];
        for (at, lane) in lanes.iter_mut().enumerate() {
            *lane = a[at] * first + b[at] * second + c[at] * third + self.offset[at];
        }
        lanes
    }

    /// Eight-bit `codes` mapped, rounded half away from zero and clipped.
    #[inline]
    fn bytes(&self, codes: [u8; 3]) -> [u8; 3] {
        let [red, green, blue, _] = self.apply(codes.map(f32::from)).map(byte);
        [red, green, blue]
    }

    /// `codes` mapped and clamped into nought to `most`.
    #[inline]
    fn floats(&self, codes: [f32; 3], most: f32) -> [f32; 3] {
        let [red, green, blue, _] = self.apply(codes).map(|value| value.clamp(0.0, most));
        [red, green, blue]
    }
}

/// A value clipped into a byte and rounded half away from zero: clipped
/// first, it is not negative, where a half added and the fraction cut
/// off is that rounding -- without `round`, a call into the C library on
/// a processor the build does not assume SSE4.1 of.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "from nought to 255.5 by the clamp, its fraction cut off by the conversion"
)]
#[inline]
fn byte(value: f32) -> u8 {
    (value.clamp(0.0, 255.0) + 0.5) as u8
}

/// A value as a single float, for a codec's loops.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a coefficient or offset of a decoding, or a depth's top, whose single \
              float differs from it by less than a millionth of its size"
)]
fn narrowed(value: f64) -> f32 {
    value as f32
}

/// A rounded code value within a depth as one.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a whole number from nought to 65 535 by the rounding and the clamp"
)]
fn quantised(code: f64) -> u16 {
    code as u16
}

/// KR and KB of `matrix` (table 4); none for coefficients of no such pair
/// or of constant luminance.
fn weights(matrix: MatrixCoefficients) -> Option<[f64; 2]> {
    match matrix {
        MatrixCoefficients::Bt709 => Some([0.2126, 0.0722]),
        MatrixCoefficients::Fcc => Some([0.30, 0.11]),
        MatrixCoefficients::Bt470Bg | MatrixCoefficients::Smpte170m => Some([0.299, 0.114]),
        MatrixCoefficients::Smpte240m => Some([0.212, 0.087]),
        MatrixCoefficients::Bt2020NonConstant => Some([0.2627, 0.0593]),
        _ => None,
    }
}

/// The scales and the offsets of luma and of chroma in `range` at `bits`:
/// limited, 219 and 16 for luma, 224 and 128 for chroma, each times
/// 2^(n - 8) (equations 30-32), and the identity's three planes all as
/// luma (27-29); full, 2^n - 1 for each, chroma about 2^(n - 1) and the
/// identity's about nought (33-38).
fn quantisation(range: SampleRange, bits: u8, identity: bool) -> ([f64; 2], [f64; 2]) {
    let step = f64::from(1_u32 << (bits - FEWEST_SAMPLE_BITS));
    let ([luma_scale, chroma_scale], [luma_offset, chroma_offset]) = match range {
        SampleRange::Limited => ([219.0 * step, 224.0 * step], [16.0 * step, 128.0 * step]),
        SampleRange::Full => {
            let most = f64::from((1_u32 << bits) - 1);
            ([most, most], [0.0, f64::from(1_u32 << (bits - 1))])
        }
    };
    if identity {
        ([luma_scale, luma_scale], [luma_offset, luma_offset])
    } else {
        ([luma_scale, chroma_scale], [luma_offset, chroma_offset])
    }
}

#[cfg(test)]
mod tests {
    use atomos_raster::{MatrixCoefficients, SampleRange};

    use super::{BT601_INKS, Inks, YcbcrConversion};

    /// Verifies: REQ-COLOUR-11. Technique: example (BT.601's constants).
    /// Oracle: relation: the inks' weights are the conversion's own of
    /// BT.601 in full range, made at eight bits, and each most is 255 and a
    /// half and 128 times its colour's chroma weights -- pdf.js's
    /// 434.456, 119.541 and 481.816 with the half added; the constant the
    /// compiler made is what `Inks::of` makes as the program runs.
    #[test]
    fn bt601_s_ink_constants_are_the_conversion_s_own() {
        let map = YcbcrConversion::new(MatrixCoefficients::Bt470Bg, SampleRange::Full, 8)
            .expect("a conversion")
            .eight;
        let [_, cb, cr] = map.columns;
        let near = |a: f32, b: f32| (a - b).abs() <= 1e-5 * a.abs().max(1.0);
        assert!(near(BT601_INKS.red, cr[0]), "{BT601_INKS:?}");
        assert!(near(BT601_INKS.green[0], cb[1]) && near(BT601_INKS.green[1], cr[1]));
        assert!(near(BT601_INKS.blue, cb[2]));
        for (most, wanted) in BT601_INKS.most.into_iter().zip([434.956, 120.041, 482.316]) {
            assert!((most - wanted).abs() < 2e-3, "{most} for {wanted}");
        }
        // The constants as the compiler made them are the function's,
        // made as the program runs.
        let weights = std::hint::black_box([0.299, 0.114]);
        assert_eq!(Inks::of(weights), BT601_INKS);
    }
}
