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

use crate::code_points::{MatrixCoefficients, SampleRange};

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

atomos_error::error! {
    /// Why a conversion of Y'CbCr cannot be made.
    #[derive(Debug)]
    pub enum Unconverted {
        /// The number is no code point: H.273 reserves it.
        #[error(transparent)]
        Reserved(#[from] crate::code_points::Reserved),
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
        /// The samples given are narrower than the depth.
        #[error("samples of {held} bits cannot hold a depth of {bits}")]
        Samples {
            /// The bits a sample holds.
            held: u8,
            /// The depth asked for.
            bits: u8,
        },
        /// A plane is shorter than its rows, or its stride than a row.
        #[error(
            "the {plane} plane of {samples} samples at a stride of {stride} does not hold {rows} \
             rows of {width}"
        )]
        Plane {
            /// Which plane: luma, Cb or Cr.
            plane: &'static str,
            /// The samples it has.
            samples: usize,
            /// Its stride, in samples.
            stride: usize,
            /// The rows it must hold.
            rows: usize,
            /// The samples of each row.
            width: usize,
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
            subsampling: crate::Subsampling,
        },
        /// The transform handed over does not take and give RGB.
        #[error(
            "the transform of the frame's colours takes {} and gives {}, not RGB into RGB",
            from.word(),
            to.word()
        )]
        Layouts {
            /// The layout it takes.
            from: crate::Layout,
            /// The layout it gives.
            to: crate::Layout,
        },
        /// The engine refused the samples of the transform: a path kept for
        /// its refusal, which the conversion's own buffers, whole pixels of
        /// one length each, never meet.
        #[error("the engine refused the frame's samples")]
        Engine(#[from] crate::Unusable),
    }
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
    matrix: MatrixCoefficients,
    bits: u8,
}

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
        let weights = match matrix {
            MatrixCoefficients::Identity => None,
            MatrixCoefficients::Unspecified => return Err(Unconverted::Unspecified),
            kind => Some(weights(kind).ok_or(Unconverted::Matrix {
                code: kind.code(),
                word: kind.word(),
            })?),
        };
        if !(FEWEST_SAMPLE_BITS..=MOST_SAMPLE_BITS).contains(&bits) {
            return Err(Unconverted::Depth { bits });
        }
        let ([luma_scale, chroma_scale], [luma_offset, chroma_offset]) =
            quantisation(range, bits, weights.is_none());
        // Y', PB and PR of R', G' and B' (equations 45-47), and back; the
        // identity puts G' in the luma plane, B' and R' in the chroma ones
        // (equations 48-50).
        let (forward, backward) = match weights {
            None => (
                [[0.0, 1.0, 0.0], [0.0, 0.0, 1.0], [1.0, 0.0, 0.0]],
                [[0.0, 0.0, 1.0], [1.0, 0.0, 0.0], [0.0, 1.0, 0.0]],
            ),
            Some([red, blue]) => {
                let green = 1.0 - red - blue;
                let blue_span = 2.0 * (1.0 - blue);
                let red_span = 2.0 * (1.0 - red);
                (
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
                )
            }
        };
        let scales = [luma_scale, chroma_scale, chroma_scale];
        let offsets = [luma_offset, chroma_offset, chroma_offset];
        let encoding = AffineMap {
            linear: [0, 1, 2].map(|at| forward[at].map(|weight| weight * scales[at])),
            offset: offsets,
        };
        let linear =
            backward.map(|row| [row[0] / scales[0], row[1] / scales[1], row[2] / scales[2]]);
        let shifted = AffineMap {
            linear,
            offset: [0.0; 3],
        }
        .apply(offsets);
        let decoding = AffineMap {
            linear,
            offset: shifted.map(|value| -value),
        };
        Ok(Self {
            decoding,
            encoding,
            matrix,
            bits,
        })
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
