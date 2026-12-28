// SPDX-License-Identifier: Apache-2.0

//! The conversion of Y'CbCr by ITU-T H.273's code points, held through the
//! crate's interface: colour bars as the standards publish them and as
//! H.273's equations give them, computed here in exact rationals for every
//! matrix converted, both ranges and every depth from 8 to 16 bits; the
//! round trip of every code; the coefficients a renderer takes; the code
//! points refused by name; and the rule for unspecified coefficients at
//! its boundary.

use atomos_colour::{
    ChromaLocation, FEWEST_SAMPLE_BITS, HIGH_DEFINITION_HEIGHT, MOST_SAMPLE_BITS,
    MatrixCoefficients, Reserved, SampleRange, Subsampling, Unconverted, YcbcrConversion,
    resolved_matrix,
};
use proptest::prelude::{prop_assert_eq, proptest};
use proptest::sample::select;

/// The bars' colours as R', G' and B' at full level, in the order every
/// table below gives them: white, yellow, cyan, green, magenta, red, blue,
/// black.
const BARS: [[f64; 3]; 8] = [
    [1.0, 1.0, 1.0],
    [1.0, 1.0, 0.0],
    [0.0, 1.0, 1.0],
    [0.0, 1.0, 0.0],
    [1.0, 0.0, 1.0],
    [1.0, 0.0, 0.0],
    [0.0, 0.0, 1.0],
    [0.0, 0.0, 0.0],
];

/// One table of bars: the matrix, range and depth, the level of the bars
/// (1 or 0.75) and Y, Cb and Cr of each.
type Table = (MatrixCoefficients, SampleRange, u8, f64, [[u16; 3]; 8]);

/// Bars as a standard publishes them: BT.601 at eight bits, limited,
/// ITU-R BT.801-1 table 3, the bars 100/0/100/0.
const BT801: [Table; 1] = [(
    MatrixCoefficients::Bt470Bg,
    SampleRange::Limited,
    8,
    1.0,
    [
        [235, 128, 128],
        [210, 16, 146],
        [170, 166, 16],
        [145, 54, 34],
        [106, 202, 222],
        [81, 90, 240],
        [41, 240, 110],
        [16, 128, 128],
    ],
)];

/// Bars as FFmpeg draws them (`libavfilter/vsrc_testsrc.c`), another
/// implementation of the standards: BT.601's 75 % bars, `rainbow`, and
/// BT.709's, `rainbowhd`, at eight bits, limited.
const FFMPEG: [Table; 2] = [
    (
        MatrixCoefficients::Smpte170m,
        SampleRange::Limited,
        8,
        0.75,
        [
            [180, 128, 128],
            [162, 44, 142],
            [131, 156, 44],
            [112, 72, 58],
            [84, 184, 198],
            [65, 100, 212],
            [35, 212, 114],
            [16, 128, 128],
        ],
    ),
    (
        MatrixCoefficients::Bt709,
        SampleRange::Limited,
        8,
        0.75,
        [
            [180, 128, 128],
            [168, 44, 136],
            [145, 147, 44],
            [133, 63, 52],
            [63, 193, 204],
            [51, 109, 212],
            [28, 212, 120],
            [16, 128, 128],
        ],
    ),
];

/// A rational number, kept in lowest terms with a positive denominator: the
/// arithmetic of the reference below, exact where a float rounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ratio {
    numerator: i128,
    denominator: i128,
}

impl Ratio {
    /// `numerator / denominator`, reduced.
    fn new(numerator: i128, denominator: i128) -> Self {
        assert_ne!(denominator, 0, "a ratio of nought");
        let mut divisor = [numerator.abs(), denominator.abs()];
        while divisor[1] != 0 {
            divisor = [divisor[1], divisor[0] % divisor[1]];
        }
        let sign = denominator.signum();
        Self {
            numerator: sign * numerator / divisor[0].max(1),
            denominator: sign * denominator / divisor[0].max(1),
        }
    }

    /// The whole number `value`.
    fn whole(value: i128) -> Self {
        Self::new(value, 1)
    }

    /// The sum.
    fn plus(self, other: Self) -> Self {
        Self::new(
            self.numerator * other.denominator + other.numerator * self.denominator,
            self.denominator * other.denominator,
        )
    }

    /// The difference.
    fn minus(self, other: Self) -> Self {
        self.plus(Self::new(-other.numerator, other.denominator))
    }

    /// The product.
    fn times(self, other: Self) -> Self {
        Self::new(
            self.numerator * other.numerator,
            self.denominator * other.denominator,
        )
    }

    /// The quotient.
    fn over(self, other: Self) -> Self {
        Self::new(
            self.numerator * other.denominator,
            self.denominator * other.numerator,
        )
    }

    /// H.273's Round (equation 8): to the nearest whole number, a half
    /// away from nought.
    fn round(self) -> i128 {
        let away = (2 * self.numerator.abs() + self.denominator) / (2 * self.denominator);
        self.numerator.signum() * away
    }
}

/// H.273's KR and KB (table 4) in ten-thousandths, written here from the
/// table and not taken from the crate.
fn reference_weights(matrix: MatrixCoefficients) -> Option<[i128; 2]> {
    match matrix {
        MatrixCoefficients::Bt709 => Some([2126, 722]),
        MatrixCoefficients::Fcc => Some([3000, 1100]),
        MatrixCoefficients::Bt470Bg | MatrixCoefficients::Smpte170m => Some([2990, 1140]),
        MatrixCoefficients::Smpte240m => Some([2120, 870]),
        MatrixCoefficients::Bt2020NonConstant => Some([2627, 593]),
        _ => None,
    }
}

/// The reference: the codes of R', G' and B' by H.273's equations alone,
/// in exact rationals -- 45-47 for E'Y, E'PB and E'PR (48-50 for the
/// identity), 30-32 limited or 36-38 full (27-29 and 33-35 for the
/// identity), Round of equation 8 and Clip1 of equations 2 and 3.
fn reference_codes(
    matrix: MatrixCoefficients,
    range: SampleRange,
    bits: u8,
    colour: [Ratio; 3],
) -> [u16; 3] {
    let [red, green, blue] = colour;
    let one = Ratio::whole(1);
    let scale = Ratio::whole(1 << (bits - 8));
    let most = Ratio::whole((1 << bits) - 1);
    let half = Ratio::whole(1 << (bits - 1));
    let luma = |value: Ratio| match range {
        SampleRange::Limited => scale.times(Ratio::whole(219).times(value).plus(Ratio::whole(16))),
        SampleRange::Full => most.times(value),
    };
    let chroma = |value: Ratio| match range {
        SampleRange::Limited => scale.times(Ratio::whole(224).times(value).plus(Ratio::whole(128))),
        SampleRange::Full => most.times(value).plus(half),
    };
    let unrounded = if matrix == MatrixCoefficients::Identity {
        [luma(green), luma(blue), luma(red)]
    } else {
        let [red_weight, blue_weight] = reference_weights(matrix)
            .expect("a matrix of KR and KB")
            .map(|weight| Ratio::new(weight, 10_000));
        let green_weight = one.minus(red_weight).minus(blue_weight);
        let bright = red_weight
            .times(red)
            .plus(green_weight.times(green))
            .plus(blue_weight.times(blue));
        let two = Ratio::whole(2);
        let blue_difference = blue.minus(bright).over(two.times(one.minus(blue_weight)));
        let red_difference = red.minus(bright).over(two.times(one.minus(red_weight)));
        [
            luma(bright),
            chroma(blue_difference),
            chroma(red_difference),
        ]
    };
    unrounded.map(|value| {
        let clipped = value.round().clamp(0, (1 << bits) - 1);
        u16::try_from(clipped).expect("clipped into sixteen bits")
    })
}

/// The matrices the crate converts, every one of the reference's.
const CONVERTED: [MatrixCoefficients; 7] = [
    MatrixCoefficients::Identity,
    MatrixCoefficients::Bt709,
    MatrixCoefficients::Fcc,
    MatrixCoefficients::Bt470Bg,
    MatrixCoefficients::Smpte170m,
    MatrixCoefficients::Smpte240m,
    MatrixCoefficients::Bt2020NonConstant,
];

/// The bars of `matrix`, `range` and `bits` at `level`, a ratio of four:
/// three quarters or one, as the reference codes them.
fn reference_table(
    matrix: MatrixCoefficients,
    range: SampleRange,
    bits: u8,
    quarters: i128,
) -> Table {
    let codes = BARS.map(|bar| {
        let colour = bar.map(|sample| Ratio::new(i128::from(sample > 0.5) * quarters, 4));
        reference_codes(matrix, range, bits, colour)
    });
    let level = if quarters == 4 { 1.0 } else { 0.75 };
    (matrix, range, bits, level, codes)
}

/// The conversion of `matrix`, `range` and `bits`.
fn conversion(matrix: MatrixCoefficients, range: SampleRange, bits: u8) -> YcbcrConversion {
    YcbcrConversion::new(matrix, range, bits).expect("a matrix converted")
}

/// How far R', G' and B' move when each code moves by one: the sums of
/// the decoding's rows.
fn one_code(conversion: &YcbcrConversion) -> [f64; 3] {
    conversion
        .decoding()
        .linear
        .map(|row| row.iter().map(|weight| weight.abs()).sum::<f64>() + 1e-12)
}

/// Each table's bars encoded to their codes within one code value, and
/// their codes decoded to their colours within one code value: within
/// what the colour moves when each code moves by one.
fn holds(tables: &[Table]) {
    for &(matrix, range, bits, level, codes) in tables {
        let conversion = conversion(matrix, range, bits);
        for (bar, expected) in BARS.iter().zip(codes) {
            let colour = bar.map(|sample| sample * level);
            let encoded = conversion.ycbcr(colour);
            assert!(
                encoded
                    .iter()
                    .zip(expected)
                    .all(|(got, want)| got.abs_diff(want) <= 1),
                "{matrix:?} {range:?} {bits} {level}: {colour:?} to {encoded:?}, not {expected:?}"
            );
            let decoded = conversion.rgb(expected);
            assert!(
                decoded
                    .iter()
                    .zip(colour)
                    .zip(one_code(&conversion))
                    .all(|((got, want), bound)| (got - want).abs() <= bound),
                "{matrix:?} {range:?} {bits} {level}: {expected:?} to {decoded:?}, not {colour:?}"
            );
        }
    }
}

/// Verifies: REQ-COLOUR-1. Technique: partition. Oracle: specification
/// (ITU-R BT.801-1 table 3): BT.601's bars at eight bits, limited, encoded
/// and decoded within one code value.
#[test]
fn the_published_colour_bars_are_converted_within_a_code_value() {
    holds(&BT801);
}

/// Verifies: REQ-COLOUR-1. Technique: partition. Oracle: reference
/// (FFmpeg's `rainbow` and `rainbowhd`): BT.601's and BT.709's 75 % bars
/// as FFmpeg draws them, encoded and decoded within one code value.
#[test]
fn ffmpeg_s_colour_bars_are_converted_within_a_code_value() {
    holds(&FFMPEG);
}

/// Verifies: REQ-COLOUR-1. Technique: partition. Oracle: specification
/// (ITU-R BT.801-1 table 3) and reference (FFmpeg's bars): the reference
/// of H.273's equations in exact rationals gives every published bar to
/// the code, so that it is the standards' arithmetic the next test holds
/// the conversion to.
#[test]
fn the_reference_gives_the_published_bars() {
    for &(matrix, range, bits, level, codes) in BT801.iter().chain(&FFMPEG) {
        let quarters = if level > 0.9 { 4 } else { 3 };
        let (_, _, _, _, computed) = reference_table(matrix, range, bits, quarters);
        assert_eq!(computed, codes, "{matrix:?} {range:?} {bits} {level}");
    }
    assert_eq!(Ratio::new(5, 2).round(), 3);
    assert_eq!(Ratio::new(-5, 2).round(), -3);
    assert_eq!(Ratio::new(7, -3).round(), -2);
    assert_eq!(Ratio::new(0, 7), Ratio::whole(0));
}

/// Verifies: REQ-COLOUR-1. Technique: differential. Oracle: reference (H.273
/// equations 2, 3, 8, 27-38 and 45-50 computed in exact rationals, above):
/// the 75 % and 100 % bars of every matrix converted, in both ranges, at
/// eight, ten, twelve and sixteen bits, encoded and decoded within one
/// code value.
#[test]
fn every_conversion_s_colour_bars_are_the_reference_s() {
    let mut tables = Vec::new();
    for matrix in CONVERTED {
        for range in [SampleRange::Limited, SampleRange::Full] {
            for bits in [8, 10, 12, 16] {
                for quarters in [3, 4] {
                    tables.push(reference_table(matrix, range, bits, quarters));
                }
            }
        }
    }
    assert_eq!(tables.len(), 7 * 2 * 4 * 2);
    holds(&tables);
}

/// Verifies: REQ-COLOUR-1. Technique: partition. Oracle: specification
/// (H.273 equations 27-29, 33-35 and 48-50): the identity puts G' in the
/// luma plane and B' and R' in the chroma planes, each scaled as luma --
/// 16 to 235 limited, nought to 2^n - 1 full, at eight and twelve bits.
#[test]
fn the_identity_codes_green_blue_and_red_as_luma() {
    let limited = conversion(MatrixCoefficients::Identity, SampleRange::Limited, 8);
    assert_eq!(limited.ycbcr([1.0, 0.5, 0.0]), [126, 16, 235]);
    let [red, green, blue] = limited.rgb([235, 16, 126]);
    assert!((red - 110.0 / 219.0).abs() < 1e-12, "{red}");
    assert!(
        (green - 1.0).abs() < 1e-12 && blue.abs() < 1e-12,
        "{green} {blue}"
    );
    let full = conversion(MatrixCoefficients::Identity, SampleRange::Full, 12);
    assert_eq!(full.ycbcr([0.25, 1.0, 0.0]), [4095, 0, 1024]);
    let [red, green, blue] = full.rgb([4095, 0, 4095]);
    assert!(
        (red - 1.0).abs() < 1e-12 && (green - 1.0).abs() < 1e-12 && blue.abs() < 1e-12,
        "{red} {green} {blue}"
    );
}

/// Verifies: REQ-COLOUR-1. Technique: partition. Oracle: specification
/// (H.273 table 4): FCC's KR 0.30 and KB 0.11 and SMPTE ST 240's 0.212
/// and 0.087 weigh red, green and blue into luma; a grey's chroma is
/// neutral under every matrix converted.
#[test]
fn every_matrix_weighs_luma_by_its_own_coefficients() {
    for (matrix, red, blue) in [
        (MatrixCoefficients::Fcc, 0.30, 0.11),
        (MatrixCoefficients::Smpte240m, 0.212, 0.087),
        (MatrixCoefficients::Bt709, 0.2126, 0.0722),
        (MatrixCoefficients::Bt2020NonConstant, 0.2627, 0.0593),
    ] {
        let full = conversion(matrix, SampleRange::Full, 16);
        let encoding = full.encoding();
        let most = 65_535.0;
        let weights = encoding.linear[0].map(|weight| weight / most);
        let expected = [red, 1.0 - red - blue, blue];
        assert!(
            weights
                .iter()
                .zip(expected)
                .all(|(got, want)| (got - want).abs() < 1e-12),
            "{matrix:?}: {weights:?}"
        );
        assert_eq!(full.ycbcr([0.5; 3])[1..], [32_768, 32_768], "{matrix:?}");
    }
}

/// Verifies: REQ-COLOUR-4. Technique: partition. Oracle: specification
/// (BT.709-6 and BT.601-7 inverted, the factors players' programs
/// write): the decoding a renderer takes is the familiar matrix -- for
/// limited eight bits, luma 255/219 = 1.164 and BT.709's chroma 1.793,
/// 0.213, 0.533 and 2.112 -- in steps of 1/255; full range BT.601's 1.402,
/// 0.344, 0.714 and 1.772; and it is the map the conversion applies.
#[test]
fn a_renderer_takes_the_decoding_the_conversion_applies() {
    let limited = conversion(MatrixCoefficients::Bt709, SampleRange::Limited, 8);
    let decoding = limited.decoding();
    let familiar = [
        [1.164, 0.0, 1.793],
        [1.164, -0.213, -0.533],
        [1.164, 2.112, 0.0],
    ];
    for (row, want) in decoding.linear.iter().zip(familiar) {
        for (got, want) in row.iter().zip(want) {
            assert!((got * 255.0 - want).abs() < 5e-4, "{row:?} against {want}");
        }
    }
    let full = conversion(MatrixCoefficients::Smpte170m, SampleRange::Full, 8).decoding();
    let jfif = [
        [1.0, 0.0, 1.402],
        [1.0, -0.344_136, -0.714_136],
        [1.0, 1.772, 0.0],
    ];
    for (row, want) in full.linear.iter().zip(jfif) {
        for (got, want) in row.iter().zip(want) {
            assert!((got * 255.0 - want).abs() < 1e-6, "{row:?} against {want}");
        }
    }
    assert_eq!(
        (limited.matrix(), limited.bits()),
        (MatrixCoefficients::Bt709, 8)
    );
    for codes in [[16, 128, 128], [235, 16, 240], [100, 200, 50]] {
        assert_eq!(decoding.apply(codes.map(f64::from)), limited.rgb(codes));
    }
    let encoding = limited.encoding();
    assert_eq!(encoding.offset, [16.0, 128.0, 128.0]);
    assert_eq!(
        encoding.apply([1.0, 0.0, 0.0]).map(f64::round),
        [63.0, 102.0, 240.0]
    );
}

/// Verifies: REQ-COLOUR-1. Technique: boundary. Oracle: specification
/// (H.273 equations 2, 3 and 8): a colour outside the RGB cube is clipped
/// into the depth's codes, nought and 2^n - 1, at its edges.
#[test]
fn codes_are_clipped_into_the_depth() {
    let full = conversion(MatrixCoefficients::Bt709, SampleRange::Full, 10);
    assert_eq!(full.ycbcr([2.0, 2.0, 2.0]), [1023, 512, 512]);
    assert_eq!(full.ycbcr([-1.0, -1.0, -1.0]), [0, 512, 512]);
    assert_eq!(full.ycbcr([0.0, 0.0, 1.0])[1], 1023);
    let limited = conversion(MatrixCoefficients::Bt709, SampleRange::Limited, 16);
    assert_eq!(limited.ycbcr([1.0; 3]), [60_160, 32_768, 32_768]);
    assert_eq!(limited.ycbcr([2.0; 3])[0], 65_535);
}

/// Verifies: REQ-COLOUR-2. Technique: partition. Oracle: specification
/// (H.273 table 4): every code point but the identity, unspecified and
/// those of KR and KB is refused by its number and name; unspecified is
/// refused as resolved by height first; the reserved ones are none.
#[test]
fn coefficients_of_no_conversion_are_refused_by_name() {
    let converted = [0, 1, 4, 5, 6, 7, 9];
    for matrix in MatrixCoefficients::ALL {
        let made = YcbcrConversion::new(matrix, SampleRange::Limited, 8);
        match matrix.code() {
            code if converted.contains(&code) => assert!(made.is_ok(), "{matrix:?}"),
            2 => assert!(matches!(made, Err(Unconverted::Unspecified))),
            code => {
                let Err(refusal) = made else {
                    panic!("{matrix:?} converted");
                };
                assert!(
                    matches!(refusal, Unconverted::Matrix { code: refused, word } if refused == code && word == matrix.word()),
                    "{refusal:?}"
                );
            }
        }
    }
    let refusal = YcbcrConversion::new(MatrixCoefficients::Bt2020Constant, SampleRange::Full, 10)
        .expect_err("constant luminance");
    assert_eq!(
        refusal.to_string(),
        "matrix coefficients 10, BT.2020 constant luminance, are not converted"
    );
    assert_eq!(
        Unconverted::Unspecified.to_string(),
        "matrix coefficients 2, unspecified, are resolved by the picture's height before a \
         conversion is made"
    );
    for matrix in MatrixCoefficients::ALL {
        assert_eq!(MatrixCoefficients::from_code(matrix.code()), Ok(matrix));
    }
}

/// Verifies: REQ-COLOUR-2. Technique: partition, boundary. Oracle:
/// specification (H.273 tables 4 and 8): a reserved number -- matrix
/// coefficients 3 and 18 to 255, a chroma location past 5 -- is refused as
/// reserved, by its number, never taken for an unspecified code point nor
/// resolved by the picture's height.
#[test]
fn reserved_numbers_are_refused_as_reserved() {
    for code in [3, 18, 128, 255] {
        let refusal = MatrixCoefficients::from_code(code).expect_err("reserved");
        assert_eq!(
            refusal,
            Reserved {
                kind: "matrix coefficients",
                code
            }
        );
        let refusal = Unconverted::from(refusal);
        assert!(
            matches!(refusal, Unconverted::Reserved(Reserved { code: refused, .. }) if refused == code),
            "{refusal:?}"
        );
    }
    let defined: Vec<u8> = (0..=u8::MAX)
        .filter(|&code| MatrixCoefficients::from_code(code).is_ok())
        .collect();
    assert_eq!(
        defined,
        [0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]
    );
    assert_eq!(
        Unconverted::from(MatrixCoefficients::from_code(3).expect_err("reserved")).to_string(),
        "matrix coefficients 3 is reserved: no code point of ITU-T H.273"
    );
    for code in [6, 7, 255] {
        assert_eq!(
            ChromaLocation::from_code(code),
            Err(Reserved {
                kind: "chroma sample location type",
                code
            })
        );
    }
    assert_eq!(
        ChromaLocation::from_code(6)
            .expect_err("reserved")
            .to_string(),
        "chroma sample location type 6 is reserved: no code point of ITU-T H.273"
    );
}

/// Verifies: REQ-COLOUR-2. Technique: boundary. Oracle: specification
/// (H.273 clause 8.3, note 2): eight and sixteen bits are converted,
/// seven and seventeen refused by their number.
#[test]
fn depths_outside_eight_to_sixteen_bits_are_refused() {
    for bits in [FEWEST_SAMPLE_BITS, 9, 10, 12, MOST_SAMPLE_BITS] {
        assert!(
            YcbcrConversion::new(MatrixCoefficients::Bt709, SampleRange::Limited, bits).is_ok()
        );
    }
    for bits in [0, FEWEST_SAMPLE_BITS - 1, MOST_SAMPLE_BITS + 1, 255] {
        let refusal = YcbcrConversion::new(MatrixCoefficients::Bt709, SampleRange::Full, bits)
            .expect_err("no such depth");
        assert!(matches!(refusal, Unconverted::Depth { bits: refused } if refused == bits));
    }
    assert_eq!(
        Unconverted::Depth { bits: 17 }.to_string(),
        "a depth of 17 bits is outside the 8 to 16 converted"
    );
}

/// Verifies: REQ-COLOUR-3. Technique: boundary, partition. Oracle: reference
/// (Firefox's `DefaultColorSpace` and Chromium's guess for a container's
/// colours, both "height < 720"): unspecified coefficients are BT.601's
/// at 719 rows and BT.709's at 720; specified ones are kept at every
/// height.
#[test]
fn unspecified_coefficients_are_resolved_by_the_picture_s_height() {
    assert_eq!(HIGH_DEFINITION_HEIGHT, 720);
    let unspecified = MatrixCoefficients::Unspecified;
    assert_eq!(
        resolved_matrix(unspecified, 0),
        MatrixCoefficients::Smpte170m
    );
    assert_eq!(
        resolved_matrix(unspecified, 576),
        MatrixCoefficients::Smpte170m
    );
    assert_eq!(
        resolved_matrix(unspecified, 719),
        MatrixCoefficients::Smpte170m
    );
    assert_eq!(resolved_matrix(unspecified, 720), MatrixCoefficients::Bt709);
    assert_eq!(
        resolved_matrix(unspecified, 2160),
        MatrixCoefficients::Bt709
    );
    for matrix in MatrixCoefficients::ALL
        .into_iter()
        .filter(|&matrix| matrix != unspecified)
    {
        assert_eq!(resolved_matrix(matrix, 480), matrix);
        assert_eq!(resolved_matrix(matrix, 1080), matrix);
    }
}

/// Verifies: REQ-COLOUR-2, REQ-COLOUR-5. Technique: partition. Oracle:
/// specification (H.273 clauses 8.3 and 8.7, tables 4 and 8): matrix
/// coefficients are their numbers and names, a range is its flag, a
/// chroma location its number and its offsets in half luma samples, and a
/// subsampling its factors and chroma planes rounded up.
#[test]
fn the_code_points_are_their_numbers() {
    assert_eq!(SampleRange::from_flag(true), SampleRange::Full);
    assert_eq!(SampleRange::from_flag(false), SampleRange::Limited);
    assert!(SampleRange::Full.flag() && !SampleRange::Limited.flag());
    let offsets = [[0, 1], [1, 1], [0, 0], [1, 0], [0, 2], [1, 2]];
    for (code, (location, offset)) in (0_u8..).zip(ChromaLocation::ALL.into_iter().zip(offsets)) {
        assert_eq!(location.code(), code);
        assert_eq!(ChromaLocation::from_code(code), Ok(location));
        assert_eq!(location.offset_halves(), offset, "{location:?}");
    }
    let names = [
        "the identity",
        "BT.709",
        "unspecified",
        "FCC",
        "BT.601 of 625 lines",
        "BT.601 of 525 lines",
        "SMPTE ST 240",
        "YCgCo",
        "BT.2020 non-constant luminance",
        "BT.2020 constant luminance",
        "SMPTE ST 2085",
        "chromaticity-derived non-constant luminance",
        "chromaticity-derived constant luminance",
        "ICtCp",
        "IPT-C2",
        "YCgCo-Re",
        "YCgCo-Ro",
    ];
    let codes = [0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17];
    for ((matrix, name), code) in MatrixCoefficients::ALL.into_iter().zip(names).zip(codes) {
        assert_eq!((matrix.code(), matrix.word()), (code, name), "{matrix:?}");
    }
    assert_eq!(Subsampling::Chroma420.chroma_size(1919, 1081), [960, 541]);
    assert_eq!(Subsampling::Chroma422.chroma_size(1919, 1081), [960, 1081]);
    assert_eq!(Subsampling::Chroma444.chroma_size(1919, 1081), [1919, 1081]);
    assert_eq!(Subsampling::Chroma420.factors(), [2, 2]);
    assert_eq!(
        [
            Subsampling::Chroma444.word(),
            Subsampling::Chroma422.word(),
            Subsampling::Chroma420.word()
        ],
        ["4:4:4", "4:2:2", "4:2:0"]
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-COLOUR-1. Technique: property. Oracle: relation (the
    /// decoding is the encoding's inverse): every code of every depth,
    /// matrix and range converted decodes to R'G'B', unclamped, which
    /// encodes to the same code.
    #[test]
    fn every_code_comes_back_from_rgb(
        matrix in select(CONVERTED.to_vec()),
        full in proptest::prelude::any::<bool>(),
        bits in FEWEST_SAMPLE_BITS..=MOST_SAMPLE_BITS,
        codes in proptest::prelude::any::<[u16; 3]>(),
    ) {
        let conversion = conversion(matrix, SampleRange::from_flag(full), bits);
        let codes = codes.map(|code| code >> (16 - bits));
        prop_assert_eq!(conversion.ycbcr(conversion.rgb(codes)), codes);
    }
}
