// SPDX-License-Identifier: Apache-2.0

//! A display's gamut and the matrix onto its primaries, held to
//! colour-science 0.4.7 (`colour.matrix_RGB_to_RGB` with `"Bradford"`, each
//! space's matrix derived from its primaries:
//! `use_derived_transformation_matrices(True)`), the oracle the brief names,
//! within 1e-6; and the gamuts no display has refused by what is wrong.

use atomos_colour::gamut::{Chromaticity, Corner, Implausible, Matrix, Primaries, apply};
use atomos_testkit::floats::within;
use proptest::prelude::{prop_assert, prop_assume, proptest};

/// Asserts that `matrix` is `expected` entry by entry within `bound`.
fn near(matrix: &Matrix, expected: &Matrix, bound: f64) {
    for (row, (ours, theirs)) in matrix.iter().zip(expected).enumerate() {
        for (column, (one, two)) in ours.iter().zip(theirs).enumerate() {
            assert!(
                (one - two).abs() <= bound,
                "[{row}][{column}]: {one} against {two}\n{matrix:?}"
            );
        }
    }
}

/// The identity.
const IDENTITY: Matrix = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];

/// A chromaticity of an EDID's ten-bit fields, each a 1024th.
fn tenths(x: u16, y: u16) -> Chromaticity {
    Chromaticity {
        x: f64::from(x) / 1024.0,
        y: f64::from(y) / 1024.0,
    }
}

/// The test laptop's panel (HP `EliteBook` 650 G10), as its EDID's base
/// block states it in 1024ths (fuzz/corpus/read_edid/hp-elitebook-650-g10-panel.edid):
/// a gamut narrower than sRGB's.
fn laptop() -> Primaries {
    Primaries {
        red: tenths(589, 354),
        green: tenths(355, 586),
        blue: tenths(162, 120),
        white: tenths(321, 337),
    }
}

/// Verifies: REQ-DISPLAY-13. Technique: partition. Oracle: reference.
/// The linear RGB of sRGB to XYZ, SMPTE RP 177. Colour-science 0.4.7, the
/// matrix derived from sRGB's primaries and D65.
#[test]
fn srgb_s_normalised_primary_matrix_is_rp_177_s() {
    let matrix = Primaries::SRGB.to_xyz().expect("sRGB's");
    near(
        &matrix,
        &[
            [
                0.412_390_799_265_959,
                0.357_584_339_383_878,
                0.180_480_788_401_834,
            ],
            [
                0.212_639_005_871_51,
                0.715_168_678_767_756,
                0.072_192_315_360_734,
            ],
            [
                0.019_330_818_715_592,
                0.119_194_779_794_626,
                0.950_532_152_249_661,
            ],
        ],
        1e-12,
    );
}

/// Verifies: REQ-DISPLAY-13. Technique: partition. Oracle: reference.
/// The matrix from sRGB onto a panel's primaries. Colour-science 0.4.7's sRGB to
/// Display P3 and to BT.2020, Bradford, within 1e-6 (the brief's bound; the
/// figures agree to 1e-15).
#[test]
fn srgb_onto_display_p3_and_bt2020_are_colour_science_s() {
    let p3 = Primaries::SRGB
        .matrix_to(&Primaries::DISPLAY_P3)
        .expect("a matrix");
    near(
        &p3,
        &[
            [0.822_461_968_714_362_5, 0.177_538_031_285_638_1, 0.0],
            [0.033_194_198_850_961_61, 0.966_805_801_149_037_8, 0.0],
            [
                0.017_082_630_721_120_04,
                0.072_397_440_663_963_42,
                0.910_519_928_614_916_6,
            ],
        ],
        1e-6,
    );
    let bt2020 = Primaries::SRGB
        .matrix_to(&Primaries::BT2020)
        .expect("a matrix");
    near(
        &bt2020,
        &[
            [
                0.627_403_895_934_699,
                0.329_283_038_377_884,
                0.043_313_065_687_417,
            ],
            [
                0.069_097_289_358_232,
                0.919_540_395_075_458,
                0.011_362_315_566_309,
            ],
            [
                0.016_391_438_875_15,
                0.088_013_307_877_226,
                0.895_595_253_247_624,
            ],
        ],
        1e-6,
    );
}

/// Verifies: REQ-DISPLAY-13. Technique: partition. Oracle: reference.
/// A panel whose white is not D65's: the white adapted by Bradford.
/// Colour-science 0.4.7, sRGB onto the test laptop's panel as its EDID states it, its white
/// 0.3135, 0.3291 -- and sRGB's red beyond the panel's gamut, its green and
/// blue below nought, which the CTM's clamp takes to the panel's own red.
#[test]
fn srgb_onto_the_laptop_s_narrow_panel_adapts_its_white() {
    let matrix = Primaries::SRGB.matrix_to(&laptop()).expect("a matrix");
    near(
        &matrix,
        &[
            [
                1.240_120_371_040_822,
                -0.331_085_268_885_391,
                0.090_964_897_844_57,
            ],
            [
                -0.086_175_498_932_794,
                1.250_255_611_860_185,
                -0.164_080_112_927_392,
            ],
            [
                -0.037_499_562_699_638,
                0.025_919_907_132_202,
                1.011_579_655_567_436,
            ],
        ],
        1e-6,
    );
    let red = apply(&matrix, [1.0, 0.0, 0.0]);
    assert!(red[0] > 1.0 && red[1] < 0.0 && red[2] < 0.0, "{red:?}");
}

/// Verifies: REQ-DISPLAY-13. Technique: exhaustive. Oracle: invariant.
/// A wider panel needs no clipping of sRGB. Every corner of sRGB's cube lands
/// inside Display P3's and BT.2020's, each channel within nought and one.
#[test]
fn srgb_s_every_colour_lies_inside_a_wider_panel_s_cube() {
    for target in [Primaries::DISPLAY_P3, Primaries::BT2020] {
        let matrix = Primaries::SRGB.matrix_to(&target).expect("a matrix");
        for corner in 0..8_u8 {
            let rgb = [0, 1, 2].map(|bit| f64::from((corner >> bit) & 1));
            for channel in apply(&matrix, rgb) {
                assert!((-1e-12..=1.0 + 1e-12).contains(&channel), "{rgb:?}");
            }
        }
    }
}

/// Verifies: REQ-DISPLAY-13. Technique: partition. Oracle: specification.
/// A lying EDID gets no matrix. Each gamut no display has is refused by what is
/// wrong with it.
#[test]
fn a_gamut_no_display_has_is_refused_by_its_fault() {
    let mut zero = Primaries::SRGB;
    zero.red = Chromaticity { x: 0.0, y: 0.0 };
    assert_eq!(zero.to_xyz(), Err(Implausible::Point(Corner::Red)));
    let mut beyond = Primaries::SRGB;
    beyond.white = Chromaticity { x: 0.7, y: 0.6 };
    assert_eq!(beyond.plausible(), Err(Implausible::Point(Corner::White)));
    let mut swapped = Primaries::SRGB;
    std::mem::swap(&mut swapped.red, &mut swapped.green);
    assert_eq!(swapped.matrix_to(&Primaries::SRGB), Err(Implausible::Order));
    let mut outside = Primaries::SRGB;
    outside.white = Chromaticity { x: 0.20, y: 0.05 };
    assert_eq!(Primaries::SRGB.matrix_to(&outside), Err(Implausible::White));
    assert_eq!(
        Implausible::Small.to_string(),
        "its primaries' triangle is under a quarter of sRGB's, smaller than any display's"
    );
    assert_eq!(
        Implausible::Point(Corner::Blue).to_string(),
        "its blue primary is no point of the chromaticity diagram"
    );
    for (corner, said) in [
        (Corner::Red, "red primary"),
        (Corner::Green, "green primary"),
        (Corner::White, "white point"),
    ] {
        assert_eq!(corner.to_string(), said);
    }
    assert_eq!(
        Implausible::Order.to_string(),
        "its primaries are not red, green and blue in their places"
    );
    assert_eq!(
        Implausible::White.to_string(),
        "its white lies outside the triangle of its primaries"
    );
}

/// sRGB's primaries drawn toward its white by `factor`: a triangle of
/// `factor` squared of sRGB's area about the same white.
fn shrunk(factor: f64) -> Primaries {
    let white = Primaries::SRGB.white;
    let toward = |point: Chromaticity| Chromaticity {
        x: white.x + factor * (point.x - white.x),
        y: white.y + factor * (point.y - white.y),
    };
    Primaries {
        red: toward(Primaries::SRGB.red),
        green: toward(Primaries::SRGB.green),
        blue: toward(Primaries::SRGB.blue),
        white,
    }
}

/// Verifies: REQ-DISPLAY-13. Technique: boundary. Oracle: specification.
/// A lying EDID's primaries huddled about its white get no matrix. A
/// triangle just under a quarter of sRGB's
/// ([`atomos_colour::gamut::SMALLEST_SHARE`]) is refused, one just over it
/// taken, its coefficients below two; the test laptop's narrow panel, at
/// 65 % of sRGB's, is taken.
#[test]
fn a_gamut_under_a_quarter_of_srgb_s_is_refused_as_no_display_s() {
    assert_eq!(shrunk(0.49).plausible(), Err(Implausible::Small));
    assert_eq!(
        Primaries::SRGB.matrix_to(&shrunk(0.01)),
        Err(Implausible::Small)
    );
    let matrix = Primaries::SRGB
        .matrix_to(&shrunk(0.51))
        .expect("a quarter and more");
    assert!(
        matrix.iter().flatten().all(|value| value.abs() < 2.0),
        "{matrix:?}"
    );
    assert_eq!(laptop().plausible(), Ok(()));
}

/// Verifies: REQ-DISPLAY-13. Technique: boundary. Oracle: specification.
/// A lying EDID's white by an edge gets no matrix. Primaries in their places
/// spanning 54 % of sRGB's, the white a hair below the edge from red to green
/// (its weight there 1.7 %): plausible as a triangle, its matrix from sRGB of a
/// coefficient of 23, refused; BT.2020 onto sRGB, the widest standard onto the
/// narrowest, at 1.66, taken.
#[test]
fn a_matrix_that_stretches_a_colour_past_twice_is_refused() {
    let sliver = Primaries {
        red: Chromaticity { x: 0.64, y: 0.33 },
        green: Chromaticity { x: 0.20, y: 0.335 },
        ..Primaries::SRGB
    };
    assert_eq!(sliver.plausible(), Ok(()));
    assert_eq!(
        Primaries::SRGB.matrix_to(&sliver),
        Err(Implausible::Stretched)
    );
    assert_eq!(
        Implausible::Stretched.to_string(),
        "its gamut would stretch a colour past twice its value"
    );
    let widest = Primaries::BT2020
        .matrix_to(&Primaries::SRGB)
        .expect("a matrix");
    let largest = widest
        .iter()
        .flatten()
        .fold(0.0_f64, |most, value| most.max(value.abs()));
    assert!((largest - 1.66).abs() < 0.01, "{largest}");
}

/// Verifies: REQ-DISPLAY-13. Technique: boundary. Oracle: specification.
/// The tolerance a panel at sRGB's is judged by.
#[test]
fn a_gamut_is_within_a_tolerance_of_another_by_each_coordinate() {
    let mut near_srgb = Primaries::SRGB;
    near_srgb.blue.y += 1.0 / 1024.0;
    assert!(near_srgb.within(&Primaries::SRGB, 1.5 / 1024.0));
    assert!(!near_srgb.within(&Primaries::SRGB, 0.5 / 1024.0));
    assert!(!laptop().within(&Primaries::SRGB, 1.0 / 1024.0));
}

/// A gamut about `base`'s, each coordinate moved by up to 0.04.
fn moved(base: Primaries, moves: [f64; 8]) -> Primaries {
    let at = |point: Chromaticity, x: f64, y: f64| Chromaticity {
        x: point.x + x,
        y: point.y + y,
    };
    Primaries {
        red: at(base.red, moves[0], moves[1]),
        green: at(base.green, moves[2], moves[3]),
        blue: at(base.blue, moves[4], moves[5]),
        white: at(base.white, moves[6], moves[7]),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-DISPLAY-13. Technique: property. Oracle: invariant.
    /// A panel at a space's own primaries gets the identity; white stays white.
    /// Any plausible gamut onto itself is the identity, and onto any other maps
    /// its white, RGB one, to the other's.
    #[test]
    fn a_gamut_onto_itself_is_the_identity_and_white_stays_white(
        one in proptest::array::uniform8(within(-0.04_f64..0.04)),
        two in proptest::array::uniform8(within(-0.04_f64..0.04)),
    ) {
        let (from, to) = (moved(Primaries::SRGB, one), moved(Primaries::DISPLAY_P3, two));
        prop_assume!(from.matrix_to(&to).is_ok() && to.matrix_to(&from).is_ok());
        let same = from.matrix_to(&from).expect("a matrix");
        for (row, values) in same.iter().enumerate() {
            for (column, value) in values.iter().enumerate() {
                prop_assert!((value - IDENTITY[row][column]).abs() < 1e-9, "{same:?}");
            }
        }
        let matrix = from.matrix_to(&to).expect("a matrix");
        for channel in apply(&matrix, [1.0, 1.0, 1.0]) {
            prop_assert!((channel - 1.0).abs() < 1e-9, "{matrix:?}");
        }
        let back = to.matrix_to(&from).expect("a matrix");
        let there_and_back = apply(&back, apply(&matrix, [0.25, 0.5, 0.75]));
        for (channel, expected) in there_and_back.iter().zip([0.25, 0.5, 0.75]) {
            prop_assert!((channel - expected).abs() < 1e-9);
        }
    }
}
