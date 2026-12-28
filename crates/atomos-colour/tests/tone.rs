// SPDX-License-Identifier: Apache-2.0

//! HDR content's one mapping to an ordinary display, held to the
//! standards' published figures -- ST 2084's and BT.2100's transfer
//! functions as colour-science 0.4.7 computes them (`eotf_ST2084`,
//! `eotf_inverse_ST2084`, `oetf_inverse_BT2100_HLG`, `eotf_BT2100_HLG` at
//! 1000 cd/m^2) and BT.2408-8's reference levels (HDR reference white, 203
//! cd/m^2, at 58 % PQ and 75 % HLG) -- and BT.2446-1's method C to the
//! Report's own published parameters, derived from its conditions, and to
//! an implementation of its equations apart from this crate's: Python's
//! `math`, the curve's parameters solved by halving its equation 9 for `k3`
//! itself and the inflection for the peak, written for the block's review
//! (fix round 1, 2026-12-28), its figures to twelve places.

use atomos_colour::tone::{
    Curve, HLG_REFERENCE_PEAK, LUMINANCE, PQ_PEAK, REFERENCE_WHITE_SHOWN, SDR_WHITE, SKIN_TOP,
    hlg_inverse_oetf, hlg_ootf, luminance, pq_eotf, pq_inverse_eotf,
};
use atomos_testkit::floats::within;
use proptest::prelude::{prop_assert, proptest};

/// Asserts that `value` is `expected` within `bound`.
fn agrees(value: f64, expected: f64, bound: f64) {
    assert!(
        (value - expected).abs() <= bound,
        "{value} against {expected}"
    );
}

/// Verifies: REQ-DISPLAY-14. Technique: boundary. Oracle: reference.
/// PQ, ST 2084. Colour-science 0.4.7 and BT.2408-8 Table 1 (HDR reference white
/// at 58 % PQ, 1000 cd/m^2 at 75 %).
#[test]
fn pq_is_st_2084_s_both_ways() {
    agrees(pq_eotf(0.5), 92.245_708_994_065, 1e-9);
    agrees(pq_eotf(1.0), PQ_PEAK, 1e-9);
    agrees(pq_eotf(0.0), 0.0, 0.0);
    agrees(pq_inverse_eotf(100.0), 0.508_078_421_517, 1e-12);
    agrees(pq_inverse_eotf(SDR_WHITE), 0.580_688_881_042, 1e-12);
    agrees(pq_inverse_eotf(1000.0), 0.751_827_096_247, 1e-12);
    agrees(pq_inverse_eotf(PQ_PEAK), 1.0, 1e-12);
    // Outside the range: taken at its nearer end.
    agrees(pq_eotf(1.5), PQ_PEAK, 1e-9);
    agrees(pq_eotf(-0.5), 0.0, 0.0);
    agrees(pq_inverse_eotf(20_000.0), 1.0, 1e-12);
    agrees(pq_inverse_eotf(-1.0), pq_inverse_eotf(0.0), 0.0);
}

/// Verifies: REQ-DISPLAY-14. Technique: boundary. Oracle: reference.
/// HLG, BT.2100. Colour-science 0.4.7 and BT.2408-8 Table 1 (HDR reference
/// white at 75 % HLG on the 1000 cd/m^2 reference display), within 1e-9 (1e-8
/// at one, where the exponential grows the difference): colour-science computes
/// `c` as 0.5 - a ln(4a), BT.2100 prints it to eight places, and the two differ
/// by 5e-10.
#[test]
fn hlg_is_bt_2100_s_with_its_ootf() {
    agrees(hlg_inverse_oetf(0.5), 1.0 / 12.0, 1e-15);
    agrees(hlg_inverse_oetf(0.75), 0.264_962_560_421, 1e-9);
    agrees(hlg_inverse_oetf(1.0), 1.000_000_026_935, 1e-8);
    agrees(hlg_inverse_oetf(0.25), 0.0625 / 3.0, 1e-15);
    agrees(hlg_inverse_oetf(2.0), hlg_inverse_oetf(1.0), 0.0);
    let white = hlg_inverse_oetf(0.75);
    for channel in hlg_ootf([white; 3], HLG_REFERENCE_PEAK) {
        agrees(channel, 203.152_145_937_545, 1e-6);
    }
    // On a brighter display the system gamma is steeper: 1.2 + 0.42 log10 2.
    let brighter = hlg_ootf([0.5; 3], 2000.0)[0];
    agrees(
        brighter,
        2000.0 * 0.5_f64.powf(1.2 + 0.42 * 2_f64.log10()),
        1e-9,
    );
    // A colour keeps its ratios: the OOTF scales by its luminance alone.
    let [red, green, blue] = hlg_ootf([0.2, 0.4, 0.1], HLG_REFERENCE_PEAK);
    agrees(green / red, 2.0, 1e-12);
    agrees(blue / red, 0.5, 1e-12);
}

/// The luminance an HLG signal is shown at on BT.2100's reference display.
fn hlg_shown(signal: f64) -> f64 {
    luminance(hlg_ootf([hlg_inverse_oetf(signal); 3], HLG_REFERENCE_PEAK))
}

/// Verifies: REQ-DISPLAY-14. Technique: boundary. Oracle: reference.
/// BT.2446-1's own parameters. Derived from the conditions its section 6.1.4
/// states -- the gain of 50 % HLG to 70 % SDR, the inflection at 80 % SDR,
/// HDR reference white (75 % HLG) at 96 % SDR, SDR by BT.1886's 2.4 on 100
/// cd/m^2 -- they are equation 10's printed figures to their five places.
/// The inflection is 100 times 0.8^2.4, 58.53 cd/m^2, over the gain: equation
/// 6's 58.5, rounded, derives a `k2` of 15.1244, not the printed one.
#[test]
fn method_c_s_published_parameters_are_derived_from_its_conditions() {
    let sdr = |share: f64| 100.0 * share.powf(2.4);
    let k1 = sdr(0.7) / hlg_shown(0.5);
    let curve = Curve::derived(k1, sdr(0.8) / k1, hlg_shown(0.75), sdr(0.96), 100.0)
        .expect("the Report's curve");
    for (value, printed) in [
        (curve.k1, 0.838_02),
        (curve.k2, 15.099_68),
        (curve.k3, 0.742_04),
        (curve.k4, 78.994_39),
    ] {
        agrees(value, printed, 0.5e-5);
    }
    agrees(curve.map(hlg_shown(0.75)), sdr(0.96), 1e-9);
    agrees(curve.map(hlg_shown(1.0)), 100.0, 0.0);
    let rounded =
        Curve::derived(k1, 58.5 / k1, hlg_shown(0.75), sdr(0.96), 100.0).expect("a curve");
    agrees(rounded.k2, 15.124_441_746, 1e-6);
}

/// The oracle's desktop curves: a peak, and `k2`, `k3`, `k4` and the
/// inflection for it.
const DESKTOP: [(f64, [f64; 4]); 8] = [
    (
        220.0,
        [
            0.413_328_455_575,
            0.457_632_655_748,
            1.014_961_325_899,
            154.702_670_378_108,
        ],
    ),
    (
        250.0,
        [
            0.058_486_176_083,
            0.934_072_604_672,
            1.046_165_769_931,
            180.087_408_060_511,
        ],
    ),
    (
        300.0,
        [
            0.031_847_520_093,
            0.964_860_573_210,
            1.012_957_953_577,
            183.982_698_907_184,
        ],
    ),
    (
        400.0,
        [
            0.021_560_268_416,
            0.976_454_614_271,
            0.996_515_434_010,
            185.885_019_628_774,
        ],
    ),
    (
        600.0,
        [
            0.016_275_060_357,
            0.982_334_473_204,
            0.986_977_698_974,
            187.021_722_618_571,
        ],
    ),
    (
        1000.0,
        [
            0.013_089_642_881,
            0.985_849_828_114,
            0.980_787_936_697,
            187.785_528_423_481,
        ],
    ),
    (
        4000.0,
        [
            0.009_134_858_817,
            0.990_180_882_246,
            0.972_547_928_583,
            188.853_661_423_259,
        ],
    ),
    (
        10_000.0,
        [
            0.007_735_276_525,
            0.991_703_841_137,
            0.969_459_683_058,
            189.275_682_939_045,
        ],
    ),
];

/// The ramp of decision 0430's table, in cd/m^2: BT.2408-8's grey card,
/// the middle and the top of Table 2's lightest skin, HDR reference white,
/// two highlights and a 4000 cd/m^2 master's peak.
const RAMP: [f64; 7] = [26.0, 65.0, 110.0, 203.0, 500.0, 1000.0, 4000.0];

/// Verifies: REQ-DISPLAY-14. Technique: partition. Oracle: reference.
/// The desktop's curve is the oracle's. Its parameters for eight peaks, from
/// just above where it is linear to PQ's, and the light over decision 0430's
/// ramp for masters of 600, 1000, 4000 and 10000 cd/m^2, within 1e-9.
#[test]
fn the_desktop_s_curve_is_the_oracle_s_for_each_peak() {
    for (peak, [k2, k3, k4, inflection]) in DESKTOP {
        let curve = Curve::for_display(peak);
        agrees(curve.k1, 1.0 / SDR_WHITE, 1e-15);
        agrees(curve.k2, k2, 1e-9);
        agrees(curve.k3, k3, 1e-9);
        agrees(curve.k4, k4, 1e-9);
        agrees(curve.inflection, inflection, 1e-7);
    }
    for (peak, shown) in [
        (
            600.0,
            [
                0.128_078_817_734,
                0.320_197_044_335,
                0.541_871_921_182,
                0.95,
                0.995_528_775_332,
                1.0,
                1.0,
            ],
        ),
        (
            1000.0,
            [
                0.128_078_817_734,
                0.320_197_044_335,
                0.541_871_921_182,
                0.95,
                0.987_553_510_393,
                1.0,
                1.0,
            ],
        ),
        (
            4000.0,
            [
                0.128_078_817_734,
                0.320_197_044_335,
                0.541_871_921_182,
                0.95,
                0.977_163_161_051,
                0.985_882_625_996,
                1.0,
            ],
        ),
        (
            10_000.0,
            [
                0.128_078_817_734,
                0.320_197_044_335,
                0.541_871_921_182,
                0.95,
                0.973_333_063_302,
                0.980_727_339_074,
                0.992_687_031_757,
            ],
        ),
    ] {
        let curve = Curve::for_display(peak);
        for (level, wanted) in RAMP.iter().zip(shown) {
            agrees(curve.map(*level), wanted, 1e-9);
        }
    }
}

/// Verifies: REQ-DISPLAY-14. Technique: boundary. Oracle: specification.
/// White paper in an HDR picture is white paper beside it. For a 1000 cd/m^2
/// master, HDR reference white at 95 % of the panel's white; every level up to
/// the inflection, BT.2408-8's grey card and skin among them, as the SDR
/// rendering shows it; the inflection above the skin's top; the peak on the
/// panel's white, value and slope continuous where the logarithm starts.
#[test]
fn reference_white_is_shown_near_the_panel_s_white_and_mid_tones_as_sdr() {
    let curve = Curve::for_display(HLG_REFERENCE_PEAK);
    agrees(curve.map(SDR_WHITE), REFERENCE_WHITE_SHOWN, 1e-12);
    for level in [0.0, 1.0, 26.0, 65.0, SKIN_TOP, 150.0] {
        agrees(curve.map(level), level / SDR_WHITE, 1e-15);
    }
    assert!(curve.inflection > SKIN_TOP, "{curve:?}");
    agrees(curve.map(HLG_REFERENCE_PEAK), 1.0, 1e-9);
    agrees(curve.map(PQ_PEAK), 1.0, 0.0);
    let at = curve.inflection;
    agrees(curve.map(at), curve.k1 * at, 1e-12);
    let slope = (curve.map(at + 1e-4) - curve.map(at)) / 1e-4;
    agrees(slope, curve.k1, 1e-6);
}

/// Verifies: REQ-DISPLAY-14. Technique: boundary. Oracle: specification.
/// A peak too near reference white for a roll-off. At or below 215.9 cd/m^2
/// the curve is the gain alone, reference white on the panel's white and
/// what lies above it there too; just above, the logarithm starts at the
/// skin's top. A peak that is no luminance is taken as 1000 cd/m^2.
#[test]
fn a_peak_near_reference_white_is_shown_by_the_gain_alone() {
    for peak in [100.0, SDR_WHITE, 215.9] {
        let curve = Curve::for_display(peak);
        assert!(curve.inflection.is_infinite(), "{peak}: {curve:?}");
        agrees(curve.map(100.0), 100.0 / SDR_WHITE, 1e-15);
        agrees(curve.map(SDR_WHITE), 1.0, 1e-15);
        agrees(curve.map(215.0), 1.0, 0.0);
    }
    let rolled = Curve::for_display(215.95);
    assert!(
        rolled.inflection >= SKIN_TOP && rolled.inflection < 111.0,
        "{rolled:?}"
    );
    agrees(rolled.map(215.95), 1.0, 1e-9);
    for lying in [f64::NAN, f64::INFINITY, 0.0, -400.0] {
        assert_eq!(
            Curve::for_display(lying),
            Curve::for_display(HLG_REFERENCE_PEAK)
        );
    }
}

/// Verifies: REQ-DISPLAY-14. Technique: partition. Oracle: specification.
/// Conditions no curve meets. Equation 9 has no solution where the reference
/// is not above the inflection, or where it is to be shown at or below the
/// knee or at or above the gain's own light; nor for a value that is no
/// positive number.
#[test]
fn conditions_no_curve_meets_derive_none() {
    let k1 = 1.0 / SDR_WHITE;
    assert!(Curve::derived(k1, 180.0, SDR_WHITE, 0.95, 1.0).is_some());
    for (inflection, reference, shown) in [
        (SDR_WHITE, SDR_WHITE, 0.95),
        (180.0, SDR_WHITE, 180.0 * k1),
        (180.0, SDR_WHITE, 0.5),
        (180.0, SDR_WHITE, 1.0),
        (f64::NAN, SDR_WHITE, 0.95),
        (180.0, -1.0, 0.95),
    ] {
        assert_eq!(
            Curve::derived(k1, inflection, reference, shown, 1.0),
            None,
            "{inflection} {reference} {shown}"
        );
    }
}

/// Verifies: REQ-DISPLAY-14. Technique: example. Oracle: specification.
/// A pixel's chromaticity is kept. Its channels are scaled by its luminance's
/// mapping (BT.2446-1 equations 11 to 13, alpha nought); black stays black.
#[test]
fn a_pixel_keeps_its_chromaticity_and_takes_its_luminance_s_mapping() {
    let curve = Curve::for_display(HLG_REFERENCE_PEAK);
    let pixel = [800.0, 300.0, 60.0];
    let shown = curve.shown(pixel);
    agrees(luminance(shown), curve.map(luminance(pixel)), 1e-12);
    agrees(shown[1] / shown[0], 300.0 / 800.0, 1e-12);
    agrees(shown[2] / shown[0], 60.0 / 800.0, 1e-12);
    for black in [[0.0; 3], [f64::NAN; 3], [-1.0; 3]] {
        for channel in curve.shown(black) {
            agrees(channel, 0.0, 0.0);
        }
    }
    agrees(LUMINANCE.iter().sum(), 1.0, 1e-12);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-DISPLAY-14. Technique: property. Oracle: invariant.
    /// The curve never inverts or overshoots. For any peak, it rises with the
    /// luminance, never passes the panel's white, lands the peak on it where it
    /// rolls off, and shows reference white at 95 % or, for a peak at it, at
    /// white; PQ's two ways undo each other.
    #[test]
    fn the_curve_rises_and_stays_within_the_panel_s_white(
        peak in within(100.0_f64..10_000.0),
        levels in proptest::array::uniform2(within(0.0_f64..10_000.0)),
        signal in within(1e-3_f64..1.0),
    ) {
        let curve = Curve::for_display(peak);
        let (low, high) = (levels[0].min(levels[1]), levels[0].max(levels[1]));
        let (one, two) = (curve.map(low), curve.map(high));
        prop_assert!(one <= two + 1e-12, "{one} above {two}");
        prop_assert!(two <= 1.0);
        if curve.inflection.is_finite() {
            prop_assert!((curve.map(peak) - 1.0).abs() < 1e-9);
            prop_assert!((curve.map(SDR_WHITE) - REFERENCE_WHITE_SHOWN).abs() < 1e-9);
            prop_assert!(curve.inflection >= SKIN_TOP);
        } else {
            prop_assert!(peak < 216.0);
            prop_assert!((curve.map(SDR_WHITE) - 1.0).abs() < 1e-12);
        }
        // Above PQ's black, c1^m2, its two ways undo each other.
        prop_assert!((pq_inverse_eotf(pq_eotf(signal)) - signal).abs() < 1e-9);
    }
}
