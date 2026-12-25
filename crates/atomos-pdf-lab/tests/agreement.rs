// SPDX-License-Identifier: Apache-2.0

//! The agreement of two drawings: its properties over any page -- a page
//! agrees perfectly with itself, the measure is symmetric, a shift of one
//! pixel is tolerated and one of two is not -- its classes at their
//! boundaries, its geometry, and PSNR and SSIM against their closed forms.

mod common;

use atomos_pdf_lab::agreement::{
    AGREES_BELOW, Class, Compared, MINOR_BELOW, SIZE_TOLERANCE, SSIM_WINDOW, compare,
};
use atomos_pdf_lab::raster::Raster;
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

use common::{BLACK, WHITE, any_page, any_pair, dotted};

/// The measures of a comparison of pages of sizes close enough.
fn measures(compared: Compared) -> atomos_pdf_lab::agreement::Measures {
    match compared {
        Compared::Pixels(measures) => measures,
        Compared::Geometry { .. } => panic!("pages of one size compared as geometry"),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PDF-30. Technique: property-based testing.
    /// Oracle: the metric's definition -- a page agrees with itself
    /// perfectly: no pixel differs, PSNR is infinite, SSIM is one.
    #[test]
    fn a_page_agrees_perfectly_with_itself(page in any_page()) {
        let same = measures(compare(&page, &page));
        prop_assert_eq!(same.tolerant.to_bits(), 0.0_f64.to_bits());
        prop_assert_eq!(same.strict.to_bits(), 0.0_f64.to_bits());
        prop_assert!(same.psnr.is_infinite() && same.psnr > 0.0);
        let big_enough = page.width() >= 11 && page.height() >= 11;
        prop_assert_eq!(same.ssim.map(f64::to_bits), big_enough.then_some(1.0_f64.to_bits()));
        prop_assert_eq!(compare(&page, &page).class(), Class::Agrees);
    }

    /// Verifies: REQ-PDF-30. Technique: property-based testing.
    /// Oracle: the metric's definition -- symmetric to the bit, and every
    /// fraction between nought and one, SSIM between minus one and one.
    #[test]
    fn the_measure_is_symmetric_and_bounded((first, second) in any_pair()) {
        let there = compare(&first, &second);
        let back = compare(&second, &first);
        prop_assert_eq!(there, back);
        let measured = measures(there);
        prop_assert!((0.0..=1.0).contains(&measured.tolerant));
        prop_assert!((0.0..=1.0).contains(&measured.strict));
        prop_assert!(measured.tolerant <= measured.strict);
        if let Some(ssim) = measured.ssim {
            prop_assert!((-1.0..=1.0 + 1e-12).contains(&ssim));
        }
    }

    /// Verifies: REQ-PDF-30. Technique: property-based testing.
    /// Oracle: the shift tolerance's definition -- a dot drawn one pixel
    /// away in any of the eight directions is matched.
    #[test]
    fn a_shift_of_one_pixel_is_tolerated(
        width in 7_u32..=40,
        height in 7_u32..=40,
        x in 3_u32..=37,
        y in 3_u32..=37,
        dx in -1_i32..=1,
        dy in -1_i32..=1,
    ) {
        let x = x.min(width - 4);
        let y = y.min(height - 4);
        let moved = (x.saturating_add_signed(dx), y.saturating_add_signed(dy));
        let compared = measures(compare(&dotted(width, height, &[(x, y)]), &dotted(width, height, &[moved])));
        prop_assert_eq!(compared.tolerant.to_bits(), 0.0_f64.to_bits());
    }

    /// Verifies: REQ-PDF-30. Technique: property-based testing.
    /// Oracle: the shift tolerance's definition -- a dot drawn two pixels
    /// away, across or down, has no match within one pixel, both ways.
    #[test]
    fn a_shift_of_two_pixels_is_not(
        width in 9_u32..=40,
        height in 9_u32..=40,
        x in 3_u32..=37,
        y in 3_u32..=37,
        across in proptest::bool::ANY,
        sign in proptest::bool::ANY,
    ) {
        let x = x.min(width - 4);
        let y = y.min(height - 4);
        let step = if sign { 2 } else { -2 };
        let moved = if across {
            (x.saturating_add_signed(step), y)
        } else {
            (x, y.saturating_add_signed(step))
        };
        let compared = measures(compare(&dotted(width, height, &[(x, y)]), &dotted(width, height, &[moved])));
        let one = 1.0 / f64::from(width * height);
        prop_assert_eq!(compared.tolerant.to_bits(), one.to_bits());
    }
}

/// Verifies: REQ-PDF-30. Technique: boundary value analysis.
/// Oracle: the classes' thresholds, 1 % and 5 %, counted on a page of ten
/// thousand pixels whose dots stand three apart, each unmatched one way.
#[test]
fn the_classes_turn_at_one_and_five_per_cent() {
    let page_of = |dots: usize| {
        let places: Vec<(u32, u32)> = (0..33_u32)
            .flat_map(|y| (0..33_u32).map(move |x| (x * 3, y * 3)))
            .take(dots)
            .collect();
        dotted(100, 100, &places)
    };
    let white = dotted(100, 100, &[]);
    let class = |dots| compare(&page_of(dots), &white).class();
    assert_eq!(class(0), Class::Agrees);
    assert_eq!(class(99), Class::Agrees);
    assert_eq!(class(100), Class::Minor);
    assert_eq!(class(499), Class::Minor);
    assert_eq!(class(500), Class::Differs);
    let measured = measures(compare(&page_of(100), &white));
    assert_eq!(measured.tolerant.to_bits(), AGREES_BELOW.to_bits());
    let measured = measures(compare(&page_of(500), &white));
    assert_eq!(measured.tolerant.to_bits(), MINOR_BELOW.to_bits());
}

/// Verifies: REQ-PDF-30. Technique: boundary value analysis.
/// Oracle: the size tolerance, three pixels a side: within it the pages
/// are compared on the part both have, beyond it they differ in geometry.
#[test]
fn pages_further_apart_than_three_pixels_differ_in_geometry() {
    let page = dotted(50, 40, &[(10, 10)]);
    let within = dotted(50 + SIZE_TOLERANCE, 40 - SIZE_TOLERANCE, &[(10, 10)]);
    let compared = measures(compare(&page, &within));
    assert_eq!(compared.compared, (50, 37));
    assert_eq!(compared.tolerant.to_bits(), 0.0_f64.to_bits());
    let wider = dotted(50 + SIZE_TOLERANCE + 1, 40, &[(10, 10)]);
    assert_eq!(
        compare(&page, &wider),
        Compared::Geometry {
            first: (50, 40),
            second: (54, 40)
        }
    );
    assert_eq!(compare(&page, &wider).class(), Class::Differs);
    let lower = dotted(50, 40 - SIZE_TOLERANCE - 1, &[(10, 10)]);
    assert_eq!(compare(&lower, &page).class(), Class::Differs);
}

/// Verifies: REQ-PDF-30. Technique: worked example.
/// Oracle: PSNR's closed form, 10 log10(255^2 / MSE): one channel of one
/// pixel of one differing by 255 is an MSE of 255^2 / 3, 10 log10 3 dB.
#[test]
fn the_psnr_of_one_channel_wholly_wrong_is_ten_log_three() {
    let first = Raster::new(1, 1, vec![[0, 0, 0]]).expect("a page");
    let second = Raster::new(1, 1, vec![[255, 0, 0]]).expect("a page");
    let measured = measures(compare(&first, &second));
    assert!((measured.psnr - 10.0 * 3.0_f64.log10()).abs() < 1e-12);
    assert_eq!(measured.strict.to_bits(), 1.0_f64.to_bits());
    assert_eq!(measured.ssim, None);
}

/// Verifies: REQ-PDF-30. Technique: worked example.
/// Oracle: SSIM's closed form for two pages of one grey each, whose
/// variances and covariance are nought: (2ab + C1) / (a^2 + b^2 + C1),
/// C1 = (0.01 * 255)^2.
#[test]
fn the_ssim_of_two_flat_greys_is_its_closed_form() {
    let side = u32::try_from(SSIM_WINDOW).expect("a side") + 5;
    for (a, b) in [(0_u8, 255_u8), (100, 120), (30, 30), (255, 254)] {
        let first = Raster::filled(side, side, [a; 3]).expect("a page");
        let second = Raster::filled(side, side, [b; 3]).expect("a page");
        let (a, b) = (f64::from(a), f64::from(b));
        let c1 = (0.01 * 255.0_f64).powi(2);
        let expected = (2.0 * a * b + c1) / (a * a + b * b + c1);
        let ssim = measures(compare(&first, &second))
            .ssim
            .expect("a page large enough");
        assert!((ssim - expected).abs() < 1e-9, "{ssim} against {expected}");
    }
}

/// Verifies: REQ-PDF-30. Technique: worked example.
/// Oracle: the strict measure's definition -- a channel off by the
/// tolerance is alike, one more is not.
#[test]
fn the_channel_tolerance_is_thirty_two() {
    let first = Raster::new(2, 1, vec![[100, 100, 100], WHITE]).expect("a page");
    let alike = Raster::new(2, 1, vec![[132, 68, 100], WHITE]).expect("a page");
    let unlike = Raster::new(2, 1, vec![[133, 100, 100], BLACK]).expect("a page");
    assert_eq!(
        measures(compare(&first, &alike)).strict.to_bits(),
        0.0_f64.to_bits()
    );
    assert_eq!(
        measures(compare(&first, &unlike)).strict.to_bits(),
        1.0_f64.to_bits()
    );
}

/// Verifies: REQ-PDF-30. Technique: worked example.
/// Oracle: the shift tolerance's definition -- a mark one page lacks is
/// counted from the page that has it, whichever is first.
#[test]
fn a_mark_one_drawing_lacks_counts_whichever_is_first() {
    let marked = dotted(10, 10, &[(5, 5)]);
    let blank = dotted(10, 10, &[]);
    let one = 1.0_f64 / 100.0;
    assert_eq!(
        measures(compare(&marked, &blank)).tolerant.to_bits(),
        one.to_bits()
    );
    assert_eq!(
        measures(compare(&blank, &marked)).tolerant.to_bits(),
        one.to_bits()
    );
}
