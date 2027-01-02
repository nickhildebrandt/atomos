// SPDX-License-Identifier: Apache-2.0

//! The colour spaces a page's colours are read in, and the rest of the
//! graphics state beside them: the CIE-based spaces converted by the
//! standard's formulas, `ICCBased` through its profile or its fallbacks,
//! the special spaces mapped into their bases and alternates, the default
//! spaces, the `Pattern` space's underlying space, the bounds on nesting,
//! the blend modes, the pen's caps and joins, the rendering intents, and
//! the findings past the most an interpretation keeps.
//!
//! The converted colours are checked against oracles written here from
//! ISO 32000-2 section 8.6.5, CIE 15 and IEC 61966-2-1, not against the
//! crate's own conversion.

mod common;

use std::fmt::Write as _;
use std::sync::Arc;

use atomos_budget::{Budget, Limits as BudgetLimits, Store};
use atomos_geometry::{Cap, Join};
use atomos_paint::list::colour::{Colour, ColourSpace, Mapping};
use atomos_paint::list::paint::Paint;
use atomos_paint::list::stroke::Stroke;
use atomos_paint::list::{Blend, Kind};
use atomos_pdf_interpret::Interpretation;
use atomos_pdf_interpret::finding::MOST_FINDINGS;
use atomos_pdf_syntax::content::MOST_OPERANDS;
use atomos_pdf_syntax::diagnostic::Code;

use common::{Pdf, interpreted, walk};

/// An RGB profile of the repository's (ROMM RGB, CC0 1.0): its primaries
/// wider than sRGB's, its white D50, its transfer a gamma of 1.8.
const PROPHOTO: &[u8] = include_bytes!("../../atomos-jpeg2000/data/profiles/ProPhoto-v2-micro.icc");

/// D65, the white of sRGB, as a file writes it.
const D65: &str = "[0.95047 1 1.08883]";

/// D50, the white of the ICC's connection space, as a file writes it.
const D50: &str = "[0.9642 1 0.8249]";

/// The matrix of sRGB's primaries into CIE XYZ (IEC 61966-2-1), as a
/// `CalRGB` space's `/Matrix` writes it: a `CalRGB` space of it, white D65
/// and gamma one, is linear sRGB.
const SRGB_PRIMARIES: &str = "[0.4124 0.2126 0.0193 0.3576 0.7152 0.1192 0.1805 0.0722 0.9505]";

/// The colours of the page's filled items, in the order drawn.
fn fill_colours(interpretation: &Interpretation) -> Vec<Colour> {
    walk(&interpretation.list.items)
        .into_iter()
        .filter_map(|(_, item)| match &item.kind {
            Kind::Fill {
                paint: Paint::Solid(colour),
                ..
            } => Some(colour.clone()),
            _ => None,
        })
        .collect()
}

/// The codes of an interpretation's findings, in their order.
fn finding_codes(interpretation: &Interpretation) -> Vec<Code> {
    interpretation
        .findings
        .kept()
        .iter()
        .map(|finding| finding.code)
        .collect()
}

/// A page filling a square after `colour` (`/S cs 0.5 sc`), its resources'
/// colour spaces `spaces`.
fn spaced(colour: &str, spaces: &str) -> Pdf {
    Pdf::page(
        format!("{colour} 0 0 1 1 re f").as_bytes(),
        &format!("/Resources << /ColorSpace << {spaces} >> >>"),
    )
}

/// The one colour `pdf`'s page fills with, and its findings' codes.
fn colour_of(pdf: &Pdf) -> (Colour, Vec<Code>) {
    let interpretation = interpreted(pdf);
    let colours = fill_colours(&interpretation);
    let [colour] = colours.as_slice() else {
        panic!("one fill, not {}", colours.len());
    };
    (colour.clone(), finding_codes(&interpretation))
}

/// The colour of a square filled after `colour` in the space `/S` that
/// `space` describes, and the findings' codes.
fn filled(space: &str, colour: &str) -> (Colour, Vec<Code>) {
    colour_of(&spaced(&format!("/S cs {colour}"), &format!("/S {space}")))
}

/// A colour in sRGB, its red, green and blue.
fn srgb(colour: &Colour) -> [f32; 3] {
    let store = Store::new(&Budget::new(BudgetLimits::UNLIMITED));
    let [red, green, blue, _] = colour.srgb(&store).expect("an unlimited budget converts");
    [red, green, blue]
}

/// The mapping of a colour's space.
fn mapping(colour: &Colour) -> Arc<dyn Mapping> {
    match &colour.space {
        ColourSpace::Mapped(mapping) => Arc::clone(mapping),
        other => panic!("a mapped space, not {other:?}"),
    }
}

/// What a colour of a mapped space maps to.
fn mapped(colour: &Colour) -> Colour {
    mapping(colour).mapped(&colour.components)
}

/// A space in a word.
fn named(space: &ColourSpace) -> &'static str {
    match space {
        ColourSpace::Grey => "grey",
        ColourSpace::Rgb => "rgb",
        ColourSpace::Cmyk => "cmyk",
        ColourSpace::Icc(_) => "icc",
        ColourSpace::Mapped(_) => "mapped",
    }
}

/// Asserts `got` is `wanted`, each within `tolerance`.
fn assert_close(got: &[f32], wanted: &[f64], tolerance: f64, what: &str) {
    assert_eq!(
        got.len(),
        wanted.len(),
        "{what}: {got:?} against {wanted:?}"
    );
    for (value, expected) in got.iter().zip(wanted) {
        assert!(
            (f64::from(*value) - expected).abs() <= tolerance,
            "{what}: {got:?} against {wanted:?}"
        );
    }
}

/// Asserts every component is a number from nought to one.
fn assert_drawable(got: &[f32], what: &str) {
    assert!(
        got.iter().all(|value| (0.0..=1.0).contains(value)),
        "{what}: {got:?}"
    );
}

/// sRGB's transfer (IEC 61966-2-1, section 5.2): a linear component,
/// held to nought and one, encoded.
fn encoded(linear: f64) -> f64 {
    let linear = linear.clamp(0.0, 1.0);
    if linear <= 0.003_130_8 {
        12.92 * linear
    } else {
        1.055 * linear.powf(1.0 / 2.4) - 0.055
    }
}

/// CIE XYZ relative to D65 in sRGB, by IEC 61966-2-1's matrix as the
/// standard prints it, to four places.
fn xyz_in_srgb([x, y, z]: [f64; 3]) -> [f64; 3] {
    [
        3.2406 * x - 1.5372 * y - 0.4986 * z,
        -0.9689 * x + 1.8758 * y + 0.0415 * z,
        0.0557 * x - 0.2040 * y + 1.0570 * z,
    ]
    .map(encoded)
}

/// CIE 1976 L*a*b* into CIE XYZ relative to `white` (CIE 15, by its
/// constants epsilon and kappa rather than the cube root's threshold).
fn lab_in_xyz([lightness, a, b]: [f64; 3], white: [f64; 3]) -> [f64; 3] {
    let epsilon = 216.0 / 24_389.0;
    let kappa = 24_389.0 / 27.0;
    let fy = (lightness + 16.0) / 116.0;
    let fx = fy + a / 500.0;
    let fz = fy - b / 200.0;
    let cubed = |f: f64| {
        if f.powi(3) > epsilon {
            f.powi(3)
        } else {
            (116.0 * f - 16.0) / kappa
        }
    };
    let yr = if lightness > kappa * epsilon {
        fy.powi(3)
    } else {
        lightness / kappa
    };
    [cubed(fx) * white[0], yr * white[1], cubed(fz) * white[2]]
}

/// Grey at `luminance` in sRGB: the three components alike.
fn grey(luminance: f64) -> [f64; 3] {
    [encoded(luminance); 3]
}

/// A real past what an `f64` holds, as a file writes it (no exponent form,
/// section 7.3.3): read as infinity.
fn infinite() -> String {
    format!("1{}", "0".repeat(400))
}

/// `1e308`, as a file writes it.
fn largest_real() -> String {
    format!("1{}", "0".repeat(308))
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (white D65
/// and D50; a gamma given, a gamma not positive, no dictionary). Oracle:
/// specification (ISO 32000-2 section 8.6.5.2: `CalGray`'s `A` to the
/// power of `Gamma` is its luminance relative to its white; a neutral
/// stays neutral under chromatic adaptation, so the colour is sRGB's grey
/// of that luminance, IEC 61966-2-1).
#[test]
fn cal_grey_is_the_grey_of_its_luminance() {
    for (dictionary, value, luminance) in [
        (
            format!("<< /WhitePoint {D65} /Gamma 2.2 >>"),
            0.5,
            0.5_f64.powf(2.2),
        ),
        (
            format!("<< /WhitePoint {D50} /Gamma 1.8 >>"),
            0.7,
            0.7_f64.powf(1.8),
        ),
        (format!("<< /WhitePoint {D50} /Gamma -2 >>"), 0.4, 0.4),
        (format!("<< /WhitePoint {D50} /Gamma 0 >>"), 0.6, 0.6),
        (String::new(), 0.3, 0.3),
    ] {
        let (colour, found) = filled(&format!("[/CalGray {dictionary}]"), &format!("{value} sc"));
        assert_eq!(found, [], "{dictionary}");
        assert_close(&colour.components, &[value], 1e-6, &dictionary);
        assert_close(&srgb(&colour), &grey(luminance), 3e-3, &dictionary);
    }
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (gammas
/// given, a gamma not positive; the matrix of sRGB's primaries, the
/// identity, a matrix of an entry no real holds). Oracle: specification
/// (section 8.6.5.3: each component to the power of its gamma, mixed into
/// XYZ by the matrix; the defaults one and the identity; IEC 61966-2-1:
/// XYZ relative to D65 into sRGB).
#[test]
fn cal_rgb_is_its_components_through_their_gammas_and_its_matrix() {
    let infinite = infinite();
    for (dictionary, components, wanted) in [
        (
            format!("<< /WhitePoint {D65} /Gamma [2.2 1 1.8] /Matrix {SRGB_PRIMARIES} >>"),
            [0.6, 0.5, 0.8],
            [
                encoded(0.6_f64.powf(2.2)),
                encoded(0.5),
                encoded(0.8_f64.powf(1.8)),
            ],
        ),
        (
            format!("<< /WhitePoint {D65} /Gamma [1 -1 1] /Matrix {SRGB_PRIMARIES} >>"),
            [0.2, 0.5, 0.8],
            [encoded(0.2), encoded(0.5), encoded(0.8)],
        ),
        (
            format!("<< /WhitePoint {D65} >>"),
            [0.3, 0.4, 0.5],
            xyz_in_srgb([0.3, 0.4, 0.5]),
        ),
        (
            format!("<< /WhitePoint {D65} /Matrix [{infinite} 0 0 0 1 0 0 0 1] >>"),
            [0.3, 0.4, 0.5],
            xyz_in_srgb([0.3, 0.4, 0.5]),
        ),
    ] {
        let [r, g, b] = components;
        let (colour, found) = filled(
            &format!("[/CalRGB {dictionary}]"),
            &format!("{r} {g} {b} sc"),
        );
        assert_eq!(found, []);
        let what = &dictionary[..dictionary.len().min(60)];
        assert_close(&srgb(&colour), &wanted, 4e-3, what);
    }
    // No dictionary: the identity in D65.
    let (colour, _) = filled("[/CalRGB]", "0.3 0.4 0.5 sc");
    assert_close(&srgb(&colour), &xyz_in_srgb([0.3, 0.4, 0.5]), 4e-3, "none");
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a white of
/// D50, a white whose `Y` is not one). Oracle: specification (section
/// 8.6.5.3: XYZ relative to the space's white; section 8.6.5.2: a white
/// point's `Y` is one, so one that is not is read as D65, sRGB's own, the
/// crate's documented choice; the Bradford adaptation carries a white
/// onto D65, so D50 itself is sRGB's white and a fifth of it the grey of
/// luminance a fifth).
#[test]
fn a_cal_rgb_white_is_carried_onto_srgbs_white() {
    let identity = |white: &str| format!("[/CalRGB << /WhitePoint {white} >>]");
    let (white, _) = filled(&identity(D50), "0.9642 1 0.8249 sc");
    assert_close(&srgb(&white), &[1.0; 3], 3e-3, "D50's white");
    let (fifth, _) = filled(&identity(D50), "0.19284 0.2 0.16498 sc");
    assert_close(&srgb(&fifth), &grey(0.2), 3e-3, "a fifth of D50");
    // Not adapted: D50's XYZ taken as D65's, a yellowish white.
    let (broken, _) = filled(&identity("[0.9642 2 0.8249]"), "0.19284 0.2 0.16498 sc");
    assert_close(
        &srgb(&broken),
        &xyz_in_srgb([0.19284, 0.2, 0.16498]),
        3e-3,
        "a white of Y two",
    );
}

/// Verifies: REQ-PDF-90. Technique: boundary value analysis (XYZ past
/// what a real holds, from a matrix of `1e308` entries; a white point of
/// infinite `X` and `Z`). Oracle: specification (section 8.6.5: a colour
/// is drawn in the device's gamut, each component from nought to one; a
/// conversion that has no number gives none to the list; section 8.6.5.2:
/// the white point's `X` and `Z` positive, a broken one read as D65).
#[test]
fn a_cal_colour_past_any_real_is_still_a_colour() {
    let huge = largest_real();
    let (overflowing, found) = filled(
        &format!("[/CalRGB << /Matrix [{huge} 0 0 {huge} 0 0 0 0 1] >>]"),
        "1 1 0 sc",
    );
    assert_eq!(found, []);
    let converted = srgb(&overflowing);
    assert_drawable(&converted, "XYZ past a real");
    let infinite = infinite();
    let (unbounded, _) = filled(
        &format!("[/CalGray << /WhitePoint [{infinite} 1 {infinite}] >>]"),
        "0.5 sc",
    );
    // An infinite white is broken, read as D65: the colour not adapted,
    // as `CalGray << >>` is.
    let (plain, _) = filled("[/CalGray << >>]", "0.5 sc");
    assert_close(
        &srgb(&unbounded),
        &srgb(&plain).map(f64::from),
        1e-6,
        "an infinite white",
    );
    assert!(srgb(&plain)[0] > 0.1, "{:?}", srgb(&plain));
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (colours of
/// the mapping given no component and a component that is no number).
/// Oracle: specification (`atomos-paint`'s `Mapping`: a component missing
/// is nought; section 8.6.5: the CIE spaces' components from nought to
/// one, so that nought is black).
#[test]
fn a_cie_colour_without_its_components_is_black() {
    for space in [
        "[/CalGray]",
        "[/CalRGB]",
        &format!("[/Lab << /WhitePoint {D65} /Range [0 100 0 100] >>]"),
    ] {
        let (colour, _) = filled(space, "");
        let mapping = mapping(&colour);
        for components in [&[][..], &[f32::NAN, f32::NAN, f32::NAN]] {
            let black = mapping.mapped(components);
            assert_eq!(named(&black.space), "rgb", "{space}");
            assert_close(&black.components, &[0.0; 3], 1e-6, space);
        }
    }
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (chromatic
/// colours, a lightness below the cube root's threshold, a `b*` beyond
/// it) and boundary value analysis (`L*` one hundred under D50). Oracle:
/// specification (section 8.6.5.4: CIE 1976 L*a*b* relative to the white;
/// CIE 15's inverse with epsilon and kappa; IEC 61966-2-1).
#[test]
fn lab_is_cie_1976_relative_to_its_white() {
    let white = [0.950_47, 1.0, 1.088_83];
    for lab in [
        [50.0, 20.0, -30.0],
        [75.0, -40.0, 10.0],
        [5.0, 0.0, 0.0],
        [20.0, 0.0, 80.0],
    ] {
        let [l, a, b] = lab;
        let (colour, found) = filled(
            &format!("[/Lab << /WhitePoint {D65} >>]"),
            &format!("{l} {a} {b} sc"),
        );
        assert_eq!(found, []);
        let wanted = xyz_in_srgb(lab_in_xyz(lab, white));
        assert_close(&srgb(&colour), &wanted, 3e-3, &format!("{lab:?}"));
    }
    let (d50, _) = filled(&format!("[/Lab << /WhitePoint {D50} >>]"), "100 0 0 sc");
    assert_close(&srgb(&d50), &[1.0; 3], 3e-3, "D50's white");
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a range
/// given, a range whose ends do not rise, components missing) and
/// boundary value analysis (a range whose span no `f32` holds). Oracle:
/// specification (section 8.6.5.4: `L*` 0 to 100, `a*` and `b*` over
/// `/Range`, default -100 to 100; section 8.6.8: `cs` sets `L*`, `a*` and
/// `b*` nought, clipped to the range; the crate's rule: components held
/// from nought to one over their ranges).
#[test]
fn a_lab_colour_is_held_over_its_ranges() {
    let ranged = format!("[/Lab << /WhitePoint {D65} /Range [-50 50 0 100] >>]");
    let (given, _) = filled(&ranged, "50 -50 100 sc");
    assert_close(&given.components, &[0.5, 0.0, 1.0], 1e-6, "given");
    let (initial, _) = filled(&ranged, "");
    assert_close(&initial.components, &[0.0, 0.5, 0.0], 1e-6, "initial");
    // A missing component is the initial colour's.
    let (partial, _) = filled(&ranged, "25 sc");
    assert_close(&partial.components, &[0.25, 0.5, 0.0], 1e-6, "partial");
    let falling = format!("[/Lab << /WhitePoint {D65} /Range [10 -10 0 100] >>]");
    let (default, _) = filled(&falling, "50 50 50 sc");
    assert_close(&default.components, &[0.5, 0.75, 0.75], 1e-6, "default");
    // The range's span overflows an f32: the component is still a number.
    let wide = "300000000000000000000000000000000000000";
    let (overflowing, found) = filled(
        &format!("[/Lab << /Range [-{wide} {wide} -100 100] >>]"),
        &format!("50 {wide} 0 sc"),
    );
    assert_eq!(found, []);
    // `a*` 3e38 over -3e38 to 3e38: its place is one, as the span is
    // reckoned where it does not overflow.
    assert_close(
        &overflowing.components,
        &[0.5, 1.0, 0.5],
        1e-6,
        "a span past an f32",
    );
    // A value past any real within a range past any real: its place is
    // the range's top.
    let infinite = infinite();
    let (unbounded, found) = filled(
        &format!("[/Lab << /Range [0 {infinite} -100 100] >>]"),
        &format!("50 {infinite} 0 sc"),
    );
    assert_eq!(found, []);
    assert_close(
        &unbounded.components,
        &[0.5, 1.0, 0.5],
        1e-6,
        "a place past any real",
    );
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a profile
/// that reads with and without `/N`; `/N` against the profile; a profile
/// that does not read, with an alternate that fits, one that does not, and
/// none; data that does not decode; no stream) and boundary value
/// analysis (`/N` 1, 2, 3, 4). Oracle: specification (section 8.6.5.5:
/// the profile where it can be used, else `/Alternate`, else the device
/// space of `/N` components; Table 65: `/N` 1, 3 or 4).
#[test]
fn an_icc_space_is_its_profile_or_its_alternate_or_its_device_space() {
    let broken: &[u8] = b"no profile";
    let cases: [(&str, &[u8], &str, &[Code]); 11] = [
        ("/N 3", PROPHOTO, "icc", &[]),
        ("", PROPHOTO, "icc", &[]),
        ("/N 1", PROPHOTO, "grey", &[]),
        ("/N 4 /Alternate /DeviceCMYK", PROPHOTO, "cmyk", &[]),
        ("/N 3 /Alternate [/CalRGB << >>]", broken, "mapped", &[]),
        ("/N 3 /Alternate /DeviceGray", broken, "rgb", &[]),
        ("/N 4", broken, "cmyk", &[]),
        ("/N 1", broken, "grey", &[]),
        ("/N 2", broken, "grey", &[Code::ColourSpaceUnreadable]),
        ("", broken, "grey", &[Code::ColourSpaceUnreadable]),
        ("/N 3 /Filter /FlateDecode", PROPHOTO, "rgb", &[]),
    ];
    for (dictionary, data, space, wanted) in cases {
        let mut pdf = spaced("/S cs", "/S [/ICCBased 5 0 R]");
        pdf.stream(dictionary, data);
        let (colour, found) = colour_of(&pdf);
        assert_eq!(named(&colour.space), space, "{dictionary}");
        assert_eq!(found, wanted, "{dictionary}");
    }
    let (colour, found) = filled("[/ICCBased /DeviceRGB]", "");
    assert_eq!(named(&colour.space), "grey");
    assert_eq!(found, [Code::ColourSpaceUnreadable]);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (black,
/// white, a mid grey of ROMM RGB). Oracle: specification (section
/// 8.6.5.5: the colour through its profile; ROMM RGB, ISO 22028-2: white
/// D50 and a transfer of gamma 1.8, so that its neutrals are sRGB's
/// neutrals of luminance the component to the 1.8; section 8.6.8: `cs`
/// sets a three-component space to black).
#[test]
fn an_icc_colour_is_converted_by_its_profile() {
    let mut pdf = Pdf::page(
        b"/S cs 0 0 1 1 re f /S cs 1 1 1 sc 0 0 1 1 re f /S cs 0.5 0.5 0.5 sc 0 0 1 1 re f",
        "/Resources << /ColorSpace << /S [/ICCBased 5 0 R] >> >>",
    );
    pdf.stream("/N 3", PROPHOTO);
    let interpretation = interpreted(&pdf);
    let colours = fill_colours(&interpretation);
    let [black, white, mid] = colours.as_slice() else {
        panic!("three fills, not {}", colours.len());
    };
    assert_eq!(black.components.as_ref(), [0.0; 3]);
    assert_close(&srgb(black), &[0.0; 3], 1e-2, "black");
    assert_close(&srgb(white), &[1.0; 3], 1e-2, "white");
    assert_close(&srgb(mid), &grey(0.5_f64.powf(1.8)), 1e-2, "mid grey");
}

/// Verifies: REQ-PDF-90, REQ-PDF-243. Technique: equivalence partitioning
/// (a space read once and named again; an `ICCBased` space whose
/// alternate is itself; a space of an object the file lacks). Oracle:
/// specification (section 8.6.5.5: an alternate is another space, so one
/// that is the space itself is no alternate and `/N` decides; the crate's
/// rule: a space is read once per object).
#[test]
fn a_space_defined_through_itself_ends_where_it_is_met_again() {
    let mut pdf = Pdf::page(
        b"/C cs 0.2 0.4 0.6 sc 0 0 1 1 re f /C cs 0.1 0.2 0.3 sc 0 0 1 1 re f",
        "/Resources << /ColorSpace << /C 5 0 R >> >>",
    );
    pdf.object(b"[/ICCBased 6 0 R]");
    pdf.stream("/N 3 /Alternate 5 0 R", b"no profile");
    let interpretation = interpreted(&pdf);
    assert_eq!(finding_codes(&interpretation), []);
    let colours = fill_colours(&interpretation);
    let read: Vec<(&str, Vec<f32>)> = colours
        .iter()
        .map(|colour| (named(&colour.space), colour.components.to_vec()))
        .collect();
    assert_eq!(
        read,
        [("rgb", vec![0.2, 0.4, 0.6]), ("rgb", vec![0.1, 0.2, 0.3])]
    );

    let (missing, found) = colour_of(&spaced("/C cs", "/C 99 0 R"));
    assert_eq!(named(&missing.space), "grey");
    assert_eq!(found, [Code::ColourSpaceUnreadable]);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a lookup
/// string, a lookup stream, a lookup too short, an index past `hival`, a
/// `hival` of nought, an index that is no number). Oracle: specification
/// (section 8.6.6.3: an index from nought to `hival` into a table of the
/// base's colours, each component a byte over the base's range; an index
/// is clipped to the range; the crate's rule: an entry the table lacks is
/// black).
#[test]
fn an_indexed_colour_is_its_entry_of_the_lookup_table() {
    let table = "<ff0000 00ff00 0000ff>";
    for (space, colour, index, entry) in [
        (
            format!("[/Indexed /DeviceRGB 2 {table}]"),
            "1 sc",
            0.5,
            [0.0, 1.0, 0.0],
        ),
        (
            format!("[/Indexed /RGB 2 {table}]"),
            "2 sc",
            1.0,
            [0.0, 0.0, 1.0],
        ),
        (
            format!("[/I /DeviceRGB 2 {table}]"),
            "7 sc",
            1.0,
            [0.0, 0.0, 1.0],
        ),
        (
            format!("[/Indexed /DeviceRGB 2 {table}]"),
            "",
            0.0,
            [1.0, 0.0, 0.0],
        ),
        (
            "[/Indexed /DeviceRGB 3 <ff0000 00ff00>]".to_owned(),
            "3 sc",
            1.0,
            [0.0; 3],
        ),
        (
            "[/Indexed /DeviceRGB 0 <ffff00>]".to_owned(),
            "0 sc",
            0.0,
            [1.0, 1.0, 0.0],
        ),
    ] {
        let (indexed, found) = filled(&space, colour);
        assert_eq!(found, [], "{space}");
        assert_close(&indexed.components, &[index], 1e-6, &space);
        let looked_up = mapped(&indexed);
        assert_eq!(named(&looked_up.space), "rgb", "{space}");
        assert_close(&looked_up.components, &entry, 1e-6, &space);
    }
    // The table as a stream.
    let mut pdf = spaced("/S cs 1 sc", "/S [/Indexed /DeviceGray 1 5 0 R]");
    pdf.stream("", &[0x00, 0x80]);
    let (streamed, _) = colour_of(&pdf);
    let looked_up = mapped(&streamed);
    assert_eq!(named(&looked_up.space), "grey");
    assert_close(&looked_up.components, &[128.0 / 255.0], 1e-6, "stream");
    // An index that is no number is the first entry.
    let entry = mapping(&streamed).mapped(&[f32::NAN]);
    assert_close(&entry.components, &[0.0], 1e-6, "no number");
}

/// Verifies: REQ-PDF-90, REQ-PDF-243. Technique: equivalence partitioning
/// (each part of an `Indexed` array missing or of the wrong kind). Oracle:
/// specification (section 8.6.6.3: base, `hival` and lookup required, the
/// base no `Pattern` space; section 8.6.8: a space that cannot be read is
/// said, and the crate draws in `DeviceGray`).
#[test]
fn an_indexed_space_that_cannot_be_read_is_said() {
    for space in [
        "[/Indexed /Pattern 1 <0000>]",
        "[/Indexed /DeviceRGB]",
        "[/Indexed /DeviceRGB 1]",
        "[/Indexed /DeviceRGB 1 5]",
        "[/Indexed /Nonsense 1 <0000>]",
    ] {
        let (colour, found) = filled(space, "0.5 sc");
        assert_eq!(found, [Code::ColourSpaceUnreadable], "{space}");
        assert_eq!(named(&colour.space), "grey", "{space}");
        assert_close(&colour.components, &[0.5], 1e-6, space);
    }
}

/// The exponential function from `c0` to `c1` of one input.
fn ramp(c0: &str, c1: &str) -> String {
    format!("<< /FunctionType 2 /Domain [0 1] /C0 [{c0}] /C1 [{c1}] /N 1 >>")
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a colourant
/// named, `All`, `None`; alternates `DeviceCMYK` and `Lab`; the initial
/// tint). Oracle: specification (section 8.6.6.4: the tint transform
/// carries the tint into the alternate; `None` marks nothing; section
/// 8.6.8: `cs` sets a tint of one; the crate's rule: the alternate's
/// components held over its ranges, `L*` over 0 to 100, `a*` and `b*` over
/// -100 to 100).
#[test]
fn a_separation_is_its_tint_carried_into_its_alternate() {
    let cmyk = ramp("0 0 0 0", "0.2 0.4 0.6 0.8");
    for (colourant, colour, tint, wanted) in [
        ("/Spot", "0.5 sc", 0.5, [0.1, 0.2, 0.3, 0.4]),
        ("/All", "", 1.0, [0.2, 0.4, 0.6, 0.8]),
    ] {
        let (separation, found) = filled(
            &format!("[/Separation {colourant} /DeviceCMYK {cmyk}]"),
            colour,
        );
        assert_eq!(found, []);
        assert_close(&separation.components, &[tint], 1e-6, colourant);
        let alternate = mapped(&separation);
        assert_eq!(named(&alternate.space), "cmyk");
        assert_close(&alternate.components, &wanted, 1e-6, colourant);
    }
    let lab = ramp("100 0 0", "50 -100 100");
    let (separation, _) = filled(&format!("[/Separation /Spot [/Lab << >>] {lab}]"), "1 sc");
    let alternate = mapped(&separation);
    assert_eq!(named(&alternate.space), "mapped");
    assert_close(&alternate.components, &[0.5, 0.0, 1.0], 1e-6, "Lab");

    let interpretation = interpreted(&spaced(
        "/S cs 0.5 sc",
        &format!("/S [/Separation /None /DeviceCMYK {cmyk}]"),
    ));
    assert_eq!(fill_colours(&interpretation).len(), 0, "None marks nothing");
    assert_eq!(finding_codes(&interpretation), []);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a transform
/// whose program fails; tints fewer and more than the space has; an
/// alternate of a range of nought). Oracle: specification (PostScript
/// Language Reference section 3.11: a program in error has no result, so
/// the alternate's components are nought; section 8.6.6.4: a tint per
/// colourant; the crate's rule: a component of a range of no span is
/// nought).
#[test]
fn a_tint_without_a_result_is_nought_in_its_alternate() {
    let mut pdf = spaced("/S cs 0.5 sc", "/S [/Separation /Spot /DeviceGray 5 0 R]");
    pdf.stream(
        "/FunctionType 4 /Domain [0 1] /Range [0 1]",
        b"{ pop pop 1 }",
    );
    let (failing, found) = colour_of(&pdf);
    assert_eq!(found, []);
    let alternate = mapped(&failing);
    assert_eq!(named(&alternate.space), "grey");
    assert_close(&alternate.components, &[0.0], 1e-6, "failing");

    let (separation, _) = filled(
        &format!(
            "[/Separation /Spot /DeviceCMYK {}]",
            ramp("0 0 0 0", "0.2 0.4 0.6 0.8")
        ),
        "",
    );
    let mapping = mapping(&separation);
    assert_close(&mapping.mapped(&[]).components, &[0.0; 4], 1e-6, "no tint");
    assert_close(
        &mapping.mapped(&[0.5, 0.9]).components,
        &[0.1, 0.2, 0.3, 0.4],
        1e-6,
        "a tint more",
    );

    let (flat, _) = filled(
        &format!(
            "[/Separation /Spot [/Indexed /DeviceRGB 0 <ff0000>] {}]",
            ramp("0", "1")
        ),
        "1 sc",
    );
    let alternate = mapped(&flat);
    assert_close(&alternate.components, &[0.0], 1e-6, "a range of nought");
}

/// A Type 4 function of `inputs` inputs, each nought to one, and
/// `outputs` outputs running `program`, added to `pdf`; its number.
fn calculator(pdf: &mut Pdf, inputs: usize, outputs: usize, program: &str) -> u32 {
    let domain = "0 1 ".repeat(inputs);
    let range = "0 1 ".repeat(outputs);
    pdf.stream(
        &format!("/FunctionType 4 /Domain [{domain}] /Range [{range}]"),
        program.as_bytes(),
    )
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (two
/// colourants; `NChannel` attributes; the initial tints; colourants all
/// `None`, one `None` among others). Oracle: specification (section
/// 8.6.6.5: the tints carried by the tint transform into the alternate,
/// which every reader may draw; colourants all `None` mark nothing).
#[test]
fn a_device_n_colour_is_its_tints_carried_into_its_alternate() {
    let attributes = "<< /Subtype /NChannel /Colorants << /Cyan /DeviceGray >> >>";
    for (names, colour, tints, wanted) in [
        (
            "/Cyan /Magenta",
            "0.3 0.6 sc",
            [0.3, 0.6],
            [0.3, 0.6, 0.0, 0.0],
        ),
        ("/Cyan /Magenta", "", [1.0, 1.0], [1.0, 1.0, 0.0, 0.0]),
        (
            "/None /Magenta",
            "0.2 0.4 sc",
            [0.2, 0.4],
            [0.2, 0.4, 0.0, 0.0],
        ),
    ] {
        let mut pdf = spaced(
            &format!("/S cs {colour}"),
            &format!("/S [/DeviceN [{names}] /DeviceCMYK 5 0 R {attributes}]"),
        );
        calculator(&mut pdf, 2, 4, "{ 0 0 }");
        let (device_n, found) = colour_of(&pdf);
        assert_eq!(found, [], "{names} {colour}");
        assert_close(&device_n.components, &tints, 1e-6, names);
        let alternate = mapped(&device_n);
        assert_eq!(named(&alternate.space), "cmyk");
        assert_close(&alternate.components, &wanted, 1e-6, names);
    }
    let mut pdf = spaced(
        "/S cs 0.3 0.6 sc",
        "/S [/DeviceN [/None /None] /DeviceCMYK 5 0 R]",
    );
    calculator(&mut pdf, 2, 4, "{ 0 0 }");
    let interpretation = interpreted(&pdf);
    assert_eq!(fill_colours(&interpretation).len(), 0, "None marks nothing");
    assert_eq!(finding_codes(&interpretation), []);
}

/// Verifies: REQ-PDF-90, REQ-PDF-243. Technique: boundary value analysis
/// (colourants as many as an operator may set and one more). Oracle:
/// specification (the crate's bound: a colour of a `DeviceN` space is set
/// by `scn`, whose operands are at most `MOST_OPERANDS`, a pattern's name
/// among them; a space past it is said and drawn in `DeviceGray`).
#[test]
fn a_device_n_space_has_at_most_one_colourant_fewer_than_an_operator_has_operands() {
    let most = MOST_OPERANDS - 1;
    for (count, readable) in [(most, true), (most + 1, false)] {
        let mut names = String::new();
        for index in 0..count {
            let _ = write!(names, "/C{index} ");
        }
        let mut pdf = spaced(
            "/S cs",
            &format!("/S [/DeviceN [{names}] /DeviceGray 5 0 R]"),
        );
        let program = format!("{{ {}}}", "pop ".repeat(count - 1));
        calculator(&mut pdf, most, 1, &program);
        let (colour, found) = colour_of(&pdf);
        if readable {
            assert_eq!(found, []);
            assert_eq!(colour.components.len(), most);
            assert_close(&mapped(&colour).components, &[1.0], 1e-6, "at the bound");
        } else {
            assert_eq!(found, [Code::ColourSpaceUnreadable]);
            assert_eq!(named(&colour.space), "grey");
        }
    }
}

/// Verifies: REQ-PDF-90, REQ-PDF-243. Technique: equivalence partitioning
/// (each part of a `Separation` or `DeviceN` array missing or wrong: the
/// colourant, the names, an empty list of names, the alternate a `Pattern`
/// space, the transform missing or of outputs other than the alternate's
/// components, of inputs other than the colourants). Oracle: specification
/// (sections 8.6.6.4 and 8.6.6.5; section 7.10.1: a function's inputs and
/// outputs as the space needs them).
#[test]
fn a_special_space_that_cannot_be_read_is_said() {
    let grey = ramp("0", "1");
    let rgb = ramp("0 0 0", "1 1 1");
    for space in [
        format!("[/Separation 1 /DeviceGray {grey}]"),
        format!("[/Separation /Spot /Pattern {grey}]"),
        "[/Separation /Spot /DeviceGray]".to_owned(),
        "[/Separation /Spot /DeviceGray 5]".to_owned(),
        format!("[/Separation /Spot /DeviceCMYK {rgb}]"),
        format!("[/DeviceN /Cyan /DeviceGray {grey}]"),
        format!("[/DeviceN [] /DeviceGray {grey}]"),
        format!("[/DeviceN [/Cyan /Magenta] /DeviceGray {grey}]"),
        format!("[/DeviceN [/Cyan] [/Separation /Spot /DeviceGray] {grey}]"),
    ] {
        let (colour, found) = filled(&space, "");
        assert_eq!(found, [Code::ColourSpaceUnreadable], "{space}");
        assert_eq!(named(&colour.space), "grey", "{space}");
    }
}

/// `levels` `Indexed` spaces, each over the next, the last over
/// `DeviceRGB`.
fn indexed_chain(levels: usize) -> String {
    let mut space = "[/Indexed /DeviceRGB 0 <ff0000>]".to_owned();
    for _ in 1..levels {
        space = format!("[/Indexed {space} 0 <00>]");
    }
    space
}

/// Verifies: REQ-PDF-90, REQ-PDF-243. Technique: boundary value analysis
/// (spaces nested `NESTING` deep, eight, the last a device space, and one
/// deeper). Oracle: specification (the crate's bound: a space defined
/// through more than eight spaces is no space, said and drawn in
/// `DeviceGray`).
#[test]
fn a_space_nested_past_eight_is_no_space() {
    let (deepest, found) = filled(&indexed_chain(7), "");
    assert_eq!(found, []);
    assert_eq!(named(&deepest.space), "mapped");
    let (past, found) = filled(&indexed_chain(8), "");
    assert_eq!(found, [Code::ColourSpaceUnreadable]);
    assert_eq!(named(&past.space), "grey");
}

/// Verifies: REQ-PDF-90, REQ-PDF-243. Technique: equivalence partitioning
/// (a device space by its name and its abbreviation, in an array, through
/// the resources; a family no space has; an array of no family; an object
/// of no space; a name the resources lack; resources without spaces).
/// Oracle: specification (section 8.6.3, Table 61: the device spaces'
/// names; section 8.9.7, Table 91: the abbreviations; section 8.6.8: a
/// space that cannot be read is said and the crate draws in
/// `DeviceGray`).
#[test]
fn a_space_is_read_by_its_name_or_said() {
    for (content, spaces, space, wanted) in [
        ("/RGB cs", "", "rgb", &[][..]),
        ("/G cs", "", "grey", &[]),
        ("/CMYK cs", "", "cmyk", &[]),
        ("/S cs", "/S [/DeviceRGB]", "rgb", &[]),
        ("/S cs", "/S /DeviceCMYK", "cmyk", &[]),
        (
            "/S cs",
            "/S [/Unknown]",
            "grey",
            &[Code::ColourSpaceUnreadable],
        ),
        (
            "/S cs",
            "/S /Unknown",
            "grey",
            &[Code::ColourSpaceUnreadable],
        ),
        ("/S cs", "/S [1]", "grey", &[Code::ColourSpaceUnreadable]),
        ("/S cs", "/S 1", "grey", &[Code::ColourSpaceUnreadable]),
        (
            "/T cs",
            "/S /DeviceRGB",
            "grey",
            &[Code::ColourSpaceUnreadable],
        ),
    ] {
        let (colour, found) = colour_of(&spaced(content, spaces));
        assert_eq!(named(&colour.space), space, "{content} {spaces}");
        assert_eq!(found, wanted, "{content} {spaces}");
    }
    let (colour, found) = colour_of(&Pdf::page(b"/S cs 0 0 1 1 re f", ""));
    assert_eq!(named(&colour.space), "grey");
    assert_eq!(found, [Code::ColourSpaceUnreadable]);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a default
/// space of each device space; defaults of other components, a `Pattern`
/// space, an object the file lacks). Oracle: specification (section
/// 8.6.5.6: `DefaultGray`, `DefaultRGB` and `DefaultCMYK` stand for the
/// device space they name where it is selected -- by `cs`, by `g`, `rg` and
/// `k`, by a resource naming it -- and must have its components; a `CalRGB` space of sRGB's primaries and white is sRGB of a
/// linear transfer).
#[test]
fn a_default_space_stands_for_its_device_space() {
    let srgb_linear = format!("[/CalRGB << /WhitePoint {D65} /Matrix {SRGB_PRIMARIES} >>]");
    let (standing, found) = colour_of(&spaced(
        "/DeviceRGB cs 0.2 0.5 0.8 sc",
        &format!("/DefaultRGB {srgb_linear}"),
    ));
    assert_eq!(found, []);
    assert_eq!(named(&standing.space), "mapped");
    assert_close(
        &srgb(&standing),
        &[encoded(0.2), encoded(0.5), encoded(0.8)],
        4e-3,
        "DefaultRGB",
    );
    for (content, defaults, space) in [
        ("/DeviceGray cs", "/DefaultGray [/CalGray << >>]", "mapped"),
        (
            "/DeviceCMYK cs",
            "/DefaultCMYK [/DeviceN [/C /M /Y /K] /DeviceCMYK 5 0 R]",
            "mapped",
        ),
        ("/DeviceCMYK cs", "/DefaultCMYK /DeviceRGB", "cmyk"),
        ("/DeviceRGB cs", "/DefaultRGB [/Pattern /DeviceRGB]", "rgb"),
        ("/DeviceGray cs", "/DefaultGray /Pattern", "grey"),
        ("/DeviceGray cs", "/DefaultGray 99 0 R", "grey"),
    ] {
        let mut pdf = spaced(content, defaults);
        calculator(&mut pdf, 4, 4, "{ 0 add }");
        let (colour, found) = colour_of(&pdf);
        assert_eq!(found, [], "{defaults}");
        assert_eq!(named(&colour.space), space, "{defaults}");
    }
    // `g`, `rg` and `k` select their device space as `cs` does, and so
    // does a resource naming a device space; a base space is not replaced.
    for (content, defaults, space) in [
        (
            "0.2 0.5 0.8 rg",
            format!("/DefaultRGB {srgb_linear}"),
            "mapped",
        ),
        (
            "0.5 g",
            "/DefaultGray [/CalGray << >>]".to_owned(),
            "mapped",
        ),
        (
            "/X cs 0.2 0.5 0.8 sc",
            format!("/X /DeviceRGB /DefaultRGB {srgb_linear}"),
            "mapped",
        ),
        (
            "/X cs 0.2 0.5 0.8 sc",
            format!("/X [/DeviceRGB] /DefaultRGB {srgb_linear}"),
            "mapped",
        ),
        ("0.5 g", String::new(), "grey"),
    ] {
        let (colour, found) = colour_of(&spaced(content, &defaults));
        assert_eq!(found, [], "{content}");
        assert_eq!(named(&colour.space), space, "{content}");
    }
    let (indexed, found) = colour_of(&spaced(
        "/X cs 0 sc",
        &format!("/X [/Indexed /DeviceRGB 0 <FF0000>] /DefaultRGB {srgb_linear}"),
    ));
    assert_eq!(found, []);
    assert_eq!(named(&mapped(&indexed).space), "rgb");
}

/// A page filling a square with the pattern `/P` after `colour`, its
/// resources' spaces `spaces`, the pattern an uncoloured tiling pattern
/// where `uncoloured`, else a coloured one.
fn pattern_page(colour: &str, spaces: &str, uncoloured: bool) -> Pdf {
    let mut pdf = spaced(&format!("{colour} /P scn"), spaces);
    let number = pdf.stream(
        &format!(
            "/PatternType 1 /PaintType {} /TilingType 1 /BBox [0 0 10 10] \
             /XStep 10 /YStep 10 /Resources << >>",
            if uncoloured { 2 } else { 1 }
        ),
        b"0 0 5 5 re f",
    );
    pdf.page =
        format!("/Resources << /Pattern << /P {number} 0 R >> /ColorSpace << {spaces} >> >>");
    pdf
}

/// Verifies: REQ-PDF-90, REQ-PDF-243. Technique: equivalence partitioning
/// (a `Pattern` space with an underlying space, without one, with a
/// `Pattern` space beneath, a space of the resources named `Pattern`).
/// Oracle: specification (section 8.6.6.2: an uncoloured pattern needs
/// the underlying space, which is no `Pattern` space; section 8.7.3.3: the
/// pattern painted in the colour given in it).
#[test]
fn a_pattern_space_carries_its_underlying_space() {
    for (spaces, painted, wanted) in [
        ("/S [/Pattern /DeviceRGB]", true, &[][..]),
        ("/S [/Pattern]", false, &[Code::PatternUnreadable]),
        ("/S [/Pattern /Pattern]", false, &[Code::PatternUnreadable]),
        (
            "/S [/Pattern [/Pattern /DeviceRGB]]",
            false,
            &[Code::PatternUnreadable],
        ),
    ] {
        let interpretation = interpreted(&pattern_page("/S cs 0 0 1", spaces, true));
        assert_eq!(finding_codes(&interpretation), wanted, "{spaces}");
        let patterns = walk(&interpretation.list.items)
            .into_iter()
            .filter(|(_, item)| {
                matches!(
                    &item.kind,
                    Kind::Fill {
                        paint: Paint::Pattern(_),
                        ..
                    }
                )
            })
            .count();
        assert_eq!(patterns, usize::from(painted), "{spaces}");
    }
    // The `Pattern` space by its name, and through the resources.
    for colour in ["/S cs", "/Pattern cs"] {
        let interpretation = interpreted(&pattern_page(colour, "/S /Pattern", false));
        assert_eq!(finding_codes(&interpretation), [], "{colour}");
        let patterns = walk(&interpretation.list.items)
            .into_iter()
            .filter(|(_, item)| {
                matches!(
                    &item.kind,
                    Kind::Fill {
                        paint: Paint::Pattern(_),
                        ..
                    }
                )
            })
            .count();
        assert_eq!(patterns, 1, "{colour}");
    }
}

/// The space of the transparency group of a form whose group's `/CS` is
/// `space`, drawn with the page's spaces `/C`, a `CalRGB` space: in a word,
/// or none.
fn group_space(space: &str) -> Option<&'static str> {
    let mut pdf = Pdf::page(b"/F Do", "");
    let form = pdf.stream(
        &format!(
            "/Type /XObject /Subtype /Form /BBox [0 0 10 10] \
             /Group << /S /Transparency /CS {space} >>"
        ),
        b"0 0 5 5 re f",
    );
    pdf.page =
        format!("/Resources << /XObject << /F {form} 0 R >> /ColorSpace << /C [/CalRGB] >> >>");
    let interpretation = interpreted(&pdf);
    let groups: Vec<Option<&'static str>> = walk(&interpretation.list.items)
        .into_iter()
        .filter_map(|(_, item)| match &item.kind {
            Kind::Group(group) => Some(group.space.as_ref().map(named)),
            _ => None,
        })
        .collect();
    let [read] = groups.as_slice() else {
        panic!("the form's one group, not {}", groups.len());
    };
    *read
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a group's
/// space by a device name, by an array, by a name of the resources; the
/// `Pattern` space, alone and with an underlying space; a name of no
/// space). Oracle: specification (section 11.6.6, Table 145: a group's
/// `/CS` is a colour space, neither a `Pattern` space nor one the reader
/// cannot read, which leaves the group's space to its parent's).
#[test]
fn a_transparency_groups_space_is_read_as_any_space() {
    for (space, wanted) in [
        ("/DeviceRGB", Some("rgb")),
        ("[/CalRGB]", Some("mapped")),
        ("/C", Some("mapped")),
        ("/Pattern", None),
        ("[/Pattern /DeviceRGB]", None),
        ("/Unknown", None),
    ] {
        assert_eq!(group_space(space), wanted, "{space}");
    }
}

/// The colour box of a JP2 file: its profile, where the method is 2, a
/// profile of its own (ISO/IEC 15444-1 section I.5.3.3).
fn embedded_profile(file: &[u8]) -> &[u8] {
    let place = file
        .windows(4)
        .position(|window| window == b"colr")
        .expect("a colour box");
    let length: [u8; 4] = file[place - 4..place]
        .try_into()
        .expect("four bytes of length");
    let end = place - 4 + usize::try_from(u32::from_be_bytes(length)).expect("a box's length");
    assert_eq!(file[place + 4], 2, "a profile of its own");
    &file[place + 7..end]
}

/// The raster of the page's one image decoded at its stored size, and
/// the codes of the interpretation's and the decode's findings.
fn decoded_raster(pdf: &Pdf) -> (atomos_raster::Raster<'static>, Vec<Code>) {
    let (_document, interpretation) = common::interpreted_document(pdf);
    let images: Vec<&atomos_paint::list::image::Image> = walk(&interpretation.list.items)
        .into_iter()
        .filter_map(|(_, item)| match &item.kind {
            Kind::Image(image) => Some(image),
            _ => None,
        })
        .collect();
    let [image] = images.as_slice() else {
        panic!("one image, not {}", images.len());
    };
    let (width, height) = image.source.size();
    let raster = image
        .source
        .decoded(width, height, &Budget::new(BudgetLimits::UNLIMITED))
        .expect("an unlimited budget decodes")
        .expect("the image has pixels to draw");
    let found = interpretation
        .findings
        .kept()
        .iter()
        .chain(interpretation.decoding.findings().kept())
        .map(|finding| finding.code)
        .collect();
    (raster, found)
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a JPEG 2000
/// image of an embedded profile, without a `/ColorSpace`, against the
/// same image with the profile as its `ICCBased` space). Oracle:
/// specification (section 8.9.5 and 7.4.9: a JPEG 2000 image without
/// `/ColorSpace` is in the space its data names, here its ICC profile; so
/// that it is drawn as the same profile given as its `ICCBased` space
/// draws it, that one converted at the item).
#[test]
fn a_jpeg_2000_image_is_in_its_embedded_profile() {
    let file: &[u8] = include_bytes!("fixtures/jpx/icc-rgb.jp2");
    let image = |space: &str| {
        let mut pdf = Pdf::page(b"q 10 0 0 10 0 0 cm /Im Do Q", "");
        let profile = pdf.stream("/N 3", embedded_profile(file));
        let number = pdf.stream(
            &format!(
                "/Type /XObject /Subtype /Image /Width 128 /Height 96 /Filter /JPXDecode {}",
                space.replace("PROFILE", &profile.to_string())
            ),
            file,
        );
        pdf.page = format!("/Resources << /XObject << /Im {number} 0 R >> >>");
        decoded_raster(&pdf)
    };
    let (embedded, found) = image("");
    assert_eq!(found, []);
    assert_eq!((embedded.width(), embedded.height()), (128, 96));
    // Given as its space, the image keeps the profile's components and
    // is converted at the item (REQ-PDF-89): converted so, it is the
    // embedded image, which the producer converts, to a level of 255.
    let (given, found) = image("/ColorSpace [/ICCBased PROFILE 0 R]");
    assert_eq!(found, []);
    assert_eq!(given.layout(), embedded.layout());
    let store = Store::new(&Budget::new(BudgetLimits::UNLIMITED));
    let space = ColourSpace::Icc(Arc::new(
        atomos_paint::list::colour::IccSpace::new(7, Arc::from(embedded_profile(file)), &store)
            .expect("the profile reads"),
    ));
    let components: Vec<f32> = given
        .packed_bytes()
        .iter()
        .map(|sample| f32::from(*sample) / 255.0)
        .collect();
    let mut converted = vec![0.0_f32; components.len()];
    space
        .pixels_srgb(&components, &mut converted, &store)
        .expect("an unlimited budget converts");
    let worst = converted
        .iter()
        .zip(&embedded.packed_bytes())
        .map(|(converted, embedded)| ((converted * 255.0).round() - f32::from(*embedded)).abs())
        .fold(0.0_f32, f32::max);
    assert!(worst <= 2.0, "{worst} levels apart");
}

/// The blend mode a square filled after `/E gs` of `parameters` is
/// composited with: its group's, or `Normal` for a fill not grouped.
fn blended(parameters: &str) -> Blend {
    let interpretation = interpreted(&Pdf::page(
        b"/E gs 0 0 1 1 re f",
        &format!("/Resources << /ExtGState << /E << {parameters} >> >> >>"),
    ));
    let items = walk(&interpretation.list.items);
    let (_, top) = items.get(1).expect("the square, inside the page's clip");
    match &top.kind {
        Kind::Group(group) => group.blend,
        Kind::Fill { .. } => Blend::Normal,
        other => panic!("a fill or its group, not {other:?}"),
    }
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning, a class per
/// blend mode, `Compatible`, an unknown name, an array whose first known
/// name counts. Oracle: specification (section 11.3.5, Tables 134 and
/// 135: the separable and non-separable modes; section 11.6.3: an array's
/// first mode the reader knows, `Normal` where none; `Compatible` is
/// `Normal`).
#[test]
fn each_blend_mode_is_its_own() {
    for (name, blend) in [
        ("Normal", Blend::Normal),
        ("Compatible", Blend::Normal),
        ("Multiply", Blend::Multiply),
        ("Screen", Blend::Screen),
        ("Overlay", Blend::Overlay),
        ("Darken", Blend::Darken),
        ("Lighten", Blend::Lighten),
        ("ColorDodge", Blend::ColourDodge),
        ("ColorBurn", Blend::ColourBurn),
        ("HardLight", Blend::HardLight),
        ("SoftLight", Blend::SoftLight),
        ("Difference", Blend::Difference),
        ("Exclusion", Blend::Exclusion),
        ("Hue", Blend::Hue),
        ("Saturation", Blend::Saturation),
        ("Color", Blend::Colour),
        ("Luminosity", Blend::Luminosity),
        ("Unknown", Blend::Normal),
    ] {
        assert_eq!(blended(&format!("/BM /{name}")), blend, "{name}");
    }
    assert_eq!(blended("/BM [/Unknown /Screen /Multiply]"), Blend::Screen);
    assert_eq!(blended("/BM [/Unknown]"), Blend::Normal);
}

/// The pens of a page's strokes, and its findings' codes.
fn pens(content: &[u8], page: &str) -> (Vec<Stroke>, Vec<Code>) {
    let interpretation = interpreted(&Pdf::page(content, page));
    let pens = walk(&interpretation.list.items)
        .into_iter()
        .filter_map(|(_, item)| match &item.kind {
            Kind::Stroke { stroke, .. } => Some(stroke.clone()),
            _ => None,
        })
        .collect();
    (pens, finding_codes(&interpretation))
}

/// Verifies: REQ-PDF-90, REQ-PDF-243. Technique: equivalence partitioning,
/// a class per cap and per join, by the operators and by a graphics state
/// parameter dictionary, and boundary value analysis (three, one past the
/// last). Oracle: specification (section 8.4.3.3, Table 53: caps 0 to 2;
/// section 8.4.3.4, Table 54: joins 0 to 2; section 8.4.5, Table 57:
/// `/LC`, `/LJ`; another value is an operand that cannot be read, said
/// for an operator and left for a dictionary, the pen kept).
#[test]
fn each_cap_and_join_is_its_own() {
    let (by_operator, found) = pens(
        b"1 J 1 j 0 0 m 1 0 l S 2 J 0 j 0 0 m 1 0 l S 3 J 3 j 0 0 m 1 0 l S \
          0 J 2 j 0 0 m 1 0 l S",
        "",
    );
    let read: Vec<(Cap, Join)> = by_operator.iter().map(|pen| (pen.cap, pen.join)).collect();
    assert_eq!(
        read,
        [
            (Cap::Round, Join::Round),
            (Cap::Square, Join::Miter),
            (Cap::Square, Join::Miter),
            (Cap::Butt, Join::Bevel),
        ]
    );
    assert_eq!(found, [Code::OperandsUnreadable, Code::OperandsUnreadable]);
    let (by_dictionary, found) = pens(
        b"/A gs 0 0 m 1 0 l S /B gs 0 0 m 1 0 l S /C gs 0 0 m 1 0 l S",
        "/Resources << /ExtGState << /A << /LC 2 /LJ 1 >> /B << /LC 0 /LJ 0 >> \
         /C << /LC 3 /LJ 3 >> >> >>",
    );
    let read: Vec<(Cap, Join)> = by_dictionary
        .iter()
        .map(|pen| (pen.cap, pen.join))
        .collect();
    assert_eq!(
        read,
        [
            (Cap::Square, Join::Round),
            (Cap::Butt, Join::Miter),
            (Cap::Butt, Join::Miter),
        ]
    );
    assert_eq!(found, []);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning (a dash; no
/// lengths, lengths all nought, a length negative; a dash by `/D`).
/// Oracle: specification (section 8.4.3.6: a dash's lengths and phase; an
/// empty array is a solid line, and lengths all nought or negative are
/// not allowed, drawn solid as readers draw them).
#[test]
fn a_dash_is_its_lengths_or_a_solid_line() {
    let (dashes, found) = pens(
        b"[3] 1 d 0 0 m 1 0 l S [] 0 d 0 0 m 1 0 l S [0 0] 0 d 0 0 m 1 0 l S \
          [2 -1] 0 d 0 0 m 1 0 l S /D gs 0 0 m 1 0 l S",
        "/Resources << /ExtGState << /D << /D [[4 2] 1] >> >> >>",
    );
    let read: Vec<Option<(Vec<f64>, f64)>> = dashes.into_iter().map(|pen| pen.dash).collect();
    assert_eq!(
        read,
        [
            Some((vec![3.0], 1.0)),
            None,
            None,
            None,
            Some((vec![4.0, 2.0], 1.0)),
        ]
    );
    assert_eq!(found, []);
}

/// Verifies: REQ-PDF-90. Technique: equivalence partitioning, a class per
/// rendering intent and an unknown one, by `ri` and by `/RI`. Oracle:
/// specification (section 8.6.5.8, Table 69: an unknown intent is
/// `RelativeColorimetric`, no error; the intent changes no colour the
/// list holds, which stays in its source space until the output's profile
/// converts it).
#[test]
fn a_rendering_intent_is_taken_without_a_finding() {
    let intents = [
        "AbsoluteColorimetric",
        "RelativeColorimetric",
        "Saturation",
        "Perceptual",
        "Unknown",
    ];
    let mut content = String::new();
    let mut states = String::new();
    for (index, intent) in intents.iter().enumerate() {
        let _ = write!(
            content,
            "/{intent} ri 0.5 g 0 0 1 1 re f /I{index} gs 0 0 1 1 re f "
        );
        let _ = write!(states, "/I{index} << /RI /{intent} >> ");
    }
    let interpretation = interpreted(&Pdf::page(
        content.as_bytes(),
        &format!("/Resources << /ExtGState << {states} >> >>"),
    ));
    assert_eq!(finding_codes(&interpretation), []);
    let colours = fill_colours(&interpretation);
    assert_eq!(colours.len(), intents.len() * 2);
    for colour in &colours {
        assert_eq!(named(&colour.space), "grey");
        assert_eq!(colour.components.as_ref(), [0.5]);
    }
}

/// Verifies: REQ-PDF-243. Technique: boundary value analysis (findings
/// as many as `MOST_FINDINGS` and a hundred more). Oracle: specification
/// (the crate's bound: an interpretation keeps the first `MOST_FINDINGS`
/// findings in order and counts the rest).
#[test]
fn findings_past_the_most_are_counted_not_kept() {
    for (count, not_kept) in [(MOST_FINDINGS, 0), (MOST_FINDINGS + 100, 100)] {
        let content = "foo ".repeat(count);
        let interpretation = interpreted(&Pdf::page(content.as_bytes(), ""));
        let kept = interpretation.findings.kept();
        assert_eq!(kept.len(), MOST_FINDINGS);
        assert!(
            kept.iter()
                .all(|finding| finding.code == Code::OperatorUnknown)
        );
        let last = u64::try_from(MOST_FINDINGS - 1).expect("a count of findings");
        assert_eq!(kept[MOST_FINDINGS - 1].provenance.bytes.start, 4 * last);
        assert_eq!(interpretation.findings.not_kept(), not_kept);
        assert!(interpretation.findings.contains(Code::OperatorUnknown));
        assert!(!interpretation.findings.contains(Code::ContentBroken));
    }
}
