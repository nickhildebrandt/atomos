// SPDX-License-Identifier: Apache-2.0

//! `JPXDecode` (ISO 32000-2 section 7.4.9) through the syntax and the
//! crate's codec, as the interpreter decodes an image.
//!
//! The images of `tests/fixtures/jpx/` are lossless (its README says how
//! each was written), so a decode is held to the very picture it was
//! written from, which the functions below draw again.

mod common;

use atomos_budget::{Budget, Cancellation, Limits as BudgetLimits, Stop};
use atomos_pdf_image::{Decoder, FUEL_FLOOR, ImageAttributes};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::filter::{
    EmbeddedColour, ImageCodec, ImageFilter, ImageRefusal, SampleLayout,
};
use atomos_pdf_syntax::object::Dictionary;
use proptest::prelude::*;

use common::{context, context_with, decode_inline, fixture, image};

/// The RGB picture of `rgb.j2k`, `rgb.jp2` and `rgba.jp2`, 32 by 24.
fn rgb() -> Vec<u8> {
    let mut samples = Vec::new();
    for y in 0..24_u32 {
        for x in 0..32_u32 {
            samples.extend([(x * 8) % 256, (y * 10) % 256, ((x + y) * 4) % 256].map(byte));
        }
    }
    samples
}

/// The opacity of `rgba.jp2`.
fn opacity() -> Vec<u8> {
    (0..24_u32)
        .flat_map(|y| (0..32_u32).map(move |x| byte((x * y) % 256)))
        .collect()
}

/// `value`, below 256, as a byte.
fn byte(value: u32) -> u8 {
    u8::try_from(value).expect("below 256")
}

/// What an image dictionary of `width` by `height` says, its colour space
/// of `components` where the interpreter read one.
fn jpx_image(width: u32, height: u32, components: Option<u8>) -> ImageAttributes {
    ImageAttributes {
        width,
        height,
        components,
        ..ImageAttributes::default()
    }
}

/// The layout of 8-bit samples of `components` on `width` by `height`.
fn layout(width: u32, height: u32, components: u8) -> SampleLayout {
    SampleLayout {
        width,
        height,
        components,
        bits_per_component: 8,
    }
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
/// A raw codestream under the dictionary's colour space, and a JP2 file
/// with and without one, decode to the picture they were written from;
/// the colour space the data names is described, not applied.
#[test]
fn a_codestream_and_a_jp2_file_decode_to_their_picture() {
    for (file, components) in [
        ("jpx/rgb.j2k", Some(3)),
        ("jpx/rgb.jp2", Some(3)),
        ("jpx/rgb.jp2", None),
        ("jpx/rgb.j2k", None),
    ] {
        let (decoded, codes) = decode_inline(
            &context(),
            "/F /JPXDecode",
            &fixture(file),
            jpx_image(32, 24, components),
            None,
        );
        assert_eq!(codes, [], "{file}");
        let image = image(decoded);
        assert_eq!(image.description.layout, layout(32, 24, 3), "{file}");
        assert_eq!(
            image.description.colour,
            Some(EmbeddedColour::Rgb),
            "{file}"
        );
        assert_eq!(image.description.alpha, None, "{file}");
        assert_eq!(image.samples, rgb(), "{file}");
        assert!(image.complete);
        assert_eq!(
            image.reservation.bytes(),
            u64::try_from(image.samples.len()).expect("small"),
            "{file}: the samples' bytes and no more stay reserved"
        );
    }
}

/// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: reference.
/// The opacity a file carries is the image's under `/SMaskInData` 1 and
/// 2 and dropped under 0 or none (Table 89); a codestream with one
/// component more than the dictionary's colour space has carries one.
#[test]
fn the_opacity_in_the_data_is_the_image_s_only_under_smask_in_data() {
    for (entries, kept) in [
        ("/F /JPXDecode /SMaskInData 1", true),
        ("/F /JPXDecode /SMaskInData 2", true),
        ("/F /JPXDecode /SMaskInData 0", false),
        ("/F /JPXDecode", false),
    ] {
        let attributes = ImageAttributes {
            alpha_in_data: kept,
            ..jpx_image(32, 24, None)
        };
        let (decoded, codes) = decode_inline(
            &context(),
            entries,
            &fixture("jpx/rgba.jp2"),
            attributes,
            None,
        );
        assert_eq!(codes, [], "{entries}");
        let image = image(decoded);
        assert_eq!(image.description.layout, layout(32, 24, 3), "{entries}");
        assert_eq!(image.samples, rgb(), "{entries}");
        assert_eq!(image.description.alpha, kept.then(opacity), "{entries}");
        let held = 32 * 24 * (3 + u64::from(kept));
        assert_eq!(image.reservation.bytes(), held, "{entries}");
    }

    // rgb.j2k's three components under a colour space of two: the third
    // is the opacity, and a space of two components the data cannot name.
    let attributes = ImageAttributes {
        alpha_in_data: true,
        ..jpx_image(32, 24, Some(2))
    };
    let (decoded, _) = decode_inline(
        &context(),
        "/F /JPXDecode /SMaskInData 1",
        &fixture("jpx/rgb.j2k"),
        attributes,
        None,
    );
    let image = image(decoded);
    let picture = rgb();
    assert_eq!(image.description.layout, layout(32, 24, 2));
    assert_eq!(image.description.colour, None);
    let pairs: Vec<u8> = picture
        .as_chunks::<3>()
        .0
        .iter()
        .flat_map(|pixel| [pixel[0], pixel[1]])
        .collect();
    assert_eq!(image.samples, pairs);
    let blue: Vec<u8> = picture
        .as_chunks::<3>()
        .0
        .iter()
        .map(|pixel| pixel[2])
        .collect();
    assert_eq!(image.description.alpha, Some(blue));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: specification.
/// Under `/Indexed` the samples are the indices at their own values for
/// the depths 4 and 8, not scaled to 8 bits, and no colour space is
/// described; a 16-bit component is no index of `/Indexed`'s and refuses
/// the image.
#[test]
fn indexed_samples_are_the_indices_at_their_own_values() {
    let indexed = |width, height| ImageAttributes {
        indexed: true,
        ..jpx_image(width, height, Some(1))
    };
    for (file, expected) in [
        ("jpx/indices.j2k", (0..128).collect::<Vec<u8>>()),
        (
            "jpx/indices-4.j2k",
            (0..8_u8)
                .flat_map(|y| (0..16_u8).map(move |x| (x + y) % 16))
                .collect(),
        ),
    ] {
        // Drawn small, the indices are still decoded whole: a reduction
        // would mix them.
        let (decoded, codes) = decode_inline(
            &context(),
            "/F /JPXDecode",
            &fixture(file),
            indexed(16, 8),
            Some((2, 1)),
        );
        assert_eq!(codes, [], "{file}");
        let image = image(decoded);
        assert_eq!(image.description.layout, layout(16, 8, 1), "{file}");
        assert_eq!(image.description.colour, None, "{file}");
        assert_eq!(image.samples, expected, "{file}");
    }

    let (decoded, codes) = decode_inline(
        &context(),
        "/F /JPXDecode",
        &fixture("jpx/indices-16.j2k"),
        indexed(4, 4),
        None,
    );
    assert_eq!(codes, [Code::ImageMalformed]);
    assert!(decoded.into_image().is_err());
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: specification.
/// A JP2 file's ICC profile is described as the data embeds it -- the
/// bytes of its `colour specification` box of method 2 (ITU-T T.800
/// I.5.3.3) -- and reserved with the samples.
#[test]
fn an_embedded_profile_is_described_and_reserved() {
    let data = fixture("jpx/icc-grey.jp2");
    let at = data
        .windows(4)
        .position(|window| window == b"colr")
        .expect("a colour specification box");
    let length = usize::try_from(u32::from_be_bytes(
        data[at - 4..at].try_into().expect("four bytes"),
    ))
    .expect("small");
    // Box length and type, then the method, the precedence and the
    // approximation, a byte each.
    let profile = data[at + 7..at - 4 + length].to_vec();
    assert_eq!(data[at + 4], 2, "method 2: a profile");

    let (decoded, codes) = decode_inline(
        &context(),
        "/F /JPXDecode",
        &data,
        jpx_image(0, 0, None),
        None,
    );
    assert_eq!(codes, []);
    let image = image(decoded);
    let held = u64::try_from(image.samples.len() + profile.len()).expect("small");
    assert_eq!(
        image.description.colour,
        Some(EmbeddedColour::Icc {
            profile,
            components: 1
        })
    );
    assert_eq!(image.description.layout.components, 1);
    assert_eq!(image.reservation.bytes(), held);
}

/// The size `flat-64.j2k`, 64 by 64 with five decomposition levels, is
/// decoded at when drawn at `drawn`: the full size halved as often as it
/// stays at least as wide and as high as drawn, at most five times.
fn reduced(drawn: (u32, u32)) -> u32 {
    let wanted = drawn.0.max(drawn.1);
    (0..=5)
        .rev()
        .map(|levels| 64 >> levels)
        .find(|side| *side >= wanted)
        .unwrap_or(64)
}

/// `flat-64.j2k` decoded drawn at `drawn`: its side and whether every
/// pixel is the picture's one colour.
fn flat_drawn(drawn: (u32, u32)) -> (SampleLayout, bool) {
    let (decoded, codes) = decode_inline(
        &context(),
        "/F /JPXDecode",
        &fixture("jpx/flat-64.j2k"),
        jpx_image(64, 64, Some(3)),
        Some(drawn),
    );
    assert_eq!(codes, []);
    let image = image(decoded);
    let flat = image
        .samples
        .as_chunks::<3>()
        .0
        .iter()
        .all(|pixel| *pixel == [200, 100, 50]);
    (image.description.layout, flat)
}

/// Verifies: REQ-PDF-23. Technique: boundary. Oracle: specification.
/// Drawn small, an image decodes at the smallest reduction still at least
/// as large as it is drawn (T.800 B.5), at each side of each halving.
#[test]
fn drawn_small_an_image_decodes_at_the_smallest_reduction_still_as_large() {
    for (drawn, side) in [
        ((65, 65), 64),
        ((64, 64), 64),
        ((33, 1), 64),
        ((32, 32), 32),
        ((1, 17), 32),
        ((16, 16), 16),
        ((9, 9), 16),
        ((8, 8), 8),
        ((5, 5), 8),
        ((4, 4), 4),
        ((3, 3), 4),
        ((2, 2), 2),
        ((1, 1), 2),
        ((0, 0), 2),
    ] {
        assert_eq!(reduced(drawn), side, "{drawn:?}");
        assert_eq!(
            flat_drawn(drawn),
            (layout(side, side, 3), true),
            "{drawn:?}"
        );
    }
}

proptest! {
    // 64 cases, fewer than the tier's: each decodes a JPEG 2000 image through
    // the syntax; the drawn sizes it covers are 100 by 100 in all.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// Verifies: REQ-PDF-23. Technique: metamorphic. Oracle: relation.
    /// Whatever size a flat picture is drawn at, its decode is the same
    /// flat picture, at the reduction the drawn size asks for.
    #[test]
    fn a_flat_picture_drawn_at_any_size_is_the_same_flat_picture(
        width in 0_u32..100,
        height in 0_u32..100,
    ) {
        let side = reduced((width, height));
        prop_assert_eq!(flat_drawn((width, height)), (layout(side, side, 3), true));
    }
}

/// The least bytes a context's budget may hold for `rgb.j2k` to decode,
/// found by bisection, with the codes of a decode under one byte fewer.
fn least_bytes() -> (u64, Vec<Code>) {
    let decodes = |bytes| {
        let context = context_with(BudgetLimits {
            bytes,
            work: u64::MAX,
        });
        let (decoded, codes) = decode_inline(
            &context,
            "/F /JPXDecode",
            &fixture("jpx/rgb.j2k"),
            jpx_image(32, 24, Some(3)),
            None,
        );
        (decoded.into_image().is_ok(), codes)
    };
    let (mut low, mut high) = (0_u64, 1 << 24);
    assert!(decodes(high).0);
    while low + 1 < high {
        let middle = low + (high - low) / 2;
        if decodes(middle).0 {
            high = middle;
        } else {
            low = middle;
        }
    }
    (high, decodes(high - 1).1)
}

/// Verifies: REQ-PDF-17. Technique: boundary. Oracle: invariant.
/// The least budget a decode passes with holds at least its planes of
/// 32-bit samples and its 8-bit output, reckoned from the header and
/// reserved before a plane exists; one byte fewer is refused, said as the
/// budget's end, with no image.
#[test]
fn a_decode_reserves_its_planes_before_it_makes_them() {
    let (least, codes) = least_bytes();
    let samples = 32 * 24 * 3;
    assert!(least >= samples * 4 + samples, "{least}");
    assert_eq!(codes, [Code::BudgetExhausted]);
}

/// Verifies: REQ-PDF-18. Technique: boundary. Oracle: specification.
/// A small image decodes within the floor of fuel; with no work to spend
/// it is refused, said as the budget's end; a stale request stops it.
#[test]
fn a_decode_spends_its_fuel_and_stops_at_a_stale_request() {
    let data = fixture("jpx/rgb.j2k");
    let context = context_with(BudgetLimits {
        bytes: u64::MAX,
        work: FUEL_FLOOR,
    });
    let (decoded, codes) = decode_inline(
        &context,
        "/F /JPXDecode",
        &data,
        jpx_image(32, 24, Some(3)),
        None,
    );
    assert_eq!(codes, []);
    assert!(decoded.into_image().is_ok());

    let context = context_with(BudgetLimits {
        bytes: u64::MAX,
        work: 0,
    });
    let (decoded, codes) = decode_inline(
        &context,
        "/F /JPXDecode",
        &data,
        jpx_image(32, 24, Some(3)),
        None,
    );
    assert_eq!(codes, [Code::BudgetExhausted]);
    assert!(decoded.into_image().is_err());

    let cancellation = Cancellation::new();
    let stale = Budget::new(BudgetLimits::UNLIMITED).with_ticket(cancellation.ticket());
    cancellation.advance();
    let unlimited = common::context();
    let adapter = Decoder::new(&unlimited, jpx_image(32, 24, Some(3)));
    assert!(matches!(
        adapter.decode(ImageFilter::Jpx, &data, &Dictionary::empty(), &stale),
        Err(ImageRefusal::Stopped(Stop::Cancelled(_)))
    ));
}

/// Verifies: REQ-PDF-19, REQ-PDF-25. Technique: fault-injection. Oracle: specification.
/// Data that is no JPEG 2000 image give no image, said as malformed
/// data; a codestream cut inside its header gives none, said truncated.
#[test]
fn data_that_is_no_image_gives_none() {
    let cut = fixture("jpx/rgb.j2k")[..20].to_vec();
    for (data, components, code) in [
        (b"no image".to_vec(), None, Code::ImageMalformed),
        (b"no image".to_vec(), Some(3), Code::ImageMalformed),
        (cut, Some(3), Code::ImageTruncated),
    ] {
        let (decoded, codes) = decode_inline(
            &context(),
            "/F /JPXDecode",
            &data,
            jpx_image(32, 24, components),
            None,
        );
        assert_eq!(codes, [code], "{components:?}");
        assert!(decoded.into_image().is_err());
    }
}

/// Verifies: REQ-PDF-19, REQ-PDF-25. Technique: fault-injection (a
/// codestream cut halfway into its tile-part's data). Oracle:
/// specification. Whole, the image is complete and nothing is said; cut,
/// it decodes at its size from the packets that stand, is incomplete and
/// said so, once.
#[test]
fn a_codestream_cut_inside_its_data_is_incomplete_and_said() {
    let data = fixture("jpx/rgb.j2k");
    let (whole, codes) = decode_inline(
        &context(),
        "/F /JPXDecode",
        &data,
        jpx_image(32, 24, Some(3)),
        None,
    );
    assert_eq!(codes, []);
    assert!(whole.is_complete());
    let whole = image(whole);
    let start = data
        .windows(2)
        .position(|window| window == [0xFF, 0x93])
        .expect("an SOD marker")
        + 2;
    let half = start + (data.len() - start) / 2;
    let (decoded, codes) = decode_inline(
        &context(),
        "/F /JPXDecode",
        &data[..half],
        jpx_image(32, 24, Some(3)),
        None,
    );
    assert_eq!(codes, [Code::ImageIncomplete]);
    assert!(!decoded.is_complete());
    assert_eq!(image(decoded).description.layout, whole.description.layout);
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
/// The colour spaces a codestream is read in: grey where it has one
/// component and the dictionary names none, CMYK where the dictionary's
/// space has four and the codestream four -- no opacity then, as there is
/// no component beyond the space's.
#[test]
fn a_codestream_is_grey_or_cmyk_as_its_components_say() {
    let (decoded, codes) = decode_inline(
        &context(),
        "/F /JPXDecode",
        &fixture("jpx/indices.j2k"),
        jpx_image(16, 8, None),
        None,
    );
    assert_eq!(codes, []);
    let image = image(decoded);
    assert_eq!(image.description.colour, Some(EmbeddedColour::Grey));
    assert_eq!(image.samples, (0..128).collect::<Vec<u8>>());

    let (decoded, codes) = decode_inline(
        &context(),
        "/F /JPXDecode",
        &fixture("jpx/rgba.j2k"),
        jpx_image(32, 24, Some(4)),
        None,
    );
    assert_eq!(codes, []);
    let image = common::image(decoded);
    assert_eq!(image.description.colour, Some(EmbeddedColour::Cmyk));
    assert_eq!(image.description.layout, layout(32, 24, 4));
    assert_eq!(image.description.alpha, None);
    let four: Vec<u8> = rgb()
        .as_chunks::<3>()
        .0
        .iter()
        .zip(opacity())
        .flat_map(|(pixel, alpha)| [pixel[0], pixel[1], pixel[2], alpha])
        .collect();
    assert_eq!(image.samples, four);
}
