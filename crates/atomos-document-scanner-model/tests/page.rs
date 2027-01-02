// SPDX-License-Identifier: GPL-3.0-or-later

//! A page of the document: what was scanned, kept as it came; its turns,
//! its crop turning with it; a paper size centred by the page's resolution,
//! the person's own crop at four fifths -- and the crop held within the
//! page whatever is done to it, and the page saved as it is shown.

mod common {
    pub(crate) mod pages;
    pub(crate) mod papers;
}

use atomos_document_scanner_model::page::{Crop, CropChoice, Page, Scan};
use atomos_document_scanner_model::pixels::{
    Colour, Colours, Decoded, Decoder, Format, Rectangle, Rotation, Undecodable,
};
use atomos_picture::protocol::Refusal;
use atomos_quantity_notation::paper::PAPERS;
use proptest::prelude::{Just, Strategy, prop, prop_assert, prop_assert_eq, prop_oneof, proptest};

use common::pages::{GREY_JPEG, StandIn, encoded, jpeg_page, page_of, pattern};
use common::papers::catalogued;

/// A rectangle.
fn rectangle(x: u32, y: u32, width: u32, height: u32) -> Rectangle {
    Rectangle {
        x,
        y,
        width,
        height,
    }
}

/// A grey page of `width` by `height` at `resolution`.
fn page(width: u32, height: u32, resolution: u32) -> Page {
    page_of(&pattern(width, height, Colour::Grey), resolution)
}

/// Verifies: a scan keeps the scanner's bytes, media type and resolution
/// (one where it says nought), its header and its colours as stored from
/// the one decode it is taken in by, and a page its decoder refuses or a format outside PNG and JPEG
/// is said so (decision 0246). Technique: equivalence classes, a PNG and
/// a JPEG page, a refused page and a PDF. Oracle: the pixels the stand-in
/// page was made of, and the bytes handed in.
#[test]
fn a_scan_keeps_what_the_scanner_sent_and_takes_its_header_from_its_one_decode() {
    let pixels = pattern(5, 3, Colour::Rgb);
    let bytes = encoded(&pixels);
    let (scan, decoded) = Scan::taken(&StandIn, "image/png", bytes.clone(), 0)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(decoded, pixels);
    assert_eq!(scan.media(), "image/png");
    assert_eq!(scan.bytes(), bytes.as_slice());
    assert_eq!(scan.header(), pixels.header());
    assert_eq!(
        (
            scan.header().width,
            scan.header().height,
            scan.header().colour
        ),
        (5, 3, Colour::Rgb)
    );
    assert_eq!(scan.resolution(), 1, "no resolution is taken as one");
    assert_eq!(scan.colours(), Colours::Stored);
    assert_eq!(scan.decoded(&StandIn).ok(), Some(pixels));
    let (scan, _) = Scan::taken(&StandIn, "image/jpeg", GREY_JPEG.to_vec(), 300)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(scan.resolution(), 300);
    assert!(matches!(
        Scan::taken(&StandIn, "image/png", b"no png".to_vec(), 300),
        Err(Undecodable::Refused {
            format: Format::Png,
            refusal: Refusal::Corrupt
        })
    ));
    assert!(matches!(
        Scan::taken(&StandIn, "application/pdf", b"%PDF".to_vec(), 300),
        Err(Undecodable::Format { media }) if media == "application/pdf"
    ));
}

#[test]
fn a_crop_s_paper_sizes_are_the_catalogue_s_by_their_names() {
    for paper in PAPERS {
        assert_eq!(CropChoice::of(paper.name), Some(CropChoice::Paper(paper)));
        assert_eq!(CropChoice::Paper(paper).word(), paper.name);
        let (width, height) = paper.size();
        assert!(width < height, "{paper:?} is portrait");
    }
    // Upstream's words name no paper: the catalogue's names do.
    for word in ["A4", "letter", "4x6", "B5"] {
        assert_eq!(CropChoice::of(word), None, "{word}");
    }
    assert_eq!(CropChoice::of("none"), Some(CropChoice::None));
    assert_eq!(CropChoice::of("custom"), Some(CropChoice::Custom));
    assert_eq!(CropChoice::None.word(), "none");
    assert_eq!(CropChoice::Custom.word(), "custom");
}

#[test]
fn a_new_page_is_upright_and_whole_and_turned_its_sides_swap() {
    let mut page = page(10, 4, 100);
    assert_eq!(page.rotation(), Rotation::Upright);
    assert_eq!(page.crop(), None);
    assert_eq!(page.crop_choice(), CropChoice::None);
    assert_eq!((page.width(), page.height()), (10, 4));
    assert_eq!(page.scan().header().width, 10);
    page.rotate_right();
    assert_eq!(page.rotation(), Rotation::Right);
    assert_eq!((page.width(), page.height()), (4, 10));
    page.rotate_left();
    page.rotate_left();
    assert_eq!(page.rotation(), Rotation::Left);
    assert_eq!((page.width(), page.height()), (4, 10));
    // A crop's moves without a crop change nothing.
    let before = page.clone();
    page.rotate_crop();
    assert_eq!(page, before);
}

#[test]
fn a_paper_size_is_centred_by_the_page_s_resolution_in_its_orientation() {
    // A4 at 10 dpi is 83 by 117 pixels.
    let mut portrait = page(100, 130, 10);
    portrait.set_crop(CropChoice::Paper(catalogued("iso_a4_210x297mm")));
    assert_eq!(
        portrait.crop(),
        Some(Crop {
            paper: Some(catalogued("iso_a4_210x297mm")),
            rectangle: rectangle(8, 6, 83, 117),
        })
    );
    assert_eq!(
        portrait.crop_choice(),
        CropChoice::Paper(catalogued("iso_a4_210x297mm"))
    );
    let mut landscape = page(130, 100, 10);
    landscape.set_crop(CropChoice::Paper(catalogued("iso_a4_210x297mm")));
    assert_eq!(
        landscape.crop().map(|crop| crop.rectangle),
        Some(rectangle(6, 8, 117, 83))
    );
    // Larger than the page: cut to it.
    let mut small = page(100, 130, 10);
    small.set_crop(CropChoice::Paper(catalogued("iso_a3_297x420mm")));
    assert_eq!(
        small.crop().map(|crop| crop.rectangle),
        Some(rectangle(0, 0, 100, 130))
    );
    // Smaller than a pixel: a pixel.
    let mut coarse = page(3, 3, 1);
    coarse.set_crop(CropChoice::Paper(catalogued("iso_a6_105x148mm")));
    assert_eq!(
        coarse.crop().map(|crop| crop.rectangle),
        Some(rectangle(0, 0, 3, 3))
    );
    let mut tiny = page(3, 3, 1);
    tiny.set_crop(CropChoice::Paper(catalogued("na_index-4x6_4x6in")));
    assert_eq!(
        tiny.crop().map(|crop| crop.rectangle),
        Some(rectangle(0, 0, 3, 3))
    );
}

#[test]
fn the_person_s_own_crop_starts_at_four_fifths_centred_and_none_removes_a_crop() {
    let mut page = page(100, 130, 10);
    page.set_crop(CropChoice::Custom);
    assert_eq!(
        page.crop(),
        Some(Crop {
            paper: None,
            rectangle: rectangle(10, 13, 80, 104),
        })
    );
    assert_eq!(page.crop_choice(), CropChoice::Custom);
    page.set_crop(CropChoice::None);
    assert_eq!(page.crop(), None);
    // A page of a pixel keeps a pixel.
    let mut dot = page_of(&pattern(1, 1, Colour::Grey), 300);
    dot.set_crop(CropChoice::Custom);
    assert_eq!(
        dot.crop().map(|crop| crop.rectangle),
        Some(rectangle(0, 0, 1, 1))
    );
}

#[test]
fn a_crop_turns_with_its_page() {
    let mut right = page(100, 130, 10);
    right.set_crop(CropChoice::Paper(catalogued("iso_a4_210x297mm")));
    let mut left = right.clone();
    right.rotate_right();
    assert_eq!(
        right.crop().map(|crop| crop.rectangle),
        Some(rectangle(7, 8, 117, 83))
    );
    assert_eq!(
        right.crop_choice(),
        CropChoice::Paper(catalogued("iso_a4_210x297mm"))
    );
    left.rotate_left();
    assert_eq!(
        left.crop().map(|crop| crop.rectangle),
        Some(rectangle(6, 9, 117, 83))
    );
}

#[test]
fn a_crop_turned_about_its_centre_is_held_within_the_page() {
    let mut page = page(100, 130, 10);
    page.set_crop(CropChoice::Custom);
    page.rotate_crop();
    assert_eq!(
        page.crop().map(|crop| crop.rectangle),
        Some(rectangle(0, 25, 100, 80))
    );
    // A paper size the page holds turned stays that size; one the page
    // cuts is the person's own.
    let mut small = cropped_page(CropChoice::Paper(catalogued("iso_a6_105x148mm")));
    small.rotate_crop();
    assert_eq!(
        small.crop().and_then(|crop| crop.paper),
        Some(catalogued("iso_a6_105x148mm"))
    );
    let mut large = cropped_page(CropChoice::Paper(catalogued("iso_a4_210x297mm")));
    large.rotate_crop();
    assert_eq!(large.crop().and_then(|crop| crop.paper), None);
}

#[test]
fn a_crop_dragged_by_a_person_is_clipped_to_the_page_and_keeps_a_paper_size_it_keeps() {
    let mut paper = cropped_page(CropChoice::Paper(catalogued("iso_a4_210x297mm")));
    // Moved, its size kept: still A4.
    paper.set_crop_rectangle(rectangle(0, 0, 83, 117));
    assert_eq!(
        paper.crop(),
        Some(Crop {
            paper: Some(catalogued("iso_a4_210x297mm")),
            rectangle: rectangle(0, 0, 83, 117),
        })
    );
    // Dragged past the page: clipped within it, at least a pixel, its own.
    paper.set_crop_rectangle(rectangle(500, 90, 0, u32::MAX));
    assert_eq!(
        paper.crop(),
        Some(Crop {
            paper: None,
            rectangle: rectangle(99, 90, 1, 40),
        })
    );
    paper.set_crop_rectangle(rectangle(10, 20, 30, 40));
    assert_eq!(
        paper.crop().map(|crop| crop.rectangle),
        Some(rectangle(10, 20, 30, 40))
    );
    // A page without a crop is left so.
    let mut whole = page(100, 130, 10);
    whole.set_crop_rectangle(rectangle(1, 1, 5, 5));
    assert_eq!(whole.crop(), None);
}

/// A page of 100 by 130 at 10 dpi, cropped as `choice` says.
fn cropped_page(choice: CropChoice) -> Page {
    let mut page = page(100, 130, 10);
    page.set_crop(choice);
    page
}

/// Verifies: a page is composed as it is shown -- its pixels, then
/// turned, then cropped -- and a page its decoder refuses when it is
/// saved is said with the decoder's reason (decision 0246). Technique:
/// equivalence classes, a page untouched, a page turned and cropped, and
/// a page its decoder refuses. Oracle: the page's pixels turned and
/// cropped by the model's own transforms, which `pixels.rs` holds.
#[test]
fn a_page_is_composed_as_it_is_shown_turned_and_cropped() {
    let pixels = pattern(6, 4, Colour::Rgb);
    let mut page = page_of(&pixels, 300);
    assert_eq!(page.composed(&StandIn).ok(), Some(pixels.clone()));
    page.rotate_right();
    page.set_crop(CropChoice::Custom);
    let rectangle = page.crop().expect("a crop").rectangle;
    let expected = pixels
        .rotated(Rotation::Right)
        .cropped(rectangle)
        .expect("within");
    assert_eq!(page.composed(&StandIn).ok(), Some(expected));
    // A page its decoder refuses when it is saved is said so.
    let page = jpeg_page(GREY_JPEG, 300);
    assert!(matches!(
        page.composed(&Refusing),
        Err(Undecodable::Refused {
            format: Format::Jpeg,
            refusal: Refusal::Corrupt
        })
    ));
}

/// A decoder that refuses every page as corrupt: a page taken in whole
/// whose decode fails when it is saved.
struct Refusing;

impl Decoder for Refusing {
    fn decoded(&self, media: &str, _bytes: &[u8]) -> Result<Decoded, Undecodable> {
        Err(Undecodable::Refused {
            format: Format::of(media).unwrap_or(Format::Png),
            refusal: Refusal::Corrupt,
        })
    }
}

/// What can be done to a page's crop and turn.
#[derive(Debug, Clone, Copy)]
enum Act {
    Left,
    Right,
    RotateCrop,
    Drag(Rectangle),
    Set(CropChoice),
}

/// Any act.
fn act() -> impl Strategy<Value = Act> {
    let choice = prop_oneof![
        Just(CropChoice::None),
        Just(CropChoice::Custom),
        prop::sample::select(PAPERS.to_vec()).prop_map(CropChoice::Paper),
    ];
    prop_oneof![
        Just(Act::Left),
        Just(Act::Right),
        Just(Act::RotateCrop),
        (0..40_u32, 0..40_u32, 0..40_u32, 0..40_u32)
            .prop_map(|(x, y, width, height)| Act::Drag(rectangle(x, y, width, height))),
        choice.prop_map(Act::Set),
    ]
}

/// `act` done to `page`.
fn done(page: &mut Page, act: Act) {
    match act {
        Act::Left => page.rotate_left(),
        Act::Right => page.rotate_right(),
        Act::RotateCrop => page.rotate_crop(),
        Act::Drag(dragged) => page.set_crop_rectangle(dragged),
        Act::Set(choice) => page.set_crop(choice),
    }
}

/// A page of any size up to 24 pixels a side, at any resolution, after
/// any acts.
fn any_page() -> impl Strategy<Value = Page> {
    (
        1..=24_u32,
        1..=24_u32,
        1..=1200_u32,
        prop::collection::vec(act(), 0..8),
    )
        .prop_map(|(width, height, resolution, acts)| {
            let mut page = page(width, height, resolution);
            for act in acts {
                done(&mut page, act);
            }
            page
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_crop_stays_within_its_page_after_anything_is_done(
        page in any_page(),
        acts in prop::collection::vec(act(), 0..16),
    ) {
        let mut page = page;
        for act in acts {
            done(&mut page, act);
            if let Some(crop) = page.crop() {
                let rectangle = crop.rectangle;
                prop_assert!(rectangle.width >= 1 && rectangle.height >= 1, "{act:?}: {rectangle:?}");
                prop_assert!(rectangle.x + rectangle.width <= page.width(), "{act:?}: {rectangle:?}");
                prop_assert!(rectangle.y + rectangle.height <= page.height(), "{act:?}: {rectangle:?}");
            }
        }
    }

    #[test]
    fn four_quarter_turns_leave_a_page_and_its_crop_as_they_were(page in any_page()) {
        let mut turned = page.clone();
        for _ in 0..4 {
            turned.rotate_right();
        }
        prop_assert_eq!(&turned, &page);
        for _ in 0..4 {
            turned.rotate_left();
        }
        prop_assert_eq!(&turned, &page);
    }

    #[test]
    fn a_turn_left_after_a_turn_right_restores_the_page_and_its_crop(page in any_page()) {
        let mut turned = page.clone();
        turned.rotate_right();
        turned.rotate_left();
        prop_assert_eq!(&turned, &page);
        turned.rotate_left();
        turned.rotate_right();
        prop_assert_eq!(&turned, &page);
    }

    /// Verifies: a page turned a quarter with its crop composes to the page
    /// composed before, turned a quarter (upstream's `rotate_crop`).
    /// Technique: property-based, any page with any crop and turn. Oracle:
    /// the composed page before the turn, turned by `Pixels::rotated`.
    #[test]
    fn a_page_turned_with_its_crop_composes_to_its_pixels_turned(page in any_page()) {
        let before = page.composed(&StandIn).expect("composed");
        let mut turned = page;
        turned.rotate_right();
        prop_assert_eq!(turned.composed(&StandIn).expect("composed"), before.rotated(Rotation::Right));
    }
}
