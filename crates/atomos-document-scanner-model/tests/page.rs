// SPDX-License-Identifier: GPL-3.0-or-later

//! A page of the document: what was scanned, kept as it came; its turns,
//! its crop turning with it; a paper size centred by the page's resolution,
//! the person's own crop at four fifths -- and the crop held within the
//! page whatever is done to it, and the page saved as it is shown.

#[expect(
    dead_code,
    reason = "the pages the other test targets make, which this one does not need"
)]
mod common {
    pub(crate) mod pages;
}

use atomos_document_scanner_model::page::{Crop, CropChoice, Page, PaperSize, Scan};
use atomos_document_scanner_model::pixels::{Colour, Format, Rectangle, Rotation, Undecodable};
use proptest::prelude::{Just, Strategy, prop, prop_assert, prop_assert_eq, prop_oneof, proptest};

use common::pages::{GREY_JPEG, jpeg_page, page_of, pattern, png};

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

#[test]
fn a_scan_keeps_what_the_scanner_sent_and_reads_its_header() {
    let pixels = pattern(5, 3, Colour::Rgb);
    let bytes = png(&pixels);
    let scan = Scan::new("image/png", bytes.clone(), 0)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(scan.media(), "image/png");
    assert_eq!(scan.bytes(), bytes.as_slice());
    assert_eq!(
        (
            scan.header().width,
            scan.header().height,
            scan.header().colour
        ),
        (5, 3, Colour::Rgb)
    );
    assert_eq!(scan.resolution(), 1, "no resolution is taken as one");
    assert_eq!(scan.decoded(), Ok(pixels));
    let scan = Scan::new("image/jpeg", GREY_JPEG.to_vec(), 300)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(scan.resolution(), 300);
    assert_eq!(
        Scan::new("image/png", b"no png".to_vec(), 300),
        Err(Undecodable::Corrupt(Format::Png))
    );
    assert_eq!(
        Scan::new("application/pdf", b"%PDF".to_vec(), 300),
        Err(Undecodable::Format {
            media: "application/pdf".to_owned()
        })
    );
}

#[test]
fn the_paper_sizes_are_upstream_s_in_its_order_and_words() {
    let words: Vec<&str> = PaperSize::ALL.iter().map(|size| size.word()).collect();
    assert_eq!(words, ["A4", "A5", "A6", "letter", "legal", "4x6", "A3"]);
    for size in PaperSize::ALL {
        assert_eq!(PaperSize::of(size.word()), Some(size));
        assert_eq!(CropChoice::of(size.word()), Some(CropChoice::Paper(size)));
        assert_eq!(CropChoice::Paper(size).word(), size.word());
        let (width, height) = size.thousandths();
        assert!(width < height, "{size:?} is portrait");
    }
    assert_eq!(PaperSize::A3.thousandths(), (11_692, 16_535));
    assert_eq!(PaperSize::A4.thousandths(), (8_267, 11_692));
    assert_eq!(PaperSize::A5.thousandths(), (5_846, 8_267));
    assert_eq!(PaperSize::A6.thousandths(), (4_134, 5_846));
    assert_eq!(PaperSize::Letter.thousandths(), (8_500, 11_000));
    assert_eq!(PaperSize::Legal.thousandths(), (8_500, 14_000));
    assert_eq!(PaperSize::FourBySix.thousandths(), (4_000, 6_000));
    assert_eq!(PaperSize::of("B5"), None);
    assert_eq!(CropChoice::of("none"), Some(CropChoice::None));
    assert_eq!(CropChoice::of("custom"), Some(CropChoice::Custom));
    assert_eq!(CropChoice::of("B5"), None);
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
    portrait.set_crop(CropChoice::Paper(PaperSize::A4));
    assert_eq!(
        portrait.crop(),
        Some(Crop {
            paper: Some(PaperSize::A4),
            rectangle: rectangle(8, 6, 83, 117),
        })
    );
    assert_eq!(portrait.crop_choice(), CropChoice::Paper(PaperSize::A4));
    let mut landscape = page(130, 100, 10);
    landscape.set_crop(CropChoice::Paper(PaperSize::A4));
    assert_eq!(
        landscape.crop().map(|crop| crop.rectangle),
        Some(rectangle(6, 8, 117, 83))
    );
    // Larger than the page: cut to it.
    let mut small = page(100, 130, 10);
    small.set_crop(CropChoice::Paper(PaperSize::A3));
    assert_eq!(
        small.crop().map(|crop| crop.rectangle),
        Some(rectangle(0, 0, 100, 130))
    );
    // Smaller than a pixel: a pixel.
    let mut coarse = page(3, 3, 1);
    coarse.set_crop(CropChoice::Paper(PaperSize::A6));
    assert_eq!(
        coarse.crop().map(|crop| crop.rectangle),
        Some(rectangle(0, 0, 3, 3))
    );
    let mut tiny = page(3, 3, 1);
    tiny.set_crop(CropChoice::Paper(PaperSize::FourBySix));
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
    right.set_crop(CropChoice::Paper(PaperSize::A4));
    let mut left = right.clone();
    right.rotate_right();
    assert_eq!(
        right.crop().map(|crop| crop.rectangle),
        Some(rectangle(7, 8, 117, 83))
    );
    assert_eq!(right.crop_choice(), CropChoice::Paper(PaperSize::A4));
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
    let mut small = cropped_page(CropChoice::Paper(PaperSize::A6));
    small.rotate_crop();
    assert_eq!(
        small.crop().and_then(|crop| crop.paper),
        Some(PaperSize::A6)
    );
    let mut large = cropped_page(CropChoice::Paper(PaperSize::A4));
    large.rotate_crop();
    assert_eq!(large.crop().and_then(|crop| crop.paper), None);
}

#[test]
fn a_crop_dragged_by_a_person_is_clipped_to_the_page_and_keeps_a_paper_size_it_keeps() {
    let mut paper = cropped_page(CropChoice::Paper(PaperSize::A4));
    // Moved, its size kept: still A4.
    paper.set_crop_rectangle(rectangle(0, 0, 83, 117));
    assert_eq!(
        paper.crop(),
        Some(Crop {
            paper: Some(PaperSize::A4),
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

#[test]
fn a_page_is_composed_as_it_is_shown_turned_and_cropped() {
    let pixels = pattern(6, 4, Colour::Rgb);
    let mut page = page_of(&pixels, 300);
    assert_eq!(page.composed(), Ok(pixels.clone()));
    page.rotate_right();
    page.set_crop(CropChoice::Custom);
    let rectangle = page.crop().expect("a crop").rectangle;
    let expected = pixels
        .rotated(Rotation::Right)
        .cropped(rectangle)
        .expect("within");
    assert_eq!(page.composed(), Ok(expected));
    // Its header whole, its pixels cut short.
    let scan = GREY_JPEG
        .windows(2)
        .position(|marker| marker == [0xff, 0xda])
        .expect("a start of scan");
    let broken = jpeg_page(&GREY_JPEG[..scan + 12], 300);
    assert_eq!(broken.composed(), Err(Undecodable::Corrupt(Format::Jpeg)));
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
        prop::sample::select(PaperSize::ALL.to_vec()).prop_map(CropChoice::Paper),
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

    #[test]
    fn a_page_turned_with_its_crop_composes_to_its_pixels_turned(page in any_page()) {
        let before = page.composed().expect("composed");
        let mut turned = page;
        turned.rotate_right();
        prop_assert_eq!(turned.composed().expect("composed"), before.rotated(Rotation::Right));
    }
}
