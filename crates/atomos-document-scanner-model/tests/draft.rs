// SPDX-License-Identifier: GPL-3.0-or-later

//! The draft's index: each page's file, media type, resolution, turn and
//! crop written and read back as themselves; every index that is no
//! draft's -- too long, not text, without its header, of too many pages, a
//! line that names no page in its bounds -- refused whole, and no bytes
//! read with a panic; and a page as the draft says it, turned and cropped
//! again.

#[expect(
    dead_code,
    reason = "the pages the other test targets make, which this one does not need"
)]
mod common {
    pub(crate) mod pages;
    pub(crate) mod papers;
}

use atomos_document_scanner_model::draft::{
    self, Entry, Error, HEADER, INDEX, LONGEST, LONGEST_LINE, MOST_PAGES,
};
use atomos_document_scanner_model::page::{Crop, CropChoice, Page};
use atomos_document_scanner_model::pixels::{Colour, Rectangle, Rotation};
use atomos_quantity_notation::paper::PAPERS;
use proptest::prelude::{Just, Strategy, any, prop, prop_assert_eq, prop_oneof, proptest};

use common::pages::{RGB_JPEG, jpeg_page, page_of, pattern};
use common::papers::catalogued;

/// An entry of `file` in `media`, at 300 dpi, upright and whole.
fn entry(file: &str, media: &str) -> Entry {
    Entry {
        file: file.to_owned(),
        media: media.to_owned(),
        resolution: 300,
        rotation: Rotation::Upright,
        crop: None,
    }
}

/// The index of the header and `lines`.
fn index(lines: &[&str]) -> Vec<u8> {
    let mut text = format!("{HEADER}\n");
    for line in lines {
        text.push_str(line);
        text.push('\n');
    }
    text.into_bytes()
}

#[test]
fn an_index_is_written_line_by_line_and_reads_back_as_itself() {
    assert_eq!(INDEX, "index");
    let entries = vec![
        entry("page-1.png", "image/png"),
        Entry {
            resolution: 150,
            rotation: Rotation::Right,
            crop: Some(Crop {
                paper: Some(catalogued("iso_a4_210x297mm")),
                rectangle: Rectangle {
                    x: 12,
                    y: 20,
                    width: 1240,
                    height: 1754,
                },
            }),
            ..entry("page-2.jpg", "image/jpeg")
        },
        Entry {
            rotation: Rotation::Half,
            crop: Some(Crop {
                paper: None,
                rectangle: Rectangle {
                    x: 0,
                    y: 0,
                    width: 600,
                    height: 800,
                },
            }),
            ..entry("page-30.jpg", "image/jpeg")
        },
        Entry {
            rotation: Rotation::Left,
            ..entry("page-0.png", "image/png")
        },
    ];
    let written = draft::write(&entries);
    assert_eq!(
        written,
        "atomos-document-scanner draft\n\
         page page-1.png image/png 300 0\n\
         page page-2.jpg image/jpeg 150 90 crop iso_a4_210x297mm 12 20 1240 1754\n\
         page page-30.jpg image/jpeg 300 180 crop custom 0 0 600 800\n\
         page page-0.png image/png 300 270\n"
    );
    assert_eq!(draft::read(written.as_bytes()), Ok(entries));
    assert_eq!(draft::read(&index(&[])), Ok(Vec::new()));
    assert_eq!(draft::write(&[]), format!("{HEADER}\n"));
}

#[test]
fn a_page_s_file_is_named_by_its_number_and_its_media_type() {
    assert_eq!(draft::file_name(1, "image/png"), "page-1.png");
    assert_eq!(draft::file_name(12, "image/jpeg"), "page-12.jpg");
    assert_eq!(draft::file_name(3, "image/tiff"), "page-3.png");
    for name in ["page-1.png", "page-0.jpg", "page-1234567890123456789.png"] {
        assert!(draft::is_page_file(name), "{name}");
    }
    for name in [
        "page-01.png",
        "page-.png",
        "page-1.jpeg",
        "page-1.png.png",
        "page-1",
        "page-x.png",
        "page-12345678901234567890.png",
        "../page-1.png",
        "Page-1.png",
        "index",
    ] {
        assert!(!draft::is_page_file(name), "{name}");
    }
}

#[test]
fn an_index_that_is_no_draft_s_is_refused_whole() {
    assert_eq!(draft::read(&vec![b'a'; LONGEST + 1]), Err(Error::TooLong));
    let mut not_text = index(&[]);
    not_text.push(0xff);
    assert_eq!(draft::read(&not_text), Err(Error::NotText));
    assert_eq!(draft::read(b""), Err(Error::Header));
    assert_eq!(
        draft::read(b"atomos-document-scanner draft 2\n"),
        Err(Error::Header)
    );
    // The most pages, each of the longest line written, are within the
    // bound: every draft written is read.
    let longest: Vec<String> = (0..MOST_PAGES)
        .map(|number| {
            format!(
                "page page-{}.jpg image/jpeg 4294967295 270 crop custom 4294967295 4294967295 4294967295 4294967295",
                9_999_999_999_999_999_999_u64 - u64::try_from(number).unwrap_or(0)
            )
        })
        .collect();
    assert!(longest.iter().all(|line| line.len() < LONGEST_LINE));
    let longest: Vec<&str> = longest.iter().map(String::as_str).collect();
    assert_eq!(
        draft::read(&index(&longest)).map(|entries| entries.len()),
        Ok(MOST_PAGES)
    );
    let more: Vec<String> = (0..=MOST_PAGES)
        .map(|number| format!("page page-{number}.png image/png 1 0"))
        .collect();
    let more: Vec<&str> = more.iter().map(String::as_str).collect();
    assert_eq!(draft::read(&index(&more)), Err(Error::TooMany));
}

#[test]
fn a_line_that_names_no_page_within_its_bounds_is_refused_by_its_number() {
    let good = "page page-1.png image/png 300 0";
    for line in [
        "",
        "pages page-1.png image/png 300 0",
        "page page-1.png image/png 300",
        "page page-1.png image/png",
        "page page-1.png",
        "page",
        "page page-1.png image/png 300 45",
        "page page-1.png image/png 300 -90",
        "page page-1.png image/png 300 0 crop iso_a4_210x297mm 1 2 3",
        "page page-1.png image/png 300 0 crop iso_a4_210x297mm 1 2 3 4 5",
        "page page-1.png image/png 300 0 cut A4 1 2 3 4",
        "page page-1.png image/png 300 0 crop B5 1 2 3 4",
        "page page-1.png image/png 300 0 crop custom 01 2 3 4",
        "page page-1.png image/png 300 0 crop custom 1 +2 3 4",
        "page page-1.png image/png 300 0 crop custom 1 2 -3 4",
        "page page-1.png image/png 300 0 crop custom 1 2 3 4294967296",
        "page page-1.png image/png 0 0",
        "page page-1.png image/png 0300 0",
        "page page-1.png image/png +300 0",
        "page page-1.png image/png 4294967296 0",
        "page page-1.png image/png  300 0",
        "page ../page-1.png image/png 300 0",
        "page /tmp/page-1.png image/png 300 0",
        "page page-1.jpg image/png 300 0",
        "page page-1.png image/jpeg 300 0",
        "page page-1.tif image/tiff 300 0",
        "page page-1.png image/tiff 300 0",
        "page index image/png 300 0",
        // The file of the page before, named again.
        "page page-1.png image/png 150 90",
    ] {
        assert_eq!(
            draft::read(&index(&[good, line])),
            Err(Error::Line(3)),
            "{line:?}"
        );
    }
    // A nought is a number.
    assert_eq!(
        draft::read(&index(&[
            "page page-1.png image/png 300 0 crop custom 0 0 1 1"
        ]))
        .map(|entries| entries[0].crop.map(|crop| crop.rectangle.x)),
        Ok(Some(0))
    );
}

#[test]
fn an_error_says_why_the_index_is_no_draft_s() {
    assert_eq!(
        Error::TooLong.to_string(),
        "the draft's index is longer than 128030 bytes"
    );
    assert_eq!(Error::NotText.to_string(), "the draft's index is not UTF-8");
    assert_eq!(
        Error::Header.to_string(),
        "the draft's index does not begin with its header"
    );
    assert_eq!(
        Error::TooMany.to_string(),
        "the draft names more than 1000 pages"
    );
    assert_eq!(
        Error::Line(7).to_string(),
        "line 7 of the draft's index is no page's"
    );
}

#[test]
fn a_page_is_turned_and_cropped_again_as_its_entry_says() {
    let pixels = pattern(100, 130, Colour::Grey);
    let mut page = page_of(&pixels, 10);
    page.rotate_left();
    page.set_crop(CropChoice::Paper(catalogued("iso_a4_210x297mm")));
    let entry = Entry::of(&page, "page-1.png");
    assert_eq!(entry.file, "page-1.png");
    assert_eq!(entry.media, "image/png");
    assert_eq!(entry.resolution, 10);
    assert_eq!(entry.rotation, Rotation::Left);
    assert_eq!(entry.crop, page.crop());
    let fresh = Page::new(page.scan().clone());
    assert_eq!(entry.applied(fresh.clone()), page);
    // The person's own crop, dragged.
    let mut custom = jpeg_page(RGB_JPEG, 300);
    custom.rotate_right();
    custom.set_crop(CropChoice::Custom);
    custom.set_crop_rectangle(Rectangle {
        x: 1,
        y: 2,
        width: 3,
        height: 4,
    });
    let entry = Entry::of(&custom, "page-2.jpg");
    assert_eq!(entry.crop.and_then(|crop| crop.paper), None);
    assert_eq!(entry.applied(Page::new(custom.scan().clone())), custom);
    // A paper size turned about itself stays that paper size.
    let mut turned = page.clone();
    turned.set_crop(CropChoice::Paper(catalogued("iso_a6_105x148mm")));
    turned.rotate_crop();
    let entry = Entry::of(&turned, "page-3.png");
    assert_eq!(
        entry.crop.and_then(|crop| crop.paper),
        Some(catalogued("iso_a6_105x148mm"))
    );
    assert_eq!(entry.applied(Page::new(turned.scan().clone())), turned);
    // Neither turned nor cropped: the page as it came.
    let whole = Entry::of(&fresh, "page-1.png");
    assert_eq!(whole.applied(fresh.clone()), fresh);
}

/// A rotation.
fn rotation() -> impl Strategy<Value = Rotation> {
    prop::sample::select(vec![
        Rotation::Upright,
        Rotation::Right,
        Rotation::Half,
        Rotation::Left,
    ])
}

/// An entry within the index's bounds.
fn valid_entry() -> impl Strategy<Value = Entry> {
    let crop = prop::option::of(
        (
            prop_oneof![
                Just(None),
                prop::sample::select(PAPERS.to_vec()).prop_map(Some)
            ],
            any::<u32>(),
            any::<u32>(),
            any::<u32>(),
            any::<u32>(),
        )
            .prop_map(|(paper, x, y, width, height)| Crop {
                paper,
                rectangle: Rectangle {
                    x,
                    y,
                    width,
                    height,
                },
            }),
    );
    (
        any::<u64>().prop_map(|number| number % 10_000_000_000_000_000_000),
        prop::sample::select(vec!["image/png", "image/jpeg"]),
        1..=u32::MAX,
        rotation(),
        crop,
    )
        .prop_map(|(number, media, resolution, rotation, crop)| Entry {
            file: draft::file_name(number, media),
            media: media.to_owned(),
            resolution,
            rotation,
            crop,
        })
}

/// A page scanned, turned and cropped as a person may have left it: by a
/// paper size or a crop of its own dragged, and the crop turned about
/// itself.
fn left_page() -> impl Strategy<Value = Page> {
    let choice = prop_oneof![
        Just(CropChoice::None),
        Just(CropChoice::Custom),
        prop::sample::select(PAPERS.to_vec()).prop_map(CropChoice::Paper),
    ];
    (
        1..=24_u32,
        1..=24_u32,
        1..=1200_u32,
        0..4_u8,
        choice,
        prop::option::of((0..30_u32, 0..30_u32, 0..30_u32, 0..30_u32)),
        prop::bool::ANY,
    )
        .prop_map(
            |(width, height, resolution, turns, choice, dragged, turned)| {
                let mut page = page_of(&pattern(width, height, Colour::Grey), resolution);
                for _ in 0..turns {
                    page.rotate_right();
                }
                page.set_crop(choice);
                if let Some((x, y, width, height)) = dragged {
                    page.set_crop_rectangle(Rectangle {
                        x,
                        y,
                        width,
                        height,
                    });
                }
                if turned {
                    page.rotate_crop();
                }
                page
            },
        )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn an_index_written_reads_back_as_the_entries_it_was_written_of(
        entries in prop::collection::vec(valid_entry(), 0..16),
    ) {
        prop_assert_eq!(draft::read(draft::write(&entries).as_bytes()), Ok(entries));
    }

    #[test]
    fn no_bytes_are_read_with_a_panic_and_what_reads_writes_back_as_itself(
        bytes in prop::collection::vec(any::<u8>(), 0..256),
        lines in prop::collection::vec("[a-z0-9 ./+-]{0,48}", 0..6),
    ) {
        for input in [bytes, index(&lines.iter().map(String::as_str).collect::<Vec<_>>())] {
            if let Ok(entries) = draft::read(&input) {
                prop_assert_eq!(draft::read(draft::write(&entries).as_bytes()), Ok(entries));
            }
        }
    }

    #[test]
    fn a_page_left_as_a_person_left_it_is_restored_from_its_entry(page in left_page()) {
        let entry = Entry::of(&page, "page-1.png");
        let restored = entry.applied(Page::new(page.scan().clone()));
        prop_assert_eq!(restored, page);
    }
}
