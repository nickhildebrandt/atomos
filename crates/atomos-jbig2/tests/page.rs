// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `tests/page.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the size given to `decode_at_size` in place of
// `DecodeOptions`, the packed rows of 1 for black and the refusals of a
// page's size are atomos's own.

//! Pages (T.88 section 7.4.8): striped pages, of known and unknown
//! height, and the size a PDF image gives its page; the packed rows of
//! the decoded page (REQ-PDF-24).

mod common;

use atomos_jbig2::{Error, File, Page};

use common::{
    END_OF_PAGE, PAGE_INFORMATION, Picture, assert_picture, check_all, embedded, pixels, reference,
    segment, stream, unlimited,
};

/// Verifies: REQ-PDF-20. Technique: partition. Oracle: reference.
/// (Striped pages, section 7.4.8.2: of known height, of unknown height
/// ended by their last stripe, the last stripe left implicit, one stripe,
/// no end-of-stripe segment.)
#[test]
fn every_striped_page_decodes_to_its_reference() {
    check_all(&[
        ("page_striped", "truchet"),
        ("page_striped_unknown_height", "truchet"),
        ("page_striped_last_stripe_implicit", "truchet"),
        ("page_striped_single_stripe", "truchet"),
        ("page_striped_no_end_of_stripe", "truchet"),
    ]);
}

/// The page `page_striped` decoded at `width` by `height`.
fn decode_at_size(width: u32, height: u32) -> Result<Picture, Error> {
    let data = stream("page_striped");
    let budget = unlimited();
    let file = File::read(&data, &budget).expect("the file reads");
    let page = file.page(0).expect("the file has a page");
    let bitmap = page.decode_at_size(width, height, &budget)?;
    assert_eq!((bitmap.width(), bitmap.height()), (width, height));
    Ok(pixels(&bitmap))
}

/// The reference picture `truchet` cut off or filled with white to
/// `width` by `height`.
fn truchet_at_size(width: usize, height: usize) -> Picture {
    let truchet = reference("truchet");
    (0..height)
        .map(|y| {
            (0..width)
                .map(|x| truchet.get(y).and_then(|row| row.get(x)) == Some(&true))
                .collect()
        })
        .collect()
}

/// Verifies: REQ-PDF-20. Technique: boundary. Oracle: reference.
/// (The size a PDF image states for its page, ISO 32000-2 section 8.9.5,
/// against the page's 163 by 109 pixels: smaller, larger, smaller in one
/// direction and larger in the other.)
#[test]
fn a_size_given_by_the_image_cuts_off_and_fills_the_page() {
    for (width, height) in [(81, 54), (179, 125), (179, 54)] {
        let picture = decode_at_size(width, height).expect("the page decodes");
        assert_picture(
            &format!("page_striped at {width} by {height}"),
            &picture,
            &truchet_at_size(width as usize, height as usize),
        );
    }
}

/// Verifies: REQ-PDF-20. Technique: boundary. Oracle: specification.
/// (A size of no pixel, and one past 2^22 pixels a side.)
#[test]
fn a_given_size_of_no_pixel_or_past_the_largest_is_refused() {
    assert!(matches!(decode_at_size(0, 109), Err(Error::EmptyPage)));
    assert!(matches!(decode_at_size(163, 0), Err(Error::EmptyPage)));
    assert!(matches!(
        decode_at_size((1 << 22) + 1, 1),
        Err(Error::BitmapTooLarge)
    ));
}

/// Verifies: REQ-PDF-24. Technique: partition. Oracle: specification.
/// (Widths of a whole byte and of a part of one: each row whole bytes,
/// its first pixel in the most significant bit, 1 black, the bits past
/// the width 0.)
#[test]
fn the_page_is_packed_one_bit_a_pixel_with_rows_of_whole_bytes() {
    let data = stream("page_striped");
    let budget = unlimited();
    let file = File::read(&data, &budget).expect("the file reads");
    let bitmap = file
        .page(0)
        .expect("a page")
        .decode(&budget)
        .expect("it decodes");
    let truchet = reference("truchet");

    assert_eq!(bitmap.row_bytes(), 21, "163 pixels in 21 bytes");
    assert_eq!(bitmap.bytes().len(), 21 * 109);
    for (y, (row, expected)) in bitmap.rows().zip(&truchet).enumerate() {
        for (x, &black) in expected.iter().enumerate() {
            assert_eq!(
                row[x / 8] & (0x80 >> (x % 8)) != 0,
                black,
                "row {y}, column {x}"
            );
        }
        assert_eq!(row[20] & 0x1F, 0, "row {y}: the bits past the width");
    }

    // A black page of 16 by 3 pixels and one of 3 by 2.
    for (width, height, bytes) in [(16, 3, vec![0xFF; 6]), (3, 2, vec![0xE0, 0xE0])] {
        let stream = embedded(width, height, 0x04, &[]);
        let page = Page::embedded(&stream, None, &budget).expect("the page reads");
        let bitmap = page.decode(&budget).expect("it decodes");
        assert_eq!(bitmap.bytes(), bytes, "{width} by {height}");
        let (rows, reservation) = bitmap.into_parts();
        assert_eq!(rows, bytes);
        assert_eq!(
            reservation.bytes(),
            u64::try_from(bytes.len()).expect("a length fits"),
            "the rows' bytes held"
        );
    }
}

/// Verifies: REQ-PDF-20. Technique: decision-table. Oracle: specification.
/// (A page's size, section 7.4.8: no page information, an unknown height
/// without stripes, no pixel, past 2^22 pixels a side; no data, and data
/// that end inside the page information's header, said truncated.)
#[test]
fn a_page_without_a_size_is_refused() {
    let budget = unlimited();
    let no_information = segment(0, END_OF_PAGE, &[], 1, &[]);
    assert!(matches!(
        Page::embedded(&no_information, None, &budget),
        Err(Error::NoPageInformation)
    ));
    let whole = embedded(16, 3, 0x04, &[]);
    for cut in [&whole[..0], &whole[..5]] {
        assert!(
            matches!(Page::embedded(cut, None, &budget), Err(Error::Truncated)),
            "{} bytes",
            cut.len()
        );
    }
    for (width, height, error) in [
        (8, u32::MAX, Error::UnknownPageHeight),
        (0, 8, Error::EmptyPage),
        (8, 0, Error::EmptyPage),
        ((1 << 22) + 1, 8, Error::BitmapTooLarge),
        (8, (1 << 22) + 1, Error::BitmapTooLarge),
    ] {
        let stream = embedded(width, height, 0, &[]);
        let refusal = Page::embedded(&stream, None, &budget).map(|_| ());
        assert_eq!(refusal, Err(error), "{width} by {height}");
    }
    let short = segment(0, PAGE_INFORMATION, &[], 1, &[0; 10]);
    assert!(matches!(
        Page::embedded(&short, None, &budget),
        Err(Error::Truncated)
    ));
}
