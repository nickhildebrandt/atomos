// SPDX-License-Identifier: Apache-2.0

//! Streams found by fuzzing and by the review rounds that ran the decoder
//! (archreview r82 strand Q2, its AFL hangs and its differential loop's
//! mutant 8876; archreview r103 strand Q2, its raw-bytes target's hang),
//! each kept as a fixture of its own and decoded here as it was found: a
//! stream that bought seconds with a few hundred bytes, one refused for a
//! reservation larger than it needs, one cut. Each is refused or decoded
//! within its budget, priced by time (REQ-PDF-18, REQ-PDF-25).

mod common;

use atomos_budget::{Budget, Resource, Stop};
use atomos_jbig2::{Error, File, Globals, Page, PageBitmap};

use common::{embedded_stream, limited, pixels, stream, unlimited};

/// The page of the embedded stream `name` with its globals, decoded under
/// `budget`.
fn decode_with_globals(name: &str, budget: &Budget) -> Result<PageBitmap, Error> {
    let (page, globals) = embedded_stream(name);
    let globals = Globals::read(&globals, budget)?;
    let page = Page::embedded(&page, Some(&globals), budget)?;
    page.decode(budget)
}

/// The first page of the file `data`, decoded under `budget`.
fn decode_first(data: &[u8], budget: &Budget) -> Result<PageBitmap, Error> {
    let file = File::read(data, budget)?;
    let page = file.page(0).ok_or(Error::NoPageInformation)?;
    page.decode(budget)
}

/// Verifies: REQ-PDF-18, REQ-PDF-25. Technique: fault-injection (four of
/// r82's AFL hangs: a text region refining each of its 2,566,156,333 or
/// 3,314,521,665 instances with the first adaptive pixel below its row, on
/// itself, on itself over black, and below under Huffman tables). Oracle:
/// specification and jbig2dec 0.20, which refuses each at once ("adaptive
/// template pixel is out of field (segment 2)"): the refinement's first
/// adaptive pixel must lie where the region is decoded already, so the
/// region is refused at its header and left off the page (the one under
/// Huffman tables earlier still, at its symbol dictionary's broken
/// MMR-coded bitmap), within a few units of work, where it ran 0.11 to 0.13 us a unit for as long as the
/// work allowed (2 s at 2^24 units).
#[test]
fn refinements_whose_first_adaptive_pixel_is_not_yet_decoded_are_refused_at_once() {
    for name in [
        "text_refinement_pixel_below_its_row",
        "text_refinement_pixel_on_itself",
        "text_refinement_pixel_on_itself_over_black",
        "text_refinement_pixel_below_its_row_under_tables",
    ] {
        let budget = limited(16 << 20, 1 << 24);
        let decoded = decode_with_globals(name, &budget);
        match &decoded {
            Ok(bitmap) => assert_eq!((bitmap.width(), bitmap.height()), (163, 109), "{name}"),
            // Its symbol dictionary's MMR-coded bitmap is broken: refused
            // there, before any region.
            Err(Error::MmrCode) if name.ends_with("_under_tables") => {}
            Err(error) => panic!("{name}: {}", atomos_error::said(error)),
        }
        assert!(
            budget.drawn(Resource::Work) < 1 << 10,
            "{name}: {} units",
            budget.drawn(Resource::Work)
        );
        drop(decoded);
        assert_eq!(budget.drawn(Resource::Bytes), 0, "{name}: every byte back");
    }
}

/// Verifies: REQ-PDF-17, REQ-PDF-18. Technique: boundary value analysis
/// (r82's fifth AFL hang: a text region of 163 by 0 pixels at row 792,576,
/// with 1,072,551,297 refined instances, its adaptive pixels where the
/// standard allows them; and the same region moved onto the page, 109
/// rows high). Oracle: specification: off the page, the region is not
/// decoded at all, a few units; on the page, nothing refuses it but its
/// work, which stops it at the limit, every byte given back.
#[test]
fn a_text_region_of_a_billion_instances_is_left_off_or_stopped_at_its_work_limit() {
    let name = "text_region_of_no_row_with_a_billion_instances";
    let budget = limited(16 << 20, 1 << 16);
    let bitmap = decode_with_globals(name, &budget)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!((bitmap.width(), bitmap.height()), (163, 109));
    assert!(budget.drawn(Resource::Work) < 1 << 10);

    // Its height 0 and its row 792,576 stated 109 and 0.
    let (page, globals) = embedded_stream(name);
    let stated = [0, 0, 0, 0xA3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0C, 0x18, 0];
    let at = page
        .windows(stated.len())
        .position(|window| window == stated)
        .expect("the region's information");
    let mut moved = page.clone();
    moved[at..at + stated.len()]
        .copy_from_slice(&[0, 0, 0, 0xA3, 0, 0, 0, 109, 0, 0, 0, 0, 0, 0, 0, 0]);
    let budget = limited(16 << 20, 1 << 16);
    let result = Globals::read(&globals, &budget)
        .and_then(|globals| Page::embedded(&moved, Some(&globals), &budget)?.decode(&budget));
    assert!(
        matches!(
            result,
            Err(Error::Stopped(Stop::Exhausted(refusal))) if refusal.resource == Resource::Work
        ),
        "{result:?}"
    );
    assert_eq!(budget.drawn(Resource::Work), 1 << 16);
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-18. Technique: boundary value analysis (r82's sixth
/// stream: a halftone grid of 1,179,682 by 18 cells, every one of them
/// off its region of 155 by 101 pixels). Oracle: specification and the
/// other decoders (hayro-jbig2 0.5.0 and jbig2dec 0.20 draw the page in
/// 0.31 and 0.52 s): its cells, its skip mask and its grey-scale planes
/// paid by their time, it decodes within 2^17 units (125,078 measured,
/// 0.25 s) -- when every cell cost a unit it needed more than 2^24.
#[test]
fn a_halftone_grid_of_21_million_cells_decodes_within_its_priced_work() {
    let budget = limited(16 << 20, 1 << 17);
    let bitmap = decode_with_globals("halftone_grid_of_21_million_cells_off_its_region", &budget)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!((bitmap.width(), bitmap.height()), (155, 101));
    assert!(bitmap.complete());
}

/// Verifies: REQ-PDF-18. Technique: boundary value analysis (r103's hang
/// of its raw-bytes target: an intermediate generic region 1,048,652
/// pixels wide and 109 high under a page of 163 by 109, 114 million
/// pixels for 2,104 bytes). Oracle: specification (its rows are paid by
/// their pixels, about 111,600 units: decoded under 2^17 units, stopped
/// under 2^16).
#[test]
fn a_generic_region_a_million_pixels_wide_is_paid_by_its_pixels() {
    let data = stream("generic_region_a_million_pixels_wide");
    let budget = limited(16 << 20, 1 << 17);
    let bitmap = decode_first(&data, &budget)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!((bitmap.width(), bitmap.height()), (163, 109));
    let budget = limited(16 << 20, 1 << 16);
    assert!(matches!(
        decode_first(&data, &budget),
        Err(Error::Stopped(Stop::Exhausted(refusal))) if refusal.resource == Resource::Work
    ));
}

/// Verifies: REQ-PDF-17. Technique: fault-injection (the same region
/// under a budget of 1 MiB, its words 14 MB). Oracle: specification (a
/// refusal names its bound: what was asked of which resource and what
/// was left).
#[test]
fn a_region_past_the_budget_is_refused_naming_what_was_asked_and_left() {
    let data = stream("generic_region_a_million_pixels_wide");
    let budget = limited(1 << 20, 1 << 20);
    let error = decode_first(&data, &budget).expect_err("14 MB of words past 1 MiB");
    let Error::Stopped(Stop::Exhausted(refusal)) = error else {
        panic!("{}", atomos_error::said(&error));
    };
    assert_eq!(refusal.resource, Resource::Bytes);
    assert_eq!(
        atomos_error::said(&error),
        format!(
            "the JBIG2 decode was stopped: the budget refused {} bytes: {} left",
            refusal.asked, refusal.available
        )
    );
}

/// Verifies: REQ-PDF-17. Technique: metamorphic (r82's mutant 8876 of
/// `composite_or_xor_replace_text`, refused "the JBIG2 decode was stopped"
/// at once under 1 GiB: its fourth text region states 49,833 by 2,097,152
/// pixels, 13,069,451,264 bytes of words, at 2,097,152 by 1,835,008, off
/// the page of 163 by 109). Oracle: the same stream with that region
/// stated 1 by 1 -- hayro-jbig2 and jbig2dec draw the same page: a region
/// placed off the page changes nothing and is reserved by its part on the
/// page, none.
#[test]
fn a_text_region_off_the_page_reserves_nothing_and_changes_nothing() {
    let data = stream("text_region_off_the_page");
    let budget = limited(1 << 20, 1 << 20);
    let bitmap = decode_first(&data, &budget)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(budget.most_held() < 1 << 20);

    // The region's width and height, 49,833 and 2,097,152, stated 1 and 1.
    let stated = [0, 0, 0xC2, 0xA9, 0, 0x20, 0, 0];
    let at = data
        .windows(stated.len())
        .position(|window| window == stated)
        .expect("the region's size");
    let mut small = data.clone();
    small[at..at + stated.len()].copy_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1]);
    let budget = unlimited();
    let expected = decode_first(&small, &budget).expect("the page decodes");
    assert_eq!((bitmap.width(), bitmap.height()), (163, 109));
    assert_eq!(pixels(&bitmap), pixels(&expected));
}

/// The rows of `cut` that equal `whole`'s from the top, every row after
/// them checked white: a row the decoder read past the cut in is cleared,
/// never drawn from what lies past the data.
fn rows_kept(name: &str, cut: &PageBitmap, whole: &PageBitmap) -> usize {
    let (cut, whole) = (pixels(cut), pixels(whole));
    let equal = cut
        .iter()
        .zip(whole.iter())
        .take_while(|(cut, whole)| cut == whole)
        .count();
    for (y, row) in cut.iter().enumerate().skip(equal) {
        assert!(
            row.iter().all(|&black| !black),
            "{name}: row {y} after the cut"
        );
    }
    equal
}

/// Verifies: REQ-PDF-25. Technique: fault-injection (a generic region's
/// coded data cut in its middle, the data cut inside the region's
/// segment header, and a random-access file cut inside its page
/// information). Oracle: the whole stream's decode: whole, the page is
/// complete; cut, it is not, and the rows decoded before the cut equal
/// the whole decode's row by row -- at least a quarter of them where half
/// the coded data stands -- and the rest are white; a segment other than
/// a region cut is left out, so the file cut in its page information has
/// no page.
#[test]
fn a_page_cut_inside_its_data_is_incomplete_and_keeps_the_rows_before() {
    let data = stream("generic_template0");
    let budget = unlimited();
    let whole = decode_first(&data, &budget).expect("the whole page");
    assert!(whole.complete());

    // The file header (13 bytes), the page information (30) and the
    // region's header (11): its data from 54 on, 479 bytes, the first 26
    // its fields.
    let cut = decode_first(&data[..54 + 26 + 226], &budget).expect("the cut page");
    assert!(!cut.complete());
    let equal = rows_kept("generic_template0", &cut, &whole);
    assert!(equal >= 109 / 4, "{equal} rows equal");

    let embedded = Page::embedded(&data[13..54 + 26 + 226], None, &budget)
        .and_then(|page| page.decode(&budget))
        .expect("the cut embedded page");
    assert!(!embedded.complete());
    assert_eq!(pixels(&embedded), pixels(&cut));

    let headless = decode_first(&data[..54 + 5], &budget).expect("the page without its region");
    assert!(!headless.complete());
    assert!(headless.bytes().iter().all(|&byte| byte == 0));

    // A random-access file: its four headers from 13 on, its data from 57,
    // cut inside the page information's 19 bytes, which are left out.
    let random = stream("file_random_access");
    let file = File::read(&random[..57 + 5], &budget).expect("the cut file reads");
    assert!(file.page(0).is_none());
}

/// Verifies: REQ-PDF-25. Technique: fault-injection (the last region's
/// coded data cut in its middle: a generic region of template 0 with its
/// adaptive pixels moved, decoded pixel by pixel; refinements of the page
/// of template 0 with the default and with moved adaptive pixels and of
/// template 1; a text region; a generic region of a random-access file).
/// Oracle: the whole stream's decode: cut, the page is incomplete; a
/// generic or refinement region keeps the rows before the cut equal to
/// the whole decode's and the rest white, and a text region the instances
/// placed before it, black only where the whole page is.
#[test]
fn a_region_of_any_kind_cut_keeps_only_what_its_data_held() {
    for (name, rows, cut_at) in [
        ("generic_template0_custom_at", true, 300),
        ("refine_template0", true, 250),
        ("refine_template0_custom_at", true, 300),
        ("refine_template1", true, 250),
        ("text_bottomleft", false, 200),
        ("file_random_access", true, 200),
    ] {
        let data = stream(name);
        let budget = unlimited();
        let whole = decode_first(&data, &budget).expect("the whole page");
        assert!(whole.complete(), "{name}");
        let cut = decode_first(&data[..data.len() - cut_at], &budget)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        assert!(!cut.complete(), "{name}");

        let (cut_pixels, whole_pixels) = (pixels(&cut), pixels(&whole));
        assert_ne!(cut_pixels, whole_pixels, "{name}");
        for (cut_row, whole_row) in cut_pixels.iter().zip(whole_pixels.iter()) {
            for (&cut, &whole) in cut_row.iter().zip(whole_row.iter()) {
                assert!(!cut || whole, "{name}: black past the whole page");
            }
        }
        assert!(cut_pixels.iter().flatten().any(|&black| black), "{name}");
        if rows {
            assert!(rows_kept(name, &cut, &whole) > 0, "{name}");
        }
    }
}

/// Verifies: REQ-PDF-25. Technique: fault-injection (generic regions of
/// the default and of moved adaptive pixels, and refinements of either
/// and of template 1, their coded data cut 1, 2 and 3 bytes before their
/// end). Oracle: the whole stream's decode: the page is incomplete, its
/// rows equal the whole decode's down to the cut and are white after it
/// -- the last row the decoder reached is never drawn from what lies past
/// the data.
#[test]
fn a_region_cut_just_before_its_end_draws_no_row_from_past_it() {
    // Where each region's data end (the file header, the page
    // information, the segments before and the region's header ahead).
    for (name, end) in [
        ("generic_template0", 533),
        ("generic_template0_custom_at", 627),
        ("refine_template0", 1893),
        ("refine_template0_custom_at", 1951),
        ("refine_template1", 1801),
    ] {
        let data = stream(name);
        let budget = unlimited();
        let whole = decode_first(&data, &budget).expect("the whole page");
        for short in 1..=3 {
            let cut = decode_first(&data[..end - short], &budget)
                .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
            assert!(!cut.complete(), "{name} {short}");
            rows_kept(name, &cut, &whole);
        }
    }
}

/// Verifies: REQ-PDF-25. Technique: fault-injection (halftone regions
/// whose grey-scale data are cut: arithmetic-coded, with skipped cells,
/// MMR-coded, and the last of several regions combined on one page).
/// Oracle: the decode of the data without the region: a halftone's cells
/// are drawn only from grey values read whole, so a cut region is left
/// out -- none drawn from the filler past the data, no area wiped with
/// its default pixel -- and the page is incomplete.
#[test]
fn a_halftone_region_cut_is_left_out_of_its_page() {
    // Each region's segment: where its header starts, and a cut inside
    // its grey-scale data (which follow 38 bytes of fields after the
    // segment's 12-byte header).
    for (name, header, cut_at) in [
        ("halftone", 82, 160),
        ("halftone_rotated_grid_skip", 95, 200),
        ("halftone_10_bitplanes_mmr", 82, 600),
        ("halftone_combination_operators", 1577, 1629),
    ] {
        let data = stream(name);
        let budget = unlimited();
        let without = decode_first(&data[..header], &budget)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        let cut = decode_first(&data[..cut_at], &budget)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        assert!(!cut.complete(), "{name}");
        assert_eq!(pixels(&cut), pixels(&without), "{name}");
    }
}

/// Verifies: REQ-PDF-25. Technique: fault-injection (an MMR-coded
/// generic region cut inside its coded data, and one whose data hold 64
/// zero bits in their middle). Oracle: the whole stream's decode: the
/// rows decoded before the cut or the broken code stand, black only where
/// the whole page is, and the page is incomplete.
#[test]
fn an_mmr_region_cut_or_broken_is_incomplete_and_keeps_its_rows_before() {
    let data = stream("generic_mmr");
    let budget = unlimited();
    let whole = decode_first(&data, &budget).expect("the whole page");
    assert!(whole.complete());

    // The region's data run from 54 to 944, its fields the first 18.
    let mut broken = data.clone();
    broken[500..508].fill(0);
    for (case, page) in [("cut", &data[..600]), ("broken", &broken[..])] {
        let page = decode_first(page, &budget)
            .unwrap_or_else(|error| panic!("{case}: {}", atomos_error::said(&error)));
        assert!(!page.complete(), "{case}");
        let (page, whole) = (pixels(&page), pixels(&whole));
        assert!(page.iter().flatten().any(|&black| black), "{case}");
        for (row, whole_row) in page.iter().zip(whole.iter()) {
            for (&black, &whole) in row.iter().zip(whole_row.iter()) {
                assert!(!black || whole, "{case}: black past the whole page");
            }
        }
    }
}

/// Verifies: REQ-PDF-25. Technique: fault-injection (globals whose data
/// end inside a segment header after their symbol dictionary, for a page
/// whose own data are whole and need nothing past the dictionary).
/// Oracle: specification: the globals are not what their data state, so
/// the page is incomplete, where the same page with its globals whole is
/// complete.
#[test]
fn a_page_whose_globals_are_cut_is_incomplete() {
    let (page, whole) = embedded_stream("text_region_of_no_row_with_a_billion_instances");
    let mut cut = whole.clone();
    cut.extend_from_slice(&[0, 0, 0, 9, 0]);
    let budget = unlimited();
    for (globals, complete) in [(&whole, true), (&cut, false)] {
        let globals = Globals::read(globals, &budget).expect("the globals read");
        let bitmap = Page::embedded(&page, Some(&globals), &budget)
            .and_then(|page| page.decode(&budget))
            .expect("the page decodes");
        assert_eq!(bitmap.complete(), complete);
    }
}
