// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-jbig2`: `hayro-jbig2/tests/memory.rs`,
//! `hayro-jbig2/tests/cancel.rs`; the budget in place of the memory limit and
//! the cancel handle, its exact boundaries, and the streams written by hand are
//! atomos's own.
//!
//! The budget a decode draws on: every bitmap and list reserved before it
//! is allocated (REQ-PDF-17), every loop the stream chooses paid in work
//! (REQ-PDF-18), and a request gone stale stopped at its next spend.

mod common;

use atomos_budget::{Budget, Cancellation, Exhausted, Limits, Resource, Stop};
use atomos_jbig2::{Error, File, Page};

use common::{
    IMMEDIATE_REFINEMENT_REGION, IMMEDIATE_TEXT_REGION, INTERMEDIATE_GENERIC_REGION,
    ONE_SYMBOL_IDS, SYMBOL_DICTIONARY, assert_picture, decode, decode_file, embedded,
    huffman_text_region_data, limited, one_pixel_dictionary, reference, region_information,
    segment, stream, unlimited,
};

/// The bytes of a page's words: rows of whole 32-bit words.
fn words_bytes(width: u64, height: u64) -> u64 {
    width.div_ceil(32) * 4 * height
}

/// The bytes of a packed page: rows of whole bytes.
fn packed_bytes(width: u64, height: u64) -> u64 {
    width.div_ceil(8) * height
}

/// Whether `result` is the budget's refusal of `resource`.
fn refused<T>(result: &Result<T, Error>, resource: Resource) -> bool {
    matches!(
        result,
        Err(Error::Stopped(Stop::Exhausted(Exhausted { resource: what, .. }))) if *what == resource
    )
}

/// The first page of file `name`, read with a budget of its own, decoded
/// with `budget`.
fn decode_first_page(name: &str, budget: &Budget) -> Result<(), Error> {
    let data = stream(name);
    let file = File::read(&data, &unlimited()).expect("the file reads");
    let page = file.page(0).expect("the file has a page");
    page.decode(budget).map(drop)
}

/// Verifies: REQ-PDF-17. Technique: boundary. Oracle: specification.
/// (A white page of 64 by 4 pixels: its words, 32 bytes, then its packed
/// rows, 32 more, held at once while it is packed; the words given back
/// after. Exactly 64 bytes decode it, 63 are refused, and every byte is
/// given back when the page is dropped or refused.)
#[test]
fn a_page_draws_exactly_its_words_and_its_packed_rows() {
    let data = embedded(64, 4, 0, &[]);
    let page = Page::embedded(&data, None, &unlimited()).expect("the page reads");
    let exact = words_bytes(64, 4) + packed_bytes(64, 4);
    assert_eq!(exact, 64);

    let budget = limited(exact, u64::MAX);
    let bitmap = page
        .decode(&budget)
        .expect("the exact bytes decode the page");
    assert_eq!(
        budget.drawn(Resource::Bytes),
        packed_bytes(64, 4),
        "the rows held"
    );
    drop(bitmap);
    assert_eq!(budget.drawn(Resource::Bytes), 0, "every byte given back");

    let budget = limited(exact - 1, u64::MAX);
    assert!(refused(&page.decode(&budget), Resource::Bytes));
    assert_eq!(
        budget.drawn(Resource::Bytes),
        0,
        "nothing held after a refusal"
    );
}

/// Verifies: REQ-PDF-17. Technique: boundary. Oracle: specification.
/// (`generic_template0`: a page of 163 by 109 pixels, 2,616 bytes of
/// words, with a region of template 0 decoded into it, whose 2^16
/// contexts of 4 bytes are held while it decodes. Exactly those bytes
/// decode it; one fewer is refused.)
#[test]
fn a_generic_region_draws_exactly_its_page_and_its_contexts() {
    let exact = words_bytes(163, 109) + (1 << 16) * 4;
    assert_eq!(exact, 264_760);

    assert_eq!(
        decode_first_page("generic_template0", &limited(exact, u64::MAX)),
        Ok(())
    );
    let budget = limited(exact - 1, u64::MAX);
    assert!(refused(
        &decode_first_page("generic_template0", &budget),
        Resource::Bytes
    ));
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-18. Technique: boundary. Oracle: specification.
/// (`generic_template0`: its three segments, a unit each; its 109 rows
/// of 163 pixels, each its pixels and 16 more; its 109 packed rows, each
/// its 6 words and 2 more; 1,024 of those a unit, what is left below a
/// unit not spent. Exactly 3 + 19 units decode it; one fewer is refused.)
#[test]
fn a_generic_region_spends_exactly_its_pixels_rows_and_segments() {
    let exact = 3 + (109 * (163 + 16) + 109 * (6 + 2)) / 1024;
    assert_eq!(exact, 3 + 19);

    let budget = limited(u64::MAX, exact);
    assert_eq!(decode_first_page("generic_template0", &budget), Ok(()));
    assert_eq!(budget.drawn(Resource::Work), exact);
    let budget = limited(u64::MAX, exact - 1);
    assert!(refused(
        &decode_first_page("generic_template0", &budget),
        Resource::Work
    ));
}

/// Verifies: REQ-PDF-18. Technique: boundary. Oracle: specification.
/// (`refine_template0`: four segments, a unit each; the intermediate
/// region's 109 rows and the refinement's 109, decoded into the page,
/// each 163 pixels and 16 more; the 109 packed rows, each 6 words and 2
/// more; 1,024 of those a unit. Exactly 4 + 38 units decode it; one fewer
/// is refused.)
#[test]
fn a_refinement_region_spends_exactly_its_pixels_rows_and_segments() {
    let exact = 4 + (2 * 109 * (163 + 16) + 109 * (6 + 2)) / 1024;
    assert_eq!(exact, 4 + 38);

    let budget = limited(u64::MAX, exact);
    assert_eq!(decode_first_page("refine_template0", &budget), Ok(()));
    assert_eq!(budget.drawn(Resource::Work), exact);
    let budget = limited(u64::MAX, exact - 1);
    assert!(refused(
        &decode_first_page("refine_template0", &budget),
        Resource::Work
    ));
}

/// An intermediate generic region of `width` by `height` pixels, template
/// 0 at its nominal adaptive pixels, no data.
fn generic_region(width: u32, height: u32) -> Vec<u8> {
    let mut data = region_information(width, height);
    data.push(0x00);
    data.extend_from_slice(&[0x03, 0xFF, 0xFD, 0xFF, 0x02, 0xFE, 0xFE, 0xFE]);
    segment(1, INTERMEDIATE_GENERIC_REGION, &[], 1, &data)
}

/// Verifies: REQ-PDF-17. Technique: boundary. Oracle: specification.
/// (A region of 0xFFFFFFFF by 0xFFFFFFFF pixels is refused by its size
/// before anything is reserved; one of 2^22 by 2^22, the largest, asks the
/// budget for its 2^41 bytes and is refused before it is allocated.)
#[test]
fn a_huge_generic_region_is_refused_before_it_is_allocated() {
    let budget = limited(1 << 20, u64::MAX);
    let page_bytes = words_bytes(8, 8);

    let data = embedded(8, 8, 0, &[generic_region(u32::MAX, u32::MAX)]);
    let page = Page::embedded(&data, None, &unlimited()).expect("the page reads");
    assert_eq!(page.decode(&budget).map(drop), Err(Error::BitmapTooLarge));
    assert_eq!(budget.drawn(Resource::Bytes), 0);

    let data = embedded(8, 8, 0, &[generic_region(1 << 22, 1 << 22)]);
    let page = Page::embedded(&data, None, &unlimited()).expect("the page reads");
    assert_eq!(
        page.decode(&budget).map(drop),
        Err(Error::Stopped(Stop::Exhausted(Exhausted {
            resource: Resource::Bytes,
            asked: 1 << 41,
            available: (1 << 20) - page_bytes,
        })))
    );
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-18. Technique: scenario. Oracle: invariant.
/// (A thousand immediate refinements of the page of 64 by 64 pixels, each
/// refining what the one before left on the page -- the shape of a
/// stream that computes with its own output: every segment is paid a
/// unit and every row its 64 pixels and 16 more, 5 units a refinement,
/// so 5,000 units stop it, while it decodes without a limit.)
#[test]
fn refinements_of_their_own_output_are_stopped_by_fuel() {
    let mut region = region_information(64, 64);
    region.push(0x01);
    let segments: Vec<Vec<u8>> = (1..=1000)
        .map(|number| segment(number, IMMEDIATE_REFINEMENT_REGION, &[], 1, &region))
        .collect();
    let data = embedded(64, 64, 0, &segments);
    let page = Page::embedded(&data, None, &unlimited()).expect("the page reads");

    let budget = unlimited();
    page.decode(&budget).expect("the refinements decode");
    assert!(
        budget.drawn(Resource::Work) >= 1000 * (1 + 64 * (64 + 16) / 1024),
        "each row is paid"
    );

    let budget = limited(u64::MAX, 5_000);
    assert!(refused(&page.decode(&budget), Resource::Work));
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// An immediate Huffman text region (segment 2) of 8 by 8 pixels stating
/// 0xFFFFFFFF instances of the symbol of segment 1, followed by `zeros`
/// zero bytes: each instance after a strip's first costs 4 bits.
fn huge_text_region(zeros: usize) -> Vec<u8> {
    let data = huffman_text_region_data(u32::MAX, &ONE_SYMBOL_IDS, &vec![0; zeros]);
    segment(2, IMMEDIATE_TEXT_REGION, &[1], 1, &data)
}

/// Verifies: REQ-PDF-18. Technique: boundary. Oracle: invariant.
/// (A text region of 0xFFFFFFFF instances, its data enough for 131,072:
/// each instance is paid 16 pixels' worth, 2,048 units for them all, so
/// 2^10 units stop it before its data ends.)
#[test]
fn a_text_region_of_a_huge_instance_count_is_stopped_by_fuel() {
    let data = embedded(
        8,
        8,
        0,
        &[one_pixel_dictionary(1), huge_text_region(1 << 16)],
    );
    let page = Page::embedded(&data, None, &unlimited()).expect("the page reads");

    let budget = unlimited();
    let bitmap = page
        .decode(&budget)
        .expect("the page decodes to the data's end");
    assert_eq!(bitmap.bytes()[0], 0x80, "the symbol placed at the origin");
    assert!(
        budget.drawn(Resource::Work) > 1 << 10,
        "each instance is paid"
    );

    let budget = limited(u64::MAX, 1 << 10);
    assert!(refused(&page.decode(&budget), Resource::Work));
}

/// Verifies: REQ-PDF-18. Technique: state-transition. Oracle: specification.
/// (A budget whose request's ticket went stale before the decode: it stops
/// at the first spend, nothing held.)
#[test]
fn a_cancelled_request_stops_the_decode() {
    let cancellation = Cancellation::new();
    let ticket = cancellation.ticket();
    cancellation.advance();
    let budget = unlimited().with_ticket(ticket);

    assert!(matches!(
        decode_first_page("generic_template0", &budget),
        Err(Error::Stopped(Stop::Cancelled(_)))
    ));
    assert_eq!(budget.drawn(Resource::Bytes), 0);

    let data = stream("generic_template0");
    assert!(matches!(
        File::read(&data, &budget),
        Err(Error::Stopped(Stop::Cancelled(_)))
    ));
}

/// Verifies: REQ-PDF-17. Technique: partition. Oracle: specification.
/// (Upstream's memory tests: three immediate regions of 512 by 512
/// pixels after one decoded into the page decode within exactly the
/// page, one such region and one template's contexts, as each region is
/// given back once it is on the page, and one byte fewer is refused;
/// intermediate regions kept, a page of 1,024 by 1,024 pixels, a
/// halftone grid, a large symbol, many symbols, and a dictionary in the
/// globals are each refused by 48 KiB, or 8 KiB for the many symbols,
/// with every byte given back.)
#[test]
fn memory_streams_decode_or_are_refused_within_their_bytes() {
    let name = "memory_immediate_regions";
    let exact = words_bytes(163, 109) + words_bytes(512, 512) + (1 << 16) * 4;
    let data = stream(name);
    let file = File::read(&data, &unlimited()).expect("the file reads");
    let first = file.page(0).expect("a page");
    let budget = limited(exact, u64::MAX);
    assert_picture(name, &decode(name, &first, &budget), &reference("truchet"));
    let budget = limited(exact - 1, u64::MAX);
    assert!(
        refused(&first.decode(&budget), Resource::Bytes),
        "{name}: refused"
    );

    for (name, bytes) in [
        ("memory_intermediate_regions", 49_152),
        ("memory_page", 49_152),
        ("memory_halftone_grid", 49_152),
        ("memory_symbol_dictionary_large_symbol", 49_152),
        ("memory_symbol_dictionary_many_symbols", 8_192),
        ("memory_symbol_dictionary_global", 49_152),
    ] {
        let budget = Budget::new(Limits {
            bytes,
            work: u64::MAX,
        });
        let result = decode_file(&stream(name), &budget);
        assert!(refused(&result, Resource::Bytes), "{name}: refused");
        assert_eq!(
            budget.drawn(Resource::Bytes),
            0,
            "{name}: every byte given back"
        );
    }
}

/// `bits`, the first the most significant of its byte, packed into
/// bytes; the last byte padded with 0.
fn packed(bits: &[bool]) -> Vec<u8> {
    bits.chunks(8)
        .map(|byte| {
            byte.iter()
                .zip((0..8).rev())
                .fold(0, |packed, (&bit, shift)| packed | (u8::from(bit) << shift))
        })
        .collect()
}

/// The `length` low bits of `value`, the most significant first.
fn bits_of(value: u32, length: u32) -> impl Iterator<Item = bool> {
    (0..length)
        .rev()
        .map(move |shift| (value >> shift) & 1 == 1)
}

/// The embedded page of 1 by 1 pixel holding one Huffman symbol
/// dictionary of `count` symbols of no width, one row high, all exported,
/// by the standard tables B.4, B.2 and B.1 (attack-r30, pdf.md F7): HCDH
/// 1 ('0'), `count` widths of 0 ('0' each), OOB ('111111'), BMSIZE 0
/// ('0 0000'), aligned -- the collective bitmap, of no column, has no
/// byte --, then the export runs 0 ('0 0000') and `count` ('110' and 16
/// bits above 272, for a count of 272 to 65,807).
fn symbols_of_no_width(count: u32) -> Vec<u8> {
    let mut bits = vec![false];
    bits.extend(std::iter::repeat_n(
        false,
        usize::try_from(count).expect("a count fits"),
    ));
    bits.extend([true; 6]);
    bits.extend([false; 5]);
    bits.resize(bits.len().div_ceil(8) * 8, false);
    bits.extend([false; 5]);
    bits.extend([true, true, false]);
    bits.extend(bits_of(count - 272, 16));
    let mut data = vec![0x00, 0x01];
    data.extend_from_slice(&count.to_be_bytes());
    data.extend_from_slice(&count.to_be_bytes());
    data.extend(packed(&bits));
    embedded(1, 1, 0, &[segment(1, SYMBOL_DICTIONARY, &[], 1, &data)])
}

/// Verifies: REQ-PDF-17. Technique: boundary (a dictionary of 4,096 symbols
/// of no pixels, attack-r30's of 2^20 made small, held to its budget at the
/// least bytes that decode it and one fewer). Oracle: specification (each
/// symbol holds its allocation however few its pixels: the bitmap and its
/// `Arc`'s two counts, 80 bytes on a 64-bit target, beside its pointers in
/// the dictionary's lists, 8 in its new symbols and 8 in its exported ones,
/// so the dictionary holds more than 96 bytes a symbol at its most -- 172
/// on the build VMs, where the code before held 92, its lists and widths
/// alone; exactly those bytes decode the page, one fewer is refused, and
/// every byte comes back).
/// Escape: ESC-116.
#[test]
fn a_dictionary_of_symbols_of_no_pixels_holds_each_symbol_s_allocation() {
    let count = 4_096;
    let data = symbols_of_no_width(count);
    let page = Page::embedded(&data, None, &unlimited()).expect("the page reads");
    let measured = unlimited();
    let bitmap = page.decode(&measured).expect("the page decodes");
    assert_eq!((bitmap.width(), bitmap.height()), (1, 1));
    drop(bitmap);
    let most = measured.most_held();
    assert!(most > u64::from(count) * 96, "{most} bytes at the most");
    let budget = limited(most, u64::MAX);
    assert!(page.decode(&budget).is_ok());
    let budget = limited(most - 1, u64::MAX);
    assert!(refused(&page.decode(&budget), Resource::Bytes));
    assert_eq!(budget.drawn(Resource::Bytes), 0, "every byte given back");
}

/// A file of the random-access organisation (Annex D.2): a page of 8 by 8
/// pixels whose end-of-page segment refers to its page information, then
/// the end of the file.
fn random_access_file() -> Vec<u8> {
    let mut data = vec![
        0x97, 0x4A, 0x42, 0x32, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0, 0, 0, 1,
    ];
    data.extend_from_slice(&[0, 0, 0, 0, 0x30, 0x00, 0x01, 0, 0, 0, 19]);
    data.extend_from_slice(&[0, 0, 0, 1, 0x31, 0x20, 0x00, 0x01, 0, 0, 0, 0]);
    data.extend_from_slice(&[0, 0, 0, 2, 0x33, 0x00, 0x00, 0, 0, 0, 0]);
    data.extend_from_slice(&common::page_information(8, 8, 0x04));
    data
}

/// Verifies: REQ-PDF-17. Technique: exhaustive, boundary. Oracle:
/// invariant. (A file of random access read and its page decoded under
/// every byte limit from 0 up: each is refused by the budget, holding
/// nothing, until the least limit that decodes the page.)
#[test]
fn every_byte_limit_below_a_files_need_refuses_it() {
    let data = random_access_file();
    let mut limit = 0;
    let pages = loop {
        let budget = limited(limit, u64::MAX);
        let result = decode_file(&data, &budget);
        match result {
            Ok(pages) => break pages,
            Err(error) => assert!(
                refused::<()>(&Err(error), Resource::Bytes),
                "{} at {limit} bytes",
                atomos_error::said(&error)
            ),
        }
        assert_eq!(budget.drawn(Resource::Bytes), 0, "at {limit} bytes");
        limit += 1;
    };
    assert_eq!(pages.len(), 1);
    assert_eq!(pages[0].bytes(), [0xFF; 8], "the black page");
}
