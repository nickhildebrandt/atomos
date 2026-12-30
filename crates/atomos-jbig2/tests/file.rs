// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `tests/file.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the streams split as a PDF holds them, the globals
// and the refusals of a file's header are atomos's own.

//! The organisations of T.88 Annex D: a sequential file, a file of random
//! access, a file of several pages, and the embedded stream and its
//! globals that a PDF image holds.

mod common;

use atomos_jbig2::{Error, File, Globals, Page};

use common::{
    END_OF_PAGE, assert_picture, check, check_pages, decode, reference, segment, split, stream,
    unlimited,
};

/// Verifies: REQ-PDF-20. Technique: partition. Oracle: reference.
/// (The random-access organisation, Annex D.2: every header first, then
/// every segment's data.)
#[test]
fn a_file_of_random_access_decodes_to_its_reference() {
    check("file_random_access", "truchet");
}

/// Verifies: REQ-PDF-20. Technique: syntax. Oracle: reference.
/// (A page association of four bytes, section 7.2.6.)
#[test]
fn a_page_association_of_four_bytes_decodes_to_its_reference() {
    check("file_page_association_32bit", "truchet");
}

/// Verifies: REQ-PDF-20. Technique: scenario. Oracle: reference.
/// (Three pages, each decoded to its own picture, in page order.)
#[test]
fn each_page_of_a_file_decodes_to_its_reference() {
    check_pages("file_pages", &["honeycomb", "truchet", "maze"]);
}

/// Verifies: REQ-PDF-20. Technique: scenario. Oracle: reference.
/// (The PDF case, ISO 32000-2 section 7.4.7: a file split into its
/// global segments, decoded once as `Globals`, and the embedded stream of
/// its page, Annex D.3, drawing on them -- a symbol dictionary, a pattern
/// dictionary and tables.)
#[test]
fn an_embedded_page_with_its_globals_decodes_to_its_reference() {
    for (name, expected) in [
        ("symbol_global", "honeycomb"),
        ("halftone_global", "maze"),
        ("huffman_text_refine_global_tables", "honeycomb"),
    ] {
        let (globals, page) = split(&stream(name));
        assert!(!globals.is_empty(), "{name}: the file has global segments");
        let budget = unlimited();
        let globals = Globals::read(&globals, &budget).unwrap_or_else(|error| {
            panic!("{name}: the globals decode: {}", atomos_error::said(&error))
        });
        let page = Page::embedded(&page, Some(&globals), &budget).unwrap_or_else(|error| {
            panic!("{name}: the page reads: {}", atomos_error::said(&error))
        });
        assert_eq!(page.number(), 1, "{name}: the page's number");
        assert_picture(name, &decode(name, &page, &budget), &reference(expected));
    }
}

/// Verifies: REQ-PDF-20. Technique: fault-injection. Oracle: specification.
/// (An embedded page whose symbol dictionary is in globals it was not
/// given: its text region refers to nothing and is left off the page.)
#[test]
fn an_embedded_page_without_its_globals_decodes_without_their_symbols() {
    let (_, page) = split(&stream("symbol_global"));
    let budget = unlimited();
    let page = Page::embedded(&page, None, &budget).expect("the page reads");
    let bitmap = page.decode(&budget).expect("the page decodes");
    assert!(
        bitmap.bytes().iter().all(|&byte| byte == 0),
        "no symbol is placed"
    );
}

/// Verifies: REQ-PDF-20. Technique: syntax. Oracle: specification.
/// (The file header of Annex D.4: its identifier, its reserved flag bits,
/// and a header cut off.)
#[test]
fn a_broken_file_header_is_refused() {
    let file = stream("generic_template0");
    let budget = unlimited();

    let mut wrong_identifier = file.clone();
    wrong_identifier[0] = 0x96;
    assert!(matches!(
        File::read(&wrong_identifier, &budget),
        Err(Error::NotAFile)
    ));

    let mut reserved = file.clone();
    reserved[8] |= 0x10;
    assert!(matches!(
        File::read(&reserved, &budget),
        Err(Error::ReservedBits)
    ));

    assert!(matches!(
        File::read(&file[..10], &budget),
        Err(Error::Truncated)
    ));
    assert!(matches!(
        File::read(&file[..4], &budget),
        Err(Error::NotAFile)
    ));
}

/// Verifies: REQ-PDF-20. Technique: syntax. Oracle: specification.
/// (A file whose page has no page information segment, section 7.4.8,
/// and a stream whose segment header states the reserved referred count
/// 5, section 7.2.4: both are refused as they are read.)
#[test]
fn a_page_without_information_or_a_broken_header_is_refused() {
    let budget = unlimited();
    let mut file = stream("generic_template0")[..13].to_vec();
    file.extend_from_slice(&segment(0, END_OF_PAGE, &[], 1, &[]));
    assert!(matches!(
        File::read(&file, &budget),
        Err(Error::NoPageInformation)
    ));

    let broken = [0, 0, 0, 0, END_OF_PAGE, 0xA0, 1, 0, 0, 0, 0];
    assert!(matches!(
        Page::embedded(&broken, None, &budget),
        Err(Error::ReferredCount)
    ));
}

/// Verifies: REQ-PDF-20. Technique: boundary. Oracle: specification.
/// (A file whose header states no page count, flag bit 1, has its page
/// count left out: the segments follow at byte 9.)
#[test]
fn a_file_of_unknown_page_count_decodes_to_its_reference() {
    let file = stream("generic_template0");
    let mut unknown = file[..9].to_vec();
    unknown[8] |= 0x02;
    unknown.extend_from_slice(&file[13..]);

    let budget = unlimited();
    let file = File::read(&unknown, &budget).expect("the file reads");
    assert_eq!(file.page_count(), 1);
    let page = file.page(0).expect("the file has a page");
    assert_picture(
        "generic_template0 of unknown page count",
        &decode("generic_template0", &page, &budget),
        &reference("truchet"),
    );
    assert!(file.page(1).is_none(), "no second page");
}
