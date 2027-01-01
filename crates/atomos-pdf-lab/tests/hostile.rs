// SPDX-License-Identifier: Apache-2.0

//! The hostile files' generator: each class a whole file whose
//! cross-reference table finds every object, of the size its class
//! states; what each does to a reader is held by the interpreter's tests.

use std::collections::BTreeSet;

use atomos_pdf_lab::hostile::{
    ARRAY_DEPTH, CHAINED_FILTERS, CID_COUNT, DICTIONARY_DEPTH, Hostile, MOST_CELLS_SIDE, NESTING,
    RECORDS, SAVED_STATES, file,
};

/// The offsets the file's cross-reference table gives its objects, from
/// object 1 on.
fn offsets(bytes: &[u8]) -> Vec<usize> {
    let text = String::from_utf8_lossy(bytes);
    let table = text.rfind("xref\n").expect("a table");
    text[table..]
        .lines()
        .skip(3)
        .take_while(|line| line.ends_with(" n "))
        .map(|line| line[..10].parse().expect("an offset"))
        .collect()
}

/// Verifies: REQ-PDF-246. Technique: equivalence partitioning (each
/// class). Oracle: specification (ISO 32000-2 §7.5.4: each entry the
/// offset of its object's header; §7.5.5: the trailer and its end).
#[test]
fn every_class_is_a_whole_file_whose_table_finds_its_objects() {
    let mut words = BTreeSet::new();
    for class in Hostile::ALL {
        assert!(words.insert(class.word()), "{class:?}");
        let bytes = file(class);
        assert!(bytes.starts_with(b"%PDF-1.7\n"));
        assert!(bytes.ends_with(b"%%EOF\n"));
        for (index, offset) in offsets(&bytes).into_iter().enumerate() {
            let header = format!("{} 0 obj\n", index + 1);
            assert!(
                bytes[offset..].starts_with(header.as_bytes()),
                "{class:?}: object {}",
                index + 1
            );
        }
    }
}

/// Verifies: REQ-PDF-246. Technique: boundary value analysis (the sizes
/// each class states). Oracle: specification (the generator's constants;
/// forty and forty-one forms, the interpreter's `FORM_DEPTH` at and past).
#[test]
fn each_class_is_of_the_size_it_states() {
    let count = |bytes: &[u8], needle: &[u8]| {
        bytes
            .windows(needle.len())
            .filter(|window| *window == needle)
            .count()
    };
    let states = file(Hostile::SavedStates);
    assert_eq!(count(&states, b"q\n"), SAVED_STATES);
    assert_eq!(count(&states, b"Q\n"), SAVED_STATES);
    let arrays = file(Hostile::DeepArrays);
    assert_eq!(count(&arrays, b"[["), ARRAY_DEPTH - 1);
    assert_eq!(count(&file(Hostile::FormsAtForty), b"/Subtype /Form"), 40);
    assert_eq!(count(&file(Hostile::FormsPastForty), b"/Subtype /Form"), 41);
    let bomb = file(Hostile::DecompressionBomb);
    assert!(bomb.len() < 64 << 10, "{} bytes", bomb.len());
    assert_eq!(count(&bomb, b"/Filter [/FlateDecode /FlateDecode]"), 1);
    let image = file(Hostile::InlineImageWithoutEnd);
    assert_eq!(count(&image, b"EI"), 0);
    let giant = file(Hostile::GiantPage);
    assert_eq!(count(&giant, b"/UserUnit 75000"), 1);
    assert_eq!(count(&file(Hostile::Cycle), b"/PatternType 1"), 1);
    let itself = file(Hostile::FormDrawingItself);
    assert_eq!(count(&itself, b"/XObject << /X 5 0 R >>"), 2);
    let dictionaries = file(Hostile::DeepDictionaries);
    assert_eq!(count(&dictionaries, b"<< /A "), DICTIONARY_DEPTH);
    let huge = file(Hostile::HugeImageHeader);
    assert_eq!(count(&huge, b"/Width 65536 /Height 32768"), 1);
    assert_eq!(65_536_u64 * 32_768, 1 << 31);
    assert_eq!(
        count(&file(Hostile::ChainedFilters), b"/AHx "),
        CHAINED_FILTERS
    );
    assert_eq!(
        count(&file(Hostile::PageTreeCycle), b"/Kids [2 0 R 3 0 R]"),
        1
    );
    assert_eq!(count(&file(Hostile::ResourcesLoop), b"/Resources 5 0 R"), 1);
    for (class, depth) in [
        (Hostile::ArraysAtNesting, NESTING),
        (Hostile::ArraysPastNesting, NESTING + 1),
    ] {
        assert_eq!(count(&file(class), b"[["), depth - 1, "{class:?}");
    }
    for (class, depth) in [
        (Hostile::DictionariesAtNesting, NESTING),
        (Hostile::DictionariesPastNesting, NESTING + 1),
    ] {
        assert_eq!(count(&file(class), b"<< /A "), depth, "{class:?}");
    }
    // 200 points over the cells a side: their step.
    let at = format!("/XStep {}", 200.0 / f64::from(MOST_CELLS_SIDE));
    assert_eq!(count(&file(Hostile::PatternCellsAtBound), at.as_bytes()), 1);
    let past = format!("/XStep {}", 200.0 / f64::from(MOST_CELLS_SIDE + 1));
    assert_eq!(
        count(&file(Hostile::PatternCellsPastBound), past.as_bytes()),
        1
    );
    let matrix = file(Hostile::Type1MatrixPastFixed);
    assert_eq!(count(&matrix, b"/FontMatrix [32.768 0 0 0.001 0 0]"), 1);
    assert_eq!(count(&matrix, b"/FontFile 7 0 R"), 1);
    // The CID-keyed program is deflated: its count stands in no byte of
    // the file, which is a small fraction of the map it inflates to.
    let cids = file(Hostile::CidCountPastBound);
    assert_eq!(count(&cids, b"/Subtype /CIDFontType0"), 1);
    assert!(cids.len() < (1 << 20), "{} bytes", cids.len());
    assert_eq!(CID_COUNT, 1 << 26);
    // Each record of the inner composite: flags, glyph and arguments.
    let records = file(Hostile::CompositeRecordsPastBound);
    assert_eq!(count(&records, &[0x00, 0x22, 0, 0, 0, 0]), RECORDS - 1);
    let wide = file(Hostile::ComponentOf24Bits);
    assert_eq!(count(&wide, &[0x20, 0x02, 0, 0, 2]), 1);
    let reliant = file(Hostile::HintReliantProgram);
    assert_eq!(count(&reliant, b"ABCDEF+DLCx"), 1);
}
