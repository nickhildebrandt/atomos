// SPDX-License-Identifier: Apache-2.0

//! The generator of the syntax's fixed table, `PDFDocEncoding`, and the
//! tests that hold every row of it to its published source (CONTRIBUTING
//! section 5d rule 7: a table a published source defines is generated from
//! that source, never written by hand).
//!
//! The source lies in the crate's `data/`, as published, unchanged:
//! `data/pdfbox/PDFDocEncoding.java`, the class
//! `org.apache.pdfbox.cos.PDFDocEncoding` of Apache PDFBox 3.0.8 (tag
//! `3.0.8`, commit 9286e47d89d6877005c9d2d0f2fd38793a62519a of
//! github.com/apache/pdfbox; Apache-2.0), with that release's `NOTICE.txt`
//! beside it. The class builds its table in code, from ISO 32000-1's
//! Annex D, which ISO 32000-2 keeps: every code its character of ISO
//! 8859-1, but the codes its loop skips, then a `set` for each code whose
//! character differs. A code it sets to U+FFFD, or never sets, is one the
//! encoding leaves undefined, and its row is none.
//!
//! The table is written into `src/object/string/pdf_doc_encoding.rs` under
//! `ATOMOS_BLESS=1` (`cargo xtask bless atomos-pdf-syntax tables`);
//! otherwise the test fails where the file is not what the source makes,
//! so that no row stands that its source does not give.

use std::fmt::Write as _;

/// The crate's directory.
const CRATE: &str = env!("CARGO_MANIFEST_DIR");

/// The source, in the crate's directory.
const SOURCE: &str = "data/pdfbox/PDFDocEncoding.java";

/// The release's notices, beside the source.
const NOTICE: &str = "data/pdfbox/NOTICE.txt";

/// The table the source makes, in the crate's directory.
const TABLE: &str = "src/object/string/pdf_doc_encoding.rs";

/// The file at `path` in the crate's directory, read whole.
fn crate_file(path: &str) -> String {
    std::fs::read_to_string(format!("{CRATE}/{path}")).expect(path)
}

/// The lines of `text` without their `//` comments, trimmed.
fn statements(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(|line| {
        line.split_once("//")
            .map_or(line, |(statement, _)| statement)
            .trim()
    })
}

/// The byte a Java hexadecimal literal, `0x` and two digits, writes.
fn code(literal: &str) -> u8 {
    literal
        .trim()
        .strip_prefix("0x")
        .and_then(|digits| u8::from_str_radix(digits, 16).ok())
        .unwrap_or_else(|| panic!("no code: {literal:?}"))
}

/// The character a Java character literal, `'\uXXXX'`, writes.
fn character(literal: &str) -> char {
    literal
        .trim()
        .strip_prefix("'\\u")
        .and_then(|rest| rest.strip_suffix('\''))
        .and_then(|digits| u32::from_str_radix(digits, 16).ok())
        .and_then(char::from_u32)
        .unwrap_or_else(|| panic!("no character: {literal:?}"))
}

/// The codes the class's loop skips: each `if (i > 0xNN && i < 0xNN)` and
/// `if (i == 0xNN)` before its `set(i, (char)i)`. Any other statement with
/// a condition in the loop is a change of the class this reading does not
/// know, and stops the generator.
fn skipped(text: &str) -> Vec<u8> {
    let mut codes = Vec::new();
    let body = statements(text)
        .skip_while(|line| *line != "for (int i = 0; i < 256; i++)")
        .skip(1)
        .take_while(|line| *line != "set(i, (char)i);");
    for line in body {
        let Some(condition) = line
            .strip_prefix("if (")
            .and_then(|rest| rest.strip_suffix(')'))
        else {
            assert!(
                matches!(line, "" | "{" | "}" | "continue;"),
                "a statement of the loop this reading does not know: {line:?}"
            );
            continue;
        };
        if let Some(equal) = condition.strip_prefix("i == ") {
            codes.push(code(equal));
        } else {
            let (above, below) = condition
                .strip_prefix("i > ")
                .and_then(|rest| rest.split_once(" && i < "))
                .unwrap_or_else(|| panic!("a condition this reading does not know: {line:?}"));
            let (above, below) = (code(above), code(below));
            codes.extend((0..=u8::MAX).filter(|code| *code > above && *code < below));
        }
    }
    assert!(!codes.is_empty(), "{SOURCE}: the loop skips no code");
    codes
}

/// The table the class builds: each code's character, none where the
/// encoding leaves the code undefined.
fn pdfbox_table(text: &str) -> [Option<char>; 256] {
    let replacement = statements(text)
        .find_map(|line| {
            line.strip_prefix("private static final char REPLACEMENT_CHARACTER = ")
                .and_then(|rest| rest.strip_suffix(';'))
        })
        .map_or_else(|| panic!("{SOURCE}: no REPLACEMENT_CHARACTER"), character);
    assert_eq!(replacement, char::REPLACEMENT_CHARACTER);
    let mut table = [None; 256];
    for (code, row) in (0..=u8::MAX).zip(table.iter_mut()) {
        *row = Some(char::from(code));
    }
    for code in skipped(text) {
        table[usize::from(code)] = None;
    }
    let mut set = 0;
    for line in statements(text) {
        let Some((literal, value)) = line
            .strip_prefix("set(")
            .and_then(|rest| rest.strip_suffix(");"))
            .and_then(|rest| rest.split_once(", "))
            .filter(|(literal, _)| literal.starts_with("0x"))
        else {
            continue;
        };
        let value = if value == "REPLACEMENT_CHARACTER" {
            replacement
        } else {
            character(value)
        };
        table[usize::from(code(literal))] =
            Some(value).filter(|value| *value != char::REPLACEMENT_CHARACTER);
        set += 1;
    }
    assert!(set > 0, "{SOURCE}: no code set");
    table
}

/// The generated file: its head, naming its source and its release, then
/// the table, a row a code.
fn generated_table() -> String {
    let table = pdfbox_table(&crate_file(SOURCE));
    let mut out = String::from(
        "// SPDX-License-Identifier: Apache-2.0\n\
         \n\
         //! `PDFDocEncoding` (ISO 32000-2 Annex D), the one-byte encoding of\n\
         //! text strings, @generated by `tests/tables.rs` from\n\
         //! `data/pdfbox/PDFDocEncoding.java`, Apache PDFBox 3.0.8's; written\n\
         //! again by it under `ATOMOS_BLESS=1`, never edited by hand.\n\
         \n\
         /// `PDFDocEncoding`: each code's character, none where the encoding\n\
         /// leaves the code undefined.\n\
         pub(super) static PDF_DOC_ENCODING: [Option<char>; 256] = [\n",
    );
    for (code, row) in (0..=u8::MAX).zip(table) {
        let value = row.map_or_else(
            || "None,".to_owned(),
            |character| format!("Some('\\u{{{:04X}}}'),", u32::from(character)),
        );
        // Padded as rustfmt aligns the comments of a list.
        let _ = writeln!(out, "    {value:<17} // 0x{code:02X}");
    }
    out.push_str("];\n");
    out
}

/// Verifies: REQ-PDF-208. Technique: exhaustive. Oracle: reference
/// (Apache PDFBox 3.0.8's `PDFDocEncoding`, as published).
///
/// Every row of the table is what the source gives, a row for each of
/// the 256 codes.
#[test]
fn the_pdf_doc_encoding_table_is_every_row_of_its_source() {
    let at = format!("{CRATE}/{TABLE}");
    let made = generated_table();
    if atomos_testkit::golden::Mode::asked().blesses() {
        std::fs::write(&at, &made).expect(TABLE);
    }
    let held = crate_file(TABLE);
    assert!(
        held == made,
        "{TABLE} is not what {SOURCE} makes: `cargo xtask bless atomos-pdf-syntax tables` writes \
         it again"
    );
}

/// Verifies: REQ-PDF-208. Technique: exhaustive. Oracle: specification
/// (ISO 32000-2 Annex D, Table D.2, marks 0x7F, 0x9F and 0xAD undefined, as
/// qpdf's `pdf_doc_to_utf8` also reads them).
///
/// The source leaves undefined exactly the three codes the standard does:
/// PDFBox gives 0x7F and 0x9F U+FFFD and never sets 0xAD.
#[test]
fn the_source_leaves_undefined_exactly_the_three_codes_annex_d_does() {
    let undefined: Vec<usize> = pdfbox_table(&crate_file(SOURCE))
        .iter()
        .enumerate()
        .filter(|(_, row)| row.is_none())
        .map(|(code, _)| code)
        .collect();
    assert_eq!(undefined, [0x7F, 0x9F, 0xAD]);
}

/// Verifies: REQ-PDF-208. Technique: exhaustive. Oracle: specification
/// (the Apache License, Version 2.0, sections 4(c) and 4(d)).
///
/// The source keeps its licence header, and the release's notices travel
/// with it.
#[test]
fn the_source_travels_with_its_licence_and_its_notices() {
    assert!(
        crate_file(SOURCE)
            .contains("The ASF licenses this file to You under the Apache License, Version 2.0")
    );
    let notice = crate_file(NOTICE);
    assert!(notice.starts_with("Apache PDFBox\n"));
    assert!(notice.contains("This product includes software developed at"));
}
