// SPDX-License-Identifier: MIT OR Apache-2.0

//! The reader held to `JSONTestSuite`'s verdicts on RFC 8259: every text the
//! suite says a parser must accept (`y_`) reads as a `Value` -- from bytes,
//! from a reader and, where it is UTF-8, from a string -- and is written as
//! a text that reads back as the same value; every text it says a parser
//! must refuse (`n_`) is refused by each reader; and every text on which
//! the RFC leaves the parser free (`i_`) has its outcome written in a table
//! below, so that a change of any is seen. Not a second implementation:
//! the suite is the test data of Nicolas Seriot's "Parsing JSON is a
//! Minefield", run against some fifty parsers.
//!
//! The files are `test_parsing/` of <https://github.com/nst/JSONTestSuite>
//! at commit 1ef36fa01286573e846ac449e8683f8833c5b26a (fetched as
//! codeload's tarball of that commit, SHA-256
//! 32ab2fb37cc26679dbd9164dbb7053bcef10134643d53cb0cef45de7680dcdcc),
//! under the suite's MIT licence, `LICENSE` beside them. A file whose
//! bytes are all printable ASCII or line feeds is kept as it is; any other
//! -- bytes beyond ASCII, which the repository's §1 holds no text to, or
//! control characters and tabs a text file would not keep exactly -- is
//! kept as its bytes in lower-case hexadecimal, 32 bytes a line, under its
//! name with `.hex` added, and read back as those bytes. `SHA256SUMS`
//! holds every file's bytes as published, the hexadecimal ones decoded,
//! to the suite's own.
//!
//! Technique: specification conformance over the suite's corpus, each file
//! an example. Oracle: the suite's verdict in each file's name; for the
//! free cases, the outcome recorded here, which the unchanged `serde_json`
//! 1.0.158 gives as well.

use std::collections::BTreeSet;
use std::fs;
use std::io::Cursor;

use atomos_json::Value;

/// The directory the suite's files are in.
const SUITE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/json-test-suite"
);

/// How many files of each verdict the suite holds at the commit taken:
/// accepted, refused, free.
const COUNTS: (usize, usize, usize) = (95, 188, 35);

/// Each file on which the RFC leaves the parser free, and whether the
/// reader accepts it as a `Value`: true where it reads, false where it is
/// refused, each with why.
const FREE: [(&str, bool, &str); 35] = [
    (
        "i_number_double_huge_neg_exp.json",
        false,
        "a number other than zero too near zero for a float is refused, never read as zero",
    ),
    (
        "i_number_huge_exp.json",
        false,
        "a number beyond the largest float is out of range",
    ),
    (
        "i_number_neg_int_huge_exp.json",
        false,
        "a number beyond the largest float is out of range",
    ),
    (
        "i_number_pos_double_huge_exp.json",
        false,
        "a number beyond the largest float is out of range",
    ),
    (
        "i_number_real_neg_overflow.json",
        false,
        "a number beyond the largest float is out of range",
    ),
    (
        "i_number_real_pos_overflow.json",
        false,
        "a number beyond the largest float is out of range",
    ),
    (
        "i_number_real_underflow.json",
        false,
        "a number other than zero too near zero for a float is refused, never read as zero",
    ),
    (
        "i_number_too_big_neg_int.json",
        true,
        "an integer beyond 64 bits reads as the nearest float",
    ),
    (
        "i_number_too_big_pos_int.json",
        true,
        "an integer beyond 64 bits reads as the nearest float",
    ),
    (
        "i_number_very_big_negative_int.json",
        true,
        "an integer beyond 64 bits reads as the nearest float",
    ),
    (
        "i_object_key_lone_2nd_surrogate.json",
        false,
        "a lone surrogate is no character of a string",
    ),
    (
        "i_string_1st_surrogate_but_2nd_missing.json",
        false,
        "a lone surrogate is no character of a string",
    ),
    (
        "i_string_1st_valid_surrogate_2nd_invalid.json",
        false,
        "a lone surrogate is no character of a string",
    ),
    (
        "i_string_UTF-16LE_with_BOM.json",
        false,
        "UTF-16 is no UTF-8",
    ),
    (
        "i_string_UTF-8_invalid_sequence.json",
        false,
        "bytes beyond UTF-8 are refused",
    ),
    (
        "i_string_UTF8_surrogate_U+D800.json",
        false,
        "a surrogate encoded in UTF-8 is no UTF-8",
    ),
    (
        "i_string_incomplete_surrogate_and_escape_valid.json",
        false,
        "a lone surrogate is no character of a string",
    ),
    (
        "i_string_incomplete_surrogate_pair.json",
        false,
        "a lone surrogate is no character of a string",
    ),
    (
        "i_string_incomplete_surrogates_escape_valid.json",
        false,
        "a lone surrogate is no character of a string",
    ),
    (
        "i_string_invalid_lonely_surrogate.json",
        false,
        "a lone surrogate is no character of a string",
    ),
    (
        "i_string_invalid_surrogate.json",
        false,
        "a lone surrogate is no character of a string",
    ),
    (
        "i_string_invalid_utf-8.json",
        false,
        "bytes beyond UTF-8 are refused",
    ),
    (
        "i_string_inverted_surrogates_U+1D11E.json",
        false,
        "a lone surrogate is no character of a string",
    ),
    (
        "i_string_iso_latin_1.json",
        false,
        "bytes beyond UTF-8 are refused",
    ),
    (
        "i_string_lone_second_surrogate.json",
        false,
        "a lone surrogate is no character of a string",
    ),
    (
        "i_string_lone_utf8_continuation_byte.json",
        false,
        "bytes beyond UTF-8 are refused",
    ),
    (
        "i_string_not_in_unicode_range.json",
        false,
        "bytes beyond UTF-8 are refused",
    ),
    (
        "i_string_overlong_sequence_2_bytes.json",
        false,
        "bytes beyond UTF-8 are refused",
    ),
    (
        "i_string_overlong_sequence_6_bytes.json",
        false,
        "bytes beyond UTF-8 are refused",
    ),
    (
        "i_string_overlong_sequence_6_bytes_null.json",
        false,
        "bytes beyond UTF-8 are refused",
    ),
    (
        "i_string_truncated-utf-8.json",
        false,
        "bytes beyond UTF-8 are refused",
    ),
    ("i_string_utf16BE_no_BOM.json", false, "UTF-16 is no UTF-8"),
    ("i_string_utf16LE_no_BOM.json", false, "UTF-16 is no UTF-8"),
    (
        "i_structure_500_nested_arrays.json",
        false,
        "nesting 128 deep is refused",
    ),
    (
        "i_structure_UTF-8_BOM_empty_object.json",
        false,
        "a byte order mark is no JSON",
    ),
];

/// Each file of the suite: its name and its bytes, read back from the
/// hexadecimal where it is kept so.
fn files() -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = fs::read_dir(format!("{SUITE}/test_parsing"))
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            let bytes = fs::read(entry.path()).unwrap();
            match name.strip_suffix(".hex") {
                Some(published) => (published.to_owned(), from_hexadecimal(&bytes)),
                None => (name, bytes),
            }
        })
        .collect();
    files.sort();
    files
}

/// The bytes the hexadecimal text `text` writes, its line feeds passed
/// over.
fn from_hexadecimal(text: &[u8]) -> Vec<u8> {
    let digits: Vec<u8> = text.iter().copied().filter(|byte| *byte != b'\n').collect();
    assert!(digits.len() % 2 == 0, "an odd number of digits");
    digits
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).unwrap();
            u8::from_str_radix(pair, 16).unwrap()
        })
        .collect()
}

/// What the readers make of `bytes`: the value each reads, or none where
/// it refuses; every reader agrees, or the test fails.
fn read_by_each(name: &str, bytes: &[u8]) -> Option<Value> {
    let from_slice = atomos_json::from_slice::<Value>(bytes).ok();
    let from_reader = atomos_json::from_reader::<_, Value>(Cursor::new(bytes)).ok();
    assert_eq!(
        from_slice, from_reader,
        "{name}: from_slice and from_reader"
    );
    if let Ok(text) = std::str::from_utf8(bytes) {
        let from_str = atomos_json::from_str::<Value>(text).ok();
        assert_eq!(from_slice, from_str, "{name}: from_slice and from_str");
    }
    from_slice
}

/// Specification pin: every file of the suite and its licence are the
/// bytes `SHA256SUMS` pins, and the directory holds no file it does not.
#[test]
fn the_suite_is_the_one_pinned() {
    let sums = fs::read_to_string(format!("{SUITE}/SHA256SUMS")).unwrap();
    let mut pinned: BTreeSet<&str> = BTreeSet::new();
    for line in sums.lines() {
        let (hash, name) = line.split_once("  ").unwrap();
        pinned.insert(name);
        let bytes = match name.strip_prefix("test_parsing/") {
            Some(file) => files()
                .into_iter()
                .find_map(|(found, bytes)| (found == file).then_some(bytes))
                .unwrap_or_else(|| panic!("{name} is pinned and absent")),
            None => fs::read(format!("{SUITE}/{name}")).unwrap(),
        };
        assert_eq!(
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes)),
            hash,
            "{name} is not the file pinned"
        );
    }
    let present: BTreeSet<String> = files()
        .into_iter()
        .map(|(name, _)| format!("test_parsing/{name}"))
        .chain(["LICENSE".to_owned()])
        .collect();
    let pinned: BTreeSet<String> = pinned.into_iter().map(str::to_owned).collect();
    assert_eq!(present, pinned);
}

/// The suite holds as many files of each verdict as at the commit taken.
#[test]
fn the_suite_holds_its_counts_of_each_verdict() {
    let files = files();
    let count = |prefix: &str| {
        files
            .iter()
            .filter(|(name, _)| name.starts_with(prefix))
            .count()
    };
    assert_eq!((count("y_"), count("n_"), count("i_")), COUNTS);
    assert_eq!(files.len(), COUNTS.0 + COUNTS.1 + COUNTS.2);
}

/// Every text the suite says a parser must accept reads as a `Value`, by
/// each reader alike, and is written, compact and indented, as a text that
/// reads back as the same value.
#[test]
fn every_text_the_suite_accepts_reads_and_writes_back() {
    let mut refused = Vec::new();
    for (name, bytes) in files() {
        if !name.starts_with("y_") {
            continue;
        }
        let Some(value) = read_by_each(&name, &bytes) else {
            refused.push(name);
            continue;
        };
        for written in [
            atomos_json::to_string(&value).unwrap(),
            atomos_json::to_string_pretty(&value).unwrap(),
        ] {
            let again: Value = atomos_json::from_str(&written).unwrap();
            assert_eq!(again, value, "{name} written as {written}");
        }
    }
    assert!(refused.is_empty(), "refused: {refused:?}");
}

/// Every text the suite says a parser must refuse is refused, by each
/// reader alike.
#[test]
fn every_text_the_suite_refuses_is_refused() {
    let read: Vec<String> = files()
        .into_iter()
        .filter(|(name, _)| name.starts_with("n_"))
        .filter(|(name, bytes)| read_by_each(name, bytes).is_some())
        .map(|(name, _)| name)
        .collect();
    assert!(read.is_empty(), "read: {read:?}");
}

/// Every text on which the RFC leaves the parser free has the outcome the
/// table records, and the table names each such text once.
#[test]
fn every_free_text_has_its_recorded_outcome() {
    let free: Vec<(String, Vec<u8>)> = files()
        .into_iter()
        .filter(|(name, _)| name.starts_with("i_"))
        .collect();
    let named: Vec<&str> = FREE.iter().map(|(name, _, _)| *name).collect();
    let found: Vec<&str> = free.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(found, named);
    let departed: Vec<String> = free
        .iter()
        .zip(FREE)
        .filter(|((name, bytes), (_, accepted, _))| {
            read_by_each(name, bytes).is_some() != *accepted
        })
        .map(|((name, _), (_, accepted, why))| format!("{name}: recorded {accepted} ({why})"))
        .collect();
    assert!(departed.is_empty(), "departed: {departed:#?}");
}

/// The files whose number other than zero is nearer zero than a float
/// holds, which `serde_json` reads as zero and the reader refuses
/// (REQ-FORMAT-312).
const UNDERFLOWING: [&str; 2] = [
    "i_number_double_huge_neg_exp.json",
    "i_number_real_underflow.json",
];

/// On every file of the suite the reader and the unchanged `serde_json`
/// 1.0.158 agree: both accept it as the same value, or both refuse it --
/// but for a number other than zero nearer zero than a float holds, which
/// the reader refuses where `serde_json` reads zero.
#[test]
fn the_reader_agrees_with_serde_json_on_every_file() {
    let mut disagreed = Vec::new();
    for (name, bytes) in files() {
        let ours = read_by_each(&name, &bytes).map(|value| atomos_json::to_string(&value).unwrap());
        let theirs = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .map(|value| serde_json::to_string(&value).unwrap());
        if UNDERFLOWING.contains(&name.as_str()) {
            assert_eq!(ours, None, "{name}");
            assert!(theirs.is_some_and(|zero| zero.contains("0.0")), "{name}");
            continue;
        }
        if ours != theirs {
            disagreed.push(format!("{name}: {ours:?} and {theirs:?}"));
        }
    }
    assert!(disagreed.is_empty(), "{disagreed:#?}");
}
