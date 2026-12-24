// SPDX-License-Identifier: Apache-2.0

//! The symbols qrencode writes, read back from upright images of them:
//! every version class -- 1, a middle one with version information, a
//! large one and the largest --, every error correction level, and every
//! mode qrencode writes. The requirement: what the standard's encoder
//! writes, the reader reads, byte for byte, with what the symbol says of
//! itself.

mod common;

use atomos_qr::{CharacterSet, Code, ErrorCorrectionLevel, Grey, capacity, read};

use common::{Symbol, upright};

/// The one code read from an upright image of the fixture `name`, three
/// pixels a module.
fn read_fixture(name: &str) -> Code {
    let symbol = Symbol::fixture(name);
    let (size, pixels) = upright(&symbol, 3);
    let image = Grey::new(size, size, size, &pixels)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut codes = read(&image);
    assert_eq!(codes.len(), 1, "{name}: one symbol found");
    codes
        .remove(0)
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)))
}

/// Verifies: REQ-QR-3. Technique: differential. Oracle: reference.
#[test]
fn a_version_one_byte_symbol_at_level_l_reads_as_its_bytes() {
    let code = read_fixture("version-01-low-byte");
    assert_eq!(code.payload.bytes(), b"atomos");
    assert_eq!(
        (code.version, code.level, code.mirrored, code.inverted),
        (1, ErrorCorrectionLevel::Low, false, false)
    );
    assert_eq!(
        code.payload.runs()[0].character_set,
        None,
        "no ECI designated"
    );
    assert_eq!((code.part, code.corrected_codewords), (None, 0));
    assert!(code.mask < 8);
}

/// Verifies: REQ-QR-3. Technique: differential. Oracle: reference.
#[test]
fn a_numeric_symbol_at_level_m_reads_as_its_digits() {
    let code = read_fixture("version-01-medium-numeric");
    assert_eq!(code.payload.bytes(), b"01234567");
    assert_eq!(
        (code.version, code.level),
        (1, ErrorCorrectionLevel::Medium)
    );
}

/// Verifies: REQ-QR-3. Technique: differential. Oracle: reference.
#[test]
fn an_alphanumeric_symbol_at_level_q_reads_as_its_characters() {
    let code = read_fixture("version-02-quartile-alphanumeric");
    assert_eq!(code.payload.bytes(), b"HELLO WORLD $%*+-./:");
    assert_eq!(
        (code.version, code.level),
        (2, ErrorCorrectionLevel::Quartile)
    );
}

/// Verifies: REQ-QR-3. Technique: differential. Oracle: reference.
#[test]
fn a_kanji_symbol_reads_as_its_shift_jis_bytes() {
    let code = read_fixture("version-01-quartile-kanji");
    assert_eq!(code.payload.bytes(), [0x93, 0x5F, 0xE4, 0xAA]);
    assert_eq!(
        code.payload.runs()[0].character_set,
        Some(CharacterSet::ShiftJis),
        "a kanji segment's bytes are Shift JIS"
    );
    assert_eq!(
        (code.version, code.level),
        (1, ErrorCorrectionLevel::Quartile)
    );
}

/// Verifies: REQ-QR-3. Technique: differential. Oracle: reference.
#[test]
fn a_symbol_of_several_modes_reads_as_their_characters_in_order() {
    let code = read_fixture("version-03-medium-mixed");
    assert_eq!(code.payload.bytes(), b"0123456789012345 ATOMOS QR atomos");
    assert_eq!(
        (code.version, code.level),
        (3, ErrorCorrectionLevel::Medium)
    );
}

/// Verifies: REQ-QR-3. Technique: differential. Oracle: reference.
#[test]
fn a_version_seven_symbol_with_version_information_at_level_h_reads() {
    let code = read_fixture("version-07-high-byte");
    assert_eq!(
        code.payload.bytes(),
        b"https://atomos.example/camera?code=7"
    );
    assert_eq!((code.version, code.level), (7, ErrorCorrectionLevel::High));
}

/// Verifies: REQ-QR-3. Technique: differential. Oracle: reference.
#[test]
fn a_version_twenty_one_symbol_reads_past_its_last_alignment_pattern() {
    // Version 21's alignment centres end at 94 (ISO/IEC 18004 annex E);
    // the table this crate was adopted from had 92, which read modules of
    // the alignment patterns as data and data as the patterns, errors the
    // symbol's correction then spent itself on.
    let code = read_fixture("version-21-quartile-alphanumeric");
    assert_eq!(
        code.payload.bytes(),
        b"VERSION 21 ALIGNMENT CENTRES 6 28 50 72 94 ".repeat(10)
    );
    assert_eq!(
        (code.version, code.level),
        (21, ErrorCorrectionLevel::Quartile)
    );
}

/// Verifies: REQ-QR-3. Technique: differential. Oracle: reference.
#[test]
fn a_version_twenty_five_symbol_of_many_blocks_reads() {
    let code = read_fixture("version-25-medium-byte");
    assert_eq!(
        code.payload.bytes(),
        b"The Camera reads QR codes from its viewfinder. ".repeat(20)
    );
    assert_eq!(
        (code.version, code.level),
        (25, ErrorCorrectionLevel::Medium)
    );
}

/// Verifies: REQ-QR-3. Technique: differential. Oracle: reference.
#[test]
fn the_largest_version_reads_within_its_capacity() {
    let code = read_fixture("version-40-low-numeric");
    let digits = (1..=40).fold(String::new(), |digits, number| {
        digits + &format!("{number:07}")
    });
    assert_eq!(code.payload.bytes(), digits.as_bytes());
    assert_eq!((code.version, code.level), (40, ErrorCorrectionLevel::Low));
    assert!(code.payload.bytes().len() <= capacity(40, ErrorCorrectionLevel::Low).unwrap_or(0));
}

/// Verifies: REQ-QR-3. Technique: differential. Oracle: reference.
#[test]
fn a_symbol_seen_from_behind_reads_and_says_so() {
    let symbol = Symbol::fixture("version-07-high-byte").transposed();
    let (size, pixels) = upright(&symbol, 3);
    let image = Grey::new(size, size, size, &pixels)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let codes = read(&image);
    let code = codes
        .first()
        .and_then(|code| code.as_ref().ok())
        .expect("the mirror image read");
    assert_eq!(
        code.payload.bytes(),
        b"https://atomos.example/camera?code=7"
    );
    assert!(code.mirrored);
}
