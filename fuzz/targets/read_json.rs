// SPDX-License-Identifier: Apache-2.0

//! Any bytes as atomos-json reads a JSON value, the one reader every crate
//! of the workspace reads JSON with (roadmap M3.104; §7: every parser
//! boundary). Whatever the bytes hold, the reading ends in a value or in a
//! refusal, never in a panic, and nesting past the reader's bound is
//! refused rather than overflowing the stack; the reader of bytes, the
//! reader of an `io::Read` and -- where the bytes are UTF-8 -- the reader
//! of a string accept the same bytes as the same value; and a value read is
//! written, compact and indented, as a text that reads back as the same
//! value, `Display` writing what `to_string` writes. A refusal says what it
//! read by its kind alone (C-SECRET-1): the input's twin -- each letter
//! and digit of its strings and each digit of its numbers turned to
//! another -- is refused in the same words by every reader, as a value and
//! as a type of every kind a value can be refused for.
//!
//! Checksums: none.

use atomos_json::Value;

/// A type of every kind a value can be refused for -- a boolean, a
/// character, text, a sequence of integers, a float that may be null, a
/// unit -- and of no name, which a turned word would no longer match.
type Shape = (bool, char, String, Vec<i64>, Option<f64>, ());

/// The most digits before its point a number may have to be turned: of
/// fewer than 19, it is no integer past `i64` and no float past `f64`
/// either way.
const TURNED_DIGITS: usize = 18;

/// `byte` turned to another of its kind: a letter by 13, a digit from 1 to
/// 9 by 4 among them, a nought kept, so that no number gains a leading
/// nought; any other byte kept.
fn turned(byte: u8) -> u8 {
    match byte {
        b'a'..=b'z' => b'a' + (byte - b'a' + 13) % 26,
        b'A'..=b'Z' => b'A' + (byte - b'A' + 13) % 26,
        b'1'..=b'9' => b'1' + (byte - b'1' + 4) % 9,
        _ => byte,
    }
}

/// `data`'s twin: each letter and digit of its strings turned, an escape
/// kept whole, and each digit of a number without an exponent and of at
/// most [`TURNED_DIGITS`] before its point -- the same document, or the
/// same fault at the same place, but for what its values hold.
fn twin(data: &[u8]) -> Vec<u8> {
    let mut twin = data.to_vec();
    let mut index = 0;
    let mut in_string = false;
    while let Some(&byte) = data.get(index) {
        if in_string {
            match byte {
                b'"' => in_string = false,
                b'\\' if data.get(index + 1) == Some(&b'u') => index += 5,
                b'\\' => index += 1,
                _ => turn(&mut twin, index..index + 1),
            }
            index += 1;
        } else if byte == b'"' {
            in_string = true;
            index += 1;
        } else if byte == b'-' || byte.is_ascii_digit() {
            let rest = data.get(index..).unwrap_or_default();
            let length = rest
                .iter()
                .position(|byte| !matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'))
                .unwrap_or(rest.len());
            let number = rest.get(..length).unwrap_or_default();
            let whole = number
                .iter()
                .take_while(|&&byte| byte != b'.')
                .filter(|byte| byte.is_ascii_digit())
                .count();
            if whole <= TURNED_DIGITS && !number.iter().any(|byte| matches!(byte, b'e' | b'E')) {
                turn(&mut twin, index..index + length);
            }
            index += length;
        } else {
            index += 1;
        }
    }
    twin
}

/// The bytes of `text` in `range` turned.
fn turn(text: &mut [u8], range: std::ops::Range<usize>) {
    for byte in text.get_mut(range).unwrap_or_default() {
        *byte = turned(*byte);
    }
}

/// The refusals of `data` read as a value and as a [`Shape`] by each
/// reader: its text and its `Debug`, or none where it is read.
fn refusals(data: &[u8]) -> Vec<Option<(String, String)>> {
    let said = |error: atomos_json::Error| (error.to_string(), format!("{error:?}"));
    let mut refusals = vec![
        atomos_json::from_slice::<Value>(data).err().map(said),
        atomos_json::from_reader::<_, Value>(data).err().map(said),
        atomos_json::from_slice::<Shape>(data).err().map(said),
        atomos_json::from_reader::<_, Shape>(data).err().map(said),
    ];
    if let Ok(text) = std::str::from_utf8(data) {
        refusals.push(atomos_json::from_str::<Value>(text).err().map(said));
        refusals.push(atomos_json::from_str::<Shape>(text).err().map(said));
    }
    refusals
}

/// One run: the input read by each reader, and what is read written and
/// read back; and each refusal of it said as its twin's is.
fn exercise(data: &[u8]) {
    assert_eq!(
        refusals(data),
        refusals(&twin(data)),
        "a refusal says nothing of what its values hold"
    );
    let by_slice = atomos_json::from_slice::<Value>(data).ok();
    let by_reader = atomos_json::from_reader::<_, Value>(data).ok();
    assert_eq!(
        by_slice, by_reader,
        "the readers of bytes and of a reader agree"
    );
    if let Ok(text) = std::str::from_utf8(data) {
        let by_str = atomos_json::from_str::<Value>(text).ok();
        assert_eq!(
            by_slice, by_str,
            "the readers of bytes and of a string agree"
        );
    }
    let Some(value) = by_slice else {
        return;
    };
    let compact = atomos_json::to_string(&value).expect("a value read is written");
    let pretty = atomos_json::to_string_pretty(&value).expect("a value read is written");
    assert_eq!(value.to_string(), compact);
    for text in [&compact, &pretty] {
        let again: Value = atomos_json::from_str(text).expect("a value written reads back");
        assert_eq!(again, value, "{text} reads back as the value written");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
