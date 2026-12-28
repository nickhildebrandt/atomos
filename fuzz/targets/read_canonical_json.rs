// SPDX-License-Identifier: Apache-2.0

//! Any bytes as atomos-json's canonical reader reads a value in RFC 8785's
//! canonical form (decision 0314 §4: the form a release document's digest
//! and signature are taken of). Whatever the bytes hold, the reading ends
//! in a value or in a refusal naming its cause, never in a panic; and
//! whatever it accepts is exactly the canonical text of the value it
//! returns, byte for byte -- so that two texts read as one value are one
//! text, and a digest of what was read is a digest of what is written. A
//! refusal, of a value or of a type of every kind a value can be refused
//! for, says what it read by its kind alone (C-SECRET-1): no run of the
//! input's letters and digits a reader's own word cannot be is in its
//! text, its `Debug` or the error said whole; and the input's sorted twin
//! -- each letter and digit of its strings and each digit of its integers
//! turned to another, a member's name only where every object's names
//! keep their order so -- is refused in the same words, as a value and as
//! a type of every kind a value can be refused for, so that a word read
//! of letters alone or short is found as well.
//!
//! Checksums: none.

use atomos_json::Value;
use atomos_testkit::withheld::run_said;

/// A type of every kind a value can be refused for: a boolean, a
/// character, text, a sequence of integers, a float that may be null, a
/// unit.
type Shape = (bool, char, String, Vec<i64>, Option<f64>, ());

/// The longest run of letters and digits both a refusal of canonical JSON
/// says of its own: `\u001F` of a control character's, `i64` and `f64` of
/// a type's -- a run of the input this long or shorter is no evidence.
const LONGEST_SAID: usize = 8;

/// `refusal` held to say no run of `data` it read.
fn withheld(data: &[u8], refusal: &atomos_json::canonical::Error) {
    let input = String::from_utf8_lossy(data);
    for said in [
        refusal.to_string(),
        format!("{refusal:?}"),
        atomos_error::said(refusal),
    ] {
        assert_eq!(
            run_said(&input, &said, LONGEST_SAID),
            None,
            "a refusal says nothing it read: {said}"
        );
    }
}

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

/// The most digits an integer may have to be turned: of fewer than 16, it
/// stays inside the integers JSON carries exactly, +/-(2^53 - 1), either
/// way.
const TURNED_DIGITS: usize = 15;

/// Where the string of `data` whose quotation mark is at `start` ends:
/// after its closing mark, or at the input's end.
fn string_end(data: &[u8], start: usize) -> usize {
    let mut index = start + 1;
    while let Some(&byte) = data.get(index) {
        match byte {
            b'"' => return index + 1,
            b'\\' => index += 2,
            _ => index += 1,
        }
    }
    data.len()
}

/// The order of `names`, each a string of `data` in its quotation marks,
/// as `name` makes them: their indices, sorted.
fn order(
    data: &[u8],
    names: &[std::ops::Range<usize>],
    name: impl Fn(&[u8]) -> Vec<u8>,
) -> Vec<usize> {
    let mut indices: Vec<usize> = (0..names.len()).collect();
    indices.sort_by_key(|&index| name(data.get(names[index].clone()).unwrap_or_default()));
    indices
}

/// The letters and digits of the string of `twin` in `range` turned, an
/// escape kept whole.
fn turn_string(twin: &mut [u8], range: std::ops::Range<usize>) {
    let mut index = range.start + 1;
    while index < range.end.saturating_sub(1) {
        match twin.get(index) {
            Some(b'\\') if twin.get(index + 1) == Some(&b'u') => index += 6,
            Some(b'\\') => index += 2,
            Some(byte) => {
                let byte = turned(*byte);
                if let Some(place) = twin.get_mut(index) {
                    *place = byte;
                }
                index += 1;
            }
            None => break,
        }
    }
}

/// `data`'s sorted twin: each letter and digit of its strings turned, an
/// escape kept whole, and each digit of an integer of at most
/// [`TURNED_DIGITS`] -- a member's name only where every object's names
/// are ASCII without an escape and keep their order turned, which the
/// canonical form holds them to (RFC 8785 3.2.3). The same document, or
/// the same fault at the same place, but for what its values hold.
fn twin(data: &[u8]) -> Vec<u8> {
    let mut strings = Vec::new();
    let mut names = Vec::new();
    let mut numbers = Vec::new();
    let mut objects: Vec<Vec<std::ops::Range<usize>>> = Vec::new();
    // Each open array or object, an object with its names so far.
    let mut open: Vec<Option<Vec<std::ops::Range<usize>>>> = Vec::new();
    let mut name_due = false;
    let mut index = 0;
    while let Some(&byte) = data.get(index) {
        match byte {
            b'"' => {
                let end = string_end(data, index);
                match open.last_mut() {
                    Some(Some(object)) if name_due => {
                        object.push(index..end);
                        names.push(index..end);
                    }
                    _ => strings.push(index..end),
                }
                name_due = false;
                index = end;
            }
            b'{' => {
                open.push(Some(Vec::new()));
                name_due = true;
                index += 1;
            }
            b'[' => {
                open.push(None);
                name_due = false;
                index += 1;
            }
            b'}' | b']' => {
                objects.extend(open.pop().flatten());
                name_due = false;
                index += 1;
            }
            b',' => {
                name_due = matches!(open.last(), Some(Some(_)));
                index += 1;
            }
            b'-' | b'0'..=b'9' => {
                let rest = data.get(index..).unwrap_or_default();
                let length = rest
                    .iter()
                    .position(|byte| {
                        !matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
                    })
                    .unwrap_or(rest.len());
                let number = rest.get(..length).unwrap_or_default();
                if number.iter().all(|byte| matches!(byte, b'-' | b'0'..=b'9'))
                    && number.iter().filter(|byte| byte.is_ascii_digit()).count() <= TURNED_DIGITS
                {
                    numbers.push(index..index + length);
                }
                index += length;
            }
            _ => index += 1,
        }
    }
    objects.extend(open.into_iter().flatten());
    let plain = |range: &std::ops::Range<usize>| {
        data.get(range.clone())
            .is_some_and(|name| name.is_ascii() && !name.contains(&b'\\'))
    };
    let names_kept = objects.iter().all(|object| {
        object.iter().all(plain)
            && order(data, object, <[u8]>::to_vec)
                == order(data, object, |name| {
                    name.iter().copied().map(turned).collect()
                })
    });
    let mut twin = data.to_vec();
    for range in strings {
        turn_string(&mut twin, range);
    }
    if names_kept {
        for range in names {
            turn_string(&mut twin, range);
        }
    }
    for range in numbers {
        for byte in twin.get_mut(range).unwrap_or_default() {
            *byte = turned(*byte);
        }
    }
    twin
}

/// The refusals of `data` read in the canonical form as a value and as a
/// [`Shape`]: each one's text, `Debug` and the error said whole, or none
/// where it is read.
fn refusals(data: &[u8]) -> [Option<[String; 3]>; 2] {
    let said = |refusal: atomos_json::canonical::Error| {
        [
            refusal.to_string(),
            format!("{refusal:?}"),
            atomos_error::said(&refusal),
        ]
    };
    [
        atomos_json::canonical::from_slice::<Value>(data)
            .err()
            .map(said),
        atomos_json::canonical::from_slice::<Shape>(data)
            .err()
            .map(said),
    ]
}

/// One run: the input read in the canonical form, and what is read
/// written back in it; and each refusal of it said as its twin's is.
fn exercise(data: &[u8]) {
    assert_eq!(
        refusals(data),
        refusals(&twin(data)),
        "a refusal says nothing of what its values hold"
    );
    match atomos_json::canonical::from_slice::<Value>(data) {
        Ok(value) => {
            let written = atomos_json::canonical::to_vec(&value).expect("a value read is written");
            assert_eq!(
                written, data,
                "what is accepted is the canonical text of its value"
            );
        }
        Err(refusal) => withheld(data, &refusal),
    }
    if let Err(refusal) = atomos_json::canonical::from_slice::<Shape>(data) {
        withheld(data, &refusal);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
