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
//! The same bytes read as a stream of texts, one after another, as `jq`
//! reads its input (roadmap M24.46): the streams of bytes and of an
//! `io::Read` give the same values and end alike; one text is a stream of
//! that one value; the values a stream gives, written one after another --
//! with a space between them, or with nothing where each is an array, an
//! object or a string, which end where they close -- read as the same
//! values, as each reads alone. Each value is written in every style of
//! the styled writer -- compact, indented by spaces or a tab, every
//! character beyond ASCII escaped or not, coloured or not -- and the text,
//! its colours' control sequences taken out, reads back as the same value,
//! the text escaped to ASCII being ASCII.
//!
//! Checksums: none.

use atomos_json::{Colours, Deserializer, Style, Value};

/// The values a stream gives, and whether it ended in a refusal.
type Streamed = (Vec<Value>, bool);

/// The values of the stream `texts` gives, and whether it ended in a
/// refusal.
fn streamed(texts: impl Iterator<Item = Result<Value, atomos_json::Error>>) -> Streamed {
    let mut values = Vec::new();
    for read in texts {
        match read {
            Ok(value) => values.push(value),
            Err(_) => return (values, true),
        }
    }
    (values, false)
}

/// The texts of `bytes` read as a stream from a slice.
fn stream_of(bytes: &[u8]) -> Streamed {
    streamed(Deserializer::from_slice(bytes).into_stream::<Value>())
}

/// `text` with every control sequence of a colour (`ESC [ ... m`) taken
/// out; the text a JSON writer writes holds no other `ESC`, a string's
/// own being escaped.
fn without_colours(text: &[u8]) -> Vec<u8> {
    let mut plain = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some((&byte, tail)) = rest.split_first() {
        if byte == 0x1b {
            let end = tail
                .iter()
                .position(|&byte| byte == b'm')
                .map_or(tail.len(), |at| at + 1);
            rest = tail.get(end..).unwrap_or_default();
        } else {
            plain.push(byte);
            rest = tail;
        }
    }
    plain
}

/// `value` written in every style, each text read back.
fn styled(value: &Value) {
    let colours = Colours::default();
    for indent in [None, Some("  "), Some("\t")] {
        for ascii in [false, true] {
            for colours in [None, Some(&colours)] {
                let style = Style {
                    indent,
                    ascii,
                    colours,
                };
                let mut written = Vec::new();
                atomos_json::to_writer_styled(&mut written, value, &style)
                    .expect("a value read is written in any style");
                assert!(!ascii || written.is_ascii(), "{style:?} writes ASCII");
                let plain = without_colours(&written);
                let again: Value =
                    atomos_json::from_slice(&plain).expect("a styled text reads back");
                assert_eq!(&again, value, "{style:?} reads back as the value written");
            }
        }
    }
}

/// The bytes read as a stream of texts, and what it gives written again.
fn stream(data: &[u8], whole: Option<&Value>) {
    let by_slice = stream_of(data);
    let by_reader = streamed(Deserializer::from_reader(data).into_stream::<Value>());
    assert_eq!(
        by_slice, by_reader,
        "the streams of bytes and of a reader agree"
    );
    if let Some(value) = whole {
        assert_eq!(
            by_slice,
            (vec![value.clone()], false),
            "one text is a stream of one"
        );
    }
    let (values, _) = by_slice;
    let texts: Vec<String> = values
        .iter()
        .map(|value| atomos_json::to_string(value).expect("a value read is written"))
        .collect();
    for (text, value) in texts.iter().zip(&values) {
        let alone: Value = atomos_json::from_str(text).expect("a value written reads back");
        assert_eq!(&alone, value, "{text} reads alone as the value written");
    }
    assert_eq!(
        stream_of(texts.join(" ").as_bytes()),
        (values.clone(), false),
        "texts written apart read as the stream they were read from"
    );
    let closed =
        |value: &Value| matches!(value, Value::Array(_) | Value::Object(_) | Value::String(_));
    if values.iter().all(closed) {
        assert_eq!(
            stream_of(texts.concat().as_bytes()),
            (values.clone(), false),
            "texts that close end where they close"
        );
    }
    for value in values.iter().take(16) {
        styled(value);
    }
}

/// A type of every kind a value can be refused for -- a boolean, a
/// character, text, a sequence of integers, a float that may be null, a
/// unit -- and of no name, which a turned word would no longer match.
type Shape = (bool, char, String, Vec<i64>, Option<f64>, ());

/// The most digits before its point a number may have to be turned: of
/// fewer than 19, it is no integer past `i64` and no float past `f64`
/// either way.
const TURNED_DIGITS: usize = 18;

/// The noughts a number may begin with and still be turned: of fewer than
/// 300, it is at least 1e-300, no float nearer zero than a float holds
/// either way, which the reader refuses (REQ-FORMAT-312) -- a number of
/// more, turned, may cross the least subnormal's half.
const NOUGHTS_KEPT: usize = 300;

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
/// kept whole, and each digit of a number without an exponent, of at most
/// [`TURNED_DIGITS`] before its point and beginning with fewer than
/// [`NOUGHTS_KEPT`] noughts -- the same document, or the same fault at the
/// same place, but for what its values hold.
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
            let noughts = number
                .iter()
                .take_while(|&&byte| matches!(byte, b'-' | b'0' | b'.'))
                .filter(|&&byte| byte == b'0')
                .count();
            if whole <= TURNED_DIGITS
                && noughts < NOUGHTS_KEPT
                && !number.iter().any(|byte| matches!(byte, b'e' | b'E'))
            {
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
    stream(data, by_slice.as_ref());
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
