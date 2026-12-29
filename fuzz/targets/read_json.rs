// SPDX-License-Identifier: Apache-2.0

//! Any bytes as atomos-json reads a JSON value, the one reader every crate
//! of the workspace reads JSON with (roadmap M3.104; §7: every parser
//! boundary). Whatever the bytes hold, the reading ends in a value or in a
//! refusal, never in a panic, and nesting past the reader's bound is
//! refused rather than overflowing the stack; the reader of bytes, the
//! reader of an `io::Read` and -- where the bytes are UTF-8 -- the reader
//! of a string accept the same bytes as the same value; and a value read is
//! written, compact and indented, as a text that reads back as the same
//! value, `Display` writing what `to_string` writes.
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

/// One run: the input read by each reader, and what is read written and
/// read back.
fn exercise(data: &[u8]) {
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
