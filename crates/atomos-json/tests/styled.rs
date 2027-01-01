// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the styled writer writes (roadmap M24.46): the serializer's own
//! text, indented by the caller's text or compact, every character beyond
//! ASCII as its `\u` escapes where asked, and each token inside its kind's
//! Select Graphic Rendition where colours are given.
//!
//! Technique: example-based tests, one per property of the style, over a
//! value holding every kind. Oracle: RFC 8259 (sections 2, 7: white space
//! between tokens is free, a `\u` escape and a surrogate pair name the
//! character they escape), ECMA-48 section 8.3.117 (`ESC [ <parameters> m`
//! and the reset `ESC [ 0 m`), and the plain writer's own text, which the
//! style may only add white space, escapes and control sequences to.

use atomos_json::{Colours, Style, Value, json, to_string, to_writer_styled};
use serde::Serialize;

/// What the styled writer writes of `value` in `style`, as text.
fn styled<T: Serialize>(value: &T, style: &Style<'_>) -> String {
    let mut written = Vec::new();
    to_writer_styled(&mut written, value, style).expect("a value is written to memory");
    String::from_utf8(written).expect("the writer writes text")
}

fn every_kind() -> Value {
    json!({"a": [null, true, false, 1, -2, 2.5, "x"], "b": {}, "c\n": "\t\"\\\u{1}"})
}

#[test]
fn without_indent_colours_or_ascii_the_style_writes_the_plain_writer_s_text() {
    let value = every_kind();
    assert_eq!(
        styled(&value, &Style::default()),
        to_string(&value).expect("written")
    );
}

#[test]
fn an_indent_puts_each_element_and_member_on_a_line_of_its_own_indented_by_its_depth() {
    let value = json!({"a": [1, 2]});
    let style = Style {
        indent: Some("\t"),
        ..Style::default()
    };
    assert_eq!(
        styled(&value, &style),
        "{\n\t\"a\": [\n\t\t1,\n\t\t2\n\t]\n}"
    );
}

#[test]
fn ascii_writes_every_character_beyond_it_as_its_escapes_and_a_surrogate_pair_beyond_the_plane() {
    let style = Style {
        ascii: true,
        ..Style::default()
    };
    let text = "a\u{e9}b\u{1f600}c";
    let written = styled(&text, &style);
    assert_eq!(written, "\"a\\u00e9b\\ud83d\\ude00c\"");
    let read: String = atomos_json::from_str(&written).expect("the escapes read back");
    assert_eq!(read, text);
}

#[test]
fn colours_put_each_token_inside_its_kind_s_rendition_and_a_name_inside_the_name_s() {
    let colours = Colours::default();
    let style = Style {
        colours: Some(&colours),
        ..Style::default()
    };
    assert_eq!(
        styled(&json!({"k": [null, true, false, 1, "s"], "m": {}}), &style),
        concat!(
            "\x1b[1;39m{\x1b[0m",
            "\x1b[1;34m\"k\"\x1b[0m",
            "\x1b[1;39m:\x1b[0m",
            "\x1b[1;39m[\x1b[0m",
            "\x1b[0;90mnull\x1b[0m\x1b[1;39m,\x1b[0m",
            "\x1b[0;39mtrue\x1b[0m\x1b[1;39m,\x1b[0m",
            "\x1b[0;39mfalse\x1b[0m\x1b[1;39m,\x1b[0m",
            "\x1b[0;39m1\x1b[0m\x1b[1;39m,\x1b[0m",
            "\x1b[0;32m\"s\"\x1b[0m",
            "\x1b[1;39m]\x1b[0m",
            "\x1b[1;39m,\x1b[0m",
            "\x1b[1;34m\"m\"\x1b[0m",
            "\x1b[1;39m:\x1b[0m",
            "\x1b[1;39m{\x1b[0m",
            "\x1b[1;39m}\x1b[0m",
            "\x1b[1;39m}\x1b[0m",
        )
    );
}

#[test]
fn an_empty_colour_leaves_its_kind_as_the_plain_writer_writes_it() {
    let colours = Colours {
        null: String::new(),
        string: String::new(),
        ..Colours::default()
    };
    let style = Style {
        colours: Some(&colours),
        ..Style::default()
    };
    assert_eq!(
        styled(&json!([null, "s"]), &style),
        "\x1b[1;39m[\x1b[0mnull\x1b[1;39m,\x1b[0m\"s\"\x1b[1;39m]\x1b[0m"
    );
}

/// Every width of number serde hands a serializer.
#[derive(Serialize)]
struct Widths {
    signed: (i8, i16, i32, i64, i128),
    unsigned: (u8, u16, u32, u64, u128),
    floats: (f32, f64),
}

#[test]
fn every_width_of_number_is_coloured_as_a_number() {
    let colours = Colours {
        array: String::new(),
        object: String::new(),
        name: String::new(),
        number: "7".to_owned(),
        ..Colours::default()
    };
    let style = Style {
        colours: Some(&colours),
        ..Style::default()
    };
    let widths = Widths {
        signed: (-1, -2, -3, -4, -5),
        unsigned: (1, 2, 3, 4, 5),
        floats: (0.5, 1.5),
    };
    let number = |text: &str| format!("\x1b[7m{text}\x1b[0m");
    let expected = format!(
        "{{\"signed\":[{}],\"unsigned\":[{}],\"floats\":[{}]}}",
        ["-1", "-2", "-3", "-4", "-5"].map(number).join(","),
        ["1", "2", "3", "4", "5"].map(number).join(","),
        ["0.5", "1.5"].map(number).join(","),
    );
    assert_eq!(styled(&widths, &style), expected);
}

#[test]
fn bytes_are_written_as_an_array_of_numbers_coloured_as_such() {
    struct Raw;
    impl Serialize for Raw {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(&[1, 2])
        }
    }
    let colours = Colours {
        array: String::new(),
        number: String::new(),
        ..Colours::default()
    };
    let style = Style {
        colours: Some(&colours),
        indent: Some(" "),
        ..Style::default()
    };
    assert_eq!(styled(&Raw, &style), "[\n 1,\n 2\n]");
}

/// A writer with room for so many bytes, failing at the next.
struct Room {
    written: Vec<u8>,
    room: usize,
}

impl std::io::Write for Room {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let free = self.room - self.written.len();
        if free == 0 {
            return Err(std::io::Error::other("the writer is full"));
        }
        let taken = bytes.get(..free).unwrap_or(bytes);
        self.written.extend_from_slice(taken);
        Ok(taken.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Technique: fault-injection, a writer failing at each byte of the text.
/// Oracle: invariant (the writing fails where its writer fails, having
/// written the text's bytes before that place and nothing else).
#[test]
fn a_writer_failing_at_any_byte_fails_the_writing_after_the_bytes_before_it() {
    let value = every_kind();
    let colours = Colours::default();
    for indent in [None, Some("  ")] {
        let style = Style {
            indent,
            ascii: true,
            colours: Some(&colours),
        };
        let whole = styled(&value, &style);
        for room in 0..whole.len() {
            let mut writer = Room {
                written: Vec::new(),
                room,
            };
            assert!(
                to_writer_styled(&mut writer, &value, &style).is_err(),
                "{room}"
            );
            assert_eq!(
                writer.written,
                whole.as_bytes().get(..room).unwrap_or_default()
            );
        }
    }
}
