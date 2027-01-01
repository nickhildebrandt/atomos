// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a stream of JSON texts reads as (`Deserializer::into_stream`, taken
//! in for jq's input, roadmap M24.46): each text in turn, with white space
//! between them or none, a text that is no array or object ending where a
//! delimiter or white space begins, and nothing after the first error.
//!
//! Ported from upstream's `tests/stream.rs`, each test run over a slice and
//! over a reader, as upstream runs it over three sources (the third, a
//! `&str`, is no public way here); upstream's byte offsets are not taken.
//! Technique: example-based. Oracle: upstream's assertions, RFC 8259's
//! grammar of a text.

use atomos_json::{Deserializer, Error, Value, json};

/// Every value and error of `data`'s stream, read from a slice and from a
/// reader, which must agree.
fn stream(data: &str) -> Vec<Result<Value, Error>> {
    let sliced: Vec<_> = Deserializer::from_slice(data.as_bytes())
        .into_stream::<Value>()
        .collect();
    let read: Vec<_> = Deserializer::from_reader(data.as_bytes())
        .into_stream::<Value>()
        .collect();
    let shown = |results: &[Result<Value, Error>]| {
        results
            .iter()
            .map(|result| match result {
                Ok(value) => value.to_string(),
                Err(error) => format!("error: {}", atomos_error::said(error)),
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        shown(&sliced),
        shown(&read),
        "a slice and a reader read alike"
    );
    sliced
}

/// What `Error::fault` says of a text cut short.
const CUT_SHORT: &str = "it ends before it is whole";

/// The values of a stream that reads whole.
fn values_streamed(data: &str) -> Vec<Value> {
    stream(data)
        .into_iter()
        .map(|value| value.expect("every text reads"))
        .collect()
}

#[test]
fn texts_follow_one_another_with_white_space_between_them_or_none() {
    assert_eq!(
        values_streamed("{\"x\":39} {\"x\":40}{\"x\":41}\n{\"x\":42}"),
        [
            json!({"x": 39}),
            json!({"x": 40}),
            json!({"x": 41}),
            json!({"x": 42})
        ]
    );
}

#[test]
fn white_space_after_the_last_text_ends_the_stream() {
    assert_eq!(values_streamed("{\"x\":42} \t\n"), [json!({"x": 42})]);
}

#[test]
fn a_text_cut_short_is_an_error_at_the_end_of_the_input() {
    let read = stream("{\"x\":40}\n{\"x\":");
    assert_eq!(read.len(), 2);
    assert_eq!(read[0].as_ref().ok(), Some(&json!({"x": 40})));
    assert!(matches!(&read[1], Err(error) if error.fault() == CUT_SHORT));
    for cut in ["{\"x\":4.", "{\"x\":-", "{\"x\":4e"] {
        let read = stream(cut);
        assert_eq!(read.len(), 1, "{cut}");
        assert!(
            matches!(&read[0], Err(error) if error.fault() == CUT_SHORT),
            "{cut}"
        );
    }
}

#[test]
fn an_empty_stream_has_no_text() {
    assert!(stream("").is_empty());
    assert!(stream(" \n").is_empty());
}

#[test]
fn texts_of_every_kind_end_where_a_delimiter_begins() {
    assert_eq!(
        values_streamed("{} true{}1[]\nfalse\"hey\"2 "),
        [
            json!({}),
            json!(true),
            json!({}),
            json!(1),
            json!([]),
            json!(false),
            json!("hey"),
            json!(2)
        ]
    );
}

#[test]
fn a_literal_or_a_number_run_into_another_is_refused_where_it_runs_on() {
    let read = stream("truefalse");
    assert_eq!(read.len(), 1);
    assert_eq!(
        read[0].as_ref().err().map(ToString::to_string).as_deref(),
        Some("trailing characters at line 1 column 5")
    );
    let read = stream("1true");
    assert_eq!(
        read[0].as_ref().err().map(ToString::to_string).as_deref(),
        Some("trailing characters at line 1 column 2")
    );
}

#[test]
fn nothing_follows_the_first_error() {
    let read = stream("true wrong false");
    assert_eq!(read.len(), 2);
    assert_eq!(read[0].as_ref().ok(), Some(&json!(true)));
    assert!(read[1].is_err());
}

/// A reader that fails at its first read.
struct FailsAtOnce;

impl std::io::Read for FailsAtOnce {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("the reader fails"))
    }
}

#[test]
fn a_reader_that_fails_ends_the_stream_with_its_error() {
    let read: Vec<_> = Deserializer::from_reader(FailsAtOnce)
        .into_stream::<Value>()
        .collect();
    assert_eq!(read.len(), 1);
    assert!(matches!(&read[0], Err(error) if error.fault() == "it could not be read"));
}
