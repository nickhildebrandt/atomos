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
//! Checksums: none.

use atomos_json::Value;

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
