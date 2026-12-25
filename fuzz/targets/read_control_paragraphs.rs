// SPDX-License-Identifier: Apache-2.0

//! A control file's paragraphs (Debian Policy 5.1), as every reader of
//! Debian's own files reads them first (§7: every parser boundary): fields,
//! their continuation lines, the blank lines between paragraphs. What reads,
//! written again field by field, reads as the same paragraphs.
//!
//! The reader answers or refuses, never panics, and stops. A seed is a
//! paragraph of each kind of field, two paragraphs, and one cut short.
//!
//! Checksums: none.

use atomos_debian::paragraph::{self, Paragraph, Writer};

/// A paragraph's fields: each name, its first line and its continuation
/// lines.
fn fields<'a>(paragraph: &Paragraph<'a>) -> Vec<(&'a str, &'a str, Vec<&'a str>)> {
    paragraph
        .fields()
        .map(|(name, value)| (name, value.first(), value.lines().collect()))
        .collect()
}

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(read) = paragraph::read(text) else {
        return;
    };
    let mut written = Vec::new();
    for paragraph in &read {
        let mut writer = Writer::new();
        for (name, first, lines) in fields(paragraph) {
            if let Err(error) = writer.multiline(name, first, &lines) {
                panic!(
                    "a field read that is not written again: {}",
                    atomos_error::said(&error)
                );
            }
            let _ = paragraph.get(name).map(|value| value.folded());
        }
        written.push(writer.finished());
    }
    let written = written.join("\n");
    let again = match paragraph::read(&written) {
        Ok(again) => again,
        Err(error) => panic!(
            "paragraphs written that do not read: {}",
            atomos_error::said(&error)
        ),
    };
    let ours: Vec<_> = read.iter().map(fields).collect();
    let theirs: Vec<_> = again.iter().map(fields).collect();
    assert_eq!(ours, theirs, "paragraphs written that read as others");
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_control_paragraphs: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
