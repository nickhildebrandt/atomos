// SPDX-License-Identifier: GPL-3.0-or-later

//! An `.editorconfig` file, read by `atomos-text-editor-model` in place of
//! the C library libeditorconfig that GNOME Text Editor 51.0 links
//! (CONTRIBUTING.md 7: every parser boundary; the Text Editor reads the
//! files above every document it opens, which anybody's repository may
//! hold). What is checked, and nothing more:
//!
//! - the bytes, where they are UTF-8, are read into a file or refused with
//!   an error, never a panic, and the error says itself;
//! - a file read holds to its bounds: no more sections than
//!   `MAXIMUM_SECTIONS`, every key lowered;
//! - what the file applies to a few documents below it is answered without
//!   an error, and so is it, where its path is one below the file, for a
//!   document the input's own last line names, so that its globs meet
//!   paths of their kind; its settings and typed properties are read; that
//!   matching ends within AFL's timeout, however the globs nest or repeat,
//!   is the bound the reader promises;
//! - every line of the input read as a section's name alone is a glob or a
//!   refusal, and a glob matches a path made of the input.
//!
//! Checksums: none.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use atomos_text_editor_model::editorconfig::{self, File, MAXIMUM_SECTIONS, Properties, glob};

/// The fixed documents below the file's directory, of the usual kinds.
const DOCUMENTS: &[&str] = &[
    "/project/a.c",
    "/project/src/main.rs",
    "/project/.hidden",
    "/project/deep/a/b/c/1.txt",
];

/// A document named by the input's own last line, a comment's marker and
/// blanks before it taken off, below the file's directory, so that its
/// globs meet paths of their kind.
fn named_document(input: &str) -> Option<PathBuf> {
    let last = input.lines().last()?.trim_start_matches([';', '#', ' ']);
    let relative: String = last
        .chars()
        .filter(|character| *character != '\0')
        .take(256)
        .collect();
    Some(Path::new("/project").join(relative.trim_start_matches('/')))
}

/// What the file applies to the documents, read whole: every fixed one is
/// answered, and the named one where its path is one below the file.
fn apply(file: &File, input: &str) {
    assert!(
        file.sections().len() <= MAXIMUM_SECTIONS,
        "no more sections than the bound"
    );
    for section in file.sections() {
        for pair in section.pairs() {
            assert_eq!(pair.key.to_ascii_lowercase(), pair.key, "keys are lowered");
        }
    }
    let path = Path::new("/project/.editorconfig");
    let running = AtomicBool::new(false);
    for document in DOCUMENTS {
        let found = editorconfig::properties(Path::new(document), &[(path, file)], &running);
        assert!(found.is_ok(), "a document below the file is answered");
        if let Ok(properties) = found {
            read_typed(&properties);
        }
    }
    if let Some(document) = named_document(input)
        && let Ok(properties) = editorconfig::properties(&document, &[(path, file)], &running)
    {
        read_typed(&properties);
    }
}

/// Every typed answer of the properties, and their settings.
fn read_typed(properties: &Properties) {
    let _ = properties.layer();
    let _ = (
        properties.indent_style(),
        properties.indent_size(),
        properties.tab_width(),
        properties.end_of_line(),
        properties.character_set(),
        properties.trim_trailing_whitespace(),
        properties.insert_final_newline(),
        properties.maximum_line_length(),
    );
}

/// Each line read as a section's name alone, and matched against a path of
/// the input.
fn read_globs(input: &str) {
    let path: String = input.chars().rev().take(64).collect();
    for line in input.lines().take(64) {
        if let Ok(glob) = glob::read(line) {
            let _ = glob.matches(&path);
            let _ = glob.matches(line);
        }
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    match editorconfig::read(input) {
        Ok(file) => apply(&file, input),
        Err(error) => assert!(!error.to_string().is_empty(), "an error says itself"),
    }
    read_globs(input);
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_editorconfig: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
