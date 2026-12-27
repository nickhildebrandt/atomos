// SPDX-License-Identifier: Apache-2.0

//! The configuration's canonical form (`atomos format`, decision 0282, rule
//! S-FORM-1): any text, read as a machine's file or a project's, either
//! refused as no file the editor edits, or written in its form so that an
//! independent judge agrees -- the configuration's reader, `atomos-yaml`
//! (decision 0126), reads the form as the text before, and its own comment
//! events are those before, each comment's words once; and the form, read
//! and written again, is itself. A form the writer itself finds read
//! otherwise than the text before is a crash here as well: it means the
//! writer wrote a wrong form.
//!
//! The first byte chooses the file -- a machine's where it is even, a
//! project's where odd -- and so the schema's order the keys are written
//! in; the rest is the text. Pure: no file, no clock -- a crash is
//! reproducible from the input alone. Its seeds are files of the corpus the
//! form's tests walk: a project and a machine of the examples, a file whose
//! keys stand out of the schema's order with comments above, beside and
//! after them, and flow and block lists of words and of entries.

use atomos_config::canonical;
use atomos_config::edit::Error;
use atomos_config::schema::registry::File;
use atomos_yaml::events::{self as yaml, Event};
use serde_json::Value as Json;

/// `text`'s comments, as the reader reads them, sorted: a form moves an
/// entry with its comments, so their order may change, never their words
/// -- but the white space a line ends with, which the form takes away.
fn comments(text: &str) -> Option<Vec<String>> {
    let mut said: Vec<String> = yaml::read(text)
        .ok()?
        .into_iter()
        .filter_map(|(event, _)| match event {
            Event::Comment(comment) => Some(comment.trim_end().to_owned()),
            _ => None,
        })
        .collect();
    said.sort();
    Some(said)
}

fn exercise(data: &[u8]) {
    let Some((&chooser, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let file = if chooser % 2 == 0 {
        File::Machine
    } else {
        File::Project
    };
    match canonical::written(file, text) {
        Ok(formed) => {
            let formed = formed.into_text();
            if let Ok(before) = atomos_yaml::read::<Json>(text) {
                assert_eq!(
                    atomos_yaml::read::<Json>(&formed).ok(),
                    Some(before),
                    "the form reads as the text before:\n{formed}"
                );
            }
            assert_eq!(
                comments(&formed),
                comments(text),
                "the form keeps every comment's words:\n{formed}"
            );
            let again = canonical::written(file, &formed)
                .unwrap_or_else(|error| panic!("the form is read and written again: {error:?}"))
                .into_text();
            assert_eq!(again, formed, "the form, written again, is itself");
        }
        Err(Error::Unverified { path, .. }) => {
            panic!("the form was read at {path} otherwise than the text before")
        }
        Err(_) => {}
    }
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
        eprintln!("format_configuration: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
