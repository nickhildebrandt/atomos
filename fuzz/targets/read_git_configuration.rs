// SPDX-License-Identifier: Apache-2.0

//! A repository's configuration file, `.git/config`, as the one reader of
//! Git's configuration reads it before `atomos admin init --sign-commits`
//! tells the repository to sign (roadmap M3.231). Git, and whoever works in
//! the repository, writes it. Whatever it is, it is refused or read; every
//! value read, quoted as atomos quotes a key's path, reads back as itself;
//! and a section appended after it as atomos appends one leaves every
//! assignment it made as it was, the section's own after them -- each
//! where what is read again is within the reader's bound.

use atomos_git_configuration::{Configuration, MOST_BYTES, appended, quoted};

/// The section atomos appends, of a key's path quoted.
const SIGNING: &str = "[user]\n\tsigningKey = \"/home/a/.ssh/id_atomos\"\n";

/// Each assignment of `configuration`, without its line.
fn said(configuration: &Configuration) -> Vec<(String, Option<String>, String, Option<String>)> {
    configuration
        .assignments()
        .iter()
        .map(|assignment| {
            (
                assignment.section.clone(),
                assignment.subsection.clone(),
                assignment.key.clone(),
                assignment.value.clone(),
            )
        })
        .collect()
}

/// One run: the text read, its values quoted and read back, and a section
/// appended.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(configuration) = Configuration::read(text) else {
        return;
    };
    for value in configuration
        .assignments()
        .iter()
        .filter_map(|assignment| assignment.value.as_deref())
    {
        let written = quoted(value).expect("a value read holds no NUL");
        let alone = format!("[s]\n\tk = {written}\n");
        if alone.len() > MOST_BYTES {
            continue;
        }
        let again = Configuration::read(&alone).expect("a quoted value reads");
        assert_eq!(
            again
                .last("s.k")
                .and_then(|assignment| assignment.value.as_deref()),
            Some(value),
            "{written:?}"
        );
    }
    let mut before = said(&configuration);
    before.push((
        "user".to_owned(),
        None,
        "signingkey".to_owned(),
        Some("/home/a/.ssh/id_atomos".to_owned()),
    ));
    let whole = appended(text, SIGNING);
    if whole.len() > MOST_BYTES {
        return;
    }
    let after = Configuration::read(&whole).expect("an appended file reads");
    assert_eq!(said(&after), before, "{text:?}");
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
        eprintln!("read_git_configuration: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
