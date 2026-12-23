// SPDX-License-Identifier: Apache-2.0

//! The language's checks that read every path of the schema, on the
//! registry's walk (decision 0320; until M3.59 the shell's
//! `check_schema_words` and `check_expectation_coverage`, which read the
//! field table back): every key a word of the rules', and every field
//! derived into an expectation or listed as one nothing can assert.

use std::collections::BTreeSet;
use std::path::Path;

use atomos_config::schema::registry::{File, registry};

/// Every path of both files, once each, whichever file writes it.
pub(crate) fn every_path() -> BTreeSet<String> {
    File::ALL
        .into_iter()
        .flat_map(|file| registry().paths(file))
        .map(|path| path.path)
        .collect()
}

/// The words the glossary names as the ones not to use
/// (docs/schema/rules.md, "The glossary"), each where another is the word.
const NOT_THE_WORD: [&str; 18] = [
    "ip",
    "cmd",
    "exec",
    "src",
    "dst",
    "source_address",
    "interval",
    "period",
    "retention",
    "max_age",
    "max_size",
    "deadline",
    "egress",
    "ingress",
    "comment",
    "allowed_from",
    "expose",
    "account",
];

/// The beginnings of a flag named negatively or as a switch, where the
/// property is named positively.
const SWITCHES: [&str; 4] = ["enable_", "disable_", "no_", "use_"];

/// Whether `word` is one word in `snake_case`: lowercase letters and digits,
/// joined by single underscores, beginning with a letter.
fn snake_case(word: &str) -> bool {
    word.starts_with(|character: char| character.is_ascii_lowercase())
        && word.split('_').all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit())
        })
}

/// Each key of `paths` that is no word of the rules', with why.
pub(crate) fn unruly_keys<'a>(paths: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut refused = Vec::new();
    for path in paths {
        for word in path.split('.') {
            if !snake_case(word) {
                refused.push(format!("{path}: {word} is not a word in snake_case"));
            } else if NOT_THE_WORD.contains(&word)
                || SWITCHES.iter().any(|switch| word.starts_with(switch))
            {
                refused.push(format!(
                    "{path}: {word} is a word the rules name the one not to use"
                ));
            }
        }
    }
    refused
}

/// Every string literal of `text`, as Rust writes it: what stands between
/// its quotes, an escaped character stepped over -- a literal continued on
/// the next line among them.
pub(crate) fn literals(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        if character != '"' {
            continue;
        }
        let mut literal = String::new();
        let mut closed = false;
        while let Some(inner) = characters.next() {
            match inner {
                '"' => {
                    closed = true;
                    break;
                }
                '\\' => {
                    literal.push(inner);
                    if let Some(escaped) = characters.next() {
                        literal.push(escaped);
                    }
                }
                _ => literal.push(inner),
            }
        }
        if closed {
            found.push(literal);
        }
    }
    found
}

/// The paths a table of fields nothing asserts exempts: the paths in
/// backticks in the first column of each of its rows -- never one a
/// reason mentions.
pub(crate) fn exempted(table: &str) -> BTreeSet<String> {
    let mut exempt = BTreeSet::new();
    for row in table.lines().filter(|row| row.starts_with('|')) {
        let first = row.split('|').nth(1).unwrap_or_default();
        for (index, part) in first.split('`').enumerate() {
            if index % 2 == 1
                && part.starts_with(|character: char| {
                    character.is_ascii_lowercase() || character == '_'
                })
                && part.chars().all(|character| {
                    character.is_ascii_lowercase()
                        || character.is_ascii_digit()
                        || character == '_'
                        || character == '.'
                })
            {
                exempt.insert(part.to_owned());
            }
        }
    }
    exempt
}

/// Every path of `paths` that neither a literal of the derivation names
/// whole nor the table exempts.
pub(crate) fn unclaimed(
    paths: &BTreeSet<String>,
    claimed: &BTreeSet<String>,
    exempt: &BTreeSet<String>,
) -> Vec<String> {
    paths
        .iter()
        .filter(|path| !claimed.contains(*path) && !exempt.contains(*path))
        .cloned()
        .collect()
}

/// Every string literal of the derivation's Rust files under `directory`.
pub(crate) fn claimed_under(directory: &Path) -> BTreeSet<String> {
    let mut claimed = BTreeSet::new();
    let mut waiting = vec![directory.to_owned()];
    while let Some(directory) = waiting.pop() {
        for entry in std::fs::read_dir(&directory).expect("the derivation's directory") {
            let path = entry.expect("an entry of the derivation").path();
            if path.is_dir() {
                waiting.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let text = std::fs::read_to_string(&path).expect("a file of the derivation");
                claimed.extend(literals(&text));
            }
        }
    }
    claimed
}
