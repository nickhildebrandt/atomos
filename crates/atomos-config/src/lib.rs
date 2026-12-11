// SPDX-License-Identifier: Apache-2.0

//! Configuration schema, parsing and validation.
//!
//! Configuration is data. This crate does not know `atomos-engine` and never
//! reaches forward into execution (CONTRIBUTING.md §5). Every error it produces
//! carries the file, line and column it came from, and that provenance survives
//! every layer above (§6).
//!
//! It also derives the [expectations] a configuration implies:
//! every declaration is a claim about the finished system, and the claim lives
//! next to the field that makes it so that neither can be changed without the
//! other being noticed (§7, master prompt section 23).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod accounts;
pub mod advisories;
pub mod caveats;
mod coherence;
pub mod country;
pub mod debian;
pub mod decisions;
pub mod error;
pub mod expectations;
pub mod inputs;
pub mod machine;
pub mod near;
pub mod openings;
pub mod project;
pub mod risk;
pub mod schema;
pub mod unbuilt;
pub mod warnings;

use std::borrow::Cow;

use crate::error::{Error, Location};
use crate::schema::Config;

/// A value with where it is written. The parser's own type, re-exported here
/// because every field of the schema is one, and a caller that hands a field
/// on has to be able to say so without depending on the parser.
pub use serde_saphyr::Spanned;

/// What the parser said, for the person who wrote the file: the position
/// stated once, and in the file's terms ([`InTheFileSTerms`]).
///
/// Without the lines the parser would quote around the mistake. Any of them
/// can be a secret written where a reference belongs -- under a misspelled
/// key, in a flow mapping, as a block scalar, with the key in quotes -- and a
/// parse error goes to a terminal, a CI log, a screenshot. Recognising each
/// shape a secret can take is a list that is never finished; the position is
/// enough to find the line, in the file the person has open.
pub(crate) fn parser_said(error: &serde_saphyr::Error) -> String {
    let said = error
        .without_snippet()
        .render_with_formatter(&InTheFileSTerms);
    // The library ends its message with the position, and the caller puts it
    // in front with the file's name: said once, where every error says it.
    let said = error
        .location()
        .and_then(|at| {
            said.strip_suffix(&format!(" at line {}, column {}", at.line(), at.column()))
        })
        .unwrap_or(&said);
    strip_restated_location(said)
}

/// The parser's words for a person rather than for the program calling it.
///
/// Its own formatter for people already leaves out its advice to its caller
/// -- an option to set, a function to call instead, a type to use -- which
/// the person reading the error has none of. What remains is YAML's grammar:
/// "expected mapping start" is accurate, and names nothing anybody typed.
/// Those few are said here as the file is written, and every other error in
/// the library's own words for people. The settings reader keeps the same
/// few lines (`atomos-settings`, which depends on nothing of this project).
struct InTheFileSTerms;

impl serde_saphyr::MessageFormatter for InTheFileSTerms {
    fn format_message<'a>(&self, error: &'a serde_saphyr::Error) -> Cow<'a, str> {
        use serde_saphyr::Error;
        match error {
            Error::Unexpected {
                expected: "mapping start",
                ..
            } => "expected `key: value` lines here, and found a list or a single value".into(),
            Error::Unexpected {
                expected: "sequence start",
                ..
            } => "expected a list here, and found `key: value` lines or a single value".into(),
            Error::Unexpected {
                expected: "string scalar",
                ..
            } => "expected a single value here, and found a list or `key: value` lines".into(),
            Error::NullIntoString { .. } => {
                "expected a value here, and found none: nothing written, `~` and `null` all \
                 mean no value"
                    .into()
            }
            // Named by the type it was to become, which is this program's word.
            // Only the widths this file has: another falls back to the
            // library's words rather than to a line no file reaches.
            Error::InvalidScalar { ty: "boolean", .. } => "expected true or false here".into(),
            Error::InvalidScalar { ty: "u16", .. } => up_to(u16::MAX.into()),
            Error::InvalidScalar { ty: "u32", .. } => up_to(u32::MAX.into()),
            _ => serde_saphyr::UserMessageFormatter.format_message(error),
        }
    }
}

/// What a field of a whole number type takes.
fn up_to(largest: u64) -> Cow<'static, str> {
    format!("expected a whole number from 0 to {largest} here").into()
}

/// The library states the position in its own message, and we state it too --
/// with the file name, which it does not have. Printing both gives
/// `gw.yaml:7:3: error: line 7 column 3: ...`, so the restatement is removed
/// and ours kept.
fn strip_restated_location(message: &str) -> String {
    let mut lines = message.lines();
    let Some(first) = lines.next() else {
        return message.to_owned();
    };
    let trimmed = first.strip_prefix("error: ").unwrap_or(first);
    let head = match trimmed.split_once(": ") {
        Some((position, rest)) if position.starts_with("line ") => rest,
        _ => trimmed,
    };
    let rest: Vec<&str> = lines.collect();
    if rest.is_empty() {
        head.to_owned()
    } else {
        format!("{head}\n{}", rest.join("\n"))
    }
}

/// The fields where an empty list says something of its own: `exposed: []`,
/// no port answers.
const EMPTY_MEANS_SOMETHING: &[&str] = &["exposed"];

/// Refuse a field written with nothing in it -- `key:` alone, `~`, `null`,
/// `[]` or `{}` -- where leaving it out says the same: it is the absent field
/// with more letters, and a reader cannot tell whether something was meant to
/// be there ([the rules](../../../docs/schema/rules.md#present-absent-empty)).
/// Read off the text, as the schema's types cannot tell a list written
/// empty from one not written.
fn nothing_written(path: &str, source: &str) -> Result<(), Error> {
    let lines: Vec<&str> = source.lines().collect();
    // The keys above this line, by the column each starts at, so that a
    // refusal names the field as the configuration writes its path.
    let mut above: Vec<(usize, &str)> = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let code = line.split(" #").next().unwrap_or(line).trim_end();
        let indent = code.len() - code.trim_start().len();
        let (column, content) = match code.trim_start().strip_prefix("- ") {
            Some(item) => (indent + 2, item.trim_start()),
            None => (indent, code.trim_start()),
        };
        let Some((key, value)) = content.split_once(':') else {
            continue;
        };
        if key.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        {
            continue;
        }
        above.retain(|(at, _)| *at < column);
        let field = above
            .iter()
            .map(|(_, key)| *key)
            .chain([key])
            .collect::<Vec<_>>()
            .join(".");
        above.push((column, key));
        let value = value.trim();
        let empty = match value {
            "~" | "null" | "{}" => true,
            "[]" => !EMPTY_MEANS_SOMETHING.contains(&key),
            "" => {
                // Something below it, deeper -- or a list at its own depth,
                // which YAML lets a key have -- is what it holds.
                !lines[index + 1..]
                    .iter()
                    .map(|next| next.split(" #").next().unwrap_or(next).trim_end())
                    .find(|next| !next.trim().is_empty() && !next.trim_start().starts_with('#'))
                    .is_some_and(|next| {
                        let at = next.len() - next.trim_start().len();
                        at > column || (at == column && next.trim_start().starts_with("- "))
                    })
            }
            _ => false,
        };
        if empty {
            return Err(error::Invalid {
                path: path.to_owned(),
                location: Location {
                    line: u64::try_from(index + 1).unwrap_or(u64::MAX),
                    column: u64::try_from(column + 1).unwrap_or(1),
                },
                field,
                problem: "written with nothing in it".to_owned(),
                expected: "what the field holds, or the field left out".to_owned(),
                found: if value.is_empty() {
                    format!("{key}: and nothing after it")
                } else {
                    format!("{key}: {value}")
                },
                remedy: "a field with nothing in it says what leaving it out says; take it out, \
                         or write what it was meant to hold"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

/// Read a configuration and check it against itself.
///
/// This is levels one and two of the check step: the text is well formed, and
/// it does not contradict itself. Level three — whether the inputs it names
/// are actually there — is [`inputs::check`], and it is separate because it is
/// the only part that touches the filesystem.
///
/// `path` is used only for error messages; it is not opened. Pass the path the
/// source came from so that a failure names a file the reader can go and look
/// at.
///
/// # Errors
///
/// Returns a [`Error`] when the YAML cannot be parsed into the schema, or
/// when the resulting configuration is not valid. Either way the error names a
/// line and column.
pub fn read(path: &str, source: &str) -> Result<Config, Error> {
    let mut config: Config = serde_saphyr::from_str(source).map_err(|error| {
        let location = error.location().map(|l| Location {
            line: l.line(),
            column: l.column(),
        });
        Error::Parse {
            path: path.to_owned(),
            location,
            message: parser_said(&error),
        }
    })?;
    config.read_former_spellings(path)?;
    config.validate(path)?;
    coherence::told_a_resolver(path, &config)?;
    // After the fields' own checks, which say more about an empty list where
    // one is required: what is left is a field nobody needed to write.
    nothing_written(path, source)?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::strip_restated_location;

    #[test]
    fn the_parser_s_restated_position_is_taken_off_its_first_line_alone() {
        assert_eq!(
            strip_restated_location("error: line 7 column 3: a list was expected"),
            "a list was expected"
        );
        // What follows the first line is the parser's too, and kept.
        assert_eq!(
            strip_restated_location(
                "line 2 column 1: unknown field `nmae`\nexpected one of `name`"
            ),
            "unknown field `nmae`\nexpected one of `name`"
        );
        // A first line that names no position is left whole, and nothing
        // said is nothing.
        assert_eq!(
            strip_restated_location("error: invalid type: integer"),
            "invalid type: integer"
        );
        assert_eq!(strip_restated_location(""), "");
    }
}
