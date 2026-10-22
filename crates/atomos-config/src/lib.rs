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
pub mod decisions;
pub mod error;
pub mod expectations;
pub mod inputs;
pub mod machine;
pub mod near;
pub mod openings;
pub mod public;
pub mod schema;
pub mod unbuilt;
pub mod warnings;

pub use error::{ConfigError, Location};
pub use schema::Config;

use std::borrow::Cow;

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

/// A block the configuration may no longer say, refused by its line with
/// what it is called now -- before the schema's own refusal of an unknown
/// field, which would not say: `services:`, which is `apps:` since Q-217.
fn renamed(path: &str, source: &str) -> Result<(), ConfigError> {
    let Some(line) = source
        .lines()
        .position(|line| line.trim_end() == "services:" || line.starts_with("services: "))
    else {
        return Ok(());
    };
    Err(error::Invalid {
        path: path.to_owned(),
        location: Location {
            line: u64::try_from(line).map_or(u64::MAX, |line| line + 1),
            column: 1,
        },
        field: "services".to_owned(),
        problem: "the block is called apps now (Q-217)".to_owned(),
        expected: "apps:".to_owned(),
        found: "services:".to_owned(),
        remedy: "rename the block to apps: -- every field in it is as it was".to_owned(),
    }
    .at())
}

/// Parse a configuration and check it against itself.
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
/// Returns a [`ConfigError`] when the YAML cannot be parsed into the schema, or
/// when the resulting configuration is not valid. Either way the error names a
/// line and column.
pub fn parse(path: &str, source: &str) -> Result<Config, ConfigError> {
    renamed(path, source)?;
    let config: Config = serde_saphyr::from_str(source).map_err(|e| {
        let location = e.location().map(|l| Location {
            line: l.line(),
            column: l.column(),
        });
        ConfigError::Parse {
            path: path.to_owned(),
            location,
            message: parser_said(&e),
        }
    })?;
    config.validate(path)?;
    Ok(config)
}
