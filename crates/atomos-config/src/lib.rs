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

pub mod advisories;
mod coherence;
pub mod country;
pub mod decisions;
pub mod error;
pub mod expectations;
pub mod inputs;
pub mod schema;
pub mod unbuilt;

pub use error::{ConfigError, Location};
pub use schema::Config;

/// What the parser said, for the person who wrote the file: the position
/// stated once, and none of the library's advice to its own caller.
///
/// Without the lines the parser would quote around the mistake. Any of them
/// can be a secret written where a reference belongs -- under a misspelled
/// key, in a flow mapping, as a block scalar, with the key in quotes -- and a
/// parse error goes to a terminal, a CI log, a screenshot. Recognising each
/// shape a secret can take is a list that is never finished; the position is
/// enough to find the line, in the file the person has open.
pub(crate) fn parser_said(error: &serde_saphyr::Error) -> String {
    let said = error.without_snippet().to_string();
    // The library ends its message with the position, and the caller puts it
    // in front with the file's name: said once, where every error says it.
    let said = error
        .location()
        .and_then(|at| {
            said.strip_suffix(&format!(" at line {}, column {}", at.line(), at.column()))
        })
        .unwrap_or(&said);
    let mut said = strip_restated_location(said).replace(LIBRARY_ADVICE, "");
    for (library, plain) in IN_ITS_OWN_TERMS {
        said = said.replace(library, plain);
    }
    said
}

/// What the parser appends to a key written twice. It is addressed to the
/// program that called it -- which decided that a key is written once -- and
/// the person reading the error has no options to set.
const LIBRARY_ADVICE: &str = ", set DuplicateKeyPolicy in Options if acceptable";

/// What the parser says in the program's terms, said in the file's.
///
/// The first names a type of this crate and the second an option of the
/// parser's; neither is anything the person who wrote the value can find.
/// Matched as text, so a parser that rewords one is a message in its own
/// words again rather than a wrong one -- and the tests that quote these say
/// so.
const IN_ITS_OWN_TERMS: [(&str, &str); 2] = [
    (
        "data did not match any variant of untagged enum Datum",
        "not a value a variable can hold: something in it is null (`~`, `null`, or a key \
         with nothing after it), or a key is not text",
    ),
    (
        " rejected by reject_non_finite_typeless_float",
        ", which is not a number a variable can hold",
    ),
];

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
