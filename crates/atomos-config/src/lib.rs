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

/// What the parser said about `source`, read from `path`, for the person who
/// wrote it: the position stated once, no secret quoted, the file by its name,
/// and none of the library's advice to its own caller.
pub(crate) fn parser_said(path: &str, source: &str, error: &serde_saphyr::Error) -> String {
    without_secrets(source, &strip_restated_location(&error.to_string()))
        .replace(LIBRARY_ADVICE, "")
        .replace(LIBRARY_NAME, &format!(" --> {path}:"))
}

/// How the parser heads the lines it quotes. It was handed text, not a file,
/// so it calls the text `<input>`; the reader has a file open and looks for
/// its name.
const LIBRARY_NAME: &str = " --> <input>:";

/// What the parser appends to a key written twice. It is addressed to the
/// program that called it -- which decided that a key is written once -- and
/// the person reading the error has no options to set.
const LIBRARY_ADVICE: &str = ", set DuplicateKeyPolicy in Options if acceptable";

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

/// The fields that hold a `vault:` reference, by the name they are written
/// with: `networks.pppoe.password` and `networks.wlan.passphrase`.
const REFERENCES: &[&str] = &["password", "passphrase"];

/// A parse error's message with the lines it quotes from the source that hold
/// a secret where a reference belongs taken out.
///
/// The parser shows the lines around an error, and a typo two lines below a
/// password typed in plain text would print the password -- into a terminal,
/// a CI log, a screenshot. The check step that refuses the secret itself never
/// repeats it (`vault_ref`); this keeps a neighbouring mistake from doing so.
/// A quoted line is recognised by its number, as the parser prints it, so how
/// it shortens a long line does not matter.
fn without_secrets(source: &str, message: &str) -> String {
    // The line, up to and with its colon, when its value is a secret written
    // out where a reference belongs.
    let up_to_the_secret = |number: usize| {
        let line = source.lines().nth(number.wrapping_sub(1))?;
        let field = line.trim_start().trim_start_matches("- ");
        REFERENCES.iter().find_map(|name| {
            let value = field.strip_prefix(name)?.trim_start().strip_prefix(':')?;
            let secret = value.trim().trim_matches(['"', '\'']);
            (!secret.is_empty() && !secret.starts_with("vault:"))
                .then(|| &line[..line.len() - value.len()])
        })
    };
    message
        .lines()
        .map(|line| {
            let Some((gutter, _)) = line.split_once(" | ") else {
                return line.to_owned();
            };
            match gutter.trim().parse().ok().and_then(up_to_the_secret) {
                Some(kept) => {
                    format!("{gutter} | {kept} (not shown: a secret, which belongs in the vault)")
                }
                None => line.to_owned(),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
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
            message: parser_said(path, source, &e),
        }
    })?;
    config.validate(path)?;
    Ok(config)
}
