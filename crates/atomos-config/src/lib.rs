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
            message: strip_restated_location(&e.to_string()),
        }
    })?;
    config.validate(path)?;
    Ok(config)
}
