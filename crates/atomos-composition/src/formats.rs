// SPDX-License-Identifier: Apache-2.0

//! A typed structured value written in its format, each by its one writer
//! (decision 0275 point 2: a file's content may be a typed structured
//! value; roadmap M3.139): the bytes are a function of the value alone, so
//! that two declarations of one value write one file. It reaches no
//! realiser, so that whichever kind writes a format -- a whole file today, a
//! structured edit with M3.143's rest -- keeps its own epoch.
//!
//! - **JSON** ([`Format::Json`]): RFC 8785's canonical text, the one JSON
//!   of atomos (`atomos_json::canonical`), and a line feed: members sorted,
//!   no white space, integers within I-JSON's exact range.
//! - **Key-value lines** ([`Format::KeyValue`]), as os-release(5) and the
//!   files that follow it write them: one `KEY=value` line a member of a
//!   map, in the order of the keys; a key a shell variable's name, since
//!   the format is read by shells; a value of text or an integer, bare where
//!   it is of letters and digits alone, and otherwise in double quotes with
//!   `\`, `"`, `$` and `` ` `` escaped, as the specification asks. What the lines cannot say -- a list, a map within
//!   the map, a truth value, whose spelling every reader decides for
//!   itself -- is refused, never guessed.

use std::fmt::Write as _;

use crate::resource::{Form, Format, Structured};

/// Why a value is no text of its format.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Unwritten {
    /// JSON's canonical form cannot hold it: an integer past I-JSON's
    /// exact range.
    #[error("JSON cannot hold it")]
    Json(#[source] atomos_json::canonical::Error),
    /// Key-value lines are a map's members.
    #[error("key-value lines are a map's members, and it is no map")]
    NoMap,
    /// A key no shell variable could be named.
    #[error("{0:?} is no key of a key-value line: a letter or _, then letters, digits and _")]
    NoKey(String),
    /// A member a line cannot say.
    #[error(
        "{0} holds what a key-value line cannot say: text or an integer alone, a truth value as \
         the text its reader takes"
    )]
    Unsayable(String),
}

/// The bytes `value` is in `format`.
///
/// # Errors
///
/// [`Unwritten`]: why the format cannot hold the value.
pub(crate) fn written(format: Format, value: &Structured) -> Result<Vec<u8>, Unwritten> {
    match format {
        Format::Json => json(value),
        Format::KeyValue => key_value(value),
    }
}

/// The value as atomos's JSON holds it.
fn json_value(value: &Structured) -> atomos_json::Value {
    match value.form() {
        Form::Text(line) => atomos_json::Value::String(line.text().to_owned()),
        Form::Integer(integer) => atomos_json::Value::Number((*integer).into()),
        Form::Boolean(truth) => atomos_json::Value::Bool(*truth),
        Form::List(items) => atomos_json::Value::Array(items.iter().map(json_value).collect()),
        Form::Map(entries) => atomos_json::Value::Object(
            entries
                .iter()
                .map(|(key, value)| (key.text().to_owned(), json_value(value)))
                .collect(),
        ),
    }
}

/// The canonical JSON text of `value` and a line feed.
fn json(value: &Structured) -> Result<Vec<u8>, Unwritten> {
    let mut text =
        atomos_json::canonical::to_string(&json_value(value)).map_err(Unwritten::Json)?;
    text.push('\n');
    Ok(text.into_bytes())
}

/// Whether `key` is a shell variable's name: a letter or `_`, then letters,
/// digits and `_`.
fn a_shell_name(key: &str) -> bool {
    let mut bytes = key.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// `text` as a value of a key-value line: bare where every character is a
/// letter or a digit, in double quotes otherwise -- os-release(5) quotes
/// every value with a character outside A-Z, a-z and 0-9 -- with the four
/// characters a shell reads inside them escaped.
fn quoted(text: &str) -> String {
    if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        if matches!(character, '\\' | '"' | '$' | '`') {
            out.push('\\');
        }
        out.push(character);
    }
    out.push('"');
    out
}

/// One `KEY=value` line a member of the map `value` is, in the order of
/// the keys.
fn key_value(value: &Structured) -> Result<Vec<u8>, Unwritten> {
    let Form::Map(entries) = value.form() else {
        return Err(Unwritten::NoMap);
    };
    let mut text = String::new();
    for (key, member) in entries {
        if !a_shell_name(key.text()) {
            return Err(Unwritten::NoKey(key.text().to_owned()));
        }
        let said = match member.form() {
            Form::Text(line) => quoted(line.text()),
            // Through the one rule of a value: a negative one holds a
            // `-`, which os-release(5) quotes as every value outside
            // A-Z, a-z and 0-9.
            Form::Integer(integer) => quoted(&integer.to_string()),
            Form::Boolean(_) | Form::List(_) | Form::Map(_) => {
                return Err(Unwritten::Unsayable(key.text().to_owned()));
            }
        };
        let _ = writeln!(text, "{}={said}", key.text());
    }
    Ok(text.into_bytes())
}
