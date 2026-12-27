// SPDX-License-Identifier: Apache-2.0

//! A value written as YAML text: a key, a single value, a block in the
//! file's indentation, or a flow collection. Text is written plain where it
//! reads back as the same text, single-quoted where it has no line break and
//! nothing a quote cannot hold, as a literal block where it has several
//! lines in a block, and double-quoted otherwise. A value of text writes
//! each `${` in it `$${`, which substitution reads as these characters
//! (decision 0282, T2); a key is never substituted, and is written as it is.

use std::fmt::Write as _;

use super::layout::Style;
use super::meaning::{is_null, reads_as_text, unsubstituted};
use super::{Scalar, Value};

/// Where a value is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Context {
    /// In a block: after `key: `, after `- `, or as the document.
    Block,
    /// Inside a flow collection, `[...]` or `{...}`.
    Flow,
}

/// A single value, written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Form {
    /// On its line.
    Inline(String),
    /// A literal block: its indicator, and its lines without indentation.
    Literal(&'static str, Vec<String>),
}

/// Why a value cannot be written.
pub(super) type Unwritable = &'static str;

/// The longest key YAML reads as one written on its line (YAML 1.2,
/// 7.4.2: an implicit key is at most 1024 characters long).
const KEY_CHARACTERS: usize = 1024;

/// The key `key`, written in `context`: plain wherever that reads as its
/// characters but a null and the merge key -- a key is matched by its text,
/// and the reference writes `on:` -- and quoted otherwise.
pub(super) fn key(key: &str, context: Context) -> Result<String, Unwritable> {
    if key.contains(['\n', '\r']) {
        return Err("a key of several lines is not written");
    }
    if key.chars().count() > KEY_CHARACTERS {
        return Err(
            "a key longer than 1024 characters is not written: YAML reads none on its line",
        );
    }
    // A null is no key, and `<<` a merge key: each is quoted.
    if plain(key, context) && !is_null(key) && key != "<<" {
        return Ok(key.to_owned());
    }
    Ok(inline_text(key, context))
}

/// The key `key`, written in `context` where a `:` follows it with no space
/// after: quoted, as a quoted key alone may stand so -- the colon after a
/// plain one is read as part of it, or refused -- and as the key it
/// replaces did.
pub(super) fn key_before_a_colon(key: &str, context: Context) -> Result<String, Unwritable> {
    let written = self::key(key, context)?;
    if written.starts_with(['\'', '"']) {
        return Ok(written);
    }
    // Plain, it holds no character written only escaped.
    Ok(format!("'{}'", key.replace('\'', "''")))
}

/// The single value `scalar`, written in `context`: text of several lines
/// in a block as a literal block, where it can be one.
pub(super) fn scalar(scalar: &Scalar, context: Context) -> Result<Form, Unwritable> {
    match scalar {
        Scalar::Text(text) => Ok(text_form(&unsubstituted(text), context)),
        Scalar::Plain(_) => inline(scalar, context).map(Form::Inline),
    }
}

/// `written`, the characters a file's scalar holds as the reader reads
/// them -- a value's `${` already as the file writes it -- in its one
/// form: a literal block where it has several lines, or ends in a line
/// break, in a block; otherwise on its line, plain where that reads back as
/// the same text, quoted where it would not (decision 0282, S-FORM-1).
pub(super) fn text_form(written: &str, context: Context) -> Form {
    if context == Context::Block
        && let Some(block) = literal_block(written)
    {
        return Form::Literal(
            block.indicator,
            block.lines.into_iter().map(str::to_owned).collect(),
        );
    }
    Form::Inline(inline_text(written, context))
}

/// The single value `scalar` on one line, in `context`.
pub(super) fn inline(scalar: &Scalar, context: Context) -> Result<String, Unwritable> {
    match scalar {
        Scalar::Plain(text) if plain(text, context) => Ok(text.clone()),
        Scalar::Plain(_) => Err("a plain value that would not read as written: give it as text"),
        Scalar::Text(text) => Ok(inline_text(&unsubstituted(text), context)),
    }
}

/// `text` on one line: plain where it reads back as the same text, quoted
/// otherwise.
pub(super) fn inline_text(text: &str, context: Context) -> String {
    if plain(text, context) && reads_as_text(text) {
        return text.to_owned();
    }
    if !text.chars().any(escaped) {
        return format!("'{}'", text.replace('\'', "''"));
    }
    double_quoted(text)
}

/// Whether `text` can be written plain in `context` and read back as these
/// characters: no white space at either end, no control character, no
/// indicator first but a dash, question mark or colon before a character
/// that is no space -- and no question mark first in a flow collection,
/// which readers take for an explicit key there -- no `: ` or ` #`, and in
/// a flow collection no indicator of one.
pub(super) fn plain(text: &str, context: Context) -> bool {
    let mut characters = text.chars();
    let (Some(first), second) = (characters.next(), characters.next()) else {
        return false;
    };
    let flow_indicator = |character: char| matches!(character, ',' | '[' | ']' | '{' | '}');
    let first_allowed = match first {
        '?' if context == Context::Flow => false,
        '-' | '?' | ':' => second.is_some_and(|second| {
            second != ' ' && !(context == Context::Flow && flow_indicator(second))
        }),
        ',' | '[' | ']' | '{' | '}' | '#' | '&' | '*' | '!' | '|' | '>' | '\'' | '"' | '%'
        | '@' | '`' => false,
        _ => true,
    };
    first_allowed
        && !text.starts_with(char::is_whitespace)
        && !text.ends_with(char::is_whitespace)
        && !text.ends_with(':')
        && !text.contains(": ")
        && !text.contains(" #")
        && !text.starts_with("---")
        && !text.starts_with("...")
        && !text.chars().any(|character| {
            escaped(character) || (context == Context::Flow && flow_indicator(character))
        })
}

/// Whether `character` is written escaped, in double quotes: a control
/// character, a line or a paragraph separator, which a person reading the
/// file cannot see, and every character the reader holds only escaped
/// ([`atomos_yaml::events::holds`]).
pub(super) fn escaped(character: char) -> bool {
    character.is_control()
        || matches!(character, '\u{2028}' | '\u{2029}')
        || !atomos_yaml::events::holds(character)
}

/// `text` double-quoted, every character a double-quoted scalar cannot hold
/// as it is escaped.
fn double_quoted(text: &str) -> String {
    let mut written = String::with_capacity(text.len() + 2);
    written.push('"');
    for character in text.chars() {
        match character {
            '"' => written.push_str("\\\""),
            '\\' => written.push_str("\\\\"),
            '\n' => written.push_str("\\n"),
            '\t' => written.push_str("\\t"),
            _ if escaped(character) => {
                let _ = write!(written, "\\u{:04X}", u32::from(character));
            }
            _ => written.push(character),
        }
    }
    written.push('"');
    written
}

/// `text` as a literal block, where it is one: a line break in it -- a
/// line ending in one, or several lines -- the first line beginning with
/// no white space and not empty, the last line not white space alone --
/// where an edit could not tell the block ends -- no control character but
/// tabs, and at most one final line break -- `|` with it, `|-` without.
fn literal(text: &str) -> Option<(&'static str, Vec<String>)> {
    let (body, indicator) = match text.strip_suffix('\n') {
        Some(body) => (body, "|"),
        None => (text, "|-"),
    };
    let fits = (body.contains('\n') || indicator == "|")
        && !body.is_empty()
        && !body.ends_with('\n')
        && !body.starts_with(char::is_whitespace)
        && !body
            .rsplit('\n')
            .next()
            .is_some_and(|last| !last.is_empty() && last.trim().is_empty())
        && !body
            .chars()
            .any(|character| escaped(character) && !matches!(character, '\n' | '\t'));
    fits.then(|| (indicator, body.split('\n').map(str::to_owned).collect()))
}

/// The lines of a literal block's `lines`, indented by `indent`.
pub(super) fn indented(lines: &[String], indent: usize) -> Vec<String> {
    lines
        .iter()
        .map(|line| {
            if line.is_empty() {
                String::new()
            } else {
                format!("{}{line}", " ".repeat(indent))
            }
        })
        .collect()
}

/// The lines of the entry `key: value` of a block mapping whose keys stand
/// at `indent`.
pub(super) fn entry(
    key: &str,
    value: &Value,
    indent: usize,
    style: Style,
) -> Result<Vec<String>, Unwritable> {
    let head = format!("{}{}:", " ".repeat(indent), self::key(key, Context::Block)?);
    Ok(match value {
        Value::Scalar(scalar) => match self::scalar(scalar, Context::Block)? {
            Form::Inline(text) => vec![format!("{head} {text}")],
            Form::Literal(indicator, lines) => {
                let mut written = vec![format!("{head} {indicator}")];
                written.extend(indented(&lines, indent + style.step));
                written
            }
        },
        Value::Mapping(entries) if entries.is_empty() => vec![format!("{head} {{}}")],
        Value::Sequence(items) if items.is_empty() => vec![format!("{head} []")],
        Value::Sequence(items) if words(items) => vec![format!("{head} {}", flow(value)?)],
        Value::Mapping(entries) => {
            let mut written = vec![head];
            written.extend(mapping(entries, indent + style.step, style)?);
            written
        }
        Value::Sequence(items) => {
            let mut written = vec![head];
            written.extend(sequence(items, indent + style.dashes, style)?);
            written
        }
    })
}

/// The lines of the entries of a block mapping whose keys stand at
/// `indent`.
pub(super) fn mapping(
    entries: &[(String, Value)],
    indent: usize,
    style: Style,
) -> Result<Vec<String>, Unwritable> {
    let mut written = Vec::new();
    for (key, value) in entries {
        written.extend(entry(key, value, indent, style)?);
    }
    Ok(written)
}

/// The lines of the items of a block list whose dashes stand at `dash`.
pub(super) fn sequence(
    items: &[Value],
    dash: usize,
    style: Style,
) -> Result<Vec<String>, Unwritable> {
    let mut written = Vec::new();
    for value in items {
        written.extend(item(value, dash, style)?);
    }
    Ok(written)
}

/// The lines of the item `value` of a block list whose dashes stand at
/// `dash`: its text two deeper, a block's first line after the dash.
pub(super) fn item(value: &Value, dash: usize, style: Style) -> Result<Vec<String>, Unwritable> {
    let pad = " ".repeat(dash);
    let content = dash + 2;
    Ok(match value {
        Value::Scalar(scalar) => match self::scalar(scalar, Context::Block)? {
            Form::Inline(text) => vec![format!("{pad}- {text}")],
            Form::Literal(indicator, lines) => {
                let mut written = vec![format!("{pad}- {indicator}")];
                written.extend(indented(&lines, content));
                written
            }
        },
        Value::Mapping(entries) if entries.is_empty() => vec![format!("{pad}- {{}}")],
        Value::Sequence(items) if items.is_empty() => vec![format!("{pad}- []")],
        Value::Sequence(items) if words(items) => vec![format!("{pad}- {}", flow(value)?)],
        Value::Mapping(entries) => after_dash(&pad, mapping(entries, content, style)?, content),
        Value::Sequence(items) => after_dash(&pad, sequence(items, content, style)?, content),
    })
}

/// `lines`, whose text stands at `content`, with the first's after a dash
/// at `pad`.
fn after_dash(pad: &str, mut lines: Vec<String>, content: usize) -> Vec<String> {
    lines[0] = format!("{pad}- {}", &lines[0][content..]);
    lines
}

/// Whether `items` is a list of single words or names -- each a value with
/// no white space in it that a flow list holds as it reads -- which the
/// canonical form writes in flow style, `[a, b]` (decision 0282, S-FORM-1);
/// every other list is written as a block.
pub(super) fn words(items: &[Value]) -> bool {
    !items.is_empty()
        && items.iter().all(|item| match item {
            Value::Scalar(Scalar::Text(text)) => word(text),
            Value::Scalar(Scalar::Plain(text)) => word(text) && plain(text, Context::Flow),
            Value::Mapping(_) | Value::Sequence(_) => false,
        })
}

/// Whether `text` is a single word or name: something, and no white space.
pub(super) fn word(text: &str) -> bool {
    !text.is_empty() && !text.contains(char::is_whitespace)
}

/// `value` as a flow collection or a value inside one.
pub(super) fn flow(value: &Value) -> Result<String, Unwritable> {
    Ok(match value {
        Value::Scalar(scalar) => inline(scalar, Context::Flow)?,
        Value::Mapping(entries) => {
            let mut written = Vec::new();
            for (key, value) in entries {
                written.push(format!(
                    "{}: {}",
                    self::key(key, Context::Flow)?,
                    flow(value)?
                ));
            }
            format!("{{{}}}", written.join(", "))
        }
        Value::Sequence(items) => {
            let mut written = Vec::new();
            for value in items {
                written.push(flow(value)?);
            }
            format!("[{}]", written.join(", "))
        }
    })
}
