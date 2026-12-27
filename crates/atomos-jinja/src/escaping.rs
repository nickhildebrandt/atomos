// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `utils` by Armin Ronacher, under the Apache License
// 2.0 (ATTRIBUTION.md); changed for atomos: markupsafe's five entities, as
// Jinja2 writes them.

//! How `{{ }}` writes a value: as it is, or escaped for HTML inside an
//! `{% autoescape %}` block -- markupsafe's five entities, as Jinja2 writes
//! them -- and text marked safe as it is, always.

use std::fmt::{self, Write as _};

use crate::bounds::{MAX_TEXT, too_long};
use crate::error::Error;
use crate::macros::ok;
use crate::output::Output;
use crate::value::{StringType, Value, ValueRepr};

/// Writes through to `out`, HTML-escaped as it passes: a value's text is
/// escaped as it is written rather than written whole first.
struct HtmlEscaping<'w, 'o>(&'w mut Output<'o>);

impl fmt::Write for HtmlEscaping<'_, '_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write!(self.0, "{}", HtmlEscape(s))
    }
}

/// Writes `value` as `{{ }}` prints it, escaped as `auto_escape` says: text
/// marked safe as it is, anything else for HTML where an `autoescape` block
/// asks for it.
#[inline]
pub(crate) fn write_escaped(
    out: &mut Output,
    auto_escape: AutoEscape,
    value: &Value,
) -> Result<(), Error> {
    // string strings bypass all of this
    if let ValueRepr::String(ref s, StringType::Safe) = value.0 {
        return out.write_str(s).map_err(|_| out.failure());
    }

    let written = match auto_escape {
        // Text is written as it is, without formatting it.
        AutoEscape::None => match value.as_str() {
            Some(text) => out.write_str(text),
            None => write!(out, "{value}"),
        },
        // Nothing but text can hold a character to escape, and text is
        // written as one piece; anything else is escaped as it is written.
        AutoEscape::Html => match value.as_str() {
            Some(text) => write!(out, "{}", HtmlEscape(text)),
            None => fmt::write(&mut HtmlEscaping(out), format_args!("{value}")),
        },
    };
    written.map_err(|_| out.failure())
}

/// How a value printed with `{{ }}` is escaped: not at all, but in an
/// `autoescape` block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AutoEscape {
    /// Not at all.
    None,
    /// For HTML and XML: `<`, `>`, `&`, `"` and `'` as entities, as Jinja2's
    /// escaping library writes them.
    Html,
}

/// The text it holds, HTML-escaped as it is written: `<`, `>`, `&`, `"`
/// and `'` as markupsafe's entities.
pub(crate) struct HtmlEscape<'a>(pub &'a str);

/// The entity a byte is escaped as, where it is one of markupsafe's five, as
/// Jinja2 escapes them.
fn entity(byte: u8) -> Option<&'static str> {
    match byte {
        b'<' => Some("&lt;"),
        b'>' => Some("&gt;"),
        b'&' => Some("&amp;"),
        b'"' => Some("&#34;"),
        b'\'' => Some("&#39;"),
        _ => None,
    }
}

impl fmt::Display for HtmlEscape<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Each character escaped is ASCII, so the text between two of them
        // starts and ends on a character's boundary and slices as a `str`.
        // Every byte is looked at, and as many may be written four or five
        // times over: paid for as a walk a character at a time.
        let text = self.0;
        crate::vm::fuel::walked(crate::vm::fuel::Walk::Read, text.len());
        let mut start = 0;
        for (i, byte) in text.bytes().enumerate() {
            let Some(escaped) = entity(byte) else {
                continue;
            };
            f.write_str(&text[start..i])?;
            f.write_str(escaped)?;
            start = i + 1;
        }
        f.write_str(&text[start..])
    }
}

/// How long `text` is once escaped, worked out without escaping it.
fn escaped_len(text: &str) -> usize {
    text.bytes()
        .map(|byte| entity(byte).map_or(1, str::len))
        .fold(0, usize::saturating_add)
}

/// Text joined as markupsafe's `Markup` joins it, each part its text and
/// whether that is safe: every part that is not is escaped, and the whole is
/// safe. Bounded before it is made.
pub(crate) fn markup_joined(parts: [(&str, bool); 2]) -> Result<Value, Error> {
    let length = parts
        .iter()
        .map(|&(text, safe)| if safe { text.len() } else { escaped_len(text) })
        .fold(0, usize::saturating_add);
    if length > MAX_TEXT {
        return Err(too_long());
    }
    let mut joined = String::with_capacity(length);
    for (text, safe) in parts {
        if safe {
            joined.push_str(text);
        } else {
            ok!(write!(joined, "{}", HtmlEscape(text)).map_err(Error::from));
        }
    }
    Ok(Value::from_safe_string(joined))
}

#[cfg(test)]
mod tests {
    use super::HtmlEscape;

    #[test]
    fn html_escaping_writes_markupsafes_entities_and_keeps_a_slash() {
        let input = "<>&\"'/";
        let output = HtmlEscape(input).to_string();
        // MarkupSafe's entities, and a slash left as it is.
        assert_eq!(output, "&lt;&gt;&amp;&#34;&#39;/");
    }
}
