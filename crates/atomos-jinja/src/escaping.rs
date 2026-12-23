// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `utils` by Armin Ronacher, under the Apache License
// 2.0 (ATTRIBUTION.md); changed for atomos: markupsafe's five entities, as
// Jinja2 writes them.

//! How `{{ }}` writes a value: as it is, or escaped for HTML inside an
//! `{% autoescape %}` block -- markupsafe's five entities, as Jinja2 writes
//! them -- and text marked safe as it is, always.

use std::fmt;

use crate::error::Error;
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

impl fmt::Display for HtmlEscape<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Each character escaped is ASCII, so the text between two of them
        // starts and ends on a character's boundary and slices as a `str`.
        let text = self.0;
        let mut start = 0;
        for (i, byte) in text.bytes().enumerate() {
            // MarkupSafe's five, as Jinja2 escapes them.
            let escaped = match byte {
                b'<' => "&lt;",
                b'>' => "&gt;",
                b'&' => "&amp;",
                b'"' => "&#34;",
                b'\'' => "&#39;",
                _ => continue,
            };
            f.write_str(&text[start..i])?;
            f.write_str(escaped)?;
            start = i + 1;
        }
        f.write_str(&text[start..])
    }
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
