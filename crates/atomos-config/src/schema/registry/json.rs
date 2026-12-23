// SPDX-License-Identifier: Apache-2.0

//! JSON as the registry writes its schema: objects keep the order they
//! are built in, so that the schema reads in the order of the reader's
//! types, and every text is escaped as RFC 8259 §7 says.

use std::fmt;

/// A JSON value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Json {
    /// `true` or `false`.
    Boolean(bool),
    /// A whole number.
    Number(i128),
    /// A string.
    Text(String),
    /// An array.
    Array(Vec<Json>),
    /// An object, its members in the order given.
    Object(Vec<(String, Json)>),
}

impl Json {
    /// A string of `text`.
    pub(super) fn text(text: &str) -> Self {
        Self::Text(text.to_owned())
    }

    fn written(&self, formatter: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
        match self {
            Self::Boolean(value) => write!(formatter, "{value}"),
            Self::Number(value) => write!(formatter, "{value}"),
            Self::Text(text) => quoted(formatter, text),
            Self::Array(values) if values.is_empty() => formatter.write_str("[]"),
            Self::Object(members) if members.is_empty() => formatter.write_str("{}"),
            Self::Array(values) => {
                formatter.write_str("[\n")?;
                for (index, value) in values.iter().enumerate() {
                    indent(formatter, depth + 1)?;
                    value.written(formatter, depth + 1)?;
                    if index + 1 < values.len() {
                        formatter.write_str(",")?;
                    }
                    formatter.write_str("\n")?;
                }
                indent(formatter, depth)?;
                formatter.write_str("]")
            }
            Self::Object(members) => {
                formatter.write_str("{\n")?;
                for (index, (key, value)) in members.iter().enumerate() {
                    indent(formatter, depth + 1)?;
                    quoted(formatter, key)?;
                    formatter.write_str(": ")?;
                    value.written(formatter, depth + 1)?;
                    if index + 1 < members.len() {
                        formatter.write_str(",")?;
                    }
                    formatter.write_str("\n")?;
                }
                indent(formatter, depth)?;
                formatter.write_str("}")
            }
        }
    }
}

impl fmt::Display for Json {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.written(formatter, 0)
    }
}

fn indent(formatter: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
    for _ in 0..depth {
        formatter.write_str("  ")?;
    }
    Ok(())
}

/// `text` as a JSON string: the quotation mark, the reverse solidus and
/// every control character escaped (RFC 8259 §7).
fn quoted(formatter: &mut fmt::Formatter<'_>, text: &str) -> fmt::Result {
    formatter.write_str("\"")?;
    for character in text.chars() {
        match character {
            '"' => formatter.write_str("\\\"")?,
            '\\' => formatter.write_str("\\\\")?,
            '\n' => formatter.write_str("\\n")?,
            '\r' => formatter.write_str("\\r")?,
            '\t' => formatter.write_str("\\t")?,
            control if u32::from(control) < 0x20 => {
                write!(formatter, "\\u{:04x}", u32::from(control))?;
            }
            other => write!(formatter, "{other}")?,
        }
    }
    formatter.write_str("\"")
}

#[cfg(test)]
mod tests {
    use super::Json;

    #[test]
    fn a_text_escapes_the_quotation_mark_the_reverse_solidus_and_every_control_character() {
        let written = Json::text("a \"b\" \\ c\nd\re\tf\u{1}g").to_string();
        assert_eq!(written, "\"a \\\"b\\\" \\\\ c\\nd\\re\\tf\\u0001g\"");
    }

    #[test]
    fn objects_keep_their_order_and_nest_by_two_spaces() {
        let written = Json::Object(vec![
            ("z".to_owned(), Json::Boolean(false)),
            (
                "a".to_owned(),
                Json::Array(vec![Json::Number(-1), Json::Array(Vec::new())]),
            ),
            ("m".to_owned(), Json::Object(Vec::new())),
        ])
        .to_string();
        assert_eq!(
            written,
            "{\n  \"z\": false,\n  \"a\": [\n    -1,\n    []\n  ],\n  \"m\": {}\n}"
        );
    }
}
