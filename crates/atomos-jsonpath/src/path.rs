// SPDX-License-Identifier: Apache-2.0

//! A node's Normalized Path (RFC 9535, section 2.7): the one query of
//! names and non-negative indexes, in brackets, that selects that node
//! alone.

use std::fmt::{self, Write as _};

/// A step of a Normalized Path: a member's name or an element's index.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Element {
    /// An object's member, by its name.
    Name(String),
    /// An array's element, by its index from 0.
    Index(usize),
}

/// Where a node is in the value it was selected from, as RFC 9535's
/// Normalized Path says it (section 2.7): `$`, then each member's name in
/// single quotes and each element's index, in brackets, such as
/// `$['a'][0]['b\'c']`.
///
/// Its `Display` is that text, each character of a name written in the one
/// way the RFC allows: `\b`, `\t`, `\n`, `\f`, `\r`, `\'` and `\\` for
/// those characters, `\u00XX` in lower-case hexadecimal for every other
/// control character below U+0020, every other character as itself. Read
/// back as a query ([`Query::read`](crate::Query::read)), the text selects
/// the node it was made for, and nothing else.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NormalizedPath {
    /// Its steps from the root.
    elements: Vec<Element>,
}

impl NormalizedPath {
    /// The path of these steps from the root.
    pub(crate) fn new(elements: Vec<Element>) -> Self {
        Self { elements }
    }

    /// The root's path, `$`: where a reader that walks a value itself
    /// begins, naming each node it refuses by its Normalized Path.
    #[must_use]
    pub fn root() -> Self {
        Self::new(Vec::new())
    }

    /// The path of this node's member `name`.
    #[must_use]
    pub fn member(&self, name: &str) -> Self {
        let mut elements = self.elements.clone();
        elements.push(Element::Name(name.to_owned()));
        Self::new(elements)
    }

    /// The path of this node's element at `index`, from 0.
    #[must_use]
    pub fn element(&self, index: usize) -> Self {
        let mut elements = self.elements.clone();
        elements.push(Element::Index(index));
        Self::new(elements)
    }
}

impl fmt::Display for NormalizedPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_char('$')?;
        for element in &self.elements {
            match element {
                Element::Index(index) => write!(formatter, "[{index}]")?,
                Element::Name(name) => {
                    formatter.write_str("['")?;
                    for character in name.chars() {
                        written(formatter, character)?;
                    }
                    formatter.write_str("']")?;
                }
            }
        }
        Ok(())
    }
}

/// `character` of a name, written as RFC 9535's `normal-single-quoted`
/// writes it.
fn written(formatter: &mut fmt::Formatter<'_>, character: char) -> Result<(), fmt::Error> {
    match character {
        '\u{8}' => formatter.write_str("\\b"),
        '\t' => formatter.write_str("\\t"),
        '\n' => formatter.write_str("\\n"),
        '\u{C}' => formatter.write_str("\\f"),
        '\r' => formatter.write_str("\\r"),
        '\'' => formatter.write_str("\\'"),
        '\\' => formatter.write_str("\\\\"),
        '\0'..='\u{1F}' => write!(formatter, "\\u{:04x}", u32::from(character)),
        _ => formatter.write_char(character),
    }
}

#[cfg(test)]
mod tests {
    use super::{Element, NormalizedPath};

    /// Specification example, RFC 9535 section 2.7 and its Table 18: the
    /// root alone, an index, and names written with each escape the
    /// grammar `normal-escapable` has, a control character without a short
    /// escape in lower-case hexadecimal, and every other character as
    /// itself.
    #[test]
    fn a_normalized_path_writes_each_character_the_one_way_the_rfc_allows() {
        assert_eq!(NormalizedPath::new(Vec::new()).to_string(), "$");
        let path = NormalizedPath::new(vec![
            Element::Name("a".to_owned()),
            Element::Index(0),
            Element::Name("b'c\\\u{8}\t\n\u{C}\r\u{B}\u{1F}\u{7F}\"\u{2028}".to_owned()),
        ]);
        assert_eq!(
            path.to_string(),
            "$['a'][0]['b\\'c\\\\\\b\\t\\n\\f\\r\\u000b\\u001f\u{7F}\"\u{2028}']"
        );
    }

    /// Verifies: REQ-APPOBS-6. Technique: partition. Oracle: specification.
    /// RFC 9535 section 2.7: a path built step by step from the root is the
    /// path of those steps, and building on one leaves it as it was.
    #[test]
    fn a_path_built_from_the_root_step_by_step_is_the_path_of_its_steps() {
        let root = NormalizedPath::root();
        let panels = root.member("panels");
        let second = panels.element(1);
        assert_eq!(root.to_string(), "$");
        assert_eq!(panels.to_string(), "$['panels']");
        assert_eq!(second.member("type").to_string(), "$['panels'][1]['type']");
        assert_eq!(
            second,
            NormalizedPath::new(vec![Element::Name("panels".to_owned()), Element::Index(1)])
        );
    }
}
