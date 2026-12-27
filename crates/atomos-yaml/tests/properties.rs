// SPDX-License-Identifier: Apache-2.0

//! Properties of the reader over generated texts: a tree written as YAML,
//! in a block or in brackets, quoted as each text needs, reads back as the
//! tree; and any text at all is read or refused, never more, with events
//! that cover the bytes they say.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_json::Value;
use atomos_yaml::events::{self, Event, Style, holds};
use atomos_yaml::{Resolution, elsewhere, resolution};
use proptest::prelude::*;

/// A value a text holds.
#[derive(Debug, Clone)]
enum Tree {
    Null,
    Truth(bool),
    Whole(i64),
    Fraction(f64),
    Text(String),
    List(Vec<Tree>),
    Table(BTreeMap<String, Tree>),
}

impl Tree {
    /// The tree as JSON, as a reader of it into `atomos_json::Value` makes it.
    fn json(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Truth(truth) => Value::Bool(*truth),
            Self::Whole(whole) => Value::from(*whole),
            Self::Fraction(fraction) => Value::from(*fraction),
            Self::Text(text) => Value::String(text.clone()),
            Self::List(items) => Value::Array(items.iter().map(Self::json).collect()),
            Self::Table(entries) => Value::Object(
                entries
                    .iter()
                    .map(|(key, value)| (key.clone(), value.json()))
                    .collect(),
            ),
        }
    }
}

/// A text: a word YAML may write plain, any characters at all, or lines.
fn text() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-zA-Z][a-zA-Z0-9 ._/-]{0,10}[a-zA-Z0-9]?",
        prop::collection::vec(any::<char>(), 0..12).prop_map(String::from_iter),
        "[a-z#: \t]{0,6}(\n[ a-z#:]{0,6}){1,3}\n{0,3}",
        Just(String::new()),
        prop_oneof![
            Just("~"),
            Just("null"),
            Just("true"),
            Just("7"),
            Just("1.5"),
            Just("yes")
        ]
        .prop_map(str::to_owned),
    ]
}

/// A tree of tables, lists and scalars.
fn tree() -> impl Strategy<Value = Tree> {
    let leaf = prop_oneof![
        Just(Tree::Null),
        any::<bool>().prop_map(Tree::Truth),
        any::<i64>().prop_map(Tree::Whole),
        any::<f64>()
            .prop_filter("a finite number", |number| number.is_finite())
            .prop_map(Tree::Fraction),
        text().prop_map(Tree::Text),
    ];
    leaf.prop_recursive(4, 48, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Tree::List),
            prop::collection::btree_map(text(), inner, 0..6).prop_map(Tree::Table),
        ]
    })
}

/// A test's own writer of YAML, taking each choice a text leaves open --
/// quoting, the spelling of a null, a block or brackets -- from a list of
/// choices proptest draws.
struct Writer {
    choices: Vec<u8>,
    next: usize,
    out: String,
}

impl Writer {
    /// The next choice, one of `among`.
    fn pick(&mut self, among: u8) -> u8 {
        let choice = self.choices[self.next % self.choices.len()];
        self.next += 1;
        choice % among
    }

    /// A tree's text, every collection in it in a block or in brackets as
    /// `flow` says.
    fn document(tree: &Tree, choices: Vec<u8>, flow: bool) -> String {
        let mut writer = Self {
            choices,
            next: 0,
            out: String::new(),
        };
        if writer.pick(2) == 0 {
            writer.out.push_str("# a document\n");
        }
        match tree {
            Tree::Table(entries) if !entries.is_empty() && !flow => writer.table(entries, 0, false),
            Tree::List(items) if !items.is_empty() && !flow => writer.list(items, 0, false),
            Tree::Text(text) if !flow && literal_able(text) => {
                let literal = writer.literal(text, 0);
                writer.out.push_str(&literal);
            }
            Tree::Null if writer.pick(2) == 0 => {}
            _ => {
                let written = writer.flow(tree, false);
                writer.out.push_str(&written);
                writer.out.push('\n');
            }
        }
        writer.out
    }

    /// A scalar's text, plain where YAML reads it back as that text -- and
    /// no other reader of YAML types it, which a value of any kind refuses
    /// (Q-525) -- else in single or double quotes.
    fn scalar(&mut self, text: &str) -> String {
        let plain = text
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic())
            && !text.ends_with(' ')
            && text
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || " ._/-".contains(character))
            && resolution(text) == Resolution::Text
            && elsewhere(text).is_none();
        let single = text
            .chars()
            .all(|character| holds(character) && character != '\n');
        match self.pick(3) {
            0 if plain => text.to_owned(),
            1 if single => format!("'{}'", text.replace('\'', "''")),
            _ => self.double_quoted(text),
        }
    }

    /// `text` in double quotes, escaped where it must be and now and then
    /// where it need not be.
    fn double_quoted(&mut self, text: &str) -> String {
        let mut quoted = String::from("\"");
        for character in text.chars() {
            match character {
                '\\' => quoted.push_str("\\\\"),
                '"' => quoted.push_str("\\\""),
                '\n' => quoted.push_str("\\n"),
                '\t' if self.pick(2) == 0 => quoted.push_str("\\t"),
                character if !holds(character) => {
                    write!(quoted, "\\u{:04x}", u32::from(character))
                        .expect("a string takes any text");
                }
                character if u32::from(character) > 0xFFFF && self.pick(2) == 0 => {
                    let mut halves = [0; 2];
                    for half in character.encode_utf16(&mut halves) {
                        write!(quoted, "\\u{half:04X}").expect("a string takes any text");
                    }
                }
                character if self.pick(8) == 0 => {
                    write!(quoted, "\\U{:08x}", u32::from(character))
                        .expect("a string takes any text");
                }
                character => quoted.push(character),
            }
        }
        quoted.push('"');
        quoted
    }

    /// A value in brackets, or a scalar, on one line; a null written as
    /// nothing where `nothing` allows it.
    fn flow(&mut self, tree: &Tree, nothing: bool) -> String {
        match tree {
            Tree::Null => match self.pick(3) {
                0 if nothing => String::new(),
                1 => "null".to_owned(),
                _ => "~".to_owned(),
            },
            Tree::Truth(truth) => truth.to_string(),
            Tree::Whole(whole) => whole.to_string(),
            Tree::Fraction(fraction) => format!("{fraction:?}"),
            Tree::Text(text) => self.scalar(text),
            Tree::List(items) => {
                let items: Vec<String> = items.iter().map(|item| self.flow(item, false)).collect();
                format!("[{}]", items.join(", "))
            }
            Tree::Table(entries) => {
                let mut written = Vec::new();
                for (key, value) in entries {
                    let key = self.scalar(key);
                    // A quoted key may have its `:` right after it, as JSON
                    // writes one.
                    let colon = if key.ends_with('"') && self.pick(2) == 0 {
                        ":"
                    } else {
                        ": "
                    };
                    let value = self.flow(value, true);
                    written.push(format!("{key}{colon}{value}"));
                }
                format!("{{{}}}", written.join(", "))
            }
        }
    }

    /// A literal block scalar after a key or a dash in a block `parent`
    /// deep: its header and its lines.
    fn literal(&mut self, text: &str, parent: usize) -> String {
        let breaks = text.len() - text.trim_end_matches('\n').len();
        // A block that clips keeps its last break only after a line of text.
        let chomping = match breaks {
            0 => "-",
            1 if breaks < text.len() => "",
            _ => "+",
        };
        let first = text.split('\n').next().unwrap_or_default();
        let detected = !first.is_empty() && !first.starts_with(' ') && self.pick(2) == 0;
        let indicator = if detected { "" } else { "2" };
        let pad = " ".repeat(parent + 2);
        let mut written = format!("|{indicator}{chomping}\n");
        let body = text.strip_suffix('\n').unwrap_or(text);
        for line in body.split('\n') {
            if !line.is_empty() {
                written.push_str(&pad);
                written.push_str(line);
            }
            written.push('\n');
        }
        written
    }

    /// A table in a block, its keys `indentation` deep; its first key on
    /// the line already begun where `inline`.
    fn table(&mut self, entries: &BTreeMap<String, Tree>, indentation: usize, inline: bool) {
        for (index, (key, value)) in entries.iter().enumerate() {
            if index > 0 || !inline {
                self.out.push_str(&" ".repeat(indentation));
            }
            let key = self.scalar(key);
            self.out.push_str(&key);
            self.out.push(':');
            self.after_indicator(value, indentation, true);
        }
    }

    /// A list in a block, its dashes `indentation` deep; its first dash on
    /// the line already begun where `inline`.
    fn list(&mut self, items: &[Tree], indentation: usize, inline: bool) {
        for (index, item) in items.iter().enumerate() {
            if index > 0 || !inline {
                self.out.push_str(&" ".repeat(indentation));
            }
            self.out.push('-');
            self.after_indicator(item, indentation, false);
        }
    }

    /// A value after a key's `:` or a dash, in a block `indentation` deep.
    fn after_indicator(&mut self, tree: &Tree, indentation: usize, keyed: bool) {
        match tree {
            Tree::Table(entries) if !entries.is_empty() && self.pick(3) != 0 => {
                if !keyed && self.pick(2) == 0 {
                    self.out.push(' ');
                    self.table(entries, indentation + 2, true);
                } else {
                    self.out.push('\n');
                    self.table(entries, indentation + 2, false);
                }
            }
            Tree::List(items) if !items.is_empty() && self.pick(3) != 0 => match self.pick(3) {
                0 if keyed => {
                    self.out.push('\n');
                    self.list(items, indentation, false);
                }
                1 if !keyed => {
                    self.out.push(' ');
                    self.list(items, indentation + 2, true);
                }
                _ => {
                    self.out.push('\n');
                    self.list(items, indentation + 2, false);
                }
            },
            Tree::Text(text) if literal_able(text) && self.pick(2) == 0 => {
                self.out.push(' ');
                let literal = self.literal(text, indentation);
                self.out.push_str(&literal);
            }
            Tree::Null if self.pick(2) == 0 => self.out.push('\n'),
            _ => {
                let written = self.flow(tree, false);
                self.out.push(' ');
                self.out.push_str(&written);
                if self.pick(4) == 0 {
                    self.out.push_str(" # a comment");
                }
                self.out.push('\n');
            }
        }
    }
}

/// Whether a literal block holds `text` as it is: lines of characters a
/// text holds, at least two of them.
fn literal_able(text: &str) -> bool {
    text.contains('\n') && text.chars().all(holds)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_tree_written_in_a_block_reads_back_as_the_tree(
        tree in tree(),
        choices in prop::collection::vec(any::<u8>(), 1..64),
    ) {
        let text = Writer::document(&tree, choices, false);
        let read = atomos_yaml::read::<Value>(&text)
            .map_err(|error| format!("{}\n{text}", atomos_error::said(&error)));
        prop_assert_eq!(read, Ok(tree.json()), "{}", text);
    }

    #[test]
    fn a_tree_written_in_brackets_reads_back_as_the_tree(
        tree in tree(),
        choices in prop::collection::vec(any::<u8>(), 1..64),
    ) {
        let text = Writer::document(&tree, choices, true);
        let read = atomos_yaml::read::<Value>(&text)
            .map_err(|error| format!("{}\n{text}", atomos_error::said(&error)));
        prop_assert_eq!(read, Ok(tree.json()), "{}", text);
    }

    #[test]
    fn any_text_is_read_or_refused_and_its_prefix_agrees(text in any::<String>()) {
        agrees(&text)?;
    }

    #[test]
    fn any_text_of_yaml_s_characters_is_read_or_refused_and_its_prefix_agrees(
        text in "[-:#'\"\\\\\\[\\]{}|>&*!%@`,?~ \n\ta0-9.+e\u{e9}\u{feff}]{0,48}",
    ) {
        agrees(&text)?;
    }
}

/// That `text` is read or refused as its prefix says, by the events and
/// by the typed reader alike, and that each event covers bytes of the text
/// that say what it holds.
fn agrees(text: &str) -> Result<(), TestCaseError> {
    let read = events::read(text);
    let prefix = events::prefix(text);
    let typed = atomos_yaml::read::<Value>(text);
    match &read {
        Ok(events) => {
            prop_assert_eq!(&prefix.events, events);
            prop_assert_eq!(&prefix.stopped, &None);
        }
        Err(error) => {
            prop_assert_eq!(prefix.stopped.as_ref(), Some(error));
            prop_assert_eq!(typed.as_ref().err(), Some(error));
            prop_assert!(error.location().is_known());
            prop_assert!(error.location().offset() <= text.len());
        }
    }
    let mut last = 0;
    for (event, span) in &prefix.events {
        prop_assert!(
            span.start <= span.end && span.end <= text.len(),
            "{:?}",
            span
        );
        prop_assert!(text.is_char_boundary(span.start) && text.is_char_boundary(span.end));
        let written = &text[span.range()];
        match event {
            Event::Scalar {
                text: held,
                style: Style::Plain,
            } => {
                prop_assert_eq!(written, held.as_ref());
            }
            Event::Scalar {
                style: Style::SingleQuoted,
                ..
            } => {
                prop_assert!(written.starts_with('\'') && written.ends_with('\''));
            }
            Event::Scalar {
                style: Style::DoubleQuoted,
                ..
            } => {
                prop_assert!(written.starts_with('"') && written.ends_with('"'));
            }
            Event::Scalar {
                style: Style::Literal,
                ..
            } => {
                prop_assert!(written.starts_with('|'));
            }
            Event::Comment(comment) => {
                prop_assert_eq!(written, format!("#{comment}"));
            }
            Event::SequenceStart(_) | Event::MappingStart(_) => {
                prop_assert!(span.start >= last, "a start before an earlier start");
                last = span.start;
            }
            Event::SequenceEnd | Event::MappingEnd => {}
        }
    }
    Ok(())
}
