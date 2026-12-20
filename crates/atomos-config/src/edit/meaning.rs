// SPDX-License-Identifier: Apache-2.0

//! What a document means, as the editor holds a change to it: every value
//! with how it reads, and nothing of how it is written. Two documents that
//! mean the same are read the same by the configuration's reader.
//!
//! A plain scalar that reads as other than text -- a null, a boolean, a
//! number -- keeps that apart from the same characters quoted, and so do
//! YAML 1.1's booleans, which the configuration's reader takes for text by
//! YAML 1.2's rules ([`crate::project::yaml_1_2`]) and a field of a yes or
//! no refuses. Whatever begins as a number does, a day among them: wider
//! than the core schema on purpose, so that text is never written where a
//! reader could take it for another type.
//!
//! What the editor holds a document to mean is held in turn to how the
//! configuration's reader itself reads it ([`agreed`]): every value the
//! editor takes for text is that text to `serde-saphyr`, and every mapping
//! and list has the same entries and items, so that a gap between the
//! editor's model and the reader refuses an edit rather than writing it.

use std::fmt;

use granit_parser::ScalarStyle;

use super::layout::{self, Layout, Node, Shape};
use super::{Error, Scalar, Value};

/// What a node means: how it reads, and its entries or items, each with
/// its key -- an item's is empty -- in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Meaning {
    /// How it reads.
    pub(super) reads: Reads,
    /// Its entries or items, in order; none for a single value.
    pub(super) children: Vec<(String, Meaning)>,
}

/// How a node reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Reads {
    /// Text: a quoted or block scalar, or a plain one that reads as text.
    Text(String),
    /// A plain scalar that reads as other than text, as written.
    Plain(String),
    /// A mapping.
    Mapping,
    /// A list.
    Sequence,
}

impl Meaning {
    /// A single value that reads as `reads`.
    fn scalar(reads: Reads) -> Self {
        Self {
            reads,
            children: Vec::new(),
        }
    }

    /// An empty mapping.
    pub(super) fn mapping() -> Self {
        Self::scalar(Reads::Mapping)
    }

    /// An empty list.
    pub(super) fn sequence() -> Self {
        Self::scalar(Reads::Sequence)
    }
}

/// What `layout` means: an empty mapping for a document of nothing but
/// comments, as the reader takes one.
pub(super) fn of(layout: &Layout) -> Meaning {
    layout.root.as_ref().map_or_else(Meaning::mapping, node)
}

/// What `node` means.
pub(super) fn node(node: &Node) -> Meaning {
    match &node.shape {
        Shape::Scalar {
            text,
            style: ScalarStyle::Plain,
        } => plain(text),
        Shape::Scalar { text, .. } => Meaning::scalar(Reads::Text(text.clone())),
        Shape::Mapping { entries, .. } => Meaning {
            reads: Reads::Mapping,
            children: entries
                .iter()
                .map(|entry| {
                    (
                        entry.key.text().unwrap_or_default().to_owned(),
                        self::node(&entry.value),
                    )
                })
                .collect(),
        },
        Shape::Sequence { items, .. } => Meaning {
            reads: Reads::Sequence,
            children: items
                .iter()
                .map(|item| (String::new(), self::node(&item.node)))
                .collect(),
        },
    }
}

/// What `value` means, written.
pub(super) fn value(value: &Value) -> Meaning {
    match value {
        Value::Scalar(Scalar::Text(text)) => Meaning::scalar(Reads::Text(text.clone())),
        Value::Scalar(Scalar::Plain(text)) => plain(text),
        Value::Mapping(entries) => Meaning {
            reads: Reads::Mapping,
            children: entries
                .iter()
                .map(|(key, value)| (key.clone(), self::value(value)))
                .collect(),
        },
        Value::Sequence(items) => Meaning {
            reads: Reads::Sequence,
            children: items
                .iter()
                .map(|item| (String::new(), self::value(item)))
                .collect(),
        },
    }
}

/// What the plain scalar `text` means.
pub(super) fn plain(text: &str) -> Meaning {
    Meaning::scalar(if reads_as_text(text) {
        Reads::Text(text.to_owned())
    } else {
        Reads::Plain(text.to_owned())
    })
}

/// Whether the plain scalar `text` reads as a null: nothing, `~`, or `null`
/// in any case -- `serde-saphyr`'s own test (`scalar_is_nullish`).
pub(super) fn is_null(text: &str) -> bool {
    text.is_empty() || text == "~" || text.eq_ignore_ascii_case("null")
}

/// The plain scalars a YAML reader may read as other than text that no
/// number begins as, each in any case: the booleans of YAML 1.2 and 1.1 --
/// the configuration's reader, by 1.2's rules, takes 1.1's for text, and
/// the editor writes none of them unquoted as text all the same -- and the
/// floats it reads without their point.
const UNQUOTED_WORDS: [&str; 12] = [
    "true", "false", "yes", "no", "on", "off", "y", "n", "nan", "inf", "+inf", "-inf",
];

/// Whether the plain scalar `text` reads as text: not a null, not one of
/// [`UNQUOTED_WORDS`] in any case, not YAML 1.1's merge key or value key
/// (`<<`, `=`), and not beginning as a number does -- a digit, a sign, a
/// point or an underscore before a digit once underscores are passed over,
/// `.inf` or `.nan`. Wider than `serde-saphyr`'s own set of ambiguous
/// scalars (`ser/quoting.rs`, `is_ambiguous` for YAML 1.1): whatever it may
/// read as another type is never taken for text here.
pub(super) fn reads_as_text(text: &str) -> bool {
    if is_null(text)
        || matches!(text, "<<" | "=")
        || UNQUOTED_WORDS
            .iter()
            .any(|word| text.eq_ignore_ascii_case(word))
    {
        return false;
    }
    let begins_as_number = text.starts_with(|character: char| {
        character.is_ascii_digit() || matches!(character, '+' | '-' | '.' | '_')
    });
    if !begins_as_number {
        return true;
    }
    let lower = text.replace('_', "").to_ascii_lowercase();
    let unsigned = lower.trim_start_matches(['+', '-']);
    let numeric = unsigned.starts_with(|character: char| character.is_ascii_digit())
        || unsigned.starts_with(".inf")
        || unsigned.starts_with(".nan")
        || unsigned
            .strip_prefix('.')
            .is_some_and(|rest| rest.starts_with(|character: char| character.is_ascii_digit()));
    !numeric
}

/// A document as the configuration's reader, `serde-saphyr`, reads it: each
/// value as text, or as another type -- a null, a boolean, a number --
/// whichever that is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Reading {
    /// Text.
    Text(String),
    /// A null, a boolean or a number.
    Other,
    /// A mapping, its entries in order.
    Mapping(Vec<(String, Reading)>),
    /// A list.
    Sequence(Vec<Reading>),
}

impl<'de> serde::Deserialize<'de> for Reading {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Reader)
    }
}

/// The visitor a [`Reading`] is read with.
struct Reader;

impl<'de> serde::de::Visitor<'de> for Reader {
    type Value = Reading;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any YAML value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Reading, E> {
        Ok(Reading::Other)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Reading, E> {
        Ok(Reading::Other)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Reading, E> {
        Ok(Reading::Other)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Reading, E> {
        Ok(Reading::Other)
    }

    fn visit_str<E>(self, text: &str) -> Result<Reading, E> {
        Ok(Reading::Text(text.to_owned()))
    }

    fn visit_unit<E>(self) -> Result<Reading, E> {
        Ok(Reading::Other)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut items: A) -> Result<Reading, A::Error> {
        let mut read = Vec::new();
        while let Some(item) = items.next_element()? {
            read.push(item);
        }
        Ok(Reading::Sequence(read))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut entries: A) -> Result<Reading, A::Error> {
        let mut read = Vec::new();
        while let Some(entry) = entries.next_entry::<String, Reading>()? {
            read.push(entry);
        }
        Ok(Reading::Mapping(read))
    }
}

/// Refused where `layout`, the layout of `text`, does not mean to the
/// editor what `serde-saphyr`, with the configuration's own rules
/// ([`crate::project::yaml_1_2`]), reads `text` as: a document it does not read,
/// or a value the editor takes for text that it reads otherwise.
///
/// # Errors
///
/// [`Error::Unread`], or [`Error::Unsupported`] at the value read otherwise.
pub(super) fn agreed(text: &str, layout: &Layout) -> Result<(), Error> {
    let Some(root) = &layout.root else {
        return Ok(());
    };
    let reading: Reading = serde_saphyr::from_str_with_options(text, crate::project::yaml_1_2())
        .map_err(|error| Error::Unread {
            why: atomos_journal::said(&error),
        })?;
    misread(root, &reading).map_or(Ok(()), |at| {
        Err(Error::Unsupported {
            line: layout::line(text, at),
            what: "a value the configuration's reader reads as another type than the editor",
        })
    })
}

/// Where under `node` the reader's `reading` differs from what the editor
/// takes it to mean: a scalar the editor takes for text read otherwise, a
/// key read as another, or a collection of other entries or items.
fn misread(node: &Node, reading: &Reading) -> Option<usize> {
    match (&node.shape, reading) {
        (Shape::Scalar { .. }, Reading::Text(_) | Reading::Other) => {
            match (self::node(node).reads, reading) {
                (Reads::Text(text), Reading::Text(read)) if text == *read => None,
                (Reads::Plain(_), _) => None,
                _ => Some(node.start),
            }
        }
        (Shape::Mapping { entries, .. }, Reading::Mapping(read)) if entries.len() == read.len() => {
            entries.iter().zip(read).find_map(|(entry, (key, value))| {
                if entry.key.text() == Some(key.as_str()) {
                    misread(&entry.value, value)
                } else {
                    Some(entry.key.start)
                }
            })
        }
        (Shape::Sequence { items, .. }, Reading::Sequence(read)) if items.len() == read.len() => {
            items
                .iter()
                .zip(read)
                .find_map(|(item, value)| misread(&item.node, value))
        }
        _ => Some(node.start),
    }
}

/// The meaning at `indices` under `meaning`: each an entry's or an item's
/// position, read from the layout this meaning mirrors.
pub(super) fn at<'m>(meaning: &'m mut Meaning, indices: &[usize]) -> &'m mut Meaning {
    let mut here = meaning;
    for index in indices {
        here = &mut here.children[*index].1;
    }
    here
}

#[cfg(test)]
mod tests {
    use super::{Meaning, Reading, Reads, UNQUOTED_WORDS, at, plain, reads_as_text, value};
    use crate::edit::Value;

    #[test]
    fn text_is_told_from_whatever_a_reader_could_take_for_another_type() {
        for text in [
            "office",
            "ssh-ed25519 AAAA",
            "SHA256:x",
            "-x",
            "+",
            ".",
            ".x",
            "_x",
            "infinite",
            "nulls",
            "<<<",
        ] {
            assert!(reads_as_text(text), "{text}");
        }
        for text in [
            "",
            "~",
            "null",
            "NULL",
            "nULL",
            "NuLl",
            "true",
            "False",
            "yes",
            "No",
            "ON",
            "off",
            "y",
            "N",
            "nan",
            "NaN",
            "inf",
            "-Inf",
            "+INF",
            "<<",
            "=",
            "0",
            "-1",
            "+2.5",
            ".5",
            "-.5",
            ".inf",
            "-.Inf",
            ".NaN",
            "0x1f",
            "0o17",
            "0b101",
            "1e3",
            "2026-12-12",
            "2026-12-12T10:00:00Z",
            "1:20",
            "1_000",
            "_1",
            "+_1",
        ] {
            assert!(!reads_as_text(text), "{text}");
        }
        assert_eq!(plain("1").reads, Reads::Plain("1".to_owned()));
        assert_eq!(plain("a").reads, Reads::Text("a".to_owned()));
    }

    /// Every spelling of `word` in upper and lower case.
    fn spellings(word: &str) -> Vec<String> {
        let letters: Vec<char> = word.chars().collect();
        (0..1_u32 << letters.len())
            .map(|mask| {
                letters
                    .iter()
                    .enumerate()
                    .map(|(at, letter)| {
                        if mask & (1 << at) == 0 {
                            letter.to_ascii_lowercase()
                        } else {
                            letter.to_ascii_uppercase()
                        }
                    })
                    .collect()
            })
            .collect()
    }

    /// A value read as text, or as nothing, into a field of that type.
    #[derive(Debug, serde::Deserialize)]
    struct Field {
        /// The value.
        a: Option<String>,
    }

    #[test]
    fn whatever_the_editor_takes_for_text_the_configuration_s_reader_reads_as_that_text() {
        let mut candidates: Vec<String> = ["null", "~", ".inf", ".nan", "<<", "="]
            .iter()
            .chain(UNQUOTED_WORDS.iter())
            .flat_map(|word| spellings(word))
            .collect();
        for word in UNQUOTED_WORDS {
            candidates.extend(["+", "-", "."].map(|sign| format!("{sign}{word}")));
        }
        candidates.extend(
            [
                "0",
                "-1",
                "+1",
                "1.5",
                "1e3",
                "0x1F",
                "0o17",
                "0b101",
                "1_000",
                "_1",
                "1:20",
                "2026-12-12",
                "2026-12-12 10:00:00",
                "2026-12-12T10:00:00Z",
                "-",
                "+",
                ".",
                "_",
                "x",
                "-x",
                "+x",
                ".x",
                "_x",
                "x_1",
                "nullx",
                "yesno",
                "infinite",
                "nano",
                "1x",
                "y1",
                "on-off",
                "=x",
                "<<x",
                "~x",
                "ssh-ed25519 AAAA",
            ]
            .map(str::to_owned),
        );
        for text in &candidates {
            // Every value the editor writes plain reads as its text, to the
            // reader of any value and into a field of text alike.
            let scalar = crate::edit::Scalar::Text(text.clone());
            let written = crate::edit::render::inline(&scalar, crate::edit::render::Context::Block);
            if written.as_deref() == Ok(text.as_str()) {
                assert!(reads_as_text(text), "{text}");
                let document = format!("a: {text}\n");
                let read: Reading = serde_saphyr::from_str(&document).expect("read");
                assert_eq!(
                    read,
                    Reading::Mapping(vec![("a".to_owned(), Reading::Text(text.clone()))]),
                    "{text}"
                );
                let typed: Field = serde_saphyr::from_str(&document).expect("read");
                assert_eq!(typed.a.as_deref(), Some(text.as_str()));
            }
            // Every key the editor writes plain reads as its characters.
            let written = crate::edit::render::key(text, crate::edit::render::Context::Block);
            if written.as_deref() == Ok(text.as_str()) {
                let keyed: Reading = serde_saphyr::from_str(&format!("{text}: 1\n")).expect("read");
                assert_eq!(
                    keyed,
                    Reading::Mapping(vec![(text.clone(), Reading::Other)]),
                    "{text}"
                );
            }
        }
    }

    #[test]
    fn the_reader_s_reading_is_kept_whole() {
        // An integer past 64 bits is read as a float, never as one of 128
        // (`deserialize_any` asks for no other): it reads as another type
        // than text all the same. What the visitor expects, as a type error
        // says it.
        struct Expected;
        impl std::fmt::Display for Expected {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                serde::de::Visitor::expecting(&super::Reader, formatter)
            }
        }
        let read: Reading = serde_saphyr::from_str(
            "a: [1, -1, 1.5, true, ~, x, 340282366920938463463374607431768211455, \
             -170141183460469231731687303715884105728]\nb: {c: d}\n",
        )
        .expect("read");
        let Reading::Mapping(entries) = read else {
            panic!("a mapping");
        };
        assert_eq!(
            entries[0].1,
            Reading::Sequence(vec![
                Reading::Other,
                Reading::Other,
                Reading::Other,
                Reading::Other,
                Reading::Other,
                Reading::Text("x".to_owned()),
                Reading::Other,
                Reading::Other,
            ])
        );
        assert_eq!(
            entries[1].1,
            Reading::Mapping(vec![("c".to_owned(), Reading::Text("d".to_owned()))])
        );
        assert_eq!(Expected.to_string(), "any YAML value");
    }

    #[test]
    fn a_reading_other_than_the_editor_s_is_found_where_it_differs() {
        let layout = crate::edit::layout::read("a: x\nb: [y]\n").expect("read");
        let root = layout.root.as_ref().expect("a root");
        let text = |text: &str| Reading::Text(text.to_owned());
        let agreeing = Reading::Mapping(vec![
            ("a".to_owned(), text("x")),
            ("b".to_owned(), Reading::Sequence(vec![text("y")])),
        ]);
        assert_eq!(super::misread(root, &agreeing), None);
        for (reading, at) in [
            // Text read as another type.
            (
                Reading::Mapping(vec![
                    ("a".to_owned(), Reading::Other),
                    ("b".to_owned(), Reading::Sequence(vec![text("y")])),
                ]),
                3,
            ),
            // Another key.
            (
                Reading::Mapping(vec![
                    ("z".to_owned(), text("x")),
                    ("b".to_owned(), Reading::Sequence(vec![text("y")])),
                ]),
                0,
            ),
            // Another number of items, or of entries.
            (
                Reading::Mapping(vec![
                    ("a".to_owned(), text("x")),
                    ("b".to_owned(), Reading::Sequence(Vec::new())),
                ]),
                8,
            ),
            (Reading::Mapping(Vec::new()), 0),
            // Another shape.
            (text("x"), 0),
        ] {
            assert_eq!(super::misread(root, &reading), Some(at), "{reading:?}");
        }
        // A layout the reader's reading of the text does not agree with.
        let error = super::agreed("a: 1\nb: [y]\n", &layout).expect_err("disagrees");
        assert_eq!(
            error.to_string(),
            "line 1: a value the configuration's reader reads as another type than the editor, \
             which the editor does not edit"
        );
        // A text the reader refuses: a float it reads only into a field of
        // one.
        let unread = crate::edit::read("a: .inf\n").expect_err("unread");
        assert!(
            unread
                .to_string()
                .starts_with("the configuration's reader does not read it: "),
            "{}",
            atomos_journal::said(&unread)
        );
        assert!(
            super::agreed(
                "# nothing\n",
                &crate::edit::layout::read("# nothing\n").expect("read")
            )
            .is_ok()
        );
    }

    #[test]
    fn a_value_means_what_it_will_read_as() {
        let written = Value::Sequence(vec![
            Value::mapping(vec![("a", Value::plain("1")), ("b", Value::text("1"))]),
            Value::plain("x"),
        ]);
        let mut meaning = value(&written);
        assert_eq!(meaning.reads, Reads::Sequence);
        assert_eq!(meaning.children[1].1.reads, Reads::Text("x".to_owned()));
        let inner = &meaning.children[0].1;
        assert_eq!(inner.reads, Reads::Mapping);
        assert_eq!(inner.children[0].0, "a");
        assert_eq!(inner.children[0].1.reads, Reads::Plain("1".to_owned()));
        assert_eq!(inner.children[1].1.reads, Reads::Text("1".to_owned()));
        at(&mut meaning, &[0, 1]).reads = Reads::Text("2".to_owned());
        assert_eq!(
            at(&mut meaning, &[0]).children[1].1.reads,
            Reads::Text("2".to_owned())
        );
        assert_eq!(Meaning::mapping().children.len(), 0);
        assert_eq!(Meaning::sequence().reads, Reads::Sequence);
    }
}
