// SPDX-License-Identifier: Apache-2.0

//! What a document means, as the editor holds a change to it: every value
//! with how it reads, and nothing of how it is written. Two documents that
//! mean the same are read the same by the configuration's reader.
//!
//! A plain scalar that any reader of YAML may take for other than text -- a
//! null, a boolean, a number, YAML 1.1's booleans among them -- keeps that
//! apart from the same characters quoted. Whatever begins as a number does,
//! a day among them: wider than `atomos-yaml`'s resolution, which reads all
//! of these but its own null, truth values and numbers as text, on purpose,
//! so that text is never written where any reader could take it for another
//! type.
//!
//! The editor lays a document out from the events of the reader the
//! configuration is read with, `atomos-yaml`, so that its mappings and
//! lists are the ones the configuration has, and every value it takes for
//! text is that text to the reader (decision 0126).

use std::borrow::Cow;

use atomos_yaml::events::Style;

use super::layout::{Layout, Node, Shape};
use super::{Scalar, Value};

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
    /// How deep its lists and tables are nested, the outermost counted, and
    /// how many values it is, each key among them: what atomos's YAML counts
    /// against its bounds as it reads ([`atomos_yaml::MOST_DEPTH`],
    /// [`atomos_yaml::MOST_VALUES`]).
    pub(super) fn extent(&self) -> (usize, usize) {
        let collection = matches!(self.reads, Reads::Mapping | Reads::Sequence);
        let (mut deepest, mut values) = (0, 1);
        for (_, child) in &self.children {
            let (depth, count) = child.extent();
            deepest = deepest.max(depth);
            values += count + usize::from(self.reads == Reads::Mapping);
        }
        (deepest + usize::from(collection), values)
    }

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
            style: Style::Plain,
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
        Value::Scalar(Scalar::Text(text)) => {
            Meaning::scalar(Reads::Text(unsubstituted(text).into_owned()))
        }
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

/// The YAML text of a value the configuration reads as `text` and as
/// nothing else: each `${` written `$${`, which substitution reads as the
/// characters `${` and never as a reference (decision 0282, T2). A `$` that
/// begins no `${` -- a password hash's `$6$` -- is text as written, and a
/// `$${` in `text` is written `$$${`, which reads as itself.
pub(super) fn unsubstituted(text: &str) -> Cow<'_, str> {
    if text.contains("${") {
        Cow::Owned(text.replace("${", "$${"))
    } else {
        Cow::Borrowed(text)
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

/// Whether the plain scalar `text` may read as a null: nothing, `~`, or
/// `null` in any case -- YAML 1.2's core schema, wider than `atomos-yaml`'s
/// own, which takes `Null` and `NULL` for text.
pub(super) fn is_null(text: &str) -> bool {
    text.is_empty() || text == "~" || text.eq_ignore_ascii_case("null")
}

/// The plain scalars a reader of YAML may read as other than text that no
/// number begins as, each in any case: the booleans of YAML 1.2 and 1.1,
/// and the floats some read without their point.
const UNQUOTED_WORDS: [&str; 12] = [
    "true", "false", "yes", "no", "on", "off", "y", "n", "nan", "inf", "+inf", "-inf",
];

/// Whether the plain scalar `text` reads as text: not a null, not one of
/// [`UNQUOTED_WORDS`] in any case, not YAML 1.1's merge key or value key
/// (`<<`, `=`), and not beginning as a number does -- a digit, a sign, a
/// point or an underscore before a digit once underscores are passed over,
/// `.inf` or `.nan`. Wider than what `atomos-yaml` reads as another type:
/// whatever any reader of YAML may read as another type is never taken for
/// text here.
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
    use std::borrow::Cow;

    use super::{Meaning, Reads, UNQUOTED_WORDS, at, plain, reads_as_text, unsubstituted, value};
    use crate::edit::Value;

    #[test]
    fn text_writes_each_dollar_brace_escaped_and_every_other_character_as_it_is() {
        // Decision 0282 T2: `$${` writes `${`. Technique: partition -- no
        // `$`, a `$` before no brace, a `${`, a `$${`; oracle: the escape
        // the decision states, written out per case.
        assert!(matches!(
            unsubstituted("$6$salt$hash"),
            Cow::Borrowed("$6$salt$hash")
        ));
        assert!(matches!(
            unsubstituted("{{ x }} {% if %}"),
            Cow::Borrowed(_)
        ));
        assert_eq!(unsubstituted("${x}"), "$${x}");
        assert_eq!(unsubstituted("a ${x} ${y"), "a $${x} $${y");
        assert_eq!(unsubstituted("$${x}"), "$$${x}");
        let meaning = value(&Value::text("${x}"));
        assert_eq!(meaning.reads, Reads::Text("$${x}".to_owned()));
    }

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
            // What the editor takes for text, the reader resolves as text:
            // the editor's is the wider of the two.
            if reads_as_text(text) {
                assert_eq!(
                    atomos_yaml::resolution(text),
                    atomos_yaml::Resolution::Text,
                    "{text}"
                );
            }
            // Every value the editor writes plain reads as its text, to the
            // reader of any value and into a field of text alike.
            let scalar = crate::edit::Scalar::Text(text.clone());
            let written = crate::edit::render::inline(&scalar, crate::edit::render::Context::Block);
            if written.as_deref() == Ok(text.as_str()) {
                assert!(reads_as_text(text), "{text}");
                let document = format!("a: {text}\n");
                let read: atomos_json::Value = atomos_yaml::read(&document).expect("read");
                assert_eq!(read, atomos_json::json!({ "a": text }), "{text}");
                let typed: Field = atomos_yaml::read(&document).expect("read");
                assert_eq!(typed.a.as_deref(), Some(text.as_str()));
            }
            // Every key the editor writes plain reads as its characters.
            let written = crate::edit::render::key(text, crate::edit::render::Context::Block);
            if written.as_deref() == Ok(text.as_str()) {
                let keyed: atomos_json::Value =
                    atomos_yaml::read(&format!("{text}: 1\n")).expect("read");
                assert_eq!(keyed, atomos_json::json!({ text.as_str(): 1 }), "{text}");
            }
        }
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
