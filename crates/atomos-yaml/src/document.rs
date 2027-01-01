// SPDX-License-Identifier: Apache-2.0

//! A text read into its nodes, each scalar value open to being replaced by
//! data before a type is read from them: what substitution works on
//! ([decision 0282](../../../docs/decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md),
//! T1-T3).
//!
//! The text is read as YAML first, whole, by the one grammar every reader
//! of atomos's YAML shares; only then is anything put into it, and what is
//! put in is a node of its kind -- text, a whole number, a decimal, a yes or
//! no, a list, a table -- never text for the reader to read again. So
//! nothing a value holds can make indentation, a key or a line: the
//! document's shape is the text's, whatever the values. A value put in is
//! never offered for replacing again, at any depth.

use std::borrow::Cow;

use atomos_text_location::{Lines, Span};
use serde::Deserialize;

use crate::de::{Reader, Run, address};
use crate::error::{Error, Kind, Refusals};
use crate::events::Style;
use crate::tree::{self, Node, Shape};

/// A text read into its nodes, with where each begins in the text.
#[derive(Debug)]
pub struct Document<'a> {
    text: &'a str,
    root: Node<'a>,
    lines: Lines<'a>,
}

/// One step from a document's root to a value: a key of a table, or the
/// place of an item in a list, counted from nought.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The value of this key.
    Key(String),
    /// The item at this place.
    Item(usize),
}

/// A scalar value of a document, as it is offered for replacing: never a
/// key.
#[derive(Debug, Clone, Copy)]
pub struct Scalar<'s> {
    /// Its text, every escape and indentation resolved.
    pub text: &'s str,
    /// How it is written.
    pub style: Style,
    /// The bytes of the text it is written as: for a quoted scalar with its
    /// quotes, for a literal block from its `|`.
    pub written: &'s str,
    /// Where those bytes are in the text.
    pub span: Span,
    /// The keys and places from the root to it.
    pub path: &'s [Step],
}

/// Data to put into a document in place of a scalar: read as what its kind
/// is, never as YAML.
#[derive(Debug, Clone, PartialEq)]
pub enum Inserted {
    /// Text, whatever it says: `true`, `8` and `${name}` are text here.
    Text(String),
    /// A whole number.
    Integer(i64),
    /// A number with a fraction, finite.
    Decimal(f64),
    /// Yes or no.
    Truth(bool),
    /// A list.
    List(Vec<Inserted>),
    /// A table, its keys text.
    Table(Vec<(String, Inserted)>),
}

/// What is put in place of a scalar, and the place in the text every node
/// of it is said to be at: what a refusal of anything in it names.
#[derive(Debug, Clone, PartialEq)]
pub struct Replacement {
    /// The data.
    pub value: Inserted,
    /// The byte in the text every refusal of it points at.
    pub at: usize,
}

/// A decimal as a value put in writes it: every digit as `Display` writes
/// them, never an exponent -- the digits a command printed, `0.00001` and not
/// `1e-5` -- and `.0` after a whole one, so that it stays a decimal: `2.0`,
/// never `2`.
#[must_use]
pub fn decimal(number: f64) -> String {
    let text = number.to_string();
    if number.is_finite() && !text.contains('.') {
        format!("{text}.0")
    } else {
        text
    }
}

impl Inserted {
    /// The data as nodes of a document, each placed at `at`.
    fn node<'a>(self, at: usize) -> Node<'a> {
        let shape = match self {
            Self::Text(text) => Shape::Scalar(Cow::Owned(text), Style::DoubleQuoted),
            Self::Integer(number) => Shape::Scalar(Cow::Owned(number.to_string()), Style::Plain),
            Self::Decimal(number) => Shape::Scalar(Cow::Owned(decimal(number)), Style::Plain),
            Self::Truth(truth) => Shape::Scalar(Cow::Owned(truth.to_string()), Style::Plain),
            Self::List(items) => {
                Shape::Sequence(items.into_iter().map(|item| item.node(at)).collect())
            }
            Self::Table(entries) => Shape::Mapping(
                entries
                    .into_iter()
                    .map(|(key, value)| (Self::Text(key).node(at), value.node(at)))
                    .collect(),
            ),
        };
        Node {
            at,
            end: at,
            data: true,
            shape,
        }
    }
}

impl<'a> Document<'a> {
    /// `text` read into its nodes.
    ///
    /// # Errors
    ///
    /// [`Error`], at its line and column, where the text is not atomos's
    /// YAML.
    pub fn read(text: &'a str) -> Result<Self, Error> {
        Ok(Self {
            text,
            root: tree::read(text)?,
            lines: Lines::of(text),
        })
    }

    /// Offer every scalar that is a value -- never a key -- to `change`, in
    /// the order of the text, and put what it gives in the scalar's place.
    /// What is put in is never offered again, here or by a later call.
    ///
    /// # Errors
    ///
    /// The first error `change` gives; what was replaced before it stays
    /// replaced.
    pub fn replace<E>(
        &mut self,
        mut change: impl FnMut(&Scalar<'_>) -> Result<Option<Replacement>, E>,
    ) -> Result<(), E> {
        let mut path = Vec::new();
        walk(self.text, &mut self.root, &mut path, &mut change)
    }

    /// The document read as a `T`, as [`crate::read`] reads a text: the
    /// refusal a reader comes to first, where it has any -- the one
    /// [`Document::read_every`] begins with, before it passes over it.
    ///
    /// # Errors
    ///
    /// [`Error`], at its line and column: where a value is not what its
    /// field takes -- for data put in, the place its replacement named.
    pub fn read_as<T: Deserialize<'a>>(&self) -> Result<T, Error> {
        self.once::<T>(&std::collections::BTreeSet::new())
            .map_err(|refused| self.said(refused.error).0)
    }

    /// The document read as a `T`, or every refusal of it a reader can tell
    /// apart, in the order of the text, each with the path of the field it
    /// is at ([`Error::field`]), at most [`MOST_REFUSALS`].
    ///
    /// A type read through serde stops at its first refusal; so the reading
    /// is begun again with the refused node passed over -- a table's entry,
    /// a list's item -- until it reads or nothing is left to pass over, as a
    /// compiler goes on past a mistake to say the next. A refusal that
    /// follows from a node passed over -- the field its table then misses --
    /// is the same mistake, and is not said again: the table it is raised
    /// at is passed over in turn. Nothing read so is ever returned: a text
    /// with a refusal is refused.
    ///
    /// # Errors
    ///
    /// Every refusal, one at least.
    pub fn read_every<T: Deserialize<'a>>(&self) -> Result<T, Refusals> {
        let mut passed = std::collections::BTreeSet::new();
        let (first, mut node) = match self.once::<T>(&passed) {
            Ok(read) => return Ok(read),
            Err(refused) => self.said(refused.error),
        };
        let mut rest = Vec::new();
        while let Some(over) = passing(&self.root, node)
            && rest.len() + 1 < MOST_REFUSALS
            && passed.insert(over)
        {
            node = match self.once::<T>(&passed) {
                Ok(_) => break,
                Err(Refused {
                    follows: Some(table),
                    ..
                }) => table,
                Err(Refused { error, own, .. }) => {
                    let (refused, at) = self.said(error);
                    // A refusal of a value that holds a node passed over --
                    // a check a type makes of itself once it is read, as
                    // "exactly one of them" -- follows from it, unless its
                    // table said it is a mistake of its own.
                    if own == Some(at) || !holds_passed(&self.root, at, &passed) {
                        rest.push(refused);
                    }
                    at
                }
            };
        }
        Err(Refusals::of(first, rest))
    }

    /// Where each key at `field` is written, in the order of the text:
    /// `field` is the keys from the document's top, a list's items passed
    /// through as [`field`] leaves their places out -- `pools.datasets.zfs`
    /// is the `zfs` of every dataset of every pool. A key a table put in
    /// for a scalar holds is at the place its replacement named.
    #[must_use]
    pub fn keys(&self, field: &[&str]) -> Vec<atomos_text_location::Location> {
        let mut found = Vec::new();
        keys_below(&self.root, field, &mut |key| {
            found.push(self.lines.location(key.at));
        });
        found
    }

    /// The kind of the document's top node, as a refusal names it in place
    /// of what it holds.
    #[cfg(test)]
    pub(crate) fn kind(&self) -> atomos_text_location::ValueKind {
        let run = Run::default();
        Reader {
            node: &self.root,
            lines: &self.lines,
            run: &run,
        }
        .kind()
    }

    /// One reading as a `T`, passing over the nodes `passed` names: what it
    /// read, or its refusal and the table it follows from, if it does.
    fn once<T: Deserialize<'a>>(
        &self,
        passed: &std::collections::BTreeSet<usize>,
    ) -> Result<T, Refused> {
        let run = Run {
            passed: passed.clone(),
            ..Run::default()
        };
        let reader = Reader {
            node: &self.root,
            lines: &self.lines,
            run: &run,
        };
        T::deserialize(reader).map_err(|refused| Refused {
            error: refused.placed(self.lines.location(self.root.at)),
            follows: run.follows.get(),
            own: run.own.get(),
        })
    }

    /// `refused` with the path of the field it is at, and the node it is
    /// about.
    fn said(&self, refused: Error) -> (Error, usize) {
        let node = refused_node(&self.root, &refused);
        let key = key_of(&self.root, node).map(|key| self.lines.location(key.at));
        let mut path = path_to(&self.root, node);
        // A key no field has is no field: the refusal is at its table's, and
        // the key itself, which may be anything a person typed, is not said
        // (C-SECRET-1).
        if matches!(refused.kind(), Kind::UnknownField { .. }) && names_a_key(&self.root, node) {
            path.pop();
        }
        (refused.at_field(field(&path)).with_key(key), node)
    }
}

/// Whether `node` of `root` is a table's key.
fn names_a_key(root: &Node<'_>, node: usize) -> bool {
    match &root.shape {
        Shape::Mapping(entries) => entries
            .iter()
            .any(|(key, value)| address(key) == node || names_a_key(value, node)),
        Shape::Sequence(items) => items.iter().any(|item| names_a_key(item, node)),
        Shape::Scalar(..) => false,
    }
}

/// The key of the entry whose value is `node` of `root`, where it is one.
fn key_of<'n, 'a>(root: &'n Node<'a>, node: usize) -> Option<&'n Node<'a>> {
    match &root.shape {
        Shape::Mapping(entries) => entries.iter().find_map(|(key, value)| {
            if address(value) == node {
                Some(key)
            } else {
                key_of(value, node)
            }
        }),
        Shape::Sequence(items) => items.iter().find_map(|item| key_of(item, node)),
        Shape::Scalar(..) => None,
    }
}

/// One reading's refusal, and what its tables said of it.
struct Refused {
    /// The refusal.
    error: Error,
    /// The table it follows from, where it follows from an entry passed
    /// over.
    follows: Option<usize>,
    /// The table it is a mistake of its own of, though an entry of it was
    /// passed over.
    own: Option<usize>,
}

/// Whether the node `at` of `root`, or a node within it, is one `passed`
/// names, `at` itself not counted.
fn holds_passed(root: &Node<'_>, at: usize, passed: &std::collections::BTreeSet<usize>) -> bool {
    fn within(node: &Node<'_>, passed: &std::collections::BTreeSet<usize>) -> bool {
        match &node.shape {
            Shape::Mapping(entries) => entries.iter().any(|(key, value)| {
                passed.contains(&address(key))
                    || passed.contains(&address(value))
                    || within(value, passed)
            }),
            Shape::Sequence(items) => items
                .iter()
                .any(|item| passed.contains(&address(item)) || within(item, passed)),
            Shape::Scalar(..) => false,
        }
    }
    fn find<'n, 'a>(node: &'n Node<'a>, at: usize) -> Option<&'n Node<'a>> {
        if address(node) == at {
            return Some(node);
        }
        match &node.shape {
            Shape::Mapping(entries) => entries.iter().find_map(|(_, value)| find(value, at)),
            Shape::Sequence(items) => items.iter().find_map(|item| find(item, at)),
            Shape::Scalar(..) => None,
        }
    }
    find(root, at).is_some_and(|node| within(node, passed))
}

/// The most refusals [`Document::read_every`] says of one text: past them a
/// text is more mistake than file, and saying more helps nobody.
pub const MOST_REFUSALS: usize = 64;

/// The node `refused` is about: the key it names, where it is a key no
/// field has; else the outermost value that begins where it is placed -- a
/// table begins where its first key does, and a refusal of the table is
/// about the table.
fn refused_node(root: &Node<'_>, refused: &Error) -> usize {
    let at = refused.location().offset();
    let key = matches!(refused.kind(), Kind::UnknownField { .. });
    let mut node = root;
    loop {
        let next = match &node.shape {
            Shape::Mapping(entries) => entries.iter().find_map(|(name, value)| {
                if key && name.at == at && !begins_at(value, at) {
                    return Some(Err(name));
                }
                holds(value, at).then_some(Ok(value))
            }),
            Shape::Sequence(items) => items.iter().find(|item| holds(item, at)).map(Ok),
            Shape::Scalar(..) => None,
        };
        match next {
            Some(Err(name)) => return address(name),
            Some(Ok(value)) if !key && value.at == at => return address(value),
            Some(Ok(value)) => node = value,
            None => return address(node),
        }
    }
}

/// Whether `node` begins at `at`, or holds it.
fn holds(node: &Node<'_>, at: usize) -> bool {
    begins_at(node, at) || (node.at <= at && at < node.end)
}

/// Whether `node` begins at `at`.
fn begins_at(node: &Node<'_>, at: usize) -> bool {
    node.at == at
}

/// What a reading passes over so as not to read `node` again: the entry
/// whose key or value it is, by its key, or the item it is; `None` for the
/// root, which nothing holds.
fn passing(root: &Node<'_>, node: usize) -> Option<usize> {
    match &root.shape {
        Shape::Mapping(entries) => entries.iter().find_map(|(key, value)| {
            if address(key) == node || address(value) == node {
                Some(address(key))
            } else {
                passing(value, node)
            }
        }),
        Shape::Sequence(items) => items.iter().find_map(|item| {
            if address(item) == node {
                Some(address(item))
            } else {
                passing(item, node)
            }
        }),
        Shape::Scalar(..) => None,
    }
}

/// The steps from `root` to `node`: none where it is the root or no node of
/// it.
fn path_to(root: &Node<'_>, node: usize) -> Vec<Step> {
    fn walk(at: &Node<'_>, node: usize, path: &mut Vec<Step>) -> bool {
        match &at.shape {
            Shape::Mapping(entries) => entries.iter().any(|(key, value)| {
                let name = key
                    .scalar()
                    .map_or_else(String::new, |(name, _)| name.to_string());
                path.push(Step::Key(name));
                if address(key) == node || address(value) == node || walk(value, node, path) {
                    return true;
                }
                path.pop();
                false
            }),
            Shape::Sequence(items) => items.iter().enumerate().any(|(place, item)| {
                path.push(Step::Item(place));
                if address(item) == node || walk(item, node, path) {
                    return true;
                }
                path.pop();
                false
            }),
            Shape::Scalar(..) => false,
        }
    }
    let mut path = Vec::new();
    walk(root, node, &mut path);
    path
}

/// Each key of `node` at `field`, its lists' items passed through, given to
/// `key` in the order of the text ([`Document::keys`]).
fn keys_below(node: &Node<'_>, field: &[&str], key: &mut impl FnMut(&Node<'_>)) {
    let Some((first, rest)) = field.split_first() else {
        return;
    };
    match &node.shape {
        Shape::Mapping(entries) => {
            for (name, value) in entries {
                if name.scalar().is_some_and(|(name, _)| name == first) {
                    if rest.is_empty() {
                        key(name);
                    } else {
                        keys_below(value, rest, key);
                    }
                }
            }
        }
        Shape::Sequence(items) => {
            for item in items {
                keys_below(item, field, key);
            }
        }
        Shape::Scalar(..) => {}
    }
}

/// A path as the configuration names a field: its keys joined by `.`, the
/// places in lists left out -- `networks.pppoe.password`.
#[must_use]
pub fn field(path: &[Step]) -> String {
    path.iter()
        .filter_map(|step| match step {
            Step::Key(key) => Some(key.as_str()),
            Step::Item(_) => None,
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// [`Document::replace`] below `node`, reached by `path`.
fn walk<'a, E>(
    text: &'a str,
    node: &mut Node<'a>,
    path: &mut Vec<Step>,
    change: &mut impl FnMut(&Scalar<'_>) -> Result<Option<Replacement>, E>,
) -> Result<(), E> {
    // Data put in is never offered, by this walk or a later one: what a file
    // or a command gave is never read again (decision 0282, T3).
    if node.data {
        return Ok(());
    }
    match &mut node.shape {
        Shape::Scalar(scalar, style) => {
            let span = Span::new(node.at, node.end);
            let offered = Scalar {
                text: scalar,
                style: *style,
                written: text.get(span.range()).unwrap_or_default(),
                span,
                path,
            };
            if let Some(replacement) = change(&offered)? {
                *node = replacement.value.node(replacement.at);
            }
        }
        Shape::Sequence(items) => {
            for (place, item) in items.iter_mut().enumerate() {
                path.push(Step::Item(place));
                let walked = walk(text, item, path, change);
                path.pop();
                walked?;
            }
        }
        Shape::Mapping(entries) => {
            for (key, value) in entries.iter_mut() {
                // A key is a scalar: the reader refuses a collection as
                // one (`Construct::CollectionKey`).
                let named = key
                    .scalar()
                    .map_or_else(String::new, |(name, _)| name.to_string());
                path.push(Step::Key(named));
                let walked = walk(text, value, path, change);
                path.pop();
                walked?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Document, Inserted, Replacement, Step};
    use crate::Spanned;
    use crate::events::Style;

    /// Every scalar value of `text` offered, with its path and how it is
    /// written.
    fn offered(text: &str) -> Vec<(String, Vec<Step>, Style, String)> {
        let mut document = Document::read(text).expect("reads");
        let mut seen = Vec::new();
        document
            .replace(|scalar| {
                seen.push((
                    scalar.text.to_owned(),
                    scalar.path.to_vec(),
                    scalar.style,
                    scalar.written.to_owned(),
                ));
                Ok::<_, ()>(None)
            })
            .expect("nothing refused");
        seen
    }

    #[test]
    fn every_value_is_offered_with_its_path_and_no_key_is() {
        let seen = offered("a: [x, 'y']\nb:\n  c: \"z\"\n  d: |\n    w\n");
        assert_eq!(
            seen,
            [
                (
                    "x".to_owned(),
                    vec![Step::Key("a".to_owned()), Step::Item(0)],
                    Style::Plain,
                    "x".to_owned()
                ),
                (
                    "y".to_owned(),
                    vec![Step::Key("a".to_owned()), Step::Item(1)],
                    Style::SingleQuoted,
                    "'y'".to_owned()
                ),
                (
                    "z".to_owned(),
                    vec![Step::Key("b".to_owned()), Step::Key("c".to_owned())],
                    Style::DoubleQuoted,
                    "\"z\"".to_owned()
                ),
                (
                    "w\n".to_owned(),
                    vec![Step::Key("b".to_owned()), Step::Key("d".to_owned())],
                    Style::Literal,
                    "|\n    w".to_owned()
                ),
            ]
        );
    }

    #[derive(Debug, PartialEq, serde::Deserialize)]
    struct Fields {
        text: String,
        number: u16,
        decimal: f64,
        truth: bool,
        list: Vec<String>,
        table: BTreeMap<String, i64>,
    }

    #[test]
    fn data_put_in_is_read_as_its_kind_at_the_place_its_replacement_names() {
        let text = "text: a\nnumber: b\ndecimal: c\ntruth: d\nlist: e\ntable: f\n";
        let mut document = Document::read(text).expect("reads");
        document
            .replace(|scalar| {
                let value = match scalar.text {
                    "a" => Inserted::Text("true".to_owned()),
                    "b" => Inserted::Integer(8080),
                    "c" => Inserted::Decimal(2.0),
                    "d" => Inserted::Truth(false),
                    "e" => Inserted::List(vec![Inserted::Text("x: y\n- z".to_owned())]),
                    _ => Inserted::Table(vec![("k".to_owned(), Inserted::Integer(-3))]),
                };
                Ok::<_, ()>(Some(Replacement {
                    value,
                    at: scalar.span.start,
                }))
            })
            .expect("nothing refused");
        let read: Fields = document.read_as().expect("every kind reads as itself");
        assert_eq!(
            read,
            Fields {
                text: "true".to_owned(),
                number: 8080,
                decimal: 2.0,
                truth: false,
                list: vec!["x: y\n- z".to_owned()],
                table: BTreeMap::from([("k".to_owned(), -3)]),
            }
        );
        // Every node of what was put in is where its replacement said.
        let placed: BTreeMap<String, Spanned<Vec<Spanned<String>>>> = Document::read("list: e\n")
            .and_then(|mut document| {
                document
                    .replace(|scalar| {
                        Ok(Some(Replacement {
                            value: Inserted::List(vec![Inserted::Text("x".to_owned())]),
                            at: scalar.span.start,
                        }))
                    })
                    .map(|()| document)
            })
            .and_then(|document| document.read_as())
            .expect("reads");
        let list = &placed["list"];
        assert_eq!((list.defined.line(), list.defined.column()), (1, 7));
        assert_eq!(list.value[0].defined, list.defined);
    }

    #[test]
    fn a_decimal_put_in_stays_a_decimal_and_a_whole_number_a_whole_one() {
        let read = |value| {
            let mut document = Document::read("v: x\n").expect("reads");
            document
                .replace(|scalar| {
                    Ok::<_, ()>(Some(Replacement {
                        value: Inserted::clone(&value),
                        at: scalar.span.start,
                    }))
                })
                .expect("put in");
            document.read_as::<BTreeMap<String, u8>>()
        };
        let refused = read(Inserted::Decimal(2.0)).expect_err("2.0 is no whole number");
        assert!(
            refused.to_string().contains("a number"),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(read(Inserted::Integer(2)).expect("whole")["v"], 2);
    }

    #[test]
    fn a_decimal_is_written_with_every_digit_and_a_point_and_never_an_exponent() {
        // Requirement: decision 0282 T2, a value put in as the digits a
        // command printed. Technique: boundary (a small and a large decimal,
        // whose shortest forms have exponents; a whole one; one that is no
        // number); oracle: the digits written by hand.
        assert_eq!(super::decimal(0.00001), "0.00001");
        assert_eq!(super::decimal(-1.5), "-1.5");
        assert_eq!(super::decimal(2.0), "2.0");
        assert_eq!(super::decimal(1e17), "100000000000000000.0");
        assert_eq!(super::decimal(f64::INFINITY), "inf");
        // And read where text goes, it is those digits.
        let mut document = Document::read("v: x\n").expect("reads");
        document
            .replace(|scalar| {
                Ok::<_, ()>(Some(Replacement {
                    value: Inserted::Decimal(0.00001),
                    at: scalar.span.start,
                }))
            })
            .expect("put in");
        let read: BTreeMap<String, String> = document.read_as().expect("text");
        assert_eq!(read["v"], "0.00001");
    }

    #[test]
    fn text_put_in_where_a_number_goes_is_refused_as_text_not_as_quotes() {
        let mut document = Document::read("v: x\n").expect("reads");
        document
            .replace(|scalar| {
                Ok::<_, ()>(Some(Replacement {
                    value: Inserted::Text("8".to_owned()),
                    at: scalar.span.start,
                }))
            })
            .expect("put in");
        let refused = document
            .read_as::<BTreeMap<String, u8>>()
            .expect_err("text is no number");
        let said = refused.to_string();
        assert!(said.contains("found text"), "{said}");
        assert!(!said.contains("quotes"), "{said}");
        assert_eq!(refused.location().column(), 4);
    }

    #[test]
    fn what_was_put_in_is_not_offered_again() {
        let mut document = Document::read("a: x\nb: [y]\n").expect("reads");
        let mut offered = 0;
        document
            .replace(|scalar| {
                offered += 1;
                Ok::<_, ()>(Some(Replacement {
                    value: Inserted::List(vec![Inserted::Text(scalar.text.to_owned())]),
                    at: scalar.span.start,
                }))
            })
            .expect("put in");
        assert_eq!(offered, 2, "x and y, and none of what replaced them");
        document
            .replace(|scalar| Err::<Option<Replacement>, _>(scalar.text.to_owned()))
            .expect("nothing left to offer: all of it is data now");
        let read: atomos_json::Value = document.read_as().expect("reads");
        assert_eq!(read, atomos_json::json!({"a": ["x"], "b": [["y"]]}));
    }

    #[test]
    fn an_error_of_the_change_stops_the_walk_and_is_returned() {
        let mut document = Document::read("a: x\nb: y\n").expect("reads");
        let mut offered = Vec::new();
        let refused = document.replace(|scalar| {
            offered.push(scalar.text.to_owned());
            Err(scalar.span.start)
        });
        assert_eq!(refused, Err(3));
        assert_eq!(offered, ["x"]);
    }

    /// A machine's file in small: its tables refuse a key they have not.
    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read only to be refused")]
    struct Machine {
        keyboard: String,
        networks: Vec<Network>,
        dns: Option<Dns>,
    }

    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read only to be refused")]
    struct Network {
        network: String,
        service: bool,
    }

    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read only to be refused")]
    struct Dns {
        upstream: Vec<String>,
    }

    /// A table that holds one of two fields, as a type checks itself once
    /// its fields are read.
    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Either {
        a: Option<u32>,
        b: Option<u32>,
    }

    /// [`Either`] checked: exactly one of its fields.
    #[derive(Debug, serde::Deserialize)]
    #[serde(try_from = "Either")]
    #[expect(dead_code, reason = "read only to be refused")]
    struct One(u32);

    impl TryFrom<Either> for One {
        type Error = String;

        fn try_from(either: Either) -> Result<Self, String> {
            match (either.a, either.b) {
                (Some(one), None) | (None, Some(one)) => Ok(Self(one)),
                _ => Err("exactly one of a and b".to_owned()),
            }
        }
    }

    /// A table of a list, as a type checks itself once its list is read.
    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Items {
        items: Vec<u32>,
    }

    /// [`Items`] checked: one item at least.
    #[derive(Debug, serde::Deserialize)]
    #[serde(try_from = "Items")]
    #[expect(dead_code, reason = "read only to be refused")]
    struct Filled(Vec<u32>);

    impl TryFrom<Items> for Filled {
        type Error = String;

        fn try_from(items: Items) -> Result<Self, String> {
            if items.items.is_empty() {
                Err("one item at least".to_owned())
            } else {
                Ok(Self(items.items))
            }
        }
    }

    /// A text of one [`Filled`].
    #[derive(Debug, serde::Deserialize)]
    #[expect(dead_code, reason = "read only to be refused")]
    struct Listed {
        listed: Filled,
    }

    /// A text of one [`One`].
    #[derive(Debug, serde::Deserialize)]
    #[expect(dead_code, reason = "read only to be refused")]
    struct Picked {
        pick: One,
    }

    /// Each refusal of `text` read as a [`Machine`]: its line, its field and
    /// what it says.
    fn every(text: &str) -> Vec<(u64, String, String)> {
        Document::read(text)
            .expect("reads")
            .read_every::<Machine>()
            .expect_err("refused")
            .into_iter()
            .map(|refused| {
                (
                    refused.location().line(),
                    refused.field().to_owned(),
                    refused.kind().to_string(),
                )
            })
            .collect()
    }

    /// Verifies: REQ-CONFIG-708. Technique: partition. Oracle: specification.
    ///
    /// Independent mistakes: a key no table has at the root and
    /// in a list's item, a value of another kind in another item, a key
    /// nobody knows in a later block. Oracle: each mistake written, counted
    /// by hand, its line and field as the text writes them.
    #[test]
    fn every_independent_refusal_of_a_text_is_said_in_its_order() {
        let text = "keyboard: de\nnetworks:\n  - network: a\n    service: maybe\n  - network: b\n    \
                    servise: true\n    service: true\ndns:\n  upstrem: [x]\n  upstream: [x]\nlocal: 1\n";
        let said = every(text);
        let lines: Vec<(u64, &str)> = said
            .iter()
            .map(|(line, field, _)| (*line, field.as_str()))
            .collect();
        assert_eq!(
            lines,
            [
                (4, "networks.service"),
                (6, "networks"),
                (9, "dns"),
                (11, ""),
            ],
            "{said:#?}"
        );
        assert!(
            said[0].2.starts_with("expected true or false here"),
            "{said:#?}"
        );
        // A key no field has is said by its table and its place, never by
        // what was typed (C-SECRET-1).
        assert!(
            said[1].2.ends_with("here, and found an unknown field"),
            "{said:#?}"
        );
        assert!(
            said.iter()
                .all(|(_, field, words)| !field.contains("servise")
                    && !words.contains("servise")
                    && !words.contains("upstrem"))
        );
    }

    /// A key mistyped leaves the field it was meant to be missing: one
    /// mistake, said once, at the key -- and a field missing that no key
    /// passed over is near is a mistake of its own.
    #[test]
    fn a_field_missing_for_a_key_mistyped_is_the_same_mistake() {
        assert_eq!(
            every("keybord: de\nnetworks: []\n"),
            [(
                1,
                String::new(),
                "expected one of keyboard, networks, dns here, and found an unknown field"
                    .to_owned()
            )]
        );
        let said = every(
            "keyboard: de\nnetworks:\n  - network: a\n    servise: true\n  - network: b\n    \
             service: false\n",
        );
        assert_eq!(said.len(), 1, "{said:#?}");
        assert_eq!((said[0].0, said[0].1.as_str()), (4, "networks"));
        // A field missing that no key passed over is near is a mistake of
        // its own, said beside the key nobody knows.
        let said = every("keyboard: de\nnetworks:\n  - nickname: a\n    service: true\n");
        assert_eq!(said.len(), 2, "{said:#?}");
        assert!(said[0].2.ends_with("found an unknown field"), "{said:#?}");
        assert!(said[1].2.contains("missing field `network`"), "{said:#?}");
    }

    #[test]
    fn a_text_that_reads_is_read_and_its_first_refusal_is_read_as_s() {
        let read: Machine = Document::read("keyboard: de\nnetworks: []\n")
            .expect("reads")
            .read_every()
            .expect("reads");
        assert_eq!(read.keyboard, "de");
        let first = Document::read("keyboard: [de]\nnetworks: 1\n")
            .expect("reads")
            .read_as::<Machine>()
            .expect_err("refused");
        assert_eq!((first.location().line(), first.field()), (1, "keyboard"));
        // A refusal at the root has nothing to pass over: said, and the
        // reading ends.
        let root = Document::read("[1]\n")
            .expect("reads")
            .read_every::<Machine>();
        assert_eq!(root.expect_err("refused").len(), 1);
    }

    #[test]
    fn a_type_s_check_of_itself_after_a_field_passed_over_is_the_same_mistake() {
        // `a` refused, then passed over: `pick` holds neither field, and
        // says so -- which follows from `a`, and is not said again.
        let said = Document::read("pick:\n  a: [x]\n")
            .expect("reads")
            .read_every::<Picked>()
            .expect_err("refused");
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said.first().field(), "pick.a", "{said:?}");
        // The check alone, nothing passed over, is said.
        let alone = Document::read("pick: {}\n")
            .expect("reads")
            .read_every::<Picked>()
            .expect_err("refused");
        assert!(
            alone.first().to_string().contains("exactly one"),
            "{alone:?}"
        );
        // And a reading of the first refusal alone says what the reader
        // came to first, never a refusal that follows from it.
        let first = Document::read("pick:\n  a: [x]\n")
            .expect("reads")
            .read_as::<Picked>()
            .expect_err("refused");
        assert_eq!(first.field(), "pick.a");
    }

    #[test]
    fn a_type_s_check_of_itself_after_a_list_s_item_passed_over_is_the_same_mistake() {
        // The item `x` refused, then passed over: the list it was in is
        // empty, and the table that holds it says so -- which follows from
        // the item, deep in the table's list, and is not said again.
        let said = Document::read("listed:\n  items: [x]\n")
            .expect("reads")
            .read_every::<Listed>()
            .expect_err("refused");
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said.first().field(), "listed.items", "{said:?}");
        assert!(
            !said.first().to_string().contains("one item at least"),
            "{said:?}"
        );
        // The check alone, nothing passed over, is said.
        let alone = Document::read("listed:\n  items: []\n")
            .expect("reads")
            .read_every::<Listed>()
            .expect_err("refused");
        assert_eq!(alone.len(), 1, "{alone:?}");
        assert!(
            alone.first().to_string().contains("one item at least"),
            "{alone:?}"
        );
        // And a list with its item reads.
        Document::read("listed:\n  items: [1]\n")
            .expect("reads")
            .read_every::<Listed>()
            .expect("one item reads");
    }

    /// Technique: partition -- a key at the top, under a table, under a
    /// list's items in a list's items, a key of another table of the same
    /// name, a scalar where a table was looked for, a key a table put in
    /// holds, and a path that is none. Oracle: the lines and columns the
    /// text writes each key at, counted by hand.
    #[test]
    fn every_key_at_a_field_is_found_at_its_line_lists_passed_through() {
        let text = "accelerate: x\n\
                    pools:\n\
                    \x20 - name: a\n\
                    \x20   datasets:\n\
                    \x20     - zfs: 1\n\
                    \x20     - path: /b\n\
                    \x20       zfs: 2\n\
                    \x20 - datasets: none\n\
                    \x20 - name: c\n\
                    \x20   zfs: 3\n\
                    other:\n\
                    \x20 datasets:\n\
                    \x20   - zfs: 4\n";
        let document = Document::read(text).expect("reads");
        let at = |field: &[&str]| -> Vec<(u64, u64)> {
            document
                .keys(field)
                .iter()
                .map(|place| (place.line(), place.column()))
                .collect()
        };
        assert_eq!(at(&["accelerate"]), [(1, 1)]);
        assert_eq!(at(&["pools", "datasets", "zfs"]), [(5, 9), (7, 9)]);
        assert_eq!(at(&["pools", "zfs"]), [(10, 5)]);
        assert_eq!(at(&["other", "datasets", "zfs"]), [(13, 7)]);
        assert_eq!(at(&["pools", "name", "zfs"]), [] as [(u64, u64); 0]);
        assert_eq!(at(&["nowhere"]), [] as [(u64, u64); 0]);
        assert_eq!(at(&[]), [] as [(u64, u64); 0]);
        let mut put = Document::read("pools: x\n").expect("reads");
        put.replace(|scalar| {
            Ok::<_, ()>(Some(Replacement {
                value: Inserted::List(vec![Inserted::Table(vec![(
                    "accelerate".to_owned(),
                    Inserted::Truth(true),
                )])]),
                at: scalar.span.start,
            }))
        })
        .expect("nothing refused");
        let placed: Vec<(u64, u64)> = put
            .keys(&["pools", "accelerate"])
            .iter()
            .map(|place| (place.line(), place.column()))
            .collect();
        assert_eq!(placed, [(1, 8)]);
    }

    #[test]
    fn no_more_than_the_most_refusals_are_said_of_one_text() {
        use std::fmt::Write as _;
        let mut text = String::from("keyboard: de\nnetworks: []\n");
        for key in 0..super::MOST_REFUSALS + 5 {
            writeln!(text, "k{key}: 1").expect("written");
        }
        let said = Document::read(&text)
            .expect("reads")
            .read_every::<Machine>()
            .expect_err("refused");
        assert_eq!(said.len(), super::MOST_REFUSALS);
        assert!(!said.is_empty());
        // The first said is the first unknown key, `k0` on line 3, at its
        // table's field -- the document's own -- and never by its name.
        assert_eq!(
            (said.first().location().line(), said.first().field()),
            (3, "")
        );
    }
}
