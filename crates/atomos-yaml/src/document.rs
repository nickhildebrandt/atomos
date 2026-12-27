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

use crate::de::Reader;
use crate::error::Error;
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

    /// The document read as a `T`, as [`crate::read`] reads a text.
    ///
    /// # Errors
    ///
    /// [`Error`], at its line and column: where a value is not what its
    /// field takes -- for data put in, the place its replacement named.
    pub fn read_as<T: Deserialize<'a>>(&self) -> Result<T, Error> {
        let reader = Reader {
            node: &self.root,
            lines: &self.lines,
        };
        T::deserialize(reader).map_err(|error| error.placed(self.lines.location(self.root.at)))
    }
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
}
