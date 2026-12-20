// SPDX-License-Identifier: Apache-2.0

//! A text's nodes, built from its events: what the deserializer reads a
//! type from. Each node keeps where it begins; comments are left out.

use std::borrow::Cow;

use crate::error::Error;
use crate::events::{Event, Sink, Style};
use crate::location::Span;

/// One node of a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Node<'a> {
    /// Where it begins, in bytes.
    pub(crate) at: usize,
    /// What it is.
    pub(crate) shape: Shape<'a>,
}

/// What a node is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Shape<'a> {
    /// A scalar, with how it was written.
    Scalar(Cow<'a, str>, Style),
    /// A list.
    Sequence(Vec<Node<'a>>),
    /// A table, its entries in the order they were written.
    Mapping(Vec<(Node<'a>, Node<'a>)>),
}

/// A collection whose end has not been read yet.
enum Open<'a> {
    Sequence(usize, Vec<Node<'a>>),
    Mapping(usize, Vec<(Node<'a>, Node<'a>)>, Option<Node<'a>>),
}

/// What builds the nodes from the events, as they are read.
#[derive(Default)]
struct Builder<'a> {
    open: Vec<Open<'a>>,
    root: Option<Node<'a>>,
}

impl<'a> Builder<'a> {
    /// Put a finished node where it belongs: an item of the list open, the
    /// key or the value of the table's entry, or the root.
    fn place(&mut self, node: Node<'a>) {
        match self.open.last_mut() {
            None => self.root = Some(node),
            Some(Open::Sequence(_, items)) => items.push(node),
            Some(Open::Mapping(_, entries, key)) => match key.take() {
                Some(key) => entries.push((key, node)),
                None => *key = Some(node),
            },
        }
    }
}

impl<'a> Sink<'a> for Builder<'a> {
    fn event(&mut self, event: Event<'a>, span: Span) {
        match event {
            Event::Scalar { text, style } => self.place(Node {
                at: span.start,
                shape: Shape::Scalar(text, style),
            }),
            Event::SequenceStart(_) => self.open.push(Open::Sequence(span.start, Vec::new())),
            Event::MappingStart(_) => self.open.push(Open::Mapping(span.start, Vec::new(), None)),
            // The parser ends what it starts, so an end closes the
            // collection open last.
            Event::SequenceEnd | Event::MappingEnd => {
                if let Some(open) = self.open.pop() {
                    let node = match open {
                        Open::Sequence(at, items) => Node {
                            at,
                            shape: Shape::Sequence(items),
                        },
                        Open::Mapping(at, entries, _) => Node {
                            at,
                            shape: Shape::Mapping(entries),
                        },
                    };
                    self.place(node);
                }
            }
            Event::Comment(_) => {}
        }
    }
}

/// The root node of `text`: a null at its start where it holds nothing but
/// comments and blank lines.
pub(crate) fn read(text: &str) -> Result<Node<'_>, Error> {
    let mut builder = Builder::default();
    crate::events::parser::read(text, &mut builder)?;
    Ok(builder.root.unwrap_or(Node {
        at: 0,
        shape: Shape::Scalar(Cow::Borrowed(""), Style::Plain),
    }))
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::{Builder, Node, Shape, read};
    use crate::events::{Event, Sink, Style};
    use crate::location::Span;

    fn plain(at: usize, text: &str) -> Node<'_> {
        Node {
            at,
            shape: Shape::Scalar(Cow::Borrowed(text), Style::Plain),
        }
    }

    #[test]
    fn a_text_is_built_into_its_nodes_each_with_its_place() {
        let root = read("a: [x, 'y']\nb:\n  - z\n").expect("reads");
        assert_eq!(
            root,
            Node {
                at: 0,
                shape: Shape::Mapping(vec![
                    (
                        plain(0, "a"),
                        Node {
                            at: 3,
                            shape: Shape::Sequence(vec![
                                plain(4, "x"),
                                Node {
                                    at: 7,
                                    shape: Shape::Scalar(Cow::Borrowed("y"), Style::SingleQuoted),
                                },
                            ]),
                        }
                    ),
                    (
                        plain(12, "b"),
                        Node {
                            at: 17,
                            shape: Shape::Sequence(vec![plain(19, "z")]),
                        }
                    ),
                ]),
            }
        );
    }

    #[test]
    fn a_text_of_nothing_is_a_null_at_its_start() {
        assert_eq!(read("# only a comment\n\n").expect("reads"), plain(0, ""));
        assert_eq!(read("").expect("reads"), plain(0, ""));
    }

    #[test]
    fn a_text_that_does_not_read_is_refused() {
        assert!(read("a: [").is_err());
    }

    #[test]
    fn an_end_with_nothing_open_builds_nothing() {
        // The parser ends what it starts; a sink handed an end alone keeps
        // what it has rather than inventing a collection.
        let mut builder = Builder::default();
        builder.event(Event::MappingEnd, Span::new(0, 0));
        assert!(builder.root.is_none());
        assert!(builder.open.is_empty());
    }
}
