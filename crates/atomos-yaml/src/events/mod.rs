// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A text read as events: what the configuration editor lays a file out
//! from and the template engine places a value by, with the same grammar
//! the deserializer reads.
//!
//! Every node is an event with the bytes it covers; a comment is one too.
//! Events come in the order of where they begin in the text, a collection's
//! end where its last value ends -- before a comment that follows it.
//!
//! | Event | Its span |
//! | --- | --- |
//! | A plain scalar | its text, without the white space around it |
//! | A null written as nothing | empty, right after the `:` or `-` before it |
//! | A quoted scalar | its text with both quotes |
//! | A literal block scalar | from its `\|` to the end of its last line, that line's break left out -- of text, or for `\|+` of white space too; for a block of neither, its header's line, its comment included |
//! | A collection's start | empty, where its first key or `-` begins; for brackets, the opening one |
//! | A collection's end | empty, where its last value ends; for brackets, the closing one |
//! | A comment | from its `#` to the end of its line, the break left out |

pub(crate) mod parser;
mod scalar;

use std::borrow::Cow;

use atomos_text_location::Span;

use crate::error::Error;

/// One event of a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event<'a> {
    /// A scalar: its text, every escape and indentation resolved, and how
    /// it was written.
    Scalar {
        /// The text.
        text: Cow<'a, str>,
        /// How it was written.
        style: Style,
    },
    /// The start of a list.
    SequenceStart(Notation),
    /// The end of a list.
    SequenceEnd,
    /// The start of a table.
    MappingStart(Notation),
    /// The end of a table.
    MappingEnd,
    /// A comment: what follows its `#`, to the end of its line.
    Comment(&'a str),
}

/// How a scalar is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Style {
    /// Without quotes: its kind is its characters' ([`crate::resolution`]).
    Plain,
    /// In single quotes: text.
    SingleQuoted,
    /// In double quotes, with escapes: text.
    DoubleQuoted,
    /// A literal block, `|`: text, every line as written.
    Literal,
}

/// How a collection is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Notation {
    /// A line for each entry: `key: value`, or `- item`.
    Block,
    /// In brackets or braces: `[a, b]`, `{a: 1}`.
    Flow,
}

/// Whether atomos's YAML holds `character` as it is, anywhere in a text:
/// every character but the controls -- a tab and a line feed excepted, a
/// carriage return included -- the byte order mark, which only begins a
/// text, and the noncharacters U+FFFE and U+FFFF. What a text cannot hold
/// as it is, a double-quoted scalar holds escaped.
#[must_use]
pub const fn holds(character: char) -> bool {
    !matches!(
        character,
        '\0'..='\u{8}' | '\u{b}'..='\u{1f}' | '\u{7f}'..='\u{9f}' | '\u{feff}' | '\u{fffe}' | '\u{ffff}'
    )
}

/// What receives a text's events, as they are read.
pub(crate) trait Sink<'a> {
    /// The next event.
    fn event(&mut self, event: Event<'a>, span: Span);
}

impl<'a> Sink<'a> for Vec<(Event<'a>, Span)> {
    fn event(&mut self, event: Event<'a>, span: Span) {
        self.push((event, span));
    }
}

/// Every event of `text`.
///
/// # Errors
///
/// [`Error`] where the text is not atomos's YAML, at the place.
pub fn read(text: &str) -> Result<Vec<(Event<'_>, Span)>, Error> {
    let mut events = Vec::new();
    parser::read(text, &mut events)?;
    Ok(events)
}

/// The events of a text as far as it reads, and where it stopped if it did.
#[derive(Debug, Clone, PartialEq)]
pub struct Prefix<'a> {
    /// The events read before it stopped: a collection it was inside is
    /// started and never ended.
    pub events: Vec<(Event<'a>, Span)>,
    /// Why it stopped, if it did.
    pub stopped: Option<Error>,
}

/// The events of `text` as far as it reads: every text has them, the empty
/// list where it stops at once.
#[must_use]
pub fn prefix(text: &str) -> Prefix<'_> {
    let mut events = Vec::new();
    let stopped = parser::read(text, &mut events).err();
    Prefix { events, stopped }
}

#[cfg(test)]
mod tests {
    use super::{Event, holds, prefix, read};

    #[test]
    fn events_come_in_the_order_of_where_they_begin() {
        // A comment after a value written as nothing, inside brackets
        // before their end, and on an empty block's header: each where it
        // stands in the text (found by the fuzz target `read_yaml`).
        for text in [
            "a: # c\n",
            "- # c\n",
            "a:\n# c\n",
            "{a: # c\n}\n",
            "[a # c\n]\n",
            "{a: 1 # c\n}\n",
            "a: | #\n",
            "a: | # c\n  x\nb: 1 # d\n",
            "{a: # c\n, b: # d\n}\n",
        ] {
            let events = read(text).expect(text);
            let starts: Vec<usize> = events.iter().map(|(_, span)| span.start).collect();
            assert!(starts.is_sorted(), "{text:?}: {events:?}");
            // Each comment once, however often the reader looked past it.
            let comments = events
                .iter()
                .filter(|(event, _)| matches!(event, Event::Comment(_)))
                .count();
            assert_eq!(comments, text.matches('#').count(), "{text:?}: {events:?}");
        }
    }

    #[test]
    fn an_empty_block_s_span_is_its_header_s_line() {
        let events = read("a: | # c\nb: 1\n").expect("reads");
        assert_eq!(events[2].1.range(), 3..8);
        let events = read("a: |-\nb: 1\n").expect("reads");
        assert_eq!(events[2].1.range(), 3..5);
    }

    #[test]
    fn a_refused_text_s_events_are_those_before_the_refusal_with_its_comments() {
        for text in ["a: 1 # c\n  b: 2\n", "a: | # c\n  x\n b: 1\n"] {
            let read = prefix(text);
            assert!(read.stopped.is_some(), "{text:?}");
            assert!(
                read.events
                    .iter()
                    .any(|(event, _)| *event == Event::Comment(" c")),
                "{text:?}: {:?}",
                read.events
            );
        }
    }

    #[test]
    fn what_a_text_holds_is_what_the_reader_reads() {
        for character in (0..=u32::from(char::MAX)).filter_map(char::from_u32) {
            if character == '\n' {
                continue;
            }
            let comment = format!("# {character}\n");
            assert_eq!(
                read(&comment).is_ok(),
                holds(character),
                "{character:?} in a comment"
            );
            let quoted = format!("'{character}'\n");
            assert_eq!(
                read(&quoted).is_ok(),
                holds(character) && character != '\'',
                "{character:?} in single quotes"
            );
        }
    }
}
