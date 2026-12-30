// SPDX-License-Identifier: Apache-2.0

//! CIL's words, read as libsepol's lexer reads them (`cil_lexer.l`, 3.12.2),
//! into the lists they make.
//!
//! A symbol is ASCII letters, digits and the characters of
//! [`SYMBOL_PUNCTUATION`]; a quoted string runs to the next double quote on
//! its line; a comment runs from `;` to the end of its line; blanks are
//! spaces, tabs, line feeds and carriage returns. Every other character is
//! refused where it stands. The lists nest at most [`MOST_DEPTH`] deep.

use super::{Fault, Refused};
use crate::constraint::MOST_NESTING;

/// The characters besides letters and digits a CIL symbol may hold
/// (`spec_char`, `cil_lexer.l`).
pub const SYMBOL_PUNCTUATION: &str = "[].@=/*-_$%+!|&^:~`#{}'<>?,";

/// The deepest the lists of a text nest: a statement, the constraint inside
/// it nested [`MOST_NESTING`] deep, and the list of types its innermost
/// comparison names. A context's range and level reach five.
pub const MOST_DEPTH: usize = MOST_NESTING + 2;

/// One thing a text holds at its outermost or inside a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Node {
    /// Where it begins, in bytes.
    pub(super) at: usize,
    /// What it is.
    pub(super) kind: Kind,
}

/// What a [`Node`] is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Kind {
    /// A symbol or a quoted string's content: CIL reads both alike.
    Atom(String),
    /// A list.
    List(Vec<Node>),
    /// A comment's text after its `;`.
    Comment(String),
}

/// The lexer of one text.
#[derive(Debug)]
pub(super) struct Lexer<'a> {
    text: &'a str,
}

impl<'a> Lexer<'a> {
    /// The lexer of `text`.
    pub(super) fn new(text: &'a str) -> Self {
        Self { text }
    }

    /// The text's outermost nodes, each list holding its own.
    pub(super) fn lex(&self) -> Result<Vec<Node>, Fault> {
        let bytes = self.text.as_bytes();
        // The lists not yet closed: where each opened, and what it holds.
        let mut open: Vec<(usize, Vec<Node>)> = Vec::new();
        let mut outermost = Vec::new();
        let mut at = 0;
        while let Some(&byte) = bytes.get(at) {
            let start = at;
            let node = match byte {
                b' ' | b'\t' | b'\n' | b'\r' => {
                    at += 1;
                    continue;
                }
                b'(' => {
                    if open.len() == MOST_DEPTH {
                        return Err(Fault::new(at, Refused::Depth));
                    }
                    open.push((at, Vec::new()));
                    at += 1;
                    continue;
                }
                b')' => {
                    let Some((opened, nodes)) = open.pop() else {
                        return Err(Fault::new(at, Refused::Unopened));
                    };
                    at += 1;
                    Node {
                        at: opened,
                        kind: Kind::List(nodes),
                    }
                }
                b';' => {
                    let end = line_end(bytes, at);
                    let comment = &self.text[at + 1..end];
                    at = end;
                    Node {
                        at: start,
                        kind: Kind::Comment(comment.to_owned()),
                    }
                }
                b'"' => {
                    let end = bytes[at + 1..]
                        .iter()
                        .position(|&byte| matches!(byte, b'"' | b'\n' | b'\0'))
                        .map(|length| at + 1 + length);
                    match end {
                        Some(end) if bytes[end] == b'"' => {
                            let content = &self.text[at + 1..end];
                            at = end + 1;
                            Node {
                                at: start,
                                kind: Kind::Atom(content.to_owned()),
                            }
                        }
                        _ => return Err(Fault::new(at, Refused::Unquoted)),
                    }
                }
                _ if is_symbol(byte) => {
                    let length = bytes[at..]
                        .iter()
                        .position(|&byte| !is_symbol(byte))
                        .unwrap_or(bytes.len() - at);
                    let symbol = &self.text[at..at + length];
                    at += length;
                    Node {
                        at: start,
                        kind: Kind::Atom(symbol.to_owned()),
                    }
                }
                _ => {
                    let character = self.text[at..].chars().next().unwrap_or('\u{fffd}');
                    return Err(Fault::new(at, Refused::Character(character)));
                }
            };
            match open.last_mut() {
                Some((_, nodes)) => nodes.push(node),
                None => outermost.push(node),
            }
        }
        match open.last() {
            Some(&(opened, _)) => Err(Fault::new(opened, Refused::Unclosed)),
            None => Ok(outermost),
        }
    }
}

/// Whether `byte` may stand in a symbol.
fn is_symbol(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || SYMBOL_PUNCTUATION.as_bytes().contains(&byte)
}

/// Where the line holding `at` ends: its line feed, or the text's end.
fn line_end(bytes: &[u8], at: usize) -> usize {
    bytes[at..]
        .iter()
        .position(|&byte| byte == b'\n')
        .map_or(bytes.len(), |length| at + length)
}

#[cfg(test)]
mod tests {
    use atomos_testkit::decision_table::{Condition, Pair, judge};

    use super::{Kind, Lexer, MOST_DEPTH, Node, is_symbol};
    use crate::read::{Fault, Refused};

    fn atom(at: usize, text: &str) -> Node {
        Node {
            at,
            kind: Kind::Atom(text.to_owned()),
        }
    }

    /// Verifies: M4.311. Technique: partition. Oracle: specification
    /// (`cil_lexer.l`).
    #[test]
    fn symbols_quoted_strings_comments_and_lists_are_read_where_they_stand() {
        let nodes = Lexer::new("; why\n(a \"b c\" d.e)\t\r\n")
            .lex()
            .expect("read");
        assert_eq!(
            nodes,
            [
                Node {
                    at: 0,
                    kind: Kind::Comment(" why".to_owned())
                },
                Node {
                    at: 6,
                    kind: Kind::List(vec![atom(7, "a"), atom(9, "b c"), atom(15, "d.e")])
                },
            ]
        );
        assert_eq!(
            Lexer::new("x;").lex().expect("read"),
            [
                atom(0, "x"),
                Node {
                    at: 1,
                    kind: Kind::Comment(String::new())
                }
            ]
        );
        let punctuation = "[].@=/*-_$%+!|&^:~`#{}'<>?,";
        assert_eq!(
            Lexer::new(punctuation).lex().expect("one symbol"),
            [atom(0, punctuation)]
        );
    }

    /// Verifies: M4.311. Technique: partition. Oracle: specification
    /// (`cil_lexer.l`, `cil_parser.c`).
    #[test]
    fn what_cil_cannot_read_is_refused_where_it_stands() {
        assert_eq!(
            Lexer::new("(a \\)").lex(),
            Err(Fault::new(3, Refused::Character('\\')))
        );
        assert_eq!(
            Lexer::new("a\u{e9}").lex(),
            Err(Fault::new(1, Refused::Character('\u{e9}')))
        );
        assert_eq!(
            Lexer::new("(a \"b\n\")").lex(),
            Err(Fault::new(3, Refused::Unquoted))
        );
        assert_eq!(
            Lexer::new("\"b").lex(),
            Err(Fault::new(0, Refused::Unquoted))
        );
        assert_eq!(
            Lexer::new("\"b\0\"").lex(),
            Err(Fault::new(0, Refused::Unquoted))
        );
        assert_eq!(
            Lexer::new("(a))").lex(),
            Err(Fault::new(3, Refused::Unopened))
        );
        assert_eq!(
            Lexer::new("(a (b)").lex(),
            Err(Fault::new(0, Refused::Unclosed))
        );
    }

    /// Verifies: M4.311. Technique: boundary. Oracle: specification
    /// (C-DEPTH-1).
    #[test]
    fn lists_nest_to_the_bound_and_no_deeper() {
        let nested = |depth: usize| format!("{}{}", "(".repeat(depth), ")".repeat(depth));
        let depth_of = |text: &str| {
            let mut nodes = Lexer::new(text).lex().expect("within the bound");
            let mut depth = 0;
            while let Some(Node {
                kind: Kind::List(inner),
                ..
            }) = nodes.pop()
            {
                depth += 1;
                nodes = inner;
            }
            depth
        };
        assert_eq!(depth_of(&nested(MOST_DEPTH - 1)), MOST_DEPTH - 1);
        assert_eq!(depth_of(&nested(MOST_DEPTH)), MOST_DEPTH);
        assert_eq!(
            Lexer::new(&nested(MOST_DEPTH + 1)).lex(),
            Err(Fault::new(MOST_DEPTH, Refused::Depth))
        );
    }

    /// Verifies: M4.311. Technique: decision-table, exhaustive. Oracle:
    /// specification (`cil_lexer.l` 3.12.2: `symbol` is `digit`, `alpha` and
    /// `spec_char`, copied here from the grammar, not from the code). Every
    /// byte a rule; the two operands of the decision -- a letter or digit,
    /// and a mark of `spec_char` -- are disjoint, so each decides by its
    /// pair against a byte of neither: `a` and `\`, `.` and `\`.
    #[test]
    fn a_byte_is_of_a_symbol_as_cil_s_lexer_says() {
        let names: Vec<String> = (0..=u8::MAX).map(|byte| format!("{byte:#04x}")).collect();
        let levels: Vec<&str> = names.iter().map(String::as_str).collect();
        let conditions = [Condition {
            name: "byte",
            levels: &levels,
        }];
        let byte = |rule: &[usize]| u8::try_from(rule[0]).expect("a byte");
        let judged = judge(
            &conditions,
            |rule| is_symbol(byte(rule)),
            |rule| {
                let byte = byte(rule);
                byte.is_ascii_digit()
                    || byte.is_ascii_alphabetic()
                    || br"[].@=/*-_$%+-!|&^:~`#{}'<>?,".contains(&byte)
            },
        )
        .expect("the grammar's verdict");
        assert_eq!(judged.rules(), 256);
        assert_eq!(
            judged.pair("byte"),
            Ok(Some(Pair {
                condition: "byte".to_owned(),
                one: "byte=0x00".to_owned(),
                other: "byte=0x21".to_owned(),
            }))
        );
        let neither = is_symbol(b'\\');
        assert!(!neither);
        assert_ne!(is_symbol(b'a'), neither, "a letter decides");
        assert_ne!(is_symbol(b'.'), neither, "a mark decides");
    }
}
