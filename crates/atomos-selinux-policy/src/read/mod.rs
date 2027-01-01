// SPDX-License-Identifier: Apache-2.0

//! The reader of the policy's own text, and of nothing else.
//!
//! A program's part of the policy is to reach the policy's build step as
//! text, the step's input (atomos-modulekit's `Step::inputs`), so the step
//! (04-cilresolve) will read it back. It reads CIL's words as libsepol does, and the statements of
//! the policy's model ([`crate::Statement`]), each under the reason that
//! comes before it; then it prints what it read, and the text is taken
//! only if that is the text it was given, byte for byte. So one value has
//! one text, and a text written otherwise -- a blank more, another order,
//! a quoted name -- is refused, never read as though it were the same: at
//! the first word CIL's lexer refuses, else at the first statement outside
//! the model or its form, else at the first byte where the print differs.

mod lexer;
mod statement;

use std::collections::BTreeSet;

use atomos_text_location::{Lines, Location};

use crate::model::{Policy, Statement};
use crate::name::{Invalid, Reason};
use lexer::{Kind, Lexer};

pub use lexer::{MOST_DEPTH, SYMBOL_PUNCTUATION};

atomos_error::error! {
    /// A text refused: where, and why.
    #[error("the policy's text at {at}: {refused}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// Where the text is refused.
        pub at: Location,
        /// Why.
        pub refused: Refused,
    }
}

atomos_error::error! {
    /// Why a text is refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// A character CIL does not read.
        #[error(
            "{0:?} is no character of CIL: a symbol is ASCII letters, digits and {punctuation}", .0, punctuation = SYMBOL_PUNCTUATION
        )]
        Character(char),
        /// A quoted string not closed on its line.
        #[error("a quoted string is not closed on its line: end it with `\"`")]
        Unquoted,
        /// A `)` that closes nothing.
        #[error("`)` closes no list: take it away")]
        Unopened,
        /// A `(` never closed.
        #[error("this list is never closed: end it with `)`")]
        Unclosed,
        /// Lists nested deeper than [`MOST_DEPTH`].
        #[error("lists nest deeper than {MOST_DEPTH} here, deeper than any statement of the policy")]
        Depth,
        /// A comment inside a statement.
        #[error("a comment inside a statement: a reason stands on its own line before its statements")]
        Comment,
        /// A word outside every statement.
        #[error("a word outside every statement: a statement is a list, `(keyword ...)`")]
        Word,
        /// A statement before the first reason.
        #[error("a statement before any reason: begin with `; ` and the reason it is in the policy")]
        Reasonless,
        /// A list that is no statement.
        #[error("this list begins with no keyword: a statement is `(keyword ...)`")]
        Keywordless,
        /// A policy capability libsepol does not know.
        #[error(
            "`{0}` is no policy capability libsepol 3.12.2 knows: name one it knows, as \
             `network_peer_controls`"
        )]
        Capability(String),
        /// A keyword of no statement of the policy's model: CIL's
        /// conveniences, and what an image's policy may not hold.
        #[error(
            "`{0}` is no statement of a policy atomos writes: \
             its model holds what its description and its base state, and nothing else"
        )]
        Unwritten(String),
        /// A statement not written in its form.
        #[error("this `{keyword}` is not written `{form}`")]
        Form {
            /// The statement's keyword.
            keyword: &'static str,
            /// Its form.
            form: &'static str,
        },
        /// A port that is no number from 0 to 65535.
        #[error("`{0}` is no port: write a number from 0 to 65535")]
        Port(String),
        /// A value refused by its type.
        #[error("{0}")]
        Value(Invalid),
        /// A text atomos would print otherwise.
        #[error("atomos prints this otherwise: here it prints `{0}`")]
        Otherwise(String),
        /// A text that goes on where atomos's print of it ends.
        #[error("atomos's print of this policy ends here: take away what follows")]
        Longer,
    }
}

/// A refusal at a byte of the text, before its place is said as a line and
/// a column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fault {
    at: usize,
    refused: Refused,
}

impl Fault {
    /// The refusal `refused` at byte `at` of the text, which the reader
    /// places by line and column once it ends.
    pub(crate) fn new(at: usize, refused: Refused) -> Self {
        Self { at, refused }
    }
}

impl Policy {
    /// The policy `text` holds, as [`Policy::text`] prints it.
    ///
    /// # Errors
    ///
    /// [`Error`] where `text` is no policy, or is not written as atomos
    /// prints the policy it holds: at the first word CIL's lexer refuses,
    /// else at the first statement outside the model or its form, else at
    /// the first byte where the print differs.
    pub fn read(text: &str) -> Result<Self, Error> {
        read(text).map_err(|fault| Error {
            at: Lines::of(text).location(fault.at),
            refused: fault.refused,
        })
    }
}

fn read(text: &str) -> Result<Policy, Fault> {
    let mut policy = Policy::new();
    // The reason read last and the statements read under it, added to the
    // policy whole when the next reason begins.
    let mut part: Option<(Reason, BTreeSet<Statement>)> = None;
    for node in Lexer::new(text).lex()? {
        match node.kind {
            Kind::Comment(comment) => {
                let said = comment.strip_prefix(' ').unwrap_or(&comment);
                let reason = Reason::read(said)
                    .map_err(|invalid| Fault::new(node.at, Refused::Value(invalid)))?;
                if let Some((reason, statements)) = part.replace((reason, BTreeSet::new())) {
                    policy.extend(reason, statements);
                }
            }
            Kind::Atom(_) => return Err(Fault::new(node.at, Refused::Word)),
            Kind::List(items) => {
                let Some((_, statements)) = part.as_mut() else {
                    return Err(Fault::new(node.at, Refused::Reasonless));
                };
                statements.insert(statement::statement(node.at, &items)?);
            }
        }
    }
    if let Some((reason, statements)) = part {
        policy.extend(reason, statements);
    }
    let printed = policy.text();
    if printed == text {
        return Ok(policy);
    }
    let differs = printed
        .bytes()
        .zip(text.bytes())
        .position(|(printed, given)| printed != given)
        .unwrap_or_else(|| printed.len().min(text.len()));
    if differs == printed.len() {
        return Err(Fault::new(differs, Refused::Longer));
    }
    let line_start = printed[..differs].rfind('\n').map_or(0, |at| at + 1);
    let line_end = printed[differs..]
        .find('\n')
        .map_or(printed.len(), |length| differs + length);
    Err(Fault::new(
        differs,
        Refused::Otherwise(printed[line_start..line_end].to_owned()),
    ))
}

#[cfg(test)]
mod tests {
    use atomos_text_location::Location;

    use super::{Error, Refused};
    use crate::model::{Access, Policy, Statement, Target};
    use crate::name::{Invalid, Name, NameSet};

    fn refusal(text: &str) -> Error {
        Policy::read(text).expect_err("refused")
    }

    /// Verifies: M4.311. Technique: partition. Oracle: relation.
    #[test]
    fn a_text_as_atomos_prints_it_is_read_as_its_policy() {
        let text = "; unbound: places.state\n(type unbound_t)\n(allow unbound_t self (file (read)))\n\n; zed: the base\n(type zed_t)\n";
        let policy = Policy::read(text).expect("as printed");
        assert_eq!(policy.text(), text);
        let reasons: Vec<_> = policy.parts().map(|(reason, _)| reason.text()).collect();
        assert_eq!(reasons, ["unbound: places.state", "zed: the base"]);
        assert!(policy.statements().any(|statement| {
            *statement
                == Statement::Access {
                    access: Access::Allow,
                    source: Name::new("unbound_t").expect("a name"),
                    target: Target::Itself,
                    class: Name::new("file").expect("a name"),
                    permissions: NameSet::new([Name::new("read").expect("a name")]).expect("a set"),
                }
        }));
        assert_eq!(Policy::read("").expect("nothing"), Policy::new());
    }

    /// The comment line of one reason of the base, 14 bytes.
    const BASE: &str = "; the base: a\n";

    /// Verifies: M4.311. Technique: partition. Oracle: specification.
    #[test]
    fn a_text_written_otherwise_is_refused_where_it_differs() {
        let error = refusal(&format!("{BASE}(type  b)\n"));
        assert_eq!(error.at, Location::new(2, 7, 20));
        assert_eq!(error.refused, Refused::Otherwise("(type b)".to_owned()));
        assert_eq!(
            error.to_string(),
            "the policy's text at line 2, column 7: atomos prints this otherwise: here it prints `(type b)`"
        );
        let error = refusal(&format!("{BASE}(type \"b\")\n"));
        assert_eq!(error.at, Location::new(2, 7, 20));
        let error = refusal(&format!("{BASE}(type b)\n\n"));
        assert_eq!(error.at, Location::new(3, 1, 23));
        assert_eq!(error.refused, Refused::Longer);
        assert_eq!(
            refusal(&format!("{BASE}(type b)")),
            Error {
                at: Location::new(2, 9, 22),
                refused: Refused::Otherwise("(type b)".to_owned())
            }
        );
        assert_eq!(
            refusal(";the base: a\n(type b)\n"),
            Error {
                at: Location::new(1, 2, 1),
                refused: Refused::Otherwise("; the base: a".to_owned())
            }
        );
        assert_eq!(
            refusal(&format!("{BASE}(type c)\n(type b)\n")),
            Error {
                at: Location::new(2, 7, 20),
                refused: Refused::Otherwise("(type b)".to_owned())
            }
        );
    }

    /// Verifies: M4.311. Technique: partition. Oracle: specification.
    #[test]
    fn a_text_out_of_order_is_refused_at_its_first_reason_or_word() {
        assert_eq!(
            refusal("(type b)\n"),
            Error {
                at: Location::new(1, 1, 0),
                refused: Refused::Reasonless
            }
        );
        assert_eq!(
            refusal(&format!("{BASE}type\n")),
            Error {
                at: Location::new(2, 1, 14),
                refused: Refused::Word
            }
        );
        assert_eq!(
            refusal("; \n"),
            Error {
                at: Location::new(1, 1, 0),
                refused: Refused::Value(Invalid::ReasonForm(String::new()))
            }
        );
        assert_eq!(
            refusal(&format!("{BASE}(type b)\n(type b)\n")),
            Error {
                at: Location::new(3, 1, 23),
                refused: Refused::Longer
            }
        );
        assert_eq!(
            refusal(&format!("{BASE}(classorder ())\n")),
            Error {
                at: Location::new(2, 13, 26),
                refused: Refused::Value(Invalid::EmptySet)
            }
        );
        assert_eq!(
            refusal(&format!("{BASE}(type b))\n")).to_string(),
            "the policy's text at line 2, column 9: `)` closes no list: take it away"
        );
        // A reason with no statement under it holds nothing.
        assert_eq!(
            refusal(BASE),
            Error {
                at: Location::new(1, 1, 0),
                refused: Refused::Longer
            }
        );
    }

    /// Verifies: M4.311. Technique: partition. Oracle: specification
    /// (every refusal's text says what to do).
    #[test]
    fn every_refusal_says_what_to_do() {
        let said: Vec<String> = [
            Refused::Character('\\'),
            Refused::Unquoted,
            Refused::Unclosed,
            Refused::Depth,
            Refused::Comment,
            Refused::Keywordless,
            Refused::Unwritten("typepermissive".to_owned()),
            Refused::Form {
                keyword: "type",
                form: "(type name)",
            },
            Refused::Port("x".to_owned()),
            Refused::Reasonless,
            Refused::Word,
            Refused::Capability("x".to_owned()),
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "'\\\\' is no character of CIL: a symbol is ASCII letters, digits and [].@=/*-_$%+!|&^:~`#{}'<>?,",
                "a quoted string is not closed on its line: end it with `\"`",
                "this list is never closed: end it with `)`",
                "lists nest deeper than 14 here, deeper than any statement of the policy",
                "a comment inside a statement: a reason stands on its own line before its statements",
                "this list begins with no keyword: a statement is `(keyword ...)`",
                "`typepermissive` is no statement of a policy atomos writes: its model holds what its description and its base state, and nothing else",
                "this `type` is not written `(type name)`",
                "`x` is no port: write a number from 0 to 65535",
                "a statement before any reason: begin with `; ` and the reason it is in the policy",
                "a word outside every statement: a statement is a list, `(keyword ...)`",
                "`x` is no policy capability libsepol 3.12.2 knows: name one it knows, as `network_peer_controls`",
            ]
        );
    }
}
