// SPDX-License-Identifier: Apache-2.0

//! A query, as a person types it into a find bar (decision 0453, the
//! desktop rulebook's R23.19): the text typed, each character for itself
//! or read as a regular expression in regex-syntax's grammar, with its
//! case -- smart case as the Console searches -- read into the one program
//! form ([`Expression`]) as every dialect of the crate is.
//!
//! The grammar is regex's own: Unicode's classes and simple case folding,
//! `^` and `$` at each line's start and end, a carriage return before a
//! line feed no part of a line. A word boundary of Unicode's words is
//! refused ([`Error::WordBoundary`]): it needs more than the byte on each
//! side of a place, and no runner of the crate decides it; `(?-u:\b)`,
//! ASCII's, is read.

use std::ops::Range;

use regex_syntax::ast::{self, Ast};
use regex_syntax::hir::{ClassUnicode, ClassUnicodeRange, translate};

use crate::program::Expression;

/// How the text typed is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Syntax {
    /// Each character stands for itself: `a.b` finds `a.b`, as the
    /// Console searches.
    Literal,
    /// A regular expression in regex-syntax's grammar, `^` and `$` at
    /// each line's start and end.
    Expression,
}

/// Whether case counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Case {
    /// As typed.
    Sensitive,
    /// Any case, by Unicode's simple case folding.
    Insensitive,
    /// Any case unless the text typed holds a capital letter of its own, as
    /// the Console searches: in an expression its letters alone count, never
    /// a class's name such as `\S`.
    Smart,
}

/// The most a query's automaton may take: regex's own default.
pub const PROGRAM_BYTES: usize = 10 << 20;

/// The most the states a search of a query makes may take, each direction
/// it reads in: regex's own default. The states are made as the text needs
/// them and dropped together when they fill it; the search goes on.
pub const CACHE_BYTES: usize = 2 << 20;

/// The deepest an expression nests: regex-syntax's own default.
const NEST: u32 = 250;

atomos_error::error! {
    /// Why a text cannot be searched for.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Nothing was typed.
        #[error("there is nothing to search for")]
        Empty,
        /// The expression breaks its grammar.
        #[error("the expression is malformed at bytes {}..{}: {why}", at.start, at.end)]
        Malformed {
            /// Where in the text typed, in bytes.
            at: Range<usize>,
            /// What its grammar says.
            why: String,
        },
        /// The expression asks for a word boundary by Unicode's words, which
        /// no runner follows over a text beyond ASCII.
        #[error(
            "the expression asks for a word boundary of Unicode's words, which is not searched for: \
             write (?-u:\\b) for one of ASCII's words"
        )]
        WordBoundary,
        /// The expression compiles to more than a search may hold.
        #[error(
            "the expression compiles to more than a search may hold: {} bytes of its automaton, {} of \
             its states each way",
            PROGRAM_BYTES,
            CACHE_BYTES
        )]
        TooLarge,
    }
}

/// A query read: its expression, and what a search of it may use beside --
/// a literal's characters in their forms, whether it reads the bytes
/// around a place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// The expression in the one program form.
    expression: Expression,
    /// A literal's characters, each in the forms its case lets it take.
    forms: Option<Vec<Vec<char>>>,
    /// Whether it looks at the bytes around a place.
    looks: bool,
}

impl Query {
    /// The query's expression in the one program form.
    #[must_use]
    pub fn expression(&self) -> &Expression {
        &self.expression
    }

    /// A literal's characters, in their order, each as the forms its case
    /// lets it take -- the character itself, or, case ignored, each its
    /// simple case folding gives, `k` as `k`, `K` and KELVIN SIGN; none for
    /// an expression.
    #[must_use]
    pub fn forms(&self) -> Option<&[Vec<char>]> {
        self.forms.as_deref()
    }

    /// Whether the query looks at the bytes around a place -- a line's start
    /// or end, a word's border --, so that a search reads the byte before
    /// its start and the one after its end.
    #[must_use]
    pub fn looks(&self) -> bool {
        self.looks
    }
}

/// Reads `text` as `syntax` reads it, with `case`.
///
/// # Errors
///
/// Why it cannot be searched for: nothing typed, an expression malformed
/// or one that asks for a word boundary of Unicode's words ([`Error`]).
pub fn read(text: &str, syntax: Syntax, case: Case) -> Result<Query, Error> {
    if text.is_empty() {
        return Err(Error::Empty);
    }
    let pattern = match syntax {
        Syntax::Literal => regex_syntax::escape(text),
        Syntax::Expression => text.to_owned(),
    };
    let tree = ast::parse::ParserBuilder::new()
        .nest_limit(NEST)
        .build()
        .parse(&pattern)
        .map_err(|error| malformed(error.span(), error.kind()))?;
    let insensitive = match case {
        Case::Sensitive => false,
        Case::Insensitive => true,
        Case::Smart => !capital(&tree),
    };
    let hir = translate::TranslatorBuilder::new()
        .case_insensitive(insensitive)
        .multi_line(true)
        .crlf(true)
        .build()
        .translate(&pattern, &tree)
        .map_err(|error| malformed(error.span(), error.kind()))?;
    let looks = hir.properties().look_set();
    if looks.contains_word_unicode() {
        return Err(Error::WordBoundary);
    }
    Ok(Query {
        forms: (syntax == Syntax::Literal).then(|| forms(text, insensitive)),
        looks: !looks.is_empty(),
        expression: Expression::new(hir, false),
    })
}

/// The characters of `text`, each in its forms of either case where
/// `insensitive`.
fn forms(text: &str, insensitive: bool) -> Vec<Vec<char>> {
    text.chars()
        .map(|character| {
            let mut class = ClassUnicode::new([ClassUnicodeRange::new(character, character)]);
            if insensitive {
                class.case_fold_simple();
            }
            class
                .iter()
                .flat_map(|range| range.start()..=range.end())
                .collect()
        })
        .collect()
}

/// A refusal of the grammar at `span`, saying `why`.
fn malformed(span: &ast::Span, why: &impl ToString) -> Error {
    Error::Malformed {
        at: span.start.offset..span.end.offset,
        why: why.to_string(),
    }
}

/// Whether `tree` writes a capital letter: a literal, or one in a class
/// or as a range's end.
fn capital(tree: &Ast) -> bool {
    let Ok(capital) = ast::visit(tree, Capital(false));
    capital
}

/// The visitor [`capital`] walks the tree with.
struct Capital(bool);

impl ast::Visitor for Capital {
    type Output = bool;
    type Err = std::convert::Infallible;

    fn finish(self) -> Result<bool, Self::Err> {
        Ok(self.0)
    }

    fn visit_pre(&mut self, tree: &Ast) -> Result<(), Self::Err> {
        if let Ast::Literal(literal) = tree {
            self.0 |= literal.c.is_uppercase();
        }
        Ok(())
    }

    fn visit_class_set_item_pre(&mut self, item: &ast::ClassSetItem) -> Result<(), Self::Err> {
        match item {
            ast::ClassSetItem::Literal(literal) => self.0 |= literal.c.is_uppercase(),
            ast::ClassSetItem::Range(range) => {
                self.0 |= range.start.c.is_uppercase() || range.end.c.is_uppercase();
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use regex_syntax::ast;

    use super::{Case, Error, Syntax, capital, read};

    /// Whether smart case writes a capital letter in `text` read as
    /// `syntax`: the decision between folding and not.
    fn written(text: &str, syntax: Syntax) -> bool {
        let pattern = match syntax {
            Syntax::Literal => regex_syntax::escape(text),
            Syntax::Expression => text.to_owned(),
        };
        capital(&ast::parse::Parser::new().parse(&pattern).expect("a tree"))
    }

    /// Verifies: R23.19. Technique: partition. Oracle: specification.
    #[test]
    fn smart_case_counts_the_capital_letters_written_and_no_class_s_name() {
        // A literal of small letters, of a capital, of no letter at all.
        assert!(!written("make install", Syntax::Literal));
        assert!(written("Make", Syntax::Literal));
        assert!(!written("12:30", Syntax::Literal));
        // A capital beyond ASCII counts as one.
        assert!(written("\u{C4}rger", Syntax::Literal));
        // In an expression a class's name is no letter written, but a
        // capital in a class, at a range's end or as an escape is.
        assert!(!written(r"\S+ error", Syntax::Expression));
        assert!(!written(r"\W\D\p{Lu}x", Syntax::Expression));
        assert!(written("[A]x", Syntax::Expression));
        assert!(written("[A-z]x", Syntax::Expression));
        assert!(written("[0-Z]x", Syntax::Expression));
        assert!(written(r"\x41x", Syntax::Expression));
        assert!(!written("[[:alpha:]]x", Syntax::Expression));
    }

    /// Verifies: R23.19. Technique: partition. Oracle: specification.
    #[test]
    fn a_literal_s_characters_take_the_forms_their_case_folding_gives() {
        let forms = |text: &str, case: Case| {
            read(text, Syntax::Literal, case)
                .expect("a literal")
                .forms()
                .expect("a literal's forms")
                .to_vec()
        };
        // `k` as `K`, `k` and KELVIN SIGN; smart case folds a small letter.
        assert_eq!(forms("k", Case::Smart), [vec!['K', 'k', '\u{212A}']]);
        // A capital makes smart case sensitive: each character its own form.
        assert_eq!(forms("Ka", Case::Smart), [vec!['K'], vec!['a']]);
        assert_eq!(forms("\u{E4}", Case::Sensitive), [vec!['\u{E4}']]);
        // A character without a case has one form either way.
        assert_eq!(forms("7", Case::Insensitive), [vec!['7']]);
        // An expression has none.
        assert_eq!(
            read("k", Syntax::Expression, Case::Smart)
                .expect("an expression")
                .forms(),
            None
        );
    }

    /// Verifies: R23.19. Technique: partition. Oracle: specification.
    #[test]
    fn a_text_that_cannot_be_searched_for_is_refused_with_its_reason() {
        let refused = |text: &str, syntax: Syntax| {
            read(text, syntax, Case::Sensitive).expect_err("a refusal")
        };
        assert_eq!(refused("", Syntax::Literal), Error::Empty);
        assert_eq!(refused("", Syntax::Expression), Error::Empty);
        // Where the grammar breaks, by its parser and by its translator.
        assert!(matches!(
            refused("ab(c", Syntax::Expression),
            Error::Malformed { at, .. } if at == (2..3)
        ));
        assert!(matches!(
            refused(r"x\p{Nonsense}", Syntax::Expression),
            Error::Malformed { at, .. } if at == (1..13)
        ));
        // A literal is never malformed: its syntax is escaped.
        assert!(read("ab(c", Syntax::Literal, Case::Sensitive).is_ok());
        assert_eq!(
            refused(r"\bword\b", Syntax::Expression),
            Error::WordBoundary
        );
        let ascii = read(r"(?-u:\b)word", Syntax::Expression, Case::Sensitive);
        assert!(ascii.expect("an ASCII word boundary").looks());
        assert!(
            !read("word", Syntax::Expression, Case::Sensitive)
                .expect("a word")
                .looks()
        );
        let said = [
            Error::Empty,
            refused("a)", Syntax::Expression),
            Error::WordBoundary,
            Error::TooLarge,
        ]
        .map(|refusal| refusal.to_string());
        assert_eq!(
            said,
            [
                "there is nothing to search for",
                "the expression is malformed at bytes 1..2: unopened group",
                "the expression asks for a word boundary of Unicode's words, which is not \
                 searched for: write (?-u:\\b) for one of ASCII's words",
                "the expression compiles to more than a search may hold: 10485760 bytes of its \
                 automaton, 2097152 of its states each way",
            ]
        );
    }
}
