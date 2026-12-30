// SPDX-License-Identifier: Apache-2.0

//! What a search looks for: the text a person typed, each character for
//! itself or read as a regular expression, with its case -- compiled once
//! into the two lazy DFAs the search walks the chunks with, one forwards,
//! one backwards.

use std::ops::Range;

use regex_automata::MatchKind;
use regex_automata::hybrid::dfa::{self, DFA};
use regex_automata::nfa::thompson;
use regex_syntax::ast::{self, Ast};
use regex_syntax::hir::{Hir, translate};

use crate::literal::Literal;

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

/// Why a text cannot be searched for.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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
    /// the lazy DFA cannot follow over a text beyond ASCII.
    #[error(
        "the expression asks for a word boundary of Unicode's words, which is not searched for: \
         write (?-u:\\b) for one of ASCII's words"
    )]
    WordBoundary,
    /// The expression compiles to more than a search may hold.
    #[error(
        "the expression compiles to more than a search may hold: {} bytes of its automaton, {} of \
         its states each way",
        NFA_BYTES,
        CACHE_BYTES
    )]
    TooLarge,
}

/// The most an expression's automaton may take: regex's own default.
pub(crate) const NFA_BYTES: usize = 10 << 20;

/// The most a lazy DFA's states may take, each direction: regex's own
/// default. The states are made as the text needs them and dropped
/// together when they fill it; the search goes on.
pub(crate) const CACHE_BYTES: usize = 2 << 20;

/// The deepest an expression nests: regex-syntax's own default.
const NEST: u32 = 250;

/// A query compiled: the forward DFA, leftmost-first, and the reverse
/// DFA, every match, which finds a match's start from its end and the
/// starts of the matches before an offset.
#[derive(Debug, Clone)]
pub(crate) struct Compiled {
    /// Forwards, leftmost-first.
    pub(crate) forward: DFA,
    /// Backwards, every match.
    pub(crate) reverse: DFA,
    /// A literal's characters, which its search waits for the rarest of.
    pub(crate) literal: Option<Literal>,
    /// Whether it looks at the bytes around a place.
    pub(crate) looks: bool,
}

/// The lazy DFAs' configuration: the cache bounded, and never given up --
/// there is no other engine to fall back on, and a search that is too slow
/// is cancelled by the next query.
pub(crate) fn configuration() -> dfa::Config {
    DFA::config()
        .cache_capacity(CACHE_BYTES)
        .minimum_cache_clear_count(None)
}

/// `text` compiled as `syntax` reads it, with `case`.
///
/// # Errors
///
/// Why it cannot be searched for ([`Error`]).
pub(crate) fn compiled(
    text: &str,
    syntax: Syntax,
    case: Case,
    lazy: &dfa::Config,
) -> Result<Compiled, Error> {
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
    if hir.properties().look_set().contains_word_unicode() {
        return Err(Error::WordBoundary);
    }
    Ok(Compiled {
        forward: automaton(
            &hir,
            false,
            lazy.clone().match_kind(MatchKind::LeftmostFirst),
        )?,
        reverse: automaton(&hir, true, lazy.clone().match_kind(MatchKind::All))?,
        literal: (syntax == Syntax::Literal).then(|| Literal::of(text, insensitive)),
        looks: !hir.properties().look_set().is_empty(),
    })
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

/// The lazy DFA of `hir`, `reverse` or not, configured as `lazy`.
fn automaton(hir: &Hir, reverse: bool, lazy: dfa::Config) -> Result<DFA, Error> {
    let nfa = thompson::Compiler::new()
        .configure(
            thompson::Config::new()
                .reverse(reverse)
                .nfa_size_limit(Some(NFA_BYTES))
                .which_captures(thompson::WhichCaptures::None),
        )
        .build_from_hir(hir)
        .map_err(|_| Error::TooLarge)?;
    DFA::builder()
        .configure(lazy)
        .build_from_nfa(nfa)
        .map_err(|_| Error::TooLarge)
}

#[cfg(test)]
mod tests {
    use regex_syntax::ast;

    use super::{Case, Error, Syntax, capital, compiled, configuration};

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
    fn a_text_that_cannot_be_searched_for_is_refused_with_its_reason() {
        let refused = |text: &str, syntax: Syntax| {
            compiled(text, syntax, Case::Sensitive, &configuration()).expect_err("a refusal")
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
        assert!(compiled("ab(c", Syntax::Literal, Case::Sensitive, &configuration()).is_ok());
        assert_eq!(
            refused(r"\bword\b", Syntax::Expression),
            Error::WordBoundary
        );
        assert!(
            compiled(
                r"(?-u:\b)word",
                Syntax::Expression,
                Case::Sensitive,
                &configuration()
            )
            .is_ok()
        );
        assert_eq!(
            refused(r"(?:\w{100}){100}", Syntax::Expression),
            Error::TooLarge
        );
        let said = [
            Error::Empty,
            refused("a)", Syntax::Expression),
            Error::WordBoundary,
            Error::TooLarge,
        ]
        .map(|refusal| atomos_error::said(&refusal));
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
