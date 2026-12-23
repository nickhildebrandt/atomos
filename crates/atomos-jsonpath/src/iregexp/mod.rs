// SPDX-License-Identifier: Apache-2.0

//! I-Regexp, the interoperable regular expression of RFC 9485, which
//! `JSONPath`'s `match` and `search` take (RFC 9535, sections 2.4.6 and
//! 2.4.7).
//!
//! A regexp is read by RFC 9485's grammar to the letter (section 3), with
//! XML Schema's meaning (section 4): `.` is any character but a line feed
//! and a carriage return, `\p{..}` and `\P{..}` name a General Category of
//! Unicode 18.0.0 or its major class, a class in brackets holds
//! characters, ranges and categories, and `^` and `$` are characters like
//! any other. The implementation is a checking one (section 3.1): what the
//! grammar refuses is refused, with where and why ([`Refusal`]).
//!
//! It is compiled to the program of a Thompson automaton and run by
//! following every state it can be in at once, so that a match takes time
//! linear in the text and in the program, never more, whatever the regexp
//! (section 8 asks implementations to be robust against regexps from
//! untrusted sources). A counted repetition is written out, copy by copy,
//! so a program is bounded: at most [`LARGEST_PROGRAM`] instructions,
//! `(a{1000}){1000}` refused rather than written out a million times. A
//! class is held once, however often its instructions are copied, as its
//! ranges sorted and merged and its distinct properties: whether it holds
//! a character is a binary search and at most 72 properties looked at,
//! however many items it was written with.

mod category;
mod class;
mod machine;
mod program;
mod reading;

use self::program::Program;
use crate::refusal::Refusal;
use crate::work::{Exceeded, Work};

/// The most instructions a regexp's program holds, its final match aside --
/// and each part of it, a group or a piece, even one a `{0}` around it
/// leaves out.
/// A step of the automaton follows at most this many states for each
/// character of the text, so a match of n characters takes at most n + 1
/// times this many steps; measured on a build machine, a program of about
/// two hundred instructions searches a mebibyte of text in well under a
/// second. The regexps of configurations and of the compliance
/// test suite take a few dozen; a counted repetition is what makes a
/// program large, and this bound refuses `(a{1000}){1000}` and
/// `a{10001}`, as RFC 9485's section 8 allows.
pub const LARGEST_PROGRAM: usize = 10_000;

/// An I-Regexp (RFC 9485), read and compiled.
#[derive(Debug, Clone)]
pub struct Regexp {
    /// Its program.
    program: Program,
}

impl Regexp {
    /// Read an I-Regexp.
    ///
    /// # Errors
    ///
    /// [`Refusal`], at the character the text stops being an I-Regexp at:
    /// one RFC 9485's grammar refuses, the class `[^]`, a range downwards,
    /// a quantifier whose least count is larger than its most, groups
    /// nested deeper than [`MOST_DEPTH`](crate::MOST_DEPTH), or a regexp
    /// whose program, or a part of it, would hold more than
    /// [`LARGEST_PROGRAM`] instructions.
    pub fn read(text: &str) -> Result<Self, Refusal> {
        let (node, classes) = reading::read(text)?;
        Ok(Self {
            program: Program::of(&node, classes),
        })
    }

    /// Whether the whole of `text` matches: RFC 9535's `match()`.
    #[must_use]
    pub fn is_match(&self, text: &str) -> bool {
        self.matches(text, true, &mut Work::unbounded())
            .is_ok_and(|matched| matched)
    }

    /// Whether a part of `text` matches, the empty part at any place among
    /// them: RFC 9535's `search()`.
    #[must_use]
    pub fn search(&self, text: &str) -> bool {
        self.matches(text, false, &mut Work::unbounded())
            .is_ok_and(|matched| matched)
    }

    /// Whether `text`, whole or in part, matches, each of the program's
    /// instructions a unit of `work`, and each state the automaton
    /// reaches one more.
    pub(crate) fn matches(
        &self,
        text: &str,
        whole: bool,
        work: &mut Work,
    ) -> Result<bool, Exceeded> {
        machine::run(&self.program, text, whole, work)
    }

    /// Whether `refusal`, of a text [`Regexp::read`] read, refuses an
    /// I-Regexp for a bound of this crate's, not for RFC 9485's grammar or
    /// its restrictions.
    pub(crate) fn beyond_bound(refusal: &Refusal) -> bool {
        [reading::LARGER, reading::DEEPER].contains(&refusal.expected())
    }
}

#[cfg(test)]
mod tests {
    use super::Regexp;

    /// Equivalence partition of how a class recurs in a program -- copied
    /// by a repetition, inside a repeated group beside another, of many
    /// items, or none at all -- oracle: the classes the regexp is written
    /// with, counted by hand; the program holds each once, however many of
    /// its instructions read it, so a class of many items repeated costs
    /// its items once, and still reads each of them.
    #[test]
    fn a_program_holds_each_class_once_however_often_a_repetition_copies_it() {
        let classes = |text: &str| {
            Regexp::read(text)
                .ok()
                .map(|regexp| regexp.program.classes.len())
        };
        assert_eq!(classes("[a-c]{1000}"), Some(1));
        assert_eq!(classes("(.|\\p{L}){3}[a-c]"), Some(3));
        assert_eq!(classes("abc"), Some(0));
        let many: String = (0x100..0x5000_u32)
            .step_by(2)
            .filter_map(char::from_u32)
            .collect();
        let written = format!("[{many}]{{1000}}");
        assert_eq!(classes(&written), Some(1));
        let read: String = many.chars().rev().take(1000).collect();
        assert!(Regexp::read(&written).is_ok_and(|regexp| regexp.is_match(&read)));
    }
}
