// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/equation.vala`, `lib/math-equation.vala`; ported to Rust,
//! one value carrying the kind, the message and the span.
//!
//! Why an evaluation has no value: the kinds of lib/equation.vala's
//! `ErrorCode`, the message a person reads and the characters of the
//! expression it is about.
//!
//! Upstream kept the kind in the parser, the message of a failed number
//! operation in a static field every thread shared, and turned both into the
//! status line's text in lib/math-equation.vala. Here one value carries all
//! three, the text already the status line's message: the kind is what a
//! program and a test decide by, the text what a person reads.

use std::ops::Range;

use atomos_gettext::Message;

use crate::text::{self, Text};

/// What kind of failure an evaluation ended in (upstream's `ErrorCode`,
/// without the currencies' `UNKNOWN_RATE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// The expression is not of the language, or an operation was asked of
    /// what it cannot take (`INVALID`).
    Invalid,
    /// A variable the expression names is not defined (`UNKNOWN_VARIABLE`).
    UnknownVariable,
    /// A function the expression calls is not defined (`UNKNOWN_FUNCTION`).
    UnknownFunction,
    /// A conversion between units of two categories, or to no base
    /// (`UNKNOWN_CONVERSION`).
    UnknownConversion,
    /// A unit the conversion names is not defined (`UNKNOWN_UNIT`).
    UnknownUnit,
    /// A mathematical operation is undefined for its operands, or the lexer
    /// found a malformed number (`MP`).
    Mathematical,
    /// The deadline passed, or the program cancelled the evaluation
    /// (`TIMED_OUT`).
    TimedOut,
    /// The evaluation needed more than its budget allows (`RESOURCE_LIMIT`).
    ResourceLimit,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Self; 8] = [
        Self::Invalid,
        Self::UnknownVariable,
        Self::UnknownFunction,
        Self::UnknownConversion,
        Self::UnknownUnit,
        Self::Mathematical,
        Self::TimedOut,
        Self::ResourceLimit,
    ];

    /// The kind as upstream's `ErrorCode` names it, the word the test tables
    /// write.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Invalid => "INVALID",
            Self::UnknownVariable => "UNKNOWN_VARIABLE",
            Self::UnknownFunction => "UNKNOWN_FUNCTION",
            Self::UnknownConversion => "UNKNOWN_CONVERSION",
            Self::UnknownUnit => "UNKNOWN_UNIT",
            Self::Mathematical => "MP",
            Self::TimedOut => "TIMED_OUT",
            Self::ResourceLimit => "RESOURCE_LIMIT",
        }
    }
}

/// An evaluation's failure: its kind, the status line's message, and the
/// characters of the expression it is about, where it is about some.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{text}")]
pub struct Error {
    /// What kind of failure it is.
    pub kind: Kind,
    /// What the status line says.
    pub text: Text,
    /// The characters of the expression the failure is about, counted in
    /// Unicode scalar values from the start of the input.
    pub span: Option<Range<usize>>,
}

impl Error {
    /// A failure of a number operation: undefined for its operands.
    #[must_use]
    pub fn mathematical(message: Message) -> Self {
        Self {
            kind: Kind::Mathematical,
            text: Text::of(message),
            span: None,
        }
    }

    /// A failure with a filled message.
    #[must_use]
    pub(crate) fn new(kind: Kind, text: Text) -> Self {
        Self {
            kind,
            text,
            span: None,
        }
    }

    /// The expression is not of the language: the status line says so, as
    /// upstream's does for every failure without a message of its own.
    #[must_use]
    pub(crate) fn malformed() -> Self {
        Self {
            kind: Kind::Invalid,
            text: Text::of(text::MALFORMED_EXPRESSION),
            span: None,
        }
    }

    /// The same failure, about the given characters.
    #[must_use]
    pub(crate) fn at(mut self, span: Range<usize>) -> Self {
        self.span = Some(span);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::Kind;

    /// Verifies: R18.2. Technique: exhaustive (every kind). Oracle:
    /// specification (the enumeration itself: a kind added fails to compile
    /// here until it is placed, and then this test until it is listed).
    #[test]
    fn every_kind_is_listed_once_in_its_order() {
        let place = |kind: Kind| match kind {
            Kind::Invalid => 0,
            Kind::UnknownVariable => 1,
            Kind::UnknownFunction => 2,
            Kind::UnknownConversion => 3,
            Kind::UnknownUnit => 4,
            Kind::Mathematical => 5,
            Kind::TimedOut => 6,
            Kind::ResourceLimit => 7,
        };
        let places: Vec<usize> = Kind::ALL.into_iter().map(place).collect();
        assert_eq!(places, (0..8).collect::<Vec<usize>>());
    }
}
