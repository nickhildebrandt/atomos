// SPDX-License-Identifier: Apache-2.0
//
// From jaq-core 3.1.2's `src/exn.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-core`: `src/exn.rs`; an internal error where upstream panicked
//! or unwrapped.
//!
//! Exceptions and errors.

use std::fmt::{self, Display};

use crate::language::RcList;
use crate::language::compile::TermId;
use crate::language::filter::Vars;
use crate::language::ops::Math;

/// Exception.
///
/// This is either an error, a runtime halt, or control flow data internal to jaq.
/// Users should only be able to observe the first two cases.
#[derive(Debug, Clone)]
pub(crate) struct Exn<'a, V>(
    /// What the exception is.
    pub(crate) Inner<'a, V>,
);

/// What an exception is.
#[derive(Debug, Clone)]
pub(crate) enum Inner<'a, V> {
    /// An error, which a `try` catches.
    Err(Box<Error<V>>),
    /// Tail-recursive call.
    ///
    /// This is used internally to execute tail-recursive filters.
    /// If this can be observed by users, then this is a bug.
    TailCall(Box<(&'a TermId, Vars<V>, CallInput<V>)>),
    /// A `break` to the label with the given number.
    Break(usize),
    /// A halt of the whole program with the given exit code.
    Halt(i32),
}

/// The input of a tail-recursive call: that of a run or that of a path.
#[derive(Debug, Clone)]
pub(crate) enum CallInput<V> {
    /// The input value of a run.
    Run(V),
    /// The input value of a path, together with its path.
    Paths((V, RcList<V>)),
}

impl<V> CallInput<V> {
    /// Yield the input value of a run, or `None` if this is the input of a path.
    pub(crate) fn into_run(self) -> Option<V> {
        match self {
            Self::Run(v) => Some(v),
            Self::Paths(_) => None,
        }
    }

    /// Yield the input value and path of a path, or `None` if this is the input of a run.
    pub(crate) fn into_paths(self) -> Option<(V, RcList<V>)> {
        match self {
            Self::Paths(vp) => Some(vp),
            Self::Run(_) => None,
        }
    }
}

impl<V> Exn<'_, V> {
    /// If the exception is an error, yield it, else yield the exception.
    pub(crate) fn get_error(self) -> Result<Error<V>, Self> {
        match self.0 {
            Inner::Err(error) => Ok(*error),
            _ => Err(self),
        }
    }

    /// If the exception halts, yield the exit code, else yield the exception.
    pub(crate) fn get_halt(self) -> Result<i32, Self> {
        match self.0 {
            Inner::Halt(code) => Ok(code),
            _ => Err(self),
        }
    }

    /// Create an exception intended to halt filter execution.
    ///
    /// This is used by the `halt/1` filter.
    pub(crate) fn halt(exit_code: i32) -> Self {
        Self(Inner::Halt(exit_code))
    }
}

impl<V> From<Error<V>> for Exn<'_, V> {
    fn from(error: Error<V>) -> Self {
        Exn(Inner::Err(Box::new(error)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part<V, S = &'static str> {
    Val(V),
    Str(S),
}

/// Error that occurred during filter execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Error<V>(Part<V, Vec<Part<V>>>);

impl<V> Error<V> {
    /// Create a new error from a value.
    pub(crate) fn new(v: V) -> Self {
        Self(Part::Val(v))
    }

    /// Create a path expression error.
    pub(crate) fn path_expr(v: V) -> Self {
        Self(Part::Str(Vec::from([
            Part::Str("invalid path expression with input "),
            Part::Val(v),
        ])))
    }

    /// Create a type error.
    pub(crate) fn typ(v: V, typ: &'static str) -> Self {
        use Part::{Str, Val};
        [Str("cannot use "), Val(v), Str(" as "), Str(typ)]
            .into_iter()
            .collect()
    }

    /// Create a math error.
    pub(crate) fn math(l: V, op: Math, r: V) -> Self {
        use Part::{Str, Val};
        [
            Str("cannot calculate "),
            Val(l),
            Str(" "),
            Str(op.word()),
            Str(" "),
            Val(r),
        ]
        .into_iter()
        .collect()
    }

    /// Create an indexing error.
    pub(crate) fn index(l: V, r: V) -> Self {
        use Part::{Str, Val};
        [Str("cannot index "), Val(l), Str(" with "), Val(r)]
            .into_iter()
            .collect()
    }

    /// Create an error for a state of the interpreter that no compiled program reaches,
    /// such as a `break` outside its label: it says which assumption did not hold.
    pub(crate) fn internal(assumption: &'static str) -> Self {
        Self(Part::Str(Vec::from([
            Part::Str("internal error of the jq interpreter: "),
            Part::Str(assumption),
        ])))
    }
}

impl<V: From<String>> Error<V> {
    /// Build an error from something that can be converted to a string.
    pub(crate) fn str(s: impl Display) -> Self {
        Self(Part::Val(V::from(s.to_string())))
    }
}

impl<V> FromIterator<Part<V>> for Error<V> {
    fn from_iter<T: IntoIterator<Item = Part<V>>>(iter: T) -> Self {
        Self(Part::Str(iter.into_iter().collect()))
    }
}

impl<V: From<String> + Display> Error<V> {
    /// Convert the error into a value to be used by `catch` filters.
    pub(crate) fn into_val(self) -> V {
        if let Part::Val(v) = self.0 {
            v
        } else {
            V::from(self.to_string())
        }
    }
}

impl<V: Display> Display for Error<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Part::Val(v) => v.fmt(f),
            Part::Str(parts) => parts.iter().try_for_each(|part| match part {
                Part::Val(v) => v.fmt(f),
                Part::Str(s) => s.fmt(f),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Exn};

    /// Verifies: REQ-JQ-2. Technique: partition. Oracle: specification (a
    /// halt yields its exit code, and any other exception is given back as
    /// it is, for the command to end by it as an error).
    #[test]
    fn only_a_halt_yields_an_exit_code() {
        assert_eq!(Exn::<i32>::halt(3).get_halt().ok(), Some(3));
        let error = Exn::from(Error::new(1)).get_halt().err();
        assert_eq!(
            error.and_then(|error| error.get_error().ok()),
            Some(Error::new(1))
        );
    }

    /// Verifies: REQ-JQ-6. Technique: partition. Oracle: specification (an
    /// error of a value says the value; an internal error says which
    /// assumption of the interpreter did not hold).
    #[test]
    fn an_error_says_its_value_or_the_assumption_that_did_not_hold() {
        assert_eq!(Error::new(5).to_string(), "5");
        let internal = Error::<i32>::internal("a variable is bound");
        let said = "internal error of the jq interpreter: a variable is bound";
        assert_eq!(internal.to_string(), said);
    }
}
