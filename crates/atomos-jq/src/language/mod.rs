// SPDX-License-Identifier: Apache-2.0
//
// From jaq-core 3.1.2's `src/lib.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-core`: `src/defs.jq`, `src/lib.rs`; jaq-core's crate a module
//! of this one, its definitions compiled in from `data/language.jq`.
//!
//! The jq language: its parser, compiler and interpreter.
//!
//! A program is lexed and parsed by [`load::Loader`], compiled by
//! [`compile::Compiler`] into a [`compile::Filter`], and run by
//! [`compile::TermId::run`] on an input value in a [`Ctx`]. The value type
//! is any type that implements [`ValT`]; which value type a filter
//! processes, and which global data its native filters see, is given by a
//! [`DataT`].
//!
//! [`defs()`] and [`funs()`] give the minimal set of named filters: those
//! written in jq, such as `map`, and those implemented natively, such as
//! `path`.

pub(crate) mod box_iter;
pub(crate) mod compile;
pub(crate) mod data;
mod exn;
mod filter;
mod fold;
mod funs;
mod into_iter;
pub(crate) mod load;
pub(crate) mod native;
pub(crate) mod ops;
pub(crate) mod path;
mod rc_lazy_list;
mod rc_list;
mod stack;
pub(crate) mod val;

use rc_list::List as RcList;

pub(crate) use data::DataT;
pub(crate) use exn::{Error, Exn};
pub(crate) use filter::{Ctx, Cv, Native, PathsPtr, RunPtr, Vars};
pub(crate) use val::{ValR, ValT, ValX, ValXs};

/// Argument of a definition, such as `$v` or `f` in `def foo($v; f): ...`.
///
/// In jq, we can bind filters in three different ways:
///
/// 1. `f as $x | ...`
/// 2. `def g($x): ...; g(f)`
/// 3. `def g(fx): ...; g(f)`
///
/// In the first two cases, we bind the outputs of `f` to a variable `$x`.
/// In the third case, we bind `f` to a filter `fx`.
///
/// When writing a native filter, this is used to declare its arguments.
/// It is passed to [`compile::Compiler::with_funs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Bind<V = (), F = V> {
    /// binding to a variable
    Var(V),
    /// binding to a filter
    Fun(F),
}

impl<V, F> Bind<V, F> {
    /// Move references inward.
    pub(crate) fn as_ref(&self) -> Bind<&V, &F> {
        match self {
            Self::Var(x) => Bind::Var(x),
            Self::Fun(x) => Bind::Fun(x),
        }
    }
}

impl<T> Bind<T, T> {
    /// Apply a function to both binding types.
    pub(crate) fn map<U>(self, f: impl FnOnce(T) -> U) -> Bind<U, U> {
        match self {
            Self::Var(x) => Bind::Var(f(x)),
            Self::Fun(x) => Bind::Fun(f(x)),
        }
    }
}

/// Function from a value to a stream of value results.
pub(crate) type Filter<D> = compile::Filter<Native<D>>;
/// Lookup table for terms and functions.
pub(crate) type Lut<D> = compile::Lut<Native<D>>;

/// Minimal set of definitions.
///
/// This depends on [`funs()`] being loaded.
pub(crate) fn defs() -> impl Iterator<Item = load::parse::Def<&'static str>> {
    load::read(include_str!("../../data/language.jq"), |p| p.defs())
        .into_iter()
        .flatten()
}

/// Minimal set of filters that are generic over the value type.
///
/// Return the minimal set of named filters available in jaq
/// which are implemented as native filters, such as `error`, `path`, ...
///
/// Does not return filters from the standard library, such as `map`.
pub(crate) fn funs<D: DataT>() -> impl Iterator<Item = native::Filter<Native<D>>>
where
    for<'a> D::V<'a>: ValT,
{
    let run = funs::run().into_vec().into_iter().map(native::run);
    let paths = funs::paths().into_vec().into_iter().map(native::paths);
    run.chain(paths)
}

#[cfg(test)]
pub(crate) mod tests {
    //! What the language's own tests run filters with: the command's values,
    //! and a filter's table alone as the data its native filters see.

    use super::data::HasLut;
    use super::{DataT, Error, Lut, ValXs};
    use crate::value::Value;

    /// The data the language's tests run filters with.
    pub(crate) struct Plain;

    impl DataT for Plain {
        type V<'a> = Value;
        type Data<'a> = Table<'a>;
    }

    /// The table of the filter a test runs, all the data its native filters see.
    #[derive(Clone, Copy)]
    pub(crate) struct Table<'a>(pub(crate) &'a Lut<Plain>);

    impl<'a> HasLut<'a, Plain> for Table<'a> {
        fn lut(&self) -> &'a Lut<Plain> {
            self.0
        }
    }

    /// The error that the first output of `outputs` is, where it is one.
    pub(crate) fn first_error<T>(mut outputs: ValXs<'_, T, Value>) -> Option<Error<Value>> {
        let first = outputs.next()?;
        first.map_or_else(|exception| exception.get_error().ok(), |_| None)
    }
}
