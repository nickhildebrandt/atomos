// SPDX-License-Identifier: Apache-2.0
//
// From jaq-core 3.1.2's `src/native.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-core`: `src/native.rs`; an argument not bound an internal
//! error.
//!
//! Native filter construction tools.

use crate::language::box_iter::box_once;
use crate::language::{Bind, Cv, DataT, Error, Exn, Native, PathsPtr, RunPtr, ValR, ValXs};

/// Name, arguments, and implementation of a filter.
pub(crate) type Filter<F> = (&'static str, Box<[Bind]>, F);

/// Native filter over a [`DataT`].
pub(crate) type Fun<D> = Filter<Native<D>>;

/// Convert a filter with a run pointer to a native filter.
pub(crate) fn run<D: DataT>((name, arity, run): Filter<RunPtr<D>>) -> Fun<D> {
    (name, arity, Native::new(run))
}

/// A run pointer and a paths pointer of a native filter.
pub(crate) type RunPathsPtr<D> = (RunPtr<D>, PathsPtr<D>);

/// Convert a filter with a run and a paths pointer to a native filter.
pub(crate) fn paths<D: DataT>((name, arity, (run, paths)): Filter<RunPathsPtr<D>>) -> Fun<D> {
    (name, arity, Native::new(run).with_paths(paths))
}

/// Creates `n` variable arguments.
pub(crate) fn v(n: usize) -> Box<[Bind]> {
    std::iter::repeat_n(Bind::Var(()), n).collect()
}

/// Box Once and Map Errors to exceptions.
pub(crate) fn bome<'a, V: 'a>(r: ValR<V>) -> ValXs<'a, V> {
    box_once(r.map_err(Exn::from))
}

/// Create a filter that takes a single variable argument and whose output is given by
/// the function `f` that takes the input value and the value of the variable.
pub(crate) fn unary<'a, D: DataT>(
    mut cv: Cv<'a, D>,
    f: impl Fn(D::V<'a>, D::V<'a>) -> ValR<D::V<'a>> + 'a,
) -> ValXs<'a, D::V<'a>> {
    let argument = cv.0.pop_var();
    argument.map_or_else(unbound_argument, |argument| bome(f(cv.1, argument)))
}

/// What a native filter gives whose context holds not the argument its
/// signature binds: an internal error, which no compiled program meets,
/// since the compiler binds every call's arguments by the signature.
pub(crate) fn unbound_argument<'a, T: 'a, V: 'a>() -> ValXs<'a, T, V> {
    box_once(Err(Exn::from(Error::internal(UNBOUND))))
}

/// What the internal error says of a native filter's argument that is not
/// bound.
pub(crate) const UNBOUND: &str = "a native filter's argument is not bound as its signature says";
