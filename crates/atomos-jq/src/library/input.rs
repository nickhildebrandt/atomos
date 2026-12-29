// SPDX-License-Identifier: Apache-2.0
//
// From jaq-std 3.0.4's `src/input.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-std`: `src/input.rs`; `input` with no input left raises an
//! error, as jq's does.
//!
//! Native implementations of `inputs` and `input`: the values of the
//! program's input after the one it runs on, read from the global data,
//! where the command keeps its reader of them.

use std::cell::RefCell;

use crate::language::box_iter::box_once;
use crate::language::native::{Filter, v};
use crate::language::{Cv, DataT, Error, Exn, RunPtr, ValR, ValX};

/// Iterator over the values, or the language's error of a value that
/// could not be read, that the `inputs` filter returns.
pub(crate) type Inputs<'i, V> = &'i RcIter<dyn Iterator<Item = ValR<V>> + 'i>;

/// A more flexible version of `&mut impl Iterator`: every holder of a
/// reference to it takes the next item.
pub(crate) struct RcIter<I: ?Sized>(RefCell<I>);

#[expect(
    clippy::copy_iterator,
    reason = "every holder of the shared reference takes the next item: the reference is the iterator, as jaq's inputs are"
)]
impl<T, I: Iterator<Item = T> + ?Sized> Iterator for &RcIter<I> {
    type Item = T;
    fn next(&mut self) -> Option<T> {
        self.0.borrow_mut().next()
    }
}

impl<I> RcIter<I> {
    /// Construct a new mutable iterator.
    pub(crate) const fn new(iter: I) -> Self {
        Self(RefCell::new(iter))
    }
}

/// Global data that provides mutable access to input values.
pub(crate) trait HasInputs<'a, V> {
    /// Obtain the inputs from global data.
    fn inputs(&self) -> Inputs<'a, V>;
}

/// The `inputs` and `input` filters; `input` with no input left raises
/// the error jq raises, where jaq's gives nothing.
pub(crate) fn funs<D: DataT>() -> Box<[Filter<RunPtr<D>>]>
where
    for<'a> D::Data<'a>: HasInputs<'a, D::V<'a>>,
{
    Box::new([
        ("inputs", v(0), |cv| Box::new(inputs(cv))),
        ("input", v(0), |cv| {
            let next = inputs(cv).next();
            box_once(next.unwrap_or_else(|| Err(Exn::from(Error::str("No more inputs")))))
        }),
    ])
}

/// The input values after the one the program runs on, from the global
/// data of `ctx`.
fn inputs<'a, D: DataT>((ctx, _): Cv<'a, D>) -> impl Iterator<Item = ValX<'a, D::V<'a>>> + 'a
where
    D::Data<'a>: HasInputs<'a, D::V<'a>>,
{
    let inputs = ctx.data().inputs();
    inputs.map(|input| input.map_err(Exn::from))
}

#[cfg(test)]
mod tests {
    use super::RcIter;

    /// Verifies: REQ-JQ-1. Technique: state-transition, two holders taking
    /// turns. Oracle: specification, one iterator shared (jq's manual on
    /// `input` and `inputs`: each input is read once, by the next to ask).
    #[test]
    fn every_holder_of_the_iterator_takes_its_next_item() {
        let shared = RcIter::new([1, 2, 3].into_iter());
        let mut first = &shared;
        let mut second = &shared;
        assert_eq!(first.next(), Some(1));
        assert_eq!(second.next(), Some(2));
        assert_eq!(first.next(), Some(3));
        assert_eq!(second.next(), None);
    }
}
