// SPDX-License-Identifier: Apache-2.0
//
// From jaq-core 3.1.2's `src/into_iter.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-core`: `src/into_iter.rs`; its items visible to the crate
//! alone.
//!
//! Functions and types for `IntoIterator` and `FnOnce() -> Iterator`.

/// A function that makes an iterator, iterated once the function is called.
#[derive(Clone)]
pub(crate) struct Delay<F>(F);

impl<I: Iterator, F: FnOnce() -> I> IntoIterator for Delay<F> {
    type Item = I::Item;
    type IntoIter = I;
    fn into_iter(self) -> Self::IntoIter {
        self.0()
    }
}

/// One of two things.
#[derive(Clone)]
pub(crate) enum Either<L, R> {
    /// The left one.
    L(L),
    /// The right one.
    R(R),
}

/// An iterator over one of two iterators.
pub(crate) struct EitherIter<L, R>(Either<L, R>);

impl<L: Iterator, R: Iterator<Item = L::Item>> Iterator for EitherIter<L, R> {
    type Item = L::Item;
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Either::L(l) => l.next(),
            Either::R(r) => r.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            Either::L(l) => l.size_hint(),
            Either::R(r) => r.size_hint(),
        }
    }
}

impl<L: IntoIterator, R: IntoIterator<Item = L::Item>> IntoIterator for Either<L, R> {
    type Item = L::Item;
    type IntoIter = EitherIter<L::IntoIter, R::IntoIter>;
    fn into_iter(self) -> Self::IntoIter {
        EitherIter(match self {
            Self::L(l) => Either::L(l.into_iter()),
            Self::R(r) => Either::R(r.into_iter()),
        })
    }
}

/// Call `f` once: if its iterator yields exactly one element, keep that element,
/// else keep `f` itself, to be called again whenever its outputs are iterated.
pub(crate) fn collect_if_once<I: Iterator, F: FnOnce() -> I + Clone>(
    f: F,
) -> Either<std::iter::Once<I::Item>, Delay<F>> {
    let mut iter = f.clone()();
    if iter.size_hint().1 == Some(1)
        && let Some(x) = iter.next()
    {
        return Either::L(std::iter::once(x));
    }
    Either::R(Delay(f))
}
