// SPDX-License-Identifier: Apache-2.0
//
// From jaq-core 3.1.2's `src/rc_lazy_list.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-core`: `src/rc_lazy_list.rs`; its items visible to the crate
//! alone.
//!
//! Lazy lists with shared tails: an iterator whose outputs are computed once,
//! however often the list is cloned and iterated.

use std::cell::LazyCell;
use std::rc::Rc;

/// A list whose elements are computed by an iterator when they are first read.
#[derive(Clone)]
pub(crate) struct List<'a, T>(Rc<LazyCell<Node<'a, T>, Eval<'a, T>>>);
struct Node<'a, T>(Option<(T, List<'a, T>)>);
type Eval<'a, T> = Box<dyn FnOnce() -> Node<'a, T> + 'a>;

impl<T> Drop for List<'_, T> {
    fn drop(&mut self) {
        while let Some((_head, tail)) = Rc::get_mut(&mut self.0)
            .and_then(LazyCell::get_mut)
            .and_then(|node| node.0.take())
        {
            *self = tail;
        }
    }
}

impl<'a, T> Node<'a, T> {
    fn from_iter(mut iter: impl Iterator<Item = T> + 'a) -> Self {
        Self(iter.next().map(|x| (x, List::from_iter(iter))))
    }
}

impl<'a, T> List<'a, T> {
    /// Make a list of the elements of `iter`, none of which is computed yet.
    pub(crate) fn from_iter(iter: impl Iterator<Item = T> + 'a) -> Self {
        Self(Rc::new(LazyCell::new(Box::new(|| Node::from_iter(iter)))))
    }
}

impl<'a, T: Clone + 'a> Iterator for List<'a, T> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        match &LazyCell::force(&self.0).0 {
            None => None,
            Some((x, xs)) => {
                let x = x.clone();
                *self = xs.clone();
                Some(x)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::List;

    /// Verifies: REQ-JQ-6. Technique: partition, a long list evaluated whole
    /// while a clone holds it. Oracle: invariant, no stack overflow when it
    /// is dropped (jaq-core 3.1.2's upstream test `drop`), and its sum the
    /// one n(n - 1)/2 gives for n = 100000.
    #[test]
    fn dropping_a_long_evaluated_list_does_not_overflow_the_stack() {
        let list = List::from_iter(0..100_000);
        // clone() ensures that we keep a copy of the whole list around
        // sum() then evaluates the whole list
        assert_eq!(list.clone().sum::<u64>(), 4_999_950_000);
        // at the end, a long, fully evaluated list is dropped,
        // which would result in a stack overflow without the custom `Drop` impl
        std::mem::drop(list);
    }
}
