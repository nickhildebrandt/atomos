// SPDX-License-Identifier: Apache-2.0
//
// From jaq-core 3.1.2's `src/stack.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-core`: `src/stack.rs`; its items visible to the crate alone.
//!
//! A stack of iterators, flattened into one iterator without recursion.

use std::ops::ControlFlow;

/// A stack of iterators of type `I`, and a function `F` that decides for
/// each element whether it is output or replaced by a further iterator.
pub(crate) struct Stack<I, F>(Vec<I>, F);

impl<I, F> Stack<I, F> {
    /// Make a stack of the iterators `v` and the function `f`.
    pub(crate) fn new(v: Vec<I>, f: F) -> Self {
        Self(v, f)
    }
}

/// If `F` returns `Break(x)`, then `x` is returned
/// If `F` returns `Continue(iter)`, then the iterator is pushed onto the stack
impl<I: Iterator, F: Fn(I::Item) -> ControlFlow<I::Item, I>> Iterator for Stack<I, F> {
    type Item = I::Item;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let mut top = self.0.pop()?;
            if let Some(next) = top.next() {
                // try not to grow the stack with empty iterators left behind
                if top.size_hint() != (0, Some(0)) {
                    self.0.push(top);
                }
                match (self.1)(next) {
                    ControlFlow::Break(next) => return Some(next),
                    ControlFlow::Continue(iter) => self.0.push(iter),
                }
            }
        }
    }
}
