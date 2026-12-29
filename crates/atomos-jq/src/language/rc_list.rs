// SPDX-License-Identifier: Apache-2.0
//
// From jaq-core 3.1.2's `src/rc_list.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-core`: `src/rc_list.rs`; its items visible to the crate alone.
//!
//! Singly linked lists with shared tails.

use std::rc::Rc;

/// A list whose tails are shared between its clones.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct List<T>(Rc<Node<T>>);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Node<T> {
    Nil,
    Cons(T, List<T>),
}

impl<T> Clone for List<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> Default for List<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone> List<T> {
    /// Remove the element most recently added to the list, yielding it and the rest.
    ///
    /// If the list is empty, return `None`.
    pub(crate) fn pop(self) -> Option<(T, Self)> {
        match Rc::unwrap_or_clone(self.0) {
            Node::Nil => None,
            Node::Cons(head, tail) => Some((head, tail)),
        }
    }
}

impl<T> List<T> {
    /// Return an empty list.
    pub(crate) fn new() -> Self {
        Self(Node::Nil.into())
    }

    /// Append a new element to the list.
    pub(crate) fn cons(self, x: T) -> Self {
        Self(Node::Cons(x, self).into())
    }

    /// Repeatedly add elements to the list.
    pub(crate) fn extend(self, iter: impl IntoIterator<Item = T>) -> Self {
        iter.into_iter().fold(self, Self::cons)
    }

    /// Return the element most recently added to the list.
    pub(crate) fn head(&self) -> Option<&T> {
        match &*self.0 {
            Node::Nil => None,
            Node::Cons(x, _) => Some(x),
        }
    }

    /// Get the `n`-th element from the list, starting from the most recently added.
    pub(crate) fn get(&self, n: usize) -> Option<&T> {
        self.skip(n).head()
    }

    /// Remove the `n` top values from the list.
    ///
    /// If `n` is greater than the number of list elements, return nil.
    pub(crate) fn skip(&self, n: usize) -> &Self {
        let mut cur = self;
        for _ in 0..n {
            match &*cur.0 {
                Node::Cons(_, xs) => cur = xs,
                Node::Nil => break,
            }
        }
        cur
    }

    /// Iterate over the elements of the list, starting from the most recently added.
    pub(crate) fn iter(&self) -> Iter<'_, T> {
        Iter(self)
    }
}

/// An iterator over the elements of a list, starting from the most recently added.
pub(crate) struct Iter<'a, T>(&'a List<T>);

impl<'a, T> Iterator for Iter<'a, T> {
    type Item = &'a T;
    fn next(&mut self) -> Option<Self::Item> {
        let Node::Cons(x, xs) = &*self.0.0 else {
            return None;
        };
        self.0 = xs;
        Some(x)
    }
}

#[cfg(test)]
mod tests {
    use super::List;

    fn elements(list: &List<u8>) -> Vec<u8> {
        list.iter().copied().collect()
    }

    /// Verifies: REQ-JQ-1. Technique: boundary, skipping none, each element,
    /// all and one beyond. Oracle: specification, a stack's order (the
    /// element added last comes first; past the end, nothing), as jaq-core
    /// 3.1.2's upstream test `test` asks.
    #[test]
    fn a_list_yields_and_skips_its_elements_from_the_latest_added() {
        let list = List::new().cons(2).cons(1).cons(0);
        assert_eq!(elements(&list), [0, 1, 2]);

        assert_eq!(elements(list.skip(0)), [0, 1, 2]);
        assert_eq!(elements(list.skip(1)), [1, 2]);
        assert_eq!(elements(list.skip(2)), [2]);
        assert_eq!(elements(list.skip(3)), Vec::<u8>::new());
        assert_eq!(elements(list.skip(4)), Vec::<u8>::new());
    }

    /// Verifies: REQ-JQ-1. Technique: boundary, each place and the one
    /// beyond the last. Oracle: specification, a stack's order (the element
    /// added last is the 0th; past the end, none), as jaq-core 3.1.2's
    /// upstream test `test` asks.
    #[test]
    fn a_list_gets_its_nth_element_from_the_latest_added() {
        let list = List::new().cons(2).cons(1).cons(0);
        assert_eq!(list.get(0), Some(&0));
        assert_eq!(list.get(1), Some(&1));
        assert_eq!(list.get(2), Some(&2));
        assert_eq!(list.get(3), None);
    }

    /// Verifies: REQ-JQ-1. Technique: boundary. Oracle: specification (a
    /// list pops its latest element and the rest, and an empty list
    /// nothing).
    #[test]
    fn a_list_pops_its_latest_element_and_an_empty_list_nothing() {
        let list = List::new().cons(1).cons(0);
        let popped = list.pop().map(|(head, rest)| (head, elements(&rest)));
        assert_eq!(popped, Some((0, Vec::from([1]))));
        assert_eq!(List::<u8>::new().pop(), None);
    }
}
