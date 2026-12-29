// SPDX-License-Identifier: Apache-2.0
//
// From jaq-core 3.1.2's `src/load/prec_climb.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-core`: `src/load/prec_climb.rs`; a chain of `,` grouped as a
//! balanced tree.
//!
//! Precedence climbing for parsing expressions with binary operators.
//!
//! This allows you to parse expressions that are
//! separated by binary operators with precedence and associativity.
//! For example, in the expression `1 + 2 * 3`, we usually want to
//! parse this into `1 + (2 * 3)`, not `(1 + 2) * 3`.
//! This is handled by saying that `*` has higher *precedence* than `+`.
//! Also, when we have a power operator `^`, we want
//! `2 ^ 3 ^ 4` to mean `(2 ^ 3) ^ 4`, not `2 ^ (3 ^ 4)`.
//! This is handled by saying that `^` is *left-associative*.
//!
//! This was adapted from
//! <https://ycpcs.github.io/cs340-fall2017/lectures/lecture06.html#implementation>.

use std::iter::Peekable;

/// Associativity of an operator.
pub(crate) enum Associativity {
    /// `(x + y) + z`
    Left,
    /// `x + (y + z)`
    Right,
}

/// Binary operator.
pub(crate) trait Op {
    /// "Stickiness" of the operator
    fn precedence(&self) -> usize;
    /// Is the operator left- or right-associative?
    fn associativity(&self) -> Associativity;
    /// May a chain of this operator be grouped in any way, its meaning the
    /// same (`(x, y), z` is `x, (y, z)`)?
    fn regroups(&self) -> bool;
}

/// An expression that can be built from other expressions with some operator.
pub(crate) trait Expr<O: Op> {
    /// Combine two expressions with an operator.
    fn from_op(lhs: Self, op: O, rhs: Self) -> Self;
}

/// Perform precedence climbing.
pub(crate) fn climb<O: Op, T: Expr<O>>(head: T, iter: impl IntoIterator<Item = (O, T)>) -> T {
    climb1(head, &mut iter.into_iter().peekable(), 0)
}

fn climb1<O: Op, T: Expr<O>, I>(mut x: T, iter: &mut Peekable<I>, min_prec: usize) -> T
where
    I: Iterator<Item = (O, T)>,
{
    while let Some((op, rhs)) = iter.next_if(|(op, _)| op.precedence() >= min_prec) {
        let rhs = operand(rhs, &op, iter);
        if op.regroups() {
            let this_prec = op.precedence();
            let mut tail = Vec::from([(op, rhs)]);
            while let Some((op, rhs)) =
                iter.next_if(|(next, _)| next.regroups() && next.precedence() == this_prec)
            {
                let rhs = operand(rhs, &op, iter);
                tail.push((op, rhs));
            }
            x = balance(x, tail);
        } else {
            x = T::from_op(x, op, rhs);
        }
    }
    x
}

/// The right operand of `op`: `rhs` and what binds tighter after it.
fn operand<O: Op, T: Expr<O>, I>(mut rhs: T, op: &O, iter: &mut Peekable<I>) -> T
where
    I: Iterator<Item = (O, T)>,
{
    let right_assoc = matches!(op.associativity(), Associativity::Right);
    let this_prec = op.precedence();
    while let Some(next) = iter.peek() {
        let next_prec = next.0.precedence();
        if next_prec > this_prec || (right_assoc && next_prec == this_prec) {
            rhs = climb1(rhs, iter, next_prec);
        } else {
            break;
        }
    }
    rhs
}

/// `head` followed by the operators and operands of `tail`, each operator
/// one that [regroups](Op::regroups), grouped as a tree whose depth grows
/// by the logarithm of their number: neighbours paired, pass after pass,
/// so that a list of a million items nests some twenty levels deep, not a
/// million.
fn balance<O: Op, T: Expr<O>>(mut head: T, mut tail: Vec<(O, T)>) -> T {
    loop {
        let mut rest = tail.into_iter();
        let Some((op, rhs)) = rest.next() else {
            return head;
        };
        head = T::from_op(head, op, rhs);
        let mut paired = Vec::new();
        while let Some((op, lhs)) = rest.next() {
            paired.push(match rest.next() {
                Some((inner, rhs)) => (op, T::from_op(lhs, inner, rhs)),
                None => (op, lhs),
            });
        }
        tail = paired;
    }
}

#[cfg(test)]
mod tests {
    use super::{Associativity, Expr, Op, climb};

    /// Simple arithmetic operators, and a list's comma.
    enum Arith {
        Add,
        Sub,
        Mul,
        Div,
        Comma,
    }

    impl Op for Arith {
        fn precedence(&self) -> usize {
            match self {
                Arith::Comma => 0,
                Arith::Add | Arith::Sub => 1,
                Arith::Mul | Arith::Div => 2,
            }
        }

        fn associativity(&self) -> Associativity {
            match self {
                Arith::Comma => Associativity::Left,
                _ => Associativity::Right,
            }
        }

        fn regroups(&self) -> bool {
            matches!(self, Arith::Comma)
        }
    }

    /// A term: a number, or a list of numbers in their order, with how
    /// deep it nests.
    #[derive(Debug, PartialEq)]
    struct Term {
        items: Vec<isize>,
        depth: u32,
    }

    impl Term {
        fn of(n: isize) -> Self {
            Self {
                items: Vec::from([n]),
                depth: 0,
            }
        }

        fn value(&self) -> isize {
            self.items.iter().sum()
        }
    }

    impl Expr<Arith> for Term {
        fn from_op(lhs: Self, op: Arith, rhs: Self) -> Self {
            let depth = lhs.depth.max(rhs.depth) + 1;
            let items = match op {
                Arith::Comma => lhs.items.into_iter().chain(rhs.items).collect(),
                Arith::Add => Vec::from([lhs.value() + rhs.value()]),
                Arith::Sub => Vec::from([lhs.value() - rhs.value()]),
                Arith::Mul => Vec::from([lhs.value() * rhs.value()]),
                Arith::Div => Vec::from([lhs.value() / rhs.value()]),
            };
            Self { items, depth }
        }
    }

    /// Verifies: REQ-JQ-1. Technique: partition, an operator of each
    /// precedence after one of the other. Oracle: specification, jq 1.7.1's
    /// grammar (`src/parser.y` declares `*` and `/` tighter than `+` and
    /// `-`), as jaq-core 3.1.2's upstream test `test` asks: 1 + 2 * 3 - 6 / 2
    /// is 4.
    #[test]
    fn a_product_binds_tighter_than_a_sum() {
        // 1 + 2 * 3 - 6 / 2 =
        // 1 +   6   -   3   = 4
        let tail = [
            (Arith::Add, Term::of(2)),
            (Arith::Mul, Term::of(3)),
            (Arith::Sub, Term::of(6)),
            (Arith::Div, Term::of(2)),
        ];
        assert_eq!(climb(Term::of(1), tail).items, [4]);
    }

    /// Verifies: REQ-JQ-1, REQ-JQ-6. Technique: boundary, lists of a power
    /// of two items, and one fewer and one more. Oracle: invariant, the
    /// items in their order and a depth of at most log2 of the length,
    /// rounded up, and one (`ATTRIBUTION.md`: a list of any length is read).
    #[test]
    fn a_list_keeps_its_order_and_nests_by_the_logarithm_of_its_length() {
        for length in [2, 3, 4, 5, 7, 8, 9, 1000, 1024, 1025] {
            let tail = (1..length).map(|n| (Arith::Comma, Term::of(n)));
            let list = climb(Term::of(0), tail);
            assert_eq!(list.items, (0..length).collect::<Vec<_>>());
            let bound = length.unsigned_abs().next_power_of_two().ilog2() + 1;
            assert!(list.depth <= bound, "{length}: {}", list.depth);
        }
    }

    /// Verifies: REQ-JQ-1. Technique: partition, a list whose items are a
    /// sum, a product and a difference. Oracle: specification, jq 1.7.1's
    /// grammar (`src/parser.y` declares `,` looser than `+`, `-` and `*`).
    #[test]
    fn a_list_of_sums_sums_each_item() {
        // 1 + 2, 3 * 4, 5 - 1 = 3, 12, 4
        let tail = [
            (Arith::Add, Term::of(2)),
            (Arith::Comma, Term::of(3)),
            (Arith::Mul, Term::of(4)),
            (Arith::Comma, Term::of(5)),
            (Arith::Sub, Term::of(1)),
        ];
        assert_eq!(climb(Term::of(1), tail).items, [3, 12, 4]);
    }
}
