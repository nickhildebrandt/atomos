// SPDX-License-Identifier: Apache-2.0
//
// From jaq-core 3.1.2's `src/fold.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-core`: `src/fold.rs`; its items visible to the crate alone.
//!
//! Functions on iterators over results.

use crate::language::box_iter::Results;

enum Fold<'a, X, Y, E> {
    /// things to be processed
    Input(Y),
    /// things to be output, then to be input
    Output(X, Results<'a, Y, E>),
}

/// Fold the values of `xs` with `f`, starting from `init`, where `f` may yield many values.
///
/// For every value `x` of `xs` and every output `y` of `f(x, acc)`,
/// `inner(tc(&x), &y)` may yield a value, and
/// once `xs` is exhausted, `outer(acc)` may yield a value.
/// This is how both `reduce` and `foreach` are run.
pub(crate) fn fold<'a, T: 'a, TC: Clone + 'a, U: 'a, UC: 'a, E: 'a>(
    xs: impl Iterator<Item = Result<T, E>> + Clone + 'a,
    init: U,
    f: impl Fn(T, U) -> Results<'a, U, E> + 'a,
    tc: impl Fn(&T) -> TC + 'a,
    inner: impl Fn(TC, &U) -> Option<UC> + 'a,
    outer: impl Fn(U) -> Option<UC> + 'a,
) -> impl Iterator<Item = Result<UC, E>> + 'a {
    let mut stack = Vec::from([(xs, Fold::<TC, U, E>::Input(init))]);
    std::iter::from_fn(move || {
        loop {
            let (mut xs, fold) = stack.pop()?;
            match fold {
                Fold::Output(x, mut ys) => {
                    let Some(y) = ys.next() else { continue };
                    // do not grow the stack if the output is empty
                    if ys.size_hint() != (0, Some(0)) {
                        stack.push((xs.clone(), Fold::Output(x.clone(), ys)));
                    }
                    match y {
                        Ok(y) => {
                            let inner = inner(x, &y);
                            stack.push((xs, Fold::Input(y)));
                            if let Some(inner) = inner {
                                return Some(Ok(inner));
                            }
                        }
                        Err(error) => return Some(Err(error)),
                    }
                }
                Fold::Input(y) => match xs.next() {
                    None => {
                        if let Some(outer) = outer(y) {
                            return Some(Ok(outer));
                        }
                    }
                    Some(Ok(x)) => stack.push((xs, Fold::Output(tc(&x), f(x, y)))),
                    Some(Err(error)) => return Some(Err(error)),
                },
            }
        }
    })
}
