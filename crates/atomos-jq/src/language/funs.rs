// SPDX-License-Identifier: Apache-2.0
//
// From jaq-core 3.1.2's `src/funs.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-core`: `src/funs.rs`; upstream's macros written as functions.
//!
//! The native filters of the minimal set: those that are generic over the value type.

use std::cmp::Ordering::{Equal, Greater, Less};

use crate::language::box_iter::BoxIter;
use crate::language::compile::TermId;
use crate::language::filter::IdRunFn;
use crate::language::native::{Filter, RunPathsPtr, bome, unbound_argument, v};
use crate::language::{Bind, Cv, DataT, Error, Exn, RcList, RunPtr, ValT, ValX, ValXs};

/// The native filters that have a run function alone.
pub(crate) fn run<D: DataT>() -> Box<[Filter<RunPtr<D>>]>
where
    for<'a> D::V<'a>: ValT,
{
    let f = || [Bind::Fun(())].into();
    Box::new([
        ("error_empty", v(0), |cv| bome(Err(Error::new(cv.1)))),
        ("path", f(), |mut cv| {
            let Some((f, fc)) = cv.0.pop_fun() else {
                return unbound_argument();
            };
            let cvp = (fc, (cv.1, RcList::default()));
            Box::new(f.paths(cvp).map(|vp| {
                let (_v, path) = vp?;
                let path: Vec<_> = path.iter().cloned().collect();
                Ok(path.into_iter().rev().collect())
            }))
        }),
        ("path_value", f(), |mut cv| {
            let Some((f, fc)) = cv.0.pop_fun() else {
                return unbound_argument();
            };
            let cvp = (fc, (cv.1, RcList::default()));
            Box::new(f.paths(cvp).map(|vp| {
                let (v, path) = vp?;
                let path: Vec<_> = path.iter().cloned().collect();
                Ok([path.into_iter().rev().collect(), v].into_iter().collect())
            }))
        }),
        ("range", v(3), |mut cv| {
            let Some(by) = cv.0.pop_var() else {
                return unbound_argument();
            };
            let Some(to) = cv.0.pop_var() else {
                return unbound_argument();
            };
            let Some(from) = cv.0.pop_var() else {
                return unbound_argument();
            };
            Box::new(range(Ok(from), to, by))
        }),
        ("keys_unsorted", v(0), |cv| {
            bome(cv.1.key_values().map(|kv| kv.map(|(k, _v)| k)).collect())
        }),
        ("key_values", v(0), |cv| {
            let f = |(k, v)| [k, v].into_iter().collect();
            bome(cv.1.key_values().map(|kv| kv.map(f)).collect())
        }),
    ])
}

/// This implements a ~10x faster version of:
/// ~~~ text
/// def range($from; $to; $by): $from |
///    if $by > 0 then while(.  < $to; . + $by)
///  elif $by < 0 then while(.  > $to; . + $by)
///    else            while(. != $to; . + $by)
///    end;
/// ~~~
fn range<V: ValT>(mut from: ValX<V>, to: V, by: V) -> impl Iterator<Item = ValX<V>> {
    let cmp = by.partial_cmp(&0.into()).unwrap_or(Equal);
    std::iter::from_fn(move || match from.clone() {
        Ok(x) => match cmp {
            Greater => x < to,
            Less => x > to,
            Equal => x != to,
        }
        .then(|| std::mem::replace(&mut from, (x + by.clone()).map_err(Exn::from))),
        error @ Err(_) => {
            // return None after the error
            from = Ok(to.clone());
            Some(error)
        }
    })
}

fn once_or_empty<'a, T: 'a, E: 'a>(r: Result<Option<T>, E>) -> BoxIter<'a, Result<T, E>> {
    Box::new(r.transpose().into_iter())
}

/// Run `f` with `run`, where `f` is the filter argument of `cv`, and yield its first output.
fn first<'a, D: DataT, T: 'a>(
    mut cv: Cv<'a, D, T>,
    run: IdRunFn<'a, D, T>,
) -> ValXs<'a, T, D::V<'a>> {
    let Some((f, fc)) = cv.0.pop_fun() else {
        return unbound_argument();
    };
    Box::new(run(f, (fc, cv.1)).next().into_iter())
}

/// Run `f` with `run`, where `f` is the filter argument of `cv`, and yield its last output.
fn last<'a, D: DataT, T: 'a>(
    mut cv: Cv<'a, D, T>,
    run: IdRunFn<'a, D, T>,
) -> ValXs<'a, T, D::V<'a>> {
    let Some((f, fc)) = cv.0.pop_fun() else {
        return unbound_argument();
    };
    once_or_empty(run(f, (fc, cv.1)).try_fold(None, |_, x| x.map(Some)))
}

/// Take one from the count `n` if it is greater than zero.
///
/// Yields `None` if the count is not greater than zero, or gone after an error,
/// an error if it cannot be decremented, and else `Some(Ok(()))`.
fn count_down<'a, V: ValT>(n: &mut Option<V>) -> Option<ValX<'a, (), V>> {
    let count = n.take().filter(|count| *count > 0.into())?;
    Some(match count - 1.into() {
        Ok(count) => {
            *n = Some(count);
            Ok(())
        }
        Err(error) => Err(error.into()),
    })
}

/// In principle, we could implement `limit` and `skip` as follows:
///
/// ~~~ text
/// def limit($n; f): if $n <= 0 then empty else label $out |
///   foreach f as $x ($n; . - 1; if . <= 0 then $x, break $out else $x end) end;
/// def skip($n; f): if $n <= 0 then f else
///   foreach f as $x ($n; . - 1; if . >= 0 then empty else $x end) end;
/// ~~~
///
/// However, this does not allow `path(limit(...))`, because
/// `limit` binds the outputs of `f` to a variable (`$x`).
/// Variables never have a path in jaq, whereas they may in jq.
fn limit<'a, D: DataT, T: 'a>(
    mut cv: Cv<'a, D, T>,
    run: IdRunFn<'a, D, T>,
) -> ValXs<'a, T, D::V<'a>> {
    let (Some((f, fc)), Some(n)) = (cv.0.pop_fun(), cv.0.pop_var()) else {
        return unbound_argument();
    };
    if n <= 0.into() {
        return Box::new(std::iter::empty());
    }
    let mut iter = run(f, (fc, cv.1));
    let mut n = Some(n);
    Box::new(std::iter::from_fn(move || match count_down(&mut n)? {
        Ok(()) => iter.next(),
        Err(exn) => Some(Err(exn)),
    }))
}

/// Skip the first `$n` outputs of `f`; see [`limit`].
fn skip<'a, D: DataT, T: 'a>(
    mut cv: Cv<'a, D, T>,
    run: IdRunFn<'a, D, T>,
) -> ValXs<'a, T, D::V<'a>> {
    let (Some((f, fc)), Some(n)) = (cv.0.pop_fun(), cv.0.pop_var()) else {
        return unbound_argument();
    };
    let mut iter = run(f, (fc, cv.1));
    if n <= 0.into() {
        return iter;
    }
    let mut n = Some(n);
    Box::new(std::iter::from_fn(move || {
        while let Some(step) = count_down(&mut n) {
            if let Err(exn) = step {
                return Some(Err(exn));
            }
            if let Some(exn) = iter.next()?.err() {
                return Some(Err(exn));
            }
        }
        iter.next()
    }))
}

/// The native filters that have a run function and a paths function.
pub(crate) fn paths<D: DataT>() -> Box<[Filter<RunPathsPtr<D>>]>
where
    for<'a> D::V<'a>: ValT,
{
    let f = || [Bind::Fun(())].into();
    let vf = || [Bind::Var(()), Bind::Fun(())].into();
    Box::new([
        (
            "first",
            f(),
            (|cv| first(cv, TermId::run), |cv| first(cv, TermId::paths)),
        ),
        (
            "last",
            f(),
            (|cv| last(cv, TermId::run), |cv| last(cv, TermId::paths)),
        ),
        (
            "limit",
            vf(),
            (|cv| limit(cv, TermId::run), |cv| limit(cv, TermId::paths)),
        ),
        (
            "skip",
            vf(),
            (|cv| skip(cv, TermId::run), |cv| skip(cv, TermId::paths)),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::{paths, run};
    use crate::language::compile::Lut;
    use crate::language::native::UNBOUND;
    use crate::language::tests::{Plain, Table, first_error};
    use crate::language::{Ctx, Error, Vars};
    use crate::value::Value;

    /// Verifies: REQ-JQ-6. Technique: boundary. Oracle: specification (a
    /// native filter whose context holds fewer arguments than its signature
    /// binds -- none, or all but one -- gives an internal error, and no
    /// panic; the compiler binds every call's arguments by the signature).
    #[test]
    fn a_native_filter_without_its_arguments_is_an_internal_error() {
        let lut = Lut {
            terms: Vec::new(),
            funs: Vec::new(),
        };
        let bound = |vars: Vec<Value>| Ctx::<Plain>::new(Table(&lut), Vars::new(vars));
        let runs = run::<Plain>().into_vec().into_iter();
        let paths = paths::<Plain>().into_vec().into_iter();
        let natives = runs.chain(paths.map(|(name, binds, (ran, _paths))| (name, binds, ran)));
        let mut checked = 0;
        for (name, binds, ran) in natives.filter(|(_name, binds, _ran)| !binds.is_empty()) {
            for count in 0..binds.len() {
                let outputs = ran((bound(vec![Value::from(1_isize); count]), Value::Null));
                let unbound = Some(Error::internal(UNBOUND));
                assert_eq!(
                    first_error(outputs),
                    unbound,
                    "{name} with {count} arguments"
                );
                checked += 1;
            }
        }
        // `path`, `path_value`, `range` thrice, `first`, `last`, and `limit` and `skip` twice
        assert_eq!(checked, 11);
    }
}
