// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0 by Armin Ronacher, under the Apache License 2.0, and
// changed for atomos as docs/decisions/0030-the-template-engine-is-ours.md
// records.

//! The built-in functions -- `range`, `dict` and `namespace` -- and how
//! a Rust function becomes something a template can call.
//!
//! A template calls `name(1, 2, three=3)`; the function gets the positional
//! arguments and, last, the keyword ones as a [`Kwargs`](crate::value::Kwargs)
//! table. The [`Function`] trait turns the values into the parameters the
//! Rust function declares, which is where a wrong one is refused.
use std::fmt;
use std::sync::Arc;

use crate::error::{Error, ErrorKind};
use crate::utils::SealedMarker;
use crate::value::{ArgType, Enumerator, FunctionArgs, FunctionResult, Object, ObjectRepr, Value};
use crate::vm::State;
use crate::vm::fuel;

type FuncFunc = dyn Fn(&State, &[Value]) -> Result<Value, Error> + Sync + Send + 'static;

/// A boxed function.
#[derive(Clone)]
pub(crate) struct BoxedFunction(Arc<FuncFunc>, &'static str);

/// A utility trait that represents global functions.
///
/// This trait is used by the [`add_function`](crate::Environment::add_function)
/// method to abstract over different types of functions.
///
/// Functions which at the very least accept the [`State`] by reference as first
/// parameter and additionally up to 4 further parameters.  They share much of
/// their interface with [`filters`](crate::filters).
///
/// A function can return any of the following types:
///
/// * `Rv` where `Rv` implements `Into<Value>`
/// * `Result<Rv, Error>` where `Rv` implements `Into<Value>`
///
/// The parameters can be marked optional by using `Option<T>`.  The last
/// argument can also use [`Rest<T>`](crate::value::Rest) to capture the
/// remaining arguments.  All types are supported for which
/// [`ArgType`] is implemented.
///
/// For a list of built-in functions see [`functions`](crate::functions).
///
/// **Note:** this trait cannot be implemented and only exists drive the
/// functionality of [`add_function`](crate::Environment::add_function)
/// and [`from_function`](crate::value::Value::from_function).  If you want
/// to implement a custom callable, you can directly implement
/// [`Object::call`] which is what the engine actually uses internally.
///
/// This trait is also used for [`filters`](crate::filters) and
/// [`tests`](crate::tests).
///
/// # Basic Example
///
/// ```jinja
/// {{ include_file("filename.txt") }}
/// ```
///
/// # Variadic
///
/// ```jinja
/// {{ sum(1, 2, 3) }} -> 6
/// ```
///
/// # Optional Arguments
///
/// ```jinja
/// {{ "Foo Bar Baz"|substr(4) }} -> Bar Baz
/// {{ "Foo Bar Baz"|substr(4, 7) }} -> Bar
/// ```
pub(crate) trait Function<Rv, Args: for<'a> FunctionArgs<'a>>:
    Send + Sync + 'static
{
    /// Calls a function with the given arguments.
    #[doc(hidden)]
    fn invoke(&self, args: <Args as FunctionArgs<'_>>::Output, _: SealedMarker) -> Rv;
}

// A second trait between the closure and `Function`, because without it the
// trait solver cannot see that a closure over borrowed arguments implements
// `Function` for every lifetime of them.
trait FunctionHelper<Rv, Args> {
    fn invoke_nested(&self, args: Args) -> Rv;
}

macro_rules! tuple_impls {
    ( $( $name:ident )* ) => {
        impl<Func, Rv, $($name),*> FunctionHelper<Rv, ($($name,)*)> for Func
        where
            Func: Fn($($name),*) -> Rv
        {
            fn invoke_nested(&self, args: ($($name,)*)) -> Rv {
                #[allow(non_snake_case)] // each argument is bound under its type parameter's name
                let ($($name,)*) = args;
                (self)($($name,)*)
            }
        }

        impl<Func, Rv, $($name),*> Function<Rv, ($($name,)*)> for Func
        where
            Func: Send + Sync + 'static,
            // the crazy bounds here exist to enable borrowing in closures
            Func: Fn($($name),*) -> Rv + for<'a> FunctionHelper<Rv, ($(<$name as ArgType<'a>>::Output,)*)>,
            Rv: FunctionResult,
            $($name: for<'a> ArgType<'a>,)*
        {
            #[allow(clippy::elidable_lifetime_names)] // one lifetime for every argument: elided, each would get its own
            fn invoke<'a>(&self, args: ($(<$name as ArgType<'a>>::Output,)*), _: SealedMarker) -> Rv {
                self.invoke_nested(args)
            }
        }
    };
}

tuple_impls! { A }
tuple_impls! { A B }
tuple_impls! { A B C }
tuple_impls! { A B C D }
tuple_impls! { A B C D E }

impl BoxedFunction {
    /// Creates a new boxed filter.
    pub(crate) fn new<F, Rv, Args>(f: F) -> BoxedFunction
    where
        F: Function<Rv, Args>,
        Rv: FunctionResult,
        Args: for<'a> FunctionArgs<'a>,
    {
        BoxedFunction(
            Arc::new(move |state, args| -> Result<Value, Error> {
                f.invoke(ok!(Args::from_values(Some(state), args)), SealedMarker)
                    .into_result()
            }),
            std::any::type_name::<F>(),
        )
    }

    /// The function, with its parameters past the value it filters also
    /// taken by name, as Python takes Jinja2's: each keyword argument goes to
    /// the place `names` gives it, and a place nobody filled is the silent
    /// undefined, which an optional parameter takes as not given.
    pub(crate) fn named(names: &'static [&'static str], inner: BoxedFunction) -> BoxedFunction {
        let type_name = inner.1;
        BoxedFunction(
            Arc::new(move |state, args| -> Result<Value, Error> {
                let Some((last, positional)) =
                    args.split_last().filter(|(last, _)| last.is_kwargs())
                else {
                    return inner.invoke(state, args);
                };
                // The value filtered is the first argument, and not named.
                let given = positional.len().saturating_sub(1);
                let mut placed = positional.to_vec();
                let mut taken = 0;
                for (index, name) in names.iter().enumerate() {
                    let Some(value) = last.get_item_opt(&Value::from(*name)) else {
                        if index >= given {
                            placed.push(Value::SILENT_UNDEFINED);
                        }
                        continue;
                    };
                    if index < given {
                        return Err(Error::new(
                            ErrorKind::TooManyArguments,
                            format!("got multiple values for argument `{name}`"),
                        ));
                    }
                    placed.push(value);
                    taken += 1;
                }
                if taken < last.len().unwrap_or(0) {
                    let unknown = ok!(last.try_iter())
                        .filter_map(|key| key.as_str().map(str::to_owned))
                        .find(|key| !names.contains(&key.as_str()))
                        .unwrap_or_default();
                    return Err(Error::new(
                        ErrorKind::TooManyArguments,
                        format!("unexpected keyword argument `{unknown}`"),
                    ));
                }
                // Places nobody filled at the end are no arguments at all.
                while placed.len() > positional.len()
                    && placed.last().is_some_and(Value::is_silent_undefined)
                {
                    placed.pop();
                }
                inner.invoke(state, &placed)
            }),
            type_name,
        )
    }

    /// Invokes the function.
    pub(crate) fn invoke(&self, state: &State, args: &[Value]) -> Result<Value, Error> {
        (self.0)(state, args)
    }

    /// Creates a value from a boxed function.
    pub(crate) fn to_value(&self) -> Value {
        Value::from_object(self.clone())
    }
}

/// A function as a template prints it: by its name, and not by where in
/// the engine it lives.
impl fmt::Debug for BoxedFunction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = self.1.rsplit("::").next().unwrap_or(self.1);
        write!(f, "<function {name}>")
    }
}

impl Object for BoxedFunction {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Plain
    }

    fn call(self: &Arc<Self>, state: &State, args: &[Value]) -> Result<Value, Error> {
        // Text handed to a filter, a test or a function is paid for as it is
        // handed over, by its length: what is done with it -- counted, split,
        // looked through -- is the call's own work, which no instruction
        // count sees.
        fuel::read(crate::value::text_handed(args));
        self.invoke(state, args)
    }
}

/// What `range()` gives: its numbers, worked out as they are asked for --
/// a list as it prints, is indexed and is counted, and one with nothing in
/// it to walk.
#[derive(Debug)]
pub(crate) struct Range {
    start: i128,
    step: i128,
    len: usize,
}

impl Object for Range {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Seq
    }

    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        let index = key.as_usize().filter(|&index| index < self.len)?;
        // A distance from `start`, which no two i128 overflow: every number
        // taken lies between `start` and the end.
        let distance = self.step.unsigned_abs() * index as u128;
        let number = if self.step > 0 {
            self.start.checked_add_unsigned(distance)
        } else {
            self.start.checked_sub_unsigned(distance)
        };
        number.map(crate::value::ops::int_as_value)
    }

    // Gone through by adding the step, which is cheaper than asking for
    // each number by its index.
    fn enumerate(self: &Arc<Self>) -> Enumerator {
        let (len, step) = (self.len, self.step);
        // Nearly every range is of numbers a machine word holds, and adding
        // those costs a fifth of adding two i128 and choosing how to keep
        // the sum. The first and the last number decide it: the rest lie
        // between them. A step that is never taken may be any size.
        let steps_to_last = i128::try_from(len.saturating_sub(1)).ok();
        let last = steps_to_last
            .and_then(|steps| step.checked_mul(steps))
            .and_then(|distance| self.start.checked_add(distance));
        let small_step = if len > 1 {
            i64::try_from(step).ok()
        } else {
            Some(0)
        };
        if let (Ok(start), Some(Ok(_)), Some(step)) = (
            i64::try_from(self.start),
            last.map(i64::try_from),
            small_step,
        ) {
            return Enumerator::Iter(Box::new(Steps {
                next: start,
                step,
                left: len,
            }));
        }
        let mut next = self.start;
        Enumerator::Iter(Box::new(crate::value::ops::LenIterWrap(
            len,
            (0..len).map(move |taken| {
                let number = next;
                // Added only where another follows, so that it stays
                // between the start and the end.
                if taken + 1 < len {
                    next += step;
                }
                crate::value::ops::int_as_value(number)
            }),
        )))
    }

    fn enumerator_len(self: &Arc<Self>) -> Option<usize> {
        Some(self.len)
    }
}

/// A range's numbers where all of them, and its step, fit an `i64`.
struct Steps {
    next: i64,
    step: i64,
    left: usize,
}

impl Iterator for Steps {
    type Item = Value;

    #[inline]
    fn next(&mut self) -> Option<Value> {
        self.left = self.left.checked_sub(1)?;
        let number = self.next;
        // Past the last number the sum may leave an `i64`; it is never
        // taken then, so wrapping is as good as stopping.
        self.next = self.next.wrapping_add(self.step);
        Some(Value::from(number))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.left, Some(self.left))
    }
}

#[allow(clippy::needless_pass_by_value)] // arguments arrive as values: `Kwargs`, `Rest` and `StringInput` have no borrowed form
mod builtins {
    use super::{Error, Range, Value};

    use crate::error::ErrorKind;
    use crate::value::{ValueKind, ValueMap};

    /// Returns a range.
    ///
    /// Return a list containing an arithmetic progression of integers. `range(i,
    /// j)` returns `[i, i+1, i+2, ..., j-1]`. `lower` defaults to 0. When `step` is
    /// given, it specifies the increment (or decrement). For example, `range(4)`
    /// and `range(0, 4, 1)` return `[0, 1, 2, 3]`. The end point is omitted.
    ///
    /// ```jinja
    /// <ul>
    /// {% for num in range(1, 11) %}
    ///   <li>{{ num }}
    /// {% endfor %}
    /// </ul>
    /// ```
    ///
    /// This function will refuse to create ranges over 100,000 items.
    pub(crate) fn range(
        lower: i128,
        upper: Option<i128>,
        step: Option<i128>,
    ) -> Result<Value, Error> {
        let (start, end) = match upper {
            Some(upper) => (lower, upper),
            None => (0, lower),
        };
        let step = step.unwrap_or(1);
        if step == 0 {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                "range() arg 3 must not be zero",
            ));
        }
        // Counted and walked as distances from `start`, which no two i128
        // overflow: every number taken lies between `start` and `end`.
        let toward_end = (step > 0 && start < end) || (step < 0 && start > end);
        let count = if toward_end {
            end.abs_diff(start).div_ceil(step.unsigned_abs())
        } else {
            0
        };
        let count = usize::try_from(count)
            .ok()
            .filter(|&count| count <= crate::utils::MAX_ITEMS)
            .ok_or_else(crate::utils::too_many)?;
        Ok(Value::from_object(Range {
            start,
            step,
            len: count,
        }))
    }

    /// What `dict(value)` and `namespace(value)` take from `value`: a
    /// table's pairs, or the pairs a list of two-item lists holds -- as
    /// Python's `dict()` reads it.
    fn pairs_of(value: &Value) -> Result<Vec<(Value, Value)>, Error> {
        if value.is_undefined() {
            return Err(Error::from(ErrorKind::UndefinedError));
        }
        if value.kind() == ValueKind::Map {
            return Ok(value
                .as_object()
                .and_then(crate::value::DynObject::try_iter_pairs)
                .into_iter()
                .flatten()
                .collect());
        }
        let items = ok!(value.try_iter().map_err(|_| {
            Error::new(
                ErrorKind::InvalidOperation,
                format!("cannot make a table of {}", value.kind()),
            )
        }));
        let mut pairs = Vec::new();
        for (index, item) in ok!(crate::utils::collect_bounded(items))
            .into_iter()
            .enumerate()
        {
            let pair = ok!(item
                .try_iter()
                .ok()
                .filter(|_| !matches!(item.kind(), ValueKind::Map | ValueKind::Plain))
                .ok_or_else(|| {
                    Error::new(
                        ErrorKind::InvalidOperation,
                        format!(
                            "cannot convert dictionary update sequence element #{index} to a sequence"
                        ),
                    )
                }))
            .take(3)
            .collect::<Vec<_>>();
            let [key, value] = <[Value; 2]>::try_from(pair).map_err(|pair| {
                Error::new(
                    ErrorKind::InvalidOperation,
                    format!(
                        "dictionary update sequence element #{index} has length {}; 2 is required",
                        item.len().unwrap_or(pair.len())
                    ),
                )
            })?;
            ok!(crate::value::assert_key(&key));
            pairs.push((key, value));
        }
        Ok(pairs)
    }

    /// Creates a dictionary.
    ///
    /// This is a convenient alternative for a dictionary literal.
    /// `{"foo": "bar"}` is the same as `dict(foo="bar")`.
    ///
    /// ```jinja
    /// {% set config = dict(debug=true, prefix="/api") %}
    /// ```
    ///
    /// Additionally this can be used to merge objects by passing extra keyword
    /// arguments:
    ///
    /// ```jinja
    /// {% set new_dict = dict(old_dict, extra_value=2) %}
    /// ```
    pub(crate) fn dict(
        value: crate::value::Rest<Value>,
        update_with: crate::value::Kwargs,
    ) -> Result<Value, Error> {
        let mut rv = ValueMap::default();
        match value.as_slice() {
            [] => {}
            [value] => rv.extend(ok!(pairs_of(value))),
            _ => {
                return Err(Error::new(
                    ErrorKind::TooManyArguments,
                    "dict expected at most 1 argument",
                ));
            }
        }
        rv.extend(
            update_with
                .values
                .iter()
                .map(|(k, v)| (k.clone(), v.clone())),
        );
        Ok(Value::from_object(rv))
    }

    /// Creates a new container that allows attribute assignment using the `{% set %}` tag.
    ///
    /// ```jinja
    /// {% set ns = namespace() %}
    /// {% set ns.foo = 'bar' %}
    /// ```
    ///
    /// The main purpose of this is to allow carrying a value from within a loop body
    /// to an outer scope. Initial values can be provided as a dict, as keyword arguments,
    /// or both (same behavior as [`dict`]).
    pub(crate) fn namespace(
        value: crate::value::Rest<Value>,
        attributes: crate::value::Kwargs,
    ) -> Result<Value, Error> {
        let ns = crate::value::namespace_object::Namespace::default();
        let table = ok!(dict(value, attributes));
        for (key, value) in table
            .as_object()
            .and_then(crate::value::DynObject::try_iter_pairs)
            .into_iter()
            .flatten()
        {
            // An attribute is a name; a key that is not one, Jinja2 keeps
            // where nothing can reach it.
            if let Some(key) = key.as_str() {
                ns.set_value(key, value);
            }
        }
        Ok(Value::from_object(ns))
    }
}

pub(crate) use self::builtins::*;
