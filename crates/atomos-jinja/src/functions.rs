// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `functions` by Armin Ronacher, under the Apache
// License 2.0 (ATTRIBUTION.md); changed for atomos: Jinja2's `cycler` and
// `joiner` added, `debug()` gone.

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
use crate::macros::ok;
use crate::value::{ArgType, Enumerator, FunctionArgs, FunctionResult, Object, ObjectRepr, Value};
use crate::vm::State;
use crate::vm::fuel;

pub(crate) use builtins::*;

/// What a sealed trait method takes, so that only this crate can call it:
/// a type nobody outside can name.
pub(crate) struct SealedMarker;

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
/// [`tests`](crate::predicates).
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
    ( $( #[$invoke:meta] )* $( $name:ident )* ) => {
        impl<Func, Rv, $($name),*> FunctionHelper<Rv, ($($name,)*)> for Func
        where
            Func: Fn($($name),*) -> Rv
        {
            fn invoke_nested(&self, args: ($($name,)*)) -> Rv {
                #[expect(non_snake_case, reason = "each argument is bound under its type parameter's name")]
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
            $( #[$invoke] )*
            fn invoke<'a>(&self, args: ($(<$name as ArgType<'a>>::Output,)*), _: SealedMarker) -> Rv {
                self.invoke_nested(args)
            }
        }
    };
}

tuple_impls! {
    #[expect(clippy::elidable_lifetime_names, reason = "one lifetime for every argument, named as the longer tuples must name it: elided there, each would get its own")]
    A
}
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

    fn is_callable(self: &Arc<Self>) -> bool {
        true
    }

    fn call(self: &Arc<Self>, state: &State, args: &[Value]) -> Result<Value, Error> {
        // A call is paid for as an instruction is, whoever makes it -- a
        // filter that calls another for each item, `map` or `select`, as
        // well as the template -- and the text handed to it as it is handed
        // over, by its length. What a call does with the text beyond reading
        // it -- each character classified, split, laid into lines -- it pays
        // for itself, by its walk's rate (`fuel::Walk`).
        ok!(fuel::consume(1));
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

/// What `cycler()` gives: its items one after another, from the first
/// again after the last, as Jinja2's `Cycler` -- `next()` gives one and
/// moves on, `current` is the one it gives next, `reset()` starts over,
/// and `items` and `pos` are what it holds and where it is.
#[derive(Debug)]
pub(crate) struct Cycler {
    items: Vec<Value>,
    at: std::sync::Mutex<usize>,
}

impl Object for Cycler {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Plain
    }

    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        let at = *crate::value::lock(&self.at);
        match key.as_str()? {
            "current" => self.items.get(at).cloned(),
            "items" => Some(Value::from(self.items.clone())),
            "pos" => Some(Value::from(at)),
            _ => None,
        }
    }

    fn call_method(
        self: &Arc<Self>,
        _: &State<'_, '_>,
        method: &str,
        args: &[Value],
    ) -> Result<Value, Error> {
        if !matches!(method, "next" | "reset") {
            return Err(Error::from(ErrorKind::UnknownMethod));
        }
        if !args.is_empty() {
            return Err(Error::new(
                ErrorKind::TooManyArguments,
                format!("{method}() takes no arguments"),
            ));
        }
        let mut at = crate::value::lock(&self.at);
        if method == "reset" {
            *at = 0;
            return Ok(Value::from(()));
        }
        let current = self.items.get(*at).cloned().unwrap_or_default();
        *at = (*at + 1) % self.items.len();
        Ok(current)
    }

    fn render(self: &Arc<Self>, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        f.write_str("<Cycler object>")
    }
}

/// What `joiner()` gives: nothing the first time it is called, and its
/// separator each time after, as Jinja2's `Joiner` -- for lists written
/// out by hand with a separator between their items.
#[derive(Debug)]
pub(crate) struct Joiner {
    separator: Value,
    used: std::sync::atomic::AtomicBool,
}

impl Object for Joiner {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Plain
    }

    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        match key.as_str()? {
            "sep" => Some(self.separator.clone()),
            // Ordering: Relaxed -- only the flag's own value is read; the separator is
            // immutable and nothing else is published through the flag.
            "used" => Some(Value::from(
                self.used.load(std::sync::atomic::Ordering::Relaxed),
            )),
            _ => None,
        }
    }

    fn is_callable(self: &Arc<Self>) -> bool {
        true
    }

    fn call(self: &Arc<Self>, _: &State<'_, '_>, args: &[Value]) -> Result<Value, Error> {
        if !args.is_empty() {
            return Err(Error::new(
                ErrorKind::TooManyArguments,
                "a joiner is called with no arguments",
            ));
        }
        // Ordering: Relaxed -- the swap is atomic, so exactly one call sees `false`;
        // only the flag's own value is read and no other data is published through it.
        Ok(
            if self.used.swap(true, std::sync::atomic::Ordering::Relaxed) {
                self.separator.clone()
            } else {
                Value::from("")
            },
        )
    }

    fn render(self: &Arc<Self>, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        f.write_str("<Joiner object>")
    }
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "arguments arrive as values: `Kwargs`, `Rest` and `StringInput` have no borrowed form"
)]
mod builtins {
    use super::{Cycler, Error, Joiner, Range, Value};
    use crate::error::ErrorKind;
    use crate::macros::ok;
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
            .filter(|&count| count <= crate::bounds::MAX_ITEMS)
            .ok_or_else(crate::bounds::too_many)?;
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
        for (index, item) in ok!(crate::bounds::collect_bounded(items))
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

    /// A cycler over `items`, one at the least, as Jinja2's `cycler()`.
    ///
    /// ```jinja
    /// {% set row = cycler("odd", "even") %}
    /// {% for name in names %}<li class="{{ row.next() }}">{{ name }}{% endfor %}
    /// ```
    pub(crate) fn cycler(
        items: crate::value::Rest<Value>,
        named: crate::value::Kwargs,
    ) -> Result<Value, Error> {
        ok!(named.assert_all_used());
        if items.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                "at least one item has to be provided",
            ));
        }
        Ok(Value::from_object(Cycler {
            items: items.0,
            at: std::sync::Mutex::new(0),
        }))
    }

    /// A joiner with `sep` between what it joins -- `", "` unless given, by
    /// place or by name -- as Jinja2's `joiner()`.
    ///
    /// ```jinja
    /// {% set comma = joiner() %}
    /// {% for tag in tags %}{{ comma() }}{{ tag }}{% endfor %}
    /// ```
    pub(crate) fn joiner(
        given: crate::value::Rest<Value>,
        named: crate::value::Kwargs,
    ) -> Result<Value, Error> {
        let by_name: Option<Value> = ok!(named.get("sep"));
        ok!(named.assert_all_used());
        let separator = match (given.as_slice(), by_name) {
            ([], None) => Value::from(", "),
            ([], Some(separator)) => separator,
            ([separator], None) => separator.clone(),
            ([_], Some(_)) => {
                return Err(Error::new(
                    ErrorKind::TooManyArguments,
                    "joiner() got multiple values for argument 'sep'",
                ));
            }
            _ => {
                return Err(Error::new(
                    ErrorKind::TooManyArguments,
                    "joiner() takes at most one argument",
                ));
            }
        };
        Ok(Value::from_object(Joiner {
            separator,
            used: std::sync::atomic::AtomicBool::new(false),
        }))
    }
}
