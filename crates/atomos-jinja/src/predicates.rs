// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `tests` by Armin Ronacher, under the Apache License
// 2.0 (ATTRIBUTION.md); changed for atomos: Jinja2's tests, named apart from
// the crate's own.

//! The built-in tests: Jinja2's, written `value is name(arguments)`.
//!
//! A test answers true or false; `is not` negates it. Like the filters, each
//! is a function the environment holds under its name.

use crate::error::Error;
use crate::value::Value;
use crate::vm::State;

pub(crate) use builtins::*;

/// Checks if a value is undefined.
///
/// ```jinja
/// {{ 42 is undefined }} -> false
/// ```
pub(crate) fn is_undefined(v: &Value) -> bool {
    v.is_undefined()
}

/// Checks if a value is defined.
///
/// ```jinja
/// {{ 42 is defined }} -> true
/// ```
pub(crate) fn is_defined(v: &Value) -> bool {
    !v.is_undefined()
}

/// Checks if a value is none.
///
/// ```jinja
/// {{ none is none }} -> true
/// ```
pub(crate) fn is_none(v: &Value) -> bool {
    v.is_none()
}

/// Checks if a value is safe.
///
/// ```jinja
/// {{ "<hello>"|escape is safe }} -> true
/// ```
///
/// This filter is also registered with the `escaped` alias.
pub(crate) fn is_safe(v: &Value) -> bool {
    v.is_safe()
}

/// Whether the value can be called, as Python's `callable()` says: a
/// function, `loop`, a joiner -- and an undefined value, which Jinja2's
/// `Undefined` can be called as.
///
/// ```jinja
/// {{ range is callable }} -> true
/// ```
pub(crate) fn is_callable(v: &Value) -> bool {
    v.is_callable()
}

mod builtins {
    use super::{Error, State, Value};
    use crate::macros::ok;
    use crate::value::ValueKind;
    use crate::value::{ops, python_order};

    /// Return true if the object is a boolean value.
    ///
    /// ```jinja
    /// {{ true is boolean }} -> true
    /// ```
    pub(crate) fn is_boolean(v: &Value) -> bool {
        v.kind() == ValueKind::Bool
    }

    /// Checks if a value is odd.
    ///
    /// ```jinja
    /// {{ 41 is odd }} -> true
    /// ```
    pub(crate) fn is_odd(v: &Value) -> Result<bool, Error> {
        ops::rem(v, &Value::from(2)).map(|rest| rest == Value::from(1))
    }

    /// Checks if a value is even.
    ///
    /// ```jinja
    /// {{ 42 is even }} -> true
    /// ```
    pub(crate) fn is_even(v: &Value) -> Result<bool, Error> {
        ops::rem(v, &Value::from(2)).map(|rest| rest == Value::from(0))
    }

    /// Return true if the value is divisible by another one.
    ///
    /// ```jinja
    /// {{ 42 is divisibleby(2) }} -> true
    /// ```
    pub(crate) fn is_divisibleby(v: &Value, other: &Value) -> Result<bool, Error> {
        ops::rem(v, other).map(|rest| rest == Value::from(0))
    }

    /// Checks if this value is a number.
    ///
    /// ```jinja
    /// {{ 42 is number }} -> true
    /// {{ "42" is number }} -> false
    /// ```
    pub(crate) fn is_number(v: &Value) -> bool {
        // A truth is a number, as Python's bool is an int.
        matches!(v.kind(), ValueKind::Number | ValueKind::Bool)
    }

    /// Checks if this value is an integer.
    ///
    /// ```jinja
    /// {{ 42 is integer }} -> true
    /// {{ 42.0 is integer }} -> false
    /// ```
    pub(crate) fn is_integer(v: &Value) -> bool {
        v.is_integer()
    }

    /// Checks if this value is a float
    ///
    /// ```jinja
    /// {{ 42 is float }} -> false
    /// {{ 42.0 is float }} -> true
    /// ```
    pub(crate) fn is_float(v: &Value) -> bool {
        matches!(v.0, crate::value::ValueRepr::F64(_))
    }

    /// Checks if this value is a string.
    ///
    /// ```jinja
    /// {{ "42" is string }} -> true
    /// {{ 42 is string }} -> false
    /// ```
    pub(crate) fn is_string(v: &Value) -> bool {
        matches!(v.kind(), ValueKind::String)
    }

    /// Checks if this value is a sequence
    ///
    /// ```jinja
    /// {{ [1, 2, 3] is sequence }} -> true
    /// {{ 42 is sequence }} -> false
    /// ```
    pub(crate) fn is_sequence(v: &Value) -> bool {
        // What Python can take the length of and index: text, a list, a
        // table, and a range -- and the silent undefined, Jinja2's lenient
        // one, which has both, where an undefined name refuses and the test
        // says no.
        match v.kind() {
            ValueKind::String | ValueKind::Seq | ValueKind::Map => true,
            ValueKind::Iterable => v.len().is_some(),
            ValueKind::Undefined => crate::undefined::assert_defined(v).is_ok(),
            _ => false,
        }
    }

    /// Checks if this value can be iterated over.
    ///
    /// ```jinja
    /// {{ [1, 2, 3] is iterable }} -> true
    /// {{ 42 is iterable }} -> false
    /// ```
    pub(crate) fn is_iterable(v: &Value) -> Result<bool, Error> {
        if v.is_none() {
            return Ok(false);
        }
        ok!(crate::undefined::assert_defined(v));
        Ok(v.try_iter().is_ok())
    }

    /// Checks if this value is a mapping
    ///
    /// ```jinja
    /// {{ {"foo": "bar"} is mapping }} -> true
    /// {{ [1, 2, 3] is mapping }} -> false
    /// ```
    pub(crate) fn is_mapping(v: &Value) -> bool {
        matches!(v.kind(), ValueKind::Map)
    }

    /// Checks if the value is starting with a string.
    ///
    /// ```jinja
    /// {{ "foobar" is startingwith "foo" }} -> true
    /// {{ "foobar" is startingwith "bar" }} -> false
    /// ```
    pub(crate) fn is_startingwith(v: &str, other: &str) -> bool {
        v.starts_with(other)
    }

    /// Checks if the value is ending with a string.
    ///
    /// ```jinja
    /// {{ "foobar" is endingwith "bar" }} -> true
    /// {{ "foobar" is endingwith "foo" }} -> false
    /// ```
    pub(crate) fn is_endingwith(v: &str, other: &str) -> bool {
        v.ends_with(other)
    }

    /// Test version of `==`.
    ///
    /// This is useful when combined with [`select`](crate::filters::select).
    ///
    /// ```jinja
    /// {{ 1 is eq 1 }} -> true
    /// {{ [1, 2, 3]|select("==", 1) }} => [1]
    /// ```
    ///
    /// By default aliased to `equalto` and `==`.
    pub(crate) fn is_eq(value: &Value, other: &Value) -> Result<bool, Error> {
        ok!(crate::undefined::assert_defined(value));
        ok!(crate::undefined::assert_defined(other));
        Ok(*value == *other)
    }

    /// Test version of `!=`.
    ///
    /// This is useful when combined with [`select`](crate::filters::select).
    ///
    /// ```jinja
    /// {{ 2 is ne 1 }} -> true
    /// {{ [1, 2, 3]|select("!=", 1) }} => [2, 3]
    /// ```
    ///
    /// By default aliased to `!=`.
    pub(crate) fn is_ne(value: &Value, other: &Value) -> Result<bool, Error> {
        is_eq(value, other).map(|equal| !equal)
    }

    /// Test version of `<`.
    ///
    /// This is useful when combined with [`select`](crate::filters::select).
    ///
    /// ```jinja
    /// {{ 1 is lt 2 }} -> true
    /// {{ [1, 2, 3]|select("<", 2) }} => [1]
    /// ```
    ///
    /// By default aliased to `lessthan` and `<`.
    pub(crate) fn is_lt(value: &Value, other: &Value) -> Result<bool, Error> {
        python_order("<", value, other)
    }

    /// Test version of `<=`.
    ///
    /// This is useful when combined with [`select`](crate::filters::select).
    ///
    /// ```jinja
    /// {{ 1 is le 2 }} -> true
    /// {{ [1, 2, 3]|select("<=", 2) }} => [1, 2]
    /// ```
    ///
    /// By default aliased to `<=`.
    pub(crate) fn is_le(value: &Value, other: &Value) -> Result<bool, Error> {
        python_order("<=", value, other)
    }

    /// Test version of `>`.
    ///
    /// This is useful when combined with [`select`](crate::filters::select).
    ///
    /// ```jinja
    /// {{ 2 is gt 1 }} -> true
    /// {{ [1, 2, 3]|select(">", 2) }} => [3]
    /// ```
    ///
    /// By default aliased to `greaterthan` and `>`.
    pub(crate) fn is_gt(value: &Value, other: &Value) -> Result<bool, Error> {
        python_order(">", value, other)
    }

    /// Test version of `>=`.
    ///
    /// This is useful when combined with [`select`](crate::filters::select).
    ///
    /// ```jinja
    /// {{ 2 is ge 1 }} -> true
    /// {{ [1, 2, 3]|select(">=", 2) }} => [2, 3]
    /// ```
    ///
    /// By default aliased to `>=`.
    pub(crate) fn is_ge(value: &Value, other: &Value) -> Result<bool, Error> {
        python_order(">=", value, other)
    }

    /// Test version of `in`.
    ///
    /// ```jinja
    /// {{ 1 is in [1, 2, 3] }} -> true
    /// {{ [1, 2, 3]|select("in", [1, 2]) }} => [1, 2]
    /// ```
    ///
    /// This is useful when combined with [`select`](crate::filters::select).
    pub(crate) fn is_in(value: &Value, other: &Value) -> Result<bool, Error> {
        ok!(crate::undefined::assert_defined(value));
        ok!(crate::undefined::assert_defined(other));
        ops::contains(other, value).map(|found| found.is_true())
    }

    /// Checks if a value is `true`.
    ///
    /// ```jinja
    /// {% if value is true %}...{% endif %}
    /// ```
    pub(crate) fn is_true(value: &Value) -> bool {
        matches!(value.0, crate::value::ValueRepr::Bool(true))
    }

    /// Checks if a value is `false`.
    ///
    /// ```jinja
    /// {% if value is false %}...{% endif %}
    /// ```
    pub(crate) fn is_false(value: &Value) -> bool {
        matches!(value.0, crate::value::ValueRepr::Bool(false))
    }

    /// Checks if a filter with a given name is available.
    ///
    /// ```jinja
    /// {% if 'upper' is filter %}...{% endif %}
    /// ```
    pub(crate) fn is_filter(state: &State, name: &Value) -> Result<bool, Error> {
        ok!(crate::value::assert_hashable(name));
        Ok(name
            .as_str()
            .is_some_and(|name| state.env().get_filter(name).is_some()))
    }

    /// Checks if a test with a given name is available.
    ///
    /// ```jinja
    /// {% if 'greaterthan' is test %}...{% endif %}
    /// ```
    pub(crate) fn is_test(state: &State, name: &Value) -> Result<bool, Error> {
        ok!(crate::value::assert_hashable(name));
        Ok(name
            .as_str()
            .is_some_and(|name| state.env().get_test(name).is_some()))
    }

    /// Checks if a string is all lowercase.
    ///
    /// ```jinja
    /// {{ 'foo' is lower }} -> true
    /// ```
    pub(crate) fn is_lower(state: &State, v: &Value) -> Result<bool, Error> {
        ok!(crate::undefined::assert_defined(v));
        Ok(cased_and_all(&ok!(state.text_of(v)), char::is_lowercase))
    }

    /// Checks if a string is all uppercase.
    ///
    /// ```jinja
    /// {{ 'FOO' is upper }} -> true
    /// ```
    pub(crate) fn is_upper(state: &State, v: &Value) -> Result<bool, Error> {
        ok!(crate::undefined::assert_defined(v));
        Ok(cased_and_all(&ok!(state.text_of(v)), char::is_uppercase))
    }

    /// Python's `islower` and `isupper`: at least one cased character, and
    /// every one of them `case`.
    fn cased_and_all(text: &str, case: impl Fn(char) -> bool) -> bool {
        let mut cased = text
            .chars()
            .filter(|&c| c.is_lowercase() || c.is_uppercase())
            .peekable();
        cased.peek().is_some() && cased.all(case)
    }

    /// Checks if two values are identical.
    ///
    /// This primarily exists for compatibilith with Jinja2.  It can be seen as a much
    /// stricter comparison than a regular comparison.  The main difference is that
    /// values that have the same structure but a different internal object will not
    /// compare equal.
    ///
    /// ```jinja
    /// {{ [1, 2, 3] is sameas [1, 2, 3] }}
    ///     -> false
    ///
    /// {{ false is sameas false }}
    ///     -> true
    /// ```
    pub(crate) fn is_sameas(value: &Value, other: &Value) -> bool {
        match (value.as_object(), other.as_object()) {
            (Some(a), Some(b)) => a.is_same_object(b),
            (None, Some(_)) | (Some(_), None) => false,
            (None, None) => {
                if value.kind() != other.kind() || value.is_integer() != other.is_integer() {
                    false
                } else {
                    value == other
                }
            }
        }
    }
}
