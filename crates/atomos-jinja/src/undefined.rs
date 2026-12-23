// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `utils` by Armin Ronacher, under the Apache License
// 2.0 (ATTRIBUTION.md); changed for atomos: Jinja2's `StrictUndefined` the one
// behaviour.

//! Jinja2's `StrictUndefined`, the engine's one way with a name nobody set:
//! an undefined value is refused where it is used -- printed, iterated, tested
//! for truth -- and only `is defined` and `|default` may look at it.

use crate::error::{Error, ErrorKind};
use crate::value::{UndefinedType, Value, ValueIter, ValueRepr};

/// Refuses an undefined value -- a name nobody set, an attribute or item
/// nothing has -- where it is used: printed, iterated, tested for truth,
/// given to a filter as text. Jinja2's `StrictUndefined`, the only way the
/// engine has. `is defined` and `|default` see it without this; so does
/// everything for the silent undefined, the missing `else` of an if
/// expression, which Jinja2 makes its lenient `Undefined` whatever else
/// undefined is. A value that holds an error -- an iteration that failed
/// half way -- gives that error here too.
#[inline]
pub(crate) fn assert_defined(value: &Value) -> Result<(), Error> {
    match value.0 {
        ValueRepr::Undefined(UndefinedType::Default) => Err(Error::from(ErrorKind::UndefinedError)),
        ValueRepr::Invalid(_) => value.clone().validate().map(drop),
        _ => Ok(()),
    }
}

/// A value that holds an error refused with it, where an undefined one goes
/// through: what is only looked for, as `x in []`, which Python answers
/// without comparing `x` to anything.
#[inline]
pub(crate) fn assert_valid(value: &Value) -> Result<(), Error> {
    match value.0 {
        ValueRepr::Invalid(_) => value.clone().validate().map(drop),
        _ => Ok(()),
    }
}

/// Whether a value is true, [refused](assert_defined) where undefined.
#[inline]
pub(crate) fn is_true(value: &Value) -> Result<bool, Error> {
    assert_defined(value).map(|()| value.is_true())
}

/// The items of a value, [refused](assert_defined) where undefined.
#[inline]
pub(crate) fn try_iter(value: &Value) -> Result<ValueIter, Error> {
    assert_defined(value).and_then(|()| value.try_iter())
}

/// What a lookup that found nothing gives: undefined -- and, where what it
/// looked into was undefined itself, an error: an attribute of nothing is
/// refused even in Jinja2's lenient `Undefined`.
pub(crate) fn undefined_lookup(parent_was_undefined: bool) -> Result<Value, Error> {
    if parent_was_undefined {
        Err(Error::from(ErrorKind::UndefinedError))
    } else {
        Ok(Value::UNDEFINED)
    }
}
