// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `value::argtypes` by Armin Ronacher, under the Apache
// License 2.0 (ATTRIBUTION.md); changed for atomos: the names of keyword
// arguments copied out paid for in fuel.

//! How a filter, a test or a function takes its arguments: the values it is
//! called with turned into the Rust types it is written with -- an integer,
//! text, a list, keyword arguments -- and its answer turned back into a value.
//!
//! A conversion refuses what Python would refuse: a float where an index is
//! wanted, an undefined value where one must be there, a keyword argument
//! nobody reads.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashSet;
use std::ops::Deref;
use std::sync::Arc;

use super::{Enumerator, Object};
use crate::error::{Error, ErrorKind};
use crate::numeric;
use crate::value::{Packed, SmallStr, StringType, Value, ValueKind, ValueMap, ValueRepr};
use crate::vm::State;
use crate::vm::fuel;

/// A utility trait that represents the return value of functions, filters and tests.
///
/// It's implemented for the following types:
///
/// * `Rv` where `Rv` implements `Into<AnyMapObject>`
/// * `Result<Rv, Error>` where `Rv` implements `Into<Value>`
pub(crate) trait FunctionResult {
    #[doc(hidden)]
    fn into_result(self) -> Result<Value, Error>;
}

impl<I: Into<Value>> FunctionResult for Result<I, Error> {
    fn into_result(self) -> Result<Value, Error> {
        self.map(Into::into)
    }
}

impl<I: Into<Value>> FunctionResult for I {
    fn into_result(self) -> Result<Value, Error> {
        Ok(self.into())
    }
}

/// Helper trait representing valid filter, test and function arguments.
///
/// Since it's more convenient to write filters and tests with concrete
/// types instead of values, this helper trait exists to automatically
/// perform this conversion.  It is implemented for functions up to an
/// arity of 5 parameters.
///
/// For each argument the conversion is performed via the [`ArgType`]
/// trait which is implemented for many common types.  For manual
/// conversions the [`from_args`] utility should be used.
pub(crate) trait FunctionArgs<'a> {
    /// The output type of the function arguments.
    type Output;

    /// Converts to function arguments from a slice of values.
    #[doc(hidden)]
    fn from_values(state: Option<&'a State>, values: &'a [Value]) -> Result<Self::Output, Error>;
}

/// Utility function to convert a slice of values into arguments.
///
/// This performs the same conversion that [`Function`](crate::functions::Function)
/// performs.  It exists so that you one can leverage the same functionality when
/// implementing [`Object::call_method`](crate::value::Object::call_method).
///
/// Note that only value conversions are supported which means that `&State` is not
/// a valid conversion type.
///
/// You can also use this function to split positional and keyword arguments ([`Kwargs`]):
#[inline]
pub(crate) fn from_args<'a, Args>(values: &'a [Value]) -> Result<Args, Error>
where
    Args: FunctionArgs<'a, Output = Args>,
{
    Args::from_values(None, values)
}

/// A trait implemented by all filter/test argument types.
///
/// This trait is used by [`FunctionArgs`].  It's implemented for many common
/// types that are typically passed to filters, tests or functions.  It's
/// implemented for the following types:
///
/// * eval state: [`&State`](crate::State) (see below for notes)
/// * unsigned integers: [`u32`], [`u64`], [`u128`], [`usize`]
/// * signed integers: [`i32`], [`i64`], [`i128`]
/// * floats: [`f64`]
/// * bool: [`bool`]
/// * string: [`String`], [`&str`], `Cow<'_, str>`, [`StringInput`], [`char`]
/// * values: [`Value`], `&Value`
/// * vectors: [`Vec<T>`]
/// * objects: [`DynObject`], [`Arc<T>`], `&T` (where `T` is an [`Object`])
/// * keyword arguments: [`Kwargs`]
/// * leftover arguments: [`Rest<T>`]
///
/// The type is also implemented for optional values (`Option<T>`) which is used
/// to encode optional parameters to filters, functions or tests.  Additionally
/// it's implemented for [`Rest<T>`] which is used to encode the remaining arguments
/// of a function call.
///
/// ## Notes on Borrowing
///
/// Note on that there is an important difference between `String` and `&str`:
/// the former will be valid for all values and an implicit conversion to string
/// via [`ToString`] will take place, for the latter only values which are already
/// strings will be passed.  A compromise between the two is `Cow<'_, str>` which
/// will behave like `String` but borrows when possible.
///
/// There are also further restrictions imposed on borrowing in some situations.
/// For instance you cannot implicitly borrow out of sequences which means that
/// for instance `Vec<&str>` is not a legal argument.
///
/// ## Notes on State
///
/// When `&State` is used, it does not consume a passed parameter.  This means that
/// a filter that takes `(&State, String)` actually only has one argument.  The
/// state is passed implicitly.
pub(crate) trait ArgType<'a> {
    /// The output type of this argument.
    type Output;

    #[doc(hidden)]
    fn from_value(value: Option<&'a Value>) -> Result<Self::Output, Error>;

    #[doc(hidden)]
    fn from_state_and_value(
        _state: Option<&'a State>,
        value: Option<&'a Value>,
    ) -> Result<(Self::Output, usize), Error> {
        Ok((Self::from_value(value)?, 1))
    }

    #[doc(hidden)]
    #[inline]
    fn from_state_and_values(
        state: Option<&'a State>,
        values: &'a [Value],
        offset: usize,
    ) -> Result<(Self::Output, usize), Error> {
        Self::from_state_and_value(state, values.get(offset))
    }

    #[doc(hidden)]
    #[inline]
    fn is_trailing() -> bool {
        false
    }
}

macro_rules! tuple_impls {
    ( $( $name:ident )* * $rest_name:ident ) => {
        impl<'a, $($name,)* $rest_name> FunctionArgs<'a> for ($($name,)* $rest_name,)
            where $($name: ArgType<'a>,)* $rest_name: ArgType<'a>
        {
            type Output = ($($name::Output,)* $rest_name::Output ,);

            fn from_values(state: Option<&'a State>, mut values: &'a [Value]) -> Result<Self::Output, Error> {
                #![expect(non_snake_case, reason = "bound under the type parameters' names")]
                $( let $name; )*
                let mut index = 0;

                // special case: the last type is marked trailing (eg: for Kwargs) and we have at
                // least one value.  In that case we need to read it first before going to the rest
                // of the arguments.  This is needed to support from_args::<(&[Value], Kwargs)>
                // or similar.
                let first = if $rest_name::is_trailing() && !values.is_empty() {
                    let (val, offset) = $rest_name::from_state_and_values(state, values, values.len() - 1)?;
                    values = &values[..values.len() - offset];
                    Some(val)
                } else {
                    None
                };
                $(
                    let (val, offset) = $name::from_state_and_values(state, values, index)?;
                    $name = val;
                    index += offset;
                )*

                let $rest_name = match first {
                    Some(val) => val,
                    None => {
                        let (val, offset) = $rest_name::from_state_and_values(state, values, index)?;
                        index += offset;
                        val
                    }
                };

                if values.get(index).is_some() {
                    Err(Error::from(ErrorKind::TooManyArguments))
                } else {
                    Ok(($($name,)* $rest_name,))
                }
            }
        }
    };
}

tuple_impls! { *A }
tuple_impls! { A *B }
tuple_impls! { A B *C }
tuple_impls! { A B C *D }
tuple_impls! { A B C D *E }
tuple_impls! { A B C D E *F }

impl From<ValueRepr> for Value {
    #[inline]
    fn from(val: ValueRepr) -> Value {
        Value(val)
    }
}

impl<'a> From<&'a str> for Value {
    #[inline]
    fn from(val: &'a str) -> Self {
        SmallStr::try_new(val).map_or_else(
            || Value(ValueRepr::String(val.into(), StringType::Normal)),
            |small_str| Value(ValueRepr::SmallStr(small_str)),
        )
    }
}

impl From<String> for Value {
    #[inline]
    fn from(val: String) -> Self {
        // There is no benefit here of "reusing" the string allocation.  The reason
        // is that From<String> for Arc<str> copies the bytes over anyways.
        Value::from(val.as_str())
    }
}

impl From<()> for Value {
    #[inline]
    fn from((): ()) -> Self {
        ValueRepr::None.into()
    }
}

impl<V: Into<Value>> FromIterator<V> for Value {
    fn from_iter<T: IntoIterator<Item = V>>(iter: T) -> Self {
        Value::from_object(iter.into_iter().map(Into::into).collect::<Vec<Value>>())
    }
}

impl<K: Into<Value>, V: Into<Value>> FromIterator<(K, V)> for Value {
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        Value::from_object(
            iter.into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect::<ValueMap>(),
        )
    }
}

macro_rules! value_from {
    ($src:ty, $dst:ident) => {
        impl From<$src> for Value {
            #[inline]
            fn from(val: $src) -> Self {
                ValueRepr::$dst(From::from(val)).into()
            }
        }
    };
}

impl From<i128> for Value {
    #[inline]
    fn from(val: i128) -> Self {
        ValueRepr::I128(Packed(val)).into()
    }
}

impl From<u128> for Value {
    #[inline]
    fn from(val: u128) -> Self {
        ValueRepr::U128(Packed(val)).into()
    }
}

impl From<char> for Value {
    #[inline]
    fn from(val: char) -> Self {
        let mut encoded = [0u8; 4];
        Value::from(&*val.encode_utf8(&mut encoded))
    }
}

value_from!(bool, Bool);
value_from!(u32, U64);
value_from!(u64, U64);
value_from!(i32, I64);
value_from!(i64, I64);
value_from!(f64, F64);

fn unsupported_conversion(kind: ValueKind, target: &str) -> Error {
    Error::new(
        ErrorKind::InvalidOperation,
        format!("cannot convert {kind} to {target}"),
    )
}

/// A primitive as an argument: converted from the value it is given, which
/// must be there.
macro_rules! primitive_arg_type {
    ($ty:ident) => {
        impl<'a> ArgType<'a> for $ty {
            type Output = Self;
            fn from_value(value: Option<&Value>) -> Result<Self, Error> {
                match value {
                    Some(value) => TryFrom::try_from(value.clone()),
                    None => Err(Error::from(ErrorKind::MissingArgument)),
                }
            }
        }
    };
}

macro_rules! primitive_try_from {
    ($ty:ident, {
        $($pat:pat => $expr:expr,)*
    }) => {
        impl TryFrom<Value> for $ty {
            type Error = Error;

            fn try_from(value: Value) -> Result<Self, Self::Error> {
                match value.0 {
                    $($pat => TryFrom::try_from($expr).ok(),)*
                    _ => None
                }.ok_or_else(|| unsupported_conversion(value.kind(), stringify!($ty)))
            }
        }

        primitive_arg_type!($ty);
    }
}

/// An integer type from a value: a truth or an integer it holds, as Python
/// takes an index or a count -- never a float, not even a whole one.
macro_rules! primitive_int_try_from {
    ($ty:ident) => {
        impl TryFrom<Value> for $ty {
            type Error = Error;

            fn try_from(value: Value) -> Result<Self, Self::Error> {
                match value.0 {
                    ValueRepr::Bool(val) => Self::try_from(u8::from(val)).ok(),
                    ValueRepr::I64(val) => Self::try_from(val).ok(),
                    ValueRepr::U64(val) => Self::try_from(val).ok(),
                    ValueRepr::I128(val) => Self::try_from(val.0).ok(),
                    ValueRepr::U128(val) => Self::try_from(val.0).ok(),
                    _ => None,
                }
                .ok_or_else(|| unsupported_conversion(value.kind(), stringify!($ty)))
            }
        }

        primitive_arg_type!($ty);
    };
}

primitive_int_try_from!(u32);
primitive_int_try_from!(i32);
primitive_int_try_from!(i64);
primitive_int_try_from!(usize);
primitive_int_try_from!(i128);

primitive_try_from!(bool, {
    ValueRepr::Bool(val) => val,
});
primitive_try_from!(f64, {
    ValueRepr::U64(val) => numeric::float(val),
    ValueRepr::I64(val) => numeric::float(val),
    ValueRepr::U128(val) => numeric::float_of_u128(val.0),
    ValueRepr::I128(val) => numeric::float(val.0),
    ValueRepr::F64(val) => val,
});

impl<'a> ArgType<'a> for &str {
    type Output = &'a str;

    fn from_value(value: Option<&'a Value>) -> Result<Self::Output, Error> {
        match value {
            Some(value) => value
                .as_str()
                .ok_or_else(|| Error::new(ErrorKind::InvalidOperation, "value is not a string")),
            None => Err(Error::from(ErrorKind::MissingArgument)),
        }
    }
}

impl TryFrom<Value> for Arc<str> {
    type Error = Error;

    fn try_from(value: Value) -> Result<Self, Self::Error> {
        match value.0 {
            ValueRepr::String(x, _) => Ok(x),
            ValueRepr::SmallStr(x) => Ok(Arc::from(x.as_str())),
            _ => Err(Error::new(
                ErrorKind::InvalidOperation,
                "value is not a string",
            )),
        }
    }
}

impl<'a> ArgType<'a> for Arc<str> {
    type Output = Arc<str>;

    fn from_value(value: Option<&'a Value>) -> Result<Self::Output, Error> {
        match value {
            Some(value) => TryFrom::try_from(value.clone()),
            None => Err(Error::from(ErrorKind::MissingArgument)),
        }
    }
}

impl<'a, T: ArgType<'a>> ArgType<'a> for Option<T> {
    type Output = Option<T::Output>;

    // Left out: not given, given as none, or the silent undefined of a
    // place nobody filled. An undefined name given is refused, not taken as
    // left out.
    fn from_value(value: Option<&'a Value>) -> Result<Self::Output, Error> {
        match value {
            Some(value) => {
                crate::undefined::assert_defined(value)?;
                if value.is_undefined() || value.is_none() {
                    Ok(None)
                } else {
                    T::from_value(Some(value)).map(Some)
                }
            }
            None => Ok(None),
        }
    }
}

fn value_to_string_cow(value: &Value) -> Result<Cow<'_, str>, Error> {
    Ok(match value.0 {
        ValueRepr::String(ref s, _) => Cow::Borrowed(s as &str),
        ValueRepr::SmallStr(ref s) => Cow::Borrowed(s.as_str()),
        ValueRepr::U64(v) => Cow::Owned(v.to_string()),
        ValueRepr::I64(v) => Cow::Owned(v.to_string()),
        ValueRepr::Bool(v) => Cow::Borrowed(if v { "True" } else { "False" }),
        _ => {
            if value.is_kwargs() {
                return Err(Error::new(
                    ErrorKind::InvalidOperation,
                    "cannot convert kwargs to string",
                ));
            }
            return crate::bounds::text_of(value);
        }
    })
}

/// A string coerced from a value together with its safety provenance.
///
/// `StringInput` can be used as an argument to filters and functions when a
/// string transformation needs to account for whether the input value was
/// marked safe.  Unlike [`String`] and [`Cow<str>`], it retains that information
/// during argument conversion.
///
/// It intentionally does not dereference to `str`, since doing so would make it
/// easy to apply a string transformation and accidentally discard the safety
/// provenance.
#[derive(Debug)]
pub(crate) struct StringInput<'a> {
    value: Cow<'a, str>,
    safe: bool,
}

impl<'a> StringInput<'a> {
    fn from_value(value: &'a Value) -> Result<Self, Error> {
        Ok(StringInput {
            value: value_to_string_cow(value)?,
            safe: value.is_safe(),
        })
    }

    /// Returns the coerced string.
    pub(crate) fn as_str(&self) -> &str {
        &self.value
    }

    /// Returns `true` if the original value was marked safe.
    pub(crate) fn is_safe(&self) -> bool {
        self.safe
    }

    /// Formats the string for insertion into a safe result.
    ///
    /// Safe inputs are returned unchanged.  Other inputs are escaped in the
    /// same way as the [`escape`](crate::filters::escape) filter.
    pub(crate) fn format(&self) -> Result<Cow<'_, str>, Error> {
        if self.safe {
            Ok(Cow::Borrowed(self.as_str()))
        } else {
            Ok(Cow::Owned(
                crate::filters::escape_html(&Value::from(self.as_str()))?.to_string(),
            ))
        }
    }

    /// Wraps a derived string while preserving the input's safety.
    ///
    /// This should only be used when the output is derived entirely from this
    /// input and does not introduce other potentially unsafe content.
    pub(crate) fn preserve_safety(&self, value: String) -> Value {
        Value::text_with_safety(value, self.safe)
    }
}

impl<'a> ArgType<'a> for StringInput<'_> {
    type Output = StringInput<'a>;

    fn from_value(value: Option<&'a Value>) -> Result<Self::Output, Error> {
        match value {
            Some(value) => StringInput::from_value(value),
            None => Err(Error::from(ErrorKind::MissingArgument)),
        }
    }

    fn from_state_and_value(
        _state: Option<&'a State>,
        value: Option<&'a Value>,
    ) -> Result<(Self::Output, usize), Error> {
        let value = value.ok_or_else(|| Error::from(ErrorKind::MissingArgument))?;
        crate::undefined::assert_defined(value)?;
        Ok((StringInput::from_value(value)?, 1))
    }
}

impl<'a> ArgType<'a> for Cow<'_, str> {
    type Output = Cow<'a, str>;

    #[inline]
    fn from_value(value: Option<&'a Value>) -> Result<Cow<'a, str>, Error> {
        match value {
            Some(value) => value_to_string_cow(value),
            None => Err(Error::from(ErrorKind::MissingArgument)),
        }
    }

    fn from_state_and_value(
        _state: Option<&'a State>,
        value: Option<&'a Value>,
    ) -> Result<(Self::Output, usize), Error> {
        if let Some(value) = value {
            crate::undefined::assert_defined(value)?;
        }
        Ok((Self::from_value(value)?, 1))
    }
}

impl<'a> ArgType<'a> for &Value {
    type Output = &'a Value;

    #[inline]
    fn from_value(value: Option<&'a Value>) -> Result<&'a Value, Error> {
        match value {
            Some(value) => Ok(value),
            None => Err(Error::from(ErrorKind::MissingArgument)),
        }
    }
}

impl<'a> ArgType<'a> for &[Value] {
    type Output = &'a [Value];

    #[inline]
    fn from_value(value: Option<&'a Value>) -> Result<&'a [Value], Error> {
        match value {
            Some(value) => Ok(std::slice::from_ref(value)),
            None => Err(Error::from(ErrorKind::MissingArgument)),
        }
    }

    fn from_state_and_values(
        _state: Option<&'a State>,
        values: &'a [Value],
        offset: usize,
    ) -> Result<(&'a [Value], usize), Error> {
        let args = values.get(offset..).unwrap_or_default();
        Ok((args, args.len()))
    }
}

/// Utility type to capture remaining arguments.
///
/// In some cases you might want to have a variadic function.  In that case
/// you can define the last argument to a [`Function`](crate::functions::Function)
/// this way.  The `Rest<T>` type will collect all the remaining arguments
/// here.  It's implemented for all [`ArgType`]s.  The type itself deref's
/// into the inner vector.
#[derive(Debug)]
pub(crate) struct Rest<T>(pub Vec<T>);

impl<T> Deref for Rest<T> {
    type Target = Vec<T>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<'a, T: ArgType<'a, Output = T>> ArgType<'a> for Rest<T> {
    type Output = Self;

    fn from_value(value: Option<&'a Value>) -> Result<Self, Error> {
        let rest = value.iter().map(|v| T::from_value(Some(v)));
        Ok(Rest(rest.collect::<Result<_, _>>()?))
    }

    fn from_state_and_values(
        state: Option<&'a State>,
        values: &'a [Value],
        offset: usize,
    ) -> Result<(Self, usize), Error> {
        let args = values.get(offset..).unwrap_or_default();
        let rest = args
            .iter()
            .map(|v| T::from_state_and_value(state, Some(v)).map(|x| x.0));
        Ok((Rest(rest.collect::<Result<_, _>>()?), args.len()))
    }
}

/// An argument that may be left out, where `none` is a value like any other:
/// only one not given -- or given as the silent undefined, which is how a
/// keyword argument's empty place arrives -- is absent, and an undefined name
/// is kept, to be refused where it is used. `Option` reads `none` as absent
/// too, which for `default(none)` is the wrong answer.
#[derive(Debug)]
pub(crate) struct Given(pub(crate) Option<Value>);

impl<'a> ArgType<'a> for Given {
    type Output = Given;

    fn from_value(value: Option<&'a Value>) -> Result<Self::Output, Error> {
        Ok(Given(
            value.filter(|value| !value.is_silent_undefined()).cloned(),
        ))
    }
}

/// Utility to accept keyword arguments.
///
/// Keyword arguments are represented as regular values as the last argument
/// in an argument list.  This can be quite complex to use manually so this
/// type is added as a utility.  You can use [`get`](Self::get) to fetch a
/// single keyword argument and then use [`assert_all_used`](Self::assert_all_used)
/// to make sure extra arguments create an error.
///
/// Here an example of a function modifying values in different ways.
///
/// If for whatever reason you need a value again you can use [`Into`] to
/// convert it back into a [`Value`].  This is particularly useful when performing
/// calls into values.  To create a [`Kwargs`] object from scratch you can use
/// [`FromIterator`]:
///
/// When working with [`Rest`] you can use [`from_args`] to split all arguments into
/// positional arguments and keyword arguments:
#[derive(Debug, Clone)]
pub(crate) struct Kwargs {
    pub(crate) values: Arc<KwargsValues>,
    used: RefCell<HashSet<String>>,
}

/// The table inside [`Kwargs`]: the keyword arguments a call was given, by
/// name, shared rather than copied as the call passes them on.
#[repr(transparent)]
#[derive(Debug, Default)]
pub(crate) struct KwargsValues(ValueMap);

impl Deref for KwargsValues {
    type Target = ValueMap;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Object for KwargsValues {
    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        self.0.get(key).cloned()
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        // Its names copied out, a fuel each.
        if !fuel::steps(self.0.len()) {
            return Enumerator::Empty;
        }
        Enumerator::Values(self.0.keys().cloned().collect())
    }

    fn enumerator_len(self: &Arc<Self>) -> Option<usize> {
        Some(self.0.len())
    }
}

/// How much text a call is handed: its arguments' bytes, a keyword
/// argument's among them.
pub(crate) fn text_handed(args: &[Value]) -> usize {
    let text = |value: &Value| value.text_bytes().map_or(0, <[u8]>::len);
    args.iter()
        .map(|arg| match arg.downcast_object_ref::<KwargsValues>() {
            Some(named) => named.values().map(text).fold(0, usize::saturating_add),
            None => text(arg),
        })
        .fold(0, usize::saturating_add)
}

impl<'a> ArgType<'a> for Kwargs {
    type Output = Self;

    fn from_value(value: Option<&'a Value>) -> Result<Self, Error> {
        match value {
            Some(value) => {
                Kwargs::extract(value).ok_or_else(|| Error::from(ErrorKind::MissingArgument))
            }
            None => Ok(Kwargs::new(Arc::default())),
        }
    }

    fn from_state_and_values(
        _state: Option<&'a State>,
        values: &'a [Value],
        offset: usize,
    ) -> Result<(Self, usize), Error> {
        let args = values
            .get(offset)
            .and_then(Kwargs::extract)
            .map_or_else(|| (Kwargs::new(Arc::default()), 0), |kwargs| (kwargs, 1));

        Ok(args)
    }

    fn is_trailing() -> bool {
        true
    }
}

impl Kwargs {
    fn new(map: Arc<KwargsValues>) -> Kwargs {
        Kwargs {
            values: map,
            used: RefCell::new(HashSet::new()),
        }
    }

    /// Given a value, extracts the kwargs if there are any.
    pub(crate) fn extract(value: &Value) -> Option<Kwargs> {
        value
            .as_object()
            .and_then(super::object::DynObject::downcast::<KwargsValues>)
            .map(Kwargs::new)
    }

    /// Wraps a value map into kwargs.
    pub(crate) fn wrap(map: ValueMap) -> Value {
        Value::from_object(KwargsValues(map))
    }

    /// Get a single argument from the kwargs but don't mark it as used.
    pub(crate) fn peek<'a, T>(&'a self, key: &'a str) -> Result<T, Error>
    where
        T: ArgType<'a, Output = T>,
    {
        T::from_value(self.values.get(&Value::from(key))).map_err(|mut error| {
            if error.kind() == ErrorKind::MissingArgument && error.detail().is_none() {
                error.set_detail(format!("missing keyword argument '{key}'"));
            }
            error
        })
    }

    /// Gets a single argument from the kwargs and marks it as used.
    ///
    /// This method works pretty much like [`from_args`] and marks any parameter
    /// used internally.  For optional arguments you would typically use
    /// `Option<T>` and for non optional ones directly `T`.
    ///
    /// Examples:
    ///
    /// If you don't want to mark it as used, us [`peek`](Self::peek) instead.
    pub(crate) fn get<'a, T>(&'a self, key: &'a str) -> Result<T, Error>
    where
        T: ArgType<'a, Output = T>,
    {
        let rv = self.peek::<T>(key)?;
        self.used.borrow_mut().insert(key.to_string());
        Ok(rv)
    }

    /// Checks if a keyword argument exists.
    pub(crate) fn has(&self, key: &str) -> bool {
        self.values.contains_key(&Value::from(key))
    }

    /// Asserts that all kwargs were used.
    pub(crate) fn assert_all_used(&self) -> Result<(), Error> {
        // Keyword arguments are names: the parser takes no other, and `**`
        // refuses a key that is not text.
        let used = self.used.borrow();
        match self
            .values
            .keys()
            .filter_map(Value::as_str)
            .find(|key| !used.contains(*key))
        {
            Some(key) => Err(Error::new(
                ErrorKind::TooManyArguments,
                format!("unknown keyword argument '{key}'"),
            )),
            None => Ok(()),
        }
    }
}

impl<'a> FromIterator<(&'a str, Value)> for Kwargs {
    fn from_iter<T>(iter: T) -> Self
    where
        T: IntoIterator<Item = (&'a str, Value)>,
    {
        Kwargs::new(Arc::new(KwargsValues(
            iter.into_iter().map(|(k, v)| (Value::from(k), v)).collect(),
        )))
    }
}

impl From<Kwargs> for Value {
    fn from(value: Kwargs) -> Self {
        Value::from_dyn_object(value.values)
    }
}

impl<'a> ArgType<'a> for Value {
    type Output = Self;

    fn from_value(value: Option<&'a Value>) -> Result<Self, Error> {
        match value {
            Some(value) => Ok(value.clone()),
            None => Err(Error::from(ErrorKind::MissingArgument)),
        }
    }
}

impl<'a> ArgType<'a> for String {
    type Output = Self;

    fn from_value(value: Option<&'a Value>) -> Result<Self, Error> {
        match value {
            Some(value) => {
                if value.is_kwargs() {
                    return Err(Error::new(
                        ErrorKind::InvalidOperation,
                        "cannot convert kwargs to string",
                    ));
                }
                crate::bounds::text_of(value).map(Cow::into_owned)
            }
            None => Err(Error::from(ErrorKind::MissingArgument)),
        }
    }

    fn from_state_and_value(
        _state: Option<&'a State>,
        value: Option<&'a Value>,
    ) -> Result<(Self::Output, usize), Error> {
        if let Some(value) = value {
            crate::undefined::assert_defined(value)?;
        }
        Ok((Self::from_value(value)?, 1))
    }
}

impl From<usize> for Value {
    fn from(val: usize) -> Self {
        Value::from(val as u64)
    }
}

impl<I: Into<Value>> From<Option<I>> for Value {
    fn from(value: Option<I>) -> Self {
        match value {
            Some(value) => value.into(),
            None => Value::from(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::sync::Arc;

    use super::{ArgType, Kwargs, Rest, StringInput, from_args};
    use crate::error::ErrorKind;
    use crate::value::{Enumerator, Object, Value};
    use crate::vm::fuel::{self, FuelTracker};

    #[test]
    fn an_integer_or_a_float_converts_to_an_f64() {
        let v = Value::from(42u32);
        let f: f64 = v.try_into().unwrap();
        assert_eq!(f, 42.0);
        let v = Value::from(42.5);
        let f: f64 = v.try_into().unwrap();
        assert_eq!(f, 42.5);
    }

    #[test]
    fn keyword_arguments_are_split_from_the_positional_rest() {
        let args = [
            Value::from(42),
            Value::from(true),
            Value::from(Kwargs::from_iter([
                ("foo", Value::from(1)),
                ("bar", Value::from(2)),
            ])),
        ];
        let (args, kwargs) = from_args::<(&[Value], Kwargs)>(&args).unwrap();
        assert_eq!(args, &[Value::from(42), Value::from(true)]);
        assert_eq!(kwargs.get::<Value>("foo").unwrap(), Value::from(1));
        assert_eq!(kwargs.get::<Value>("bar").unwrap(), Value::from(2));
    }

    #[test]
    fn keyword_arguments_are_refused_as_a_string() {
        let kwargs = Kwargs::from_iter([("foo", Value::from(1)), ("bar", Value::from(2))]);
        let args = [Value::from(kwargs)];

        let result = from_args::<(String,)>(&args);
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().to_string(),
            "invalid operation: cannot convert kwargs to string"
        );

        let result = from_args::<(Cow<str>,)>(&args);
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().to_string(),
            "invalid operation: cannot convert kwargs to string"
        );
    }

    #[test]
    fn an_argument_not_given_is_missing_whatever_its_type() {
        fn missing<'a, T: ArgType<'a>>() -> Option<ErrorKind> {
            T::from_value(None).err().map(|error| error.kind())
        }
        let missing_argument = Some(ErrorKind::MissingArgument);
        assert_eq!(missing::<&str>(), missing_argument);
        assert_eq!(missing::<Arc<str>>(), missing_argument);
        assert_eq!(missing::<StringInput<'_>>(), missing_argument);
        assert_eq!(missing::<&[Value]>(), missing_argument);
        assert_eq!(missing::<Value>(), missing_argument);
        assert_eq!(missing::<String>(), missing_argument);
        // Keyword arguments not given are none; a value that is not them is
        // none given either.
        let none = Kwargs::from_value(None).expect("none");
        assert!(none.values.is_empty());
        let refused = Kwargs::from_value(Some(&Value::from(1))).expect_err("no keywords");
        assert_eq!(refused.kind(), ErrorKind::MissingArgument);
        // Peeked at and not there: missing, by its name.
        let peeked = none.peek::<Value>("indent").expect_err("not there");
        assert_eq!(peeked.kind(), ErrorKind::MissingArgument);
        assert_eq!(peeked.detail(), Some("missing keyword argument 'indent'"));
    }

    #[test]
    fn a_value_of_another_kind_is_refused_as_an_argument() {
        let number = Value::from(1);
        let refused = <&str>::from_value(Some(&number)).expect_err("not a string");
        assert_eq!(refused.kind(), ErrorKind::InvalidOperation);
        assert_eq!(refused.detail(), Some("value is not a string"));
        let text = Value::from("yes");
        assert_eq!(
            bool::try_from(text.clone()).expect_err("not a bool").kind(),
            ErrorKind::InvalidOperation
        );
        assert_eq!(
            f64::try_from(text).expect_err("not a number").kind(),
            ErrorKind::InvalidOperation
        );
        // The rest taken one at a time: one value is a rest of one, none an
        // empty one, and one of another kind refused.
        assert_eq!(
            *Rest::<i64>::from_value(Some(&Value::from(3))).expect("one"),
            [3]
        );
        assert!(Rest::<i64>::from_value(None).expect("none").is_empty());
        assert!(Rest::<i64>::from_value(Some(&Value::from("x"))).is_err());
        // The rest of a call's arguments from an offset: each of them, and
        // how many it took; one of another kind refuses the whole rest.
        let given = [Value::from(1), Value::from(2), Value::from(3)];
        let (rest, taken) = Rest::<i64>::from_state_and_values(None, &given, 1).expect("two");
        assert_eq!((rest.0, taken), (vec![2, 3], 2));
        let mixed = [Value::from(1), Value::from("x")];
        let refused = Rest::<i64>::from_state_and_values(None, &mixed, 0).expect_err("text");
        assert_eq!(refused.kind(), ErrorKind::InvalidOperation);
    }

    #[test]
    fn an_optional_argument_is_none_for_none_and_silent_undefined_but_not_for_undefined() {
        let (one,) = from_args::<(Option<i32>,)>(&[Value::from(None::<i32>)]).unwrap();
        assert!(one.is_none());
        let (one,) = from_args::<(Option<i32>,)>(&[Value::SILENT_UNDEFINED]).unwrap();
        assert!(one.is_none());
        let undefined = from_args::<(Option<i32>,)>(&[Value::UNDEFINED]).unwrap_err();
        assert_eq!(undefined.kind(), ErrorKind::UndefinedError);
    }

    /// One value given where a slice of them is taken is a slice of that one.
    ///
    /// Technique: partition. Oracle: specification.
    #[test]
    fn one_value_taken_as_a_slice_is_a_slice_of_one() {
        let one = Value::from(7);
        let taken = <&[Value]>::from_value(Some(&one)).expect("one is given");
        assert_eq!(taken, [Value::from(7)]);
    }

    /// The names of keyword arguments are copied out a fuel each, and the
    /// fuel must outlast them: with one fuel more than the names they come
    /// in their order and fuel is left, with as many fuel as names there are
    /// none and the render has run out.
    ///
    /// Technique: boundary. Oracle: specification (decision 0030: the work
    /// bounded always).
    #[test]
    fn keyword_names_are_copied_out_a_fuel_each() {
        let kwargs = Kwargs::from_iter([("b", Value::from(2)), ("a", Value::from(1))]);
        {
            let _fuel = FuelTracker::new(3);
            let Enumerator::Values(names) = Object::enumerate(&kwargs.values) else {
                panic!("names are given as values");
            };
            assert_eq!(names, [Value::from("a"), Value::from("b")]);
            assert!(!fuel::ran_out());
        }
        let _fuel = FuelTracker::new(2);
        assert!(matches!(
            Object::enumerate(&kwargs.values),
            Enumerator::Empty
        ));
        assert!(fuel::ran_out());
    }

    /// A keyword argument there but of the wrong kind is refused with the
    /// conversion's own words: only one that is missing is named missing.
    ///
    /// Technique: partition. Oracle: specification.
    #[test]
    fn a_keyword_argument_of_the_wrong_kind_keeps_the_conversion_s_words() {
        let kwargs = Kwargs::from_iter([("indent", Value::from("x"))]);
        let refused = kwargs
            .peek::<i64>("indent")
            .expect_err("text is no integer");
        assert_eq!(refused.kind(), ErrorKind::InvalidOperation);
        assert_eq!(refused.detail(), Some("cannot convert string to i64"));
    }

    /// Text as an argument with the render's state: given, it is taken;
    /// undefined, it is refused as undefined; not given, it is missing.
    ///
    /// Technique: partition. Oracle: specification.
    #[test]
    fn text_with_the_state_is_taken_refused_as_undefined_or_missing() {
        let given = Value::from("x");
        let (text, used) = String::from_state_and_value(None, Some(&given)).expect("given");
        assert_eq!((text.as_str(), used), ("x", 1));
        let undefined = String::from_state_and_value(None, Some(&Value::UNDEFINED))
            .expect_err("undefined is refused");
        assert_eq!(undefined.kind(), ErrorKind::UndefinedError);
        let missing = String::from_state_and_value(None, None).expect_err("not given");
        assert_eq!(missing.kind(), ErrorKind::MissingArgument);
    }
}
