// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `value::ops` by Armin Ronacher, under the Apache
// License 2.0 (ATTRIBUTION.md); changed for atomos: Python's answers, and
// integers checked at 128 bits throughout, where MiniJinja wrapped in places.

//! The operators on values -- arithmetic, `~`, `in`, slicing -- with Python's
//! answers: integers exact to 128 bits and refused past them, `//` and `%`
//! toward negative infinity, a division by nought refused, and every list or
//! text an operator makes bounded and paid for.

use crate::bounds::{MAX_ITEMS, MAX_TEXT, collect_bounded, too_long, too_many};
use crate::error::{Error, ErrorKind};
use crate::escaping::markup_joined;
use crate::macros::{ok, some};
use crate::numeric;
use crate::value::merge_object::MergeSeq;
use crate::value::{DynObject, ObjectRepr, Value, ValueKind, ValueRepr};
use crate::vm::fuel::{self, Walk};

/// Iterator wrapper that provides exact size hints for iterators with known length.
pub(crate) struct LenIterWrap<I: Send + Sync>(pub(crate) usize, pub(crate) I);

impl<I: Iterator<Item = Value> + Send + Sync> Iterator for LenIterWrap<I> {
    type Item = Value;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.1.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.0, Some(self.0))
    }
}

/// Two values as one kind an operator can work on: both integers, both
/// floats, or both text.
pub(crate) enum CoerceResult<'a> {
    I128(i128, i128),
    F64(f64, f64),
    Str(&'a str, &'a str),
}

/// A number as a float: the nearest one, as Python's `float()` makes it.
pub(crate) fn as_f64(value: &Value) -> Option<f64> {
    match value.0 {
        ValueRepr::Bool(x) => Some(f64::from(u8::from(x))),
        ValueRepr::U64(x) => Some(numeric::float(i128::from(x))),
        ValueRepr::I64(x) => Some(numeric::float(i128::from(x))),
        ValueRepr::I128(x) => Some(numeric::float(x.0)),
        ValueRepr::U128(x) => Some(numeric::float_of_u128(x.0)),
        ValueRepr::F64(x) => Some(x),
        _ => None,
    }
}

/// `a` and `b` as one kind, as Python's arithmetic takes them: an integer
/// and a float both floats, the integer the nearest one, and text only
/// beside text. None where the two have no kind in common.
pub(crate) fn coerce<'x>(a: &'x Value, b: &'x Value) -> Option<CoerceResult<'x>> {
    match (&a.0, &b.0) {
        // equal mappings are trivial
        (ValueRepr::U64(a), ValueRepr::U64(b)) => {
            Some(CoerceResult::I128(i128::from(*a), i128::from(*b)))
        }
        (ValueRepr::String(a, _), ValueRepr::String(b, _)) => Some(CoerceResult::Str(a, b)),
        (ValueRepr::SmallStr(a), ValueRepr::SmallStr(b)) => {
            Some(CoerceResult::Str(a.as_str(), b.as_str()))
        }
        (ValueRepr::SmallStr(a), ValueRepr::String(b, _)) => Some(CoerceResult::Str(a.as_str(), b)),
        (ValueRepr::String(a, _), ValueRepr::SmallStr(b)) => Some(CoerceResult::Str(a, b.as_str())),
        (ValueRepr::I64(a), ValueRepr::I64(b)) => {
            Some(CoerceResult::I128(i128::from(*a), i128::from(*b)))
        }
        (ValueRepr::I128(a), ValueRepr::I128(b)) => Some(CoerceResult::I128(a.0, b.0)),
        (ValueRepr::F64(a), ValueRepr::F64(b)) => Some(CoerceResult::F64(*a, *b)),

        // are floats involved?
        (ValueRepr::F64(a), _) => Some(CoerceResult::F64(*a, some!(as_f64(b)))),
        (_, ValueRepr::F64(b)) => Some(CoerceResult::F64(some!(as_f64(a)), *b)),

        // everything else goes up to i128, or does not go: an integer past it
        // is not calculated with, rather than taken as the one it wraps to
        _ => Some(CoerceResult::I128(
            some!(i128::try_from(a.clone()).ok()),
            some!(i128::try_from(b.clone()).ok()),
        )),
    }
}

/// A slice's first index and how many it takes, going forward, as Python
/// resolves them: a negative index counts from the end, and both are held to
/// the sequence. The length is asked for only where an index needs it.
fn forward(start: Option<i64>, end: Option<i64>, len: impl FnOnce() -> usize) -> (usize, usize) {
    let start = start.unwrap_or(0);
    if let (Ok(from), Some(Ok(to))) = (usize::try_from(start), end.map(usize::try_from)) {
        return (from, to.saturating_sub(from));
    }
    let len = wide(len());
    let resolve = |index: i64| {
        let index = i128::from(index);
        (if index < 0 { index + len } else { index }).clamp(0, len)
    };
    let from = resolve(start);
    let to = end.map_or(len, resolve);
    (narrow(from), narrow((to - from).max(0)))
}

/// The indexes of a slice going backward, as Python resolves them: from the
/// start down to just short of the end, every `step`th -- and none where the
/// start is not past the end. Worked out in `i128`, where nothing a template
/// writes can overflow: in `usize` a start before the end was a subtraction
/// that underflowed, and a panic.
fn backward(
    start: Option<i64>,
    end: Option<i64>,
    step: u64,
    len: usize,
) -> impl Iterator<Item = usize> {
    let len = wide(len);
    let step = i128::from(step);
    let resolve = |index: i64| {
        let index = i128::from(index);
        (if index < 0 { index + len } else { index }).clamp(-1, len - 1)
    };
    let from = start.map_or(len - 1, resolve);
    let to = end.map_or(-1, resolve);
    let count = if from > to {
        (from - to - 1) / step + 1
    } else {
        0
    };
    (0..count).map(move |taken| narrow(from - taken * step))
}

/// A length as the `i128` slices are worked out in, which holds every one.
fn wide(len: usize) -> i128 {
    i128::try_from(len).unwrap_or(i128::MAX)
}

/// An index worked out in `i128` back as one, which the slicing holds between
/// nought and the length.
fn narrow(index: i128) -> usize {
    usize::try_from(index).unwrap_or(0)
}

/// `value[start:end:step]`, as Python slices a list or text: a bound left
/// out is the end it stands for, a negative one counts from the end, and a
/// step of nought is refused.
pub(crate) fn slice(value: Value, start: Value, end: Value, step: Value) -> Result<Value, Error> {
    let start = if start.is_none() {
        None
    } else {
        Some(ok!(start.try_into()))
    };
    let end = if end.is_none() {
        None
    } else {
        Some(ok!(i64::try_from(end)))
    };
    let step = if step.is_none() {
        1i64
    } else {
        ok!(i64::try_from(step))
    };
    if step == 0 {
        return Err(Error::new(
            ErrorKind::InvalidOperation,
            "cannot slice by step size of 0",
        ));
    }

    let kind = value.kind();
    match value.0 {
        // Safe text sliced is safe, as markupsafe slices `Markup`.
        ValueRepr::String(..) | ValueRepr::SmallStr(_) if let Some(s) = value.as_str() => {
            // Read through, a character at a time, however little it keeps.
            fuel::walked(Walk::Read, s.len());
            let sliced = if let Ok(step) = usize::try_from(step) {
                let (start, len) = forward(start, end, || s.chars().count());
                s.chars().skip(start).take(len).step_by(step).collect()
            } else {
                let chars: Vec<char> = s.chars().collect();
                backward(start, end, step.unsigned_abs(), chars.len())
                    .map(|i| chars[i])
                    .collect()
            };
            Ok(value.preserve_safety(sliced))
        }
        // A slice is a list, as Python's of a list is: compared, ordered and
        // printed as one.
        ValueRepr::Object(obj) if matches!(obj.repr(), ObjectRepr::Seq | ObjectRepr::Iterable) => {
            // What gives no items is sliced as giving none.
            let iter = obj.try_iter().into_iter().flatten();
            // Forward over a sequence that says its length, through only
            // what the slice takes.
            if let Ok(step) = usize::try_from(step)
                && let Some(len) = obj.enumerator_len()
            {
                let (start, len) = forward(start, end, || len);
                return collect_bounded(iter.skip(start).take(len).step_by(step)).map(Value::from);
            }
            // Otherwise gathered first, bounded as a list is, and sliced as
            // long as it is: backward, or forward over a sequence that does
            // not say its length -- one way for both.
            let items = ok!(collect_bounded(iter));
            Ok(Value::from(match usize::try_from(step) {
                Ok(step) => {
                    let (start, len) = forward(start, end, || items.len());
                    items
                        .into_iter()
                        .skip(start)
                        .take(len)
                        .step_by(step)
                        .collect::<Vec<_>>()
                }
                Err(_) => backward(start, end, step.unsigned_abs(), items.len())
                    .map(|i| items[i].clone())
                    .collect(),
            }))
        }
        _ => Err(Error::new(
            ErrorKind::InvalidOperation,
            format!("value of type {kind} cannot be sliced"),
        )),
    }
}

/// An integer as a value, held in 64 bits where it fits.
pub(crate) fn int_as_value(val: i128) -> Value {
    i64::try_from(val).map_or_else(|_| Value::from(val), Value::from)
}

fn impossible_op(op: &str, lhs: &Value, rhs: &Value) -> Error {
    if lhs.is_number() && rhs.is_number() {
        // Two numbers no one type holds: an integer past i128 and another.
        return too_large(op);
    }
    Error::new(
        ErrorKind::InvalidOperation,
        format!(
            "tried to use {op} operator on unsupported types {} and {}",
            lhs.kind(),
            rhs.kind()
        ),
    )
}

// The errors of a calculation say what went wrong, not with which values: a
// template's error quotes nothing a template holds (decision 0018).

/// An integer the engine cannot hold, taken or given.
fn too_large(op: &str) -> Error {
    Error::new(
        ErrorKind::InvalidOperation,
        format!("unable to calculate {op}: an integer is outside -2**127 to 2**127-1"),
    )
}

/// A division by nought, which Python refuses for integers and floats alike.
fn by_zero(op: &str) -> Error {
    Error::new(
        ErrorKind::InvalidOperation,
        format!("unable to calculate {op}: division by zero"),
    )
}

/// An integer division that has no integer answer: by nought, or one that
/// does not fit.
fn failed_division(op: &str, divisor: i128) -> Error {
    if divisor == 0 {
        by_zero(op)
    } else {
        too_large(op)
    }
}

/// Python's `a // b` of integers: the quotient rounded toward negative
/// infinity, where Rust's division rounds toward nought and its Euclidean one
/// differs again for a negative divisor.
fn floor_div(a: i128, b: i128) -> Option<i128> {
    let quotient = a.checked_div(b)?;
    if a % b != 0 && (a < 0) != (b < 0) {
        quotient.checked_sub(1)
    } else {
        Some(quotient)
    }
}

/// Python's `a % b` of integers: the remainder takes the divisor's sign.
fn floor_mod(a: i128, b: i128) -> Option<i128> {
    if b == -1 {
        // Rust's remainder of i128's least by -1 overflows; Python's is nought.
        return Some(0);
    }
    let remainder = a.checked_rem(b)?;
    Some(if remainder != 0 && (remainder < 0) != (b < 0) {
        remainder + b
    } else {
        remainder
    })
}

/// Python's `divmod` of two floats, as its `float_divmod` works it out: the
/// quotient rounded toward negative infinity, and a remainder with the
/// divisor's sign. `b` is not nought.
fn float_divmod(a: f64, b: f64) -> (f64, f64) {
    let mut remainder = a % b;
    let mut quotient = (a - remainder) / b;
    if remainder == 0.0 {
        remainder = 0.0f64.copysign(b);
    } else if (b < 0.0) != (remainder < 0.0) {
        remainder += b;
        quotient -= 1.0;
    }
    let floored = if quotient == 0.0 {
        0.0f64.copysign(a / b)
    } else {
        // The subtraction above can leave the quotient a hair under a whole
        // number; Python rounds it back.
        let floor = quotient.floor();
        if quotient - floor > 0.5 {
            floor + 1.0
        } else {
            floor
        }
    };
    (floored, remainder)
}

/// Python's `a ** b` of floats: nought to a negative power is a division by
/// nought, a negative number to a fraction has no real answer, and a finite
/// one that overflows is refused rather than written as `inf`.
fn float_pow(a: f64, b: f64) -> Result<Value, Error> {
    if a == 0.0 && b < 0.0 {
        return Err(by_zero("**"));
    }
    let power = a.powf(b);
    if power.is_nan() && !a.is_nan() && !b.is_nan() {
        return Err(Error::new(
            ErrorKind::InvalidOperation,
            "unable to calculate **: a negative number to a fractional power is not a real number",
        ));
    }
    if power.is_infinite() && a.is_finite() && b.is_finite() {
        return Err(Error::new(
            ErrorKind::InvalidOperation,
            "unable to calculate **: the result is too large for a float",
        ));
    }
    Ok(power.into())
}

fn seq_concat_len(lhs: &Value, rhs: &Value) -> Option<usize> {
    lhs.len()?.checked_add(rhs.len()?)
}

fn materialise_seq_concat(lhs: &Value, rhs: &Value, len: usize) -> Result<Value, Error> {
    let mut rv = Vec::with_capacity(len);
    rv.extend(ok!(lhs.try_iter()));
    rv.extend(ok!(rhs.try_iter()));
    Ok(Value::from(rv))
}

/// `lhs + rhs`: numbers added, exact to 128 bits; text joined, bounded --
/// as markupsafe joins it where either is safe: the other escaped, the whole
/// safe; two lists joined without copying either.
pub(crate) fn add(lhs: &Value, rhs: &Value) -> Result<Value, Error> {
    if matches!(lhs.kind(), ValueKind::Seq | ValueKind::Iterable)
        && matches!(rhs.kind(), ValueKind::Seq | ValueKind::Iterable)
    {
        // A list of as many items as both, which is bounded as any list the
        // engine makes is; a stream of unknown length is bounded where it is
        // collected.
        let len = seq_concat_len(lhs, rhs);
        if len.is_some_and(|len| len > MAX_ITEMS) {
            return Err(too_many());
        }
        let values = vec![lhs.clone(), rhs.clone()];
        let depth = MergeSeq::depth_for_values(&values);

        // Keep sequence concatenation lazy by default.  The one case where we
        // materialize eagerly is when repeated `seq = seq + [x]` has built a
        // chain deep enough that later iteration or drop would risk one native
        // stack frame per concatenation.  Only do that for sized operands;
        // unsized iterables may represent streams and must not be consumed, so
        // `MergeSeq` flattens only its own lazy structure instead.
        if depth > MergeSeq::MAX_DEPTH
            && let Some(len) = len
        {
            return materialise_seq_concat(lhs, rhs, len);
        }

        return Ok(Value::from_object(MergeSeq::new_iterable(values)));
    }
    match coerce(lhs, rhs) {
        Some(CoerceResult::I128(a, b)) => a
            .checked_add(b)
            .ok_or_else(|| too_large("+"))
            .map(int_as_value),
        Some(CoerceResult::F64(a, b)) => Ok((a + b).into()),
        Some(CoerceResult::Str(a, b)) if lhs.is_safe() || rhs.is_safe() => {
            markup_joined([(a, lhs.is_safe()), (b, rhs.is_safe())])
        }
        Some(CoerceResult::Str(a, b)) if a.len() + b.len() > MAX_TEXT => Err(too_long()),
        Some(CoerceResult::Str(a, b)) => Ok(Value::from([a, b].concat())),
        _ => Err(impossible_op("+", lhs, rhs)),
    }
}

/// `lhs - rhs`, exact to 128 bits.
pub(crate) fn sub(lhs: &Value, rhs: &Value) -> Result<Value, Error> {
    match coerce(lhs, rhs) {
        Some(CoerceResult::I128(a, b)) => a
            .checked_sub(b)
            .ok_or_else(|| too_large("-"))
            .map(int_as_value),
        Some(CoerceResult::F64(a, b)) => Ok((a - b).into()),
        _ => Err(impossible_op("-", lhs, rhs)),
    }
}

/// `lhs % rhs`, as Python has it: the remainder takes the sign of `rhs`, and
/// by nought is refused.
pub(crate) fn rem(lhs: &Value, rhs: &Value) -> Result<Value, Error> {
    match coerce(lhs, rhs) {
        Some(CoerceResult::I128(a, b)) => floor_mod(a, b)
            .ok_or_else(|| failed_division("%", b))
            .map(int_as_value),
        Some(CoerceResult::F64(_, 0.0)) => Err(by_zero("%")),
        Some(CoerceResult::F64(a, b)) => Ok(float_divmod(a, b).1.into()),
        _ => Err(impossible_op("%", lhs, rhs)),
    }
}

/// `lhs * rhs`: numbers multiplied, exact to 128 bits; text or a list
/// repeated, bounded before it is made -- safe text repeated safe.
pub(crate) fn mul(lhs: &Value, rhs: &Value) -> Result<Value, Error> {
    if let Some((text, s, n)) = lhs
        .as_str()
        .map(|s| (lhs, s, rhs))
        .or_else(|| rhs.as_str().map(|s| (rhs, s, lhs)))
    {
        let n = ok!(repeat_count(n, "strings"));
        if !matches!(s.len().checked_mul(n), Some(len) if len <= MAX_TEXT) {
            return Err(too_long());
        }
        return Ok(text.preserve_safety(s.repeat(n)));
    } else if let Some((seq, n)) = lhs
        .as_object()
        .map(|s| (s, rhs))
        .or_else(|| rhs.as_object().map(|s| (s, lhs)))
        .filter(|x| matches!(x.0.repr(), ObjectRepr::Iterable | ObjectRepr::Seq))
    {
        return repeat_iterable(n, seq);
    }

    match coerce(lhs, rhs) {
        Some(CoerceResult::I128(a, b)) => a
            .checked_mul(b)
            .ok_or_else(|| too_large("*"))
            .map(int_as_value),
        Some(CoerceResult::F64(a, b)) => Ok((a * b).into()),
        _ => Err(impossible_op(stringify!(*), lhs, rhs)),
    }
}

/// How often text or a list is repeated, as Python counts it: an integer,
/// a truth among them, and none at all for one below one.
pub(crate) fn repeat_count(n: &Value, what: &str) -> Result<usize, Error> {
    let count = match n.0 {
        ValueRepr::Bool(_)
        | ValueRepr::U64(_)
        | ValueRepr::I64(_)
        | ValueRepr::U128(_)
        | ValueRepr::I128(_) => i128::try_from(n.clone()).ok(),
        _ => None,
    };
    match count {
        Some(count) if count <= 0 => Ok(0),
        Some(count) => usize::try_from(count).map_err(|_| {
            Error::new(
                ErrorKind::InvalidOperation,
                format!("{what} repeated that often are too large"),
            )
        }),
        None => Err(Error::new(
            ErrorKind::InvalidOperation,
            format!("{what} can only be multiplied with integers"),
        )),
    }
}

/// A sequence repeated `n` times, as Python's `[1, 2] * 2`: a list,
/// compared, ordered and printed as one, of at most [`MAX_ITEMS`].
fn repeat_iterable(n: &Value, seq: &DynObject) -> Result<Value, Error> {
    let n = ok!(repeat_count(n, "sequences and iterables"));
    if seq.enumerator_len().is_none() {
        return Err(Error::new(
            ErrorKind::InvalidOperation,
            "cannot repeat unsized iterables",
        ));
    }
    let items = ok!(collect_bounded(seq.try_iter().into_iter().flatten()));
    // Counted before a list is made: unchecked it was a panic where
    // overflow is checked and a wrong length where it is not. An empty
    // sequence repeated is empty, whatever `n`.
    let total = ok!(items
        .len()
        .checked_mul(n)
        .filter(|&total| total <= MAX_ITEMS)
        .ok_or_else(too_many));
    Ok(Value::from(
        items
            .iter()
            .cycle()
            .take(total)
            .cloned()
            .collect::<Vec<_>>(),
    ))
}

/// `lhs / rhs`, always a float, as Python 3 divides; by nought is refused.
pub(crate) fn div(lhs: &Value, rhs: &Value) -> Result<Value, Error> {
    match (as_f64(lhs), as_f64(rhs)) {
        (Some(_), Some(0.0)) => Err(by_zero("/")),
        (Some(a), Some(b)) => Ok((a / b).into()),
        _ => Err(impossible_op("/", lhs, rhs)),
    }
}

/// `lhs // rhs`, as Python has it: rounded toward negative infinity, and by
/// nought refused.
pub(crate) fn int_div(lhs: &Value, rhs: &Value) -> Result<Value, Error> {
    match coerce(lhs, rhs) {
        Some(CoerceResult::I128(a, b)) => floor_div(a, b)
            .ok_or_else(|| failed_division("//", b))
            .map(int_as_value),
        Some(CoerceResult::F64(_, 0.0)) => Err(by_zero("//")),
        Some(CoerceResult::F64(a, b)) => Ok(float_divmod(a, b).0.into()),
        _ => Err(impossible_op("//", lhs, rhs)),
    }
}

/// Implements a binary `pow` operation on values.
pub(crate) fn pow(lhs: &Value, rhs: &Value) -> Result<Value, Error> {
    match coerce(lhs, rhs) {
        Some(CoerceResult::I128(a, b)) => match u32::try_from(b) {
            Ok(b) => a
                .checked_pow(b)
                .ok_or_else(|| too_large("**"))
                .map(int_as_value),
            // Python: an integer to a negative power is a float.
            Err(_) if b < 0 => float_pow(numeric::float(a), numeric::float(b)),
            // Past u32 only these three have a power that fits.
            Err(_) => match a {
                0 | 1 => Ok(int_as_value(a)),
                -1 => Ok(int_as_value(if b % 2 == 0 { 1 } else { -1 })),
                _ => Err(too_large("**")),
            },
        },
        Some(CoerceResult::F64(a, b)) => float_pow(a, b),
        _ => Err(impossible_op("**", lhs, rhs)),
    }
}

/// Implements an unary `neg` operation on value.
pub(crate) fn neg(val: &Value) -> Result<Value, Error> {
    match val.0 {
        ValueRepr::F64(x) => Ok((-x).into()),
        ValueRepr::Bool(truth) => Ok(Value::from(-i64::from(truth))),
        // 2**127 is past i128, and its negative is i128's least.
        ValueRepr::U128(x) if x.0 == i128::MIN.unsigned_abs() => Ok(Value::from(i128::MIN)),
        _ if val.is_number() => i128::try_from(val.clone())
            .ok()
            .and_then(i128::checked_neg)
            .map(int_as_value)
            .ok_or_else(|| too_large("-")),
        _ => Err(Error::new(
            ErrorKind::InvalidOperation,
            format!("tried to use - operator on unsupported type {}", val.kind()),
        )),
    }
}

/// Implements an unary `+`: a number as it is and a truth as its integer,
/// as Python's; anything else refused.
pub(crate) fn pos(val: &Value) -> Result<Value, Error> {
    match val.0 {
        ValueRepr::Bool(truth) => Ok(Value::from(i64::from(truth))),
        _ if val.is_number() => Ok(val.clone()),
        _ => Err(Error::new(
            ErrorKind::InvalidOperation,
            format!("tried to use + operator on unsupported type {}", val.kind()),
        )),
    }
}

/// Implements a containment operation on values.
pub(crate) fn contains(container: &Value, value: &Value) -> Result<Value, Error> {
    // Special case where if the container is undefined, it cannot hold
    // values.  For strict containment checks the vm has a special case.
    if container.is_undefined() {
        return Ok(Value::from(false));
    }
    let rv = if let Some(s) = container.as_str() {
        // Text holds text, and nothing else is in it: Python refuses to look.
        match value.as_str() {
            Some(needle) => {
                fuel::walked(Walk::Searched, s.len());
                s.contains(needle)
            }
            None => {
                return Err(Error::new(
                    ErrorKind::InvalidOperation,
                    format!(
                        "'in <string>' requires string as left operand, not {}",
                        value.kind()
                    ),
                ));
            }
        }
    } else if let ValueRepr::Object(ref obj) = container.0 {
        match obj.repr() {
            ObjectRepr::Plain => {
                return Err(Error::new(
                    ErrorKind::InvalidOperation,
                    "cannot perform a containment check on this value",
                ));
            }
            ObjectRepr::Map => {
                ok!(super::assert_hashable(value));
                obj.get_value(value).is_some()
            }
            // Item by item until one equals, as Python looks: an undefined
            // item before it is refused, one after it never met.
            ObjectRepr::Seq | ObjectRepr::Iterable => {
                let mut found = false;
                for item in obj.try_iter().into_iter().flatten() {
                    if ok!(super::equal(&item, value)) {
                        found = true;
                        break;
                    }
                }
                found
            }
        }
    } else {
        return Err(Error::new(
            ErrorKind::InvalidOperation,
            "cannot perform a containment check on this value",
        ));
    };
    Ok(Value::from(rv))
}

#[cfg(test)]
mod tests {
    use super::{add, as_f64, div, int_div, mul, neg, rem, slice, sub};
    use crate::value::{Value, ValueKind};

    /// Every kind of number is taken as the float nearest to it, as Python's
    /// `float()` takes it -- `2**127 + 1`, which no float holds, as 2**127 --
    /// and what is not a number as none.
    ///
    /// Technique: partition. Oracle: reference (Python's `float(n)`).
    #[test]
    fn every_kind_of_number_is_taken_as_the_float_nearest_to_it() {
        let past_i128 = 2f64.powi(127);
        assert_eq!(as_f64(&Value::from(true)), Some(1.0));
        assert_eq!(as_f64(&Value::from(u64::MAX)), Some(2f64.powi(64)));
        assert_eq!(as_f64(&Value::from(-3_i64)), Some(-3.0));
        assert_eq!(as_f64(&Value::from(i128::MIN)), Some(-past_i128));
        assert_eq!(as_f64(&Value::from((1_u128 << 127) + 1)), Some(past_i128));
        assert_eq!(as_f64(&Value::from(0.5)), Some(0.5));
        assert_eq!(as_f64(&Value::from("1")), None);
    }

    /// An integer past every `i128` divides as the float nearest to it:
    /// `2**127 / 2` is Jinja2's `8.507059173023462e+37`.
    ///
    /// Verifies: REQ-TEMPLATE-8. Technique: boundary. Oracle: reference
    /// (Jinja2 3.1.6 renders `{{ 170141183460469231731687303715884105728 / 2 }}`
    /// as `8.507059173023462e+37`).
    #[test]
    fn an_integer_past_every_i128_divides_as_its_nearest_float() {
        let half = div(&Value::from(1_u128 << 127), &Value::from(2)).expect("divides");
        assert_eq!(half.to_string(), "8.507059173023462e+37");
    }

    /// A float quotient that division leaves a hair under a whole number is
    /// rounded back to it, as Python's `float_divmod` rounds it: `2.1 // 0.7`
    /// is `3.0`, its remainder `2.220446049250313e-16`, where the floor of the
    /// quotient worked out, `2.9999999999999996`, would be `2.0`.
    ///
    /// Verifies: REQ-TEMPLATE-8. Technique: boundary. Oracle: reference
    /// (Jinja2 3.1.6 renders `{{ 2.1 // 0.7 }} {{ 2.1 % 0.7 }}` as
    /// `3.0 2.220446049250313e-16`).
    #[test]
    fn a_float_quotient_a_hair_under_a_whole_number_is_rounded_back_to_it() {
        let (a, b) = (Value::from(2.1), Value::from(0.7));
        let quotient = int_div(&a, &b).expect("divides");
        assert_eq!(quotient.to_string(), "3.0");
        let remainder = rem(&a, &b).expect("divides");
        assert_eq!(remainder.to_string(), "2.220446049250313e-16");
    }

    #[test]
    fn negating_the_smallest_integer_is_refused_as_out_of_range() {
        let error = neg(&Value::from(i128::MIN)).unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid operation: unable to calculate -: an integer is outside -2**127 to 2**127-1"
        );
    }

    #[test]
    fn repeating_text_is_refused_past_sixteen_mib_and_made_up_to_it() {
        let too_long =
            "invalid operation: the text is longer than 16 MiB, which no template comes near";
        let error = mul(&Value::from("ab"), &Value::from(8_388_609usize)).unwrap_err();
        assert_eq!(error.to_string(), too_long);
        let error = mul(&Value::from("ab"), &Value::from(usize::MAX)).unwrap_err();
        assert_eq!(error.to_string(), too_long);
        // Exactly the bound is made.
        let text = mul(&Value::from("ab"), &Value::from(8_388_608usize)).unwrap();
        assert_eq!(text.as_str().map(str::len), Some(16 << 20));
    }

    #[test]
    fn adding_numbers_or_strings_works_and_mixed_kinds_or_overflow_are_refused() {
        let error = add(&Value::from("a"), &Value::from(42)).unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid operation: tried to use + operator on unsupported types string and number"
        );

        assert_eq!(
            add(&Value::from(1), &Value::from(2)).unwrap(),
            Value::from(3)
        );
        assert_eq!(
            add(&Value::from("foo"), &Value::from("bar")).unwrap(),
            Value::from("foobar")
        );

        let error = add(&Value::from(i128::MAX), &Value::from(1)).unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid operation: unable to calculate +: an integer is outside -2**127 to 2**127-1"
        );
    }

    #[test]
    fn adding_sequences_again_and_again_does_not_overflow_the_stack() {
        // Regression test for repeated sequence concatenation, for example a
        // chat-template accumulator `messages = messages + [m]` applied for
        // many turns.  `+` may stay lazy, but must not build an unbounded chain
        // of lazy iterables, otherwise enumerating the result (for example via
        // `{{ messages | length }}` -> `Value::len()`) recurses one native frame
        // per concatenation and overflows the stack.  Run on a small (1 MiB)
        // stack so the regression aborts deterministically rather than
        // depending on the platform default stack size.
        let handle = std::thread::Builder::new()
            .stack_size(1024 * 1024)
            .spawn(|| {
                let n = 5000;
                let mut acc = Value::from(Vec::<Value>::new());
                for i in 0..n {
                    acc = add(&acc, &Value::from(vec![Value::from(i)])).unwrap();
                }
                // The crash path: `|length` -> `Value::len()`.
                assert_eq!(acc.len(), Some(n));
                // Iteration must also work and stay correct.
                assert_eq!(acc.try_iter().unwrap().count(), n);

                let mut acc = Value::make_iterable(|| (0i64..).take_while(|_| false));
                for i in 0..n {
                    acc = add(&acc, &Value::from(vec![Value::from(i)])).unwrap();
                }
                // Unsized iterables cannot be eagerly materialized to cut off
                // nesting, so iterating the lazy concat object must flatten its
                // own nested concat nodes without recursion.
                assert_eq!(acc.len(), None);
                assert_eq!(acc.try_iter().unwrap().count(), n);
            })
            .unwrap();
        handle.join().unwrap();
    }

    #[test]
    fn adding_to_a_sized_iterable_stays_lazy() {
        struct CountingIter {
            next_count: std::sync::Arc<std::sync::atomic::AtomicUsize>,
            index: usize,
            len: usize,
        }

        impl Iterator for CountingIter {
            type Item = Value;

            fn next(&mut self) -> Option<Self::Item> {
                if self.index == self.len {
                    return None;
                }
                let index = self.index;
                self.index += 1;
                self.next_count
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Some(Value::from(index))
            }

            fn size_hint(&self) -> (usize, Option<usize>) {
                let remaining = self.len - self.index;
                (remaining, Some(remaining))
            }
        }

        let next_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let lhs_next_count = next_count.clone();
        let lhs = Value::make_iterable(move || CountingIter {
            next_count: lhs_next_count.clone(),
            index: 0,
            len: 2,
        });
        let rhs = Value::from(vec![Value::from(2), Value::from(3)]);

        let res = add(&lhs, &rhs).unwrap();
        assert_eq!(next_count.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Length remains known without consuming either side.
        assert_eq!(res.len(), Some(4));
        assert_eq!(next_count.load(std::sync::atomic::Ordering::SeqCst), 0);

        let got: Vec<i64> = res
            .try_iter()
            .unwrap()
            .map(|v| i64::try_from(v).unwrap())
            .collect();
        assert_eq!(got, vec![0, 1, 2, 3]);
        assert_eq!(next_count.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn adding_to_an_unsized_iterable_stays_lazy() {
        // An unsized iterable (no exact size hint) must NOT be eagerly
        // materialized; the lazy-chaining fallback must still apply so adding
        // to a potentially-unbounded stream stays lazy.
        let unsized_iter = Value::make_iterable(|| (0i64..).take_while(|&x| x < 3));
        assert_eq!(unsized_iter.len(), None, "precondition: operand is unsized");
        let res = add(&unsized_iter, &Value::from(vec![Value::from(99)])).unwrap();
        // Result is still a lazy iterable with unknown length...
        assert_eq!(res.kind(), ValueKind::Iterable);
        assert_eq!(res.len(), None);
        // ...but iterates to the correct concatenated contents.
        let got: Vec<i64> = res
            .try_iter()
            .unwrap()
            .map(|v| i64::try_from(v).unwrap())
            .collect();
        assert_eq!(got, vec![0, 1, 2, 99]);
    }

    #[test]
    fn subtracting_numbers_works_and_strings_are_refused() {
        let error = sub(&Value::from("a"), &Value::from(42)).unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid operation: tried to use - operator on unsupported types string and number"
        );

        let error = sub(&Value::from("foo"), &Value::from("bar")).unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid operation: tried to use - operator on unsupported types string and string"
        );

        assert_eq!(
            sub(&Value::from(2), &Value::from(1)).unwrap(),
            Value::from(1)
        );
    }

    #[test]
    fn dividing_numbers_gives_a_float_and_strings_or_overflow_are_refused() {
        let error = div(&Value::from("a"), &Value::from(42)).unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid operation: tried to use / operator on unsupported types string and number"
        );

        let error = div(&Value::from("foo"), &Value::from("bar")).unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid operation: tried to use / operator on unsupported types string and string"
        );

        assert_eq!(
            div(&Value::from(100), &Value::from(2)).unwrap(),
            Value::from(50.0)
        );

        let error = int_div(&Value::from(i128::MIN), &Value::from(-1i128)).unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid operation: unable to calculate //: an integer is outside -2**127 to 2**127-1"
        );
    }

    #[test]
    fn slicing_a_sequence_follows_pythons_start_stop_and_step() {
        let v = Value::from(vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);

        // [::] - full slice
        assert_eq!(
            slice(v.clone(), Value::from(()), Value::from(()), Value::from(())).unwrap(),
            Value::from(vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9])
        );

        // [::2] - every 2nd element
        assert_eq!(
            slice(v.clone(), Value::from(()), Value::from(()), Value::from(2)).unwrap(),
            Value::from(vec![0, 2, 4, 6, 8])
        );

        // [1:2:2] - slice with start, stop, step
        assert_eq!(
            slice(v.clone(), Value::from(1), Value::from(2), Value::from(2)).unwrap(),
            Value::from(vec![1])
        );

        // [::-2] - reverse with step of 2
        assert_eq!(
            slice(v.clone(), Value::from(()), Value::from(()), Value::from(-2)).unwrap(),
            Value::from(vec![9, 7, 5, 3, 1])
        );

        // [:-8:] - from index 0 to -8
        assert_eq!(
            slice(v.clone(), Value::from(()), Value::from(-8), Value::from(())).unwrap(),
            Value::from(vec![0, 1])
        );

        // [-8::] - from index -8 to the end
        assert_eq!(
            slice(v.clone(), Value::from(-8), Value::from(()), Value::from(())).unwrap(),
            Value::from(vec![2, 3, 4, 5, 6, 7, 8, 9])
        );

        // [-11::] - from index -11 to the end, which is the same as [::]
        // because the start index is before the start of the vector
        assert_eq!(
            slice(
                v.clone(),
                Value::from(-11),
                Value::from(()),
                Value::from(())
            )
            .unwrap(),
            Value::from(vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9])
        );

        // [:-11:] - from index -11 to the end, which is the same as [:0:]
        // because the end index is before the start of the vector
        assert_eq!(
            slice(
                v.clone(),
                Value::from(()),
                Value::from(-11),
                Value::from(())
            )
            .unwrap(),
            Value::from(Vec::<usize>::new())
        );

        // [2::-2] - from index 2 to start, reverse with step of 2
        assert_eq!(
            slice(v.clone(), Value::from(2), Value::from(()), Value::from(-2)).unwrap(),
            Value::from(vec![2, 0])
        );

        // [4:2:-2] - from index 4 to 2, reverse with step of 2
        assert_eq!(
            slice(v.clone(), Value::from(4), Value::from(2), Value::from(-2)).unwrap(),
            Value::from(vec![4])
        );

        // [8:3:-2] - from index 8 to 3, reverse with step of 2
        assert_eq!(
            slice(v.clone(), Value::from(8), Value::from(3), Value::from(-2)).unwrap(),
            Value::from(vec![8, 6, 4])
        );
    }

    #[test]
    fn slicing_text_follows_pythons_start_stop_and_step() {
        let s = Value::from("abcdefghij");

        // [::] - full slice
        assert_eq!(
            slice(s.clone(), Value::from(()), Value::from(()), Value::from(())).unwrap(),
            Value::from("abcdefghij")
        );

        // [::2] - every 2nd character
        assert_eq!(
            slice(s.clone(), Value::from(()), Value::from(()), Value::from(2)).unwrap(),
            Value::from("acegi")
        );

        // [1:2:2] - slice with start, stop, step
        assert_eq!(
            slice(s.clone(), Value::from(1), Value::from(2), Value::from(2)).unwrap(),
            Value::from("b")
        );

        // [::-2] - reverse with step of 2
        assert_eq!(
            slice(s.clone(), Value::from(()), Value::from(()), Value::from(-2)).unwrap(),
            Value::from("jhfdb")
        );

        // [2::-2] - from index 2 to start, reverse with step of 2
        assert_eq!(
            slice(s.clone(), Value::from(2), Value::from(()), Value::from(-2)).unwrap(),
            Value::from("ca")
        );

        // [4:2:-2] - from index 4 to 2, reverse with step of 2
        assert_eq!(
            slice(s.clone(), Value::from(4), Value::from(2), Value::from(-2)).unwrap(),
            Value::from("e")
        );

        // [8:3:-2] - from index 8 to 3, reverse with step of 2
        assert_eq!(
            slice(s.clone(), Value::from(8), Value::from(3), Value::from(-2)).unwrap(),
            Value::from("ige")
        );
    }
}
