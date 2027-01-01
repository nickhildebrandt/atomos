// SPDX-License-Identifier: Apache-2.0

//! Follows `minijinja`: `minijinja/src/value/mod.rs`; changed: no byte values,
//! and a value's nesting bounded.
//!
//! What a template computes with: [`Value`], one type for every value Jinja2
//! has -- none, undefined, truths, integers, floats, text, and objects, which
//! are the lists, the tables and whatever a caller hands over that behaves
//! like one.
//!
//! A value is immutable and reference counted, so a copy is cheap: a list
//! handed to a template is not copied into it, and its items become values
//! as they are reached. Text is held inline up to 22 bytes, and integers up
//! to 128 bits.
//!
//! Two kinds are the engine's own. **Undefined** is a name nobody set, which
//! [`UndefinedBehavior`](crate::UndefinedBehavior) says what to do with.
//! **Invalid** holds an error where only a value fits -- an iterator that
//! failed half way -- and the error comes out where the value is used.

use core::str;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use crate::error::{Error, ErrorKind};
use crate::functions;
use crate::macros::{ok, some};
use crate::numeric;
use crate::vm::State;
use crate::vm::fuel::{self, Metered, Payer};

pub(crate) use crate::value::argtypes::{
    ArgType, FunctionArgs, FunctionResult, Given, Kwargs, Rest, StringInput, from_args, text_handed,
};
pub(crate) use crate::value::object::lock;
pub use crate::value::object::{DynObject, Enumerator, Object, ObjectRepr};

mod argtypes;
pub(crate) mod merge_object;
pub(crate) mod namespace_object;
mod object;
pub(crate) mod ops;

/// A table's insides: its keys in their order, which is how a table prints
/// and iterates.
pub(crate) type ValueMap = std::collections::BTreeMap<Value, Value>;

/// What a value is, as a template sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ValueKind {
    /// A name nobody set.
    Undefined,
    /// `none`.
    None,
    /// `true` or `false`.
    Bool,
    /// An integer or a float.
    Number,
    /// Text.
    String,
    /// A list: indexed from nought, of a known length.
    Seq,
    /// A table of keys and values.
    Map,
    /// Values one after another, which can be gone through but not indexed.
    Iterable,
    /// An object that is none of those.
    Plain,
    /// An error held where a value goes, which comes out where it is used.
    Invalid,
}

impl fmt::Display for ValueKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match *self {
            ValueKind::Undefined => "undefined",
            ValueKind::None => "none",
            ValueKind::Bool => "bool",
            ValueKind::Number => "number",
            ValueKind::String => "string",
            ValueKind::Seq => "sequence",
            ValueKind::Map => "map",
            ValueKind::Iterable => "iterator",
            ValueKind::Plain => "plain object",
            ValueKind::Invalid => "invalid value",
        })
    }
}

/// Whether text is marked safe: `|safe` marks it, and escaping leaves it as
/// it is.
#[derive(Debug, Clone, Copy)]
pub(crate) enum StringType {
    Normal,
    Safe,
}

/// An undefined name, or the silent undefined: what a call puts in a place
/// nobody filled, which an optional parameter takes as not given.
#[derive(Debug, Clone, Copy)]
pub(crate) enum UndefinedType {
    Default,
    Silent,
}

/// Wraps an internal copyable value but marks it as packed.
///
/// This is used for `i128`/`u128` in the value repr to avoid
/// the excessive 16 byte alignment.
#[derive(Debug, Copy)]
#[repr(C, packed)]
pub(crate) struct Packed<T: Copy>(pub T);

impl<T: Copy> Clone for Packed<T> {
    fn clone(&self) -> Self {
        *self
    }
}

/// Max size of a small str.
///
/// Logic: Value is 24 bytes. 1 byte is for the discriminant. One byte is
/// needed for the small str length.
const SMALL_STR_CAP: usize = 22;

/// Helper to store string data inline.
#[derive(Clone)]
pub(crate) struct SmallStr {
    len: u8,
    bytes: [u8; SMALL_STR_CAP],
}

impl SmallStr {
    /// `s` held inline, where it fits; none where it is too long.
    pub(crate) fn try_new(s: &str) -> Option<SmallStr> {
        let mut bytes = [0u8; SMALL_STR_CAP];
        bytes.get_mut(..s.len())?.copy_from_slice(s.as_bytes());
        Some(SmallStr {
            len: u8::try_from(s.len()).ok()?,
            bytes,
        })
    }

    /// The text, checked to be text each time it is read.
    pub(crate) fn as_str(&self) -> &str {
        // Checked rather than assumed, which `unsafe` would be: the buffer
        // only ever holds a `str`'s bytes. Checking costs, so what compares,
        // orders or hashes text uses the bytes instead.
        std::str::from_utf8(self.as_bytes()).unwrap_or_default()
    }

    /// The text's bytes, unchecked: the same order and equality as the text.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or_default()
    }

    /// Whether the text is empty.
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// What a value holds, one variant a kind and a size: integers as small as
/// they fit, short text inline and longer text shared, and an error that
/// fails wherever the value is used.
#[derive(Clone)]
pub(crate) enum ValueRepr {
    None,
    Undefined(UndefinedType),
    Bool(bool),
    U64(u64),
    I64(i64),
    F64(f64),
    Invalid(Arc<Error>),
    U128(Packed<u128>),
    I128(Packed<i128>),
    String(Arc<str>, StringType),
    SmallStr(SmallStr),
    Object(DynObject),
}

/// A value as Python's `repr()` writes it, which is how Jinja2 prints one
/// inside a list or a table.
impl fmt::Debug for ValueRepr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            ValueRepr::Undefined(_) => f.write_str("Undefined"),
            ValueRepr::Bool(val) => f.write_str(if val { "True" } else { "False" }),
            ValueRepr::U64(ref val) => fmt::Debug::fmt(val, f),
            ValueRepr::I64(ref val) => fmt::Debug::fmt(val, f),
            ValueRepr::F64(val) => crate::printf::float_repr(val, f),
            ValueRepr::None => f.write_str("None"),
            ValueRepr::Invalid(ref val) => write!(f, "<invalid value: {val}>"),
            ValueRepr::U128(val) => fmt::Debug::fmt(&{ val.0 }, f),
            ValueRepr::I128(val) => fmt::Debug::fmt(&{ val.0 }, f),
            ValueRepr::String(ref val, kind) => {
                crate::repr::text(val, matches!(kind, StringType::Safe), f)
            }
            ValueRepr::SmallStr(ref val) => crate::repr::text(val.as_str(), false, f),
            ValueRepr::Object(ref val) => val.render(f),
        }
    }
}

impl Hash for Value {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self.0 {
            ValueRepr::None | ValueRepr::Undefined(_) => 0u8.hash(state),
            // The bytes and an end, held inline or not alike.
            ValueRepr::String(..) | ValueRepr::SmallStr(_) => {
                let bytes = self.text_bytes().unwrap_or_default();
                fuel::read(bytes.len());
                state.write(bytes);
                state.write_u8(0xff);
            }
            ValueRepr::Invalid(ref error) => (error.kind(), error.detail()).hash(state),
            ValueRepr::Object(ref d) => d.hash(state),
            // A number hashes as the number it is (`Number`'s hash).
            ValueRepr::Bool(x) => Number::from(x).hash(state),
            ValueRepr::U64(x) => Number::from(x).hash(state),
            ValueRepr::I64(x) => Number::from(x).hash(state),
            ValueRepr::F64(x) => Number::F64(x).hash(state),
            ValueRepr::U128(x) => Number::U128(x.0).hash(state),
            ValueRepr::I128(x) => Number::I128(x.0).hash(state),
        }
    }
}

/// A value a template computes with (the module documentation says which).
///
/// Values compare as Python's do: an integer and a float by the numbers they
/// are, exactly. They display as Jinja2 prints them -- a float as Python's
/// `repr`, a truth as `True` -- except that a list or a table prints with
/// double quotes around its text.
#[derive(Clone)]
pub struct Value(pub(crate) ValueRepr);

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (ValueRepr::None, ValueRepr::None)
            | (ValueRepr::Undefined(_), ValueRepr::Undefined(_)) => true,
            // A NaN equals nothing, itself among it, as in Python.
            (&ValueRepr::F64(a), &ValueRepr::F64(b)) => a == b,
            (ValueRepr::Invalid(a), ValueRepr::Invalid(b)) => {
                (a.kind(), a.detail()) == (b.kind(), b.detail())
            }
            _ if let (Some(a), Some(b)) = (number(self), number(other)) => {
                cmp_numbers(a, b) == Ordering::Equal
            }
            // Text of one length is read through to tell, and paid for.
            _ if let (Some(a), Some(b)) = (self.text_bytes(), other.text_bytes()) => {
                a.len() == b.len() && {
                    fuel::read(a.len());
                    a == b
                }
            }
            _ => match (self.as_object(), other.as_object()) {
                (Some(a), Some(b)) => {
                    let Ok(equal) =
                        objects_equal(a, b, &mut |a, b| Ok::<_, std::convert::Infallible>(a == b));
                    equal
                }
                _ => false,
            },
        }
    }
}

/// `a == b` as a template compares them: as [`PartialEq`] does, but an
/// undefined value met on the way -- either side, or an item of a list or a
/// table where Python compares it -- is refused, as Jinja2's strict
/// undefined refuses to be compared: `[x] == [0]` with `x` undefined is an
/// error, not false. Where Python answers before it compares an item --
/// lists of two lengths, tables of other keys -- that item is not looked at.
pub(crate) fn equal(a: &Value, b: &Value) -> Result<bool, Error> {
    ok!(crate::undefined::assert_defined(a));
    ok!(crate::undefined::assert_defined(b));
    match (a.as_object(), b.as_object()) {
        (Some(x), Some(y)) => objects_equal(x, y, &mut equal),
        _ => Ok(a == b),
    }
}

/// Two objects equal as Python's would, each pair of items compared by
/// `items_equal`: a table by its pairs, whatever their order; lists and
/// streams item by item, each paid for, and unequal without a look at an
/// item where both say lengths that differ; and a namespace, a loop or a
/// function only itself.
fn objects_equal<E>(
    a: &DynObject,
    b: &DynObject,
    items_equal: &mut impl FnMut(&Value, &Value) -> Result<bool, E>,
) -> Result<bool, E> {
    if a.is_same_object(b) {
        return Ok(true);
    }
    match (a.repr(), b.repr()) {
        (ObjectRepr::Map, ObjectRepr::Map) => {
            let len = |o: &DynObject| {
                o.enumerator_len()
                    .unwrap_or_else(|| o.try_iter().map_or(0, Iterator::count))
            };
            if len(a) != len(b) {
                return Ok(false);
            }
            for (key, value) in a.try_iter_pairs().into_iter().flatten() {
                let Some(other) = b.get_value(&key) else {
                    return Ok(false);
                };
                if !ok!(items_equal(&value, &other)) {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (ObjectRepr::Seq | ObjectRepr::Iterable, ObjectRepr::Seq | ObjectRepr::Iterable) => {
            if let (Some(x), Some(y)) = (a.enumerator_len(), b.enumerator_len())
                && x != y
            {
                return Ok(false);
            }
            // What gives no items is taken as giving none.
            let mut a = a.try_iter().into_iter().flatten();
            let mut b = b.try_iter().into_iter().flatten();
            loop {
                match (a.next(), b.next()) {
                    (None, None) => return Ok(true),
                    (Some(x), Some(y)) => {
                        if !ok!(items_equal(&x, &y)) {
                            return Ok(false);
                        }
                    }
                    _ => return Ok(false),
                }
            }
        }
        _ => Ok(false),
    }
}

impl Eq for Value {}

impl PartialOrd for Value {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Floats in order: equal ones equal -- `-0.0` and `0.0` among them -- and a
/// NaN where the total order puts it, so that sorting has an answer.
fn cmp_f64(left: f64, right: f64) -> Ordering {
    left.partial_cmp(&right)
        .unwrap_or_else(|| left.total_cmp(&right))
}

#[derive(Clone, Copy)]
enum Number {
    I128(i128),
    U128(u128),
    F64(f64),
}

/// A truth as the number Python makes it: `True == 1`.
impl From<bool> for Number {
    fn from(truth: bool) -> Number {
        Number::I128(i128::from(truth))
    }
}

impl From<u64> for Number {
    fn from(n: u64) -> Number {
        Number::U128(u128::from(n))
    }
}

impl From<i64> for Number {
    fn from(n: i64) -> Number {
        Number::I128(i128::from(n))
    }
}

/// A number hashes as the number it is, which equal numbers of any kind are:
/// `1`, `1.0` and a truth among them. A whole one as an integer -- an `i128`
/// where it fits, a `u128` past it -- and a fraction as its float.
impl Hash for Number {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match *self {
            Number::I128(n) => n.hash(state),
            Number::U128(n) => match i128::try_from(n) {
                Ok(n) => n.hash(state),
                Err(_) => n.hash(state),
            },
            Number::F64(x) if x.fract() == 0.0 => {
                match (numeric::truncate(x), numeric::truncate_unsigned(x)) {
                    (Some(n), _) => n.hash(state),
                    (None, Some(n)) => n.hash(state),
                    (None, None) => x.to_bits().hash(state),
                }
            }
            Number::F64(x) => x.to_bits().hash(state),
        }
    }
}

/// A number, or a truth as the number Python makes it: `True == 1`.
fn number(value: &Value) -> Option<Number> {
    Some(match value.0 {
        ValueRepr::Bool(x) => Number::from(x),
        ValueRepr::U64(x) => Number::from(x),
        ValueRepr::U128(x) => Number::U128(x.0),
        ValueRepr::I64(x) => Number::from(x),
        ValueRepr::I128(x) => Number::I128(x.0),
        ValueRepr::F64(x) => Number::F64(x),
        _ => return None,
    })
}

/// Two numbers in order, exactly: an integer and a float are compared as the
/// numbers they are, not as the nearest floats, which `2**53 + 1` and
/// `2.0**53` would be the same one of.
fn cmp_numbers(left: Number, right: Number) -> Ordering {
    match (left, right) {
        (Number::F64(a), Number::F64(b)) => cmp_f64(a, b),
        (Number::F64(a), Number::I128(b)) => cmp_f64_i128(a, b),
        (Number::I128(a), Number::F64(b)) => cmp_f64_i128(b, a).reverse(),
        (Number::F64(a), Number::U128(b)) => cmp_f64_u128(a, b),
        (Number::U128(a), Number::F64(b)) => cmp_f64_u128(b, a).reverse(),
        (Number::I128(a), Number::I128(b)) => a.cmp(&b),
        (Number::U128(a), Number::U128(b)) => a.cmp(&b),
        (Number::I128(a), Number::U128(b)) => cmp_i128_u128(a, b),
        (Number::U128(a), Number::I128(b)) => cmp_i128_u128(b, a).reverse(),
    }
}

/// `left op right` for `<`, `<=`, `>` and `>=`, as Python answers it:
/// numbers -- truths among them -- by value and never in order with a NaN,
/// text by its characters, lists element by element. Any other pair is
/// refused, as Python refuses it.
pub(crate) fn python_order(op: &str, left: &Value, right: &Value) -> Result<bool, Error> {
    let ordering = ok!(python_cmp(op, left, right));
    Ok(ordering.is_some_and(|ordering| match op {
        "<" => ordering == Ordering::Less,
        "<=" => ordering != Ordering::Greater,
        ">" => ordering == Ordering::Greater,
        _ => ordering != Ordering::Less,
    }))
}

/// Python's order of two values, `None` where it has none (a NaN), and the
/// refusal where Python refuses to compare them at all.
pub(crate) fn python_cmp(op: &str, left: &Value, right: &Value) -> Result<Option<Ordering>, Error> {
    if let (Some(a), Some(b)) = (number(left), number(right)) {
        let nan = |n: Number| matches!(n, Number::F64(x) if x.is_nan());
        return Ok((!nan(a) && !nan(b)).then(|| cmp_numbers(a, b)));
    }
    if let (Some(a), Some(b)) = (
        left.as_str().filter(|_| left.kind() == ValueKind::String),
        right.as_str().filter(|_| right.kind() == ValueKind::String),
    ) {
        fuel::read(a.len().min(b.len()));
        return Ok(Some(a.cmp(b)));
    }
    // A list, or what `+` joined lists into -- equal, as `==` holds, to the
    // list of its items.
    let listed = |value: &Value| matches!(value.kind(), ValueKind::Seq | ValueKind::Iterable);
    if listed(left)
        && listed(right)
        && let (Ok(mut a), Ok(mut b)) = (left.try_iter(), right.try_iter())
    {
        // The first pair of items that differ decides, told apart by `==` as
        // Python tells them, an undefined one refused; a list that ends
        // first, all its items equal, is the lesser.
        loop {
            match (a.next(), b.next()) {
                (Some(x), Some(y)) if ok!(equal(&x, &y)) => {}
                (Some(x), Some(y)) => return python_cmp(op, &x, &y),
                (None, Some(_)) => return Ok(Some(Ordering::Less)),
                (Some(_), None) => return Ok(Some(Ordering::Greater)),
                (None, None) => return Ok(Some(Ordering::Equal)),
            }
        }
    }
    Err(Error::new(
        ErrorKind::InvalidOperation,
        format!(
            "tried to use {op} operator on unsupported types {} and {}",
            left.kind(),
            right.kind()
        ),
    ))
}

/// Refuses what Python could not hash where it is looked up in a table or
/// kept in a set -- a key, an item `unique` keeps, what `in` looks for in a
/// table: an undefined name, and a table. Not a list: the engine's lists are
/// Python's tuples too, which hash.
pub(crate) fn assert_hashable(value: &Value) -> Result<(), Error> {
    ok!(crate::undefined::assert_defined(value));
    if value.kind() == ValueKind::Map {
        return Err(Error::new(
            ErrorKind::InvalidOperation,
            "unhashable type: 'dict'",
        ));
    }
    Ok(())
}

/// Refuses what a table cannot have as a key: what Python could not hash,
/// and -- unlike Python -- a namespace, a loop or a function. A table keeps
/// its keys in their order, and those are in none: two of them, each equal
/// only to itself, would lie in the order they happened to be made at.
pub(crate) fn assert_key(value: &Value) -> Result<(), Error> {
    ok!(assert_hashable(value));
    if value.kind() == ValueKind::Plain {
        return Err(Error::new(
            ErrorKind::InvalidOperation,
            "a namespace, a loop or a function cannot be a table's key: it is in no order",
        ));
    }
    Ok(())
}

/// Refuses a list Python could not sort: two of its items of kinds it does
/// not order against each other. Sorting itself then uses the engine's total
/// order, which agrees with Python's wherever Python has one.
pub(crate) fn assert_sortable<'a>(items: impl IntoIterator<Item = &'a Value>) -> Result<(), Error> {
    let mut items = items.into_iter();
    let Some(first) = items.next() else {
        return Ok(());
    };
    for item in items {
        ok!(python_cmp("<", first, item));
    }
    Ok(())
}

/// The deepest a value the engine makes may nest: past the 64 levels a
/// configuration's values may have, and far past any template's. Printing,
/// comparing and letting go of a value walk it as deep as it goes, a frame
/// a level, and a value made deeper -- `|batch(1)` chained a thousand times,
/// a namespace that holds itself -- would run them out of stack.
pub(crate) const MAX_DEPTH: usize = 100;

/// Refuses a value nested past [`MAX_DEPTH`], and -- with `holder`, the
/// namespace it is about to be stored in -- one that holds that namespace,
/// which would make it hold itself. Each object is walked once however
/// often it is held; how many were walked comes back, to be paid for.
pub(crate) fn assert_shallow(value: &Value, holder: Option<&DynObject>) -> Result<usize, Error> {
    // Most hold nothing that holds anything, which is answered at once.
    if let Some(object) = value.as_object()
        && holder.is_none_or(|holder| !holder.is_same_object(object))
        && is_flat(object)
    {
        return Ok(1);
    }
    let mut heights = Walked::new();
    height(value, holder, &mut heights, 0).map(|_| heights.len())
}

/// The objects a walk has met, by where they are: each with its height once
/// it is known, and held until the walk ends. Held, because an object gone
/// through makes its items afresh, and one let go before the walk ended
/// leaves its place to the next one made -- which would be taken for it,
/// its height and all. Keyed by address, so looked up and counted, never
/// walked: an address gives no order a run repeats.
type Walked = std::collections::BTreeMap<usize, (Option<usize>, DynObject)>;

/// Whether an object is one level only: a range, or a list or a table the
/// engine made with nothing in it that holds anything.
fn is_flat(object: &DynObject) -> bool {
    if object.downcast_ref::<functions::Range>().is_some() {
        return true;
    }
    if let Some(items) = object.downcast_ref::<Vec<Value>>() {
        return items.iter().all(|item| item.as_object().is_none());
    }
    if let Some(table) = object.downcast_ref::<ValueMap>() {
        return table
            .iter()
            .all(|(key, value)| key.as_object().is_none() && value.as_object().is_none());
    }
    false
}

/// How many levels of lists, tables and namespaces `value` holds -- a value
/// that holds none is level nought -- known for each object walked already.
fn height(
    value: &Value,
    holder: Option<&DynObject>,
    heights: &mut Walked,
    depth: usize,
) -> Result<usize, Error> {
    let Some(object) = value.as_object() else {
        return Ok(0);
    };
    if holder.is_some_and(|holder| holder.is_same_object(object)) {
        return Err(Error::new(
            ErrorKind::InvalidOperation,
            "a namespace cannot hold itself, nor anything that holds it",
        ));
    }
    let too_deep = || {
        Error::new(
            ErrorKind::InvalidOperation,
            format!("a value nested more than {MAX_DEPTH} deep, which no template comes near"),
        )
    };
    match heights.get(&object.identity()) {
        Some((Some(height), _)) => return Ok(*height),
        // Met again while still being walked: it holds itself.
        Some((None, _)) => return Err(too_deep()),
        None => {}
    }
    if depth >= MAX_DEPTH {
        return Err(too_deep());
    }
    heights.insert(object.identity(), (None, object.clone()));
    let mut deepest = 0;
    // A list and a table the engine made are read where they lie, a range
    // holds nothing to walk, and anything else is gone through, its items
    // made as it goes. Each object is walked once, but what holds one is read
    // through, a step an item paid for, as often as it is met.
    if let Some(items) = object.downcast_ref::<Vec<Value>>() {
        for child in items.iter().filter(|child| child.as_object().is_some()) {
            ok!(stepped());
            deepest = deepest.max(ok!(height(child, holder, heights, depth + 1)));
        }
    } else if let Some(table) = object.downcast_ref::<ValueMap>() {
        for child in table
            .iter()
            .flat_map(|(key, value)| [key, value])
            .filter(|child| child.as_object().is_some())
        {
            ok!(stepped());
            deepest = deepest.max(ok!(height(child, holder, heights, depth + 1)));
        }
    } else if object.downcast_ref::<functions::Range>().is_none() {
        // Gone through as they come, not gathered first: what makes its
        // items as it goes may make more of them than memory holds.
        let children: Box<dyn Iterator<Item = Value>> =
            if let Some(namespace) = object.downcast_ref::<namespace_object::Namespace>() {
                Box::new(namespace.values().into_iter())
            } else {
                match object.repr() {
                    ObjectRepr::Map => Box::new(
                        object
                            .try_iter_pairs()
                            .into_iter()
                            .flatten()
                            .flat_map(|(key, value)| [key, value]),
                    ),
                    ObjectRepr::Seq | ObjectRepr::Iterable => {
                        Box::new(object.try_iter().into_iter().flatten())
                    }
                    ObjectRepr::Plain => Box::new(std::iter::empty()),
                }
            };
        for child in children {
            // A namespace's values come copied out, unpaid: each is paid here.
            ok!(stepped());
            deepest = deepest.max(ok!(height(&child, holder, heights, depth + 1)));
        }
    }
    let height = deepest + 1;
    if depth + height > MAX_DEPTH {
        return Err(too_deep());
    }
    // Its height known now, kept where it was met: the walk put it there.
    heights.insert(object.identity(), (Some(height), object.clone()));
    Ok(height)
}

/// A step of the depth walk, paid for: running out ends it.
fn stepped() -> Result<(), Error> {
    if fuel::step() {
        Ok(())
    } else {
        Err(Error::from(ErrorKind::OutOfFuel))
    }
}

/// As [`assert_sortable`], but equal items pass whatever their kind: Jinja2's
/// `sort` compares each item wrapped in a list, and Python finds two equal
/// lists in order without comparing what they hold -- two nones sort, a none
/// and a one do not.
pub(crate) fn assert_sortable_as_lists<'a>(
    items: impl IntoIterator<Item = &'a Value>,
) -> Result<(), Error> {
    let mut items = items.into_iter();
    let Some(first) = items.next() else {
        return Ok(());
    };
    for item in items.filter(|item| *item != first) {
        ok!(python_cmp("<", first, item));
    }
    Ok(())
}

fn cmp_i128_u128(left: i128, right: u128) -> Ordering {
    u128::try_from(left).map_or(Ordering::Less, |left| left.cmp(&right))
}

fn cmp_f64_i128(left: f64, right: i128) -> Ordering {
    match numeric::truncate(left) {
        // The whole parts first; equal, the fraction decides.
        Some(whole) => whole
            .cmp(&right)
            .then_with(|| left.total_cmp(&left.trunc())),
        // Past every i128, infinite, or NaN: the sign says which side.
        None if left.is_sign_negative() => Ordering::Less,
        None => Ordering::Greater,
    }
}

fn cmp_f64_u128(left: f64, right: u128) -> Ordering {
    match numeric::truncate_unsigned(left) {
        Some(whole) => whole
            .cmp(&right)
            .then_with(|| left.total_cmp(&left.trunc())),
        None if left.is_sign_negative() => Ordering::Less,
        None => Ordering::Greater,
    }
}

/// Where a kind of value sorts among the others: a truth with the numbers,
/// as Python sorts it.
fn rank(kind: ValueKind) -> ValueKind {
    match kind {
        ValueKind::Bool => ValueKind::Number,
        other => other,
    }
}

impl Ord for Value {
    fn cmp(&self, other: &Self) -> Ordering {
        fuel::compared();
        let kind_ordering = rank(self.kind()).cmp(&rank(other.kind()));
        if kind_ordering != Ordering::Equal {
            return kind_ordering;
        }
        match (&self.0, &other.0) {
            (ValueRepr::Invalid(a), ValueRepr::Invalid(b)) => {
                (a.kind(), a.detail()).cmp(&(b.kind(), b.detail()))
            }
            _ if let (Some(a), Some(b)) = (number(self), number(other)) => cmp_numbers(a, b),
            // Bytes, which order UTF-8 as its characters.
            _ if let (Some(a), Some(b)) = (self.text_bytes(), other.text_bytes()) => {
                fuel::read(a.len().min(b.len()));
                a.cmp(b)
            }
            _ => match (self.as_object(), other.as_object()) {
                (Some(a), Some(b)) => objects_cmp(a, b),
                // None against none, undefined against undefined: the kinds
                // are the same and hold one value each.
                _ => Ordering::Equal,
            },
        }
    }
}

/// Two objects of a kind in a total order: a table by its pairs, lists and
/// streams item by item.
fn objects_cmp(a: &DynObject, b: &DynObject) -> Ordering {
    if a.is_same_object(b) {
        return Ordering::Equal;
    }
    match (a.repr(), b.repr()) {
        (ObjectRepr::Map, ObjectRepr::Map) => {
            let pairs = |o: &DynObject| o.try_iter_pairs().into_iter().flatten();
            pairs(a).cmp(pairs(b))
        }
        (ObjectRepr::Seq | ObjectRepr::Iterable, ObjectRepr::Seq | ObjectRepr::Iterable) => {
            let items = |o: &DynObject| o.try_iter().into_iter().flatten();
            items(a).cmp(items(b))
        }
        // A namespace, a loop, a function: equal only to itself, and in no
        // order Python has. Which of two lies first is never seen -- sorting
        // refuses them, and a table them as keys ([`assert_key`]) -- so where
        // each is held decides it.
        _ => a.identity().cmp(&b.identity()),
    }
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            ValueRepr::Undefined(_) => Ok(()),
            ValueRepr::Bool(val) => f.write_str(if val { "True" } else { "False" }),
            ValueRepr::U64(val) => val.fmt(f),
            ValueRepr::I64(val) => val.fmt(f),
            ValueRepr::F64(val) => crate::printf::float_repr(val, f),
            ValueRepr::None => f.write_str("None"),
            ValueRepr::Invalid(ref val) => write!(f, "<invalid value: {val}>"),
            // Each written by its own `Display`, which keeps what the
            // formatter asks -- a width, say -- without formatting again.
            ValueRepr::I128(val) => { val.0 }.fmt(f),
            ValueRepr::String(ref val, _) => fmt::Display::fmt(&**val, f),
            ValueRepr::SmallStr(ref val) => fmt::Display::fmt(val.as_str(), f),
            ValueRepr::U128(val) => { val.0 }.fmt(f),
            ValueRepr::Object(ref x) => fmt::Display::fmt(x, f),
        }
    }
}

impl Default for Value {
    fn default() -> Value {
        ValueRepr::Undefined(UndefinedType::Default).into()
    }
}

impl Value {
    /// The undefined value.
    ///
    /// This constant exists because the undefined type does not exist in Rust
    /// and this is the only way to construct it.
    pub(crate) const UNDEFINED: Value = Value(ValueRepr::Undefined(UndefinedType::Default));

    /// The silent undefined: the missing `else` of an if expression, which
    /// Jinja2 makes its lenient `Undefined` whatever else undefined is, and
    /// the place of an argument not given, which every parameter reads as
    /// left out.
    pub(crate) const SILENT_UNDEFINED: Value = Value(ValueRepr::Undefined(UndefinedType::Silent));

    /// Extracts a contained error.
    ///
    /// An invalid value carries an error internally and will reveal that error
    /// at a later point when interacted with.  This is used to carry
    /// serialization errors or failures that happen when the engine otherwise
    /// assumes an infallible operation such as iteration.
    pub(crate) fn validate(self) -> Result<Value, Error> {
        if let ValueRepr::Invalid(error) = self.0 {
            // Today the API implies that errors are `Clone`, but we don't want to expose
            // this as a functionality (yet?).
            Err(Arc::try_unwrap(error).unwrap_or_else(|arc| (*arc).internal_clone()))
        } else {
            Ok(self)
        }
    }

    /// Creates a value from a safe string.
    ///
    /// A safe string is one that will bypass auto escaping.  For instance if you
    /// want to have the template engine render some HTML without the user having to
    /// supply the `|safe` filter, you can use a value of this type instead.
    pub(crate) fn from_safe_string(value: String) -> Value {
        ValueRepr::String(Arc::from(value), StringType::Safe).into()
    }

    /// A value that is `value`, an [`Object`]: what a caller hands a
    /// template that is not a number, text or a collection of those.
    #[must_use]
    pub fn from_object<T: Object + Send + Sync + 'static>(value: T) -> Value {
        Value::from(ValueRepr::Object(DynObject::new(Arc::new(value))))
    }

    /// Like [`from_object`](Self::from_object) but for type erased dynamic objects.
    ///
    /// This especially useful if you have an object that has an `Arc<T>` to another
    /// child object that you want to return as a `Arc<T>` turns into a [`DynObject`]
    /// automatically.
    pub(crate) fn from_dyn_object<T: Into<DynObject>>(value: T) -> Value {
        Value::from(ValueRepr::Object(value.into()))
    }

    /// Creates a value that is an iterable.
    ///
    /// The function is invoked to create a new iterator every time the value is
    /// iterated over.
    ///
    /// Iterators that implement [`ExactSizeIterator`] or have a matching lower and upper
    /// bound on the [`Iterator::size_hint`] report a known `loop.length`.  Iterators that
    /// do not fulfill these requirements will not.  The same is true for `revindex` and
    /// similar properties.
    pub(crate) fn make_iterable<I, T, F>(maker: F) -> Value
    where
        I: Iterator<Item = T> + Send + Sync + 'static,
        T: Into<Value> + Send + Sync + 'static,
        F: Fn() -> I + Send + Sync + 'static,
    {
        /// A sequence made afresh, lazily, each time it is walked.
        struct Generated<F>(F);

        impl<F> fmt::Debug for Generated<F> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct("<iterator>").finish()
            }
        }

        impl<I, T, F> Object for Generated<F>
        where
            I: Iterator<Item = T> + Send + Sync + 'static,
            T: Into<Value> + Send + Sync + 'static,
            F: Fn() -> I + Send + Sync + 'static,
        {
            fn repr(self: &Arc<Self>) -> ObjectRepr {
                ObjectRepr::Iterable
            }

            fn enumerate(self: &Arc<Self>) -> Enumerator {
                Enumerator::Iter(Box::new((self.0)().map(Into::into)))
            }
        }

        Value::from_object(Generated(maker))
    }

    /// An iterable over values already in hand, walked from first to last.
    fn iterable_of(values: Vec<Value>) -> Value {
        let values: Arc<[Value]> = values.into();
        Value::make_iterable(move || {
            let values = Arc::clone(&values);
            (0..values.len()).map(move |index| values[index].clone())
        })
    }

    /// Creates a callable value from a function.
    pub(crate) fn from_function<F, Rv, Args>(f: F) -> Value
    where
        F: functions::Function<Rv, Args>,
        Rv: FunctionResult,
        Args: for<'a> FunctionArgs<'a>,
    {
        functions::BoxedFunction::new(f).to_value()
    }

    /// What the value is.
    #[must_use]
    pub fn kind(&self) -> ValueKind {
        match self.0 {
            ValueRepr::Undefined(_) => ValueKind::Undefined,
            ValueRepr::Bool(_) => ValueKind::Bool,
            ValueRepr::U64(_)
            | ValueRepr::I64(_)
            | ValueRepr::F64(_)
            | ValueRepr::I128(_)
            | ValueRepr::U128(_) => ValueKind::Number,
            ValueRepr::None => ValueKind::None,
            ValueRepr::String(..) | ValueRepr::SmallStr(_) => ValueKind::String,
            ValueRepr::Invalid(_) => ValueKind::Invalid,
            ValueRepr::Object(ref obj) => match obj.repr() {
                ObjectRepr::Map => ValueKind::Map,
                ObjectRepr::Seq => ValueKind::Seq,
                ObjectRepr::Iterable => ValueKind::Iterable,
                ObjectRepr::Plain => ValueKind::Plain,
            },
        }
    }

    /// Returns `true` if the value is a number.
    ///
    /// To convert a value into a primitive number, use [`TryFrom`] or [`TryInto`].
    pub(crate) fn is_number(&self) -> bool {
        matches!(
            self.0,
            ValueRepr::U64(_)
                | ValueRepr::I64(_)
                | ValueRepr::F64(_)
                | ValueRepr::I128(_)
                | ValueRepr::U128(_)
        )
    }

    /// Returns true if the number is a real integer.
    ///
    /// This can be used to distinguish `42` from `42.0`.  For the most part
    /// the engine keeps these the same.
    pub(crate) fn is_integer(&self) -> bool {
        matches!(
            self.0,
            ValueRepr::U64(_) | ValueRepr::I64(_) | ValueRepr::I128(_) | ValueRepr::U128(_)
        )
    }

    /// Returns `true` if the map represents keyword arguments.
    pub(crate) fn is_kwargs(&self) -> bool {
        Kwargs::extract(self).is_some()
    }

    /// Whether `{% if value %}` takes the branch, as Python's truth: nought,
    /// empty text, an empty collection, none and undefined are false, and an
    /// object says for itself ([`Object::is_true`]).
    #[must_use]
    pub fn is_true(&self) -> bool {
        match self.0 {
            ValueRepr::Bool(val) => val,
            ValueRepr::U64(x) => x != 0,
            ValueRepr::U128(x) => x.0 != 0,
            ValueRepr::I64(x) => x != 0,
            ValueRepr::I128(x) => x.0 != 0,
            ValueRepr::F64(x) => x != 0.0,
            ValueRepr::String(ref x, _) => !x.is_empty(),
            ValueRepr::SmallStr(ref x) => !x.is_empty(),
            ValueRepr::None | ValueRepr::Undefined(_) | ValueRepr::Invalid(_) => false,
            ValueRepr::Object(ref x) => x.is_true(),
        }
    }

    /// Returns `true` if this value is safe.
    pub(crate) fn is_safe(&self) -> bool {
        matches!(&self.0, ValueRepr::String(_, StringType::Safe))
    }

    /// `text`, made of this value's text, as a value as safe as this one:
    /// a slice, a character, a repetition or what a filter makes of safe
    /// text is safe, as markupsafe's methods keep `Markup` markup.
    pub(crate) fn preserve_safety(&self, text: String) -> Value {
        Value::text_with_safety(text, self.is_safe())
    }

    /// Text as a value: safe where `safe`, which escaping then leaves as it
    /// is.
    pub(crate) fn text_with_safety(text: String, safe: bool) -> Value {
        if safe {
            Value::from_safe_string(text)
        } else {
            Value::from(text)
        }
    }

    /// Whether the value is a name nobody set.
    #[must_use]
    pub fn is_undefined(&self) -> bool {
        matches!(&self.0, ValueRepr::Undefined(_))
    }

    /// Whether the value is [the silent undefined](Self::SILENT_UNDEFINED).
    /// Whether `is callable` holds of it: a function, a loop, a joiner --
    /// and an undefined value, which Jinja2's `Undefined` can be called as.
    pub(crate) fn is_callable(&self) -> bool {
        match self.0 {
            ValueRepr::Undefined(_) => true,
            ValueRepr::Object(ref object) => object.is_callable(),
            _ => false,
        }
    }

    /// Whether this is the undefined value Jinja2 lets through even where it is
    /// strict: an argument not given, or the missing `else` of an if
    /// expression.
    pub(crate) fn is_silent_undefined(&self) -> bool {
        matches!(&self.0, ValueRepr::Undefined(UndefinedType::Silent))
    }

    /// Returns `true` if this value is none.
    pub(crate) fn is_none(&self) -> bool {
        matches!(&self.0, ValueRepr::None)
    }

    /// Text's bytes, unchecked, for comparing it.
    pub(crate) fn text_bytes(&self) -> Option<&[u8]> {
        match self.0 {
            ValueRepr::String(ref s, _) => Some(s.as_bytes()),
            ValueRepr::SmallStr(ref s) => Some(s.as_bytes()),
            _ => None,
        }
    }

    /// The text, where the value is text.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self.0 {
            ValueRepr::String(ref s, _) => Some(s as &str),
            ValueRepr::SmallStr(ref s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// If this is an usize return it
    #[inline]
    pub(crate) fn as_usize(&self) -> Option<usize> {
        // This is manually implemented as the engine calls as_usize a few times
        // during execution on hotter paths.  This way we can avoid an unnecessary clone.
        match self.0 {
            ValueRepr::I64(val) => TryFrom::try_from(val).ok(),
            ValueRepr::U64(val) => TryFrom::try_from(val).ok(),
            _ => self.clone().try_into().ok(),
        }
    }

    /// If this is an i64 return it
    pub(crate) fn as_i64(&self) -> Option<i64> {
        i64::try_from(self.clone()).ok()
    }

    /// If the value is an object a reference to it is returned.
    ///
    /// The returned value is a reference to a type erased [`DynObject`].
    /// For a specific type use [`downcast_object`](Self::downcast_object)
    /// instead.
    pub(crate) fn as_object(&self) -> Option<&DynObject> {
        match self.0 {
            ValueRepr::Object(ref dy) => Some(dy),
            _ => None,
        }
    }

    /// Returns the length of the contained value.
    ///
    /// Values without a length will return `None`.
    pub(crate) fn len(&self) -> Option<usize> {
        match self.0 {
            ValueRepr::String(..) | ValueRepr::SmallStr(_) => self.as_str().map(characters),
            ValueRepr::Object(ref dy) => dy.enumerator_len(),
            _ => None,
        }
    }

    /// Looks up an attribute by attribute name.
    ///
    /// This this returns [`UNDEFINED`](Self::UNDEFINED) when an invalid key is
    /// resolved.  An error is returned if the value does not contain an object
    /// that has attributes.
    pub(crate) fn get_attr(&self, key: &str) -> Result<Value, Error> {
        let value = match self.0 {
            ValueRepr::Undefined(_) => return Err(Error::from(ErrorKind::UndefinedError)),
            ValueRepr::Object(ref dy) => dy.get_value_by_str(key),
            _ => None,
        };

        Ok(value.unwrap_or(Value::UNDEFINED))
    }

    /// Alternative lookup strategy without error handling exclusively for context
    /// resolution.
    ///
    /// The main difference is that the return value will be `None` if the value is
    /// unable to look up the key rather than returning `Undefined` and errors will
    /// also not be created.
    pub(crate) fn get_attr_fast(&self, key: &str) -> Option<Value> {
        match self.0 {
            ValueRepr::Object(ref dy) => dy.get_value_by_str(key),
            _ => None,
        }
    }

    /// Looks up an index of the value.
    ///
    /// This is a shortcut for [`get_item`](Self::get_item).
    pub(crate) fn get_item_by_index(&self, index: usize) -> Result<Value, Error> {
        self.get_item(&Value::from(index))
    }

    /// `value[key]`: an item of a list by its index, counted from the end
    /// where negative, or of a table by its key -- undefined where there is
    /// none, as Jinja2 has it.
    ///
    /// # Errors
    ///
    /// Where the value itself is undefined: an item of nothing is refused.
    pub fn get_item(&self, key: &Value) -> Result<Value, Error> {
        if let ValueRepr::Undefined(_) = self.0 {
            Err(Error::from(ErrorKind::UndefinedError))
        } else {
            Ok(self.get_item_opt(key).unwrap_or(Value::UNDEFINED))
        }
    }

    /// Goes through the value as `{% for %}` does: a table by its keys, a
    /// list or an iterable by its items, text by its characters, and
    /// undefined as nothing.
    ///
    /// # Errors
    ///
    /// For a value that cannot be gone through, as Python has it: none, a
    /// number, a truth, an object that is not a collection.
    pub fn try_iter(&self) -> Result<ValueIter, Error> {
        self.items(Payer::Iteration)
    }

    /// What a `{% for %}` loop goes through: as [`try_iter`](Self::try_iter),
    /// but its items are paid for by the loop's turns.
    pub(crate) fn turns(&self) -> Result<ValueIter, Error> {
        self.items(Payer::Loop)
    }

    fn items(&self, payer: Payer) -> Result<ValueIter, Error> {
        match self.0 {
            ValueRepr::Undefined(_) => Some(ValueIterImpl::Empty),
            ValueRepr::String(ref s, _) => {
                Some(ValueIterImpl::Chars(0, characters(s), Arc::clone(s), payer))
            }
            ValueRepr::SmallStr(ref s) => Some(ValueIterImpl::Chars(
                0,
                characters(s.as_str()),
                Arc::from(s.as_str()),
                payer,
            )),
            ValueRepr::Object(ref obj) => obj.items(payer).map(ValueIterImpl::Dyn),
            _ => None,
        }
        .map(|imp| ValueIter { imp })
        .ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidOperation,
                format!("{} is not iterable", self.kind()),
            )
        })
    }

    /// Returns a reversed view of this value.
    ///
    /// This is implemented for the following types with the following behaviors:
    ///
    /// * undefined or none: value returned unchanged.
    /// * string and bytes: returns a reversed version of that value
    /// * iterables: returns a reversed version of the iterable.  If the iterable is not
    ///   reversible itself, it consumes it and then reverses it.
    pub(crate) fn reverse(&self) -> Result<Value, Error> {
        match self.0 {
            ValueRepr::Undefined(_) => Some(self.clone()),
            ValueRepr::Object(ref o) => match o.enumerate() {
                Enumerator::NonEnumerable => None,
                Enumerator::Empty => Some(Value::make_iterable(|| None::<Value>.into_iter())),
                Enumerator::Seq(l) => {
                    let self_clone = o.clone();
                    Some(Value::make_iterable(move || {
                        let self_clone = self_clone.clone();
                        (0..l).rev().map(move |index| {
                            self_clone
                                .get_value(&Value::from(index))
                                .unwrap_or_default()
                        })
                    }))
                }
                // Gone through to its end first, as a list would be.
                Enumerator::Iter(iter) => {
                    let mut v = ok!(crate::bounds::collect_bounded(Metered(iter)));
                    v.reverse();
                    Some(Value::iterable_of(v))
                }
                Enumerator::Values(mut v) => {
                    v.reverse();
                    Some(Value::iterable_of(v))
                }
            },
            _ => None,
        }
        .ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidOperation,
                format!("cannot reverse values of type {}", self.kind()),
            )
        })
    }

    /// The object, where the value is an object of type `T`: what
    /// [`from_object`](Self::from_object) made, back.
    #[must_use]
    pub fn downcast_object_ref<T: 'static>(&self) -> Option<&T> {
        match self.0 {
            ValueRepr::Object(ref o) => o.downcast_ref(),
            _ => None,
        }
    }

    /// The item under `key`: a table's by key, a list's by index -- a negative
    /// one counting from the end -- and text's character by index; none where
    /// there is none.
    pub(crate) fn get_item_opt(&self, key: &Value) -> Option<Value> {
        // A negative index counts from the end.
        fn index(value: &Value, len: impl Fn() -> Option<usize>) -> Option<usize> {
            let index = value.as_i64()?;
            match usize::try_from(index) {
                Ok(index) => Some(index),
                Err(_) => len()?.checked_sub(usize::try_from(index.unsigned_abs()).ok()?),
            }
        }

        match self.0 {
            ValueRepr::Object(ref dy) => match dy.repr() {
                ObjectRepr::Map | ObjectRepr::Plain => dy.get_value(key),
                ObjectRepr::Iterable => {
                    if let Some(rv) = dy.get_value(key) {
                        return Some(rv);
                    }
                    // The default behavior is to try to index into the iterable
                    // as if nth() was called.  This lets one slice an array and
                    // then index into it.
                    if let Some(position) = index(key, || dy.enumerator_len())
                        && let Some(mut iter) = dy.try_iter()
                        && let Some(rv) = iter.nth(position)
                    {
                        return Some(rv);
                    }
                    None
                }
                ObjectRepr::Seq => {
                    let position = index(key, || dy.enumerator_len()).map(Value::from);
                    dy.get_value(position.as_ref().unwrap_or(key))
                }
            },
            ValueRepr::String(..) | ValueRepr::SmallStr(_) => {
                let text = some!(self.as_str());
                fuel::read(text.len());
                let position = some!(index(key, || Some(text.chars().count())));
                // A character of safe text is safe, as markupsafe indexes
                // `Markup`.
                text.chars()
                    .nth(position)
                    .map(|character| self.preserve_safety(character.to_string()))
            }
            _ => None,
        }
    }

    /// Calls the value, where it is a function: `args` are the positional
    /// arguments and, last, the keyword ones as a [`Kwargs`] table. A method
    /// of an object is another namespace ([`call_method`](Self::call_method)).
    pub(crate) fn call(&self, state: &State, args: &[Value]) -> Result<Value, Error> {
        if let ValueRepr::Object(ref dy) = self.0 {
            dy.call(state, args)
        } else {
            Err(Error::new(
                ErrorKind::InvalidOperation,
                format!("value of type {} is not callable", self.kind()),
            ))
        }
    }

    /// Calls a method on the value.
    ///
    /// The name of the method is `name`, the arguments passed are in the `args`
    /// slice.  Method lookup first tries methods implemented by the object, and
    /// then a callable value stored under `name` on the object.
    pub(crate) fn call_method(
        &self,
        state: &State,
        name: &str,
        args: &[Value],
    ) -> Result<Value, Error> {
        match self.call_own_method(state, name, args) {
            Ok(rv) => Ok(rv),
            Err(mut error) => {
                if error.kind() == ErrorKind::UnknownMethod {
                    // A value stored on the object is callable with method
                    // syntax too, after the object's own methods: those come
                    // first, as a type's methods do in Jinja2.
                    if let Some(value) = self
                        .as_object()
                        .and_then(|object| object.get_value(&Value::from(name)))
                    {
                        return value.call(state, args);
                    }

                    if error.detail().is_none() {
                        error.set_detail(format!("{} has no method named {}", self.kind(), name));
                    }
                }
                Err(error)
            }
        }
    }

    fn call_own_method(&self, state: &State, name: &str, args: &[Value]) -> Result<Value, Error> {
        if let Some(object) = self.as_object() {
            object.call_method(state, name, args)
        } else {
            Err(Error::from(ErrorKind::UnknownMethod))
        }
    }

    /// The value at a dotted `path`, as a filter's `attribute` argument names
    /// one: `user.name`, `0.address`, a number an index and a name an
    /// attribute.
    pub(crate) fn get_path(&self, path: &str) -> Result<Value, Error> {
        // Read a character at a time for every item a filter looks it up on
        // -- split at each `.`, each part read as a number or a name -- and
        // paid for each time; each part looked up as `.` or `[]` looks one
        // up in a template, an instruction.
        ok!(fuel::walk(fuel::Walk::Read, path.len()));
        let mut rv = self.clone();
        for part in path.split('.') {
            ok!(fuel::consume(1));
            if let Ok(num) = part.parse::<usize>() {
                rv = ok!(rv.get_item_by_index(num));
            } else {
                rv = ok!(rv.get_attr(part));
            }
        }
        Ok(rv)
    }

    /// The value at a dotted `path`, or `default` where the path leads nowhere
    /// or to an undefined value.
    pub(crate) fn get_path_or_default(&self, path: &str, default: &Value) -> Value {
        match self.get_path(path) {
            Err(_) => default.clone(),
            Ok(val) if val.is_undefined() => default.clone(),
            Ok(val) => val,
        }
    }
}

/// How many characters text has: counted, and the count paid for.
fn characters(text: &str) -> usize {
    fuel::read(text.len());
    text.chars().count()
}

/// What [`Value::try_iter`] goes through the value with.
pub struct ValueIter {
    imp: ValueIterImpl,
}

impl Iterator for ValueIter {
    type Item = Value;

    fn next(&mut self) -> Option<Self::Item> {
        match self.imp {
            ValueIterImpl::Empty => None,
            ValueIterImpl::Chars(ref mut offset, ref mut len, ref s, payer) => {
                let c = (s as &str)[*offset..].chars().next()?;
                *offset += c.len_utf8();
                *len -= 1;
                (payer == Payer::Loop || fuel::step()).then(|| Value::from(c))
            }
            ValueIterImpl::Dyn(ref mut iter) => iter.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self.imp {
            ValueIterImpl::Empty => (0, Some(0)),
            ValueIterImpl::Chars(_, len, ..) => (0, Some(len)),
            ValueIterImpl::Dyn(ref iter) => iter.size_hint(),
        }
    }
}

impl fmt::Debug for ValueIter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValueIterator").finish()
    }
}

enum ValueIterImpl {
    Empty,
    Chars(usize, usize, Arc<str>, Payer),
    Dyn(Box<dyn Iterator<Item = Value> + Send + Sync>),
}

impl From<Error> for Value {
    fn from(value: Error) -> Self {
        Value(ValueRepr::Invalid(Arc::new(value)))
    }
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;
    use std::hash::{DefaultHasher, Hash, Hasher};
    use std::sync::Arc;

    use super::{Enumerator, Object, ObjectRepr, Value, ValueMap, assert_shallow};
    use crate::error::{Error, ErrorKind};

    /// What `value` hashes to: for the tests of this module and of the
    /// objects under it.
    pub(super) fn hash_of(value: &impl Hash) -> u64 {
        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    fn broken(detail: &'static str) -> Value {
        Value::from(Error::new(ErrorKind::InvalidOperation, detail))
    }

    /// A value holding an error hashes, equals and orders by its error's kind
    /// and words: two of the same words are one value, and of two others the
    /// words decide which lies first.
    ///
    /// Technique: partition. Oracle: specification.
    #[test]
    fn a_value_holding_an_error_is_known_by_its_kind_and_words() {
        assert_eq!(
            hash_of(&broken("a")),
            hash_of(&(ErrorKind::InvalidOperation, Some("a")))
        );
        assert_eq!(broken("a"), broken("a"));
        assert_ne!(broken("a"), broken("b"));
        assert_eq!(broken("a").cmp(&broken("b")), Ordering::Less);
        assert_eq!(broken("b").cmp(&broken("a")), Ordering::Greater);
    }

    /// A truth hashes as the integer Python makes it, and an integer held in
    /// 128 bits as the same number held as a float: equal values hash alike,
    /// as Python's `hash(True) == hash(1)` and `hash(-2**127) ==
    /// hash(-2.0**127)`.
    ///
    /// Technique: partition. Oracle: reference (Python's `hash`).
    #[test]
    fn a_truth_and_a_wide_integer_hash_as_the_numbers_they_equal() {
        assert_eq!(hash_of(&Value::from(true)), hash_of(&Value::from(1)));
        assert_eq!(hash_of(&Value::from(true)), hash_of(&1_i128));
        let least = Value::from(i128::MIN);
        assert_eq!(hash_of(&least), hash_of(&Value::from(-2f64.powi(127))));
        assert_eq!(hash_of(&least), hash_of(&i128::MIN));
    }

    /// Tables are in the order of their pairs: the first key that differs
    /// decides, and under one key the value.
    ///
    /// Technique: partition. Oracle: specification (`objects_cmp`: a table by
    /// its pairs).
    #[test]
    fn tables_are_in_the_order_of_their_pairs() {
        let table = |key: &str, value: i64| {
            Value::from(ValueMap::from([(Value::from(key), Value::from(value))]))
        };
        assert_eq!(table("a", 1).cmp(&table("a", 2)), Ordering::Less);
        assert_eq!(table("a", 9).cmp(&table("b", 0)), Ordering::Less);
        assert_eq!(table("b", 0).cmp(&table("a", 9)), Ordering::Greater);
        assert_eq!(table("a", 1).cmp(&table("a", 1)), Ordering::Equal);
    }

    /// A sequence made afresh that does not know its length prints as an
    /// iterator, not as a list it would have to be gone through for.
    ///
    /// Technique: partition. Oracle: specification (`ObjectRepr::Iterable`:
    /// `"<iterator>"` where the length is not known).
    #[test]
    fn a_made_sequence_of_unknown_length_prints_as_an_iterator() {
        let made = Value::make_iterable(|| (0_i64..3).filter(|n| n % 2 == 0));
        assert_eq!(made.len(), None);
        assert_eq!(made.to_string(), "<iterator>");
    }

    /// An object that holds itself is refused as nested past the bound: met
    /// again while it is still walked, it would go on for ever.
    ///
    /// Technique: partition. Oracle: specification (decision 0030: depth
    /// bounded).
    #[test]
    fn an_object_that_holds_itself_is_refused_as_too_deep() {
        #[derive(Debug)]
        struct HoldsItself;

        impl Object for HoldsItself {
            fn repr(self: &Arc<Self>) -> ObjectRepr {
                ObjectRepr::Seq
            }

            fn enumerate(self: &Arc<Self>) -> Enumerator {
                Enumerator::Values(vec![Value::from_dyn_object(Arc::clone(self))])
            }
        }

        let error =
            assert_shallow(&Value::from_object(HoldsItself), None).expect_err("it holds itself");
        assert_eq!(error.kind(), ErrorKind::InvalidOperation);
        assert_eq!(
            error.detail(),
            Some("a value nested more than 100 deep, which no template comes near")
        );
    }

    /// A list held in two places is as deep as the deepest place it is held
    /// at: sixty levels at the top are within the bound of a hundred, and the
    /// same sixty held fifty levels down are past it -- though its height was
    /// known before the walk got there.
    ///
    /// Technique: partition (a list met again deeper than where it was
    /// first walked). Oracle: specification (decision 0030: depth bounded,
    /// `MAX_DEPTH`).
    #[test]
    fn a_list_held_twice_is_as_deep_as_the_deeper_place() {
        let nest = |inner: Value, levels: usize| {
            (0..levels).fold(inner, |inner, _| Value::from(vec![inner]))
        };
        let shared = nest(Value::from(vec![Value::from(0)]), 59);
        assert_eq!(assert_shallow(&shared, None).ok(), Some(60));
        let deep = nest(Value::from(vec![shared.clone()]), 49);
        let both = Value::from(vec![shared, deep]);
        let error = assert_shallow(&both, None).expect_err("past the bound");
        assert_eq!(error.kind(), ErrorKind::InvalidOperation);
        assert_eq!(
            error.detail(),
            Some("a value nested more than 100 deep, which no template comes near")
        );
    }

    #[test]
    fn a_value_takes_twenty_four_bytes() {
        assert_eq!(std::mem::size_of::<Value>(), 24);
    }

    #[test]
    fn integers_and_floats_compare_exactly_without_coercion() {
        let pow53 = 1_i64 << 53;
        let value = Value::from(pow53 + 1);

        assert!(Value::from(1.0) < value);
        assert!(value > Value::from(1.0));

        let exact_float = Value::from(2f64.powi(53));
        let exact_int = Value::from(pow53);
        assert_eq!(exact_float.cmp(&exact_int), Ordering::Equal);
        assert_eq!(exact_float.cmp(&value), Ordering::Less);
        assert_eq!(exact_int.cmp(&value), Ordering::Less);

        let huge = Value::from(u128::MAX);
        assert!(Value::from(0_u128) < huge);
        assert!(Value::from(1_i64) < huge);
    }
}
