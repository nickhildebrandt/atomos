// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `value::object` and `value::type_erase` by Armin
// Ronacher, under the Apache License 2.0 (ATTRIBUTION.md); changed for atomos:
// the erased object a trait object, with no `unsafe`.

//! The objects a value can hold: the [`Object`] trait a caller implements to
//! hand the engine a table, a list or something to go through, and the erased
//! form the engine keeps it in.

use std::any::Any;
use std::collections::BTreeMap;
use std::fmt;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::error::{Error, ErrorKind};
use crate::macros::{ok, some};
use crate::value::{Value, ValueRepr};
use crate::vm::State;
use crate::vm::fuel::{self, Metered, Payer};

/// A value a caller makes for a template: a table, a list, something to go
/// through, or a plain object that only prints -- whichever
/// [`repr`](Self::repr) says, each with what the rest of the trait lets it
/// answer. [`Value::from_object`] makes one a value; the engine holds it as
/// a [`DynObject`], and it is never copied.
///
/// A table answers [`get_value`](Self::get_value) by key and
/// [`enumerate`](Self::enumerate)s its keys; a list answers by index from
/// nought and enumerates as [`Enumerator::Seq`] of its length. Going through
/// one cannot fail half way: an iterator that must yields an invalid value
/// (`Value::from(error)`), which fails where it is used.
pub trait Object: fmt::Debug + Send + Sync {
    /// Indicates the natural representation of an object.
    ///
    /// The default implementation returns [`ObjectRepr::Map`].
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Map
    }

    /// Given a key, looks up the associated value.
    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        let _ = key;
        None
    }

    /// Given a string key, looks up the associated value.
    ///
    /// By default this creates a temporary value and calls [`get_value`](Self::get_value).
    /// Implementors can override this to avoid temporary allocations for common
    /// string-key lookups.
    fn get_value_by_str(self: &Arc<Self>, key: &str) -> Option<Value> {
        self.get_value(&Value::from(key))
    }

    /// Enumerates the object.
    ///
    /// The engine uses the returned enumerator to implement iteration and
    /// the size information of an object.  For more information see
    /// [`Enumerator`].  The default implementation returns `Empty` for
    /// all object representations other than [`ObjectRepr::Plain`] which
    /// default to `NonEnumerable`.
    fn enumerate(self: &Arc<Self>) -> Enumerator {
        match self.repr() {
            ObjectRepr::Plain => Enumerator::NonEnumerable,
            ObjectRepr::Iterable | ObjectRepr::Map | ObjectRepr::Seq => Enumerator::Empty,
        }
    }

    /// Returns the length of the enumerator.
    ///
    /// By default the length is taken by calling [`enumerate`](Self::enumerate) and
    /// inspecting the [`Enumerator`].  This means that in order to determine
    /// the length, an iteration is started.  If you think this is a problem for your
    /// uses, you can manually implement this.  This might for instance be
    /// needed if your type can only be iterated over once.
    fn enumerator_len(self: &Arc<Self>) -> Option<usize> {
        self.enumerate().query_len()
    }

    /// Returns `true` if this object is considered true for if conditions.
    ///
    /// The default implementation checks if the [`enumerator_len`](Self::enumerator_len)
    /// is not `Some(0)` which is the recommended behavior for objects.
    fn is_true(self: &Arc<Self>) -> bool {
        self.enumerator_len() != Some(0)
    }

    /// The engine calls this to invoke the object itself.
    ///
    /// # Errors
    ///
    /// By default [`InvalidOperation`](crate::ErrorKind::InvalidOperation):
    /// an object is not a function unless it says so.
    fn call(self: &Arc<Self>, state: &State<'_, '_>, args: &[Value]) -> Result<Value, Error> {
        let (_, _) = (state, args);
        Err(Error::new(
            ErrorKind::InvalidOperation,
            "object is not callable",
        ))
    }

    /// Whether the object can be called: what `is callable` asks, which
    /// Python answers by whether it has a way to be called at all -- a
    /// function, a loop, a joiner -- whatever a call then says. An object
    /// that answers [`call`](Self::call) says so here too.
    fn is_callable(self: &Arc<Self>) -> bool {
        false
    }

    /// The engine calls this to invoke a method on the object.
    ///
    /// # Errors
    ///
    /// By default [`UnknownMethod`](crate::ErrorKind::UnknownMethod), after
    /// which the engine calls a callable value the object holds under that
    /// name, if it holds one.
    fn call_method(
        self: &Arc<Self>,
        state: &State<'_, '_>,
        method: &str,
        args: &[Value],
    ) -> Result<Value, Error> {
        let (_, _, _) = (state, method, args);
        Err(Error::from(ErrorKind::UnknownMethod))
    }

    /// Writes the object as `{{ }}` prints it: by default a table as
    /// `{key: value}`, a list as `[item, ...]`, and a plain object as its
    /// `Debug` form.
    ///
    /// # Errors
    ///
    /// The formatter's, where the output refused what was written.
    fn render(self: &Arc<Self>, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error>
    where
        Self: Sized + 'static,
    {
        match self.repr() {
            ObjectRepr::Map => table(f, self.try_iter_pairs().into_iter().flatten()),
            // A list as Python writes one, its items as `repr()` writes them,
            // stopping at the first write that fails: a sequence repeated a
            // billion times is not walked to its end after the output has
            // refused to take any more of it. Without a length it could be
            // one that goes on, and is not walked at all.
            ObjectRepr::Seq | ObjectRepr::Iterable if self.enumerator_len().is_some() => {
                ok!(f.write_str("["));
                for (index, value) in self.try_iter().into_iter().flatten().enumerate() {
                    if index > 0 {
                        ok!(f.write_str(", "));
                    }
                    ok!(fmt::Debug::fmt(&value, f));
                }
                f.write_str("]")
            }
            _ => {
                write!(f, "{self:?}")
            }
        }
    }
}

/// A table as Python writes a dict: each key and its value as `repr()` writes
/// them, stopping at the first write that fails, as a list does.
pub(crate) fn table(
    f: &mut fmt::Formatter<'_>,
    entries: impl Iterator<Item = (Value, Value)>,
) -> Result<(), fmt::Error> {
    ok!(f.write_str("{"));
    for (index, (key, value)) in entries.enumerate() {
        if index > 0 {
            ok!(f.write_str(", "));
        }
        ok!(fmt::Debug::fmt(&key, f));
        ok!(f.write_str(": "));
        ok!(fmt::Debug::fmt(&value, f));
    }
    f.write_str("}")
}

macro_rules! impl_object_helpers {
    ($vis:vis $self_ty: ty) => {
        /// The object's items, as its enumerator gives them, or `None` where
        /// it has none to give. Every item an object yields is paid for here,
        /// whoever asked for it: a filter gathering them, a comparison, a
        /// hash.
        $vis fn try_iter(self: $self_ty) -> Option<Box<dyn Iterator<Item = Value> + Send + Sync>>
        where
            Self: 'static,
        {
            self.items(Payer::Iteration)
        }

        /// The object's items, paid for by `payer`.
        $vis fn items(
            self: $self_ty,
            payer: Payer,
        ) -> Option<Box<dyn Iterator<Item = Value> + Send + Sync>>
        where
            Self: 'static,
        {
            fn paid<I>(iter: I, payer: Payer) -> Box<dyn Iterator<Item = Value> + Send + Sync>
            where
                I: Iterator<Item = Value> + Send + Sync + 'static,
            {
                match payer {
                    Payer::Iteration => Box::new(Metered(iter)),
                    Payer::Loop => Box::new(iter),
                }
            }
            match self.enumerate() {
                Enumerator::NonEnumerable => None,
                Enumerator::Empty => Some(Box::new(None::<Value>.into_iter())),
                Enumerator::Seq(l) => {
                    let self_clone = self.clone();
                    let iter = (0..l).map(move |index| {
                        self_clone.get_value(&Value::from(index)).unwrap_or_default()
                    });
                    Some(paid(iter, payer))
                }
                // Boxed already, and not boxed again where nothing is paid.
                Enumerator::Iter(iter) => Some(match payer {
                    Payer::Iteration => Box::new(Metered(iter)),
                    Payer::Loop => iter,
                }),
                Enumerator::Values(v) => Some(paid(v.into_iter(), payer)),
            }
        }

        /// Iterate over key and value at once.
        $vis fn try_iter_pairs(
            self: $self_ty,
        ) -> Option<Box<dyn Iterator<Item = (Value, Value)> + Send + Sync>> {
            if let ObjectRepr::Map = self.repr() {
                let iter = some!(self.try_iter());
                let self_clone = self.clone();
                Some(Box::new(iter.map(move |key| {
                    let value = self_clone.get_value(&key).unwrap_or_default();
                    (key, value)
                })))
            } else {
                let iter = some!(self.try_iter());
                Some(Box::new(iter.enumerate().map(move |(index, item)| {
                    (Value::from(index), item)
                })))
            }
        }
    };
}

/// What every object can be asked through the engine: its items, and its
/// pairs.
pub(crate) trait ObjectExt: Object + Send + Sync + 'static {
    impl_object_helpers!(&Arc<Self>);
}

impl<T: Object + Send + Sync + 'static> ObjectExt for T {}

/// Enumerators help define iteration behavior for [`Object`]s.
///
/// When Jinja wants to know the length of an object, if it's empty or
/// not or if it wants to iterate over it, it will ask the [`Object`] to
/// enumerate itself with the [`enumerate`](Object::enumerate) method.  The
/// returned enumerator has enough information so that the object can be
/// iterated over, but it does not necessarily mean that iteration actually
/// starts or that it has the data to yield the right values.
///
/// In fact, you should never inspect an enumerator.  You can create it or
/// forward it; [`Value::try_iter`] goes through an object.
pub enum Enumerator {
    /// Marks non enumerable objects.
    ///
    /// Such objects cannot be iterated over, the length is unknown which
    /// means they are not considered empty by the engine.  This is a good
    /// choice for plain objects.
    ///
    /// | Iterable | Length  |
    /// |----------|---------|
    /// | no       | unknown |
    NonEnumerable,

    /// The empty enumerator.  It yields no elements.
    ///
    /// | Iterable | Length      |
    /// |----------|-------------|
    /// | yes      | known (`0`) |
    Empty,

    /// A dynamic iterator over values.
    ///
    /// The length is known if the [`Iterator::size_hint`] has matching lower
    /// and upper bounds.  The logic used by the engine is the following:
    ///
    /// Because the engine prefers repeatable iteration, it will keep creating
    /// new enumerators every time the iteration should restart.  Sometimes
    /// that might not always be possible (eg: you stream data in) in which
    /// case
    ///
    /// | Iterable | Length          |
    /// |----------|-----------------|
    /// | yes      | sometimes known |
    Iter(Box<dyn Iterator<Item = Value> + Send + Sync>),

    /// Indicates sequential iteration.
    ///
    /// This instructs the engine to iterate over an object by enumerating it
    /// from `0` to `n` by calling [`Object::get_value`].  This is essentially the
    /// way sequences are supposed to be enumerated.
    ///
    /// | Iterable | Length          |
    /// |----------|-----------------|
    /// | yes      | known           |
    Seq(usize),

    /// A vector of known values to iterate over.
    ///
    /// The iterator will yield each value in the vector one after another.
    ///
    /// | Iterable | Length          |
    /// |----------|-----------------|
    /// | yes      | known           |
    Values(Vec<Value>),
}

/// Defines the natural representation of this object.
///
/// An [`ObjectRepr`] is a reduced form of
/// [`ValueKind`](crate::value::ValueKind) which only contains value which can
/// be represented by objects.  For instance an object can never be a primitive
/// and as such those kinds are unavailable.
///
/// The representation influences how values are serialized, stringified or
/// what kind they report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObjectRepr {
    /// An object that has no reasonable representation.
    ///
    /// - **Default Render:** [`Debug`]
    /// - **Collection Behavior:** none
    /// - **Iteration Behavior:** none
    /// - **Serialize:** [`Debug`] / [`render`](Object::render) output as string
    Plain,

    /// Represents a map or object.
    ///
    /// - **Default Render:** `{key: value,...}` pairs
    /// - **Collection Behavior:** looks like a map, can be indexed by key, has a length
    /// - **Iteration Behavior:** iterates over keys
    /// - **Serialize:** Serializes as map
    Map,

    /// Represents a sequence (eg: array/list).
    ///
    /// - **Default Render:** `[value,...]`
    /// - **Collection Behavior:** looks like a list, can be indexed by index, has a length
    /// - **Iteration Behavior:** iterates over values
    /// - **Serialize:** Serializes as list
    Seq,

    /// Represents a non indexable, iterable object.
    ///
    /// - **Default Render:** `[value,...]` (if length is known), `"<iterator>"` otherwise.
    /// - **Collection Behavior:** looks like a list if length is known, cannot be indexed
    /// - **Iteration Behavior:** iterates over values
    /// - **Serialize:** Serializes as list
    Iterable,
}

/// [`Object`] as a trait a trait object can be made of, which [`DynObject`]
/// holds.
///
/// `Object`'s methods take `self: &Arc<Self>`, which a trait object cannot be
/// called through; `self: Arc<Self>` it can. So each method here takes the
/// `Arc` and lends it to the object's own: a clone of the `Arc` per call -- a
/// count going up and down -- and nothing unsafe.
trait Erased: Any + Send + Sync {
    fn repr(self: Arc<Self>) -> ObjectRepr;
    fn get_value(self: Arc<Self>, key: &Value) -> Option<Value>;
    fn get_value_by_str(self: Arc<Self>, key: &str) -> Option<Value>;
    fn enumerate(self: Arc<Self>) -> Enumerator;
    fn is_true(self: Arc<Self>) -> bool;
    fn enumerator_len(self: Arc<Self>) -> Option<usize>;
    fn call(self: Arc<Self>, state: &State<'_, '_>, args: &[Value]) -> Result<Value, Error>;
    fn is_callable(self: Arc<Self>) -> bool;
    fn call_method(
        self: Arc<Self>,
        state: &State<'_, '_>,
        method: &str,
        args: &[Value],
    ) -> Result<Value, Error>;
    fn render(self: Arc<Self>, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error>;
    fn debug(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error>;
}

impl<T: Object + 'static> Erased for T {
    fn repr(self: Arc<Self>) -> ObjectRepr {
        Object::repr(&self)
    }

    fn get_value(self: Arc<Self>, key: &Value) -> Option<Value> {
        Object::get_value(&self, key)
    }

    fn get_value_by_str(self: Arc<Self>, key: &str) -> Option<Value> {
        Object::get_value_by_str(&self, key)
    }

    fn enumerate(self: Arc<Self>) -> Enumerator {
        Object::enumerate(&self)
    }

    fn is_true(self: Arc<Self>) -> bool {
        Object::is_true(&self)
    }

    fn enumerator_len(self: Arc<Self>) -> Option<usize> {
        Object::enumerator_len(&self)
    }

    fn call(self: Arc<Self>, state: &State<'_, '_>, args: &[Value]) -> Result<Value, Error> {
        Object::call(&self, state, args)
    }

    fn is_callable(self: Arc<Self>) -> bool {
        Object::is_callable(&self)
    }

    fn call_method(
        self: Arc<Self>,
        state: &State<'_, '_>,
        method: &str,
        args: &[Value],
    ) -> Result<Value, Error> {
        Object::call_method(&self, state, method, args)
    }

    fn render(self: Arc<Self>, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        Object::render(&self, f)
    }

    fn debug(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        fmt::Debug::fmt(self, f)
    }
}

/// An [`Object`] of any type, as a value holds it.
#[derive(Clone)]
pub struct DynObject(Arc<dyn Erased>);

impl<T: Object + 'static> From<Arc<T>> for DynObject {
    fn from(object: Arc<T>) -> Self {
        DynObject(object)
    }
}

impl fmt::Debug for DynObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.debug(f)
    }
}

impl DynObject {
    /// The object, erased.
    pub(crate) fn new<T: Object + 'static>(object: Arc<T>) -> Self {
        DynObject(object)
    }

    /// How the object presents itself: a table, a list, something to go through,
    /// or a plain object.
    pub(crate) fn repr(&self) -> ObjectRepr {
        Arc::clone(&self.0).repr()
    }

    /// The object's value under `key`, as [`Object::get_value`] answers.
    pub(crate) fn get_value(&self, key: &Value) -> Option<Value> {
        Arc::clone(&self.0).get_value(key)
    }

    /// The object's value under the name `key`, without making the name a value
    /// first.
    pub(crate) fn get_value_by_str(&self, key: &str) -> Option<Value> {
        Arc::clone(&self.0).get_value_by_str(key)
    }

    /// What the object's keys or items are, as [`Object::enumerate`] answers.
    pub(crate) fn enumerate(&self) -> Enumerator {
        Arc::clone(&self.0).enumerate()
    }

    /// The object's truth, as `if` reads it.
    pub(crate) fn is_true(&self) -> bool {
        Arc::clone(&self.0).is_true()
    }

    /// How many items the object has, where it knows without going through them.
    pub(crate) fn enumerator_len(&self) -> Option<usize> {
        Arc::clone(&self.0).enumerator_len()
    }

    /// Calls the object with `args`, the keyword ones last.
    pub(crate) fn call(&self, state: &State<'_, '_>, args: &[Value]) -> Result<Value, Error> {
        Arc::clone(&self.0).call(state, args)
    }

    /// Whether the object can be called.
    pub(crate) fn is_callable(&self) -> bool {
        Arc::clone(&self.0).is_callable()
    }

    /// Calls the object's method `method` with `args`.
    pub(crate) fn call_method(
        &self,
        state: &State<'_, '_>,
        method: &str,
        args: &[Value],
    ) -> Result<Value, Error> {
        Arc::clone(&self.0).call_method(state, method, args)
    }

    /// Writes the object as a template prints it.
    pub(crate) fn render(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        Arc::clone(&self.0).render(f)
    }

    /// The object, if it is a `T`.
    pub(crate) fn downcast_ref<T: 'static>(&self) -> Option<&T> {
        let any: &dyn Any = &*self.0;
        any.downcast_ref()
    }

    /// The object's `Arc`, if it is a `T`.
    pub(crate) fn downcast<T: Object + 'static>(&self) -> Option<Arc<T>> {
        let any: Arc<dyn Any + Send + Sync> = self.0.clone();
        any.downcast().ok()
    }
}

impl DynObject {
    impl_object_helpers!(pub(crate) &Self);

    /// Checks if this dyn object is the same as another.
    pub(crate) fn is_same_object(&self, other: &DynObject) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Which object this is, however often it is held.
    pub(crate) fn identity(&self) -> usize {
        Arc::as_ptr(&self.0).cast::<()>().addr()
    }
}

impl Hash for DynObject {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        if let Some(iter) = self.try_iter_pairs() {
            for (key, value) in iter {
                key.hash(state);
                value.hash(state);
            }
        }
    }
}

impl fmt::Display for DynObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.render(f)
    }
}

// An iterator has nothing to show but that it is one.
impl fmt::Debug for Enumerator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Enumerator::NonEnumerable => f.write_str("NonEnumerable"),
            Enumerator::Empty => f.write_str("Empty"),
            Enumerator::Iter(_) => f.write_str("Iter(..)"),
            Enumerator::Seq(len) => f.debug_tuple("Seq").field(len).finish(),
            Enumerator::Values(values) => f.debug_tuple("Values").field(values).finish(),
        }
    }
}

impl Enumerator {
    fn query_len(&self) -> Option<usize> {
        Some(match self {
            Enumerator::Empty => 0,
            Enumerator::Values(v) => v.len(),
            Enumerator::Iter(i) => match i.size_hint() {
                (a, Some(b)) if a == b => a,
                _ => return None,
            },
            Enumerator::Seq(v) => *v,
            Enumerator::NonEnumerable => return None,
        })
    }
}

impl<T> Object for Vec<T>
where
    T: Into<Value> + Clone + Send + Sync + fmt::Debug + 'static,
{
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Seq
    }

    #[inline]
    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        self.get(some!(key.as_usize())).cloned().map(Into::into)
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        Enumerator::Seq(self.len())
    }
}

impl<T> From<Vec<T>> for Value
where
    T: Into<Value> + Clone + Send + Sync + fmt::Debug + 'static,
{
    fn from(val: Vec<T>) -> Self {
        Value::from_object(val)
    }
}

impl<V> Object for BTreeMap<Value, V>
where
    V: Into<Value> + Clone + Send + Sync + fmt::Debug + 'static,
{
    #[inline]
    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        self.get(key).cloned().map(Into::into)
    }

    #[inline]
    fn get_value_by_str(self: &Arc<Self>, key: &str) -> Option<Value> {
        // A small table is searched rather than a key made to look it up.
        if self.len() <= 12 {
            self.iter().find_map(|(k, v)| match &k.0 {
                ValueRepr::String(s, _) if &**s == key => Some(v.clone().into()),
                ValueRepr::SmallStr(s) if s.as_bytes() == key.as_bytes() => Some(v.clone().into()),
                _ => None,
            })
        } else {
            self.get(&Value::from(key)).cloned().map(Into::into)
        }
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        // Its keys copied out, a fuel each, however few are then asked for.
        if !fuel::steps(self.len()) {
            return Enumerator::Empty;
        }
        Enumerator::Values(self.keys().cloned().collect())
    }

    fn enumerator_len(self: &Arc<Self>) -> Option<usize> {
        Some(self.len())
    }
}

impl<V> From<BTreeMap<Value, V>> for Value
where
    V: Into<Value> + Send + Sync + Clone + fmt::Debug + 'static,
{
    fn from(val: BTreeMap<Value, V>) -> Self {
        Value::from_object(val)
    }
}

impl<T, const N: usize> Object for [T; N]
where
    T: Into<Value> + Clone + Send + Sync + fmt::Debug + 'static,
{
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Seq
    }

    #[inline]
    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        self.get(some!(key.as_usize()))
            .cloned()
            .map(std::convert::Into::into)
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        Enumerator::Seq(N)
    }
}

impl<T, const N: usize> From<[T; N]> for Value
where
    T: Into<Value> + Clone + Send + Sync + fmt::Debug + 'static,
{
    fn from(value: [T; N]) -> Self {
        Value::from_object(value)
    }
}

/// A mutex's guard, poisoned or not. What the engine keeps behind one is
/// whole between any two statements, so a panic elsewhere while it was held
/// leaves nothing half done to refuse.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::hash::{DefaultHasher, Hash, Hasher};
    use std::sync::Arc;

    use super::{DynObject, Object, ObjectRepr};
    use crate::value::Value;
    use crate::value::tests::hash_of;

    /// A plain object, which has nothing to go through.
    #[derive(Debug)]
    struct Plain;

    impl Object for Plain {
        fn repr(self: &Arc<Self>) -> ObjectRepr {
            ObjectRepr::Plain
        }
    }

    /// An erased object shows for debugging as the object it holds.
    ///
    /// Technique: partition. Oracle: specification.
    #[test]
    fn an_erased_object_shows_as_the_object_it_holds() {
        let list = DynObject::new(Arc::new(vec![1, 2]));
        assert_eq!(format!("{list:?}"), "[1, 2]");
        let plain = DynObject::new(Arc::new(Plain));
        assert_eq!(format!("{plain:?}"), "Plain");
    }

    /// An object hashes as its pairs, a list's index and item each, and a
    /// plain object, which has none, as nothing at all.
    ///
    /// Technique: partition. Oracle: specification.
    #[test]
    fn an_object_hashes_as_its_pairs_and_a_plain_one_as_nothing() {
        let mut pairs = DefaultHasher::new();
        Value::from(0).hash(&mut pairs);
        Value::from("x").hash(&mut pairs);
        assert_eq!(hash_of(&Value::from(vec!["x"])), pairs.finish());
        let plain = Value::from_object(Plain);
        assert_eq!(hash_of(&plain), DefaultHasher::new().finish());
    }
}
