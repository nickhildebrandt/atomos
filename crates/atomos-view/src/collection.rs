// SPDX-License-Identifier: Apache-2.0

//! Collections (frameworks §3 B, uiverdictbc's `LazyStore`): an order of
//! item identities and the items, each read and written on its own.
//!
//! A collection is one signal holding its order -- the keys of its items, in
//! the order they are shown -- and its items, each a signal of its own,
//! made when it is first read: a computation that reads the order depends on
//! which items there are and in which order, one that reads an item depends
//! on that item alone. So a write to one item runs again only the
//! computations that read it, and a keyed list ([`crate::NodeElement::keyed`])
//! over the order reconciles its rows by their keys. An item that no
//! computation read costs no more than its value: its readers are recorded
//! when the first one reads it.
//!
//! This is the way a list's rows are read: the order in the list's view, each
//! item in its row's. A collection cloned into a view and compared whole is
//! not what a view is taught; its work grows with the collection, not with
//! the change.

use std::any::type_name;
use std::collections::BTreeMap;
use std::fmt;

use crate::element::Key;
use crate::error::Error;
use crate::signal::{Signal, Source};
use crate::write::Written;

/// One item: its number, given once in its collection, and its value.
struct Item<T> {
    number: u64,
    value: T,
}

/// What a collection's signal holds.
pub(crate) struct Store<T> {
    order: Vec<Key>,
    items: BTreeMap<Key, Item<T>>,
    /// The number the next item is given.
    next: u64,
}

impl<T> Store<T> {
    /// A store of `items`, in their order; refused where two share a key.
    fn of(items: impl IntoIterator<Item = (Key, T)>) -> Result<Self, Error> {
        let mut store = Self {
            order: Vec::new(),
            items: BTreeMap::new(),
            next: 0,
        };
        for (key, value) in items {
            store.insert(store.order.len(), key, value)?;
        }
        Ok(store)
    }

    /// Puts `value` under `key` at `at` of the order, or last where `at` is
    /// past its end; refused where an item has the key.
    fn insert(&mut self, at: usize, key: Key, value: T) -> Result<u64, Error> {
        if self.items.contains_key(&key) {
            return Err(Error::Present {
                key,
                value: type_name::<T>(),
            });
        }
        let number = self.next;
        self.next += 1;
        self.order.insert(at.min(self.order.len()), key.clone());
        self.items.insert(key, Item { number, value });
        Ok(number)
    }

    /// The keys in their order.
    pub(crate) fn order(&self) -> &[Key] {
        &self.order
    }

    /// The item of `key`, with its number.
    pub(crate) fn item(&self, key: &Key) -> Result<(u64, &T), Error> {
        self.items
            .get(key)
            .map(|item| (item.number, &item.value))
            .ok_or_else(|| Error::Absent {
                key: key.clone(),
                value: type_name::<T>(),
            })
    }
}

/// A handle to a collection of `T`, each item under its key: a signal of
/// the runtime's, or of the scope that keeps it, as every signal.
///
/// ```
/// use atomos_view::{Collection, Key, Runtime};
///
/// let mut runtime = Runtime::new(|signals| {
///     signals.collection([(Key::from(1_u64), "ada"), (Key::from(2_u64), "grace")])
/// });
/// let names: Collection<&str> = runtime.state().clone()?;
/// runtime.handle(|state| -> Result<(), atomos_view::Error> {
///     state.items(names)?.push(Key::from(3_u64), "hedy")?;
///     Ok(())
/// })??;
/// assert_eq!(runtime.order(names)?, [Key::from(1_u64), Key::from(2_u64), Key::from(3_u64)]);
/// # Ok::<(), atomos_view::Error>(())
/// ```
pub struct Collection<T> {
    store: Signal<Store<T>>,
}

impl<T> Collection<T> {
    /// The collection of the signal `store` holds.
    pub(crate) fn new(store: Signal<Store<T>>) -> Self {
        Self { store }
    }

    /// The signal holding the store.
    pub(crate) fn store(self) -> Signal<Store<T>> {
        self.store
    }

    /// What the runtime records a read or a write of the item of `number`
    /// as.
    pub(crate) fn item_source(self, number: u64) -> Source {
        self.store.item_source(number)
    }
}

impl<T> Clone for Collection<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Collection<T> {}

impl<T> PartialEq for Collection<T> {
    fn eq(&self, other: &Self) -> bool {
        self.store == other.store
    }
}

impl<T> Eq for Collection<T> {}

impl<T> fmt::Debug for Collection<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Collection<{}>({:?})",
            type_name::<T>(),
            self.store.source()
        )
    }
}

/// The store of `items`, as a signal holds it.
pub(crate) fn store<T>(items: impl IntoIterator<Item = (Key, T)>) -> Result<Store<T>, Error> {
    Store::of(items)
}

/// A collection being changed in a handler: each change marks what it
/// changed -- the order where an item comes, goes or moves, the item alone
/// where it is changed -- for the next flush.
pub struct Items<'a, T> {
    collection: Collection<T>,
    store: &'a mut Store<T>,
    written: &'a mut Written,
}

impl<'a, T: 'static> Items<'a, T> {
    /// The changes of `collection`, whose store is `store`, marked into
    /// `written`.
    pub(crate) fn new(
        collection: Collection<T>,
        store: &'a mut Store<T>,
        written: &'a mut Written,
    ) -> Self {
        Self {
            collection,
            store,
            written,
        }
    }

    /// Puts `value` under `key` at `at` of the order, or last where `at` is
    /// past its end.
    ///
    /// # Errors
    ///
    /// [`Error::Present`] where an item has `key`: a key names one item.
    ///
    /// ```
    /// use atomos_view::{Key, Runtime};
    ///
    /// let mut runtime = Runtime::new(|signals| signals.collection([(Key::from("b"), 2_u8)]));
    /// let numbers = runtime.state().clone()?;
    /// runtime.handle(|state| -> Result<(), atomos_view::Error> {
    ///     state.items(numbers)?.insert(0, Key::from("a"), 1)?;
    ///     Ok(())
    /// })??;
    /// assert_eq!(runtime.order(numbers)?, [Key::from("a"), Key::from("b")]);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn insert(&mut self, at: usize, key: Key, value: T) -> Result<(), Error> {
        self.store.insert(at, key, value)?;
        self.written.mark(self.collection.store().source());
        Ok(())
    }

    /// Puts `value` under `key` last.
    ///
    /// # Errors
    ///
    /// [`Error::Present`] where an item has `key`.
    ///
    /// ```
    /// use atomos_view::{Key, Runtime};
    ///
    /// let mut runtime = Runtime::new(|signals| signals.collection(Vec::<(Key, u8)>::new()));
    /// let numbers = runtime.state().clone()?;
    /// runtime.handle(|state| state.items(numbers)?.push(Key::from("a"), 1))??;
    /// assert_eq!(*runtime.item(numbers, &Key::from("a"))?, 1);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn push(&mut self, key: Key, value: T) -> Result<(), Error> {
        self.insert(usize::MAX, key, value)
    }

    /// Takes the item of `key` out, and gives its value; none where there
    /// is none. Its readers run again, and find it gone.
    ///
    /// ```
    /// use atomos_view::{Key, Runtime};
    ///
    /// let mut runtime = Runtime::new(|signals| signals.collection([(Key::from("a"), 1_u8)]));
    /// let numbers = runtime.state().clone()?;
    /// let taken = runtime.handle(|state| Ok::<_, atomos_view::Error>(state.items(numbers)?.remove(&Key::from("a"))))??;
    /// assert_eq!(taken, Some(1));
    /// assert!(runtime.order(numbers)?.is_empty());
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn remove(&mut self, key: &Key) -> Option<T> {
        let item = self.store.items.remove(key)?;
        self.store.order.retain(|kept| kept != key);
        self.written.mark(self.collection.store().source());
        self.written.mark(self.collection.item_source(item.number));
        Some(item.value)
    }

    /// The item of `key`, to be changed: it alone is marked changed.
    ///
    /// ```
    /// use atomos_view::{Key, Runtime};
    ///
    /// let mut runtime = Runtime::new(|signals| signals.collection([(Key::from("a"), 1_u8)]));
    /// let numbers = runtime.state().clone()?;
    /// runtime.handle(|state| -> Result<(), atomos_view::Error> {
    ///     if let Some(number) = state.items(numbers)?.get_mut(&Key::from("a")) {
    ///         *number += 1;
    ///     }
    ///     Ok(())
    /// })??;
    /// assert_eq!(*runtime.item(numbers, &Key::from("a"))?, 2);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn get_mut(&mut self, key: &Key) -> Option<&mut T> {
        let item = self.store.items.get_mut(key)?;
        self.written.mark(self.collection.item_source(item.number));
        Some(&mut item.value)
    }

    /// Moves the item of `key` to `at` of the order, or last where `at` is
    /// past its end; says whether there was such an item.
    ///
    /// ```
    /// use atomos_view::{Key, Runtime};
    ///
    /// let mut runtime = Runtime::new(|signals| {
    ///     signals.collection([(Key::from("a"), 1_u8), (Key::from("b"), 2)])
    /// });
    /// let numbers = runtime.state().clone()?;
    /// runtime.handle(|state| Ok::<_, atomos_view::Error>(state.items(numbers)?.move_to(&Key::from("b"), 0)))??;
    /// assert_eq!(runtime.order(numbers)?, [Key::from("b"), Key::from("a")]);
    /// # Ok::<(), atomos_view::Error>(())
    /// ```
    pub fn move_to(&mut self, key: &Key, at: usize) -> bool {
        let Some(from) = self.store.order.iter().position(|kept| kept == key) else {
            return false;
        };
        let moved = self.store.order.remove(from);
        self.store
            .order
            .insert(at.min(self.store.order.len()), moved);
        self.written.mark(self.collection.store().source());
        true
    }
}

impl<T> fmt::Debug for Items<'_, T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Items")
            .field("collection", &self.collection)
            .field("order", &self.store.order)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{Collection, Items, store};
    use crate::element::Key;
    use crate::error::Error;
    use crate::signal::{Signals, Source};
    use crate::write::Written;

    /// Verifies: R4.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn each_change_marks_the_order_or_the_item_it_changed_and_nothing_else() {
        let mut signals = Signals::new();
        let made = store([(Key::from(1_u64), 'a'), (Key::from(2_u64), 'b')]);
        let signal = signals.add(made.expect("each key is given once"));
        let collection = Collection::new(signal);
        let order = signal.source();
        let mut written = Written::default();
        let mut items = Items::new(
            collection,
            signals.get_mut(signal).expect("the store lives"),
            &mut written,
        );
        // A changed item marks its own number alone.
        *items.get_mut(&Key::from(2_u64)).expect("2 is there") = 'c';
        assert_eq!(items.get_mut(&Key::from(9_u64)), None);
        assert_eq!(
            items.insert(0, Key::from(1_u64), 'z'),
            Err(Error::Present {
                key: Key::from(1_u64),
                value: "char"
            })
        );
        assert!(format!("{items:?}").starts_with("Items { collection: Collection<char>("));
        assert!(items.move_to(&Key::from(2_u64), 0));
        assert!(!items.move_to(&Key::from(9_u64), 0));
        assert_eq!(items.remove(&Key::from(1_u64)), Some('a'));
        assert_eq!(items.remove(&Key::from(1_u64)), None);
        items.push(Key::from(3_u64), 'd').unwrap_or_default();
        assert_eq!(
            written.sources(),
            [collection.item_source(1), order, collection.item_source(0)]
        );
        let held = signals.get(signal).expect("the store lives");
        assert_eq!(held.order(), [Key::from(2_u64), Key::from(3_u64)]);
        assert_eq!(
            held.item(&Key::from(3_u64))
                .map(|(number, value)| (number, *value)),
            Ok((2, 'd'))
        );
        assert!(matches!(
            held.item(&Key::from(1_u64)),
            Err(Error::Absent { .. })
        ));
        assert!(matches!(
            collection.item_source(2),
            Source::Item { item: 2, .. }
        ));
        assert_eq!(collection, collection.clone());
        assert!(format!("{collection:?}").starts_with("Collection<char>(Signal {"));
    }

    /// Verifies: R4.3. Technique: partition. Oracle: specification.
    #[test]
    fn a_collection_of_two_items_under_one_key_is_refused() {
        assert!(matches!(
            store([(Key::from("a"), 1_u8), (Key::from("a"), 2)]),
            Err(Error::Present { .. })
        ));
    }
}
