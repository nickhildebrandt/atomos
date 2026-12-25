// SPDX-License-Identifier: Apache-2.0

//! The one byte-bounded store of a document's reusable results.
//!
//! Every cache of the engine is an [`EntryKind`] of this store, none a map
//! of its own: an entry holds a [`Reservation`] of the document's budget for
//! its bytes, and the store is the [`Relief`] of that account and of every
//! ancestor, so when a decode or a page asks for more than one of them has
//! left, the least recently used entries are evicted until it fits (`MuPDF`'s
//! `fz_store` and its scavenger are the model). A value handed out is an
//! [`Arc`]: evicting an entry drops the store's hold and its reservation,
//! so the bytes come back to the budget at eviction, while a user that
//! still holds the value keeps its memory until it lets go. The store
//! accounts for what it holds, which is what it can promise; a user holds
//! a value for the work at hand, not beyond it.
//!
//! Keys come from documents (object numbers), so the map uses the standard
//! library's keyed `SipHash` and no collision a document can arrange slows
//! it; eviction follows a counter of uses, never the map's order, so the
//! same calls evict the same entries.

use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use crate::budget::{Budget, Exhausted, Relief, Reservation};

/// What an entry holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntryKind {
    /// A parsed object, or an object stream: its decoded bytes and its
    /// members' index.
    Object,
    /// A stream's decoded bytes.
    DecodedStream,
    /// A font program, read.
    Font,
    /// A face of the machine's fonts a substitute is drawn from, its file
    /// read: no object of the document, so its key's object is the face's
    /// place among the machine's faces.
    SystemFace,
    /// A decoded image.
    Image,
    /// A colour transform between two spaces.
    ColourTransform,
    /// A glyph's coverage at a size.
    GlyphCoverage,
}

/// An entry's name: its kind, the object it comes from and which part of
/// it (a page's tile, a size of a glyph).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    /// What the entry holds.
    pub kind: EntryKind,
    /// The object it comes from.
    pub object: u64,
    /// Which part of that object's results.
    pub part: u64,
}

struct Entry {
    value: Arc<dyn Any + Send + Sync>,
    reservation: Reservation,
    used: u64,
}

#[derive(Default)]
struct Entries {
    by_key: HashMap<Key, Entry>,
    by_use: BTreeMap<u64, Key>,
    uses: u64,
}

impl Entries {
    fn next_use(&mut self) -> u64 {
        self.uses += 1;
        self.uses
    }

    fn remove(&mut self, key: &Key) -> Option<Entry> {
        let entry = self.by_key.remove(key)?;
        self.by_use.remove(&entry.used);
        Some(entry)
    }

    /// Removes the least recently used entry, if there is one. The two
    /// maps name the same entries, so the key of the first use names an
    /// entry.
    fn remove_least_recent(&mut self) -> Option<Entry> {
        let (_, key) = self.by_use.pop_first()?;
        self.by_key.remove(&key)
    }
}

/// A document's store, bounded by its budget.
///
/// # Examples
///
/// A reservation beside the store evicts its least recently used entry:
///
/// ```
/// use std::sync::Arc;
///
/// use atomos_budget::{Budget, EntryKind, Key, Limits, Store};
///
/// let budget = Budget::new(Limits { bytes: 20, work: 0 });
/// let store = Store::new(&budget);
/// let first = Key { kind: EntryKind::Object, object: 1, part: 0 };
/// let second = Key { kind: EntryKind::Object, object: 2, part: 0 };
/// store.insert(first, Arc::new(String::from("one")), 10)?;
/// store.insert(second, Arc::new(String::from("two")), 10)?;
/// assert_eq!(store.get::<String>(&first).as_deref().map(String::as_str), Some("one"));
///
/// let decode = budget.reserve(10)?;
/// assert_eq!(store.get::<String>(&second), None);
/// assert_eq!(store.len(), 1);
/// # drop(decode);
/// # Ok::<(), atomos_budget::Exhausted>(())
/// ```
pub struct Store {
    budget: Budget,
    entries: Mutex<Entries>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("budget", &self.budget)
            .field("entries", &self.len())
            .finish()
    }
}

impl Store {
    /// A store whose entries hold reservations of `budget`, and which
    /// gives them back when that account runs short.
    #[must_use]
    pub fn new(budget: &Budget) -> Arc<Self> {
        let store = Arc::new(Self {
            budget: budget.clone(),
            entries: Mutex::new(Entries::default()),
        });
        let relief: Weak<dyn Relief> = Arc::downgrade(&store) as Weak<dyn Relief>;
        budget.set_relief(relief);
        store
    }

    fn entries(&self) -> std::sync::MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The value stored under `key`, if it is there and of type `T`; the
    /// entry becomes the most recently used.
    #[must_use]
    pub fn get<T: Any + Send + Sync>(&self, key: &Key) -> Option<Arc<T>> {
        let mut entries = self.entries();
        let used = entries.next_use();
        let entry = entries.by_key.get_mut(key)?;
        let value = Arc::clone(&entry.value).downcast::<T>().ok()?;
        let previous = std::mem::replace(&mut entry.used, used);
        entries.by_use.remove(&previous);
        entries.by_use.insert(used, *key);
        Some(value)
    }

    /// Stores `value` under `key`, holding `bytes` of the budget for it;
    /// an entry stored under `key` before is replaced.
    ///
    /// The entry replaced gives its bytes back before the new one asks for
    /// its own, so that a replacement evicts no other entry to make room
    /// beside the entry it replaces.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget has fewer than `bytes` left even
    /// after every other entry has been evicted; nothing is stored under
    /// `key` then.
    pub fn insert<T: Any + Send + Sync>(
        &self,
        key: Key,
        value: Arc<T>,
        bytes: u64,
    ) -> Result<(), Exhausted> {
        let former = self.entries().remove(&key);
        // Dropped outside the lock: a value's own drop may reach the store.
        drop(former);
        // Reserved before the lock is taken: the budget may ask this store
        // to evict, which takes the lock itself.
        let reservation = self.budget.reserve(bytes)?;
        self.adopt(key, value, reservation);
        Ok(())
    }

    /// Stores `value` under `key`, its bytes held by `reservation`, which
    /// was made as the value was: what a decode reserved as it grew
    /// becomes the entry's, so its bytes are never let go between the
    /// decode and the store. An entry stored under `key` before is
    /// replaced.
    pub fn adopt<T: Any + Send + Sync>(&self, key: Key, value: Arc<T>, reservation: Reservation) {
        // Another thread may have stored under `key` meanwhile: replaced
        // here, and dropped outside the lock as well.
        let replaced = {
            let mut entries = self.entries();
            let replaced = entries.remove(&key);
            let used = entries.next_use();
            entries.by_use.insert(used, key);
            entries.by_key.insert(
                key,
                Entry {
                    value,
                    reservation,
                    used,
                },
            );
            replaced
        };
        drop(replaced);
    }

    /// Drops the entry stored under `key`, if any; returns whether there
    /// was one.
    pub fn remove(&self, key: &Key) -> bool {
        let removed = self.entries().remove(key);
        removed.is_some()
    }

    /// Evicts the least recently used entries until at least `bytes` have
    /// been given back or the store is empty; returns the bytes given back.
    pub fn evict(&self, bytes: u64) -> u64 {
        let mut evicted = Vec::new();
        let mut freed = 0_u64;
        {
            let mut entries = self.entries();
            while freed < bytes {
                let Some(entry) = entries.remove_least_recent() else {
                    break;
                };
                freed = freed.saturating_add(entry.reservation.bytes());
                evicted.push(entry);
            }
        }
        // Dropped outside the lock: a value's own drop may reach the store.
        drop(evicted);
        freed
    }

    /// How many entries the store holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries().by_key.len()
    }

    /// Whether the store holds no entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The bytes the store's entries hold.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.entries()
            .by_key
            .values()
            .map(|entry| entry.reservation.bytes())
            .sum()
    }
}

impl Relief for Store {
    fn relieve(&self, bytes: u64) -> u64 {
        self.evict(bytes)
    }
}
