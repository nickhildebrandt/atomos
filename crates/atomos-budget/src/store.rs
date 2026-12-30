// SPDX-License-Identifier: Apache-2.0

//! The one byte-bounded store of a document's reusable results.
//!
//! Every cache of the engine is an [`EntryKind`] of this store, none a map
//! of its own: an entry holds a [`Reservation`] of the document's budget for
//! its bytes, and the store is the [`Relief`] of that account and of every
//! ancestor, so when a decode or a page asks for more than one of them has
//! left, the least recently used entries are evicted until it fits (`MuPDF`'s
//! `fz_store` and its scavenger are the model).
//!
//! A value is stored as a [`Stored`]: the value and the reservation of its
//! bytes in one allocation, handed out as an [`Arc`]. The bytes are held
//! for as long as the value lives, by the store or by any user that still
//! holds it, and come back to the budget when the last of them lets go:
//! the value is their one owner, so no byte the budget has given back is
//! still in memory. An entry a user still holds is therefore not evicted
//! -- evicting it would give nothing back -- as `MuPDF`'s scavenger passes
//! over an item whose reference count is more than the store's; the store
//! relieves its budget with the least recently used entries that only it
//! holds.
//!
//! Keys come from documents (object numbers), so the map uses the standard
//! library's keyed `SipHash` and no collision a document can arrange slows
//! it; eviction follows a counter of uses, never the map's order, so the
//! same calls evict the same entries.

use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::ops::Deref;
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
    /// A page interpreted into its display list for one purpose: its key's
    /// object is the page's place in the document, its part the purpose
    /// (`atomos-pdf-interpret`).
    DisplayList,
    /// A Type 3 glyph's procedure interpreted into a display list: its
    /// key's object is the font's, its part the glyph's number.
    GlyphList,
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

/// A value and the reservation that holds its bytes, in one allocation:
/// the bytes stay held for as long as the value lives, whoever holds it.
///
/// # Examples
///
/// A value made as its bytes were reserved, its bytes given back with it:
///
/// ```
/// use atomos_budget::{Budget, Stored, Limits, Resource};
///
/// let budget = Budget::new(Limits { bytes: 100, work: 0 });
/// let held = Stored::new(vec![0_u8; 40], budget.reserve(40)?);
/// assert_eq!((held.len(), held.bytes()), (40, 40));
/// assert_eq!(budget.drawn(Resource::Bytes), 40);
/// drop(held);
/// assert_eq!(budget.drawn(Resource::Bytes), 0);
/// # Ok::<(), atomos_budget::Exhausted>(())
/// ```
#[derive(Debug)]
pub struct Stored<T> {
    value: T,
    reservation: Reservation,
}

impl<T> Stored<T> {
    /// `value`, its bytes held by `reservation`, which was made as the
    /// value was: what a decode reserved as it grew.
    pub fn new(value: T, reservation: Reservation) -> Self {
        Self { value, reservation }
    }

    /// The bytes held for the value.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.reservation.bytes()
    }
}

impl<T> Deref for Stored<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.value
    }
}

struct Entry {
    /// An `Arc<Stored<T>>`, the reservation inside it.
    value: Arc<dyn Any + Send + Sync>,
    bytes: u64,
    used: u64,
}

impl Entry {
    /// Whether a user holds the value beside the store. The count rises
    /// while the store's lock is held only from another user's hold -- a
    /// user gets a value through the store, under its lock, or from a
    /// holder -- so a value only the store holds stays so; a weak handle
    /// upgraded meanwhile would keep its bytes held all the same, and the
    /// eviction would give back less than it counts, so that the budget
    /// refuses rather than overdraws.
    fn is_held_elsewhere(&self) -> bool {
        Arc::strong_count(&self.value) > 1
    }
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

    /// Removes the least recently used entries that only the store
    /// holds, until they hold at least `bytes` or none is left; the
    /// entries removed. The two maps name the same entries.
    fn remove_least_recent(&mut self, bytes: u64) -> Vec<Entry> {
        let mut freed = 0_u64;
        let mut chosen = Vec::new();
        for key in self.by_use.values() {
            if freed >= bytes {
                break;
            }
            if let Some(entry) = self.by_key.get(key)
                && !entry.is_held_elsewhere()
            {
                freed = freed.saturating_add(entry.bytes);
                chosen.push(*key);
            }
        }
        chosen.iter().filter_map(|key| self.remove(key)).collect()
    }
}

/// A document's store, bounded by its budget.
///
/// # Examples
///
/// A reservation beside the store evicts its least recently used entry:
///
/// ```
/// use atomos_budget::{Budget, EntryKind, Key, Limits, Store};
///
/// let budget = Budget::new(Limits { bytes: 20, work: 0 });
/// let store = Store::new(&budget);
/// let first = Key { kind: EntryKind::Object, object: 1, part: 0 };
/// let second = Key { kind: EntryKind::Object, object: 2, part: 0 };
/// store.insert(first, String::from("one"), 10)?;
/// store.insert(second, String::from("two"), 10)?;
/// let one = store.get::<String>(&first).expect("stored");
/// assert_eq!(one.as_str(), "one");
///
/// // The second is the least recently used; the first is still held.
/// let decode = budget.reserve(10)?;
/// assert!(store.get::<String>(&second).is_none());
/// assert_eq!(store.len(), 1);
///
/// // Held by a user, the first is not evicted: it would give nothing back.
/// assert!(budget.reserve(10).is_err());
/// drop(one);
/// let beside = budget.reserve(10)?;
/// assert!(store.is_empty());
/// # drop((decode, beside));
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
    /// entry becomes the most recently used. While the value handed out
    /// is held, its bytes stay held and the store does not evict it.
    #[must_use]
    pub fn get<T: Any + Send + Sync>(&self, key: &Key) -> Option<Arc<Stored<T>>> {
        let mut entries = self.entries();
        let used = entries.next_use();
        let entry = entries.by_key.get_mut(key)?;
        let value = Arc::clone(&entry.value).downcast::<Stored<T>>().ok()?;
        let previous = std::mem::replace(&mut entry.used, used);
        entries.by_use.remove(&previous);
        entries.by_use.insert(used, *key);
        Some(value)
    }

    /// Stores `value` under `key`, holding `bytes` of the budget for it,
    /// and hands it out; an entry stored under `key` before is replaced.
    ///
    /// The entry replaced lets go of its value before the new one asks
    /// for its bytes, so that a replacement evicts no other entry to make
    /// room beside the entry it replaces (where no user still holds the
    /// replaced value, whose bytes then stay held with it).
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget has fewer than `bytes` left even
    /// after every entry only the store holds has been evicted; nothing is
    /// stored under `key` then.
    pub fn insert<T: Any + Send + Sync>(
        &self,
        key: Key,
        value: T,
        bytes: u64,
    ) -> Result<Arc<Stored<T>>, Exhausted> {
        let former = self.entries().remove(&key);
        // Dropped outside the lock: a value's own drop may reach the store.
        drop(former);
        // Reserved before the lock is taken: the budget may ask this store
        // to evict, which takes the lock itself.
        let reservation = self.budget.reserve(bytes)?;
        Ok(self.adopt(key, Stored::new(value, reservation)))
    }

    /// Stores `held` under `key`, its bytes held by the reservation made
    /// as the value was -- what a decode reserved as it grew -- so that
    /// they are never let go between the decode and the store, and hands
    /// it out. An entry stored under `key` before is replaced.
    pub fn adopt<T: Any + Send + Sync>(&self, key: Key, held: Stored<T>) -> Arc<Stored<T>> {
        let bytes = held.bytes();
        let value = Arc::new(held);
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
                    value: Arc::clone(&value) as Arc<dyn Any + Send + Sync>,
                    bytes,
                    used,
                },
            );
            replaced
        };
        drop(replaced);
        value
    }

    /// Drops the entry stored under `key`, if any; returns whether there
    /// was one. Its bytes come back once no user holds its value either.
    pub fn remove(&self, key: &Key) -> bool {
        let removed = self.entries().remove(key);
        removed.is_some()
    }

    /// Evicts the least recently used entries that no user holds until at
    /// least `bytes` have been given back or none is left; returns the
    /// bytes given back.
    pub fn evict(&self, bytes: u64) -> u64 {
        let evicted = self.entries().remove_least_recent(bytes);
        let freed = evicted
            .iter()
            .fold(0_u64, |freed, entry| freed.saturating_add(entry.bytes));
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

    /// The bytes held for the store's entries' values, those a user holds
    /// as well among them.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.entries()
            .by_key
            .values()
            .map(|entry| entry.bytes)
            .sum()
    }
}

impl Relief for Store {
    fn relieve(&self, bytes: u64) -> u64 {
        self.evict(bytes)
    }
}
