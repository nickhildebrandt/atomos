// SPDX-License-Identifier: Apache-2.0

//! A table looked up by its keys, [`Lookup`], and a set asked for its
//! members, [`Members`]: the standard library's hash table under its keyed
//! `SipHash`, which nothing walks in the table's own order (roadmap M0.784).
//!
//! - **Keyed as the standard library keys it.** Each table draws its keys
//!   from the process's randomness, as `std::collections::HashMap` does, so
//!   that keys a peer or a file chooses -- a QUIC peer's stream identifiers
//!   ([decision 0382](../../../docs/decisions/0382-quinn-proto-adopted-as-atomos-quic.md)),
//!   a PDF's object numbers
//!   ([measurement 0217](../../../docs/measurements/0217-the-pdf-syntax-s-open-its-hash-and-the-one-inflater.md))
//!   -- cannot be chosen to collide and turn a lookup into a walk of a list.
//! - **Walked in the order of its keys alone.** The same keys hash elsewhere
//!   in every process, so a walk in the table's order differs from run to
//!   run, and so would every output made from it: a list, a frame on the
//!   wire, a file, an error. The only walks here are [`Lookup::sorted`] and
//!   [`Lookup::sorted_mut`], in the order of the keys (`K: Ord`), and
//!   reductions whose answer no order changes -- [`Lookup::count`],
//!   [`Lookup::any`], [`Lookup::all`], [`Lookup::sum`] -- and changes of
//!   each entry alone -- [`Lookup::change_each`], [`Lookup::retain`] --,
//!   each taking a closure that cannot change what it captures (`Fn`). Such
//!   a closure makes no effect beyond its answer or its own entry: one made
//!   through a shared reference all the same -- a cell, a lock, a channel's
//!   sender, an atomic, a write to a file or the journal -- happens in the
//!   table's order, and review holds it as it holds a cell.
//! - **The one place.** `std::collections::HashMap` and `HashSet` are
//!   refused everywhere else by the owner table (`ci/owners.tsv`,
//!   CONTRIBUTING.md §7a rule 17), by their resolved path, a renamed import
//!   included, and every Clippy run refuses them (the workspace's
//!   `disallowed_types = "deny"`). A table that is walked anyway, or whose
//!   keys are few, is a `BTreeMap` or a `BTreeSet`.
//!
//! A table looked up, then read in the order of its keys:
//!
//! ```
//! use atomos_lookup::Lookup;
//!
//! let mut windows: Lookup<u32, u32> = Lookup::new();
//! windows.insert(5, 65_535);
//! windows.insert(1, 100);
//! *windows.entry(5).or_default() += 1;
//! assert_eq!(windows.get(&5), Some(&65_536));
//! assert_eq!(windows.sorted(), [(&1, &100), (&5, &65_536)]);
//! assert_eq!(windows.sum(|_, window| u64::from(*window)), 65_636);
//! ```
//!
//! ## Why it is a crate of its own
//!
//! A protocol's state machine, the PDF engine, the compositor and the
//! desktop's models all look up by keys others choose, and §5 leaves no
//! crate all of them may reach; §5d rule 28 puts such a helper in a leaf
//! named for what it holds.

#![forbid(unsafe_code)]

use std::borrow::Borrow;
use std::fmt;
use std::hash::Hash;

pub use std::collections::hash_map::Entry;

/// The standard library's tables, named here alone: every other file of
/// the workspace is refused them by the owner table.
#[expect(
    clippy::disallowed_types,
    reason = "the one place std's hashed collections are named: every other walk of one would be in its hash's order (ci/owners.tsv, roadmap M0.784)"
)]
mod table {
    /// The map under std's keyed hasher, `RandomState`.
    pub(crate) type Map<K, V> = std::collections::HashMap<K, V>;
    /// The set under std's keyed hasher, `RandomState`.
    pub(crate) type Set<K> = std::collections::HashSet<K>;
}

/// The control bytes the standard library's table reads at once, a
/// group, and keeps beyond its places: SSE2's 16 (hashbrown's
/// `Group::WIDTH`).
const CONTROL_GROUP: usize = 16;

/// A table looked up by its keys: each key once, with its value.
///
/// Nothing walks it in the table's own order: [`Lookup::sorted`] gives its
/// entries in the order of their keys, and the reductions give what no
/// order changes.
#[derive(Clone)]
pub struct Lookup<K, V> {
    table: table::Map<K, V>,
}

impl<K, V> Lookup<K, V> {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            table: table::Map::new(),
        }
    }

    /// An empty table with room for `entries` before it grows.
    #[must_use]
    pub fn with_capacity(entries: usize) -> Self {
        Self {
            table: table::Map::with_capacity(entries),
        }
    }

    /// How many keys the table holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.table.len()
    }

    /// Whether the table holds no key.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    /// How many keys the table has room for before it grows.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.table.capacity()
    }

    /// The bytes the table's own storage takes, as the standard library's
    /// table lays it out (hashbrown's): its places, a power of two, a key
    /// and its value in each and a control byte for each, and one group of
    /// control bytes more. What a key or a value holds elsewhere is its
    /// own. The places are those the room the table reports needs, rounded
    /// up to the power of two: a key taken out may leave a mark that the
    /// room no longer counts until the table is rebuilt, and more such
    /// marks than an eighth of the places would make this short of them.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        let room = self.table.capacity();
        if room == 0 {
            return 0;
        }
        // A table of four or eight places has room for three or seven; a
        // larger one for seven in eight of its places.
        let places = if room < 8 {
            room + 1
        } else {
            room.div_ceil(7).saturating_mul(8)
        };
        let places = places.checked_next_power_of_two().unwrap_or(usize::MAX);
        places
            .saturating_mul(size_of::<(K, V)>() + 1)
            .saturating_add(CONTROL_GROUP)
    }

    /// Every entry removed, the room kept.
    pub fn clear(&mut self) {
        self.table.clear();
    }

    /// How many entries `holds` is true of.
    #[must_use]
    pub fn count(&self, holds: impl Fn(&K, &V) -> bool) -> usize {
        self.table
            .iter()
            .filter(|(key, value)| holds(key, value))
            .count()
    }

    /// Whether `holds` is true of some entry.
    #[must_use]
    pub fn any(&self, holds: impl Fn(&K, &V) -> bool) -> bool {
        self.table.iter().any(|(key, value)| holds(key, value))
    }

    /// Whether `holds` is true of every entry; true of an empty table.
    #[must_use]
    pub fn all(&self, holds: impl Fn(&K, &V) -> bool) -> bool {
        self.table.iter().all(|(key, value)| holds(key, value))
    }

    /// The sum of what `of` makes of each entry, 0 for an empty table, and
    /// `u64::MAX` where it would pass it: a sum of what only grows, which
    /// stops at its bound in any order.
    #[must_use]
    pub fn sum(&self, of: impl Fn(&K, &V) -> u64) -> u64 {
        self.table
            .iter()
            .map(|(key, value)| of(key, value))
            .fold(0, u64::saturating_add)
    }

    /// Each value changed by `change`, which is handed its key.
    pub fn change_each(&mut self, change: impl Fn(&K, &mut V)) {
        for (key, value) in &mut self.table {
            change(key, value);
        }
    }

    /// Every entry `keep` is false of removed; it may change the values it
    /// keeps.
    pub fn retain(&mut self, keep: impl Fn(&K, &mut V) -> bool) {
        self.table.retain(|key, value| keep(key, value));
    }
}

impl<K: Eq + Hash, V> Lookup<K, V> {
    /// The value of `key`.
    #[must_use]
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.table.get(key)
    }

    /// The value of `key`, to change.
    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.table.get_mut(key)
    }

    /// Whether the table holds `key`.
    #[must_use]
    pub fn contains<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.table.contains_key(key)
    }

    /// `value` put under `key`: the value it replaces, if `key` had one.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.table.insert(key, value)
    }

    /// `key` taken out: its value, if the table held it.
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.table.remove(key)
    }

    /// The place of `key`, held or not, to read, fill or empty.
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        self.table.entry(key)
    }

    /// Room made for at least `more` keys beyond those held.
    pub fn reserve(&mut self, more: usize) {
        self.table.reserve(more);
    }

    /// Room given back down to what `entries` keys, or the keys held if
    /// more, need.
    pub fn shrink_to(&mut self, entries: usize) {
        self.table.shrink_to(entries);
    }
}

impl<K: Ord, V> Lookup<K, V> {
    /// Every entry, in the order of its key.
    #[must_use]
    pub fn sorted(&self) -> Vec<(&K, &V)> {
        let mut entries: Vec<(&K, &V)> = self.table.iter().collect();
        entries.sort_unstable_by_key(|&(key, _)| key);
        entries
    }

    /// Every entry, in the order of its key, each value to change.
    #[must_use]
    pub fn sorted_mut(&mut self) -> Vec<(&K, &mut V)> {
        let mut entries: Vec<(&K, &mut V)> = self.table.iter_mut().collect();
        entries.sort_unstable_by_key(|&(key, _)| key);
        entries
    }
}

/// The same keys, each with an equal value.
impl<K: Eq + Hash, V: PartialEq> PartialEq for Lookup<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.table == other.table
    }
}

impl<K: Eq + Hash, V: Eq> Eq for Lookup<K, V> {}

impl<K, V> Default for Lookup<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

/// The entries in the order of their keys, as `BTreeMap` writes itself.
impl<K: Ord + fmt::Debug, V: fmt::Debug> fmt::Debug for Lookup<K, V> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_map().entries(self.sorted()).finish()
    }
}

/// The entries in the order they come, a later one's value replacing an
/// earlier one's of the same key.
impl<K: Eq + Hash, V> FromIterator<(K, V)> for Lookup<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(entries: I) -> Self {
        Self {
            table: entries.into_iter().collect(),
        }
    }
}

/// The entries in the order they come, a later one's value replacing an
/// earlier one's of the same key.
impl<K: Eq + Hash, V> Extend<(K, V)> for Lookup<K, V> {
    fn extend<I: IntoIterator<Item = (K, V)>>(&mut self, entries: I) {
        self.table.extend(entries);
    }
}

/// A set asked for its members: each once.
///
/// Nothing walks it but its `Debug`, which writes its members in their
/// order.
#[derive(Clone)]
pub struct Members<K> {
    table: table::Set<K>,
}

impl<K> Members<K> {
    /// An empty set.
    #[must_use]
    pub fn new() -> Self {
        Self {
            table: table::Set::new(),
        }
    }

    /// How many members the set holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.table.len()
    }

    /// Whether the set holds no member.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    /// How many members the set has room for before it grows: none for a
    /// set made empty, which allocates nothing until its first member.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.table.capacity()
    }

    /// Every member removed, the room kept.
    pub fn clear(&mut self) {
        self.table.clear();
    }
}

impl<K: Eq + Hash> Members<K> {
    /// Whether the set holds `member`.
    #[must_use]
    pub fn contains<Q>(&self, member: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.table.contains(member)
    }

    /// `member` put in: whether the set lacked it.
    pub fn insert(&mut self, member: K) -> bool {
        self.table.insert(member)
    }

    /// `member` taken out: whether the set held it.
    pub fn remove<Q>(&mut self, member: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.table.remove(member)
    }
}

impl<K: Ord> Members<K> {
    /// Every member, in order: what `Debug` writes.
    fn sorted(&self) -> Vec<&K> {
        let mut members: Vec<&K> = self.table.iter().collect();
        members.sort_unstable();
        members
    }
}

/// The same members.
impl<K: Eq + Hash> PartialEq for Members<K> {
    fn eq(&self, other: &Self) -> bool {
        self.table == other.table
    }
}

impl<K: Eq + Hash> Eq for Members<K> {}

impl<K> Default for Members<K> {
    fn default() -> Self {
        Self::new()
    }
}

/// The members in order, as `BTreeSet` writes itself.
impl<K: Ord + fmt::Debug> fmt::Debug for Members<K> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_set().entries(self.sorted()).finish()
    }
}

/// The members in the order they come, each kept once.
impl<K: Eq + Hash> FromIterator<K> for Members<K> {
    fn from_iter<I: IntoIterator<Item = K>>(members: I) -> Self {
        Self {
            table: members.into_iter().collect(),
        }
    }
}

/// The members in the order they come, each kept once.
impl<K: Eq + Hash> Extend<K> for Members<K> {
    fn extend<I: IntoIterator<Item = K>>(&mut self, members: I) {
        self.table.extend(members);
    }
}

#[cfg(test)]
mod tests;
