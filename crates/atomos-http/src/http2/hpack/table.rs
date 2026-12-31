// SPDX-License-Identifier: Apache-2.0

//! Follows `h2`: `src/hpack/header.rs`, `src/hpack/table.rs`; names and values
//! as bytes hashed by FNV-1a written here, a field's sensitivity judged by its
//! name, and a sensitive field never matched against the dynamic table at all
//! are atomos's own.
//!
//! What is h2's: the encoder's table -- its entries, the index of their names
//! by Robin Hood hashing, eviction, a name's entries linked newest first -- the
//! static table's lookup and which fields are never indexed by value.
//!
//! The encoder's dynamic table (RFC 7541 section 2.3.2), as the peer's
//! decoder keeps it, and the choice of each field's representation: an
//! index where the static or the dynamic table holds the whole field, the
//! name's index where it holds the name, a new entry where the field is
//! worth keeping, a literal where it is not.
//!
//! The entries are a queue, the newest in front, as the dynamic table's
//! indices count them. Their names are found through an open-addressing
//! index of Robin Hood hashing -- the position of a name's oldest entry,
//! its newer ones linked from it, each to the next -- which needs no
//! allocation per lookup. An entry's position is kept relative to the
//! number of entries ever inserted, so that an insertion moves no other.

use std::collections::VecDeque;
use std::mem;

use super::{DYNAMIC, size};

/// The bits of a name's hash the index keeps: no table holds more entries
/// than the largest size allows of the smallest entry.
const HASH_MASK: u64 = (1 << 16) - 1;

/// The fewest positions the index takes, once it takes any.
const FIRST_CAPACITY: usize = 8;

/// The encoder's table.
#[derive(Debug)]
pub(super) struct Table {
    /// One less than the index's length, a power of two.
    mask: usize,
    /// The index: each entry's position, where its name hashes or past it.
    indices: Vec<Option<Pos>>,
    /// The entries, the newest in front.
    slots: VecDeque<Slot>,
    /// The entries ever inserted, wrapping: a position is relative to it.
    inserted: usize,
    /// The entries' sizes (RFC 7541 section 4.1).
    size: usize,
    /// The most the entries may take.
    max_size: usize,
}

/// How a field is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Index {
    /// A table holds the whole field: its index.
    Indexed(usize),
    /// A table holds the name, and the field is not to be inserted: the
    /// name's index, and whether the field is never to be indexed.
    Name(usize, bool),
    /// The field was inserted, with no name any table held.
    Inserted,
    /// The field was inserted, its name at the index.
    InsertedValue(usize),
    /// No table holds the name, and the field is not to be inserted:
    /// whether the field is never to be indexed.
    NotIndexed(bool),
}

/// An entry of the table.
#[derive(Debug)]
struct Slot {
    /// Its name's hash.
    hash: usize,
    /// Its name and its value, one after the other.
    field: Vec<u8>,
    /// Where its name ends in `field`.
    name: usize,
    /// The position of the next newer entry of its name, once one is
    /// inserted.
    next: Option<usize>,
}

/// An entry's place in the index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Pos {
    /// The entry's position, relative to the entries inserted.
    index: usize,
    /// Its name's hash.
    hash: usize,
}

impl Slot {
    /// The entry's name.
    fn name(&self) -> &[u8] {
        &self.field[..self.name]
    }

    /// The entry's value.
    fn value(&self) -> &[u8] {
        &self.field[self.name..]
    }

    /// The entry's size (RFC 7541 section 4.1).
    fn size(&self) -> usize {
        32 + self.field.len()
    }
}

impl Index {
    /// How a field is written that is not inserted, by what the static
    /// table holds of it.
    fn of(statik: Option<(usize, bool)>, sensitive: bool) -> Self {
        match statik {
            None => Self::NotIndexed(sensitive),
            Some((index, true)) => Self::Indexed(index),
            Some((index, false)) => Self::Name(index, sensitive),
        }
    }
}

impl Table {
    /// An empty table of at most `max_size` bytes, its index not yet
    /// allocated.
    pub(super) fn new(max_size: usize) -> Self {
        Self {
            mask: 0,
            indices: Vec::new(),
            slots: VecDeque::new(),
            inserted: 0,
            size: 0,
            max_size,
        }
    }

    /// The most the entries may take.
    pub(super) fn max_size(&self) -> usize {
        self.max_size
    }

    /// The bytes the entries take (RFC 7541 section 4.1).
    pub(super) fn size(&self) -> usize {
        self.size
    }

    /// The bytes its index and its list of entries hold allocated, used or
    /// not: neither gives its room back once entries are evicted.
    pub(super) fn storage(&self) -> usize {
        self.indices.capacity() * size_of::<Option<Pos>>()
            + self.slots.capacity() * size_of::<Slot>()
    }

    /// The entries the index holds before it grows: three in four of its
    /// positions.
    fn capacity(&self) -> usize {
        self.indices.len() - self.indices.len() / 4
    }

    /// How the field of `name` and `value` is written, inserting it where
    /// it is worth keeping. A `sensitive` field is never inserted, and
    /// never matched against the dynamic table: whether its value is there
    /// depends on fields before it, perhaps an attacker's, and a short
    /// index against a literal would tell (RFC 7541 section 7.1). Static
    /// entries hold no secrets, so a whole static match stays an index.
    pub(super) fn index(&mut self, name: &[u8], value: &[u8], sensitive: bool) -> Index {
        let statik = static_index(name, value);
        if sensitive || never_value_indexed(name) {
            return Index::of(statik, sensitive);
        }
        if let Some((index, true)) = statik {
            return Index::Indexed(index);
        }
        // A field of more than three quarters of the table would evict
        // nearly all of it.
        if size(name, value) * 4 > self.max_size * 3 {
            return Index::of(statik, false);
        }
        self.index_dynamic(name, value, statik)
    }

    /// The field looked up by its name in the dynamic table, and inserted.
    fn index_dynamic(&mut self, name: &[u8], value: &[u8], statik: Option<(usize, bool)>) -> Index {
        self.reserve_one();
        let hash = hash_name(name);
        let mut probe = hash & self.mask;
        let mut dist = 0;
        loop {
            let Some(pos) = self.indices[probe] else {
                return self.index_vacant(name, value, hash, dist, probe, statik);
            };
            let their_dist = probe_distance(self.mask, pos.hash, probe);
            if their_dist < dist {
                return self.index_vacant(name, value, hash, dist, probe, statik);
            }
            let slot = &self.slots[pos.index.wrapping_add(self.inserted)];
            if pos.hash == hash && slot.name() == name {
                return self.index_occupied(name, value, hash, pos.index, statik);
            }
            dist += 1;
            probe = (probe + 1) & self.mask;
        }
    }

    /// The field whose name the entry at `index` holds: an index where an
    /// entry of the name holds the value too, else inserted, linked behind
    /// the newest entry of the name.
    fn index_occupied(
        &mut self,
        name: &[u8],
        value: &[u8],
        hash: usize,
        mut index: usize,
        statik: Option<(usize, bool)>,
    ) -> Index {
        loop {
            let real = index.wrapping_add(self.inserted);
            let slot = &self.slots[real];
            if slot.value() == value {
                return Index::Indexed(real + DYNAMIC);
            }
            if let Some(next) = slot.next {
                index = next;
                continue;
            }
            self.update_size(size(name, value), Some(index));
            self.insert(name, value, hash);
            // The entry linked from may have been evicted to make room.
            let moved = index.wrapping_add(self.inserted);
            if moved < self.slots.len() {
                self.slots[moved].next = Some(0_usize.wrapping_sub(self.inserted));
            }
            // The name's index as the decoder reads it, before the insertion:
            // the static table's where it holds the name.
            return Index::InsertedValue(statik.map_or(real + DYNAMIC, |(index, _)| index));
        }
    }

    /// The field whose name no entry holds, inserted at `probe` of the
    /// index -- or nearer its hash's position, where evictions emptied
    /// positions before it -- the entries there shifted on.
    fn index_vacant(
        &mut self,
        name: &[u8],
        value: &[u8],
        hash: usize,
        mut dist: usize,
        mut probe: usize,
        statik: Option<(usize, bool)>,
    ) -> Index {
        if self.update_size(size(name, value), None) {
            while dist != 0 {
                let back = probe.wrapping_sub(1) & self.mask;
                if let Some(pos) = self.indices[back]
                    && probe_distance(self.mask, pos.hash, back) >= dist - 1
                {
                    break;
                }
                probe = back;
                dist -= 1;
            }
        }
        self.insert(name, value, hash);
        let mut displaced = self.indices[probe].replace(Pos {
            index: 0_usize.wrapping_sub(self.inserted),
            hash,
        });
        let mut probe = (probe + 1) & self.mask;
        while let Some(pos) = displaced {
            displaced = self.indices[probe].replace(pos);
            probe = (probe + 1) & self.mask;
        }
        statik.map_or(Index::Inserted, |(index, _)| Index::InsertedValue(index))
    }

    /// The field put in front.
    fn insert(&mut self, name: &[u8], value: &[u8], hash: usize) {
        self.inserted = self.inserted.wrapping_add(1);
        let mut field = Vec::with_capacity(name.len() + value.len());
        field.extend_from_slice(name);
        field.extend_from_slice(value);
        self.slots.push_front(Slot {
            hash,
            field,
            name: name.len(),
            next: None,
        });
    }

    /// The table held to at most `size` bytes, its oldest entries evicted.
    pub(super) fn resize(&mut self, size: usize) {
        self.max_size = size;
        if size == 0 {
            self.size = 0;
            self.indices.fill(None);
            self.slots.clear();
            self.inserted = 0;
        } else {
            self.converge(None);
        }
    }

    /// `length` more bytes taken, and the oldest entries evicted until they
    /// fit: whether any was.
    fn update_size(&mut self, length: usize, prev: Option<usize>) -> bool {
        self.size += length;
        self.converge(prev)
    }

    /// The oldest entries evicted until the table fits its size: whether
    /// any was.
    fn converge(&mut self, prev: Option<usize>) -> bool {
        let mut evicted = false;
        while self.size > self.max_size
            && let Some(slot) = self.slots.pop_back()
        {
            evicted = true;
            self.evict(&slot, prev);
        }
        evicted
    }

    /// The oldest entry, `slot`, evicted, which the index holds as its
    /// name's oldest: its place there handed to the next newer entry of its
    /// name, or, where there is none and it is `prev` -- the entry an
    /// insertion links from -- to the entry about to be inserted, or else
    /// forgotten.
    fn evict(&mut self, slot: &Slot, prev: Option<usize>) {
        let pos_index = self.slots.len().wrapping_sub(self.inserted);
        self.size -= slot.size();
        let mut probe = slot.hash & self.mask;
        loop {
            if let Some(mut pos) = self.indices[probe]
                && pos.index == pos_index
            {
                if let Some(next) = slot.next {
                    pos.index = next;
                    self.indices[probe] = Some(pos);
                } else if Some(pos.index) == prev {
                    pos.index = 0_usize.wrapping_sub(self.inserted + 1);
                    self.indices[probe] = Some(pos);
                } else {
                    self.indices[probe] = None;
                    self.remove_phase_two(probe);
                }
                return;
            }
            probe = (probe + 1) & self.mask;
        }
    }

    /// The positions after `probe` shifted back by one, as far as their
    /// entries stand past their hash's position.
    fn remove_phase_two(&mut self, probe: usize) {
        let mut last = probe;
        let mut probe = (probe + 1) & self.mask;
        while let Some(pos) = self.indices[probe]
            && probe_distance(self.mask, pos.hash, probe) > 0
        {
            self.indices[last] = self.indices[probe].take();
            last = probe;
            probe = (probe + 1) & self.mask;
        }
    }

    /// Room in the index for one more entry: its first allocation, or
    /// twice its positions.
    fn reserve_one(&mut self) {
        let length = self.slots.len();
        if length == self.capacity() {
            if length == 0 {
                self.mask = FIRST_CAPACITY - 1;
                self.indices = vec![None; FIRST_CAPACITY];
            } else {
                self.grow(self.indices.len() << 1);
            }
        }
    }

    /// The index of `capacity` positions, its entries placed again in an
    /// order that needs no displacement: from the first that stands at its
    /// hash's position, round.
    fn grow(&mut self, capacity: usize) {
        let first_ideal = self
            .indices
            .iter()
            .enumerate()
            .position(|(at, pos)| {
                pos.is_some_and(|pos| probe_distance(self.mask, pos.hash, at) == 0)
            })
            .unwrap_or(0);
        let old = mem::replace(&mut self.indices, vec![None; capacity]);
        self.mask = capacity - 1;
        for pos in old[first_ideal..]
            .iter()
            .chain(&old[..first_ideal])
            .flatten()
        {
            let mut probe = pos.hash & self.mask;
            while self.indices[probe].is_some() {
                probe = (probe + 1) & self.mask;
            }
            self.indices[probe] = Some(*pos);
        }
    }
}

#[cfg(test)]
impl Table {
    /// The entries held.
    pub(super) fn entries(&self) -> usize {
        self.slots.len()
    }
}

/// How far `current` stands past the position `hash` asks.
fn probe_distance(mask: usize, hash: usize, current: usize) -> usize {
    current.wrapping_sub(hash & mask) & mask
}

/// A name's hash: FNV-1a's of 64 bits, its low sixteen bits kept.
fn hash_name(name: &[u8]) -> usize {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let hash = name.iter().fold(OFFSET, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(PRIME)
    });
    let [low, high, ..] = (hash & HASH_MASK).to_le_bytes();
    usize::from(u16::from_le_bytes([low, high]))
}

/// Whether a field is never indexed, by its name and value, as nghttp2
/// judges it: atomos's fields carry no mark of their own. An
/// `authorization` and a `proxy-authorization` hold credentials, a
/// `set-cookie` a session; a `cookie` shorter than twenty bytes is a
/// guessable one (RFC 7541 section 7.1.3).
pub(super) fn never_indexed(name: &[u8], value: &[u8]) -> bool {
    match name {
        b"authorization" | b"proxy-authorization" | b"set-cookie" => true,
        b"cookie" => value.len() < 20,
        _ => false,
    }
}

/// Whether a field's value is never worth an entry, as nghttp2 judges it:
/// a value that changes with each message, or tells one apart. Each such
/// name is in the static table.
fn never_value_indexed(name: &[u8]) -> bool {
    matches!(
        name,
        b"age"
            | b"authorization"
            | b"content-length"
            | b"etag"
            | b"if-modified-since"
            | b"if-none-match"
            | b"location"
            | b"cookie"
            | b"set-cookie"
            | b":path"
    )
}

/// The static table's index of the field's name, and whether its entry
/// holds the value too: only the entries whose value is not empty match a
/// value, as h2 matches them.
fn static_index(name: &[u8], value: &[u8]) -> Option<(usize, bool)> {
    let whole = |index: usize, values: &[&[u8]]| {
        values
            .iter()
            .position(|known| *known == value)
            .map_or((index, false), |at| (index + at, true))
    };
    Some(match name {
        b":authority" => (1, false),
        b":method" => whole(2, &[b"GET", b"POST"]),
        b":path" => whole(4, &[b"/", b"/index.html"]),
        b":scheme" => whole(6, &[b"http", b"https"]),
        b":status" => whole(8, &[b"200", b"204", b"206", b"304", b"400", b"404", b"500"]),
        b"accept-charset" => (15, false),
        b"accept-encoding" => whole(16, &[b"gzip, deflate"]),
        b"accept-language" => (17, false),
        b"accept-ranges" => (18, false),
        b"accept" => (19, false),
        b"access-control-allow-origin" => (20, false),
        b"age" => (21, false),
        b"allow" => (22, false),
        b"authorization" => (23, false),
        b"cache-control" => (24, false),
        b"content-disposition" => (25, false),
        b"content-encoding" => (26, false),
        b"content-language" => (27, false),
        b"content-length" => (28, false),
        b"content-location" => (29, false),
        b"content-range" => (30, false),
        b"content-type" => (31, false),
        b"cookie" => (32, false),
        b"date" => (33, false),
        b"etag" => (34, false),
        b"expect" => (35, false),
        b"expires" => (36, false),
        b"from" => (37, false),
        b"host" => (38, false),
        b"if-match" => (39, false),
        b"if-modified-since" => (40, false),
        b"if-none-match" => (41, false),
        b"if-range" => (42, false),
        b"if-unmodified-since" => (43, false),
        b"last-modified" => (44, false),
        b"link" => (45, false),
        b"location" => (46, false),
        b"max-forwards" => (47, false),
        b"proxy-authenticate" => (48, false),
        b"proxy-authorization" => (49, false),
        b"range" => (50, false),
        b"referer" => (51, false),
        b"refresh" => (52, false),
        b"retry-after" => (53, false),
        b"server" => (54, false),
        b"set-cookie" => (55, false),
        b"strict-transport-security" => (56, false),
        b"transfer-encoding" => (57, false),
        b"user-agent" => (58, false),
        b"vary" => (59, false),
        b"via" => (60, false),
        b"www-authenticate" => (61, false),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::{Index, Slot, Table, static_index};
    use crate::http2::hpack::STATIC;

    /// The index's invariants held: each position names an entry of its
    /// hash, and the oldest entry of each name, every name once.
    fn whole(table: &Table) {
        let mut names: Vec<&[u8]> = table.slots.iter().map(Slot::name).collect();
        names.sort_unstable();
        names.dedup();
        let positions: Vec<_> = table.indices.iter().flatten().collect();
        assert_eq!(positions.len(), names.len());
        for pos in positions {
            let real = pos.index.wrapping_add(table.inserted);
            let slot = &table.slots[real];
            assert_eq!(slot.hash, pos.hash);
            let oldest = table
                .slots
                .iter()
                .rposition(|other| other.name() == slot.name());
            assert_eq!(oldest, Some(real));
        }
    }

    // Exhaustive over the static table (RFC 7541 Appendix A): each entry's
    // name is found at its first index, and its value where it is not
    // empty -- at the entry's own index.
    #[test]
    fn every_static_entry_is_found_by_its_name_and_value() {
        for (at, (name, value)) in STATIC.iter().enumerate() {
            let index = at + 1;
            let first = STATIC
                .iter()
                .position(|(known, _)| known == name)
                .map(|at| at + 1);
            let found = static_index(name, value).expect("a static name");
            if value.is_empty() {
                assert_eq!(Some(found), first.map(|first| (first, false)), "{index}");
            } else {
                assert_eq!(found, (index, true), "{index}");
            }
        }
        assert_eq!(static_index(b":method", b"PUT"), Some((2, false)));
        assert_eq!(static_index(b":protocol", b"websocket"), None);
        assert_eq!(static_index(b"x-custom", b""), None);
    }

    // State transition: the index grows from none to eight positions, to
    // sixteen at its seventh entry and on, and every entry stays found;
    // resized to nothing, it forgets them all and grows again.
    #[test]
    fn the_index_grows_and_keeps_every_entry_found() {
        let mut table = Table::new(1 << 16);
        let names: Vec<String> = (0..100).map(|number| format!("x-name-{number}")).collect();
        for name in &names {
            assert!(matches!(
                table.index(name.as_bytes(), b"v", false),
                Index::Inserted
            ));
        }
        assert_eq!(table.indices.len(), 256);
        for (at, name) in names.iter().enumerate() {
            assert_eq!(
                table.index(name.as_bytes(), b"v", false),
                Index::Indexed(62 + names.len() - 1 - at)
            );
        }
        table.resize(0);
        assert_eq!((table.entries(), table.size()), (0, 0));
        table.resize(4096);
        assert_eq!(table.index(b"x-name-0", b"v", false), Index::Inserted);
        assert_eq!(table.index(b"x-name-0", b"v", false), Index::Indexed(62));
    }

    // State transition, at length: a table of some seven entries, fields of
    // 41 names and three values each inserted, found and evicted 2,000
    // times -- a name's newer entries taking its place in the index, the
    // index's entries shifted back as others leave, a new one placed nearer
    // its hash where evictions emptied the way -- the index whole after
    // each, and each field found at once after it is inserted.
    #[test]
    fn a_table_that_evicts_at_every_insertion_keeps_its_index_whole() {
        let mut table = Table::new(300);
        for step in 0..2000_usize {
            let name = format!("x-{}", step * 7 % 41);
            let value = format!("{}", step % 3);
            let _ = table.index(name.as_bytes(), value.as_bytes(), false);
            whole(&table);
            assert!(matches!(
                table.index(name.as_bytes(), value.as_bytes(), false),
                Index::Indexed(_)
            ));
        }
    }
}
