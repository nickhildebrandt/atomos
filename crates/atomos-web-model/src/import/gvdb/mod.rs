// SPDX-License-Identifier: Apache-2.0

//! GVDB, read as far as GNOME Web's bookmarks file needs: GLib's database
//! of named values in one file (GLib's `gvdb/gvdb-format.h`), whose root
//! table holds the tables `bookmarks` and `tags`, and the `GVariant`
//! values of the one type a bookmark is (GLib's "`GVariant` Serialisation"
//! specification, normal form).
//!
//! **The file**: a header -- the signature `GVariant`, written backwards
//! by a writer of the other byte order, then the version, the options and
//! where the root table lies -- and hash tables, each a header (its bloom
//! filter's words, its buckets), the bloom filter, the buckets and the
//! items. An item names its parent item, the part of its name after the
//! parent's, its kind -- a value (`v`), a table (`H`) or a list (`L`) -- and
//! where what it holds lies. The header's numbers and the items are
//! little-endian; the values are in the writer's byte order.
//!
//! **What is read, and how**: a table's items once each, every name in
//! full by walking its parents, a walk longer than 64 parents -- a cycle
//! among them -- refused; the hash and the bloom filter only speed a
//! lookup up and are not read. Every place a pointer names is held inside
//! the file before it is read, and a table's keys and values together, and
//! the names made of them, are each held to the file's length: GNOME Web's
//! tables lie each in their own bytes, and a file whose items name the same
//! bytes again and again, to cost far more than its length, is refused
//! ([`Error::Aliased`]).
//!
//! **A second reader.** `atomos-portal` holds GVDB's reader for dconf's
//! databases; a program's library is no other crate's dependency
//! (CONTRIBUTING §5d rule 4), and the decision that took dconf out of the
//! settings' way (D-20261226-2224-2) withdrew the shared crate that would
//! have held both. This one reads what GNOME Web's importer needs and no
//! more, and is named as the second way in the block's report.

use std::collections::HashMap;

/// The signature as a little-endian writer writes it.
const SIGNATURE: [u8; 8] = *b"GVariant";

/// The signature as a big-endian writer writes it.
const SWAPPED: [u8; 8] = *b"raVGtnai";

/// The header's size.
const HEADER: usize = 24;

/// An item's size.
const ITEM: usize = 24;

/// The parent of an item at its table's root.
const ROOT: u32 = u32::MAX;

/// The most items a table may have.
const MOST_ITEMS: usize = 1 << 20;

/// The most parents an item's name is made of: a name walked further is
/// refused, so that reading a table is bounded by its items, never by
/// their square. GNOME Web's tables name no parent at all.
const DEEPEST: usize = 64;

atomos_error::error! {
    /// Why bytes are no GVDB file, or hold no value of the type asked.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// No GVDB header.
        #[error("no GVDB file: its signature or version is not GVDB's")]
        Signature,
        /// A pointer outside the file, or a structure cut short.
        #[error("the GVDB file is cut short or points outside itself at byte {0}")]
        Outside(usize),
        /// An item whose parents lead round in a circle, or to no item.
        #[error("the GVDB table's item {0} names no parent that leads to its root")]
        Parent(usize),
        /// More items than are read.
        #[error("a GVDB table of more than {MOST_ITEMS} items")]
        TooMany,
        /// A table whose items name more bytes than the file holds: the same
        /// bytes named again and again.
        #[error("a GVDB table names more bytes than its file holds")]
        Aliased,
        /// A value not of the type asked, or not in its normal form.
        #[error("a GVDB value is no {0} in GVariant's normal form")]
        Value(&'static str),
    }
}

/// A file's byte order for its values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Order {
    /// Little-endian.
    Little,
    /// Big-endian.
    Big,
}

/// A table of a GVDB file.
#[derive(Debug, Clone)]
pub(crate) struct Table<'a> {
    /// The whole file.
    file: &'a [u8],
    /// The values' byte order.
    order: Order,
    /// Each item's kind and what it holds, by its full name.
    items: HashMap<String, (u8, &'a [u8])>,
}

/// The little-endian `u32` at `at` in `bytes`.
fn word(bytes: &[u8], at: usize) -> Result<u32, Error> {
    bytes
        .get(at..at + 4)
        .map(|slice| u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
        .ok_or(Error::Outside(at))
}

/// The bytes a pointer -- a start and an end -- at `at` names.
fn pointed(file: &[u8], at: usize) -> Result<&[u8], Error> {
    let start = word(file, at)? as usize;
    let end = word(file, at + 4)? as usize;
    file.get(start..end).ok_or(Error::Outside(at))
}

/// The root table of the GVDB file `bytes`.
pub(crate) fn read(bytes: &[u8]) -> Result<Table<'_>, Error> {
    let signature = bytes.get(..8).ok_or(Error::Signature)?;
    let order = if signature == SIGNATURE {
        Order::Little
    } else if signature == SWAPPED {
        Order::Big
    } else {
        return Err(Error::Signature);
    };
    if bytes.len() < HEADER || word(bytes, 8)? != 0 {
        return Err(Error::Signature);
    }
    table(bytes, order, pointed(bytes, 16)?)
}

/// The table whose hash table is `bytes` in `file`.
fn table<'a>(file: &'a [u8], order: Order, bytes: &'a [u8]) -> Result<Table<'a>, Error> {
    let bloom = (word(bytes, 0)? & ((1 << 27) - 1)) as usize;
    let buckets = word(bytes, 4)? as usize;
    let items_at = 8_usize
        .checked_add(bloom.saturating_mul(4))
        .and_then(|at| at.checked_add(buckets.saturating_mul(4)))
        .filter(|&at| at <= bytes.len())
        .ok_or(Error::Outside(0))?;
    let raw = &bytes[items_at..];
    let count = raw.len() / ITEM;
    if count > MOST_ITEMS {
        return Err(Error::TooMany);
    }
    // The keys and the values of a table's items lie each in their own
    // bytes of the file, and GNOME Web's tables name an item by its key
    // alone: the keys and values, and the names made of them, are each
    // no longer than the file together.
    let mut left = file.len();
    let mut take = |length: usize| -> Result<(), Error> {
        left = left.checked_sub(length).ok_or(Error::Aliased)?;
        Ok(())
    };
    let mut parents = Vec::with_capacity(count);
    let mut keys = Vec::with_capacity(count);
    let mut held = Vec::with_capacity(count);
    for index in 0..count {
        let item = &raw[index * ITEM..(index + 1) * ITEM];
        parents.push(word(item, 4)?);
        let key_start = word(item, 8)? as usize;
        let key_size = usize::from(u16::from_le_bytes([item[12], item[13]]));
        let key = file
            .get(key_start..key_start + key_size)
            .ok_or(Error::Outside(key_start))?;
        take(key.len())?;
        keys.push(String::from_utf8_lossy(key).into_owned());
        let kind = item[14];
        let start = word(item, 16)? as usize;
        let end = word(item, 20)? as usize;
        let value = file.get(start..end).ok_or(Error::Outside(start))?;
        take(value.len())?;
        held.push((kind, value));
    }
    let mut left = file.len();
    let mut items = HashMap::with_capacity(count);
    for (index, value) in held.into_iter().enumerate() {
        // The item and its parents up to the root, the root's child last.
        let mut chain = vec![index];
        let mut at = index;
        while parents[at] != ROOT {
            at = parents[at] as usize;
            if at >= count || chain.len() > DEEPEST {
                return Err(Error::Parent(index));
            }
            chain.push(at);
        }
        let length: usize = chain.iter().map(|&at| keys[at].len()).sum();
        left = left.checked_sub(length).ok_or(Error::Aliased)?;
        let mut name = String::with_capacity(length);
        for &at in chain.iter().rev() {
            name.push_str(&keys[at]);
        }
        items.insert(name, value);
    }
    Ok(Table { file, order, items })
}

impl<'a> Table<'a> {
    /// The table named `name` in it, none where it has none.
    pub(crate) fn table(&self, name: &str) -> Option<Result<Self, Error>> {
        match self.items.get(name) {
            Some((b'H', bytes)) => Some(table(self.file, self.order, bytes)),
            _ => None,
        }
    }

    /// Every name it holds, in their order as text.
    pub(crate) fn names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.items.keys().map(String::as_str).collect();
        names.sort_unstable();
        names
    }

    /// The value named `name`, a `GVariant` of type `v`: its content and
    /// its type's text, none where it names no value.
    pub(crate) fn value(&self, name: &str) -> Option<Result<(&'a [u8], &'a str), Error>> {
        match self.items.get(name) {
            Some((b'v', bytes)) => Some(variant(bytes)),
            _ => None,
        }
    }

    /// The values' byte order.
    pub(crate) const fn order(&self) -> Order {
        self.order
    }
}

/// A variant's content and its type's text: the content, a nul, and the
/// type (`GVariant`'s serialisation of `v`).
fn variant(bytes: &[u8]) -> Result<(&[u8], &str), Error> {
    let nul = bytes
        .iter()
        .rposition(|&byte| byte == 0)
        .ok_or(Error::Value("variant"))?;
    let kind = std::str::from_utf8(&bytes[nul + 1..]).map_err(|_| Error::Value("variant"))?;
    Ok((&bytes[..nul], kind))
}

/// The size of a framing offset in a container of `length` bytes.
const fn offset_size(length: usize) -> usize {
    if length <= 0xff {
        1
    } else if length <= 0xffff {
        2
    } else if length <= 0xffff_ffff {
        4
    } else {
        8
    }
}

/// The framing offset of `size` bytes at `at` in `bytes`.
fn offset(bytes: &[u8], at: usize, size: usize, order: Order) -> Result<usize, Error> {
    let slice = bytes
        .get(at..at + size)
        .ok_or(Error::Value("framing offset"))?;
    let mut value: u64 = 0;
    for index in 0..size {
        let byte = match order {
            Order::Little => slice[size - 1 - index],
            Order::Big => slice[index],
        };
        value = (value << 8) | u64::from(byte);
    }
    usize::try_from(value).map_err(|_| Error::Value("framing offset"))
}

/// A string: its bytes, a nul at its end and none before (normal form).
fn string(bytes: &[u8]) -> Result<String, Error> {
    match bytes.split_last() {
        Some((0, text)) if !text.contains(&0) => std::str::from_utf8(text)
            .map(str::to_owned)
            .map_err(|_| Error::Value("string")),
        _ => Err(Error::Value("string")),
    }
}

/// An array of strings, `as`: its elements, their ends in framing offsets
/// after them.
fn strings(bytes: &[u8], order: Order) -> Result<Vec<String>, Error> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let size = offset_size(bytes.len());
    let last = offset(bytes, bytes.len() - size, size, order)?;
    let table = bytes
        .len()
        .checked_sub(last)
        .ok_or(Error::Value("array of strings"))?;
    if table % size != 0 || table == 0 {
        return Err(Error::Value("array of strings"));
    }
    let count = table / size;
    let mut start = 0;
    let mut out = Vec::with_capacity(count);
    for index in 0..count {
        let end = offset(bytes, last + index * size, size, order)?;
        if end < start || end > last {
            return Err(Error::Value("array of strings"));
        }
        out.push(string(&bytes[start..end])?);
        start = end;
    }
    Ok(out)
}

/// The signed 64-bit integer at the start of `bytes`.
fn int64(bytes: &[u8], order: Order) -> Result<i64, Error> {
    let slice: [u8; 8] = bytes
        .get(..8)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(Error::Value("64-bit integer"))?;
    Ok(match order {
        Order::Little => i64::from_le_bytes(slice),
        Order::Big => i64::from_be_bytes(slice),
    })
}

/// A bookmark as GNOME Web writes it: `(xssxbas)` -- the time it was added
/// in microseconds, its title, its identity for Firefox Sync, the time the
/// server last changed it, whether it was uploaded, and its tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record {
    /// When it was added, in microseconds since the epoch.
    pub(crate) added: i64,
    /// Its title.
    pub(crate) title: String,
    /// Its tags.
    pub(crate) tags: Vec<String>,
}

/// The bookmark record `bytes` hold, a tuple `(xssxbas)` in `order`.
pub(crate) fn record(bytes: &[u8], order: Order) -> Result<Record, Error> {
    let refused = || Error::Value("(xssxbas)");
    let size = offset_size(bytes.len());
    // The two strings are the tuple's variable members before its last;
    // their ends are its framing offsets, the first at the very end.
    let framing = bytes.len().checked_sub(2 * size).ok_or_else(refused)?;
    let title_end = offset(bytes, bytes.len() - size, size, order)?;
    let identity_end = offset(bytes, bytes.len() - 2 * size, size, order)?;
    let added = int64(bytes, order)?;
    if !(8 <= title_end && title_end <= identity_end && identity_end <= framing) {
        return Err(refused());
    }
    let title = string(&bytes[8..title_end])?;
    string(&bytes[title_end..identity_end])?;
    // The modification time, aligned to eight, then the flag, then the
    // tags to the framing offsets.
    let modified = identity_end.next_multiple_of(8);
    let flag = modified + 8;
    if flag + 1 > framing
        || bytes[identity_end..modified].iter().any(|&byte| byte != 0)
        || bytes[flag] > 1
    {
        return Err(refused());
    }
    let tags = strings(&bytes[flag + 1..framing], order)?;
    Ok(Record { added, title, tags })
}

#[cfg(test)]
mod tests;
