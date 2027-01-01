// SPDX-License-Identifier: Apache-2.0

//! GVDB, read: GLib's database of named `GVariants` in one file, which a
//! dconf database is ([`crate::dconf`]) and a compiled set of GSettings
//! schemas is ([`crate::schemas`]).
//!
//! **The format** (GLib's `gvdb/gvdb-format.h` and `gvdb-reader.c`): a
//! header -- the signature `GVariant`, version 0, options, and where the
//! root table is -- and hash tables, each a header (its bloom filter's
//! length, its buckets'), the bloom filter, the buckets and the items. An
//! item names its parent item, the part of its name after the parent's,
//! its kind -- a value (`v`), a table (`H`) or a list of children (`L`) --
//! and where its value is. The header's numbers and every item are
//! little-endian; the values are `GVariants` in the writer's byte order,
//! which the signature tells: written backwards, the values are big-endian.
//!
//! **What is read, and how.** A table's items are read once, each named in
//! full by walking its parents, as `gvdb_table_get_names` does: the hash
//! and the bloom filter only speed a lookup up, and a name looked up here
//! is found in the names read, so neither is trusted or needed. An item
//! whose parents do not lead to the root -- a cycle, a parent out of range
//! -- names nothing, and a table that has one is refused rather than read
//! in part: GLib passes such an item over, but a file with one is damaged,
//! and a setting read from a damaged file is a guess. A nested table is
//! read when it is asked for, as GLib reads it, so a file whose tables
//! point at each other costs one table per question, not a walk of every
//! path through them.

use std::collections::BTreeMap;

use atomos_dbus::marshalling::Endianness;

/// The signature a file begins with, as GLib writes it on a machine of
/// either byte order: `GVariant`.
const SIGNATURE: [u8; 8] = *b"GVariant";

/// The signature as a writer of the other byte order wrote it.
const SWAPPED: [u8; 8] = *b"raVGtnai";

/// The header's size: the signature, the version, the options and the
/// root's pointer.
const HEADER: usize = 24;

/// An item's size.
const ITEM: usize = 24;

/// The parent of an item at the root.
const ROOT: u32 = 0xffff_ffff;

/// The most items a table may have: far beyond any database's (a compiled
/// set of every schema on a desktop has some thousand).
pub const MOST_ITEMS: usize = 1 << 16;

/// The most bytes one table's full names may take together: what
/// [`MOST_ITEMS`] keys of 128 bytes' paths take, far beyond a person's
/// database. Items share their keys' bytes, so a small file could name
/// long chains of long names, a cost the file's size does not bound.
pub const MOST_NAME_BYTES: usize = MOST_ITEMS * 128;

atomos_error::error! {
    /// Why bytes are no GVDB file, or a table in one no table.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Bytes that do not begin with the header of version 0.
        #[error("the file does not begin with GVDB's header")]
        Header,
        /// A pointer outside the file, backwards, or off its alignment.
        #[error("a pointer from {start} to {end} is outside the file or off its alignment")]
        Pointer {
            /// Where it begins.
            start: u32,
            /// Where it ends.
            end: u32,
        },
        /// A hash table whose header, filter and buckets do not fit it, or
        /// whose items are not whole.
        #[error("a hash table's parts do not fit it")]
        Table,
        /// More items than [`MOST_ITEMS`].
        #[error("a hash table has {0} items, more than a database has")]
        TooMany(usize),
        /// Full names longer together than [`MOST_NAME_BYTES`].
        #[error("a hash table's names are longer together than a database's")]
        Names,
        /// An item whose name does not lead to the root, or is not UTF-8.
        #[error("item {0} has no name that leads to the root")]
        Unnamed(usize),
        /// Two items of one full name.
        #[error("two items are named {0:?}")]
        Twice(String),
    }
}

/// A GVDB file: its bytes, and the byte order of its values.
#[derive(Debug, Clone, Copy)]
pub struct File<'a> {
    bytes: &'a [u8],
    endianness: Endianness,
}

/// What an item holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A value: a variant.
    Value,
    /// A nested table.
    Table,
    /// A list of children, which lookups by name do not need.
    List,
}

/// One item: what it holds and where.
#[derive(Debug, Clone, Copy)]
struct Item {
    kind: Kind,
    start: u32,
    end: u32,
}

/// A hash table of a file, every item named in full.
#[derive(Debug, Clone)]
pub struct Table<'a> {
    file: File<'a>,
    items: BTreeMap<String, Item>,
}

/// Reads `bytes` as a GVDB file: its root table.
///
/// # Errors
///
/// [`Error`] for bytes that are no GVDB file, or whose root table is no
/// table.
pub fn read(bytes: &[u8]) -> Result<Table<'_>, Error> {
    let header = bytes.get(..HEADER).ok_or(Error::Header)?;
    let endianness = match header[..8].try_into() {
        Ok(SIGNATURE) => Endianness::Little,
        Ok(SWAPPED) => Endianness::Big,
        _ => return Err(Error::Header),
    };
    if word(header, 8) != 0 {
        return Err(Error::Header);
    }
    let file = File { bytes, endianness };
    file.table(word(header, 16), word(header, 20))
}

/// The little-endian 32-bit word at `at` of `bytes`, which holds it.
fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

impl<'a> File<'a> {
    /// The bytes from `start` to `end`, which must begin at `alignment`.
    fn dereferenced(&self, start: u32, end: u32, alignment: u32) -> Result<&'a [u8], Error> {
        let pointer = Error::Pointer { start, end };
        if start > end || !start.is_multiple_of(alignment) {
            return Err(pointer);
        }
        usize::try_from(start)
            .ok()
            .zip(usize::try_from(end).ok())
            .and_then(|(from, to)| self.bytes.get(from..to))
            .ok_or(pointer)
    }

    /// The hash table from `start` to `end`.
    fn table(self, start: u32, end: u32) -> Result<Table<'a>, Error> {
        let bytes = self.dereferenced(start, end, 4)?;
        let header = bytes.get(..8).ok_or(Error::Table)?;
        // The top five bits of the first word are the bloom filter's shift.
        let bloom = usize::try_from(word(header, 0) & ((1 << 27) - 1)).map_err(|_| Error::Table)?;
        let buckets = usize::try_from(word(header, 4)).map_err(|_| Error::Table)?;
        let items = bloom
            .checked_add(buckets)
            .and_then(|words| words.checked_mul(4))
            .and_then(|size| size.checked_add(8))
            .and_then(|start| bytes.get(start..))
            .ok_or(Error::Table)?;
        if items.len() % ITEM != 0 {
            return Err(Error::Table);
        }
        let count = items.len() / ITEM;
        if count > MOST_ITEMS {
            return Err(Error::TooMany(count));
        }
        let raw: &[[u8; ITEM]] = items.as_chunks::<ITEM>().0;
        let mut names: Vec<Option<String>> = vec![None; count];
        let mut total = 0_usize;
        // Name every item by walking up to the root or to an item already
        // named, then naming the walk from the top down: each item is named
        // once, and a walk longer than the table's items is a cycle.
        for first in 0..count {
            let mut walk = Vec::new();
            let mut at = first;
            let mut prefix = String::new();
            while names[at].is_none() {
                walk.push(at);
                let parent = word(&raw[at], 4);
                if parent == ROOT {
                    break;
                }
                at = usize::try_from(parent)
                    .ok()
                    .filter(|parent| *parent < count && walk.len() <= count)
                    .ok_or(Error::Unnamed(at))?;
                prefix = names[at].clone().unwrap_or_default();
            }
            for &index in walk.iter().rev() {
                let item = &raw[index];
                let key_start = word(item, 8);
                let key_size = u16::from_le_bytes([item[12], item[13]]);
                let key = self
                    .dereferenced(key_start, key_start.saturating_add(u32::from(key_size)), 1)
                    .ok()
                    .and_then(|key| std::str::from_utf8(key).ok())
                    .ok_or(Error::Unnamed(index))?;
                let name = format!("{prefix}{key}");
                total += name.len();
                if total > MOST_NAME_BYTES {
                    return Err(Error::Names);
                }
                names[index] = Some(name.clone());
                prefix = name;
            }
        }
        let mut table = BTreeMap::new();
        for (name, item) in names.into_iter().flatten().zip(raw) {
            let kind = match item[14] {
                b'v' => Kind::Value,
                b'H' => Kind::Table,
                // A list ('L') or a kind GLib's reader would never return:
                // nothing a lookup by name answers with.
                _ => Kind::List,
            };
            let entry = Item {
                kind,
                start: word(item, 16),
                end: word(item, 20),
            };
            if table.insert(name.clone(), entry).is_some() {
                return Err(Error::Twice(name));
            }
        }
        Ok(Table {
            file: self,
            items: table,
        })
    }
}

impl<'a> Table<'a> {
    /// The byte order of the file's values.
    #[must_use]
    pub const fn endianness(&self) -> Endianness {
        self.file.endianness
    }

    /// The bytes of the variant named `name`: `None` where there is none,
    /// or where its pointer leaves the file or its alignment.
    #[must_use]
    pub fn value(&self, name: &str) -> Option<&'a [u8]> {
        self.items
            .get(name)
            .filter(|item| item.kind == Kind::Value)
            .and_then(|item| self.file.dereferenced(item.start, item.end, 8).ok())
    }

    /// The table named `name`: `None` where there is none.
    ///
    /// # Errors
    ///
    /// [`Error`] where the item named so is no table.
    #[must_use]
    pub fn table(&self, name: &str) -> Option<Result<Self, Error>> {
        self.items
            .get(name)
            .filter(|item| item.kind == Kind::Table)
            .map(|item| self.file.table(item.start, item.end))
    }

    /// The names of its values, in order.
    pub fn values(&self) -> impl Iterator<Item = &str> {
        self.names(Kind::Value)
    }

    /// The names of its tables, in order.
    pub fn tables(&self) -> impl Iterator<Item = &str> {
        self.names(Kind::Table)
    }

    /// The names of its items of `kind`, in order.
    fn names(&self, kind: Kind) -> impl Iterator<Item = &str> {
        self.items
            .iter()
            .filter(move |(_, item)| item.kind == kind)
            .map(|(name, _)| name.as_str())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_dbus::marshalling::Endianness;
    use proptest::prelude::*;

    use super::{Error, MOST_ITEMS, ROOT, read};

    /// One item of a file the tests write: a value or a table at the root,
    /// or an item of any parent and kind.
    pub(crate) enum Entry<'a> {
        /// A value named so, at the root: a variant's bytes.
        Value(&'a str, &'a [u8]),
        /// A table named so, at the root, of these items.
        Table(&'a str, Vec<Entry<'a>>),
        /// An item of a name, a parent's index, a kind and a value's bytes.
        Raw(&'a str, u32, u8, &'a [u8]),
        /// A value named so, at the root, whose bytes end beyond the file.
        Dangling(&'a str),
    }

    /// A file's bytes, written as GLib lays one out for the tests: the
    /// header with `signature`, then each table -- no bloom filter, one
    /// bucket -- followed by its keys and values, each value at 8.
    pub(crate) fn file(entries: &[Entry<'_>], signature: [u8; 8]) -> Vec<u8> {
        let mut bytes = signature.to_vec();
        bytes.extend_from_slice(&[0; 16]);
        let (start, end) = table(&mut bytes, entries);
        bytes[16..20].copy_from_slice(&start.to_le_bytes());
        bytes[20..24].copy_from_slice(&end.to_le_bytes());
        bytes
    }

    /// Where `bytes` end, as a pointer.
    fn here(bytes: &[u8]) -> u32 {
        u32::try_from(bytes.len()).expect("a small file")
    }

    /// `entries` written as a table at the end of `bytes`: where it is.
    fn table(bytes: &mut Vec<u8>, entries: &[Entry<'_>]) -> (u32, u32) {
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
        let start = here(bytes);
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        let items = bytes.len();
        bytes.resize(items + 24 * entries.len(), 0);
        let end = here(bytes);
        for (index, entry) in entries.iter().enumerate() {
            let (name, parent, kind) = match entry {
                Entry::Value(name, _) | Entry::Dangling(name) => (*name, ROOT, b'v'),
                Entry::Table(name, _) => (*name, ROOT, b'H'),
                Entry::Raw(name, parent, kind, _) => (*name, *parent, *kind),
            };
            let key_start = here(bytes);
            bytes.extend_from_slice(name.as_bytes());
            let (value_start, value_end) = match entry {
                Entry::Table(_, children) => table(bytes, children),
                Entry::Dangling(_) => (0, u32::MAX),
                Entry::Value(_, value) | Entry::Raw(_, _, _, value) => {
                    while !bytes.len().is_multiple_of(8) {
                        bytes.push(0);
                    }
                    let value_start = here(bytes);
                    bytes.extend_from_slice(value);
                    (value_start, here(bytes))
                }
            };
            let item = &mut bytes[items + 24 * index..items + 24 * (index + 1)];
            item[4..8].copy_from_slice(&parent.to_le_bytes());
            item[8..12].copy_from_slice(&key_start.to_le_bytes());
            item[12..14].copy_from_slice(&u16::try_from(name.len()).expect("short").to_le_bytes());
            item[14] = kind;
            item[16..20].copy_from_slice(&value_start.to_le_bytes());
            item[20..24].copy_from_slice(&value_end.to_le_bytes());
        }
        (start, end)
    }

    #[test]
    fn items_are_named_in_full_through_their_parents() {
        let bytes = file(
            &[
                Entry::Raw("/", ROOT, b'L', b""),
                Entry::Raw("org/", 0, b'L', b""),
                Entry::Raw("key", 1, b'v', b"\x01\0b"),
            ],
            *b"GVariant",
        );
        let table = read(&bytes).expect("a file");
        assert_eq!(table.endianness(), Endianness::Little);
        assert_eq!(table.value("/org/key"), Some(&b"\x01\0b"[..]));
        assert_eq!(table.values().collect::<Vec<_>>(), ["/org/key"]);
        assert_eq!(table.value("/org/"), None);
        assert_eq!(table.value("/nothing"), None);
        assert!(table.table("/org/key").is_none());
        assert_eq!(table.tables().count(), 0);
    }

    #[test]
    fn a_file_written_backwards_holds_big_endian_values() {
        let bytes = file(
            &[Entry::Raw("k", ROOT, b'v', b"\0\0\0\x01\0u")],
            *b"raVGtnai",
        );
        assert_eq!(read(&bytes).expect("a file").endianness(), Endianness::Big);
    }

    #[test]
    fn a_nested_table_is_read_when_asked_for() {
        // The nested table is the file's own root again: a table may point
        // anywhere, and each question reads one.
        let mut bytes = file(&[Entry::Raw(".locks", ROOT, b'H', b"")], *b"GVariant");
        let root_start = bytes[16..20].to_vec();
        let root_end = bytes[20..24].to_vec();
        // The item's value pointer is the root's.
        bytes[24 + 12 + 16..24 + 12 + 20].copy_from_slice(&root_start);
        bytes[24 + 12 + 20..24 + 12 + 24].copy_from_slice(&root_end);
        let table = read(&bytes).expect("a file");
        assert_eq!(table.tables().collect::<Vec<_>>(), [".locks"]);
        let nested = table.table(".locks").expect("there").expect("a table");
        assert!(nested.table(".locks").expect("there").is_ok());
        assert!(table.value(".locks").is_none());
    }

    #[test]
    fn a_broken_header_is_refused() {
        assert_eq!(read(b"GVariant").map(drop), Err(Error::Header));
        let mut bytes = file(&[], *b"GVariant");
        assert!(read(&bytes).is_ok());
        bytes[8] = 1;
        assert_eq!(read(&bytes).map(drop), Err(Error::Header));
        let other = file(&[], *b"GVariand");
        assert_eq!(read(&other).map(drop), Err(Error::Header));
    }

    #[test]
    fn pointers_outside_the_file_or_its_alignment_are_refused() {
        let mut bytes = file(&[], *b"GVariant");
        bytes[16..20].copy_from_slice(&2_u32.to_le_bytes());
        assert!(matches!(read(&bytes), Err(Error::Pointer { start: 2, .. })));
        let mut bytes = file(&[], *b"GVariant");
        bytes[20..24].copy_from_slice(&9999_u32.to_le_bytes());
        assert!(matches!(
            read(&bytes),
            Err(Error::Pointer { end: 9999, .. })
        ));
        let mut bytes = file(&[], *b"GVariant");
        bytes[16..20].copy_from_slice(&40_u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&36_u32.to_le_bytes());
        assert!(matches!(
            read(&bytes),
            Err(Error::Pointer { start: 40, end: 36 })
        ));
    }

    #[test]
    fn a_value_whose_pointer_breaks_is_none() {
        let mut bytes = file(&[Entry::Raw("k", ROOT, b'v', b"\x01\0b")], *b"GVariant");
        // The value's start, moved off its alignment of 8.
        let at = 24 + 12 + 16;
        let start = u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four")) + 1;
        bytes[at..at + 4].copy_from_slice(&start.to_le_bytes());
        assert_eq!(read(&bytes).expect("a file").value("k"), None);
    }

    #[test]
    fn a_table_whose_parts_do_not_fit_is_refused() {
        let mut bytes = file(&[], *b"GVariant");
        // Buckets beyond the table's end.
        bytes[28..32].copy_from_slice(&9_u32.to_le_bytes());
        assert_eq!(read(&bytes).map(drop), Err(Error::Table));
        let mut bytes = file(&[Entry::Raw("k", ROOT, b'v', b"")], *b"GVariant");
        // A table one byte short of its item: the end moved back.
        let end = u32::from_le_bytes(bytes[20..24].try_into().expect("four")) - 1;
        bytes[20..24].copy_from_slice(&end.to_le_bytes());
        assert_eq!(read(&bytes).map(drop), Err(Error::Table));
        let mut bytes = file(&[], *b"GVariant");
        bytes[20..24].copy_from_slice(&28_u32.to_le_bytes());
        assert_eq!(read(&bytes).map(drop), Err(Error::Table));
    }

    #[test]
    fn items_that_do_not_lead_to_the_root_or_twice_named_are_refused() {
        let cycle = file(
            &[Entry::Raw("a", 1, b'v', b""), Entry::Raw("b", 0, b'v', b"")],
            *b"GVariant",
        );
        assert_eq!(read(&cycle).map(drop), Err(Error::Unnamed(0)));
        let outside = file(&[Entry::Raw("a", 7, b'v', b"")], *b"GVariant");
        assert_eq!(read(&outside).map(drop), Err(Error::Unnamed(0)));
        let twice = file(
            &[
                Entry::Raw("a", ROOT, b'v', b""),
                Entry::Raw("a", ROOT, b'L', b""),
            ],
            *b"GVariant",
        );
        assert_eq!(read(&twice).map(drop), Err(Error::Twice("a".to_owned())));
        let mut broken = file(&[Entry::Raw("\u{e9}", ROOT, b'v', b"")], *b"GVariant");
        // The key follows the table: the header, the table's own header and
        // bucket, and its one item.
        broken[24 + 12 + 24] = 0xff;
        assert_eq!(read(&broken).map(drop), Err(Error::Unnamed(0)));
    }

    #[test]
    fn a_chain_of_long_names_is_refused_before_it_is_built_whole() {
        // 130 items, each the child of the one before and each with a key
        // of 1,000 bytes: 133 KB of file, 8.5 MB of full names.
        let key = "k".repeat(1000);
        let chain: Vec<Entry<'_>> = (0..130_u32)
            .map(|index| Entry::Raw(&key, index.checked_sub(1).unwrap_or(ROOT), b'L', b""))
            .collect();
        assert_eq!(
            read(&file(&chain, *b"GVariant")).map(drop),
            Err(Error::Names)
        );
        // The control: a chain of 100 such names, 5 MB, is read.
        assert!(read(&file(&chain[..100], *b"GVariant")).is_ok());
    }

    #[test]
    fn a_deep_chain_listed_backwards_is_named_whole() {
        // Every item the child of the one after it, the root's the last.
        let count = 2048_u32;
        let chain: Vec<Entry<'_>> = (0..count)
            .map(|index| {
                Entry::Raw(
                    "k",
                    if index + 1 == count { ROOT } else { index + 1 },
                    b'v',
                    b"",
                )
            })
            .collect();
        let bytes = file(&chain, *b"GVariant");
        let table = read(&bytes).expect("a file");
        assert_eq!(table.values().count(), 2048);
        assert_eq!(table.value(&"k".repeat(2048)), Some(&b""[..]));
    }

    #[test]
    fn more_items_than_a_database_has_are_refused() {
        let mut bytes = file(&[], *b"GVariant");
        let count = MOST_ITEMS + 1;
        let end = 24 + 12 + 24 * u32::try_from(count).expect("fits");
        bytes[20..24].copy_from_slice(&end.to_le_bytes());
        bytes.resize(usize::try_from(end).expect("fits"), 0);
        assert_eq!(read(&bytes).map(drop), Err(Error::TooMany(count)));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn values_written_as_glib_writes_them_read_back_by_name(
            values in proptest::collection::btree_map("[a-z/.]{1,12}", proptest::collection::vec(any::<u8>(), 0..16), 0..16)
        ) {
            let entries: Vec<Entry<'_>> =
                values.iter().map(|(name, value)| Entry::Value(name, value)).collect();
            let bytes = file(&entries, *b"GVariant");
            let table = read(&bytes).expect("a file");
            prop_assert!(table.values().eq(values.keys().map(String::as_str)));
            for (name, value) in &values {
                prop_assert_eq!(table.value(name), Some(&value[..]));
            }
        }

        #[test]
        fn arbitrary_bytes_read_or_are_refused_never_a_panic(
            bytes in proptest::collection::vec(any::<u8>(), 0..256)
        ) {
            let mut signed = b"GVariant".to_vec();
            signed.extend_from_slice(&bytes);
            for candidate in [&bytes, &signed] {
                if let Ok(table) = read(candidate) {
                    let names: Vec<String> = table.tables().map(str::to_owned).collect();
                    for name in names {
                        let _ = table.table(&name);
                    }
                    for name in table.values() {
                        let _ = table.value(name);
                    }
                }
            }
        }
    }
}
