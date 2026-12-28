// SPDX-License-Identifier: Apache-2.0

//! GVDB and the bookmark's `GVariant`, read from files GNOME Web's own
//! writers made (`tests/fixtures/gnome-web/make-fixtures.py`) and from
//! damaged copies of them.

use super::{Error, Order, read, record, strings};

const LITTLE: &[u8] = include_bytes!("../../../tests/fixtures/gnome-web/bookmarks.gvdb");
const BIG: &[u8] = include_bytes!("../../../tests/fixtures/gnome-web/bookmarks-big-endian.gvdb");

#[test]
fn the_tables_of_a_file_of_either_byte_order_read_alike() {
    for (bytes, order) in [(LITTLE, Order::Little), (BIG, Order::Big)] {
        let root = read(bytes).unwrap();
        assert_eq!(root.order(), order);
        assert_eq!(root.names(), ["bookmarks", "tags"]);
        let tags = root.table("tags").unwrap().unwrap();
        assert_eq!(tags.names(), ["Favorites", "Reading", "Unused", "Work"]);
        assert!(tags.value("Favorites").is_none());
        let bookmarks = root.table("bookmarks").unwrap().unwrap();
        let (content, kind) = bookmarks
            .value("https://example.org/news")
            .unwrap()
            .unwrap();
        assert_eq!(kind, "(xssxbas)");
        let record = record(content, order).unwrap();
        assert_eq!(record.added, 1_700_000_100_000_000);
        assert_eq!(record.title, "News & more");
        assert_eq!(record.tags, ["Reading", "Work"]);
        assert!(root.table("absent").is_none());
        assert!(root.value("bookmarks").is_none());
    }
}

#[test]
fn a_file_without_gvdb_s_signature_or_version_is_refused() {
    assert_eq!(read(b"GVar").unwrap_err(), Error::Signature);
    assert_eq!(read(b"NotGVDB!").unwrap_err(), Error::Signature);
    let mut versioned = LITTLE.to_vec();
    versioned[8] = 1;
    assert_eq!(read(&versioned).unwrap_err(), Error::Signature);
    assert_eq!(read(&LITTLE[..20]).unwrap_err(), Error::Signature);
}

#[test]
fn a_pointer_outside_the_file_is_refused() {
    let mut outside = LITTLE.to_vec();
    outside[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(read(&outside), Err(Error::Outside(16))));
    // The root table's header claims more buckets than it has bytes.
    let root = u32::from_le_bytes(LITTLE[16..20].try_into().unwrap()) as usize;
    let mut buckets = LITTLE.to_vec();
    buckets[root + 4..root + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(read(&buckets), Err(Error::Outside(0))));
}

/// The bytes of the root table's first item.
fn first_item(bytes: &[u8]) -> usize {
    let root = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
    // No bloom filter and one bucket: the items follow 12 bytes on.
    root + 12
}

#[test]
fn an_item_whose_parents_lead_nowhere_or_round_in_a_circle_is_refused() {
    let item = first_item(LITTLE);
    let mut circle = LITTLE.to_vec();
    circle[item + 4..item + 8].copy_from_slice(&0_u32.to_le_bytes());
    assert_eq!(read(&circle).unwrap_err(), Error::Parent(0));
    let mut nowhere = LITTLE.to_vec();
    nowhere[item + 4..item + 8].copy_from_slice(&7_u32.to_le_bytes());
    assert_eq!(read(&nowhere).unwrap_err(), Error::Parent(0));
    let mut key = LITTLE.to_vec();
    key[item + 8..item + 12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(read(&key), Err(Error::Outside(_))));
    let mut value = LITTLE.to_vec();
    value[item + 20..item + 24].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(read(&value), Err(Error::Outside(_))));
}

#[test]
fn a_child_named_by_its_parent_has_its_full_name() {
    let item = first_item(LITTLE);
    let mut child = LITTLE.to_vec();
    // The root's second item, "tags", made a child of the first,
    // "bookmarks": its full name is the two names joined.
    child[item + 24 + 4..item + 24 + 8].copy_from_slice(&0_u32.to_le_bytes());
    assert_eq!(
        read(&child).unwrap().names(),
        ["bookmarks", "bookmarkstags"]
    );
}

/// The little-endian `u32` at `at` in `bytes`, as an index.
fn at(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

#[test]
fn a_damaged_inner_table_or_value_is_refused_when_it_is_asked_for() {
    // The root's first item is the table of bookmarks; its header's
    // bucket count made larger than the file.
    let marks = at(LITTLE, first_item(LITTLE) + 16);
    let mut buckets = LITTLE.to_vec();
    buckets[marks + 4..marks + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    let root = read(&buckets).unwrap();
    assert!(matches!(
        root.table("bookmarks"),
        Some(Err(Error::Outside(0)))
    ));
    // The first bookmark's value, its type's last byte no UTF-8.
    let value_end = at(LITTLE, marks + 12 + 20);
    let mut kind = LITTLE.to_vec();
    kind[value_end - 1] = 0xff;
    let root = read(&kind).unwrap();
    let marks = root.table("bookmarks").unwrap().unwrap();
    assert_eq!(
        marks.value("https://www.gnome.org/").unwrap().unwrap_err(),
        Error::Value("variant")
    );
}

/// A file of one root table of `items`, each its parent, its key's start
/// and size and its value's start and end, the file `length` long.
fn file_of(items: &[(u32, u32, u16, u32, u32)], length: usize) -> Vec<u8> {
    let mut file = vec![0; length];
    file[..8].copy_from_slice(b"GVariant");
    let end = 24 + 8 + items.len() * 24;
    file[16..20].copy_from_slice(&24_u32.to_le_bytes());
    file[20..24].copy_from_slice(&u32::try_from(end).unwrap().to_le_bytes());
    for (index, &(parent, key_start, key_size, start, value_end)) in items.iter().enumerate() {
        let item = 32 + index * 24;
        file[item + 4..item + 8].copy_from_slice(&parent.to_le_bytes());
        file[item + 8..item + 12].copy_from_slice(&key_start.to_le_bytes());
        file[item + 12..item + 14].copy_from_slice(&key_size.to_le_bytes());
        file[item + 16..item + 20].copy_from_slice(&start.to_le_bytes());
        file[item + 20..item + 24].copy_from_slice(&value_end.to_le_bytes());
    }
    file
}

#[test]
fn a_table_whose_items_name_the_same_bytes_again_is_refused() {
    let length = 1024;
    let whole = u32::try_from(length).unwrap();
    let root = u32::MAX;
    // Each item's value the whole file.
    let values = file_of(&[(root, 0, 0, 0, whole); 3], length);
    assert_eq!(read(&values).unwrap_err(), Error::Aliased);
    // Each item's key the same 400 bytes.
    let keys = file_of(&[(root, 200, 400, 0, 0); 3], length);
    assert_eq!(read(&keys).unwrap_err(), Error::Aliased);
    // One key of 400 bytes, a part of the name of each of the two
    // children below it: the names are longer than the file.
    let names = file_of(
        &[(root, 200, 400, 0, 0), (0, 600, 1, 0, 0), (1, 601, 1, 0, 0)],
        length,
    );
    assert_eq!(read(&names).unwrap_err(), Error::Aliased);
    let one = file_of(&[(root, 200, 400, 0, 0), (0, 600, 1, 0, 0)], length);
    assert_eq!(read(&one).unwrap().names().len(), 2);
}

#[test]
fn a_table_of_more_items_than_are_read_is_refused() {
    let items = super::MOST_ITEMS + 1;
    let end = 24 + 8 + items * 24;
    let mut file = vec![0; end];
    file[..8].copy_from_slice(b"GVariant");
    file[16..20].copy_from_slice(&24_u32.to_le_bytes());
    file[20..24].copy_from_slice(&u32::try_from(end).unwrap().to_le_bytes());
    assert_eq!(read(&file).unwrap_err(), Error::TooMany);
}

#[test]
fn a_value_not_of_the_bookmark_s_type_or_form_is_refused() {
    let refused = Error::Value("(xssxbas)");
    assert_eq!(record(&[], Order::Little).unwrap_err(), refused);
    assert!(record(&[0; 9], Order::Little).is_err());
    let root = read(LITTLE).unwrap();
    let bookmarks = root.table("bookmarks").unwrap().unwrap();
    let (content, _) = bookmarks.value("https://www.gnome.org/").unwrap().unwrap();
    let good = record(content, Order::Little).unwrap();
    assert_eq!(good.tags, ["Favorites"]);
    // Every byte changed in turn: the record reads, or is refused, but
    // never panics, and a change to the time alone keeps the rest.
    for at in 0..content.len() {
        let mut changed = content.to_vec();
        changed[at] ^= 0xff;
        if let Ok(read) = record(&changed, Order::Little)
            && at < 8
        {
            assert_eq!(read.title, good.title);
        }
    }
    assert_eq!(
        Error::Value("x").to_string(),
        "a GVDB value is no x in GVariant's normal form"
    );
}

#[test]
fn an_array_of_strings_is_read_by_its_framing_offsets() {
    assert_eq!(strings(&[], Order::Little).unwrap(), Vec::<String>::new());
    assert_eq!(
        strings(b"a\0bc\0\x02\x05", Order::Little).unwrap(),
        ["a", "bc"]
    );
    assert!(strings(b"a\0\x09", Order::Little).is_err());
    assert!(strings(b"a\0\x03", Order::Little).is_err());
    assert!(strings(b"a\0\x00", Order::Little).is_err());
    assert!(strings(b"ab\x02", Order::Little).is_err());
    assert!(strings(b"a\0b\0\x04\x02", Order::Little).is_err());
    assert!(strings(b"\xff\0\x02", Order::Little).is_err());
    assert!(strings(b"a\0\x00\x03", Order::Little).is_err());
    let long = vec![b'a'; 300];
    let mut wide = long.clone();
    wide.push(0);
    wide.extend(301_u16.to_le_bytes());
    assert_eq!(strings(&wide, Order::Little).unwrap()[0].len(), 300);
    let mut big = long;
    big.push(0);
    big.extend(301_u16.to_be_bytes());
    assert_eq!(strings(&big, Order::Big).unwrap()[0].len(), 300);
}

#[test]
fn a_framing_offset_beyond_the_container_or_a_variant_without_its_type_is_refused() {
    assert!(super::offset(&[1], 0, 2, Order::Little).is_err());
    assert_eq!(super::offset_size(0x1_0000), 4);
    assert_eq!(super::offset_size(0x1_0000_0000), 8);
    assert!(super::variant(b"no nul").is_err());
    assert!(super::variant(b"x\0\xff").is_err());
    assert_eq!(
        super::int64(&[1; 7], Order::Little),
        Err(Error::Value("64-bit integer"))
    );
}
