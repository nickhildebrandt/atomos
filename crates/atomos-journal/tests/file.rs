// SPDX-License-Identifier: Apache-2.0

//! The reader of the journal's file format held to the checks systemd
//! 257.13 makes before it trusts a byte (`journal_file_verify_header`,
//! `journal_file_move_to_object`, `check_object_header`, `check_object`).
//!
//! Technique: equivalence partitioning with boundary values, one forged
//! header or object per check -- the least that passes beside the first
//! that fails it. Oracle: systemd's own conditions and words, which the
//! reader states as it does; the shipper's tests read journald's real files
//! through it (`atomos-node`).

use atomos_journal::file::{
    Broken, COMPRESSED, COMPRESSIONS, HEADER, Header, Kind, OBJECT_HEADER, Object, State,
    Unreadable, at, compatible, compression, data, entry, entry_array, field, incompatible,
    object_size, padded, tag,
};

/// The arena of a forged file: room for every object a test places.
const ARENA: u64 = 4096;

/// Where a forged object is placed: the first offset after the header.
const FIRST: u64 = HEADER as u64;

/// A header systemd 257 opens: its signature, its size, an arena, and
/// nothing in it yet -- every offset and count nought.
fn header() -> [u8; HEADER] {
    let mut bytes = [0u8; HEADER];
    bytes[at::SIGNATURE..at::SIGNATURE + 8].copy_from_slice(b"LPKSHHRH");
    bytes[at::STATE] = 1;
    put(&mut bytes, at::HEADER_SIZE, FIRST);
    put(&mut bytes, at::ARENA_SIZE, ARENA);
    bytes
}

/// `value` written little-endian at `at`, eight bytes.
fn put(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// `value` written little-endian at `at`, four bytes.
fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// A change made to a header before it is read.
type Change = fn(&mut [u8; HEADER]);

/// The header `bytes` read from a file as long as it and its arena say.
fn read(bytes: &[u8]) -> Result<Header, Unreadable> {
    Header::read(bytes, FIRST + ARENA)
}

/// The header of [`header`] changed by `change`, refused: why.
fn refused(change: impl FnOnce(&mut [u8; HEADER])) -> &'static str {
    let mut bytes = header();
    change(&mut bytes);
    read(&bytes).expect_err("refused").why
}

/// A compact file's header where `compact`, a plain one where not.
fn opened(compact: bool) -> Header {
    let mut bytes = header();
    if compact {
        put32(&mut bytes, at::INCOMPATIBLE, incompatible::COMPACT);
    }
    read(&bytes).expect("opened")
}

/// An object of `kind`, `size` bytes, with its header said.
fn object(kind: u8, size: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; usize::try_from(size.max(OBJECT_HEADER)).expect("small")];
    bytes[0] = kind;
    put(&mut bytes, 8, size);
    bytes
}

/// The object `bytes` read at [`FIRST`] in a plain file, as `wanted`.
fn at_first(bytes: &[u8], wanted: Option<Kind>) -> Result<Object<'_>, Broken> {
    opened(false).object(FIRST, bytes, wanted)
}

/// Why the object `bytes` at [`FIRST`] in a plain file is refused.
fn broken(bytes: &[u8]) -> String {
    let refusal = at_first(bytes, None).expect_err("refused");
    assert_eq!(refusal.at, FIRST, "{}", refusal.why);
    refusal.why
}

/// An entry of `items` items, each the offset of a data object, in a plain
/// file: its seqnum, its times and its boot ID filled as journald fills
/// them.
fn entry_of(items: &[u64]) -> Vec<u8> {
    let mut bytes = object(Kind::Entry as u8, 64 + 16 * items.len() as u64);
    put(&mut bytes, entry::SEQNUM, 1);
    put(&mut bytes, entry::REALTIME, 1_766_400_000_000_000);
    put(&mut bytes, entry::MONOTONIC, 5_000_000);
    bytes[entry::BOOT_ID] = 0x42;
    for (index, item) in items.iter().enumerate() {
        put(&mut bytes, 64 + 16 * index, *item);
    }
    bytes
}

/// Verifies: REQ-OBSERVE-24.
///
/// An object's compression flags are systemd's (`OBJECT_COMPRESSED_XZ`
/// 1, `_LZ4` 2, `_ZSTD` 4, `_OBJECT_COMPRESSED_MASK` 7), named once: the
/// table the header is checked by and the mask every lookup and unpacking
/// reads are those names, each paired with the header's flag systemd
/// pairs it with. Technique: partition, one row per compression. Oracle:
/// systemd 257.13's `journal-def.h`.
#[test]
fn each_compression_of_an_object_is_systemd_s_flag_and_needs_its_header_s() {
    assert_eq!(
        [compression::XZ, compression::LZ4, compression::ZSTD],
        [1, 2, 4]
    );
    assert_eq!(COMPRESSED, 0b111);
    assert_eq!(
        COMPRESSIONS,
        [
            (compression::XZ, incompatible::COMPRESSED_XZ, "XZ"),
            (compression::LZ4, incompatible::COMPRESSED_LZ4, "LZ4"),
            (compression::ZSTD, incompatible::COMPRESSED_ZSTD, "ZSTD"),
        ]
    );
    assert_eq!(
        COMPRESSIONS
            .iter()
            .fold(0, |mask, (flag, _, _)| mask | flag),
        COMPRESSED
    );
}

#[test]
fn a_header_with_nothing_in_it_yet_opens_and_says_what_it_holds() {
    let read = read(&header()).expect("opened");
    assert_eq!(read.state(), State::Online);
    assert_eq!(read.header_size(), FIRST);
    assert_eq!(read.length(), FIRST + ARENA);
    assert_eq!(read.entries(), 0);
    assert_eq!(read.entry_array_offset(), 0);
    assert_eq!(read.tail_object_offset(), 0);
    assert_eq!(read.incompatible(), 0);
    assert!(!read.compact());
    assert!(read.contains(at::TAIL_ENTRY_OFFSET, 8));
    assert!(!read.contains(at::TAIL_ENTRY_OFFSET, 9));
    assert_eq!(read.header_bytes(at::SIGNATURE, 8), b"LPKSHHRH");
    assert_eq!(read.field(at::ARENA_SIZE), ARENA);
    // Each state journald writes, by the word journalctl says it with.
    for (byte, state, word) in [
        (0, State::Offline, "OFFLINE"),
        (1, State::Online, "ONLINE"),
        (2, State::Archived, "ARCHIVED"),
    ] {
        let mut bytes = header();
        bytes[at::STATE] = byte;
        let read = self::read(&bytes).expect("opened");
        assert_eq!(read.state(), state);
        assert_eq!(state.word(), word);
    }
}

#[test]
fn a_header_systemd_would_not_open_is_refused_with_its_reason() {
    // Shorter than the least header, by the file and by the bytes read.
    for (bytes, length) in [(&header()[..], 207), (&header()[..207], FIRST + ARENA)] {
        let refusal = Header::read(bytes, length).expect_err("refused");
        assert_eq!(
            refusal.to_string(),
            "shorter than a header (No data available)"
        );
    }
    // A file shorter than the header systemd 257 lays out, its least held.
    let short = Header::read(&header()[..208], 208).expect_err("its arena beyond");
    assert_eq!(short.why, "a header and arena larger than the file");
    let cases: &[(&str, Change)] = &[
        ("no journal file's signature", |bytes| bytes[0] = b'X'),
        ("an incompatible flag systemd 257 does not read", |bytes| {
            put32(bytes, at::INCOMPATIBLE, 1 << 5);
        }),
        ("a state that is none", |bytes| bytes[at::STATE] = 3),
        ("a header shorter than the least one holds", |bytes| {
            put(bytes, at::HEADER_SIZE, 200);
        }),
        (
            "sealed, with a header that counts no entry arrays",
            |bytes| {
                put32(bytes, at::COMPATIBLE, compatible::SEALED);
                put(bytes, at::HEADER_SIZE, 232);
            },
        ),
        ("a header and arena larger than the file", |bytes| {
            put(bytes, at::ARENA_SIZE, ARENA + 8);
        }),
        ("a header and arena larger than the file", |bytes| {
            put(bytes, at::ARENA_SIZE, u64::MAX);
        }),
        ("a tail object outside the arena", |bytes| {
            put(bytes, at::TAIL_OBJECT_OFFSET, FIRST + 4);
        }),
        ("a tail object outside the arena", |bytes| {
            put(bytes, at::TAIL_OBJECT_OFFSET, 256);
        }),
        ("a tail object outside the arena", |bytes| {
            put(bytes, at::TAIL_OBJECT_OFFSET, FIRST + ARENA - 8);
        }),
        ("a hash table outside the arena", |bytes| {
            put(bytes, at::DATA_HASH_TABLE_OFFSET, FIRST);
        }),
        ("a hash table outside the arena", |bytes| {
            put(bytes, at::FIELD_HASH_TABLE_OFFSET, 8);
            put(bytes, at::FIELD_HASH_TABLE_SIZE, 16);
        }),
        ("a hash table outside the arena", |bytes| {
            put(bytes, at::TAIL_OBJECT_OFFSET, FIRST);
            put(bytes, at::DATA_HASH_TABLE_OFFSET, FIRST + OBJECT_HEADER);
            put(bytes, at::DATA_HASH_TABLE_SIZE, ARENA + 16);
        }),
        ("an entry array outside the arena", |bytes| {
            put(bytes, at::ENTRY_ARRAY_OFFSET, FIRST);
        }),
        ("a tail entry array outside the arena", |bytes| {
            put32(bytes, at::TAIL_ENTRY_ARRAY_ENTRIES, 1);
        }),
        ("a tail entry outside the arena", |bytes| {
            put(bytes, at::TAIL_ENTRY_OFFSET, FIRST);
        }),
        (
            "an entry's times in the header that do not say its tail entry",
            |bytes| put(bytes, at::HEAD_ENTRY_REALTIME, 1),
        ),
        ("a count of objects beyond what the arena holds", |bytes| {
            put(bytes, at::OBJECTS, ARENA / 16 + 1);
        }),
        ("a count of objects beyond what the arena holds", |bytes| {
            put(bytes, at::ENTRIES, 1);
        }),
    ];
    for (why, change) in cases {
        assert_eq!(refused(*change), *why);
    }
    let refusal = read(&{
        let mut bytes = header();
        put32(&mut bytes, at::INCOMPATIBLE, 1 << 5);
        bytes
    })
    .expect_err("refused");
    assert_eq!(refusal.errno, "Protocol not supported");
}

#[test]
fn a_header_with_its_tables_its_arrays_and_its_tail_entry_said_opens() {
    // A file that holds an entry: its tail object, both hash tables, the
    // entry array, the tail entry array and the tail entry, each inside the
    // arena, and the header's times the tail entry's.
    let mut bytes = header();
    let tail = FIRST + 512;
    put(&mut bytes, at::TAIL_OBJECT_OFFSET, tail);
    put(
        &mut bytes,
        at::DATA_HASH_TABLE_OFFSET,
        FIRST + OBJECT_HEADER,
    );
    put(&mut bytes, at::DATA_HASH_TABLE_SIZE, 64);
    put(&mut bytes, at::FIELD_HASH_TABLE_OFFSET, FIRST + 96);
    put(&mut bytes, at::FIELD_HASH_TABLE_SIZE, 32);
    put(&mut bytes, at::ENTRY_ARRAY_OFFSET, FIRST + 256);
    put32(&mut bytes, at::TAIL_ENTRY_ARRAY_OFFSET, 528);
    put32(&mut bytes, at::TAIL_ENTRY_ARRAY_ENTRIES, 1);
    put(&mut bytes, at::TAIL_ENTRY_OFFSET, tail);
    bytes[at::TAIL_ENTRY_BOOT_ID] = 0x42;
    put32(&mut bytes, at::COMPATIBLE, compatible::TAIL_ENTRY_BOOT_ID);
    put(&mut bytes, at::HEAD_ENTRY_REALTIME, 1_766_400_000_000_000);
    put(&mut bytes, at::TAIL_ENTRY_REALTIME, 1_766_400_000_000_000);
    put(&mut bytes, at::TAIL_ENTRY_MONOTONIC, 5_000_000);
    put(&mut bytes, at::OBJECTS, 6);
    put(&mut bytes, at::ENTRIES, 1);
    put(&mut bytes, at::ENTRY_ARRAYS, 1);
    let read = read(&bytes).expect("opened");
    assert_eq!(read.tail_object_offset(), tail);
    assert_eq!(read.entries(), 1);
    // The tail entry with no boot ID is no tail entry journald writes.
    bytes[at::TAIL_ENTRY_BOOT_ID] = 0;
    assert_eq!(
        self::read(&bytes).expect_err("refused").why,
        "an entry's times in the header that do not say its tail entry"
    );
    // A header of systemd 251, before the tail entry array and the tail
    // entry: neither is asked of it, and one that sets the boot-ID flag
    // with none filled in opens as an empty file of systemd 257 does not.
    let mut older = header();
    put(&mut older, at::HEADER_SIZE, 256);
    assert!(
        !self::read(&older)
            .expect("opened")
            .contains(at::TAIL_ENTRY_ARRAY_OFFSET, 4)
    );
    let mut flagged = header();
    put32(&mut flagged, at::COMPATIBLE, compatible::TAIL_ENTRY_BOOT_ID);
    assert!(self::read(&flagged).is_ok());
    flagged[at::TAIL_ENTRY_BOOT_ID] = 1;
    assert_eq!(
        self::read(&flagged).expect_err("refused").why,
        "an entry's times in the header that do not say its tail entry"
    );
    // Sealed, with the count of entry arrays held: opened, and read alike.
    let mut sealed = header();
    put32(&mut sealed, at::COMPATIBLE, compatible::SEALED);
    assert!(self::read(&sealed).is_ok());
}

#[test]
fn an_object_is_read_only_where_one_can_be_and_as_its_header_says() {
    let read = opened(false);
    let data = object(Kind::Data as u8, 67);
    for (offset, wanted, why) in [
        (FIRST + 4, None, "any object at a non-64-bit boundary"),
        (
            FIRST + 4,
            Some(Kind::Data),
            "data object at a non-64-bit boundary",
        ),
        (
            FIRST - 8,
            Some(Kind::Entry),
            "entry object located in the file header",
        ),
    ] {
        let refusal = read.object(offset, &data, wanted).expect_err("refused");
        assert_eq!((refusal.at, refusal.why.as_str()), (offset, why));
        assert_eq!(read.placed(offset, wanted).expect_err("refused").why, why);
    }
    assert!(read.placed(FIRST, None).is_ok());
    // Fewer bytes than an object's header, and an object no file holds.
    assert_eq!(broken(&data[..8]), "an object beyond the end of the file");
    let far = u64::MAX - 7;
    assert_eq!(
        read.object(far, &data, None).expect_err("refused").why,
        "an object larger than any file"
    );
    // What its header says of it.
    for (bytes, why) in [
        (object(1, 0), "an uninitialised object"),
        (object(1, 8), "an overly short object of size 8"),
        (object(9, 16), "an object of invalid type (9)"),
        (object(0, 16), "an object of invalid type (0)"),
        (
            object(Kind::Data as u8, 40),
            "a data object of size 40, smaller than the least one (64)",
        ),
        (
            object(Kind::Field as u8, 32),
            "a field object of size 32, smaller than the least one (40)",
        ),
        (
            object(Kind::Entry as u8, 48),
            "a entry object of size 48, smaller than the least one (64)",
        ),
        (
            object(Kind::Tag as u8, 56),
            "a tag object of size 56, smaller than the least one (64)",
        ),
        (
            object(Kind::EntryArray as u8, 16),
            "a entry array object of size 16, smaller than the least one (24)",
        ),
    ] {
        assert_eq!(broken(&bytes), why);
    }
    // Larger than the bytes there are.
    assert_eq!(
        broken(&object(Kind::Data as u8, 4096)[..67]),
        "an object beyond the end of the file"
    );
    // Another kind than the one wanted.
    assert_eq!(
        at_first(&entry_of(&[FIRST]), Some(Kind::Data))
            .expect_err("refused")
            .why,
        "a entry object where a data object is expected"
    );
    assert_eq!(object_size(&data), 67);
    assert_eq!(object_size(&data[..12]), 0);
}

#[test]
fn every_kind_of_object_is_held_to_systemd_s_checks_of_it() {
    // Data: its payload after its fixed fields, its offsets aligned, and a
    // first entry where it counts entries.
    let mut data = object(Kind::Data as u8, 67);
    data[64..].copy_from_slice(b"A=b");
    let read = at_first(&data, Some(Kind::Data)).expect("a data object");
    assert_eq!(
        (read.offset(), read.kind(), read.flags(), read.size()),
        (FIRST, Kind::Data, 0, 67)
    );
    assert_eq!(read.payload(), b"A=b");
    assert_eq!(read.bytes(), &data[..]);
    put(&mut data, data::ENTRIES, 1);
    assert_eq!(broken(&data), "bad data n_entries: 1");
    put(&mut data, data::ENTRY_OFFSET, FIRST);
    assert!(at_first(&data, None).is_ok());
    put(&mut data, data::NEXT_FIELD_OFFSET, 3);
    assert_eq!(broken(&data), "invalid offset in a data object");
    assert_eq!(
        broken(&object(Kind::Data as u8, 64)),
        "bad data size (<= 64): 64"
    );
    // Field.
    let mut named = object(Kind::Field as u8, 48);
    assert_eq!(
        at_first(&named, Some(Kind::Field))
            .expect("a field")
            .payload(),
        [0_u8; 0]
    );
    put(&mut named, field::HEAD_DATA_OFFSET, 12);
    assert_eq!(broken(&named), "invalid offset in a field object");
    assert_eq!(
        broken(&object(Kind::Field as u8, 40)),
        "bad field size (<= 40): 40"
    );
    // The hash tables: whole items of sixteen bytes, and at least one.
    for kind in [Kind::DataHashTable, Kind::FieldHashTable] {
        assert!(at_first(&object(kind as u8, 48), Some(kind)).is_ok());
        for size in [16, 24] {
            assert_eq!(
                broken(&object(kind as u8, size)),
                format!("invalid {} size: {size}", kind.word())
            );
        }
    }
    // Entry array: whole items, at least one, and the next one further on.
    let mut array = object(Kind::EntryArray as u8, 40);
    put(&mut array, 24, FIRST + 64);
    put(&mut array, 32, FIRST + 128);
    let read = at_first(&array, Some(Kind::EntryArray)).expect("an entry array");
    assert_eq!(read.entry_array_len(), 2);
    assert_eq!(
        [read.entry_array_item(0), read.entry_array_item(1)],
        [FIRST + 64, FIRST + 128]
    );
    for (next, why) in [
        (3, "invalid object entry array next_entry_array_offset: 3"),
        (
            FIRST,
            "invalid object entry array next_entry_array_offset: 272",
        ),
    ] {
        put(&mut array, entry_array::NEXT, next);
        assert_eq!(broken(&array), why);
    }
    put(&mut array, entry_array::NEXT, FIRST + 512);
    assert!(at_first(&array, None).is_ok());
    for size in [24, 28] {
        assert_eq!(
            broken(&object(Kind::EntryArray as u8, size)),
            format!("invalid object entry array size: {size}")
        );
    }
    // Tag: its one size and an epoch a journal holds.
    let mut sealed = object(Kind::Tag as u8, 64);
    assert!(at_first(&sealed, Some(Kind::Tag)).is_ok());
    put(&mut sealed, tag::EPOCH, 1 << 55);
    assert_eq!(
        broken(&sealed),
        "invalid object tag epoch: 36028797018963968"
    );
    assert_eq!(
        broken(&object(Kind::Tag as u8, 72)),
        "invalid object tag size: 72"
    );
}

#[test]
fn an_entry_is_held_to_its_items_its_seqnum_its_times_and_its_boot() {
    let whole = entry_of(&[FIRST + 64, FIRST + 128]);
    let read = at_first(&whole, Some(Kind::Entry)).expect("an entry");
    assert_eq!(
        read.entry_items().collect::<Vec<_>>(),
        [FIRST + 64, FIRST + 128]
    );
    assert_eq!(read.field(entry::SEQNUM), 1);
    let mut ragged = object(Kind::Entry as u8, 72);
    put(&mut ragged, entry::SEQNUM, 1);
    assert_eq!(broken(&ragged), "bad entry size (<= 64): 72");
    assert_eq!(
        broken(&object(Kind::Entry as u8, 64)),
        "invalid number of items in an entry: 0"
    );
    for (at, value, why) in [
        (entry::SEQNUM, 0, "invalid entry seqnum: 0".to_owned()),
        (
            entry::REALTIME,
            0,
            "invalid entry realtime timestamp: 0".to_owned(),
        ),
        (
            entry::REALTIME,
            1 << 55,
            format!("invalid entry realtime timestamp: {}", 1u64 << 55),
        ),
        (
            entry::MONOTONIC,
            1 << 55,
            format!("invalid entry monotonic timestamp: {}", 1u64 << 55),
        ),
    ] {
        let mut changed = whole.clone();
        put(&mut changed, at, value);
        assert_eq!(broken(&changed), why);
    }
    let mut bootless = whole;
    bootless[entry::BOOT_ID] = 0;
    assert_eq!(broken(&bootless), "an entry with an empty boot ID");
}

#[test]
fn a_compact_file_s_offsets_are_of_thirty_two_bits() {
    let read = opened(true);
    assert!(read.compact());
    // A data object's payload after the tail entry array's offset and count.
    let mut data = object(Kind::Data as u8, 75);
    data[72..].copy_from_slice(b"A=b");
    assert_eq!(
        read.object(FIRST, &data, None)
            .expect("a data object")
            .payload(),
        b"A=b"
    );
    let short = object(Kind::Data as u8, 72);
    assert_eq!(
        read.object(FIRST, &short, None).expect_err("refused").why,
        "bad data size (<= 72): 72"
    );
    assert_eq!(
        read.object(FIRST, &object(Kind::Data as u8, 64), None)
            .expect_err("refused")
            .why,
        "a data object of size 64, smaller than the least one (72)"
    );
    // An entry's items and an entry array's, four bytes each.
    let mut entry = object(Kind::Entry as u8, 72);
    put(&mut entry, entry::SEQNUM, 1);
    put(&mut entry, entry::REALTIME, 1_766_400_000_000_000);
    entry[entry::BOOT_ID] = 0x42;
    put32(&mut entry, 64, 336);
    put32(&mut entry, 68, 400);
    let items: Vec<u64> = read
        .object(FIRST, &entry, Some(Kind::Entry))
        .expect("an entry")
        .entry_items()
        .collect();
    assert_eq!(items, [336, 400]);
    let ragged = {
        let mut ragged = entry.clone();
        put(&mut ragged, 8, 70);
        ragged.truncate(70);
        ragged
    };
    assert_eq!(
        read.object(FIRST, &ragged, None).expect_err("refused").why,
        "bad entry size (<= 64): 70"
    );
    let mut array = object(Kind::EntryArray as u8, 32);
    put32(&mut array, 24, 336);
    put32(&mut array, 28, 400);
    let listed = read.object(FIRST, &array, None).expect("an entry array");
    assert_eq!(listed.entry_array_len(), 2);
    assert_eq!(
        [listed.entry_array_item(0), listed.entry_array_item(1)],
        [336, 400]
    );
    assert_eq!(
        read.object(FIRST, &object(Kind::EntryArray as u8, 26), None)
            .expect_err("refused")
            .why,
        "invalid object entry array size: 26"
    );
}

#[test]
fn every_kind_is_named_as_systemd_names_it_and_a_refusal_says_where() {
    for (byte, kind, word) in [
        (1, Kind::Data, "data"),
        (2, Kind::Field, "field"),
        (3, Kind::Entry, "entry"),
        (4, Kind::DataHashTable, "data hash table"),
        (5, Kind::FieldHashTable, "field hash table"),
        (6, Kind::EntryArray, "entry array"),
        (7, Kind::Tag, "tag"),
    ] {
        assert_eq!(Kind::of(byte), Some(kind));
        assert_eq!(kind.word(), word);
    }
    assert_eq!(Kind::of(8), None);
    let refusal = broken(&object(1, 0));
    let at = Broken {
        at: FIRST,
        why: refusal,
    };
    assert_eq!(at.to_string(), "000110: an uninitialised object");
    assert_eq!([padded(0), padded(1), padded(8), padded(9)], [0, 8, 8, 16]);
}
