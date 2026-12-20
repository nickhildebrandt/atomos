// SPDX-License-Identifier: Apache-2.0

//! A whole journal file in memory, read as the journal's one reader of the
//! format reads it ([`atomos_journal::file`]): its [`Header`] checked, and
//! each object at its offset in the file's bytes. The verifier walks every
//! object of a file it holds whole; the format's rules, and every check
//! systemd makes before it trusts a byte, are the format's module's alone.

use atomos_journal::file::{Broken, Header, Kind, Object, Unreadable};

/// A journal file, its header read and checked.
#[derive(Debug)]
pub struct Journal<'a> {
    /// The whole file.
    bytes: &'a [u8],
    /// Its header.
    header: Header,
}

impl<'a> Journal<'a> {
    /// The journal file `bytes`, its header checked as journalctl checks it
    /// before it reads anything else (`journal_file_open` reading a file it
    /// does not write).
    ///
    /// # Errors
    ///
    /// [`Unreadable`], saying which check it fails.
    pub fn read(bytes: &'a [u8]) -> Result<Self, Unreadable> {
        let header = Header::read(bytes, bytes.len() as u64)?;
        Ok(Self { bytes, header })
    }

    /// Its header.
    #[must_use]
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The whole file.
    pub(super) fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The object at `offset`, of the kind `wanted` where one is wanted,
    /// checked as systemd checks every object it moves to.
    ///
    /// # Errors
    ///
    /// [`Broken`] at `offset`: no object there, or one that is not as the
    /// format says.
    pub(super) fn object(&self, offset: u64, wanted: Option<Kind>) -> Result<Object<'a>, Broken> {
        // An offset past the file's end is the format's "beyond the end",
        // asked of no bytes at all.
        let from = usize::try_from(offset)
            .ok()
            .and_then(|start| self.bytes.get(start..))
            .unwrap_or_default();
        self.header.object(offset, from, wanted)
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::file::{
        Kind, State, at, data, entry, entry_array, field, number as read, tag,
    };

    use super::super::tests::forging::{ACTIVE, ARCHIVED, Forged, UNSEALED, WIDE, number, of_kind};
    use super::Journal;

    /// The offset of a header's field.
    fn header(offset: usize) -> u64 {
        offset as u64
    }

    /// Why `bytes` are no journal file systemd reads.
    fn unread(bytes: &[u8]) -> String {
        Journal::read(bytes).expect_err("read").to_string()
    }

    /// Why the object at `offset` of `bytes` is not one, as `wanted`.
    fn refused(bytes: &[u8], offset: u64, wanted: Option<Kind>) -> String {
        Journal::read(bytes)
            .expect("a header")
            .object(offset, wanted)
            .expect_err("an object")
            .to_string()
    }

    /// Each of `cases` is no journal file, saying what its line says.
    fn each_unread(cases: Vec<(&str, Vec<u8>)>) {
        for (said, bytes) in cases {
            let unread = unread(&bytes);
            assert!(unread.starts_with(said), "said {unread:?}, not {said:?}");
        }
    }

    #[test]
    fn a_header_is_held_to_what_systemd_checks_before_it_reads_a_file() {
        let file = || Forged::of(ARCHIVED);
        let length = ARCHIVED.len() as u64;
        each_unread(vec![
            (
                "shorter than a header (No data available)",
                ARCHIVED[..200].to_vec(),
            ),
            (
                "no journal file's signature (Bad message)",
                file().byte(0, b'X').0,
            ),
            (
                "an incompatible flag systemd 257 does not read (Protocol not supported)",
                file()
                    .changed(header(at::INCOMPATIBLE), |flags| flags | 1 << 5)
                    .0,
            ),
            ("a state that is none", file().byte(header(at::STATE), 3).0),
            (
                "a header shorter than the least one holds",
                file().put(header(at::HEADER_SIZE), 200).0,
            ),
            (
                "sealed, with a header that counts no entry arrays",
                file().put(header(at::HEADER_SIZE), 232).0,
            ),
            (
                "a header and arena larger than the file",
                file().put(header(at::ARENA_SIZE), u64::MAX).0,
            ),
            (
                "a header and arena larger than the file",
                file().put(header(at::ARENA_SIZE), length).0,
            ),
            (
                "a tail object outside the arena",
                file().put(header(at::TAIL_OBJECT_OFFSET), 3).0,
            ),
            (
                "a tail object outside the arena",
                file().put(header(at::TAIL_OBJECT_OFFSET), length - 8).0,
            ),
            (
                "a hash table outside the arena",
                file().put(header(at::DATA_HASH_TABLE_SIZE), 0).0,
            ),
            (
                "a hash table outside the arena",
                file()
                    .put(header(at::FIELD_HASH_TABLE_OFFSET), 8)
                    .put(header(at::FIELD_HASH_TABLE_SIZE), 8)
                    .0,
            ),
            (
                "a hash table outside the arena",
                file().put(header(at::DATA_HASH_TABLE_SIZE), length).0,
            ),
            (
                "an entry array outside the arena",
                file().put(header(at::ENTRY_ARRAY_OFFSET), 3).0,
            ),
        ]);
    }

    #[test]
    fn every_offset_and_count_of_a_header_lies_inside_its_file() {
        let file = || Forged::of(ARCHIVED);
        let length = ARCHIVED.len() as u64;
        let tail_array = number(ARCHIVED, header(at::TAIL_ENTRY_ARRAY_OFFSET), 4);
        each_unread(vec![
            (
                "a tail entry array outside the arena",
                file().set(header(at::TAIL_ENTRY_ARRAY_OFFSET), 4, 3).0,
            ),
            (
                "a tail entry array outside the arena",
                file().put(header(at::ENTRY_ARRAY_OFFSET), tail_array + 8).0,
            ),
            (
                "a tail entry array outside the arena",
                file().put(header(at::ENTRY_ARRAY_OFFSET), 0).0,
            ),
            (
                "a tail entry array outside the arena",
                file().set(header(at::TAIL_ENTRY_ARRAY_ENTRIES), 4, 0).0,
            ),
            (
                "a tail entry array outside the arena",
                file()
                    .set(header(at::TAIL_ENTRY_ARRAY_ENTRIES), 4, u64::from(u32::MAX))
                    .0,
            ),
            (
                "a tail entry outside the arena",
                file().put(header(at::TAIL_ENTRY_OFFSET), 3).0,
            ),
            (
                "an entry's times in the header that do not say its tail entry",
                file()
                    .put(header(at::TAIL_ENTRY_BOOT_ID), 0)
                    .put(header(at::TAIL_ENTRY_BOOT_ID) + 8, 0)
                    .0,
            ),
            (
                "an entry's times in the header that do not say its tail entry",
                Forged::of(UNSEALED)
                    .emptied()
                    .put(header(at::HEAD_ENTRY_REALTIME), 1)
                    .0,
            ),
            (
                "a count of objects beyond what the arena holds",
                file().put(header(at::OBJECTS), length).0,
            ),
            (
                "a count of objects beyond what the arena holds",
                file()
                    .changed(header(at::DATA), |count| count + 1_000_000)
                    .0,
            ),
        ]);
        // A header shorter than systemd 257's: what it does not hold is not
        // asked of it.
        for size in [256, 264] {
            assert!(Journal::read(&file().put(header(at::HEADER_SIZE), size).0).is_ok());
        }
        // A file of no object at all, its hash tables none.
        assert!(Journal::read(&Forged::of(UNSEALED).emptied().0).is_ok());
    }

    #[test]
    fn an_object_is_read_only_where_the_file_holds_it_whole_and_as_its_kind_says() {
        let tags = of_kind(ARCHIVED, Kind::Tag);
        let entries = of_kind(ARCHIVED, Kind::Entry);
        let length = ARCHIVED.len() as u64;
        // Nothing past the last object but noughts: room to write one.
        let free = number(ARCHIVED, header(at::TAIL_OBJECT_OFFSET), 8) + 64;
        let file = || Forged::of(ARCHIVED);
        for (said, bytes, offset, wanted) in [
            ("any object at a non-64-bit boundary", file().0, 3, None),
            ("any object located in the file header", file().0, 8, None),
            (
                "an object beyond the end of the file",
                file().0,
                length - 8,
                None,
            ),
            (
                "an object larger than any file",
                file().byte(free, 7).put(free + 8, u64::MAX).0,
                free,
                None,
            ),
            (
                "an object beyond the end of the file",
                file().byte(free, 7).put(free + 8, length).0,
                free,
                None,
            ),
            ("an uninitialised object", file().0, free, None),
            (
                "an overly short object of size 8",
                file().put(free + 8, 8).0,
                free,
                None,
            ),
            (
                "an object of invalid type (9)",
                file().byte(free, 9).put(free + 8, 16).0,
                free,
                None,
            ),
            (
                "a tag object where a entry object is expected",
                file().0,
                tags[0],
                Some(Kind::Entry),
            ),
            (
                "a entry object of size 40, smaller than the least one (64)",
                file().put(entries[0] + 8, 40).0,
                entries[0],
                None,
            ),
        ] {
            let refused = refused(&bytes, offset, wanted);
            assert!(refused.ends_with(said), "said {refused:?}, not {said:?}");
        }
    }

    #[test]
    fn each_kind_of_object_is_held_to_what_systemd_checks_of_it() {
        let file = || Forged::of(ARCHIVED);
        let first = |kind| of_kind(ARCHIVED, kind)[0];
        let (data_object, field_object, entry_object) =
            (first(Kind::Data), first(Kind::Field), first(Kind::Entry));
        let field_at = |object: u64, offset: usize| object + offset as u64;
        each_refused(vec![
            (
                "bad data n_entries: 0",
                file().put(field_at(data_object, data::ENTRIES), 0),
                data_object,
            ),
            (
                "bad data size (<= 72): 72",
                file().put(data_object + 8, 72),
                data_object,
            ),
            (
                "invalid offset in a data object",
                file().put(field_at(data_object, data::NEXT_HASH_OFFSET), 3),
                data_object,
            ),
            (
                "bad field size (<= 40): 40",
                file().put(field_object + 8, 40),
                field_object,
            ),
            (
                "invalid offset in a field object",
                file().put(field_at(field_object, field::HEAD_DATA_OFFSET), 3),
                field_object,
            ),
            (
                "bad entry size (<= 64): 66",
                file().put(entry_object + 8, 66),
                entry_object,
            ),
            (
                "invalid number of items in an entry: 0",
                file().put(entry_object + 8, 64),
                entry_object,
            ),
            (
                "invalid entry seqnum: 0",
                file().put(field_at(entry_object, entry::SEQNUM), 0),
                entry_object,
            ),
            (
                "invalid entry realtime timestamp: 0",
                file().put(field_at(entry_object, entry::REALTIME), 0),
                entry_object,
            ),
            (
                "invalid entry monotonic timestamp: 36028797018963968",
                file().put(field_at(entry_object, entry::MONOTONIC), 1 << 55),
                entry_object,
            ),
            (
                "an entry with an empty boot ID",
                file()
                    .put(field_at(entry_object, entry::BOOT_ID), 0)
                    .put(field_at(entry_object, entry::BOOT_ID) + 8, 0),
                entry_object,
            ),
        ]);
    }

    #[test]
    fn tables_arrays_and_tags_are_held_to_what_systemd_checks_of_them() {
        let file = || Forged::of(ARCHIVED);
        let first = |kind| of_kind(ARCHIVED, kind)[0];
        let (array, tag_object) = (first(Kind::EntryArray), first(Kind::Tag));
        let table = first(Kind::DataHashTable);
        let field_at = |object: u64, offset: usize| object + offset as u64;
        each_refused(vec![
            (
                "invalid data hash table size: 24",
                file().put(table + 8, 24),
                table,
            ),
            (
                "invalid data hash table size: 16",
                file().put(table + 8, 16),
                table,
            ),
            (
                "invalid object entry array size: 26",
                file().put(array + 8, 26),
                array,
            ),
            (
                "invalid object entry array size: 24",
                file().put(array + 8, 24),
                array,
            ),
            (
                "invalid object entry array next_entry_array_offset: 3",
                file().put(field_at(array, entry_array::NEXT), 3),
                array,
            ),
            (
                &format!("invalid object entry array next_entry_array_offset: {array}"),
                file().put(field_at(array, entry_array::NEXT), array),
                array,
            ),
            (
                "invalid object tag size: 72",
                file().put(tag_object + 8, 72),
                tag_object,
            ),
            (
                "invalid object tag epoch: 36028797018963968",
                file().put(field_at(tag_object, tag::EPOCH), 1 << 55),
                tag_object,
            ),
        ]);
    }

    #[test]
    fn every_object_of_a_wide_file_reads_as_one_its_items_of_64_bits() {
        let wide = Journal::read(WIDE).expect("a header");
        assert!(!wide.header().compact() && wide.header().data_payload_offset() == 64);
        for offset in of_kind(WIDE, Kind::EntryArray) {
            let array = wide
                .object(offset, Some(Kind::EntryArray))
                .expect("an array");
            assert_eq!(array.entry_array_len(), (array.size() - 24) / 8);
        }
    }

    /// Each of `cases` -- a forged file and an offset in it -- holds no
    /// object there, saying what its line says.
    fn each_refused(cases: Vec<(&str, Forged, u64)>) {
        for (said, forged, offset) in cases {
            let refused = refused(&forged.0, offset, None);
            assert!(refused.ends_with(said), "said {refused:?}, not {said:?}");
        }
    }

    #[test]
    fn every_state_and_kind_is_said_as_systemd_says_it() {
        let states = [ARCHIVED, ACTIVE].map(|bytes| {
            Journal::read(bytes)
                .expect("a header")
                .header()
                .state()
                .word()
        });
        assert_eq!(states, ["ARCHIVED", "OFFLINE"]);
        let online = Forged::of(ACTIVE).byte(header(at::STATE), 1);
        let state = Journal::read(&online.0).expect("a header").header().state();
        assert_eq!((state, state.word()), (State::Online, "ONLINE"));
        let words: Vec<&str> = (0..=8).filter_map(Kind::of).map(Kind::word).collect();
        assert_eq!(
            words,
            [
                "data",
                "field",
                "entry",
                "data hash table",
                "field hash table",
                "entry array",
                "tag"
            ]
        );
        // A number past the end of what holds it reads as nought.
        assert_eq!(read::<8>(&[1, 2], 0), 0);
        assert_eq!(read::<2>(&[1, 2], 0), 0x0201);
    }
}
