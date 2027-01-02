// SPDX-License-Identifier: Apache-2.0

//! journald's files changed where a test needs them changed, as nobody but
//! a test -- or whoever was root -- would: the journal's tests' own reading
//! of the format, apart from the reader's (`atomos_journal::directory`), so
//! that a mistake in one is not the other's too. A file is its bytes in
//! memory, one of [`super`]'s fixtures copied; every offset is one the
//! fixture holds, and one that is not is a mistake of the test, which ends
//! it.

/// `at` as an index into a file in memory.
fn index(at: u64) -> usize {
    usize::try_from(at).expect("an offset in memory")
}

/// The little-endian number of eight bytes at `at`.
///
/// # Panics
///
/// Where the file holds no eight bytes there.
#[must_use]
pub fn number(bytes: &[u8], at: u64) -> u64 {
    let at = index(at);
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
}

/// `value` written as eight little-endian bytes at `at`.
pub fn put(bytes: &mut [u8], at: u64, value: u64) {
    let at = index(at);
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// `value` written as four little-endian bytes at `at`.
pub fn put32(bytes: &mut [u8], at: u64, value: u32) {
    let at = index(at);
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// Whether the file's offsets in entries and arrays are of 32 bits.
#[must_use]
pub fn compact(bytes: &[u8]) -> bool {
    bytes[12] & 16 != 0
}

/// The file's identity (`file_id`).
///
/// # Panics
///
/// Where the file is shorter than its header's identity.
#[must_use]
pub fn id(bytes: &[u8]) -> [u8; 16] {
    bytes[24..40].try_into().expect("sixteen bytes")
}

/// The offsets of the file's entries, in the order it holds them: every
/// object from the header to the tail walked, as journald appended them.
#[must_use]
pub fn entries(bytes: &[u8]) -> Vec<u64> {
    let tail = number(bytes, 136);
    let mut at = number(bytes, 88);
    let mut found = Vec::new();
    while at <= tail {
        if bytes[index(at)] == 3 {
            found.push(at);
        }
        at += (number(bytes, at + 8) + 7) & !7;
    }
    found
}

/// Where the entry at `entry` keeps the offset of its item `item`, and how
/// many bytes it is.
fn item_at(bytes: &[u8], entry: u64, item: u64) -> (u64, bool) {
    if compact(bytes) {
        (entry + 64 + 4 * item, true)
    } else {
        (entry + 64 + 16 * item, false)
    }
}

/// The offsets of the data objects of the entry at `entry`.
#[must_use]
pub fn items(bytes: &[u8], entry: u64) -> Vec<u64> {
    let size = number(bytes, entry + 8);
    let count = (size - 64) / if compact(bytes) { 4 } else { 16 };
    (0..count)
        .map(|item| match item_at(bytes, entry, item) {
            (at, true) => number(bytes, at) & 0xffff_ffff,
            (at, false) => number(bytes, at),
        })
        .collect()
}

/// The item `item` of the entry at `entry` pointed at `offset`.
///
/// # Panics
///
/// Where the file is compact and `offset` takes more than 32 bits.
pub fn point(bytes: &mut [u8], entry: u64, item: u64, offset: u64) {
    match item_at(bytes, entry, item) {
        (at, true) => put32(bytes, at, u32::try_from(offset).expect("32 bits")),
        (at, false) => put(bytes, at, offset),
    }
}

/// `object` put at the end of the file, at a multiple of eight, and where
/// it is: beyond the tail, where only an offset that names it reaches it.
pub fn appended(bytes: &mut Vec<u8>, object: &[u8]) -> u64 {
    bytes.resize(bytes.len().next_multiple_of(8), 0);
    let at = bytes.len() as u64;
    bytes.extend_from_slice(object);
    bytes.resize(bytes.len().next_multiple_of(8), 0);
    at
}

/// The file's first entry made anew, naming the data objects at `items`,
/// in that order: its object copied with those items, put at the end of
/// the file, and the first entry array's first item pointed at it.
///
/// # Panics
///
/// Where the file is compact and an offset takes more than 32 bits.
pub fn naming(bytes: &mut Vec<u8>, items: &[u64]) {
    let first = entries(bytes)[0];
    let start = index(first);
    let mut object = bytes[start..start + 64].to_vec();
    for item in items {
        if compact(bytes) {
            object.extend_from_slice(&u32::try_from(*item).expect("32 bits").to_le_bytes());
        } else {
            object.extend_from_slice(&item.to_le_bytes());
            object.extend_from_slice(&[0u8; 8]);
        }
    }
    let size = object.len() as u64;
    put(&mut object, 8, size);
    let at = appended(bytes, &object);
    let array = number(bytes, 176) + 24;
    if compact(bytes) {
        put32(bytes, array, u32::try_from(at).expect("32 bits"));
    } else {
        put(bytes, array, at);
    }
}

/// A data object of the file `bytes` holding `payload`, compressed as
/// `flags` say.
#[must_use]
pub fn data(bytes: &[u8], flags: u8, payload: &[u8]) -> Vec<u8> {
    let start = if compact(bytes) { 72 } else { 64 };
    let mut object = vec![0u8; start];
    object[0] = 1;
    object[1] = flags;
    object.extend_from_slice(payload);
    let size = object.len() as u64;
    put(&mut object, 8, size);
    object
}

/// The file as its header was when it counted `count` of its entries:
/// journald writes an entry and links it, then counts it.
///
/// # Panics
///
/// Where the header's tail array counts more than 32 bits hold, which no
/// fixture's does.
#[must_use]
pub fn counting(bytes: &[u8], count: u64) -> Vec<u8> {
    let mut earlier = bytes.to_vec();
    put(&mut earlier, 152, count);
    let tail_array = number(bytes, 256) >> 32;
    put32(
        &mut earlier,
        260,
        u32::try_from(tail_array.min(count)).expect("32 bits"),
    );
    earlier
}

/// The file with its entry `entry` received at `realtime`.
#[must_use]
pub fn received_at(bytes: &[u8], entry: usize, realtime: u64) -> Vec<u8> {
    let mut changed = bytes.to_vec();
    put(&mut changed, entries(bytes)[entry] + 24, realtime);
    changed
}

#[cfg(test)]
mod tests {
    use super::super::{ACTIVE, ARCHIVED, MONITOR, RESTARTED, UNSEALED, WIDE};
    use super::{
        appended, compact, counting, data, entries, id, items, naming, number, point, put32,
        received_at,
    };

    /// Every fixture, the compact ones and the one of 64 bits.
    const FIXTURES: [&[u8]; 6] = [ARCHIVED, ACTIVE, RESTARTED, WIDE, UNSEALED, MONITOR];

    /// The first item of the file's first entry array, as wide as the
    /// file's offsets are.
    fn first_arrayed(bytes: &[u8]) -> u64 {
        let at = number(bytes, 176) + 24;
        if compact(bytes) {
            number(bytes, at) & 0xffff_ffff
        } else {
            number(bytes, at)
        }
    }

    /// Verifies: roadmap M24.54.
    ///
    /// The entries found by walking a fixture's objects are as many as its
    /// header counts (`n_entries`), each an entry object; the fixtures are
    /// compact but for the one journald wrote with offsets of 64 bits, and
    /// each has an identity of its own. Technique: partition, the compact
    /// files and the wide one. Oracle: the header's own count and flags.
    #[test]
    fn each_fixture_s_entries_are_as_many_as_its_header_counts() {
        for fixture in FIXTURES {
            let found = entries(fixture);
            assert_eq!(u64::try_from(found.len()).ok(), Some(number(fixture, 152)));
            for at in found {
                assert_eq!(fixture[usize::try_from(at).expect("an offset")], 3);
            }
        }
        assert!(compact(ARCHIVED));
        assert!(!compact(WIDE));
        let mut ids: Vec<[u8; 16]> = FIXTURES.into_iter().map(id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), FIXTURES.len());
    }

    /// Verifies: roadmap M24.54.
    ///
    /// An entry's items name data objects; an item pointed elsewhere is
    /// read back there, and the entry's other items stay as they were.
    /// Technique: partition, a compact file and a wide one. Oracle: each
    /// object's kind (1, data) and the offset written.
    #[test]
    fn an_entry_s_items_name_its_data_and_one_pointed_elsewhere_is_read_there() {
        for fixture in [ARCHIVED, WIDE] {
            let first = entries(fixture)[0];
            let named = items(fixture, first);
            assert_ne!(named, Vec::<u64>::new());
            for at in &named {
                assert_eq!(fixture[usize::try_from(*at).expect("an offset")], 1);
            }
            let mut pointed = fixture.to_vec();
            point(&mut pointed, first, 0, 4096);
            let mut expected = named;
            expected[0] = 4096;
            assert_eq!(items(&pointed, first), expected);
        }
    }

    /// Verifies: roadmap M24.54.
    ///
    /// An object appended lies at the first multiple of eight past the
    /// file, and the file ends at a multiple of eight after it. Technique:
    /// boundary, a file one byte past a multiple of eight. Oracle: the
    /// format's alignment of objects.
    #[test]
    fn an_object_appended_lies_at_a_multiple_of_eight_past_the_file() {
        let mut bytes = vec![7u8; 17];
        let at = appended(&mut bytes, b"abc");
        assert_eq!(at, 24);
        assert_eq!(&bytes[17..24], &[0; 7]);
        assert_eq!(&bytes[24..27], b"abc");
        assert_eq!(bytes.len(), 32);
    }

    /// Verifies: roadmap M24.54.
    ///
    /// A data object holds its kind, its flags, its size and, after its
    /// header -- 72 bytes in a compact file, 64 in a wide one -- its
    /// payload. Technique: partition, a compact file and a wide one.
    /// Oracle: systemd's `DataObject`.
    #[test]
    fn a_data_object_holds_its_payload_after_its_header() {
        for (fixture, start) in [(ARCHIVED, 72), (WIDE, 64)] {
            let object = data(fixture, 4, b"NAME=value");
            assert_eq!((object[0], object[1]), (1, 4));
            assert_eq!(u64::try_from(object.len()).ok(), Some(number(&object, 8)));
            assert_eq!(&object[start..], b"NAME=value");
        }
    }

    /// Verifies: roadmap M24.54.
    ///
    /// The first entry made anew names the items given, in their order,
    /// and the first entry array's first item names it. Technique:
    /// partition, a compact file and a wide one. Oracle: the items and the
    /// array read back.
    #[test]
    fn the_first_entry_made_anew_names_the_items_given() {
        for fixture in [ARCHIVED, WIDE] {
            let mut bytes = fixture.to_vec();
            let given = items(fixture, entries(fixture)[1]);
            naming(&mut bytes, &given);
            let made = first_arrayed(&bytes);
            assert_ne!(made, entries(fixture)[0]);
            assert_eq!(items(&bytes, made), given);
            assert_eq!(entries(&bytes), entries(fixture));
        }
    }

    /// Verifies: roadmap M24.54.
    ///
    /// A header as it was when it counted fewer entries counts them, and
    /// its tail array no more than them; an entry received at another
    /// instant says it, and nothing else of the file changes. Technique:
    /// boundary, a count below the tail array's and one above it. Oracle:
    /// the header's fields and the entry's read back.
    #[test]
    fn a_count_and_an_instant_change_only_their_own_fields() {
        let tail_array = |bytes: &[u8]| number(bytes, 256) >> 32;
        assert_eq!(tail_array(ARCHIVED), 4);
        let fewer = counting(ARCHIVED, 2);
        assert_eq!((number(&fewer, 152), tail_array(&fewer)), (2, 2));
        let more = counting(ARCHIVED, 6);
        assert_eq!((number(&more, 152), tail_array(&more)), (6, 4));
        let at = entries(ARCHIVED)[1];
        let moved = received_at(ARCHIVED, 1, 42);
        assert_eq!(number(&moved, at + 24), 42);
        let mut back = moved;
        back[usize::try_from(at + 24).expect("an offset")..][..8]
            .copy_from_slice(&ARCHIVED[usize::try_from(at + 24).expect("an offset")..][..8]);
        assert_eq!(back, ARCHIVED);
        let mut four = vec![0u8; 8];
        put32(&mut four, 2, 0x0403_0201);
        assert_eq!(four, [0, 0, 1, 2, 3, 4, 0, 0]);
    }
}
