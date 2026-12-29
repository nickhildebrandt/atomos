// SPDX-License-Identifier: Apache-2.0

//! Directory listings: the names, and which inode each one refers to.
//!
//! A listing is a run of **headers, each followed by up to 256 entries**. The
//! header carries what those entries have in common — the metadata block their
//! inodes live in, and a base inode number — and each entry then stores only
//! the difference. That is where the format's compactness comes from, and it
//! is also where its constraints come from: a new header must be started
//! whenever the next entry's inode is in a different metadata block, or is
//! more than 32767 away from the base, or when 256 entries have been written.
//!
//! **Entries are sorted by name**, as bytes. The kernel's lookup does a binary
//! search over them, so an unsorted listing is not a cosmetic problem: it is a
//! directory in which some files cannot be found.

use super::inode::EntryType;

/// A name a directory listing cannot hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "a directory entry name of {length} bytes; the kernel reads at most 256, and an empty name \
     is not a name"
)]
pub struct Unnameable {
    /// How long the name is.
    pub length: usize,
}

/// The most entries one header may describe. The count field stores one less
/// than the number of entries, in a byte's worth of range.
const ENTRIES_PER_HEADER: usize = 256;

/// One name in a directory.
#[derive(Debug, Clone)]
pub(super) struct Entry {
    /// The name, as bytes. Not a `String`: a filesystem name is a byte string
    /// that is usually UTF-8, and an image that refused the exceptions would
    /// refuse trees Debian actually ships.
    pub name: Vec<u8>,
    /// Which metadata block of the inode table the inode is in.
    pub inode_block: u32,
    /// How far into that block.
    pub inode_offset: u16,
    /// The inode's number.
    pub inode_number: u32,
    /// What it is, as the basic type number.
    pub kind: EntryType,
}

/// Encode one directory's listing.
///
/// The entries are sorted here rather than being required to arrive sorted:
/// the ordering is a property of the format, not of the caller, and a caller
/// who got it wrong would produce a directory whose contents cannot all be
/// looked up.
///
/// # Errors
///
/// [`Unnameable`], if a name is longer than the format's field, or empty.
pub(super) fn encode(entries: &mut [Entry]) -> Result<Vec<u8>, Unnameable> {
    entries.sort_by(|a, b| a.name.cmp(&b.name));

    let mut out = Vec::new();
    let mut run: Option<Run<'_>> = None;
    for entry in entries.iter() {
        let name_size = name_size(&entry.name)?;
        if let Some(open) = &mut run
            && open.take(entry, name_size)
        {
            continue;
        }
        if let Some(full) = run.replace(Run::new(entry, name_size)) {
            full.write(&mut out);
        }
    }
    if let Some(last) = run {
        last.write(&mut out);
    }
    Ok(out)
}

/// A name's length as its entry stores it, one less than its bytes: a name
/// of 1 to 256 bytes, the most the kernel reads (`SQUASHFS_NAME_LEN`), which
/// is exactly what eight bits hold. Made once here and carried, so that the
/// field is never narrowed from a length.
fn name_size(name: &[u8]) -> Result<u8, Unnameable> {
    name.len()
        .checked_sub(1)
        .and_then(|size| u8::try_from(size).ok())
        .ok_or(Unnameable { length: name.len() })
}

/// One header and the entries it describes, each field proven to fit where
/// it was made.
struct Run<'e> {
    /// The first entry: its block and its inode number are the header's.
    first: &'e Entry,
    /// How many entries follow the first: the header's count, which stores
    /// one less than the entries it describes, at most 255
    /// (`SQUASHFS_DIR_COUNT` entries).
    beyond_first: u8,
    /// Every entry, with its inode number's difference from the first's and
    /// its name's size.
    listed: Vec<(&'e Entry, i16, u8)>,
}

impl<'e> Run<'e> {
    /// A run that begins with `first`.
    fn new(first: &'e Entry, name_size: u8) -> Self {
        let mut listed = Vec::with_capacity(ENTRIES_PER_HEADER);
        listed.push((first, 0, name_size));
        Self {
            first,
            beyond_first: 0,
            listed,
        }
    }

    /// Take `next` into the run where it can share the header, and say
    /// whether it did.
    fn take(&mut self, next: &'e Entry, name_size: u8) -> bool {
        let Some((beyond_first, difference)) = belongs_with(self.first, next, self.beyond_first)
        else {
            return false;
        };
        self.beyond_first = beyond_first;
        self.listed.push((next, difference, name_size));
        true
    }

    /// Write the header and its entries.
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&u32::from(self.beyond_first).to_le_bytes());
        out.extend_from_slice(&self.first.inode_block.to_le_bytes());
        out.extend_from_slice(&self.first.inode_number.to_le_bytes());
        for (entry, difference, name_size) in &self.listed {
            out.extend_from_slice(&entry.inode_offset.to_le_bytes());
            out.extend_from_slice(&difference.to_le_bytes());
            out.extend_from_slice(&entry.kind.number().to_le_bytes());
            out.extend_from_slice(&u16::from(*name_size).to_le_bytes());
            out.extend_from_slice(&entry.name);
        }
    }
}

/// Whether an entry can share a header with the run that has begun, `so_far`
/// entries beyond its first: the header's count with it, and its difference
/// from the first's inode number, where it can.
///
/// Three conditions, and all three are the format's rather than ours: the same
/// metadata block, an inode number within a signed 16-bit difference, and
/// no more than 256 entries -- a count that still fits its eight bits.
fn belongs_with(first: &Entry, next: &Entry, so_far: u8) -> Option<(u8, i16)> {
    if first.inode_block != next.inode_block {
        return None;
    }
    let beyond_first = so_far.checked_add(1)?;
    let difference =
        i16::try_from(i64::from(next.inode_number) - i64::from(first.inode_number)).ok()?;
    Some((beyond_first, difference))
}

#[cfg(test)]
mod tests {
    //! Read back against the format description: header, then entries, with
    //! each field where the structure says it is.

    use super::{ENTRIES_PER_HEADER, Entry, Unnameable, encode, name_size};
    use crate::squashfs::inode::EntryType;

    fn entry(name: &str, number: u32) -> Entry {
        Entry {
            name: name.as_bytes().to_vec(),
            inode_block: 0,
            inode_offset: 0,
            inode_number: number,
            kind: EntryType::File,
        }
    }

    /// The listing, parsed back into (header base, names) pairs.
    fn parse(listing: &[u8]) -> Vec<(u32, Vec<(String, u32)>)> {
        let mut out = Vec::new();
        let mut at = 0;
        while at + 12 <= listing.len() {
            let u32_at =
                |offset: usize| u32::from_le_bytes(listing[offset..offset + 4].try_into().unwrap());
            let count = u32_at(at) + 1;
            let base = u32_at(at + 8);
            at += 12;

            let mut names = Vec::new();
            for _ in 0..count {
                let difference = i16::from_le_bytes(listing[at + 2..at + 4].try_into().unwrap());
                let name_len = usize::from(u16::from_le_bytes(
                    listing[at + 6..at + 8].try_into().unwrap(),
                )) + 1;
                let name = String::from_utf8(listing[at + 8..at + 8 + name_len].to_vec()).unwrap();
                let number = u32::try_from(i64::from(base) + i64::from(difference)).unwrap();
                names.push((name, number));
                at += 8 + name_len;
            }
            out.push((base, names));
        }
        out
    }

    #[test]
    fn names_come_out_sorted_however_they_went_in() {
        // The kernel binary-searches this. An unsorted listing is a directory
        // in which some files cannot be found -- not a cosmetic problem.
        let mut entries = vec![entry("zebra", 3), entry("apple", 1), entry("mango", 2)];
        let listing = encode(&mut entries).unwrap();
        let parsed = parse(&listing);
        let names: Vec<&str> = parsed[0].1.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["apple", "mango", "zebra"]);
    }

    #[test]
    fn sorting_is_by_bytes_rather_than_by_anything_locale_shaped() {
        let mut entries = vec![entry("Z", 1), entry("a", 2), entry("A", 3)];
        let listing = encode(&mut entries).unwrap();
        let names: Vec<String> = parse(&listing)[0]
            .1
            .iter()
            .map(|(n, _)| n.clone())
            .collect();
        assert_eq!(names, ["A", "Z", "a"], "uppercase sorts before lowercase");
    }

    #[test]
    fn an_entry_stores_its_inode_as_a_difference_from_the_header() {
        let mut entries = vec![entry("a", 100), entry("b", 105), entry("c", 97)];
        let listing = encode(&mut entries).unwrap();
        let (base, names) = &parse(&listing)[0];
        assert_eq!(*base, 100, "the first entry's number is the base");
        assert_eq!(
            names,
            &[
                ("a".to_owned(), 100),
                ("b".to_owned(), 105),
                ("c".to_owned(), 97)
            ],
            "a difference below the base is negative, not wrapped"
        );
    }

    #[test]
    fn a_new_header_starts_when_the_inodes_move_to_another_block() {
        // Everything under one header shares a metadata block. An entry from
        // elsewhere written under it points into the wrong block entirely.
        let mut entries = vec![entry("a", 1), entry("b", 2), entry("c", 3)];
        entries[2].inode_block = 4096;
        let listing = encode(&mut entries).unwrap();
        let parsed = parse(&listing);
        assert_eq!(parsed.len(), 2, "one header cannot span two blocks");
        assert_eq!(parsed[0].1.len(), 2);
        assert_eq!(parsed[1].1.len(), 1);
    }

    #[test]
    fn a_new_header_starts_when_the_difference_no_longer_fits() {
        let mut entries = vec![entry("a", 1), entry("b", 40_000)];
        let listing = encode(&mut entries).unwrap();
        let parsed = parse(&listing);
        assert_eq!(parsed.len(), 2, "40000 does not fit a signed sixteen bits");
        assert_eq!(parsed[1].1, [("b".to_owned(), 40_000)]);
    }

    #[test]
    fn a_new_header_starts_after_two_hundred_and_fifty_six_entries() {
        let mut entries: Vec<Entry> = (0..600)
            .map(|index| entry(&format!("file{index:04}"), index + 1))
            .collect();
        let listing = encode(&mut entries).unwrap();
        let parsed = parse(&listing);
        assert_eq!(
            parsed
                .iter()
                .map(|(_, names)| names.len())
                .collect::<Vec<_>>(),
            [
                ENTRIES_PER_HEADER,
                ENTRIES_PER_HEADER,
                600 - 2 * ENTRIES_PER_HEADER
            ]
        );
    }

    #[test]
    fn an_empty_directory_encodes_to_nothing_at_all() {
        // Not to a header with no entries: the count field cannot express
        // zero, and the inode records the size, which is then three.
        assert_eq!(encode(&mut []).unwrap(), b"");
    }

    #[test]
    fn a_name_the_field_cannot_hold_is_refused_and_so_is_an_empty_one() {
        for name in [vec![b'x'; 70_000], Vec::new()] {
            let mut entries = vec![Entry {
                name,
                inode_block: 0,
                inode_offset: 0,
                inode_number: 1,
                kind: EntryType::File,
            }];
            assert!(encode(&mut entries).is_err());
        }
    }

    #[test]
    fn a_name_that_is_not_utf8_is_carried_through_unchanged() {
        // Debian ships some. A writer that insisted on text would refuse a
        // tree the build had already produced.
        let mut entries = vec![Entry {
            name: vec![0xFF, 0xFE, b'a'],
            inode_block: 0,
            inode_offset: 0,
            inode_number: 1,
            kind: EntryType::File,
        }];
        let listing = encode(&mut entries).unwrap();
        assert_eq!(&listing[20..23], &[0xFF, 0xFE, b'a']);
    }

    /// Requirement: a name's size field holds one less than its bytes, for 1
    /// to 256 bytes, and any other length is refused rather than written.
    /// Technique: boundary. Oracle: specification (`SQUASHFS_NAME_LEN`, and
    /// the entry's `size` stored less one).
    #[test]
    fn a_names_size_is_held_from_one_byte_to_two_hundred_and_fifty_six() {
        assert_eq!(name_size(&[b'x'; 256]), Ok(255));
        assert_eq!(name_size(&[b'x'; 257]), Err(Unnameable { length: 257 }));
        assert_eq!(name_size(b"x"), Ok(0));
        assert_eq!(name_size(b""), Err(Unnameable { length: 0 }));

        let longest = "n".repeat(256);
        let listing = encode(&mut [entry(&longest, 1)]).unwrap();
        assert_eq!(u16::from_le_bytes([listing[18], listing[19]]), 255);
        assert_eq!(parse(&listing)[0].1, [(longest, 1)]);
    }

    /// Requirement: a header describes at most 256 entries, its count one
    /// less, and the 257th starts a header of its own. Technique: boundary.
    /// Oracle: specification (`SQUASHFS_DIR_COUNT`, the header's `count`
    /// stored less one).
    #[test]
    fn a_header_holds_two_hundred_and_fifty_six_entries_and_no_more() {
        for (entries, expected) in [(256, vec![256]), (257, vec![256, 1])] {
            let mut listed: Vec<Entry> = (0..entries)
                .map(|index| entry(&format!("file{index:04}"), index + 1))
                .collect();
            let listing = encode(&mut listed).unwrap();
            assert_eq!(
                u32::from_le_bytes(listing[..4].try_into().unwrap()),
                255,
                "the first header's count, for {entries}"
            );
            let counts: Vec<usize> = parse(&listing)
                .iter()
                .map(|(_, names)| names.len())
                .collect();
            assert_eq!(counts, expected, "for {entries}");
        }
    }

    /// Requirement: an entry shares a header while its inode number is within
    /// a signed sixteen bits of the header's, either way, and starts its own
    /// past that. Technique: boundary. Oracle: specification (the entry's
    /// `inode_number` is an `__le16` added to the header's, signed).
    #[test]
    fn an_entry_shares_a_header_while_its_difference_fits_sixteen_signed_bits() {
        for (numbers, headers) in [
            ([40_000, 40_000 + 32_767], 1),
            ([40_000, 40_000 + 32_768], 2),
            ([40_000, 40_000 - 32_768], 1),
            ([40_000, 40_000 - 32_769], 2),
        ] {
            let mut entries = vec![entry("a", numbers[0]), entry("b", numbers[1])];
            let parsed = parse(&encode(&mut entries).unwrap());
            assert_eq!(parsed.len(), headers, "for {numbers:?}");
            let found: Vec<u32> = parsed
                .iter()
                .flat_map(|(_, names)| names.iter().map(|(_, number)| *number))
                .collect();
            assert_eq!(found, numbers, "each number read back as it went in");
        }
    }
}
