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

atomos_error::error! {
    /// A name a directory listing cannot hold.
    #[error(
        "a directory entry name of {length} bytes; the kernel reads at most 256, and an empty name \
         is not a name"
    )]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unnameable {
        /// How long the name is.
        pub length: usize,
    }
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
    let mut run: Vec<&Entry> = Vec::with_capacity(ENTRIES_PER_HEADER);

    for entry in entries.iter() {
        if entry.name.len() > 256 || entry.name.is_empty() {
            return Err(Unnameable {
                length: entry.name.len(),
            });
        }
        if !run.is_empty() && !belongs_with(run[0], entry, run.len()) {
            flush(&mut out, &run);
            run.clear();
        }
        run.push(entry);
    }
    if !run.is_empty() {
        flush(&mut out, &run);
    }
    Ok(out)
}

/// Whether an entry can share a header with the run that has begun.
///
/// Three conditions, and all three are the format's rather than ours: the same
/// metadata block, an inode number within a signed 16-bit difference, and
/// fewer than 256 entries so far.
fn belongs_with(first: &Entry, next: &Entry, so_far: usize) -> bool {
    if so_far >= ENTRIES_PER_HEADER || first.inode_block != next.inode_block {
        return false;
    }
    let difference = i64::from(next.inode_number) - i64::from(first.inode_number);
    i16::try_from(difference).is_ok()
}

/// Write one header and its entries.
fn flush(out: &mut Vec<u8>, run: &[&Entry]) {
    let first = run[0];
    // The count is one less than the number of entries: a header always
    // describes at least one, so zero would be wasted.
    let count = u32::try_from(run.len() - 1).unwrap_or(u32::MAX);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&first.inode_block.to_le_bytes());
    out.extend_from_slice(&first.inode_number.to_le_bytes());

    for entry in run {
        let difference = i64::from(entry.inode_number) - i64::from(first.inode_number);
        out.extend_from_slice(&entry.inode_offset.to_le_bytes());
        out.extend_from_slice(&i16::try_from(difference).unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&entry.kind.number().to_le_bytes());
        // Also one less than the length, for the same reason: a zero-length
        // name is not representable and does not need to be.
        out.extend_from_slice(
            &u16::try_from(entry.name.len() - 1)
                .unwrap_or(u16::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(&entry.name);
    }
}

#[cfg(test)]
mod tests {
    //! Read back against the format description: header, then entries, with
    //! each field where the structure says it is.

    use super::{ENTRIES_PER_HEADER, Entry, encode};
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
}
