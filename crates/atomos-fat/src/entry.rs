// SPDX-License-Identifier: Apache-2.0

//! A directory's entries, thirty-two bytes each (fatgen103, "FAT Directory
//! Structure"): written by [`made`], and read by the one walk of a
//! directory every part of this crate reads one with, [`walked`].
//!
//! The walk's rules are fatgen103's: an entry whose first byte is nought
//! ends the directory; one whose first byte is `0xE5` was given back, and
//! the pieces of a long name before it are no longer anybody's; a piece
//! ([`names::PIECE`]) is read into the long name of the entry after it,
//! which it is only where the pieces are whole, in order and carry that
//! entry's checksum.

use crate::names;

/// The attribute of a directory.
pub const DIRECTORY: u8 = 0x10;

/// The attribute of the volume's label, an entry of the root alone.
pub const VOLUME_LABEL: u8 = 0x08;

/// The first byte of an entry given back.
pub const GIVEN_BACK: u8 = 0xE5;

/// The first byte of the entry that ends a directory, and of every free
/// one after it.
pub const END: u8 = 0x00;

/// The date every entry atomos writes carries, as FAT encodes one: FAT's own
/// epoch, 1980-01-01 ([`crate::time::Stamp::EPOCH`]), at 00:00:00, its time
/// zero. What `mkfs.fat --invariant` writes: the same on every volume, so
/// that two builds of one disk are the same bytes, and a date the firmware's
/// FAT driver takes, where it refuses to rename an entry whose date is none
/// -- month and day zero -- as systemd-boot renames an entry to count its
/// tries (EDK2's `FatSetInfo`).
pub const DATE: u16 = 1 << 5 | 1;

/// A directory entry, as atomos writes one: its eleven characters as they
/// are, no attribute but a directory's, and created, written and last read
/// on [`DATE`] at time zero.
#[must_use]
pub fn made(name: &[u8; 11], directory: bool, cluster: u32, size: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..11].copy_from_slice(name);
    out[11] = if directory { DIRECTORY } else { 0 };
    // Created (16), last read (18) and written (24); every time, and the
    // creation's hundredths, zero.
    for at in [16, 18, 24] {
        out[at..at + 2].copy_from_slice(&DATE.to_le_bytes());
    }
    pointed(&mut out, cluster);
    out[28..32].copy_from_slice(&size.to_le_bytes());
    out
}

/// An entry's first cluster set, split as FAT splits it: the high half at
/// 20, the low at 26.
pub fn pointed(entry: &mut [u8; 32], cluster: u32) {
    let [low_0, low_1, high_0, high_1] = cluster.to_le_bytes();
    entry[20..22].copy_from_slice(&[high_0, high_1]);
    entry[26..28].copy_from_slice(&[low_0, low_1]);
}

/// An entry as a directory holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry(pub [u8; 32]);

impl Entry {
    /// Its eleven characters.
    #[must_use]
    pub fn own(&self) -> [u8; 11] {
        let mut own = [0u8; 11];
        own.copy_from_slice(&self.0[..11]);
        own
    }

    /// Its attributes.
    #[must_use]
    pub fn attributes(&self) -> u8 {
        self.0[11]
    }

    /// Whether it is a directory's.
    #[must_use]
    pub fn directory(&self) -> bool {
        self.attributes() & DIRECTORY != 0
    }

    /// Whether it is the volume's label.
    #[must_use]
    pub fn label(&self) -> bool {
        self.attributes() & VOLUME_LABEL != 0
    }

    /// Whether it is `.` or `..`.
    #[must_use]
    pub fn dot(&self) -> bool {
        self.0[..11] == *b".          " || self.0[..11] == *b"..         "
    }

    /// Its first cluster: nought for a file of no bytes, and for `..` of a
    /// directory in the root.
    #[must_use]
    pub fn first(&self) -> u32 {
        (u32::from(u16::from_le_bytes([self.0[20], self.0[21]])) << 16)
            | u32::from(u16::from_le_bytes([self.0[26], self.0[27]]))
    }

    /// Its size in bytes: nought for a directory.
    #[must_use]
    pub fn size(&self) -> u32 {
        u32::from_le_bytes([self.0[28], self.0[29], self.0[30], self.0[31]])
    }
}

/// An entry the walk of a directory finds: one that holds something -- a
/// file, a directory, `.`, `..` or the volume's label -- with its long
/// name where the pieces before it carry one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// The entry.
    pub entry: Entry,
    /// Its place in the directory, counted in entries from the first.
    pub index: usize,
    /// The long name its pieces carry, where they are whole and its.
    pub long: Option<String>,
    /// The places of those pieces, in the order the directory holds them:
    /// none where it has no long name.
    pub pieces: Vec<usize>,
}

impl Listed {
    /// Its name: the long name where it has one, and otherwise its eleven
    /// characters as an eight-and-three name is written, `BOOTX64.EFI`.
    #[must_use]
    pub fn name(&self) -> String {
        self.long
            .clone()
            .unwrap_or_else(|| names::displayed(&self.entry.own()))
    }

    /// Whether it is named `name`, as FAT matches a name ([`names::matches`]).
    #[must_use]
    pub fn named(&self, name: &str) -> bool {
        names::matches(&self.entry.own(), self.long.as_deref(), name)
    }
}

/// What the walk of a directory finds, in its order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// An entry that holds something.
    Held(Listed),
    /// Pieces of a long name no entry after them owns, by their places: the
    /// entry after them given back, or carrying another checksum, or none
    /// before the directory ends, or the pieces not whole or not in order.
    Orphaned(Vec<usize>),
}

/// The walk of the directory whose entries are `entries`, as fatgen103
/// reads one: to the first entry beginning with nought, past what was
/// given back.
pub fn walked(entries: &[[u8; 32]]) -> impl Iterator<Item = Found> + '_ {
    let mut reading = names::Reading::default();
    let mut pieces: Vec<usize> = Vec::new();
    let mut ended = false;
    let mut at = 0;
    std::iter::from_fn(move || {
        while !ended {
            let Some(entry) = entries.get(at) else {
                ended = true;
                break;
            };
            let index = at;
            at += 1;
            if entry[0] == END {
                ended = true;
                break;
            }
            if entry[0] == GIVEN_BACK {
                reading = names::Reading::default();
                if !pieces.is_empty() {
                    return Some(Found::Orphaned(std::mem::take(&mut pieces)));
                }
                continue;
            }
            if entry[11] == names::PIECE {
                // A name's last piece comes first: one begun while pieces
                // of another wait is a new name, and they are no one's --
                // pieces a cut write left before the next name was put.
                if entry[0] & names::LAST != 0 && !pieces.is_empty() {
                    at -= 1;
                    reading = names::Reading::default();
                    return Some(Found::Orphaned(std::mem::take(&mut pieces)));
                }
                reading.piece(entry);
                pieces.push(index);
                continue;
            }
            let own = Entry(*entry).own();
            let long = reading.of(&own);
            let before = std::mem::take(&mut pieces);
            let (orphaned, pieces) = match long {
                Some(_) => (Vec::new(), before),
                None => (before, Vec::new()),
            };
            let listed = Found::Held(Listed {
                entry: Entry(*entry),
                index,
                long,
                pieces,
            });
            if orphaned.is_empty() {
                return Some(listed);
            }
            // The orphans first, and the entry after them: one step back.
            at -= 1;
            reading = names::Reading::default();
            return Some(Found::Orphaned(orphaned));
        }
        (!pieces.is_empty()).then(|| Found::Orphaned(std::mem::take(&mut pieces)))
    })
}

/// The entries of the walk that hold something, the orphaned pieces passed
/// over.
pub fn held(entries: &[[u8; 32]]) -> impl Iterator<Item = Listed> + '_ {
    walked(entries).filter_map(|found| match found {
        Found::Held(listed) => Some(listed),
        Found::Orphaned(_) => None,
    })
}

#[cfg(test)]
mod tests {
    use super::{DATE, Entry, Found, GIVEN_BACK, Listed, held, made, walked};
    use crate::names::LongName;

    /// A long name's pieces and its entry, as a writer lays them.
    fn named(name: &str, cluster: u32) -> Vec<[u8; 32]> {
        let long = LongName::new(name).expect("a long name");
        let alias = long.alias(|_| false).expect("an alias");
        let mut out = long.pieces(&alias);
        out.push(made(&alias, false, cluster, 1));
        out
    }

    /// Verifies: REQ-BOOT-241, REQ-BOOT-242. Technique: partition. Oracle: relation.
    #[test]
    fn an_entry_says_what_it_was_made_with() {
        let entry = Entry(made(b"BOOTX64 EFI", false, 0x0012_3456, 7));
        assert_eq!(entry.own(), *b"BOOTX64 EFI");
        assert!(!entry.directory() && !entry.label() && !entry.dot());
        assert_eq!((entry.first(), entry.size()), (0x0012_3456, 7));
        // Dated FAT's epoch, written and last read.
        let date = u16::from_le_bytes([entry.0[24], entry.0[25]]);
        let time = u16::from_le_bytes([entry.0[22], entry.0[23]]);
        assert_eq!(
            crate::time::Stamp::decoded(date, time),
            Some(crate::time::Stamp::EPOCH)
        );
        assert_eq!((DATE, 0), crate::time::Stamp::EPOCH.encoded());
        assert_eq!(entry.0[18..20], DATE.to_le_bytes());
        let directory = Entry(made(b"..         ", true, 0, 0));
        assert!(directory.directory() && directory.dot());
        let mut label = made(b"ATOMOS ESP ", false, 0, 0);
        label[11] = super::VOLUME_LABEL;
        assert!(Entry(label).label());
    }

    /// Verifies: REQ-BOOT-88, REQ-BOOT-242. Technique: partition. Oracle: specification.
    #[test]
    fn the_walk_reads_long_names_and_stops_at_the_end() {
        let mut entries = named("atomos_20261209t0130z.efi", 5);
        entries.push(made(b"EFI        ", true, 3, 0));
        entries.push([0u8; 32]);
        entries.push(made(b"PAST       ", false, 9, 0));
        let listed: Vec<Listed> = held(&entries).collect();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].name(), "atomos_20261209t0130z.efi");
        assert_eq!(listed[0].pieces, vec![0, 1]);
        assert_eq!(listed[0].index, 2);
        assert!(listed[0].named("ATOMOS_20261209T0130Z.EFI"));
        assert_eq!(listed[1].name(), "EFI");
        assert_eq!(listed[1].pieces, Vec::<usize>::new());
    }

    /// Verifies: REQ-BOOT-88, REQ-BOOT-243. Technique: partition. Oracle: specification.
    #[test]
    fn pieces_nobody_owns_are_found_as_orphans_however_they_were_left() {
        // Before an entry given back: a cut delete.
        let mut given_back = named("Linux", 4);
        given_back[1][0] = GIVEN_BACK;
        given_back.push(made(b"EFI        ", true, 3, 0));
        let found: Vec<Found> = walked(&given_back).collect();
        assert_eq!(found[0], Found::Orphaned(vec![0]));
        assert!(matches!(&found[1], Found::Held(listed) if listed.name() == "EFI"));
        assert_eq!(found.len(), 2);
        // Before an entry of another checksum: both are found, the orphans
        // first, and the entry under its eleven characters.
        let mut another = named("Linux", 4);
        another[1][..11].copy_from_slice(b"OTHER      ");
        let found: Vec<Found> = walked(&another).collect();
        assert_eq!(found[0], Found::Orphaned(vec![0]));
        assert!(
            matches!(&found[1], Found::Held(listed) if listed.name() == "OTHER" && listed.long.is_none())
        );
        assert_eq!(found.len(), 2);
        // At the end of the directory, with or without its nought.
        let mut cut = named("Linux", 4);
        cut.pop();
        assert_eq!(walked(&cut).collect::<Vec<_>>(), [Found::Orphaned(vec![0])]);
        cut.push([0u8; 32]);
        assert_eq!(walked(&cut).collect::<Vec<_>>(), [Found::Orphaned(vec![0])]);
        // Before another name's pieces: a name begun anew, the pieces of
        // the one before it no one's.
        let mut begun = named("Linux", 4);
        begun.pop();
        begun.extend(named("Other", 5));
        let found: Vec<Found> = walked(&begun).collect();
        assert_eq!(found[0], Found::Orphaned(vec![0]));
        let named: Vec<(String, Vec<usize>)> = held(&begun)
            .map(|listed| (listed.name(), listed.pieces))
            .collect();
        assert_eq!(named, [("Other".to_owned(), vec![1])]);
        assert_eq!(found.len(), 2);
        // Entries given back with no pieces before them are passed over.
        let mut quiet = vec![made(b"GONE       ", false, 0, 0)];
        quiet[0][0] = GIVEN_BACK;
        assert_eq!(walked(&quiet).count(), 0);
    }
}
