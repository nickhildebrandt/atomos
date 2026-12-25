// SPDX-License-Identifier: Apache-2.0

//! Long names on FAT: a name that is no eight-and-three one, carried by
//! pieces in the entries before the one that holds the file, beside a short
//! alias the directory has no other of (Microsoft's FAT specification, its
//! section on long directory entries).
//!
//! What a version's UKI is named under `EFI/Linux/` needs it --
//! `atomos_20261209T0130Z.efi`, and `atomos_20261209T0130Z+3-0.efi` while its
//! boots are counted (decision 0061) -- and what systemd-boot, the firmware
//! and every FAT reader since Windows 95 read. Both of atomos's FAT writers
//! write long names through this, the one that writes a volume whole
//! (`atomos_image::fat`) and the one that writes into another system's
//! ([`super::shared`]); the second reads them back too, as the reader of
//! a disk image does (`atomos_image::read`).
//!
//! The names written are of a narrow set, ASCII letters, digits and `. _ + -`:
//! what a version, a boot counter and a directory of the Boot Loader
//! Specification need, each one character of UCS-2, and none a character FAT
//! forbids or a terminal shows as something else.

/// What marks an entry as a piece of a long name: read-only, hidden, system
/// and volume label at once, which no file is.
pub const PIECE: u8 = 0x0F;

/// What the sequence number of a name's last piece, the first in the
/// directory, carries beside it.
const LAST: u8 = 0x40;

/// How many characters a piece carries.
const PER_PIECE: usize = 13;

/// The longest long name FAT holds.
const LONGEST: usize = 255;

/// Where a piece's thirteen characters lie in its entry, two bytes each:
/// five, then six past the attribute, the type and the checksum, then two
/// past the cluster that is always nought.
const PLACES: [usize; PER_PIECE] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];

/// The eleven characters of `name` as an eight-and-three name, where it is
/// one as it is written: a stem of one to eight of `A-Z`, `0-9` and the
/// underscore, and an extension of up to three of them. Nothing for any
/// other, which takes a long name.
#[must_use]
pub fn short(name: &str) -> Option<[u8; 11]> {
    let (stem, extension) = name.split_once('.').unwrap_or((name, ""));
    let fits = |text: &str, most: usize| {
        text.len() <= most
            && text
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    };
    if stem.is_empty() || !fits(stem, 8) || !fits(extension, 3) || name.ends_with('.') {
        return None;
    }
    let mut out = [b' '; 11];
    out[..stem.len()].copy_from_slice(stem.as_bytes());
    out[8..8 + extension.len()].copy_from_slice(extension.as_bytes());
    Some(out)
}

/// Whether `name` is one written as a long name: one to 255 of ASCII
/// letters, digits and `. _ + -`, neither beginning nor ending with a dot.
#[must_use]
pub fn usable(name: &str) -> bool {
    (1..=LONGEST).contains(&name.len())
        && !name.starts_with('.')
        && !name.ends_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-'))
}

/// How many entries `name` takes in a directory: its own, and where it is no
/// eight-and-three name a piece for every thirteen of its characters.
#[must_use]
pub fn entries(name: &str) -> usize {
    if short(name).is_some() {
        1
    } else {
        1 + name.len().div_ceil(PER_PIECE)
    }
}

/// The alias `name` is given in a directory where `taken` says which short
/// names are: the first six of its stem's letters, digits and underscores
/// in upper case, a tilde and the lowest number that makes it one nobody
/// has, and the first three of its extension's likewise.
pub fn alias(name: &str, taken: impl Fn(&[u8; 11]) -> bool) -> [u8; 11] {
    let kept = |text: &str| -> Vec<u8> {
        text.bytes()
            .filter(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            .map(|byte| byte.to_ascii_uppercase())
            .collect()
    };
    let (stem, extension) = name.rsplit_once('.').unwrap_or((name, ""));
    let (mut stem, mut extension) = (kept(stem), kept(extension));
    if stem.is_empty() {
        stem.push(b'_');
    }
    extension.truncate(3);
    let mut number = 1u32;
    loop {
        let tail = format!("~{number}");
        let mut out = [b' '; 11];
        let room = 8 - tail.len();
        let head = &stem[..stem.len().min(room)];
        out[..head.len()].copy_from_slice(head);
        out[head.len()..head.len() + tail.len()].copy_from_slice(tail.as_bytes());
        out[8..8 + extension.len()].copy_from_slice(&extension);
        if !taken(&out) {
            return out;
        }
        number += 1;
    }
}

/// The checksum every piece carries of the alias it belongs to, so that a
/// reader knows the pieces before an entry are that entry's.
pub(crate) fn checksum(alias: &[u8; 11]) -> u8 {
    alias
        .iter()
        .fold(0u8, |sum, byte| sum.rotate_right(1).wrapping_add(*byte))
}

/// The pieces that carry `name` for the entry `alias` names, in the order
/// they lie before it: the last piece first.
pub fn pieces(name: &str, alias: &[u8; 11]) -> Vec<[u8; 32]> {
    let mut characters: Vec<u16> = name.bytes().map(u16::from).collect();
    // A name that does not fill its last piece ends with a nought, and what
    // is left after that is all ones.
    if !characters.len().is_multiple_of(PER_PIECE) {
        characters.push(0);
    }
    characters.resize(characters.len().next_multiple_of(PER_PIECE), 0xFFFF);
    let sum = checksum(alias);
    let count = characters.len() / PER_PIECE;
    (0..count)
        .rev()
        .map(|index| {
            let mut entry = [0u8; 32];
            let number = u8::try_from(index + 1).unwrap_or(u8::MAX);
            entry[0] = if index + 1 == count {
                number | LAST
            } else {
                number
            };
            entry[11] = PIECE;
            entry[13] = sum;
            for (place, character) in PLACES
                .iter()
                .zip(&characters[index * PER_PIECE..(index + 1) * PER_PIECE])
            {
                entry[*place..*place + 2].copy_from_slice(&character.to_le_bytes());
            }
            entry
        })
        .collect()
}

/// A long name being read back from the pieces before an entry, in the
/// order a directory holds them.
#[derive(Debug, Default)]
pub struct Reading {
    /// The characters so far, by their place in the name.
    characters: Vec<u16>,
    /// The checksum the pieces carry.
    sum: u8,
    /// Whether the pieces read so far are one name's, whole and in order.
    whole: bool,
    /// The sequence number the next piece has to carry.
    next: u8,
}

impl Reading {
    /// Take `entry`, a piece of a long name.
    pub fn piece(&mut self, entry: &[u8; 32]) {
        let number = entry[0] & !LAST;
        if entry[0] & LAST != 0 {
            *self = Self {
                characters: vec![0xFFFF; usize::from(number) * PER_PIECE],
                sum: entry[13],
                whole: number != 0,
                next: number,
            };
        }
        if !self.whole || number == 0 || number != self.next || entry[13] != self.sum {
            self.whole = false;
            return;
        }
        let at = usize::from(number - 1) * PER_PIECE;
        for (offset, place) in PLACES.iter().enumerate() {
            self.characters[at + offset] = u16::from_le_bytes([entry[*place], entry[place + 1]]);
        }
        self.next = number - 1;
    }

    /// The long name of the entry whose alias is `alias`, which follows the
    /// pieces: none where the pieces are not whole, not in order, or not its.
    /// The reading starts again either way.
    pub fn of(&mut self, alias: &[u8; 11]) -> Option<String> {
        let read = std::mem::take(self);
        if !read.whole || read.next != 0 || read.sum != checksum(alias) {
            return None;
        }
        let end = read
            .characters
            .iter()
            .position(|character| *character == 0)
            .unwrap_or(read.characters.len());
        String::from_utf16(&read.characters[..end]).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::{Reading, alias, checksum, entries, pieces, short, usable};

    /// Verifies: REQ-BOOT-88. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn an_eight_and_three_name_is_short_as_it_is_written() {
        assert_eq!(short("BOOTX64.EFI"), Some(*b"BOOTX64 EFI"));
        assert_eq!(short("EFI"), Some(*b"EFI        "));
        for long in [
            "Linux",
            "bootx64.efi",
            "A.EFIX",
            "NINECHARS",
            "",
            "A.",
            ".A",
            "A-B",
        ] {
            assert_eq!(short(long), None, "{long:?}");
        }
    }

    /// Verifies: REQ-BOOT-88. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_long_name_is_of_the_narrow_set_and_no_longer_than_fat_holds() {
        assert!(usable("atomos_20261209T0130Z+3-0.efi"));
        assert!(usable(&"a".repeat(255)));
        for refused in ["", ".hidden", "trailing.", "a b", "a:b", "what?", "\u{e4}"] {
            assert!(!usable(refused), "{refused:?}");
        }
        assert!(!usable(&"a".repeat(256)));
    }

    /// Verifies: REQ-BOOT-88. Technique: boundary. Oracle: specification.
    #[test]
    fn a_name_takes_an_entry_and_a_piece_per_thirteen_characters() {
        assert_eq!(entries("BOOTX64.EFI"), 1);
        assert_eq!(entries("Linux"), 2);
        assert_eq!(entries(&"a".repeat(13)), 2);
        assert_eq!(entries(&"a".repeat(14)), 3);
    }

    /// Verifies: REQ-BOOT-88. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn an_alias_is_the_lowest_number_nobody_has() {
        let none = |_: &[u8; 11]| false;
        assert_eq!(&alias("atomos_20261209T0130Z.efi", none), b"ATOMOS~1EFI");
        assert_eq!(&alias("Linux", none), b"LINUX~1    ");
        assert_eq!(&alias("+-.x", none), b"_~1     X  ");
        let one = |name: &[u8; 11]| name == b"LINUX~1    ";
        assert_eq!(&alias("Linux", one), b"LINUX~2    ");
        // Past nine the number takes a place of the stem's.
        let up_to_nine = |name: &[u8; 11]| name[6] == b'~' || name == b"ATOMO~10EFI";
        assert_eq!(&alias("atomos.efi", up_to_nine), b"ATOMO~11EFI");
    }

    /// Verifies: REQ-BOOT-88. Technique: partition.
    /// Oracle: specification (the checksum routine of Microsoft's FAT specification, by hand).
    #[test]
    fn the_checksum_is_the_specification_s() {
        // Worked by hand as the specification's routine does it: the sum
        // rotated right by one, the next byte added. mtools reads the pieces
        // back in the oracle (`tests/fat.rs`).
        assert_eq!(checksum(b"BOOTX64 EFI"), 29);
        assert_eq!(checksum(b"           "), 247);
    }

    /// Verifies: REQ-BOOT-88. Technique: partition, boundary. Oracle: relation (written, read).
    #[test]
    fn pieces_read_back_as_the_name_they_carry() {
        for name in ["Linux", "atomos_20261209T0130Z+3-0.efi", &"b".repeat(26)] {
            let shortened = alias(name, |_| false);
            let written = pieces(name, &shortened);
            assert_eq!(written.len() + 1, entries(name));
            assert_eq!(
                written[0][0] & 0x40,
                0x40,
                "the first carries the last's mark"
            );
            let mut reading = Reading::default();
            for piece in &written {
                reading.piece(piece);
            }
            assert_eq!(reading.of(&shortened).as_deref(), Some(name));
        }
    }

    /// Verifies: REQ-BOOT-88. Technique: partition. Oracle: specification.
    #[test]
    fn pieces_that_are_not_one_name_s_read_as_none() {
        let name = "atomos_20261209T0130Z.efi";
        let shortened = alias(name, |_| false);
        let written = pieces(name, &shortened);
        // Another alias's.
        let mut reading = Reading::default();
        for piece in &written {
            reading.piece(piece);
        }
        assert_eq!(reading.of(b"OTHER   EFI"), None);
        // One missing.
        let mut reading = Reading::default();
        reading.piece(&written[0]);
        assert_eq!(reading.of(&shortened), None);
        // Out of order, and with a checksum of another.
        let mut reading = Reading::default();
        reading.piece(&written[1]);
        assert_eq!(reading.of(&shortened), None);
        let mut other = written[1];
        other[13] ^= 1;
        let mut reading = Reading::default();
        reading.piece(&written[0]);
        reading.piece(&other);
        assert_eq!(reading.of(&shortened), None);
        // A first piece that says it is the nought'th.
        let mut reading = Reading::default();
        reading.piece(&[0x40; 32]);
        assert_eq!(reading.of(&shortened), None);
        // Nothing read at all.
        assert_eq!(Reading::default().of(&shortened), None);
    }
}
