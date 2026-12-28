// SPDX-License-Identifier: Apache-2.0

//! Names on FAT: an eight-and-three name in a directory entry's eleven
//! characters, and a long name carried by pieces in the entries before the
//! one that holds the file, beside a short alias the directory has no other
//! of (Microsoft's FAT specification, fatgen103, "FAT Long Directory
//! Entries").
//!
//! One spelling ([`spelled`]): a name that is an eight-and-three name as it
//! is written -- upper case, `BOOTX64.EFI` -- is written as one; any other
//! -- `Linux`, `atomos_20261209t0130z.efi` -- as a [`LongName`] beside an
//! alias. So a name is written with its case, by the writer of a whole
//! volume and by the editor of another system's alike. And one match
//! ([`matches()`]): FAT finds a name in any case, by its eleven characters
//! where it is an eight-and-three name, and by its long name.
//!
//! The names written are of a narrow set, ASCII letters, digits and
//! `. _ + -`: what a version, a boot counter and a directory of the Boot
//! Loader Specification need, each one character of UCS-2, and none a
//! character FAT forbids or a terminal shows as something else. A long
//! name read back is whatever UTF-16 its pieces carry.

/// What marks an entry as a piece of a long name: read-only, hidden, system
/// and volume label at once, which no file is.
pub const PIECE: u8 = 0x0F;

/// What the sequence number of a name's last piece, the first in the
/// directory, carries beside it.
pub const LAST: u8 = 0x40;

/// How many characters a piece carries.
const PER_PIECE: usize = 13;

/// The longest long name FAT holds.
pub const LONGEST: usize = 255;

/// The most pieces a name takes: 255 characters, thirteen to a piece.
const MOST_PIECES: u8 = 20;

/// The most entries a directory holds (fatgen103: "a directory may not
/// contain more than 65,536 32-byte directory entries"), and so more than
/// the aliases one can hold: among as many numbers one is always free.
const MOST_ENTRIES: u32 = 65_536;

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

/// A long name atomos writes: one to 255 of ASCII letters, digits and
/// `. _ + -`, neither beginning nor ending with a dot. Made only by
/// [`LongName::new`], so that every one written is within FAT's bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LongName(String);

impl LongName {
    /// `name` as a long name, where it is one atomos writes.
    #[must_use]
    pub fn new(name: &str) -> Option<Self> {
        let usable = (1..=LONGEST).contains(&name.len())
            && !name.starts_with('.')
            && !name.ends_with('.')
            && name.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-')
            });
        usable.then(|| Self(name.to_owned()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// How many pieces carry it: one for every thirteen of its characters,
    /// at most twenty.
    #[must_use]
    pub fn pieces_needed(&self) -> usize {
        self.0.len().div_ceil(PER_PIECE)
    }

    /// The alias it is given in a directory where `taken` says which short
    /// names are: the first six of its stem's letters, digits and
    /// underscores in upper case -- fewer as the number grows -- a tilde
    /// and the lowest number that makes it one nobody has, and the first
    /// three of its extension's likewise. Nothing where every number up to
    /// the most entries a directory holds is taken, which no directory can
    /// make so.
    pub fn alias(&self, taken: impl Fn(&[u8; 11]) -> bool) -> Option<[u8; 11]> {
        let kept = |text: &str| -> Vec<u8> {
            text.bytes()
                .filter(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                .map(|byte| byte.to_ascii_uppercase())
                .collect()
        };
        let (stem, extension) = self.0.rsplit_once('.').unwrap_or((&self.0, ""));
        let (mut stem, mut extension) = (kept(stem), kept(extension));
        if stem.is_empty() {
            stem.push(b'_');
        }
        extension.truncate(3);
        (1..=MOST_ENTRIES).find_map(|number| {
            // At most "~65536", six of the eight places, so that a letter of
            // the stem is always left.
            let tail = format!("~{number}");
            let mut out = [b' '; 11];
            let head = &stem[..stem.len().min(8 - tail.len())];
            out[..head.len()].copy_from_slice(head);
            out[head.len()..head.len() + tail.len()].copy_from_slice(tail.as_bytes());
            out[8..8 + extension.len()].copy_from_slice(&extension);
            (!taken(&out)).then_some(out)
        })
    }

    /// The pieces that carry it for the entry `alias` names, in the order
    /// they lie before it: the last piece first.
    #[must_use]
    pub fn pieces(&self, alias: &[u8; 11]) -> Vec<[u8; 32]> {
        let mut characters: Vec<u16> = self.0.bytes().map(u16::from).collect();
        // A name that does not fill its last piece ends with a nought, and
        // what is left after that is all ones.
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
                // At most twenty, by the name's bound.
                let number = u8::try_from(index + 1).unwrap_or(MOST_PIECES);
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
}

/// How a name is written in a directory: the one spelling of both writers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Spelling {
    /// An eight-and-three name as it is written, in its eleven characters.
    Short([u8; 11]),
    /// A long name, beside an alias of its directory's own.
    Long(LongName),
}

impl Spelling {
    /// How many entries it takes in a directory: its own, and a piece for
    /// every thirteen characters of a long name.
    #[must_use]
    pub fn entries(&self) -> usize {
        match self {
            Self::Short(_) => 1,
            Self::Long(long) => 1 + long.pieces_needed(),
        }
    }
}

/// How `name` is written: as an eight-and-three name where it is one as it
/// is written, as a long name where it is one atomos writes; nothing for a
/// name of neither kind.
#[must_use]
pub fn spelled(name: &str) -> Option<Spelling> {
    match short(name) {
        Some(short) => Some(Spelling::Short(short)),
        None => LongName::new(name).map(Spelling::Long),
    }
}

/// Whether the entry of eleven characters `own` and the long name `long`
/// its pieces carry, where they carry one, is named `name`, as FAT matches
/// a name: in any case, by its eleven characters where `name` is an
/// eight-and-three name in any case -- `Linux` is `LINUX` -- and by its
/// long name.
#[must_use]
pub fn matches(own: &[u8; 11], long: Option<&str>, name: &str) -> bool {
    short(&name.to_ascii_uppercase()).is_some_and(|short| own.eq_ignore_ascii_case(&short))
        || long.is_some_and(|long| long.eq_ignore_ascii_case(name))
}

/// The name eleven characters of an entry say, as it is written: the stem,
/// and a dot and the extension where there is one.
#[must_use]
pub fn displayed(own: &[u8; 11]) -> String {
    let text = |bytes: &[u8]| {
        String::from_utf8_lossy(bytes)
            .trim_end_matches(' ')
            .to_owned()
    };
    let (stem, extension) = (text(&own[..8]), text(&own[8..]));
    if extension.is_empty() {
        stem
    } else {
        format!("{stem}.{extension}")
    }
}

/// The checksum every piece carries of the alias it belongs to, so that a
/// reader knows the pieces before an entry are that entry's (fatgen103,
/// `ChkSum`).
#[must_use]
pub fn checksum(alias: &[u8; 11]) -> u8 {
    alias
        .iter()
        .fold(0u8, |sum, byte| sum.rotate_right(1).wrapping_add(*byte))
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
    /// Take `entry`, a piece of a long name. A first piece numbered
    /// nought, or past the twentieth a name of 255 characters takes, starts
    /// no name.
    pub fn piece(&mut self, entry: &[u8; 32]) {
        let number = entry[0] & !LAST;
        if entry[0] & LAST != 0 {
            let whole = (1..=MOST_PIECES).contains(&number);
            *self = Self {
                characters: if whole {
                    vec![0xFFFF; usize::from(number) * PER_PIECE]
                } else {
                    Vec::new()
                },
                sum: entry[13],
                whole,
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
    use super::{LongName, Reading, Spelling, checksum, displayed, matches, short, spelled};

    fn long(name: &str) -> LongName {
        LongName::new(name).expect("a long name")
    }

    /// Verifies: REQ-BOOT-88. Technique: partition, syntax. Oracle: specification.
    #[test]
    fn an_eight_and_three_name_is_short_as_it_is_written() {
        assert_eq!(short("BOOTX64.EFI"), Some(*b"BOOTX64 EFI"));
        assert_eq!(short("EFI"), Some(*b"EFI        "));
        for other in [
            "Linux",
            "bootx64.efi",
            "A.EFIX",
            "NINECHARS",
            "",
            "A.",
            ".A",
            "A-B",
        ] {
            assert_eq!(short(other), None, "{other:?}");
        }
    }

    /// Verifies: REQ-BOOT-88. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn a_long_name_is_of_the_narrow_set_and_no_longer_than_fat_holds() {
        assert!(LongName::new("atomos_20261209t0130z+3-0.efi").is_some());
        assert_eq!(long(&"a".repeat(255)).as_str().len(), 255);
        for refused in ["", ".hidden", "trailing.", "a b", "a:b", "what?", "\u{e4}"] {
            assert_eq!(LongName::new(refused), None, "{refused:?}");
        }
        assert_eq!(LongName::new(&"a".repeat(256)), None);
    }

    /// Verifies: REQ-BOOT-88. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_name_is_spelled_one_way_short_as_written_or_long() {
        assert_eq!(
            spelled("BOOTX64.EFI"),
            Some(Spelling::Short(*b"BOOTX64 EFI"))
        );
        assert_eq!(spelled("Linux"), Some(Spelling::Long(long("Linux"))));
        assert_eq!(spelled("a b"), None);
        // An entry and a piece per thirteen characters.
        let entries = |name: &str| spelled(name).expect("spelled").entries();
        assert_eq!(entries("BOOTX64.EFI"), 1);
        assert_eq!(entries("Linux"), 2);
        assert_eq!(entries(&"a".repeat(13)), 2);
        assert_eq!(entries(&"a".repeat(14)), 3);
        assert_eq!(entries(&"a".repeat(255)), 21);
    }

    /// Verifies: REQ-BOOT-88. Technique: partition. Oracle: specification.
    #[test]
    fn a_name_is_found_in_any_case_by_its_eleven_characters_or_its_long_name() {
        assert!(matches(b"LINUX      ", None, "Linux"));
        assert!(matches(b"linux      ", None, "LINUX"));
        assert!(matches(b"LINUX~1    ", Some("Linux"), "linux"));
        assert!(!matches(b"LINUX~1    ", None, "Linux"));
        assert!(!matches(b"OTHER      ", Some("Other.d"), "Linux"));
        assert_eq!(displayed(b"BOOTX64 EFI"), "BOOTX64.EFI");
        assert_eq!(displayed(b"EFI        "), "EFI");
    }

    /// An alias where every name `taken` lists is taken.
    fn alias(name: &str, taken: &[&[u8; 11]]) -> [u8; 11] {
        long(name)
            .alias(|candidate| taken.contains(&candidate))
            .expect("an alias")
    }

    /// Verifies: REQ-BOOT-88. Technique: partition. Oracle: specification.
    #[test]
    fn an_alias_is_the_lowest_number_nobody_has() {
        assert_eq!(&alias("atomos_20261209t0130z.efi", &[]), b"ATOMOS~1EFI");
        assert_eq!(&alias("Linux", &[]), b"LINUX~1    ");
        assert_eq!(&alias("+-.x", &[]), b"_~1     X  ");
        assert_eq!(&alias("Linux", &[b"LINUX~1    "]), b"LINUX~2    ");
    }

    /// Verifies: REQ-BOOT-88. Technique: boundary. Oracle: specification.
    #[test]
    fn an_alias_gives_its_stem_a_place_for_each_digit_its_number_takes() {
        // Boundary: the ninth alias is the last of six letters, the tenth
        // takes a place of the stem's, and so on to the most a directory
        // holds, which leaves two.
        let name = long("atomos.efi");
        let lowest_after = |taken: u32| {
            name.alias(|candidate| {
                let text = displayed(candidate);
                let number = text
                    .split_once('~')
                    .and_then(|(_, rest)| rest.split('.').next()?.parse::<u32>().ok());
                number.is_some_and(|number| number <= taken)
            })
            .expect("an alias")
        };
        assert_eq!(&lowest_after(8), b"ATOMOS~9EFI");
        assert_eq!(&lowest_after(9), b"ATOMO~10EFI");
        assert_eq!(&lowest_after(99), b"ATOM~100EFI");
        assert_eq!(&lowest_after(65_535), b"AT~65536EFI");
        // And where every number is taken, which no directory can make so,
        // none.
        assert_eq!(name.alias(|_| true), None);
    }

    /// Verifies: REQ-BOOT-88. Technique: partition. Oracle: specification.
    #[test]
    fn the_checksum_is_the_specification_s() {
        // Worked by hand as the specification's routine does it: the sum
        // rotated right by one, the next byte added. mtools reads the pieces
        // back in the oracle (`tests/write.rs`).
        assert_eq!(checksum(b"BOOTX64 EFI"), 29);
        assert_eq!(checksum(b"           "), 247);
        assert_eq!(checksum(b"ATOMOS~1EFI"), 93);
    }

    /// Verifies: REQ-BOOT-88. Technique: boundary. Oracle: relation.
    #[test]
    fn pieces_read_back_as_the_name_they_carry() {
        for name in [
            "Linux",
            "atomos_20261209t0130z+3-0.efi",
            &"b".repeat(26),
            &"c".repeat(255),
        ] {
            let name = long(name);
            let shortened = name.alias(|_| false).expect("an alias");
            let written = name.pieces(&shortened);
            assert_eq!(written.len(), name.pieces_needed());
            assert_eq!(
                written[0][0] & 0x40,
                0x40,
                "the first carries the last's mark"
            );
            let mut reading = Reading::default();
            for piece in &written {
                reading.piece(piece);
            }
            assert_eq!(reading.of(&shortened).as_deref(), Some(name.as_str()));
        }
    }

    /// Verifies: REQ-BOOT-88. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn pieces_that_are_not_one_name_s_read_as_none() {
        let name = long("atomos_20261209t0130z.efi");
        let shortened = name.alias(|_| false).expect("an alias");
        let written = name.pieces(&shortened);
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
        // A first piece that says it is the nought'th, or the twenty-first
        // and on, which no name of 255 characters takes.
        for first in [0x40, 0x55, 0x7F] {
            let mut piece = [0u8; 32];
            piece[0] = first;
            piece[11] = super::PIECE;
            let mut reading = Reading::default();
            reading.piece(&piece);
            assert_eq!(reading.of(&shortened), None, "{first:#x}");
        }
        // Nothing read at all.
        assert_eq!(Reading::default().of(&shortened), None);
    }
}
