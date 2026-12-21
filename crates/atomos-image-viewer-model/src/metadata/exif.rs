// SPDX-License-Identifier: GPL-3.0-or-later

//! EXIF's TIFF structure, read for the allow-listed entries and written
//! fresh.
//!
//! A block begins with the byte order (`II` little-endian, `MM`
//! big-endian), 42, and the offset of the first image file directory
//! (IFD0). A directory is a count and twelve-byte entries -- tag, kind,
//! count, and the value itself where it fits four bytes or else its
//! offset -- in the order of their tags. IFD0's entries 0x8769 and 0x8825
//! point to the photo's (Exif) and the location's (GPS) directories, and
//! the photo's entry 0xA005 to the interoperability directory, whose index
//! says the colour space a DCF camera recorded in. The reader visits those
//! four and no other, each once, so a block that points in a circle is
//! read once; IFD1, the thumbnail, is never read.
//!
//! What the reader keeps is budgeted by the bytes it takes written
//! ([`written`]), so that any record read fits a JPEG's `APP1` segment
//! again: a save with the location kept never fails for its size.

use super::{Error, SOFTWARE, jpeg, privacy};

/// The tag of IFD0's pointer to the photo's directory.
const PHOTO_POINTER: u16 = 0x8769;

/// The tag of IFD0's pointer to the location's directory.
const LOCATION_POINTER: u16 = 0x8825;

/// The tag of the photo directory's pointer to the interoperability
/// directory.
const INTEROPERABILITY_POINTER: u16 = 0xa005;

/// The pointers the reader follows and the writer writes: the directory
/// holding one, its tag, and the directory it points to.
const POINTERS: [(Directory, u16, Directory); 3] = [
    (Directory::Image, PHOTO_POINTER, Directory::Photo),
    (Directory::Image, LOCATION_POINTER, Directory::Location),
    (
        Directory::Photo,
        INTEROPERABILITY_POINTER,
        Directory::Interoperability,
    ),
];

/// The tag of the orientation, in IFD0.
pub const ORIENTATION: u16 = 0x0112;

/// The tag of the software, in IFD0.
const SOFTWARE_TAG: u16 = 0x0131;

/// The most entries a directory may have.
const MOST_ENTRIES: usize = 1024;

/// The bytes a value takes in a written block beyond its entry: none where
/// it fits the entry's four, else itself, begun on a word boundary.
const fn stored(length: usize) -> usize {
    if length <= 4 { 0 } else { length + length % 2 }
}

/// What every written block takes besides the kept entries: its header,
/// the four directories' counts and ends, and IFD0's software,
/// orientation and three pointers.
const FRAME: usize = 8 + 4 * (2 + 4) + 12 + stored(SOFTWARE.len() + 1) + 12 + 3 * 12;

/// The bytes a record's kept entries may take written, all together: what
/// a JPEG's `APP1` segment holds less the frame. Values may overlap in
/// the block read, so a small block could otherwise name many times its
/// own size.
const BUDGET: usize = jpeg::LARGEST_BLOCK - FRAME;

/// A directory of an EXIF block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Directory {
    /// IFD0, the image's.
    Image,
    /// The Exif IFD, the photograph's.
    Photo,
    /// The interoperability IFD: its index names the colour space, "R03"
    /// for Adobe RGB, where a camera wrote no ICC profile.
    Interoperability,
    /// The GPS IFD, the location's.
    Location,
}

/// The kind of an entry's value, as TIFF 6.0 numbers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// 1, unsigned bytes.
    Byte,
    /// 2, ASCII text ending in a zero.
    Ascii,
    /// 3, unsigned 16-bit numbers.
    Short,
    /// 4, unsigned 32-bit numbers.
    Long,
    /// 5, fractions of two unsigned 32-bit numbers.
    Rational,
    /// 6, signed bytes.
    SignedByte,
    /// 7, bytes of a meaning of their own.
    Undefined,
    /// 8, signed 16-bit numbers.
    SignedShort,
    /// 9, signed 32-bit numbers.
    SignedLong,
    /// 10, fractions of two signed 32-bit numbers.
    SignedRational,
    /// 11, 32-bit floating-point numbers.
    Float,
    /// 12, 64-bit floating-point numbers.
    Double,
}

impl Kind {
    /// The kind TIFF numbers `number`.
    #[must_use]
    pub fn of(number: u16) -> Option<Self> {
        Some(match number {
            1 => Self::Byte,
            2 => Self::Ascii,
            3 => Self::Short,
            4 => Self::Long,
            5 => Self::Rational,
            6 => Self::SignedByte,
            7 => Self::Undefined,
            8 => Self::SignedShort,
            9 => Self::SignedLong,
            10 => Self::SignedRational,
            11 => Self::Float,
            12 => Self::Double,
            _ => return None,
        })
    }

    /// The number TIFF gives the kind.
    #[must_use]
    pub fn number(self) -> u16 {
        self as u16 + 1
    }

    /// The bytes of one element whose order is swapped together: a
    /// fraction's two numbers each.
    #[must_use]
    pub fn unit(self) -> usize {
        match self {
            Self::Byte | Self::Ascii | Self::SignedByte | Self::Undefined => 1,
            Self::Short | Self::SignedShort => 2,
            Self::Long | Self::SignedLong | Self::Float => 4,
            Self::Rational | Self::SignedRational | Self::Double => 8,
        }
    }

    /// Whether the kind's elements are two numbers of four bytes each.
    fn is_fraction(self) -> bool {
        matches!(self, Self::Rational | Self::SignedRational)
    }
}

/// An entry kept: where it was, its tag, its kind and count, and its
/// value's bytes in little-endian order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The directory it belongs to.
    pub directory: Directory,
    /// The tag.
    pub tag: u16,
    /// The kind of its value.
    pub kind: Kind,
    /// The number of elements.
    pub count: u32,
    /// The value, little-endian.
    pub value: Vec<u8>,
}

/// A block being read, and its byte order.
struct Block<'a> {
    bytes: &'a [u8],
    little: bool,
}

impl Block<'_> {
    /// The two bytes at `at`, as a number.
    fn short(&self, at: usize) -> Result<u16, Error> {
        let bytes: [u8; 2] = self
            .bytes
            .get(at..at + 2)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(Error::Exif(at))?;
        Ok(if self.little {
            u16::from_le_bytes(bytes)
        } else {
            u16::from_be_bytes(bytes)
        })
    }

    /// The four bytes at `at`, as a number.
    fn long(&self, at: usize) -> Result<u32, Error> {
        let bytes: [u8; 4] = self
            .bytes
            .get(at..at + 4)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(Error::Exif(at))?;
        Ok(if self.little {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        })
    }

    /// The entries of the directory at `at`, raw: tag, kind number,
    /// count, and where the entry begins.
    fn directory(&self, at: usize) -> Result<Vec<(u16, u16, u32, usize)>, Error> {
        let count = usize::from(self.short(at)?);
        if count > MOST_ENTRIES {
            return Err(Error::Exif(at));
        }
        (0..count)
            .map(|place| {
                let entry = at + 2 + 12 * place;
                if self.bytes.len() < entry + 12 {
                    return Err(Error::Exif(entry));
                }
                Ok((
                    self.short(entry)?,
                    self.short(entry + 2)?,
                    self.long(entry + 4)?,
                    entry,
                ))
            })
            .collect()
    }

    /// The value of the entry beginning at `entry`, little-endian, its
    /// entry and value written taken from what is `left` of the
    /// [`BUDGET`].
    fn value(
        &self,
        entry: usize,
        kind: Kind,
        count: u32,
        left: &mut usize,
    ) -> Result<Vec<u8>, Error> {
        let length = usize::try_from(count)
            .ok()
            .and_then(|count| count.checked_mul(kind.unit()))
            .filter(|length| 12 + stored(*length) <= *left)
            .ok_or(Error::Exif(entry))?;
        *left -= 12 + stored(length);
        let start = if length <= 4 {
            entry + 8
        } else {
            usize::try_from(self.long(entry + 8)?).map_err(|_| Error::Exif(entry))?
        };
        let mut value = self
            .bytes
            .get(start..start.checked_add(length).ok_or(Error::Exif(entry))?)
            .ok_or(Error::Exif(entry))?
            .to_vec();
        if !self.little {
            let swapped = if kind.is_fraction() { 4 } else { kind.unit() };
            for element in value.chunks_exact_mut(swapped) {
                element.reverse();
            }
        }
        Ok(value)
    }
}

/// The record of the EXIF block `bytes`.
///
/// # Errors
///
/// [`Error::Exif`] at the first byte that breaks the structure.
pub fn read(bytes: &[u8]) -> Result<super::Record, Error> {
    let little = match bytes.get(..2) {
        Some(b"II") => true,
        Some(b"MM") => false,
        _ => return Err(Error::Exif(0)),
    };
    let block = Block { bytes, little };
    if block.short(2)? != 42 {
        return Err(Error::Exif(2));
    }
    let first = usize::try_from(block.long(4)?).map_err(|_| Error::Exif(4))?;
    let mut record = super::Record::default();
    let mut left = BUDGET;
    let mut directories = vec![(Directory::Image, first)];
    let mut place = 0;
    while let Some(&(directory, at)) = directories.get(place) {
        place += 1;
        for (tag, number, count, entry) in block.directory(at)? {
            if let Some(&(_, _, target)) = POINTERS
                .iter()
                .find(|(holder, pointer, _)| *holder == directory && *pointer == tag)
            {
                let offset =
                    usize::try_from(block.long(entry + 8)?).map_err(|_| Error::Exif(entry))?;
                if directories.iter().all(|(known, _)| *known != target) {
                    directories.push((target, offset));
                }
                continue;
            }
            if directory == Directory::Image && tag == ORIENTATION {
                // The first valid one counts, as an entry of any other
                // tag does. The entry's twelve bytes are there: the
                // directory's reading checked them.
                record.orientation = record.orientation.or_else(|| {
                    (number == 3 && count == 1)
                        .then(|| block.short(entry + 8).ok())
                        .flatten()
                        .filter(|value| (1..=8).contains(value))
                });
                continue;
            }
            let Some(kind) = Kind::of(number) else {
                continue;
            };
            if privacy(directory, tag).is_some() {
                record.entries.push(Entry {
                    directory,
                    tag,
                    kind,
                    count,
                    value: block.value(entry, kind, count, &mut left)?,
                });
            }
        }
    }
    record
        .entries
        .sort_by_key(|entry| (entry.directory, entry.tag));
    record
        .entries
        .dedup_by_key(|entry| (entry.directory, entry.tag));
    Ok(record)
}

/// A fresh little-endian EXIF block of `entries`, with `orientation` and
/// the editor as the software in IFD0, and the photo's, the
/// interoperability and the location's directories where they have
/// entries.
///
/// The directories follow one another in that order, each with its long
/// values after it, so that where each begins is known before any is
/// written and every pointer is written with its value.
///
/// # Errors
///
/// [`Error::Size`] where the block would not fit a JPEG's `APP1`
/// segment -- never for a record read, whose entries are budgeted, but
/// for entries gathered by other means. Every count and offset of a block
/// that fits is far inside its field.
pub fn written(entries: &[&Entry], orientation: u16) -> Result<Vec<u8>, Error> {
    let software = Entry {
        directory: Directory::Image,
        tag: SOFTWARE_TAG,
        kind: Kind::Ascii,
        count: u32::try_from(SOFTWARE.len() + 1).unwrap_or(u32::MAX),
        value: [SOFTWARE.as_bytes(), &[0]].concat(),
    };
    let oriented = Entry {
        directory: Directory::Image,
        tag: ORIENTATION,
        kind: Kind::Short,
        count: 1,
        value: orientation.to_le_bytes().to_vec(),
    };
    // The directories in the order they are written, which is the order
    // of [`Directory`]: a directory's place is its number.
    let mut directories: [Vec<&Entry>; 4] = [
        Directory::Image,
        Directory::Photo,
        Directory::Interoperability,
        Directory::Location,
    ]
    .map(|directory| {
        entries
            .iter()
            .copied()
            .filter(|entry| entry.directory == directory)
            .collect()
    });
    directories[0].extend([&software, &oriented]);
    // A directory is written where it has entries or points to one that
    // is written -- the photo's, for the interoperability directory. A
    // pointer's target comes after its holder, so the last are decided
    // first.
    let mut written = [false; 4];
    for place in (0..4).rev() {
        written[place] = !directories[place].is_empty()
            || POINTERS
                .iter()
                .any(|(holder, _, target)| *holder as usize == place && written[*target as usize]);
    }
    let held = |place: usize| {
        POINTERS.iter().filter(move |(holder, _, target)| {
            *holder as usize == place && written[*target as usize]
        })
    };
    // Where each written directory begins: after the header and the
    // written ones before it.
    let mut starts = [0_usize; 4];
    let mut at = 8;
    for (place, entries) in directories.iter().enumerate() {
        if written[place] {
            starts[place] = at;
            at += 2
                + 12 * (entries.len() + held(place).count())
                + 4
                + entries
                    .iter()
                    .map(|entry| stored(entry.value.len()))
                    .sum::<usize>();
        }
    }
    if at > jpeg::LARGEST_BLOCK {
        return Err(Error::Size(at));
    }
    let pointers: Vec<Vec<Entry>> = (0..4)
        .map(|place| {
            held(place)
                .map(|(holder, tag, target)| Entry {
                    directory: *holder,
                    tag: *tag,
                    kind: Kind::Long,
                    count: 1,
                    value: offset(starts[*target as usize]).to_le_bytes().to_vec(),
                })
                .collect()
        })
        .collect();
    let mut block = b"II*\0\x08\0\0\0".to_vec();
    for ((entries, pointers), written) in directories.iter_mut().zip(&pointers).zip(written) {
        if written {
            entries.extend(pointers);
            entries.sort_by_key(|entry| entry.tag);
            written_directory(&mut block, entries);
        }
    }
    Ok(block)
}

/// `entries` written at the end of `block` as a directory, their long
/// values after it. The block fits a segment, so its count fits 16 bits.
fn written_directory(block: &mut Vec<u8>, entries: &[&Entry]) {
    let at = block.len();
    let count = u16::try_from(entries.len()).unwrap_or(u16::MAX);
    block.extend_from_slice(&count.to_le_bytes());
    let mut data_at = at + 2 + 12 * entries.len() + 4;
    let mut data = Vec::new();
    for entry in entries {
        block.extend_from_slice(&entry.tag.to_le_bytes());
        block.extend_from_slice(&entry.kind.number().to_le_bytes());
        block.extend_from_slice(&entry.count.to_le_bytes());
        if entry.value.len() <= 4 {
            let mut inline = entry.value.clone();
            inline.resize(4, 0);
            block.extend_from_slice(&inline);
        } else {
            block.extend_from_slice(&offset(data_at).to_le_bytes());
            data.extend_from_slice(&entry.value);
            data_at += entry.value.len();
            // A value begins on a word boundary, as TIFF asks.
            if entry.value.len() % 2 == 1 {
                data.push(0);
                data_at += 1;
            }
        }
    }
    // No next directory: IFD1, the thumbnail, is never written.
    block.extend_from_slice(&0_u32.to_le_bytes());
    block.extend_from_slice(&data);
}

/// An offset in a block, which fits a segment's 64 KiB.
fn offset(at: usize) -> u32 {
    u32::try_from(at).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::{Directory, Entry, Kind, read, written};
    use crate::metadata::Error;
    use crate::metadata::jpeg::{LARGEST_BLOCK, with_exif};
    use crate::saving::Location;

    #[test]
    fn every_kind_numbers_itself() {
        for number in 1..=12 {
            let kind = Kind::of(number).expect("a kind");
            assert_eq!(kind.number(), number);
            assert!([1, 2, 4, 8].contains(&kind.unit()));
        }
        assert_eq!(Kind::of(13), None);
    }

    #[test]
    fn a_written_block_reads_back() {
        let make = Entry {
            directory: Directory::Image,
            tag: 0x010f,
            kind: Kind::Ascii,
            count: 7,
            value: b"Camera\0".to_vec(),
        };
        let exposure = Entry {
            directory: Directory::Photo,
            tag: 0x829a,
            kind: Kind::Rational,
            count: 1,
            value: [1_u32.to_le_bytes(), 250_u32.to_le_bytes()].concat(),
        };
        let latitude = Entry {
            directory: Directory::Location,
            tag: 0x0002,
            kind: Kind::Rational,
            count: 3,
            value: [52_u32, 1, 31, 1, 7, 1]
                .iter()
                .flat_map(|number| number.to_le_bytes())
                .collect(),
        };
        let block = written(&[&make, &exposure, &latitude], 6).expect("a block");
        // A kind TIFF does not number is passed over: IFD0's first entry,
        // the make, given kind 13.
        let mut unknown = block.clone();
        unknown[12..14].copy_from_slice(&13_u16.to_le_bytes());
        assert_eq!(read(&unknown).map(|record| record.entries.len()), Ok(2));
        let record = read(&block).expect("a block");
        assert_eq!(record.orientation, Some(6));
        assert_eq!(record.entries, vec![make, exposure, latitude]);
        // A block of nothing but the orientation and the software.
        let bare = read(&written(&[], 3).expect("a block")).expect("a block");
        assert_eq!(bare.orientation, Some(3));
        assert_eq!(bare.entries, Vec::new());
    }

    #[test]
    fn a_broken_block_is_refused_where_it_breaks() {
        assert_eq!(read(b"XX"), Err(Error::Exif(0)));
        assert_eq!(read(b"II\x2b\0\x08\0\0\0"), Err(Error::Exif(2)));
        assert_eq!(read(b"II*\0\x08\0\0\0"), Err(Error::Exif(8)));
        assert_eq!(read(b"II*\0\x08\0"), Err(Error::Exif(4)));
        let many = [b"II*\0\x08\0\0\0".as_slice(), &[0x01, 0x08]].concat();
        assert_eq!(read(&many), Err(Error::Exif(8)));
        let short_entry = [b"II*\0\x08\0\0\0".as_slice(), &[1, 0, 0x0f, 0x01]].concat();
        assert_eq!(read(&short_entry), Err(Error::Exif(10)));
    }

    /// A big-endian block whose IFD0 holds `entries`, raw.
    fn big_endian(entries: &[[u8; 12]]) -> Vec<u8> {
        let mut block = b"MM\0*\0\0\0\x08".to_vec();
        block.extend_from_slice(&u16::try_from(entries.len()).expect("few").to_be_bytes());
        for entry in entries {
            block.extend_from_slice(entry);
        }
        block.extend_from_slice(&[0; 4]);
        block
    }

    #[test]
    fn the_first_orientation_is_the_one_read() {
        let turned = [0x01, 0x12, 0x00, 0x03, 0, 0, 0, 1, 0x00, 0x06, 0, 0];
        let mirrored = [0x01, 0x12, 0x00, 0x03, 0, 0, 0, 1, 0x00, 0x02, 0, 0];
        let record = read(&big_endian(&[turned, mirrored])).expect("a block");
        assert_eq!(record.orientation, Some(6));
        let wrong = [0x01, 0x12, 0x00, 0x04, 0, 0, 0, 1, 0, 0, 0, 9];
        let record = read(&big_endian(&[wrong, mirrored])).expect("a block");
        assert_eq!(record.orientation, Some(2));
    }

    /// A big-endian block whose IFD0 points to a location directory of
    /// `count` entries, each 60 bytes at the same place.
    fn many_locations(count: u16) -> Vec<u8> {
        let at = |offset: usize| u32::try_from(offset).expect("small").to_be_bytes();
        let data = 26 + 2 + 12 * usize::from(count) + 4;
        let mut block = b"MM\0*\0\0\0\x08\0\x01".to_vec();
        block.extend_from_slice(&[0x88, 0x25, 0, 4, 0, 0, 0, 1]);
        block.extend_from_slice(&at(26));
        block.extend_from_slice(&[0; 4]);
        block.extend_from_slice(&count.to_be_bytes());
        for tag in 0..count {
            block.extend_from_slice(&tag.to_be_bytes());
            block.extend_from_slice(&[0, 7, 0, 0, 0, 60]);
            block.extend_from_slice(&at(data));
        }
        block.extend_from_slice(&[0; 4]);
        block.extend_from_slice(&[b'L'; 60]);
        block
    }

    #[test]
    fn a_record_read_always_fits_its_segment_written() {
        // 908 entries of 60 bytes take 65,376 written, inside the budget;
        // 909 would not fit an APP1 segment with the frame, and are
        // refused as they are read rather than when the photo is saved.
        let record = read(&many_locations(908)).expect("a block");
        assert_eq!(record.entries.len(), 908);
        let block = record.exif(Location::Kept, 1).expect("a block");
        assert!(block.len() <= LARGEST_BLOCK, "{}", block.len());
        let jpeg = [0xff, 0xd8, 0xff, 0xda, 0x00, 0x02, 0x12, 0xff, 0xd9];
        assert!(with_exif(&jpeg, &block).is_ok());
        assert_eq!(
            read(&many_locations(909)).map(|record| record.entries.len()),
            Err(Error::Exif(26 + 2 + 12 * 908))
        );
    }

    #[test]
    fn entries_gathered_past_a_segment_are_refused_not_clamped() {
        // The header, IFD0 with the software, the orientation and the
        // pointer, the location's directory and 5,455 short entries, held
        // by no record read, take 76 + 12 * 5,455 = 65,536 bytes: nine
        // more than a segment holds, and 65,536 entries would not count.
        let latitude = Entry {
            directory: Directory::Location,
            tag: 0x0001,
            kind: Kind::Ascii,
            count: 2,
            value: b"N\0".to_vec(),
        };
        let fits = vec![&latitude; 5_454];
        let block = written(&fits, 1).expect("a block");
        assert_eq!(block.len(), LARGEST_BLOCK - 3);
        let over = vec![&latitude; 5_455];
        assert_eq!(written(&over, 1), Err(Error::Size(LARGEST_BLOCK + 9)));
    }

    #[test]
    fn the_interoperability_index_is_kept() {
        // Adobe RGB as a DCF camera names it, without an ICC profile.
        let index = Entry {
            directory: Directory::Interoperability,
            tag: 0x0001,
            kind: Kind::Ascii,
            count: 4,
            value: b"R03\0".to_vec(),
        };
        let block = written(&[&index], 1).expect("a block");
        let record = read(&block).expect("a block");
        assert_eq!(record.entries, vec![index.clone()]);
        let exposure = Entry {
            directory: Directory::Photo,
            tag: 0x829a,
            kind: Kind::Rational,
            count: 1,
            value: [1_u32.to_le_bytes(), 60_u32.to_le_bytes()].concat(),
        };
        let both = read(&written(&[&exposure, &index], 6).expect("a block")).expect("a block");
        assert_eq!(both.entries, vec![exposure, index]);
        assert_eq!(both.orientation, Some(6));
    }

    #[test]
    fn a_duplicate_pointer_is_read_once() {
        let pointer = [0x87, 0x69, 0x00, 0x04, 0, 0, 0, 1, 0, 0, 0, 8];
        let record = read(&big_endian(&[pointer, pointer])).expect("a block");
        assert_eq!(record.entries, Vec::new());
    }

    #[test]
    fn a_big_endian_value_is_turned_little_endian() {
        let exposure = [0x82, 0x9a, 0x00, 0x05, 0, 0, 0, 1, 0, 0, 0, 44];
        let mut photo = b"MM\0*\0\0\0\x08\0\x01\x87\x69\0\x04\0\0\0\x01\0\0\0\x1a\0\0\0\0".to_vec();
        photo.extend_from_slice(&[0, 1]);
        photo.extend_from_slice(&exposure);
        photo.extend_from_slice(&[0; 4]);
        photo.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 250]);
        let record = read(&photo).expect("a block");
        assert_eq!(
            record.entries[0].value,
            [1_u32.to_le_bytes(), 250_u32.to_le_bytes()].concat()
        );
    }
}
