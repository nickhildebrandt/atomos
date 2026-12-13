// SPDX-License-Identifier: Apache-2.0

//! A pack's two files as `gitformat-pack(5)` lays them out: the index,
//! version 2, which says where in the pack each object starts, and the
//! header each object starts with there -- its kind and length, and for a
//! delta where its base is.

use crate::object::{Kind, NAME, Name};

/// What is wrong with a pack's index or with an object's header in it.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Not an index of version 2, which Git has written since 1.5.2.
    #[error("the pack's index is not one of version 2")]
    Version,
    /// The index is not as long as what it counts, or out of order.
    #[error("the pack's index is malformed: {0}")]
    Malformed(&'static str),
    /// The index's own checksum does not hold.
    #[error("the pack's index does not hold to its checksum")]
    Checksum,
    /// An object's header is cut short, or says a length past 64 bits.
    #[error("an object's header in the pack is cut short")]
    Header,
    /// An object's header numbers no kind and no delta.
    #[error("an object's header in the pack numbers the kind {0}, which Git has not")]
    Kind(u8),
}

/// The index's first four bytes: `\377tOc`.
const MAGIC: [u8; 4] = [0xff, b't', b'O', b'c'];

/// What a pack's index says: each object's name, and where it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index {
    /// The names, in order.
    names: Vec<Name>,
    /// Where each starts in the pack, in the names' order.
    offsets: Vec<u64>,
}

impl Index {
    /// A pack's index, version 2: the fan-out table, the names in order,
    /// their checksums, their offsets -- the large ones in a table of
    /// their own -- the pack's checksum, and its own.
    ///
    /// # Errors
    ///
    /// [`Error`]: another version, a length that is not what the table
    /// counts, names out of order, an offset into no large one, or a
    /// checksum that does not hold.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < 8 || bytes[..4] != MAGIC || bytes[4..8] != [0, 0, 0, 2] {
            return Err(Error::Version);
        }
        let fanout = bytes
            .get(8..8 + 256 * 4)
            .ok_or(Error::Malformed("the fan-out table is cut short"))?;
        let mut counted = Vec::with_capacity(256);
        for word in fanout.as_chunks::<4>().0 {
            counted.push(u32::from_be_bytes(*word));
        }
        if counted.windows(2).any(|pair| pair[1] < pair[0]) {
            return Err(Error::Malformed("the fan-out table falls"));
        }
        // Every count of 32 bits is one: atomos builds for x86-64 alone (§5).
        let count = counted[255] as usize;
        let names_at = 8 + 256 * 4;
        let offsets_at = names_at + count * (NAME + 4);
        let large_at = offsets_at + count * 4;
        let trailer = bytes
            .len()
            .checked_sub(2 * NAME)
            .filter(|end| *end >= large_at)
            .ok_or(Error::Malformed("it is shorter than the objects it counts"))?;
        let large = &bytes[large_at..trailer];
        if !large.len().is_multiple_of(8) {
            return Err(Error::Malformed("its table of large offsets is cut short"));
        }
        if openssl::sha::sha1(&bytes[..bytes.len() - NAME]) != bytes[bytes.len() - NAME..] {
            return Err(Error::Checksum);
        }
        let mut names: Vec<Name> = Vec::with_capacity(count);
        for name in bytes[names_at..names_at + count * NAME]
            .as_chunks::<NAME>()
            .0
        {
            if names.last().is_some_and(|last| last >= name) {
                return Err(Error::Malformed("its names are out of order"));
            }
            names.push(*name);
        }
        let mut beginning = [0usize; 256];
        for name in &names {
            beginning[usize::from(name[0])] += 1;
        }
        let mut below = 0;
        for (counted, beginning) in counted.iter().zip(beginning) {
            below += beginning;
            if usize::try_from(*counted).ok() != Some(below) {
                return Err(Error::Malformed("the fan-out table miscounts its names"));
            }
        }
        let mut offsets = Vec::with_capacity(count);
        for word in bytes[offsets_at..large_at].as_chunks::<4>().0 {
            let offset = u32::from_be_bytes(*word);
            if offset & 0x8000_0000 == 0 {
                offsets.push(u64::from(offset));
                continue;
            }
            let at = usize::try_from(offset & 0x7fff_ffff).unwrap_or(usize::MAX);
            let wide = at
                .checked_mul(8)
                .and_then(|start| large.get(start..start + 8))
                .ok_or(Error::Malformed(
                    "an offset points past its table of large ones",
                ))?;
            let mut eight = [0u8; 8];
            eight.copy_from_slice(wide);
            offsets.push(u64::from_be_bytes(eight));
        }
        Ok(Self { names, offsets })
    }

    /// Where the object `name` starts in the pack, if the pack holds it.
    #[must_use]
    pub fn offset(&self, name: &Name) -> Option<u64> {
        self.names
            .binary_search(name)
            .ok()
            .map(|at| self.offsets[at])
    }
}

/// An object's header in a pack: what it is, and how long it is inflated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Header {
    /// An object of its own.
    Whole {
        /// Its kind.
        kind: Kind,
        /// Its length, inflated.
        size: u64,
    },
    /// A delta whose base starts `back` bytes before it in the same pack.
    OffsetDelta {
        /// The delta's length, inflated.
        size: u64,
        /// How far before this object its base starts.
        back: u64,
    },
    /// A delta whose base is the object named.
    ReferenceDelta {
        /// The delta's length, inflated.
        size: u64,
        /// Its base's name.
        base: Name,
    },
}

impl Header {
    /// The header at the start of `bytes`, and how many bytes it took: a
    /// byte of three bits of kind and four of length, more of seven bits of
    /// length each while the high bit is set; for a delta at an offset,
    /// that offset, Git's own way (seven bits a byte, the most significant
    /// first, one added for every byte after the first); for a delta of a
    /// name, the name.
    ///
    /// # Errors
    ///
    /// [`Error::Header`] for bytes cut short or a length past 64 bits,
    /// [`Error::Kind`] for a kind Git has not.
    pub fn read(bytes: &[u8]) -> Result<(Self, usize), Error> {
        let (&first, mut rest) = bytes.split_first().ok_or(Error::Header)?;
        let number = (first >> 4) & 0x07;
        let mut size = u64::from(first & 0x0f);
        let mut shift = 4u32;
        let mut more = first & 0x80 != 0;
        while more {
            let (&byte, after) = rest.split_first().ok_or(Error::Header)?;
            rest = after;
            let bits = u64::from(byte & 0x7f);
            if shift > 63 || bits >> (64 - shift) != 0 {
                return Err(Error::Header);
            }
            size |= bits << shift;
            shift += 7;
            more = byte & 0x80 != 0;
        }
        let header = match number {
            6 => {
                let (&byte, after) = rest.split_first().ok_or(Error::Header)?;
                rest = after;
                let mut back = u64::from(byte & 0x7f);
                let mut more = byte & 0x80 != 0;
                while more {
                    let (&byte, after) = rest.split_first().ok_or(Error::Header)?;
                    rest = after;
                    back = back
                        .checked_add(1)
                        .filter(|back| back.leading_zeros() >= 7)
                        .ok_or(Error::Header)?
                        << 7
                        | u64::from(byte & 0x7f);
                    more = byte & 0x80 != 0;
                }
                Self::OffsetDelta { size, back }
            }
            7 => {
                let named = rest.get(..NAME).ok_or(Error::Header)?;
                let mut base = [0u8; NAME];
                base.copy_from_slice(named);
                rest = &rest[NAME..];
                Self::ReferenceDelta { size, base }
            }
            number => Self::Whole {
                kind: Kind::numbered(number).ok_or(Error::Kind(number))?,
                size,
            },
        };
        Ok((header, bytes.len() - rest.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Header, Index, MAGIC};
    use crate::object::Kind;

    /// An index of version 2 holding `objects`, as Git writes one: the
    /// large offsets in a table of their own.
    fn index(objects: &[([u8; 20], u64)]) -> Vec<u8> {
        let mut sorted = objects.to_vec();
        sorted.sort_unstable();
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&[0, 0, 0, 2]);
        for first in 0..=255u8 {
            let below = sorted.iter().filter(|(name, _)| name[0] <= first).count();
            bytes.extend_from_slice(&u32::try_from(below).expect("few").to_be_bytes());
        }
        for (name, _) in &sorted {
            bytes.extend_from_slice(name);
        }
        for _ in &sorted {
            bytes.extend_from_slice(&[0; 4]);
        }
        let mut large = Vec::new();
        for (_, offset) in &sorted {
            if *offset < 0x8000_0000 {
                bytes.extend_from_slice(&u32::try_from(*offset).expect("small").to_be_bytes());
            } else {
                let at = u32::try_from(large.len() / 8).expect("few");
                bytes.extend_from_slice(&(at | 0x8000_0000).to_be_bytes());
                large.extend_from_slice(&offset.to_be_bytes());
            }
        }
        bytes.extend_from_slice(&large);
        bytes.extend_from_slice(&[0; 20]);
        let checksum = openssl::sha::sha1(&bytes);
        bytes.extend_from_slice(&checksum);
        bytes
    }

    /// `bytes` with its checksum made again, after a change to them.
    fn resealed(mut bytes: Vec<u8>) -> Vec<u8> {
        let end = bytes.len() - 20;
        let checksum = openssl::sha::sha1(&bytes[..end]);
        bytes[end..].copy_from_slice(&checksum);
        bytes
    }

    #[test]
    fn an_index_says_where_each_object_starts_small_or_large() {
        let small = [0x10; 20];
        let large = [0xa0; 20];
        let read = Index::read(&index(&[(large, 0x1_0000_0000), (small, 12)])).expect("an index");
        assert_eq!(read.offset(&small), Some(12));
        assert_eq!(read.offset(&large), Some(0x1_0000_0000));
        assert_eq!(read.offset(&[0x11; 20]), None);
        let empty = Index::read(&index(&[])).expect("an empty index");
        assert_eq!(empty.offset(&small), None);
    }

    #[test]
    fn an_index_of_another_version_or_malformed_is_refused() {
        let good = index(&[([0x10; 20], 12), ([0x20; 20], 0x8000_0000)]);
        assert_eq!(Index::read(&good[..7]), Err(Error::Version));
        let mut version = good.clone();
        version[7] = 1;
        assert_eq!(Index::read(&version), Err(Error::Version));
        assert_eq!(
            Index::read(&good[..100]),
            Err(Error::Malformed("the fan-out table is cut short"))
        );
        let mut falls = good.clone();
        falls[8 + 4 * 0x15 + 3] = 9;
        assert_eq!(
            Index::read(&resealed(falls)),
            Err(Error::Malformed("the fan-out table falls"))
        );
        let mut more = good.clone();
        more[8 + 4 * 255 + 3] = 3;
        assert_eq!(
            Index::read(&resealed(more)),
            Err(Error::Malformed("it is shorter than the objects it counts"))
        );
        let mut cut = good[..good.len() - 40].to_vec();
        cut.extend_from_slice(&[0; 3]);
        cut.extend_from_slice(&[0; 40]);
        assert_eq!(
            Index::read(&resealed(cut)),
            Err(Error::Malformed("its table of large offsets is cut short"))
        );
        let mut tampered = good.clone();
        tampered[8 + 1024] ^= 1;
        assert_eq!(Index::read(&tampered), Err(Error::Checksum));
        let mut order = good.clone();
        order[8 + 1024..8 + 1024 + 20].copy_from_slice(&[0x20; 20]);
        assert_eq!(
            Index::read(&resealed(order)),
            Err(Error::Malformed("its names are out of order"))
        );
        let mut miscounted = good.clone();
        miscounted[8 + 4 * 0x10 + 3] = 0;
        assert_eq!(
            Index::read(&resealed(miscounted)),
            Err(Error::Malformed("the fan-out table miscounts its names"))
        );
        let mut past = good;
        let offsets = 8 + 1024 + 2 * 24;
        past[offsets + 4..offsets + 8].copy_from_slice(&0x8000_0001u32.to_be_bytes());
        assert_eq!(
            Index::read(&resealed(past)),
            Err(Error::Malformed(
                "an offset points past its table of large ones"
            ))
        );
    }

    #[test]
    fn a_header_says_its_kind_its_length_and_where_its_base_is() {
        // A commit of 0x123 bytes: 0x93 0x12 -- three in the first byte's
        // four bits, 0x12 shifted by four after it.
        assert_eq!(
            Header::read(&[0x93, 0x12, 0xff]),
            Ok((
                Header::Whole {
                    kind: Kind::Commit,
                    size: 0x123
                },
                2
            ))
        );
        assert_eq!(
            Header::read(&[0x35]),
            Ok((
                Header::Whole {
                    kind: Kind::Blob,
                    size: 5
                },
                1
            ))
        );
        // A delta 130 bytes back: 0x80 0x02, Git's offset with its one added.
        assert_eq!(
            Header::read(&[0x64, 0x80, 0x02]),
            Ok((Header::OffsetDelta { size: 4, back: 130 }, 3))
        );
        assert_eq!(
            Header::read(&[0x64, 0x05]),
            Ok((Header::OffsetDelta { size: 4, back: 5 }, 2))
        );
        let mut reference = vec![0x74];
        reference.extend_from_slice(&[9; 20]);
        assert_eq!(
            Header::read(&reference),
            Ok((
                Header::ReferenceDelta {
                    size: 4,
                    base: [9; 20]
                },
                21
            ))
        );
    }

    #[test]
    fn a_header_cut_short_too_long_or_of_no_kind_is_refused() {
        for (bytes, refused) in [
            (&[][..], Error::Header),
            (&[0x93][..], Error::Header),
            (&[0x64][..], Error::Header),
            (&[0x64, 0x80][..], Error::Header),
            (&[0x74, 1, 2][..], Error::Header),
            (&[0x05][..], Error::Kind(0)),
            (&[0x55][..], Error::Kind(5)),
            (
                &[0x9f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f][..],
                Error::Header,
            ),
            (
                &[
                    0x9f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
                ][..],
                Error::Header,
            ),
            (
                &[
                    0x64, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
                ][..],
                Error::Header,
            ),
        ] {
            assert_eq!(Header::read(bytes), Err(refused), "{bytes:?}");
        }
    }

    proptest::proptest! {
        #[test]
        fn a_pack_header_of_any_kind_and_length_reads_back(
            number in 1u8..=4,
            size in proptest::num::u64::ANY,
            trailing in proptest::collection::vec(proptest::num::u8::ANY, 0..8),
        ) {
            let mut left = size >> 4;
            let mut bytes = vec![(number << 4) | u8::try_from(size & 0x0f).expect("four bits")];
            if left > 0 {
                bytes[0] |= 0x80;
            }
            while left > 0 {
                let mut byte = u8::try_from(left & 0x7f).expect("seven bits");
                left >>= 7;
                if left > 0 {
                    byte |= 0x80;
                }
                bytes.push(byte);
            }
            let used = bytes.len();
            bytes.extend_from_slice(&trailing);
            let kind = Kind::numbered(number).expect("a kind");
            proptest::prop_assert_eq!(Header::read(&bytes), Ok((Header::Whole { kind, size }, used)));
        }
    }
}
