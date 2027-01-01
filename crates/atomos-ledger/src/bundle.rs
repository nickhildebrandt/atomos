// SPDX-License-Identifier: Apache-2.0

//! An entry bundle, as C2SP's tlog-tiles has it: the entries of a tile's
//! leaves, each behind its length as a big-endian 16-bit number, so that an
//! entry is at most [`LONGEST`] bytes.

use crate::tile::WIDTH;

/// The longest entry a bundle holds.
pub const LONGEST: usize = u16::MAX as usize;

atomos_error::error! {
    /// Why bytes are not a bundle.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// An entry's length runs past the end.
        #[error("the bundle's entry at byte {offset} runs past its end")]
        Cut {
            /// Where the entry's length begins.
            offset: usize,
        },
        /// An entry is longer than a bundle holds.
        #[error("an entry of {length} bytes is longer than the {LONGEST} a bundle holds")]
        Long {
            /// How long it is.
            length: usize,
        },
        /// It holds no entry, or more than a tile has leaves.
        #[error("the bundle holds {entries} entries, and a bundle holds 1 to 256")]
        Count {
            /// How many it holds.
            entries: usize,
        },
    }
}

/// `entries` written as a bundle, after `bundle`'s.
///
/// # Errors
///
/// [`Error::Long`] where an entry is longer than [`LONGEST`]; nothing is
/// written then.
pub fn write(bundle: &mut Vec<u8>, entries: &[&[u8]]) -> Result<(), Error> {
    let mut written = Vec::with_capacity(entries.iter().map(|entry| entry.len() + 2).sum());
    for entry in entries {
        let length = u16::try_from(entry.len()).map_err(|_| Error::Long {
            length: entry.len(),
        })?;
        written.extend_from_slice(&length.to_be_bytes());
        written.extend_from_slice(entry);
    }
    bundle.append(&mut written);
    Ok(())
}

/// The entries the bundle `bytes` holds, in order.
///
/// # Errors
///
/// [`Error::Cut`] where an entry runs past the end, and [`Error::Count`]
/// where there are none or more than 256.
pub fn read(bytes: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut entries = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        let length = bytes
            .get(offset..offset + 2)
            .map(|length| usize::from(u16::from_be_bytes([length[0], length[1]])))
            .ok_or(Error::Cut { offset })?;
        let entry = bytes
            .get(offset + 2..offset + 2 + length)
            .ok_or(Error::Cut { offset })?;
        entries.push(entry);
        offset += 2 + length;
        if entries.len() as u64 > WIDTH {
            return Err(Error::Count {
                entries: entries.len(),
            });
        }
    }
    if entries.is_empty() {
        return Err(Error::Count { entries: 0 });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{Error, LONGEST, read, write};

    fn written(entries: &[&[u8]]) -> Vec<u8> {
        let mut bundle = Vec::new();
        write(&mut bundle, entries).expect("short entries");
        bundle
    }

    #[test]
    fn each_entry_is_behind_its_length_in_two_bytes() {
        let bundle = written(&[b"ab", b"", &[7; 300]]);
        assert_eq!(&bundle[..6], &[0, 2, b'a', b'b', 0, 0]);
        assert_eq!(&bundle[6..8], &[1, 44]);
        assert_eq!(read(&bundle), Ok(vec![&b"ab"[..], b"", &[7; 300]]));
    }

    #[test]
    fn a_cut_or_empty_or_overfull_bundle_is_refused() {
        assert_eq!(read(&[0]), Err(Error::Cut { offset: 0 }));
        assert_eq!(read(&[0, 1, 9, 0, 3, 1]), Err(Error::Cut { offset: 3 }));
        assert_eq!(read(&[]), Err(Error::Count { entries: 0 }));
        assert_eq!(
            read(&[0, 0].repeat(257)),
            Err(Error::Count { entries: 257 })
        );
        assert_eq!(
            read(&[0, 0].repeat(256)).map(|entries| entries.len()),
            Ok(256)
        );
    }

    #[test]
    fn an_entry_longer_than_two_bytes_count_is_written_nowhere() {
        let mut bundle = vec![1];
        let long = vec![0; LONGEST + 1];
        assert_eq!(
            write(&mut bundle, &[b"short", &long]),
            Err(Error::Long {
                length: LONGEST + 1
            })
        );
        assert_eq!(bundle, [1]);
        let longest = vec![0; LONGEST];
        assert_eq!(
            read(&written(&[&longest])).map(|entries| entries[0].len()),
            Ok(LONGEST)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_bundle_written_reads_back_as_its_entries(
            entries in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..600), 1..40),
        ) {
            let borrowed: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
            let bundle = written(&borrowed);
            prop_assert_eq!(read(&bundle), Ok(borrowed));
        }
    }
}
