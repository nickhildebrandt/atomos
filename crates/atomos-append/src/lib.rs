// SPDX-License-Identifier: Apache-2.0

//! The append form of a program's state (CONTRIBUTING §5d rule 52): the
//! one way a file that grows by appending -- a journal of steps, a log of
//! what a person did -- is written and read back after a crash.
//!
//! **A record** is its payload framed: the payload's length and its
//! CRC-32C (`atomos_checksum::CASTAGNOLI`), each a little-endian 32-bit number,
//! then the payload, at most [`RECORD`] bytes. What a payload means is its
//! caller's; this crate knows bytes alone. A file of records may begin
//! with a line of its caller's own, which the caller takes off before it
//! hands the records here.
//!
//! **Appended and synced.** A record is written at the file's end in one
//! write and its data synced (`fdatasync(2)`) before the append returns
//! ([`Log::append`]), so that the step it records counts only once it is
//! on the disk.
//!
//! **A torn tail, and nothing else, is cut.** A crash while a record is
//! written leaves the records before it whole and that one short, or with
//! a sector of it unwritten: [`read`] yields every whole record and names
//! where a last one the file ends inside of begins ([`Read::torn`]), the
//! length its writer cuts the file to ([`truncate`]) before it appends
//! again. A record that fails its CRC-32C with bytes behind it, or says it
//! is longer than a record may be, is no crash's: it is refused
//! ([`Fault`]), never cut away with the records behind it.
//!
//! ```
//! let mut file = atomos_append::framed(b"first").unwrap();
//! file.extend(atomos_append::framed(b"second").unwrap());
//! // A crash cut the third record short.
//! file.extend(&atomos_append::framed(b"third").unwrap()[..9]);
//! let read = atomos_append::read(&file).unwrap();
//! let payloads: Vec<&[u8]> = read.records.iter().map(|record| record.payload).collect();
//! assert_eq!(payloads, [&b"first"[..], &b"second"[..]]);
//! assert_eq!(read.torn, Some(27));
//! ```

#![forbid(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::path::Path;

/// How many bytes a record's payload holds at the most: 16 MiB.
pub const RECORD: usize = 16 << 20;

/// How many bytes frame a record: its length and its CRC-32C.
pub const FRAME: usize = 8;

/// A whole record read: where it begins, and its payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    /// Where its frame begins, counted from the first byte read.
    pub at: usize,
    /// Its payload.
    pub payload: &'a [u8],
}

/// What bytes of records hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read<'a> {
    /// The whole records, in order.
    pub records: Vec<Record<'a>>,
    /// Where a last record the bytes end inside of begins -- what they are
    /// cut to --; none where they end after a whole one.
    pub torn: Option<usize>,
}

atomos_error::error! {
    /// Why bytes of records were refused: a fault no crash leaves.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Fault {
        /// A record says it is longer than a record may be.
        #[error(
            "the record at byte {at} says it holds {length} bytes, more than the {RECORD} a record may"
        )]
        Length {
            /// Where its frame begins.
            at: usize,
            /// The length it says.
            length: usize,
        },
        /// A record fails its CRC-32C, and bytes follow it.
        #[error("the record at byte {at} fails its CRC-32C, and more follows it")]
        Checksum {
            /// Where its frame begins.
            at: usize,
        },
    }
}

impl Fault {
    /// Where the record refused begins.
    #[must_use]
    pub const fn at(&self) -> usize {
        match self {
            Self::Length { at, .. } | Self::Checksum { at } => *at,
        }
    }
}

atomos_error::error! {
    /// A payload larger than [`RECORD`], refused before it is framed.
    #[error("a record of {0} bytes is larger than the {RECORD} a record may hold")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TooLarge(pub usize);
}

/// `payload` framed as a record: its length, its CRC-32C and itself.
///
/// # Errors
///
/// [`TooLarge`] where it is larger than [`RECORD`].
pub fn framed(payload: &[u8]) -> Result<Vec<u8>, TooLarge> {
    if payload.len() > RECORD {
        return Err(TooLarge(payload.len()));
    }
    let length = u32::try_from(payload.len()).map_err(|_| TooLarge(payload.len()))?;
    let mut framed = Vec::with_capacity(FRAME + payload.len());
    framed.extend_from_slice(&length.to_le_bytes());
    framed.extend_from_slice(&atomos_checksum::CASTAGNOLI.checksum(payload).to_le_bytes());
    framed.extend_from_slice(payload);
    Ok(framed)
}

/// The records `bytes` hold, and where a torn last one begins.
///
/// A record is torn where the bytes end inside its frame or its payload,
/// or where it ends them and fails its CRC-32C: what a crash leaves of
/// the record it wrote last.
///
/// # Errors
///
/// [`Fault::Length`] where a record says it is longer than [`RECORD`],
/// [`Fault::Checksum`] where one fails its CRC-32C and bytes follow it.
pub fn read(bytes: &[u8]) -> Result<Read<'_>, Fault> {
    let mut records = Vec::new();
    let mut at = 0;
    while let Some(rest) = bytes.get(at..).filter(|rest| !rest.is_empty()) {
        let Some(frame) = rest.first_chunk::<FRAME>() else {
            return Ok(Read {
                records,
                torn: Some(at),
            });
        };
        let [l0, l1, l2, l3, s0, s1, s2, s3] = *frame;
        let length = usize::try_from(u32::from_le_bytes([l0, l1, l2, l3])).unwrap_or(usize::MAX);
        if length > RECORD {
            return Err(Fault::Length { at, length });
        }
        let Some(payload) = rest.get(FRAME..FRAME + length) else {
            return Ok(Read {
                records,
                torn: Some(at),
            });
        };
        if atomos_checksum::CASTAGNOLI.checksum(payload) != u32::from_le_bytes([s0, s1, s2, s3]) {
            if rest.len() == FRAME + length {
                return Ok(Read {
                    records,
                    torn: Some(at),
                });
            }
            return Err(Fault::Checksum { at });
        }
        records.push(Record { at, payload });
        at += FRAME + length;
    }
    Ok(Read {
        records,
        torn: None,
    })
}

/// A file of records, open to append to.
#[derive(Debug)]
pub struct Log {
    /// The file, opened to append.
    file: File,
}

impl Log {
    /// The file at `path`, which is there, opened to append records to.
    ///
    /// # Errors
    ///
    /// What the system said.
    #[expect(
        clippy::disallowed_methods,
        reason = "the append form's one opening of a file to append to: each record framed by its length and CRC-32C, its data synced before the append returns, a torn tail cut where it is read (§5d rule 52)"
    )]
    pub fn open(path: &Path) -> Result<Self, io::Error> {
        let file = OpenOptions::new().append(true).open(path)?;
        Ok(Self { file })
    }

    /// `framed`, one record or several, written at the file's end in one
    /// write and on the disk once this returns.
    ///
    /// # Errors
    ///
    /// What the system said; the file may then end inside what was
    /// written, which [`read`] names as torn.
    pub fn append(&mut self, framed: &[u8]) -> Result<(), io::Error> {
        self.file.write_all(framed)?;
        self.file.sync_data()
    }
}

impl From<File> for Log {
    /// A file its caller opened to append to.
    fn from(file: File) -> Self {
        Self { file }
    }
}

/// The file at `path` cut to `length` bytes -- where [`read`] says a torn
/// record begins --, on the disk once this returns.
///
/// # Errors
///
/// What the system said.
pub fn truncate(path: &Path, length: u64) -> Result<(), io::Error> {
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_len(length)?;
    file.sync_data()
}

#[cfg(test)]
mod tests {
    use super::{FRAME, Fault, Log, RECORD, Record, TooLarge, framed, read, truncate};

    /// Three records' bytes: `one`, `two` and an empty one.
    fn three() -> Vec<u8> {
        [
            framed(b"one").unwrap(),
            framed(b"two").unwrap(),
            framed(b"").unwrap(),
        ]
        .concat()
    }

    mod framing {
        use super::{FRAME, RECORD, TooLarge, framed};

        #[test]
        fn a_record_is_its_length_its_crc_32c_and_its_payload_little_endian() {
            let record = framed(b"123456789").unwrap();
            assert_eq!(FRAME, 8);
            assert_eq!(&record[..4], &9_u32.to_le_bytes());
            // CRC-32C's check value (RFC 3720, appendix B.4).
            assert_eq!(&record[4..8], &0xE306_9283_u32.to_le_bytes());
            assert_eq!(&record[8..], b"123456789");
        }

        #[test]
        fn a_payload_past_the_bound_is_refused_and_one_at_it_is_framed() {
            assert_eq!(RECORD, 16 * 1024 * 1024);
            assert_eq!(framed(&vec![0; RECORD + 1]), Err(TooLarge(RECORD + 1)));
            assert_eq!(framed(&vec![7; RECORD]).unwrap().len(), FRAME + RECORD);
            assert_eq!(
                TooLarge(RECORD + 1).to_string(),
                format!(
                    "a record of {} bytes is larger than the {RECORD} a record may hold",
                    RECORD + 1
                )
            );
        }
    }

    mod reading {
        use super::{FRAME, Fault, RECORD, Record, framed, read, three};

        #[test]
        fn an_empty_file_holds_no_record_and_nothing_torn() {
            let read = read(&[]).unwrap();
            assert_eq!(read.records, []);
            assert_eq!(read.torn, None);
        }

        #[test]
        fn whole_records_are_read_with_their_places() {
            let bytes = three();
            let read = read(&bytes).unwrap();
            assert_eq!(
                read.records,
                [
                    Record {
                        at: 0,
                        payload: b"one"
                    },
                    Record {
                        at: 11,
                        payload: b"two"
                    },
                    Record {
                        at: 22,
                        payload: b""
                    },
                ]
            );
            assert_eq!(read.torn, None);
        }

        #[test]
        fn every_length_of_a_torn_tail_is_named_where_it_begins() {
            let whole = framed(b"kept").unwrap();
            let last = framed(b"the last record").unwrap();
            for cut in 1..last.len() {
                let bytes = [whole.as_slice(), &last[..cut]].concat();
                let read = read(&bytes).unwrap();
                assert_eq!(read.records.len(), 1, "{cut}");
                assert_eq!(read.records[0].payload, b"kept", "{cut}");
                assert_eq!(read.torn, Some(whole.len()), "{cut}");
            }
        }

        #[test]
        fn a_flipped_bit_in_the_last_record_is_a_torn_tail() {
            let bytes = [three(), framed(b"last").unwrap()].concat();
            // Its CRC-32C and its payload: a sector of it unwritten.
            for at in 34..bytes.len() {
                let mut flipped = bytes.clone();
                flipped[at] ^= 1;
                let read = read(&flipped).unwrap();
                assert_eq!(read.records.len(), 3, "{at}");
                assert_eq!(read.torn, Some(30), "{at}");
            }
        }

        #[test]
        fn a_flipped_bit_in_a_record_before_the_last_is_refused() {
            let bytes = three();
            for at in FRAME - 4..FRAME + 3 {
                let mut flipped = bytes.clone();
                flipped[11 + at] ^= 0x10;
                let refused = read(&flipped).unwrap_err();
                assert_eq!(refused, Fault::Checksum { at: 11 }, "{at}");
                assert_eq!(refused.at(), 11);
            }
            let mut flipped = bytes;
            flipped[8] ^= 1;
            assert_eq!(
                read(&flipped).unwrap_err().to_string(),
                "the record at byte 0 fails its CRC-32C, and more follows it"
            );
        }

        #[test]
        fn a_length_past_the_bound_is_refused_wherever_it_stands() {
            let mut long = framed(b"kept").unwrap();
            long.extend_from_slice(&u32::try_from(RECORD + 1).unwrap().to_le_bytes());
            long.extend_from_slice(&[0; 4]);
            let refused = read(&long).unwrap_err();
            assert_eq!(
                refused,
                Fault::Length {
                    at: 12,
                    length: RECORD + 1
                }
            );
            assert_eq!(refused.at(), 12);
            assert_eq!(
                refused.to_string(),
                format!(
                    "the record at byte 12 says it holds {} bytes, more than the {RECORD} a record may",
                    RECORD + 1
                )
            );
        }
    }

    mod appending {
        use super::{Log, framed, read, truncate};

        #[test]
        fn records_appended_read_back_and_a_torn_one_is_cut_before_the_next() {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("log");
            std::fs::write(&path, b"").unwrap();
            let mut log = Log::open(&path).unwrap();
            log.append(&framed(b"one").unwrap()).unwrap();
            log.append(&[framed(b"two").unwrap(), framed(b"three").unwrap()].concat())
                .unwrap();
            // A crash in the middle of the fourth.
            log.append(&framed(b"four").unwrap()[..5]).unwrap();
            let bytes = std::fs::read(&path).unwrap();
            let torn = read(&bytes).unwrap().torn.unwrap();
            assert_eq!(torn, 35);
            truncate(&path, u64::try_from(torn).unwrap()).unwrap();
            let mut log = Log::open(&path).unwrap();
            log.append(&framed(b"five").unwrap()).unwrap();
            let bytes = std::fs::read(&path).unwrap();
            let read = read(&bytes).unwrap();
            let payloads: Vec<&[u8]> = read.records.iter().map(|record| record.payload).collect();
            assert_eq!(payloads, [&b"one"[..], b"two", b"three", b"five"]);
            assert_eq!(read.torn, None);
        }

        #[test]
        fn a_file_that_is_not_there_is_neither_opened_nor_cut() {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("absent");
            assert!(Log::open(&path).is_err());
            assert!(truncate(&path, 0).is_err());
        }

        #[test]
        fn an_append_the_file_refuses_says_so() {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("log");
            std::fs::write(&path, b"").unwrap();
            // Opened to read alone: the write fails, as a full disk fails one.
            let mut log = Log::from(std::fs::File::open(&path).unwrap());
            assert!(log.append(&framed(b"one").unwrap()).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), b"");
        }
    }
}
