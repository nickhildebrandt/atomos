// SPDX-License-Identifier: Apache-2.0

//! Captures in pcap's format (the classic file of libpcap, tcpdump and
//! QEMU's `filter-dump`; draft-ietf-opsawg-pcap section 4): a header of 24
//! bytes -- the magic number, whose byte order is the file's and whose
//! value says whether a record's time is in micro- or nanoseconds, the
//! format's version, the snapshot length and the link type -- then records,
//! each the time it crossed, the bytes kept and the length that crossed,
//! and the bytes kept.
//!
//! A record that kept less than crossed -- the snapshot length cut it -- is
//! read as far as it was kept and says so ([`Record::cut`]); a record the
//! file's end cuts ends the capture, as a capture still being written
//! does. The writer writes the classic format little-endian, in
//! microseconds, as tcpdump on a little-endian machine does.

/// The magic number of a capture whose times are in microseconds.
const MICROSECONDS: u32 = 0xa1b2_c3d4;

/// The magic number of a capture whose times are in nanoseconds.
const NANOSECONDS: u32 = 0xa1b2_3c4d;

/// The header's length.
pub const HEADER: usize = 24;

/// A record header's length.
pub const RECORD_HEADER: usize = 16;

/// The link type of Ethernet (`LINKTYPE_ETHERNET`).
pub const ETHERNET: u32 = 1;

/// A capture as read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capture<'a> {
    /// Whether its numbers are little-endian.
    little_endian: bool,
    /// Whether its records' times are in nanoseconds, not microseconds.
    nanoseconds: bool,
    /// The most of a frame a record keeps.
    snapshot_length: u32,
    /// What its records carry.
    link_type: u32,
    /// The records' bytes, after the header.
    records: &'a [u8],
}

/// One record of a capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    /// Where the record begins in the capture's file: the order it was
    /// written in.
    pub at_byte: usize,
    /// The seconds since 1970 when it crossed.
    pub seconds: u32,
    /// The fraction of that second, in [`Capture::fractions_per_second`].
    pub fraction: u32,
    /// The bytes kept.
    pub kept: &'a [u8],
    /// How many bytes crossed.
    pub length: u32,
}

impl Record<'_> {
    /// Whether the capture kept less of it than crossed.
    #[must_use]
    pub fn cut(&self) -> bool {
        usize::try_from(self.length).is_ok_and(|length| self.kept.len() < length)
    }
}

atomos_error::error! {
    /// Why bytes are no capture in pcap's format.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// Shorter than the header.
        #[error("a capture shorter than its header")]
        Short,
        /// Neither magic number, in either byte order.
        #[error("not a pcap capture")]
        NotPcap,
    }
}

/// The capture `bytes` are.
///
/// # Errors
///
/// [`Error`]: shorter than the header, or not pcap's magic number.
pub fn read(bytes: &[u8]) -> Result<Capture<'_>, Error> {
    let (header, records) = bytes.split_first_chunk::<HEADER>().ok_or(Error::Short)?;
    let [m0, m1, m2, m3, ..] = *header;
    let (little_endian, nanoseconds) = match (
        u32::from_le_bytes([m0, m1, m2, m3]),
        u32::from_be_bytes([m0, m1, m2, m3]),
    ) {
        (MICROSECONDS, _) => (true, false),
        (NANOSECONDS, _) => (true, true),
        (_, MICROSECONDS) => (false, false),
        (_, NANOSECONDS) => (false, true),
        _ => return Err(Error::NotPcap),
    };
    let word = |at: usize| number(little_endian, header, at);
    Ok(Capture {
        little_endian,
        nanoseconds,
        snapshot_length: word(16),
        link_type: word(20),
        records,
    })
}

/// The number of four bytes at `at` of `bytes`, in the byte order
/// `little_endian` says; nought where they are not there.
fn number(little_endian: bool, bytes: &[u8], at: usize) -> u32 {
    let four = bytes
        .get(at..)
        .and_then(<[u8]>::first_chunk::<4>)
        .copied()
        .unwrap_or_default();
    if little_endian {
        u32::from_le_bytes(four)
    } else {
        u32::from_be_bytes(four)
    }
}

impl<'a> Capture<'a> {
    /// The most of a frame a record keeps.
    #[must_use]
    pub fn snapshot_length(&self) -> u32 {
        self.snapshot_length
    }

    /// What its records carry: [`ETHERNET`]'s frames, or another link
    /// type's.
    #[must_use]
    pub fn link_type(&self) -> u32 {
        self.link_type
    }

    /// How many of [`Record::fraction`] make a second: a million or a
    /// thousand million.
    #[must_use]
    pub fn fractions_per_second(&self) -> u32 {
        if self.nanoseconds {
            1_000_000_000
        } else {
            1_000_000
        }
    }

    /// Its records, in the order they were written, up to the first the
    /// file's end cuts.
    pub fn records(&self) -> impl Iterator<Item = Record<'a>> {
        let (little_endian, records) = (self.little_endian, self.records);
        let mut at = 0;
        std::iter::from_fn(move || {
            let (header, rest) = records.get(at..)?.split_first_chunk::<RECORD_HEADER>()?;
            let word = |offset: usize| number(little_endian, header, offset);
            let kept = rest.get(..usize::try_from(word(8)).ok()?)?;
            let record = Record {
                at_byte: HEADER + at,
                seconds: word(0),
                fraction: word(4),
                kept,
                length: word(12),
            };
            at += RECORD_HEADER + kept.len();
            Some(record)
        })
    }
}

atomos_error::error! {
    /// A frame longer than a record's length can say, by its length.
    #[error("a frame of {0} bytes, longer than a pcap record says")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Oversized(pub usize);
}

/// The header of a capture of `link_type` whose records keep
/// `snapshot_length` bytes at most: little-endian, times in microseconds,
/// the format's version 2.4, no time zone and no accuracy.
#[must_use]
pub fn header(link_type: u32, snapshot_length: u32) -> [u8; HEADER] {
    let mut header = [0; HEADER];
    let fields: [&[u8]; 5] = [
        &MICROSECONDS.to_le_bytes(),
        &[2, 0, 4, 0],
        &[0; 8],
        &snapshot_length.to_le_bytes(),
        &link_type.to_le_bytes(),
    ];
    let mut rest = header.as_mut_slice();
    for field in fields {
        let (into, after) = rest.split_at_mut(field.len());
        into.copy_from_slice(field);
        rest = after;
    }
    header
}

/// The record of `kept`, the bytes kept of a frame of `length` bytes that
/// crossed at `seconds` and `microseconds`, for a capture [`header`] began.
///
/// # Errors
///
/// [`Oversized`], for more bytes kept than a record's length says.
pub fn record(
    (seconds, microseconds): (u32, u32),
    kept: &[u8],
    length: u32,
) -> Result<Vec<u8>, Oversized> {
    let kept_length = u32::try_from(kept.len()).map_err(|_| Oversized(kept.len()))?;
    let mut record = Vec::with_capacity(RECORD_HEADER + kept.len());
    record.extend(seconds.to_le_bytes());
    record.extend(microseconds.to_le_bytes());
    record.extend(kept_length.to_le_bytes());
    record.extend(length.to_le_bytes());
    record.extend(kept);
    Ok(record)
}
