// SPDX-License-Identifier: Apache-2.0

//! ZIP archives, as PKWARE's APPNOTE.TXT 6.3.10 describes them, written
//! with a central directory after their entries; and what a reader and a
//! writer of them share: an entry's method, encryption, system, kind and
//! MS-DOS time, the record an entry is copied by ([`Stored`]) and the
//! format's numbers ([`layout`]). Reading is `atomos-archive-read`'s.
//!
//! [`Writer`] writes entries stored or deflated, each with its permission
//! bits and its time -- MS-DOS's, and Info-ZIP's extended timestamp in UTC
//! -- in ZIP64 where a size or an offset needs it, and copies an entry of
//! another archive as it is stored. Names are UTF-8, flagged as such where
//! they are not ASCII, and no longer than [`crate::name::NAME_BYTES`]: a reader
//! would refuse the archive at a longer one. A link's target is its entry's
//! data; one the writer writes is held to the same bound, as the Archive
//! Manager makes no longer one a link (its `Limits::link_bytes`).

pub mod layout;
mod write;

use std::io;

pub use write::{Header, Stored, Writer};

/// Why a ZIP archive could not be written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The archive an entry is copied from could not be read.
    #[error("the ZIP archive could not be read")]
    Read(#[from] io::Error),
    /// The archive an entry is copied from ends before the entry's bytes.
    #[error("the ZIP archive's {0} is cut short or out of it")]
    Short(&'static str),
    /// The archive could not be written.
    #[error("the ZIP archive could not be written")]
    Write(#[source] io::Error),
    /// An entry's data could not be read while it was written.
    #[error("the data of the ZIP archive's entry `{name}` could not be read")]
    Data {
        /// The entry.
        name: String,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// An entry's data that ended before its size, or went past it.
    #[error(
        "the data of the ZIP archive's entry `{name}` is not the {size} bytes it was said to be"
    )]
    Size {
        /// The entry.
        name: String,
        /// The size said.
        size: u64,
    },
    /// An entry's name, or the target of a link the writer writes, longer
    /// than a reader takes.
    #[error(
        "the ZIP archive's entry `{name}` has a {what} longer than the {limit} bytes a reader takes"
    )]
    Long {
        /// The entry.
        name: String,
        /// What of it: its name, or its link's target.
        what: &'static str,
        /// The bound, [`crate::name::NAME_BYTES`].
        limit: usize,
    },
    /// An entry a writer cannot hold.
    #[error("the ZIP archive's entry `{name}` {why}")]
    Unwritable {
        /// The entry.
        name: String,
        /// Why.
        why: &'static str,
    },
}

/// How an entry's data is compressed (APPNOTE 4.4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Method {
    /// Stored as it is: 0.
    Stored,
    /// Deflate, RFC 1951: 8.
    Deflated,
    /// bzip2: 12.
    Bzip2,
    /// LZMA: 14.
    Lzma,
    /// Zstandard: 93.
    Zstd,
    /// xz: 95.
    Xz,
    /// Any other.
    Other(u16),
}

impl Method {
    /// The method of `code`.
    #[must_use]
    pub fn of(code: u16) -> Self {
        match code {
            0 => Self::Stored,
            8 => Self::Deflated,
            12 => Self::Bzip2,
            14 => Self::Lzma,
            93 => Self::Zstd,
            95 => Self::Xz,
            other => Self::Other(other),
        }
    }

    /// Its code.
    #[must_use]
    pub fn code(self) -> u16 {
        match self {
            Self::Stored => 0,
            Self::Deflated => 8,
            Self::Bzip2 => 12,
            Self::Lzma => 14,
            Self::Zstd => 93,
            Self::Xz => 95,
            Self::Other(code) => code,
        }
    }
}

impl std::fmt::Display for Method {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stored => formatter.write_str("no method"),
            Self::Deflated => formatter.write_str("deflate"),
            Self::Bzip2 => formatter.write_str("bzip2"),
            Self::Lzma => formatter.write_str("LZMA"),
            Self::Zstd => formatter.write_str("Zstandard"),
            Self::Xz => formatter.write_str("xz"),
            Self::Other(code) => write!(formatter, "method {code}"),
        }
    }
}

/// How an entry is encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Encryption {
    /// PKWARE's traditional encryption, ZipCrypto (APPNOTE 6.1): broken by
    /// a known plaintext of twelve bytes.
    Traditional,
    /// WinZip's AES (AE-1 or AE-2) with a key of `bits`.
    Aes {
        /// AE-1 or AE-2: 1 or 2.
        version: u16,
        /// The key's length in bits: 128, 192 or 256.
        bits: u16,
    },
    /// PKWARE's strong encryption (APPNOTE 7).
    Strong,
}

impl std::fmt::Display for Encryption {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Traditional => formatter.write_str("PKWARE's traditional ZipCrypto"),
            Self::Aes { version, bits } => write!(formatter, "WinZip's AE-{version}, AES-{bits}"),
            Self::Strong => formatter.write_str("PKWARE's strong encryption"),
        }
    }
}

/// The system an entry was made on, by its directory record's "version
/// made by" (APPNOTE 4.4.2): what its external attributes mean.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum System {
    /// MS-DOS and OS/2's FAT: 0.
    Dos,
    /// UNIX: 3, its mode in the attributes' high half.
    Unix,
    /// OS/2's HPFS: 6.
    Os2,
    /// Windows NTFS: 10.
    WindowsNtfs,
    /// Windows's VFAT: 14.
    Vfat,
    /// Any other.
    Other(u8),
}

impl System {
    /// The system of `code`.
    #[must_use]
    pub fn of(code: u8) -> Self {
        match code {
            0 => Self::Dos,
            3 => Self::Unix,
            6 => Self::Os2,
            10 => Self::WindowsNtfs,
            14 => Self::Vfat,
            other => Self::Other(other),
        }
    }

    /// Whether it is one of Microsoft's or IBM's, whose names may part
    /// their folders with a backslash, against APPNOTE 4.4.17.1; Info-ZIP's
    /// unzip reads it as `/` there, and only there.
    #[must_use]
    pub fn parts_with_backslashes(self) -> bool {
        matches!(self, Self::Dos | Self::Os2 | Self::WindowsNtfs | Self::Vfat)
    }
}

/// What an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A file.
    File,
    /// A directory: its name ends in a slash.
    Directory,
    /// A symbolic link, its data its target: by its UNIX mode.
    Symlink,
}

/// A date and a time on a wall's clock, as MS-DOS keeps one. Each field's
/// range below is the clock's, which [`Civil::dos`] and [`Civil::of_dos`]
/// hold it to; [`Civil::packed`] reads each field as it is packed, out of
/// that range too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Civil {
    /// The year, 1980 to 2107.
    pub year: u16,
    /// The month, 1 to 12.
    pub month: u8,
    /// The day, 1 to 31.
    pub day: u8,
    /// The hour, 0 to 23.
    pub hour: u8,
    /// The minute, 0 to 59.
    pub minute: u8,
    /// The second, even, 0 to 58.
    pub second: u8,
}

impl Civil {
    /// The MS-DOS date and time of it, a second that is odd taken to the
    /// one before; none for a time MS-DOS cannot say.
    #[must_use]
    pub fn dos(self) -> Option<(u16, u16)> {
        let valid = (1980..=2107).contains(&self.year)
            && (1..=12).contains(&self.month)
            && (1..=31).contains(&self.day)
            && self.hour < 24
            && self.minute < 60
            && self.second < 60;
        valid.then(|| {
            (
                ((self.year - 1980) << 9) | (u16::from(self.month) << 5) | u16::from(self.day),
                (u16::from(self.hour) << 11)
                    | (u16::from(self.minute) << 5)
                    | u16::from(self.second / 2),
            )
        })
    }

    /// The time an MS-DOS `date` and `time` say; none for one that is no
    /// time.
    #[must_use]
    pub fn of_dos(date: u16, time: u16) -> Option<Self> {
        let civil = Self::packed(date, time);
        civil.dos().map(|_| civil)
    }

    /// The fields an MS-DOS `date` and `time` pack, each as it is packed and
    /// none checked: the year seven bits over 1980, the month four bits, the
    /// day, the hour and the half seconds five, the minute six -- so a month
    /// 0 or 13 to 15, a day 0, an hour 24 to 31, a minute 60 to 63 and a
    /// second 60 or 62 among them, which no wall's clock shows. What
    /// [`Civil::of_dos`] checks, and what a reader starts from that carries
    /// such a field over into the next, as C's `mktime` does for libarchive's
    /// RAR 4 times.
    #[must_use]
    pub fn packed(date: u16, time: u16) -> Self {
        // A field that crosses a byte is put together from both: each is
        // narrower than a byte, so nothing is cut.
        let [date_high, date_low] = date.to_be_bytes();
        let [time_high, time_low] = time.to_be_bytes();
        Self {
            year: 1980 + (date >> 9),
            month: ((date_high & 1) << 3) | (date_low >> 5),
            day: date_low & 0x1f,
            hour: time_high >> 3,
            minute: ((time_high & 0x7) << 3) | (time_low >> 5),
            second: (time_low & 0x1f) * 2,
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::Civil;

    /// Verifies: REQ-FORMAT-278. Technique: boundary. Oracle: specification
    /// (Microsoft's `FileTimeToDosDateTime`: the date's bits
    /// 0-4 the day, 5-8 the month, 9-15 the year from 1980; the time's 0-4
    /// the second divided by two, 5-10 the minute, 11-15 the hour). Every
    /// field at nought, at its largest, and the date and time a field-by-field
    /// sum writes.
    #[test]
    fn the_fields_of_a_packed_time_are_read_as_packed_whatever_they_are() {
        let civil = |year, month, day, hour, minute, second| Civil {
            year,
            month,
            day,
            hour,
            minute,
            second,
        };
        assert_eq!(Civil::packed(0, 0), civil(1980, 0, 0, 0, 0, 0));
        assert_eq!(
            Civil::packed(0xffff, 0xffff),
            civil(2107, 15, 31, 31, 63, 62)
        );
        // 2004-09-21 13:45:58: day 21, month 9, year 24; second 29, minute
        // 45, hour 13.
        let (date, time) = (21 + (9 << 5) + (24 << 9), 29 + (45 << 5) + (13 << 11));
        assert_eq!(Civil::packed(date, time), civil(2004, 9, 21, 13, 45, 58));
        assert_eq!(
            Civil::of_dos(date, time),
            Some(civil(2004, 9, 21, 13, 45, 58))
        );
        assert_eq!(Civil::of_dos(0, 0), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-FORMAT-278. Technique: property. Oracle: relation
        /// (round trip). Any date and time packed are their fields again,
        /// summed back by the layout's widths, and checked by
        /// [`Civil::of_dos`] only where each field is one a clock shows.
        #[test]
        fn every_packed_time_is_its_fields_summed_back(date: u16, time: u16) {
            let civil = Civil::packed(date, time);
            let summed = (
                ((civil.year - 1980) << 9) | (u16::from(civil.month) << 5) | u16::from(civil.day),
                (u16::from(civil.hour) << 11) | (u16::from(civil.minute) << 5) | u16::from(civil.second / 2),
            );
            prop_assert_eq!(summed, (date, time));
            let shown = (1..=12).contains(&civil.month)
                && (1..=31).contains(&civil.day)
                && civil.hour < 24
                && civil.minute < 60
                && civil.second < 60;
            prop_assert_eq!(Civil::of_dos(date, time), shown.then_some(civil));
        }
    }
}
