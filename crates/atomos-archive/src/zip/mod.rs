// SPDX-License-Identifier: Apache-2.0

//! ZIP archives, as PKWARE's APPNOTE.TXT 6.3.10 describes them: read from
//! their end, as the format is meant to be, and written with a central
//! directory after their entries.
//!
//! **Reading.** [`read`] reads the end of central directory record --
//! ZIP64's, where an archive needs more than sixteen bits for its entries
//! or thirty-two for a size or an offset -- the central directory, and the
//! local header of every entry, and believes none of them alone:
//!
//! - the end record is the one whose comment reaches the archive's end,
//!   so a comment that holds a signature is no second end -- and an
//!   archive with two such records, one in the other's comment, is
//!   refused rather than read by either;
//! - the central directory lies whole between the entries and the end, and
//!   holds exactly the records its end counts;
//! - each entry's local header says what its directory record says -- its
//!   name, its method, its flags, and its CRC-32 and sizes, or a data
//!   descriptor after its data that says them -- so that no two readers of
//!   one archive, one by the directory and one by the headers, read two
//!   archives (the parser differentials of USENIX Security 2025);
//! - no two entries have one name, which readers that look an entry up by
//!   its name take as two archives (Android's "Master Key");
//! - no entry's header and data lie over another's: a bomb that makes one
//!   entry's bytes count many times over (Fifield's, and Info-ZIP's
//!   CVE-2019-13232) is refused;
//! - each entry, and all of them together, expand to no more than the
//!   [`Limits`] allow, and no compressed entry by more than its ratio.
//!
//! An entry's data is read by [`Entry::data`]: stored and deflated --
//! Debian's zlib -- held to the size and the CRC-32 its directory names
//! ([`Checked`]). Another method's bytes are [`Entry::raw`], for the
//! caller's decoder and the same check. An encrypted entry is listed with
//! its [`Encryption`] and its data refused: reading it waits for the
//! sandboxed archive reader (roadmap M12.29).
//!
//! **Writing.** [`Writer`] writes entries stored or deflated, each with its
//! permission bits and its time -- MS-DOS's, and Info-ZIP's extended
//! timestamp in UTC -- in ZIP64 where a size or an offset needs it, and
//! copies an entry of another archive as it is stored. Names are UTF-8,
//! flagged as such where they are not ASCII.

mod data;
mod names;
mod write;

use std::io::{self, Read, Seek, SeekFrom};

use crate::limits::{DEFLATE_RATIO, Limits};

pub use data::Checked;
pub use write::{Header, Stored, Writer};

/// The end of central directory record's signature.
const END: u32 = 0x0605_4b50;
/// ZIP64's end of central directory record's.
const END64: u32 = 0x0606_4b50;
/// ZIP64's locator's.
const LOCATOR64: u32 = 0x0706_4b50;
/// A central directory record's.
const CENTRAL: u32 = 0x0201_4b50;
/// A local header's.
const LOCAL: u32 = 0x0403_4b50;
/// A data descriptor's, which a writer may leave out.
const DESCRIPTOR: u32 = 0x0807_4b50;

/// How long an end record is before its comment.
const END_RECORD: u64 = 22;
/// How long a local header is before its name and its extra field.
const LOCAL_HEADER: u64 = 30;
/// How long a central directory record is before its name.
const CENTRAL_RECORD: u64 = 46;

/// The flag of an encrypted entry.
const ENCRYPTED: u16 = 1;
/// The flag of an entry whose CRC-32 and sizes follow its data.
const DESCRIBED: u16 = 1 << 3;
/// The flag of PKWARE's strong encryption.
const STRONG: u16 = 1 << 6;
/// The flag of a name in UTF-8.
const UTF8: u16 = 1 << 11;
/// The flag of a central directory whose local headers are masked.
const MASKED: u16 = 1 << 13;
/// The flags a local header and its directory record must agree on.
const AGREED: u16 = ENCRYPTED | DESCRIBED | STRONG | UTF8;

/// ZIP64's extra field.
const ZIP64: u16 = 0x0001;
/// Info-ZIP's extended timestamp.
const TIMESTAMP: u16 = 0x5455;
/// Info-ZIP's Unicode Path field.
const UNICODE_PATH: u16 = 0x7075;
/// WinZip's AES field.
const AES: u16 = 0x9901;

/// The value a field holds where ZIP64's extra field holds the number.
const MAXED: u32 = u32::MAX;

/// Why a ZIP archive could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The archive could not be read.
    #[error("the ZIP archive could not be read")]
    Read(#[from] io::Error),
    /// No end of central directory record whose comment ends the archive.
    #[error("the ZIP archive has no end of central directory")]
    End,
    /// Two end of central directory records whose comments end the
    /// archive, one in the other's comment.
    #[error("the ZIP archive has two ends of central directory, one in the other's comment")]
    Ends,
    /// A record or a header that is cut short, or out of the archive.
    #[error("the ZIP archive's {0} is cut short or out of it")]
    Short(&'static str),
    /// A record whose signature is not its own.
    #[error("the ZIP archive's {0} is not where its directory says")]
    Signature(&'static str),
    /// A central directory that is not between the entries and the end.
    #[error("the ZIP archive's central directory {0}")]
    Directory(&'static str),
    /// An archive spanned across several disks.
    #[error("the ZIP archive is spanned across disks")]
    Spanned,
    /// A central directory whose local headers are masked.
    #[error("the ZIP archive's central directory is encrypted")]
    Masked,
    /// Metadata larger than the reader holds in memory.
    #[error("the ZIP archive's central directory is larger than the {limit} bytes it may be")]
    Metadata {
        /// The bound.
        limit: u64,
    },
    /// More entries than the reader counts.
    #[error("the ZIP archive holds more than the {limit} entries it may hold")]
    Entries {
        /// The bound.
        limit: usize,
    },
    /// A name longer than the reader takes.
    #[error("the ZIP archive has a name longer than the {limit} bytes it may have")]
    Name {
        /// The bound.
        limit: usize,
    },
    /// An entry larger than the reader hands on.
    #[error("the ZIP archive's entry `{name}` is larger than the {limit} bytes it may be")]
    Large {
        /// The entry.
        name: String,
        /// The bound.
        limit: u64,
    },
    /// Entries larger together than the reader hands on.
    #[error("the ZIP archive's entries are larger together than the {limit} bytes they may be")]
    Expanded {
        /// The bound.
        limit: u64,
    },
    /// An entry that says it expands by more than its ratio.
    #[error("the ZIP archive's entry `{name}` expands by more than {limit} times what it stores")]
    Ratio {
        /// The entry.
        name: String,
        /// The bound.
        limit: u64,
    },
    /// An entry whose bytes are another's too.
    #[error("the ZIP archive's entry `{0}` lies over another's bytes")]
    Overlap(String),
    /// Two entries of one name: two archives to readers that look an entry
    /// up by its name, the first to one and the last to another (Android's
    /// "Master Key", CVE-2013-4787).
    #[error("the ZIP archive holds two entries named `{0}`")]
    Repeated(String),
    /// A local header that does not say what its directory record says.
    #[error(
        "the ZIP archive's entry `{name}` has a local header whose {what} is not its directory's"
    )]
    Mismatch {
        /// The entry.
        name: String,
        /// What differs.
        what: &'static str,
    },
    /// An entry whose encryption is no format this reader knows.
    #[error("the ZIP archive's entry `{name}` is {what}")]
    Unsupported {
        /// The entry.
        name: String,
        /// What it is.
        what: &'static str,
    },
    /// An encrypted entry's data, asked for.
    #[error("the ZIP archive's entry `{name}` is encrypted ({encryption}), which is not read here")]
    Encrypted {
        /// The entry.
        name: String,
        /// How.
        encryption: Encryption,
    },
    /// An entry's data compressed by a method [`Entry::data`] does not
    /// decode.
    #[error("the ZIP archive's entry `{name}` is compressed by {method}, which is not read here")]
    Method {
        /// The entry.
        name: String,
        /// Its method.
        method: Method,
    },
    /// An entry's data that does not decode, or not to what its directory
    /// says.
    #[error("the ZIP archive's entry `{name}` {why}")]
    Contents {
        /// The entry.
        name: String,
        /// What is wrong with it.
        why: &'static str,
    },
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

/// A date and a time on a wall's clock, as MS-DOS keeps one.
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
        let civil = Self {
            year: 1980 + (date >> 9),
            month: u8::try_from((date >> 5) & 0xf).ok()?,
            day: u8::try_from(date & 0x1f).ok()?,
            hour: u8::try_from(time >> 11).ok()?,
            minute: u8::try_from((time >> 5) & 0x3f).ok()?,
            second: u8::try_from((time & 0x1f) * 2).ok()?,
        };
        civil.dos().map(|_| civil)
    }
}

/// One entry of an archive, as its directory record and its local header
/// place it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its name as text.
    pub name: String,
    /// Its name as the header's bytes.
    pub raw_name: Vec<u8>,
    /// What it is.
    pub kind: Kind,
    /// How its data is compressed.
    pub method: Method,
    /// How it is encrypted, where it is.
    pub encryption: Option<Encryption>,
    /// The system it was made on.
    pub system: System,
    /// Its directory record's external attributes.
    pub attributes: u32,
    /// Its directory record's flags.
    pub flags: u16,
    /// Its MS-DOS date and time, in the time zone of whoever made it.
    pub dos: (u16, u16),
    /// When it was last modified, in seconds since the epoch, where Info-ZIP's
    /// extended timestamp says so.
    pub mtime: Option<i64>,
    /// The CRC-32 of its data.
    pub crc32: u32,
    /// How large its data is.
    pub size: u64,
    /// How many bytes it stores.
    pub compressed: u64,
    /// Where its local header starts in the archive.
    pub local: u64,
    /// Where its stored bytes start.
    pub at: u64,
    /// Where its bytes end: after its data descriptor, where it has one.
    pub end: u64,
}

impl Entry {
    /// Its UNIX mode, the file's type with its permission bits but no
    /// set-id or sticky bit: from the attributes' high half where a UNIX
    /// system made it, from MS-DOS's directory and read-only attributes
    /// where MS-DOS did, and none otherwise.
    #[must_use]
    pub fn unix_mode(&self) -> Option<u32> {
        match self.system {
            System::Unix if self.attributes >> 16 != 0 => Some((self.attributes >> 16) & !0o7000),
            System::Dos if self.attributes != 0 => {
                let mut mode = if self.attributes & 0x10 == 0 {
                    0o100_664
                } else {
                    0o040_775
                };
                if self.attributes & 1 != 0 {
                    mode &= !0o222;
                }
                Some(mode)
            }
            _ => None,
        }
    }

    /// Its MS-DOS date and time as a wall clock's, where they are one.
    #[must_use]
    pub fn civil(&self) -> Option<Civil> {
        Civil::of_dos(self.dos.0, self.dos.1)
    }

    /// The record a [`Writer`] copies it by, as it is stored.
    #[must_use]
    pub fn stored(&self) -> Stored {
        Stored {
            kind: self.kind,
            method: self.method,
            encryption: self.encryption,
            system: self.system,
            attributes: self.attributes,
            flags: self.flags,
            dos: self.dos,
            mtime: self.mtime,
            crc32: self.crc32,
            size: self.size,
            compressed: self.compressed,
            at: self.at,
        }
    }
}

/// An archive's entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Archive {
    /// Each entry, in the central directory's order.
    pub entries: Vec<Entry>,
    /// The archive's comment.
    pub comment: Vec<u8>,
}

/// A cursor over a little-endian structure.
struct Cursor<'a> {
    /// The structure.
    bytes: &'a [u8],
    /// Where the next value starts.
    at: usize,
    /// What it is, for an error.
    what: &'static str,
}

impl<'a> Cursor<'a> {
    /// A cursor at `at` in `bytes`, which are `what`.
    fn at(bytes: &'a [u8], at: usize, what: &'static str) -> Self {
        Self { bytes, at, what }
    }

    /// The next `length` bytes.
    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let taken = self
            .at
            .checked_add(length)
            .and_then(|end| self.bytes.get(self.at..end))
            .ok_or(Error::Short(self.what))?;
        self.at += length;
        Ok(taken)
    }

    /// The next two bytes as a number.
    fn u16(&mut self) -> Result<u16, Error> {
        let taken = self.take(2)?;
        Ok(u16::from_le_bytes([taken[0], taken[1]]))
    }

    /// The next four.
    fn u32(&mut self) -> Result<u32, Error> {
        let taken = self.take(4)?;
        Ok(u32::from_le_bytes([taken[0], taken[1], taken[2], taken[3]]))
    }

    /// The next eight.
    fn u64(&mut self) -> Result<u64, Error> {
        let low = u64::from(self.u32()?);
        Ok(low | (u64::from(self.u32()?) << 32))
    }

    /// The next four, which must be `signature`.
    fn signed(&mut self, signature: u32) -> Result<(), Error> {
        if self.u32()? == signature {
            Ok(())
        } else {
            Err(Error::Signature(self.what))
        }
    }

    /// How many bytes are left.
    fn left(&self) -> usize {
        self.bytes.len() - self.at
    }
}

/// `length` bytes of `input` from `at`, named `what` where they are not
/// there.
fn bytes_at(
    input: &mut (impl Read + Seek),
    at: u64,
    length: u64,
    what: &'static str,
) -> Result<Vec<u8>, Error> {
    input.seek(SeekFrom::Start(at))?;
    let mut bytes = Vec::new();
    input.take(length).read_to_end(&mut bytes)?;
    if bytes.len() as u64 == length {
        Ok(bytes)
    } else {
        Err(Error::Short(what))
    }
}

/// The extra fields of `extra`: each a tag and its data. A rest too short
/// to be a field is padding, as `zipalign` writes it.
fn fields<'a>(extra: &'a [u8], what: &'static str) -> Result<Vec<(u16, &'a [u8])>, Error> {
    let mut cursor = Cursor::at(extra, 0, what);
    let mut out = Vec::new();
    while cursor.left() >= 4 {
        let tag = cursor.u16()?;
        let length = cursor.u16()?;
        out.push((tag, cursor.take(usize::from(length))?));
    }
    Ok(out)
}

/// The data of the field `tag`, where there is one.
fn field<'a>(fields: &[(u16, &'a [u8])], tag: u16) -> Option<&'a [u8]> {
    fields
        .iter()
        .find(|(found, _)| *found == tag)
        .map(|(_, data)| *data)
}

/// The archive `input` holds, held to `limits`: its end, its central
/// directory and each entry's local header read, every entry checked; no
/// entry's data.
///
/// # Errors
///
/// [`Error`], naming what is wrong.
pub fn read(input: &mut (impl Read + Seek), limits: &Limits) -> Result<Archive, Error> {
    let length = input.seek(SeekFrom::End(0))?;
    // The end record is 22 bytes and a comment of up to 65535 after it.
    let tail_at = length.saturating_sub(END_RECORD + 0xffff);
    let tail = bytes_at(input, tail_at, length - tail_at, "end of central directory")?;
    // One end record only: a second whose comment reaches the end too lies
    // in the first one's comment, and a reader that takes the other one
    // reads another archive.
    let mut ends = (0..=tail.len().saturating_sub(22)).rev().filter(|&at| {
        tail[at..].starts_with(&END.to_le_bytes())
            && tail.get(at + 20..at + 22).is_some_and(|comment| {
                at + 22 + usize::from(u16::from_le_bytes([comment[0], comment[1]])) == tail.len()
            })
    });
    let end = ends.next().ok_or(Error::End)?;
    if ends.next().is_some() {
        return Err(Error::Ends);
    }
    let mut record = Cursor::at(&tail, end + 4, "end of central directory");
    let (disk, directory_disk) = (record.u16()?, record.u16()?);
    let on_disk = record.u16()?;
    let mut count = u64::from(record.u16()?);
    let mut size = u64::from(record.u32()?);
    let mut offset = u64::from(record.u32()?);
    let comment = tail[end + 22..].to_vec();
    if disk != 0 || directory_disk != 0 || u64::from(on_disk) != count {
        return Err(Error::Spanned);
    }
    let end_at = tail_at + end as u64;
    let mut directory_end = end_at;
    if count == 0xffff || size == u64::from(MAXED) || offset == u64::from(MAXED) {
        if let Some(wide) = zip64(input, end_at)? {
            (count, size, offset, directory_end) = wide;
        } else if size == u64::from(MAXED) {
            return Err(Error::Short("ZIP64 locator"));
        } else if offset == u64::from(MAXED) {
            // No ZIP64 end, as Info-ZIP's zip 3.0 writes none to a pipe
            // with -fz: the directory is where it must be all the same,
            // right before the end, and only there.
            offset = end_at.saturating_sub(size);
        }
    }
    if size > limits.metadata_bytes {
        return Err(Error::Metadata {
            limit: limits.metadata_bytes,
        });
    }
    if offset.checked_add(size) != Some(directory_end) {
        return Err(Error::Directory("is not where its end says"));
    }
    if count > limits.entries as u64 {
        return Err(Error::Entries {
            limit: limits.entries,
        });
    }
    if count
        .checked_mul(CENTRAL_RECORD)
        .is_none_or(|least| least > size)
    {
        return Err(Error::Directory(
            "is too small for the records its end counts",
        ));
    }
    let directory = bytes_at(input, offset, size, "central directory")?;
    let mut cursor = Cursor::at(&directory, 0, "central directory");
    let mut entries = Vec::new();
    let mut expanded = 0u64;
    for _ in 0..count {
        let entry = self::entry(input, &mut cursor, limits, offset)?;
        expanded = expanded.saturating_add(entry.size);
        if expanded > limits.expanded_bytes {
            return Err(Error::Expanded {
                limit: limits.expanded_bytes,
            });
        }
        entries.push(entry);
    }
    if cursor.left() != 0 {
        return Err(Error::Directory(
            "holds more than the records its end counts",
        ));
    }
    apart(&entries)?;
    // By the name a reader goes by: the text, its Unicode Path field's where
    // it has one, and a backslash a slash where the system parts names so.
    // An ordered set: no hash a crafted directory could flood, and no seed
    // drawn from the kernel, a call the confined reader does not make.
    let mut names = std::collections::BTreeSet::new();
    if let Some(repeated) = entries.iter().find(|entry| {
        let name = if entry.system.parts_with_backslashes() {
            entry.name.replace('\\', "/")
        } else {
            entry.name.clone()
        };
        !names.insert(name)
    }) {
        return Err(Error::Repeated(repeated.name.clone()));
    }
    Ok(Archive { entries, comment })
}

/// ZIP64's end of central directory record, found by its locator before
/// the end record at `end_at`: its count of entries, its central
/// directory's size and offset, and where the directory must end. None
/// where no locator is there.
fn zip64(
    input: &mut (impl Read + Seek),
    end_at: u64,
) -> Result<Option<(u64, u64, u64, u64)>, Error> {
    let Some(locator_at) = end_at.checked_sub(20) else {
        return Ok(None);
    };
    let locator = bytes_at(input, locator_at, 20, "ZIP64 locator")?;
    if !locator.starts_with(&LOCATOR64.to_le_bytes()) {
        return Ok(None);
    }
    let mut locator = Cursor::at(&locator, 4, "ZIP64 locator");
    let disk = locator.u32()?;
    let at = locator.u64()?;
    let disks = locator.u32()?;
    if disk != 0 || disks > 1 {
        return Err(Error::Spanned);
    }
    let record = bytes_at(input, at, 56, "ZIP64 end of central directory")?;
    let mut record = Cursor::at(&record, 0, "ZIP64 end of central directory");
    record.signed(END64)?;
    let length = record.u64()?;
    let _versions = record.take(4)?;
    let (disk, directory_disk) = (record.u32()?, record.u32()?);
    let on_disk = record.u64()?;
    let count = record.u64()?;
    let size = record.u64()?;
    let offset = record.u64()?;
    if disk != 0 || directory_disk != 0 || on_disk != count {
        return Err(Error::Spanned);
    }
    // Its length counts what follows its first twelve bytes, an extensible
    // data sector among them; the locator comes right after it.
    if length < 44
        || at
            .checked_add(12)
            .and_then(|start| start.checked_add(length))
            != Some(locator_at)
    {
        return Err(Error::Directory(
            "has a ZIP64 end that is not where its locator says",
        ));
    }
    Ok(Some((count, size, offset, at)))
}

/// Whether every entry's local header and bytes are its own: no two lie
/// over each other.
fn apart(entries: &[Entry]) -> Result<(), Error> {
    let mut placed: Vec<&Entry> = entries.iter().collect();
    placed.sort_by_key(|entry| entry.local);
    for pair in placed.windows(2) {
        if pair[1].local < pair[0].end {
            return Err(Error::Overlap(pair[1].name.clone()));
        }
    }
    Ok(())
}

/// What a directory record says of its entry, before the local header is
/// read.
struct Record<'a> {
    /// The flags.
    flags: u16,
    /// The method's code.
    method: u16,
    /// The CRC-32.
    crc32: u32,
    /// The compressed size.
    compressed: u64,
    /// The size.
    size: u64,
    /// The name's bytes.
    raw_name: &'a [u8],
    /// The system that made it, which decides how its name reads.
    system: System,
}

/// The next entry of the central directory at `cursor`, its local header
/// found in `input` before the directory, which starts at `directory`.
fn entry(
    input: &mut (impl Read + Seek),
    cursor: &mut Cursor<'_>,
    limits: &Limits,
    directory: u64,
) -> Result<Entry, Error> {
    cursor.signed(CENTRAL)?;
    let made_by = cursor.u16()?;
    let _needed = cursor.u16()?;
    let flags = cursor.u16()?;
    let code = cursor.u16()?;
    let time = cursor.u16()?;
    let date = cursor.u16()?;
    let crc32 = cursor.u32()?;
    let mut compressed = u64::from(cursor.u32()?);
    let mut size = u64::from(cursor.u32()?);
    let (name_length, extra_length, comment_length) = (cursor.u16()?, cursor.u16()?, cursor.u16()?);
    let mut disk = u32::from(cursor.u16()?);
    let _internal = cursor.u16()?;
    let attributes = cursor.u32()?;
    let mut local = u64::from(cursor.u32()?);
    let raw_name = cursor.take(usize::from(name_length))?;
    let extra = fields(cursor.take(usize::from(extra_length))?, "extra field")?;
    let _comment = cursor.take(usize::from(comment_length))?;
    if raw_name.len() > limits.name_bytes {
        return Err(Error::Name {
            limit: limits.name_bytes,
        });
    }
    // ZIP64's extra field holds, in this order, each value its slot above
    // says is too large for it.
    if [size, compressed, local].contains(&u64::from(MAXED)) || disk == 0xffff {
        let mut wide = Cursor::at(
            field(&extra, ZIP64).unwrap_or_default(),
            0,
            "ZIP64 extra field",
        );
        for value in [&mut size, &mut compressed, &mut local] {
            if *value == u64::from(MAXED) {
                *value = wide.u64()?;
            }
        }
        if disk == 0xffff {
            disk = wide.u32()?;
        }
    }
    if disk != 0 {
        return Err(Error::Spanned);
    }
    if flags & MASKED != 0 {
        return Err(Error::Masked);
    }
    let system = System::of(made_by.to_be_bytes()[0]);
    let name = names::decoded(
        raw_name,
        flags & UTF8 != 0,
        field(&extra, UNICODE_PATH),
        system,
    );
    let (method, encryption) = encryption(&name, flags, code, field(&extra, AES))?;
    let unplaced = Entry {
        name,
        raw_name: raw_name.to_vec(),
        kind: Kind::File,
        method,
        encryption,
        system,
        attributes,
        flags,
        dos: (date, time),
        mtime: field(&extra, TIMESTAMP).and_then(timestamp),
        crc32,
        size,
        compressed,
        local,
        at: 0,
        end: 0,
    };
    let kind = kind(&unplaced);
    let mut entry = Entry { kind, ..unplaced };
    bounded(&entry, limits)?;
    let record = Record {
        flags,
        method: code,
        crc32,
        compressed,
        size,
        raw_name,
        system,
    };
    (entry.at, entry.end) = placed(input, &entry.name, &record, local, directory)?;
    Ok(entry)
}

/// What an entry is: a directory by the slash its name ends in -- or the
/// backslash, where its system parts names so -- a link by its mode.
fn kind(entry: &Entry) -> Kind {
    let parts = if entry.system.parts_with_backslashes() {
        &b"/\\"[..]
    } else {
        b"/"
    };
    if entry
        .raw_name
        .last()
        .is_some_and(|last| parts.contains(last))
    {
        Kind::Directory
    } else if entry
        .unix_mode()
        .is_some_and(|mode| mode & 0o170_000 == 0o120_000)
    {
        Kind::Symlink
    } else {
        Kind::File
    }
}

/// The modification time an extended timestamp's data says, where its
/// flags say it holds one.
fn timestamp(data: &[u8]) -> Option<i64> {
    let (&flags, rest) = data.split_first()?;
    let seconds = rest.get(..4).filter(|_| flags & 1 != 0)?;
    Some(i64::from(u32::from_le_bytes([
        seconds[0], seconds[1], seconds[2], seconds[3],
    ])))
}

/// The method and the encryption of the entry `name`, by its `flags`, its
/// method's `code` and WinZip's AES field where it has one.
fn encryption(
    name: &str,
    flags: u16,
    code: u16,
    aes: Option<&[u8]>,
) -> Result<(Method, Option<Encryption>), Error> {
    if code == 99 {
        let mut field = Cursor::at(aes.unwrap_or_default(), 0, "AES extra field");
        let unknown = || Error::Unsupported {
            name: name.to_owned(),
            what: "encrypted with an AES field that is not WinZip's",
        };
        let version = field.u16().map_err(|_| unknown())?;
        let vendor = field.take(2).map_err(|_| unknown())?;
        let strength = field.take(1).map_err(|_| unknown())?[0];
        let method = field.u16().map_err(|_| unknown())?;
        let bits = match strength {
            1 => 128,
            2 => 192,
            3 => 256,
            _ => return Err(unknown()),
        };
        if vendor != b"AE" || !(1..=2).contains(&version) {
            return Err(unknown());
        }
        return Ok((Method::of(method), Some(Encryption::Aes { version, bits })));
    }
    let encryption = match (flags & ENCRYPTED != 0, flags & STRONG != 0) {
        (false, _) => None,
        (true, false) => Some(Encryption::Traditional),
        (true, true) => Some(Encryption::Strong),
    };
    Ok((Method::of(code), encryption))
}

/// Whether `entry` is within `limits`: its size, and its ratio.
fn bounded(entry: &Entry, limits: &Limits) -> Result<(), Error> {
    if entry.size > limits.entry_bytes {
        return Err(Error::Large {
            name: entry.name.clone(),
            limit: limits.entry_bytes,
        });
    }
    if entry.method == Method::Stored && entry.encryption.is_none() {
        if entry.size != entry.compressed {
            return Err(Error::Contents {
                name: entry.name.clone(),
                why: "is stored and says it is not the size it stores",
            });
        }
        return Ok(());
    }
    let ratio = if entry.method == Method::Deflated {
        limits.ratio.min(DEFLATE_RATIO)
    } else {
        limits.ratio
    };
    if entry.size > entry.compressed.saturating_mul(ratio) {
        return Err(Error::Ratio {
            name: entry.name.clone(),
            limit: ratio,
        });
    }
    Ok(())
}

/// Where the data of the entry `name` starts and its bytes end, its local
/// header at `local` held to its directory `record`; before the directory
/// at `directory`.
fn placed(
    input: &mut (impl Read + Seek),
    name: &str,
    record: &Record<'_>,
    local: u64,
    directory: u64,
) -> Result<(u64, u64), Error> {
    let mismatch = |what| Error::Mismatch {
        name: name.to_owned(),
        what,
    };
    let header = bytes_at(input, local, LOCAL_HEADER, "local header")?;
    let mut header = Cursor::at(&header, 0, "local header");
    header.signed(LOCAL)?;
    let _needed = header.u16()?;
    let flags = header.u16()?;
    let code = header.u16()?;
    let _time = header.take(4)?;
    let crc32 = header.u32()?;
    let mut compressed = u64::from(header.u32()?);
    let mut size = u64::from(header.u32()?);
    let (name_length, extra_length) = (header.u16()?, header.u16()?);
    let named_at = local + LOCAL_HEADER;
    let tail = bytes_at(
        input,
        named_at,
        u64::from(name_length) + u64::from(extra_length),
        "local header",
    )?;
    let (local_name, extra) = tail.split_at(usize::from(name_length));
    if local_name != record.raw_name {
        return Err(mismatch("name"));
    }
    if code != record.method {
        return Err(mismatch("compression method"));
    }
    if flags & AGREED != record.flags & AGREED {
        return Err(mismatch("flags"));
    }
    let extra = fields(extra, "local extra field")?;
    // The name a reader of the local headers reads -- libarchive's
    // streaming reader takes the local Unicode Path field -- is the
    // directory's: a local field that says another name is refused, and so
    // is a directory's that a local header leaves out.
    let local_text = names::decoded(
        local_name,
        flags & UTF8 != 0,
        field(&extra, UNICODE_PATH),
        record.system,
    );
    if local_text != name {
        return Err(mismatch("Unicode Path field"));
    }
    let wide = size == u64::from(MAXED) || compressed == u64::from(MAXED);
    if wide {
        // A local header's ZIP64 field holds both sizes, always.
        let mut field = Cursor::at(
            field(&extra, ZIP64).unwrap_or_default(),
            0,
            "local ZIP64 extra field",
        );
        size = field.u64()?;
        compressed = field.u64()?;
    }
    let at = named_at + tail.len() as u64;
    let data_end = at
        .checked_add(record.compressed)
        .filter(|end| *end <= directory)
        .ok_or(Error::Short("entry"))?;
    let said = (crc32, compressed, size) == (record.crc32, record.compressed, record.size);
    if record.flags & DESCRIBED == 0 {
        if !said {
            return Err(mismatch("CRC-32 or size"));
        }
        return Ok((at, data_end));
    }
    // A data descriptor follows: the local header's fields are nought, as
    // APPNOTE 4.4.4 asks -- or, as Info-ZIP's zip writes the size to a
    // pipe, what the directory says. Never anything else.
    let unsaid = [
        (u64::from(crc32), u64::from(record.crc32)),
        (compressed, record.compressed),
        (size, record.size),
    ]
    .iter()
    .all(|(local, central)| *local == 0 || local == central);
    if !unsaid {
        return Err(mismatch("CRC-32 or size"));
    }
    // Eight bytes a size where the entry is ZIP64's (APPNOTE 4.3.9.2): its
    // local header has the field, or a size needs it.
    let wide = wide
        || field(&extra, ZIP64).is_some()
        || record.compressed > u64::from(MAXED)
        || record.size > u64::from(MAXED);
    let room = (directory - data_end).min(24);
    let descriptor = bytes_at(input, data_end, room, "data descriptor")?;
    let length = described(&descriptor, wide, record).ok_or_else(|| mismatch("data descriptor"))?;
    Ok((at, data_end + length))
}

/// How long the data descriptor at the start of `bytes` is, where it says
/// what `record` does: with its signature or without, its sizes of eight
/// bytes where the entry is ZIP64's and of four otherwise -- or, as a
/// writer that read APPNOTE otherwise wrote it, of the other width. Every
/// value must be the directory's, so the width is never a second reading.
fn described(bytes: &[u8], wide: bool, record: &Record<'_>) -> Option<u64> {
    let signed = bytes.starts_with(&DESCRIPTOR.to_le_bytes());
    [wide, !wide]
        .into_iter()
        .flat_map(|wide| [signed.then_some((4, wide)), Some((0, wide))])
        .flatten()
        .find_map(|(start, wide)| {
            let mut cursor = Cursor::at(bytes, start, "data descriptor");
            let crc32 = cursor.u32().ok()?;
            let (compressed, size) = if wide {
                (cursor.u64().ok()?, cursor.u64().ok()?)
            } else {
                (u64::from(cursor.u32().ok()?), u64::from(cursor.u32().ok()?))
            };
            ((crc32, compressed, size) == (record.crc32, record.compressed, record.size))
                .then_some(cursor.at as u64)
        })
}
