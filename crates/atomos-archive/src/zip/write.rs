// SPDX-License-Identifier: Apache-2.0

//! A ZIP archive written entry by entry: each local header, its data and a
//! directory record kept for the central directory, which ends the archive.

use std::collections::HashSet;
use std::io::{self, Read, Seek, SeekFrom, Write};

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Deflate;

use super::layout::{
    AES, CENTRAL, DESCRIBED, DESCRIPTOR, ENCRYPTED, END, END64, LOCAL, LOCATOR64, MAXED, TIMESTAMP,
    UTF8, ZIP64,
};
use super::{Civil, Encryption, Error, Kind, Method, System};
use crate::name::NAME_BYTES;

/// The version of APPNOTE a writer says it follows: 6.3.
const SPOKEN: u8 = 63;

/// The version a reader needs for what is written: 2.0, or 4.5 for ZIP64.
const NEEDED: u16 = 20;
/// The version a reader needs for ZIP64.
const NEEDED64: u16 = 45;

// Every name a reader takes, a header's sixteen bits of its length hold.
const _: () = assert!(NAME_BYTES <= u16::MAX as usize);

/// MS-DOS's first day, 1980-01-01 at midnight: the time of an entry whose
/// time MS-DOS cannot say.
const EPOCH_DOS: (u16, u16) = (0x21, 0);

/// An entry to be copied as it is stored ([`Writer::copy`]): what its
/// headers say of it and where its stored bytes lie in the archive it is
/// copied from. A record of the writer's, with nothing that reads, checks
/// or decodes an entry's data -- so that a writer of archives that reads
/// none, the Archive Manager's engine (decision 0114 as amended
/// 2026-12-20), copies an entry by what its reader said of it.
/// `atomos_archive_read::zip::Entry::stored` is an entry's own.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Stored {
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
    /// Its MS-DOS date and time.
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
    /// Where its stored bytes start in the archive it is copied from.
    pub at: u64,
}

/// What an entry is, to be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header<'a> {
    /// Its name; a directory's slash is added where it has none.
    pub name: &'a str,
    /// What it is.
    pub kind: Kind,
    /// Its permission bits.
    pub mode: u32,
    /// When it was last modified, in seconds since the epoch: Info-ZIP's
    /// extended timestamp, where it is within its thirty-two bits. None
    /// for no timestamp: an entry that needs no ZIP64 field either -- one
    /// of less than 4 GiB, at an offset below it -- then has no extra
    /// field at all, as a format that fixes where its first entry's bytes
    /// lie needs: OpenRaster's and EPUB's `mimetype`, read by its offset
    /// (30 for the name, 38 for the data).
    pub mtime: Option<i64>,
    /// The same time on the wall clock of the time zone it is written in,
    /// for MS-DOS's fields; none for MS-DOS's first day.
    pub civil: Option<Civil>,
    /// How its data is compressed: stored or deflated.
    pub method: Method,
    /// How hard deflate compresses, 1 to 9.
    pub level: u32,
}

impl<'a> Header<'a> {
    /// A file named `name`, deflated at level 6, mode 0644, dated the
    /// epoch.
    #[must_use]
    pub fn file(name: &'a str) -> Self {
        Self {
            name,
            kind: Kind::File,
            mode: 0o644,
            mtime: Some(0),
            civil: None,
            method: Method::Deflated,
            level: 6,
        }
    }

    /// A directory named `name`, mode 0755.
    #[must_use]
    pub fn directory(name: &'a str) -> Self {
        Self {
            kind: Kind::Directory,
            mode: 0o755,
            method: Method::Stored,
            ..Self::file(name)
        }
    }

    /// A symbolic link named `name`, its target its data, mode 0777.
    #[must_use]
    pub fn symlink(name: &'a str) -> Self {
        Self {
            kind: Kind::Symlink,
            mode: 0o777,
            method: Method::Stored,
            ..Self::file(name)
        }
    }
}

/// Everything an entry's local header and directory record say.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Planned {
    /// The name's bytes.
    name: Vec<u8>,
    /// The system that made it, and so what its attributes mean.
    system: System,
    /// The flags.
    flags: u16,
    /// The method's code: 99 for WinZip's AES.
    code: u16,
    /// WinZip's AES field's data, for an entry copied whole.
    aes: Option<Vec<u8>>,
    /// MS-DOS's date and time.
    dos: (u16, u16),
    /// Info-ZIP's extended timestamp's.
    mtime: Option<u32>,
    /// The external attributes.
    attributes: u32,
    /// Whether its sizes need ZIP64's fields.
    wide: bool,
    /// The CRC-32 of its data.
    crc32: u32,
    /// What it stores.
    compressed: u64,
    /// Its size.
    size: u64,
    /// Where its local header starts.
    local: u64,
}

impl Planned {
    /// Its extra field: ZIP64's -- in a local header both sizes, in a
    /// directory record what does not fit -- Info-ZIP's extended timestamp
    /// and WinZip's AES field, each where it has one.
    fn extra(&self, central: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let mut wide = Vec::new();
        if central {
            for value in [self.size, self.compressed, self.local] {
                if value >= u64::from(MAXED) {
                    wide.extend(value.to_le_bytes());
                }
            }
        } else if self.wide {
            wide.extend(self.size.to_le_bytes());
            wide.extend(self.compressed.to_le_bytes());
        }
        let mut field = |tag: u16, data: &[u8]| {
            out.extend(tag.to_le_bytes());
            out.extend(u16::try_from(data.len()).unwrap_or(u16::MAX).to_le_bytes());
            out.extend(data);
        };
        if !wide.is_empty() {
            field(ZIP64, &wide);
        }
        if let Some(mtime) = self.mtime {
            let mut stamp = vec![1u8];
            stamp.extend(mtime.to_le_bytes());
            field(TIMESTAMP, &stamp);
        }
        if let Some(aes) = &self.aes {
            field(AES, aes);
        }
        out
    }

    /// `value` in a field of four bytes, or the mark that ZIP64's field
    /// holds it.
    fn narrow(value: u64) -> u32 {
        u32::try_from(value)
            .ok()
            .filter(|value| *value != MAXED)
            .unwrap_or(MAXED)
    }

    /// The version a reader needs.
    fn needed(&self) -> u16 {
        let wide = self.wide
            || [self.size, self.compressed, self.local]
                .iter()
                .any(|value| *value >= u64::from(MAXED));
        if wide { NEEDED64 } else { NEEDED }
    }

    /// Its local header, with what is known of its data: the CRC-32 and
    /// the sizes are written again once the data is.
    fn local_header(&self) -> Vec<u8> {
        let extra = self.extra(false);
        let mut out = Vec::new();
        out.extend(LOCAL.to_le_bytes());
        out.extend(self.needed().to_le_bytes());
        out.extend(self.flags.to_le_bytes());
        out.extend(self.code.to_le_bytes());
        out.extend(self.dos.1.to_le_bytes());
        out.extend(self.dos.0.to_le_bytes());
        out.extend(self.said().as_slice());
        out.extend(
            u16::try_from(self.name.len())
                .unwrap_or(u16::MAX)
                .to_le_bytes(),
        );
        out.extend(u16::try_from(extra.len()).unwrap_or(u16::MAX).to_le_bytes());
        out.extend(&self.name);
        out.extend(extra);
        out
    }

    /// The CRC-32 and the sizes a local header says: none where a data
    /// descriptor follows the data, ZIP64's mark where its field holds
    /// them.
    fn said(&self) -> [u8; 12] {
        let mut out = [0u8; 12];
        if self.flags & DESCRIBED != 0 {
            return out;
        }
        let (compressed, size) = if self.wide {
            (MAXED, MAXED)
        } else {
            (Self::narrow(self.compressed), Self::narrow(self.size))
        };
        out[..4].copy_from_slice(&self.crc32.to_le_bytes());
        out[4..8].copy_from_slice(&compressed.to_le_bytes());
        out[8..].copy_from_slice(&size.to_le_bytes());
        out
    }

    /// Its data descriptor, where its flags say one follows its data.
    fn descriptor(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.flags & DESCRIBED == 0 {
            return out;
        }
        out.extend(DESCRIPTOR.to_le_bytes());
        out.extend(self.crc32.to_le_bytes());
        if self.wide {
            out.extend(self.compressed.to_le_bytes());
            out.extend(self.size.to_le_bytes());
        } else {
            out.extend(Self::narrow(self.compressed).to_le_bytes());
            out.extend(Self::narrow(self.size).to_le_bytes());
        }
        out
    }

    /// Its directory record.
    fn central_record(&self) -> Vec<u8> {
        let extra = self.extra(true);
        let mut out = Vec::new();
        out.extend(CENTRAL.to_le_bytes());
        out.extend([SPOKEN, self.system.code()]);
        out.extend(self.needed().to_le_bytes());
        out.extend(self.flags.to_le_bytes());
        out.extend(self.code.to_le_bytes());
        out.extend(self.dos.1.to_le_bytes());
        out.extend(self.dos.0.to_le_bytes());
        out.extend(self.crc32.to_le_bytes());
        out.extend(Self::narrow(self.compressed).to_le_bytes());
        out.extend(Self::narrow(self.size).to_le_bytes());
        out.extend(
            u16::try_from(self.name.len())
                .unwrap_or(u16::MAX)
                .to_le_bytes(),
        );
        out.extend(u16::try_from(extra.len()).unwrap_or(u16::MAX).to_le_bytes());
        // The comment's length, the disk it starts on, the internal
        // attributes: none.
        out.extend([0u8; 6]);
        out.extend(self.attributes.to_le_bytes());
        out.extend(Self::narrow(self.local).to_le_bytes());
        out.extend(&self.name);
        out.extend(extra);
        out
    }
}

impl System {
    /// Its code in a directory record's "version made by".
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Dos => 0,
            Self::Unix => 3,
            Self::Os2 => 6,
            Self::WindowsNtfs => 10,
            Self::Vfat => 14,
            Self::Other(code) => code,
        }
    }
}

/// The most deflate makes of `size` bytes, as zlib's `deflateBound` reckons
/// it for a raw stream, and a margin.
fn deflate_bound(size: u64) -> u64 {
    size.saturating_add(size >> 12)
        .saturating_add(size >> 14)
        .saturating_add(size >> 25)
        .saturating_add(64)
}

/// A ZIP archive being written into `out`.
#[derive(Debug)]
pub struct Writer<W> {
    /// Where it goes.
    out: W,
    /// Where the next byte goes, from where the archive started.
    position: u64,
    /// The directory records written so far.
    central: Vec<u8>,
    /// How many there are.
    count: u64,
    /// The names written so far, each a directory's with its slash.
    names: HashSet<Vec<u8>>,
}

impl<W: Write + Seek> Writer<W> {
    /// A writer of an archive into `out`, from where it stands.
    ///
    /// # Errors
    ///
    /// [`Error::Write`], where `out` cannot say where it stands.
    pub fn new(mut out: W) -> Result<Self, Error> {
        let position = out.stream_position().map_err(Error::Write)?;
        Ok(Self {
            out,
            position,
            central: Vec::new(),
            count: 0,
            names: HashSet::new(),
        })
    }

    /// Writes `header`'s entry, with `size` bytes of `data` for a file or a
    /// link -- a link's data its target -- and none for a directory.
    ///
    /// # Errors
    ///
    /// [`Error::Unwritable`] for an empty name, a name already written or a
    /// method the writer does not write, [`Error::Long`] for a name or a
    /// link's target past [`crate::name::NAME_BYTES`], [`Error::Data`] and
    /// [`Error::Size`] where `data` fails or ends early, and
    /// [`Error::Write`] where `out` fails.
    pub fn put(
        &mut self,
        header: &Header<'_>,
        data: &mut dyn Read,
        size: u64,
    ) -> Result<(), Error> {
        let mut name = header.name.as_bytes().to_vec();
        let size = if header.kind == Kind::Directory {
            if !name.ends_with(b"/") {
                name.push(b'/');
            }
            0
        } else {
            size
        };
        let unwritable = |why| Error::Unwritable {
            name: header.name.to_owned(),
            why,
        };
        if !matches!(header.method, Method::Stored | Method::Deflated) {
            return Err(unwritable(
                "is to be compressed by a method this writer does not write",
            ));
        }
        // A link's target is its data: within the bound a reader makes a
        // link of, as a name is.
        if header.kind == Kind::Symlink && size > NAME_BYTES as u64 {
            return Err(Error::Long {
                name: header.name.to_owned(),
                what: "link's target",
                limit: NAME_BYTES,
            });
        }
        self.named(&name, header.name)?;
        let kind_bits = match header.kind {
            Kind::File => 0o100_000,
            Kind::Directory => 0o040_000,
            Kind::Symlink => 0o120_000,
        };
        let directory_bit = if header.kind == Kind::Directory {
            0x10
        } else {
            0
        };
        let deflated = header.method == Method::Deflated && size > 0;
        let mut planned = Planned {
            flags: if name.is_ascii() { 0 } else { UTF8 },
            name,
            system: System::Unix,
            code: if deflated { 8 } else { 0 },
            aes: None,
            dos: header.civil.and_then(Civil::dos).unwrap_or(EPOCH_DOS),
            mtime: header.mtime.and_then(|mtime| u32::try_from(mtime).ok()),
            attributes: ((kind_bits | (header.mode & 0o7777)) << 16) | directory_bit,
            wide: size >= u64::from(MAXED) || (deflated && deflate_bound(size) >= u64::from(MAXED)),
            crc32: 0,
            compressed: 0,
            size,
            local: self.position,
        };
        let local = planned.local_header();
        self.written(&local)?;
        // The CRC-32's register, all ones before the first byte.
        let mut sum = !0;
        if deflated {
            let encoding = Encoding::Deflate(Deflate(header.level.clamp(1, 9)));
            let mut encoder = Encoder::new(encoding, &mut self.out).map_err(Error::Write)?;
            copied(header.name, data, size, &mut sum, &mut encoder)?;
            encoder.finish().map_err(Error::Write)?;
        } else {
            copied(header.name, data, size, &mut sum, &mut self.out)?;
        }
        // What the data took, from where the stream stands now: deflate
        // never makes more of it than its bound, which the header was
        // written wide for wherever it reaches thirty-two bits.
        let end = self.out.stream_position().map_err(Error::Write)?;
        planned.compressed = end - self.position;
        planned.crc32 = !sum;
        self.settled(&planned, local.len() as u64)
    }

    /// Copies `entry` of the archive `input` as it is stored -- compressed,
    /// or encrypted -- under `name`: its time, its attributes and its
    /// method as they were.
    ///
    /// # Errors
    ///
    /// [`Error::Unwritable`] for an empty name, a name already written or an
    /// entry of PKWARE's strong encryption, [`Error::Long`] for a name past
    /// [`crate::name::NAME_BYTES`], [`Error::Read`] where `input` cannot be read,
    /// [`Error::Short`] where it ends before the entry's bytes do, and
    /// [`Error::Write`] where `out` fails.
    pub fn copy(
        &mut self,
        input: &mut (impl Read + Seek),
        entry: &Stored,
        name: &str,
    ) -> Result<(), Error> {
        let mut bytes = name.as_bytes().to_vec();
        if entry.kind == Kind::Directory && !bytes.ends_with(b"/") {
            bytes.push(b'/');
        }
        self.named(&bytes, name)?;
        // PKWARE's strong encryption keeps what decrypts an entry in fields
        // and records of its own (APPNOTE 7.2), which a copy does not carry:
        // copied, it would be an entry nothing can read.
        if entry.encryption == Some(Encryption::Strong) {
            return Err(Error::Unwritable {
                name: name.to_owned(),
                why: "is encrypted by PKWARE's strong encryption, which a copy does not carry",
            });
        }
        let (code, aes) = match entry.encryption {
            Some(Encryption::Aes { version, bits }) => {
                let mut field = version.to_le_bytes().to_vec();
                field.extend(b"AE");
                field.push(u8::try_from(bits / 64 - 1).unwrap_or(3));
                field.extend(entry.method.code().to_le_bytes());
                (99, Some(field))
            }
            _ => (entry.method.code(), None),
        };
        // What the flags say of the stored bytes stays -- encryption, a
        // descriptor ZipCrypto checks a password by, deflate's options --
        // and the name's encoding is the new name's.
        let kept = entry.flags & (ENCRYPTED | DESCRIBED | 0b110);
        let planned = Planned {
            flags: kept | if bytes.is_ascii() { 0 } else { UTF8 },
            name: bytes,
            system: entry.system,
            code,
            aes,
            dos: entry.dos,
            mtime: entry.mtime.and_then(|mtime| u32::try_from(mtime).ok()),
            attributes: entry.attributes,
            wide: entry.size >= u64::from(MAXED) || entry.compressed >= u64::from(MAXED),
            crc32: entry.crc32,
            compressed: entry.compressed,
            size: entry.size,
            local: self.position,
        };
        let local = planned.local_header();
        self.written(&local)?;
        input.seek(SeekFrom::Start(entry.at))?;
        let mut left = entry.compressed;
        let mut piece = vec![0u8; 64 * 1024];
        while left > 0 {
            let wanted = usize::try_from(left).unwrap_or(usize::MAX).min(piece.len());
            let got = match input.read(&mut piece[..wanted]) {
                Ok(0) => return Err(Error::Short("entry")),
                Ok(got) => got,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(Error::Read(error)),
            };
            self.out.write_all(&piece[..got]).map_err(Error::Write)?;
            left -= got as u64;
        }
        self.settled(&planned, local.len() as u64)
    }

    /// Writes the central directory and the end of the archive -- ZIP64's
    /// too, where the count or a size or an offset needs it -- and hands
    /// back what it was written into.
    ///
    /// # Errors
    ///
    /// [`Error::Write`] where `out` fails.
    pub fn finish(mut self) -> Result<W, Error> {
        let offset = self.position;
        let central = std::mem::take(&mut self.central);
        self.written(&central)?;
        let size = central.len() as u64;
        let wide = self.count >= 0xffff || size >= u64::from(MAXED) || offset >= u64::from(MAXED);
        let mut end = Vec::new();
        if wide {
            let at = self.position;
            end.extend(END64.to_le_bytes());
            end.extend(44u64.to_le_bytes());
            end.extend([SPOKEN, System::Unix.code()]);
            end.extend(NEEDED64.to_le_bytes());
            end.extend([0u8; 8]);
            end.extend(self.count.to_le_bytes());
            end.extend(self.count.to_le_bytes());
            end.extend(size.to_le_bytes());
            end.extend(offset.to_le_bytes());
            end.extend(LOCATOR64.to_le_bytes());
            end.extend(0u32.to_le_bytes());
            end.extend(at.to_le_bytes());
            end.extend(1u32.to_le_bytes());
        }
        let count = if wide {
            0xffff
        } else {
            u16::try_from(self.count).unwrap_or(0xffff)
        };
        end.extend(END.to_le_bytes());
        end.extend([0u8; 4]);
        end.extend(count.to_le_bytes());
        end.extend(count.to_le_bytes());
        end.extend(Planned::narrow(size).to_le_bytes());
        end.extend(Planned::narrow(offset).to_le_bytes());
        end.extend(0u16.to_le_bytes());
        self.written(&end)?;
        self.out.flush().map_err(Error::Write)?;
        Ok(self.out)
    }

    /// Writes the CRC-32 and the sizes of `planned`'s entry, now known,
    /// into its local header `header_length` bytes long, then its data
    /// descriptor where it has one, and keeps its directory record.
    fn settled(&mut self, planned: &Planned, header_length: u64) -> Result<(), Error> {
        let end = planned.local + header_length + planned.compressed;
        let header = planned.local_header();
        let mut rewrite = || -> io::Result<()> {
            self.out.seek(SeekFrom::Start(planned.local))?;
            self.out.write_all(&header)?;
            self.out.seek(SeekFrom::Start(end))?;
            Ok(())
        };
        rewrite().map_err(Error::Write)?;
        self.position = end;
        self.written(&planned.descriptor())?;
        self.central.extend(planned.central_record());
        self.count += 1;
        Ok(())
    }

    /// Takes `bytes` as the name of the next entry, `name` as it was given:
    /// not empty, no longer than [`NAME_BYTES`], and none written already --
    /// two entries of one name are two archives to readers that look one up
    /// by its name, the first of them to one and the last to another.
    fn named(&mut self, bytes: &[u8], name: &str) -> Result<(), Error> {
        let unwritable = |why| Error::Unwritable {
            name: name.to_owned(),
            why,
        };
        if bytes.is_empty() {
            return Err(unwritable("has a name ZIP cannot hold"));
        }
        // What a reader takes, the writer writes.
        if bytes.len() > NAME_BYTES {
            return Err(Error::Long {
                name: name.to_owned(),
                what: "name",
                limit: NAME_BYTES,
            });
        }
        if !self.names.insert(bytes.to_vec()) {
            return Err(unwritable("has the name of an entry already written"));
        }
        Ok(())
    }

    /// Writes `bytes` whole.
    fn written(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.out.write_all(bytes).map_err(Error::Write)?;
        self.position += bytes.len() as u64;
        Ok(())
    }
}

/// Copies exactly `size` bytes of `data`, the entry `name`'s, into `out`,
/// carrying the CRC-32's register `sum` over them.
fn copied(
    name: &str,
    data: &mut dyn Read,
    size: u64,
    sum: &mut u32,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let mut left = size;
    let mut piece = vec![0u8; 64 * 1024];
    while left > 0 {
        let wanted = usize::try_from(left).unwrap_or(usize::MAX).min(piece.len());
        let got = match data.read(&mut piece[..wanted]) {
            Ok(0) => {
                return Err(Error::Size {
                    name: name.to_owned(),
                    size,
                });
            }
            Ok(got) => got,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(source) => {
                return Err(Error::Data {
                    name: name.to_owned(),
                    source,
                });
            }
        };
        *sum = atomos_checksum::IEEE.update(*sum, &piece[..got]);
        out.write_all(&piece[..got]).map_err(Error::Write)?;
        left -= got as u64;
    }
    Ok(())
}
