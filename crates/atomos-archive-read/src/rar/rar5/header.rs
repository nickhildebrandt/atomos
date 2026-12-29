// SPDX-License-Identifier: Apache-2.0
//
// The notice of the upstream code this file follows, as its source
// carries it:
//
// Copyright (c) 2018 Grzegorz Antoniak (http://antoniak.org)
// Copyright (c) 2026 Josh Lambert
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS OR
// IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
// OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
// IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT,
// INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
// NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
// THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
// THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//! Follows `rar-reader`: `src/rar5/header.rs`; `libarchive`:
//! `libarchive/archive_read_support_format_rar5.c`; every field and record read
//! inside its own declared size.
//!
//! RAR 5 block headers: the main header, file and service headers with
//! their extra records, the end of the archive, and the blocks passed
//! over -- each read whole, held to its CRC, and every field and record
//! read inside its own declared size. The field layout was also checked
//! against RARLAB's public RAR 5.0 archive format note; where libarchive
//! reads a record's fields straight from the stream, this port reads each
//! header and each extra record inside its own bounds.

use std::io::{Read, Seek, SeekFrom};

use crate::code_page::cp437;
use crate::limits::Limits;
use crate::rar::archive::{Part, VolumeScan};
use crate::rar::entry::{Entry, Kind, Method, Segment, Stored, System, UncheckedBlake2sp};
use crate::rar::rar4::header::blank;
use crate::rar::signature::filled;
use crate::rar::time::Time;
use crate::rar::{Error, Format, Unsupported};

/// The RAR 5 signature.
pub(crate) const SIGNATURE: &[u8; 8] = b"Rar!\x1a\x07\x01\x00";

/// The largest header the format allows, its size field included: 2 MiB.
const LARGEST_HEADER: usize = 2 << 20;
/// The smallest block, its size field included: a size, a type and flags.
const SMALLEST_BLOCK: usize = 3;
/// The dictionary of size code 0, which every larger one doubles.
const SMALLEST_DICTIONARY: u64 = 0x2_0000;
/// The largest dictionary size code of compression version 0: 4 GiB.
const LARGEST_DICTIONARY_CODE: u64 = 15;
/// The largest size code read of RAR 7's compression version 1, whose
/// entries are listed and never decoded here: 1 TiB.
const LARGEST_LISTED_CODE: u64 = 23;

/// The main header's type.
const MAIN: u64 = 0x01;
/// A file header's.
const FILE: u64 = 0x02;
/// A service header's, laid out as a file header's: a comment, a
/// recovery record, NTFS streams.
const SERVICE: u64 = 0x03;
/// The archive encryption header's, before every encrypted header.
const ENCRYPTION: u64 = 0x04;
/// The end of the archive's.
const END: u64 = 0x05;
/// A marker block's, which RAR 4 has and RAR 5 does not: libarchive ends
/// its listing at one, and here it is refused.
const MARKER: u64 = 0x00;

/// A block's flag of an extra area at the end of its header.
const HAS_EXTRA: u64 = 0x0001;
/// Its flag of a data area after its header.
const HAS_DATA: u64 = 0x0002;
/// Its flag of a block of an unknown type that is passed over.
const SKIP_IF_UNKNOWN: u64 = 0x0004;
/// Its flag of a part continued from the volume before.
const SPLIT_BEFORE: u64 = 0x0008;
/// Its flag of a part continued in the volume after.
const SPLIT_AFTER: u64 = 0x0010;

/// The main header's flag of a volume of a set.
const VOLUME: u64 = 0x0001;
/// Its flag of a volume number after the flags.
const VOLUME_NUMBER: u64 = 0x0002;
/// Its flag of a solid archive.
const SOLID_ARCHIVE: u64 = 0x0004;

/// The end of archive's flag of a volume that is not the set's last.
const NOT_LAST_VOLUME: u64 = 0x0001;

/// A file header's flag of a directory.
const DIRECTORY: u64 = 0x0001;
/// Its flag of a modification time in UNIX seconds.
const UNIX_TIME: u64 = 0x0002;
/// Its flag of a CRC-32 of the data.
const CRC32: u64 = 0x0004;
/// Its flag of a size that is not stated.
const UNKNOWN_SIZE: u64 = 0x0008;

/// The compression information's flag of data that continues the
/// stream of the file before.
const SOLID: u64 = 0x0040;

/// The extra record of encryption.
const RECORD_ENCRYPTION: u64 = 0x01;
/// The extra record of a hash of the data.
const RECORD_HASH: u64 = 0x02;
/// The extra record of precise times.
const RECORD_TIME: u64 = 0x03;
/// The extra record of a file version.
const RECORD_VERSION: u64 = 0x04;
/// The extra record of a redirection: a link, a junction, a copy.
const RECORD_REDIRECTION: u64 = 0x05;

/// The hash record's type of BLAKE2sp, its only one.
const BLAKE2SP: u64 = 0x00;
/// An encryption record's flag that the data's CRC-32 and BLAKE2sp digest
/// are keyed by the password (RAR's "tweaked checksums"): no checksum of
/// the data itself.
const KEYED_CHECKSUMS: u64 = 0x0002;

/// The redirection of a UNIX symbolic link.
const UNIX_LINK: u64 = 1;
/// Of a Windows symbolic link.
const WINDOWS_LINK: u64 = 2;
/// Of a Windows junction.
const JUNCTION: u64 = 3;
/// Of a hard link.
const HARD_LINK: u64 = 4;
/// Of a copy of another entry's data.
const COPY: u64 = 5;
/// The redirection's flag of a link made to a directory.
const LINK_TO_DIRECTORY: u64 = 0x0001;

/// The time record's flag of UNIX seconds, where FILETIMEs are not.
const TIME_UNIX: u64 = 0x01;
/// Its flag of a modification time.
const TIME_MODIFIED: u64 = 0x02;
/// Its flag of a creation time.
const TIME_CREATED: u64 = 0x04;
/// Its flag of an access time.
const TIME_ACCESSED: u64 = 0x08;
/// Its flag of nanoseconds after the UNIX seconds.
const TIME_NANOSECONDS: u64 = 0x10;

/// The fields of one structure, read in order and never past its end.
#[derive(Debug)]
struct Fields<'a> {
    /// What is left of them.
    rest: &'a [u8],
    /// The structure they are, for an error.
    structure: &'static str,
}

impl<'a> Fields<'a> {
    /// The fields of `structure`, its bytes `rest`.
    fn new(rest: &'a [u8], structure: &'static str) -> Self {
        Self { rest, structure }
    }

    /// Whether every field has been read.
    fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// A RAR 5 number: seven bits a byte, the lowest first, each byte but
    /// the last with its eighth bit set -- at most ten bytes, its value
    /// within 64 bits, as libarchive's `read_var` reads it.
    fn number(&mut self) -> Result<u64, Error> {
        let rest = self.rest;
        let mut value = 0u64;
        for (index, &byte) in rest.iter().take(10).enumerate() {
            let bits = u64::from(byte & 0x7f);
            // The tenth byte holds the 64th bit alone.
            if index == 9 && bits > 1 {
                return Err(Error::Malformed {
                    structure: self.structure,
                    fault: "holds a number larger than 64 bits",
                });
            }
            value |= bits << (7 * index);
            if byte & 0x80 == 0 {
                // `index` is a place in `rest`: the slice after it is in it.
                self.rest = &rest[index + 1..];
                return Ok(value);
            }
        }
        if rest.len() >= 10 {
            return Err(Error::Malformed {
                structure: self.structure,
                fault: "holds a number longer than ten bytes",
            });
        }
        Err(Error::Short(self.structure))
    }

    /// The next `count` bytes.
    fn bytes(&mut self, count: u64) -> Result<&'a [u8], Error> {
        let all = self.rest;
        let (head, rest) = usize::try_from(count)
            .ok()
            .and_then(|count| all.split_at_checked(count))
            .ok_or(Error::Short(self.structure))?;
        self.rest = rest;
        Ok(head)
    }

    /// The next `N` bytes.
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let all = self.rest;
        let (head, rest) = all
            .split_first_chunk::<N>()
            .ok_or(Error::Short(self.structure))?;
        self.rest = rest;
        Ok(*head)
    }

    /// The next little-endian number of four bytes.
    fn u32(&mut self) -> Result<u32, Error> {
        self.array().map(u32::from_le_bytes)
    }

    /// The next little-endian number of eight bytes.
    fn u64(&mut self) -> Result<u64, Error> {
        self.array().map(u64::from_le_bytes)
    }
}

/// One block's header after its CRC and its size, as libarchive's
/// `process_base_block` reads it.
#[derive(Debug)]
struct Block<'a> {
    /// Its type.
    kind: u64,
    /// Its flags.
    flags: u64,
    /// The fields of its type, between the common ones and the extra area.
    fields: &'a [u8],
    /// Its extra area, empty where it has none.
    extra: &'a [u8],
    /// How many bytes of data follow it.
    data_size: u64,
}

impl<'a> Block<'a> {
    /// The block whose header, after its CRC and its size, is `body`.
    fn read(body: &'a [u8]) -> Result<Self, Error> {
        let mut fields = Fields::new(body, "RAR 5 block header");
        let kind = fields.number()?;
        let flags = fields.number()?;
        let extra_size = if flags & HAS_EXTRA == 0 {
            0
        } else {
            fields.number()?
        };
        let data_size = if flags & HAS_DATA == 0 {
            0
        } else {
            fields.number()?
        };
        let rest = fields.rest;
        let split = usize::try_from(extra_size)
            .ok()
            .and_then(|extra| rest.len().checked_sub(extra))
            .ok_or(Error::Field {
                structure: "RAR 5 block header",
                field: "extra area's size",
                found: extra_size,
                expected: "at most what is left of its header",
            })?;
        let (fields, extra) = rest.split_at(split);
        Ok(Self {
            kind,
            flags,
            fields,
            extra,
            data_size,
        })
    }
}

/// Every block of one RAR 5 volume, which begins with its signature at
/// `start`: the volume of index `volume`, after `before` entries of the
/// volumes before it.
pub(crate) fn scan_volume<R: Read + Seek>(
    source: &mut R,
    start: u64,
    volume: u32,
    limits: &Limits,
    before: usize,
) -> Result<VolumeScan, Error> {
    let end = source.seek(SeekFrom::End(0))?;
    let mut scan = VolumeScan::default();
    let mut position = start.saturating_add(SIGNATURE.len() as u64);
    let mut count = before;
    let mut main_seen = false;
    // Each block moves the position on by its header, at least three bytes,
    // and its data.
    while position < end {
        let (body, header_end) = block_header(source, position, limits)?;
        let block = Block::read(&body)?;
        let data_end = header_end.saturating_add(block.data_size);
        // Any block's data, not only a file's: a block whose data runs past
        // the volume would end the listing silently.
        if data_end > end {
            return Err(Error::Short("RAR 5 block's data"));
        }
        match block.kind {
            MAIN => {
                main_header(&block, &mut scan)?;
                main_seen = true;
            }
            FILE | SERVICE => {
                if !main_seen {
                    return Err(Error::Malformed {
                        structure: "RAR 5 volume",
                        fault: "has a file header before its main header",
                    });
                }
                let part = file_header(&block, header_end, volume, block.kind == SERVICE, limits)?;
                // A service header's data is metadata alone here.
                if block.kind == FILE {
                    count += 1;
                    if count > limits.entries {
                        return Err(Error::Entries {
                            limit: limits.entries,
                        });
                    }
                    scan.parts.push(part);
                }
            }
            ENCRYPTION => return Err(Error::EncryptedHeaders),
            END => {
                let mut fields = Fields::new(block.fields, "RAR 5 end of archive");
                let flags = if fields.is_empty() {
                    0
                } else {
                    fields.number()?
                };
                scan.more_volumes = Some(flags & NOT_LAST_VOLUME != 0);
                return Ok(scan);
            }
            MARKER => {
                return Err(Error::Malformed {
                    structure: "RAR 5 volume",
                    fault: "has a marker block where a header was expected",
                });
            }
            other if block.flags & SKIP_IF_UNKNOWN == 0 => {
                return Err(Error::Field {
                    structure: "RAR 5 block header",
                    field: "type",
                    found: other,
                    expected: "0 to 5, or a type flagged to be passed over",
                });
            }
            // A block of an unknown type flagged to be passed over is.
            _ => {}
        }
        position = data_end;
    }
    // libarchive takes a volume that ends at a block's boundary as ended;
    // RAR writes an end of archive in every volume, and a volume without
    // one may have lost its last entries, which is said here.
    Err(Error::Malformed {
        structure: "RAR 5 volume",
        fault: "ends without its end of archive header",
    })
}

/// The header of the block at `position`, read whole and held to its CRC
/// and to the format's and `limits`' bounds: its bytes after its CRC and
/// its size, and where it ends.
fn block_header<R: Read + Seek>(
    source: &mut R,
    position: u64,
    limits: &Limits,
) -> Result<(Vec<u8>, u64), Error> {
    source.seek(SeekFrom::Start(position))?;
    // The CRC, then the size: a number of at most ten bytes.
    let mut lead = [0u8; 14];
    let read = filled(source, &mut lead)?;
    let mut size_field = Fields::new(lead.get(4..read).unwrap_or_default(), "RAR 5 block header");
    let size = size_field.number()?;
    // The size was read from `lead[4..read]`, so `read` is at least 5.
    let size_length = read - 4 - size_field.rest.len();
    let body_length = usize::try_from(size)
        .ok()
        .filter(|&length| length <= LARGEST_HEADER - size_length)
        .ok_or(Error::Field {
            structure: "RAR 5 block header",
            field: "size",
            found: size,
            expected: "at most 2 MiB with its size field",
        })?;
    let whole = (body_length + size_length) as u64;
    if whole > limits.metadata_bytes {
        return Err(Error::Metadata {
            found: whole,
            limit: limits.metadata_bytes,
        });
    }
    if body_length == 0 || body_length + size_length < SMALLEST_BLOCK {
        return Err(Error::Field {
            structure: "RAR 5 block header",
            field: "size",
            found: size,
            expected: "at least 1, and 3 bytes with its size field",
        });
    }
    let body_start = position.saturating_add(4 + size_length as u64);
    // Within 2 MiB and the bound on metadata, checked above.
    let mut body = vec![0u8; body_length];
    source.seek(SeekFrom::Start(body_start))?;
    if filled(source, &mut body)? < body_length {
        return Err(Error::Short("RAR 5 block header"));
    }
    // `size_length` is at most `read - 4`: within `lead`.
    let size_bytes = &lead[4..4 + size_length];
    let computed =
        !atomos_checksum::IEEE.update(atomos_checksum::IEEE.update(!0, size_bytes), &body);
    let stored = u32::from_le_bytes([lead[0], lead[1], lead[2], lead[3]]);
    if computed != stored {
        return Err(Error::HeaderChecksum {
            header: "RAR 5 block header",
            stored,
            computed,
        });
    }
    Ok((body, body_start.saturating_add(body_length as u64)))
}

/// The main header `block`'s flags and volume number, into `scan`. Its
/// extra area -- a locator, metadata -- is not needed to read the archive
/// and is not read: bytes there that do not form records are no error.
fn main_header(block: &Block<'_>, scan: &mut VolumeScan) -> Result<(), Error> {
    let mut fields = Fields::new(block.fields, "RAR 5 main header");
    let flags = fields.number()?;
    scan.is_volume = flags & VOLUME != 0;
    scan.solid = flags & SOLID_ARCHIVE != 0;
    let number = if flags & VOLUME_NUMBER == 0 {
        0
    } else {
        fields.number()?
    };
    scan.volume_number = Some(u32::try_from(number).map_err(|_| Error::Field {
        structure: "RAR 5 main header",
        field: "volume number",
        found: number,
        expected: "at most 2^32 - 1",
    })?);
    Ok(())
}

/// What a file header's extra records say.
#[derive(Debug, Default)]
struct Extras {
    /// The BLAKE2sp digest of the data, from a hash record.
    blake2sp: Option<UncheckedBlake2sp>,
    /// The modification, creation and access times of a time record.
    times: [Option<Time>; 3],
    /// The file version of a version record.
    version: Option<u64>,
    /// What a redirection record makes the entry.
    redirection: Option<Kind>,
    /// Whether an encryption record says the data is encrypted.
    encrypted: bool,
    /// Whether the checksums are keyed by the password: so where the
    /// encryption record says so, or where it is too short to say.
    keyed: bool,
}

/// A file header, or a service header laid out as one -- `block`, its data
/// at `data_start` in the volume of index `volume` -- read as libarchive's
/// `process_head_file` reads it: the part of an entry it describes.
fn file_header(
    block: &Block<'_>,
    data_start: u64,
    volume: u32,
    service: bool,
    limits: &Limits,
) -> Result<Part, Error> {
    let mut fields = Fields::new(block.fields, "RAR 5 file header");
    let file_flags = fields.number()?;
    let size = fields.number()?;
    let directory = is_directory(block, file_flags, size, service)?;
    let attributes = attributes(fields.number()?)?;
    let unix_time = if file_flags & UNIX_TIME == 0 {
        None
    } else {
        Some(fields.u32()?)
    };
    let crc32 = if file_flags & CRC32 == 0 {
        None
    } else {
        Some(fields.u32()?)
    };
    let compression = fields.number()?;
    let window = dictionary(compression, directory)?;
    let system = match fields.number()? {
        0 => System::Windows,
        1 => System::Unix,
        // A service header's system is not needed.
        _ if service => System::Windows,
        other => return Err(Error::Unsupported(Unsupported::Rar5System(other))),
    };
    let raw_name = file_name(&mut fields, limits)?;
    let mut extras = Extras::default();
    records(block.extra, &mut extras, limits)?;
    let mut name = std::str::from_utf8(raw_name).map_or_else(|_| cp437(raw_name), str::to_owned);
    if let Some(version) = extras.version {
        // A file version's number after the name, as libarchive writes it.
        name = format!("{name};{version}");
    }
    // libarchive sets the header's modification time after the extra
    // records': it stands over a time record's.
    let [record_modified, created, accessed] = extras.times;
    let modified = match unix_time {
        Some(seconds) => Time::from_unix(i64::from(seconds), 0),
        None => record_modified,
    };
    let default_kind = if directory {
        Kind::Directory
    } else {
        Kind::File
    };
    // Each value masked to its width: the method three bits, the version six.
    let (method, version) = (((compression >> 7) & 7) as u8, (compression & 0x3f) as u8);
    let entry = Entry {
        name,
        raw_name: raw_name.to_vec(),
        kind: extras.redirection.unwrap_or(default_kind),
        size,
        compressed: block.data_size,
        modified,
        created,
        accessed,
        attributes,
        system,
        method: Method::of(method),
        dictionary: window,
        crc32: crc32.filter(|_| !extras.keyed),
        blake2sp: extras.blake2sp.filter(|_| !extras.keyed),
        solid: compression & SOLID != 0,
        encrypted: extras.encrypted,
        first_volume: volume,
        last_volume: volume,
        unpack_version: 50 + version,
        version: extras.version,
    };
    let stored = Stored {
        format: Format::Rar5,
        segments: vec![Segment {
            volume,
            offset: data_start,
            length: block.data_size,
        }],
        method,
        window,
        version,
    };
    Ok(Part {
        entry: if service { blank() } else { entry },
        stored,
        split_before: block.flags & SPLIT_BEFORE != 0,
        split_after: block.flags & SPLIT_AFTER != 0,
    })
}

/// Whether a file header of `file_flags` and `size` in `block` is a
/// directory's, held to libarchive's `file_entry_sanity_checks`: a
/// directory has no data, a file a data area; and a file's size stated,
/// which a service header's need not be.
fn is_directory(
    block: &Block<'_>,
    file_flags: u64,
    size: u64,
    service: bool,
) -> Result<bool, Error> {
    if file_flags & UNKNOWN_SIZE != 0 && !service {
        return Err(Error::Unsupported(Unsupported::UnknownSize));
    }
    let directory = file_flags & DIRECTORY != 0;
    if directory && (size != 0 || block.data_size != 0) {
        return Err(Error::Malformed {
            structure: "RAR 5 file header",
            fault: "gives a directory data",
        });
    }
    if !directory && block.flags & HAS_DATA == 0 {
        return Err(Error::Malformed {
            structure: "RAR 5 file header",
            fault: "gives a file no data area",
        });
    }
    Ok(directory)
}

/// A file's attributes, a UNIX mode or Windows's attributes: libarchive
/// keeps their low bits, and more than 32 of them are refused here.
fn attributes(value: u64) -> Result<u32, Error> {
    u32::try_from(value).map_err(|_| Error::Field {
        structure: "RAR 5 file header",
        field: "attributes",
        found: value,
        expected: "at most 32 bits",
    })
}

/// The dictionary a file header's compression information gives, in
/// bytes: none for a directory; 128 KiB times a power of two, up to the
/// format's own 4 GiB in compression version 0, and up to 1 TiB in RAR 7's
/// version 1, which is listed and never decoded here.
fn dictionary(compression: u64, directory: bool) -> Result<u64, Error> {
    let code = (compression >> 10) & 0x1f;
    if directory {
        return Ok(0);
    }
    if compression.trailing_zeros() >= 6 && code > LARGEST_DICTIONARY_CODE {
        return Err(Error::Field {
            structure: "RAR 5 file header",
            field: "dictionary size code",
            found: code,
            expected: "at most 15, 4 GiB, in compression version 0",
        });
    }
    Ok(SMALLEST_DICTIONARY << code.min(LARGEST_LISTED_CODE))
}

/// A file header's name, its length first, held to `limits`.
fn file_name<'a>(fields: &mut Fields<'a>, limits: &Limits) -> Result<&'a [u8], Error> {
    let length = fields.number()?;
    if length > limits.name_bytes as u64 {
        return Err(Error::Name {
            found: usize::try_from(length).unwrap_or(usize::MAX),
            limit: limits.name_bytes,
        });
    }
    if length == 0 {
        return Err(Error::Field {
            structure: "RAR 5 file header",
            field: "name's length",
            found: 0,
            expected: "at least 1 byte",
        });
    }
    fields.bytes(length)
}

/// The extra records of a file header's extra `area`, each read inside
/// its own declared size, into `extras`: a hash, times, a version, a
/// redirection, encryption. Others -- an owner, service data, a type the
/// format does not name -- are passed over, as libarchive passes them.
fn records(area: &[u8], extras: &mut Extras, limits: &Limits) -> Result<(), Error> {
    let mut area = Fields::new(area, "RAR 5 extra area");
    // Each record takes at least the byte of its size.
    while !area.is_empty() {
        let size = area.number()?;
        let mut record = Fields::new(area.bytes(size)?, "RAR 5 extra record");
        let kind = record.number()?;
        match kind {
            RECORD_HASH => {
                extras.blake2sp = Some(UncheckedBlake2sp(hash(Fields::new(
                    record.rest,
                    "RAR 5 hash record",
                ))?));
            }
            RECORD_TIME => times(Fields::new(record.rest, "RAR 5 time record"), extras)?,
            RECORD_VERSION => {
                let mut version = Fields::new(record.rest, "RAR 5 version record");
                // Its flags, which name nothing yet.
                version.number()?;
                extras.version = Some(version.number()?);
            }
            RECORD_REDIRECTION => {
                let redirection = Fields::new(record.rest, "RAR 5 redirection record");
                if let Some(kind) = redirected(redirection, limits)? {
                    extras.redirection = Some(kind);
                }
            }
            RECORD_ENCRYPTION => {
                // Its version, then its flags.
                let mut encryption = Fields::new(record.rest, "RAR 5 encryption record");
                let flags = encryption.number().and_then(|_| encryption.number());
                extras.encrypted = true;
                extras.keyed = flags.map_or(true, |flags| flags & KEYED_CHECKSUMS != 0);
            }
            _ => {}
        }
    }
    Ok(())
}

/// A hash record's BLAKE2sp digest: the hash's type, then its 32 bytes,
/// which must lie in the record (libarchive 3.8.12, libarchive pull
/// request 3894).
fn hash(mut record: Fields<'_>) -> Result<[u8; 32], Error> {
    let kind = record.number()?;
    if kind != BLAKE2SP {
        return Err(Error::Unsupported(Unsupported::Hash(kind)));
    }
    record.array()
}

/// A time record's times into `extras`: its flags, then the modification,
/// creation and access times it has, UNIX seconds or FILETIMEs, then the
/// UNIX seconds' nanoseconds -- each in the record (libarchive 3.8.12,
/// libarchive pull request 3894).
fn times(mut record: Fields<'_>, extras: &mut Extras) -> Result<(), Error> {
    let flags = record.number()?;
    let unix = flags & TIME_UNIX != 0;
    let mut values = [None; 3];
    for (value, flag) in values
        .iter_mut()
        .zip([TIME_MODIFIED, TIME_CREATED, TIME_ACCESSED])
    {
        if flags & flag != 0 {
            *value = Some(if unix {
                u64::from(record.u32()?)
            } else {
                record.u64()?
            });
        }
    }
    let mut nanoseconds = [0u32; 3];
    if unix && flags & TIME_NANOSECONDS != 0 {
        for (nanosecond, value) in nanoseconds.iter_mut().zip(&values) {
            if value.is_some() {
                *nanosecond = record.u32()?;
            }
        }
    }
    for (time, (value, nanosecond)) in extras
        .times
        .iter_mut()
        .zip(values.into_iter().zip(nanoseconds))
    {
        if let Some(value) = value {
            *time = if unix {
                // UNIX seconds of four bytes: within i64.
                i64::try_from(value)
                    .ok()
                    .and_then(|seconds| Time::from_unix(seconds, nanosecond))
            } else {
                Time::from_filetime(value)
            };
        }
    }
    Ok(())
}

/// What a redirection record makes its entry: a link, a junction or a
/// copy, its target held to `limits`; nothing for a type the format does
/// not name, which libarchive passes over too.
fn redirected(mut record: Fields<'_>, limits: &Limits) -> Result<Option<Kind>, Error> {
    let kind = record.number()?;
    let flags = record.number()?;
    let length = record.number()?;
    if length > limits.name_bytes as u64 {
        return Err(Error::Name {
            found: usize::try_from(length).unwrap_or(usize::MAX),
            limit: limits.name_bytes,
        });
    }
    if length == 0 {
        return Err(Error::Field {
            structure: "RAR 5 redirection record",
            field: "target's length",
            found: 0,
            expected: "at least 1 byte",
        });
    }
    let target = record.bytes(length)?.to_vec();
    Ok(match kind {
        UNIX_LINK | WINDOWS_LINK => Some(Kind::SymbolicLink {
            target,
            directory: flags & LINK_TO_DIRECTORY != 0,
        }),
        JUNCTION => Some(Kind::Junction { target }),
        HARD_LINK => Some(Kind::HardLink { target }),
        COPY => Some(Kind::Copy { target }),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::{
        BLAKE2SP, COPY, CRC32, DIRECTORY, ENCRYPTION, END, FILE, Fields, HARD_LINK, JUNCTION,
        LINK_TO_DIRECTORY, MAIN, MARKER, NOT_LAST_VOLUME, RECORD_ENCRYPTION, RECORD_HASH,
        RECORD_REDIRECTION, RECORD_TIME, RECORD_VERSION, SERVICE, SIGNATURE, SKIP_IF_UNKNOWN,
        SOLID_ARCHIVE, SPLIT_AFTER, SPLIT_BEFORE, TIME_CREATED, TIME_MODIFIED, TIME_NANOSECONDS,
        TIME_UNIX, UNIX_LINK, UNIX_TIME, UNKNOWN_SIZE, VOLUME, VOLUME_NUMBER, WINDOWS_LINK,
        scan_volume,
    };
    use crate::limits::Limits;
    use crate::rar::archive::VolumeScan;
    use crate::rar::entry::{Kind, Method, Segment, System};
    use crate::rar::time::Time;
    use crate::rar::{Error, Format, Unsupported};

    /// `value` as a RAR 5 number: seven bits a byte, the lowest first.
    fn number(value: u64) -> Vec<u8> {
        let mut value = value;
        let mut bytes = Vec::new();
        loop {
            let low = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                bytes.push(low);
                return bytes;
            }
            bytes.push(low | 0x80);
        }
    }

    /// A block's header after its CRC and size, `body`, with them before it.
    fn wrapped(body: &[u8]) -> Vec<u8> {
        let mut sized = number(body.len() as u64);
        sized.extend(body);
        let mut block = atomos_checksum::IEEE
            .checksum(&sized)
            .to_le_bytes()
            .to_vec();
        block.extend(sized);
        block
    }

    /// A block of `kind` with `flags` -- the extra area's and the data's
    /// added where it has them -- its `fields`, its `extra` area and its
    /// `data` after it.
    fn block(kind: u64, flags: u64, fields: &[u8], extra: &[u8], data: Option<&[u8]>) -> Vec<u8> {
        let mut flags = flags;
        if !extra.is_empty() {
            flags |= 0x0001;
        }
        if data.is_some() {
            flags |= 0x0002;
        }
        let mut body = number(kind);
        body.extend(number(flags));
        if !extra.is_empty() {
            body.extend(number(extra.len() as u64));
        }
        if let Some(data) = data {
            body.extend(number(data.len() as u64));
        }
        body.extend(fields);
        body.extend(extra);
        let mut whole = wrapped(&body);
        whole.extend(data.unwrap_or_default());
        whole
    }

    /// A file header's fields: its `flags` and `size`, the attributes
    /// 0x81a4, the four-byte `words` its flags ask for -- a time, a CRC --
    /// its `compression`, `system` and `name`.
    fn file_fields(
        flags: u64,
        size: u64,
        words: &[u32],
        compression: u64,
        system: u64,
        name: &[u8],
    ) -> Vec<u8> {
        let mut fields = number(flags);
        fields.extend(number(size));
        fields.extend(number(0x81a4));
        for word in words {
            fields.extend(word.to_le_bytes());
        }
        fields.extend(number(compression));
        fields.extend(number(system));
        fields.extend(number(name.len() as u64));
        fields.extend(name);
        fields
    }

    /// A stored UNIX file of `name` with the extra records `extra` and
    /// its `data`.
    fn file(name: &[u8], extra: &[u8], data: &[u8]) -> Vec<u8> {
        let fields = file_fields(0, data.len() as u64, &[], 0, 1, name);
        block(FILE, 0, &fields, extra, Some(data))
    }

    /// An extra record of `kind`, its `body` after it, its size first.
    fn record(kind: u64, body: &[u8]) -> Vec<u8> {
        let mut inner = number(kind);
        inner.extend(body);
        let mut whole = number(inner.len() as u64);
        whole.extend(inner);
        whole
    }

    /// A main header of the archive flags `flags`.
    fn main_header(flags: u64) -> Vec<u8> {
        block(MAIN, 0, &number(flags), &[], None)
    }

    /// The signature, then `blocks`.
    fn archive(blocks: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = SIGNATURE.to_vec();
        for block in blocks {
            bytes.extend(block);
        }
        bytes
    }

    /// The volume `bytes` read under `limits`.
    fn scanned_with(bytes: Vec<u8>, limits: &Limits) -> Result<VolumeScan, Error> {
        scan_volume(&mut Cursor::new(bytes), 0, 0, limits, 0)
    }

    /// The end of archive of the last volume.
    fn end_header() -> Vec<u8> {
        block(END, 0, &[], &[], None)
    }

    /// The volume of `blocks`, a main header before them and an end of
    /// archive after them, read.
    fn scanned(blocks: &[Vec<u8>]) -> Result<VolumeScan, Error> {
        let mut all = vec![main_header(0)];
        all.extend_from_slice(blocks);
        all.push(end_header());
        scanned_with(archive(&all), &Limits::default())
    }

    /// Why the volume of `blocks`, a main header before them and an end of
    /// archive after them, is refused.
    fn refusal(blocks: &[Vec<u8>]) -> Error {
        scanned(blocks).expect_err("a volume that is refused")
    }

    /// Why a file of `extra` records is refused.
    fn refused_records(extra: &[u8]) -> Error {
        refusal(&[file(b"a", extra, b"")])
    }

    #[test]
    fn numbers_are_read_seven_bits_a_byte_within_64_bits() {
        let mut fields = Fields::new(&[0x00, 0x7f, 0x80, 0x01, 0xff, 0xff, 0x03], "test");
        for expected in [0, 0x7f, 0x80, 0xffff] {
            let found = fields
                .number()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(found, expected);
        }
        assert!(matches!(fields.number(), Err(Error::Short("test"))));
        // Bytes with the eighth bit set and nothing in them are a way to
        // write 0 with room for more.
        assert!(matches!(
            Fields::new(&[0x80, 0x80, 0x00], "test").number(),
            Ok(0)
        ));
        let mut largest = vec![0xff; 9];
        largest.push(0x01);
        assert!(matches!(
            Fields::new(&largest, "test").number(),
            Ok(u64::MAX)
        ));
        let mut larger = vec![0xff; 9];
        larger.push(0x02);
        assert!(matches!(
            Fields::new(&larger, "test").number(),
            Err(Error::Malformed {
                fault: "holds a number larger than 64 bits",
                ..
            })
        ));
        assert!(matches!(
            Fields::new(&[0x80; 11], "test").number(),
            Err(Error::Malformed {
                fault: "holds a number longer than ten bytes",
                ..
            })
        ));
        assert!(matches!(
            Fields::new(&[0x80; 9], "test").number(),
            Err(Error::Short("test"))
        ));
        // A block's size of more than ten bytes is malformed, not short.
        let mut long = SIGNATURE.to_vec();
        long.extend([0; 4]);
        long.extend([0x80; 12]);
        assert!(matches!(
            scanned_with(long, &Limits::default()),
            Err(Error::Malformed {
                structure: "RAR 5 block header",
                fault: "holds a number longer than ten bytes",
            })
        ));
    }

    #[test]
    fn no_field_is_read_past_its_structure() {
        let mut fields = Fields::new(&[1, 2, 3, 4, 5, 6, 7, 8, 9], "test");
        assert!(matches!(fields.bytes(u64::MAX), Err(Error::Short("test"))));
        assert!(matches!(fields.u64(), Ok(0x0807_0605_0403_0201)));
        assert!(matches!(fields.u32(), Err(Error::Short("test"))));
        assert!(matches!(fields.bytes(2), Err(Error::Short("test"))));
        assert!(matches!(fields.bytes(1), Ok([9])));
        assert!(fields.is_empty());
    }

    #[test]
    fn a_volume_lists_its_files_with_what_their_headers_and_records_say() {
        let mut digest = vec![0];
        digest.extend([0x11; 32]);
        let mut extra = record(RECORD_HASH, &digest);
        let mut times = number(TIME_UNIX | TIME_MODIFIED | TIME_CREATED | TIME_NANOSECONDS);
        for word in [5u32, 1_700_000_000, 7, 123] {
            times.extend(word.to_le_bytes());
        }
        extra.extend(record(RECORD_TIME, &times));
        extra.extend(record(RECORD_VERSION, &[0, 3]));
        // An owner record, passed over.
        extra.extend(record(6, &[0]));
        // Method 3, version 0, solid, the dictionary of code 2.
        let compression = (3 << 7) | 0x40 | (2 << 10);
        let fields = file_fields(
            UNIX_TIME | CRC32,
            11,
            &[1_000_000_000, 0xdead_beef],
            compression,
            1,
            b"dir/a.txt",
        );
        let first = block(FILE, 0, &fields, &extra, Some(b"hello"));
        let directory = block(
            FILE,
            0,
            &file_fields(DIRECTORY, 0, &[], 5 << 10, 0, b"dir"),
            &[],
            Some(b""),
        );
        let service = block(
            SERVICE,
            0,
            &file_fields(UNKNOWN_SIZE, 0, &[], 0, 9, b"CMT"),
            &[],
            Some(b"comment"),
        );
        let skipped = block(0x7e, SKIP_IF_UNKNOWN, &[1, 2, 3], &[], Some(b"xyz"));
        let end = block(END, 0, &number(NOT_LAST_VOLUME), &[], None);
        let main = main_header(VOLUME | SOLID_ARCHIVE);
        let data_start = (SIGNATURE.len() + main.len() + first.len() - 5) as u64;
        let bytes = archive(&[main, first, directory, service, skipped, end]);
        let scan = scanned_with(bytes, &Limits::default())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(scan.is_volume && scan.solid);
        assert_eq!(
            (scan.volume_number, scan.more_volumes),
            (Some(0), Some(true))
        );
        assert_eq!(scan.parts.len(), 2);
        let part = &scan.parts[0];
        let entry = &part.entry;
        assert_eq!(entry.name, "dir/a.txt;3");
        assert_eq!(entry.raw_name, b"dir/a.txt");
        assert_eq!(
            (entry.kind.clone(), entry.size, entry.compressed),
            (Kind::File, 11, 5)
        );
        // The header's time stands over the record's, as libarchive sets
        // it after the records.
        assert_eq!(entry.modified, Time::from_unix(1_000_000_000, 0));
        assert_eq!(entry.created, Time::from_unix(1_700_000_000, 123));
        assert_eq!(entry.accessed, None);
        assert_eq!((entry.attributes, entry.system), (0x81a4, System::Unix));
        assert_eq!((entry.method, entry.dictionary), (Method::Normal, 0x8_0000));
        assert_eq!(
            (entry.crc32, entry.blake2sp.map(|digest| digest.0)),
            (Some(0xdead_beef), Some([0x11; 32]))
        );
        assert!(entry.solid && !entry.encrypted);
        assert_eq!((entry.unpack_version, entry.version), (50, Some(3)));
        assert_eq!(
            (part.stored.format, part.stored.method, part.stored.window),
            (Format::Rar5, 3, 0x8_0000)
        );
        assert_eq!(
            part.stored.segments,
            [Segment {
                volume: 0,
                offset: data_start,
                length: 5,
            }]
        );
        assert!(!part.split_before && !part.split_after);
        let directory = &scan.parts[1].entry;
        assert_eq!(
            (directory.kind.clone(), directory.dictionary),
            (Kind::Directory, 0)
        );
        assert_eq!(directory.system, System::Windows);
    }

    #[test]
    fn checksums_the_password_keys_are_not_handed_on() {
        let mut hashed = number(BLAKE2SP);
        hashed.extend([7; 32]);
        let entry = |encryption: Option<&[u8]>| {
            let mut extra = record(RECORD_HASH, &hashed);
            if let Some(body) = encryption {
                extra.extend(record(RECORD_ENCRYPTION, body));
            }
            let fields = file_fields(CRC32, 0, &[0x1234_5678], 0, 1, b"a");
            let scan = scanned(&[block(FILE, 0, &fields, &extra, Some(b""))])
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let entry = scan.parts[0].entry.clone();
            (
                entry.encrypted,
                entry.crc32,
                entry.blake2sp.map(|digest| digest.0),
            )
        };
        assert_eq!(entry(None), (false, Some(0x1234_5678), Some([7; 32])));
        // Version 0, flags 0: plain checksums of the data.
        assert_eq!(
            entry(Some(&[0, 0])),
            (true, Some(0x1234_5678), Some([7; 32]))
        );
        // Flags 2: keyed; and a record too short to say is taken as keyed.
        assert_eq!(entry(Some(&[0, 2])), (true, None, None));
        assert_eq!(entry(Some(&[0])), (true, None, None));
    }

    #[test]
    fn links_filetimes_and_names_in_no_encoding_are_read_from_their_records() {
        let filetime = (1_000_000_000 + 11_644_473_600) * 10_000_000 + 1234;
        let mut times = number(TIME_MODIFIED);
        times.extend(u64::to_le_bytes(filetime));
        let named = file(b"caf\x82", &record(RECORD_TIME, &times), b"");
        let link = |kind: u64, flags: u64| {
            let mut body = number(kind);
            body.extend(number(flags));
            body.extend(number(3));
            body.extend(b"dir");
            file(b"link", &record(RECORD_REDIRECTION, &body), b"")
        };
        let encrypted = file(b"secret", &record(RECORD_ENCRYPTION, &[0, 0]), b"");
        let split = block(
            FILE,
            SPLIT_BEFORE | SPLIT_AFTER,
            &file_fields(0, 0, &[], 0, 1, b"part"),
            &[],
            Some(b""),
        );
        let scan = scanned(&[
            named,
            link(UNIX_LINK, LINK_TO_DIRECTORY),
            link(WINDOWS_LINK, 0),
            link(JUNCTION, 0),
            link(HARD_LINK, 0),
            link(COPY, 0),
            link(9, 0),
            encrypted,
            split,
        ])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let kinds: Vec<Kind> = scan
            .parts
            .iter()
            .map(|part| part.entry.kind.clone())
            .collect();
        let target = b"dir".to_vec();
        assert_eq!(
            kinds[1..7],
            [
                Kind::SymbolicLink {
                    target: target.clone(),
                    directory: true,
                },
                Kind::SymbolicLink {
                    target: target.clone(),
                    directory: false,
                },
                Kind::Junction {
                    target: target.clone(),
                },
                Kind::HardLink {
                    target: target.clone(),
                },
                Kind::Copy { target },
                Kind::File,
            ]
        );
        let named = &scan.parts[0].entry;
        assert_eq!(named.name, "caf\u{e9}");
        assert_eq!(named.modified, Time::from_filetime(filetime));
        assert!(scan.parts[7].entry.encrypted);
        assert!(scan.parts[8].split_before && scan.parts[8].split_after);
        assert_eq!(scan.more_volumes, Some(false));
    }

    #[test]
    fn the_end_of_archive_ends_the_volume_and_bytes_after_it_are_not_read() {
        let trailing = vec![0xff; 5];
        let scan = scanned(&[end_header(), trailing])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(scan.more_volumes, Some(false));
        let numbered = block(
            MAIN,
            0,
            &[number(VOLUME | VOLUME_NUMBER), number(4)].concat(),
            &[],
            None,
        );
        let scan = scanned_with(archive(&[numbered, end_header()]), &Limits::default())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(scan.volume_number, Some(4));
    }

    #[test]
    fn a_volume_that_could_end_its_listing_silently_is_refused() {
        // libarchive ends its listing at each of these; the entries after
        // them would be lost without a word.
        let unended = archive(&[main_header(0), file(b"a", &[], b"")]);
        assert!(matches!(
            scanned_with(unended, &Limits::default()),
            Err(Error::Malformed {
                fault: "ends without its end of archive header",
                ..
            })
        ));
        let marker = block(MARKER, 0, &[], &[], None);
        assert!(matches!(
            refusal(&[marker, file(b"after", &[], b"")]),
            Error::Malformed {
                fault: "has a marker block where a header was expected",
                ..
            }
        ));
        for kind in [MAIN, 0x7e] {
            let mut past = block(kind, SKIP_IF_UNKNOWN, &number(0), &[], Some(b"0123456789"));
            past.truncate(past.len() - 2);
            assert!(matches!(
                scanned_with(archive(&[main_header(0), past]), &Limits::default()),
                Err(Error::Short("RAR 5 block's data"))
            ));
        }
    }

    #[test]
    fn a_block_header_beyond_the_format_s_or_the_limits_bounds_is_refused() {
        let mut huge = SIGNATURE.to_vec();
        huge.extend([0; 4]);
        huge.extend(number(2 << 20));
        assert!(matches!(
            scanned_with(huge, &Limits::default()),
            Err(Error::Field {
                field: "size",
                found: 0x20_0000,
                ..
            })
        ));
        let limits = Limits {
            metadata_bytes: 3,
            ..Limits::default()
        };
        assert!(matches!(
            scanned_with(archive(&[main_header(0)]), &limits),
            Err(Error::Metadata { found: 4, limit: 3 })
        ));
        for size in [0, 1] {
            let mut small = SIGNATURE.to_vec();
            small.extend([0, 0, 0, 0, size, 0x01]);
            assert!(matches!(
                scanned_with(small, &Limits::default()),
                Err(Error::Field {
                    field: "size",
                    found,
                    ..
                }) if found == u64::from(size)
            ));
        }
    }

    #[test]
    fn a_block_header_cut_short_or_damaged_is_refused() {
        let main = main_header(0);
        let mut cut = archive(std::slice::from_ref(&main));
        cut.truncate(cut.len() - 1);
        assert!(matches!(
            scanned_with(cut, &Limits::default()),
            Err(Error::Short("RAR 5 block header"))
        ));
        let mut lead = SIGNATURE.to_vec();
        lead.extend([0, 0]);
        assert!(matches!(
            scanned_with(lead, &Limits::default()),
            Err(Error::Short("RAR 5 block header"))
        ));
        let mut damaged = main;
        damaged[0] ^= 1;
        assert!(matches!(
            scanned_with(archive(&[damaged]), &Limits::default()),
            Err(Error::HeaderChecksum {
                header: "RAR 5 block header",
                ..
            })
        ));
        // A main header with an extra area of nine bytes, and one byte left.
        let body = [number(MAIN), number(0x0001), number(9), number(0)].concat();
        assert!(matches!(
            scanned_with(archive(&[wrapped(&body)]), &Limits::default()),
            Err(Error::Field {
                field: "extra area's size",
                found: 9,
                ..
            })
        ));
    }

    #[test]
    fn a_volume_out_of_its_order_or_its_bounds_is_refused() {
        let numbered = block(
            MAIN,
            0,
            &[number(VOLUME_NUMBER), number(1 << 32)].concat(),
            &[],
            None,
        );
        assert!(matches!(
            scanned_with(archive(&[numbered]), &Limits::default()),
            Err(Error::Field {
                field: "volume number",
                found: 0x1_0000_0000,
                ..
            })
        ));
        assert!(matches!(
            scanned_with(archive(&[file(b"a", &[], b"")]), &Limits::default()),
            Err(Error::Malformed {
                fault: "has a file header before its main header",
                ..
            })
        ));
        let mut past = file(b"a", &[], b"0123456789");
        past.truncate(past.len() - 1);
        assert!(matches!(
            scanned_with(archive(&[main_header(0), past]), &Limits::default()),
            Err(Error::Short("RAR 5 block's data"))
        ));
        let limits = Limits {
            entries: 1,
            ..Limits::default()
        };
        let two = archive(&[main_header(0), file(b"a", &[], b""), file(b"b", &[], b"")]);
        assert!(matches!(
            scanned_with(two, &limits),
            Err(Error::Entries { limit: 1 })
        ));
        let one = archive(&[main_header(0), file(b"a", &[], b"")]);
        assert!(matches!(
            scan_volume(&mut Cursor::new(one), 0, 1, &limits, 1),
            Err(Error::Entries { limit: 1 })
        ));
        assert!(matches!(
            refusal(&[block(ENCRYPTION, 0, &[0], &[], None)]),
            Error::EncryptedHeaders
        ));
        assert!(matches!(
            refusal(&[block(0x7e, 0, &[], &[], None)]),
            Error::Field {
                field: "type",
                found: 0x7e,
                ..
            }
        ));
    }

    #[test]
    fn a_file_header_the_format_does_not_allow_is_refused() {
        let unknown = block(
            FILE,
            0,
            &file_fields(UNKNOWN_SIZE, 0, &[], 0, 1, b"a"),
            &[],
            Some(b""),
        );
        assert!(matches!(
            refusal(&[unknown]),
            Error::Unsupported(Unsupported::UnknownSize)
        ));
        for (size, data) in [(1, &b""[..]), (0, &b"x"[..])] {
            let full = block(
                FILE,
                0,
                &file_fields(DIRECTORY, size, &[], 0, 1, b"d"),
                &[],
                Some(data),
            );
            assert!(matches!(
                refusal(&[full]),
                Error::Malformed {
                    fault: "gives a directory data",
                    ..
                }
            ));
        }
        let dataless = block(FILE, 0, &file_fields(0, 0, &[], 0, 1, b"f"), &[], None);
        assert!(matches!(
            refusal(&[dataless]),
            Error::Malformed {
                fault: "gives a file no data area",
                ..
            }
        ));
        let large = block(
            FILE,
            0,
            &file_fields(0, 0, &[], 16 << 10, 1, b"f"),
            &[],
            Some(b""),
        );
        assert!(matches!(
            refusal(&[large]),
            Error::Field {
                field: "dictionary size code",
                found: 16,
                ..
            }
        ));
        let foreign = block(FILE, 0, &file_fields(0, 0, &[], 0, 2, b"f"), &[], Some(b""));
        assert!(matches!(
            refusal(&[foreign]),
            Error::Unsupported(Unsupported::Rar5System(2))
        ));
        let unnamed = block(FILE, 0, &file_fields(0, 0, &[], 0, 1, b""), &[], Some(b""));
        assert!(matches!(
            refusal(&[unnamed]),
            Error::Field {
                field: "name's length",
                found: 0,
                ..
            }
        ));
        // A CRC flagged and not there: the fields after it are read as it,
        // and the header ends before its name.
        let cut = block(
            FILE,
            0,
            &file_fields(CRC32, 0, &[], 0, 1, b"f"),
            &[],
            Some(b""),
        );
        assert!(matches!(refusal(&[cut]), Error::Short("RAR 5 file header")));
        let wide = [
            number(0),
            number(0),
            number(1 << 32),
            number(0),
            number(1),
            number(1),
            b"a".to_vec(),
        ]
        .concat();
        assert!(matches!(
            refusal(&[block(FILE, 0, &wide, &[], Some(b""))]),
            Error::Field {
                field: "attributes",
                found: 0x1_0000_0000,
                ..
            }
        ));
    }

    #[test]
    fn a_name_takes_one_version_however_many_records_give_one() {
        let versions = [
            record(RECORD_VERSION, &[0, 1]),
            record(RECORD_VERSION, &[0, 2]),
        ]
        .concat();
        let scan = scanned(&[file(b"a", &versions, b"")])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(scan.parts[0].entry.name, "a;2");
        assert_eq!(scan.parts[0].entry.version, Some(2));
    }

    #[test]
    fn a_version_one_dictionary_is_listed_up_to_a_tebibyte() {
        let fields = file_fields(0, 0, &[], 1 | (31 << 10), 1, b"rar7");
        let scan = scanned(&[block(FILE, 0, &fields, &[], Some(b""))])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let entry = &scan.parts[0].entry;
        assert_eq!((entry.dictionary, entry.unpack_version), (1 << 40, 51));
        assert_eq!(scan.parts[0].stored.version, 1);
    }

    #[test]
    fn names_and_link_targets_are_held_to_the_limit_on_names() {
        let limits = Limits {
            name_bytes: 3,
            ..Limits::default()
        };
        let long = archive(&[main_header(0), file(b"abcd", &[], b"")]);
        assert!(matches!(
            scanned_with(long, &limits),
            Err(Error::Name { found: 4, limit: 3 })
        ));
        let target = |length: u64, bytes: &[u8]| {
            let mut body = number(UNIX_LINK);
            body.extend(number(0));
            body.extend(number(length));
            body.extend(bytes);
            archive(&[
                main_header(0),
                file(b"abc", &record(RECORD_REDIRECTION, &body), b""),
            ])
        };
        assert!(matches!(
            scanned_with(target(4, b"wxyz"), &limits),
            Err(Error::Name { found: 4, limit: 3 })
        ));
        assert!(matches!(
            scanned_with(target(0, b""), &limits),
            Err(Error::Field {
                field: "target's length",
                found: 0,
                ..
            })
        ));
        assert!(matches!(
            scanned_with(target(3, b"xy"), &limits),
            Err(Error::Short("RAR 5 redirection record"))
        ));
    }

    #[test]
    fn a_record_shorter_than_its_fields_is_refused_as_libarchive_3_8_12_refuses_it() {
        // test_read_format_rar5_extra_record_toosmall.rar's damaged entry:
        // a hash record of one byte, the hash's type, before a time record.
        let swallowing = [0x02, 0x02, 0x00, 0x06, 0x03, 0x03, 0xd2, 0x02, 0x96, 0x49];
        assert!(matches!(
            refused_records(&swallowing),
            Error::Short("RAR 5 hash record")
        ));
        // ..._toosmall_htime.rar's: a time record of its flags alone.
        let flags_alone = [0x02, 0x03, 0x03, 0x11, 0x22, 0x33, 0x44];
        assert!(matches!(
            refused_records(&flags_alone),
            Error::Short("RAR 5 time record")
        ));
        let mut seconds_alone = number(TIME_UNIX | TIME_MODIFIED | TIME_NANOSECONDS);
        seconds_alone.extend(5u32.to_le_bytes());
        assert!(matches!(
            refused_records(&record(RECORD_TIME, &seconds_alone)),
            Error::Short("RAR 5 time record")
        ));
        assert!(matches!(
            refused_records(&record(RECORD_HASH, &[1])),
            Error::Unsupported(Unsupported::Hash(1))
        ));
        assert!(matches!(
            refused_records(&record(RECORD_VERSION, &[0])),
            Error::Short("RAR 5 version record")
        ));
        assert!(matches!(
            refused_records(&[0x05, 0x02, 0x00]),
            Error::Short("RAR 5 extra area")
        ));
        assert!(matches!(
            refused_records(&[0x00]),
            Error::Short("RAR 5 extra record")
        ));
    }
}
