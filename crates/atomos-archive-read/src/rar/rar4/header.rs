// SPDX-License-Identifier: Apache-2.0
//
// The notice of the upstream code this file follows, as its source
// carries it:
//
// Copyright (c) 2003-2007 Tim Kientzle
// Copyright (c) 2011 Andres Mejia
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

//! Follows `rar-reader`: `src/rar4/header.rs`; `libarchive`:
//! `libarchive/archive_read_support_format_rar.c`; each header read whole and
//! held to its CRC and the crate's bounds.
//!
//! RAR 1.5 to 4.x block headers: the marker, the main header, file
//! headers and the blocks passed over -- comments, authenticity, recovery,
//! the end -- each held to its CRC.

use std::io::{Read, Seek, SeekFrom};

use jiff::SignedDuration;

use crate::code_page::cp437;
use crate::limits::Limits;
use crate::rar::archive::{Part, VolumeScan};
use crate::rar::entry::{Entry, Kind, Method, Segment, Stored, System};
use crate::rar::signature::filled;
use crate::rar::time::Time;
use crate::rar::{Error, Format, Unsupported};

/// The RAR 1.5 to 4.x signature, which the format calls its marker block.
pub(crate) const SIGNATURE: &[u8; 7] = b"Rar!\x1a\x07\x00";

/// The marker block's type.
const MARKER: u8 = 0x72;
/// The main header's.
pub(crate) const MAIN: u8 = 0x73;
/// A file header's.
const FILE: u8 = 0x74;
/// An old comment's.
const COMMENT: u8 = 0x75;
/// An old authenticity record's.
const AUTHENTICITY: u8 = 0x76;
/// An old subblock's.
const SUBBLOCK: u8 = 0x77;
/// An old recovery record's.
const RECOVERY: u8 = 0x78;
/// An old signature's.
const SIGNED: u8 = 0x79;
/// A service header's, laid out as a file header's: a comment, NTFS
/// streams, a recovery record.
const SERVICE: u8 = 0x7a;
/// The end of the archive's.
const END: u8 = 0x7b;

/// The main header's size: its CRC, type, flags and size, and six bytes
/// reserved.
pub(crate) const MAIN_SIZE: usize = 13;
/// A block's head: its CRC, type, flags and size.
const HEAD: usize = 7;

/// The main header's flag of a volume of a set.
const VOLUME: u16 = 0x0001;
/// Its flag of a solid archive.
const SOLID_ARCHIVE: u16 = 0x0008;
/// Its flag of encrypted headers.
const ENCRYPTED_HEADERS: u16 = 0x0080;
/// Its flag of an encryption version after it.
const ENCRYPTION_VERSION: u16 = 0x0200;

/// A block's flag of four bytes of data after its header.
const ADDED_DATA: u16 = 0x8000;

/// A file header's flag of a part continued from the volume before.
const SPLIT_BEFORE: u16 = 0x0001;
/// Its flag of a part continued in the volume after.
const SPLIT_AFTER: u16 = 0x0002;
/// Its flag of encrypted data.
const ENCRYPTED: u16 = 0x0004;
/// Its flag of data that continues the stream of the entry before.
const SOLID: u16 = 0x0010;
/// Its flag of sizes in 64 bits.
const LARGE: u16 = 0x0100;
/// Its flag of a name in Unicode.
const UNICODE: u16 = 0x0200;
/// Its flag of an encryption salt.
const SALT: u16 = 0x0400;
/// Its flag of extended times.
const EXTENDED_TIME: u16 = 0x1000;

/// The bits of a file header's flags that give its dictionary, all of
/// them set for a directory.
const DICTIONARY: u16 = 0x00e0;

/// The fields every file header has after its block's head.
const FILE_FIELDS: usize = 25;

/// MS-DOS's directory attribute.
const DOS_DIRECTORY: u32 = 0x10;
/// A UNIX mode's type bits.
const MODE_TYPE: u32 = 0o170_000;
/// A directory's type.
const MODE_DIRECTORY: u32 = 0o040_000;
/// A symbolic link's type.
const MODE_LINK: u32 = 0o120_000;

/// The little-endian number of two bytes at the start of `bytes`.
fn le16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

/// The little-endian number of four bytes at the start of `bytes`.
fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// A RAR 4 header's CRC: the low half of the CRC-32 of its bytes after the
/// CRC.
pub(crate) fn checksum(bytes: &[u8]) -> u16 {
    let [low, high, _, _] = atomos_checksum::IEEE.checksum(bytes).to_le_bytes();
    u16::from_le_bytes([low, high])
}

/// `bytes`, a header named `header`, held to the CRC its first two bytes
/// store.
fn checked(bytes: &[u8], header: &'static str) -> Result<(), Error> {
    let (stored, computed) = (le16(bytes), checksum(&bytes[2..]));
    if stored == computed {
        Ok(())
    } else {
        Err(Error::HeaderChecksum {
            header,
            stored: u32::from(stored),
            computed: u32::from(computed),
        })
    }
}

/// Every block of one RAR 4 volume, which begins with its signature at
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
    let mut position = start;
    let mut count = before;
    // A volume may end at a block's boundary without an end block, or with
    // fewer bytes than a block's head left, which hold no block and are
    // passed over. Each block moves the position on by its size, at least
    // a head.
    while end.saturating_sub(position) >= HEAD as u64 {
        source.seek(SeekFrom::Start(position))?;
        let mut head = [0u8; HEAD];
        filled(source, &mut head)?;
        let kind = head[2];
        let flags = le16(&head[3..]);
        let size = le16(&head[5..]);
        match kind {
            MARKER => {
                if &head != SIGNATURE {
                    return Err(Error::Malformed {
                        structure: "RAR 4 marker block",
                        fault: "is not the signature",
                    });
                }
                position += HEAD as u64;
            }
            MAIN => {
                let least = if flags & ENCRYPTION_VERSION == 0 {
                    MAIN_SIZE
                } else {
                    MAIN_SIZE + 1
                };
                held_to_metadata(usize::from(size), limits)?;
                if usize::from(size) < least {
                    return Err(Error::Field {
                        structure: "RAR 4 main header",
                        field: "size",
                        found: u64::from(size),
                        expected: "at least 13 bytes, 14 with an encryption version",
                    });
                }
                let mut body = vec![0u8; usize::from(size)];
                source.seek(SeekFrom::Start(position))?;
                if filled(source, &mut body)? < body.len() {
                    return Err(Error::Short("main header"));
                }
                if flags & ENCRYPTED_HEADERS != 0 {
                    return Err(Error::EncryptedHeaders);
                }
                checked(&body, "RAR 4 main header")?;
                scan.is_volume = flags & VOLUME != 0;
                scan.solid = flags & SOLID_ARCHIVE != 0;
                position += u64::from(size);
            }
            FILE | SERVICE => {
                let (header_size, mut part) =
                    file_header(source, position, end, head, volume, limits)?;
                // The header was read whole: its data begins in the volume.
                let data_start = position + header_size;
                let in_volume = end - data_start;
                let cut = part.entry.compressed > in_volume;
                // A volume that ends inside an entry's data ends there: the
                // entry is listed with the bytes the volume holds -- so its
                // ratio is of those, not of the size its header claims --
                // and its data refused as short when it is extracted
                // (`test_read_format_rar_invalid1.rar`). A service block's
                // data cut so would end the listing unseen: it is refused, as
                // in RAR 5.
                if cut {
                    if kind == SERVICE {
                        return Err(Error::Short("service block's data"));
                    }
                    part.entry.compressed = in_volume;
                    for segment in &mut part.stored.segments {
                        segment.length = in_volume;
                    }
                }
                let after = data_start + part.entry.compressed;
                if kind == FILE {
                    count += 1;
                    if count > limits.entries {
                        return Err(Error::Entries {
                            limit: limits.entries,
                        });
                    }
                    scan.parts.push(part);
                }
                if cut {
                    break;
                }
                position = after;
            }
            COMMENT | AUTHENTICITY | SUBBLOCK | RECOVERY | SIGNED => {
                position = passed(source, position, end, head)?;
            }
            END => {
                passed(source, position, end, head)?;
                end_of_archive(source, position, head, &mut scan)?;
                break;
            }
            other => {
                return Err(Error::Field {
                    structure: "RAR 4 block",
                    field: "type",
                    found: u64::from(other),
                    expected: "0x72 to 0x7b",
                });
            }
        }
    }
    Ok(scan)
}

/// A block passed over, its head `head` at `position`, held to its CRC,
/// computed over the whole block, its added data included; the position
/// after it.
fn passed<R: Read + Seek>(
    source: &mut R,
    position: u64,
    end: u64,
    head: [u8; HEAD],
) -> Result<u64, Error> {
    let flags = le16(&head[3..]);
    let size = le16(&head[5..]);
    let least = if flags & ADDED_DATA == 0 {
        HEAD
    } else {
        HEAD + 4
    };
    if usize::from(size) < least {
        return Err(Error::Field {
            structure: "RAR 4 block",
            field: "size",
            found: u64::from(size),
            expected: "at least 7 bytes, 11 with added data",
        });
    }
    let mut length = u64::from(size);
    if flags & ADDED_DATA != 0 {
        let mut added = [0u8; 4];
        if filled(source, &mut added)? < added.len() {
            return Err(Error::Short("block"));
        }
        length += u64::from(le32(&added));
    }
    if position + length > end {
        return Err(Error::Short("block"));
    }
    source.seek(SeekFrom::Start(position + 2))?;
    let mut crc = CrcWriter(!0);
    let copied = std::io::copy(&mut (&mut *source).take(length - 2), &mut crc)?;
    if copied < length - 2 {
        return Err(Error::Short("block"));
    }
    let computed = !crc.0 & 0xffff;
    if computed != u32::from(le16(&head)) {
        return Err(Error::HeaderChecksum {
            header: "RAR 4 block",
            stored: u32::from(le16(&head)),
            computed,
        });
    }
    Ok(position + length)
}

/// The end block's flag of another volume after this one.
const NEXT_VOLUME: u16 = 0x0001;
/// Its flag of a CRC of the volume's data after its head.
const DATA_CRC: u16 = 0x0002;
/// Its flag of the volume's number after that.
const VOLUME_NUMBER: u16 = 0x0008;

/// What the end block at `position`, its head `head`, says of the set: of
/// a volume, whether another follows, and its number where it has one --
/// held to the set's order by the reader of the volumes.
fn end_of_archive<R: Read + Seek>(
    source: &mut R,
    position: u64,
    head: [u8; HEAD],
    scan: &mut VolumeScan,
) -> Result<(), Error> {
    let flags = le16(&head[3..]);
    if !scan.is_volume {
        return Ok(());
    }
    scan.more_volumes = Some(flags & NEXT_VOLUME != 0);
    if flags & VOLUME_NUMBER != 0 {
        let at = if flags & DATA_CRC == 0 { 7 } else { 11 };
        let mut number = [0u8; 2];
        source.seek(SeekFrom::Start(position + at))?;
        if usize::from(le16(&head[5..])) < usize::try_from(at).unwrap_or(usize::MAX) + 2
            || filled(source, &mut number)? < number.len()
        {
            return Err(Error::Short("end of archive block"));
        }
        scan.volume_number = Some(u32::from(le16(&number)));
    }
    Ok(())
}

/// A writer that carries a CRC-32's register over what it is handed.
struct CrcWriter(u32);

impl std::io::Write for CrcWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = atomos_checksum::IEEE.update(self.0, bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A file header, or a service header laid out as one, at `position`, its
/// head `head`: its size, and the part of an entry it describes. A
/// symbolic link's target is read from its data.
fn file_header<R: Read + Seek>(
    source: &mut R,
    position: u64,
    end: u64,
    head: [u8; HEAD],
    volume: u32,
    limits: &Limits,
) -> Result<(u64, Part), Error> {
    let flags = le16(&head[3..]);
    let header = whole_header(source, position, head, limits)?;
    let header_size = header.len();
    let fields = &header[HEAD..HEAD + FILE_FIELDS];
    let mut rest = &header[HEAD + FILE_FIELDS..];
    let host = fields[8];
    let crc32 = le32(&fields[9..]);
    let dos_time = le32(&fields[13..]);
    let unpack_version = fields[17];
    let method = fields[18];
    let name_size = usize::from(le16(&fields[19..]));
    let attributes = le32(&fields[21..]);

    let (compressed, size) = sizes(fields, flags, &mut rest)?;
    let data_start = position + header_size as u64;
    let segment = Segment {
        volume,
        offset: data_start,
        length: compressed,
    };
    let stored = Stored {
        format: Format::Rar4,
        segments: vec![segment],
        method,
        window: 0,
        version: 0,
    };
    if head[2] == SERVICE {
        // A service header's data is metadata alone here: it is passed
        // over by its stored size.
        return Ok((
            header_size as u64,
            Part {
                entry: Entry {
                    compressed,
                    ..blank()
                },
                stored,
                split_before: false,
                split_after: false,
            },
        ));
    }

    let (raw_name, times) = name_and_times(rest, flags, name_size, dos_time, limits)?;
    let name = decoded_name(raw_name, flags & UNICODE != 0);
    let system = system_of(host)?;
    let mut kind = kind_of(system, attributes, flags);
    let encrypted = flags & ENCRYPTED != 0;
    let mut stated = size;
    if let Kind::SymbolicLink { target, .. } = &mut kind {
        // A link has no data of its own: what it stores is its target.
        stated = 0;
        let data = Segment {
            volume,
            offset: data_start,
            length: compressed,
        };
        *target = link_target(
            source,
            &data,
            end,
            !encrypted && flags & SPLIT_AFTER == 0,
            limits,
        )?;
    }
    let dictionary = if kind == Kind::Directory {
        0
    } else {
        (64 * 1024) << ((flags & DICTIONARY) >> 5)
    };
    let entry = Entry {
        name,
        raw_name: raw_name.to_vec(),
        kind,
        size: stated,
        compressed,
        modified: times[0],
        created: times[1],
        accessed: times[2],
        attributes,
        system,
        method: method
            .checked_sub(STORED_BYTE)
            .map_or(Method::Other(method), Method::of),
        dictionary,
        crc32: Some(crc32),
        blake2sp: None,
        solid: flags & SOLID != 0,
        encrypted,
        first_volume: volume,
        last_volume: volume,
        unpack_version,
        version: None,
    };
    Ok((
        header_size as u64,
        Part {
            entry,
            stored,
            split_before: flags & SPLIT_BEFORE != 0,
            split_after: flags & SPLIT_AFTER != 0,
        },
    ))
}

/// A file header whole, its head `head` at `position`, held to the
/// bound of a header's bytes and to its CRC.
fn whole_header<R: Read + Seek>(
    source: &mut R,
    position: u64,
    head: [u8; HEAD],
    limits: &Limits,
) -> Result<Vec<u8>, Error> {
    let header_size = usize::from(le16(&head[5..]));
    held_to_metadata(header_size, limits)?;
    if header_size < HEAD + FILE_FIELDS {
        return Err(Error::Field {
            structure: "RAR 4 file header",
            field: "size",
            found: header_size as u64,
            expected: "at least 32 bytes",
        });
    }
    let mut header = vec![0u8; header_size];
    source.seek(SeekFrom::Start(position))?;
    if filled(source, &mut header)? < header_size {
        return Err(Error::Short("file header"));
    }
    checked(&header, "RAR 4 file header")?;
    Ok(header)
}

/// A header of `size` bytes, read whole, held to `Limits::metadata_bytes`.
fn held_to_metadata(size: usize, limits: &Limits) -> Result<(), Error> {
    let found = size as u64;
    if found > limits.metadata_bytes {
        return Err(Error::Metadata {
            found,
            limit: limits.metadata_bytes,
        });
    }
    Ok(())
}

/// A file header's raw name of `name_size` bytes at the start of `rest`,
/// held to the name bound, and its modified, created and accessed times:
/// the MS-DOS time `dos_time`, and the extended times after the name (and
/// a salt) where `flags` say they are there.
fn name_and_times<'a>(
    rest: &'a [u8],
    flags: u16,
    name_size: usize,
    dos_time: u32,
    limits: &Limits,
) -> Result<(&'a [u8], [Option<Time>; 3]), Error> {
    if name_size > limits.name_bytes {
        return Err(Error::Name {
            found: name_size,
            limit: limits.name_bytes,
        });
    }
    let (raw_name, mut rest) = rest
        .split_at_checked(name_size)
        .ok_or(Error::Short("file name"))?;
    if flags & SALT != 0 {
        rest = rest.get(8..).ok_or(Error::Short("encryption salt"))?;
    }
    let mut times = [Time::from_dos(dos_time), None, None];
    if flags & EXTENDED_TIME != 0 {
        extended_times(rest, dos_time, &mut times).ok_or(Error::Short("extended times"))?;
    }
    Ok((raw_name, times))
}

/// The stored and the unpacked size of a file header's `fields`, the
/// high halves taken from the start of `rest` where `flags` say they are
/// there (`rest` then moved past them).
fn sizes(fields: &[u8], flags: u16, rest: &mut &[u8]) -> Result<(u64, u64), Error> {
    let (compressed, size) = if flags & LARGE == 0 {
        (u64::from(le32(fields)), u64::from(le32(&fields[4..])))
    } else {
        let (high, after) = rest
            .split_at_checked(8)
            .ok_or(Error::Short("file header"))?;
        *rest = after;
        (
            u64::from(le32(high)) << 32 | u64::from(le32(fields)),
            u64::from(le32(&high[4..])) << 32 | u64::from(le32(&fields[4..])),
        )
    };
    // No size past 2^63 - 1, the most a file's size and a position in it
    // (POSIX's `off_t`, a signed type) can be.
    for (field, found) in [("stored size", compressed), ("size", size)] {
        if i64::try_from(found).is_err() {
            return Err(Error::Field {
                structure: "RAR 4 file header",
                field,
                found,
                expected: "at most 2^63 - 1",
            });
        }
    }
    Ok((compressed, size))
}

/// The system a file header's host byte names.
fn system_of(host: u8) -> Result<System, Error> {
    match host {
        0 => Ok(System::Dos),
        1 => Ok(System::Os2),
        2 => Ok(System::Windows),
        3 => Ok(System::Unix),
        4 => Ok(System::MacOs),
        5 => Ok(System::BeOs),
        other => Err(Error::Unsupported(Unsupported::System(other))),
    }
}

/// What an entry of `system` is by its `attributes` and its header's
/// `flags`: a symbolic link's target is left empty, for its data to fill.
fn kind_of(system: System, attributes: u32, flags: u16) -> Kind {
    let kind = match system {
        System::Dos | System::Os2 | System::Windows if attributes & DOS_DIRECTORY != 0 => {
            Kind::Directory
        }
        System::Unix | System::MacOs | System::BeOs if attributes & MODE_TYPE == MODE_DIRECTORY => {
            Kind::Directory
        }
        System::Unix | System::MacOs | System::BeOs if attributes & MODE_TYPE == MODE_LINK => {
            Kind::SymbolicLink {
                target: Vec::new(),
                directory: false,
            }
        }
        _ => Kind::File,
    };
    if kind == Kind::File && flags & DICTIONARY == DICTIONARY {
        Kind::Directory
    } else {
        kind
    }
}

/// A symbolic link's target, its stored `data` -- read where `readable`
/// (neither encrypted nor split), empty otherwise -- held to the name
/// bound and to the volume's `end`.
fn link_target<R: Read + Seek>(
    source: &mut R,
    data: &Segment,
    end: u64,
    readable: bool,
    limits: &Limits,
) -> Result<Vec<u8>, Error> {
    let length = usize::try_from(data.length)
        .ok()
        .filter(|&length| length <= limits.name_bytes)
        .ok_or(Error::Name {
            found: usize::try_from(data.length).unwrap_or(usize::MAX),
            limit: limits.name_bytes,
        })?;
    if !readable {
        return Ok(Vec::new());
    }
    let mut read = vec![0u8; length];
    source.seek(SeekFrom::Start(data.offset))?;
    if data.offset + data.length > end || filled(source, &mut read)? < length {
        return Err(Error::Short("link's target"));
    }
    Ok(read)
}

/// RAR 4's method byte of stored data, `0x30`: the methods count on from
/// it.
const STORED_BYTE: u8 = 0x30;

/// An entry a service header stands for, which is never listed.
pub(crate) fn blank() -> Entry {
    Entry {
        name: String::new(),
        raw_name: Vec::new(),
        kind: Kind::File,
        size: 0,
        compressed: 0,
        modified: None,
        created: None,
        accessed: None,
        attributes: 0,
        system: System::Windows,
        method: Method::Stored,
        dictionary: 0,
        crc32: None,
        blake2sp: None,
        solid: false,
        encrypted: false,
        first_volume: 0,
        last_volume: 0,
        unpack_version: 0,
        version: None,
    }
}

/// A RAR 4 name as text, `\` between its parts turned into `/`. A name
/// flagged Unicode holds UTF-8, or a form in a code page, a zero and RAR's
/// packed Unicode form after it, decoded by `packed_unicode`. A name in no
/// recorded encoding is UTF-8 where it is, and code page 437 otherwise, as
/// a ZIP entry's.
pub(crate) fn decoded_name(raw: &[u8], unicode: bool) -> String {
    let zero = raw.iter().position(|&byte| byte == 0);
    let text = match (unicode, zero) {
        (true, Some(first)) => String::from_utf16_lossy(&packed_unicode(raw, first)),
        (true, None) => text_of(raw),
        (false, _) => text_of(&raw[..zero.unwrap_or(raw.len())]),
    };
    text.replace('\\', "/")
}

/// `bytes` as UTF-8 where they are, and as code page 437 otherwise.
fn text_of(bytes: &[u8]) -> String {
    std::str::from_utf8(bytes).map_or_else(|_| cp437(bytes), str::to_owned)
}

/// RAR's packed Unicode form of a name whose form in a code page is
/// `first` bytes long: UTF-16 code units up to the first zero, at most
/// twice as many bytes as the name has.
fn packed_unicode(name: &[u8], first: usize) -> Vec<u16> {
    let end = name.len();
    let most = end * 2;
    let mut out: Vec<u8> = Vec::with_capacity(most + 2);
    let mut offset = first + 1;
    let high = match name.get(offset) {
        Some(&byte) => {
            offset += 1;
            byte
        }
        None => 0,
    };
    let mut flag_bits = 0u32;
    let mut flags = 0u8;
    // Each turn reads a byte of the name or ends.
    while offset < end && out.len() < most {
        if flag_bits == 0 {
            flags = name[offset];
            offset += 1;
            flag_bits = 8;
            continue;
        }
        flag_bits -= 2;
        match (flags >> flag_bits) & 3 {
            0 => {
                out.extend([0, name[offset]]);
                offset += 1;
            }
            1 => {
                out.extend([high, name[offset]]);
                offset += 1;
            }
            2 => {
                let Some(pair) = name.get(offset..offset + 2) else {
                    break;
                };
                out.extend([pair[1], pair[0]]);
                offset += 2;
            }
            _ => {
                let length = name[offset];
                offset += 1;
                let (extra, high) = if length & 0x80 == 0 {
                    (0, 0)
                } else {
                    let Some(&extra) = name.get(offset) else {
                        break;
                    };
                    offset += 1;
                    (extra, high)
                };
                for _ in 0..(length & 0x7f) + 2 {
                    if out.len() >= most {
                        break;
                    }
                    let copied = name[out.len() >> 1];
                    out.extend([high, copied.wrapping_add(extra)]);
                }
            }
        }
    }
    out.as_chunks::<2>()
        .0
        .iter()
        .map(|&unit| u16::from_be_bytes(unit))
        .take_while(|&unit| unit != 0)
        .collect()
}

/// The extended times after a file's name: its modification, creation,
/// access and archiving times, each with up to three more bytes of 100
/// nanoseconds, into `times`' modification, creation and access; `None`
/// where they run past the header.
fn extended_times(
    mut field: &[u8],
    dos_modified: u32,
    times: &mut [Option<Time>; 3],
) -> Option<()> {
    let flags = le16(field.get(..2)?);
    field = &field[2..];
    for which in (0..4).rev() {
        let mode = flags >> (which * 4);
        if mode & 8 == 0 {
            continue;
        }
        let dos = if which == 3 {
            dos_modified
        } else {
            let (time, after) = field.split_at_checked(4)?;
            field = after;
            le32(time)
        };
        let (fraction, after) = field.split_at_checked(usize::from(mode & 3))?;
        field = after;
        let hundreds = fraction
            .iter()
            .fold(0u32, |sum, &byte| (u32::from(byte) << 16) | (sum >> 8));
        // An odd second, and below ten million hundreds of nanoseconds.
        let finer = SignedDuration::from_nanos(
            i64::from(mode & 4 != 0) * 1_000_000_000 + i64::from(hundreds % 10_000_000) * 100,
        );
        let time = Time::from_dos_finer(dos, finer);
        // The archiving time is not handed on.
        if let Some(slot) = times.get_mut(3 - which) {
            *slot = time;
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use super::{
        ADDED_DATA, AUTHENTICITY, COMMENT, CrcWriter, DATA_CRC, DICTIONARY, DOS_DIRECTORY,
        ENCRYPTION_VERSION, END, Error, FILE, FILE_FIELDS, HEAD, Kind, LARGE, Limits, MAIN, MARKER,
        NEXT_VOLUME, RECOVERY, SERVICE, SIGNATURE, SIGNED, SUBBLOCK, Segment, System, Time,
        Unsupported, VOLUME, VOLUME_NUMBER, VolumeScan, checksum, decoded_name, end_of_archive,
        extended_times, kind_of, le16, link_target, packed_unicode, passed, scan_volume, sizes,
        system_of,
    };

    /// A block of `kind`, `flags` and the size `size`, `rest` after its
    /// head, sealed by the CRC of its bytes after the CRC.
    fn sealed(kind: u8, flags: u16, size: u16, rest: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0, 0, kind];
        bytes.extend(flags.to_le_bytes());
        bytes.extend(size.to_le_bytes());
        bytes.extend_from_slice(rest);
        let crc = checksum(&bytes[2..]);
        bytes[..2].copy_from_slice(&crc.to_le_bytes());
        bytes
    }

    /// The head of the block `bytes` begin with.
    fn head_of(bytes: &[u8]) -> [u8; HEAD] {
        let mut head = [0; HEAD];
        head.copy_from_slice(&bytes[..HEAD]);
        head
    }

    /// What scanning a volume of the signature and `blocks` after it ends
    /// with.
    fn scanned(blocks: &[u8]) -> Result<VolumeScan, Error> {
        let mut volume = SIGNATURE.to_vec();
        volume.extend_from_slice(blocks);
        scan_volume(&mut Cursor::new(&volume[..]), 0, 0, &Limits::default(), 0)
    }

    /// The error scanning a volume of the signature and `blocks` ends
    /// with.
    fn refused(blocks: &[u8]) -> Error {
        match scanned(blocks) {
            Ok(scan) => panic!("scanned {scan:?}"),
            Err(error) => error,
        }
    }

    /// What the end block `block` at a volume's start says of the volume,
    /// one of a set where `is_volume`.
    fn ended(block: &[u8], is_volume: bool) -> Result<VolumeScan, Error> {
        let mut scan = VolumeScan {
            is_volume,
            ..VolumeScan::default()
        };
        end_of_archive(&mut Cursor::new(block), 0, head_of(block), &mut scan)?;
        Ok(scan)
    }

    #[test]
    fn a_marker_block_after_the_signature_must_be_the_signature() {
        let error = refused(&sealed(MARKER, 0, 7, &[]));
        assert!(
            matches!(
                error,
                Error::Malformed {
                    structure: "RAR 4 marker block",
                    fault: "is not the signature",
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_main_header_is_held_to_its_least_size_and_its_bytes() {
        // 13 bytes, and 14 with an encryption version after them.
        for (flags, size) in [(0, 12u16), (ENCRYPTION_VERSION, 13)] {
            let error = refused(&sealed(MAIN, flags, size, &[0; 6]));
            assert!(
                matches!(
                    error,
                    Error::Field {
                        structure: "RAR 4 main header",
                        field: "size",
                        found,
                        ..
                    } if found == u64::from(size)
                ),
                "{}",
                atomos_error::said(&error)
            );
        }
        let scan = scanned(&sealed(MAIN, VOLUME | ENCRYPTION_VERSION, 14, &[0; 7]))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!((scan.is_volume, scan.solid), (true, false));
        // A header of 13 bytes in a volume that ends 9 bytes after it begins.
        let error = refused(&sealed(MAIN, 0, 13, &[0; 2]));
        assert!(
            matches!(error, Error::Short("main header")),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn blocks_passed_over_are_held_to_their_size_and_their_crc() {
        for kind in [COMMENT, AUTHENTICITY, SUBBLOCK, RECOVERY, SIGNED] {
            // Four bytes of added data, two bytes long, which the CRC
            // counts: the block ends 13 bytes on.
            let block = sealed(kind, ADDED_DATA, 11, &[2, 0, 0, 0, 0xaa, 0xbb]);
            let mut source = Cursor::new(&block[..]);
            source.set_position(7);
            assert_eq!(passed(&mut source, 0, 13, head_of(&block)).ok(), Some(13));
            let mut broken = block;
            broken[0] ^= 0xff;
            let error = refused(&broken);
            assert!(
                matches!(
                    error,
                    Error::HeaderChecksum {
                        header: "RAR 4 block",
                        stored,
                        computed,
                    } if stored == u32::from(le16(&broken))
                        && computed == u32::from(checksum(&broken[2..]))
                ),
                "{}",
                atomos_error::said(&error)
            );
        }
        // At least a head, and the added data's four bytes with it.
        for (flags, size) in [(0, 6u16), (ADDED_DATA, 10)] {
            let error = refused(&sealed(COMMENT, flags, size, &[0; 4]));
            assert!(
                matches!(
                    error,
                    Error::Field {
                        structure: "RAR 4 block",
                        field: "size",
                        found,
                        ..
                    } if found == u64::from(size)
                ),
                "{}",
                atomos_error::said(&error)
            );
        }
        // Added data cut after two of its four bytes.
        let error = refused(&sealed(COMMENT, ADDED_DATA, 11, &[1, 2]));
        assert!(
            matches!(error, Error::Short("block")),
            "{}",
            atomos_error::said(&error)
        );
        // A source that ends before the end it was said to have.
        let block = sealed(COMMENT, 0, 9, &[]);
        let mut source = Cursor::new(&block[..]);
        source.set_position(7);
        let Err(error) = passed(&mut source, 0, 100, head_of(&block)) else {
            panic!("a block past its source's end was passed");
        };
        assert!(
            matches!(error, Error::Short("block")),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn the_end_block_of_a_volume_says_what_follows_and_its_number() {
        /// Whether another volume follows, and the volume's number, as
        /// the end block `block` says.
        fn says(block: &[u8], is_volume: bool) -> (Option<bool>, Option<u32>) {
            let scan = ended(block, is_volume)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            (scan.more_volumes, scan.volume_number)
        }
        assert_eq!(
            says(&sealed(END, NEXT_VOLUME, 7, &[]), true),
            (Some(true), None)
        );
        assert_eq!(says(&sealed(END, 0, 7, &[]), true), (Some(false), None));
        assert_eq!(
            says(&sealed(END, NEXT_VOLUME | VOLUME_NUMBER, 9, &[3, 0]), true),
            (Some(true), Some(3))
        );
        assert_eq!(
            says(&sealed(END, VOLUME_NUMBER, 9, &[3, 0]), false),
            (None, None)
        );
        // A number its size leaves no room for, and one its bytes end
        // inside: after a data CRC, at 11.
        for block in [
            sealed(END, VOLUME_NUMBER, 7, &[]),
            sealed(END, VOLUME_NUMBER | DATA_CRC, 13, &[0, 0, 0, 0, 3]),
        ] {
            let Err(error) = ended(&block, true) else {
                panic!("a volume number past its block was read");
            };
            assert!(
                matches!(error, Error::Short("end of archive block")),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    #[test]
    fn the_crc_writer_carries_the_register_and_has_nothing_to_flush() {
        let mut crc = CrcWriter(!0);
        assert_eq!(crc.write(b"12345").ok(), Some(5));
        crc.flush()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(crc.write(b"6789").ok(), Some(4));
        // The published check value of CRC-32.
        assert_eq!(!crc.0, 0xcbf4_3926);
    }

    /// A file header's 25 fields: `stored` and 100 bytes, UNIX, stored
    /// (0x30), version 29, a name of one byte.
    fn fields_of(stored: u32) -> Vec<u8> {
        let mut fields = stored.to_le_bytes().to_vec();
        fields.extend(100u32.to_le_bytes());
        fields.push(3);
        fields.extend([0; 8]);
        fields.extend([29, 0x30]);
        fields.extend(1u16.to_le_bytes());
        fields.extend(0o100_644u32.to_le_bytes());
        fields
    }

    #[test]
    fn data_cut_by_the_volume_s_end_lists_a_file_by_what_is_held_and_refuses_a_service_block() {
        let mut fields = fields_of(100);
        fields.push(b'a');
        let mut volume = sealed(FILE, 0, 33, &fields);
        volume.extend([7; 10]);
        let scan =
            scanned(&volume).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let part = &scan.parts[0];
        assert_eq!(
            (
                part.entry.size,
                part.entry.compressed,
                part.stored.segments[0].length
            ),
            (100, 10, 10)
        );
        // A service block of 100 stored bytes, of which the volume holds 10,
        // before a file.
        let mut volume = sealed(SERVICE, 0, 32, &fields_of(100));
        volume.extend([7; 10]);
        let error = refused(&volume);
        assert!(
            matches!(error, Error::Short("service block's data")),
            "{}",
            atomos_error::said(&error)
        );
        // One whose data is held is passed over by its stored size.
        let mut volume = sealed(SERVICE, 0, 32, &fields_of(3));
        volume.extend([7; 3]);
        volume.extend(sealed(FILE, 0, 33, &fields));
        let scan =
            scanned(&volume).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            (scan.parts.len(), scan.parts[0].entry.name.as_str()),
            (1, "a")
        );
    }

    #[test]
    fn a_header_read_whole_is_held_to_the_bound_of_metadata() {
        let mut fields = fields_of(0);
        fields.push(b'a');
        let mut volume = sealed(MAIN, 0, 13, &[0; 6]);
        volume.extend(sealed(FILE, 0, 33, &fields));
        let scan_under = |metadata_bytes| {
            let limits = Limits {
                metadata_bytes,
                ..Limits::default()
            };
            let mut whole = SIGNATURE.to_vec();
            whole.extend_from_slice(&volume);
            scan_volume(&mut Cursor::new(&whole[..]), 0, 0, &limits, 0)
        };
        let scan = scan_under(33).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(scan.parts.len(), 1);
        for (bound, found) in [(32, 33), (12, 13)] {
            let error = scan_under(bound).expect_err("a header past the bound");
            assert!(
                matches!(error, Error::Metadata { found: size, limit } if size == found && limit == bound),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    #[test]
    fn a_block_of_no_known_type_and_a_file_header_cut_short_are_refused() {
        let error = refused(&sealed(0x80, 0, 7, &[]));
        assert!(
            matches!(
                error,
                Error::Field {
                    structure: "RAR 4 block",
                    field: "type",
                    found: 0x80,
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        // A file header that says 40 bytes, of which the volume holds 32.
        let error = refused(&sealed(FILE, 0, 40, &fields_of(0)));
        assert!(
            matches!(error, Error::Short("file header")),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_file_header_shorter_than_its_fields_is_refused() {
        let error = refused(&sealed(FILE, 0, 31, &[0; 24]));
        assert!(
            matches!(
                error,
                Error::Field {
                    structure: "RAR 4 file header",
                    field: "size",
                    found: 31,
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn sizes_in_64_bits_are_held_below_2_to_the_63() {
        let mut fields = [0u8; FILE_FIELDS];
        fields[0] = 5;
        fields[4] = 6;
        let high = [1, 0, 0, 0, 2, 0, 0, 0, 0xaa];
        let mut rest = &high[..];
        assert_eq!(
            sizes(&fields, LARGE, &mut rest).ok(),
            Some((0x1_0000_0005, 0x2_0000_0006))
        );
        assert_eq!(rest, [0xaa]);
        for (high, field, found) in [
            (
                [0, 0, 0, 0x80, 0, 0, 0, 0],
                "stored size",
                0x8000_0000_0000_0005,
            ),
            ([0, 0, 0, 0, 0, 0, 0, 0x80], "size", 0x8000_0000_0000_0006),
        ] {
            let mut rest = &high[..];
            let Err(error) = sizes(&fields, LARGE, &mut rest) else {
                panic!("a size of 2^63 was taken");
            };
            assert!(
                matches!(
                    error,
                    Error::Field {
                        structure: "RAR 4 file header",
                        field: named,
                        found: size,
                        ..
                    } if named == field && size == found
                ),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    #[test]
    fn each_host_byte_names_its_system_and_others_are_unsupported() {
        for (host, system) in [
            (0, System::Dos),
            (1, System::Os2),
            (2, System::Windows),
            (3, System::Unix),
            (4, System::MacOs),
            (5, System::BeOs),
        ] {
            assert_eq!(system_of(host).ok(), Some(system));
        }
        let Err(error) = system_of(6) else {
            panic!("the host byte 6 named a system");
        };
        assert!(
            matches!(error, Error::Unsupported(Unsupported::System(6))),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn an_entry_is_a_directory_by_its_attributes_or_its_dictionary() {
        for system in [System::Dos, System::Os2, System::Windows] {
            assert_eq!(kind_of(system, DOS_DIRECTORY, 0), Kind::Directory);
            assert_eq!(kind_of(system, 0x20, 0), Kind::File);
        }
        assert_eq!(kind_of(System::Unix, 0o040_755, 0), Kind::Directory);
        assert_eq!(kind_of(System::Unix, DOS_DIRECTORY, 0), Kind::File);
        assert_eq!(
            kind_of(System::BeOs, 0o120_777, 0),
            Kind::SymbolicLink {
                target: Vec::new(),
                directory: false,
            }
        );
        // Every bit of the dictionary set makes a file a directory; fewer
        // do not.
        assert_eq!(kind_of(System::Windows, 0x20, DICTIONARY), Kind::Directory);
        assert_eq!(kind_of(System::Unix, 0o100_644, 0x00c0), Kind::File);
    }

    #[test]
    fn a_link_target_that_cannot_be_read_is_left_empty() {
        let data = Segment {
            volume: 0,
            offset: 0,
            length: 4,
        };
        let limits = Limits::default();
        let mut source = Cursor::new(&b"next"[..]);
        let target = link_target(&mut source, &data, 4, false, &limits)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(target, b"");
        let target = link_target(&mut source, &data, 4, true, &limits)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(target, b"next");
        // A target past the volume's end, or past the source's.
        for end in [3, 5] {
            let mut source = Cursor::new(&b"nex"[..]);
            let error = link_target(&mut source, &data, end, true, &limits)
                .expect_err("a target cut short");
            assert!(
                matches!(error, Error::Short("link's target")),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    #[test]
    fn the_archiving_time_is_read_and_not_handed_on() {
        let dos = 0x3135_6dbd;
        let mut times = [Time::from_dos(dos), None, None];
        let before = times;
        // Only the archiving time flagged: its own MS-DOS time, no fraction.
        extended_times(&[0x08, 0x00, 0xbd, 0x6d, 0x35, 0x31], dos, &mut times)
            .unwrap_or_else(|| panic!("whole"));
        assert_eq!(times, before);
        assert!(extended_times(&[0x08, 0x00, 0xbd], dos, &mut times).is_none());
    }

    #[test]
    fn the_packed_unicode_form_reads_each_of_its_four_codes() {
        // "ab" in a code page, a zero, then the high byte 0x04 and a byte of
        // four codes: 1 (the high byte and a byte), 0 (a byte), 2 (two
        // bytes, little-endian) and 3 (a run).
        let mut raw = b"ab".to_vec();
        raw.extend([0, 0x04, 0b01_00_10_11, 0x10, b'x', 0x3b, 0x26, 0x00]);
        // The run copies the name's byte at the index of each character it
        // makes -- past the form in a code page here, the high byte and the
        // codes' byte.
        assert_eq!(
            packed_unicode(&raw, 2),
            [0x410, 0x78, 0x263b, 0x0004, 0x004b]
        );
        assert_eq!(decoded_name(&raw, true), "\u{410}x\u{263b}\u{4}K");
    }

    #[test]
    fn a_run_with_its_extra_byte_adds_it_to_each_copied_byte() {
        let mut raw = b"dir\\a".to_vec();
        raw.extend([0, 0x00, 0b11_00_00_00, 0x80 | 3, 1]);
        assert_eq!(String::from_utf16_lossy(&packed_unicode(&raw, 5)), "ejs]b");
    }

    #[test]
    fn a_packed_form_cut_anywhere_decodes_as_far_as_it_goes() {
        let whole = [
            b'a', 0, 7, 0xff, 0xff, 0xff, 0xff, 0x81, 0x82, 0x83, 0x84, 0x85,
        ];
        for length in 0..whole.len() {
            let raw = &whole[..length];
            let decoded = decoded_name(raw, true);
            assert!(decoded.chars().count() <= raw.len() * 2, "{decoded:?}");
        }
        assert_eq!(
            packed_unicode(&[b'a', 0, 7, 0b0100_0000, 0x41], 1),
            [0x0741]
        );
        assert_eq!(
            packed_unicode(&[b'a', 0, 7, 0b1000_0000, 0x41], 1),
            Vec::<u16>::new()
        );
    }

    #[test]
    fn a_name_in_no_recorded_encoding_is_utf_8_or_code_page_437() {
        assert_eq!(
            decoded_name(b"DATA\\_LVL_PC\\X.LVL", false),
            "DATA/_LVL_PC/X.LVL"
        );
        assert_eq!(decoded_name(b"caf\x82", false), "caf\u{e9}");
        assert_eq!(decoded_name(b"caf\xc3\xa9", false), "caf\u{e9}");
        assert_eq!(decoded_name(b"caf\xc3\xa9", true), "caf\u{e9}");
        assert_eq!(decoded_name(b"x\xff", true), "x\u{a0}");
        assert_eq!(decoded_name(b"short\0rest", false), "short");
    }

    #[test]
    fn extended_times_add_their_fraction_and_their_second() {
        let dos = 0x3135_6dbd;
        let mut times = [Time::from_dos(dos), None, None];
        // The modification time: flagged, a second added, three bytes of
        // 100 ns; the creation time: flagged, its own MS-DOS time, none.
        let created = (25u32 << 25) | (1 << 21) | (2 << 16);
        let mut with_created = vec![0x00, 0xf8, 0x56, 0x34, 0x12];
        with_created.extend(created.to_le_bytes());
        extended_times(&with_created, dos, &mut times).unwrap_or_else(|| panic!("whole"));
        // 2004-09-21 13:45:58, a second and 0x123456 hundreds of
        // nanoseconds later; 2005-01-02, its own.
        let modified = jiff::civil::date(2004, 9, 21).at(13, 45, 59, 0x0012_3456 * 100);
        assert_eq!(times[0], Some(Time::Local(modified)));
        assert_eq!(
            times[1],
            Some(Time::Local(jiff::civil::date(2005, 1, 2).at(0, 0, 0, 0)))
        );
        assert!(extended_times(&[0x00, 0xf0, 0x56], dos, &mut times).is_none());
        assert!(extended_times(&[0x00], dos, &mut times).is_none());
        assert!(extended_times(&[0x00, 0x08], dos, &mut times).is_none());
    }
}
