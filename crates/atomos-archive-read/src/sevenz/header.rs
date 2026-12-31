// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The 7z headers, as 7-Zip's `DOC/7zFormat.txt` lays them out: the
//! signature header at the archive's start, and the header it points to --
//! the streams' information, the folders with their coders, the
//! substreams, and the files' names, kinds, times and attributes -- read
//! from bytes already in memory, every count held to the bytes that are
//! left to state it and to the [`Limits`].

use super::Error;
use super::folder::{Coder, Folder, MOST_CODERS, Method};
use crate::limits::Limits;

/// The signature a 7z archive begins with.
pub const SIGNATURE: [u8; 6] = [b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c];

/// The format's major version, the only one there is: 7-Zip reads every
/// minor version of it, 2 to 4 today, as this reader does.
pub(super) const MAJOR_VERSION: u8 = 0;

/// The signature header's length: the signature, the version, the start
/// header's CRC-32, and the next header's offset, size and CRC-32.
pub(super) const SIGNATURE_HEADER: u64 = 32;

/// The property identifiers of `7zFormat.txt`, as the header writes them.
pub(super) mod id {
    /// `kEnd`.
    pub(crate) const END: u8 = 0x00;
    /// `kHeader`.
    pub(crate) const HEADER: u8 = 0x01;
    /// `kArchiveProperties`.
    pub(crate) const ARCHIVE_PROPERTIES: u8 = 0x02;
    /// `kAdditionalStreamsInfo`.
    pub(crate) const ADDITIONAL_STREAMS: u8 = 0x03;
    /// `kMainStreamsInfo`.
    pub(crate) const MAIN_STREAMS: u8 = 0x04;
    /// `kFilesInfo`.
    pub(crate) const FILES: u8 = 0x05;
    /// `kPackInfo`.
    pub(crate) const PACK_INFO: u8 = 0x06;
    /// `kUnPackInfo`.
    pub(crate) const UNPACK_INFO: u8 = 0x07;
    /// `kSubStreamsInfo`.
    pub(crate) const SUBSTREAMS: u8 = 0x08;
    /// `kSize`.
    pub(crate) const SIZE: u8 = 0x09;
    /// `kCRC`.
    pub(crate) const CRC: u8 = 0x0a;
    /// `kFolder`.
    pub(crate) const FOLDER: u8 = 0x0b;
    /// `kCodersUnPackSize`.
    pub(crate) const UNPACK_SIZES: u8 = 0x0c;
    /// `kNumUnPackStream`.
    pub(crate) const UNPACK_STREAMS: u8 = 0x0d;
    /// `kEmptyStream`.
    pub(crate) const EMPTY_STREAM: u8 = 0x0e;
    /// `kEmptyFile`.
    pub(crate) const EMPTY_FILE: u8 = 0x0f;
    /// `kAnti`.
    pub(crate) const ANTI: u8 = 0x10;
    /// `kName`.
    pub(crate) const NAME: u8 = 0x11;
    /// `kCTime`.
    pub(crate) const CREATED: u8 = 0x12;
    /// `kATime`.
    pub(crate) const ACCESSED: u8 = 0x13;
    /// `kMTime`.
    pub(crate) const MODIFIED: u8 = 0x14;
    /// `kWinAttributes`.
    pub(crate) const ATTRIBUTES: u8 = 0x15;
    /// `kEncodedHeader`.
    pub(crate) const ENCODED_HEADER: u8 = 0x17;
}

/// What the signature header says of the next header: where it lies after
/// the signature header, how long it is, and its CRC-32.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Start {
    /// Its offset after the signature header.
    pub(super) offset: u64,
    /// Its length.
    pub(super) size: u64,
    /// Its CRC-32.
    pub(super) crc: u32,
}

/// The signature header of an archive, its signature found: the next
/// header's place, its start header's CRC-32 checked.
///
/// # Errors
///
/// [`Error::Version`] and [`Error::Checksum`].
pub(super) fn start(head: &[u8; 32]) -> Result<Start, Error> {
    if head[6] != MAJOR_VERSION {
        return Err(Error::Version {
            major: head[6],
            minor: head[7],
        });
    }
    let stated = u32::from_le_bytes([head[8], head[9], head[10], head[11]]);
    if atomos_checksum::IEEE.checksum(&head[12..]) != stated {
        return Err(Error::Checksum("start header"));
    }
    let mut cursor = Cursor::new(&head[12..]);
    Ok(Start {
        offset: cursor.u64()?,
        size: cursor.u64()?,
        crc: cursor.u32()?,
    })
}

/// A header's bytes, read from the front.
#[derive(Debug)]
pub(super) struct Cursor<'h> {
    /// What is left.
    bytes: &'h [u8],
}

impl<'h> Cursor<'h> {
    /// The cursor at the start of `bytes`.
    pub(super) fn new(bytes: &'h [u8]) -> Self {
        Self { bytes }
    }

    /// How many bytes are left.
    fn left(&self) -> usize {
        self.bytes.len()
    }

    /// The next `length` bytes.
    fn take(&mut self, length: u64) -> Result<&'h [u8], Error> {
        let length = usize::try_from(length).map_err(|_| Error::Short)?;
        let (taken, rest) = self.bytes.split_at_checked(length).ok_or(Error::Short)?;
        self.bytes = rest;
        Ok(taken)
    }

    /// The next byte.
    pub(super) fn byte(&mut self) -> Result<u8, Error> {
        let (first, rest) = self.bytes.split_first().ok_or(Error::Short)?;
        self.bytes = rest;
        Ok(*first)
    }

    /// The next four bytes, little-endian.
    fn u32(&mut self) -> Result<u32, Error> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// The next eight bytes, little-endian.
    fn u64(&mut self) -> Result<u64, Error> {
        let low = u64::from(self.u32()?);
        let high = u64::from(self.u32()?);
        Ok(low | high << 32)
    }

    /// A number as 7z writes it: the first byte's leading ones count the
    /// bytes that follow, little-endian, and its bits after them are the
    /// number's highest.
    pub(super) fn number(&mut self) -> Result<u64, Error> {
        let first = self.byte()?;
        let mut value = 0_u64;
        for place in 0..8 {
            let mask = 0x80_u8 >> place;
            if first & mask == 0 {
                let high = u64::from(first & mask.wrapping_sub(1));
                return Ok(value | high << (8 * place));
            }
            value |= u64::from(self.byte()?) << (8 * place);
        }
        Ok(value)
    }

    /// A count of things each stated in at least `bits` bits of what is
    /// left: no more than the bytes left can state, so that a count is
    /// never taken for more than the header holds.
    fn count(&mut self, bits: usize) -> Result<usize, Error> {
        let count = self.number()?;
        let most = self.left().saturating_mul(8) / bits.max(1);
        usize::try_from(count)
            .ok()
            .filter(|count| *count <= most)
            .ok_or(Error::Short)
    }

    /// A vector of `count` bits, the first the highest bit of its byte.
    fn bits(&mut self, count: usize) -> Result<Vec<bool>, Error> {
        let bytes = self.take(count.div_ceil(8) as u64)?;
        Ok((0..count)
            .map(|place| bytes[place / 8] & (0x80 >> (place % 8)) != 0)
            .collect())
    }

    /// A vector of `count` bits that may be stated as all set: a byte that
    /// is not 0 says so, 0 that the bits follow.
    fn defined(&mut self, count: usize) -> Result<Vec<bool>, Error> {
        if self.byte()? == 0 {
            self.bits(count)
        } else {
            Ok(vec![true; count])
        }
    }

    /// The CRC-32s of `count` streams, those of each stream `defined`
    /// says.
    fn digests(&mut self, count: usize) -> Result<Vec<Option<u32>>, Error> {
        self.defined(count)?
            .into_iter()
            .map(|defined| defined.then(|| self.u32()).transpose())
            .collect()
    }

    /// The property identifier that comes next, which must be `wanted`.
    fn expect(&mut self, wanted: u8) -> Result<(), Error> {
        let found = self.byte()?;
        if found == wanted {
            Ok(())
        } else {
            Err(Error::Property { found, wanted })
        }
    }

    /// Whether the cursor is at its end.
    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// One substream of a folder: one file's data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Substream {
    /// Its size.
    pub(super) size: u64,
    /// Its CRC-32, where it is stated.
    pub(super) crc: Option<u32>,
}

/// The streams of an archive's data: the packed streams where they lie, and
/// the folders that decode them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Streams {
    /// Each packed stream: where it lies in the archive, and its length.
    pub(super) packed: Vec<(u64, u64)>,
    /// The folders, each with its first packed stream.
    pub(super) folders: Vec<Folder>,
    /// Each folder's substreams.
    pub(super) substreams: Vec<Vec<Substream>>,
}

/// The streams' information, from `kPackInfo` on, of an archive `length`
/// bytes long.
pub(super) fn streams(
    cursor: &mut Cursor<'_>,
    length: u64,
    limits: &Limits,
) -> Result<Streams, Error> {
    let mut streams = Streams::default();
    let mut next = cursor.byte()?;
    if next == id::PACK_INFO {
        streams.packed = packed(cursor, length)?;
        next = cursor.byte()?;
    }
    if next == id::UNPACK_INFO {
        streams.folders = folders(cursor, streams.packed.len(), limits)?;
        next = cursor.byte()?;
    }
    streams.substreams = streams
        .folders
        .iter()
        .map(|folder| {
            vec![Substream {
                size: folder.size(),
                crc: folder.crc,
            }]
        })
        .collect();
    if next == id::SUBSTREAMS {
        streams.substreams = substreams(cursor, &streams.folders, limits)?;
        next = cursor.byte()?;
    }
    if next != id::END {
        return Err(Error::Property {
            found: next,
            wanted: id::END,
        });
    }
    Ok(streams)
}

/// `kPackInfo`'s packed streams, each where it lies in an archive of
/// `length` bytes and how long it is.
fn packed(cursor: &mut Cursor<'_>, length: u64) -> Result<Vec<(u64, u64)>, Error> {
    let position = cursor.number()?;
    let count = cursor.count(8)?;
    let mut next = cursor.byte()?;
    let mut sizes = vec![0; count];
    if next == id::SIZE {
        for size in &mut sizes {
            *size = cursor.number()?;
        }
        next = cursor.byte()?;
    }
    if next == id::CRC {
        // The packed streams' own CRC-32s, which 7-Zip writes for none: the
        // data is held to the substreams' and the folders' CRC-32s.
        cursor.digests(count)?;
        next = cursor.byte()?;
    }
    if next != id::END {
        return Err(Error::Property {
            found: next,
            wanted: id::END,
        });
    }
    let mut offset = SIGNATURE_HEADER
        .checked_add(position)
        .ok_or(Error::Outside("a packed stream"))?;
    sizes
        .into_iter()
        .map(|size| {
            let start = offset;
            offset = offset
                .checked_add(size)
                .filter(|end| *end <= length)
                .ok_or(Error::Outside("a packed stream"))?;
            Ok((start, size))
        })
        .collect()
}

/// `kUnPackInfo`'s folders, over `packed` packed streams: each folder's
/// coders, how they are bound, its packed streams and the sizes its coders
/// decode to. A folder holds an entry's data at least, so that there are
/// no more of them than [`Limits::entries`]: a folder costs its reader far
/// more than the two bytes that state the least of them.
fn folders(cursor: &mut Cursor<'_>, packed: usize, limits: &Limits) -> Result<Vec<Folder>, Error> {
    cursor.expect(id::FOLDER)?;
    let count = cursor.count(8)?;
    if count > limits.entries {
        return Err(Error::Entries {
            limit: limits.entries,
        });
    }
    if cursor.byte()? != 0 {
        return Err(Error::Unsupported(
            "folders stated in another stream".to_owned(),
        ));
    }
    let mut folders = Vec::with_capacity(count);
    let mut first_packed = 0_usize;
    for _ in 0..count {
        let folder = folder(cursor, first_packed)?;
        first_packed += folder.packed.len();
        folders.push(folder);
    }
    if first_packed > packed {
        return Err(Error::Malformed(
            "folders that take more packed streams than there are",
        ));
    }
    cursor.expect(id::UNPACK_SIZES)?;
    for folder in &mut folders {
        for size in &mut folder.sizes {
            *size = cursor.number()?;
        }
    }
    let mut next = cursor.byte()?;
    if next == id::CRC {
        for (folder, crc) in folders.iter_mut().zip(cursor.digests(count)?) {
            folder.crc = crc;
        }
        next = cursor.byte()?;
    }
    if next != id::END {
        return Err(Error::Property {
            found: next,
            wanted: id::END,
        });
    }
    Ok(folders)
}

/// One folder: its coders, their bindings and its packed streams, the
/// first of them the archive's `first_packed`; its sizes are read after.
/// Its coders and their inputs are held to [`MOST_CODERS`] as they are
/// read, before anything is made of their counts.
fn folder(cursor: &mut Cursor<'_>, first_packed: usize) -> Result<Folder, Error> {
    let count = cursor.count(8)?;
    if count == 0 || count > MOST_CODERS {
        return Err(Error::Malformed("a folder of no coder or of too many"));
    }
    let mut coders = Vec::with_capacity(count);
    let mut inputs = 0_usize;
    for _ in 0..count {
        let flags = cursor.byte()?;
        if flags & 0xc0 != 0 {
            return Err(Error::Unsupported(
                "a coder with alternative methods".to_owned(),
            ));
        }
        let method = Method::of(cursor.take(u64::from(flags & 0x0f))?);
        let (coder_inputs, outputs) = if flags & 0x10 == 0 {
            (1, 1)
        } else {
            (cursor.count(8)?, cursor.number()?)
        };
        if outputs != 1 {
            return Err(Error::Unsupported(format!(
                "a coder of {outputs} output streams"
            )));
        }
        let properties = if flags & 0x20 == 0 {
            Vec::new()
        } else {
            let length = cursor.number()?;
            cursor.take(length)?.to_vec()
        };
        coders.push(Coder {
            method,
            properties,
            inputs: coder_inputs,
            first_input: inputs,
        });
        inputs = inputs.saturating_add(coder_inputs);
        if inputs > MOST_CODERS {
            return Err(Error::Malformed("a folder of more inputs than 7-Zip takes"));
        }
    }
    // Every coder has one output, and every output but the folder's is
    // bound to an input.
    let mut bound = vec![None; inputs];
    let mut outputs_bound = vec![false; count];
    for _ in 1..count {
        let input = cursor.number()?;
        let output = cursor.number()?;
        let slot = usize::try_from(input)
            .ok()
            .and_then(|input| bound.get_mut(input))
            .ok_or(Error::Malformed("a binding of an input no coder has"))?;
        let taken = usize::try_from(output)
            .ok()
            .and_then(|output| outputs_bound.get_mut(output))
            .ok_or(Error::Malformed("a binding of an output no coder has"))?;
        if slot.is_some() || *taken {
            return Err(Error::Malformed("a stream bound twice"));
        }
        *taken = true;
        *slot = usize::try_from(output).ok();
    }
    let unbound = (0..inputs).filter(|input| bound[*input].is_none());
    let packed: Vec<usize> = if inputs.saturating_sub(count.saturating_sub(1)) == 1 {
        unbound.collect()
    } else {
        let free: Vec<usize> = unbound.collect();
        let mut packed = Vec::with_capacity(free.len());
        for _ in 0..free.len() {
            let input = usize::try_from(cursor.number()?)
                .ok()
                .filter(|input| free.contains(input) && !packed.contains(input))
                .ok_or(Error::Malformed("a packed stream of a bound input"))?;
            packed.push(input);
        }
        packed
    };
    let main = outputs_bound
        .iter()
        .position(|taken| !taken)
        .ok_or(Error::Malformed("a folder whose every output is bound"))?;
    let folder = Folder {
        sizes: vec![0; count],
        coders,
        bound,
        packed,
        first_packed,
        main,
        crc: None,
    };
    folder.check()?;
    Ok(folder)
}

/// `kSubStreamsInfo`: how many substreams each of `folders` holds, their
/// sizes and their CRC-32s, at most [`Limits::entries`] of them in all.
fn substreams(
    cursor: &mut Cursor<'_>,
    folders: &[Folder],
    limits: &Limits,
) -> Result<Vec<Vec<Substream>>, Error> {
    let mut counts = vec![1_usize; folders.len()];
    let mut next = cursor.byte()?;
    if next == id::UNPACK_STREAMS {
        let mut total = 0_usize;
        for count in &mut counts {
            *count = usize::try_from(cursor.number()?).unwrap_or(usize::MAX);
            total = total.saturating_add(*count);
            if total > limits.entries {
                return Err(Error::Entries {
                    limit: limits.entries,
                });
            }
        }
        next = cursor.byte()?;
    }
    let mut sizes: Vec<Vec<u64>> = Vec::with_capacity(folders.len());
    for (folder, count) in folders.iter().zip(&counts) {
        let mut stated = Vec::with_capacity(*count);
        let mut sum = 0_u64;
        for _ in 1..*count {
            if next != id::SIZE {
                return Err(Error::Malformed(
                    "a folder of several substreams without their sizes",
                ));
            }
            let size = cursor.number()?;
            sum = sum
                .checked_add(size)
                .ok_or(Error::Malformed("substreams larger than their folder"))?;
            stated.push(size);
        }
        if *count != 0 {
            let last = folder
                .size()
                .checked_sub(sum)
                .ok_or(Error::Malformed("substreams larger than their folder"))?;
            stated.push(last);
        }
        sizes.push(stated);
    }
    if next == id::SIZE {
        next = cursor.byte()?;
    }
    // A folder of one substream whose own CRC-32 is stated has it for its
    // substream; the others' follow here.
    let unknown: usize = folders
        .iter()
        .zip(&counts)
        .map(|(folder, count)| {
            if *count == 1 && folder.crc.is_some() {
                0
            } else {
                *count
            }
        })
        .sum();
    let mut digests = vec![None; unknown].into_iter();
    if next == id::CRC {
        digests = cursor.digests(unknown)?.into_iter();
        next = cursor.byte()?;
    }
    if next != id::END {
        return Err(Error::Property {
            found: next,
            wanted: id::END,
        });
    }
    Ok(folders
        .iter()
        .zip(sizes)
        .map(|(folder, sizes)| {
            if sizes.len() == 1 && folder.crc.is_some() {
                vec![Substream {
                    size: sizes[0],
                    crc: folder.crc,
                }]
            } else {
                sizes
                    .into_iter()
                    .map(|size| Substream {
                        size,
                        crc: digests.next().flatten(),
                    })
                    .collect()
            }
        })
        .collect())
}

/// One item of `kFilesInfo` -- a file, a folder or an anti-item -- before
/// its data is placed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Item {
    /// Its name.
    pub(super) name: String,
    /// Whether it has data: no empty stream.
    pub(super) stream: bool,
    /// Whether, of no stream, it is an empty file rather than a folder.
    pub(super) empty_file: bool,
    /// Whether, of no stream, it is an anti-item.
    pub(super) anti: bool,
    /// When it was made, as a Windows `FILETIME`.
    pub(super) created: Option<u64>,
    /// When it was last read.
    pub(super) accessed: Option<u64>,
    /// When it was last written.
    pub(super) modified: Option<u64>,
    /// Its Windows attributes, with Unix's mode in their high half where
    /// bit 15 says so.
    pub(super) attributes: Option<u32>,
}

/// `kFilesInfo`'s files, at most [`Limits::entries`] of them, each name at
/// most [`Limits::name_bytes`] long.
pub(super) fn files(cursor: &mut Cursor<'_>, limits: &Limits) -> Result<Vec<Item>, Error> {
    let count = usize::try_from(cursor.number()?).unwrap_or(usize::MAX);
    if count > limits.entries {
        return Err(Error::Entries {
            limit: limits.entries,
        });
    }
    let mut files = vec![
        Item {
            stream: true,
            ..Item::default()
        };
        count
    ];
    let mut empty = 0_usize;
    loop {
        let property = cursor.byte()?;
        if property == id::END {
            break;
        }
        let length = cursor.number()?;
        let mut within = Cursor::new(cursor.take(length)?);
        match property {
            id::EMPTY_STREAM => {
                let bits = within.bits(count)?;
                empty = bits.iter().filter(|empty| **empty).count();
                for (file, empty) in files.iter_mut().zip(bits) {
                    file.stream = !empty;
                }
            }
            id::EMPTY_FILE | id::ANTI => {
                let bits = within.bits(empty)?;
                let empties = files.iter_mut().filter(|file| !file.stream);
                for (file, set) in empties.zip(bits) {
                    if property == id::EMPTY_FILE {
                        file.empty_file = set;
                    } else {
                        file.anti = set;
                    }
                }
            }
            id::NAME => names(&mut within, &mut files, limits)?,
            id::CREATED | id::ACCESSED | id::MODIFIED => {
                let times = values(&mut within, count, Cursor::u64)?;
                for (file, time) in files.iter_mut().zip(times) {
                    match property {
                        id::CREATED => file.created = time,
                        id::ACCESSED => file.accessed = time,
                        _ => file.modified = time,
                    }
                }
            }
            id::ATTRIBUTES => {
                let attributes = values(&mut within, count, Cursor::u32)?;
                for (file, attributes) in files.iter_mut().zip(attributes) {
                    file.attributes = attributes;
                }
            }
            // Padding, and the properties 7-Zip itself passes over: the
            // start position and the comment, which say nothing of a file
            // this reader hands on.
            _ => continue,
        }
        if !within.is_empty() {
            return Err(Error::Malformed("a file property longer than it states"));
        }
    }
    Ok(files)
}

/// The names of `files`, UTF-16, each ended by a 0.
fn names(cursor: &mut Cursor<'_>, files: &mut [Item], limits: &Limits) -> Result<(), Error> {
    if cursor.byte()? != 0 {
        return Err(Error::Unsupported(
            "names stated in another stream".to_owned(),
        ));
    }
    for file in files {
        let mut units = Vec::new();
        loop {
            let low = cursor.byte()?;
            let high = cursor.byte()?;
            let unit = u16::from_le_bytes([low, high]);
            if unit == 0 {
                break;
            }
            units.push(unit);
        }
        let name = String::from_utf16(&units)
            .map_err(|_| Error::Malformed("a name that is not UTF-16"))?;
        if !limits.holds_name(name.as_bytes()) {
            return Err(Error::Name {
                limit: limits.name_bytes,
            });
        }
        file.name = name;
    }
    Ok(())
}

/// `count` values each read by `value`, those `defined` says: times or
/// attributes.
fn values<'h, T>(
    cursor: &mut Cursor<'h>,
    count: usize,
    value: impl Fn(&mut Cursor<'h>) -> Result<T, Error>,
) -> Result<Vec<Option<T>>, Error> {
    let defined = cursor.defined(count)?;
    if cursor.byte()? != 0 {
        return Err(Error::Unsupported(
            "properties stated in another stream".to_owned(),
        ));
    }
    defined
        .into_iter()
        .map(|defined| defined.then(|| value(cursor)).transpose())
        .collect()
}

/// The header's properties of the archive as a whole, passed over: 7-Zip
/// writes none.
pub(super) fn archive_properties(cursor: &mut Cursor<'_>) -> Result<(), Error> {
    loop {
        if cursor.byte()? == id::END {
            return Ok(());
        }
        let length = cursor.number()?;
        cursor.take(length)?;
    }
}

#[cfg(test)]
mod tests {
    use super::{Cursor, Error};

    /// Verifies: REQ-SEC-12. Technique: partition (each length of the
    /// number). Oracle: specification (`7zFormat.txt`, "UINT64").
    #[test]
    fn a_number_takes_as_many_bytes_as_its_first_byte_s_leading_ones_say() {
        let read = |bytes: &[u8]| Cursor::new(bytes).number().ok();
        assert_eq!(read(&[0x7f]), Some(0x7f));
        assert_eq!(read(&[0x80, 0xff]), Some(0xff));
        assert_eq!(read(&[0xbf, 0xff]), Some(0x3fff));
        assert_eq!(read(&[0xc1, 0x02, 0x03]), Some(0x01_0302));
        assert_eq!(read(&[0xe0, 1, 2, 3]), Some(0x0003_0201));
        assert_eq!(
            read(&[0xfe, 1, 2, 3, 4, 5, 6, 7]),
            Some(0x0007_0605_0403_0201)
        );
        assert_eq!(
            read(&[0xff, 1, 2, 3, 4, 5, 6, 7, 8]),
            Some(0x0807_0605_0403_0201)
        );
        assert_eq!(read(&[0xff, 1, 2, 3]), None, "cut short");
        assert_eq!(read(&[]), None);
    }

    /// Verifies: REQ-SEC-12. Technique: boundary. Oracle: specification (a
    /// count is no larger than the bytes left can state).
    #[test]
    fn a_count_is_held_to_what_the_bytes_left_can_state() {
        assert_eq!(Cursor::new(&[2, 0, 0]).count(8).ok(), Some(2));
        assert!(matches!(
            Cursor::new(&[3, 0, 0]).count(8),
            Err(Error::Short)
        ));
        assert_eq!(Cursor::new(&[16, 0, 0]).count(1).ok(), Some(16));
        assert!(Cursor::new(&[17, 0, 0]).count(1).is_err());
        let mut bits = Cursor::new(&[0b1010_0000, 0b1000_0000]);
        assert_eq!(
            bits.bits(9).ok(),
            Some(vec![
                true, false, true, false, false, false, false, false, true
            ])
        );
        assert_eq!(
            Cursor::new(&[1]).defined(3).ok(),
            Some(vec![true; 3]),
            "all defined"
        );
    }
}
