// SPDX-License-Identifier: Apache-2.0

//! A ZIP archive, as PKWARE's APPNOTE describes one: what OSV publishes an
//! ecosystem's records in, `all.zip`, one JSON file each.
//!
//! Read from its end, as the format is meant to be, and where it is kept
//! rather than in memory -- only its end, its central directory and one
//! file at a time are read: the end of central directory record -- and
//! ZIP64's, where an archive needs more than sixteen bits for its entries
//! or thirty-two for an offset -- the central directory's entry for each
//! file, and each file's local header, whose name has to be the
//! directory's. A file is stored or deflated; it is inflated by Debian's
//! zlib, held to the size and the CRC-32 the directory names, and never to
//! more than [`LARGEST`]. The files may not overlap -- each its own bytes,
//! before the directory -- and all of them together inflate to no more than
//! [`ALL`]: an archive cannot make one file's bytes count many times over.
//! Encrypted files, spanned archives and the other methods are refused: OSV
//! writes none of them.

use std::io::{Read, Seek, SeekFrom};

/// The most an entry may inflate to: a record of OSV is a few kilobytes,
/// the largest a few hundred.
pub const LARGEST: u64 = 64 << 20;

/// The most every entry of an archive may inflate to, all of them together:
/// Debian 13's thirty thousand records are some hundred and fifty
/// megabytes.
pub const ALL: u64 = 2 << 30;

/// The largest central directory read: Debian 13's is three megabytes.
pub const DIRECTORY: u64 = 256 << 20;

/// An archive's files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Archive {
    /// Each file, in the central directory's order.
    pub entries: Vec<Entry>,
}

/// One file of an archive, as its directory and its local header place it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its name.
    pub name: String,
    /// Whether it is deflated rather than stored.
    pub deflated: bool,
    /// Where its local header starts in the archive.
    pub local: u64,
    /// Where its bytes start in the archive.
    pub at: u64,
    /// How many bytes it takes there.
    pub compressed: u64,
    /// How large it is, inflated.
    pub size: u64,
    /// The CRC-32 of its bytes, inflated.
    pub crc32: u32,
}

/// Why an archive does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It has no end of central directory record.
    #[error("the ZIP archive has no end of central directory")]
    End,
    /// A record or a header that is cut short, or out of the archive.
    #[error("the ZIP archive's {0} is cut short or out of it")]
    Short(&'static str),
    /// A record whose signature is not its own.
    #[error("the ZIP archive's {0} is not where its directory says")]
    Signature(&'static str),
    /// An archive spanned across several disks.
    #[error("the ZIP archive is spanned across disks, which OSV writes none of")]
    Spanned,
    /// A file this reader does not read: encrypted, or compressed by a
    /// method other than deflate.
    #[error("the ZIP archive's file `{name}` is {what}, which OSV writes none of")]
    Unsupported {
        /// The file.
        name: String,
        /// What it is.
        what: &'static str,
    },
    /// A file larger than [`LARGEST`].
    #[error("the ZIP archive's file `{0}` is larger than a record is")]
    Large(String),
    /// Files that inflate to more than [`ALL`] together, or a central
    /// directory larger than [`DIRECTORY`].
    #[error("the ZIP archive holds more than OSV's archive of an ecosystem does")]
    Whole,
    /// A file whose bytes are another's too.
    #[error("the ZIP archive's file `{0}` lies over another's bytes")]
    Overlap(String),
    /// A local header whose name is not the directory's.
    #[error("the ZIP archive's file `{0}` is named otherwise where it is")]
    Name(String),
    /// A file that does not inflate, or not to what its directory says.
    #[error("the ZIP archive's file `{name}` {why}")]
    Contents {
        /// The file.
        name: String,
        /// What is wrong with it.
        why: &'static str,
    },
}

const END: u32 = 0x0605_4b50;
const END64: u32 = 0x0606_4b50;
const LOCATOR64: u32 = 0x0706_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const LOCAL: u32 = 0x0403_4b50;

/// How long a local header is before its name and its extra field.
const LOCAL_HEADER: u64 = 30;

/// A cursor over a little-endian structure.
struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
    what: &'static str,
}

impl<'a> Cursor<'a> {
    fn at(bytes: &'a [u8], at: usize, what: &'static str) -> Self {
        Self { bytes, at, what }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(length).ok_or(Error::Short(self.what))?;
        let taken = self
            .bytes
            .get(self.at..end)
            .ok_or(Error::Short(self.what))?;
        self.at = end;
        Ok(taken)
    }

    fn u16(&mut self) -> Result<u16, Error> {
        let taken = self.take(2)?;
        Ok(u16::from_le_bytes([taken[0], taken[1]]))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        let taken = self.take(4)?;
        Ok(u32::from_le_bytes([taken[0], taken[1], taken[2], taken[3]]))
    }

    fn u64(&mut self) -> Result<u64, Error> {
        let low = u64::from(self.u32()?);
        Ok(low | (u64::from(self.u32()?) << 32))
    }

    fn signed(&mut self, signature: u32) -> Result<(), Error> {
        if self.u32()? == signature {
            Ok(())
        } else {
            Err(Error::Signature(self.what))
        }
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
    input
        .seek(SeekFrom::Start(at))
        .map_err(|_| Error::Short(what))?;
    let mut bytes = Vec::new();
    input
        .take(length)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Short(what))?;
    if bytes.len() as u64 == length {
        Ok(bytes)
    } else {
        Err(Error::Short(what))
    }
}

/// The archive `input` holds: its end, its central directory and each
/// file's local header read; no file's bytes.
///
/// # Errors
///
/// [`Error`], for an archive this reader does not read.
pub fn read(input: &mut (impl Read + Seek)) -> Result<Archive, Error> {
    let length = input.seek(SeekFrom::End(0)).map_err(|_| Error::End)?;
    // The end record is 22 bytes and a comment of up to 65535 after it.
    let tail_at = length.saturating_sub(22 + 0xffff);
    let tail = bytes_at(input, tail_at, length - tail_at, "end of central directory")?;
    let end = (0..=tail.len().saturating_sub(22))
        .rev()
        .find(|&at| tail[at..].starts_with(&END.to_le_bytes()))
        .ok_or(Error::End)?;
    let mut record = Cursor::at(&tail, end + 4, "end of central directory");
    let (disk, directory_disk) = (record.u16()?, record.u16()?);
    let _ = record.u16()?;
    let mut count = u64::from(record.u16()?);
    let mut size = u64::from(record.u32()?);
    let mut offset = u64::from(record.u32()?);
    if disk != 0 || directory_disk != 0 {
        return Err(Error::Spanned);
    }
    if count == 0xffff || size == 0xffff_ffff || offset == 0xffff_ffff {
        let end_at = tail_at + end as u64;
        let locator_at = end_at
            .checked_sub(20)
            .ok_or(Error::Short("ZIP64 locator"))?;
        let locator = bytes_at(input, locator_at, 20, "ZIP64 locator")?;
        let mut locator = Cursor::at(&locator, 0, "ZIP64 locator");
        locator.signed(LOCATOR64)?;
        let _ = locator.u32()?;
        let at = locator.u64()?;
        let record = bytes_at(input, at, 56, "ZIP64 end of central directory")?;
        let mut record = Cursor::at(&record, 0, "ZIP64 end of central directory");
        record.signed(END64)?;
        let _ = record.take(8 + 2 + 2 + 4 + 4 + 8)?;
        count = record.u64()?;
        size = record.u64()?;
        offset = record.u64()?;
    }
    if size > DIRECTORY {
        return Err(Error::Whole);
    }
    if offset.checked_add(size).is_none_or(|end| end > length) {
        return Err(Error::Short("central directory"));
    }
    let directory = bytes_at(input, offset, size, "central directory")?;
    let mut cursor = Cursor::at(&directory, 0, "central directory");
    let mut entries = Vec::new();
    let mut inflated = 0u64;
    for _ in 0..count {
        let entry = entry(input, &mut cursor, offset)?;
        inflated = inflated.saturating_add(entry.size);
        if inflated > ALL {
            return Err(Error::Whole);
        }
        entries.push(entry);
    }
    apart(&entries)?;
    Ok(Archive { entries })
}

/// Whether every file's local header and bytes are its own: no two lie
/// over each other.
fn apart(entries: &[Entry]) -> Result<(), Error> {
    let mut placed: Vec<&Entry> = entries.iter().collect();
    placed.sort_by_key(|entry| entry.local);
    for pair in placed.windows(2) {
        let (one, next) = (pair[0], pair[1]);
        if next.local < one.at + one.compressed {
            return Err(Error::Overlap(next.name.clone()));
        }
    }
    Ok(())
}

/// The next entry of the central directory at `cursor`, its file found in
/// `input` before the directory, which starts at `directory`.
fn entry(
    input: &mut (impl Read + Seek),
    cursor: &mut Cursor<'_>,
    directory: u64,
) -> Result<Entry, Error> {
    cursor.signed(CENTRAL)?;
    let _ = cursor.take(4)?;
    let flags = cursor.u16()?;
    let method = cursor.u16()?;
    let _ = cursor.take(4)?;
    let crc32 = cursor.u32()?;
    let mut compressed = u64::from(cursor.u32()?);
    let mut size = u64::from(cursor.u32()?);
    let (name_length, extra_length, comment_length) = (cursor.u16()?, cursor.u16()?, cursor.u16()?);
    let _ = cursor.take(2 + 2 + 4)?;
    let mut local = u64::from(cursor.u32()?);
    let name = String::from_utf8_lossy(cursor.take(usize::from(name_length))?).into_owned();
    let mut extra = Cursor::at(cursor.take(usize::from(extra_length))?, 0, "extra field");
    let _ = cursor.take(usize::from(comment_length))?;
    // ZIP64's extra field holds, in this order, each value its slot above
    // says is too large for it.
    while let (Ok(tag), Ok(length)) = (extra.u16(), extra.u16()) {
        let mut field = Cursor::at(extra.take(usize::from(length))?, 0, "ZIP64 extra field");
        if tag == 1 {
            for value in [&mut size, &mut compressed, &mut local] {
                if *value == 0xffff_ffff {
                    *value = field.u64()?;
                }
            }
        }
    }
    let unsupported = |what| Error::Unsupported {
        name: name.clone(),
        what,
    };
    if flags & 1 != 0 {
        return Err(unsupported("encrypted"));
    }
    let deflated = match method {
        0 => false,
        8 => true,
        _ => return Err(unsupported("compressed by a method other than deflate")),
    };
    if size > LARGEST || compressed > LARGEST {
        return Err(Error::Large(name));
    }
    let header = bytes_at(input, local, LOCAL_HEADER, "local header")?;
    let mut header = Cursor::at(&header, 0, "local header");
    header.signed(LOCAL)?;
    let _ = header.take(22)?;
    let (local_name, local_extra) = (header.u16()?, header.u16()?);
    let named_at = local + LOCAL_HEADER;
    if bytes_at(input, named_at, u64::from(local_name), "local header")? != name.as_bytes() {
        return Err(Error::Name(name));
    }
    let at = named_at + u64::from(local_name) + u64::from(local_extra);
    if at + compressed > directory {
        return Err(Error::Short("file"));
    }
    Ok(Entry {
        name,
        deflated,
        local,
        at,
        compressed,
        size,
        crc32,
    })
}

impl Entry {
    /// Its bytes from `input`, the archive it was read from, inflated
    /// where they are deflated, and held to the size and the CRC-32 the
    /// directory names.
    ///
    /// # Errors
    ///
    /// [`Error::Short`], where its bytes are not there; [`Error::Contents`],
    /// for a file that does not inflate or not to what the directory says.
    pub fn contents(&self, input: &mut (impl Read + Seek)) -> Result<Vec<u8>, Error> {
        let failed = |why| Error::Contents {
            name: self.name.clone(),
            why,
        };
        let data = bytes_at(input, self.at, self.compressed, "file")?;
        let bytes = if self.deflated {
            let mut out = Vec::new();
            flate2::read::DeflateDecoder::new(data.as_slice())
                .take(self.size + 1)
                .read_to_end(&mut out)
                .map_err(|_| failed("does not inflate"))?;
            out
        } else {
            data
        };
        if bytes.len() as u64 != self.size {
            return Err(failed("is not the size its directory names"));
        }
        let mut crc = flate2::Crc::new();
        crc.update(&bytes);
        if crc.sum() != self.crc32 {
            return Err(failed("is not the CRC-32 its directory names"));
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use proptest::prelude::{any, proptest};

    use super::{Archive, Error, LARGEST};

    /// An archive's file on a disk that fails: at seeking (`Seeking`), at
    /// reading (`Reading`), or that ends before it said it would (`Ending`).
    enum Failing {
        Seeking,
        Reading,
        Ending,
    }

    impl std::io::Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            match self {
                Self::Reading => Err(std::io::Error::other("an unreadable sector")),
                Self::Seeking | Self::Ending => Ok(0),
            }
        }
    }

    impl std::io::Seek for Failing {
        fn seek(&mut self, _: std::io::SeekFrom) -> std::io::Result<u64> {
            match self {
                Self::Seeking => Err(std::io::Error::other("an unreadable sector")),
                Self::Reading | Self::Ending => Ok(0),
            }
        }
    }

    #[test]
    fn a_file_that_fails_or_ends_early_beneath_the_reader_is_short() {
        for mut failing in [Failing::Seeking, Failing::Reading, Failing::Ending] {
            let refused = super::bytes_at(&mut failing, 4, 8, "file").expect_err("not there");
            assert_eq!(refused, Error::Short("file"));
        }
    }

    /// The archive `bytes` hold.
    fn read(bytes: &[u8]) -> Result<Archive, Error> {
        super::read(&mut std::io::Cursor::new(bytes))
    }

    /// What `entry` of the archive `bytes` holds.
    fn contents(bytes: &[u8], entry: &super::Entry) -> Result<Vec<u8>, Error> {
        entry.contents(&mut std::io::Cursor::new(bytes))
    }

    /// A file to put in an archive: its name, its contents, whether it is
    /// deflated.
    type File<'a> = (&'a str, &'a [u8], bool);

    /// An archive of `files` as APPNOTE lays one out, in ZIP64's form where
    /// `zip64` says so -- every size and offset in its extra field and its
    /// own end record -- and `comment` after its end.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a test's archive is small: every size and count fits the field ZIP gives it"
    )]
    fn archive(files: &[File<'_>], zip64: bool, comment: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, contents, deflated) in files {
            let mut crc = flate2::Crc::new();
            crc.update(contents);
            let data = if *deflated {
                let mut encoder =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
                encoder.write_all(contents).expect("deflated");
                encoder.finish().expect("deflated")
            } else {
                contents.to_vec()
            };
            let offset = out.len() as u64;
            let method: u16 = if *deflated { 8 } else { 0 };
            let (size, compressed) = (contents.len() as u64, data.len() as u64);
            let small = |value: u64| if zip64 { 0xffff_ffff } else { value as u32 };
            // The first entry's offset, nought, fits its slot: as a writer
            // does, ZIP64's field holds only what does not -- after another
            // field, Info-ZIP's time stamp, which a reader passes over.
            let offset_fits = !zip64 || offset == 0;
            let mut extra = Vec::new();
            if zip64 {
                extra.extend(0x5455u16.to_le_bytes());
                extra.extend(5u16.to_le_bytes());
                extra.extend([1, 0, 0, 0, 0]);
                extra.extend(1u16.to_le_bytes());
                extra.extend((if offset_fits { 16u16 } else { 24 }).to_le_bytes());
                extra.extend(size.to_le_bytes());
                extra.extend(compressed.to_le_bytes());
                if !offset_fits {
                    extra.extend(offset.to_le_bytes());
                }
            }
            out.extend(0x0403_4b50u32.to_le_bytes());
            out.extend([20, 0, 0, 0]);
            out.extend(method.to_le_bytes());
            out.extend([0; 4]);
            out.extend(crc.sum().to_le_bytes());
            out.extend((compressed as u32).to_le_bytes());
            out.extend((size as u32).to_le_bytes());
            out.extend((name.len() as u16).to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend(name.as_bytes());
            out.extend(&data);
            central.extend(0x0201_4b50u32.to_le_bytes());
            central.extend([20, 0, 20, 0, 0, 0]);
            central.extend(method.to_le_bytes());
            central.extend([0; 4]);
            central.extend(crc.sum().to_le_bytes());
            central.extend(small(compressed).to_le_bytes());
            central.extend(small(size).to_le_bytes());
            central.extend((name.len() as u16).to_le_bytes());
            central.extend((extra.len() as u16).to_le_bytes());
            central.extend([0; 2 + 2 + 2 + 4]);
            central.extend(
                (if offset_fits {
                    offset as u32
                } else {
                    0xffff_ffff
                })
                .to_le_bytes(),
            );
            central.extend(name.as_bytes());
            central.extend(&extra);
        }
        let (offset, size, count) = (out.len() as u64, central.len() as u64, files.len() as u64);
        out.extend(&central);
        if zip64 {
            let at = out.len() as u64;
            out.extend(0x0606_4b50u32.to_le_bytes());
            out.extend(44u64.to_le_bytes());
            out.extend([45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend(count.to_le_bytes());
            out.extend(count.to_le_bytes());
            out.extend(size.to_le_bytes());
            out.extend(offset.to_le_bytes());
            out.extend(0x0706_4b50u32.to_le_bytes());
            out.extend(0u32.to_le_bytes());
            out.extend(at.to_le_bytes());
            out.extend(1u32.to_le_bytes());
        }
        let (count, size, offset) = if zip64 {
            (0xffff, 0xffff_ffff, 0xffff_ffff)
        } else {
            (count as u16, size as u32, offset as u32)
        };
        out.extend(0x0605_4b50u32.to_le_bytes());
        out.extend([0; 4]);
        out.extend(count.to_le_bytes());
        out.extend(count.to_le_bytes());
        out.extend(size.to_le_bytes());
        out.extend(offset.to_le_bytes());
        out.extend((comment.len() as u16).to_le_bytes());
        out.extend(comment);
        out
    }

    const FILES: [File<'static>; 2] = [
        ("CVE-2024-6387.json", b"{\"id\": \"CVE-2024-6387\"}", true),
        ("CVE-2002-0391.json", b"{\"id\": \"CVE-2002-0391\"}", false),
    ];

    #[test]
    fn an_archive_is_read_whole_in_both_its_forms() {
        for (zip64, comment) in [(false, &b""[..]), (true, b"a comment")] {
            let bytes = archive(&FILES, zip64, comment);
            let read = read(&bytes).expect("an archive");
            assert_eq!(read.entries.len(), 2, "zip64: {zip64}");
            for (entry, (name, inside, deflated)) in read.entries.iter().zip(FILES) {
                assert_eq!((entry.name.as_str(), entry.deflated), (name, deflated));
                assert_eq!(contents(&bytes, entry).expect("its contents"), inside);
            }
        }
        assert_eq!(read(&archive(&[], false, b"")).expect("empty").entries, []);
    }

    #[test]
    fn what_this_reader_does_not_read_is_refused_naming_it() {
        let good = archive(&FILES, false, b"");
        let end = good.len() - 22;
        assert_eq!(read(b"PK"), Err(Error::End));
        // The directory's offset beyond the archive.
        let mut far = good.clone();
        far[end + 16..end + 20].copy_from_slice(&u32::MAX.wrapping_sub(1).to_le_bytes());
        assert_eq!(read(&far), Err(Error::Short("central directory")));
        // Another disk.
        let mut spanned = good.clone();
        spanned[end + 4] = 1;
        assert_eq!(read(&spanned), Err(Error::Spanned));
        // The directory's first entry not where it says.
        let mut moved = good.clone();
        let directory =
            u32::from_le_bytes(good[end + 16..end + 20].try_into().expect("four")) as usize;
        moved[directory] = b'Q';
        assert_eq!(read(&moved), Err(Error::Signature("central directory")));
        // Encrypted, and another method.
        let mut encrypted = good.clone();
        encrypted[directory + 8] = 1;
        assert!(matches!(
            read(&encrypted),
            Err(Error::Unsupported {
                what: "encrypted",
                ..
            })
        ));
        let mut bzip2 = good.clone();
        bzip2[directory + 10] = 12;
        assert!(matches!(read(&bzip2), Err(Error::Unsupported { .. })));
        // Larger than a record.
        let mut large = good.clone();
        large[directory + 24..directory + 28]
            .copy_from_slice(&(u32::try_from(LARGEST).expect("small") + 1).to_le_bytes());
        assert_eq!(
            read(&large),
            Err(Error::Large("CVE-2024-6387.json".to_owned()))
        );
        // A local header named otherwise, and none where it is said.
        let mut renamed = good.clone();
        renamed[30] = b'X';
        assert_eq!(
            read(&renamed),
            Err(Error::Name("CVE-2024-6387.json".to_owned()))
        );
        let mut unheaded = good.clone();
        unheaded[0] = b'X';
        assert_eq!(read(&unheaded), Err(Error::Signature("local header")));
        // ZIP64's locator missing.
        let mut lost = archive(&FILES, true, b"");
        let end64 = lost.len() - 22;
        lost[end64 - 20] = 0;
        assert_eq!(read(&lost), Err(Error::Signature("ZIP64 locator")));
        let mut short = vec![0; 3];
        short.extend(&good[end..]);
        short[3 + 10..3 + 12].copy_from_slice(&0xffffu16.to_le_bytes());
        assert_eq!(read(&short), Err(Error::Short("ZIP64 locator")));
        for refused in [
            Error::End,
            Error::Short("x"),
            Error::Contents {
                name: "n".to_owned(),
                why: "w",
            },
        ] {
            assert_ne!(refused.to_string(), "");
        }
    }

    #[test]
    fn files_that_lie_over_each_other_or_inflate_to_too_much_are_refused() {
        let good = archive(&FILES, false, b"");
        let end = good.len() - 22;
        let directory =
            u32::from_le_bytes(good[end + 16..end + 20].try_into().expect("four")) as usize;
        let second = directory + 46 + FILES[0].0.len();
        // The second entry of the directory names the first file's header:
        // its bytes would be read twice.
        let mut twice = good.clone();
        twice[second + 42..second + 46].copy_from_slice(&0u32.to_le_bytes());
        twice[second + 46..second + 46 + FILES[1].0.len()].copy_from_slice(FILES[0].0.as_bytes());
        assert_eq!(
            read(&twice),
            Err(Error::Overlap("CVE-2024-6387.json".to_owned()))
        );
        // A file whose bytes run into the directory.
        let mut long = good.clone();
        long[second + 20..second + 24].copy_from_slice(&1000u32.to_le_bytes());
        assert_eq!(read(&long), Err(Error::Short("file")));
        // A directory larger than any OSV writes.
        let mut vast = good.clone();
        vast[end + 12..end + 16]
            .copy_from_slice(&(u32::try_from(super::DIRECTORY).expect("small") + 1).to_le_bytes());
        assert_eq!(read(&vast), Err(Error::Whole));
        // Files each within a record's size, and more than an archive's
        // worth together.
        let names: Vec<String> = (0..33).map(|at| format!("{at:02}.json")).collect();
        let files: Vec<File<'_>> = names
            .iter()
            .map(|name| (name.as_str(), &b"{}"[..], false))
            .collect();
        let mut many = archive(&files, false, b"");
        let end = many.len() - 22;
        let mut at =
            u32::from_le_bytes(many[end + 16..end + 20].try_into().expect("four")) as usize;
        for _ in 0..33 {
            many[at + 24..at + 28]
                .copy_from_slice(&u32::try_from(LARGEST).expect("small").to_le_bytes());
            at += 46 + 7;
        }
        assert_eq!(read(&many), Err(Error::Whole));
        assert!(Error::Whole.to_string().contains("more than OSV's archive"));
    }

    #[test]
    fn a_file_is_held_to_the_size_and_the_checksum_its_directory_names() {
        let good = archive(&FILES, false, b"");
        let read = read(&good).expect("an archive");
        let mut wrong = read.entries[1].clone();
        wrong.crc32 ^= 1;
        assert!(contents(&good, &wrong).is_err_and(|error| error.to_string().contains("CRC-32")));
        let mut wrong = read.entries[0].clone();
        wrong.size += 1;
        assert!(contents(&good, &wrong).is_err_and(|error| error.to_string().contains("size")));
        let mut wrong = read.entries[1].clone();
        wrong.deflated = true;
        assert!(contents(&good, &wrong).is_err_and(|error| error.to_string().contains("inflate")));
    }

    proptest! {
        #[test]
        fn any_bytes_end_in_an_archive_or_its_error(bytes in any::<Vec<u8>>()) {
            if let Ok(archive) = read(&bytes) {
                for entry in &archive.entries {
                    let _ = contents(&bytes, entry);
                }
            }
        }

        #[test]
        fn every_file_put_in_comes_out_as_it_went_in(
            inside in proptest::collection::vec(any::<Vec<u8>>(), 0..5), zip64 in any::<bool>()
        ) {
            let names: Vec<String> = (0..inside.len()).map(|at| format!("{at}.json")).collect();
            let files: Vec<File<'_>> = names
                .iter()
                .zip(&inside)
                .enumerate()
                .map(|(at, (name, bytes))| (name.as_str(), bytes.as_slice(), at % 2 == 0))
                .collect();
            let bytes = archive(&files, zip64, b"");
            let read = read(&bytes).expect("an archive");
            for (entry, went) in read.entries.iter().zip(&inside) {
                proptest::prop_assert_eq!(&contents(&bytes, entry).expect("its contents"), went);
            }
        }
    }
}
