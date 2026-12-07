// SPDX-License-Identifier: Apache-2.0

//! Reading a zip archive: what Bun's release is published as (Q-168).
//!
//! The narrowest reading that takes what such an archive holds, and nothing
//! of zip's long tail: the central directory found by its end record, each
//! entry's local header checked against it, an entry stored or deflated --
//! the two methods a release is written with -- and its CRC-32 held to the
//! one written. No ZIP64, no encryption, no spanning, no data descriptor
//! read: an archive that needs any of them is refused, saying which. Every
//! size is bounded before anything is allocated, as the archive comes from
//! the internet; that it is the archive the project published is the
//! signature's to say, before this reads it.

use std::io::Read as _;

/// The most an entry may hold once inflated: Bun's binary is about a tenth
/// of this.
const LARGEST_ENTRY: u64 = 1 << 30;

/// The signatures of the records this reads.
const END: u32 = 0x0605_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const LOCAL: u32 = 0x0403_4b50;

/// The end record's size without its comment, and the most a comment may
/// be: where the end record is looked for.
const END_SIZE: usize = 22;
const LONGEST_COMMENT: usize = 0xffff;

/// One file of an archive: its path, whether the archive marks it
/// executable, and what it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The path as the archive writes it, `/` between its parts.
    pub path: String,
    /// Whether the mode the archive records for it -- the high half of its
    /// external attributes, where it was made on Unix -- lets its owner run
    /// it.
    pub executable: bool,
    /// What it holds.
    pub contents: Vec<u8>,
}

/// Why an archive is not one this reads.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("a zip archive {0}")]
pub struct Error(String);

/// Every file in `archive`, in the order its central directory lists them;
/// a directory's entry is left out.
///
/// # Errors
///
/// [`Error`] for an archive that is not one, or one that needs what this
/// does not read.
pub fn entries(archive: &[u8]) -> Result<Vec<Entry>, Error> {
    let end = end_record(archive)?;
    let count = usize::from(u16_at(archive, end + 10)?);
    let size = usize::try_from(u32_at(archive, end + 12)?).map_err(|_| too_large())?;
    let offset = usize::try_from(u32_at(archive, end + 16)?).map_err(|_| too_large())?;
    if u16_at(archive, end + 4)? != 0 || u16_at(archive, end + 6)? != 0 {
        return Err(Error("that spans disks".to_owned()));
    }
    // A count of 16 bits whose largest value means ZIP64: never more than
    // 65,534 entries here.
    if count == 0xffff || size == 0xffff_ffff || offset == 0xffff_ffff {
        return Err(Error("in ZIP64".to_owned()));
    }
    if offset.checked_add(size).is_none_or(|ends| ends > end) {
        return Err(Error(
            "whose central directory is not before its end".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(count);
    let mut at = offset;
    for _ in 0..count {
        if u32_at(archive, at)? != CENTRAL {
            return Err(Error("whose central directory is broken".to_owned()));
        }
        let flags = u16_at(archive, at + 8)?;
        let method = u16_at(archive, at + 10)?;
        let crc = u32_at(archive, at + 16)?;
        let packed = u64::from(u32_at(archive, at + 20)?);
        let unpacked = u64::from(u32_at(archive, at + 24)?);
        let name = usize::from(u16_at(archive, at + 28)?);
        let extra = usize::from(u16_at(archive, at + 30)?);
        let comment = usize::from(u16_at(archive, at + 32)?);
        let made_on = u16_at(archive, at + 4)? >> 8;
        let attributes = u32_at(archive, at + 38)?;
        let local = usize::try_from(u32_at(archive, at + 42)?).map_err(|_| too_large())?;
        let path = std::str::from_utf8(slice(archive, at + 46, name)?)
            .map_err(|_| Error("with a path that is not UTF-8".to_owned()))?
            .to_owned();
        at = at + 46 + name + extra + comment;
        if flags & 0x0001 != 0 {
            return Err(Error(format!("with {path} encrypted")));
        }
        if unpacked > LARGEST_ENTRY || packed > LARGEST_ENTRY {
            return Err(Error(format!("with {path} larger than this reads")));
        }
        if path.ends_with('/') {
            continue;
        }
        let contents = read_entry(archive, local, (&path, method, crc), (packed, unpacked))?;
        // 3 is Unix, whose mode is the attributes' high half.
        let executable = made_on == 3 && (attributes >> 16) & 0o100 != 0;
        out.push(Entry {
            path,
            executable,
            contents,
        });
    }
    Ok(out)
}

/// What the entry `path` whose local header is at `local` holds, inflated by
/// `method` and held to `crc`, `packed` bytes in the archive and `unpacked`
/// once read.
fn read_entry(
    archive: &[u8],
    local: usize,
    (path, method, crc): (&str, u16, u32),
    (packed, unpacked): (u64, u64),
) -> Result<Vec<u8>, Error> {
    if u32_at(archive, local)? != LOCAL {
        return Err(Error(format!(
            "whose header of {path} is not where it says"
        )));
    }
    let name = usize::from(u16_at(archive, local + 26)?);
    let extra = usize::from(u16_at(archive, local + 28)?);
    let packed = usize::try_from(packed).map_err(|_| too_large())?;
    let data = slice(archive, local + 30 + name + extra, packed)?;
    let unpacked = usize::try_from(unpacked).map_err(|_| too_large())?;
    let contents = match method {
        0 => data.to_vec(),
        8 => {
            let mut out = Vec::with_capacity(unpacked);
            let read = flate2::read::DeflateDecoder::new(data)
                .take(u64::try_from(unpacked).map_err(|_| too_large())? + 1)
                .read_to_end(&mut out);
            read.map_err(|error| Error(format!("whose {path} does not inflate: {error}")))?;
            out
        }
        other => return Err(Error(format!("with {path} packed by method {other}"))),
    };
    if contents.len() != unpacked {
        return Err(Error(format!(
            "whose {path} is {} bytes where it says {unpacked}",
            contents.len()
        )));
    }
    if crc32(&contents) != crc {
        return Err(Error(format!("whose {path} does not match its CRC-32")));
    }
    Ok(contents)
}

/// Where the end of the central directory record starts: the last place its
/// signature is, within a comment's length of the end.
fn end_record(archive: &[u8]) -> Result<usize, Error> {
    if archive.len() < END_SIZE {
        return Err(Error("too short to be one".to_owned()));
    }
    let earliest = archive.len().saturating_sub(END_SIZE + LONGEST_COMMENT);
    (earliest..=archive.len() - END_SIZE)
        .rev()
        .find(|at| u32_at(archive, *at).is_ok_and(|signature| signature == END))
        .ok_or_else(|| Error("with no end to its central directory".to_owned()))
}

/// `length` bytes of `archive` from `at`.
fn slice(archive: &[u8], at: usize, length: usize) -> Result<&[u8], Error> {
    at.checked_add(length)
        .and_then(|end| archive.get(at..end))
        .ok_or_else(|| Error("that ends before what it holds".to_owned()))
}

/// The little-endian 16 bits at `at`.
fn u16_at(archive: &[u8], at: usize) -> Result<u16, Error> {
    let bytes = slice(archive, at, 2)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

/// The little-endian 32 bits at `at`.
fn u32_at(archive: &[u8], at: usize) -> Result<u32, Error> {
    let bytes = slice(archive, at, 4)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// What an archive too large for this machine's addresses is.
fn too_large() -> Error {
    Error("larger than this machine addresses".to_owned())
}

/// The CRC-32 zip writes (ISO 3309, reflected, 0xEDB88320).
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::{Entry, Error, crc32, entries};

    /// An archive of `files`, each stored or deflated, written as `zip`
    /// writes one on Unix: a local header and its data each, then the central
    /// directory, then its end.
    fn archive(files: &[(&str, &[u8], bool, u32)]) -> Vec<u8> {
        use std::io::Write as _;
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (path, contents, deflated, mode) in files {
            let packed = if *deflated {
                let mut encoder =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
                encoder.write_all(contents).expect("deflated");
                encoder.finish().expect("deflated")
            } else {
                contents.to_vec()
            };
            let method: u16 = if *deflated { 8 } else { 0 };
            let offset = u32::try_from(out.len()).expect("small");
            let crc = crc32(contents);
            let name = u16::try_from(path.len()).expect("short");
            let sizes = [
                u32::try_from(packed.len()).expect("small"),
                u32::try_from(contents.len()).expect("small"),
            ];
            out.extend(0x0403_4b50_u32.to_le_bytes());
            out.extend([20, 0, 0, 0]);
            out.extend(method.to_le_bytes());
            out.extend([0; 4]);
            out.extend(crc.to_le_bytes());
            out.extend(sizes[0].to_le_bytes());
            out.extend(sizes[1].to_le_bytes());
            out.extend(name.to_le_bytes());
            out.extend([0, 0]);
            out.extend(path.as_bytes());
            out.extend(&packed);
            central.extend(0x0201_4b50_u32.to_le_bytes());
            central.extend([20, 3, 20, 0, 0, 0]);
            central.extend(method.to_le_bytes());
            central.extend([0; 4]);
            central.extend(crc.to_le_bytes());
            central.extend(sizes[0].to_le_bytes());
            central.extend(sizes[1].to_le_bytes());
            central.extend(name.to_le_bytes());
            central.extend([0; 8]);
            central.extend((mode << 16).to_le_bytes());
            central.extend(offset.to_le_bytes());
            central.extend(path.as_bytes());
        }
        let at = u32::try_from(out.len()).expect("small");
        let count = u16::try_from(files.len()).expect("few");
        let size = u32::try_from(central.len()).expect("small");
        out.extend(&central);
        out.extend(0x0605_4b50_u32.to_le_bytes());
        out.extend([0; 4]);
        out.extend(count.to_le_bytes());
        out.extend(count.to_le_bytes());
        out.extend(size.to_le_bytes());
        out.extend(at.to_le_bytes());
        out.extend([0, 0]);
        out
    }

    #[test]
    fn what_a_release_holds_is_read_with_whether_it_runs() {
        let program = b"\x7fELF and the rest of a program".repeat(100);
        let read = entries(&archive(&[
            ("bun-linux-x64/", b"", false, 0o40755),
            ("bun-linux-x64/bun", &program, true, 0o100_755),
            ("bun-linux-x64/LICENSE", b"MIT\n", false, 0o100_644),
        ]))
        .expect("read");
        assert_eq!(
            read,
            [
                Entry {
                    path: "bun-linux-x64/bun".to_owned(),
                    executable: true,
                    contents: program,
                },
                Entry {
                    path: "bun-linux-x64/LICENSE".to_owned(),
                    executable: false,
                    contents: b"MIT\n".to_vec(),
                },
            ]
        );
    }

    #[test]
    fn an_archive_that_is_broken_or_more_than_this_reads_is_refused() {
        let good = archive(&[("a", b"contents", true, 0o100_644)]);
        let refused = |bytes: &[u8]| entries(bytes).expect_err("refused").to_string();
        assert!(refused(b"PK").contains("too short"));
        assert!(refused(&[0; 64]).contains("no end"));
        // A byte of its data changed: its CRC-32 says so.
        let mut changed = good.clone();
        changed[33] ^= 0xff;
        let why = refused(&changed);
        assert!(why.contains("CRC-32") || why.contains("inflate"), "{why}");
        // Encrypted.
        let mut encrypted = good.clone();
        let central = good.len() - 22 - (46 + 1);
        encrypted[central + 8] = 1;
        assert!(refused(&encrypted).contains("encrypted"));
        // Packed by a method this does not read.
        let mut other = good.clone();
        other[central + 10] = 12;
        assert!(refused(&other).contains("method 12"));
        // Cut short.
        assert!(entries(&good[..good.len() - 30]).is_err());
        assert_eq!(
            entries(&archive(&[])).expect("an empty one"),
            Vec::<Entry>::new()
        );
        let _: Error = entries(b"").expect_err("nothing");
    }

    #[test]
    fn each_field_out_of_its_place_is_refused_by_what_it_says() {
        let good = archive(&[("a", b"contents", false, 0o100_644)]);
        let end = good.len() - 22;
        let central = end - (46 + 1);
        let spoilt = |at: usize, bytes: &[u8]| {
            let mut spoilt = good.clone();
            spoilt[at..at + bytes.len()].copy_from_slice(bytes);
            entries(&spoilt).expect_err("refused").to_string()
        };
        for (why, at, bytes) in [
            ("that spans disks", end + 4, &[1, 0][..]),
            ("in ZIP64", end + 10, &[0xff, 0xff]),
            (
                "whose central directory is not before its end",
                end + 16,
                &[0xff, 0xff, 0, 0],
            ),
            ("whose central directory is broken", central, &[0]),
            ("with a path that is not UTF-8", central + 46, &[0xff]),
            (
                "with a larger than this reads",
                central + 24,
                &[1, 0, 0, 0x40],
            ),
            ("whose header of a is not where it says", central + 42, &[1]),
            ("whose a is 8 bytes where it says 9", central + 24, &[9]),
            (
                "that ends before what it holds",
                central + 28,
                &[0xff, 0x7f],
            ),
        ] {
            assert_eq!(spoilt(at, bytes), format!("a zip archive {why}"));
        }
    }

    #[test]
    fn the_crc_is_zip_s() {
        // The check value of CRC-32 as ISO 3309 has it.
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }
}
