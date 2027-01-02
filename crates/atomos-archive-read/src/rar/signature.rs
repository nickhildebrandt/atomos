// SPDX-License-Identifier: Apache-2.0

//! Follows `rar-reader`: `src/sfx.rs`; `libarchive`:
//! `libarchive/archive_read_support_format_rar.c`,
//! `libarchive/archive_read_support_format_rar5.c`; the search's bound a
//! constant and each candidate read within it.
//!
//! Where an archive begins: at the start of its source, or after a
//! self-extractor's executable stub, which is passed over and never run.
//! The search is made only in a source that begins with an MS-DOS (`MZ`)
//! or ELF header: it tries every sixteenth byte from the stub's start, and
//! takes the first signature whose header after it holds to its CRC, so
//! that the signature's bytes met in the stub's own code or data are passed
//! over.

use std::io::{Read, Seek, SeekFrom};

use super::{Error, Format, rar4, rar5};

/// How far after a stub's start an archive is searched for: WinRAR's
/// self-extracting modules are well below a mebibyte.
pub(crate) const SEARCHED: u64 = 4 << 20;

/// Fills `into` from `source` as far as it goes, and answers how far.
pub(crate) fn filled(source: &mut impl Read, into: &mut [u8]) -> Result<usize, Error> {
    let mut length = 0;
    while length < into.len() {
        match source.read(&mut into[length..]) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(Error::Read(error)),
        }
    }
    Ok(length)
}

/// The format whose signature `bytes` begin with, if any.
fn format_of(bytes: &[u8]) -> Option<Format> {
    if bytes.starts_with(rar5::header::SIGNATURE) {
        Some(Format::Rar5)
    } else if bytes.starts_with(rar4::header::SIGNATURE) {
        Some(Format::Rar4)
    } else {
        None
    }
}

/// The format whose signature `source` holds at `position`, if any.
pub(crate) fn at(source: &mut (impl Read + Seek), position: u64) -> Result<Option<Format>, Error> {
    source.seek(SeekFrom::Start(position))?;
    let mut head = [0u8; 8];
    let length = filled(source, &mut head)?;
    Ok(format_of(&head[..length]))
}

/// The format of the archive in `source`, whose first byte is at `base`,
/// and where its signature lies.
pub(crate) fn locate(source: &mut (impl Read + Seek), base: u64) -> Result<(Format, u64), Error> {
    source.seek(SeekFrom::Start(base))?;
    let mut head = [0u8; 8];
    let length = filled(source, &mut head)?;
    if let Some(format) = format_of(&head[..length]) {
        return Ok((format, base));
    }
    if !(head.starts_with(b"MZ") || atomos_elf::is_elf(&head)) {
        return Err(Error::Signature { searched: 0 });
    }
    // An executable: a self-extracting archive, maybe. Its search window is
    // read whole, with room past it for the last candidate's header, and
    // each signature at a sixteenth byte within it tried, the first whose
    // header holds to its CRC taken.
    let end = source.seek(SeekFrom::End(0))?;
    let window = end.saturating_sub(base).min(SEARCHED + BEYOND);
    let mut bytes = vec![0u8; usize::try_from(window).unwrap_or(usize::MAX)];
    source.seek(SeekFrom::Start(base))?;
    let length = filled(source, &mut bytes)?;
    bytes.truncate(length);
    let candidates = bytes
        .len()
        .min(usize::try_from(SEARCHED).unwrap_or(usize::MAX));
    for offset in (0..candidates).step_by(16) {
        if let Some(format) = format_of(&bytes[offset..])
            && first_header_holds(&bytes[offset..], format)
        {
            return Ok((format, base + offset as u64));
        }
    }
    Err(Error::Signature { searched: SEARCHED })
}

/// The most bytes a candidate's first header may have during the search:
/// a main header is a few dozen bytes, and a bound keeps each candidate's
/// check to what was read already -- 262,144 candidates in the window, at
/// most this many bytes each.
const CANDIDATE: usize = 4096;

/// How far past the search window its last candidate may reach: its
/// signature, its header's lead and size, and the most header there is.
const BEYOND: u64 = 16 + CANDIDATE as u64;

/// Whether the header after a signature at the start of `bytes`, found in
/// an executable, holds to its CRC, read in the bytes the search holds.
fn first_header_holds(bytes: &[u8], format: Format) -> bool {
    match format {
        Format::Rar4 => {
            let Some(head) = bytes.get(7..14) else {
                return false;
            };
            let size = usize::from(u16::from_le_bytes([head[5], head[6]]));
            if head[2] != rar4::header::MAIN
                || !(rar4::header::MAIN_SIZE..=CANDIDATE).contains(&size)
            {
                return false;
            }
            bytes.get(7..7 + size).is_some_and(|body| {
                rar4::header::checksum(&body[2..]) == u16::from_le_bytes([body[0], body[1]])
            })
        }
        Format::Rar5 => {
            let Some(lead) = bytes.get(8..12) else {
                return false;
            };
            // The header's size: a number of up to three bytes, seven bits
            // each, the last without its eighth.
            let Some(digits) = bytes
                .get(12..15.min(bytes.len()))
                .and_then(|size| size.iter().position(|byte| byte & 0x80 == 0))
                .map(|last| last + 1)
            else {
                return false;
            };
            let size = bytes[12..12 + digits]
                .iter()
                .rev()
                .fold(0usize, |size, byte| (size << 7) | usize::from(byte & 0x7f));
            if size == 0 || size > CANDIDATE {
                return false;
            }
            bytes.get(12..12 + digits + size).is_some_and(|header| {
                atomos_checksum::IEEE.checksum(header)
                    == u32::from_le_bytes([lead[0], lead[1], lead[2], lead[3]])
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CANDIDATE, Format, first_header_holds, rar4, rar5};

    /// A RAR 4 signature and a main header after it: its CRC, `kind`, no
    /// flags, `size`, and six bytes reserved, the CRC over the bytes after
    /// it.
    fn rar4_main(kind: u8, size: u16) -> Vec<u8> {
        let mut bytes = rar4::header::SIGNATURE.to_vec();
        bytes.extend([0, 0, kind, 0, 0]);
        bytes.extend(size.to_le_bytes());
        bytes.extend([0; 6]);
        let crc = rar4::header::checksum(&bytes[9..]).to_le_bytes();
        bytes[7..9].copy_from_slice(&crc);
        bytes
    }

    /// A RAR 5 signature and a header after it: its CRC, its size written
    /// as `size`, and `body`, the CRC over the size and the body.
    fn rar5_header(size: &[u8], body: &[u8]) -> Vec<u8> {
        let mut header = size.to_vec();
        header.extend_from_slice(body);
        let mut bytes = rar5::header::SIGNATURE.to_vec();
        bytes.extend(atomos_checksum::IEEE.checksum(&header).to_le_bytes());
        bytes.extend(header);
        bytes
    }

    #[test]
    fn a_rar4_candidate_holds_with_a_whole_main_header_of_its_crc_alone() {
        let main = rar4_main(rar4::header::MAIN, 13);
        let mut changed = main.clone();
        changed[7] ^= 1;
        let largest = u16::try_from(CANDIDATE + 1).expect("4097 fits a u16");
        let cases: [(&str, Vec<u8>, bool); 7] = [
            ("a main header", main.clone(), true),
            ("cut inside its head", main[..13].to_vec(), false),
            ("cut inside its body", main[..19].to_vec(), false),
            ("a file header's type", rar4_main(0x74, 13), false),
            (
                "smaller than a main header",
                rar4_main(rar4::header::MAIN, 12),
                false,
            ),
            (
                "larger than a candidate's",
                rar4_main(rar4::header::MAIN, largest),
                false,
            ),
            ("its CRC changed", changed, false),
        ];
        for (what, bytes, holds) in cases {
            assert_eq!(first_header_holds(&bytes, Format::Rar4), holds, "{what}");
        }
    }

    #[test]
    fn a_rar5_candidate_holds_with_a_whole_header_of_its_crc_alone() {
        let header = rar5_header(&[3], &[1, 0, 0]);
        let mut changed = header.clone();
        changed[8] ^= 1;
        let cases: [(&str, Vec<u8>, bool); 8] = [
            ("a main header", header.clone(), true),
            ("cut inside its CRC", header[..11].to_vec(), false),
            ("cut before its size", header[..12].to_vec(), false),
            (
                "a size whose three bytes all go on",
                rar5_header(&[0x80; 3], &[1, 0, 0]),
                false,
            ),
            ("a size of 0", rar5_header(&[0], &[]), false),
            // 4097 in two bytes, seven bits each.
            (
                "larger than a candidate's",
                rar5_header(&[0x81, 0x20], &[]),
                false,
            ),
            ("cut inside its body", rar5_header(&[4], &[1, 0, 0]), false),
            ("its CRC changed", changed, false),
        ];
        for (what, bytes, holds) in cases {
            assert_eq!(first_header_holds(&bytes, Format::Rar5), holds, "{what}");
        }
    }
}
