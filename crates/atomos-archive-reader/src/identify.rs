// SPDX-License-Identifier: GPL-3.0-or-later

//! An archive's format, told by its content: the magic numbers of its
//! compression and of its container, read from its first bytes and, after
//! a compression, from the first bytes of what it holds; by the name the
//! engine says only where the bytes say nothing -- raw LZMA, which has no
//! magic number, and a tar archive holding nothing, whose first block is
//! its end.

use std::io::{self, Read, Seek, SeekFrom};

use atomos_archive_decoder::Encoding;
use atomos_archive_manager_model::format::{Compression, Container, Format};

use crate::decoding;

/// The format of the archive `source` holds, `named` the one its name
/// says: read from its start, and left there.
///
/// # Errors
///
/// What reading `source` said, and `None` for a stream of no format the
/// reader reads.
pub(crate) fn identified(
    source: &mut (impl Read + Seek),
    named: Option<Format>,
) -> Result<Option<Format>, io::Error> {
    source.seek(SeekFrom::Start(0))?;
    let head = first_block(&mut *source)?;
    let tar = |block: &[u8]| {
        is_tar(block)
            || (is_end(block) && named.is_some_and(|format| format.container == Container::Tar))
    };
    source.seek(SeekFrom::Start(0))?;
    if is_zip(&head) {
        return Ok(Some(Format {
            container: Container::Zip,
            compression: Compression::None,
        }));
    }
    if head.starts_with(&atomos_archive_read::sevenz::SIGNATURE) {
        return Ok(Some(Format {
            container: Container::SevenZ,
            compression: Compression::None,
        }));
    }
    let compression = match compression_of(&head) {
        Some(compression) => compression,
        None if tar(&head) => {
            return Ok(Some(Format {
                container: Container::Tar,
                compression: Compression::None,
            }));
        }
        None => match named {
            Some(format) if format.compression == Compression::Lzma => Compression::Lzma,
            _ => return Ok(None),
        },
    };
    source.seek(SeekFrom::Start(0))?;
    let decoded = first_block(decoding::decoder(
        compression,
        &mut *source,
        decoding::STREAMED,
    ))?;
    source.seek(SeekFrom::Start(0))?;
    let container = if tar(&decoded) {
        Container::Tar
    } else {
        Container::Single
    };
    Ok(Some(Format {
        container,
        compression,
    }))
}

/// The first block of a stream, or all of it where it is shorter.
fn first_block(reader: impl Read) -> Result<Vec<u8>, io::Error> {
    let mut block = Vec::with_capacity(BLOCK);
    reader
        .take(u64::try_from(BLOCK).unwrap_or(u64::MAX))
        .read_to_end(&mut block)?;
    Ok(block)
}

/// The compression the first bytes of a stream say, by atomos's one table
/// of them ([`Encoding::of`]); nothing for a stream none says, which may be
/// a plain tar archive or raw LZMA.
#[must_use]
fn compression_of(head: &[u8]) -> Option<Compression> {
    compression(Encoding::of(head)?)
}

/// The compression of a tar archive the Archive Manager reads that
/// `encoding` is; nothing for one no such archive is compressed in.
#[must_use]
fn compression(encoding: Encoding) -> Option<Compression> {
    match encoding {
        Encoding::Gzip => Some(Compression::Gzip),
        Encoding::Bzip2 => Some(Compression::Bzip2),
        Encoding::Xz => Some(Compression::Xz),
        Encoding::Zstd => Some(Compression::Zstd),
        _ => None,
    }
}

/// Whether the first bytes of a file are a ZIP archive's: a local file
/// header, the end of an empty archive's central directory, or a spanned
/// archive's marker.
#[must_use]
fn is_zip(head: &[u8]) -> bool {
    [b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"]
        .iter()
        .any(|magic| head.starts_with(*magic))
}

/// The size of a tar header block.
const BLOCK: usize = 512;

/// Whether `block`, the first 512 bytes of a stream, is all zero: the end
/// of a tar archive, which in an archive holding nothing comes first.
#[must_use]
fn is_end(block: &[u8]) -> bool {
    block.len() == BLOCK && block.iter().all(|byte| *byte == 0)
}

/// Whether `block`, the first 512 bytes of a stream, is a tar header: the
/// `ustar` magic of POSIX and GNU, or a pre-POSIX header whose checksum
/// holds.
#[must_use]
fn is_tar(block: &[u8]) -> bool {
    if block.len() < BLOCK {
        return false;
    }
    if block[257..262] == *b"ustar" {
        return true;
    }
    let written = std::str::from_utf8(&block[148..156])
        .ok()
        .map(|field| field.trim_matches(|byte: char| byte == '\0' || byte == ' '))
        .and_then(|field| u32::from_str_radix(field, 8).ok());
    let computed: u32 = block
        .iter()
        .enumerate()
        .map(|(place, byte)| {
            if (148..156).contains(&place) {
                u32::from(b' ')
            } else {
                u32::from(*byte)
            }
        })
        .sum();
    // An all-zero block is the end of an archive, not an empty header.
    written == Some(computed) && block[0] != 0
}

#[cfg(test)]
mod tests {
    use atomos_archive_decoder::Encoding;
    use atomos_archive_manager_model::format::Compression;

    use super::{BLOCK, compression, compression_of, is_end, is_tar, is_zip};

    #[test]
    fn each_encoding_is_a_tar_archive_s_compression_or_none() {
        let compressions = [
            Encoding::Plain,
            Encoding::Gzip,
            Encoding::Zlib,
            Encoding::Deflate,
            Encoding::Bzip2,
            Encoding::Xz,
            Encoding::Lzma,
            Encoding::Zstd,
            Encoding::Brotli,
            Encoding::Lzw,
        ]
        .map(compression);
        assert_eq!(
            compressions,
            [
                None,
                Some(Compression::Gzip),
                None,
                None,
                Some(Compression::Bzip2),
                Some(Compression::Xz),
                None,
                Some(Compression::Zstd),
                None,
                None,
            ]
        );
    }

    #[test]
    fn magic_numbers_name_the_compression() {
        assert_eq!(compression_of(&[0x1f, 0x8b, 8]), Some(Compression::Gzip));
        assert_eq!(compression_of(b"BZh9"), Some(Compression::Bzip2));
        assert_eq!(compression_of(b"BZh0"), None);
        assert_eq!(compression_of(b"BZh"), None);
        assert_eq!(
            compression_of(&[0xfd, b'7', b'z', b'X', b'Z', 0]),
            Some(Compression::Xz)
        );
        assert_eq!(
            compression_of(&[0x28, 0xb5, 0x2f, 0xfd]),
            Some(Compression::Zstd)
        );
        assert_eq!(compression_of(b"plain"), None);
        assert!(is_zip(b"PK\x03\x04rest"));
        assert!(is_zip(b"PK\x05\x06"));
        assert!(!is_zip(b"PK\x01\x02"));
        assert_eq!(
            compression_of(&atomos_archive_read::sevenz::SIGNATURE),
            None,
            "a container's"
        );
    }

    #[test]
    fn a_tar_header_is_known_by_magic_or_checksum() {
        let mut block = vec![0_u8; BLOCK];
        assert!(!is_tar(&block));
        assert!(is_end(&block));
        assert!(!is_tar(&block[..100]));
        assert!(!is_end(&block[..100]));
        block[257..262].copy_from_slice(b"ustar");
        assert!(is_tar(&block));
        assert!(!is_end(&block));
        let mut old = vec![0_u8; BLOCK];
        old[..4].copy_from_slice(b"file");
        let sum: u32 = old.iter().map(|byte| u32::from(*byte)).sum::<u32>() + 8 * u32::from(b' ');
        let field = format!("{sum:06o}\0 ");
        old[148..156].copy_from_slice(field.as_bytes());
        assert!(is_tar(&old));
        old[0] = b'g';
        assert!(!is_tar(&old));
    }
}
