// SPDX-License-Identifier: Apache-2.0

//! A tar of the fuzzer's bytes made whole again where a reader checks
//! sums before it reaches the members (C-CHECKSUMS-1): each header's
//! checksum summed anew, and the tar wrapped in a gzip member with the
//! CRC32 and length its form carries. Written once for every target that
//! frames a tar so, so that a fix to the framing -- a size the walk reads
//! otherwise, a form of gzip -- reaches each of them.

use atomos_archive::tar::layout::{BLOCK, BLOCK_BYTES, CHECKSUM, SIZE};

/// The largest chunk of one stored deflate block.
const CHUNK: usize = 1 << 16;

/// `tar` padded to its last block, with each header's checksum summed anew
/// -- its field read as spaces, written in octal as tar writes it --
/// walked by the sizes the headers say, to the first block of zeros.
#[must_use]
pub fn resummed(tar: &[u8]) -> Vec<u8> {
    let mut tar = tar.to_vec();
    tar.resize(tar.len().div_ceil(BLOCK) * BLOCK, 0);
    let mut at = 0;
    while at + BLOCK <= tar.len() {
        let header = &mut tar[at..at + BLOCK];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        header[CHECKSUM].fill(b' ');
        let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        header[CHECKSUM].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let size = octal(&header[SIZE]);
        let blocks = usize::try_from(size.div_ceil(BLOCK_BYTES)).unwrap_or(usize::MAX);
        at = at
            .saturating_add(BLOCK)
            .saturating_add(blocks.saturating_mul(BLOCK));
    }
    tar
}

/// A header's number field read as octal digits, spaces and NULs around
/// them passed over, and nought where it is no such number.
fn octal(field: &[u8]) -> u64 {
    field
        .iter()
        .filter(|byte| !matches!(byte, b' ' | 0))
        .try_fold(0_u64, |value, byte| match byte {
            b'0'..=b'7' => value.checked_mul(8)?.checked_add(u64::from(byte - b'0')),
            _ => None,
        })
        .unwrap_or(0)
}

/// `data` as one gzip member (RFC 1952) of stored deflate blocks (RFC
/// 1951, section 3.2.4), its CRC32 and length at its end.
#[must_use]
pub fn gzipped(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    let mut chunks = data.chunks(CHUNK - 1).peekable();
    if chunks.peek().is_none() {
        out.extend([1, 0, 0, 0xff, 0xff]);
    }
    while let Some(chunk) = chunks.next() {
        let length = u16::try_from(chunk.len()).unwrap_or(u16::MAX);
        out.push(u8::from(chunks.peek().is_none()));
        out.extend(length.to_le_bytes());
        out.extend((!length).to_le_bytes());
        out.extend(chunk);
    }
    out.extend(atomos_checksum::IEEE.checksum(data).to_le_bytes());
    // Its length modulo 2^32.
    out.extend(
        u32::try_from(data.len() & 0xffff_ffff)
            .unwrap_or(0)
            .to_le_bytes(),
    );
    out
}
