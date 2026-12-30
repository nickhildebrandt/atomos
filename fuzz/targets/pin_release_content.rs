// SPDX-License-Identifier: Apache-2.0

//! A release's archive read for its content, as a branch's commit is
//! pinned by it and a release's file is held to its tag's tree (§7: every
//! parser boundary): gzip, xz or bzip2, the tar under it, and each
//! member's path, kind and bytes, for git's tree and atomos's canonical
//! SHA-256 (`atomos_engine::content`). The archive comes from a forge's or
//! a mirror's snapshot, made on demand, or is a project's release.
//!
//! The reader answers or refuses, never panics, and stops; it names the same
//! content each time, and a release's file (`content::released`) the same
//! files wherever an archive of a tree reads. A seed is a small snapshot as
//! a forge writes one.
//!
//! Checksums: the CRC32 and the length that end each gzip member; the
//! CRC32s of an xz stream's headers, index and footer; bzip2's CRC32 of
//! each block and the combined CRC32 that ends its stream; the checksum of
//! every tar header -- recomputed by `framed`, which takes the input as a
//! tar, sums each header's checksum anew and wraps it in gzip or xz with
//! every CRC32 and length its form carries, or in bzip2 by libbz2's own
//! encoder, so that the reader reaches the tar and its members past them.

use atomos_fuzz::framing;

/// The content of `file`, read twice to the same, and its files named as
/// the content names them; read as a release's file, the same files where
/// it reads as a tree's archive -- a release's reading takes what a tree's
/// takes, and a member's times besides.
fn read_twice(file: &[u8]) {
    let first = atomos_engine::content::content(file);
    let again = atomos_engine::content::content(file);
    assert_eq!(
        first.as_ref().ok(),
        again.as_ref().ok(),
        "the same content each time"
    );
    let files = atomos_engine::content::files(file);
    assert_eq!(
        files
            .as_ref()
            .ok()
            .map(atomos_engine::content::Files::content),
        first.ok(),
        "the files are the content"
    );
    let released = atomos_engine::content::released(file);
    if let Ok(files) = &files {
        assert_eq!(
            released.as_ref().ok(),
            Some(files),
            "a release's reading takes it alike"
        );
    }
}

/// The forms a tar is framed in.
#[derive(Clone, Copy)]
enum Form {
    Gzip,
    Xz,
    Bzip2,
}

/// The input as it came, and its rest as a tar framed as the first byte
/// asks: gzip, xz or bzip2 by its remainder by three.
fn exercise(data: &[u8]) {
    read_twice(data);
    if let Some((choice, tar)) = data.split_first() {
        let form = [Form::Gzip, Form::Xz, Form::Bzip2][usize::from(choice % 3)];
        read_twice(&framed(tar, form));
    }
}

/// The most bytes one uncompressed LZMA2 chunk holds.
const CHUNK: usize = 1 << 16;

/// `tar` with each header's checksum summed anew, wrapped in a gzip member
/// or an xz stream of uncompressed LZMA2 chunks and no check, each with
/// every CRC32 and length its form carries (`atomos_fuzz::framing` for the
/// tar and the gzip), or in a bzip2 stream libbz2 writes.
fn framed(tar: &[u8], form: Form) -> Vec<u8> {
    let tar = framing::resummed(tar);
    match form {
        Form::Gzip => framing::gzipped(&tar),
        Form::Xz => xz(&tar),
        Form::Bzip2 => bzip2(&tar),
    }
}

/// `data` as one bzip2 stream at its smallest block size, every CRC32
/// libbz2's; none where libbz2 refuses to write it.
fn bzip2(data: &[u8]) -> Vec<u8> {
    use std::io::Write as _;

    use atomos_archive_encoder::{Encoder, Encoding};
    Encoder::new(
        Encoding::Bzip2(atomos_archive_methods::Bzip2(1)),
        Vec::new(),
    )
    .and_then(|mut encoder| encoder.write_all(data).map(|()| encoder))
    .and_then(Encoder::finish)
    .unwrap_or_default()
}

/// `value` as xz's multibyte integer: seven bits a byte, the lowest first.
fn multibyte(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push(u8::try_from(value & 0x7f).unwrap_or(0) | 0x80);
        value >>= 7;
    }
    out.push(u8::try_from(value).unwrap_or(0));
}

/// `data` as one xz stream (the .xz file format 1.1.0): one block of
/// uncompressed LZMA2 chunks with no check, or none for no data; its
/// header's, the block header's, the index's and the footer's CRC32 each
/// over what it covers.
fn xz(data: &[u8]) -> Vec<u8> {
    let crc = |bytes: &[u8]| atomos_checksum::IEEE.checksum(bytes).to_le_bytes();
    let flags = [0, 0];
    let mut out = vec![0xfd, b'7', b'z', b'X', b'Z', 0];
    out.extend(flags);
    out.extend(crc(&flags));
    let mut index = vec![0];
    if data.is_empty() {
        index.push(0);
    } else {
        // Twelve bytes: its size, no sizes said, one filter -- LZMA2 with a
        // dictionary of 4 KiB -- padding, and its CRC32.
        let mut block = vec![2, 0, 0x21, 1, 0, 0, 0, 0];
        let header_crc = crc(&block);
        block.extend(header_crc);
        for (number, chunk) in data.chunks(CHUNK).enumerate() {
            block.push(if number == 0 { 1 } else { 2 });
            let last = u16::try_from(chunk.len() - 1).unwrap_or(u16::MAX);
            block.extend(last.to_be_bytes());
            block.extend(chunk);
        }
        block.push(0);
        let unpadded = block.len() as u64;
        block.resize(block.len().div_ceil(4) * 4, 0);
        out.extend(block);
        index.push(1);
        multibyte(unpadded, &mut index);
        multibyte(data.len() as u64, &mut index);
    }
    index.resize(index.len().div_ceil(4) * 4, 0);
    let index_crc = crc(&index);
    index.extend(index_crc);
    let backward = u32::try_from(index.len() / 4 - 1).unwrap_or(u32::MAX);
    out.extend(&index);
    let mut footer = backward.to_le_bytes().to_vec();
    footer.extend(flags);
    out.extend(crc(&footer));
    out.extend(footer);
    out.extend(*b"YZ");
    out
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
