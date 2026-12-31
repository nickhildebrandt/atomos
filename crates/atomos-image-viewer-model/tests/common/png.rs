// SPDX-License-Identifier: GPL-3.0-or-later

//! PNG files of 8-bit RGBA pictures, written and read back, so that a
//! golden picture is a file a person can look at (§5d rule 32). The
//! reader is the one reader of atomos's own pictures,
//! `atomos_png::picture::read`: eight bits of RGB or RGB with opacity, its
//! header the one PNG header, its rows inflated by the one bounded decoder.

use std::io::Write as _;

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Zlib;
use atomos_image_viewer_model::picture::Picture;
use atomos_png::SIGNATURE;

/// A chunk of `kind` holding `data`, with its length and CRC.
pub(crate) fn chunk(kind: [u8; 4], data: &[u8]) -> Vec<u8> {
    atomos_png::framed(kind, data).expect("a chunk")
}

/// `picture` as a PNG file.
pub(crate) fn written(picture: &Picture) -> Vec<u8> {
    let mut header = Vec::new();
    header.extend_from_slice(&picture.width().to_be_bytes());
    header.extend_from_slice(&picture.height().to_be_bytes());
    // Eight bits, RGBA, deflate, adaptive filtering, no interlace.
    header.extend_from_slice(&[8, 6, 0, 0, 0]);
    let row = usize::try_from(picture.width()).expect("a width") * 4;
    let mut raw = Vec::with_capacity(picture.pixels().len() + picture.pixels().len() / row);
    for line in picture.pixels().chunks(row) {
        raw.push(0);
        raw.extend_from_slice(line);
    }
    let mut encoder = Encoder::new(Encoding::Zlib(Zlib(9)), Vec::new()).expect("an encoder");
    encoder.write_all(&raw).expect("compressed in memory");
    let data = encoder.finish().expect("compressed in memory");
    [
        SIGNATURE.to_vec(),
        chunk(*b"IHDR", &header),
        chunk(*b"IDAT", &data),
        chunk(*b"IEND", &[]),
    ]
    .concat()
}

/// The picture of a PNG file [`written`] wrote.
pub(crate) fn read(png: &[u8]) -> Picture {
    readable(png).expect("the picture written")
}

/// The picture of a PNG file [`written`] wrote; none where the bytes are
/// no picture of eight bits of RGB or RGB with opacity -- a golden broken,
/// or written by another writer -- so that such a golden is said to differ
/// rather than read with a panic, and blessing writes it again.
pub(crate) fn readable(png: &[u8]) -> Option<Picture> {
    let read = atomos_png::picture::read(png, atomos_png::Header::LARGEST_SIDE).ok()?;
    Picture::new(read.width, read.height, read.rgba).ok()
}
