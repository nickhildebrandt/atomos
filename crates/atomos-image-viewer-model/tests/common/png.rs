// SPDX-License-Identifier: GPL-3.0-or-later

//! PNG files of 8-bit RGBA pictures, written and read back, so that a
//! golden picture is a file a person can look at (§5d rule 32). The
//! reader reads what the writer writes -- one IDAT stream, filter 0 on
//! every row -- and nothing else.

use std::io::{Read as _, Write as _};

use atomos_image_viewer_model::metadata::png::SIGNATURE;
use atomos_image_viewer_model::picture::Picture;
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;

/// A chunk of `kind` holding `data`, with its length and CRC.
pub(crate) fn chunk(kind: [u8; 4], data: &[u8]) -> Vec<u8> {
    let body = [&kind[..], data].concat();
    [
        &u32::try_from(data.len())
            .expect("a chunk fits")
            .to_be_bytes()[..],
        &body,
        &atomos_crc::IEEE.checksum(&body).to_be_bytes(),
    ]
    .concat()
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
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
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
    let width = u32::from_be_bytes(png[16..20].try_into().expect("a header"));
    let height = u32::from_be_bytes(png[20..24].try_into().expect("a header"));
    let idat = png
        .windows(4)
        .position(|window| window == b"IDAT")
        .expect("an IDAT chunk");
    let length = usize::try_from(u32::from_be_bytes(
        png[idat - 4..idat].try_into().expect("a length"),
    ))
    .expect("a length");
    let mut raw = Vec::new();
    ZlibDecoder::new(&png[idat + 4..idat + 4 + length])
        .read_to_end(&mut raw)
        .expect("a zlib stream");
    let row = usize::try_from(width).expect("a width") * 4;
    let pixels: Vec<u8> = raw
        .chunks(row + 1)
        .flat_map(|line| line[1..].to_vec())
        .collect();
    Picture::new(width, height, pixels).expect("the picture written")
}
