// SPDX-License-Identifier: Apache-2.0

//! Each compression a stream is written in, encoded by Debian's library of
//! it ([decision 0039](../../../docs/decisions/0039-linked-against-debian.md)):
//! gzip and raw DEFLATE by zlib, bzip2 by libbz2, xz and lzma by liblzma,
//! Zstandard by libzstd -- the encoders, and nothing that decodes.
//!
//! The crates of those libraries each hold a decoder beside their encoder.
//! A crate that writes compressed streams and must decode none -- the
//! Archive Manager's engine, whose archive reader alone decodes, in a
//! confined process of its own (decision 0114 as amended 2026-12-20) --
//! depends on this crate and on none of them, so that it cannot name a
//! decoder: [`Encoder`] is a type of this crate's own, and what it holds
//! of theirs no caller reaches.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{self, Write};

/// How a stream is compressed, and how hard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// Not compressed.
    Plain,
    /// gzip, at a level of 0 to 9.
    Gzip(u32),
    /// A raw DEFLATE stream (RFC 1951), with no header or checksum of
    /// zlib's or gzip's, at a level of 0 to 9: what a format that frames
    /// and checks its own streams holds, the icon pack's pictures.
    Deflate(u32),
    /// bzip2, at a level of 1 to 9.
    Bzip2(u32),
    /// xz, at a preset of 0 to 9.
    Xz(u32),
    /// The raw LZMA stream of `lzma`, at a preset of 0 to 9.
    Lzma(u32),
    /// Zstandard, at a level of 1 to 19.
    Zstd(i32),
}

/// A stream being compressed into `W`.
pub struct Encoder<W: Write>(Inner<W>);

/// The encoder of each method.
enum Inner<W: Write> {
    /// Not compressed.
    Plain(W),
    /// gzip.
    Gzip(flate2::write::GzEncoder<W>),
    /// Raw DEFLATE.
    Deflate(flate2::write::DeflateEncoder<W>),
    /// bzip2.
    Bzip2(bzip2::write::BzEncoder<W>),
    /// xz or lzma.
    Xz(liblzma::write::XzEncoder<W>),
    /// Zstandard.
    Zstd(zstd::stream::write::Encoder<'static, W>),
}

impl<W: Write> Encoder<W> {
    /// An encoder of `encoding` into `writer`.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] for a gzip or DEFLATE level above 9 or a bzip2
    /// level outside 1 to 9, which their libraries meet by aborting; and
    /// what the encoder's library says where it cannot start: a preset
    /// liblzma does not have, or a level libzstd refuses.
    pub fn new(encoding: Encoding, writer: W) -> Result<Self, io::Error> {
        Ok(Self(match encoding {
            Encoding::Plain => Inner::Plain(writer),
            Encoding::Gzip(level) => Inner::Gzip(flate2::write::GzEncoder::new(
                writer,
                flate2::Compression::new(within(level, 0..=9, "gzip")?),
            )),
            Encoding::Deflate(level) => Inner::Deflate(flate2::write::DeflateEncoder::new(
                writer,
                flate2::Compression::new(within(level, 0..=9, "DEFLATE")?),
            )),
            Encoding::Bzip2(level) => Inner::Bzip2(bzip2::write::BzEncoder::new(
                writer,
                bzip2::Compression::new(within(level, 1..=9, "bzip2")?),
            )),
            Encoding::Xz(preset) => Inner::Xz(liblzma::write::XzEncoder::new_stream(
                writer,
                liblzma::stream::Stream::new_easy_encoder(preset, liblzma::stream::Check::Crc64)
                    .map_err(io::Error::from)?,
            )),
            Encoding::Lzma(preset) => Inner::Xz(liblzma::write::XzEncoder::new_stream(
                writer,
                lzma_encoder(preset)?,
            )),
            Encoding::Zstd(level) => Inner::Zstd(zstd::stream::write::Encoder::new(writer, level)?),
        }))
    }

    /// Ends the stream, and returns what it was written into.
    ///
    /// # Errors
    ///
    /// What the encoder says where the stream's end cannot be written.
    pub fn finish(self) -> Result<W, io::Error> {
        match self.0 {
            Inner::Plain(writer) => Ok(writer),
            Inner::Gzip(encoder) => encoder.finish(),
            Inner::Deflate(encoder) => encoder.finish(),
            Inner::Bzip2(encoder) => encoder.finish(),
            Inner::Xz(encoder) => encoder.finish(),
            Inner::Zstd(encoder) => encoder.finish(),
        }
    }
}

/// An encoder is said by its method: what it writes into, and the
/// library's state, are its own.
impl<W: Write> fmt::Debug for Encoder<W> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let method = match &self.0 {
            Inner::Plain(_) => "plain",
            Inner::Gzip(_) => "gzip",
            Inner::Deflate(_) => "deflate",
            Inner::Bzip2(_) => "bzip2",
            Inner::Xz(_) => "xz",
            Inner::Zstd(_) => "zstd",
        };
        formatter.debug_tuple("Encoder").field(&method).finish()
    }
}

impl<W: Write> Write for Encoder<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match &mut self.0 {
            Inner::Plain(writer) => writer.write(bytes),
            Inner::Gzip(encoder) => encoder.write(bytes),
            Inner::Deflate(encoder) => encoder.write(bytes),
            Inner::Bzip2(encoder) => encoder.write(bytes),
            Inner::Xz(encoder) => encoder.write(bytes),
            Inner::Zstd(encoder) => encoder.write(bytes),
        }
    }

    /// A compressed stream is flushed by its end alone, [`Encoder::finish`]:
    /// a flush in its middle would end a block early, and the raw LZMA
    /// encoder has no flush at all.
    fn flush(&mut self) -> io::Result<()> {
        match &mut self.0 {
            Inner::Plain(writer) => writer.flush(),
            Inner::Gzip(_)
            | Inner::Deflate(_)
            | Inner::Bzip2(_)
            | Inner::Xz(_)
            | Inner::Zstd(_) => Ok(()),
        }
    }
}

/// `level`, where `levels` holds it; refused as `method`'s otherwise.
fn within(
    level: u32,
    levels: std::ops::RangeInclusive<u32>,
    method: &str,
) -> Result<u32, io::Error> {
    if levels.contains(&level) {
        Ok(level)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{method} has no level {level}"),
        ))
    }
}

/// The raw LZMA stream's encoder at `preset`.
fn lzma_encoder(preset: u32) -> Result<liblzma::stream::Stream, io::Error> {
    liblzma::stream::LzmaOptions::new_preset(preset)
        .and_then(|options| liblzma::stream::Stream::new_lzma_encoder(&options))
        .map_err(io::Error::from)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::{Encoder, Encoding};

    /// What `encoding` makes of `bytes`, flushed halfway.
    fn encoded(encoding: Encoding, bytes: &[u8]) -> Vec<u8> {
        let mut encoder = Encoder::new(encoding, Vec::new()).expect("an encoder");
        let said = format!("{encoder:?}");
        let method = format!("{encoding:?}").to_lowercase();
        // An LZMA stream is liblzma's xz encoder over a raw stream.
        let method = method.replace("lzma", "xz");
        assert!(
            method.starts_with(
                said.trim_start_matches("Encoder(\"")
                    .trim_end_matches("\")")
            ),
            "{said} for {encoding:?}"
        );
        let (first, second) = bytes.split_at(bytes.len() / 2);
        encoder.write_all(first).expect("written");
        encoder.flush().expect("flushed");
        encoder.write_all(second).expect("written");
        encoder.finish().expect("finished")
    }

    #[test]
    fn each_encoding_is_its_method_s_stream_and_decodes_to_what_was_written() {
        let bytes: Vec<u8> = (0..4096_u32)
            .map(|at| u8::try_from(at % 7).unwrap_or(0))
            .collect();
        let decoded = |encoding, decode: &dyn Fn(&[u8]) -> Box<dyn Read + '_>| {
            let stream = encoded(encoding, &bytes);
            let mut back = Vec::new();
            decode(&stream).read_to_end(&mut back).expect("decoded");
            (stream, back)
        };
        let (plain, back) = decoded(Encoding::Plain, &|stream| Box::new(stream));
        assert_eq!(
            (plain.as_slice(), back.as_slice()),
            (bytes.as_slice(), bytes.as_slice())
        );
        let (gzip, back) = decoded(Encoding::Gzip(6), &|stream| {
            Box::new(flate2::read::GzDecoder::new(stream))
        });
        assert_eq!(
            (&gzip[..2], back.as_slice()),
            (&[0x1f, 0x8b][..], bytes.as_slice())
        );
        let (deflate, back) = decoded(Encoding::Deflate(9), &|stream| {
            Box::new(flate2::read::DeflateDecoder::new(stream))
        });
        // No header: a raw stream begins with its first block's header,
        // which no gzip or zlib stream's first bytes are.
        assert_eq!(
            (
                deflate[..2] != [0x1f, 0x8b] && deflate[..2] != [0x78, 0xda],
                back.as_slice()
            ),
            (true, bytes.as_slice())
        );
        let (bzip2, back) = decoded(Encoding::Bzip2(9), &|stream| {
            Box::new(bzip2::read::BzDecoder::new(stream))
        });
        assert_eq!(
            (&bzip2[..3], back.as_slice()),
            (&b"BZh"[..], bytes.as_slice())
        );
        let (xz, back) = decoded(Encoding::Xz(6), &|stream| {
            Box::new(liblzma::read::XzDecoder::new(stream))
        });
        assert_eq!(
            (&xz[..6], back.as_slice()),
            (&b"\xfd7zXZ\0"[..], bytes.as_slice())
        );
        let (lzma, back) = decoded(Encoding::Lzma(6), &|stream| {
            Box::new(liblzma::read::XzDecoder::new_stream(
                stream,
                liblzma::stream::Stream::new_lzma_decoder(u64::MAX).expect("a decoder"),
            ))
        });
        assert_eq!((lzma[0], back.as_slice()), (0x5d, bytes.as_slice()));
        let (zstd, back) = decoded(Encoding::Zstd(9), &|stream| {
            Box::new(zstd::stream::read::Decoder::new(stream).expect("a decoder"))
        });
        assert_eq!(
            (&zstd[..4], back.as_slice()),
            (&[0x28, 0xb5, 0x2f, 0xfd][..], bytes.as_slice())
        );
    }

    #[test]
    fn an_encoder_of_a_level_its_method_has_not_is_refused_not_aborted() {
        for (encoding, kind) in [
            (Encoding::Gzip(10), Some(std::io::ErrorKind::InvalidInput)),
            (
                Encoding::Deflate(10),
                Some(std::io::ErrorKind::InvalidInput),
            ),
            (Encoding::Bzip2(0), Some(std::io::ErrorKind::InvalidInput)),
            (Encoding::Bzip2(10), Some(std::io::ErrorKind::InvalidInput)),
            (Encoding::Xz(10), None),
            (Encoding::Lzma(99), None),
        ] {
            let refused = Encoder::new(encoding, Vec::new()).expect_err("refused");
            if let Some(kind) = kind {
                assert_eq!(refused.kind(), kind, "{encoding:?}");
            }
        }
        for encoding in [
            Encoding::Gzip(0),
            Encoding::Gzip(9),
            Encoding::Deflate(0),
            Encoding::Deflate(9),
            Encoding::Bzip2(1),
            Encoding::Xz(0),
            Encoding::Xz(9),
        ] {
            assert!(Encoder::new(encoding, Vec::new()).is_ok(), "{encoding:?}");
        }
    }

    #[test]
    fn a_deflate_stream_is_zlib_s_raw_stream_at_its_level_byte_for_byte() {
        // Verifies: the icon pack's pictures are the bytes they were where
        // the level is the same (decision 0393). Technique: equivalence
        // partitions, each level. Oracle: zlib's raw stream through its
        // own binding.
        let bytes: Vec<u8> = (0..32_768_u32)
            .map(|at| u8::try_from((at * 7 + at / 13) % 251).unwrap_or(0))
            .collect();
        for level in 0..=9 {
            let mut zlib =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(level));
            zlib.write_all(&bytes).expect("written");
            let mut encoder =
                Encoder::new(Encoding::Deflate(level), Vec::new()).expect("an encoder");
            encoder.write_all(&bytes).expect("written");
            assert_eq!(
                encoder.finish().expect("finished"),
                zlib.finish().expect("finished"),
                "level {level}"
            );
        }
    }
}
