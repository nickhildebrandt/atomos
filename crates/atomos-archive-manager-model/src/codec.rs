// SPDX-License-Identifier: GPL-3.0-or-later

//! The streams around an archive: each compression read and written by its
//! library (decisions 0039 and 0114), and how hard each compresses at the
//! four levels a person chooses from (upstream's `compression-level`
//! setting, `src/fr-archive-libarchive.c`'s `_archive_write_set_format`).

use std::io::{self, BufRead, BufReader, Read, Write};

use crate::control::PIECE;
use crate::format::Compression;

/// The memory a decoder may take: xz's and lzma's largest preset needs 65
/// MiB to decode, and a stream that asks for more than a gibibyte is
/// refused rather than allowed to take the machine's memory.
pub const DECODER_MEMORY: u64 = 1 << 30;

/// How hard a new archive is compressed: upstream's four levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Level {
    /// As fast as the method goes.
    VeryFast,
    /// Fast.
    Fast,
    /// The method's own default.
    #[default]
    Normal,
    /// As small as the method makes it.
    Maximum,
}

impl Level {
    /// The level of gzip, bzip2 and ZIP's deflate, 1 to 9.
    #[must_use]
    pub fn deflate(self) -> u32 {
        match self {
            Self::VeryFast => 1,
            Self::Fast => 3,
            Self::Normal => 6,
            Self::Maximum => 9,
        }
    }

    /// The preset of xz and lzma, 0 to 9.
    #[must_use]
    pub fn xz(self) -> u32 {
        match self {
            Self::VeryFast => 0,
            Self::Fast => 3,
            Self::Normal => 6,
            Self::Maximum => 9,
        }
    }

    /// The level of Zstandard, 1 to 19.
    #[must_use]
    pub fn zstd(self) -> i32 {
        match self {
            Self::VeryFast => 1,
            Self::Fast => 3,
            Self::Normal => 9,
            Self::Maximum => 19,
        }
    }
}

/// The decoded stream of `reader`, compressed as said. A gzip, bzip2 or xz
/// file of several members is read whole, as their programs read it. A
/// decoder that cannot start -- its library had no memory for it -- is a
/// stream whose first read fails, as a damaged one would.
#[must_use]
pub fn decoder<'a>(compression: Compression, reader: impl Read + 'a) -> Box<dyn Read + 'a> {
    match compression {
        Compression::None => Box::new(reader),
        Compression::Gzip => Box::new(flate2::read::MultiGzDecoder::new(reader)),
        Compression::Bzip2 => Box::new(bzip2::read::MultiBzDecoder::new(reader)),
        Compression::Xz => streamed(
            reader,
            liblzma::stream::Stream::new_stream_decoder(
                DECODER_MEMORY,
                liblzma::stream::CONCATENATED,
            ),
        ),
        Compression::Lzma => streamed(
            reader,
            liblzma::stream::Stream::new_lzma_decoder(DECODER_MEMORY),
        ),
        Compression::Zstd => zstd_decoder(zstd::stream::read::Decoder::with_buffer(
            BufReader::with_capacity(PIECE, reader),
        )),
    }
}

/// The xz or lzma stream of `reader` through the decoder `made`.
fn streamed<'a>(
    reader: impl Read + 'a,
    made: Result<liblzma::stream::Stream, liblzma::stream::Error>,
) -> Box<dyn Read + 'a> {
    match made {
        Ok(stream) => Box::new(liblzma::read::XzDecoder::new_stream(reader, stream)),
        Err(error) => Box::new(Failing(Some(error.into()))),
    }
}

/// The Zstandard decoder `made`.
fn zstd_decoder<'a, R: BufRead + 'a>(
    made: Result<zstd::stream::read::Decoder<'static, R>, io::Error>,
) -> Box<dyn Read + 'a> {
    match made {
        Ok(decoder) => Box::new(decoder),
        Err(error) => Box::new(Failing(Some(error))),
    }
}

/// A stream whose decoder could not start: its first read says why, and it
/// is over after.
struct Failing(Option<io::Error>);

impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        self.0.take().map_or(Ok(0), Err)
    }
}

/// A stream being compressed into `W`.
pub(crate) enum Encoder<W: Write> {
    /// Not compressed.
    Plain(W),
    /// gzip.
    Gzip(flate2::write::GzEncoder<W>),
    /// bzip2.
    Bzip2(bzip2::write::BzEncoder<W>),
    /// xz or lzma.
    Xz(liblzma::write::XzEncoder<W>),
    /// Zstandard.
    Zstd(zstd::stream::write::Encoder<'static, W>),
}

impl<W: Write> Encoder<W> {
    /// An encoder of `compression` at `level` into `writer`.
    ///
    /// # Errors
    ///
    /// What the encoder's library says where it cannot start.
    pub(crate) fn new(
        compression: Compression,
        level: Level,
        writer: W,
    ) -> Result<Self, io::Error> {
        match compression {
            Compression::None => Ok(Self::Plain(writer)),
            Compression::Gzip => Ok(Self::Gzip(flate2::write::GzEncoder::new(
                writer,
                flate2::Compression::new(level.deflate()),
            ))),
            Compression::Bzip2 => Ok(Self::Bzip2(bzip2::write::BzEncoder::new(
                writer,
                bzip2::Compression::new(level.deflate()),
            ))),
            Compression::Xz => Ok(Self::Xz(liblzma::write::XzEncoder::new(writer, level.xz()))),
            Compression::Lzma => lzma_encoder(level.xz())
                .map(|stream| Self::Xz(liblzma::write::XzEncoder::new_stream(writer, stream))),
            Compression::Zstd => {
                zstd::stream::write::Encoder::new(writer, level.zstd()).map(Self::Zstd)
            }
        }
    }

    /// Ends the stream, and returns what it was written into.
    ///
    /// # Errors
    ///
    /// What the encoder says where the stream's end cannot be written.
    pub(crate) fn finish(self) -> Result<W, io::Error> {
        match self {
            Self::Plain(writer) => Ok(writer),
            Self::Gzip(encoder) => encoder.finish(),
            Self::Bzip2(encoder) => encoder.finish(),
            Self::Xz(encoder) => encoder.finish(),
            Self::Zstd(encoder) => encoder.finish(),
        }
    }
}

impl<W: Write> Write for Encoder<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(writer) => writer.write(bytes),
            Self::Gzip(encoder) => encoder.write(bytes),
            Self::Bzip2(encoder) => encoder.write(bytes),
            Self::Xz(encoder) => encoder.write(bytes),
            Self::Zstd(encoder) => encoder.write(bytes),
        }
    }

    /// A compressed stream is flushed by its end alone, [`Encoder::finish`]:
    /// a flush in its middle would end a block early, and the raw LZMA
    /// encoder has no flush at all.
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(writer) => writer.flush(),
            Self::Gzip(_) | Self::Bzip2(_) | Self::Xz(_) | Self::Zstd(_) => Ok(()),
        }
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
    use std::io::{self, Read, Write};

    use super::{Compression, Encoder, Level, decoder, lzma_encoder, streamed, zstd_decoder};

    #[test]
    fn each_level_names_each_method_s_own() {
        let levels = [Level::VeryFast, Level::Fast, Level::Normal, Level::Maximum];
        assert_eq!(levels.map(Level::deflate), [1, 3, 6, 9]);
        assert_eq!(levels.map(Level::xz), [0, 3, 6, 9]);
        assert_eq!(levels.map(Level::zstd), [1, 3, 9, 19]);
        assert_eq!(Level::default(), Level::Normal);
    }

    #[test]
    fn every_compression_writes_what_it_reads_back() {
        for compression in [
            Compression::None,
            Compression::Gzip,
            Compression::Bzip2,
            Compression::Xz,
            Compression::Lzma,
            Compression::Zstd,
        ] {
            let mut encoder = Encoder::new(compression, Level::Fast, Vec::new())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            encoder
                .write_all(b"the same words")
                .and_then(|()| encoder.flush())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let written = encoder
                .finish()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let mut read = String::new();
            decoder(compression, &written[..])
                .read_to_string(&mut read)
                .unwrap_or_else(|error| panic!("{compression:?}: {}", atomos_error::said(&error)));
            assert_eq!(read, "the same words", "{compression:?}");
        }
    }

    #[test]
    fn a_decoder_that_cannot_start_fails_its_first_read() {
        let mut failed = streamed(&b""[..], Err(liblzma::stream::Error::Mem));
        let mut buffer = [0_u8; 4];
        assert!(failed.read(&mut buffer).is_err());
        assert_eq!(failed.read(&mut buffer).ok(), Some(0));
        let mut failed = zstd_decoder::<&[u8]>(Err(io::Error::other("no memory")));
        assert!(failed.read(&mut buffer).is_err());
        assert!(lzma_encoder(99).is_err());
    }
}
