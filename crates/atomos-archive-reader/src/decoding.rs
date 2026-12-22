// SPDX-License-Identifier: GPL-3.0-or-later

//! The streams around an archive, decoded: each compression by its
//! library, Debian's zlib, libbz2, liblzma and libzstd (decisions 0039 and
//! 0114) -- in the reader alone, which decodes what the engine must not
//! (decision 0114 as amended 2026-12-20).

use std::io::{self, BufRead, BufReader, Read};

use atomos_archive_manager_model::control::PIECE;
use atomos_archive_manager_model::format::Compression;

/// The memory a decoder may take: xz's and lzma's largest preset needs 65
/// MiB to decode, and a stream that asks for more than a gibibyte is
/// refused rather than allowed to take the reader's memory, which its
/// limit of address space holds to a gibibyte and a margin
/// ([`crate::LIMITS`]).
pub const DECODER_MEMORY: u64 = 1 << 30;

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

#[cfg(test)]
mod tests {
    use std::io::{self, Read};

    use super::{streamed, zstd_decoder};

    #[test]
    fn a_decoder_that_cannot_start_fails_its_first_read() {
        let mut failed = streamed(&b""[..], Err(liblzma::stream::Error::Mem));
        let mut buffer = [0_u8; 4];
        assert!(failed.read(&mut buffer).is_err());
        assert_eq!(failed.read(&mut buffer).ok(), Some(0));
        let mut failed = zstd_decoder::<&[u8]>(Err(io::Error::other("no memory")));
        assert!(failed.read(&mut buffer).is_err());
    }
}
