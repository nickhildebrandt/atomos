// SPDX-License-Identifier: Apache-2.0

//! Each compression a stream is written in, encoded by Debian's library of
//! it ([decision 0039](../../../docs/decisions/0039-linked-against-debian.md)):
//! gzip by zlib, bzip2 by libbz2, xz and lzma by liblzma, Zstandard by
//! libzstd -- the encoders, and nothing that decodes.
//!
//! The crates of those libraries each hold a decoder beside their encoder.
//! A crate that writes compressed streams and must decode none -- the
//! Archive Manager's engine, whose archive reader alone decodes, in a
//! confined process of its own (decision 0114 as amended 2026-12-20) --
//! depends on this crate and on none of them, so that it cannot name a
//! decoder: [`Encoder`] is a type of this crate's own, and what it holds
//! of theirs no caller reaches.
//!
//! Each method is named once, by its type, with its level ([`Method`]: a
//! [`Gzip`], an [`Xz`], a [`Zstd`] ...), as a decoder names its format. A
//! program that knows the method it writes names its type and links that
//! method's library and no other, whatever features the build unified
//! (decision 0039) -- atomos-node's requests are coded so ([`compressed`]).
//! A program that writes a method it parsed -- the Archive Manager, the
//! method a person chose -- chooses among the types at run time by
//! [`Encoding`], whose every variant is one of them and adds no name or
//! level of its own, and writes it through an [`Encoder`].
//!
//! bzip2 is a feature of the crate, `bzip2`, as it is of the decoders': the
//! Archive Manager writes it, and every other program -- HTTP's content
//! codings among them -- builds without libbz2's headers. Without it,
//! `Encoding::Bzip2` is gone as the type `Bzip2` is, as the decoders' bzip2
//! is: a refusal kept in its place would be code that only a build without
//! the feature holds, which no test of such a build reaches.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{self, Write};

use library::Begin as _;

/// How a stream is compressed, and how hard, chosen at run time among the
/// methods: each variant is the method's type, which names it and its
/// level ([`Method`]). Starting it names every method of the build, and
/// so links every library of them; a program that knows its method names
/// the type instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// Not compressed.
    Plain(Plain),
    /// gzip.
    Gzip(Gzip),
    /// bzip2, with the feature `bzip2`.
    #[cfg(feature = "bzip2")]
    Bzip2(Bzip2),
    /// xz.
    Xz(Xz),
    /// The raw LZMA stream of `lzma`.
    Lzma(Lzma),
    /// Zstandard.
    Zstd(Zstd),
}

/// A method an encoder writes, named by its type, at its level: [`Plain`],
/// [`Gzip`], [`Xz`], [`Lzma`], [`Zstd`], and `Bzip2` with the feature
/// `bzip2`. Each is its library's alone: a program that names one links
/// that library, and no other. [`Encoding`] is one too, the choice among
/// them at run time.
pub trait Method: Copy + library::Begin {}

/// Not compressed: the bytes as they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plain;

/// gzip (RFC 1952), by zlib, at a level of 0 to 9.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gzip(pub u32);

/// bzip2, by libbz2, at a level of 1 to 9.
#[cfg(feature = "bzip2")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bzip2(pub u32);

/// xz, by liblzma, at a preset of 0 to 9, each block checked by CRC64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Xz(pub u32);

/// The raw LZMA stream of `lzma`, by liblzma, at a preset of 0 to 9.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lzma(pub u32);

/// Zstandard (RFC 8878), by libzstd, at a level of 1 to 19.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Zstd(pub i32);

impl Method for Plain {}
impl Method for Gzip {}
#[cfg(feature = "bzip2")]
impl Method for Bzip2 {}
impl Method for Xz {}
impl Method for Lzma {}
impl Method for Zstd {}
impl Method for Encoding {}

/// `bytes` compressed whole by `method`: one stream, begun, written and
/// ended, into a buffer sized once to [`longest`] of them -- never grown,
/// so that what a caller holds for it is what it counts: a buffer's pages
/// the stream does not reach are never touched, and so never held.
///
/// # Errors
///
/// As [`Encoder::new`] and [`Encoder::finish`] say for the method.
pub fn compressed<M: Method>(method: M, bytes: &[u8]) -> Result<Vec<u8>, io::Error> {
    let mut stream = method.begin(Vec::with_capacity(longest(bytes.len())))?;
    stream.write_all(bytes)?;
    M::end(stream)
}

/// The most bytes any method's stream of `len` bytes takes: `len`, a 64th
/// of it and a KiB more. What each library says its stream may take beyond
/// the bytes it could not make smaller is less: libbz2's 1 % and 600 bytes,
/// liblzma's three bytes in every 64 KiB with its headers, zlib's
/// `deflateBound` with gzip's 18, and libzstd's `ZSTD_compressBound`, a
/// 256th and 64 bytes.
#[must_use]
pub const fn longest(len: usize) -> usize {
    len + len / 64 + 1024
}

/// What the methods are to the crate alone: how each begins over what it
/// writes into, and how it ends.
mod library {
    use std::io::{self, Write};

    use super::{Encoder, within};

    /// How a method begins and ends.
    pub trait Begin {
        /// Its library's encoder over `W`.
        type Stream<W: Write>: Write;

        /// Its library's encoder into `writer`.
        fn begin<W: Write>(self, writer: W) -> Result<Self::Stream<W>, io::Error>;

        /// `stream` ended, and what it was written into.
        fn end<W: Write>(stream: Self::Stream<W>) -> Result<W, io::Error>;
    }

    impl Begin for super::Plain {
        type Stream<W: Write> = W;

        fn begin<W: Write>(self, writer: W) -> Result<Self::Stream<W>, io::Error> {
            Ok(writer)
        }

        fn end<W: Write>(stream: Self::Stream<W>) -> Result<W, io::Error> {
            Ok(stream)
        }
    }

    /// The method chosen at run time, begun as its type begins.
    impl Begin for super::Encoding {
        type Stream<W: Write> = Encoder<W>;

        fn begin<W: Write>(self, writer: W) -> Result<Self::Stream<W>, io::Error> {
            Encoder::new(self, writer)
        }

        fn end<W: Write>(stream: Self::Stream<W>) -> Result<W, io::Error> {
            stream.finish()
        }
    }

    impl Begin for super::Gzip {
        type Stream<W: Write> = flate2::write::GzEncoder<W>;

        fn begin<W: Write>(self, writer: W) -> Result<Self::Stream<W>, io::Error> {
            Ok(flate2::write::GzEncoder::new(
                writer,
                flate2::Compression::new(within(self.0, 0..=9, "gzip")?),
            ))
        }

        fn end<W: Write>(stream: Self::Stream<W>) -> Result<W, io::Error> {
            stream.finish()
        }
    }

    #[cfg(feature = "bzip2")]
    impl Begin for super::Bzip2 {
        type Stream<W: Write> = bzip2::write::BzEncoder<W>;

        fn begin<W: Write>(self, writer: W) -> Result<Self::Stream<W>, io::Error> {
            Ok(bzip2::write::BzEncoder::new(
                writer,
                bzip2::Compression::new(within(self.0, 1..=9, "bzip2")?),
            ))
        }

        fn end<W: Write>(stream: Self::Stream<W>) -> Result<W, io::Error> {
            stream.finish()
        }
    }

    impl Begin for super::Xz {
        type Stream<W: Write> = liblzma::write::XzEncoder<W>;

        fn begin<W: Write>(self, writer: W) -> Result<Self::Stream<W>, io::Error> {
            Ok(liblzma::write::XzEncoder::new_stream(
                writer,
                liblzma::stream::Stream::new_easy_encoder(self.0, liblzma::stream::Check::Crc64)
                    .map_err(io::Error::from)?,
            ))
        }

        fn end<W: Write>(stream: Self::Stream<W>) -> Result<W, io::Error> {
            stream.finish()
        }
    }

    impl Begin for super::Lzma {
        type Stream<W: Write> = liblzma::write::XzEncoder<W>;

        fn begin<W: Write>(self, writer: W) -> Result<Self::Stream<W>, io::Error> {
            let options =
                liblzma::stream::LzmaOptions::new_preset(self.0).map_err(io::Error::from)?;
            Ok(liblzma::write::XzEncoder::new_stream(
                writer,
                liblzma::stream::Stream::new_lzma_encoder(&options).map_err(io::Error::from)?,
            ))
        }

        fn end<W: Write>(stream: Self::Stream<W>) -> Result<W, io::Error> {
            stream.finish()
        }
    }

    impl Begin for super::Zstd {
        type Stream<W: Write> = zstd::stream::write::Encoder<'static, W>;

        fn begin<W: Write>(self, writer: W) -> Result<Self::Stream<W>, io::Error> {
            zstd::stream::write::Encoder::new(writer, self.0)
        }

        fn end<W: Write>(stream: Self::Stream<W>) -> Result<W, io::Error> {
            stream.finish()
        }
    }
}

/// A stream being compressed into `W`.
pub struct Encoder<W: Write>(Inner<W>);

/// The encoder of each method.
enum Inner<W: Write> {
    /// Not compressed.
    Plain(W),
    /// gzip.
    Gzip(flate2::write::GzEncoder<W>),
    /// bzip2.
    #[cfg(feature = "bzip2")]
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
    /// [`io::ErrorKind::InvalidInput`] for a gzip level above 9 or a bzip2
    /// level outside 1 to 9, which their libraries meet by aborting; and
    /// what the encoder's library says where it cannot start: a preset
    /// liblzma does not have, or a level libzstd refuses.
    pub fn new(encoding: Encoding, writer: W) -> Result<Self, io::Error> {
        Ok(Self(match encoding {
            Encoding::Plain(plain) => Inner::Plain(plain.begin(writer)?),
            Encoding::Gzip(gzip) => Inner::Gzip(gzip.begin(writer)?),
            #[cfg(feature = "bzip2")]
            Encoding::Bzip2(bzip2) => Inner::Bzip2(bzip2.begin(writer)?),
            Encoding::Xz(xz) => Inner::Xz(xz.begin(writer)?),
            Encoding::Lzma(lzma) => Inner::Xz(lzma.begin(writer)?),
            Encoding::Zstd(zstd) => Inner::Zstd(zstd.begin(writer)?),
        }))
    }

    /// Ends the stream, and returns what it was written into.
    ///
    /// # Errors
    ///
    /// What the encoder says where the stream's end cannot be written.
    pub fn finish(self) -> Result<W, io::Error> {
        match self.0 {
            Inner::Plain(writer) => Plain::end(writer),
            Inner::Gzip(encoder) => Gzip::end(encoder),
            #[cfg(feature = "bzip2")]
            Inner::Bzip2(encoder) => Bzip2::end(encoder),
            Inner::Xz(encoder) => Xz::end(encoder),
            Inner::Zstd(encoder) => Zstd::end(encoder),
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
            #[cfg(feature = "bzip2")]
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
            #[cfg(feature = "bzip2")]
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
            _ => Ok(()),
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

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::{
        Bzip2, Encoder, Encoding, Gzip, Lzma, Method, Plain, Xz, Zstd, compressed, longest,
    };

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
        let (plain, back) = decoded(Encoding::Plain(Plain), &|stream| Box::new(stream));
        assert_eq!(
            (plain.as_slice(), back.as_slice()),
            (bytes.as_slice(), bytes.as_slice())
        );
        let (gzip, back) = decoded(Encoding::Gzip(Gzip(6)), &|stream| {
            Box::new(flate2::read::GzDecoder::new(stream))
        });
        assert_eq!(
            (&gzip[..2], back.as_slice()),
            (&[0x1f, 0x8b][..], bytes.as_slice())
        );
        let (bzip2, back) = decoded(Encoding::Bzip2(Bzip2(9)), &|stream| {
            Box::new(bzip2::read::BzDecoder::new(stream))
        });
        assert_eq!(
            (&bzip2[..3], back.as_slice()),
            (&b"BZh"[..], bytes.as_slice())
        );
        let (xz, back) = decoded(Encoding::Xz(Xz(6)), &|stream| {
            Box::new(liblzma::read::XzDecoder::new(stream))
        });
        assert_eq!(
            (&xz[..6], back.as_slice()),
            (&b"\xfd7zXZ\0"[..], bytes.as_slice())
        );
        let (lzma, back) = decoded(Encoding::Lzma(Lzma(6)), &|stream| {
            Box::new(liblzma::read::XzDecoder::new_stream(
                stream,
                liblzma::stream::Stream::new_lzma_decoder(u64::MAX).expect("a decoder"),
            ))
        });
        assert_eq!((lzma[0], back.as_slice()), (0x5d, bytes.as_slice()));
        let (zstd, back) = decoded(Encoding::Zstd(Zstd(9)), &|stream| {
            Box::new(zstd::stream::read::Decoder::new(stream).expect("a decoder"))
        });
        assert_eq!(
            (&zstd[..4], back.as_slice()),
            (&[0x28, 0xb5, 0x2f, 0xfd][..], bytes.as_slice())
        );
    }

    /// What `method` makes of `bytes` whole, and what `encoding`, the
    /// choice of it at run time, makes of them: whole, and through an
    /// [`Encoder`].
    fn both<M: Method>(method: M, encoding: Encoding, bytes: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let whole = compressed(method, bytes).expect("compressed");
        assert_eq!(
            compressed(encoding, bytes).expect("compressed"),
            whole,
            "{encoding:?}"
        );
        let mut encoder = Encoder::new(encoding, Vec::new()).expect("an encoder");
        encoder.write_all(bytes).expect("written");
        (whole, encoder.finish().expect("finished"))
    }

    /// Verifies: a method named by its type writes the stream its choice at
    /// run time does, into a buffer sized once that it never outgrows. Technique:
    /// every method, at a level each, over text and over noise. Oracle: the
    /// [`Encoder`]'s stream, which the test above decodes; each library's
    /// own bound.
    #[test]
    fn a_method_named_by_its_type_writes_the_stream_its_choice_at_run_time_does() {
        let bytes = b"a body, as a request carries it, ".repeat(128);
        let (plain, streamed) = both(Plain, Encoding::Plain(Plain), &bytes);
        assert_eq!(
            (plain.as_slice(), streamed.as_slice()),
            (&bytes[..], &bytes[..])
        );
        let pairs = [
            both(Gzip(1), Encoding::Gzip(Gzip(1)), &bytes),
            both(Bzip2(9), Encoding::Bzip2(Bzip2(9)), &bytes),
            both(Xz(6), Encoding::Xz(Xz(6)), &bytes),
            both(Lzma(6), Encoding::Lzma(Lzma(6)), &bytes),
            both(Zstd(3), Encoding::Zstd(Zstd(3)), &bytes),
        ];
        for (whole, streamed) in pairs {
            assert_eq!(whole, streamed);
            assert!(whole.len() < bytes.len() / 4, "{}", whole.len());
        }
        // Bytes no method makes smaller: each stream within its buffer as
        // it was sized, never grown.
        // SplitMix64's output, whose every byte is as good as random.
        let mut state = 0_u64;
        let noise: Vec<u8> = (0..1 << 20)
            .map(|_| {
                state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut mixed = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                (mixed ^ (mixed >> 31)).to_le_bytes()[7]
            })
            .collect();
        for (method, coded) in [
            ("gzip", compressed(Gzip(6), &noise)),
            ("bzip2", compressed(Bzip2(9), &noise)),
            ("xz", compressed(Xz(6), &noise)),
            ("lzma", compressed(Lzma(6), &noise)),
            ("zstd", compressed(Zstd(3), &noise)),
        ] {
            let coded = coded.expect("coded");
            assert!(coded.len() > noise.len(), "{method}: {}", coded.len());
            assert_eq!(coded.capacity(), longest(noise.len()), "{method}");
        }
        let refused = compressed(Gzip(10), &bytes).expect_err("no level 10");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
        assert!(compressed(Lzma(99), &bytes).is_err());
    }

    #[test]
    fn an_encoder_of_a_level_its_method_has_not_is_refused_not_aborted() {
        for (encoding, kind) in [
            (
                Encoding::Gzip(Gzip(10)),
                Some(std::io::ErrorKind::InvalidInput),
            ),
            (
                Encoding::Bzip2(Bzip2(0)),
                Some(std::io::ErrorKind::InvalidInput),
            ),
            (
                Encoding::Bzip2(Bzip2(10)),
                Some(std::io::ErrorKind::InvalidInput),
            ),
            (Encoding::Xz(Xz(10)), None),
            (Encoding::Lzma(Lzma(99)), None),
        ] {
            let refused = Encoder::new(encoding, Vec::new()).expect_err("refused");
            if let Some(kind) = kind {
                assert_eq!(refused.kind(), kind, "{encoding:?}");
            }
        }
        for encoding in [
            Encoding::Gzip(Gzip(0)),
            Encoding::Gzip(Gzip(9)),
            Encoding::Bzip2(Bzip2(1)),
            Encoding::Xz(Xz(0)),
            Encoding::Xz(Xz(9)),
        ] {
            assert!(Encoder::new(encoding, Vec::new()).is_ok(), "{encoding:?}");
        }
    }
}
