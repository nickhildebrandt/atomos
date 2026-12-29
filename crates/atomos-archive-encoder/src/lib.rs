// SPDX-License-Identifier: Apache-2.0

//! Each compression a stream is written in -- gzip, zlib and raw deflate,
//! bzip2, xz and lzma, Zstandard, Brotli -- each a feature of its own: every
//! encoder of atomos, and nothing that decodes. The C libraries beneath are
//! the ones atomos links (decision 0039 as amended by decision 0300):
//! zlib's and libbz2's C interfaces built from their Rust ports, zlib-rs and
//! libbz2-rs, liblzma and libzstd; Brotli is encoded by the `brotli` crate
//! (decision 0237).
//!
//! The crates of those libraries each hold a decoder beside their encoder.
//! A crate that writes compressed streams and must decode none -- the
//! Archive Manager's engine, whose archive reader alone decodes, in a
//! confined process of its own (decision 0114 as amended 2026-12-20) --
//! depends on this crate and on none of them, so that it cannot name a
//! decoder: [`Encoder`] is a type of this crate's own, and what it holds
//! of theirs no caller reaches. It is a foundation: the build's cache
//! writes its frames by it, `atomos-png` deflates a picture's rows by it
//! (decision 0251 as amended 2026-12-28), as that crate inflates them by
//! the one bounded decoder, and HTTP's content codings code a body by it
//! (`atomos-http`). The decoders are `atomos-archive-decoder`'s alone
//! (C-TECHNOLOGIES-1).
//!
//! Each method is named once, by its type, with its settings
//! ([`Method`]: a [`Plain`], a `Gzip(level)`, an `Xz` ...): the types of
//! `atomos-archive-methods`, which the decoder reads by too. A program that
//! knows the method it writes names its type and links that method's
//! library and no other, whatever features the build unified (decision
//! 0039; the coordinator's ruling R1 of 2026-12-27) -- atomos-node's
//! requests are coded so ([`compressed`]). A program that writes a method
//! it parsed -- the Archive Manager, the method a person chose -- chooses
//! among the types at run time by [`Encoding`], whose every variant is one
//! of them and adds no name or setting of its own, and writes it through
//! an [`Encoder`].
//!
//! Each format family is a cargo feature, none on by default: `deflate`
//! (gzip, zlib, raw deflate), `bzip2`, `xz` (xz, lzma), `zstd` and `brotli`.
//! A program names the families it writes and links their libraries alone;
//! a type or an [`Encoding`] of a family left off is not there to name, so
//! that a program that writes a family it did not ask for is refused when
//! it is built, never when it runs.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{self, Write};

#[cfg(feature = "brotli")]
use atomos_archive_methods::Brotli;
#[cfg(feature = "bzip2")]
use atomos_archive_methods::Bzip2;
use atomos_archive_methods::Plain;
#[cfg(feature = "zstd")]
use atomos_archive_methods::Zstd;
#[cfg(feature = "xz")]
use atomos_archive_methods::{Check, Lzma, Xz};
#[cfg(feature = "deflate")]
use atomos_archive_methods::{Deflate, Gzip, Zlib};

use library::Begin as _;

/// How a stream is compressed, and how hard, chosen at run time among the
/// methods: each variant is the method's type, which names it and its
/// settings ([`Method`]). Starting it names every method of the build, and
/// so links every library of them; a program that knows its method names
/// the type instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// Not compressed.
    Plain(Plain),
    /// gzip (the feature `deflate`).
    #[cfg(feature = "deflate")]
    Gzip(Gzip),
    /// zlib (the feature `deflate`).
    #[cfg(feature = "deflate")]
    Zlib(Zlib),
    /// Raw deflate (the feature `deflate`).
    #[cfg(feature = "deflate")]
    Deflate(Deflate),
    /// bzip2 (the feature `bzip2`).
    #[cfg(feature = "bzip2")]
    Bzip2(Bzip2),
    /// xz (the feature `xz`).
    #[cfg(feature = "xz")]
    Xz(Xz),
    /// The raw LZMA stream of `lzma` (the feature `xz`).
    #[cfg(feature = "xz")]
    Lzma(Lzma),
    /// Zstandard, a stream of frames (the feature `zstd`); a frame of a
    /// whole buffer that names its size is [`zstd_frame`]'s.
    #[cfg(feature = "zstd")]
    Zstd(Zstd),
    /// Brotli (the feature `brotli`).
    #[cfg(feature = "brotli")]
    Brotli(Brotli),
}

/// A method an encoder writes, named by its type, with its settings:
/// [`Plain`]; `Gzip`, `Zlib` and `Deflate` with the feature `deflate`;
/// `Bzip2` with `bzip2`; `Xz` and `Lzma` with `xz`; `Zstd` with `zstd`;
/// `Brotli` with `brotli`. Each is its library's alone: a program that
/// names one links that library, and no other. [`Encoding`] is one too,
/// the choice among them at run time.
pub trait Method: Copy + library::Begin {}

impl Method for Plain {}
#[cfg(feature = "deflate")]
impl Method for Gzip {}
#[cfg(feature = "deflate")]
impl Method for Zlib {}
#[cfg(feature = "deflate")]
impl Method for Deflate {}
#[cfg(feature = "bzip2")]
impl Method for Bzip2 {}
#[cfg(feature = "xz")]
impl Method for Xz {}
#[cfg(feature = "xz")]
impl Method for Lzma {}
#[cfg(feature = "zstd")]
impl Method for Zstd {}
#[cfg(feature = "brotli")]
impl Method for Brotli {}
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
/// `deflateBound` with gzip's 18, libzstd's `ZSTD_compressBound`, a 256th
/// and 64 bytes, and brotli's `BrotliEncoderMaxCompressedSize`, four bytes
/// in every 16 KiB and six.
#[must_use]
pub const fn longest(len: usize) -> usize {
    len + len / 64 + 1024
}

/// What the methods are to the crate alone: how each begins over what it
/// writes into, and how it ends.
mod library {
    use std::io::{self, Write};

    use super::Encoder;
    #[cfg(any(feature = "brotli", feature = "bzip2", feature = "deflate"))]
    use super::within;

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

    #[cfg(feature = "deflate")]
    impl Begin for super::Gzip {
        type Stream<W: Write> = flate2::write::GzEncoder<W>;

        #[expect(
            clippy::disallowed_methods,
            reason = "zlib's gzip encoder, this crate's alone (C-TECHNOLOGIES-1): the owner table \
                      grants this file"
        )]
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

    #[cfg(feature = "deflate")]
    impl Begin for super::Zlib {
        type Stream<W: Write> = flate2::write::ZlibEncoder<W>;

        #[expect(
            clippy::disallowed_methods,
            reason = "zlib's zlib encoder, this crate's alone (C-TECHNOLOGIES-1): the owner table \
                      grants this file"
        )]
        fn begin<W: Write>(self, writer: W) -> Result<Self::Stream<W>, io::Error> {
            Ok(flate2::write::ZlibEncoder::new(
                writer,
                flate2::Compression::new(within(self.0, 0..=9, "zlib")?),
            ))
        }

        fn end<W: Write>(stream: Self::Stream<W>) -> Result<W, io::Error> {
            stream.finish()
        }
    }

    #[cfg(feature = "deflate")]
    impl Begin for super::Deflate {
        type Stream<W: Write> = flate2::write::DeflateEncoder<W>;

        #[expect(
            clippy::disallowed_methods,
            reason = "zlib's raw deflate encoder, this crate's alone (C-TECHNOLOGIES-1): the owner \
                      table grants this file"
        )]
        fn begin<W: Write>(self, writer: W) -> Result<Self::Stream<W>, io::Error> {
            Ok(flate2::write::DeflateEncoder::new(
                writer,
                flate2::Compression::new(within(self.0, 0..=9, "deflate")?),
            ))
        }

        fn end<W: Write>(stream: Self::Stream<W>) -> Result<W, io::Error> {
            stream.finish()
        }
    }

    #[cfg(feature = "bzip2")]
    impl Begin for super::Bzip2 {
        type Stream<W: Write> = bzip2::write::BzEncoder<W>;

        #[expect(
            clippy::disallowed_methods,
            reason = "libbz2's encoder, this crate's alone (C-TECHNOLOGIES-1): the owner table \
                      grants this file"
        )]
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

    #[cfg(feature = "xz")]
    impl Begin for super::Xz {
        type Stream<W: Write> = liblzma::write::XzEncoder<W>;

        #[expect(
            clippy::disallowed_methods,
            reason = "liblzma's stream encoders, this crate's alone (C-TECHNOLOGIES-1): the owner \
                      table grants this file"
        )]
        fn begin<W: Write>(self, writer: W) -> Result<Self::Stream<W>, io::Error> {
            let check = match self.check {
                super::Check::None => liblzma::stream::Check::None,
                super::Check::Crc32 => liblzma::stream::Check::Crc32,
                super::Check::Crc64 => liblzma::stream::Check::Crc64,
                super::Check::Sha256 => liblzma::stream::Check::Sha256,
            };
            let stream = if let Some(dictionary) = self.dictionary_bytes {
                let mut options = liblzma::stream::LzmaOptions::new_preset(self.preset)?;
                options.dict_size(dictionary);
                let mut filters = liblzma::stream::Filters::new();
                filters.lzma2(&options);
                liblzma::stream::Stream::new_stream_encoder(&filters, check)?
            } else {
                liblzma::stream::Stream::new_easy_encoder(self.preset, check)?
            };
            Ok(liblzma::write::XzEncoder::new_stream(writer, stream))
        }

        fn end<W: Write>(stream: Self::Stream<W>) -> Result<W, io::Error> {
            stream.finish()
        }
    }

    #[cfg(feature = "xz")]
    impl Begin for super::Lzma {
        type Stream<W: Write> = liblzma::write::XzEncoder<W>;

        #[expect(
            clippy::disallowed_methods,
            reason = "liblzma's raw LZMA encoder, this crate's alone (C-TECHNOLOGIES-1): the owner \
                      table grants this file"
        )]
        fn begin<W: Write>(self, writer: W) -> Result<Self::Stream<W>, io::Error> {
            let options = liblzma::stream::LzmaOptions::new_preset(self.0)?;
            Ok(liblzma::write::XzEncoder::new_stream(
                writer,
                liblzma::stream::Stream::new_lzma_encoder(&options)?,
            ))
        }

        fn end<W: Write>(stream: Self::Stream<W>) -> Result<W, io::Error> {
            stream.finish()
        }
    }

    #[cfg(feature = "zstd")]
    impl Begin for super::Zstd {
        type Stream<W: Write> = zstd::stream::write::Encoder<'static, W>;

        #[expect(
            clippy::disallowed_methods,
            reason = "libzstd's stream encoder, this crate's alone (C-TECHNOLOGIES-1): the owner \
                      table grants this file"
        )]
        fn begin<W: Write>(self, writer: W) -> Result<Self::Stream<W>, io::Error> {
            zstd::stream::write::Encoder::new(writer, self.0)
        }

        fn end<W: Write>(stream: Self::Stream<W>) -> Result<W, io::Error> {
            stream.finish()
        }
    }

    /// The buffer the Brotli encoder writes its output through, and the
    /// most it is handed at once: the size `brotli`'s own `BrotliCompress`
    /// uses for both.
    #[cfg(feature = "brotli")]
    const BROTLI_BUFFER: usize = 4096;

    /// Brotli's encoder, handed what it compresses in pieces of at most
    /// [`BROTLI_BUFFER`], as `brotli`'s own `BrotliCompress` reads a file:
    /// the encoder reckons the input's size, which some of its choices
    /// follow, by what it holds when it first compresses a block, so that a
    /// stream written whole is the bytes `BrotliCompress` makes of it. It
    /// is `brotli`'s writer of its own allocator and output
    /// (`CompressorWriterCustomIo`): its writer on the standard library,
    /// and the standard library's allocator, come with the crate's `std`
    /// feature alone, which links alloc-stdlib, a crate that ships no
    /// licence file and so cannot go out in a package
    /// (ci/debian-copyright.py).
    #[cfg(feature = "brotli")]
    pub struct BrotliStream<W: Write>(Box<BrotliWriter<W>>);

    /// `brotli`'s writer as [`BrotliStream`] holds it.
    #[cfg(feature = "brotli")]
    type BrotliWriter<W> =
        brotli::enc::writer::CompressorWriterCustomIo<io::Error, Output<W>, Cells<u8>, Heap>;

    /// The encoder's allocator: every cell a vector of its type's default
    /// value, given back when it is dropped -- what the standard library's
    /// allocator of `alloc-stdlib` is, written here.
    #[cfg(feature = "brotli")]
    #[derive(Debug, Clone, Copy, Default)]
    pub(crate) struct Heap;

    /// One cell of [`Heap`].
    #[cfg(feature = "brotli")]
    pub(crate) struct Cells<T>(Box<[T]>);

    #[cfg(feature = "brotli")]
    impl<T> Default for Cells<T> {
        fn default() -> Self {
            Self(Box::new([]))
        }
    }

    #[cfg(feature = "brotli")]
    impl<T> brotli::SliceWrapper<T> for Cells<T> {
        fn slice(&self) -> &[T] {
            &self.0
        }
    }

    #[cfg(feature = "brotli")]
    impl<T> brotli::SliceWrapperMut<T> for Cells<T> {
        fn slice_mut(&mut self) -> &mut [T] {
            &mut self.0
        }
    }

    #[cfg(feature = "brotli")]
    impl<T: Clone + Default> brotli::Allocator<T> for Heap {
        type AllocatedMemory = Cells<T>;

        fn alloc_cell(&mut self, length: usize) -> Cells<T> {
            Cells(vec![T::default(); length].into_boxed_slice())
        }

        fn free_cell(&mut self, _cell: Cells<T>) {}
    }

    #[cfg(feature = "brotli")]
    impl brotli::enc::BrotliAlloc for Heap {}

    /// Where the Brotli encoder writes: `W`, through `brotli`'s own trait
    /// of a writer.
    #[cfg(feature = "brotli")]
    pub(crate) struct Output<W>(pub(crate) W);

    #[cfg(feature = "brotli")]
    impl<W: Write> brotli::CustomWrite<io::Error> for Output<W> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    /// Said by its method alone: the library's state is its own.
    #[cfg(feature = "brotli")]
    impl<W: Write> std::fmt::Debug for BrotliStream<W> {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter
                .debug_tuple("BrotliStream")
                .finish_non_exhaustive()
        }
    }

    #[cfg(feature = "brotli")]
    impl<W: Write> Write for BrotliStream<W> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            brotli::CustomWrite::write(&mut *self.0, &bytes[..bytes.len().min(BROTLI_BUFFER)])
        }

        /// Flushed by its end alone, as every compressed stream of the
        /// crate is.
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[cfg(feature = "brotli")]
    impl Begin for super::Brotli {
        type Stream<W: Write> = BrotliStream<W>;

        #[expect(
            clippy::disallowed_methods,
            reason = "brotli's encoder, this crate's alone (C-TECHNOLOGIES-1): the owner table \
                      grants this file"
        )]
        fn begin<W: Write>(self, writer: W) -> Result<Self::Stream<W>, io::Error> {
            let quality = within(self.quality, 0..=11, "Brotli's quality")?;
            let window = within(self.window, 10..=24, "Brotli's window")?;
            let mut heap = Heap;
            Ok(BrotliStream(Box::new(BrotliWriter::new(
                Output(writer),
                brotli::Allocator::<u8>::alloc_cell(&mut heap, BROTLI_BUFFER),
                heap,
                io::Error::new(io::ErrorKind::InvalidData, "the Brotli encoder failed"),
                io::Error::new(
                    io::ErrorKind::WriteZero,
                    "the Brotli stream's writer took nothing",
                ),
                quality,
                window,
            ))))
        }

        fn end<W: Write>(stream: Self::Stream<W>) -> Result<W, io::Error> {
            stream.0.finish().map(|Output(writer)| writer)
        }
    }
}

/// A stream being compressed into `W`.
pub struct Encoder<W: Write>(Inner<W>);

/// The encoder of each method: each method type's own stream.
enum Inner<W: Write> {
    /// Not compressed.
    Plain(W),
    /// gzip.
    #[cfg(feature = "deflate")]
    Gzip(<Gzip as library::Begin>::Stream<W>),
    /// zlib.
    #[cfg(feature = "deflate")]
    Zlib(<Zlib as library::Begin>::Stream<W>),
    /// Raw deflate.
    #[cfg(feature = "deflate")]
    Deflate(<Deflate as library::Begin>::Stream<W>),
    /// bzip2.
    #[cfg(feature = "bzip2")]
    Bzip2(<Bzip2 as library::Begin>::Stream<W>),
    /// xz or lzma, both liblzma's stream encoder.
    #[cfg(feature = "xz")]
    Xz(<Xz as library::Begin>::Stream<W>),
    /// Zstandard.
    #[cfg(feature = "zstd")]
    Zstd(<Zstd as library::Begin>::Stream<W>),
    /// Brotli.
    #[cfg(feature = "brotli")]
    Brotli(<Brotli as library::Begin>::Stream<W>),
}

impl<W: Write> Encoder<W> {
    /// An encoder of `encoding` into `writer`.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] for a deflate level above 9, a bzip2
    /// level outside 1 to 9, a Brotli quality above 11 or a window outside
    /// 10 to 24, which their libraries meet by aborting or by changing them;
    /// and what the encoder's library says
    /// where it cannot start: a preset or dictionary liblzma does not have,
    /// or a level libzstd refuses.
    pub fn new(encoding: Encoding, writer: W) -> Result<Self, io::Error> {
        Ok(Self(match encoding {
            Encoding::Plain(plain) => Inner::Plain(plain.begin(writer)?),
            #[cfg(feature = "deflate")]
            Encoding::Gzip(gzip) => Inner::Gzip(gzip.begin(writer)?),
            #[cfg(feature = "deflate")]
            Encoding::Zlib(zlib) => Inner::Zlib(zlib.begin(writer)?),
            #[cfg(feature = "deflate")]
            Encoding::Deflate(deflate) => Inner::Deflate(deflate.begin(writer)?),
            #[cfg(feature = "bzip2")]
            Encoding::Bzip2(bzip2) => Inner::Bzip2(bzip2.begin(writer)?),
            #[cfg(feature = "xz")]
            Encoding::Xz(xz) => Inner::Xz(xz.begin(writer)?),
            #[cfg(feature = "xz")]
            Encoding::Lzma(lzma) => Inner::Xz(lzma.begin(writer)?),
            #[cfg(feature = "zstd")]
            Encoding::Zstd(zstd) => Inner::Zstd(zstd.begin(writer)?),
            #[cfg(feature = "brotli")]
            Encoding::Brotli(brotli) => Inner::Brotli(brotli.begin(writer)?),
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
            #[cfg(feature = "deflate")]
            Inner::Gzip(encoder) => Gzip::end(encoder),
            #[cfg(feature = "deflate")]
            Inner::Zlib(encoder) => Zlib::end(encoder),
            #[cfg(feature = "deflate")]
            Inner::Deflate(encoder) => Deflate::end(encoder),
            #[cfg(feature = "bzip2")]
            Inner::Bzip2(encoder) => Bzip2::end(encoder),
            #[cfg(feature = "xz")]
            Inner::Xz(encoder) => Xz::end(encoder),
            #[cfg(feature = "zstd")]
            Inner::Zstd(encoder) => Zstd::end(encoder),
            #[cfg(feature = "brotli")]
            Inner::Brotli(encoder) => Brotli::end(encoder),
        }
    }

    /// Its method's name.
    fn method(&self) -> &'static str {
        match &self.0 {
            Inner::Plain(_) => "plain",
            #[cfg(feature = "deflate")]
            Inner::Gzip(_) => "gzip",
            #[cfg(feature = "deflate")]
            Inner::Zlib(_) => "zlib",
            #[cfg(feature = "deflate")]
            Inner::Deflate(_) => "deflate",
            #[cfg(feature = "bzip2")]
            Inner::Bzip2(_) => "bzip2",
            #[cfg(feature = "xz")]
            Inner::Xz(_) => "xz",
            #[cfg(feature = "zstd")]
            Inner::Zstd(_) => "zstd",
            #[cfg(feature = "brotli")]
            Inner::Brotli(_) => "brotli",
        }
    }
}

/// An encoder is said by its method: what it writes into, and the
/// library's state, are its own.
impl<W: Write> fmt::Debug for Encoder<W> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Encoder")
            .field(&self.method())
            .finish()
    }
}

impl<W: Write> Write for Encoder<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match &mut self.0 {
            Inner::Plain(writer) => writer.write(bytes),
            #[cfg(feature = "deflate")]
            Inner::Gzip(encoder) => encoder.write(bytes),
            #[cfg(feature = "deflate")]
            Inner::Zlib(encoder) => encoder.write(bytes),
            #[cfg(feature = "deflate")]
            Inner::Deflate(encoder) => encoder.write(bytes),
            #[cfg(feature = "bzip2")]
            Inner::Bzip2(encoder) => encoder.write(bytes),
            #[cfg(feature = "xz")]
            Inner::Xz(encoder) => encoder.write(bytes),
            #[cfg(feature = "zstd")]
            Inner::Zstd(encoder) => encoder.write(bytes),
            #[cfg(feature = "brotli")]
            Inner::Brotli(encoder) => encoder.write(bytes),
        }
    }

    /// A compressed stream is flushed by its end alone, [`Encoder::finish`]:
    /// a flush in its middle would end a block early, and the raw LZMA
    /// encoder has no flush at all.
    fn flush(&mut self) -> io::Result<()> {
        match &mut self.0 {
            Inner::Plain(writer) => writer.flush(),
            #[cfg(any(
                feature = "brotli",
                feature = "bzip2",
                feature = "deflate",
                feature = "xz",
                feature = "zstd"
            ))]
            _ => Ok(()),
        }
    }
}

/// What `bytes` are as one Zstandard frame by `method`, the frame naming
/// its size: what a block format that compresses each block by itself
/// stores -- squashfs's data and metadata blocks, and the runs of a pack the
/// release publishes (decision 0306). Naming the size shrinks the window
/// the frame declares to fit the block, which the kernel's squashfs
/// decompressor, working from a workspace sized for one block, needs
/// (measurement 0003). It stays beside [`compressed`], which serves every
/// other whole buffer, because its frame differs by substance: libzstd's
/// compression of one whole buffer writes a single-segment frame whose
/// header carries the content's size (RFC 8878 section 3.1.1.1.1), which a
/// reader sizes what it decodes into by before it decodes, where a stream
/// begun and ended through [`compressed`] is written piece by piece and
/// names no size. A new compression context for each frame: one kept per
/// thread and used again made an image's blocks no faster (measured
/// 2026-12-27 on a build VM, 200 blocks of 128 KiB of shared libraries at
/// level 15: 2.37 to 2.70 s with a new context each, 2.39 to 2.49 s with
/// one kept; 4 KiB blocks 93 against 95 ms), so the simpler form stands.
///
/// # Errors
///
/// What libzstd says where it cannot take the memory.
#[cfg(feature = "zstd")]
#[expect(
    clippy::disallowed_methods,
    reason = "libzstd's frame of a whole buffer, this crate's alone (C-TECHNOLOGIES-1): the owner \
              table grants this file"
)]
pub fn zstd_frame(method: Zstd, bytes: &[u8]) -> Result<Vec<u8>, io::Error> {
    zstd::bulk::compress(bytes, method.0)
}

/// The version of libzstd that writes [`zstd_frame`]'s frames and
/// [`Encoding::Zstd`]'s streams, as it says it: two encoders of the same
/// version and level write the same bytes, so a writer of compressed blocks
/// names it beside its level (a pack's header, the cache's key).
#[cfg(feature = "zstd")]
#[must_use]
pub fn zstd_version() -> &'static str {
    zstd::zstd_safe::version_string()
}

/// `level`, where `levels` holds it; refused as `method`'s otherwise.
#[cfg(any(feature = "brotli", feature = "bzip2", feature = "deflate"))]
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
mod tests;
