// SPDX-License-Identifier: Apache-2.0

//! What the formats are to the crate alone: how each begins over its input,
//! and its library's decoder as the [`Decoder`](super::Decoder) reads it.
//! Each format's part is built with its feature alone, so that a program
//! links the libraries of the features it names and no other.

use std::io::{self, Read};

use super::{Bounds, Encoding, Error};

/// The input of a decoder, telling apart a failure of its own from the
/// decoder's -- a library hands its input's error on as it is -- and
/// reading again where a read was interrupted, before a library sees it:
/// zlib's gzip reader takes any failure of the header's read for the end of
/// its stream at the read after.
#[derive(Debug)]
pub struct Tapped<R> {
    /// The input.
    inner: R,
    /// Whether its last read failed.
    failed: bool,
}

impl<R> Tapped<R> {
    /// `inner`, not yet read.
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            failed: false,
        }
    }

    /// Whether its last read failed: for the formats whose decoders are
    /// the crate's own types.
    #[cfg(any(feature = "brotli", feature = "lzw"))]
    pub(crate) fn failed(&self) -> bool {
        self.failed
    }
}

impl<R: Read> Read for Tapped<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let read = self.inner.read(buffer);
            match &read {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                _ => {
                    self.failed = read.is_err();
                    return read;
                }
            }
        }
    }
}

/// What a library's own word says of memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Want {
    /// The stream asked for more than its bound.
    Bounded,
    /// The library could not take what it needed.
    Untaken,
}

/// A library's decoder over its [`Tapped`] input.
pub trait Library: Read {
    /// Whether the input's last read failed.
    fn input_failed(&self) -> bool;

    /// How many bytes of the input a format that ends by itself took to its
    /// end; nothing for one read to the end of its input.
    fn consumed(&self) -> Option<u64> {
        None
    }

    /// What `error`, the library's own, says of memory, where it says
    /// anything.
    fn want(&self, _error: &io::Error) -> Option<Want> {
        None
    }
}

/// How a format begins.
pub trait Begin {
    /// Its name.
    fn encoding(&self) -> Encoding;

    /// Its library's decoder over `input`, held to `bounds`' memory.
    ///
    /// # Errors
    ///
    /// Why it could not begin: no memory, a bound below what it takes, or
    /// a format this build of the crate does not decode.
    fn begin<'a, R: Read + 'a>(
        self,
        input: Tapped<R>,
        bounds: Bounds,
    ) -> Result<Box<dyn Library + 'a>, Error>;
}

impl<R: Read> Library for Tapped<R> {
    fn input_failed(&self) -> bool {
        self.failed
    }
}

/// Not compressed: the stream is what it holds, held to the same bound.
impl Begin for super::Plain {
    fn encoding(&self) -> Encoding {
        Encoding::Plain
    }

    fn begin<'a, R: Read + 'a>(
        self,
        input: Tapped<R>,
        _: Bounds,
    ) -> Result<Box<dyn Library + 'a>, Error> {
        Ok(Box::new(input))
    }
}

/// A format named at run time begins as the type of its name, where its
/// feature is built; refused as [`Error::Unbuilt`], naming the feature,
/// where it is not.
impl Begin for Encoding {
    fn encoding(&self) -> Encoding {
        *self
    }

    fn begin<'a, R: Read + 'a>(
        self,
        input: Tapped<R>,
        bounds: Bounds,
    ) -> Result<Box<dyn Library + 'a>, Error> {
        match self {
            Self::Plain => super::Plain.begin(input, bounds),
            #[cfg(feature = "deflate")]
            Self::Gzip => super::Gzip::default().begin(input, bounds),
            #[cfg(feature = "deflate")]
            Self::Zlib => super::Zlib::default().begin(input, bounds),
            #[cfg(feature = "deflate")]
            Self::Deflate => super::Deflate::default().begin(input, bounds),
            #[cfg(feature = "xz")]
            Self::Xz => super::Xz::default().begin(input, bounds),
            #[cfg(feature = "xz")]
            Self::Lzma => super::Lzma::default().begin(input, bounds),
            #[cfg(feature = "zstd")]
            Self::Zstd => super::Zstd::default().begin(input, bounds),
            #[cfg(feature = "bzip2")]
            Self::Bzip2 => super::Bzip2::default().begin(input, bounds),
            #[cfg(feature = "brotli")]
            Self::Brotli => super::Brotli::default().begin(input, bounds),
            #[cfg(feature = "lzw")]
            Self::Lzw => super::Lzw::PDF.begin(input, bounds),
            #[cfg(not(all(
                feature = "brotli",
                feature = "bzip2",
                feature = "deflate",
                feature = "lzw",
                feature = "xz",
                feature = "zstd"
            )))]
            unbuilt => Err(Error::Unbuilt {
                encoding: unbuilt,
                feature: unbuilt.feature().unwrap_or_default(),
            }),
        }
    }
}

/// The deflate framings, by zlib.
#[cfg(feature = "deflate")]
mod deflate {
    use std::io::{self, Read};

    use flate2::{Decompress, FlushDecompress, Status};

    use super::super::{Bounds, Deflate, DeflateZeroDictionary, Encoding, Error, Gzip, Zlib};
    use super::{Begin, Library, Tapped};

    /// Deflate's window (RFC 1951 section 2), all zeros: the preset
    /// dictionary of [`DeflateZeroDictionary`].
    static ZERO_WINDOW: [u8; 32 * 1024] = [0; 32 * 1024];

    /// The piece of the input zlib is handed at a time: its window.
    const INPUT_PIECE: usize = 32 << 10;

    impl<R: Read> Library for flate2::read::MultiGzDecoder<Tapped<R>> {
        fn input_failed(&self) -> bool {
            self.get_ref().failed
        }
    }

    /// gzip, by zlib: every member of the file, one after the other, as
    /// gzip itself reads it, whatever level each was written at.
    impl Begin for Gzip {
        fn encoding(&self) -> Encoding {
            Encoding::Gzip
        }

        #[expect(
            clippy::disallowed_methods,
            reason = "zlib's gzip decoder through flate2, the decoder's alone \
                      (C-FORMATS-1): the owner table grants this file"
        )]
        fn begin<'a, R: Read + 'a>(
            self,
            input: Tapped<R>,
            _: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            Ok(Box::new(flate2::read::MultiGzDecoder::new(input)))
        }
    }

    /// One zlib or raw deflate stream inflated by zlib from its input,
    /// handing on what zlib inflated before it found the stream broken and
    /// saying the fault at the read after: zlib writes what it can before it
    /// meets a fault, and a reader that keeps what was decoded keeps that
    /// too (the PDF engine, REQ-PDF-5) -- flate2's own readers drop it.
    struct Inflating<R> {
        /// The input.
        input: Tapped<R>,
        /// The piece of it read and not yet all inflated.
        piece: Vec<u8>,
        /// Where in the piece zlib goes on.
        start: usize,
        /// How much of the piece was read.
        end: usize,
        /// Whether the input has ended.
        input_ended: bool,
        /// zlib's inflater.
        inflater: Decompress,
        /// The fault found after the last bytes handed on, said next.
        fault: Option<io::Error>,
        /// Whether the stream's last block was inflated.
        ended: bool,
    }

    impl<R> Inflating<R> {
        /// `inflater` over `input`, not yet read.
        fn new(input: Tapped<R>, inflater: Decompress) -> Self {
            Self {
                input,
                piece: vec![0; INPUT_PIECE],
                start: 0,
                end: 0,
                input_ended: false,
                inflater,
                fault: None,
                ended: false,
            }
        }
    }

    impl<R: Read> Read for Inflating<R> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if let Some(fault) = self.fault.take() {
                return Err(fault);
            }
            if self.ended || buffer.is_empty() {
                return Ok(0);
            }
            loop {
                if self.start == self.end && !self.input_ended {
                    let read = self.input.read(&mut self.piece)?;
                    (self.start, self.end, self.input_ended) = (0, read, read == 0);
                }
                let (taken, made) = (self.inflater.total_in(), self.inflater.total_out());
                let flush = if self.input_ended {
                    FlushDecompress::Finish
                } else {
                    FlushDecompress::None
                };
                let status =
                    self.inflater
                        .decompress(&self.piece[self.start..self.end], buffer, flush);
                let taken = usize::try_from(self.inflater.total_in() - taken).unwrap_or(usize::MAX);
                let made = usize::try_from(self.inflater.total_out() - made).unwrap_or(usize::MAX);
                self.start = self.start.saturating_add(taken).min(self.end);
                match status {
                    Ok(Status::StreamEnd) => {
                        self.ended = true;
                        return Ok(made);
                    }
                    Ok(_) if made > 0 => return Ok(made),
                    Ok(_) if self.input_ended => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "the deflate stream ends before its last block",
                        ));
                    }
                    Ok(_) => {}
                    Err(why) => {
                        let fault = io::Error::new(io::ErrorKind::InvalidData, why);
                        if made == 0 {
                            return Err(fault);
                        }
                        self.fault = Some(fault);
                        return Ok(made);
                    }
                }
            }
        }
    }

    impl<R: Read> Library for Inflating<R> {
        fn input_failed(&self) -> bool {
            self.input.failed
        }

        fn consumed(&self) -> Option<u64> {
            Some(self.inflater.total_in())
        }
    }

    /// zlib, by zlib: one stream, whatever level it was written at.
    impl Begin for Zlib {
        fn encoding(&self) -> Encoding {
            Encoding::Zlib
        }

        #[expect(
            clippy::disallowed_methods,
            reason = "zlib's inflater through flate2, the decoder's alone \
                      (C-FORMATS-1): the owner table grants this file"
        )]
        fn begin<'a, R: Read + 'a>(
            self,
            input: Tapped<R>,
            _: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            Ok(Box::new(Inflating::new(input, Decompress::new(true))))
        }
    }

    /// Raw deflate, by zlib: one stream, as ZIP's method 8 stores it,
    /// whatever level it was written at.
    impl Begin for Deflate {
        fn encoding(&self) -> Encoding {
            Encoding::Deflate
        }

        #[expect(
            clippy::disallowed_methods,
            reason = "zlib's inflater through flate2, the decoder's alone \
                      (C-FORMATS-1): the owner table grants this file"
        )]
        fn begin<'a, R: Read + 'a>(
            self,
            input: Tapped<R>,
            _: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            Ok(Box::new(Inflating::new(input, Decompress::new(false))))
        }
    }

    /// Raw deflate over zlib's inflater set to its preset dictionary, which
    /// a raw inflater takes before its first byte.
    impl Begin for DeflateZeroDictionary {
        fn encoding(&self) -> Encoding {
            Encoding::Deflate
        }

        #[expect(
            clippy::disallowed_methods,
            reason = "zlib's inflater through flate2, the decoder's alone \
                      (C-FORMATS-1): the owner table grants this file"
        )]
        fn begin<'a, R: Read + 'a>(
            self,
            input: Tapped<R>,
            bounds: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            let mut inflater = Decompress::new(false);
            let set = inflater
                .set_dictionary(&ZERO_WINDOW)
                .map_err(io::Error::other);
            set.map_err(|why| super::super::refusal(Encoding::Deflate, bounds, None, why))?;
            Ok(Box::new(Inflating::new(input, inflater)))
        }
    }
}

/// xz and lzma, by liblzma.
#[cfg(feature = "xz")]
pub(crate) mod xz {
    use std::io::{self, Read};

    use super::super::{Bounds, Encoding, Error, Lzma, Xz, refusal};
    use super::{Begin, Library, Tapped, Want};

    /// What liblzma's `error` says of memory: its limit met, or none to
    /// take.
    pub(crate) fn lzma_want(error: &io::Error) -> Option<Want> {
        match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<liblzma::stream::Error>())
        {
            Some(liblzma::stream::Error::MemLimit) => Some(Want::Bounded),
            Some(liblzma::stream::Error::Mem) => Some(Want::Untaken),
            _ => None,
        }
    }

    /// What liblzma's `error` says of a stream of `encoding` held to
    /// `bounds`.
    pub(crate) fn lzma_refusal(encoding: Encoding, bounds: Bounds, error: io::Error) -> Error {
        refusal(encoding, bounds, lzma_want(&error), error)
    }

    impl<R: Read> Library for liblzma::read::XzDecoder<Tapped<R>> {
        fn input_failed(&self) -> bool {
            self.get_ref().failed
        }

        fn consumed(&self) -> Option<u64> {
            Some(self.total_in())
        }

        fn want(&self, error: &io::Error) -> Option<Want> {
            lzma_want(error)
        }
    }

    /// liblzma's decoder of `stream` over `input`, or why it could not
    /// begin.
    #[expect(
        clippy::disallowed_methods,
        reason = "liblzma's decoder through its reader, the decoder's alone \
                  (C-FORMATS-1): the owner table grants this file"
    )]
    pub(crate) fn lzma<'a, R: Read + 'a>(
        encoding: Encoding,
        input: Tapped<R>,
        bounds: Bounds,
        stream: Result<liblzma::stream::Stream, liblzma::stream::Error>,
    ) -> Result<Box<dyn Library + 'a>, Error> {
        let stream = stream.map_err(|error| lzma_refusal(encoding, bounds, error.into()))?;
        Ok(Box::new(liblzma::read::XzDecoder::new_stream(
            input, stream,
        )))
    }

    /// xz, by liblzma: every stream of the file and the padding between
    /// them, each block's check verified, and a check liblzma does not know
    /// refused, whatever preset, check and dictionary it was written with.
    impl Begin for Xz {
        fn encoding(&self) -> Encoding {
            Encoding::Xz
        }

        #[expect(
            clippy::disallowed_methods,
            reason = "liblzma's xz decoder, the decoder's alone \
                      (C-FORMATS-1): the owner table grants this file"
        )]
        fn begin<'a, R: Read + 'a>(
            self,
            input: Tapped<R>,
            bounds: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            let flags = liblzma::stream::CONCATENATED | liblzma::stream::TELL_UNSUPPORTED_CHECK;
            let stream = liblzma::stream::Stream::new_stream_decoder(bounds.memory_bytes, flags);
            lzma(Encoding::Xz, input, bounds, stream)
        }
    }

    /// The raw LZMA stream of LZMA Utils' `.lzma`, by liblzma: one stream,
    /// whatever preset it was written at.
    impl Begin for Lzma {
        fn encoding(&self) -> Encoding {
            Encoding::Lzma
        }

        #[expect(
            clippy::disallowed_methods,
            reason = "liblzma's raw LZMA decoder, the decoder's alone \
                      (C-FORMATS-1): the owner table grants this file"
        )]
        fn begin<'a, R: Read + 'a>(
            self,
            input: Tapped<R>,
            bounds: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            let stream = liblzma::stream::Stream::new_lzma_decoder(bounds.memory_bytes);
            lzma(Encoding::Lzma, input, bounds, stream)
        }
    }
}

/// Zstandard, by libzstd.
#[cfg(feature = "zstd")]
pub(crate) mod zstd {
    use std::io::{self, Read};

    use super::super::{Bounds, Encoding, Error, Zstd, refusal, window_log};
    use super::{Begin, Library, Tapped, Want};

    /// libzstd's decoder over a [`Tapped`] input.
    pub(crate) type ZstdDecoder<R> =
        ::zstd::stream::read::Decoder<'static, io::BufReader<Tapped<R>>>;

    impl<R: Read> Library for ZstdDecoder<R> {
        fn input_failed(&self) -> bool {
            self.get_ref().get_ref().failed
        }

        /// A window past the largest it was let take; in the decoder of the
        /// input's type alone, so that libzstd is linked where it is read.
        fn want(&self, error: &io::Error) -> Option<Want> {
            error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<::zstd::Error>())
                .is_some_and(|refused| {
                    refused.is(
                        ::zstd::zstd_safe::zstd_sys::ZSTD_ErrorCode::ZSTD_error_frameParameter_windowTooLarge,
                    )
                })
                .then_some(Want::Bounded)
        }
    }

    /// libzstd's `decoder`, held to the largest window within `bounds`'
    /// memory, or why it could not begin: no memory for it, or a bound
    /// below the least window libzstd takes, which the decoder refuses
    /// before it asks.
    pub(crate) fn zstd<'a, R: Read + 'a>(
        bounds: Bounds,
        decoder: Result<ZstdDecoder<R>, io::Error>,
    ) -> Result<Box<dyn Library + 'a>, Error> {
        let memory = Error::Memory {
            encoding: Encoding::Zstd,
            limit: bounds.memory_bytes,
        };
        let mut decoder = decoder.map_err(|error| refusal(Encoding::Zstd, bounds, None, error))?;
        decoder
            .window_log_max(window_log(bounds.memory_bytes))
            .map_err(|_| memory)?;
        Ok(Box::new(decoder))
    }

    /// Zstandard, by libzstd: every frame of the file, skippable ones
    /// skipped, whatever level it was written at.
    impl Begin for Zstd {
        fn encoding(&self) -> Encoding {
            Encoding::Zstd
        }

        #[expect(
            clippy::disallowed_methods,
            reason = "libzstd's decoder, the decoder's alone \
                      (C-FORMATS-1): the owner table grants this file"
        )]
        fn begin<'a, R: Read + 'a>(
            self,
            input: Tapped<R>,
            bounds: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            zstd(bounds, ::zstd::stream::read::Decoder::new(input))
        }
    }
}

/// bzip2, by libbz2.
#[cfg(feature = "bzip2")]
mod bzip2 {
    use std::io::Read;

    use super::super::{Bounds, Bzip2, Encoding, Error};
    use super::{Begin, Library, Tapped};

    impl<R: Read> Library for ::bzip2::read::MultiBzDecoder<Tapped<R>> {
        fn input_failed(&self) -> bool {
            self.get_ref().failed
        }
    }

    /// bzip2, by libbz2: every stream of the file, one after the other, as
    /// bzip2 itself reads it, whatever level it was written at.
    impl Begin for Bzip2 {
        fn encoding(&self) -> Encoding {
            Encoding::Bzip2
        }

        #[expect(
            clippy::disallowed_methods,
            reason = "libbz2's decoder through bzip2, the decoder's alone \
                      (C-FORMATS-1): the owner table grants this file"
        )]
        fn begin<'a, R: Read + 'a>(
            self,
            input: Tapped<R>,
            _: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            Ok(Box::new(::bzip2::read::MultiBzDecoder::new(input)))
        }
    }
}
