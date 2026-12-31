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
/// a reader of a library's that took the interruption for a failure would
/// say the stream refused at the read after.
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
    #[cfg(any(
        feature = "brotli",
        feature = "bzip2",
        feature = "deflate",
        feature = "lzw",
        feature = "zstd"
    ))]
    pub(crate) fn failed(&self) -> bool {
        self.failed
    }
}

impl<R: Read> Read for Tapped<R> {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, io::Error> {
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

/// The deflate framings, by zlib, through atomos's own binding of it.
#[cfg(feature = "deflate")]
pub(crate) mod deflate {
    use std::io;

    use atomos_zlib::{Framing, Inflate};

    use super::super::streams::{Members, Stream, Streams};
    use super::super::{
        Bounds, Deflate, DeflateZeroDictionary, Encoding, Error, Gzip, Zlib, refusal,
    };
    use super::{Begin, Library, Tapped, Want};

    /// Deflate's window (RFC 1951 section 2), all zeros: the preset
    /// dictionary of [`DeflateZeroDictionary`].
    static ZERO_WINDOW: [u8; 32 * 1024] = [0; 32 * 1024];

    /// zlib's word as a read says it: of the stream's data, or of none.
    fn said(error: atomos_zlib::Error) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, error)
    }

    /// What zlib's `error` says of memory, where it says anything.
    pub(crate) fn want(error: &atomos_zlib::Error) -> Option<Want> {
        match error {
            atomos_zlib::Error::Bounded { .. } => Some(Want::Bounded),
            atomos_zlib::Error::Unallocated(_) => Some(Want::Untaken),
            _ => None,
        }
    }

    impl Stream for Inflate {
        fn step(
            &mut self,
            input: &[u8],
            output: &mut [u8],
        ) -> (usize, usize, Result<bool, io::Error>) {
            let step = self.inflate(input, output);
            (step.read, step.written, step.ended.map_err(said))
        }

        fn again(&mut self) -> Result<(), io::Error> {
            self.reset().map_err(said)
        }

        fn want(&self, error: &io::Error) -> Option<Want> {
            error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<atomos_zlib::Error>())
                .and_then(want)
        }
    }

    /// zlib's inflater of `framing`, held to `bounds`' memory and set to
    /// `window` where it has one, or why it could not begin.
    #[expect(
        clippy::disallowed_methods,
        reason = "zlib's inflater through atomos-zlib, the decoder's alone (C-TECHNOLOGIES-1): \
                  the owner table grants this file"
    )]
    fn inflater(
        encoding: Encoding,
        framing: Framing,
        bounds: Bounds,
        window: Option<&[u8]>,
    ) -> Result<Inflate, Error> {
        let refused =
            |error: atomos_zlib::Error| refusal(encoding, bounds, want(&error), said(error));
        let mut inflate = Inflate::new(framing, bounds.memory_bytes).map_err(refused)?;
        window
            .map_or(Ok(()), |window| inflate.set_dictionary(window))
            .map_err(refused)?;
        Ok(inflate)
    }

    /// gzip, by zlib: every member of the file, one after the other, as
    /// gzip itself reads it, whatever level each was written at.
    impl Begin for Gzip {
        fn encoding(&self) -> Encoding {
            Encoding::Gzip
        }

        fn begin<'a, R: io::Read + 'a>(
            self,
            input: Tapped<R>,
            bounds: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            let inflater = inflater(Encoding::Gzip, Framing::Gzip, bounds, None)?;
            Ok(Box::new(Streams::new(input, inflater, Members::Several)))
        }
    }

    /// zlib, by zlib: one stream, whatever level it was written at.
    impl Begin for Zlib {
        fn encoding(&self) -> Encoding {
            Encoding::Zlib
        }

        fn begin<'a, R: io::Read + 'a>(
            self,
            input: Tapped<R>,
            bounds: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            let inflater = inflater(Encoding::Zlib, Framing::Zlib, bounds, None)?;
            Ok(Box::new(Streams::new(input, inflater, Members::One)))
        }
    }

    /// Raw deflate, by zlib: one stream, as ZIP's method 8 stores it,
    /// whatever level it was written at.
    impl Begin for Deflate {
        fn encoding(&self) -> Encoding {
            Encoding::Deflate
        }

        fn begin<'a, R: io::Read + 'a>(
            self,
            input: Tapped<R>,
            bounds: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            let inflater = inflater(Encoding::Deflate, Framing::Raw, bounds, None)?;
            Ok(Box::new(Streams::new(input, inflater, Members::One)))
        }
    }

    /// Raw deflate over zlib's inflater set to its preset dictionary, which
    /// a raw inflater takes before its first byte.
    impl Begin for DeflateZeroDictionary {
        fn encoding(&self) -> Encoding {
            Encoding::Deflate
        }

        fn begin<'a, R: io::Read + 'a>(
            self,
            input: Tapped<R>,
            bounds: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            let inflater = inflater(
                Encoding::Deflate,
                Framing::Raw,
                bounds,
                Some(&ZERO_WINDOW[..]),
            )?;
            Ok(Box::new(Streams::new(input, inflater, Members::One)))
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
                  (C-TECHNOLOGIES-1): the owner table grants this file"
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
                      (C-TECHNOLOGIES-1): the owner table grants this file"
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
                      (C-TECHNOLOGIES-1): the owner table grants this file"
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

/// bzip2, by libbzip2, through atomos's own binding of it.
#[cfg(feature = "bzip2")]
pub(crate) mod bzip2 {
    use std::io;

    use atomos_bzip2::Decompress;

    use super::super::streams::{Members, Stream, Streams};
    use super::super::{Bounds, Bzip2, Encoding, Error, refusal};
    use super::{Begin, Library, Tapped, Want};

    /// libbzip2's word as a read says it: of the stream's data, or of none.
    fn said(error: atomos_bzip2::Error) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, error)
    }

    /// What libbzip2's `error` says of memory, where it says anything.
    pub(crate) fn want(error: &atomos_bzip2::Error) -> Option<Want> {
        match error {
            atomos_bzip2::Error::Bounded { .. } => Some(Want::Bounded),
            atomos_bzip2::Error::Unallocated(_) => Some(Want::Untaken),
            _ => None,
        }
    }

    /// libbzip2's decompressor of each stream of a file in turn, every one
    /// held to the same memory: libbzip2 begins a stream only by a
    /// decompressor of its own.
    pub(crate) struct Decompressing {
        /// The decompressor of the stream being read; none between the end
        /// of one and the making of the next.
        decompress: Option<Decompress>,
        /// The memory each may take.
        pub(crate) limit: u64,
    }

    impl Decompressing {
        /// A decompressor whose allocations may hold `limit` bytes, or why
        /// libbzip2 could not make one.
        #[expect(
            clippy::disallowed_methods,
            reason = "libbzip2's decompressor through atomos-bzip2, the decoder's alone \
                      (C-TECHNOLOGIES-1): the owner table grants this file"
        )]
        pub(crate) fn new(limit: u64) -> Result<Self, atomos_bzip2::Error> {
            Ok(Self {
                decompress: Some(Decompress::new(limit)?),
                limit,
            })
        }
    }

    impl Stream for Decompressing {
        fn step(
            &mut self,
            input: &[u8],
            output: &mut [u8],
        ) -> (usize, usize, Result<bool, io::Error>) {
            let Some(decompress) = self.decompress.as_mut() else {
                return (0, 0, Err(io::Error::other("no decompressor was made")));
            };
            let step = decompress.decompress(input, output);
            (step.read, step.written, step.ended.map_err(said))
        }

        fn again(&mut self) -> Result<(), io::Error> {
            // The ended stream's memory is given back before the next's is
            // taken, so that the two are never held at once.
            self.decompress = None;
            self.decompress = Self::new(self.limit).map_err(said)?.decompress;
            Ok(())
        }

        fn want(&self, error: &io::Error) -> Option<Want> {
            error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<atomos_bzip2::Error>())
                .and_then(want)
        }
    }

    /// bzip2, by libbzip2: every stream of the file, one after the other,
    /// as bzip2 itself reads it, whatever level it was written at.
    impl Begin for Bzip2 {
        fn encoding(&self) -> Encoding {
            Encoding::Bzip2
        }

        fn begin<'a, R: io::Read + 'a>(
            self,
            input: Tapped<R>,
            bounds: Bounds,
        ) -> Result<Box<dyn Library + 'a>, Error> {
            let refused = |error: atomos_bzip2::Error| {
                refusal(Encoding::Bzip2, bounds, want(&error), said(error))
            };
            let decompressing = Decompressing::new(bounds.memory_bytes).map_err(refused)?;
            Ok(Box::new(Streams::new(
                input,
                decompressing,
                Members::Several,
            )))
        }
    }
}
