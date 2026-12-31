// SPDX-License-Identifier: Apache-2.0

//! The decoder's tests, each built with the families of formats it reads:
//! a family's own tests in a build with its feature, which reads that
//! family and refuses every format left off as [`Error::Unbuilt`]; the
//! tests across every format, and the property set every reader of a
//! compressed stream is held to (roadmap M4.80), with every family. A test
//! build of the crate holds deflate whatever its features: atomos-testkit,
//! whose configuration every property test runs by, reads gzip. That a
//! program links the libraries of its families and no other is held where
//! programs are linked: atomos-node's `linked` test finds the journal's
//! shipper, which reads xz and Zstandard, linked against liblzma and
//! libzstd, and no zlib or libbz2.
//!
//! Every stream is written by atomos-archive-encoder, a development
//! dependency, so that no encoder of a library is named here (C-TECHNOLOGIES-1,
//! decision 0114); LZW's by the tests' own encoder of its specification;
//! and the streams that encoder does not write -- blocks flushed whole and
//! the stream not ended, a reference before deflate's start -- bit for
//! bit, as the formats' specifications lay them out. The raw chains of
//! liblzma's filters, which no encoder of atomos writes, are frozen
//! fixtures xz wrote once of content the tests make again
//! (`tests/fixtures/raw/README.md`): no encoder of a raw chain is named
//! here either.

use std::io;

use proptest::prelude::any;
use proptest::sample::select;
use proptest::{collection, prop_assert_eq, proptest};

use super::{Encoding, Error};

/// Verifies: REQ-SEC-12. Technique: partition. Oracle: specification.
#[test]
fn each_refusal_says_its_format_and_its_bound() {
    let said = [
        Error::Expanded {
            encoding: Encoding::Gzip,
            limit: 7,
        }
        .to_string(),
        Error::Memory {
            encoding: Encoding::Zstd,
            limit: 1024,
        }
        .to_string(),
        Error::Trailing {
            encoding: Encoding::Zlib,
        }
        .to_string(),
        Error::Allocation {
            encoding: Encoding::Lzma,
        }
        .to_string(),
        Error::Unread {
            encoding: Encoding::Xz,
            why: io::Error::other("x").into(),
        }
        .to_string(),
        Error::Damaged {
            encoding: Encoding::Plain,
            why: io::Error::other("x").into(),
        }
        .to_string(),
        Error::Unbuilt {
            encoding: Encoding::Brotli,
            feature: "brotli",
        }
        .to_string(),
        // A frame of Zstandard before RFC 8878 is no damaged stream: the
        // text says what it is.
        Error::Predating {
            encoding: Encoding::Zstd,
        }
        .to_string(),
    ];
    assert_eq!(
        said,
        [
            "the gzip stream decodes to more than the 7 bytes it may",
            "the Zstandard stream needs more than the 1024 bytes of memory its decoder may take",
            "the zlib stream is followed by bytes that are none of it",
            "the lzma decoder could not take the memory it needs",
            "the xz stream could not be read",
            "the uncompressed stream does not decode",
            "the Brotli stream is not decoded by this build: atomos-archive-decoder's feature `brotli` is off",
            "the Zstandard stream is in a format older than its standard",
        ]
    );
    let unbuilt: io::Error = Error::Unbuilt {
        encoding: Encoding::Lzw,
        feature: "lzw",
    }
    .into();
    assert_eq!(unbuilt.kind(), io::ErrorKind::Unsupported);
    let names = ALL.map(|encoding| encoding.to_string());
    assert_eq!(
        RAW.map(|encoding| encoding.to_string()),
        ["raw LZMA", "raw LZMA2"]
    );
    assert_eq!(
        names,
        [
            "uncompressed",
            "gzip",
            "zlib",
            "deflate",
            "xz",
            "lzma",
            "Zstandard",
            "bzip2",
            "Brotli",
            "LZW"
        ]
    );
}

/// Every encoding of the crate whose streams the tests write, built or
/// not; the raw chains' are [`RAW`].
const ALL: [Encoding; 10] = [
    Encoding::Plain,
    Encoding::Gzip,
    Encoding::Zlib,
    Encoding::Deflate,
    Encoding::Xz,
    Encoding::Lzma,
    Encoding::Zstd,
    Encoding::Bzip2,
    Encoding::Brotli,
    Encoding::Lzw,
];

/// The encodings of the raw chains of liblzma's filters, built or not:
/// their streams are frozen fixtures, which no encoder named here writes.
const RAW: [Encoding; 2] = [Encoding::RawLzma, Encoding::RawLzma2];

/// Verifies: REQ-SEC-14. Technique: partition. Oracle: specification.
#[test]
fn each_format_is_built_by_its_family_s_feature() {
    assert_eq!(RAW.map(Encoding::feature), [Some("xz"); 2]);
    assert_eq!(
        ALL.map(Encoding::feature),
        [
            None,
            Some("deflate"),
            Some("deflate"),
            Some("deflate"),
            Some("xz"),
            Some("xz"),
            Some("zstd"),
            Some("bzip2"),
            Some("brotli"),
            Some("lzw"),
        ]
    );
}

/// The magic numbers of `file(1)`'s table (its source's `magic/Magdir/
/// compress`, 5.46), transcribed for the four formats that say themselves:
/// the oracle [`Encoding::of`] is held to.
const FILE_MAGIC: [(&[u8], Encoding); 4] = [
    (b"\x1f\x8b", Encoding::Gzip),
    (b"BZh", Encoding::Bzip2),
    (b"\xfd7zXZ\x00", Encoding::Xz),
    (b"\x28\xb5\x2f\xfd", Encoding::Zstd),
];

/// What `file(1)`'s table says of `head`: bzip2's magic is followed by its
/// block size, a digit of 1 to 9.
fn file_says(head: &[u8]) -> Option<Encoding> {
    FILE_MAGIC.iter().find_map(|(magic, encoding)| {
        let digit = *encoding != Encoding::Bzip2
            || head.get(magic.len()).is_some_and(u8::is_ascii_digit)
                && head.get(magic.len()) != Some(&b'0');
        (head.starts_with(magic) && digit).then_some(*encoding)
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SEC-14. Technique: property. Oracle: reference.
    #[test]
    fn the_first_bytes_name_a_format_as_file_s_magic_table_does(
        magic in select(vec![
            &b""[..], b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd", b"\x1f", b"BZ",
        ]),
        rest in collection::vec(any::<u8>(), 0..8),
    ) {
        let head: Vec<u8> = magic.iter().chain(&rest).copied().collect();
        prop_assert_eq!(Encoding::of(&head), file_says(&head));
    }
}

/// The tests of a build that reads a family of formats or more.
#[cfg(any(
    feature = "brotli",
    feature = "bzip2",
    feature = "deflate",
    feature = "lzw",
    feature = "xz",
    feature = "zstd"
))]
pub(crate) mod built {
    use std::io::{self, Read, Write as _};

    use atomos_archive_encoder::{Encoder, Encoding as Written};
    use atomos_archive_methods::{
        Brotli, Bzip2, Deflate, Gzip, Lzma, Plain, Xz as XzSettings, Zlib, Zstd,
    };

    use super::{ALL, RAW};
    use crate::{Bounds, Decoder, Encoding, Error, PRESET_MEMORY, decode};

    /// Whether this build of the crate decodes `encoding`: its family's
    /// feature is on.
    fn is_built(encoding: Encoding) -> bool {
        match encoding.feature() {
            None => true,
            Some("brotli") => cfg!(feature = "brotli"),
            Some("bzip2") => cfg!(feature = "bzip2"),
            Some("deflate") => cfg!(feature = "deflate"),
            Some("lzw") => cfg!(feature = "lzw"),
            Some("xz") => cfg!(feature = "xz"),
            Some("zstd") => cfg!(feature = "zstd"),
            Some(_) => false,
        }
    }

    /// A decoder of `input` in the format `encoding` names, chosen as a
    /// stream known only when it runs is.
    fn decoder<'a>(encoding: Encoding, input: impl Read + 'a, bounds: Bounds) -> Decoder<'a> {
        Decoder::new(encoding, input, bounds)
    }

    /// What `input` in the format `encoding` names decodes to, read whole.
    fn decoded(encoding: Encoding, input: &[u8], bounds: Bounds) -> Result<Vec<u8>, Error> {
        decode(encoding, input, bounds)
    }

    /// `bytes` written whole by atomos-archive-encoder in `encoding`.
    fn written(encoding: Written, bytes: &[u8]) -> Vec<u8> {
        let mut encoder = Encoder::new(encoding, Vec::new()).expect("an encoder");
        encoder.write_all(bytes).expect("written");
        encoder.finish().expect("finished")
    }

    /// `bytes` compressed as `encoding` says, at its library's usual level,
    /// or at its fastest where `fast`.
    fn compressed(encoding: Encoding, bytes: &[u8], fast: bool) -> Vec<u8> {
        let (level, preset, zstd_level, brotli) = if fast {
            (1, 1, 1, (1, 18))
        } else {
            (6, 6, 3, (5, 20))
        };
        let encoding = match encoding {
            Encoding::Plain => Written::Plain(Plain),
            Encoding::Gzip => Written::Gzip(Gzip(level)),
            Encoding::Zlib => Written::Zlib(Zlib(level)),
            Encoding::Deflate => Written::Deflate(Deflate(level)),
            Encoding::Xz => Written::Xz(XzSettings::preset(preset)),
            Encoding::Lzma => Written::Lzma(Lzma(preset)),
            Encoding::Zstd => Written::Zstd(Zstd(zstd_level)),
            Encoding::Bzip2 => Written::Bzip2(Bzip2(if fast { 1 } else { 9 })),
            Encoding::Brotli => Written::Brotli(Brotli {
                quality: brotli.0,
                window: brotli.1,
            }),
            Encoding::Lzw => return lzw_encoded(bytes),
            Encoding::RawLzma | Encoding::RawLzma2 => {
                panic!(
                    "{encoding}: no encoder of a raw chain is named here; its streams are frozen"
                )
            }
        };
        written(encoding, bytes)
    }

    /// `bytes` compressed as `encoding` says, at its library's usual level.
    fn encoded(encoding: Encoding, bytes: &[u8]) -> Vec<u8> {
        compressed(encoding, bytes, false)
    }

    /// How wide PDF's `LZWDecode` with `/EarlyChange 1` reads a code when
    /// its table's next entry is `next`: 9 bits, and one more one code
    /// before the table reaches 512, 1024 and 2048 entries (ISO 32000-2
    /// section 7.4.4.2).
    fn pdf_width(next: usize) -> usize {
        match next {
            0..511 => 9,
            511..1023 => 10,
            1023..2047 => 11,
            _ => 12,
        }
    }

    /// `bytes` as PDF's `LZWDecode` with `/EarlyChange 1` reads them, by
    /// Welch's encoder: a clear code first, the table cleared again when it
    /// is full, the end code last -- an encoder of the tests' own, since no
    /// library of the lock writes LZW. Each code is written as wide as the
    /// decoder reads it: the decoder learns an entry one code after the
    /// encoder makes it.
    fn lzw_encoded(bytes: &[u8]) -> Vec<u8> {
        use std::collections::BTreeMap;
        let mut bits: Vec<bool> = Vec::new();
        let mut put = |code: usize, known: usize| {
            for bit in (0..pdf_width(known)).rev() {
                bits.push(code >> bit & 1 == 1);
            }
        };
        let mut table: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        // The encoder's next entry, and the decoder's.
        let (mut made, mut known) = (258, 258);
        let mut first_since_clear = true;
        put(256, known);
        let code_of = |table: &BTreeMap<Vec<u8>, usize>, string: &[u8]| match string {
            [byte] => usize::from(*byte),
            _ => table[string],
        };
        let mut current: Vec<u8> = Vec::new();
        for &byte in bytes {
            let mut longer = current.clone();
            longer.push(byte);
            if longer.len() == 1 || table.contains_key(&longer) {
                current = longer;
                continue;
            }
            put(code_of(&table, &current), known);
            if !first_since_clear && known < 4096 {
                known += 1;
            }
            first_since_clear = false;
            if made < 4096 {
                table.insert(longer, made);
                made += 1;
            } else {
                put(256, known);
                table.clear();
                (made, known) = (258, 258);
                first_since_clear = true;
            }
            current = vec![byte];
        }
        if !current.is_empty() {
            put(code_of(&table, &current), known);
            if !first_since_clear && known < 4096 {
                known += 1;
            }
        }
        put(257, known);
        bits.chunks(8)
            .map(|byte| {
                byte.iter().enumerate().fold(0_u8, |packed, (at, bit)| {
                    packed | u8::from(*bit) << (7 - at)
                })
            })
            .collect()
    }

    /// Bounds of `expanded` bytes and the formats' own memory; the frames'
    /// tests use it too, as `text` and `pieces`.
    pub(crate) fn bounded(expanded: u64) -> Bounds {
        Bounds {
            expanded_bytes: expanded,
            memory_bytes: PRESET_MEMORY,
        }
    }

    /// A text a compressor shrinks, of `length` bytes.
    pub(crate) fn text(length: usize) -> Vec<u8> {
        b"the quick brown fox jumps over the lazy dog "
            .iter()
            .copied()
            .cycle()
            .take(length)
            .collect()
    }

    /// `length` bytes a compressor shrinks little, spread by Fibonacci
    /// hashing.
    #[cfg(any(feature = "brotli", feature = "lzw"))]
    fn scattered(length: u32) -> Vec<u8> {
        (0..length)
            .map(|at| u8::try_from(at.wrapping_mul(2_654_435_761) >> 24).unwrap_or(0))
            .collect()
    }

    /// What a decoder of `stream` hands on in reads of `piece` bytes, and
    /// how it ends.
    pub(crate) fn pieces(
        encoding: Encoding,
        stream: &[u8],
        bounds: Bounds,
        piece: usize,
    ) -> (Vec<u8>, Result<(), io::Error>) {
        let mut decoder = decoder(encoding, stream, bounds);
        let mut out = Vec::new();
        let mut buffer = vec![0_u8; piece];
        loop {
            match decoder.read(&mut buffer) {
                Ok(0) => return (out, Ok(())),
                Ok(read) => out.extend_from_slice(&buffer[..read]),
                Err(error) => return (out, Err(error)),
            }
        }
    }

    /// Bits as deflate (RFC 1951 section 3.1.1) and Brotli (RFC 7932
    /// section 2) pack them: into each byte from its least significant bit
    /// up.
    #[cfg(feature = "deflate")]
    #[derive(Default)]
    struct Bits {
        /// The bytes so far, the last one filled in part.
        bytes: Vec<u8>,
        /// The bits so far.
        used: usize,
    }

    #[cfg(feature = "deflate")]
    impl Bits {
        /// `value`'s low `width` bits, an integer's, its least significant
        /// bit first.
        fn put(&mut self, value: u32, width: u32) -> &mut Self {
            for bit in 0..width {
                if self.used % 8 == 0 {
                    self.bytes.push(0);
                }
                if let Some(last) = self.bytes.last_mut() {
                    *last |= u8::from(value >> bit & 1 == 1) << (self.used % 8);
                }
                self.used += 1;
            }
            self
        }

        /// A prefix code of `width` bits, its most significant bit first
        /// (RFC 1951 section 3.1.1).
        fn code(&mut self, code: u32, width: u32) -> &mut Self {
            for bit in (0..width).rev() {
                self.put(code >> bit & 1, 1);
            }
            self
        }
    }

    /// The checks every format is held to, run in the build of its family
    /// and in every other: a stream as long as its bound is whole,
    /// one a byte longer refused at the byte past it, what came before
    /// handed on; and a stream cut short refused by its library's word, but
    /// LZW's, whose data ends where it ends.
    fn held(encoding: Encoding) {
        let bytes = text(10_000);
        let length = bytes.len() as u64;
        let stream = encoded(encoding, &bytes);
        assert_eq!(
            decoded(encoding, &stream, bounded(length)).ok(),
            Some(bytes.clone()),
            "{encoding}"
        );
        let (out, ended) = pieces(encoding, &stream, bounded(length - 1), 4096);
        assert_eq!(out, bytes[..bytes.len() - 1], "{encoding}");
        assert!(
            matches!(
                ended.as_ref().map_err(Error::of),
                Err(Some(Error::Expanded { encoding: said, limit })) if *said == encoding && *limit == length - 1
            ),
            "{encoding}: {ended:?}"
        );
        if ![Encoding::Plain, Encoding::Lzw].contains(&encoding) {
            assert!(
                matches!(
                    decoded(encoding, &stream[..stream.len() / 2], bounded(length)),
                    Err(Error::Damaged { encoding: said, .. }) if said == encoding
                ),
                "{encoding}"
            );
        }
    }

    /// Every format this build left off, refused at the first read as a
    /// format it does not decode, naming the feature that would.
    fn the_formats_left_off_are_unbuilt() {
        for encoding in ALL
            .into_iter()
            .chain(RAW)
            .filter(|encoding| !is_built(*encoding))
        {
            // Refused before a byte is read: a raw chain's are any.
            let stream = if RAW.contains(&encoding) {
                b"left off".to_vec()
            } else {
                encoded(encoding, b"left off")
            };
            let refused = decoder(encoding, stream.as_slice(), bounded(8))
                .read(&mut [0_u8; 8])
                .expect_err("refused");
            assert_eq!(refused.kind(), io::ErrorKind::Unsupported, "{encoding}");
            assert!(
                matches!(
                    Error::of(&refused),
                    Some(Error::Unbuilt { encoding: said, feature })
                        if *said == encoding && encoding.feature() == Some(*feature)
                ),
                "{encoding}: {refused:?}"
            );
            assert!(
                matches!(
                    decoded(encoding, &stream, bounded(8)),
                    Err(Error::Unbuilt { encoding: said, .. }) if said == encoding
                ),
                "{encoding}"
            );
        }
    }

    /// Verifies: REQ-SEC-12, REQ-SEC-14. Technique: boundary, partition. Oracle: specification.
    #[cfg(feature = "deflate")]
    #[test]
    fn the_deflate_family_reads_gzip_zlib_and_raw_deflate_and_refuses_the_formats_left_off() {
        for encoding in [
            Encoding::Plain,
            Encoding::Gzip,
            Encoding::Zlib,
            Encoding::Deflate,
        ] {
            held(encoding);
        }
        the_formats_left_off_are_unbuilt();
    }

    /// Verifies: REQ-SEC-12, REQ-SEC-14. Technique: boundary, partition. Oracle: specification.
    #[cfg(feature = "xz")]
    #[test]
    fn the_xz_family_reads_xz_and_lzma_and_refuses_the_formats_left_off() {
        for encoding in [Encoding::Xz, Encoding::Lzma] {
            held(encoding);
        }
        the_formats_left_off_are_unbuilt();
    }

    /// Verifies: REQ-SEC-12, REQ-SEC-14. Technique: boundary, partition. Oracle: specification.
    #[cfg(feature = "zstd")]
    #[test]
    fn the_zstd_family_reads_zstandard_and_refuses_the_formats_left_off() {
        held(Encoding::Zstd);
        the_formats_left_off_are_unbuilt();
    }

    /// Verifies: REQ-SEC-12, REQ-SEC-14. Technique: boundary, partition. Oracle: specification.
    #[cfg(feature = "bzip2")]
    #[test]
    fn the_bzip2_family_reads_bzip2_and_refuses_the_formats_left_off() {
        held(Encoding::Bzip2);
        the_formats_left_off_are_unbuilt();
    }

    /// Verifies: REQ-SEC-12, REQ-SEC-14. Technique: boundary, partition. Oracle: specification.
    #[cfg(feature = "brotli")]
    #[test]
    fn the_brotli_family_reads_brotli_and_refuses_the_formats_left_off() {
        held(Encoding::Brotli);
        the_formats_left_off_are_unbuilt();
    }

    /// Verifies: REQ-SEC-12, REQ-SEC-14. Technique: boundary, partition. Oracle: specification.
    #[cfg(feature = "lzw")]
    #[test]
    fn the_lzw_family_reads_lzw_and_refuses_the_formats_left_off() {
        held(Encoding::Lzw);
        the_formats_left_off_are_unbuilt();
    }

    /// Verifies: REQ-SEC-12. Technique: boundary. Oracle: specification.
    #[cfg(feature = "deflate")]
    #[test]
    fn an_empty_buffer_reads_nothing_and_takes_nothing() {
        let stream = encoded(Encoding::Gzip, b"ab");
        let mut decoder = decoder(Encoding::Gzip, stream.as_slice(), bounded(2));
        assert_eq!(decoder.read(&mut []).ok(), Some(0));
        let mut out = Vec::new();
        decoder.read_to_end(&mut out).expect("read");
        assert_eq!((out.as_slice(), decoder.expanded()), (&b"ab"[..], 2));
    }

    /// Verifies: REQ-SEC-12. Technique: boundary. Oracle: specification.
    ///
    /// A zlib stream framed among other bytes, as a Git pack's object is
    /// before its trailer: the decoder reads ahead of the stream's end, and
    /// says how much of its input the stream took -- the stream's own
    /// length, whatever follows it; gzip, read to its input's end, says
    /// none, and so does a stream once it is refused.
    #[cfg(feature = "deflate")]
    #[test]
    fn a_stream_that_ends_by_itself_says_how_much_of_its_input_it_took() {
        let stream = encoded(Encoding::Zlib, b"an object");
        let mut framed = stream.clone();
        framed.extend_from_slice(&[0x5a; 20]);
        let mut framing = decoder(Encoding::Zlib, framed.as_slice(), bounded(9));
        assert_eq!(framing.consumed(), Some(0));
        let mut out = Vec::new();
        framing.read_to_end(&mut out).expect("read");
        assert_eq!(out, b"an object");
        assert_eq!(framing.consumed(), Some(stream.len() as u64));
        let gzip = encoded(Encoding::Gzip, b"an object");
        let mut whole = decoder(Encoding::Gzip, gzip.as_slice(), bounded(9));
        whole.read_to_end(&mut Vec::new()).expect("read");
        assert_eq!(whole.consumed(), None);
        let mut refused = decoder(Encoding::Zlib, stream.as_slice(), bounded(8));
        assert!(refused.read_to_end(&mut Vec::new()).is_err());
        assert_eq!(refused.consumed(), None);
    }

    /// Verifies: REQ-SEC-14. Technique: partition. Oracle: specification.
    #[cfg(feature = "deflate")]
    #[test]
    fn a_reference_before_a_deflate_stream_s_start_reads_zeros_only_where_asked() {
        // One block of the fixed codes (RFC 1951 section 3.2.6), the last:
        // 258 bytes copied from a distance of 1 -- before the stream's
        // start -- then 42 more, and the block's end.
        let mut bits = Bits::default();
        bits.put(1, 1)
            .put(1, 2)
            // Length code 285, 258 bytes; distance code 0, a distance of 1.
            .code(0b1100_0101, 8)
            .code(0, 5)
            // Length code 273, 35 and three extra bits: 42 bytes.
            .code(0b001_0001, 7)
            .put(7, 3)
            .code(0, 5)
            // The block's end, 256.
            .code(0, 7);
        let stream = bits.bytes;
        let bounds = bounded(300);
        assert!(
            matches!(
                decode(atomos_archive_methods::Deflate::default(), &stream, bounds),
                Err(Error::Damaged {
                    encoding: Encoding::Deflate,
                    ..
                })
            ),
            "a plain deflate reader refuses the reference"
        );
        assert_eq!(
            decode(crate::DeflateZeroDictionary, &stream, bounds).ok(),
            Some(vec![0; 300])
        );
        // A stream without such references reads the same either way.
        let plain = encoded(Encoding::Deflate, &text(5000));
        assert_eq!(
            decode(crate::DeflateZeroDictionary, &plain, bounded(5000)).ok(),
            Some(text(5000))
        );
    }

    /// Verifies: REQ-SEC-13. Technique: boundary. Oracle: specification.
    #[cfg(feature = "xz")]
    #[test]
    fn a_stream_that_names_a_dictionary_past_its_memory_is_refused_before_it_decodes() {
        let bytes = text(10_000);
        // xz's and lzma's preset 6 names a dictionary of 8 MiB, which
        // liblzma decodes in a little over 8 MiB.
        for encoding in [Encoding::Xz, Encoding::Lzma] {
            let stream = encoded(encoding, &bytes);
            let bounds = Bounds {
                expanded_bytes: u64::MAX,
                memory_bytes: 8 << 20,
            };
            assert!(
                matches!(
                    decoded(encoding, &stream, bounds),
                    Err(Error::Memory { limit, encoding: said }) if limit == 8 << 20 && said == encoding
                ),
                "{encoding}"
            );
            let (out, ended) = pieces(encoding, &stream, bounds, 4096);
            assert!(out.is_empty() && ended.is_err(), "{encoding}");
            let bounds = Bounds {
                memory_bytes: 9 << 20,
                ..bounds
            };
            assert_eq!(
                decoded(encoding, &stream, bounds).ok(),
                Some(bytes.clone()),
                "{encoding}"
            );
        }
    }

    /// Verifies: REQ-SEC-13. Technique: boundary. Oracle: specification.
    #[cfg(feature = "zstd")]
    #[test]
    fn a_zstandard_frame_whose_window_is_past_its_memory_is_refused_before_it_decodes() {
        let bytes = text(10_000);
        // Level 19's window of 8 MiB, named in the frame's header: the
        // encoder writes a stream, whose size it does not pledge, so that
        // the frame keeps the window of its level.
        let stream = written(Written::Zstd(atomos_archive_methods::Zstd(19)), &bytes);
        let held = |memory_bytes| {
            decoded(
                Encoding::Zstd,
                &stream,
                Bounds {
                    expanded_bytes: u64::MAX,
                    memory_bytes,
                },
            )
        };
        assert!(
            matches!(held((8 << 20) - 1), Err(Error::Memory { limit, .. }) if limit == (8 << 20) - 1)
        );
        assert_eq!(held(8 << 20).ok(), Some(bytes.clone()));
        assert_eq!(held(u64::MAX).ok(), Some(bytes));
    }

    /// `codes`, each of `width` bits, packed as `order` says.
    #[cfg(feature = "lzw")]
    fn packed(codes: &[(usize, u8)], order: crate::BitOrder) -> Vec<u8> {
        use crate::BitOrder;
        let mut bits = Vec::new();
        for &(code, width) in codes {
            let mut code_bits: Vec<bool> = (0..width).map(|bit| code >> bit & 1 == 1).collect();
            if order == BitOrder::MostSignificantFirst {
                code_bits.reverse();
            }
            bits.extend(code_bits);
        }
        bits.chunks(8)
            .map(|byte| {
                byte.iter().enumerate().fold(0_u8, |packed, (at, bit)| {
                    let place = if order == BitOrder::MostSignificantFirst {
                        7 - at
                    } else {
                        at
                    };
                    packed | u8::from(*bit) << place
                })
            })
            .collect()
    }

    /// Verifies: REQ-SEC-14. Technique: partition. Oracle: specification.
    #[cfg(feature = "lzw")]
    #[test]
    fn an_lzw_stream_is_read_by_its_format_s_parameters() {
        use crate::{BitOrder, EndOfData, Lzw};
        let lzw = |parameters: Lzw, input: &[u8]| {
            let mut out = Vec::new();
            Decoder::new(parameters, input, bounded(u64::MAX))
                .read_to_end(&mut out)
                .map(|_| out)
        };
        // ISO 32000-2's example of section 7.4.4.2: 45 45 45 45 45 65 45 45
        // 45 66 as 256 45 258 258 65 259 66 257, 9 bits each.
        let example = packed(
            &[256, 45, 258, 258, 65, 259, 66, 257].map(|code| (code, 9)),
            BitOrder::MostSignificantFirst,
        );
        assert_eq!(
            example,
            [0x80, 0x0b, 0x60, 0x50, 0x22, 0x0c, 0x0c, 0x85, 0x01]
        );
        assert_eq!(
            lzw(Lzw::PDF, &example).ok(),
            Some(vec![45, 45, 45, 45, 45, 65, 45, 45, 45, 66])
        );
        // Without its end code, the data ends where it ends.
        assert_eq!(
            lzw(Lzw::PDF, &example[..7]).ok(),
            Some(vec![45, 45, 45, 45, 45, 65, 45, 45, 45])
        );
        // A code past the table breaks the data, as does an entry's code
        // before the table holds one; what came before is handed on.
        let past = packed(&[(65, 9), (300, 9)], BitOrder::MostSignificantFirst);
        let mut decoder = Decoder::new(Lzw::PDF, past.as_slice(), bounded(u64::MAX));
        let mut out = [0_u8; 8];
        assert_eq!(decoder.read(&mut out).ok(), Some(1));
        let refused = decoder.read(&mut out).expect_err("refused");
        assert!(
            matches!(
                Error::of(&refused),
                Some(Error::Damaged {
                    encoding: Encoding::Lzw,
                    ..
                })
            ),
            "{refused:?}"
        );
        let early = packed(&[(258, 9)], BitOrder::MostSignificantFirst);
        assert!(lzw(Lzw::PDF, &early).is_err());
        // Least significant bit first, with neither a clear nor an end code:
        // the first entry is 256.
        let plain = Lzw::new(
            BitOrder::LeastSignificantFirst,
            false,
            false,
            EndOfData::InputEnd,
            16,
        )
        .expect("parameters");
        let lsb = packed(
            &[(97, 9), (98, 9), (256, 9), (258, 9)],
            BitOrder::LeastSignificantFirst,
        );
        assert_eq!(lzw(plain, &lsb).ok(), Some(b"abababa".to_vec()));
        // Without its early change the width grows one entry later.
        assert_eq!(Lzw::pdf(false).width(511), 9);
        assert_eq!(Lzw::pdf(true).width(511), 10);
        assert_eq!(Lzw::pdf(true).width(4095), 12);
        assert_eq!(plain.width(65_535), 16);
        assert_eq!(
            [8, 9, 16, 17].map(|widest| Lzw::new(
                BitOrder::LeastSignificantFirst,
                false,
                true,
                EndOfData::InputEnd,
                widest
            )
            .is_some()),
            [false, true, true, false]
        );
    }

    /// Verifies: REQ-SEC-12. Technique: boundary. Oracle: specification.
    #[cfg(feature = "lzw")]
    #[test]
    fn an_lzw_table_that_fills_grows_no_further_and_a_clear_empties_it() {
        use crate::{BitOrder, EndOfData, Lzw};
        // Every byte, then twice as many pairs, fills the 9-bit table of a
        // narrowest LZW: codes past it stay unmade.
        let bytes = scattered(20_000);
        let stream = encoded(Encoding::Lzw, &bytes);
        assert_eq!(
            decoded(Encoding::Lzw, &stream, bounded(20_000)).ok(),
            Some(bytes)
        );
        let narrow = Lzw::new(
            BitOrder::MostSignificantFirst,
            false,
            true,
            EndOfData::EndCode,
            9,
        )
        .expect("parameters");
        let mut codes: Vec<(usize, u8)> = (0..300).map(|byte| (byte % 256, 9)).collect();
        codes.push((256, 9));
        codes.push((65, 9));
        codes.push((257, 9));
        let stream = packed(&codes, BitOrder::MostSignificantFirst);
        let mut out = Vec::new();
        Decoder::new(narrow, stream.as_slice(), bounded(u64::MAX))
            .read_to_end(&mut out)
            .expect("decoded");
        assert_eq!(out.len(), 301);
        assert_eq!(out.last(), Some(&65));
    }

    /// Verifies: REQ-SEC-14. Technique: boundary. Oracle: specification.
    #[cfg(feature = "lzw")]
    #[test]
    fn an_lzw_code_widens_where_iso_32000_2_says_and_data_cut_before_its_end_code_is_refused() {
        use crate::{BitOrder, EndOfData, Lzw};
        // ISO 32000-2 section 7.4.4.2: with EarlyChange 1 the code widens to
        // 10, 11 and 12 bits one code before the table reaches 512, 1024
        // and 2048 entries; with 0, at them.
        let early = [510, 511, 1022, 1023, 2046, 2047, 4095].map(|next| Lzw::pdf(true).width(next));
        assert_eq!(early, [9, 10, 10, 11, 11, 12, 12]);
        assert_eq!(
            [510, 511, 1022, 1023, 2046, 2047, 4095].map(pdf_width),
            [9, 10, 10, 11, 11, 12, 12]
        );
        let late = [511, 512, 1023, 1024, 2047, 2048, 4095].map(|next| Lzw::pdf(false).width(next));
        assert_eq!(late, [9, 10, 10, 11, 11, 12, 12]);
        // A format whose data must end with its end code: data that stops
        // before it is cut short, what came before handed on.
        let terminated = Lzw::new(
            BitOrder::MostSignificantFirst,
            true,
            true,
            EndOfData::EndCode,
            12,
        )
        .expect("parameters");
        let cut = packed(
            &[(256, 9), (65, 9), (66, 9)],
            BitOrder::MostSignificantFirst,
        );
        let mut decoder = Decoder::new(terminated, cut.as_slice(), bounded(u64::MAX));
        let mut out = Vec::new();
        let refused = decoder.read_to_end(&mut out).expect_err("cut short");
        assert_eq!(out, b"AB");
        assert!(
            matches!(
                Error::of(&refused),
                Some(Error::Damaged {
                    encoding: Encoding::Lzw,
                    ..
                })
            ),
            "{refused:?}"
        );
        let whole = packed(
            &[(256, 9), (65, 9), (66, 9), (257, 9)],
            BitOrder::MostSignificantFirst,
        );
        let mut out = Vec::new();
        Decoder::new(terminated, whole.as_slice(), bounded(u64::MAX))
            .read_to_end(&mut out)
            .expect("whole");
        assert_eq!(out, b"AB");
    }

    /// An input that counts the reads it is asked.
    #[cfg(feature = "lzw")]
    struct Counting<'a> {
        /// What is left to read.
        bytes: &'a [u8],
        /// The reads so far.
        reads: usize,
    }

    #[cfg(feature = "lzw")]
    impl Read for Counting<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            self.bytes.read(buffer)
        }
    }

    /// Verifies: REQ-SEC-14. Technique: boundary. Oracle: specification.
    #[cfg(feature = "lzw")]
    #[test]
    fn an_lzw_stream_s_input_is_read_in_pieces_and_never_a_byte_a_read() {
        // Over a file of its own, as `.Z` is read, each read of the input
        // is a system call.
        let bytes = scattered(100_000);
        let stream = encoded(Encoding::Lzw, &bytes);
        let mut input = Counting {
            bytes: &stream,
            reads: 0,
        };
        let mut out = Vec::new();
        Decoder::new(Encoding::Lzw, &mut input, bounded(u64::MAX))
            .read_to_end(&mut out)
            .expect("decoded");
        assert!(out == bytes);
        // A read for each piece of 4 KiB, and one more that finds the end.
        assert!(
            input.reads <= stream.len().div_ceil(4096) + 1,
            "{} reads of {} bytes",
            input.reads,
            stream.len()
        );
    }

    /// Verifies: REQ-SEC-13. Technique: boundary. Oracle: specification.
    #[cfg(feature = "brotli")]
    #[test]
    fn a_brotli_stream_whose_ring_buffer_grows_past_its_memory_is_refused_where_it_grows() {
        let bytes = scattered(1 << 20);
        let stream = written(
            Written::Brotli(atomos_archive_methods::Brotli {
                quality: 1,
                window: 22,
            }),
            &bytes,
        );
        let held = |memory_bytes| {
            decoded(
                Encoding::Brotli,
                &stream,
                Bounds {
                    expanded_bytes: u64::MAX,
                    memory_bytes,
                },
            )
        };
        assert!(
            matches!(held(256 << 10), Err(Error::Memory { encoding: Encoding::Brotli, limit }) if limit == 256 << 10)
        );
        let bounds = Bounds {
            expanded_bytes: u64::MAX,
            memory_bytes: 256 << 10,
        };
        let (out, ended) = pieces(Encoding::Brotli, &stream, bounds, 1 << 20);
        // The ring buffer grows with what is decoded, up to the window: the
        // stream is refused where it would grow past the bound, what came
        // before handed on.
        let refused = ended.expect_err("refused");
        assert!(
            matches!(
                Error::of(&refused),
                Some(Error::Memory {
                    encoding: Encoding::Brotli,
                    ..
                })
            ),
            "{refused:?}"
        );
        assert!(out.len() < bytes.len() && bytes.starts_with(&out));
        assert_eq!(held(PRESET_MEMORY).ok(), Some(bytes));
    }

    /// Verifies: REQ-SEC-13. Technique: state-transition. Oracle: specification.
    #[cfg(feature = "brotli")]
    #[test]
    fn a_brotli_cell_is_counted_against_the_bound_and_given_back_when_it_goes() {
        use std::cell::Cell;
        use std::rc::Rc;

        use brotli_decompressor::Allocator;
        let left = Rc::new(Cell::new(1000_u64));
        let mut counted = crate::brotli::Counted {
            left: Rc::clone(&left),
            refused: Rc::new(Cell::new(false)),
        };
        let cell = Allocator::<u32>::alloc_cell(&mut counted, 100);
        assert_eq!(left.get(), 600);
        let refused = Allocator::<u32>::alloc_cell(&mut counted, 151);
        assert!(counted.refused.get());
        assert_eq!(left.get(), 600, "a refused cell takes nothing");
        drop(refused);
        drop(cell);
        assert_eq!(left.get(), 1000, "a cell that goes gives its memory back");
        let again = Allocator::<u8>::alloc_cell(&mut counted, 1000);
        assert_eq!(left.get(), 0);
        drop(again);
    }

    /// Verifies: REQ-SEC-13. Technique: partition. Oracle: specification.
    #[cfg(feature = "brotli")]
    #[test]
    fn a_brotli_window_is_read_from_the_first_byte_as_rfc_7932_lays_it_out() {
        use crate::brotli::window_bits;
        // RFC 7932 section 9.1: a first bit of 0 is a window of 2^16; else
        // three bits n, 17 + n where n is not 0; else three bits m, 8 + m
        // where m is above 1, 17 where it is 0, and 1 -- the large window,
        // no Brotli of the RFC -- refused.
        let read = [0x00, 0xfe, 0x01, 0x11, 0x21, 0x71, 0x03, 0x0f, 0x8d]
            .map(|first| window_bits(Some(first)));
        assert_eq!(
            read,
            [
                Some(16),
                Some(16),
                Some(17),
                None,
                Some(10),
                Some(15),
                Some(18),
                Some(24),
                Some(23)
            ]
        );
        assert_eq!(window_bits(None), None);
        // A head that names no window is held to the least one's memory,
        // and a larger window to more.
        assert_eq!(crate::brotli_memory(&[]), crate::brotli_memory(&[0x21]));
        assert!(crate::brotli_memory(&[0x21]) < crate::brotli_memory(&[0x00]));
        assert!(crate::brotli_memory(&[0x00]) < crate::brotli_memory(&[0x0f]));
    }

    /// Verifies: REQ-SEC-13. Technique: boundary. Oracle: reference.
    #[cfg(feature = "brotli")]
    #[test]
    fn a_brotli_stream_decodes_within_the_memory_its_first_byte_names_and_not_within_its_window() {
        use crate::brotli::window_bits;
        // One and a half windows of what compresses little, so that the
        // ring buffer grows to its whole window; quality 2, as Brotli's
        // qualities 0 and 1 name a window of 2^18 at least.
        for window in [10, 16, 17, 18, 22, 24] {
            let bytes = scattered((1 << window) + (1 << (window - 1)));
            let stream = written(
                Written::Brotli(atomos_archive_methods::Brotli { quality: 2, window }),
                &bytes,
            );
            assert_eq!(window_bits(stream.first().copied()), Some(window));
            let within = |memory_bytes| {
                decoded(
                    Encoding::Brotli,
                    &stream,
                    Bounds {
                        expanded_bytes: u64::MAX,
                        memory_bytes,
                    },
                )
            };
            assert!(
                within(crate::brotli_memory(&stream)).is_ok_and(|out| out == bytes),
                "{window}"
            );
            assert!(
                matches!(within(1 << window), Err(Error::Memory { .. })),
                "{window}"
            );
        }
    }

    /// An input that hands on one byte at each read; the frames' tests
    /// use it too.
    #[cfg(feature = "zstd")]
    pub(crate) struct Trickling<'a>(pub(crate) &'a [u8]);

    #[cfg(feature = "zstd")]
    impl Read for Trickling<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let end = buffer.len().min(1);
            self.0.read(&mut buffer[..end])
        }
    }

    /// The raw chains of liblzma's filters (`Raw`), each read from a frozen
    /// fixture: no encoder of a raw chain is named here (the coordinator's
    /// ruling (b) of 2026-12-31 on archive7z), so that each stream is the
    /// one xz wrote once of content the tests make again
    /// (`tests/fixtures/raw/README.md`), of every chain 7z's folders state:
    /// LZMA, LZMA2, Delta and each branch converter, each of no content,
    /// of more than its dictionary of 4 KiB, and of bytes no compressor
    /// shrinks. The properties vary what varies without an encoder -- how
    /// the input is split and read, where it is cut, which bytes are
    /// changed, how small the bounds are -- over those three contents, not
    /// over random ones: a raw chain has no checksum of its own, so that a
    /// changed one is held to what liblzma's raw decoder makes of it, never
    /// to a refusal (7z's CRC-32 above it is the archive reader's).
    #[cfg(feature = "xz")]
    mod raw {
        use std::io::{self, Read};

        use proptest::prelude::{any, prop_assert, prop_assert_eq, prop_oneof, proptest};
        use proptest::sample::{Index, select};
        use proptest::strategy::Just;

        use super::bounded;
        use crate::library::Begin;
        use crate::library::xz::laid;
        use crate::{
            Architecture, Bounds, Coder, Decoder, Encoding, Error, Filter, PRESET_MEMORY, Raw,
            decode,
        };

        /// What a fixture holds, as its README makes it.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Content {
            /// No bytes.
            Empty,
            /// 300 numbered lines of a pangram, 15,000 bytes: more than the
            /// dictionary of 4 KiB every fixture's coder was written with.
            Long,
            /// 4096 bytes no compressor shrinks, frozen beside the chains
            /// (`noise.bin`), in which each branch converter finds
            /// instructions of its own to convert.
            Noise,
        }

        impl Content {
            /// Its bytes.
            fn bytes(self) -> Vec<u8> {
                match self {
                    Self::Empty => Vec::new(),
                    Self::Long => (0..300)
                        .flat_map(|line| {
                            format!("{line:05} the quick brown fox jumps over the lazy dog\n")
                                .into_bytes()
                        })
                        .collect(),
                    Self::Noise => include_bytes!("../tests/fixtures/raw/noise.bin").to_vec(),
                }
            }
        }

        /// LZMA as xz's `--lzma1=preset=0,dict=4KiB,lc=3,lp=0,pb=2` writes
        /// it: (2 * 5 + 0) * 9 + 3, then 4096 little-endian.
        const LZMA: Coder = Coder::Lzma([93, 0x00, 0x10, 0x00, 0x00]);

        /// LZMA2 of a dictionary of 4 KiB, its byte 0.
        const LZMA2: Coder = Coder::Lzma2(0);

        /// The branch converters, in the order of liblzma's filters.
        const ARCHITECTURES: [Architecture; 8] = [
            Architecture::X86,
            Architecture::PowerPc,
            Architecture::Ia64,
            Architecture::Arm,
            Architecture::ArmThumb,
            Architecture::Arm64,
            Architecture::Sparc,
            Architecture::RiscV,
        ];

        /// The branch converter of `architecture` from the offset 0.
        const fn branch(architecture: Architecture) -> Filter {
            Filter::Branch {
                architecture,
                start: 0,
            }
        }

        /// Each chain a fixture of each content was written with: its
        /// name, its filters, the chain's output first, and its coder.
        const CHAINS: [(&str, &[Filter], Coder); 11] = [
            ("lzma", &[], LZMA),
            ("lzma2", &[], LZMA2),
            // xz's `--delta=dist=4`: 7z states the distance less one.
            ("delta", &[Filter::Delta(3)], LZMA2),
            ("x86", &[branch(Architecture::X86)], LZMA2),
            ("powerpc", &[branch(Architecture::PowerPc)], LZMA2),
            ("ia64", &[branch(Architecture::Ia64)], LZMA2),
            ("arm", &[branch(Architecture::Arm)], LZMA2),
            ("armthumb", &[branch(Architecture::ArmThumb)], LZMA2),
            ("arm64", &[branch(Architecture::Arm64)], LZMA2),
            ("sparc", &[branch(Architecture::Sparc)], LZMA2),
            ("riscv", &[branch(Architecture::RiscV)], LZMA2),
        ];

        /// The fixtures of each chain of [`CHAINS`], in its order: of
        /// [`Content::Empty`], [`Content::Long`] and [`Content::Noise`].
        const STREAMS: [[&[u8]; 3]; 11] = [
            [
                include_bytes!("../tests/fixtures/raw/lzma-empty.raw"),
                include_bytes!("../tests/fixtures/raw/lzma-long.raw"),
                include_bytes!("../tests/fixtures/raw/lzma-noise.raw"),
            ],
            [
                include_bytes!("../tests/fixtures/raw/lzma2-empty.raw"),
                include_bytes!("../tests/fixtures/raw/lzma2-long.raw"),
                include_bytes!("../tests/fixtures/raw/lzma2-noise.raw"),
            ],
            [
                include_bytes!("../tests/fixtures/raw/delta-empty.raw"),
                include_bytes!("../tests/fixtures/raw/delta-long.raw"),
                include_bytes!("../tests/fixtures/raw/delta-noise.raw"),
            ],
            [
                include_bytes!("../tests/fixtures/raw/x86-empty.raw"),
                include_bytes!("../tests/fixtures/raw/x86-long.raw"),
                include_bytes!("../tests/fixtures/raw/x86-noise.raw"),
            ],
            [
                include_bytes!("../tests/fixtures/raw/powerpc-empty.raw"),
                include_bytes!("../tests/fixtures/raw/powerpc-long.raw"),
                include_bytes!("../tests/fixtures/raw/powerpc-noise.raw"),
            ],
            [
                include_bytes!("../tests/fixtures/raw/ia64-empty.raw"),
                include_bytes!("../tests/fixtures/raw/ia64-long.raw"),
                include_bytes!("../tests/fixtures/raw/ia64-noise.raw"),
            ],
            [
                include_bytes!("../tests/fixtures/raw/arm-empty.raw"),
                include_bytes!("../tests/fixtures/raw/arm-long.raw"),
                include_bytes!("../tests/fixtures/raw/arm-noise.raw"),
            ],
            [
                include_bytes!("../tests/fixtures/raw/armthumb-empty.raw"),
                include_bytes!("../tests/fixtures/raw/armthumb-long.raw"),
                include_bytes!("../tests/fixtures/raw/armthumb-noise.raw"),
            ],
            [
                include_bytes!("../tests/fixtures/raw/arm64-empty.raw"),
                include_bytes!("../tests/fixtures/raw/arm64-long.raw"),
                include_bytes!("../tests/fixtures/raw/arm64-noise.raw"),
            ],
            [
                include_bytes!("../tests/fixtures/raw/sparc-empty.raw"),
                include_bytes!("../tests/fixtures/raw/sparc-long.raw"),
                include_bytes!("../tests/fixtures/raw/sparc-noise.raw"),
            ],
            [
                include_bytes!("../tests/fixtures/raw/riscv-empty.raw"),
                include_bytes!("../tests/fixtures/raw/riscv-long.raw"),
                include_bytes!("../tests/fixtures/raw/riscv-noise.raw"),
            ],
        ];

        /// The two fixtures of [`Content::Noise`] alone: x86's converter
        /// from the offset 4096 (`--x86=start=4096`), and x86's under Delta
        /// (`--x86 --delta=dist=4`), the chain's output x86's.
        const OTHERS: [(&str, &[Filter], &[u8]); 2] = [
            (
                "x86-start",
                &[Filter::Branch {
                    architecture: Architecture::X86,
                    start: 4096,
                }],
                include_bytes!("../tests/fixtures/raw/x86-start-noise.raw"),
            ),
            (
                "x86-delta",
                &[branch(Architecture::X86), Filter::Delta(3)],
                include_bytes!("../tests/fixtures/raw/x86-delta-noise.raw"),
            ),
        ];

        /// A frozen chain: its fixture's name, its stream, the chain that
        /// reads it, of no stated size -- LZMA ends at the end marker xz
        /// writes --, and what it holds.
        #[derive(Debug, Clone)]
        struct Frozen {
            /// The fixture's name.
            name: String,
            /// Its bytes.
            stream: &'static [u8],
            /// The chain that reads it.
            raw: Raw,
            /// What it holds.
            content: Content,
        }

        impl Frozen {
            /// Its chain with the size of its content stated, as a 7z
            /// folder states it.
            fn sized(&self) -> Raw {
                Raw {
                    size: Some(self.content.bytes().len() as u64),
                    ..self.raw
                }
            }
        }

        /// Every frozen chain.
        fn frozen() -> Vec<Frozen> {
            let contents = [Content::Empty, Content::Long, Content::Noise];
            let mut every = Vec::new();
            for ((name, filters, coder), streams) in CHAINS.into_iter().zip(STREAMS) {
                for (content, stream) in contents.into_iter().zip(streams) {
                    every.push(Frozen {
                        name: format!("{name}-{content:?}"),
                        stream,
                        raw: Raw::new(filters, coder, None).expect("at most three filters"),
                        content,
                    });
                }
            }
            for (name, filters, stream) in OTHERS {
                every.push(Frozen {
                    name: format!("{name}-{:?}", Content::Noise),
                    stream,
                    raw: Raw::new(filters, LZMA2, None).expect("at most three filters"),
                    content: Content::Noise,
                });
            }
            every
        }

        /// The fixture called `name`.
        fn named(name: &str) -> Frozen {
            frozen()
                .into_iter()
                .find(|frozen| frozen.name == name)
                .expect("a fixture of the name")
        }

        /// What liblzma's raw decoder of `frozen`'s chain, laid as stated
        /// and with no bound, makes of `stream` read to its end; nothing
        /// where it refuses it: the reference.
        #[expect(
            clippy::disallowed_methods,
            reason = "liblzma's raw decoder through its reader, the reference the decoder's raw \
                      chains are held to in its tests (D-20261231-1857-2): the owner table grants \
                      this file"
        )]
        fn referenced(frozen: &Frozen, stream: &[u8]) -> Option<Vec<u8>> {
            let mut chain = liblzma::stream::Filters::new();
            for filter in frozen.raw.filters.into_iter().flatten() {
                laid(&mut chain, filter).ok()?;
            }
            match frozen.raw.coder {
                Coder::Lzma(properties) => chain.lzma1_properties(&properties),
                Coder::Lzma2(properties) => chain.lzma2_properties(&[properties]),
            }
            .ok()?;
            let decoder = liblzma::stream::Stream::new_raw_decoder(&chain).ok()?;
            let mut out = Vec::new();
            liblzma::read::XzDecoder::new_stream(stream, decoder)
                .read_to_end(&mut out)
                .ok()?;
            Some(out)
        }

        /// An input that hands on at most `size` bytes at a read.
        struct Split<'a> {
            /// What is left of it.
            bytes: &'a [u8],
            /// The most a read hands on.
            size: usize,
        }

        impl Read for Split<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                let end = buffer.len().min(self.size);
                self.bytes.read(&mut buffer[..end])
            }
        }

        /// An input that fails once with `kind`, then reads `bytes`.
        struct Faltering<'a> {
            /// The failure still to come.
            kind: Option<io::ErrorKind>,
            /// What is read after it.
            bytes: &'a [u8],
        }

        impl Read for Faltering<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                match self.kind.take() {
                    Some(kind) => Err(io::Error::new(kind, "the input's own")),
                    None => self.bytes.read(buffer),
                }
            }
        }

        /// What a decoder of `raw` over `input` hands on in reads of
        /// `piece` bytes, and the refusal it ends with, if any.
        fn read_in_pieces<'a>(
            raw: Raw,
            input: impl Read + 'a,
            bounds: Bounds,
            piece: usize,
        ) -> (Vec<u8>, Result<(), Error>) {
            let mut decoder = Decoder::new(raw, input, bounds);
            let mut out = Vec::new();
            let mut buffer = vec![0_u8; piece];
            loop {
                match decoder.read(&mut buffer) {
                    Ok(0) => return (out, Ok(())),
                    Ok(read) => out.extend_from_slice(&buffer[..read]),
                    Err(error) => {
                        let refused = Error::of(&error).cloned().expect("a refusal");
                        return (out, Err(refused));
                    }
                }
            }
        }

        /// Verifies: REQ-SEC-12. Technique: partition (each chain 7z's
        /// folders state, each content: none, more than its dictionary,
        /// none a compressor shrinks; of no size stated and of its size).
        /// Oracle: the fixtures, xz's own raw chains of the content.
        #[test]
        fn each_frozen_raw_chain_decodes_to_the_content_xz_wrote_it_of() {
            for frozen in frozen() {
                let content = frozen.content.bytes();
                let length = content.len() as u64;
                for raw in [frozen.raw, frozen.sized()] {
                    assert_eq!(
                        decode(raw, frozen.stream, bounded(length)).ok(),
                        Some(content.clone()),
                        "{} {raw:?}",
                        frozen.name
                    );
                    if length == 0 {
                        continue;
                    }
                    assert!(
                        matches!(
                            decode(raw, frozen.stream, bounded(length - 1)),
                            Err(Error::Expanded { encoding, limit }) if encoding == raw.encoding() && limit == length - 1
                        ),
                        "{}",
                        frozen.name
                    );
                    // Cut in half, short of its end, which the chain's
                    // coder tells: no end marker, or fewer bytes than its
                    // size.
                    let half = &frozen.stream[..frozen.stream.len() / 2];
                    assert!(
                        matches!(
                            decode(raw, half, bounded(length)),
                            Err(Error::Damaged { encoding, .. }) if encoding == raw.encoding()
                        ),
                        "{}",
                        frozen.name
                    );
                }
            }
        }

        /// Verifies: REQ-SEC-12. Technique: partition (each converter's
        /// chain read by every converter, by none, from another offset, and
        /// its filters in the other order). Oracle: the noise, which holds
        /// instructions of each converter that xz converted.
        #[test]
        fn a_converter_reads_its_own_chain_alone_and_a_chain_is_read_in_its_own_order() {
            let noise = Content::Noise.bytes();
            let read = |filters: &[Filter], stream: &[u8]| {
                let raw = Raw::new(filters, LZMA2, None).expect("at most three filters");
                decode(raw, stream, bounded(u64::MAX)).ok()
            };
            // The converters' chains, from the fourth on, in their order.
            for (at, architecture) in ARCHITECTURES.into_iter().enumerate() {
                assert_eq!(CHAINS[3 + at].1, &[branch(architecture)]);
                let stream = STREAMS[3 + at][2];
                for other in ARCHITECTURES {
                    assert_eq!(
                        read(&[branch(other)], stream).as_ref() == Some(&noise),
                        other == architecture,
                        "{architecture:?} read by {other:?}"
                    );
                }
                assert_ne!(read(&[], stream), Some(noise.clone()), "{architecture:?}");
            }
            let start = named("x86-start-Noise");
            assert_ne!(
                read(&[branch(Architecture::X86)], start.stream),
                Some(noise.clone())
            );
            let under = named("x86-delta-Noise");
            assert_ne!(
                read(&[Filter::Delta(3), branch(Architecture::X86)], under.stream),
                Some(noise.clone())
            );
            assert_ne!(read(&[], named("delta-Noise").stream), Some(noise.clone()));
            assert!(
                Raw::new(&[Filter::Delta(0); 4], LZMA2, None).is_none(),
                "liblzma's chain holds three filters and its coder"
            );
            assert!(Raw::new(&[Filter::Delta(0); 3], LZMA2, None).is_some());
        }

        /// Verifies: REQ-SEC-12. Technique: boundary. Oracle: specification
        /// (an LZMA stream of 7z's ends at the size its folder states).
        #[test]
        fn a_raw_lzma_stream_ends_at_the_size_its_container_states_and_its_bound_holds_past_it() {
            let long = named("lzma-Long");
            let bytes = Content::Long.bytes();
            // A dictionary of 8 MiB stated, which the size cuts.
            let sized =
                |size| Raw::new(&[], Coder::Lzma([93, 0, 0, 0x80, 0]), Some(size)).expect("raw");
            assert_eq!(
                decode(sized(6000), long.stream, bounded(6000)).ok(),
                Some(bytes[..6000].to_vec()),
                "ended at its size, the rest of the stream unread"
            );
            let refused = decode(sized(6000), long.stream, bounded(5999)).expect_err("past it");
            assert!(
                matches!(
                    refused,
                    Error::Expanded {
                        limit: 5999,
                        encoding: Encoding::RawLzma
                    }
                ),
                "{refused:?}"
            );
            assert_eq!(
                decode(sized(15_000), long.stream, bounded(15_000)).ok(),
                Some(bytes.clone())
            );
            // A size past the stream: its end marker ends it short of it.
            assert_eq!(
                decode(sized(20_000), long.stream, bounded(20_000)).ok(),
                Some(bytes)
            );
            // Its input failing, said as the input's; read again where it
            // was interrupted.
            let failing = Faltering {
                kind: Some(io::ErrorKind::ConnectionReset),
                bytes: long.stream,
            };
            let failed = Decoder::new(sized(6000), failing, bounded(6000))
                .read_to_end(&mut Vec::new())
                .expect_err("failed");
            assert!(
                matches!(Error::of(&failed), Some(Error::Unread { .. })),
                "{failed:?}"
            );
            let interrupted = Faltering {
                kind: Some(io::ErrorKind::Interrupted),
                bytes: long.stream,
            };
            let mut out = Vec::new();
            Decoder::new(sized(6000), interrupted, bounded(6000))
                .read_to_end(&mut out)
                .expect("read again");
            assert_eq!(out.len(), 6000);
            // Its range coder's first byte, which is 0, changed.
            let mut damaged = long.stream.to_vec();
            damaged[0] = 0xff;
            let refused = decode(sized(6000), &damaged, bounded(6000)).expect_err("refused");
            assert!(matches!(refused, Error::Damaged { .. }), "{refused:?}");
        }

        /// Verifies: REQ-SEC-13. Technique: boundary. Oracle: specification
        /// (the dictionary LZMA's and LZMA2's properties state, and
        /// liblzma's least).
        #[test]
        fn a_raw_chain_s_dictionary_is_held_to_its_memory_cut_to_the_size_it_decodes_to() {
            let long = named("lzma2-Long");
            let bytes = Content::Long.bytes();
            let memory = |memory_bytes| Bounds {
                expanded_bytes: 15_000,
                memory_bytes,
            };
            // 4 GiB less a byte, stated and never cut: refused before
            // liblzma is asked for any.
            let whole = Raw::new(&[], Coder::Lzma2(40), None).expect("raw");
            assert_eq!(whole.cut(), Some((Coder::Lzma2(40), u64::from(u32::MAX))));
            let refused = decode(whole, long.stream, memory(1 << 30)).expect_err("past it");
            assert!(
                matches!(
                    refused,
                    Error::Memory {
                        encoding: Encoding::RawLzma2,
                        limit: 1_073_741_824
                    }
                ),
                "{refused:?}"
            );
            // Cut to the 15,000 bytes it decodes to: LZMA2's 16 KiB, 2 <<
            // (4 / 2 + 11); within it and not a byte below.
            let cut = Raw::new(&[], Coder::Lzma2(40), Some(15_000)).expect("raw");
            assert_eq!(cut.cut(), Some((Coder::Lzma2(4), 16_384)));
            assert_eq!(cut.memory(), Some(16_384));
            assert_eq!(
                decode(cut, long.stream, memory(16_384)).ok(),
                Some(bytes.clone())
            );
            assert!(matches!(
                decode(cut, long.stream, memory(16_383)),
                Err(Error::Memory { limit: 16_383, .. })
            ));
            // 5000 bytes take 6 KiB, LZMA2's next dictionary: 3 << 11; and
            // the least of 4 KiB for fewer.
            let between = Raw::new(&[], Coder::Lzma2(40), Some(5000)).expect("raw");
            assert_eq!(between.cut(), Some((Coder::Lzma2(1), 6144)));
            let least = Raw::new(&[], Coder::Lzma2(40), Some(10)).expect("raw");
            assert_eq!(least.cut(), Some((Coder::Lzma2(0), 4096)));
            // LZMA states its dictionary in four bytes, cut alike, raised to
            // liblzma's least, and one stated smaller kept.
            let lzma = named("lzma-Long");
            let stated = Raw::new(&[], Coder::Lzma([93, 0xff, 0xff, 0xff, 0xff]), Some(15_000))
                .expect("raw");
            assert_eq!(
                stated.cut(),
                Some((Coder::Lzma([93, 0x98, 0x3a, 0, 0]), 15_000))
            );
            assert_eq!(
                decode(stated, lzma.stream, memory(15_000)).ok(),
                Some(bytes)
            );
            assert!(matches!(
                decode(stated, lzma.stream, memory(14_999)),
                Err(Error::Memory { limit: 14_999, .. })
            ));
            let raised =
                Raw::new(&[], Coder::Lzma([93, 0xff, 0xff, 0xff, 0xff]), Some(10)).expect("raw");
            assert_eq!(raised.memory(), Some(4096));
            let small = [93, 0x00, 0x04, 0x00, 0x00];
            let kept = Raw::new(&[], Coder::Lzma(small), Some(3000)).expect("raw");
            assert_eq!(kept.cut(), Some((Coder::Lzma(small), 1024)));
        }

        /// Verifies: REQ-SEC-12. Technique: partition (each property out of
        /// its range). Oracle: specification (liblzma's property decoders).
        #[test]
        fn a_raw_chain_whose_properties_no_stream_states_is_refused_by_liblzma_s_word() {
            let long = named("lzma2-Long");
            let damaged = |raw: Raw| {
                let refused = decode(raw, long.stream, bounded(15_000)).expect_err("refused");
                assert!(
                    matches!(&refused, Error::Damaged { encoding, .. } if *encoding == raw.encoding()),
                    "{refused:?}"
                );
            };
            // LZMA2's dictionary byte past 40, which states no memory.
            let past = Raw::new(&[], Coder::Lzma2(41), None).expect("raw");
            assert_eq!(past.memory(), None);
            damaged(past);
            // LZMA's literal and position bits past (4 * 5 + 4) * 9 + 8.
            damaged(Raw::new(&[], Coder::Lzma([225, 0, 0x10, 0, 0]), None).expect("raw"));
        }

        /// Verifies: REQ-SEC-14. Technique: equivalence. Oracle: reference
        /// (the chain the encoding names alone, `Raw::LZMA` and
        /// `Raw::LZMA2`, of the properties of liblzma's preset 6).
        #[test]
        fn a_raw_encoding_alone_reads_as_its_chain_of_preset_6_and_is_said_by_it() {
            let bytes = Content::Long.bytes();
            for (encoding, raw, name) in [
                (Encoding::RawLzma, Raw::LZMA, "lzma-Long"),
                (Encoding::RawLzma2, Raw::LZMA2, "lzma2-Long"),
            ] {
                let stream = named(name).stream;
                assert_eq!(raw.encoding(), encoding);
                assert_eq!(raw.memory(), Some(8 << 20));
                assert_eq!(
                    decode(encoding, stream, bounded(15_000)).ok(),
                    Some(bytes.clone()),
                    "{encoding}"
                );
                assert_eq!(
                    decode(raw, stream, bounded(15_000)).ok(),
                    Some(bytes.clone())
                );
                assert!(
                    matches!(
                        decode(encoding, stream, bounded(14_999)),
                        Err(Error::Expanded { encoding: said, limit: 14_999 }) if said == encoding
                    ),
                    "{encoding}"
                );
                let below = Bounds {
                    expanded_bytes: 15_000,
                    memory_bytes: (8 << 20) - 1,
                };
                assert!(
                    matches!(
                        decode(encoding, stream, below),
                        Err(Error::Memory { encoding: said, .. }) if said == encoding
                    ),
                    "{encoding}"
                );
            }
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Verifies: REQ-SEC-12, REQ-SEC-13, REQ-SEC-14. Technique: property. Oracle: relation.
            #[test]
            fn a_frozen_raw_chain_decodes_to_all_it_holds_within_its_bounds_however_its_input_is_split(
                frozen in select(frozen()),
                sized in any::<bool>(),
                slack in 0_u64..3,
                under in any::<bool>(),
                split in prop_oneof![Just(1_usize), 2_usize..5000],
                piece in prop_oneof![Just(1_usize), 2_usize..20_000],
            ) {
                let content = frozen.content.bytes();
                let length = content.len() as u64;
                let raw = if sized { frozen.sized() } else { frozen.raw };
                let limit = if under { length.saturating_sub(slack + 1) } else { length + slack };
                // The least memory it decodes in: its dictionary, cut.
                let memory_bytes = raw.memory().expect("a dictionary every fixture states");
                let bounds = Bounds { expanded_bytes: limit, memory_bytes };
                let whole = decode(raw, frozen.stream, bounds);
                let input = Split { bytes: frozen.stream, size: split };
                let (handed, ended) = read_in_pieces(raw, input, bounds, piece);
                if length <= limit {
                    prop_assert_eq!(whole.ok(), Some(content.clone()));
                    prop_assert!(ended.is_ok() && handed == content);
                } else {
                    let refused = matches!(whole, Err(Error::Expanded { limit: said, .. }) if said == limit);
                    prop_assert!(refused, "the whole stream is refused at its bound");
                    let refused = matches!(ended, Err(Error::Expanded { limit: said, .. }) if said == limit);
                    prop_assert!(refused, "the stream in pieces is refused at its bound");
                    prop_assert!(handed.len() as u64 <= limit && content.starts_with(&handed));
                }
            }

            /// Verifies: REQ-SEC-12, REQ-SEC-13, REQ-SEC-14. Technique: property, differential. Oracle: reference.
            #[test]
            fn a_frozen_raw_chain_cut_or_changed_decodes_as_liblzma_reads_it_within_its_bounds(
                frozen in select(frozen()),
                damage in proptest::collection::vec((any::<Index>(), any::<u8>()), 0..4),
                cut in any::<Index>(),
                cutting in any::<bool>(),
                limit in prop_oneof![0_u64..64, 64_u64..20_000, Just(u64::MAX)],
                memory in prop_oneof![0_u64..8192, Just(PRESET_MEMORY)],
            ) {
                let mut stream = frozen.stream.to_vec();
                for (at, byte) in damage {
                    if !stream.is_empty() {
                        let at = at.index(stream.len());
                        stream[at] = byte;
                    }
                }
                if cutting && !stream.is_empty() {
                    stream.truncate(cut.index(stream.len()));
                }
                let needed = frozen.raw.memory().expect("a dictionary every fixture states");
                let bounds = Bounds { expanded_bytes: limit, memory_bytes: memory };
                let reference = referenced(&frozen, &stream);
                match decode(frozen.raw, &stream, bounds) {
                    // Below its dictionary, refused before liblzma is asked
                    // for any, whatever the stream holds.
                    Err(Error::Memory { limit: said, .. }) => {
                        prop_assert!(said == memory && memory < needed);
                    }
                    answer if memory < needed => {
                        prop_assert!(false, "{answer:?} within {memory} below {needed}");
                    }
                    // All of the stream, as liblzma makes it -- never a part.
                    Ok(out) => {
                        prop_assert!(out.len() as u64 <= limit);
                        prop_assert_eq!(Some(out), reference);
                    }
                    Err(Error::Expanded { limit: said, .. }) => {
                        prop_assert_eq!(said, limit);
                        prop_assert!(reference.is_none_or(|out| out.len() as u64 > limit));
                    }
                    // A chain ends by its coder's end, and liblzma stops
                    // before the bytes after it.
                    Err(Error::Trailing { .. }) => prop_assert!(reference.is_some()),
                    Err(Error::Damaged { .. }) => {
                        prop_assert!(reference.is_none_or(|out| out.len() as u64 > limit));
                    }
                    Err(refused) => prop_assert!(false, "{refused:?}"),
                }
            }

            /// Verifies: REQ-SEC-12, REQ-SEC-14. Technique: property. Oracle: relation.
            #[test]
            fn a_frozen_raw_chain_cut_or_changed_has_one_answer_however_it_is_split_and_read(
                frozen in select(frozen()),
                sized in any::<bool>(),
                damage in proptest::collection::vec((any::<Index>(), any::<u8>()), 0..4),
                cut in any::<Index>(),
                limit in prop_oneof![0_u64..64, 64_u64..20_000, Just(u64::MAX)],
                split in prop_oneof![Just(1_usize), 2_usize..5000],
                piece in prop_oneof![Just(1_usize), 2_usize..20_000],
            ) {
                let mut stream = frozen.stream.to_vec();
                for (at, byte) in damage {
                    let at = at.index(stream.len().max(1));
                    if let Some(changed) = stream.get_mut(at) {
                        *changed = byte;
                    }
                }
                // Any prefix of it, the whole one among them.
                let stream = &stream[..cut.index(stream.len() + 1)];
                let raw = if sized { frozen.sized() } else { frozen.raw };
                let bounds = Bounds { expanded_bytes: limit, memory_bytes: PRESET_MEMORY };
                let whole = decode(raw, stream, bounds);
                let input = Split { bytes: stream, size: split };
                let (handed, ended) = read_in_pieces(raw, input, bounds, piece);
                prop_assert!(handed.len() as u64 <= limit);
                // One answer: the same bytes, or the same refusal.
                match (whole, ended) {
                    (Ok(out), Ok(())) => prop_assert_eq!(out, handed),
                    // A chain that ends by itself before its input does is
                    // refused read whole; in pieces, as a stream within
                    // another, it ends where it ends.
                    // LZMA held to its size never reads past it, nor says it.
                    (Err(Error::Trailing { .. }), Ok(())) => {
                        prop_assert!(!matches!((raw.coder, raw.size), (Coder::Lzma(_), Some(_))));
                    }
                    // The same refusal; but a branch converter reads ahead
                    // of what it hands on, so that a chain changed past the
                    // bound is said damaged, or past its bound, as the
                    // reading meets either first.
                    (Err(said), Err(refused)) => {
                        let same = std::mem::discriminant(&said) == std::mem::discriminant(&refused);
                        let converted = raw
                            .filters
                            .into_iter()
                            .flatten()
                            .any(|filter| matches!(filter, Filter::Branch { .. }));
                        let either = [&said, &refused]
                            .into_iter()
                            .all(|error| matches!(error, Error::Damaged { .. } | Error::Expanded { .. }));
                        prop_assert!(same || (converted && either), "{said:?} whole, {refused:?} in pieces");
                    }
                    (whole, ended) => prop_assert!(false, "{whole:?} whole, {ended:?} in pieces"),
                }
            }
        }
    }

    /// The tests across every format, and the property set: a build with
    /// every family.
    #[cfg(all(
        feature = "brotli",
        feature = "bzip2",
        feature = "deflate",
        feature = "lzw",
        feature = "xz",
        feature = "zstd"
    ))]
    mod every {
        use std::io::{self, Read};

        use proptest::prelude::{any, prop_assert, prop_assert_eq, prop_oneof, proptest};
        use proptest::sample::select;
        use proptest::strategy::{Just, Strategy};

        use super::super::ALL;
        use super::{Bits, bounded, compressed, decoded, decoder, encoded, pieces, text};
        use crate::library::xz::{lzma, lzma_refusal};
        use crate::library::{Tapped, Want};
        use crate::zstandard::{self, Misframed};
        use crate::{
            BZIP2_MEMORY, Bounds, DEFLATE_MEMORY, Encoding, Error, Format, Lzw, PRESET_MEMORY,
            decode, refusal,
        };

        /// Verifies: REQ-SEC-12. Technique: boundary. Oracle: specification.
        #[test]
        fn a_stream_as_long_as_its_bound_is_whole_and_one_byte_longer_is_refused() {
            let bytes = text(100_000);
            let length = bytes.len() as u64;
            for encoding in ALL {
                let stream = encoded(encoding, &bytes);
                assert_eq!(
                    decoded(encoding, &stream, bounded(length)).ok(),
                    Some(bytes.clone()),
                    "{encoding}"
                );
                assert_eq!(
                    decoded(encoding, &stream, bounded(u64::MAX)).ok(),
                    Some(bytes.clone()),
                    "{encoding}"
                );
                for piece in [1, 4096, 1 << 20] {
                    let (out, ended) = pieces(encoding, &stream, bounded(length), piece);
                    assert!(
                        ended.is_ok() && out == bytes,
                        "{encoding} in pieces of {piece}"
                    );
                    let (out, ended) = pieces(encoding, &stream, bounded(length - 1), piece);
                    let refused = ended.expect_err("refused");
                    assert_eq!(
                        out,
                        bytes[..bytes.len() - 1],
                        "{encoding} in pieces of {piece}"
                    );
                    assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
                    assert!(
                        matches!(Error::of(&refused), Some(Error::Expanded { encoding: said, limit }) if *said == encoding && *limit == length - 1),
                        "{encoding}: {refused:?}"
                    );
                }
                assert!(matches!(
                    decoded(encoding, &stream, bounded(0)),
                    Err(Error::Expanded { limit: 0, .. })
                ));
                assert_eq!(
                    decoded(encoding, &encoded(encoding, b""), bounded(0)).ok(),
                    Some(Vec::new()),
                    "{encoding}"
                );
            }
        }

        /// Verifies: REQ-SEC-12. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_refused_stream_is_refused_again_on_every_read_after() {
            let bytes = text(1000);
            for encoding in ALL {
                let stream = encoded(encoding, &bytes);
                let mut decoder = decoder(encoding, stream.as_slice(), bounded(999));
                let mut out = vec![0_u8; 999];
                decoder.read_exact(&mut out).expect("the bound's bytes");
                assert_eq!(decoder.expanded(), 999);
                // The byte past the bound is the last of the stream: a read
                // after its refusal must not find the stream ended.
                for buffer in [&mut [0_u8; 8][..], &mut [][..]] {
                    let refused = decoder.read(buffer).expect_err("refused");
                    assert!(
                        matches!(
                            Error::of(&refused),
                            Some(Error::Expanded { limit: 999, .. })
                        ),
                        "{encoding}"
                    );
                }
                assert!(format!("{decoder:?}").contains("Expanded"), "{decoder:?}");
            }
        }

        /// Verifies: REQ-SEC-13. Technique: worked example. Oracle: the
        /// measurement `DEFLATE_MEMORY` was taken by -- zlib-rs 0.6.10's
        /// peak through atomos-zlib's account (roadmap M3.308), the base's
        /// `libz.so.1`, which no build host's zlib takes and so no other
        /// test holds. A recipe of another version reddens it until the
        /// peak is measured again and both are set: a version that takes a
        /// byte more would refuse every stream a reader bounds by it.
        #[test]
        fn deflate_s_least_memory_is_measured_on_the_version_of_zlib_rs_the_base_builds() {
            let recipe = include_str!("../../atomos-base-line/data/recipes/zlib-rs.yaml");
            let version = recipe
                .lines()
                .find_map(|line| line.strip_prefix("version: "));
            assert_eq!(
                (version, DEFLATE_MEMORY),
                (Some("0.6.10"), 47_561),
                "zlib-rs's recipe names another version than DEFLATE_MEMORY was measured on: \
                 measure its peak through atomos-zlib's account again and set both"
            );
        }

        /// Verifies: REQ-SEC-13. Technique: boundary. Oracle: specification.
        #[test]
        fn a_bound_of_memory_below_what_a_format_always_takes_is_refused_before_a_byte_is_read() {
            let fixed = [
                (Encoding::Gzip, DEFLATE_MEMORY),
                (Encoding::Zlib, DEFLATE_MEMORY),
                (Encoding::Deflate, DEFLATE_MEMORY),
                (Encoding::Zstd, 1 << 10),
                (Encoding::Bzip2, BZIP2_MEMORY),
                (Encoding::Lzw, Lzw::PDF.memory()),
            ];
            for (encoding, least) in fixed {
                // Zstandard's least window is held by a frame that names its
                // size, whose window libzstd shrinks to it: one frame of a
                // whole buffer.
                let stream = if encoding == Encoding::Zstd {
                    atomos_archive_encoder::zstd_frame(atomos_archive_methods::Zstd(3), b"a little")
                        .expect("a frame")
                } else {
                    encoded(encoding, b"a little")
                };
                let bounds = |memory_bytes| Bounds {
                    expanded_bytes: 8,
                    memory_bytes,
                };
                let refused = decoder(encoding, stream.as_slice(), bounds(least - 1))
                    .read(&mut [0_u8; 8])
                    .expect_err("refused");
                assert!(
                    matches!(Error::of(&refused), Some(Error::Memory { limit, .. }) if *limit == least - 1),
                    "{encoding}"
                );
                assert_eq!(
                    decoded(encoding, &stream, bounds(least)).ok(),
                    Some(b"a little".to_vec()),
                    "{encoding}"
                );
            }
            assert_eq!(
                decoded(
                    Encoding::Plain,
                    b"plain",
                    Bounds {
                        expanded_bytes: 5,
                        memory_bytes: 0
                    }
                )
                .ok(),
                Some(b"plain".to_vec())
            );
        }

        /// Verifies: REQ-SEC-14. Technique: partition. Oracle: specification.
        #[test]
        fn bytes_after_a_stream_that_ends_by_itself_are_refused_when_it_is_read_whole() {
            for encoding in [
                Encoding::Zlib,
                Encoding::Deflate,
                Encoding::Lzma,
                Encoding::Brotli,
            ] {
                let mut stream = encoded(encoding, b"whole");
                stream.push(0);
                assert!(
                    matches!(
                        decoded(encoding, &stream, bounded(5)),
                        Err(Error::Trailing { encoding: said }) if said == encoding
                    ),
                    "{encoding}"
                );
                // As a stream within another, it ends where it ends.
                let (out, ended) = pieces(encoding, &stream, bounded(5), 64);
                assert!(ended.is_ok() && out == b"whole", "{encoding}");
            }
            // The formats of several members take what follows as a member,
            // and refuse what is none.
            let several = [
                Encoding::Gzip,
                Encoding::Xz,
                Encoding::Zstd,
                Encoding::Bzip2,
            ];
            for encoding in several {
                let mut stream = encoded(encoding, b"one ");
                stream.extend(encoded(encoding, b"two"));
                assert_eq!(
                    decoded(encoding, &stream, bounded(7)).ok(),
                    Some(b"one two".to_vec()),
                    "{encoding}"
                );
                stream.extend(b"none");
                assert!(
                    matches!(
                        decoded(encoding, &stream, bounded(7)),
                        Err(Error::Damaged { encoding: said, .. }) if said == encoding
                    ),
                    "{encoding}"
                );
            }
        }

        /// Verifies: REQ-SEC-14. Technique: partition. Oracle: specification.
        #[test]
        fn a_stream_cut_short_or_not_of_its_format_is_refused_by_its_library_s_word() {
            // LZW's data ends where it ends, its end code or none.
            for encoding in ALL
                .into_iter()
                .filter(|encoding| ![Encoding::Plain, Encoding::Lzw].contains(encoding))
            {
                let stream = encoded(encoding, &text(1000));
                for damaged in [
                    &stream[..stream.len() / 2],
                    &b"\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8not a stream"[..],
                ] {
                    let refused =
                        decoded(encoding, damaged, bounded(u64::MAX)).expect_err("refused");
                    assert!(
                        matches!(&refused, Error::Damaged { encoding: said, .. } if *said == encoding),
                        "{encoding}: {refused:?}"
                    );
                    assert!(std::error::Error::source(&refused).is_some(), "{refused:?}");
                }
            }
        }

        /// Verifies: REQ-SEC-14. Technique: boundary. Oracle: reference.
        #[test]
        fn a_stream_whose_input_comes_a_byte_at_a_time_decodes_to_the_same() {
            let bytes = text(20_000);
            for encoding in ALL {
                let stream = encoded(encoding, &bytes);
                let mut out = Vec::new();
                decoder(encoding, super::Trickling(&stream), bounded(20_000))
                    .read_to_end(&mut out)
                    .unwrap_or_else(|refused| panic!("{encoding}: {refused:?}"));
                assert!(out == bytes, "{encoding}");
            }
        }

        /// An input that fails once with `kind`, then reads `bytes`.
        struct Failing<'a> {
            /// The failure still to come.
            kind: Option<io::ErrorKind>,
            /// What is read after it.
            bytes: &'a [u8],
        }

        impl Read for Failing<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                match self.kind.take() {
                    Some(kind) => Err(io::Error::new(kind, "the input's own")),
                    None => self.bytes.read(buffer),
                }
            }
        }

        /// Verifies: REQ-SEC-14. Technique: fault-injection. Oracle: specification.
        #[test]
        fn an_input_s_failure_is_said_with_its_kind_and_ends_the_stream_for_good() {
            let bytes = text(5000);
            for encoding in ALL {
                let stream = encoded(encoding, &bytes);
                let input = Failing {
                    kind: Some(io::ErrorKind::ConnectionReset),
                    bytes: &stream,
                };
                let mut decoder = decoder(encoding, input, bounded(5000));
                for _ in 0..2 {
                    let failed = decoder.read(&mut [0_u8; 64]).expect_err("the input failed");
                    assert_eq!(failed.kind(), io::ErrorKind::ConnectionReset, "{encoding}");
                    let Some(Error::Unread {
                        encoding: said,
                        why,
                    }) = Error::of(&failed)
                    else {
                        panic!("{encoding}: {failed:?}");
                    };
                    assert_eq!(
                        (*said, why.to_string()),
                        (encoding, "the input's own".to_owned())
                    );
                }
            }
        }

        /// Verifies: REQ-SEC-14. Technique: fault-injection. Oracle: specification.
        #[test]
        fn a_read_the_input_says_was_interrupted_is_read_again() {
            let bytes = text(5000);
            for encoding in ALL {
                let stream = encoded(encoding, &bytes);
                let input = Failing {
                    kind: Some(io::ErrorKind::Interrupted),
                    bytes: &stream,
                };
                let mut decoder = decoder(encoding, input, bounded(5000));
                let mut out = Vec::new();
                decoder.read_to_end(&mut out).expect("read");
                assert!(out == bytes, "{encoding}");
            }
        }

        /// Verifies: REQ-SEC-13. Technique: fault-injection. Oracle: specification.
        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "libzstd's streaming decoder, the frames' reading begun over it and asked \
                      what it says of a window past its bound, in the decoder's tests: the owner \
                      table grants this file"
        )]
        fn each_failure_a_library_says_is_the_refusal_of_its_kind() {
            let bounds = bounded(1);
            let lzma_said =
                |error: liblzma::stream::Error| lzma_refusal(Encoding::Xz, bounds, error.into());
            assert!(
                matches!(lzma_said(liblzma::stream::Error::MemLimit), Error::Memory { limit, .. } if limit == PRESET_MEMORY)
            );
            assert!(matches!(
                lzma_said(liblzma::stream::Error::Mem),
                Error::Allocation { .. }
            ));
            assert!(matches!(
                lzma_said(liblzma::stream::Error::Data),
                Error::Damaged { .. }
            ));
            let of = |want, error: io::Error| refusal(Encoding::Zstd, bounds, want, error);
            assert!(matches!(
                of(Some(Want::Untaken), io::Error::other("none")),
                Error::Allocation { .. }
            ));
            assert!(matches!(
                of(None, io::ErrorKind::OutOfMemory.into()),
                Error::Allocation { .. }
            ));
            // A window past its bound is said by the frame's header alone;
            // no other refusal of the frames, and no other error, says it.
            let frames = zstandard::begin(
                Tapped::new(&b""[..]),
                bounds,
                ::zstd::stream::raw::Decoder::new(),
            )
            .expect("a decoder");
            let window = Misframed::Window {
                window: 1 << 28,
                most: 1 << 27,
            };
            assert_eq!(frames.want(&window.into()), Some(Want::Bounded));
            assert_eq!(frames.want(&Misframed::Cut.into()), None);
            assert_eq!(frames.want(&io::Error::other("a window too large")), None);
            let allocation: io::Error = Error::Allocation {
                encoding: Encoding::Zstd,
            }
            .into();
            assert_eq!(allocation.kind(), io::ErrorKind::OutOfMemory);
        }

        /// Verifies: REQ-SEC-13. Technique: fault-injection. Oracle: specification.
        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "libzstd's streaming decoder, the frames' reading begun over it below the \
                      least window it takes, in the decoder's tests: the owner table grants this \
                      file"
        )]
        fn a_library_that_cannot_begin_refuses_the_stream_by_its_word() {
            // liblzma with no memory to begin.
            let begun = lzma(
                Encoding::Xz,
                Tapped::new(&b""[..]),
                bounded(1),
                Err(liblzma::stream::Error::Mem),
            );
            assert!(matches!(
                begun,
                Err(Error::Allocation {
                    encoding: Encoding::Xz
                })
            ));
            // libzstd with none, and held to a window below the least it
            // takes.
            let begun = zstandard::begin(
                Tapped::new(&b""[..]),
                bounded(1),
                Err(io::ErrorKind::OutOfMemory.into()),
            );
            assert!(matches!(
                begun,
                Err(Error::Allocation {
                    encoding: Encoding::Zstd
                })
            ));
            let small = Bounds {
                expanded_bytes: 1,
                memory_bytes: 32,
            };
            let begun = zstandard::begin(
                Tapped::new(&b""[..]),
                small,
                ::zstd::stream::raw::Decoder::new(),
            );
            assert!(matches!(
                begun,
                Err(Error::Memory {
                    encoding: Encoding::Zstd,
                    limit: 32
                })
            ));
        }

        /// Verifies: REQ-SEC-13. Technique: fault-injection. Oracle: specification.
        #[test]
        fn zlib_and_libbzip2_held_below_what_they_take_to_begin_refuse_by_the_bound() {
            use crate::library::Begin;
            let small = Bounds {
                expanded_bytes: 1,
                memory_bytes: 1000,
            };
            let gzip = crate::Gzip(6).begin(Tapped::new(&b""[..]), small).err();
            assert!(matches!(
                gzip,
                Some(Error::Memory {
                    encoding: Encoding::Gzip,
                    limit: 1000
                })
            ));
            let raw = crate::DeflateZeroDictionary
                .begin(Tapped::new(&b""[..]), small)
                .err();
            assert!(matches!(raw, Some(Error::Memory { limit: 1000, .. })));
            let bzip2 = crate::Bzip2(9).begin(Tapped::new(&b""[..]), small).err();
            assert!(matches!(
                bzip2,
                Some(Error::Memory {
                    encoding: Encoding::Bzip2,
                    limit: 1000
                })
            ));
        }

        /// The failure `error` carries, said again as `into`'s kind.
        fn rewrapped<F, E>(into: fn(F) -> E, error: &dyn std::error::Error) -> Option<E>
        where
            F: std::error::Error + Clone + 'static,
        {
            error
                .source()
                .and_then(|source| source.downcast_ref::<F>())
                .cloned()
                .map(into)
        }

        /// Verifies: REQ-SEC-13. Technique: fault-injection. Oracle: specification.
        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "zlib's inflater and libbzip2's decompressor, each made to fail of the \
                      data, in the decoder's tests: the owner table grants this file"
        )]
        fn a_library_s_word_of_memory_it_was_not_given_is_untaken_and_of_data_none() {
            use crate::library::{bzip2, deflate};
            let mut room = [0_u8; 64];
            let inflated = atomos_zlib::Inflate::new(atomos_zlib::Framing::Zlib, PRESET_MEMORY)
                .map(|mut inflate| inflate.inflate(b"not a zlib stream", &mut room).ended.err());
            let data = inflated.ok().flatten();
            assert_eq!(data.as_ref().map(deflate::want), Some(None));
            let untaken = data
                .as_ref()
                .and_then(|data| rewrapped(atomos_zlib::Error::Unallocated, data));
            assert_eq!(
                untaken.as_ref().map(deflate::want),
                Some(Some(Want::Untaken))
            );
            let decompressed =
                atomos_bzip2::Decompress::new(PRESET_MEMORY).map(|mut decompress| {
                    decompress
                        .decompress(b"not a bzip2 stream", &mut room)
                        .ended
                        .err()
                });
            let data = decompressed.ok().flatten();
            assert_eq!(data.as_ref().map(bzip2::want), Some(None));
            let untaken = data
                .as_ref()
                .and_then(|data| rewrapped(atomos_bzip2::Error::Unallocated, data));
            assert_eq!(untaken.as_ref().map(bzip2::want), Some(Some(Want::Untaken)));
        }

        /// Verifies: REQ-SEC-13. Technique: state-transition -- the next
        /// stream's decompressor refused its memory. Oracle: specification
        /// -- the ended stream's memory is given back before the next's is
        /// taken, and where the next could not be made, a later step is
        /// refused, never taken for the file's end.
        #[test]
        fn a_file_whose_next_decompressor_could_not_be_made_refuses_a_step() {
            use crate::library::bzip2::Decompressing;
            use crate::streams::Stream;
            let mut file = Decompressing::new(BZIP2_MEMORY).expect("a decompressor");
            file.limit = 1000;
            assert!(file.again().is_err());
            let (read, written, ended) = file.step(b"BZh9", &mut [0; 8]);
            assert_eq!((read, written), (0, 0));
            assert_eq!(
                ended.expect_err("refused").to_string(),
                "no decompressor was made"
            );
        }

        /// What the format named by its type, `format`, makes of a stream
        /// in `encoding`: what the encoding makes of it, its refusal naming
        /// the encoding.
        fn typed<F: Format>(format: F, encoding: Encoding) {
            let bytes = text(1000);
            let stream = encoded(encoding, &bytes);
            assert_eq!(
                decode(format, &stream, bounded(1000)).ok(),
                Some(bytes),
                "{encoding}"
            );
            assert!(
                matches!(
                    decode(format, &stream, bounded(999)),
                    Err(Error::Expanded { encoding: said, limit: 999 }) if said == encoding
                ),
                "{encoding}"
            );
        }

        /// Verifies: REQ-SEC-14. Technique: equivalence. Oracle: reference.
        #[test]
        fn each_format_named_by_its_type_decodes_as_its_encoding_does_and_is_said_by_it() {
            typed(atomos_archive_methods::Plain, Encoding::Plain);
            typed(atomos_archive_methods::Gzip::default(), Encoding::Gzip);
            typed(atomos_archive_methods::Zlib::default(), Encoding::Zlib);
            typed(
                atomos_archive_methods::Deflate::default(),
                Encoding::Deflate,
            );
            typed(atomos_archive_methods::Xz::default(), Encoding::Xz);
            typed(atomos_archive_methods::Lzma::default(), Encoding::Lzma);
            typed(atomos_archive_methods::Zstd::default(), Encoding::Zstd);
            typed(atomos_archive_methods::Bzip2::default(), Encoding::Bzip2);
            typed(atomos_archive_methods::Brotli::default(), Encoding::Brotli);
            typed(Lzw::PDF, Encoding::Lzw);
        }

        /// Verifies: REQ-SEC-14. Technique: partition. Oracle: specification.
        #[test]
        fn each_encoder_s_stream_is_told_by_its_first_bytes_and_the_others_by_none() {
            for encoding in ALL {
                let stream = encoded(encoding, &text(100));
                let told = match encoding {
                    Encoding::Gzip | Encoding::Bzip2 | Encoding::Xz | Encoding::Zstd => {
                        Some(encoding)
                    }
                    _ => None,
                };
                assert_eq!(Encoding::of(&stream), told, "{encoding}");
            }
            assert_eq!(Encoding::of(b"BZh0"), None);
            assert_eq!(Encoding::of(b""), None);
        }

        impl Bits {
            /// `bytes` whole, from the next byte's start, the bits up to it
            /// zero.
            fn whole(&mut self, bytes: &[u8]) -> &mut Self {
                self.used = self.bytes.len() * 8;
                self.bytes.extend_from_slice(bytes);
                self.used += bytes.len() * 8;
                self
            }
        }

        /// `bytes` as deflate's stored blocks (RFC 1951 section 3.2.4), none
        /// of them the last: blocks flushed whole, the stream not ended.
        fn deflate_stored(bytes: &[u8]) -> Vec<u8> {
            let mut bits = Bits::default();
            for block in bytes.chunks(usize::from(u16::MAX)) {
                let length = u16::try_from(block.len()).unwrap_or(u16::MAX);
                bits.put(0, 1)
                    .put(0, 2)
                    .whole(&length.to_le_bytes())
                    .whole(&(!length).to_le_bytes())
                    .whole(block);
            }
            bits.bytes
        }

        /// `bytes` as Brotli's uncompressed meta-blocks (RFC 7932 section
        /// 9.2) in a window of 2^16, none of them the last: meta-blocks
        /// flushed whole, the stream not ended.
        fn brotli_stored(bytes: &[u8]) -> Vec<u8> {
            let mut bits = Bits::default();
            // WBITS: a window of 2^16.
            bits.put(0, 1);
            for block in bytes.chunks(1 << 16) {
                let length = u32::try_from(block.len() - 1).unwrap_or(u32::MAX);
                // ISLAST 0; MNIBBLES 4, written 0; MLEN - 1 in four
                // nibbles; ISUNCOMPRESSED 1; the bytes from the next byte's
                // start.
                bits.put(0, 1)
                    .put(0, 2)
                    .put(length, 16)
                    .put(1, 1)
                    .whole(block);
            }
            bits.bytes
        }

        /// Verifies: REQ-SEC-14. Technique: fault-injection. Oracle: specification.
        #[test]
        fn what_a_stream_decodes_to_before_it_breaks_is_handed_on_and_the_break_said_after() {
            let bytes = text(200_000);
            // Deflate's blocks, then a block of the reserved type 3, which
            // ends nothing: BFINAL 1, BTYPE 11.
            let mut deflate = deflate_stored(&bytes);
            deflate.push(0x07);
            // Brotli's meta-blocks, then a metadata block whose reserved
            // bit is set: ISLAST 0, MNIBBLES 0 (written 11), reserved 1.
            let mut brotli = brotli_stored(&bytes);
            brotli.push(0x0e);
            // The break comes in a read of its own, so that each library has
            // handed on what it decoded before it meets it.
            for (encoding, stream) in [(Encoding::Deflate, &deflate), (Encoding::Brotli, &brotli)] {
                assert!(
                    matches!(
                        decoded(encoding, stream, bounded(u64::MAX)),
                        Err(Error::Damaged { .. })
                    ),
                    "{encoding}"
                );
                let (blocks, tail) = stream.split_at(stream.len() - 1);
                for piece in [4096, 1 << 20] {
                    let mut decoder = decoder(encoding, blocks.chain(tail), bounded(u64::MAX));
                    let mut out = Vec::new();
                    let mut buffer = vec![0_u8; piece];
                    let refused = loop {
                        match decoder.read(&mut buffer) {
                            Ok(0) => panic!("{encoding}: the break is said"),
                            Ok(read) => out.extend_from_slice(&buffer[..read]),
                            Err(refused) => break refused,
                        }
                    };
                    assert!(out == bytes, "{encoding} in pieces of {piece}");
                    assert!(
                        matches!(Error::of(&refused), Some(Error::Damaged { encoding: said, .. }) if *said == encoding),
                        "{encoding}: {refused:?}"
                    );
                }
            }
        }

        /// Every encoding the properties are held to: each with a library
        /// of the lock to hold it to, LZW having none.
        fn encodings() -> impl Strategy<Value = Encoding> {
            select(
                ALL.into_iter()
                    .filter(|encoding| *encoding != Encoding::Lzw)
                    .collect::<Vec<_>>(),
            )
        }

        /// Bytes a compressor shrinks a little or a lot: runs of a byte, and
        /// bytes as they come.
        fn contents() -> impl Strategy<Value = Vec<u8>> {
            prop_oneof![
                proptest::collection::vec(any::<u8>(), 0..2048),
                (any::<u8>(), 0_usize..200_000).prop_map(|(byte, length)| vec![byte; length]),
            ]
        }

        /// What the format's own library, set up as the decoder sets it up
        /// and held to the same memory, makes of `stream` read to its end
        /// with no bound of what it decodes to; nothing where it refuses
        /// it: the reference.
        #[expect(
            clippy::disallowed_methods,
            reason = "the libraries' own decoders, the reference the decoder is held to in its \
                      tests: the owner table grants this file"
        )]
        fn referenced(encoding: Encoding, stream: &[u8]) -> Option<Vec<u8>> {
            let mut reader: Box<dyn Read + '_> = match encoding {
                Encoding::Plain => Box::new(stream),
                Encoding::Gzip => return zlib_referenced(atomos_zlib::Framing::Gzip, stream),
                Encoding::Zlib => return zlib_referenced(atomos_zlib::Framing::Zlib, stream),
                Encoding::Deflate => return zlib_referenced(atomos_zlib::Framing::Raw, stream),
                Encoding::Xz => Box::new(liblzma::read::XzDecoder::new_stream(
                    stream,
                    liblzma::stream::Stream::new_stream_decoder(
                        PRESET_MEMORY,
                        liblzma::stream::CONCATENATED | liblzma::stream::TELL_UNSUPPORTED_CHECK,
                    )
                    .ok()?,
                )),
                Encoding::Lzma => Box::new(liblzma::read::XzDecoder::new_stream(
                    stream,
                    liblzma::stream::Stream::new_lzma_decoder(PRESET_MEMORY).ok()?,
                )),
                Encoding::Zstd => return zstandard_referenced(stream),
                Encoding::Bzip2 => return bzip2_referenced(stream),
                Encoding::Brotli => return brotli_referenced(stream),
                // A raw chain's reference is its chain's own, in the raw
                // chains' tests.
                Encoding::Lzw | Encoding::RawLzma | Encoding::RawLzma2 => return None,
            };
            let mut out = Vec::new();
            reader.read_to_end(&mut out).ok()?;
            Some(out)
        }

        /// What zlib makes of `stream` in `framing`, handed whole and held
        /// to the preset memory, with room for all it decodes to: one
        /// stream, which ends where it ends, and for gzip every member to the
        /// input's end, as gzip(1) reads them; nothing where zlib refuses it
        /// or the input ends first. The reference of the deflate framings.
        #[expect(
            clippy::disallowed_methods,
            reason = "zlib's own inflater, the reference the decoder is held to in its tests: the \
                      owner table grants this file"
        )]
        fn zlib_referenced(framing: atomos_zlib::Framing, stream: &[u8]) -> Option<Vec<u8>> {
            let mut inflate = atomos_zlib::Inflate::new(framing, PRESET_MEMORY).ok()?;
            let (mut out, mut rest) = (Vec::new(), stream);
            let mut room = vec![0_u8; 1 << 16];
            loop {
                let step = inflate.inflate(rest, &mut room);
                out.extend_from_slice(&room[..step.written]);
                rest = &rest[step.read..];
                if !step.ended.ok()? {
                    if step.read == 0 && step.written == 0 {
                        return None;
                    }
                } else if framing == atomos_zlib::Framing::Gzip && !rest.is_empty() {
                    inflate.reset().ok()?;
                } else {
                    return Some(out);
                }
            }
        }

        /// What libbzip2 makes of `stream`, handed whole, each of its
        /// streams by a decompressor of its own held to the preset memory,
        /// with room for all it decodes to: every stream to the input's end,
        /// as bzip2(1) reads them; nothing where libbzip2 refuses one or the
        /// input ends first. The reference of bzip2.
        #[expect(
            clippy::disallowed_methods,
            reason = "libbzip2's own decompressor, the reference the decoder is held to in its \
                      tests: the owner table grants this file"
        )]
        fn bzip2_referenced(stream: &[u8]) -> Option<Vec<u8>> {
            let (mut out, mut rest) = (Vec::new(), stream);
            let mut room = vec![0_u8; 1 << 16];
            loop {
                let mut decompress = atomos_bzip2::Decompress::new(PRESET_MEMORY).ok()?;
                loop {
                    let step = decompress.decompress(rest, &mut room);
                    out.extend_from_slice(&room[..step.written]);
                    rest = &rest[step.read..];
                    if step.ended.ok()? {
                        break;
                    }
                    if step.read == 0 && step.written == 0 {
                        return None;
                    }
                }
                if rest.is_empty() {
                    return Some(out);
                }
            }
        }

        /// What libzstd makes of `stream` both ways it reads a frame, where
        /// the two agree: at once, by its decoder of a whole buffer, which
        /// holds each frame to the content size it names and refuses a
        /// compressed block of no bytes; and block by block, handed a byte
        /// at a time and held to the preset memory's window, which holds a
        /// frame's back-references to its window -- of RFC 8878's frames,
        /// data and skippable ones, one at least, as the decoder reads them:
        /// libzstd as Debian builds it decodes the frames of Zstandard 0.5
        /// to 0.7 too. The reference of a Zstandard stream.
        #[expect(
            clippy::disallowed_methods,
            reason = "libzstd's own decoders, both of its ways through a frame, the reference \
                      the decoder is held to in its tests: the owner table grants this file"
        )]
        fn zstandard_referenced(stream: &[u8]) -> Option<Vec<u8>> {
            let mut rest = stream;
            if rest.is_empty() {
                return None;
            }
            while !rest.is_empty() {
                let magic = u32::from_le_bytes(*rest.first_chunk::<4>()?);
                if magic != 0xFD2F_B528 && magic & 0xFFFF_FFF0 != 0x184D_2A50 {
                    return None;
                }
                let length = ::zstd::zstd_safe::find_frame_compressed_size(rest).ok()?;
                rest = rest.get(length..)?;
            }
            // Room for all a damaged stream of the strategy's lengths can
            // decode to: at most 128 KiB for each block of four bytes.
            let at_once = ::zstd::bulk::decompress(stream, 1 << 27).ok()?;
            let mut decoder = ::zstd::stream::raw::Decoder::new().ok()?;
            decoder
                .set_parameter(::zstd::zstd_safe::DParameter::WindowLogMax(27))
                .ok()?;
            let mut by_blocks = Vec::new();
            let mut room = vec![0_u8; 1 << 17];
            let mut ended = false;
            for byte in stream {
                let mut input = ::zstd::stream::raw::InBuffer::around(std::slice::from_ref(byte));
                while input.pos() == 0 {
                    let mut output = ::zstd::stream::raw::OutBuffer::around(&mut room[..]);
                    ended =
                        ::zstd::stream::raw::Operation::run(&mut decoder, &mut input, &mut output)
                            .ok()?
                            == 0;
                    by_blocks.extend_from_slice(output.as_slice());
                }
            }
            // What libzstd still holds; it says the last frame ended by a
            // hint of none as it hands on the frame's last byte.
            loop {
                let mut output = ::zstd::stream::raw::OutBuffer::around(&mut room[..]);
                let hint = ::zstd::stream::raw::Operation::run(
                    &mut decoder,
                    &mut ::zstd::stream::raw::InBuffer::around(&[]),
                    &mut output,
                )
                .ok()?;
                if output.pos() == 0 {
                    break;
                }
                ended = hint == 0;
                by_blocks.extend_from_slice(output.as_slice());
            }
            (ended && by_blocks == at_once).then_some(at_once)
        }

        /// What brotli-decompressor's strict decoder of RFC 7932, the one
        /// the decoder sets up, makes of `stream`; nothing where it refuses
        /// it.
        #[expect(
            clippy::disallowed_methods,
            reason = "brotli-decompressor's own decoder, the reference the decoder is held to in \
                      its tests: the owner table grants this file"
        )]
        fn brotli_referenced(stream: &[u8]) -> Option<Vec<u8>> {
            use std::cell::Cell;
            use std::rc::Rc;

            use brotli_decompressor::{BrotliDecompressStream, BrotliResult, BrotliState};
            // Memory without a bound: the crate's standard library's
            // allocator comes with its `std` feature alone, which links
            // alloc-stdlib, a crate that ships no licence file.
            let unbounded = || crate::brotli::Counted {
                left: Rc::new(Cell::new(u64::MAX)),
                refused: Rc::new(Cell::new(false)),
            };
            let mut state = BrotliState::new_strict(unbounded(), unbounded(), unbounded());
            let (mut available_in, mut offset, mut total) = (stream.len(), 0, 0);
            let mut out = Vec::new();
            let mut buffer = vec![0_u8; 1 << 16];
            loop {
                let (mut available_out, mut written) = (buffer.len(), 0);
                let result = BrotliDecompressStream(
                    &mut available_in,
                    &mut offset,
                    stream,
                    &mut available_out,
                    &mut written,
                    &mut buffer,
                    &mut total,
                    &mut state,
                );
                out.extend_from_slice(&buffer[..written]);
                match result {
                    BrotliResult::ResultSuccess => return Some(out),
                    BrotliResult::NeedsMoreOutput => {}
                    BrotliResult::NeedsMoreInput | BrotliResult::ResultFailure => return None,
                }
            }
        }

        /// What a decoder hands on of `stream` read in pieces of `piece`
        /// bytes, and whether it ended without a refusal.
        fn in_pieces(
            encoding: Encoding,
            stream: &[u8],
            bounds: Bounds,
            piece: usize,
        ) -> (Vec<u8>, Result<(), Error>) {
            let (out, ended) = pieces(encoding, stream, bounds, piece);
            (
                out,
                ended.map_err(|error| Error::of(&error).cloned().expect("a refusal")),
            )
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Verifies: REQ-SEC-12, REQ-SEC-14. Technique: property. Oracle: relation.
            #[test]
            fn a_stream_decodes_to_all_it_holds_within_its_bound_and_is_refused_at_the_byte_past_it(
                encoding in encodings(),
                bytes in contents(),
                slack in 0_u64..3,
                under in any::<bool>(),
                piece in prop_oneof![Just(1_usize), 2_usize..70_000],
            ) {
                let stream = compressed(encoding, &bytes, true);
                let length = bytes.len() as u64;
                let limit = if under { length.saturating_sub(slack + 1) } else { length + slack };
                let bounds = Bounds { expanded_bytes: limit, memory_bytes: PRESET_MEMORY };
                let whole = decoded(encoding, &stream, bounds);
                let (handed, ended) = in_pieces(encoding, &stream, bounds, piece);
                if length <= limit {
                    prop_assert_eq!(whole.ok(), Some(bytes.clone()));
                    prop_assert!(ended.is_ok() && handed == bytes);
                } else {
                    let refused = matches!(whole, Err(Error::Expanded { limit: said, .. }) if said == limit);
                    prop_assert!(refused, "the whole stream is refused at its bound");
                    let refused = matches!(ended, Err(Error::Expanded { limit: said, .. }) if said == limit);
                    prop_assert!(refused, "the stream in pieces is refused at its bound");
                    // Never more than the bound, and what was handed on is
                    // the stream's own beginning.
                    prop_assert!(handed.len() as u64 <= limit && bytes.starts_with(&handed));
                }
            }

            /// Verifies: REQ-SEC-12, REQ-SEC-14. Technique: property, differential. Oracle: reference.
            #[test]
            fn any_bytes_decode_within_their_bound_to_what_the_library_makes_of_them_or_are_refused(
                encoding in encodings(),
                bytes in contents(),
                damage in proptest::collection::vec((any::<proptest::sample::Index>(), any::<u8>()), 0..4),
                cut in any::<proptest::sample::Index>(),
                cutting in any::<bool>(),
                limit in prop_oneof![0_u64..64, 64_u64..300_000, Just(u64::MAX)],
            ) {
                let mut stream = compressed(encoding, &bytes, true);
                for (at, byte) in damage {
                    if !stream.is_empty() {
                        let at = at.index(stream.len());
                        stream[at] = byte;
                    }
                }
                if cutting && !stream.is_empty() {
                    stream.truncate(cut.index(stream.len()));
                }
                let bounds = Bounds { expanded_bytes: limit, memory_bytes: PRESET_MEMORY };
                let reference = referenced(encoding, &stream);
                match decoded(encoding, &stream, bounds) {
                    // All of the stream, as its library makes it -- never a
                    // part.
                    Ok(out) => {
                        prop_assert!(out.len() as u64 <= limit);
                        prop_assert_eq!(Some(out), reference);
                    }
                    Err(Error::Expanded { limit: said, .. }) => {
                        prop_assert_eq!(said, limit);
                        // Its library makes more than the bound of it, or
                        // refuses it after the bound.
                        prop_assert!(reference.is_none_or(|out| out.len() as u64 > limit));
                    }
                    // Its library, read past its end, finds no more: only a
                    // stream that ends by itself is followed by bytes, and
                    // its library stops before them.
                    Err(Error::Trailing { .. }) => prop_assert!(
                        matches!(
                            encoding,
                            Encoding::Zlib | Encoding::Deflate | Encoding::Lzma | Encoding::Brotli
                        )
                            && reference.is_some()
                    ),
                    // Only a format that names its memory asks for more than
                    // it may have, and its library, held to the same, refuses
                    // it too: the reference of Zstandard reads block by block
                    // within the same window.
                    Err(Error::Memory { .. }) => prop_assert!(
                        matches!(encoding, Encoding::Xz | Encoding::Lzma | Encoding::Zstd)
                            && reference.is_none(),
                        "only a format that names its memory"
                    ),
                    // Only a Zstandard frame of a format before its standard,
                    // which the reference does not read either.
                    Err(Error::Predating { .. }) => {
                        prop_assert!(encoding == Encoding::Zstd && reference.is_none());
                    }
                    Err(Error::Damaged { .. }) => {
                        prop_assert!(reference.is_none_or(|out| out.len() as u64 > limit));
                    }
                    Err(refused) => prop_assert!(false, "{refused:?}"),
                }
            }

            /// Verifies: REQ-SEC-257, REQ-SEC-12, REQ-SEC-14. Technique: property. Oracle: relation.
            #[test]
            fn a_stream_cut_or_damaged_anywhere_has_one_answer_read_whole_or_in_pieces_of_any_size(
                encoding in encodings(),
                bytes in contents(),
                damage in proptest::collection::vec((any::<proptest::sample::Index>(), any::<u8>()), 0..4),
                cut in any::<proptest::sample::Index>(),
                limit in prop_oneof![0_u64..64, 64_u64..300_000, Just(u64::MAX)],
                piece in prop_oneof![Just(1_usize), 2_usize..70_000],
            ) {
                let mut stream = encoded(encoding, &bytes);
                for (at, byte) in damage {
                    let at = at.index(stream.len().max(1));
                    if let Some(changed) = stream.get_mut(at) {
                        *changed = byte;
                    }
                }
                // Any prefix of it, the whole one among them.
                let stream = &stream[..cut.index(stream.len() + 1)];
                let bounds = Bounds { expanded_bytes: limit, memory_bytes: PRESET_MEMORY };
                let whole = decoded(encoding, stream, bounds);
                let (handed, ended) = in_pieces(encoding, stream, bounds, piece);
                prop_assert!(handed.len() as u64 <= limit);
                // One answer: the same bytes, or the same refusal -- no
                // reading takes as whole what another refuses.
                match (whole, ended) {
                    (Ok(out), Ok(())) => prop_assert_eq!(out, handed),
                    // A stream that ends by itself before its input does is
                    // refused read whole; in pieces, as a stream within
                    // another, it ends where it ends.
                    (Err(Error::Trailing { .. }), Ok(())) => prop_assert!(matches!(
                        encoding,
                        Encoding::Zlib | Encoding::Deflate | Encoding::Lzma | Encoding::Brotli
                    )),
                    (Err(said), Err(refused)) => prop_assert_eq!(
                        std::mem::discriminant(&said),
                        std::mem::discriminant(&refused),
                        "{:?} whole, {:?} in pieces", said, refused
                    ),
                    (whole, ended) => prop_assert!(false, "{whole:?} whole, {ended:?} in pieces"),
                }
            }
        }
    }
}
