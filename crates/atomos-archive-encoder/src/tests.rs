// SPDX-License-Identifier: Apache-2.0

//! The encoders held to the libraries' own output, byte for byte, and to
//! the one decoder, which reads each stream back: each family's tests in a
//! build with its feature, and the tests across every family with all of
//! them. A test build of the crate holds deflate whatever its features:
//! atomos-testkit, whose configuration every property test runs by, writes
//! gzip.

/// The tests of a build that writes a family of formats or more.
#[cfg(any(
    feature = "brotli",
    feature = "bzip2",
    feature = "deflate",
    feature = "xz",
    feature = "zstd"
))]
mod built {
    use std::io::Write;

    use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};

    use crate::{Encoder, Encoding};

    /// What `encoding` makes of `bytes`, flushed halfway.
    #[cfg(feature = "xz")]
    fn encoded(encoding: Encoding, bytes: &[u8]) -> Vec<u8> {
        let mut encoder = Encoder::new(encoding, Vec::new()).expect("an encoder");
        let (first, second) = bytes.split_at(bytes.len() / 2);
        encoder.write_all(first).expect("written");
        encoder.flush().expect("flushed");
        encoder.write_all(second).expect("written");
        encoder.finish().expect("finished")
    }

    /// What `encoding` makes of `bytes` written whole: one write, as the
    /// libraries' own encoders are handed them in the comparisons.
    fn whole(encoding: Encoding, bytes: &[u8]) -> Vec<u8> {
        let mut encoder = Encoder::new(encoding, Vec::new()).expect("an encoder");
        encoder.write_all(bytes).expect("written");
        encoder.finish().expect("finished")
    }

    /// What the one decoder makes of `stream` in the format `format`.
    fn decoded(format: atomos_archive_decoder::Encoding, stream: &[u8]) -> Vec<u8> {
        decode(
            format,
            stream,
            Bounds {
                expanded_bytes: u64::MAX,
                memory_bytes: PRESET_MEMORY,
            },
        )
        .expect("decoded")
    }

    /// Bytes a compressor shrinks, of `length` bytes.
    fn text(length: usize) -> Vec<u8> {
        b"the quick brown fox jumps over the lazy dog "
            .iter()
            .copied()
            .cycle()
            .take(length)
            .collect()
    }

    /// `bytes` through a library's own `encoder`, ended by `finish`.
    #[cfg(feature = "xz")]
    fn written<W: Write>(
        mut encoder: W,
        bytes: &[u8],
        finish: impl FnOnce(W) -> Result<Vec<u8>, std::io::Error>,
    ) -> Vec<u8> {
        encoder.write_all(bytes).expect("written");
        finish(encoder).expect("finished")
    }

    /// What zlib makes of `bytes` in `framing` at `level` in one call,
    /// handed them whole and finished, with room for the whole stream: as
    /// its own `compress2()` makes it.
    #[cfg(feature = "deflate")]
    #[expect(
        clippy::disallowed_methods,
        reason = "zlib's own deflater, the reference the encoder is held to byte for byte in its \
                  tests: the owner table grants this file"
    )]
    fn zlib_compressed(framing: atomos_zlib::Framing, level: u32, bytes: &[u8]) -> Vec<u8> {
        let mut deflate = atomos_zlib::Deflate::new(framing, level).expect("a deflater");
        let mut stream = vec![0_u8; crate::longest(bytes.len())];
        let step = deflate.deflate(bytes, &mut stream, true);
        assert_eq!((step.read, step.ended), (bytes.len(), Ok(true)));
        stream.truncate(step.written);
        stream
    }

    /// Verifies: REQ-SEC-12. Technique: equivalence, round-trip. Oracle: reference.
    ///
    /// Each framing is zlib's own stream at its level, as zlib makes it in
    /// one call; gzip's is RFC 1952's member around zlib's raw stream -- a
    /// header of no name and no time, of the level's XFL and the system
    /// "unknown", and the CRC-32 and the length after -- which the one
    /// decoder, and zlib's check of the trailer in it, read back.
    #[cfg(feature = "deflate")]
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "zlib's own crc32(), the trailer the encoder is held to byte for byte in its \
                  tests: the owner table grants this file"
    )]
    fn each_deflate_framing_is_zlib_s_own_stream_at_its_level_byte_for_byte() {
        use atomos_archive_decoder::Encoding as Format;
        use atomos_archive_methods::{Deflate, Gzip, Zlib};
        use atomos_zlib::Framing;
        let bytes = text(70_000);
        for level in 0..=9 {
            let raw = zlib_compressed(Framing::Raw, level, &bytes);
            assert_eq!(
                whole(Encoding::Deflate(Deflate(level)), &bytes),
                raw,
                "deflate at {level}"
            );
            assert_eq!(
                whole(Encoding::Zlib(Zlib(level)), &bytes),
                zlib_compressed(Framing::Zlib, level, &bytes),
                "zlib at {level}"
            );
            let xfl = match level {
                9 => 2,
                0 | 1 => 4,
                _ => 0,
            };
            let mut member = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, xfl, 255];
            member.extend(raw);
            member.extend(atomos_zlib::crc32(0, &bytes).to_le_bytes());
            member.extend(u32::try_from(bytes.len()).expect("short").to_le_bytes());
            let gzip = whole(Encoding::Gzip(Gzip(level)), &bytes);
            assert_eq!(gzip, member, "gzip at {level}");
            assert_eq!(decoded(Format::Gzip, &gzip), bytes, "gzip at {level}");
        }
    }

    /// Verifies: REQ-SEC-12. Technique: equivalence, round-trip. Oracle: reference.
    ///
    /// A bzip2 stream is libbzip2's own at its level, as libbzip2 makes it
    /// in one call handed the bytes whole and finished.
    #[cfg(feature = "bzip2")]
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "libbzip2's own compressor, the reference the encoder is held to byte for byte in \
                  its tests: the owner table grants this file"
    )]
    fn a_bzip2_stream_is_libbz2_s_own_at_its_level_byte_for_byte() {
        use atomos_archive_methods::Bzip2;
        let bytes = text(100_000);
        for level in 1..=9 {
            let ours = whole(Encoding::Bzip2(Bzip2(level)), &bytes);
            let mut compress = atomos_bzip2::Compress::new(level).expect("a compressor");
            let mut stream = vec![0_u8; crate::longest(bytes.len())];
            let step = compress.compress(&bytes, &mut stream, true);
            assert_eq!((step.read, step.ended), (bytes.len(), Ok(true)));
            stream.truncate(step.written);
            assert_eq!(ours, stream, "bzip2 at {level}");
            assert_eq!(
                decoded(atomos_archive_decoder::Encoding::Bzip2, &ours),
                bytes,
                "bzip2 at {level}"
            );
        }
    }

    /// Verifies: REQ-SEC-12. Technique: boundary. Oracle: specification.
    ///
    /// A stream of atomos's own bindings says its method alone, takes no
    /// byte of a write of none, flushes by its end alone, and ends as the
    /// stream of what was written into it.
    #[cfg(all(feature = "bzip2", feature = "deflate"))]
    #[test]
    fn a_stream_of_the_bindings_takes_nothing_of_no_bytes_and_flushes_by_its_end() {
        use atomos_archive_methods::{Bzip2, Gzip};

        use crate::library::Begin;
        let mut gzip = Gzip(6).begin(Vec::new()).expect("a gzip stream");
        assert!(format!("{gzip:?}").starts_with("Compressing"));
        assert_eq!(gzip.write(&[]).ok(), Some(0));
        assert!(gzip.flush().is_ok());
        assert_eq!(gzip.write(b"hello").ok(), Some(5));
        let stream = Gzip::end(gzip).expect("the gzip stream ended");
        assert_eq!(
            decoded(atomos_archive_decoder::Encoding::Gzip, &stream),
            b"hello"
        );
        let mut bzip2 = Bzip2(1).begin(Vec::new()).expect("a bzip2 stream");
        assert!(format!("{bzip2:?}").starts_with("Compressing"));
        assert_eq!(bzip2.write(&[]).ok(), Some(0));
        assert!(bzip2.flush().is_ok());
        assert_eq!(bzip2.write(b"hello").ok(), Some(5));
        let stream = Bzip2::end(bzip2).expect("the bzip2 stream ended");
        assert_eq!(
            decoded(atomos_archive_decoder::Encoding::Bzip2, &stream),
            b"hello"
        );
    }

    /// Verifies: REQ-SEC-12. Technique: equivalence. Oracle: reference.
    #[cfg(feature = "xz")]
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "liblzma's own encoders, the reference the encoder is held to byte for byte in \
                  its tests: the owner table grants this file"
    )]
    fn an_xz_stream_with_its_own_check_and_dictionary_is_liblzma_s_byte_for_byte() {
        use atomos_archive_methods::{Check, Lzma, Xz};
        let bytes = text(300_000);
        // A kernel module's: preset 6, a dictionary of 1 MiB, CRC32.
        let settings = Xz {
            preset: 6,
            check: Check::Crc32,
            dictionary_bytes: Some(1 << 20),
        };
        let mut options = liblzma::stream::LzmaOptions::new_preset(6).expect("options");
        options.dict_size(1 << 20);
        let mut filters = liblzma::stream::Filters::new();
        filters.lzma2(&options);
        let stream =
            liblzma::stream::Stream::new_stream_encoder(&filters, liblzma::stream::Check::Crc32)
                .expect("an encoder");
        let reference = written(
            liblzma::write::XzEncoder::new_stream(Vec::new(), stream),
            &bytes,
            liblzma::write::XzEncoder::finish,
        );
        let ours = whole(Encoding::Xz(settings), &bytes);
        assert_eq!(ours, reference);
        // The stream's flags name its check (the .xz file format, 2.1.1.2).
        assert_eq!(ours[7], 0x01);
        for (check, id) in [
            (Check::None, 0x00),
            (Check::Crc64, 0x04),
            (Check::Sha256, 0x0a),
        ] {
            let stream = encoded(
                Encoding::Xz(Xz {
                    check,
                    ..Xz::preset(1)
                }),
                &bytes,
            );
            assert_eq!(stream[7], id, "{check:?}");
            assert_eq!(
                decoded(atomos_archive_decoder::Encoding::Xz, &stream),
                bytes
            );
        }
        // A preset alone is `xz -<preset>`'s stream.
        assert_eq!(
            whole(Encoding::Xz(Xz::preset(6)), &bytes),
            written(
                liblzma::write::XzEncoder::new(Vec::new(), 6),
                &bytes,
                liblzma::write::XzEncoder::finish
            )
        );
        let lzma = encoded(Encoding::Lzma(Lzma(6)), &bytes);
        assert_eq!(
            decoded(atomos_archive_decoder::Encoding::Lzma, &lzma),
            bytes
        );
    }

    /// Verifies: REQ-SEC-12. Technique: equivalence, round-trip. Oracle: reference.
    #[cfg(feature = "brotli")]
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "brotli's own encoder, the reference the encoder is held to byte for byte in its \
                  tests: the owner table grants this file"
    )]
    fn a_brotli_stream_is_brotli_s_own_at_its_quality_and_window_byte_for_byte() {
        use atomos_archive_methods::Brotli;

        use crate::library::{Heap, Output};

        /// What `brotli`'s compressor reads: the bytes, through its own
        /// trait of a reader.
        struct Input<'a>(&'a [u8]);

        impl brotli::CustomRead<std::io::Error> for Input<'_> {
            fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
                std::io::Read::read(&mut self.0, into)
            }
        }

        // The website's precompressed copies: quality 11, a window of 2^22.
        for length in [0, 1, 4095, 4096, 4097, 100_000, 300_000] {
            let bytes = text(length);
            let parameters = brotli::enc::BrotliEncoderParams {
                quality: 11,
                lgwin: 22,
                ..brotli::enc::BrotliEncoderParams::default()
            };
            // `BrotliCompress` itself, as the crate's `std` feature writes it:
            // buffers of 4 KiB each way, and no callback of its blocks.
            let mut reference = Vec::new();
            brotli::enc::BrotliCompressCustomIo(
                &mut Input(&bytes),
                &mut Output(&mut reference),
                &mut [0; 4096],
                &mut [0; 4096],
                &parameters,
                Heap,
                &mut |_, _, _, _| (),
                std::io::Error::from(std::io::ErrorKind::UnexpectedEof),
            )
            .expect("compressed");
            let encoding = Encoding::Brotli(Brotli {
                quality: 11,
                window: 22,
            });
            let ours = whole(encoding, &bytes);
            assert_eq!(ours, reference, "{length}");
            assert_eq!(
                decoded(atomos_archive_decoder::Encoding::Brotli, &ours),
                bytes,
                "{length}"
            );
        }
    }

    /// Verifies: REQ-SEC-12. Technique: equivalence, round-trip. Oracle: reference.
    #[cfg(feature = "zstd")]
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "libzstd's own frame, the reference the encoder is held to byte for byte in its \
                  tests: the owner table grants this file"
    )]
    fn a_zstandard_frame_is_libzstd_s_own_at_every_level_in_turn() {
        use atomos_archive_methods::Zstd;

        use crate::{zstd_frame, zstd_version};
        let bytes = text(200_000);
        for level in [15, 15, 3, 15, 0] {
            assert_eq!(
                zstd_frame(Zstd(level), &bytes).expect("a frame"),
                zstd::bulk::compress(&bytes, level).expect("compressed"),
                "{level}"
            );
        }
        let frame = zstd_frame(Zstd(19), &bytes[..1000]).expect("a frame");
        // Why `zstd_frame` stays beside `compressed`: its frame is one
        // segment whose header names the content's size, which a reader
        // sizes what it decodes into by.
        assert_eq!(content_size(&frame), Some(1000));
        assert_eq!(
            decoded(atomos_archive_decoder::Encoding::Zstd, &frame),
            &bytes[..1000]
        );
        assert_eq!(
            decoded(
                atomos_archive_decoder::Encoding::Zstd,
                &whole(Encoding::Zstd(Zstd(3)), &bytes)
            ),
            bytes
        );
        assert_eq!(zstd_version(), zstd::zstd_safe::version_string());
    }

    /// The content size a single-segment Zstandard frame's header names
    /// (RFC 8878 section 3.1.1.1): its descriptor's `Single_Segment_flag`,
    /// no window descriptor, the dictionary's identifier and then the size,
    /// two bytes of it counted from 256. None where the frame is not one
    /// segment.
    #[cfg(feature = "zstd")]
    fn content_size(frame: &[u8]) -> Option<u64> {
        let descriptor = *frame.get(4)?;
        if descriptor & 0x20 == 0 {
            return None;
        }
        let dictionary = match descriptor & 0x03 {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 4,
        };
        let (field, offset) = match descriptor >> 6 {
            0 => (1, 0),
            1 => (2, 256),
            2 => (4, 0),
            _ => (8, 0),
        };
        let at = 5 + dictionary;
        let size = frame
            .get(at..at + field)?
            .iter()
            .rev()
            .fold(0_u64, |size, &byte| (size << 8) | u64::from(byte));
        Some(size + offset)
    }

    /// The tests across every family: a build that writes them all.
    #[cfg(all(
        feature = "brotli",
        feature = "bzip2",
        feature = "deflate",
        feature = "xz",
        feature = "zstd"
    ))]
    mod every {
        use std::io::Write as _;

        use atomos_archive_methods::{Brotli, Bzip2, Deflate, Gzip, Lzma, Plain, Xz, Zlib, Zstd};
        use proptest::strategy::Strategy as _;

        use super::{decoded, encoded, text};
        use crate::{Encoder, Encoding, Method, compressed, longest};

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

        /// Verifies: a method named by its type writes the stream its choice
        /// at run time does, into a buffer sized once that it never
        /// outgrows. Technique: every method, at a level each, over text and
        /// over noise. Oracle: the [`Encoder`]'s stream, which the test
        /// below decodes; each library's own bound.
        #[test]
        fn a_method_named_by_its_type_writes_the_stream_its_choice_at_run_time_does() {
            let bytes = b"a body, as a request carries it, ".repeat(128);
            let (plain, streamed) = both(Plain, Encoding::Plain(Plain), &bytes);
            assert_eq!(
                (plain.as_slice(), streamed.as_slice()),
                (&bytes[..], &bytes[..])
            );
            let brotli = Brotli {
                quality: 5,
                window: 22,
            };
            let pairs = [
                both(Gzip(1), Encoding::Gzip(Gzip(1)), &bytes),
                both(Zlib(6), Encoding::Zlib(Zlib(6)), &bytes),
                both(Deflate(9), Encoding::Deflate(Deflate(9)), &bytes),
                both(Bzip2(9), Encoding::Bzip2(Bzip2(9)), &bytes),
                both(Xz::preset(6), Encoding::Xz(Xz::preset(6)), &bytes),
                both(Lzma(6), Encoding::Lzma(Lzma(6)), &bytes),
                both(Zstd(3), Encoding::Zstd(Zstd(3)), &bytes),
                both(brotli, Encoding::Brotli(brotli), &bytes),
            ];
            for (whole, streamed) in pairs {
                assert_eq!(whole, streamed);
                assert!(whole.len() < bytes.len() / 4, "{}", whole.len());
            }
            // Bytes no method makes smaller: each stream within its buffer
            // as it was sized, never grown. The workspace's one seeded
            // stream, SplitMix64, whose every byte is as good as random.
            let mut stream = atomos_syscall_process::random::Seeded::new(0);
            let noise: Vec<u8> = (0..1 << 20)
                .map(|_| stream.draw().to_le_bytes()[7])
                .collect();
            for (method, coded) in [
                ("gzip", compressed(Gzip(6), &noise)),
                ("zlib", compressed(Zlib(6), &noise)),
                ("deflate", compressed(Deflate(6), &noise)),
                ("bzip2", compressed(Bzip2(9), &noise)),
                ("xz", compressed(Xz::preset(6), &noise)),
                ("lzma", compressed(Lzma(6), &noise)),
                ("zstd", compressed(Zstd(3), &noise)),
                ("brotli", compressed(brotli, &noise)),
            ] {
                let coded = coded.expect("coded");
                assert!(coded.len() > noise.len(), "{method}: {}", coded.len());
                assert_eq!(coded.capacity(), longest(noise.len()), "{method}");
            }
            let refused = compressed(Gzip(10), &bytes).expect_err("no level 10");
            assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
            assert!(compressed(Lzma(99), &bytes).is_err());
        }

        /// Verifies: REQ-SEC-12. Technique: round-trip. Oracle: reference.
        #[test]
        fn each_encoding_is_its_method_s_stream_and_decodes_to_what_was_written() {
            use atomos_archive_decoder::Encoding as Format;
            let bytes = text(40_000);
            let cases = [
                (Encoding::Plain(Plain), Format::Plain, &b""[..], "plain"),
                (
                    Encoding::Gzip(Gzip(6)),
                    Format::Gzip,
                    &[0x1f, 0x8b][..],
                    "gzip",
                ),
                (Encoding::Zlib(Zlib(6)), Format::Zlib, &[0x78][..], "zlib"),
                (
                    Encoding::Deflate(Deflate(6)),
                    Format::Deflate,
                    &b""[..],
                    "deflate",
                ),
                (
                    Encoding::Bzip2(Bzip2(9)),
                    Format::Bzip2,
                    &b"BZh9"[..],
                    "bzip2",
                ),
                (
                    Encoding::Xz(Xz::preset(6)),
                    Format::Xz,
                    &b"\xfd7zXZ\0"[..],
                    "xz",
                ),
                (Encoding::Lzma(Lzma(6)), Format::Lzma, &[0x5d][..], "xz"),
                (
                    Encoding::Zstd(Zstd(9)),
                    Format::Zstd,
                    &[0x28, 0xb5, 0x2f, 0xfd][..],
                    "zstd",
                ),
                (
                    Encoding::Brotli(Brotli {
                        quality: 5,
                        window: 20,
                    }),
                    Format::Brotli,
                    &b""[..],
                    "brotli",
                ),
            ];
            for (encoding, format, head, method) in cases {
                let encoder = Encoder::new(encoding, Vec::new()).expect("an encoder");
                assert_eq!(format!("{encoder:?}"), format!("Encoder({method:?})"));
                let stream = encoded(encoding, &bytes);
                assert!(stream.starts_with(head), "{encoding:?}");
                assert_eq!(decoded(format, &stream), bytes, "{encoding:?}");
            }
        }

        /// Verifies: REQ-SEC-12. Technique: boundary. Oracle: specification.
        #[test]
        fn an_encoder_of_a_level_its_method_has_not_is_refused_not_aborted() {
            for (encoding, kind) in [
                (
                    Encoding::Gzip(Gzip(10)),
                    Some(std::io::ErrorKind::InvalidInput),
                ),
                (
                    Encoding::Zlib(Zlib(10)),
                    Some(std::io::ErrorKind::InvalidInput),
                ),
                (
                    Encoding::Deflate(Deflate(10)),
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
                (
                    Encoding::Brotli(Brotli {
                        quality: 12,
                        window: 22,
                    }),
                    Some(std::io::ErrorKind::InvalidInput),
                ),
                (
                    Encoding::Brotli(Brotli {
                        quality: 11,
                        window: 9,
                    }),
                    Some(std::io::ErrorKind::InvalidInput),
                ),
                (
                    Encoding::Brotli(Brotli {
                        quality: 11,
                        window: 25,
                    }),
                    Some(std::io::ErrorKind::InvalidInput),
                ),
                (Encoding::Xz(Xz::preset(10)), None),
                (
                    Encoding::Xz(Xz {
                        dictionary_bytes: Some(1 << 20),
                        ..Xz::preset(10)
                    }),
                    None,
                ),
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
                Encoding::Xz(Xz::preset(0)),
                Encoding::Xz(Xz::preset(9)),
                Encoding::Brotli(Brotli {
                    quality: 0,
                    window: 10,
                }),
                Encoding::Brotli(Brotli {
                    quality: 11,
                    window: 24,
                }),
            ] {
                assert!(Encoder::new(encoding, Vec::new()).is_ok(), "{encoding:?}");
            }
        }

        proptest::proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Verifies: REQ-SEC-12. Technique: property, round-trip. Oracle: reference.
            #[test]
            fn any_bytes_written_in_any_encoding_in_any_pieces_decode_to_themselves(
                bytes in proptest::prop_oneof![
                    proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096),
                    (proptest::prelude::any::<u8>(), 0_usize..100_000)
                        .prop_map(|(byte, length)| vec![byte; length]),
                ],
                which in 0_usize..9,
                level in 1_u32..10,
                piece in 1_usize..9000,
            ) {
                use atomos_archive_decoder::Encoding as Format;
                let (encoding, format) = [
                    (Encoding::Plain(Plain), Format::Plain),
                    (Encoding::Gzip(Gzip(level)), Format::Gzip),
                    (Encoding::Zlib(Zlib(level)), Format::Zlib),
                    (Encoding::Deflate(Deflate(level)), Format::Deflate),
                    (Encoding::Bzip2(Bzip2(level)), Format::Bzip2),
                    (Encoding::Xz(Xz::preset(level % 4)), Format::Xz),
                    (Encoding::Lzma(Lzma(level % 4)), Format::Lzma),
                    (Encoding::Zstd(Zstd(i32::try_from(level).unwrap_or(1))), Format::Zstd),
                    (Encoding::Brotli(Brotli { quality: level, window: 16 }), Format::Brotli),
                ][which];
                let mut encoder = Encoder::new(encoding, Vec::new()).expect("an encoder");
                for part in bytes.chunks(piece) {
                    encoder.write_all(part).expect("written");
                }
                let stream = encoder.finish().expect("finished");
                proptest::prop_assert_eq!(decoded(format, &stream), bytes);
            }
        }
    }
}
