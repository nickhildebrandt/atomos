// SPDX-License-Identifier: Apache-2.0

//! The bound held over any stream: what a stream decodes to within its
//! bound is all of it, as the format's own library decodes it, and a stream
//! that decodes to more is refused at the byte past the bound -- whatever
//! its bytes, its bound and the pieces it is read in. One property set for
//! every reader of a compressed stream (roadmap M4.80), in place of a bomb
//! test of each. Every format is one of them, bzip2 too: the crate's tests
//! turn its feature on themselves, as a dev-dependency of the crate.

use std::io::{Read, Write};

use atomos_archive_decoder::{Bounds, Coder, Decoder, Encoding, Error, PRESET_MEMORY, Raw, decode};
use proptest::prelude::{any, prop_assert, prop_assert_eq, prop_oneof, proptest};
use proptest::sample::select;
use proptest::strategy::{Just, Strategy};

/// Every encoding of the crate as the tests build it.
fn encodings() -> impl Strategy<Value = Encoding> {
    select(vec![
        Encoding::Plain,
        Encoding::Gzip,
        Encoding::Zlib,
        Encoding::Deflate,
        Encoding::Xz,
        Encoding::Lzma,
        Encoding::Zstd,
        Encoding::Bzip2,
        Encoding::RawLzma,
        Encoding::RawLzma2,
    ])
}

/// The raw chain of no filters over the coder `encoding` names, with the
/// dictionary of liblzma's preset 1, 1 MiB, and no size: an LZMA stream
/// ends at the marker liblzma's raw encoder writes.
fn raw(encoding: Encoding) -> Raw {
    let coder = if encoding == Encoding::RawLzma {
        // Literal context bits 3, literal position bits 0, position bits 2:
        // (2 * 5 + 0) * 9 + 3; then the dictionary.
        let mut properties = [93, 0, 0, 0, 0];
        properties[1..].copy_from_slice(&(1_u32 << 20).to_le_bytes());
        Coder::Lzma(properties)
    } else {
        // 2 << (18 / 2 + 11).
        Coder::Lzma2(18)
    };
    Raw::new(Vec::new(), coder, None).expect("no filters")
}

/// Bytes a compressor shrinks a little or a lot: runs of a byte, and bytes
/// as they come.
fn contents() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..2048),
        (any::<u8>(), 0_usize..200_000).prop_map(|(byte, length)| vec![byte; length]),
    ]
}

/// `bytes` compressed as `encoding` says, by the libraries' own encoders.
fn encoded(encoding: Encoding, bytes: &[u8]) -> Vec<u8> {
    fn written<W: Write>(
        mut encoder: W,
        bytes: &[u8],
        finish: impl FnOnce(W) -> std::io::Result<Vec<u8>>,
    ) -> Vec<u8> {
        encoder.write_all(bytes).expect("written");
        finish(encoder).expect("finished")
    }
    let fast = flate2::Compression::fast();
    match encoding {
        Encoding::Plain => bytes.to_vec(),
        Encoding::Gzip => written(
            flate2::write::GzEncoder::new(Vec::new(), fast),
            bytes,
            flate2::write::GzEncoder::finish,
        ),
        Encoding::Zlib => written(
            flate2::write::ZlibEncoder::new(Vec::new(), fast),
            bytes,
            flate2::write::ZlibEncoder::finish,
        ),
        Encoding::Deflate => written(
            flate2::write::DeflateEncoder::new(Vec::new(), fast),
            bytes,
            flate2::write::DeflateEncoder::finish,
        ),
        Encoding::Xz => written(
            liblzma::write::XzEncoder::new(Vec::new(), 1),
            bytes,
            liblzma::write::XzEncoder::finish,
        ),
        Encoding::Lzma => {
            let options = liblzma::stream::LzmaOptions::new_preset(1).expect("options");
            let stream = liblzma::stream::Stream::new_lzma_encoder(&options).expect("an encoder");
            written(
                liblzma::write::XzEncoder::new_stream(Vec::new(), stream),
                bytes,
                liblzma::write::XzEncoder::finish,
            )
        }
        Encoding::Zstd => zstd::bulk::compress(bytes, 1).expect("compressed"),
        Encoding::Bzip2 => written(
            bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast()),
            bytes,
            bzip2::write::BzEncoder::finish,
        ),
        Encoding::RawLzma | Encoding::RawLzma2 => {
            let options = liblzma::stream::LzmaOptions::new_preset(1).expect("options");
            let mut chain = liblzma::stream::Filters::new();
            if encoding == Encoding::RawLzma {
                chain.lzma1(&options);
            } else {
                chain.lzma2(&options);
            }
            let stream = liblzma::stream::Stream::new_raw_encoder(&chain).expect("an encoder");
            written(
                liblzma::write::XzEncoder::new_stream(Vec::new(), stream),
                bytes,
                liblzma::write::XzEncoder::finish,
            )
        }
    }
}

/// A decoder of `input` in the format `encoding` names: the formats are
/// types, and the properties go through each.
fn decoder<'a>(encoding: Encoding, input: impl Read + 'a, bounds: Bounds) -> Decoder<'a> {
    use atomos_archive_decoder::{Deflate, Gzip, Lzma, Plain, Xz, Zlib, Zstd};
    match encoding {
        Encoding::Plain => Decoder::new(Plain, input, bounds),
        Encoding::Gzip => Decoder::new(Gzip, input, bounds),
        Encoding::Zlib => Decoder::new(Zlib, input, bounds),
        Encoding::Deflate => Decoder::new(Deflate, input, bounds),
        Encoding::Xz => Decoder::new(Xz, input, bounds),
        Encoding::Lzma => Decoder::new(Lzma, input, bounds),
        Encoding::Zstd => Decoder::new(Zstd, input, bounds),
        Encoding::Bzip2 => Decoder::new(atomos_archive_decoder::Bzip2, input, bounds),
        Encoding::RawLzma | Encoding::RawLzma2 => Decoder::new(raw(encoding), input, bounds),
    }
}

/// What `input` in the format `encoding` names decodes to, read whole.
fn decoded(encoding: Encoding, input: &[u8], bounds: Bounds) -> Result<Vec<u8>, Error> {
    use atomos_archive_decoder::{Deflate, Gzip, Lzma, Plain, Xz, Zlib, Zstd};
    match encoding {
        Encoding::Plain => decode(Plain, input, bounds),
        Encoding::Gzip => decode(Gzip, input, bounds),
        Encoding::Zlib => decode(Zlib, input, bounds),
        Encoding::Deflate => decode(Deflate, input, bounds),
        Encoding::Xz => decode(Xz, input, bounds),
        Encoding::Lzma => decode(Lzma, input, bounds),
        Encoding::Zstd => decode(Zstd, input, bounds),
        Encoding::Bzip2 => decode(atomos_archive_decoder::Bzip2, input, bounds),
        Encoding::RawLzma | Encoding::RawLzma2 => decode(raw(encoding), input, bounds),
    }
}

/// What the format's own library, set up as the decoder sets it up and held
/// to the same memory, makes of `stream` read to its end with no bound of
/// what it decodes to; nothing where it refuses it: the reference.
fn referenced(encoding: Encoding, stream: &[u8]) -> Option<Vec<u8>> {
    let mut reader: Box<dyn Read + '_> = match encoding {
        Encoding::Plain => Box::new(stream),
        Encoding::Gzip => Box::new(flate2::read::MultiGzDecoder::new(stream)),
        Encoding::Zlib => Box::new(flate2::read::ZlibDecoder::new(stream)),
        Encoding::Deflate => Box::new(flate2::read::DeflateDecoder::new(stream)),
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
        Encoding::Zstd => {
            let mut decoder = zstd::stream::read::Decoder::new(stream).ok()?;
            // libzstd's own largest window unless told otherwise, 2^27: the
            // preset memory's.
            decoder.window_log_max(27).ok()?;
            Box::new(decoder)
        }
        Encoding::Bzip2 => Box::new(bzip2::read::MultiBzDecoder::new(stream)),
        Encoding::RawLzma | Encoding::RawLzma2 => {
            let mut chain = liblzma::stream::Filters::new();
            if encoding == Encoding::RawLzma {
                chain.lzma1_properties(&[93, 0, 0, 0x10, 0]).ok()?;
            } else {
                chain.lzma2_properties(&[18]).ok()?;
            }
            Box::new(liblzma::read::XzDecoder::new_stream(
                stream,
                liblzma::stream::Stream::new_raw_decoder(&chain).ok()?,
            ))
        }
    };
    let mut out = Vec::new();
    reader.read_to_end(&mut out).ok()?;
    Some(out)
}

/// What a decoder hands on of `stream` read in pieces of `piece` bytes,
/// and whether it ended without a refusal.
fn in_pieces(
    encoding: Encoding,
    stream: &[u8],
    bounds: Bounds,
    piece: usize,
) -> (Vec<u8>, Result<(), Error>) {
    let mut decoder = decoder(encoding, stream, bounds);
    let mut out = Vec::new();
    let mut buffer = vec![0_u8; piece];
    loop {
        match decoder.read(&mut buffer) {
            Ok(0) => return (out, Ok(())),
            Ok(read) => out.extend_from_slice(&buffer[..read]),
            Err(error) => return (out, Err(Error::of(&error).cloned().expect("a refusal"))),
        }
    }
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
        let stream = encoded(encoding, &bytes);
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
            // Never more than the bound, and what was handed on is the
            // stream's own beginning.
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
        let mut stream = encoded(encoding, &bytes);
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
            // All of the stream, as its library makes it -- never a part.
            // libzstd decodes a frame that names its size and fits the room
            // it is read into at once, taking no window: read in other rooms,
            // the reference may meet the frame's window first, and refuse it.
            Ok(out) => {
                prop_assert!(out.len() as u64 <= limit);
                if encoding != Encoding::Zstd || reference.is_some() {
                    prop_assert_eq!(Some(out), reference);
                }
            }
            Err(Error::Expanded { limit: said, .. }) => {
                prop_assert_eq!(said, limit);
                // Its library makes more than the bound of it, or refuses
                // it after the bound.
                prop_assert!(reference.is_none_or(|out| out.len() as u64 > limit));
            }
            // Its library, read past its end, finds no more: only a stream
            // that ends by itself is followed by bytes, and its library
            // stops before them.
            Err(Error::Trailing { .. }) => prop_assert!(
                matches!(
                    encoding,
                    Encoding::Zlib
                        | Encoding::Deflate
                        | Encoding::Lzma
                        | Encoding::RawLzma
                        | Encoding::RawLzma2
                ) && reference.is_some()
            ),
            // Only a format that names its memory asks for more than it may
            // have, and liblzma, held to the same, refuses it too; libzstd
            // refuses it where the room it is read in is smaller than the
            // frame, which the reference's need not be.
            Err(Error::Memory { .. }) => {
                let named = match encoding {
                    Encoding::Xz | Encoding::Lzma => reference.is_none(),
                    Encoding::Zstd => true,
                    _ => false,
                };
                prop_assert!(named, "only a format that names its memory");
            }
            Err(Error::Damaged { .. }) => {
                prop_assert!(reference.is_none_or(|out| out.len() as u64 > limit));
            }
            Err(refused) => prop_assert!(false, "{refused:?}"),
        }
    }
}
