// SPDX-License-Identifier: Apache-2.0

//! A PNG's ICC profile: its `iCCP` chunk (W3C PNG Specification, third
//! edition, 11.3.2.3) -- the profile's name, one to 79 bytes and a nought,
//! its compression method, nought for zlib, and the profile deflated --
//! found among the chunks before the first `IDAT`, where the chunk must
//! stand, and handed over as a stream that inflates as it is read, by the
//! one bounded decoder. The stream is not read here: its reader takes of it
//! what it bounds a profile to (`atomos_colour::Embedded`), and no more is
//! inflated. A PNG names one profile; a second `iCCP` is passed over, as
//! libpng passes it over, and the first is the picture's.

use atomos_archive_decoder::{Bounds, Decoder, PRESET_MEMORY};
use atomos_archive_methods::Zlib;

/// The longest name a profile may have (section 11.3.2.3, a keyword).
const LONGEST_NAME: usize = 79;

atomos_error::error! {
    /// Why a PNG's profile was not found whole.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// The framing broke before the first `IDAT`.
        #[error("the PNG's profile could not be found, as its framing breaks")]
        Framing(#[source] crate::Error),
        /// The `iCCP` at `at` has no name of one to 79 bytes ended by a nought.
        #[error("the PNG's `iCCP` chunk at byte {at} names its profile by no keyword")]
        Name {
            /// Where the chunk begins.
            at: usize,
        },
        /// The `iCCP` at `at` names a compression method other than zlib's.
        #[error("the PNG's `iCCP` chunk at byte {at} names a compression method PNG has not")]
        Method {
            /// Where the chunk begins.
            at: usize,
        },
    }
}

/// The profile of `png`: the stream of its first `iCCP` before the first
/// `IDAT`, inflating as it is read to at most `most` bytes, past which it
/// fails; none where no `iCCP` comes before the first `IDAT`.
///
/// # Errors
///
/// [`Error::Framing`] where the framing breaks before it; [`Error::Name`]
/// and [`Error::Method`] for an `iCCP` of no name or another method.
pub fn profile(png: &[u8], most: u64) -> Result<Option<Decoder<'_>>, Error> {
    // The walk yields `IEND` or a break before it ends, so the chunk found
    // is the first `iCCP`, the image data, the end, or the break.
    let found = crate::read(png)
        .map_err(Error::Framing)?
        .find(|chunk| {
            chunk.as_ref().map_or(true, |read| {
                matches!(&read.kind, b"iCCP" | b"IDAT" | b"IEND")
            })
        })
        .ok_or(Error::Framing(crate::Error::Cut { at: png.len() }))?
        .map_err(Error::Framing)?;
    if &found.kind != b"iCCP" {
        return Ok(None);
    }
    let at = found.at;
    let name = found
        .data
        .iter()
        .take(LONGEST_NAME + 1)
        .position(|&byte| byte == 0)
        .filter(|&length| length > 0)
        .ok_or(Error::Name { at })?;
    let (method, stream) = found.data[name + 1..]
        .split_first()
        .ok_or(Error::Method { at })?;
    if *method != 0 {
        return Err(Error::Method { at });
    }
    let bounds = Bounds {
        expanded_bytes: most,
        memory_bytes: PRESET_MEMORY,
    };
    Ok(Some(Decoder::new(Zlib::default(), stream, bounds)))
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use atomos_archive_decoder::Error as Refused;
    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Zlib;

    use super::{Error, profile};
    use crate::{SIGNATURE, framed};

    /// `bytes` deflated by zlib.
    fn zlib(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = Encoder::new(Encoding::Zlib(Zlib(9)), Vec::new()).expect("an encoder");
        encoder.write_all(bytes).expect("written");
        encoder.finish().expect("finished")
    }

    /// An `iCCP` chunk's data: `name`, a nought, `method` and `stream`.
    fn iccp(name: &[u8], method: u8, stream: &[u8]) -> Vec<u8> {
        [name, &[0, method], stream].concat()
    }

    /// A PNG of a header, `before` the image data, the image data, `after`
    /// it and the end.
    fn png(before: &[(&[u8; 4], Vec<u8>)], after: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
        let mut png = SIGNATURE.to_vec();
        png.extend(framed(*b"IHDR", &[0; 13]).expect("a header"));
        for (kind, data) in before {
            png.extend(framed(**kind, data).expect("a chunk"));
        }
        png.extend(framed(*b"IDAT", &[1, 2, 3]).expect("image data"));
        for (kind, data) in after {
            png.extend(framed(**kind, data).expect("a chunk"));
        }
        png.extend(framed(*b"IEND", &[]).expect("the end"));
        png
    }

    /// What the profile of `png` reads to within `most` bytes.
    fn read(png: &[u8], most: u64) -> Result<Vec<u8>, std::io::Error> {
        let mut stream = profile(png, most).expect("found").expect("a profile");
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).map(|_| bytes)
    }

    /// Verifies: REQ-COLOUR-13. Technique: partition. Oracle: specification
    /// (W3C PNG third edition, 11.3.2.3): the first `iCCP` before the image
    /// data is the profile, inflated as it is read; none after the image
    /// data or without one; a second one passed over; chunks that end
    /// first are cut, as the framing's walk says.
    #[test]
    fn the_first_iccp_before_the_image_data_is_the_profile() {
        let first = png(
            &[
                (b"iCCP", iccp(b"first", 0, &zlib(b"the first profile"))),
                (b"iCCP", iccp(b"second", 0, &zlib(b"the second"))),
            ],
            &[],
        );
        assert_eq!(read(&first, 100).expect("inflated"), b"the first profile");
        let after = png(&[], &[(b"iCCP", iccp(b"late", 0, &zlib(b"late")))]);
        assert!(profile(&after, 100).expect("found").is_none());
        let none = png(&[(b"tEXt", b"a\0b".to_vec())], &[]);
        assert!(profile(&none, 100).expect("found").is_none());
        let mut ended = SIGNATURE.to_vec();
        ended.extend(framed(*b"IEND", &[]).expect("the end"));
        assert!(profile(&ended, 100).expect("found").is_none());
        // Chunks that end before any image data or end: their framing's
        // refusal, where the walk finds them cut.
        let mut cut = SIGNATURE.to_vec();
        cut.extend(framed(*b"IHDR", &[0; 13]).expect("a header"));
        assert_eq!(
            profile(&cut, 100).map(|_| ()),
            Err(Error::Framing(crate::Error::Cut { at: cut.len() }))
        );
    }

    /// Verifies: REQ-COLOUR-13. Technique: boundary. Oracle: specification
    /// (the one bounded decoder's bound): a profile of exactly `most` bytes
    /// reads whole, one of a byte more fails at the byte past them, as
    /// expanded past its bound.
    #[test]
    fn a_profile_inflates_to_its_bound_and_fails_at_the_byte_past_it() {
        let profile = vec![7; 1000];
        let picture = png(&[(b"iCCP", iccp(b"p", 0, &zlib(&profile)))], &[]);
        assert_eq!(read(&picture, 1000).expect("whole"), profile);
        let past = read(&picture, 999).expect_err("past its bound");
        assert!(
            matches!(
                Refused::of(&past),
                Some(Refused::Expanded { limit: 999, .. })
            ),
            "{past:?}"
        );
        let damaged = png(&[(b"iCCP", iccp(b"p", 0, b"no zlib"))], &[]);
        let failed = read(&damaged, 1000).expect_err("damaged");
        assert!(
            matches!(Refused::of(&failed), Some(Refused::Damaged { .. })),
            "{failed:?}"
        );
    }

    /// Verifies: REQ-COLOUR-13. Technique: partition. Oracle: specification
    /// (11.3.2.3, a keyword of 1 to 79 bytes; method nought): an `iCCP`
    /// without a name, with one of 80 bytes, without a method or with
    /// another is refused at its chunk's byte; a broken framing before the
    /// image data is the framing's refusal.
    #[test]
    fn an_iccp_of_no_name_or_another_method_is_refused_at_its_chunk() {
        let stream = zlib(b"profile");
        let longest = png(&[(b"iCCP", iccp(&[b'n'; 79], 0, &stream))], &[]);
        assert_eq!(read(&longest, 100).expect("inflated"), b"profile");
        for data in [
            iccp(b"", 0, &stream),
            [[b'n'; 80].as_slice(), &[0, 0], &stream].concat(),
            b"no nought at all".to_vec(),
        ] {
            let refused = profile(&png(&[(b"iCCP", data)], &[]), 100).map(|_| ());
            assert_eq!(refused, Err(Error::Name { at: 33 }));
        }
        for data in [iccp(b"p", 1, &stream), b"p\0".to_vec()] {
            let refused = profile(&png(&[(b"iCCP", data)], &[]), 100).map(|_| ());
            assert_eq!(refused, Err(Error::Method { at: 33 }));
            assert_eq!(
                refused.map_err(|error| error.to_string()),
                Err(
                    "the PNG's `iCCP` chunk at byte 33 names a compression method PNG has not"
                        .to_owned()
                )
            );
        }
        let mut broken = png(&[(b"iCCP", iccp(b"p", 0, &stream))], &[]);
        broken[42] ^= 1;
        assert_eq!(
            profile(&broken, 100).map(|_| ()),
            Err(Error::Framing(crate::Error::Sum {
                kind: *b"iCCP",
                at: 33
            }))
        );
        assert_eq!(
            profile(b"no png", 100).map(|_| ()),
            Err(Error::Framing(crate::Error::Signature))
        );
    }
}
