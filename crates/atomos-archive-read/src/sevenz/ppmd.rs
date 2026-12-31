// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! PPMd variant H as 7z codes it: the crate's one model of variant H
//! ([`crate::ppmd`], decision 0339), which RAR 4 decodes with too, with
//! 7z's range decoder; its five bytes of properties the model's order and
//! its memory; its output the size its folder states.

use std::io::{self, BufReader, Read};

use super::folder::Damaged;
use crate::ppmd::{ByteIn, PPMD7_MAX_ORDER, Ppmd7, SevenZipRangeDecoder};

/// The coder's name, as its refusals say it.
const NAME: &str = "PPMd";

/// 7-Zip's `PPMD7_MIN_ORDER`: the shortest context a model of 7z keeps.
const LEAST_ORDER: usize = 2;

/// The coded stream, byte by byte, as the range decoder reads it: 0 past
/// its end, a read there kept, which refuses the stream -- 7-Zip's encoder
/// flushes all its decoder reads, so a stream read past its end is cut
/// short, and a model fed zeros past it would decode for ever (7-Zip's
/// `PpmdDecoder.cpp` refuses it by its `Extra`); the input's failure kept,
/// for the read that meets it.
struct Bytes<'a> {
    /// The input.
    reader: BufReader<Box<dyn Read + 'a>>,
    /// The input's failure, once it failed.
    failed: Option<io::Error>,
    /// Whether a byte past the input's end was read.
    past: bool,
}

impl Bytes<'_> {
    /// What the last reads met: the input's failure, or the stream read
    /// past its end, refused.
    fn met(&mut self) -> Result<(), io::Error> {
        if let Some(failed) = self.failed.take() {
            return Err(failed);
        }
        if self.past {
            return Err(Damaged::refused(NAME, unwritten(-1)));
        }
        Ok(())
    }
}

impl ByteIn for Bytes<'_> {
    fn read_byte(&mut self) -> u8 {
        if self.failed.is_some() {
            return 0;
        }
        let mut byte = [0_u8; 1];
        loop {
            match self.reader.read(&mut byte) {
                Ok(0) => {
                    self.past = true;
                    return 0;
                }
                Ok(_) => return byte[0],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    self.failed = Some(error);
                    return 0;
                }
            }
        }
    }
}

/// The decoder of a 7z PPMd stream.
pub(super) struct Ppmd<'a> {
    /// The coded stream.
    input: Bytes<'a>,
    /// The model.
    model: Ppmd7,
    /// The range decoder; begun at the first read.
    range: Option<SevenZipRangeDecoder>,
    /// What is still to be decoded.
    left: u64,
}

impl<'a> Ppmd<'a> {
    /// The order and the memory five bytes of properties state; nothing
    /// for properties of another length, or an order outside 7-Zip's
    /// bounds, 2 to 64.
    pub(super) fn properties(properties: &[u8]) -> Option<(u32, u32)> {
        let [order, a, b, c, d] = *properties else {
            return None;
        };
        (LEAST_ORDER..=PPMD7_MAX_ORDER)
            .contains(&usize::from(order))
            .then_some((u32::from(order), u32::from_le_bytes([a, b, c, d])))
    }

    /// The decoder of `input` by a model of `order` and `memory`, to `size`
    /// bytes; nothing for a memory outside the model's bounds.
    pub(super) fn new(
        input: Box<dyn Read + 'a>,
        order: u32,
        memory: u32,
        size: u64,
    ) -> Option<Self> {
        let mut model = Ppmd7::new(memory)?;
        model.init(order);
        Some(Self {
            input: Bytes {
                reader: BufReader::with_capacity(1 << 16, input),
                failed: None,
                past: false,
            },
            model,
            range: None,
            left: size,
        })
    }
}

impl Read for Ppmd<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let range = if let Some(range) = &mut self.range {
            range
        } else {
            let mut range = SevenZipRangeDecoder::new();
            let begun = range.init(&mut self.input);
            self.input.met()?;
            if !begun {
                return Err(Damaged::refused(NAME, "begins as no encoder begins it"));
            }
            self.range.insert(range)
        };
        let mut written = 0;
        for place in buffer.iter_mut() {
            if self.left == 0 {
                break;
            }
            let symbol = self.model.decode_symbol(range, &mut self.input);
            self.input.met()?;
            *place = u8::try_from(symbol).map_err(|_| Damaged::refused(NAME, unwritten(symbol)))?;
            self.left -= 1;
            written += 1;
        }
        Ok(written)
    }
}

/// Why the model's `symbol`, which is no byte, ends the stream: `-1` the
/// model's end before the size the folder states, any other a code no
/// encoder writes.
fn unwritten(symbol: i32) -> &'static str {
    if symbol == -1 {
        "ends before the size its folder states"
    } else {
        "holds a code no encoder writes"
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read};

    use super::{Ppmd, unwritten};

    /// 7-Zip 25.01's PPMd stream (`-m0=PPMd:mem=1m:o=6`, order 6, 1 MiB) of
    /// 316 bytes of text beginning [`TEXT`].
    const CODED: [u8; 69] = [
        0x00, 0x71, 0xf1, 0x7b, 0x7c, 0x1f, 0x13, 0xb6, 0x48, 0x55, 0xbb, 0xbc, 0x96, 0x38, 0xa3,
        0x07, 0x4d, 0xca, 0x48, 0x77, 0x22, 0x67, 0x94, 0x78, 0x93, 0x83, 0xa3, 0xda, 0xf2, 0x77,
        0xe8, 0x93, 0x97, 0xf6, 0xd3, 0xf6, 0xdf, 0xdb, 0xbb, 0xaf, 0xd8, 0xaf, 0x30, 0xff, 0x67,
        0xde, 0xf1, 0x4c, 0x96, 0xd6, 0x3b, 0xf5, 0x62, 0xdd, 0xbc, 0x3d, 0x56, 0xa7, 0x09, 0xb6,
        0x1c, 0x49, 0x1e, 0xbd, 0x17, 0x81, 0x22, 0x3c, 0x00,
    ];

    /// The bytes [`CODED`] begins with.
    const TEXT: &[u8] = b"reads archive seven folder the the zip\n";

    /// [`CODED`] handed on as far as `good` bytes, then failing as a disk
    /// fails -- once interrupted before its first byte.
    struct Failing {
        /// The bytes left to hand on.
        left: &'static [u8],
        /// Whether its interruption is still to come.
        interrupted: bool,
    }

    impl Read for Failing {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if std::mem::take(&mut self.interrupted) {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            if self.left.is_empty() {
                return Err(io::Error::other("the disk failed"));
            }
            let length = self.left.len().min(buffer.len());
            buffer[..length].copy_from_slice(&self.left[..length]);
            self.left = &self.left[length..];
            Ok(length)
        }
    }

    /// What decoding `size` bytes of `input` gives.
    fn decoded(input: impl Read + 'static, size: u64) -> io::Result<Vec<u8>> {
        let mut decoder = Ppmd::new(Box::new(input), 6, 1 << 20, size).expect("a model");
        let mut out = Vec::new();
        decoder.read_to_end(&mut out)?;
        Ok(out)
    }

    /// Verifies: REQ-SEC-14. Technique: partition (whole, interrupted,
    /// failing at its start and within). Oracle: reference (7-Zip 25.01's
    /// stream of a known text).
    #[test]
    fn a_stream_is_decoded_whole_or_its_input_s_failure_said() {
        let whole = decoded(&CODED[..], 316).expect("decoded");
        assert_eq!((whole.len(), &whole[..TEXT.len()]), (316, TEXT));
        let interrupted = Failing {
            left: &CODED,
            interrupted: true,
        };
        assert_eq!(decoded(interrupted, 316).expect("decoded"), whole);
        for good in [0, 20] {
            let failing = Failing {
                left: &CODED[..good],
                interrupted: false,
            };
            let error = decoded(failing, 316).expect_err("failed");
            assert_eq!(error.to_string(), "the disk failed");
        }
    }

    /// Verifies: REQ-SEC-12 (a breaker: a stream of zeros whose model
    /// never escapes, asked for a size its bytes do not hold, would decode
    /// for ever). Technique: boundary (five bytes, the range decoder's
    /// start alone; 7-Zip's stream cut to its half).
    /// Oracle: reference (7-Zip's `PpmdDecoder.cpp` refuses a stream read
    /// past its end).
    #[test]
    fn a_stream_read_past_its_end_is_refused_rather_than_decoded_for_ever() {
        let mut decoder =
            Ppmd::new(Box::new(&[0_u8; 5][..]), 6, 1 << 20, 1 << 20).expect("a model");
        let mut handed = Vec::new();
        let refused = decoder
            .read_to_end(&mut handed)
            .map_or_else(|error| atomos_error::said(&error), |_| String::new());
        assert!(
            refused.contains("ends before the size its folder states"),
            "{refused:?} after {} bytes",
            handed.len()
        );
        assert!(handed.len() < 1 << 20);
        let cut = decoded(&CODED[..CODED.len() / 2], 316).map_or_else(
            |error| atomos_error::said(&error),
            |whole| format!("{} bytes", whole.len()),
        );
        assert!(
            cut.contains("ends before the size its folder states"),
            "{cut}"
        );
    }

    /// Verifies: REQ-SEC-12. Technique: partition (the model's end, any
    /// other code). Oracle: specification (`Ppmd7_DecodeSymbol`'s -1 and
    /// -2).
    #[test]
    fn a_symbol_that_is_no_byte_is_said_as_the_end_or_a_code_no_encoder_writes() {
        assert_eq!(unwritten(-1), "ends before the size its folder states");
        assert_eq!(unwritten(-2), "holds a code no encoder writes");
    }

    /// Verifies: REQ-SEC-12. Technique: boundary (each bound of the order
    /// and the length). Oracle: specification (7-Zip's `PpmdDecoder.cpp`).
    #[test]
    fn properties_state_an_order_of_two_to_sixty_four_and_the_memory() {
        assert_eq!(Ppmd::properties(&[6, 0, 0, 0, 1]), Some((6, 1 << 24)));
        assert_eq!(Ppmd::properties(&[2, 0, 8, 0, 0]), Some((2, 2048)));
        assert_eq!(Ppmd::properties(&[64, 0, 8, 0, 0]), Some((64, 2048)));
        assert_eq!(Ppmd::properties(&[1, 0, 8, 0, 0]), None);
        assert_eq!(Ppmd::properties(&[65, 0, 8, 0, 0]), None);
        assert_eq!(Ppmd::properties(&[6, 0, 8, 0]), None);
        assert!(
            Ppmd::new(Box::new(&[][..]), 6, 1024, 1).is_none(),
            "below 2 KiB"
        );
    }

    /// Verifies: REQ-SEC-12. Technique: partition. Oracle: specification
    /// (`Ppmd7z_RangeDec_Init`).
    #[test]
    fn a_stream_that_begins_as_no_encoder_begins_it_is_refused() {
        let refused = |coded: &'static [u8]| {
            let mut decoder = Ppmd::new(Box::new(coded), 6, 1 << 20, 4).expect("a model");
            decoder
                .read(&mut [0_u8; 4])
                .expect_err("refused")
                .to_string()
        };
        assert!(refused(&[1, 0, 0, 0, 0]).contains("begins as no encoder"));
        assert!(refused(&[0, 0xff, 0xff, 0xff, 0xff]).contains("begins as no encoder"));
    }
}
