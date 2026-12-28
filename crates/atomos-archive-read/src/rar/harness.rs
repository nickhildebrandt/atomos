// SPDX-License-Identifier: Apache-2.0
//
// From rar-reader 0.1.0 by Josh Lambert, under the 2-clause BSD licence
// (its notice is in this crate's ATTRIBUTION.md). Adopted and changed for
// atomos as decision 0339 records.

//! The fuzz targets' ways into RAR's decoders, past the headers' CRCs a
//! whole archive puts before them: behind the feature `harness`, which no
//! build root of the main workspace turns on (`fuzzing-only`, C-CRYPTO-3;
//! CONTRIBUTING §7, as `atomos-wayland`'s harness). Each answers what it
//! decoded, so that a target can hold it to what it was asked.

use std::io::Cursor;

use super::Error;
use super::archive::Sink;
use super::entry::Segment;
use super::packed::Packed;
use super::rar4::filters::{self, Filters};
use super::rar4::header::decoded_name;
use super::rar4::huffman::HuffmanCode;
use super::rar5::DecodeTable;
use super::{rar4, rar5};
use crate::limits::Limits;
use crate::ppmd::{ByteIn, PPMD7_MAX_ORDER, Ppmd7, RangeDecoder};

/// RAR 4's decoder over `packed`, one entry of `size` bytes, its memory
/// bounded by `memory`: how many bytes it wrote, held to `size` as an
/// extraction holds them.
///
/// # Errors
///
/// [`Error`], as the decoder refuses the stream or [`Error::Size`] where
/// it ends short of `size`.
pub fn decode_rar4(packed: &[u8], size: u64, memory: u64) -> Result<u64, Error> {
    let limits = Limits {
        memory,
        ..Limits::default()
    };
    let mut sink = Sink::new(None, "", size);
    let mut input = packed;
    rar4::decode(&mut input, size, &limits, &mut sink)?;
    sink.finish(None)
}

/// RAR 5's decoder over `packed`, one entry of `size` bytes with the
/// dictionary `window`, and `more` entries of the same size after it in
/// its solid stream, each from the same bytes: how many bytes it wrote,
/// each entry held to `size` as an extraction holds it.
///
/// # Errors
///
/// [`Error`], as the decoder refuses the stream or [`Error::Size`] where
/// an entry ends short of `size`.
pub fn decode_rar5(packed: &[u8], size: u64, window: u64, more: u32) -> Result<u64, Error> {
    let limits = Limits {
        memory: 64 << 20,
        ..Limits::default()
    };
    let mut decoder = rar5::Decoder::new(window, &limits)?;
    let mut volumes = [Cursor::new(packed)];
    let segments = [Segment {
        volume: 0,
        offset: 0,
        length: packed.len() as u64,
    }];
    let mut written = 0;
    for entry in 0..=more {
        let mut sink = Sink::new(None, "", size);
        let mut input = Packed::new(&mut volumes, &segments);
        decoder.decode_file(&mut input, size, window, entry > 0, &mut sink)?;
        written += sink.finish(None)?;
    }
    Ok(written)
}

/// Bytes handed to the range decoder, zeros past their end, as a stream
/// that ends reads.
struct Bytes<'a> {
    /// The bytes.
    bytes: &'a [u8],
    /// How many were read, past the end too.
    read: usize,
}

impl ByteIn for Bytes<'_> {
    fn read_byte(&mut self) -> u8 {
        let byte = self.bytes.get(self.read).copied().unwrap_or(0);
        self.read = self.read.saturating_add(1);
        byte
    }
}

/// PPMd variant H of the order `order` -- held to 2 and the most there is
/// -- and `memory` bytes, over `coded` with RAR's range decoder: how many
/// of at most `count` symbols it decoded before its end or a refusal.
#[must_use]
pub fn decode_ppmd(coded: &[u8], order: u32, memory: u32, count: u32) -> u32 {
    let Some(mut model) = Ppmd7::new(memory) else {
        return 0;
    };
    model.init(u32::try_from(PPMD7_MAX_ORDER).map_or(2, |most| order.clamp(2, most)));
    let mut range = RangeDecoder::new();
    let mut input = Bytes {
        bytes: coded,
        read: 0,
    };
    if !range.init(&mut input) {
        return 0;
    }
    let mut decoded = 0;
    // Each turn decodes a symbol or ends, and past the bytes' end by eight
    // the decoder reads nothing but zeros: it ends at `count` at the most.
    while decoded < count && input.read <= coded.len() + 8 {
        if model.decode_symbol(&mut range, &mut input) < 0 {
            break;
        }
        decoded += 1;
    }
    decoded
}

/// RAR 4's standard filter `kind` -- 0 delta, 1 E8, 2 E8 and E9, 3 RGB, 4
/// audio, the rest taken modulo 5 -- run on `data` at the start of the
/// filters' memory, with its block's `length`, its two parameters (the
/// channels, or the RGB filter's stride and offset) and its position in
/// the stream: whether it ran.
#[must_use]
pub fn rar4_filter(
    kind: u8,
    data: &[u8],
    parameters: [u32; 2],
    length: u32,
    position: u64,
) -> bool {
    let mut memory = vec![0; filters::MEMORY];
    let held = data.len().min(memory.len());
    memory[..held].copy_from_slice(&data[..held]);
    let [first, second] = parameters;
    match kind % 5 {
        0 => filters::execute_delta_raw(&mut memory, length, first),
        1 => filters::execute_e8_raw(&mut memory, length, position, false),
        2 => filters::execute_e8_raw(&mut memory, length, position, true),
        3 => filters::execute_rgb_raw(&mut memory, first, second, length),
        _ => filters::execute_audio_raw(&mut memory, length, first),
    }
}

/// RAR 4's filter code `code` read as the decoder reads it after its
/// symbol 257, with its `flags` byte, at `position`: whether it was taken.
#[must_use]
pub fn rar4_filter_code(code: &[u8], flags: u8, position: u64) -> bool {
    Filters::new()
        .parse_filter(code, flags, position, 0x40_0000, 0x40_0000)
        .is_ok()
}

/// A RAR 4 prefix code built of `lengths`, then read from `bits` until
/// they end or hold no symbol of it: how many symbols were read.
#[must_use]
pub fn rar4_prefix_code(lengths: &[u8], bits: &[u8]) -> u32 {
    let Ok(mut code) = HuffmanCode::create(lengths, 15) else {
        return 0;
    };
    let mut source = bits;
    let mut reader = super::bits::BitReader::new(&mut source);
    let mut read = 0;
    while let Ok(Some(_)) = code.read_symbol(&mut reader) {
        read += 1;
    }
    read
}

/// A RAR 5 decoding table built of `lengths`, as many as it takes:
/// whether they form one.
#[must_use]
pub fn rar5_table(lengths: &[u8]) -> bool {
    DecodeTable::zeroed().create(lengths)
}

/// A RAR 4 name of the bytes `raw`, flagged Unicode where `unicode` is.
#[must_use]
pub fn rar4_name(raw: &[u8], unicode: bool) -> String {
    decoded_name(raw, unicode)
}

#[cfg(test)]
mod tests {
    use super::{decode_ppmd, decode_rar4, decode_rar5, rar4_filter, rar4_filter_code};
    use super::{rar4_name, rar4_prefix_code, rar5_table};

    #[test]
    fn each_way_in_answers_on_input_that_holds_nothing() {
        assert_eq!(decode_rar4(&[], 0, 1 << 20).ok(), Some(0));
        assert!(decode_rar4(&[], 10, 1 << 20).is_err());
        assert!(decode_rar5(&[], 10, 0x2_0000, 1).is_err());
        // Zeros past the end decode as symbols, up to the count asked.
        assert_eq!(decode_ppmd(&[], 6, 1 << 20, 10), 10);
        assert_eq!(decode_ppmd(&[], 6, 0, 10), 0);
        assert!(rar4_filter(0, &[1, 2, 3], [1, 0], 3, 0));
        assert!(!rar4_filter(0, &[1, 2, 3], [0, 0], 3, 0));
        assert!(!rar4_filter_code(&[], 0, 0));
        assert_eq!(rar4_prefix_code(&[1, 1], &[0b1010_0000]), 8);
        assert!(rar5_table(&[]));
        assert!(!rar5_table(&[1, 1, 1]));
        assert_eq!(rar4_name(b"a\\b", false), "a/b");
    }

    /// Each way in past its refusals: an empty RAR 5 entry decoded and
    /// handed on twice in its solid stream, a range coder whose first word
    /// is the one it refuses, a model that refuses a symbol its coder
    /// reads, a prefix code longer than its space, and every standard
    /// filter of RAR 4 -- the RGB filter refusing a stride past its block.
    #[test]
    fn each_way_in_answers_past_its_refusals() {
        assert_eq!(decode_rar5(&[], 0, 0x2_0000, 1).ok(), Some(0));
        assert_eq!(decode_ppmd(&[0xff; 4], 6, 1 << 20, 10), 0);
        // Bytes a search found that the model of order 2 and 2 KiB refuses
        // at its fourth symbol, long before their end.
        let refused = [
            188, 88, 18, 120, 188, 84, 246, 189, 222, 67, 83, 133, 79, 213, 173, 226, 35, 160, 218,
            165, 224, 188, 112, 84, 198, 29, 240, 234, 224, 179, 175, 81, 203, 67, 136, 160, 73, 3,
            67, 20, 133, 248, 196, 208, 36, 16, 243, 84, 16, 255, 111, 191, 3, 218, 242, 197, 213,
            116, 130, 110, 134, 124, 93, 148,
        ];
        assert_eq!(decode_ppmd(&refused, 2, 1 << 11, 4), 3);
        assert_eq!(rar4_prefix_code(&[1, 1, 1], &[0]), 0);
        let ran: Vec<bool> = (1..=4)
            .map(|kind| rar4_filter(kind, &[0xe8, 1, 2, 3, 4, 5, 6, 7], [3, 3], 8, 0))
            .collect();
        assert_eq!(ran, [true, true, false, true]);
    }
}
