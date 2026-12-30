// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `arithmetic_decoder.rs` at upstream commit abc33a272
// by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the positions as `usize` and the code base's names are
// atomos's own.

//! The MQ arithmetic decoder of T.88 Annex E.
//!
//! The registers follow Annex E.3's software conventions, widened: the
//! code register C is 64 bits, its top 16 bits compared with the interval
//! A, so that a refill reads up to four bytes at once, and the decoder
//! keeps how far A may shrink before it must renormalise (the "slack"),
//! so that a decision of the more probable symbol is one subtraction.
//! Each context is one word: its probability estimate Qe, and the states
//! that follow a more and a less probable symbol, the MPS sense in the
//! low bit of each state (Table E.1).

use crate::error::Error;

/// The markers of the data's end (0xFF followed by a byte above 0x8F)
/// the decoder reads before it calls its data exhausted. An encoder may
/// leave out trailing 0xFF 0x7F pairs (Annex E.3.4), so a whole stream
/// can read the end many times.
const MAX_MARKERS: u32 = 65_536;

/// Table E.1: Qe, the next state after an MPS and after an LPS, and
/// whether an LPS switches the MPS sense (1).
#[rustfmt::skip]
const RAW_QE_TABLE: [(u32, u32, u32, u32); 47] = [
    (0x5601, 1, 1, 1),
    (0x3401, 2, 6, 0),
    (0x1801, 3, 9, 0),
    (0x0AC1, 4, 12, 0),
    (0x0521, 5, 29, 0),
    (0x0221, 38, 33, 0),
    (0x5601, 7, 6, 1),
    (0x5401, 8, 14, 0),
    (0x4801, 9, 14, 0),
    (0x3801, 10, 14, 0),
    (0x3001, 11, 17, 0),
    (0x2401, 12, 18, 0),
    (0x1C01, 13, 20, 0),
    (0x1601, 29, 21, 0),
    (0x5601, 15, 14, 1),
    (0x5401, 16, 14, 0),
    (0x5101, 17, 15, 0),
    (0x4801, 18, 16, 0),
    (0x3801, 19, 17, 0),
    (0x3401, 20, 18, 0),
    (0x3001, 21, 19, 0),
    (0x2801, 22, 19, 0),
    (0x2401, 23, 20, 0),
    (0x2201, 24, 21, 0),
    (0x1C01, 25, 22, 0),
    (0x1801, 26, 23, 0),
    (0x1601, 27, 24, 0),
    (0x1401, 28, 25, 0),
    (0x1201, 29, 26, 0),
    (0x1101, 30, 27, 0),
    (0x0AC1, 31, 28, 0),
    (0x09C1, 32, 29, 0),
    (0x08A1, 33, 30, 0),
    (0x0521, 34, 31, 0),
    (0x0441, 35, 32, 0),
    (0x02A1, 36, 33, 0),
    (0x0221, 37, 34, 0),
    (0x0141, 38, 35, 0),
    (0x0111, 39, 36, 0),
    (0x0085, 40, 37, 0),
    (0x0049, 41, 38, 0),
    (0x0025, 42, 39, 0),
    (0x0015, 43, 40, 0),
    (0x0009, 44, 41, 0),
    (0x0005, 45, 42, 0),
    (0x0001, 45, 43, 0),
    (0x5601, 46, 46, 0),
];

/// Each state of Table E.1 and MPS sense, packed as
/// `qe | (next_mps << 16) | (next_lps << 24)`, where bit 0 of each next
/// state is its MPS sense. The 256 entries cover every byte a state is
/// read from, so that no lookup can miss.
static QE_TABLE: [u32; 256] = {
    let mut table = [0x5601_u32; 256];
    let mut index = 0_u32;

    while index < 47 {
        let (qe, next_mps, next_lps, switch) = RAW_QE_TABLE[index as usize];
        let mut mps = 0_u32;

        while mps < 2 {
            let state = (index << 1) | mps;
            let after_mps = (next_mps << 1) | mps;
            let after_lps = (next_lps << 1) | (mps ^ switch);
            table[state as usize] = qe | (after_mps << 16) | (after_lps << 24);
            mps += 1;
        }

        index += 1;
    }

    table
};

/// The registers of the decoder: C, A (as the slack above the limit) and
/// CT.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Registers {
    /// C, its 16 bits compared with A at the top.
    code: u64,
    /// A less the limit: how far A may shrink before it renormalises.
    slack: i32,
    /// The least A, or C's top 16 bits and one, may fall to.
    limit: u32,
    /// CT: the bits of C below the top 16 not yet shifted in.
    count: u32,
}

/// The data the decoder reads, with its place and the markers met.
#[derive(Debug, Clone)]
pub(crate) struct Stream<'a> {
    data: &'a [u8],
    position: usize,
    markers_seen: u32,
    previous_is_ff: bool,
    /// Whether the data was cut short of its segment's stated length.
    cut: bool,
    /// Whether the decoder has read past the data's end.
    past_end: bool,
}

/// The MQ decoder over one segment's data.
#[derive(Debug, Clone)]
pub(crate) struct ArithmeticDecoder<'a> {
    registers: Registers,
    stream: Stream<'a>,
}

impl<'a> ArithmeticDecoder<'a> {
    /// A decoder at the start of `data`, initialised as INITDEC (Figure
    /// E.20) does.
    pub(crate) fn new(data: &'a [u8]) -> Self {
        let mut decoder = Self {
            registers: Registers {
                code: 0,
                slack: 0,
                limit: 0x8000,
                count: 0,
            },
            stream: Stream {
                data,
                position: 0,
                markers_seen: 0,
                previous_is_ff: false,
                cut: false,
                past_end: false,
            },
        };

        decoder.initialise();

        decoder
    }

    /// The registers, apart from the stream, so that a loop keeps them in
    /// machine registers; [`Self::merge`] puts them back.
    pub(crate) fn split(&mut self) -> (Registers, &mut Stream<'a>) {
        (self.registers, &mut self.stream)
    }

    /// Puts back the registers [`Self::split`] took.
    pub(crate) fn merge(&mut self, registers: Registers) {
        self.registers = registers;
    }

    /// Refuses to go on once the decoder has read the data's end more often
    /// than a stream may ([`Stream::ensure_data`]).
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] once the decoder is exhausted.
    pub(crate) fn ensure_data(&self) -> Result<(), Error> {
        self.stream.ensure_data()
    }

    /// Whether the data was cut and the decoder has read past its end
    /// ([`Stream::past_cut`]).
    pub(crate) fn past_cut(&self) -> bool {
        self.stream.past_cut()
    }

    /// DECODE (Figure E.15): the next decision in `context`.
    pub(crate) fn read_bit(&mut self, context: &mut Context) -> u32 {
        self.registers.read_bit(&mut self.stream, context)
    }

    /// A decoder of `data` that has read the data's end as often as a
    /// stream may: the state a decode loop meets after many rows of a
    /// truncated stream, at once.
    #[cfg(test)]
    pub(crate) fn exhausted(data: &'a [u8]) -> Self {
        let mut decoder = Self::new(data);
        decoder.stream.markers_seen = MAX_MARKERS + 1;
        decoder
    }

    /// The decoder of data cut short of its segment's stated length: once
    /// it reads past the data's end, what it decodes is no longer the
    /// segment's, and [`Self::ensure_data`] refuses to go on.
    pub(crate) fn cut_short(mut self, cut: bool) -> Self {
        self.stream.cut = cut;
        self
    }

    fn initialise(&mut self) {
        let first = self.stream.byte_or_fill();
        let code = u64::from(first ^ 0xFF) << 48;
        self.stream.previous_is_ff = first == 0xFF;
        self.stream.position = usize::from(!self.stream.data.is_empty());

        let (code, count) = self.stream.read_byte_at_zero(code);
        let (code, count) = self.stream.refill(code << 7, count - 7);
        self.registers.code = code;
        self.registers.count = count;
        self.registers.update_limit_and_slack(0x8000);
    }
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "A, Qe and C's top 16 bits are 16-bit values, and the slack lies between -0x10000 and 0x10000"
)]
impl Registers {
    /// Decodes `count` more probable symbols at once if none of them
    /// would renormalise, and says whether it did; otherwise decodes
    /// nothing.
    pub(crate) fn decode_mps_run(&mut self, context: Context, count: u32) -> bool {
        let total_qe = i64::from(context.qe()) * i64::from(count);

        if i64::from(self.slack) >= total_qe {
            self.slack -= total_qe as i32;
            true
        } else {
            false
        }
    }

    /// Two decisions: the first in `contexts[first]`, the second in
    /// `contexts[second[d]]`, where `d` is the first; the pair as `d << 1
    /// | e`. Both contexts are indices into `contexts`, below its length.
    pub(crate) fn read_bit_pair(
        &mut self,
        stream: &mut Stream<'_>,
        contexts: &mut [Context],
        first: usize,
        second: [usize; 2],
    ) -> u32 {
        let state = contexts[first];
        let after_zero = contexts[second[0]];
        let after_one = contexts[second[1]];
        let decision = state.mps();

        // Checking against the smaller Qe first lets both candidate
        // contexts load at once.
        if self.slack >= (state.qe() + after_zero.qe().min(after_one.qe())) as i32 {
            let next = std::hint::select_unpredictable(decision == 0, after_zero, after_one);
            let slack = self.slack - (state.qe() + next.qe()) as i32;

            if slack >= 0 {
                self.slack = slack;
                return (decision << 1) | next.mps();
            }
        }

        self.read_bit_pair_slow(stream, contexts, first, second)
    }

    #[cold]
    fn read_bit_pair_slow(
        &mut self,
        stream: &mut Stream<'_>,
        contexts: &mut [Context],
        first: usize,
        second: [usize; 2],
    ) -> u32 {
        let interval = self.interval();
        let (interval, decision) = self.decode(stream, interval, &mut contexts[first]);
        let (interval, next) =
            self.decode(stream, interval, &mut contexts[second[decision as usize]]);
        self.update_limit_and_slack(interval);
        (decision << 1) | next
    }

    /// DECODE (Figure E.15): the next decision in `context`.
    pub(crate) fn read_bit(&mut self, stream: &mut Stream<'_>, context: &mut Context) -> u32 {
        let slack = self.slack - context.qe() as i32;

        if slack >= 0 {
            self.slack = slack;
            return context.mps();
        }

        let (interval, decision) = self.decode(stream, self.interval(), context);
        self.update_limit_and_slack(interval);
        decision
    }

    /// A.
    fn interval(&self) -> u32 {
        (self.slack + self.limit as i32) as u32
    }

    /// One decision with A as `interval`: `MPS_EXCHANGE`, `LPS_EXCHANGE` and
    /// `RENORMD` (Figures E.16 to E.18) in one. Leaves the slack and the
    /// limit stale, so that two decisions in a row update them once.
    fn decode(
        &mut self,
        stream: &mut Stream<'_>,
        interval: u32,
        context: &mut Context,
    ) -> (u32, u32) {
        let entry = context.0;
        let qe = entry & 0xFFFF;
        let rest = interval - qe;
        let lps_region = (self.code >> 48) as u32 >= rest;

        if lps_region {
            self.code -= u64::from(rest) << 48;
        }

        let interval = if lps_region { qe } else { rest };
        let is_lps = (rest < qe) ^ lps_region;
        let decision = context.mps() ^ u32::from(is_lps);
        let shift = interval.leading_zeros() - 16;

        let next_state = if is_lps { entry >> 24 } else { entry >> 16 } as u8;
        let next_entry = QE_TABLE[usize::from(next_state)];
        // A select rather than an early return, which mispredicts in
        // `read_bit_pair_slow`.
        context.0 = if shift != 0 { next_entry } else { entry };

        if shift <= self.count {
            self.code <<= shift;
            self.count -= shift;

            if self.count < 16 {
                (self.code, self.count) = stream.refill(self.code, self.count);
            }

            (interval << shift, decision)
        } else {
            let renormalised;
            (self.code, self.count, renormalised) =
                stream.renormalise_slow(self.code, self.count, interval);
            (renormalised, decision)
        }
    }

    fn update_limit_and_slack(&mut self, interval: u32) {
        let limit = (((self.code >> 48) as u32) + 1).max(0x8000);
        self.limit = limit;
        self.slack = interval as i32 - limit as i32;
    }
}

impl Stream<'_> {
    /// Refuses to go on once the decoder has read the data's end more often
    /// than a stream may: a region that keeps decoding past its data's end
    /// ends here instead of decoding 1-bits for its whole size.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] once the stream is exhausted, or has read past
    /// the end of data cut short.
    pub(crate) fn ensure_data(&self) -> Result<(), Error> {
        if self.markers_seen > MAX_MARKERS || self.past_cut() {
            return Err(Error::Truncated);
        }
        Ok(())
    }

    /// Whether the data was cut and the decoder has read past its end:
    /// the bits it holds may then be fill instead of the segment's.
    pub(crate) fn past_cut(&self) -> bool {
        self.cut && self.past_end
    }

    /// The byte at the decoder's place, or 0xFF past the data's end (the
    /// fill Annex E.3.4 lets an encoder leave out), noted as read.
    fn byte_or_fill(&mut self) -> u8 {
        let byte = self.data.get(self.position).copied();
        self.past_end |= byte.is_none();
        byte.unwrap_or(0xFF)
    }

    /// RENORMD (Figure E.18) where it needs more bits than C holds.
    #[cold]
    fn renormalise_slow(
        &mut self,
        mut code: u64,
        mut count: u32,
        mut interval: u32,
    ) -> (u64, u32, u32) {
        while interval & 0x8000 == 0 {
            if count == 0 {
                (code, count) = self.read_byte_at_zero(code);
            }

            let shifts_needed = interval.leading_zeros() - 16;
            let batch = shifts_needed.min(count);
            interval <<= batch;
            code <<= batch;
            count -= batch;
        }

        // It was entered with fewer bits than a shift of at most 15 needs
        // and read at most a byte at a time, so fewer than 16 are left.
        (code, count) = self.refill(code, count);

        (code, count, interval)
    }

    /// BYTEIN (Figure E.19) with CT at 0: one byte, or a stuffed byte,
    /// or the end marker read as ones.
    fn read_byte_at_zero(&mut self, mut code: u64) -> (u64, u32) {
        if self.previous_is_ff {
            let next = self.byte_or_fill();

            if next > 0x8F {
                self.markers_seen = self.markers_seen.saturating_add(1);
                (code, 8)
            } else {
                self.position = self.position.saturating_add(1);
                self.previous_is_ff = false;
                // Negative for 0x80 to 0x8F, whose carry the wrapping
                // sum takes into C's top bits, as Figure E.19 adds them.
                let delta = 0xFE00_u64.wrapping_sub(u64::from(next) << 9);
                code = code.wrapping_add(delta << 32);
                (code, 7)
            }
        } else {
            let byte = self.byte_or_fill();
            self.position = self
                .position
                .saturating_add(usize::from(self.position < self.data.len()));
            self.previous_is_ff = byte == 0xFF;
            code |= u64::from(!byte) << 40;
            (code, 8)
        }
    }

    /// BYTEIN (Figure E.19) until C holds at least 16 bits below its top:
    /// four bytes at once where none of them is 0xFF.
    #[cold]
    fn refill(&mut self, mut code: u64, mut count: u32) -> (u64, u32) {
        if !self.previous_is_ff
            && let Some(chunk) = self
                .position
                .checked_add(4)
                .and_then(|end| self.data.get(self.position..end))
                .and_then(|chunk| chunk.first_chunk::<4>())
        {
            let inverted = !u32::from_be_bytes(*chunk);
            let has_ff = (inverted.wrapping_sub(0x0101_0101) & !inverted & 0x8080_8080) != 0;

            if !has_ff {
                code |= u64::from(inverted) << (16 - count);
                self.position += 4;
                return (code, count + 32);
            }
        }

        while count < 16 {
            if self.previous_is_ff {
                let next = self.byte_or_fill();

                if next > 0x8F {
                    count += 8;
                    self.markers_seen = self.markers_seen.saturating_add(1);
                } else if next >= 0x80 {
                    // Bytes 0x80 to 0x8F carry into bit 48, so
                    // `renormalise_slow` reads them.
                    break;
                } else {
                    self.position = self.position.saturating_add(1);
                    self.previous_is_ff = false;
                    let delta = 0xFE00_u64 - (u64::from(next) << 9);
                    code |= delta << (32 - count);
                    count += 7;
                }
            } else {
                let byte = self.byte_or_fill();
                self.position = self
                    .position
                    .saturating_add(usize::from(self.position < self.data.len()));
                self.previous_is_ff = byte == 0xFF;
                code |= u64::from(!byte) << (40 - count);
                count += 8;
            }
        }

        (code, count)
    }
}

/// A context's state: its Qe, its next states and its MPS sense, packed
/// as [`QE_TABLE`] holds them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Context(u32);

impl Default for Context {
    /// State 0 with MPS 0, as every context starts (Annex E.3.7).
    fn default() -> Self {
        Self(QE_TABLE[0])
    }
}

impl Context {
    /// Qe.
    pub(crate) fn qe(self) -> u32 {
        self.0 & 0xFFFF
    }

    /// The more probable symbol.
    pub(crate) fn mps(self) -> u32 {
        (self.0 >> 16) & 1
    }
}

#[cfg(test)]
mod tests {
    use super::{ArithmeticDecoder, Context, MAX_MARKERS};
    use crate::error::Error;

    /// Verifies: REQ-PDF-20. Technique: partition. Oracle: specification.
    /// (T.88 Annex H.2, the test sequence of the arithmetic coder: its 30
    /// encoded bytes decode, all in one context, to the 256 bits of its
    /// source data.)
    #[test]
    fn the_annex_h_test_sequence_decodes_to_its_source_bits() {
        let encoded = [
            0x84, 0xC7, 0x3B, 0xFC, 0xE1, 0xA1, 0x43, 0x04, 0x02, 0x20, 0x00, 0x00, 0x41, 0x0D,
            0xBB, 0x86, 0xF4, 0x31, 0x7F, 0xFF, 0x88, 0xFF, 0x37, 0x47, 0x1A, 0xDB, 0x6A, 0xDF,
            0xFF, 0xAC,
        ];
        let source = [
            0x00, 0x02, 0x00, 0x51, 0x00, 0x00, 0x00, 0xC0, 0x03, 0x52, 0x87, 0x2A, 0xAA, 0xAA,
            0xAA, 0xAA, 0x82, 0xC0, 0x20, 0x00, 0xFC, 0xD7, 0x9E, 0xF6, 0xBF, 0x7F, 0xED, 0x90,
            0x4F, 0x46, 0xA3, 0xBF,
        ];
        let mut decoder = ArithmeticDecoder::new(&encoded);
        let mut context = Context::default();
        for (index, byte) in source.iter().enumerate() {
            let mut bits = 0_u8;
            for _ in 0..8 {
                bits = (bits << 1) | u8::from(decoder.read_bit(&mut context) != 0);
            }
            assert_eq!(bits, *byte, "byte {index}");
        }
        assert_eq!(decoder.ensure_data(), Ok(()));
    }

    /// Verifies: REQ-PDF-25. Technique: boundary, state-transition. Oracle:
    /// specification.
    /// (Empty data reads as end markers: the decoder holds out while it has
    /// read the end at most 65,536 times, then calls its data exhausted
    /// and stays so.)
    #[test]
    fn a_decoder_reading_past_its_end_is_exhausted_after_its_marker_limit() {
        let mut decoder = ArithmeticDecoder::new(&[]);
        let mut decisions = 0_u32;
        while decoder.ensure_data().is_ok() {
            assert!(decisions < 16 * MAX_MARKERS, "never exhausted");
            decoder.read_bit(&mut Context::default());
            decisions += 1;
        }
        // A fresh context renormalises by one or two bits a decision, and
        // each marker gives eight.
        assert!(decisions > MAX_MARKERS, "exhausted after {decisions}");
        decoder.read_bit(&mut Context::default());
        assert_eq!(decoder.ensure_data(), Err(Error::Truncated));
    }
}
