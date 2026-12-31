// SPDX-License-Identifier: Apache-2.0
//
// Ported from the LZMA SDK 9.20's C/Bcj2.c, "Bcj2.c -- Converter for x86
// code (BCJ2), 2008-10-04 : Igor Pavlov : Public domain", into atomos's own
// code (Q-596): the same decoding, as a stream rather than over whole
// buffers.

//! atomos's own.
//!
//! BCJ2, the branch converter of x86 code that 7-Zip writes in four
//! streams: the code with the targets of its calls and jumps taken out
//! (the main stream), the targets of `CALL` (`E8`) and of `JMP` (`E9`) and
//! the conditional jumps (`0F 80` to `0F 8F`), each four bytes big-endian
//! and absolute, and a range-coded stream of one bit per such opcode, which
//! says whether its target was taken out.
//!
//! The decoder copies the main stream to its output until an opcode, then
//! decodes the opcode's bit -- with a probability of its own for each byte
//! before a `CALL`, one for `JMP` and one for the conditional jumps -- and,
//! where the bit is set, reads the target from the call or the jump stream
//! and hands it on relative to the byte after it, little-endian, as the
//! code had it. Its output is the size its folder states: a stream that
//! runs out before it is refused, and nothing past it is read.

use std::io::{self, BufReader, Read};

use super::folder::Damaged;

/// The coder's name, as its refusals say it.
const NAME: &str = "BCJ2";

/// `kNumTopBits`: the range coder reads a byte once its range falls below
/// 2^24.
const TOP: u32 = 1 << 24;

/// `kNumBitModelTotalBits`: a probability is a share of 2^11.
const MODEL_BITS: u32 = 11;

/// `kNumMoveBits`: a probability moves by a 32nd of its distance to the
/// end it was right about.
const MOVE_BITS: u32 = 5;

/// The probabilities' count: one per byte before a `CALL`, one for `JMP`,
/// one for the conditional jumps.
const PROBABILITIES: usize = 256 + 2;

/// The four streams' places in a BCJ2 coder's inputs, as 7-Zip binds them.
const MAIN: usize = 0;
/// The targets of `CALL`.
const CALL: usize = 1;
/// The targets of the jumps.
const JUMP: usize = 2;
/// The range-coded bits.
const RANGE: usize = 3;

/// The decoder of BCJ2's four streams.
pub(super) struct Bcj2<'a> {
    /// The main, call, jump and range-coded streams, in this order.
    streams: [BufReader<Box<dyn Read + 'a>>; 4],
    /// `Range`: the width of the range coder's interval; 0 before the
    /// range-coded stream's first five bytes are read.
    range: u32,
    /// `Code`: the range-coded stream's bits at the interval.
    code: u32,
    /// The probabilities, each the share of 2^11 that the bit is 0.
    probabilities: [u16; PROBABILITIES],
    /// `prevByte`: the byte handed on last, which chooses a `CALL`'s
    /// probability and makes `0F` the start of a conditional jump.
    previous: u8,
    /// How many bytes have been handed on, as 32 bits wrapping: a target
    /// is relative to it.
    position: u32,
    /// A converted target's bytes still to be handed on, from the first.
    pending: [u8; 4],
    /// How many of them are left.
    pending_left: usize,
    /// What is still to be handed on.
    left: u64,
}

impl<'a> Bcj2<'a> {
    /// The decoder of `streams` -- the main, call, jump and range-coded
    /// ones -- to `size` bytes.
    pub(super) fn new(streams: [Box<dyn Read + 'a>; 4], size: u64) -> Self {
        Self {
            streams: streams.map(|stream| BufReader::with_capacity(1 << 16, stream)),
            range: 0,
            code: 0,
            probabilities: [1 << (MODEL_BITS - 1); PROBABILITIES],
            previous: 0,
            position: 0,
            pending: [0; 4],
            pending_left: 0,
            left: size,
        }
    }

    /// The next byte of the stream `which`, which must have one.
    fn byte(&mut self, which: usize, why: &'static str) -> Result<u8, io::Error> {
        let mut byte = [0_u8; 1];
        loop {
            match self.streams[which].read(&mut byte) {
                Ok(0) => return Err(Damaged::refused(NAME, why)),
                Ok(_) => return Ok(byte[0]),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }

    /// `RC_INIT2`: the range coder begins with the range-coded stream's
    /// first five bytes.
    fn begin(&mut self) -> Result<(), io::Error> {
        self.range = u32::MAX;
        for _ in 0..5 {
            let byte = self.byte(RANGE, "ends before its range coder begins")?;
            self.code = self.code << 8 | u32::from(byte);
        }
        Ok(())
    }

    /// One bit by the probability `which`, as `IF_BIT_0`, `UPDATE_0` and
    /// `UPDATE_1` decode it, and the range normalised after.
    fn bit(&mut self, which: usize) -> Result<bool, io::Error> {
        let probability = u32::from(self.probabilities[which]);
        let bound = (self.range >> MODEL_BITS) * probability;
        let bit = if self.code < bound {
            self.range = bound;
            self.probabilities[which] +=
                ((1 << MODEL_BITS) - self.probabilities[which]) >> MOVE_BITS;
            false
        } else {
            self.range -= bound;
            self.code -= bound;
            self.probabilities[which] -= self.probabilities[which] >> MOVE_BITS;
            true
        };
        if self.range < TOP {
            self.range <<= 8;
            let byte = self.byte(RANGE, "ends before its last bit")?;
            self.code = self.code << 8 | u32::from(byte);
        }
        Ok(bit)
    }

    /// The next byte handed on.
    fn next(&mut self) -> Result<u8, io::Error> {
        if self.pending_left != 0 {
            let byte = self.pending[4 - self.pending_left];
            self.pending_left -= 1;
            if self.pending_left == 0 {
                self.previous = byte;
            }
            return Ok(byte);
        }
        let byte = self.byte(MAIN, "ends before the size its folder states")?;
        let previous = std::mem::replace(&mut self.previous, byte);
        // An opcode's bit is decoded only where a byte follows it.
        if !is_jump(previous, byte) || self.left == 1 {
            return Ok(byte);
        }
        let which = match byte {
            0xe8 => usize::from(previous),
            0xe9 => 256,
            _ => 257,
        };
        if self.bit(which)? {
            let (stream, why) = if byte == 0xe8 {
                (CALL, "of calls ends before the targets the bits take out")
            } else {
                (JUMP, "of jumps ends before the targets the bits take out")
            };
            let mut target = [0_u8; 4];
            for place in &mut target {
                *place = self.byte(stream, why)?;
            }
            // The byte after the target, as the position counts it once
            // the opcode is handed on.
            let after = self.position.wrapping_add(5);
            self.pending = u32::from_be_bytes(target).wrapping_sub(after).to_le_bytes();
            self.pending_left = 4;
        }
        Ok(byte)
    }
}

/// `IsJ`: whether `byte`, after `previous`, is an opcode whose target BCJ2
/// may take out: `CALL`, `JMP`, or a conditional jump.
fn is_jump(previous: u8, byte: u8) -> bool {
    byte & 0xfe == 0xe8 || (previous == 0x0f && byte & 0xf0 == 0x80)
}

impl Read for Bcj2<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.range == 0 {
            self.begin()?;
        }
        let mut written = 0;
        for place in buffer.iter_mut() {
            if self.left == 0 {
                break;
            }
            *place = self.next()?;
            self.position = self.position.wrapping_add(1);
            self.left -= 1;
            written += 1;
        }
        Ok(written)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::{Bcj2, is_jump};

    /// The range-coded stream of a coder whose every bit is 0: its range
    /// begins at all ones and the code at 0, below every bound.
    const ZEROS: [u8; 9] = [0; 9];

    /// What `main`, `call`, `jump` and `range` decode to, `size` bytes, or
    /// why not.
    fn decoded(
        main: &[u8],
        call: &[u8],
        jump: &[u8],
        range: &[u8],
        size: u64,
    ) -> Result<Vec<u8>, String> {
        let streams: [Box<dyn Read + '_>; 4] = [
            Box::new(main),
            Box::new(call),
            Box::new(jump),
            Box::new(range),
        ];
        let mut out = Vec::new();
        Bcj2::new(streams, size)
            .read_to_end(&mut out)
            .map_err(|error| atomos_error::said(&error))?;
        Ok(out)
    }

    /// Verifies: REQ-SEC-12. Technique: partition (each opcode). Oracle:
    /// specification (Bcj2.c's `IsJ`).
    #[test]
    fn calls_jumps_and_conditional_jumps_are_the_opcodes_and_nothing_else() {
        assert!(is_jump(0x00, 0xe8));
        assert!(is_jump(0x00, 0xe9));
        assert!(is_jump(0x0f, 0x80));
        assert!(is_jump(0x0f, 0x8f));
        assert!(!is_jump(0x0e, 0x80));
        assert!(!is_jump(0x0f, 0x90));
        assert!(!is_jump(0x00, 0xea));
    }

    /// Verifies: REQ-SEC-12. Technique: partition. Oracle: specification
    /// (a bit of 0 leaves an opcode's bytes as they are).
    #[test]
    fn code_whose_bits_are_all_zero_is_the_main_stream_as_it_is() {
        let main = [0x55, 0xe8, 1, 2, 3, 4, 0x0f, 0x85, 0xe9, 0xc3];
        assert_eq!(
            decoded(&main, &[], &[], &ZEROS, main.len() as u64),
            Ok(main.to_vec())
        );
        assert_eq!(decoded(&main, &[], &[], &ZEROS, 4), Ok(main[..4].to_vec()));
        assert_eq!(decoded(&[], &[], &[], &ZEROS, 0), Ok(Vec::new()));
    }

    /// Verifies: REQ-SEC-12. Technique: partition (each stream cut short).
    /// Oracle: specification (Bcj2.c refuses `SZ_ERROR_DATA`).
    #[test]
    fn a_stream_that_runs_out_is_refused_as_itself() {
        let main = [0x55, 0xe8];
        let short = |main: &[u8], range: &[u8], size| {
            decoded(main, &[], &[], range, size).expect_err("cut short")
        };
        assert!(short(&main, &ZEROS, 3).contains("ends before the size its folder states"));
        assert!(short(&main, &ZEROS[..4], 1).contains("ends before its range coder begins"));
        // The bit of the CALL is 1: its range-coded stream says so where
        // its code lies past the bound, and the call stream holds nothing.
        let ones = [0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        let calls = short(&[0x55, 0xe8, 0x90], &ones, 3);
        assert!(calls.contains("of calls ends before"), "{calls}");
        let jumps = short(&[0x55, 0xe9, 0x90], &ones, 3);
        assert!(jumps.contains("of jumps ends before"), "{jumps}");
    }

    /// Verifies: REQ-SEC-12. Technique: partition. Oracle: specification
    /// (a target taken out is handed on relative to the byte after it).
    #[test]
    fn a_target_taken_out_is_handed_on_relative_to_the_byte_after_it() {
        // The CALL at position 1: its target, 0x1000 absolute, is 0x1000 -
        // 6 relative; the byte after it decides no bit, being no opcode.
        let ones = [0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        let out = decoded(
            &[0x55, 0xe8, 0x90],
            &0x1000_u32.to_be_bytes(),
            &[],
            &ones,
            7,
        );
        assert_eq!(out, Ok(vec![0x55, 0xe8, 0xfa, 0x0f, 0, 0, 0x90]));
        // A target cut by the size: its first bytes alone.
        let out = decoded(&[0x55, 0xe8], &0x1000_u32.to_be_bytes(), &[], &ones, 4);
        assert_eq!(out, Ok(vec![0x55, 0xe8, 0xfa, 0x0f]));
    }
}
