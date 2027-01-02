// SPDX-License-Identifier: Apache-2.0

//! The numbers of a run of the desktop's motions on an app's layer,
//! checked against the motions' table and bounds
//! (`atomos_motion_manager_v1.run`, decision 0393; §7: every parser
//! boundary): any motion number, start and offset a client sends. Whatever
//! they are, the reader ends in a request or the protocol's refusal --
//! never a panic or an overflow -- and it accepts exactly what the rule
//! says, done again here in a width nothing can overflow: a motion of the
//! table's five, an offset only for a move and none but a move's, each
//! within 8192 pixels, nanoseconds below a second and a time within the
//! clock's microseconds; a time read is written back as the numbers it
//! was read from, but for the nanoseconds below a microsecond. A refusal
//! is `invalid_motion`, `invalid_offset` or `invalid_time`.
//!
//! The input is read as the motion's number, the start's seconds high and
//! low, its nanoseconds, each a little-endian `u32`, then the offset's x
//! and y, each a little-endian `i32`; an input that is shorter reads zeros
//! for the rest.
//!
//! Its seeds are a caret from the first frame, a move at a time, an
//! unknown motion, a second of nanoseconds, and the largest numbers.
//!
//! Checksums: none.

use atomos_wayland::motion::{OFFSET_BOUND, Refusal, Start, read, split};

/// The bytes one input is read from.
const INPUT: usize = 6 * 4;

/// The motions of the protocol's table, by their numbers: fade in, fade
/// out, move, pulse and the caret.
const MOTIONS: u32 = 5;

/// The protocol's number of a move.
const MOVE: u32 = 2;

/// One run.
fn exercise(data: &[u8]) {
    let mut bytes = [0; INPUT];
    let taken = data.len().min(INPUT);
    bytes[..taken].copy_from_slice(&data[..taken]);
    let word = |at: usize| [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]];
    let number = u32::from_le_bytes(word(0));
    let time = (
        u32::from_le_bytes(word(4)),
        u32::from_le_bytes(word(8)),
        u32::from_le_bytes(word(12)),
    );
    let offset = (i32::from_le_bytes(word(16)), i32::from_le_bytes(word(20)));
    let within = |value: i32| i64::from(value).abs() <= i64::from(OFFSET_BOUND);
    let microseconds =
        ((u128::from(time.0) << 32) | u128::from(time.1)) * 1_000_000 + u128::from(time.2) / 1000;
    let offset_fits = if number == MOVE {
        offset != (0, 0) && within(offset.0) && within(offset.1)
    } else {
        offset == (0, 0)
    };
    let expected = if number >= MOTIONS {
        Err(Refusal::Motion)
    } else if !offset_fits {
        Err(Refusal::Offset)
    } else if time.2 >= 1_000_000_000 || microseconds > u128::from(i64::MAX.unsigned_abs()) {
        Err(Refusal::Time)
    } else {
        Ok(())
    };
    let read = read(number, time, offset);
    assert_eq!(read.map(|_| ()), expected, "{number} {time:?} {offset:?}");
    if let Ok(request) = read {
        assert_eq!((request.offset.x, request.offset.y), offset);
        match request.start {
            Start::FirstFrame => assert_eq!(time, (0, 0, 0)),
            Start::At(at_us) => {
                assert_ne!(time, (0, 0, 0));
                assert_eq!(split(at_us), (time.0, time.1, time.2 / 1000 * 1000));
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
