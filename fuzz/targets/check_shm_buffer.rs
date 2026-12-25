// SPDX-License-Identifier: Apache-2.0

//! The geometry of a shared-memory buffer a Wayland client asks for
//! (`wl_shm_pool.create_buffer`), checked against its pool before the
//! compositor reads a byte of it (§7: every parser boundary; decision
//! 0112): an offset, a width, a height and a stride the client chooses, and
//! the pool's size. Whatever they are, the check ends in an acceptance or a
//! refusal -- never in a panic or an overflow -- and it accepts only a
//! buffer whose every row lies inside the pool.
//!
//! The input is read as the offset, the width, the height and the stride as
//! little-endian `i32`s, then the pool's size as a little-endian `u64`; an
//! input that is shorter reads zeros for the rest.
//!
//! Checksums: none.

use atomos_wayland::shm::{Malformed, check};

/// The bytes one input is read from.
const INPUT: usize = 4 * 4 + 8;

/// One run: the check, and the arithmetic it stands for, done again in a
/// width nothing here can overflow.
fn exercise(data: &[u8]) {
    let mut bytes = [0; INPUT];
    let taken = data.len().min(INPUT);
    bytes[..taken].copy_from_slice(&data[..taken]);
    let signed =
        |at: usize| i32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    let (offset, width, height, stride) = (signed(0), signed(4), signed(8), signed(12));
    let mut pool = [0; 8];
    pool.copy_from_slice(&bytes[16..24]);
    let pool = u64::from_le_bytes(pool);
    let row = i128::from(width) * 4;
    let end = i128::from(offset) + i128::from(stride) * (i128::from(height) - 1) + row;
    match check(offset, width, height, stride, pool) {
        Ok((start, step)) => {
            assert!(width > 0 && height > 0 && offset >= 0);
            assert!(i128::from(stride) >= row);
            assert!(end <= i128::from(pool));
            assert_eq!(i128::from(start), i128::from(offset));
            assert_eq!(i128::from(step), i128::from(stride));
        }
        Err(Malformed::Empty(size)) => {
            assert_eq!((size.width, size.height), (width, height));
            assert!(width <= 0 || height <= 0);
        }
        Err(Malformed::Offset(said)) => {
            assert_eq!(said, offset);
            assert!(offset < 0 && width > 0 && height > 0);
        }
        Err(Malformed::Stride {
            stride: said,
            width: said_width,
        }) => {
            assert_eq!((said, said_width), (stride, width));
            assert!(i128::from(stride) < row);
        }
        Err(Malformed::Outside {
            end: said,
            pool: said_pool,
        }) => {
            assert_eq!(i128::from(said), end);
            assert_eq!(said_pool, pool);
            assert!(end > i128::from(pool));
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("check_shm_buffer: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
