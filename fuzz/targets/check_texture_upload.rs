// SPDX-License-Identifier: Apache-2.0

//! The geometry of pixels a client hands the compositor, checked before any
//! of them reaches GL (§7: every parser boundary; decision 0113): a format,
//! a size, a stride and the bytes there are, each of which a Wayland client
//! chooses for its `wl_shm` buffer. Whatever they are, the check ends in an
//! acceptance or a refusal -- never in a panic or an overflow -- and it
//! accepts only what holds every byte GL will read: a whole row in every
//! stride, a stride of whole pixels, and the rows up to the last pixel of
//! the last one.
//!
//! The input is read as one byte for the format, the width and the height
//! as little-endian `u32`s, then the stride and the length as little-endian
//! `u64`s; an input that is shorter reads zeros for the rest.
//!
//! Checksums: none.

use atomos_graphics::{Format, Misfit, Size, check_upload};

/// The bytes one input is read from.
const INPUT: usize = 1 + 4 + 4 + 8 + 8;

/// The number at `range` of `bytes`, little-endian.
fn number(bytes: &[u8], range: std::ops::Range<usize>) -> u64 {
    let mut array = [0; 8];
    array[..range.len()].copy_from_slice(&bytes[range]);
    u64::from_le_bytes(array)
}

/// One run: the check, and the arithmetic it stands for, done again in a
/// width nothing here can overflow.
fn exercise(data: &[u8]) {
    let mut bytes = [0; INPUT];
    let taken = data.len().min(INPUT);
    bytes[..taken].copy_from_slice(&data[..taken]);
    let format = Format::ALL[usize::from(bytes[0]) % Format::ALL.len()];
    let size = Size {
        width: u32::try_from(number(&bytes, 1..5)).unwrap_or(u32::MAX),
        height: u32::try_from(number(&bytes, 5..9)).unwrap_or(u32::MAX),
    };
    let stride = usize::try_from(number(&bytes, 9..17)).unwrap_or(usize::MAX);
    let length = usize::try_from(number(&bytes, 17..25)).unwrap_or(usize::MAX);
    let per_pixel = format.bytes_per_pixel() as u128;
    let row = u128::from(size.width) * per_pixel;
    let needed = u128::from(size.height.saturating_sub(1)) * stride as u128 + row;
    match check_upload(format, size, stride, length) {
        Ok(()) => {
            assert!(size.width > 0 && size.height > 0);
            assert!(stride as u128 >= row);
            assert_eq!(stride as u128 % per_pixel, 0);
            assert!(length as u128 >= needed);
        }
        Err(Misfit::Empty { size: said }) => {
            assert_eq!(said, size);
            assert!(size.width == 0 || size.height == 0);
        }
        Err(Misfit::StrideShort {
            stride: said,
            row: said_row,
        }) => {
            assert_eq!(said, stride);
            assert_eq!(said_row as u128, row);
            assert!((stride as u128) < row);
        }
        Err(Misfit::StrideUneven { stride: said, .. }) => {
            assert_eq!(said, stride);
            assert_ne!(stride as u128 % per_pixel, 0);
        }
        Err(Misfit::Short {
            length: said,
            needed: said_needed,
        }) => {
            assert_eq!(said, length);
            assert_eq!(said_needed as u128, needed);
            assert!((length as u128) < needed);
        }
        Err(Misfit::Overflow) => assert!(needed > usize::MAX as u128),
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
        eprintln!("check_texture_upload: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
