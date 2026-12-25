// SPDX-License-Identifier: Apache-2.0

//! A viewport's source rectangle and destination, checked against the
//! buffer a commit shows (`wp_viewport`, §7: every parser boundary;
//! decision 0112): a source of any numbers a client sends, any buffer size,
//! scale and transform. Whatever they are, the check ends in an acceptance
//! or the protocol's error -- never a panic or an overflow -- and it
//! accepts exactly what the rule says, done again here in a width nothing
//! can overflow: a fractional source only with a destination, and a source
//! only within the buffer after its transform and scale.
//!
//! The input is read as the source's x, y, width and height in 256ths, the
//! destination's width and height (none where either is not positive), the
//! buffer's width and height (none where either is not positive) and the
//! scale, each a little-endian `i32`, then the transform's byte; an input
//! that is shorter reads zeros for the rest.
//!
//! Checksums: none.

use atomos_wayland::geometry::{Buffer, Logical, Size, Transform};
use atomos_wayland::viewporter::{FIXED_ONE, Refusal, SourceRectangle, Viewport, check};

/// The bytes one input is read from.
const INPUT: usize = 9 * 4 + 1;

/// Every transform, in the order the input's byte picks them by.
const TRANSFORMS: [Transform; 8] = [
    Transform::Normal,
    Transform::Rotated90,
    Transform::Rotated180,
    Transform::Rotated270,
    Transform::Flipped,
    Transform::Flipped90,
    Transform::Flipped180,
    Transform::Flipped270,
];

/// One run.
fn exercise(data: &[u8]) {
    let mut bytes = [0; INPUT];
    let taken = data.len().min(INPUT);
    bytes[..taken].copy_from_slice(&data[..taken]);
    let number =
        |at: usize| i32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    let source = SourceRectangle {
        x: number(0).max(0),
        y: number(4).max(0),
        width: number(8).max(1),
        height: number(12).max(1),
    };
    let positive = |width: i32, height: i32| width > 0 && height > 0;
    let destination =
        positive(number(16), number(20)).then(|| Size::<Logical>::new(number(16), number(20)));
    let buffer =
        positive(number(24), number(28)).then(|| Size::<Buffer>::new(number(24), number(28)));
    let scale = number(32).max(1);
    let transform = TRANSFORMS[usize::from(bytes[36]) % TRANSFORMS.len()];
    let viewport = Viewport {
        source: Some(source),
        destination,
    };
    let fractional = source.width % FIXED_ONE != 0 || source.height % FIXED_ONE != 0;
    let outside = buffer.is_some_and(|buffer| {
        let turned = transform.size(buffer);
        let beyond = |origin: i32, extent: i32, size: i32| {
            (i128::from(origin) + i128::from(extent)) * i128::from(scale)
                > i128::from(size) * i128::from(FIXED_ONE)
        };
        beyond(source.x, source.width, turned.width)
            || beyond(source.y, source.height, turned.height)
    });
    let expected = if destination.is_none() && fractional {
        Err(Refusal::BadSize)
    } else if outside {
        Err(Refusal::OutOfBuffer)
    } else {
        Ok(())
    };
    assert_eq!(check(viewport, buffer, scale, transform), expected);
    // No source is never refused.
    assert_eq!(
        check(
            Viewport {
                source: None,
                destination
            },
            buffer,
            scale,
            transform
        ),
        Ok(())
    );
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
        eprintln!("check_viewport: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
