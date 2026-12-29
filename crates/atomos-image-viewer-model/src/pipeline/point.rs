// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Steps 3 and 4 fused: the tone and the colour of each pixel alone, in
//! one pass over a row of the kept planes.
//!
//! A kept value is decoded -- by the tone's table, which is indexed by its
//! square-root code, or by squaring the code where the tone changes
//! nothing -- and coloured, and the next step reads it in single
//! precision. Neither step looks at a neighbour, so a row is a loop the
//! compiler runs eight pixels at a time on an x86-64-v3 processor: each
//! combination of what the tone and the colour do is its own loop, with
//! no branch, no call and no bounds check left in it (measurement 0175).

use super::mix::{Kind, Step};
use super::tone::{self, Tone};

/// The colour of a row: the three channels' kept codes, `codes`, toned
/// by `tone` and coloured by `colour` into `output`'s three channels, as
/// many as the shorter has.
pub(super) fn row(
    tone: &Tone,
    colour: &Step,
    codes: (&[u16], &[u16], &[u16]),
    (red, green, blue): (&mut [f32], &mut [f32], &mut [f32]),
) {
    let channels = [
        (codes.0, &mut *red),
        (codes.1, &mut *green),
        (codes.2, &mut *blue),
    ];
    match tone.tables() {
        Some(tables) => {
            for ((codes, values), table) in channels.into_iter().zip(tables) {
                toned(table, codes, values);
            }
        }
        None => {
            for (codes, values) in channels {
                for (value, code) in values.iter_mut().zip(codes) {
                    *value = tone::decoded_code(*code);
                }
            }
        }
    }
    match colour.kind() {
        Kind::Nothing => {}
        Kind::Saturation => coloured::<false, false>(colour, (red, green, blue)),
        Kind::Vibrance => coloured::<true, false>(colour, (red, green, blue)),
        Kind::Mix => coloured::<false, true>(colour, (red, green, blue)),
        Kind::VibrantMix => coloured::<true, true>(colour, (red, green, blue)),
    }
}

/// `values` the channel's `codes` looked up in its tone `table` of a
/// value for every code: a load a pixel, which no bounds check guards
/// once the table's length is known.
fn toned(table: &[f32], codes: &[u16], values: &mut [f32]) {
    let table = &table[..tone::CODE_COUNT];
    for (value, code) in values.iter_mut().zip(codes) {
        *value = table[usize::from(*code)];
    }
}

/// The colour step over a row's three channels, of [`Step::coloured`]'s
/// kind `VIBRANT` and `MIXED`.
#[expect(
    clippy::inline_always,
    reason = "a loop runs in vector lanes only with every call in it inlined (measurement 0175)"
)]
#[inline(always)]
fn coloured<const VIBRANT: bool, const MIXED: bool>(
    colour: &Step,
    (red, green, blue): (&mut [f32], &mut [f32], &mut [f32]),
) {
    for ((red, green), blue) in red.iter_mut().zip(green.iter_mut()).zip(blue.iter_mut()) {
        (*red, *green, *blue) = colour.coloured::<VIBRANT, MIXED>(*red, *green, *blue);
    }
}
