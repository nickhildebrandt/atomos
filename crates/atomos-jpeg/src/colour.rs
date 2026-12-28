// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-syntax`: `hayro-syntax/src/filter/dct.rs`; the conversion as
//! a function of its own over whole groups of four samples, each value clamped
//! explicitly, is atomos's own.
//!
//! Adobe's YCCK turned to CMYK, by the conversion upstream took from
//! pdf.js's `jpg.js` (Apache-2.0).

/// Converts YCCK samples to CMYK in place, by pdf.js's formula (its
/// `jpg.js`, `_convertYcckToCmyk`): the YCbCr part turned to RGB by
/// T.871's equations and each subtracted from white; K kept.
pub(crate) fn ycck_to_cmyk(samples: &mut [u8]) {
    for sample in samples.as_chunks_mut::<4>().0 {
        let luma = f32::from(sample[0]);
        let blue = f32::from(sample[1]);
        let red = f32::from(sample[2]);
        sample[0] = byte(434.456 - luma - 1.402 * red);
        sample[1] = byte(119.541 - luma + 0.344 * blue + 0.714 * red);
        sample[2] = byte(481.816 - luma - 1.772 * blue);
    }
}

/// `value` clamped to a byte.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the value is clamped to 0..=255 first, so the conversion keeps it whole"
)]
fn byte(value: f32) -> u8 {
    value.clamp(0.0, 255.0) as u8
}
