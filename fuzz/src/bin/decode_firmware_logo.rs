// SPDX-License-Identifier: GPL-3.0-or-later

//! The firmware's boot logo as the compositor reads it from the BGRT,
//! through `atomos_compositor::firmware_logo::decode` and `place`
//! (CONTRIBUTING.md 7: every parser boundary; decision 0269). The first
//! eight bytes name where the firmware drew it and the screen's size, two
//! bytes each; the rest is the Windows bitmap. What is checked: it reads or
//! refuses, never panics; an image that reads holds exactly its width
//! times its height of four-byte opaque pixels, its sides within the
//! bound, and its place, where it has one, lies on the screen whole.
//!
//! Checksums: none.

use atomos_compositor::firmware_logo::{self, LARGEST_SIDE};

/// One run.
fn exercise(data: &[u8]) {
    let Some((head, file)) = data.split_first_chunk::<8>() else {
        return;
    };
    let word = |at: usize| u32::from(u16::from_le_bytes([head[at], head[at + 1]]));
    let Ok(image) = firmware_logo::decode(file) else {
        return;
    };
    let pixels = u64::from(image.width) * u64::from(image.height) * 4;
    assert_eq!(
        u64::try_from(image.pixels.len()).ok(),
        Some(pixels),
        "{}x{} pixels",
        image.width,
        image.height
    );
    assert!(
        (1..=LARGEST_SIDE).contains(&image.width) && (1..=LARGEST_SIDE).contains(&image.height),
        "a side outside the bound: {}x{}",
        image.width,
        image.height
    );
    assert!(
        image
            .pixels
            .iter()
            .skip(3)
            .step_by(4)
            .all(|alpha| *alpha == 0xff),
        "a pixel not opaque"
    );
    let screen = (word(4), word(6));
    if let Some((x, y)) =
        firmware_logo::place((image.width, image.height), (word(0), word(2)), screen)
    {
        assert!(
            x + image.width <= screen.0 && y + image.height <= screen.1,
            "placed at {x},{y} off a screen of {screen:?}"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
