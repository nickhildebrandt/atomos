// SPDX-License-Identifier: GPL-3.0-or-later

//! An X cursor file as the compositor reads the theme's pointer images,
//! through `atomos_compositor::cursor::read` (CONTRIBUTING.md 7: every
//! parser boundary). The first two bytes name an output's scale in 120ths,
//! the rest is the file. What is checked: it reads or refuses, never
//! panics; a theme that reads holds at least one image, one of each nominal
//! size, the smallest first, each exactly its width times its height of
//! four-byte pixels, as the renderer uploads them, with its hotspot within
//! it; and the image picked for the scale is one of them.
//!
//! Checksums: none.

use atomos_compositor::cursor;
use atomos_wayland::output::Scale;

/// One run.
fn exercise(data: &[u8]) {
    let Some((size, file)) = data.split_first_chunk::<2>() else {
        return;
    };
    let Ok(theme) = cursor::read(file) else {
        return;
    };
    let images = theme.images();
    assert!(!images.is_empty(), "a theme of no image");
    assert!(
        images
            .windows(2)
            .all(|pair| pair[0].nominal < pair[1].nominal),
        "the sizes not one of each, the smallest first"
    );
    for image in images {
        let pixels = u64::from(image.width) * u64::from(image.height) * 4;
        assert_eq!(
            u64::try_from(image.pixels.len()).ok(),
            Some(pixels),
            "{}x{} pixels",
            image.width,
            image.height
        );
        assert!(image.width > 0 && image.height > 0, "an image of no pixels");
        assert!(
            image.hotspot.0 <= image.width && image.hotspot.1 <= image.height,
            "the hotspot {:?} outside {}x{}",
            image.hotspot,
            image.width,
            image.height
        );
    }
    if let Some(scale) = Scale::from_120ths(u32::from(u16::from_le_bytes(*size))) {
        assert!(
            theme.nearest(scale) < images.len(),
            "a size it does not hold"
        );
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
        eprintln!("read_cursor: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
