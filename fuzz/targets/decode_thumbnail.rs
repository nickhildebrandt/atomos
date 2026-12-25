// SPDX-License-Identifier: GPL-3.0-or-later

//! An image Files must not trust, decoded by the thumbnailer's Rust
//! decoders, `png` and `zune-jpeg` (decisions 0139 and 0235;
//! CONTRIBUTING.md 7: every parser boundary). The first byte chooses the
//! size asked for, the rest is the image. What is checked, and nothing
//! more:
//!
//! - the image is a thumbnail or refused, never a panic, and refused only
//!   as no PNG and no JPEG, too many pixels or corrupt -- the reasons of
//!   the decoding, not of the reading;
//! - a thumbnail holds to the size asked for: each side 1 to it, a stride
//!   of exactly a row, its rows whole.
//!
//! Checksums: none: the png crate checks no chunk CRC in a fuzzing build,
//! and JPEG carries none.

use atomos_files_model::thumbnail::Refusal;

/// The sizes Files asks for.
const SIZES: [u32; 4] = [128, 256, 512, 1024];

/// One run.
fn exercise(data: &[u8]) {
    let Some((&chosen, image)) = data.split_first() else {
        return;
    };
    let size = SIZES[usize::from(chosen) % SIZES.len()];
    match atomos_files_thumbnailer::decode(image, size) {
        Ok(made) => {
            assert!((1..=size).contains(&made.width), "a width in bounds");
            assert!((1..=size).contains(&made.height), "a height in bounds");
            assert_eq!(made.stride, made.width * 4, "a stride of a row");
            assert_eq!(
                made.pixels.len(),
                usize::try_from(made.stride * made.height).unwrap_or(usize::MAX),
                "the rows whole"
            );
        }
        Err(refusal) => assert!(
            matches!(
                refusal,
                Refusal::Unsupported | Refusal::TooManyPixels | Refusal::Corrupt
            ),
            "a refusal of the decoding: {refusal:?}"
        ),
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
        eprintln!("decode_thumbnail: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
