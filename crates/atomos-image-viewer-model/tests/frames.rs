// SPDX-License-Identifier: GPL-3.0-or-later

//! The decode helper's frames are pictures the model takes: every size the
//! helper's protocol lets a whole frame have (`atomos_picture::protocol`'s
//! `LONGEST_SIDE` and `MOST_PIXELS`, decision 0247 as amended 2026-12-24)
//! is within the model's own bounds, so that a photo the helper opens never
//! fails in the Image Viewer for its size. Boundary values of the
//! protocol's bounds; the oracle is the model's refusal of a size, told
//! apart from its refusal of a length, so no picture's pixels are made.

use atomos_image_viewer_model::picture::{Error, Picture};
use atomos_picture::protocol::{LONGEST_SIDE, MOST_PIXELS};

#[test]
fn every_size_of_a_whole_frame_the_decode_helper_hands_over_is_a_picture_the_model_takes() {
    let narrowest = u32::try_from(MOST_PIXELS / u64::from(LONGEST_SIDE)).expect("a side");
    let square = u32::try_from(MOST_PIXELS.isqrt()).expect("a side");
    for (width, height) in [
        (1, 1),
        (LONGEST_SIDE, 1),
        (1, LONGEST_SIDE),
        (LONGEST_SIDE, narrowest),
        (narrowest, LONGEST_SIDE),
        (square, square),
    ] {
        assert!(u64::from(width) * u64::from(height) <= MOST_PIXELS);
        assert!(
            matches!(
                Picture::new(width, height, Vec::new()),
                Err(Error::Length { .. })
            ),
            "a frame of {width} by {height} is a size the model takes"
        );
    }
}
