// SPDX-License-Identifier: GPL-3.0-or-later

//! What a capture is encoded as: upstream's JPEG, and the royalty-free
//! video the port records by default, its settings from the mode and the
//! machine.

use atomos_camera_model::mode::{Choice, Encoding, Rate};
use atomos_camera_model::profile::{
    KEYFRAME_SECONDS, MAXIMUM_THREADS, PICTURE, Picture, Video, video,
};

/// A mode of 1280 by 720 at `rate`.
fn choice(rate: Rate) -> Choice {
    Choice {
        encoding: Encoding::Raw,
        format: Some("I420".to_owned()),
        width: 1280,
        height: 720,
        rate,
    }
}

/// `numerator` frames in `denominator` seconds.
fn rate(numerator: u32, denominator: u32) -> Rate {
    Rate::new(numerator, denominator)
        .unwrap_or_else(|| panic!("{numerator}/{denominator} is a rate"))
}

#[test]
fn a_picture_is_upstream_s_jpeg() {
    // aperture/src/viewfinder.rs:978-986.
    assert_eq!(
        PICTURE,
        Picture {
            encoder: "jpegenc",
            quality: 95,
            transform: "float",
        }
    );
}

#[test]
fn a_video_is_vp9_and_opus_in_webm_at_the_mode_s_bit_rate() {
    assert_eq!(
        video(&choice(rate(30, 1)), 4),
        Video {
            encoder: "vp9enc",
            audio_encoder: "opusenc",
            muxer: "webmmux",
            bitrate: 2_764_800,
            threads: 4,
            keyframe_distance: 60,
        }
    );
    assert_eq!(KEYFRAME_SECONDS, 2);
}

#[test]
fn a_video_is_encoded_on_one_to_eight_threads() {
    let threads = |processors| video(&choice(rate(30, 1)), processors).threads;
    assert_eq!([0, 1, 2, 8, 9, 64].map(threads), [1, 1, 2, 8, 8, 8]);
    assert_eq!(MAXIMUM_THREADS, 8);
}

#[test]
fn a_key_frame_comes_every_two_seconds_at_least_every_frame() {
    let distance = |rate: Rate| video(&choice(rate), 4).keyframe_distance;
    assert_eq!(distance(rate(15, 1)), 30);
    assert_eq!(distance(rate(30_000, 1001)), 60);
    assert_eq!(distance(rate(1, 3)), 1);
    let nowhere = Rate {
        numerator: 30,
        denominator: 0,
    };
    assert_eq!(distance(nowhere), 1);
    let still = Rate {
        numerator: 0,
        denominator: 1,
    };
    assert_eq!(distance(still), 1);
    assert_eq!(distance(rate(u32::MAX, 1)), u32::MAX);
}
