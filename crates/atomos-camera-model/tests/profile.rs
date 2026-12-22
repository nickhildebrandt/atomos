// SPDX-License-Identifier: GPL-3.0-or-later

//! What a capture is encoded as: upstream's JPEG or a lossless PNG, and
//! the royalty-free videos the port records, VP9 by default and AV1 where
//! the machine encodes it, their settings from the mode and the machine.

use atomos_camera_model::mode::{Choice, Encoding, Rate};
use atomos_camera_model::profile::{
    AV1_PRESET, KEYFRAME_SECONDS, MAXIMUM_THREADS, PICTURE, Picture, PictureFormat, Video,
    VideoFormat, media_type, video,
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
            media_type: "image/jpeg",
        }
    );
    assert_eq!(PictureFormat::default(), PictureFormat::Jpeg);
    assert_eq!(PictureFormat::Jpeg.profile(), PICTURE);
    assert_eq!(
        PictureFormat::Png.profile(),
        Picture {
            encoder: "pngenc",
            quality: 100,
            transform: "",
            media_type: "image/png",
        }
    );
    assert_eq!(
        PictureFormat::ALL.map(PictureFormat::extension),
        ["jpeg", "png"]
    );
}

#[test]
fn a_format_is_read_from_its_nick_and_any_other_is_the_default() {
    assert_eq!(PictureFormat::ALL.map(PictureFormat::word), ["jpeg", "png"]);
    assert_eq!(
        VideoFormat::ALL.map(VideoFormat::word),
        ["vp9-webm", "av1-webm"]
    );
    for format in PictureFormat::ALL {
        assert_eq!(PictureFormat::of(format.word()), format);
    }
    for format in VideoFormat::ALL {
        assert_eq!(VideoFormat::of(format.word()), format);
    }
    assert_eq!(PictureFormat::of("heic"), PictureFormat::Jpeg);
    assert_eq!(VideoFormat::of("h264-mp4"), VideoFormat::Vp9);
    assert_eq!(
        VideoFormat::ALL.map(VideoFormat::extension),
        ["webm", "webm"]
    );
    assert_eq!(
        VideoFormat::ALL.map(VideoFormat::encoder),
        ["vp9enc", "svtav1enc"]
    );
    // SVT-AV1 2.3.0 maps 12 to 11, its fastest (measurement 0185).
    assert_eq!(AV1_PRESET, 11);
}

#[test]
fn a_machine_offers_the_video_formats_whose_encoder_it_has() {
    let everything = |_: &str| true;
    let vp9_alone = |encoder: &str| encoder == "vp9enc";
    let nothing = |_: &str| false;
    assert_eq!(VideoFormat::available(everything), VideoFormat::ALL);
    assert_eq!(VideoFormat::available(vp9_alone), [VideoFormat::Vp9]);
    assert_eq!(VideoFormat::available(nothing), []);
    // AV1 chosen on a machine without SVT-AV1 records VP9.
    assert_eq!(VideoFormat::Av1.usable(vp9_alone), VideoFormat::Vp9);
    assert_eq!(VideoFormat::Av1.usable(everything), VideoFormat::Av1);
    assert_eq!(VideoFormat::Vp9.usable(nothing), VideoFormat::Vp9);
}

#[test]
fn a_video_is_vp9_and_opus_in_webm_at_the_mode_s_bit_rate() {
    assert_eq!(
        video(VideoFormat::Vp9, &choice(rate(30, 1)), 4),
        Video {
            format: VideoFormat::Vp9,
            audio_encoder: "opusenc",
            muxer: "webmmux",
            bitrate: 2_764_800,
            threads: 4,
            keyframe_distance: 60,
        }
    );
    assert_eq!(KEYFRAME_SECONDS, 2);
    let av1 = video(VideoFormat::Av1, &choice(rate(30, 1)), 4);
    assert_eq!(
        (av1.format, av1.format.encoder(), av1.muxer, av1.bitrate),
        (VideoFormat::Av1, "svtav1enc", "webmmux", 2_764_800)
    );
}

#[test]
fn a_video_is_encoded_on_one_to_eight_threads() {
    let threads = |processors| video(VideoFormat::Vp9, &choice(rate(30, 1)), processors).threads;
    assert_eq!([0, 1, 2, 8, 9, 64].map(threads), [1, 1, 2, 8, 8, 8]);
    assert_eq!(MAXIMUM_THREADS, 8);
}

#[test]
fn a_key_frame_comes_every_two_seconds_at_least_every_frame() {
    let distance = |rate: Rate| video(VideoFormat::Vp9, &choice(rate), 4).keyframe_distance;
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

#[test]
fn a_capture_s_media_type_is_its_format_s_and_any_other_file_has_none() {
    assert_eq!(
        PictureFormat::ALL.map(PictureFormat::media_type),
        ["image/jpeg", "image/png"]
    );
    assert_eq!(
        VideoFormat::ALL.map(VideoFormat::media_type),
        ["video/webm", "video/webm"]
    );
    assert_eq!(media_type("jpeg"), Some("image/jpeg"));
    assert_eq!(media_type("png"), Some("image/png"));
    assert_eq!(media_type("webm"), Some("video/webm"));
    for other in ["jpg", "JPEG", "mp4", "txt", ""] {
        assert_eq!(media_type(other), None, "{other}");
    }
}
