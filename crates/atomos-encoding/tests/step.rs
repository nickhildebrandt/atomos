// SPDX-License-Identifier: Apache-2.0

//! The one table of quality steps (convertdesign §8.2): five steps, each
//! mapped per encoder; a higher step never gives a smaller expected file
//! nor a lower quality setting (metamorphic: every row monotone in the
//! step); decision 0143's three sound steps kept as Smallest, Standard and
//! Best with their values; and a picture's formats.

use atomos_encoding::codec::{SoundCodec, VideoCodec};
use atomos_encoding::picture::PictureFormat;
use atomos_encoding::recording::millibits;
use atomos_encoding::step::{self, Kind, Step};
use proptest::prelude::*;

/// Whether `values` never fall from one step to the next.
fn rising(values: &[u32]) -> bool {
    values.windows(2).all(|pair| pair[0] <= pair[1])
}

/// Whether `values` never rise: a rate factor, lower is better.
fn falling(values: &[u32]) -> bool {
    values.windows(2).all(|pair| pair[0] >= pair[1])
}

#[test]
fn each_kind_is_recommended_at_no_step_below_upstream_s_quality() {
    // Exhaustive over the kinds (the coordinator on the block's review,
    // 2026-12-25): pictures at Best, as upstream's JPEG quality 95 lies
    // above High; video at Standard, the lowest step at least upstream's
    // recording by `openh264enc` on every clip (measurement 0366's
    // addendum); sound at Standard, LAME's default V4.
    assert_eq!(
        Kind::ALL.map(Step::recommended),
        [Step::Standard, Step::Standard, Step::Best]
    );
    assert_eq!(Kind::ALL, [Kind::Video, Kind::Sound, Kind::Picture]);
    assert!(step::JPEG_QUALITY[Step::recommended(Kind::Picture).place()] > 95);
    assert_eq!(step::MP3_QUALITY[Step::recommended(Kind::Sound).place()], 4);
}

#[test]
fn the_steps_are_five_from_the_smallest_to_the_best() {
    assert_eq!(
        Step::ALL.map(Step::word),
        ["smallest", "small", "standard", "high", "best"]
    );
    assert_eq!(Step::ALL.map(Step::place), [0, 1, 2, 3, 4]);
    for step in Step::ALL {
        assert_eq!(Step::chosen(step.word()), Some(step));
    }
    for other in [atomos_encoding::AUTOMATIC, "Best", "medium", ""] {
        assert_eq!(Step::chosen(other), None, "{other}");
    }
}

#[test]
fn every_row_of_the_table_rises_with_the_step() {
    assert!(falling(&step::X264_RATE_FACTOR));
    assert!(falling(&step::X265_RATE_FACTOR));
    assert!(falling(&step::SVT_AV1_RATE_FACTOR));
    for row in [
        step::VP9_MILLIBITS,
        step::AV1_MILLIBITS,
        step::H264_MILLIBITS,
        step::HEVC_MILLIBITS,
        step::JPEG_QUALITY,
        step::JPEG_MILLIBITS,
        step::AAC_BITRATE,
        step::OPUS_BITRATE,
        step::MP3_BITRATE,
        step::VORBIS_HUNDREDTHS,
        step::VORBIS_BITRATE,
    ] {
        assert!(rising(&row), "{row:?}");
    }
    assert!(falling(&step::MP3_QUALITY), "LAME's V 0 is its best");
    for codec in VideoCodec::ALL {
        let row: Vec<u32> = Step::ALL
            .iter()
            .map(|step| millibits(codec, *step))
            .collect();
        assert!(rising(&row), "{codec:?}");
    }
}

#[test]
fn the_anchors_are_x264_s_rate_factors_and_the_jpeg_steps_stay_in_its_scale() {
    assert_eq!(step::X264_RATE_FACTOR, [33, 28, 23, 20, 17]);
    assert!(step::SVT_AV1_RATE_FACTOR.iter().all(|factor| *factor <= 63));
    assert!(
        step::JPEG_QUALITY
            .iter()
            .all(|quality| (1..=100).contains(quality))
    );
    assert!(step::PNG_MILLIBITS > step::JPEG_MILLIBITS[4]);
}

#[test]
fn the_sound_recorder_s_three_steps_are_smallest_standard_and_best_unchanged() {
    // Decision 0143, point 3.
    let kept = |row: [u32; 5]| [row[0], row[2], row[4]];
    assert_eq!(kept(step::OPUS_BITRATE), [32_000, 96_000, 160_000]);
    assert_eq!(kept(step::MP3_QUALITY), [7, 4, 0]);
    assert_eq!(kept(step::VORBIS_HUNDREDTHS), [20, 50, 80]);
    assert_eq!(step::FLAC_COMPRESSION, 8);
    for codec in SoundCodec::ALL {
        let rates: Vec<u32> = Step::ALL
            .iter()
            .filter_map(|step| codec.bitrate(*step))
            .collect();
        assert!(rising(&rates), "{codec:?}");
        assert_eq!(rates.is_empty(), codec.lossless(), "{codec:?}");
    }
}

#[test]
fn a_picture_format_names_its_encoder_file_and_settings() {
    assert_eq!(PictureFormat::ALL.map(PictureFormat::word), ["jpeg", "png"]);
    assert_eq!(
        PictureFormat::ALL.map(PictureFormat::named),
        ["JPEG", "PNG"]
    );
    assert_eq!(
        PictureFormat::ALL.map(PictureFormat::extension),
        ["jpeg", "png"]
    );
    assert_eq!(
        PictureFormat::ALL.map(PictureFormat::media_type),
        ["image/jpeg", "image/png"]
    );
    assert_eq!(
        PictureFormat::ALL.map(PictureFormat::encoder),
        ["jpegenc", "pngenc"]
    );
    assert_eq!(
        PictureFormat::ALL.map(PictureFormat::lossless),
        [false, true]
    );
    assert_eq!(PictureFormat::RECOMMENDED, PictureFormat::Jpeg);
    for format in PictureFormat::ALL {
        assert_eq!(PictureFormat::chosen(format.word()), Some(format));
    }
    assert_eq!(PictureFormat::chosen(atomos_encoding::AUTOMATIC), None);
    assert_eq!(PictureFormat::chosen("heic"), None);
    // A JPEG's encoder is fed I420 in JPEG's own full range, BT.601
    // (measurement 0366); a PNG's whatever `pngenc` takes.
    assert_eq!(
        PictureFormat::ALL.map(PictureFormat::caps),
        [Some("video/x-raw,format=I420,colorimetry=1:4:0:0"), None]
    );
    for step in Step::ALL {
        assert_eq!(
            PictureFormat::Jpeg.settings(step),
            [
                ("quality", step::JPEG_QUALITY[step.place()].to_string()),
                ("idct-method", "float".to_owned())
            ]
        );
        assert_eq!(PictureFormat::Png.settings(step), []);
    }
}

#[test]
fn a_picture_s_expected_size_is_its_bits_per_pixel_for_every_pixel() {
    let bytes = PictureFormat::Jpeg.expected_bytes(Step::Standard, 1920, 1080);
    let bits = 1920 * 1080 * u64::from(step::JPEG_MILLIBITS[2]) / 1000;
    assert_eq!(bytes, bits.div_ceil(8));
    assert_eq!(
        PictureFormat::Png.expected_bytes(Step::Smallest, 0, 1080),
        0
    );
    assert_eq!(
        PictureFormat::Png.expected_bytes(Step::Best, 2, 2),
        (4 * u64::from(step::PNG_MILLIBITS) / 1000).div_ceil(8)
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// A higher step never expects a smaller picture, and PNG never
    /// expects a smaller one than JPEG's best (metamorphic).
    #[test]
    fn a_higher_step_never_expects_a_smaller_picture(width in 0_u32..20_000, height in 0_u32..20_000) {
        let sizes: Vec<u64> = Step::ALL
            .iter()
            .map(|step| PictureFormat::Jpeg.expected_bytes(*step, width, height))
            .collect();
        prop_assert!(sizes.windows(2).all(|pair| pair[0] <= pair[1]));
        prop_assert!(PictureFormat::Png.expected_bytes(Step::Smallest, width, height) >= sizes[4]);
    }
}
