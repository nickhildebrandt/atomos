// SPDX-License-Identifier: Apache-2.0

//! A recording's table (decision 0330): the first row the machine encodes
//! and plays -- every combination of the project's consent to patent-pool
//! formats, the graphics card's encoders and the machine's decoders --, the
//! codec a person chose first, and the settings the row and the steps
//! make.
//!
//! Each test traces to decision 0330's points 1 to 8 or to the brief's
//! "the Camera's video at the person's format and step"; the oracles are
//! the decision's table and its bounds.

#[path = "common/settings.rs"]
mod settings;

use std::collections::BTreeSet;

use atomos_encoding::codec::{SoundCodec, VideoCodec};
use atomos_encoding::container::{Container, MP4_FRAGMENT_MILLISECONDS};
use atomos_encoding::encoder::{
    AV1_RECORDING_PRESET, Library, POST_PROCESSOR, VA_KEYFRAME_DISTANCE, VA_MAXIMUM_KILOBITS,
};
use atomos_encoding::recording::{
    Chosen, Frames, KEYFRAME_SECONDS, MAXIMUM_THREADS, ROWS, Recording, Row, bitrate, choices,
    encoders, heard, media_type, millibits,
};
use atomos_encoding::step::Step;
use atomos_encoding::unit::Unit;
use proptest::prelude::*;

use settings::pairs;

/// 1280 by 720 at `frames` frames in `seconds` seconds.
fn frames(frames: u32, seconds: u32) -> Frames {
    Frames {
        width: 1280,
        height: 720,
        frames,
        seconds,
    }
}

/// The table's row whose encoder is `element`.
fn row(element: &str) -> Row {
    ROWS.into_iter()
        .find(|row| row.encoder.element == element)
        .unwrap_or_else(|| panic!("{element} is in the table"))
}

/// The elements of a machine without the consent to patent-pool formats:
/// `GStreamer`'s base and good sets alone (atomos-modules' `media`), so
/// libvpx and the two muxers, no VA-API, no SVT-AV1, no parser of the bad
/// set.
const FREE: &[&str] = &["vp9enc", "opusenc", "webmmux", "mp4mux"];

/// The elements the consent adds on a machine whose card encodes nothing:
/// the bad set's parsers and SVT-AV1, and FFmpeg's AAC.
const CONSENTED: &[&str] = &["h264parse", "av1parse", "svtav1enc", "avenc_aac"];

/// The elements a card's VA-API driver adds with the consent: the
/// post-processor and the encoders `card` names.
fn card<'a>(card: &'a [&'a str]) -> impl Iterator<Item = &'a str> {
    card.iter().copied().chain([POST_PROCESSOR])
}

/// Whether `element` is one of `elements`.
fn machine_of(elements: BTreeSet<&str>) -> impl Fn(&str) -> bool {
    move |element| elements.contains(element)
}

/// The elements of a machine with the consent, `FREE` and `CONSENTED`,
/// and a card that encodes what `encoders` name.
fn consented<'a>(encoders: &'a [&'a str]) -> Vec<&'a str> {
    FREE.iter()
        .chain(CONSENTED)
        .copied()
        .chain(if encoders.is_empty() {
            Vec::new()
        } else {
            card(encoders).collect()
        })
        .collect()
}

/// What the table chooses first on a machine with the elements `elements`
/// playing the codecs `played`: the encoder's element, and whether it
/// plays.
fn chosen(elements: &[&str], played: &[VideoCodec]) -> Option<(&'static str, bool)> {
    let present = machine_of(elements.iter().copied().collect());
    encoders(present, |codec| played.contains(&codec), None)
        .first()
        .map(|chosen| (chosen.row.encoder.element, chosen.plays))
}

/// The codecs the decision's table plays on a machine with the consent.
const EVERY: [VideoCodec; 3] = [VideoCodec::H264, VideoCodec::Av1, VideoCodec::Vp9];

#[test]
fn the_table_prefers_the_card_and_on_it_h264_then_av1_then_vp9_then_libvpx_then_svt_av1() {
    let table: Vec<(&str, VideoCodec, Library, Container, Unit)> = ROWS
        .iter()
        .map(|row| {
            (
                row.encoder.element,
                row.encoder.codec,
                row.encoder.library,
                row.container,
                row.encoder.unit(),
            )
        })
        .collect();
    let card =
        |element, codec, container| (element, codec, Library::VaApi, container, Unit::Graphics);
    assert_eq!(
        table,
        [
            card("vah264lpenc", VideoCodec::H264, Container::Mp4),
            card("vah264enc", VideoCodec::H264, Container::Mp4),
            card("vaav1lpenc", VideoCodec::Av1, Container::WebM),
            card("vaav1enc", VideoCodec::Av1, Container::WebM),
            card("vavp9lpenc", VideoCodec::Vp9, Container::WebM),
            card("vavp9enc", VideoCodec::Vp9, Container::WebM),
            (
                "vp9enc",
                VideoCodec::Vp9,
                Library::Libvpx,
                Container::WebM,
                Unit::Processor
            ),
            (
                "svtav1enc",
                VideoCodec::Av1,
                Library::SvtAv1,
                Container::WebM,
                Unit::Processor
            ),
        ]
    );
    assert_eq!(
        row("vah264lpenc").needs(),
        ["vah264lpenc", "h264parse", "vapostproc", "mp4mux"]
    );
    assert_eq!(
        row("vaav1enc").needs(),
        ["vaav1enc", "av1parse", "vapostproc", "webmmux"]
    );
    assert_eq!(
        row("vavp9enc").needs(),
        ["vavp9enc", "vapostproc", "webmmux"]
    );
    assert_eq!(row("vp9enc").needs(), ["vp9enc", "webmmux"]);
    assert_eq!(
        row("svtav1enc").needs(),
        ["svtav1enc", "av1parse", "webmmux"]
    );
}

#[test]
fn every_row_needs_its_encoder_s_elements_and_its_muxer() {
    // Exhaustive over the rows: one list of what an encoder needs.
    for row in ROWS {
        let mut needs = row.encoder.needs();
        needs.extend(row.container.muxer());
        assert_eq!(row.needs(), needs, "{}", row.encoder.element);
    }
}

#[test]
fn every_row_s_container_accepts_its_codec_and_its_sound() {
    for row in ROWS {
        for sound in [row.sound(true), row.sound(false)] {
            assert!(
                atomos_encoding::container::Format {
                    container: row.container,
                    video: Some(row.encoder.codec),
                    sound: Some(sound),
                }
                .holds(),
                "{}",
                row.encoder.element
            );
        }
    }
}

#[test]
fn mp4_s_sound_is_aac_where_the_machine_encodes_it_and_opus_otherwise_webm_s_opus() {
    let mp4 = row("vah264enc");
    let webm = row("vp9enc");
    assert_eq!(mp4.sound(true), SoundCodec::Aac);
    assert_eq!(mp4.sound(false), SoundCodec::Opus);
    assert_eq!(webm.sound(true), SoundCodec::Opus);
    assert_eq!(webm.sound(false), SoundCodec::Opus);
    assert_eq!(
        Container::Mp4.recording_settings(),
        [("fragment-duration", "1000")]
    );
    assert_eq!(MP4_FRAGMENT_MILLISECONDS, "1000");
    assert_eq!(
        Container::WebM.recording_settings(),
        [("offset-to-zero", "true")]
    );
}

#[test]
fn with_the_consent_a_card_that_encodes_h264_records_h264_in_mp4_low_power_first() {
    let every = ["vah264lpenc", "vah264enc", "vaav1enc", "vavp9enc"];
    assert_eq!(
        chosen(&consented(&every), &EVERY),
        Some(("vah264lpenc", true))
    );
    // A card without the low-power entry point (most of AMD's).
    assert_eq!(
        chosen(&consented(&["vah264enc", "vavp9enc"]), &EVERY),
        Some(("vah264enc", true))
    );
}

#[test]
fn with_the_consent_a_card_without_h264_records_av1_then_vp9_on_the_card() {
    assert_eq!(
        chosen(&consented(&["vaav1enc", "vavp9enc"]), &EVERY),
        Some(("vaav1enc", true))
    );
    assert_eq!(
        chosen(&consented(&["vaav1lpenc", "vaav1enc"]), &EVERY),
        Some(("vaav1lpenc", true))
    );
    assert_eq!(
        chosen(&consented(&["vavp9lpenc", "vavp9enc"]), &EVERY),
        Some(("vavp9lpenc", true))
    );
    assert_eq!(
        chosen(&consented(&["vavp9enc"]), &EVERY),
        Some(("vavp9enc", true))
    );
}

#[test]
fn with_the_consent_a_card_that_encodes_nothing_records_vp9_by_libvpx() {
    assert_eq!(chosen(&consented(&[]), &EVERY), Some(("vp9enc", true)));
}

#[test]
fn a_card_s_encoder_without_the_post_processor_or_the_parser_is_passed_over() {
    let without = |left_out: &str| -> Vec<&str> {
        consented(&["vah264lpenc"])
            .into_iter()
            .filter(|element| *element != left_out)
            .collect()
    };
    for left_out in [POST_PROCESSOR, "h264parse", "mp4mux"] {
        assert_eq!(
            chosen(&without(left_out), &EVERY),
            Some(("vp9enc", true)),
            "{left_out}"
        );
    }
}

#[test]
fn without_the_consent_the_machine_records_vp9_by_libvpx_and_plays_it_only_where_a_decoder_is_ranked()
 {
    assert_eq!(chosen(FREE, &[]), Some(("vp9enc", false)));
    assert_eq!(chosen(FREE, &[VideoCodec::Vp9]), Some(("vp9enc", true)));
    assert_eq!(chosen(FREE, &[VideoCodec::Av1]), Some(("vp9enc", false)));
}

#[test]
fn where_vp9_does_not_play_and_av1_does_svt_av1_records() {
    let elements: Vec<&str> = FREE
        .iter()
        .copied()
        .chain(["svtav1enc", "av1parse"])
        .collect();
    assert_eq!(
        chosen(&elements, &[VideoCodec::Av1]),
        Some(("svtav1enc", true))
    );
    assert_eq!(
        chosen(&elements, &[VideoCodec::Av1, VideoCodec::Vp9]),
        Some(("vp9enc", true)),
        "VP9 by libvpx before SVT-AV1 where both play"
    );
}

#[test]
fn a_card_whose_codec_does_not_play_here_gives_way_to_one_that_does() {
    assert_eq!(
        chosen(&consented(&["vah264enc", "vaav1enc"]), &[VideoCodec::Av1]),
        Some(("vaav1enc", true))
    );
    assert_eq!(
        chosen(&consented(&["vah264enc"]), &[]),
        Some(("vah264enc", false))
    );
}

#[test]
fn a_machine_without_any_encoder_records_no_video() {
    assert_eq!(chosen(&[], &[VideoCodec::Vp9]), None);
    assert_eq!(chosen(&["opusenc", "webmmux"], &VideoCodec::ALL), None);
    assert_eq!(encoders(|_| false, |_| true, Some(VideoCodec::Vp9)), []);
}

#[test]
fn the_encoders_are_tried_the_played_first_in_the_table_s_order_then_the_unplayed() {
    let present = machine_of(consented(&["vah264enc", "vaav1enc"]).into_iter().collect());
    let tried: Vec<(&str, bool)> = encoders(present, |codec| codec != VideoCodec::H264, None)
        .into_iter()
        .map(|chosen| (chosen.row.encoder.element, chosen.plays))
        .collect();
    assert_eq!(
        tried,
        [
            ("vaav1enc", true),
            ("vp9enc", true),
            ("svtav1enc", true),
            ("vah264enc", false),
        ]
    );
}

#[test]
fn a_codec_the_person_chose_is_tried_first_and_the_rest_follow_in_the_table_s_order() {
    let present = machine_of(
        consented(&["vah264lpenc", "vaav1enc"])
            .into_iter()
            .collect(),
    );
    let tried = |wanted| -> Vec<&str> {
        encoders(&present, |_| true, wanted)
            .into_iter()
            .map(|chosen| chosen.row.encoder.element)
            .collect()
    };
    assert_eq!(
        tried(None),
        ["vah264lpenc", "vaav1enc", "vp9enc", "svtav1enc"]
    );
    assert_eq!(
        tried(Some(VideoCodec::Av1)),
        ["vaav1enc", "svtav1enc", "vah264lpenc", "vp9enc"]
    );
    assert_eq!(
        tried(Some(VideoCodec::Vp9)),
        ["vp9enc", "vah264lpenc", "vaav1enc", "svtav1enc"]
    );
    // A codec the machine has no row of changes nothing.
    assert_eq!(tried(Some(VideoCodec::Hevc)), tried(None));
    // A codec chosen that the machine no longer plays -- VP9 chosen while
    // a card decoded it, that card gone -- yields to the played ones: a
    // recording plays where it was made.
    let without_vp9 = encoders(
        &present,
        |codec| codec != VideoCodec::Vp9,
        Some(VideoCodec::Vp9),
    )
    .into_iter()
    .map(|chosen| chosen.row.encoder.element)
    .collect::<Vec<_>>();
    assert_eq!(
        without_vp9,
        ["vah264lpenc", "vaav1enc", "svtav1enc", "vp9enc"]
    );
}

#[test]
fn a_person_chooses_among_the_codecs_the_machine_records_and_plays() {
    let present = machine_of(
        consented(&["vah264lpenc", "vah264enc", "vaav1enc"])
            .into_iter()
            .collect(),
    );
    assert_eq!(
        choices(&present, |_| true),
        [VideoCodec::H264, VideoCodec::Av1, VideoCodec::Vp9]
    );
    assert_eq!(
        choices(&present, |codec| codec == VideoCodec::Av1),
        [VideoCodec::Av1]
    );
    assert_eq!(
        choices(machine_of(FREE.iter().copied().collect()), |_| false),
        []
    );
}

#[test]
fn what_the_journal_is_told_names_the_codec_the_sound_the_container_and_who_encodes() {
    let card = Chosen {
        row: row("vah264lpenc"),
        plays: true,
    };
    assert_eq!(
        card.said(Some(SoundCodec::Aac)),
        "a video: H.264 and AAC in MP4, encoded by vah264lpenc on the graphics processor"
    );
    let processor = Chosen {
        row: row("vp9enc"),
        plays: false,
    };
    assert_eq!(
        processor.said(Some(SoundCodec::Opus)),
        "a video: VP9 and Opus in WebM, encoded by vp9enc on the processor, which no decoder \
         this machine plays with takes"
    );
    assert_eq!(
        card.said(None),
        "a video: H.264 in MP4, encoded by vah264lpenc on the graphics processor"
    );
    // A reader of the journal finds the row the line names among the
    // lines the table makes, every row with every sound and none.
    assert_eq!(heard(&card.said(Some(SoundCodec::Aac))), Some(card));
    assert_eq!(heard(&processor.said(None)), Some(processor));
    for row in ROWS {
        for plays in [true, false] {
            let chosen = Chosen { row, plays };
            for sound in SoundCodec::ALL.map(Some).into_iter().chain([None]) {
                assert_eq!(heard(&chosen.said(sound)), Some(chosen));
            }
        }
    }
    assert_eq!(
        heard("a video: H.264 in MP4, encoded by x264enc on the processor"),
        None
    );
    assert_eq!(heard(&card.failed("not negotiated", &processor)), None);
    assert_eq!(
        card.failed("not negotiated", &processor),
        "a video by vah264lpenc failed before its first frame (not negotiated): it is recorded \
         by vp9enc instead"
    );
}

#[test]
fn the_bit_rate_is_the_step_s_bits_for_every_pixel_of_every_frame() {
    let at = frames(30, 1);
    let pixels_a_second = 1280 * 720 * 30;
    for codec in VideoCodec::ALL {
        for step in Step::ALL {
            let expected = (pixels_a_second * u64::from(millibits(codec, step))).div_ceil(1000);
            let got = u64::from(bitrate(codec, step, &at));
            assert!(got.abs_diff(expected) <= 1, "{codec:?} {step:?}");
        }
    }
    assert_eq!(bitrate(VideoCodec::Vp9, Step::Standard, &frames(30, 0)), 0);
    let huge = Frames {
        width: u32::MAX,
        height: u32::MAX,
        frames: u32::MAX,
        seconds: 1,
    };
    assert_eq!(bitrate(VideoCodec::H264, Step::Best, &huge), u32::MAX);
}

/// A recording by `element` of 1280 by 720 at 30 frames a second, at the
/// standard steps, on four processors.
fn standard(element: &str) -> Recording {
    let row = row(element);
    Recording::new(
        row,
        row.sound(true),
        (Step::Standard, Step::Standard),
        &frames(30, 1),
        4,
    )
}

#[test]
fn each_library_s_encoder_is_set_in_its_own_terms_at_its_bit_rate() {
    let vp9 = standard("vp9enc");
    assert_eq!(
        vp9.settings(),
        pairs(&[
            ("deadline", "1"),
            ("cpu-used", "8"),
            ("row-mt", "true"),
            ("threads", "4"),
            ("target-bitrate", &vp9.bitrate.to_string()),
            ("keyframe-max-dist", "60"),
        ])
    );
    let av1 = standard("svtav1enc");
    assert_eq!(
        av1.settings(),
        pairs(&[
            ("preset", &AV1_RECORDING_PRESET.to_string()),
            ("target-bitrate", &av1.bitrate.div_ceil(1000).to_string()),
            ("intra-period-length", "60"),
        ])
    );
    assert_eq!(AV1_RECORDING_PRESET, 11);
    for element in [
        "vah264lpenc",
        "vah264enc",
        "vaav1lpenc",
        "vaav1enc",
        "vavp9lpenc",
        "vavp9enc",
    ] {
        let card = standard(element);
        assert_eq!(
            card.settings(),
            pairs(&[
                ("bitrate", &card.bitrate.div_ceil(1000).to_string()),
                ("key-int-max", "60")
            ]),
            "{element}"
        );
    }
}

#[test]
fn a_recording_s_sound_is_set_at_its_own_step_and_its_muxer_for_a_cut() {
    let row = row("vah264enc");
    let video = Recording::new(
        row,
        SoundCodec::Aac,
        (Step::Best, Step::Smallest),
        &frames(30, 1),
        4,
    );
    assert_eq!(video.sound_settings(), pairs(&[("bitrate", "64000")]));
    assert_eq!(
        video.muxer_settings(),
        pairs(&[("fragment-duration", "1000")])
    );
    assert_eq!(
        (video.container(), video.unit()),
        (Container::Mp4, Unit::Graphics)
    );
}

#[test]
fn settings_stay_within_each_encoder_s_bounds() {
    let mut huge = standard("vp9enc");
    huge.bitrate = u32::MAX;
    huge.context.keyframe_distance = u32::MAX;
    assert_eq!(
        &huge.settings()[4..],
        pairs(&[
            ("target-bitrate", "2147483647"),
            ("keyframe-max-dist", "2147483647")
        ])
    );
    huge.row = row("svtav1enc");
    assert_eq!(
        huge.settings(),
        pairs(&[
            ("preset", "11"),
            ("target-bitrate", "100000"),
            ("intra-period-length", "2147483647"),
        ])
    );
    huge.row = row("vah264enc");
    assert_eq!(
        huge.settings(),
        pairs(&[("bitrate", "2048000"), ("key-int-max", "1024")])
    );
    assert_eq!(VA_KEYFRAME_DISTANCE, 1024);
    assert_eq!(VA_MAXIMUM_KILOBITS, 2_048_000);
}

#[test]
fn a_video_is_encoded_on_one_to_eight_threads() {
    let threads = |processors| {
        Recording::new(
            row("vp9enc"),
            SoundCodec::Opus,
            (Step::Standard, Step::Standard),
            &frames(30, 1),
            processors,
        )
        .context
        .threads
    };
    assert_eq!([0, 1, 2, 8, 9, 64].map(threads), [1, 1, 2, 8, 8, 8]);
    assert_eq!(MAXIMUM_THREADS, 8);
}

#[test]
fn a_key_frame_comes_every_two_seconds_at_least_every_frame() {
    let distance = |frames: Frames| {
        Recording::new(
            row("vp9enc"),
            SoundCodec::Opus,
            (Step::Standard, Step::Standard),
            &frames,
            4,
        )
        .context
        .keyframe_distance
    };
    assert_eq!(KEYFRAME_SECONDS, 2);
    assert_eq!(distance(frames(15, 1)), 30);
    assert_eq!(distance(frames(30_000, 1001)), 60);
    assert_eq!(distance(frames(1, 3)), 1);
    assert_eq!(distance(frames(30, 0)), 1);
    assert_eq!(distance(frames(0, 1)), 1);
    assert_eq!(distance(frames(u32::MAX, 1)), u32::MAX);
}

#[test]
fn a_minute_takes_the_picture_s_and_the_sound_s_bits_for_sixty_seconds() {
    let video = standard("vp9enc");
    let silent = u64::from(video.bitrate) * 60 / 8;
    assert_eq!(video.bytes_a_minute(false), silent);
    assert_eq!(video.bytes_a_minute(true), silent + 96_000 * 60 / 8);
    // A rate past the encoder's bound is reckoned at the bound it is held
    // to: SVT-AV1's 100 megabits (boundary).
    let mut fast = standard("svtav1enc");
    fast.bitrate = 150_000_000;
    assert_eq!(fast.bytes_a_minute(false), 100_000_000 * 60 / 8);
    fast.bitrate = 99_000_000;
    assert_eq!(fast.bytes_a_minute(false), 99_000_000 * 60 / 8);
}

#[test]
fn a_capture_s_media_type_is_its_format_s_and_any_other_file_has_none() {
    assert_eq!(media_type("jpeg"), Some("image/jpeg"));
    assert_eq!(media_type("png"), Some("image/png"));
    assert_eq!(media_type("webm"), Some("video/webm"));
    assert_eq!(media_type("mp4"), Some("video/mp4"));
    for other in ["jpg", "JPEG", "MP4", "mkv", "txt", ""] {
        assert_eq!(media_type(other), None, "{other}");
    }
}

/// A machine: the elements it has, of every element the table and the
/// sound name, and the codecs it plays.
fn machines() -> impl Strategy<Value = (BTreeSet<&'static str>, BTreeSet<VideoCodec>)> {
    let elements: Vec<&'static str> = ROWS
        .iter()
        .flat_map(Row::needs)
        .chain(["avenc_aac", "opusenc"])
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    (
        proptest::sample::subsequence(elements.clone(), 0..=elements.len()),
        proptest::sample::subsequence(VideoCodec::ALL.to_vec(), 0..=VideoCodec::ALL.len()),
    )
        .prop_map(|(elements, codecs)| {
            (elements.into_iter().collect(), codecs.into_iter().collect())
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Over generated machines and wishes: only rows whose every element is
    /// present are named, each once; the card's before the processor's of
    /// the same codec; the played before the unplayed, the wanted codec
    /// first in each; and every codec offered to choose is one that
    /// records and plays.
    #[test]
    fn the_rows_named_are_present_once_each_and_in_the_promised_order(
        (elements, played) in machines(),
        wanted in proptest::option::of(proptest::sample::select(VideoCodec::ALL.to_vec())),
    ) {
        let present = |element: &str| elements.contains(element);
        let tried = encoders(present, |codec| played.contains(&codec), wanted);
        let mut seen = BTreeSet::new();
        for chosen in &tried {
            prop_assert!(chosen.row.needs().iter().all(|element| present(element)));
            prop_assert!(seen.insert(chosen.row.encoder.element));
            prop_assert_eq!(chosen.plays, played.contains(&chosen.row.encoder.codec));
        }
        let expected = ROWS
            .iter()
            .filter(|row| row.needs().iter().all(|element| present(element)))
            .count();
        prop_assert_eq!(tried.len(), expected);
        let rank = |chosen: &Chosen| {
            (
                !chosen.plays,
                Some(chosen.row.encoder.codec) != wanted,
                ROWS.iter().position(|row| *row == chosen.row),
            )
        };
        prop_assert!(tried.windows(2).all(|pair| rank(&pair[0]) < rank(&pair[1])));
        for codec in choices(present, |codec| played.contains(&codec)) {
            prop_assert!(played.contains(&codec));
            prop_assert!(tried.iter().any(|chosen| chosen.row.encoder.codec == codec));
        }
    }

    /// A higher step never records a smaller file: the bit rate is
    /// monotone in the step at every size and rate (metamorphic).
    #[test]
    fn a_higher_step_never_records_fewer_bits(
        width in 1_u32..8192,
        height in 1_u32..8192,
        rate in 1_u32..240,
    ) {
        let at = Frames { width, height, frames: rate, seconds: 1 };
        for codec in VideoCodec::ALL {
            let rates: Vec<u32> = Step::ALL.iter().map(|step| bitrate(codec, *step, &at)).collect();
            prop_assert!(rates.windows(2).all(|pair| pair[0] <= pair[1]), "{:?} {:?}", codec, rates);
        }
    }
}
