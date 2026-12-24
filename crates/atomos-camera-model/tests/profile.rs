// SPDX-License-Identifier: GPL-3.0-or-later

//! What a capture is encoded as: upstream's JPEG or a lossless PNG, and a
//! video by the first encoder of the one table the machine has and plays
//! -- every combination of the project's consent to patent-pool formats,
//! the graphics processor's encoders and the machine's decoders -- with
//! its settings from the mode and the machine.

use std::collections::BTreeSet;

use atomos_camera_model::mode::{self, Choice, Encoding, Rate};
use atomos_camera_model::path::Unit;
use atomos_camera_model::profile::{
    AV1_PRESET, Chosen, Codec, Container, ENCODERS, Encoder, KEYFRAME_SECONDS, Library,
    MAXIMUM_THREADS, MP4_FRAGMENT_MILLISECONDS, PICTURE, POST_PROCESSOR, Picture, PictureFormat,
    Sound, VA_KEYFRAME_DISTANCE, VA_MAXIMUM_KILOBITS, Video, bitrate, encoder, encoders,
    media_type, video,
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
fn a_picture_format_is_read_from_its_nick_and_any_other_is_the_default() {
    assert_eq!(PictureFormat::ALL.map(PictureFormat::word), ["jpeg", "png"]);
    for format in PictureFormat::ALL {
        assert_eq!(PictureFormat::of(format.word()), format);
    }
    assert_eq!(PictureFormat::of("heic"), PictureFormat::Jpeg);
    // SVT-AV1 2.3.0 maps 12 to 11, its fastest (measurement 0185).
    assert_eq!(AV1_PRESET, 11);
}

/// The table's encoder whose element is `element`.
fn row(element: &str) -> Encoder {
    ENCODERS
        .into_iter()
        .find(|encoder| encoder.element == element)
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

/// The elements a card's VA-API driver adds with the consent, as
/// `GStreamer` registers them for each codec it encodes: the post-processor
/// and the encoders `card` names.
fn card<'a>(card: &'a [&'a str]) -> impl Iterator<Item = &'a str> {
    card.iter().copied().chain([POST_PROCESSOR])
}

/// Whether `element` is one of `elements`.
fn of(elements: BTreeSet<&str>) -> impl Fn(&str) -> bool {
    move |element| elements.contains(element)
}

#[test]
fn the_table_prefers_the_card_and_on_it_h264_then_av1_then_vp9_then_libvpx_then_svt_av1() {
    let table: Vec<(&str, Codec, Library, Container, Unit)> = ENCODERS
        .iter()
        .map(|encoder| {
            (
                encoder.element,
                encoder.codec,
                encoder.library,
                encoder.container,
                encoder.library.unit(),
            )
        })
        .collect();
    let card =
        |element, codec, container| (element, codec, Library::VaApi, container, Unit::Graphics);
    assert_eq!(
        table,
        [
            card("vah264lpenc", Codec::H264, Container::Mp4),
            card("vah264enc", Codec::H264, Container::Mp4),
            card("vaav1lpenc", Codec::Av1, Container::WebM),
            card("vaav1enc", Codec::Av1, Container::WebM),
            card("vavp9lpenc", Codec::Vp9, Container::WebM),
            card("vavp9enc", Codec::Vp9, Container::WebM),
            (
                "vp9enc",
                Codec::Vp9,
                Library::Libvpx,
                Container::WebM,
                Unit::Processor
            ),
            (
                "svtav1enc",
                Codec::Av1,
                Library::SvtAv1,
                Container::WebM,
                Unit::Processor
            ),
        ]
    );
    // Each needs its element, its parser, its muxer and on the card the
    // post-processor.
    assert_eq!(
        row("vah264lpenc").needs(),
        ["vah264lpenc", "h264parse", "mp4mux", "vapostproc"]
    );
    assert_eq!(
        row("vaav1enc").needs(),
        ["vaav1enc", "av1parse", "webmmux", "vapostproc"]
    );
    assert_eq!(
        row("vavp9enc").needs(),
        ["vavp9enc", "webmmux", "vapostproc"]
    );
    assert_eq!(row("vp9enc").needs(), ["vp9enc", "webmmux"]);
    assert_eq!(
        row("svtav1enc").needs(),
        ["svtav1enc", "av1parse", "webmmux"]
    );
}

#[test]
fn codecs_and_containers_name_their_caps_parsers_muxers_and_files() {
    assert_eq!(
        Codec::ALL.map(Codec::caps),
        ["video/x-h264", "video/x-av1", "video/x-vp9"]
    );
    assert_eq!(
        Codec::ALL.map(Codec::parser),
        [Some("h264parse"), Some("av1parse"), None]
    );
    assert_eq!(Codec::ALL.map(Codec::named), ["H.264", "AV1", "VP9"]);
    assert_eq!(Container::ALL.map(Container::muxer), ["mp4mux", "webmmux"]);
    assert_eq!(Container::ALL.map(Container::extension), ["mp4", "webm"]);
    assert_eq!(
        Container::ALL.map(Container::media_type),
        ["video/mp4", "video/webm"]
    );
    assert_eq!(Container::ALL.map(Container::named), ["MP4", "WebM"]);
    assert_eq!(Container::Mp4.settings(), [("fragment-duration", "1000")]);
    assert_eq!(MP4_FRAGMENT_MILLISECONDS, "1000");
    assert_eq!(Container::WebM.settings(), [("offset-to-zero", "true")]);
    assert_eq!(
        [Sound::Aac, Sound::Opus].map(Sound::encoder),
        ["avenc_aac", "opusenc"]
    );
    assert_eq!([Sound::Aac, Sound::Opus].map(Sound::named), ["AAC", "Opus"]);
}

#[test]
fn mp4_s_sound_is_aac_where_the_machine_encodes_it_and_opus_otherwise_webm_s_opus() {
    let everything = |_: &str| true;
    let nothing = |_: &str| false;
    assert_eq!(Container::Mp4.sound(everything), Sound::Aac);
    assert_eq!(Container::Mp4.sound(nothing), Sound::Opus);
    assert_eq!(Container::WebM.sound(everything), Sound::Opus);
    assert_eq!(Container::WebM.sound(nothing), Sound::Opus);
}

/// What the table chooses on a machine with the elements `elements`
/// playing the codecs `played`: the encoder's element, and whether it
/// plays.
fn chosen(elements: &[&str], played: &[Codec]) -> Option<(&'static str, bool)> {
    let present = of(elements.iter().copied().collect());
    encoder(present, |codec| played.contains(&codec))
        .map(|chosen| (chosen.encoder.element, chosen.plays))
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

#[test]
fn with_the_consent_a_card_that_encodes_h264_records_h264_in_mp4_low_power_first() {
    let decoders = [Codec::H264, Codec::Av1, Codec::Vp9];
    let every = ["vah264lpenc", "vah264enc", "vaav1enc", "vavp9enc"];
    assert_eq!(
        chosen(&consented(&every), &decoders),
        Some(("vah264lpenc", true))
    );
    // A card without the low-power entry point (most of AMD's).
    assert_eq!(
        chosen(&consented(&["vah264enc", "vavp9enc"]), &decoders),
        Some(("vah264enc", true))
    );
}

#[test]
fn with_the_consent_a_card_without_h264_records_av1_then_vp9_on_the_card() {
    let decoders = [Codec::H264, Codec::Av1, Codec::Vp9];
    assert_eq!(
        chosen(&consented(&["vaav1enc", "vavp9enc"]), &decoders),
        Some(("vaav1enc", true))
    );
    assert_eq!(
        chosen(&consented(&["vaav1lpenc", "vaav1enc"]), &decoders),
        Some(("vaav1lpenc", true))
    );
    assert_eq!(
        chosen(&consented(&["vavp9lpenc", "vavp9enc"]), &decoders),
        Some(("vavp9lpenc", true))
    );
    assert_eq!(
        chosen(&consented(&["vavp9enc"]), &decoders),
        Some(("vavp9enc", true))
    );
}

#[test]
fn with_the_consent_a_card_that_encodes_nothing_records_vp9_by_libvpx() {
    // FFmpeg plays VP9 with the consent: libvpx records, and it plays.
    assert_eq!(
        chosen(&consented(&[]), &[Codec::H264, Codec::Av1, Codec::Vp9]),
        Some(("vp9enc", true))
    );
}

#[test]
fn a_card_s_encoder_without_the_post_processor_or_the_parser_is_passed_over() {
    let decoders = [Codec::H264, Codec::Av1, Codec::Vp9];
    let without = |left_out: &str| -> Vec<&str> {
        consented(&["vah264lpenc"])
            .into_iter()
            .filter(|element| *element != left_out)
            .collect()
    };
    assert_eq!(
        chosen(&without(POST_PROCESSOR), &decoders),
        Some(("vp9enc", true))
    );
    assert_eq!(
        chosen(&without("h264parse"), &decoders),
        Some(("vp9enc", true))
    );
    assert_eq!(
        chosen(&without("mp4mux"), &decoders),
        Some(("vp9enc", true))
    );
}

#[test]
fn without_the_consent_the_machine_records_vp9_by_libvpx_and_plays_it_only_where_a_decoder_is_ranked()
 {
    // Debian's base and good sets alone: libvpx encodes, and its decoder
    // is ranked out of every player (R22.18), so nothing here plays it.
    assert_eq!(chosen(FREE, &[]), Some(("vp9enc", false)));
    // Were a decoder of VP9 ranked to play, it plays.
    assert_eq!(chosen(FREE, &[Codec::Vp9]), Some(("vp9enc", true)));
    // AV1 played does not help: no AV1 encoder comes without the consent.
    assert_eq!(chosen(FREE, &[Codec::Av1]), Some(("vp9enc", false)));
}

#[test]
fn where_vp9_does_not_play_and_av1_does_svt_av1_records() {
    let elements: Vec<&str> = FREE
        .iter()
        .copied()
        .chain(["svtav1enc", "av1parse"])
        .collect();
    assert_eq!(chosen(&elements, &[Codec::Av1]), Some(("svtav1enc", true)));
    assert_eq!(
        chosen(&elements, &[Codec::Av1, Codec::Vp9]),
        Some(("vp9enc", true)),
        "VP9 by libvpx before SVT-AV1 where both play"
    );
}

#[test]
fn a_card_whose_codec_does_not_play_here_gives_way_to_one_that_does() {
    // H.264 encoded on the card, played by nothing: AV1 on the card, played.
    assert_eq!(
        chosen(&consented(&["vah264enc", "vaav1enc"]), &[Codec::Av1]),
        Some(("vaav1enc", true))
    );
    // Nothing that plays: the first encodable, said as not played.
    assert_eq!(
        chosen(&consented(&["vah264enc"]), &[]),
        Some(("vah264enc", false))
    );
}

#[test]
fn a_machine_without_any_encoder_records_no_video() {
    assert_eq!(chosen(&[], &[Codec::Vp9]), None);
    assert_eq!(chosen(&["opusenc", "webmmux"], &Codec::ALL), None);
}

#[test]
fn what_the_journal_is_told_names_the_codec_the_sound_the_container_and_who_encodes() {
    let card = Chosen {
        encoder: row("vah264lpenc"),
        plays: true,
    };
    assert_eq!(
        card.said(Some(Sound::Aac)),
        "a video: H.264 and AAC in MP4, encoded by vah264lpenc on the graphics processor"
    );
    let processor = Chosen {
        encoder: row("vp9enc"),
        plays: false,
    };
    assert_eq!(
        processor.said(Some(Sound::Opus)),
        "a video: VP9 and Opus in WebM, encoded by vp9enc on the processor, which no decoder \
         this machine plays with takes"
    );
    assert_eq!(
        card.said(None),
        "a video: H.264 in MP4, encoded by vah264lpenc on the graphics processor"
    );
}

#[test]
fn a_video_its_encoder_failed_before_its_first_frame_names_why_and_the_next() {
    let card = Chosen {
        encoder: row("vah264lpenc"),
        plays: true,
    };
    let processor = Chosen {
        encoder: row("vp9enc"),
        plays: true,
    };
    assert_eq!(
        card.failed("not negotiated", &processor),
        "a video by vah264lpenc failed before its first frame (not negotiated): it is recorded \
         by vp9enc instead"
    );
}

#[test]
fn h264_takes_half_as_much_again_as_vp9_and_av1_at_the_same_mode() {
    let at = choice(rate(30, 1));
    assert_eq!(mode::bitrate(&at), 2_764_800);
    assert_eq!(bitrate(Codec::Vp9, &at), 2_764_800);
    assert_eq!(bitrate(Codec::Av1, &at), 2_764_800);
    assert_eq!(bitrate(Codec::H264, &at), 4_147_200);
    let huge = Choice {
        width: u32::MAX,
        height: u32::MAX,
        ..choice(rate(u32::MAX, 1))
    };
    assert_eq!(bitrate(Codec::H264, &huge), u32::MAX);
}

#[test]
fn a_video_is_its_encoder_s_at_the_codec_s_bit_rate() {
    assert_eq!(
        video(row("vp9enc"), Sound::Opus, &choice(rate(30, 1)), 4),
        Video {
            encoder: row("vp9enc"),
            sound: Sound::Opus,
            bitrate: 2_764_800,
            threads: 4,
            keyframe_distance: 60,
        }
    );
    assert_eq!(KEYFRAME_SECONDS, 2);
    let h264 = video(row("vah264enc"), Sound::Aac, &choice(rate(30, 1)), 4);
    assert_eq!(
        (h264.container(), h264.bitrate, h264.sound),
        (Container::Mp4, 4_147_200, Sound::Aac)
    );
}

/// `expected` as [`Video::settings`] gives settings.
fn pairs(expected: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
    expected
        .iter()
        .map(|(name, value)| (*name, (*value).to_owned()))
        .collect()
}

#[test]
fn each_library_s_encoder_is_set_in_its_own_terms() {
    let at = choice(rate(30, 1));
    assert_eq!(
        video(row("vp9enc"), Sound::Opus, &at, 4).settings(),
        pairs(&[
            ("deadline", "1"),
            ("cpu-used", "8"),
            ("row-mt", "true"),
            ("threads", "4"),
            ("target-bitrate", "2764800"),
            ("keyframe-max-dist", "60"),
        ])
    );
    assert_eq!(
        video(row("svtav1enc"), Sound::Opus, &at, 4).settings(),
        pairs(&[
            ("preset", "11"),
            ("target-bitrate", "2765"),
            ("intra-period-length", "60"),
        ])
    );
    for element in ["vah264lpenc", "vah264enc"] {
        assert_eq!(
            video(row(element), Sound::Aac, &at, 4).settings(),
            pairs(&[("bitrate", "4148"), ("key-int-max", "60")]),
            "{element}"
        );
    }
    for element in ["vaav1lpenc", "vaav1enc", "vavp9lpenc", "vavp9enc"] {
        assert_eq!(
            video(row(element), Sound::Opus, &at, 4).settings(),
            pairs(&[("bitrate", "2765"), ("key-int-max", "60")]),
            "{element}"
        );
    }
}

#[test]
fn settings_stay_within_each_encoder_s_bounds() {
    let mut huge = video(row("vp9enc"), Sound::Opus, &choice(rate(30, 1)), 4);
    huge.bitrate = u32::MAX;
    huge.keyframe_distance = u32::MAX;
    assert_eq!(
        &huge.settings()[4..],
        pairs(&[
            ("target-bitrate", "2147483647"),
            ("keyframe-max-dist", "2147483647")
        ])
    );
    huge.encoder = row("svtav1enc");
    assert_eq!(
        huge.settings(),
        pairs(&[
            ("preset", "11"),
            ("target-bitrate", "100000"),
            ("intra-period-length", "2147483647"),
        ])
    );
    huge.encoder = row("vah264enc");
    assert_eq!(
        huge.settings(),
        pairs(&[("bitrate", "2048000"), ("key-int-max", "1024")])
    );
    assert_eq!(VA_KEYFRAME_DISTANCE, 1024);
    assert_eq!(VA_MAXIMUM_KILOBITS, 2_048_000);
}

#[test]
fn a_video_is_encoded_on_one_to_eight_threads() {
    let threads =
        |processors| video(row("vp9enc"), Sound::Opus, &choice(rate(30, 1)), processors).threads;
    assert_eq!([0, 1, 2, 8, 9, 64].map(threads), [1, 1, 2, 8, 8, 8]);
    assert_eq!(MAXIMUM_THREADS, 8);
}

#[test]
fn a_key_frame_comes_every_two_seconds_at_least_every_frame() {
    let distance =
        |rate: Rate| video(row("vp9enc"), Sound::Opus, &choice(rate), 4).keyframe_distance;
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
    assert_eq!(media_type("jpeg"), Some("image/jpeg"));
    assert_eq!(media_type("png"), Some("image/png"));
    assert_eq!(media_type("webm"), Some("video/webm"));
    assert_eq!(media_type("mp4"), Some("video/mp4"));
    for other in ["jpg", "JPEG", "MP4", "mkv", "txt", ""] {
        assert_eq!(media_type(other), None, "{other}");
    }
}

#[test]
fn the_encoders_are_tried_the_played_first_in_the_table_s_order_then_the_unplayed() {
    let present = of(consented(&["vah264enc", "vaav1enc"]).into_iter().collect());
    let tried: Vec<(&str, bool)> = encoders(present, |codec| codec != Codec::H264)
        .into_iter()
        .map(|chosen| (chosen.encoder.element, chosen.plays))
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
    assert_eq!(encoders(|_| false, |_| true), []);
}
