// SPDX-License-Identifier: Apache-2.0

//! The encoders of each codec: their order, the card first (convertdesign
//! §8.2: `vah264enc` then `x264enc`, `vah265enc` then `x265enc`, `vaav1enc`
//! then `svtav1enc`, VP9's card then libvpx), the encoders a machine has for
//! a purpose as a property over generated machines, and each encoder's
//! settings at every step, in its own terms.

#[path = "common/settings.rs"]
mod settings;

use std::collections::BTreeSet;

use atomos_encoding::codec::{Consent, Purpose, SoundCodec, VideoCodec};
use atomos_encoding::encoder::{
    AV1_CONVERTING_PRESET, Context, Control, Library, POST_PROCESSOR, VIDEO_ENCODERS, VideoEncoder,
    available, card_quality, constant_quality_mode,
};
use atomos_encoding::explanation::Work;
use atomos_encoding::step::{self, Step};
use atomos_encoding::unit::Unit;
use proptest::prelude::*;

use settings::pairs;

/// The encoders of `codec` in their order, by element.
fn encoders_of(codec: VideoCodec) -> Vec<&'static str> {
    VIDEO_ENCODERS
        .iter()
        .filter(|encoder| encoder.codec == codec)
        .map(|encoder| encoder.element)
        .collect()
}

#[test]
fn each_codec_s_encoders_are_the_card_s_low_power_then_the_card_s_then_the_processor_s() {
    assert_eq!(
        encoders_of(VideoCodec::H264),
        ["vah264lpenc", "vah264enc", "x264enc"]
    );
    assert_eq!(
        encoders_of(VideoCodec::Hevc),
        ["vah265lpenc", "vah265enc", "x265enc"]
    );
    assert_eq!(
        encoders_of(VideoCodec::Av1),
        ["vaav1lpenc", "vaav1enc", "svtav1enc"]
    );
    assert_eq!(
        encoders_of(VideoCodec::Vp9),
        ["vavp9lpenc", "vavp9enc", "vp9enc"]
    );
    for encoder in VIDEO_ENCODERS {
        let card = encoder.element.starts_with("va");
        assert_eq!(
            encoder.library == Library::VaApi,
            card,
            "{}",
            encoder.element
        );
        assert_eq!(
            encoder.unit(),
            if card {
                Unit::Graphics
            } else {
                Unit::Processor
            }
        );
    }
}

#[test]
fn sound_codecs_are_encoded_by_ffmpeg_s_aac_and_the_free_encoders() {
    assert_eq!(
        SoundCodec::ALL.map(SoundCodec::encoder),
        ["avenc_aac", "opusenc", "lamemp3enc", "flacenc", "vorbisenc"]
    );
}

#[test]
fn the_work_is_the_card_s_or_the_processor_s_by_the_library() {
    assert_eq!(
        [
            Library::VaApi,
            Library::X264,
            Library::X265,
            Library::SvtAv1,
            Library::Libvpx
        ]
        .map(Library::work),
        [
            Work::Graphics,
            Work::Moderate,
            Work::Heavy,
            Work::Heavy,
            Work::Moderate
        ]
    );
}

/// A context of four threads, a key frame every 60 frames, and the card's
/// modes `modes`.
fn context(modes: &[&str]) -> Context {
    Context {
        threads: 4,
        keyframe_distance: 60,
        rate_controls: modes.iter().map(|mode| (*mode).to_owned()).collect(),
    }
}

/// The encoder whose element is `element`.
fn encoder(element: &str) -> VideoEncoder {
    VIDEO_ENCODERS
        .into_iter()
        .find(|encoder| encoder.element == element)
        .unwrap_or_else(|| panic!("{element} is in the table"))
}

#[test]
fn at_a_constant_quality_each_processor_s_encoder_takes_the_step_s_rate_factor() {
    let at =
        |element, step| encoder(element).settings(step, Control::ConstantQuality, &context(&[]));
    assert_eq!(
        at("x264enc", Step::Standard),
        Some(pairs(&[
            ("speed-preset", "medium"),
            ("pass", "qual"),
            ("quantizer", &step::X264_RATE_FACTOR[2].to_string()),
            ("key-int-max", "60"),
        ]))
    );
    assert_eq!(
        at("x265enc", Step::Best),
        Some(pairs(&[
            ("speed-preset", "medium"),
            (
                "option-string",
                &format!("crf={}", step::X265_RATE_FACTOR[4])
            ),
            ("key-int-max", "60"),
        ]))
    );
    assert_eq!(
        at("svtav1enc", Step::Smallest),
        Some(pairs(&[
            ("preset", &AV1_CONVERTING_PRESET.to_string()),
            ("crf", &step::SVT_AV1_RATE_FACTOR[0].to_string()),
            ("intra-period-length", "60"),
        ]))
    );
    // VP9 is never converted to.
    assert_eq!(at("vp9enc", Step::Standard), None);
}

#[test]
fn at_a_bit_rate_x264_and_x265_run_fast_with_zero_latency() {
    let at = |element| {
        encoder(element).settings(Step::Standard, Control::BitRate(4_000_500), &context(&[]))
    };
    assert_eq!(
        at("x264enc"),
        Some(pairs(&[
            ("speed-preset", "veryfast"),
            ("tune", "zerolatency"),
            ("threads", "4"),
            ("bitrate", "4001"),
            ("key-int-max", "60"),
        ]))
    );
    assert_eq!(
        at("x265enc"),
        Some(pairs(&[
            ("speed-preset", "veryfast"),
            ("tune", "zerolatency"),
            ("bitrate", "4001"),
            ("key-int-max", "60"),
        ]))
    );
}

#[test]
fn a_card_holds_a_constant_quality_in_the_first_mode_its_driver_lists() {
    let card = encoder("vah264enc");
    let at = |modes: &[&str]| card.settings(Step::High, Control::ConstantQuality, &context(modes));
    let quality = step::X264_RATE_FACTOR[3].to_string();
    assert_eq!(
        at(&["cbr", "vbr", "icq", "qvbr", "cqp"]),
        Some(pairs(&[
            ("rate-control", "icq"),
            ("qpi", &quality),
            ("key-int-max", "60")
        ]))
    );
    assert_eq!(
        at(&["cbr", "cqp"]),
        Some(pairs(&[
            ("rate-control", "cqp"),
            ("qpi", &quality),
            ("qpp", &quality),
            ("qpb", &quality),
            ("key-int-max", "60")
        ]))
    );
    assert_eq!(at(&["cbr", "vbr"]), None);
    // The card's AV1 encoder has one quantiser, `qp`, on its own scale of
    // 0 to 255, in every mode (`gst-inspect-1.0 vaav1enc`, 1.26.2).
    let av1 = (4 * step::SVT_AV1_RATE_FACTOR[3]).to_string();
    for listed in [&["cqp"][..], &["icq", "cqp"][..]] {
        assert_eq!(
            encoder("vaav1enc").settings(Step::High, Control::ConstantQuality, &context(listed)),
            Some(pairs(&[
                ("rate-control", listed[0]),
                ("qp", &av1),
                ("key-int-max", "60")
            ]))
        );
    }
    assert_eq!(
        encoder("vavp9enc").settings(Step::High, Control::ConstantQuality, &context(&["cqp"])),
        None
    );
}

#[test]
fn the_card_s_constant_quality_modes_are_preferred_intel_s_first() {
    let modes =
        |listed: &[&str]| -> Vec<String> { listed.iter().map(|mode| (*mode).to_owned()).collect() };
    assert_eq!(
        constant_quality_mode(&modes(&["cqp", "qvbr", "icq"])),
        Some("icq")
    );
    assert_eq!(
        constant_quality_mode(&modes(&["cqp", "qvbr"])),
        Some("qvbr")
    );
    assert_eq!(constant_quality_mode(&modes(&["cbr", "cqp"])), Some("cqp"));
    assert_eq!(constant_quality_mode(&modes(&["cbr", "vbr"])), None);
}

#[test]
fn the_card_s_quality_is_x264_s_x265_s_and_four_times_svt_av1_s_scale() {
    for step in Step::ALL {
        let place = step.place();
        assert_eq!(
            card_quality(VideoCodec::H264, step),
            Some(step::X264_RATE_FACTOR[place])
        );
        assert_eq!(
            card_quality(VideoCodec::Hevc, step),
            Some(step::X265_RATE_FACTOR[place])
        );
        assert_eq!(
            card_quality(VideoCodec::Av1, step),
            Some(step::SVT_AV1_RATE_FACTOR[place] * 4)
        );
        assert_eq!(card_quality(VideoCodec::Vp9, step), None);
    }
}

#[test]
fn every_encoder_records_at_a_bit_rate_and_each_converting_codec_s_at_a_constant_quality() {
    for encoder in VIDEO_ENCODERS {
        for step in Step::ALL {
            assert!(
                encoder
                    .settings(step, Control::BitRate(1_000_000), &context(&[]))
                    .is_some(),
                "{}",
                encoder.element
            );
            let quality = encoder.settings(step, Control::ConstantQuality, &context(&["icq"]));
            assert_eq!(
                quality.is_some(),
                encoder.codec.serves(Purpose::Converting),
                "{}",
                encoder.element
            );
        }
    }
}

#[test]
fn each_sound_codec_is_set_at_its_step_on_its_own_scale() {
    let at = |codec: SoundCodec| -> Vec<Vec<(&'static str, String)>> {
        Step::ALL.iter().map(|step| codec.settings(*step)).collect()
    };
    let one = |property: &'static str, values: [&str; 5]| -> Vec<Vec<(&'static str, String)>> {
        values
            .iter()
            .map(|value| pairs(&[(property, value)]))
            .collect()
    };
    assert_eq!(
        at(SoundCodec::Aac),
        one("bitrate", ["64000", "96000", "128000", "192000", "256000"])
    );
    // Decision 0143's 32, 96 and 160 kilobits as Smallest, Standard, Best.
    assert_eq!(
        at(SoundCodec::Opus),
        one("bitrate", ["32000", "64000", "96000", "128000", "160000"])
    );
    // 0143's 0.2, 0.5, 0.8.
    assert_eq!(
        at(SoundCodec::Vorbis),
        one("quality", ["0.20", "0.35", "0.50", "0.65", "0.80"])
    );
    assert_eq!(at(SoundCodec::Flac), one("quality", ["8"; 5]));
    // 0143's V7, V4, V0.
    let mp3: Vec<Vec<(&'static str, String)>> = ["7", "6", "4", "2", "0"]
        .iter()
        .map(|quality| pairs(&[("target", "quality"), ("quality", quality)]))
        .collect();
    assert_eq!(at(SoundCodec::Mp3), mp3);
    assert_eq!(SoundCodec::Flac.bitrate(Step::Best), None);
    assert_eq!(SoundCodec::Opus.bitrate(Step::Standard), Some(96_000));
}

/// Verifies: R22.20. Technique: boundary. Oracle: specification.
///
/// The rate's bounds -- the smallest step's and the best's, and FLAC's,
/// which has none: a minute is sixty seconds of the rate in bits, eight to
/// a byte.
#[test]
fn a_minute_of_sound_takes_sixty_seconds_of_its_rate() {
    assert_eq!(
        SoundCodec::Opus.bytes_a_minute(Step::Smallest),
        Some(240_000)
    );
    assert_eq!(SoundCodec::Opus.bytes_a_minute(Step::Best), Some(1_200_000));
    assert_eq!(
        SoundCodec::Mp3.bytes_a_minute(Step::Standard),
        Some(1_237_500)
    );
    assert_eq!(SoundCodec::Flac.bytes_a_minute(Step::Standard), None);
    for codec in SoundCodec::ALL {
        for step in Step::ALL {
            assert_eq!(
                codec.bytes_a_minute(step),
                codec.bitrate(step).map(|bits| u64::from(bits) * 60 / 8),
                "{codec:?} at {step:?}"
            );
        }
    }
}

/// A machine's elements, of every element an encoder needs.
fn elements() -> impl Strategy<Value = BTreeSet<&'static str>> {
    let every: Vec<&'static str> = VIDEO_ENCODERS
        .iter()
        .map(|encoder| encoder.element)
        .chain(VideoCodec::ALL.iter().filter_map(|codec| codec.parser()))
        .chain([POST_PROCESSOR])
        .collect();
    proptest::sample::subsequence(every.clone(), 0..=every.len())
        .prop_map(|elements| elements.into_iter().collect())
}

#[test]
fn each_library_is_held_to_its_encoder_s_bound() {
    // Boundary values, the oracle each element's property bound in
    // `GStreamer` 1.26 (and SVT-AV1's own refusal, measurement 0366).
    assert_eq!(Library::VaApi.maximum_bits(), 2_048_000_000);
    assert_eq!(Library::X264.maximum_bits(), 2_048_000_000);
    assert_eq!(Library::X265.maximum_bits(), 100_000_000);
    assert_eq!(Library::SvtAv1.maximum_bits(), 100_000_000);
    assert_eq!(Library::Libvpx.maximum_bits(), 0x7fff_ffff);
}

#[test]
fn a_machine_s_encoders_of_a_codec_are_those_it_has_in_the_table_s_order() {
    // Example-based on three machines: a card with its post-processor, a
    // card without it, and none; VP9 serves no conversion.
    let names = |codec, purpose, elements: &[&str]| -> Vec<&'static str> {
        available(codec, purpose, |element| elements.contains(&element))
            .into_iter()
            .map(|encoder| encoder.element)
            .collect()
    };
    let card = [
        "vah264lpenc",
        "vah264enc",
        "x264enc",
        "h264parse",
        POST_PROCESSOR,
    ];
    assert_eq!(
        names(VideoCodec::H264, Purpose::Converting, &card),
        ["vah264lpenc", "vah264enc", "x264enc"]
    );
    assert_eq!(
        names(VideoCodec::H264, Purpose::Recording, &card[..4]),
        ["x264enc"]
    );
    assert_eq!(
        names(VideoCodec::H264, Purpose::Recording, &["x264enc"]),
        Vec::<&str>::new()
    );
    assert_eq!(
        names(VideoCodec::Vp9, Purpose::Recording, &["vp9enc"]),
        ["vp9enc"]
    );
    assert_eq!(
        names(VideoCodec::Vp9, Purpose::Converting, &["vp9enc"]),
        Vec::<&str>::new()
    );
}

#[test]
fn an_encoder_needs_itself_its_parser_and_on_the_card_the_post_processor() {
    // Example-based, one encoder of each shape.
    assert_eq!(
        encoder("vah264lpenc").needs(),
        ["vah264lpenc", "h264parse", POST_PROCESSOR]
    );
    assert_eq!(encoder("vavp9enc").needs(), ["vavp9enc", POST_PROCESSOR]);
    assert_eq!(encoder("svtav1enc").needs(), ["svtav1enc", "av1parse"]);
    assert_eq!(encoder("vp9enc").needs(), ["vp9enc"]);
}

#[test]
fn a_machine_offers_an_encoder_exactly_when_it_has_all_it_needs() {
    // Exhaustive over the table: with every element the encoder needs it
    // is offered, without any one of them it is not, so what a machine
    // offers and what a recording's row needs are one list.
    for listed in VIDEO_ENCODERS {
        let purpose = if listed.codec.serves(Purpose::Converting) {
            Purpose::Converting
        } else {
            Purpose::Recording
        };
        let needs = listed.needs();
        let offered = |missing: Option<&str>| {
            available(listed.codec, purpose, |element| {
                Some(element) != missing && needs.contains(&element)
            })
            .contains(&listed)
        };
        assert!(offered(None), "{}", listed.element);
        for element in &needs {
            assert!(
                !offered(Some(element)),
                "{} without {element}",
                listed.element
            );
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Over generated machines (elements x consent x codec x purpose):
    /// only encoders whose element, parser and -- on the card --
    /// post-processor are present are named, in the table's order, so the
    /// card's before the processor's; a codec that does not serve the
    /// purpose has none; and a project without the consent, whose machine
    /// has neither the card's encoders nor a patent-pool codec's (decision
    /// 0118), is offered royalty-free codecs alone.
    #[test]
    fn a_machine_offers_only_the_encoders_it_has_card_first(
        elements in elements(),
        consent in proptest::bool::ANY,
        codec in proptest::sample::select(VideoCodec::ALL.to_vec()),
        purpose in proptest::sample::select(Purpose::ALL.to_vec()),
    ) {
        let withheld = |element: &str| {
            VIDEO_ENCODERS.iter().any(|encoder| {
                encoder.element == element
                    && (encoder.library == Library::VaApi
                        || encoder.codec.consent() == Consent::PatentPool)
            })
        };
        let present = |element: &str| elements.contains(element) && (consent || !withheld(element));
        let offered = available(codec, purpose, present);
        if !codec.serves(purpose) {
            prop_assert!(offered.is_empty());
        }
        for encoder in &offered {
            prop_assert_eq!(encoder.codec, codec);
            prop_assert!(present(encoder.element));
            prop_assert!(codec.parser().is_none_or(present));
            prop_assert!(encoder.library != Library::VaApi || present(POST_PROCESSOR));
        }
        let places: Vec<usize> = offered
            .iter()
            .filter_map(|encoder| VIDEO_ENCODERS.iter().position(|known| known == encoder))
            .collect();
        prop_assert!(places.windows(2).all(|pair| pair[0] < pair[1]));
        let complete = codec.serves(purpose)
            && codec.parser().is_none_or(present)
            && VIDEO_ENCODERS.iter().any(|encoder| encoder.codec == codec && encoder.library != Library::VaApi && present(encoder.element));
        prop_assert!(!complete || offered.iter().any(|encoder| encoder.unit() == Unit::Processor));
        prop_assert!(consent || offered.iter().all(|encoder| encoder.codec.consent() == Consent::RoyaltyFree));
    }
}
