// SPDX-License-Identifier: GPL-3.0-or-later

//! A recording's encoding: the formats and steps it is offered in, the
//! one catalogue of encodings' (decision 0296); the person's choices read
//! by their words; the graph that encodes it, held to the catalogue's
//! encoder and muxer and to nothing else; and its channels.

use atomos_encoding::codec::SoundCodec;
use atomos_encoding::container::{Container, Format};
use atomos_encoding::step::Step;
use atomos_sound_recorder_model::encoding::{
    CHANNELS_FILTER, CONVERTERS, Channels, Element, Encoding, FORMATS, MP3_RATE, RECOMMENDED, STEPS,
};
use atomos_sound_recorder_model::mp3;

/// Every encoding the preferences can choose: each format at each step in
/// each layout of channels.
fn every() -> Vec<Encoding> {
    let mut every = Vec::new();
    for codec in FORMATS {
        for step in STEPS {
            for channels in Channels::ALL {
                every.push(Encoding {
                    codec,
                    step,
                    channels,
                });
            }
        }
    }
    every
}

/// Verifies: R22.20. Technique: partition. Oracle: specification.
///
/// Decision 0143's formats and steps, as convertdesign §8.2 maps them onto
/// the catalogue, its sound codecs parted into the offered and the not
/// offered: Opus, FLAC, Vorbis and MP3 in that order, AAC not offered;
/// 0143's three steps as Smallest, Standard and Best; Opus the
/// recommended format.
#[test]
fn the_formats_and_steps_offered_are_decision_0143_s_on_the_catalogue() {
    assert_eq!(
        FORMATS,
        [
            SoundCodec::Opus,
            SoundCodec::Flac,
            SoundCodec::Vorbis,
            SoundCodec::Mp3
        ]
    );
    assert!(!FORMATS.contains(&SoundCodec::Aac));
    assert_eq!(STEPS, [Step::Smallest, Step::Standard, Step::Best]);
    assert_eq!(RECOMMENDED, SoundCodec::Opus);
    assert!(FORMATS.contains(&RECOMMENDED));
}

/// Verifies: R22.20. Technique: combinatorial. Oracle: specification.
///
/// Decision 0143 point 3, its values unchanged on the catalogue's steps,
/// every format at every step: Opus 32, 96 and 160 kbit/s; Vorbis 0.2,
/// 0.5 and 0.8; LAME's V7, V4 and V0 by quality; FLAC compression level 8
/// at every step.
#[test]
fn each_step_keeps_decision_0143_s_value() {
    let at = |codec: SoundCodec| -> Vec<Vec<(&'static str, String)>> {
        STEPS
            .into_iter()
            .map(|step| {
                Encoding {
                    codec,
                    step,
                    channels: Channels::Mono,
                }
                .settings()
            })
            .collect()
    };
    let one = |name: &'static str, values: [&str; 3]| -> Vec<Vec<(&'static str, String)>> {
        values
            .into_iter()
            .map(|value| vec![(name, value.to_owned())])
            .collect()
    };
    assert_eq!(
        at(SoundCodec::Opus),
        one("bitrate", ["32000", "96000", "160000"])
    );
    assert_eq!(
        at(SoundCodec::Vorbis),
        one("quality", ["0.20", "0.50", "0.80"])
    );
    assert_eq!(at(SoundCodec::Flac), one("quality", ["8", "8", "8"]));
    assert_eq!(
        at(SoundCodec::Mp3),
        ["7", "4", "0"]
            .into_iter()
            .map(|quality| vec![
                ("target", "quality".to_owned()),
                ("quality", quality.to_owned())
            ])
            .collect::<Vec<_>>()
    );
}

/// Verifies: R22.20. Technique: combinatorial. Oracle: specification.
///
/// Decision 0296 point 6 (no `encodebin`, no bin that chooses by rank) and
/// convertdesign §8.2's encoders, every format at every step and layout:
/// the converters, the channels' filter at the layout's count, the
/// catalogue's encoder at its step's settings, and the container's muxer
/// -- `opusenc` and `vorbisenc` into `oggmux`, `flacenc` alone, and
/// `lamemp3enc` between two filters of 48 kHz, its file begun by the
/// Sound Recorder's own empty Info frame -- and nothing else.
#[test]
fn the_graph_is_the_catalogue_s_encoder_and_muxer_behind_the_converters() {
    for encoding in every() {
        let graph = encoding.graph();
        let factories: Vec<&str> = graph.iter().map(|element| element.factory).collect();
        let channels = encoding.channels.count();
        let (encoder, behind) = match encoding.codec {
            SoundCodec::Opus => ("opusenc", Some("oggmux")),
            SoundCodec::Vorbis => ("vorbisenc", Some("oggmux")),
            SoundCodec::Mp3 => ("lamemp3enc", Some("capsfilter")),
            SoundCodec::Flac => ("flacenc", None),
            SoundCodec::Aac => panic!("AAC is not offered"),
        };
        let mut expected = vec![
            "queue",
            "audiorate",
            "audioconvert",
            "audioresample",
            "capsfilter",
            encoder,
        ];
        expected.extend(behind);
        assert_eq!(factories, expected, "{encoding:?}");
        assert_eq!(encoding.encoder(), encoding.codec.encoder());
        assert_eq!(encoding.muxer(), encoding.format().container.muxer());
        let mp3 = encoding.codec == SoundCodec::Mp3;
        let caps = if mp3 {
            format!("audio/x-raw, channels=(int){channels}, rate=(int)48000")
        } else {
            format!("audio/x-raw, channels=(int){channels}")
        };
        let filter = |caps: String| Element {
            factory: CHANNELS_FILTER,
            settings: vec![("caps", caps)],
        };
        assert_eq!(graph[CONVERTERS.len()], filter(caps), "{encoding:?}");
        assert_eq!(
            graph[CONVERTERS.len() + 1].settings,
            encoding.codec.settings(encoding.step),
            "{encoding:?}"
        );
        for converter in &graph[..CONVERTERS.len()] {
            assert_eq!(converter.settings, [], "{encoding:?}");
        }
        match (mp3, graph.get(CONVERTERS.len() + 2)) {
            (true, Some(rate)) => assert_eq!(
                *rate,
                filter("audio/mpeg, rate=(int)48000".to_owned()),
                "{encoding:?}"
            ),
            (false, Some(muxer)) => assert_eq!(muxer.settings, [], "{encoding:?}"),
            (_, None) => assert_eq!(encoding.codec, SoundCodec::Flac),
        }
        assert_eq!(MP3_RATE, 48_000);
        // An MP3's file begins with its empty Info frame, at the graph's
        // rate and the layout's channels; no other format's does.
        let info = encoding.info_frame();
        assert_eq!(info.is_some(), mp3, "{encoding:?}");
        // Its samples are counted as the encoder takes them: 16-bit
        // integers, two bytes a channel.
        assert_eq!(
            encoding.sample_bytes(),
            mp3.then(|| 2 * u64::from(channels.unsigned_abs())),
            "{encoding:?}"
        );
        if let Some(info) = info {
            assert_eq!(
                Some(info),
                mp3::empty(48_000, channels.unsigned_abs()),
                "{encoding:?}"
            );
        }
    }
}

/// Verifies: R22.20. Technique: partition. Oracle: specification.
///
/// Decision 0143 point 6 (the extension), on the catalogue's formats: the
/// catalogue's sound alone in its codec's own container.
#[test]
fn a_recording_s_format_is_its_codec_alone_in_its_own_container() {
    let written: Vec<(Container, &str)> = FORMATS
        .into_iter()
        .map(|codec| {
            let format = Encoding {
                codec,
                step: Step::Standard,
                channels: Channels::Stereo,
            }
            .format();
            assert_eq!(format, Format::sound(codec));
            (format.container, format.extension())
        })
        .collect();
    assert_eq!(
        written,
        [
            (Container::Ogg, "opus"),
            (Container::Flac, "flac"),
            (Container::Ogg, "ogg"),
            (Container::Mp3, "mp3"),
        ]
    );
}

/// Verifies: R22.20. Technique: partition. Oracle: specification.
///
/// R22.20 as decision 0296 amends it (by default the format the purpose
/// needs) and the catalogue's recommended step. The classes of a
/// setting's word -- each offered format's and step's, `automatic`, a
/// word of the catalogue's not offered (AAC's, a step outside the three),
/// a word no choice has: a word offered chooses its choice, every other
/// leaves it to the machine, Opus at Standard.
#[test]
fn a_word_chooses_its_format_and_step_and_any_other_leaves_them_to_the_machine() {
    for codec in FORMATS {
        for step in STEPS {
            assert_eq!(
                Encoding::chosen(codec.word(), step.word(), Channels::Mono),
                Encoding {
                    codec,
                    step,
                    channels: Channels::Mono
                }
            );
        }
    }
    for (format, quality) in [
        ("automatic", "automatic"),
        ("wav", "speech"),
        ("aac", "small"),
        ("aac", "high"),
        ("", ""),
        ("Opus", "Standard"),
    ] {
        assert_eq!(
            Encoding::chosen(format, quality, Channels::Stereo),
            Encoding {
                codec: SoundCodec::Opus,
                step: Step::Standard,
                channels: Channels::Stereo
            },
            "{format} {quality}"
        );
    }
}

/// Verifies: R22.20. Technique: exhaustive. Oracle: specification.
///
/// Each layout counts its channels; stereo by default (decision 0143).
#[test]
fn every_channel_layout_counts_its_channels() {
    assert_eq!(Channels::ALL.map(Channels::count), [2, 1]);
    assert_eq!(Channels::default(), Channels::Stereo);
}

/// Verifies: R22.20. Technique: boundary. Oracle: specification.
///
/// Decision 0143: two channels where the microphone has two, one voice
/// for any other count -- none, one, three, an array's four -- and for
/// none known.
#[test]
fn the_channels_follow_the_microphone_s_count() {
    assert_eq!(Channels::of_device(Some(1)), Channels::Mono);
    assert_eq!(Channels::of_device(Some(2)), Channels::Stereo);
    assert_eq!(
        Channels::of_device(Some(4)),
        Channels::Mono,
        "an array's channels are one voice"
    );
    assert_eq!(Channels::of_device(Some(3)), Channels::Mono);
    assert_eq!(
        Channels::of_device(Some(0)),
        Channels::Mono,
        "a count of none is no count"
    );
    assert_eq!(
        Channels::of_device(None),
        Channels::Mono,
        "unknown: a voice's"
    );
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: R22.20. Technique: property. Oracle: specification.
    ///
    /// Any count, or none: a recording keeps one channel or two, two only
    /// where the microphone has two.
    #[test]
    fn a_recording_keeps_one_or_two_channels(count in proptest::option::of(proptest::prelude::any::<u32>())) {
        let kept = Channels::of_device(count).count();
        proptest::prop_assert!(kept == 1 || kept == 2);
        proptest::prop_assert_eq!(kept == 2, count == Some(2));
    }
}
