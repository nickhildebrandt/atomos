// SPDX-License-Identifier: GPL-3.0-or-later

//! The profiles and channel layouts: their caps, their content types and
//! extensions, and their channels, as upstream's table has them.

use atomos_sound_recorder_model::profile::{Channels, Profile};

#[test]
fn every_profile_is_upstream_s() {
    let table: Vec<(&str, &str, &str, &str)> = Profile::ALL
        .into_iter()
        .map(|profile| {
            (
                profile.container_caps(),
                profile.audio_caps(),
                profile.content_type(),
                profile.extension(),
            )
        })
        .collect();
    assert_eq!(
        table,
        [
            (
                "application/ogg;audio/ogg;video/ogg",
                "audio/x-vorbis",
                "audio/x-vorbis+ogg",
                "ogg"
            ),
            (
                "application/ogg",
                "audio/x-opus",
                "audio/x-opus+ogg",
                "opus"
            ),
            ("audio/x-flac", "audio/x-flac", "audio/flac", "flac"),
            (
                "audio/mpeg,mpegversion=(int)1,layer=(int)3",
                "audio/mpeg,mpegversion=(int)1,layer=(int)3",
                "audio/mpeg",
                "mp3"
            ),
        ]
    );
    assert_eq!(Profile::default(), Profile::Opus);
}

#[test]
fn a_profile_is_found_by_its_content_type() {
    for profile in Profile::ALL {
        assert_eq!(
            Profile::of_content_type(profile.content_type()),
            Some(profile)
        );
    }
    assert_eq!(Profile::of_content_type("video/mp4"), None);
}

#[test]
fn every_channel_layout_counts_its_channels() {
    assert_eq!(Channels::ALL.map(Channels::count), [2, 1]);
    assert_eq!(Channels::default(), Channels::Stereo);
}

#[test]
fn every_lossy_profile_has_three_steps_of_its_encoder_and_flac_one() {
    use atomos_sound_recorder_model::profile::{Quality, Value};
    let steps = |profile: Profile| -> Vec<String> {
        Quality::ALL
            .into_iter()
            .map(|quality| {
                let encoder = profile.encoder(quality);
                let settings: Vec<String> = encoder
                    .settings
                    .iter()
                    .map(|(name, value)| match value {
                        Value::Integer(integer) => format!("{name}={integer}"),
                        Value::Real(real) => format!("{name}={real}"),
                    })
                    .collect();
                format!("{} {}", encoder.element, settings.join(" "))
            })
            .collect()
    };
    assert_eq!(
        steps(Profile::Opus),
        [
            "opusenc bitrate=32000",
            "opusenc bitrate=96000",
            "opusenc bitrate=160000"
        ]
    );
    assert_eq!(
        steps(Profile::Vorbis),
        [
            "vorbisenc quality=0.2",
            "vorbisenc quality=0.5",
            "vorbisenc quality=0.8"
        ]
    );
    assert_eq!(
        steps(Profile::Mp3),
        [
            "lamemp3enc quality=7",
            "lamemp3enc quality=4",
            "lamemp3enc quality=0"
        ]
    );
    assert_eq!(
        steps(Profile::Flac),
        [
            "flacenc quality=8",
            "flacenc quality=8",
            "flacenc quality=8"
        ],
        "FLAC is lossless: its smallest files at every step"
    );
    let stepped: Vec<bool> = Profile::ALL.into_iter().map(Profile::has_steps).collect();
    assert_eq!(stepped, [true, true, false, true]);
    assert_eq!(Quality::default(), Quality::Standard);
}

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
    #[test]
    fn a_recording_keeps_one_or_two_channels(count in proptest::option::of(proptest::prelude::any::<u32>())) {
        let kept = Channels::of_device(count).count();
        proptest::prop_assert!(kept == 1 || kept == 2);
        proptest::prop_assert_eq!(kept == 2, count == Some(2));
    }
}
