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
                "application/x-id3",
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
