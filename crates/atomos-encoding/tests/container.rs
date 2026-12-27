// SPDX-License-Identifier: Apache-2.0

//! The containers and formats: what each container accepts, by partition
//! of every stream into the accepted and the refused, its oracle
//! `GStreamer` 1.26's muxers as convertdesign §8.2 read them (`mp4mux`
//! takes no FLAC, MP4's subtitles are 3GPP timed text alone, pictures of
//! text need Matroska, `WebM` the royalty-free codecs alone); a format's
//! extension, media type and consent class.

use atomos_encoding::codec::{Consent, Purpose, SoundCodec, Stream, Subtitle, VideoCodec};
use atomos_encoding::container::{Container, Format};
use proptest::prelude::*;

/// The streams `container` accepts, of every stream the catalogue knows.
fn accepted(container: Container) -> Vec<Stream> {
    Stream::all()
        .into_iter()
        .filter(|stream| container.accepts(*stream))
        .collect()
}

#[test]
fn each_container_accepts_exactly_its_partition_of_the_streams() {
    use SoundCodec::{Aac, Flac, Mp3, Opus, Vorbis};
    use Stream::{Sound, Subtitle as Text, Video};
    use VideoCodec::{Av1, H264, Hevc, Vp9};
    assert_eq!(
        accepted(Container::Mp4),
        [
            Video(H264),
            Video(Hevc),
            Video(Av1),
            Video(Vp9),
            Sound(Aac),
            Sound(Opus),
            Sound(Mp3),
            Text(Subtitle::Text),
        ]
    );
    assert_eq!(accepted(Container::Matroska), Stream::all());
    assert_eq!(
        accepted(Container::WebM),
        [
            Video(Av1),
            Video(Vp9),
            Sound(Opus),
            Sound(Vorbis),
            Text(Subtitle::Text)
        ]
    );
    assert_eq!(
        accepted(Container::Ogg),
        [Sound(Opus), Sound(Flac), Sound(Vorbis)]
    );
    assert_eq!(accepted(Container::Mp3), [Sound(Mp3)]);
    assert_eq!(accepted(Container::Flac), [Sound(Flac)]);
}

#[test]
fn the_boundaries_convertdesign_names_hold() {
    assert!(!Container::Mp4.accepts(Stream::Sound(SoundCodec::Flac)));
    assert!(!Container::Mp4.accepts(Stream::Subtitle(Subtitle::Image)));
    let image = Stream::Subtitle(Subtitle::Image);
    assert_eq!(
        Container::ALL
            .into_iter()
            .filter(|container| container.accepts(image))
            .collect::<Vec<_>>(),
        [Container::Matroska]
    );
    for stream in accepted(Container::WebM) {
        assert_eq!(stream.consent(), Consent::RoyaltyFree, "{stream:?}");
    }
}

#[test]
fn each_container_names_its_muxer() {
    assert_eq!(
        Container::ALL.map(Container::muxer),
        [
            Some("mp4mux"),
            Some("matroskamux"),
            Some("webmmux"),
            Some("oggmux"),
            None,
            None
        ]
    );
    assert_eq!(
        Container::ALL.map(Container::named),
        ["MP4", "MKV", "WebM", "Ogg", "MP3", "FLAC"]
    );
    for container in [
        Container::Matroska,
        Container::Ogg,
        Container::Mp3,
        Container::Flac,
    ] {
        assert_eq!(container.recording_settings(), []);
    }
}

#[test]
fn a_format_s_extension_and_media_type_follow_its_container_and_whether_it_has_a_picture() {
    let format = |container, video, sound| Format {
        container,
        video,
        sound,
    };
    let cases = [
        (
            format(
                Container::Mp4,
                Some(VideoCodec::H264),
                Some(SoundCodec::Aac),
            ),
            "mp4",
            "video/mp4",
        ),
        (
            format(Container::Mp4, None, Some(SoundCodec::Aac)),
            "m4a",
            "audio/mp4",
        ),
        (
            format(Container::Matroska, Some(VideoCodec::Hevc), None),
            "mkv",
            "video/x-matroska",
        ),
        (
            format(Container::Matroska, None, Some(SoundCodec::Flac)),
            "mka",
            "audio/x-matroska",
        ),
        (
            format(
                Container::WebM,
                Some(VideoCodec::Av1),
                Some(SoundCodec::Opus),
            ),
            "webm",
            "video/webm",
        ),
        (
            format(Container::WebM, None, Some(SoundCodec::Opus)),
            "webm",
            "audio/webm",
        ),
        (
            format(Container::Ogg, None, Some(SoundCodec::Opus)),
            "opus",
            "audio/ogg",
        ),
        (
            format(Container::Ogg, None, Some(SoundCodec::Vorbis)),
            "ogg",
            "audio/ogg",
        ),
        (
            format(Container::Mp3, None, Some(SoundCodec::Mp3)),
            "mp3",
            "audio/mpeg",
        ),
        (
            format(Container::Flac, None, Some(SoundCodec::Flac)),
            "flac",
            "audio/flac",
        ),
    ];
    for (format, extension, media_type) in cases {
        assert_eq!(
            (format.extension(), format.media_type()),
            (extension, media_type),
            "{format:?}"
        );
        assert!(format.holds(), "{format:?}");
    }
}

#[test]
fn a_format_needs_the_consent_where_any_of_its_codecs_does() {
    // Example-based over each consent class (decision 0118): H.264 with
    // AAC in MP4 is the patent pool's; VP9 with Opus in WebM and Opus
    // alone in Ogg are free; one patent-pool stream makes the whole file
    // need the consent.
    let format = |container, video, sound| Format {
        container,
        video,
        sound,
    };
    assert_eq!(
        format(
            Container::Mp4,
            Some(VideoCodec::H264),
            Some(SoundCodec::Aac)
        )
        .consent(),
        Consent::PatentPool
    );
    assert_eq!(
        format(
            Container::WebM,
            Some(VideoCodec::Vp9),
            Some(SoundCodec::Opus)
        )
        .consent(),
        Consent::RoyaltyFree
    );
    assert_eq!(
        format(Container::Ogg, None, Some(SoundCodec::Opus)).consent(),
        Consent::RoyaltyFree
    );
    assert_eq!(
        format(Container::Mp4, Some(VideoCodec::Av1), Some(SoundCodec::Aac)).consent(),
        Consent::PatentPool
    );
    assert_eq!(
        format(Container::Mp4, None, None).consent(),
        Consent::RoyaltyFree
    );
}

#[test]
fn a_format_without_a_stream_or_with_a_refused_one_holds_nothing() {
    let empty = Format {
        container: Container::Matroska,
        video: None,
        sound: None,
    };
    assert!(!empty.holds());
    let flac_in_mp4 = Format {
        container: Container::Mp4,
        video: Some(VideoCodec::H264),
        sound: Some(SoundCodec::Flac),
    };
    assert!(!flac_in_mp4.holds());
}

#[test]
fn codecs_name_their_caps_parsers_consent_and_purposes() {
    assert_eq!(
        VideoCodec::ALL.map(VideoCodec::caps),
        ["video/x-h264", "video/x-h265", "video/x-av1", "video/x-vp9"]
    );
    assert_eq!(
        VideoCodec::ALL.map(VideoCodec::parser),
        [Some("h264parse"), Some("h265parse"), Some("av1parse"), None]
    );
    assert_eq!(
        VideoCodec::ALL.map(VideoCodec::named),
        ["H.264", "HEVC", "AV1", "VP9"]
    );
    assert_eq!(
        VideoCodec::ALL.map(VideoCodec::consent),
        [
            Consent::PatentPool,
            Consent::PatentPool,
            Consent::RoyaltyFree,
            Consent::RoyaltyFree
        ]
    );
    assert_eq!(
        SoundCodec::ALL.map(SoundCodec::consent),
        [
            Consent::PatentPool,
            Consent::RoyaltyFree,
            Consent::RoyaltyFree,
            Consent::RoyaltyFree,
            Consent::RoyaltyFree
        ]
    );
    assert_eq!(
        SoundCodec::ALL.map(SoundCodec::caps),
        [
            "audio/mpeg",
            "audio/x-opus",
            "audio/mpeg",
            "audio/x-flac",
            "audio/x-vorbis"
        ]
    );
    assert_eq!(
        SoundCodec::ALL.map(SoundCodec::fields),
        [
            &[("mpegversion", 4)][..],
            &[],
            &[("mpegversion", 1), ("layer", 3)],
            &[],
            &[]
        ]
    );
    assert_eq!(
        SoundCodec::ALL.map(SoundCodec::named),
        ["AAC", "Opus", "MP3", "FLAC", "Vorbis"]
    );
    assert_eq!(
        SoundCodec::ALL.map(SoundCodec::lossless),
        [false, false, false, true, false]
    );
    assert_eq!(
        Subtitle::ALL.map(Subtitle::caps),
        ["text/x-raw", "subpicture/x-dvd"]
    );
    // VP9 is the recording's alone: the converting window never writes it
    // (the owner, 2026-12-22 23:43).
    for codec in VideoCodec::ALL {
        assert!(codec.serves(Purpose::Recording));
        assert_eq!(codec.serves(Purpose::Converting), codec != VideoCodec::Vp9);
    }
    for stream in Stream::all() {
        let (caps, fields) = match stream {
            Stream::Video(codec) => (codec.caps(), &[][..]),
            Stream::Sound(codec) => (codec.caps(), codec.fields()),
            Stream::Subtitle(kind) => (kind.caps(), &[][..]),
        };
        assert_eq!((stream.caps(), stream.fields()), (caps, fields));
    }
}

#[test]
fn a_codec_s_word_chooses_it_and_any_other_word_leaves_the_choice_to_the_machine() {
    assert_eq!(
        VideoCodec::ALL.map(VideoCodec::word),
        ["h264", "hevc", "av1", "vp9"]
    );
    for codec in VideoCodec::ALL {
        assert_eq!(VideoCodec::chosen(codec.word()), Some(codec));
    }
    for other in [atomos_encoding::AUTOMATIC, "H264", "", "vp8"] {
        assert_eq!(VideoCodec::chosen(other), None, "{other}");
    }
    assert_eq!(
        SoundCodec::ALL.map(SoundCodec::word),
        ["aac", "opus", "mp3", "flac", "vorbis"]
    );
}

/// Verifies: R22.20. Technique: partition. Oracle: specification.
///
/// The sound codecs, each by the container it is written in alone: the
/// containers' own forms -- Ogg for Opus (RFC 7845) and Vorbis, MP3's and
/// FLAC's own streams, AAC in MP4 as an `m4a` file -- each accepted by
/// the catalogue, of its codec's consent.
#[test]
fn a_sound_alone_is_written_in_its_codec_s_own_container() {
    let written: Vec<(Container, &str, &str)> = SoundCodec::ALL
        .map(Format::sound)
        .iter()
        .map(|format| (format.container, format.extension(), format.media_type()))
        .collect();
    assert_eq!(
        written,
        [
            (Container::Mp4, "m4a", "audio/mp4"),
            (Container::Ogg, "opus", "audio/ogg"),
            (Container::Mp3, "mp3", "audio/mpeg"),
            (Container::Flac, "flac", "audio/flac"),
            (Container::Ogg, "ogg", "audio/ogg"),
        ]
    );
    for codec in SoundCodec::ALL {
        let format = Format::sound(codec);
        assert!(format.holds(), "{format:?}");
        assert_eq!(format.video, None);
        assert_eq!(format.sound, Some(codec));
        assert_eq!(format.consent(), codec.consent());
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// A format's consent is the strictest of its streams': under a pool
    /// exactly where one of its codecs is.
    #[test]
    fn a_format_needs_the_consent_exactly_where_one_of_its_codecs_does(
        container in proptest::sample::select(Container::ALL.to_vec()),
        video in proptest::option::of(proptest::sample::select(VideoCodec::ALL.to_vec())),
        sound in proptest::option::of(proptest::sample::select(SoundCodec::ALL.to_vec())),
    ) {
        let format = Format { container, video, sound };
        let pooled = video.is_some_and(|codec| codec.consent() == Consent::PatentPool)
            || sound.is_some_and(|codec| codec.consent() == Consent::PatentPool);
        prop_assert_eq!(format.consent() == Consent::PatentPool, pooled);
    }
}
