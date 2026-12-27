// SPDX-License-Identifier: Apache-2.0

//! The containers the desktop writes, what each accepts, and the format a
//! file is: a container with the codecs of its streams, its extension, its
//! media type and its consent class.
//!
//! What a container accepts is its muxer's, as `GStreamer` 1.26 builds it:
//! `mp4mux` takes no FLAC and holds text subtitles as 3GPP timed text alone;
//! pictures of text need Matroska; `WebM` holds the royalty-free codecs
//! alone. The Camera, which has `GStreamer`, holds this table to each
//! muxer's own pad templates (its test
//! `every_container_s_muxer_takes_every_stream_the_catalogue_says_it_accepts`).

use crate::codec::{Consent, SoundCodec, Stream, Subtitle, VideoCodec};

/// A container a file is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Container {
    /// MP4 (ISO/IEC 14496-14): played nearly everywhere.
    Mp4,
    /// Matroska: every kind of stream and subtitle.
    Matroska,
    /// `WebM`, Matroska's royalty-free subset, for the web.
    WebM,
    /// Ogg (RFC 3533), the royalty-free sound's.
    Ogg,
    /// MP3's own stream, an Info frame ahead of it for its length and
    /// seeking (decision 0143, point 4).
    Mp3,
    /// FLAC's own stream, which its encoder writes whole.
    Flac,
}

impl Container {
    /// Every container.
    pub const ALL: [Self; 6] = [
        Self::Mp4,
        Self::Matroska,
        Self::WebM,
        Self::Ogg,
        Self::Mp3,
        Self::Flac,
    ];

    /// The `GStreamer` element that writes it: none for FLAC, whose
    /// encoder writes the file's own form, and none for MP3, whose stream
    /// is the encoder's frames behind a first frame -- the Info frame
    /// that says its length -- the program writing it writes itself
    /// (`GStreamer`'s `xingmux` has no room in its frame for the encoder's
    /// delay and padding).
    #[must_use]
    pub const fn muxer(self) -> Option<&'static str> {
        match self {
            Self::Mp4 => Some("mp4mux"),
            Self::Matroska => Some("matroskamux"),
            Self::WebM => Some("webmmux"),
            Self::Ogg => Some("oggmux"),
            Self::Mp3 | Self::Flac => None,
        }
    }

    /// Whether it holds `stream`.
    #[must_use]
    pub const fn accepts(self, stream: Stream) -> bool {
        match (self, stream) {
            (Self::Mp4, Stream::Video(_)) | (Self::Matroska, _) => true,
            (Self::Mp4, Stream::Sound(codec)) => {
                matches!(codec, SoundCodec::Aac | SoundCodec::Opus | SoundCodec::Mp3)
            }
            (Self::Mp4 | Self::WebM, Stream::Subtitle(kind)) => matches!(kind, Subtitle::Text),
            (Self::WebM, Stream::Video(codec)) => {
                matches!(codec, VideoCodec::Av1 | VideoCodec::Vp9)
            }
            (Self::WebM, Stream::Sound(codec)) => {
                matches!(codec, SoundCodec::Opus | SoundCodec::Vorbis)
            }
            (Self::Ogg, Stream::Sound(codec)) => {
                matches!(
                    codec,
                    SoundCodec::Opus | SoundCodec::Vorbis | SoundCodec::Flac
                )
            }
            (Self::Mp3, Stream::Sound(codec)) => matches!(codec, SoundCodec::Mp3),
            (Self::Flac, Stream::Sound(codec)) => matches!(codec, SoundCodec::Flac),
            (Self::Ogg | Self::Mp3 | Self::Flac, Stream::Video(_) | Stream::Subtitle(_)) => false,
        }
    }

    /// The muxer's settings, each a property's name and its value as
    /// `GStreamer` reads it from text, for a file written as it is
    /// recorded: MP4 in fragments of [`MP4_FRAGMENT_MILLISECONDS`], each
    /// with its own index, so that a recording cut short -- the program
    /// ended, the power lost -- plays up to its last fragment, where a
    /// plain MP4's one index comes at its end and a file without it plays
    /// not at all; `WebM`'s streams beginning at zero, where a camera's
    /// stream had run before the recording began. None for the others.
    #[must_use]
    pub const fn recording_settings(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Mp4 => &[("fragment-duration", MP4_FRAGMENT_MILLISECONDS)],
            Self::WebM => &[("offset-to-zero", "true")],
            Self::Matroska | Self::Ogg | Self::Mp3 | Self::Flac => &[],
        }
    }

    /// Its name in a sentence and on a choice's label.
    #[must_use]
    pub const fn named(self) -> &'static str {
        match self {
            Self::Mp4 => "MP4",
            Self::Matroska => "MKV",
            Self::WebM => "WebM",
            Self::Ogg => "Ogg",
            Self::Mp3 => "MP3",
            Self::Flac => "FLAC",
        }
    }
}

/// The milliseconds of an MP4 file's fragment as it is recorded: a second,
/// the most a recording cut short loses.
pub const MP4_FRAGMENT_MILLISECONDS: &str = "1000";

/// What a file is: its container and the codecs of its picture and its
/// sound, where it has them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Format {
    /// Its container.
    pub container: Container,
    /// The codec of its picture: none for a sound.
    pub video: Option<VideoCodec>,
    /// The codec of its sound: none for a video without sound.
    pub sound: Option<SoundCodec>,
}

impl Format {
    /// A sound of `codec` alone, in the container its codec is written in
    /// by itself: Opus and Vorbis in Ogg, MP3 and FLAC in their own
    /// streams, AAC in MP4 (an `m4a` file) -- the form a sound recording
    /// and a sound converted alone take.
    #[must_use]
    pub const fn sound(codec: SoundCodec) -> Self {
        let container = match codec {
            SoundCodec::Aac => Container::Mp4,
            SoundCodec::Opus | SoundCodec::Vorbis => Container::Ogg,
            SoundCodec::Mp3 => Container::Mp3,
            SoundCodec::Flac => Container::Flac,
        };
        Self {
            container,
            video: None,
            sound: Some(codec),
        }
    }

    /// Whether its container accepts both its streams, and it has one.
    #[must_use]
    pub fn holds(&self) -> bool {
        (self.video.is_some() || self.sound.is_some())
            && self.streams().all(|stream| self.container.accepts(stream))
    }

    /// Its streams: the picture's, then the sound's.
    pub fn streams(&self) -> impl Iterator<Item = Stream> {
        self.video
            .map(Stream::Video)
            .into_iter()
            .chain(self.sound.map(Stream::Sound))
    }

    /// Its consent class: under a patent pool where any of its codecs is.
    #[must_use]
    pub fn consent(&self) -> Consent {
        self.streams()
            .map(Stream::consent)
            .max()
            .unwrap_or(Consent::RoyaltyFree)
    }

    /// Its file's extension: a sound alone in MP4 is `m4a` and in
    /// Matroska `mka`, Opus alone in Ogg `opus` as RFC 7845 recommends.
    #[must_use]
    pub const fn extension(&self) -> &'static str {
        match (self.container, self.video) {
            (Container::Mp4, Some(_)) => "mp4",
            (Container::Mp4, None) => "m4a",
            (Container::Matroska, Some(_)) => "mkv",
            (Container::Matroska, None) => "mka",
            (Container::WebM, _) => "webm",
            (Container::Ogg, _) => match self.sound {
                Some(SoundCodec::Opus) => "opus",
                _ => "ogg",
            },
            (Container::Mp3, _) => "mp3",
            (Container::Flac, _) => "flac",
        }
    }

    /// Its media type, which the app that opens it is found by: a video's
    /// where it has a picture, a sound's otherwise.
    #[must_use]
    pub const fn media_type(&self) -> &'static str {
        match (self.container, self.video) {
            (Container::Mp4, Some(_)) => "video/mp4",
            (Container::Mp4, None) => "audio/mp4",
            (Container::Matroska, Some(_)) => "video/x-matroska",
            (Container::Matroska, None) => "audio/x-matroska",
            (Container::WebM, Some(_)) => "video/webm",
            (Container::WebM, None) => "audio/webm",
            (Container::Ogg, _) => "audio/ogg",
            (Container::Mp3, _) => "audio/mpeg",
            (Container::Flac, _) => "audio/flac",
        }
    }
}
