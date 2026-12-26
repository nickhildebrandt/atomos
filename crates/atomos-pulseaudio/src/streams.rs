// SPDX-License-Identifier: Apache-2.0

//! Streams: what an application plays to a sink or records from a source,
//! as a client of the server lists them ([`Stream`]); and the two streams
//! this client opens of its own -- a record stream of a device's peaks, the
//! level a meter shows ([`crate::Request::Peaks`]), and a playback stream of
//! a sound of the client's on one channel of a sink, the speaker test's
//! ([`crate::Request::Playback`]).
//!
//! A stream opened is answered with its channel ([`Opened`]): the audio of
//! a record stream comes on that channel, each frame's payload its samples
//! ([`crate::frame`], [`peaks_of`]); a playback stream's audio is sent on it
//! ([`data`]), as much as the server asks for ([`crate::Packet::Request`]).
//! Without shared memory each frame carries its samples in its payload.

use crate::channels::Position;
use crate::{CONTROL, DESCRIPTOR, Direction, Error, INVALID, Read, Written};

/// The sample format every stream of this client speaks: 32-bit floats,
/// little-endian (`PA_SAMPLE_FLOAT32LE`).
pub const FLOAT32LE: u8 = 5;

/// The rate of a stream of peaks: 25 a second, a meter's, as upstream's
/// level bar asks for it (`cc-level-bar.c`).
pub const PEAK_RATE: u32 = 25;

/// The bytes of one sample of [`FLOAT32LE`] on one channel.
pub const SAMPLE: usize = 4;

/// What an application plays or records, as the server lists it: a sink
/// input or a source output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stream {
    /// Its index, which its volume is set by.
    pub index: u32,
    /// The index of the client that opened it, as the server gave the
    /// client that index when it named itself ([`crate::named`]); [`INVALID`]
    /// for one of no client's.
    pub client: u32,
    /// The application's name a person is shown (`application.name`), or
    /// the media's where it names none (`media.name`).
    pub name: Option<String>,
    /// Its media role (`media.role`): `event` for a sound of the desktop's.
    pub role: Option<String>,
    /// Its volume, per channel.
    pub volumes: Vec<u32>,
    /// Whether it is muted.
    pub muted: bool,
    /// Whether its volume may be set: it has one and it is writable.
    pub settable: bool,
}

/// The streams of a reply to [`crate::Request::Playbacks`] or
/// [`crate::Request::Recordings`], as a version of [`crate::OLDEST`] or
/// later writes them -- `pulsecore/protocol-native.c`'s
/// `sink_input_fill_tagstruct` and `source_output_fill_tagstruct`, which
/// differ only in where the muting stands.
///
/// # Errors
///
/// [`Error`] where the reply is not a list of streams.
pub fn streams(values: &[u8], recorded: bool) -> Result<Vec<Stream>, Error> {
    let mut read = Read::new(values);
    let mut streams = Vec::new();
    while !read.done() {
        streams.push(stream(&mut read, recorded)?);
    }
    Ok(streams)
}

/// One stream of a list.
fn stream(read: &mut Read<'_>, recorded: bool) -> Result<Stream, Error> {
    let index = read.number()?;
    let media = read.string()?;
    // Its module.
    read.number()?;
    let client = read.number()?;
    // The device it plays to or records from.
    read.number()?;
    read.sample_spec()?;
    read.channel_map()?;
    // A sink input's volume stands here, a source output's later.
    let mut volumes = if recorded {
        Vec::new()
    } else {
        read.volumes()?
    };
    // Its latency and its device's, its resampler and its driver.
    read.wide(crate::tag::USEC)?;
    read.wide(crate::tag::USEC)?;
    read.string()?;
    read.string()?;
    let mut muted = if recorded { false } else { read.truth()? };
    let mut properties = read.properties()?;
    // Whether it is corked.
    read.truth()?;
    if recorded {
        volumes = read.volumes()?;
        muted = read.truth()?;
    }
    let has_volume = read.truth()?;
    let writable = read.truth()?;
    read.format()?;
    Ok(Stream {
        index,
        client,
        name: properties.remove("application.name").or(media),
        role: properties.remove("media.role"),
        volumes,
        muted,
        settable: has_volume && writable,
    })
}

/// A stream this client opened, as the server's reply says it: the channel
/// its audio goes on, and for a playback stream how many bytes the server
/// asks for first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opened {
    /// The channel of its audio, which closing it names.
    pub channel: u32,
    /// The bytes the server asks for first: none for a record stream.
    pub requested: u32,
}

/// The stream a reply to [`crate::Request::Peaks`] (`recorded`) or
/// [`crate::Request::Playback`] opened (`stream.c`'s
/// `pa_create_stream_callback`, at a version of [`crate::OLDEST`] or
/// later).
///
/// # Errors
///
/// [`Error`] where the reply is not one.
pub fn opened(values: &[u8], recorded: bool) -> Result<Opened, Error> {
    let mut read = Read::new(values);
    let channel = read.number()?;
    // The stream's index: its sink input or source output.
    read.number()?;
    let requested = if recorded { 0 } else { read.number()? };
    // Its buffer: a record stream's longest and fragment, a playback
    // stream's longest, target, prebuffer and least request.
    for _ in 0..if recorded { 2 } else { 4 } {
        read.number()?;
    }
    read.sample_spec()?;
    read.channel_map()?;
    // Its device's index and name, whether it is suspended, its latency
    // and its format.
    read.number()?;
    read.string()?;
    read.truth()?;
    read.wide(crate::tag::USEC)?;
    read.format()?;
    read.ended()?;
    Ok(Opened { channel, requested })
}

/// The channel a reply to a stream's opening names, its first value, read
/// alone: where the rest of the reply cannot be read ([`opened`]), the
/// stream it opened is still known by it, and is closed by it.
///
/// # Errors
///
/// [`Error`] where the reply does not begin with a number.
pub fn channel(values: &[u8]) -> Result<u32, Error> {
    Read::new(values).number()
}

/// A record stream of the peaks of the device of `direction` named `name`
/// -- an output's through its monitor, `<name>.monitor`, the name every
/// server gives a sink's monitor and `PipeWire`'s server reads as one -- as
/// upstream's level bar asks for it: one channel of [`FLOAT32LE`] at
/// [`PEAK_RATE`], a fragment of one sample, the server detecting each
/// fragment's peak, never moved to another device; an output is not kept
/// awake for it, an input is, so that a microphone's level is shown.
pub(crate) fn peaks(written: &mut Written, direction: Direction, name: &str, application: &str) {
    written.sample_spec(FLOAT32LE, 1, PEAK_RATE);
    written.channel_map(&[Position::MONO]);
    written.number(INVALID);
    match direction {
        Direction::Output => written.string(&format!("{name}.monitor")),
        Direction::Input => written.string(name),
    }
    // The longest buffer, as the server chooses it; uncorked; a fragment
    // of one sample.
    written.number(u32::MAX);
    written.truth(false);
    written.number(u32::try_from(SAMPLE).unwrap_or(u32::MAX));
    // No remapping or remixing asked, nor a fixed format, rate or channel
    // count; not moved; no variable rate.
    for flag in [false, false, false, false, false, true, false] {
        written.truth(flag);
    }
    // Its peaks detected, its latency adjusted, its properties, and no
    // stream it listens to directly.
    written.truth(true);
    written.truth(true);
    written.properties(&properties("Peak detect", application));
    written.number(INVALID);
    // No early requests; an output not kept awake; not failed where the
    // device sleeps.
    written.truth(false);
    written.truth(direction == Direction::Output);
    written.truth(false);
    // No formats: the sample specification says it; unmuted, its volume
    // and muting left as the server holds them, no relative volume, no
    // passthrough.
    written.byte(0);
    written.volumes(&[crate::NORM]);
    for flag in [false, false, false, false, false] {
        written.truth(flag);
    }
}

/// A playback stream of `bytes` of [`FLOAT32LE`] at `rate`, one channel,
/// to the `position` of the sink named `sink`: the whole sound held before
/// it starts, its volume left as the server holds it.
pub(crate) fn playback(
    written: &mut Written,
    sink: &str,
    position: Position,
    rate: u32,
    bytes: u32,
    application: &str,
) {
    written.sample_spec(FLOAT32LE, 1, rate);
    written.channel_map(&[position]);
    written.number(INVALID);
    written.string(sink);
    // The longest buffer, uncorked; the target the whole sound, started
    // once it is all there or drained; the least request as the server
    // chooses it; synchronised with no other stream.
    written.number(u32::MAX);
    written.truth(false);
    written.number(bytes);
    written.number(bytes);
    written.number(u32::MAX);
    written.number(INVALID);
    written.volumes(&[crate::NORM]);
    // No remapping or remixing asked -- the server maps the one channel to
    // its position -- nor a fixed format, rate or channel count; not
    // moved; no variable rate.
    for flag in [false, false, false, false, false, true, false] {
        written.truth(flag);
    }
    // Not started muted; no latency adjusted; its properties.
    written.truth(false);
    written.truth(false);
    written.properties(&properties("Speaker test", application));
    // No volume set, no early requests; muting not set; a device kept
    // awake, and not failed where it sleeps; no relative volume; no
    // passthrough; no formats.
    for flag in [false, false, false, false, false, false, false] {
        written.truth(flag);
    }
    written.byte(0);
}

/// A stream's properties: its media's name and role, and the application.
fn properties(media: &str, application: &str) -> std::collections::BTreeMap<String, String> {
    let mut properties = std::collections::BTreeMap::new();
    properties.insert(String::from("media.name"), media.to_owned());
    properties.insert(String::from("media.role"), String::from("test"));
    properties.insert(String::from("application.id"), application.to_owned());
    properties
}

/// A frame of audio for the stream of `channel`: its descriptor and its
/// `samples`, as many as the server asked for.
#[must_use]
pub fn data(channel: u32, samples: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(DESCRIPTOR + samples.len());
    for word in [
        u32::try_from(samples.len()).unwrap_or(u32::MAX),
        channel,
        0,
        0,
        0,
    ] {
        frame.extend_from_slice(&word.to_be_bytes());
    }
    frame.extend_from_slice(samples);
    frame
}

/// `samples` as the bytes of [`FLOAT32LE`].
#[must_use]
pub fn encoded(samples: &[f32]) -> Vec<u8> {
    samples
        .iter()
        .flat_map(|sample| sample.to_le_bytes())
        .collect()
}

/// The peaks a frame of a stream of [`crate::Request::Peaks`] carries:
/// each four bytes a sample of [`FLOAT32LE`], its magnitude between
/// nought and one; bytes short of a sample at the end are left out.
pub fn peaks_of(payload: &[u8]) -> impl Iterator<Item = f32> + '_ {
    payload.as_chunks::<SAMPLE>().0.iter().map(|bytes| {
        let sample = f32::from_le_bytes(*bytes);
        if sample.is_nan() {
            0.0
        } else {
            sample.abs().min(1.0)
        }
    })
}

/// Whether `channel` is the commands' and not a stream's.
#[must_use]
pub const fn commands(channel: u32) -> bool {
    channel == CONTROL
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Opened, Position, Stream, channel, data, encoded, opened, peaks_of, streams};
    use crate::{INVALID, NORM, Written, tag};

    /// A stream as `protocol-native.c` writes it at version 35, a source
    /// output's where `recorded`, with the properties named.
    pub(crate) fn written_stream(index: u32, recorded: bool, named: &[(&str, &str)]) -> Vec<u8> {
        let mut written = Written::default();
        written.number(index);
        written.string("media");
        for number in [INVALID, 12, 7] {
            written.number(number);
        }
        written.sample_spec(super::FLOAT32LE, 2, 48_000);
        written.channel_map(&[Position::FRONT_LEFT, Position::FRONT_RIGHT]);
        if !recorded {
            written.volumes(&[NORM, NORM / 2]);
        }
        for _ in 0..2 {
            written.0.push(tag::USEC);
            written.0.extend_from_slice(&0_u64.to_be_bytes());
        }
        written.string("PipeWire");
        written.string("PipeWire");
        if !recorded {
            written.truth(true);
        }
        let properties: BTreeMap<String, String> = named
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        written.properties(&properties);
        written.truth(false);
        if recorded {
            written.volumes(&[NORM, NORM / 2]);
            written.truth(true);
        }
        written.truth(true);
        written.truth(true);
        written.0.extend_from_slice(&[tag::FORMAT_INFO, tag::U8, 1]);
        written.properties(&BTreeMap::new());
        written.0
    }

    #[test]
    fn a_list_of_streams_is_read_whole_for_each_direction() {
        // Requirement: M22.137, the applications' volumes. Technique:
        // partition (a sink input, a source output; an application named,
        // none) and boundary (a list cut anywhere). Oracle:
        // sink_input_fill_tagstruct and source_output_fill_tagstruct at
        // version 35.
        for recorded in [false, true] {
            let named = [
                ("application.id", "org.example.Player"),
                ("application.name", "Player"),
                ("media.role", "music"),
            ];
            let mut values = written_stream(4, recorded, &named);
            // A list cut where the first stream ends reads as that one.
            let first = values.len();
            values.extend(written_stream(5, recorded, &[]));
            let read = streams(&values, recorded)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(
                read,
                [
                    Stream {
                        index: 4,
                        client: 12,
                        name: Some(String::from("Player")),
                        role: Some(String::from("music")),
                        volumes: vec![NORM, NORM / 2],
                        muted: true,
                        settable: true,
                    },
                    Stream {
                        index: 5,
                        client: 12,
                        name: Some(String::from("media")),
                        role: None,
                        volumes: vec![NORM, NORM / 2],
                        muted: true,
                        settable: true,
                    },
                ]
            );
            for end in 1..values.len() {
                if streams(&values[..end], recorded).is_ok() {
                    assert_eq!(end, first);
                }
            }
        }
        assert_eq!(streams(&[], false), Ok(Vec::new()));
    }

    /// A reply opening a stream, as `pulse-server.c` writes it at version
    /// 35: a record stream's where `recorded`.
    fn written_opening(recorded: bool) -> Vec<u8> {
        let mut written = Written::default();
        written.number(2);
        written.number(40);
        if !recorded {
            written.number(19_200);
        }
        for _ in 0..if recorded { 2 } else { 4 } {
            written.number(4096);
        }
        written.sample_spec(super::FLOAT32LE, 1, 25);
        written.channel_map(&[Position::MONO]);
        written.number(3);
        written.string("speakers.monitor");
        written.truth(false);
        written.0.push(tag::USEC);
        written.0.extend_from_slice(&40_000_u64.to_be_bytes());
        written.0.extend_from_slice(&[tag::FORMAT_INFO, tag::U8, 1]);
        written.properties(&BTreeMap::new());
        written.0
    }

    #[test]
    fn an_opened_stream_says_its_channel_and_what_it_asks_for() {
        assert_eq!(
            opened(&written_opening(true), true),
            Ok(Opened {
                channel: 2,
                requested: 0
            })
        );
        assert_eq!(
            opened(&written_opening(false), false),
            Ok(Opened {
                channel: 2,
                requested: 19_200
            })
        );
        // A playback stream's reply is not a record stream's.
        assert!(opened(&written_opening(false), true).is_err());
        let values = written_opening(true);
        for end in 0..values.len() {
            assert!(opened(&values[..end], true).is_err(), "{end}");
        }
    }

    #[test]
    fn an_opening_s_channel_is_read_where_the_rest_of_it_cannot_be() {
        // Technique: boundary (the reply cut at each byte: the channel's
        // tag and its four bytes whole, or not). Oracle: the channel the
        // whole reply names.
        let values = written_opening(true);
        for end in 0..values.len() {
            assert_eq!(
                channel(&values[..end]).ok(),
                (end >= 5).then_some(2),
                "{end}"
            );
        }
        // A reply that begins with no number names no channel.
        assert!(channel(&[tag::STRING, 0]).is_err());
    }

    #[test]
    fn audio_goes_on_its_stream_s_channel_and_peaks_are_magnitudes() {
        let samples = encoded(&[0.5, -0.25]);
        let frame = data(6, &samples);
        assert_eq!(&frame[..8], &[0, 0, 0, 8, 0, 0, 0, 6]);
        assert_eq!(&frame[20..], samples.as_slice());
        let mut payload = encoded(&[0.5, -0.25, 3.0, f32::NAN]);
        payload.push(1);
        assert_eq!(
            peaks_of(&payload).collect::<Vec<f32>>(),
            [0.5, 0.25, 1.0, 0.0]
        );
        assert!(super::commands(crate::CONTROL));
        assert!(!super::commands(6));
    }
}
