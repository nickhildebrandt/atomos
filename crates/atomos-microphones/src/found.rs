// SPDX-License-Identifier: Apache-2.0

//! What a source of the sound server is, read from its device's own
//! words: its name from the `internal-name` property the `PulseAudio`
//! protocol's devices have, its description from its display name, and
//! from its properties whether it is the default (`is-default`), a monitor
//! (`device.class` `monitor`), and how many channels it has
//! (`audio.channels`, or else its caps). The one reader of a source both
//! the Sound Recorder and the Camera list their microphones by.

use gstreamer::prelude::*;

use crate::choice;

/// A source of the sound server, as read from its device.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Found {
    /// The name the sound server knows it by.
    pub name: String,
    /// Its description.
    pub description: String,
    /// Its channels, where its device says them.
    pub channels: Option<u32>,
    /// Whether it is the default source.
    pub default: bool,
    /// Whether it is a monitor of an output.
    pub monitor: bool,
}

impl Found {
    /// The source `device` is, where it is a source of sound with a name.
    #[must_use]
    pub fn of(device: &gstreamer::Device) -> Option<Self> {
        if !device.has_classes("Audio/Source") {
            return None;
        }
        // The protocol's devices have it; one without cannot be asked for.
        let name = device
            .find_property("internal-name")
            .and_then(|_| device.property_value("internal-name").get::<String>().ok())
            .filter(|name| !name.is_empty())?;
        let properties = device.properties();
        let field = |key: &str| {
            properties
                .as_ref()
                .and_then(|properties| properties.value(key).ok().cloned())
        };
        let default = field("is-default").and_then(|value| value.get::<bool>().ok()) == Some(true);
        let monitor = field("device.class")
            .and_then(|value| value.get::<String>().ok())
            .as_deref()
            == Some("monitor");
        let channels = field("audio.channels")
            .and_then(|value| {
                value
                    .get::<String>()
                    .ok()
                    .and_then(|count| count.parse().ok())
                    .or_else(|| {
                        value
                            .get::<i32>()
                            .ok()
                            .and_then(|count| count.try_into().ok())
                    })
            })
            .or_else(|| fixed_channels(device.caps().as_ref()));
        Some(Self {
            name,
            description: device.display_name().to_string(),
            channels,
            default,
            monitor,
        })
    }

    /// The choice's view of it.
    #[must_use]
    pub fn source(&self) -> choice::Source<'_> {
        choice::Source {
            name: &self.name,
            description: &self.description,
            channels: self.channels,
            default: self.default,
            monitor: self.monitor,
        }
    }
}

/// What a recording captures from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Captured {
    /// The source by its name; none for the session's default.
    pub device: Option<String>,
    /// Its channels, where they are known.
    pub channels: Option<u32>,
    /// Whether the chosen source is not connected, and the default is
    /// captured from instead.
    pub missing: bool,
}

/// The channels `caps` fix, where every structure of them says one count.
fn fixed_channels(caps: Option<&gstreamer::Caps>) -> Option<u32> {
    let mut counts = caps?
        .iter()
        .map(|structure| structure.get::<i32>("channels").ok());
    let first = counts.next()??;
    counts
        .all(|count| count == Some(first))
        .then_some(first)
        .and_then(|count| count.try_into().ok())
}

#[cfg(test)]
mod tests {
    use super::fixed_channels;

    /// Caps in `GStreamer`'s own notation.
    fn caps(written: &str) -> gstreamer::Caps {
        atomos_gstreamer::start();
        if let Err(error) = atomos_gstreamer::started() {
            panic!("GStreamer does not start: {}", atomos_error::said(&error));
        }
        match written.parse() {
            Ok(caps) => caps,
            Err(error) => panic!("{written} is no caps: {}", atomos_error::said(&error)),
        }
    }

    #[test]
    fn channels_are_fixed_only_where_every_structure_says_one_count() {
        for (written, fixed) in [
            ("audio/x-raw, channels=(int)2", Some(2)),
            (
                "audio/x-raw, format=(string)S16LE, channels=(int)1; audio/x-raw, format=(string)F32LE, channels=(int)1",
                Some(1),
            ),
            (
                "audio/x-raw, channels=(int)1; audio/x-raw, channels=(int)2",
                None,
            ),
            ("audio/x-raw, channels=(int)[ 1, 2 ]", None),
            ("audio/x-raw", None),
            ("audio/x-raw, channels=(int)-1", None),
        ] {
            assert_eq!(fixed_channels(Some(&caps(written))), fixed, "{written}");
        }
        assert_eq!(fixed_channels(None), None);
    }
}
