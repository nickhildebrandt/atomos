// SPDX-License-Identifier: Apache-2.0

//! What a source of the sound server is, read from the server's own words
//! ([`crate::server`]): its name, its description, the name the desktop
//! shows it by, its channels, whether it is the default and whether it is a
//! monitor of an output. The one reader of a source both the Sound
//! Recorder and the Camera list their microphones by.
//!
//! A source is shown by the name its active port has in the desktop's one
//! list of devices (`atomos_pulseaudio::choices`, which Settings and the
//! quick settings list by): "Internal Microphone" while the laptop's
//! microphone is in use, "Headset Microphone" once a headset is plugged in
//! and the port changes -- the same name everywhere for the state the
//! source is in (the coordinator's ruling on finding 3 of the soundnames
//! review). A source whose ports two entries of that list stand for is one
//! entry here all the same: a recording captures a source, and no app
//! switches its port.

use atomos_pulseaudio::choices;

use crate::choice;
use crate::server::Reading;

/// A source of the sound server, as read from it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Found {
    /// The name the sound server knows it by.
    pub name: String,
    /// Its description.
    pub description: String,
    /// The name the desktop shows it by, by its active port.
    pub label: String,
    /// Its channels, where it says them.
    pub channels: Option<u32>,
    /// Whether it is the default source.
    pub default: bool,
    /// Whether it is a monitor of an output.
    pub monitor: bool,
}

impl Found {
    /// The sources of `reading`, each named as the desktop's one list of
    /// devices names its active port; a monitor, which that list leaves
    /// out, by its description.
    #[must_use]
    pub fn of(reading: &Reading) -> Vec<Self> {
        let listed = choices::choices(&reading.sources, &reading.cards);
        reading
            .sources
            .iter()
            .map(|device| Self {
                name: device.name.clone(),
                description: device.description.clone(),
                label: choices::active(&listed, device)
                    .map_or_else(|| device.description.clone(), |entry| entry.label.clone()),
                channels: u32::try_from(device.volumes.len())
                    .ok()
                    .filter(|count| *count > 0),
                default: reading.defaults.input.as_ref() == Some(&device.name),
                monitor: device.monitor,
            })
            .collect()
    }

    /// The choice's view of it.
    #[must_use]
    pub fn source(&self) -> choice::Source<'_> {
        choice::Source {
            name: &self.name,
            label: &self.label,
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

#[cfg(test)]
mod tests {
    use atomos_pulseaudio::{Defaults, Device};

    use super::Found;
    use crate::server::Reading;

    /// A source of `name` on no card and of no port, its `volumes` a
    /// channel each.
    fn source(name: &str, volumes: usize, monitor: bool) -> Device {
        Device {
            name: name.to_owned(),
            description: format!("{name} described"),
            volumes: vec![0x1_0000; volumes],
            positions: Vec::new(),
            muted: false,
            monitor,
            card: None,
            ports: Vec::new(),
            port: None,
            form_factor: None,
        }
    }

    #[test]
    fn a_source_s_channels_are_its_volumes_and_a_monitor_is_named_by_its_description() {
        let reading = Reading {
            defaults: Defaults {
                output: None,
                input: Some("mic".to_owned()),
            },
            sources: vec![
                source("mic", 1, false),
                source("silent", 0, false),
                source("speakers.monitor", 2, true),
            ],
            cards: Vec::new(),
        };
        let found = Found::of(&reading);
        let seen: Vec<(&str, &str, Option<u32>, bool, bool)> = found
            .iter()
            .map(|source| {
                (
                    source.name.as_str(),
                    source.label.as_str(),
                    source.channels,
                    source.default,
                    source.monitor,
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                ("mic", "mic described", Some(1), true, false),
                ("silent", "silent described", None, false, false),
                (
                    "speakers.monitor",
                    "speakers.monitor described",
                    Some(2),
                    false,
                    true
                ),
            ]
        );
        assert_eq!(
            found.first().map(Found::source).map(|source| source.label),
            Some("mic described")
        );
    }
}
