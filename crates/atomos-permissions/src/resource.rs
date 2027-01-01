// SPDX-License-Identifier: Apache-2.0

//! What a grant is for: the sensitive resources of a machine
//! ([`Resource`]), and how much of one a grant gives ([`Access`]).
//!
//! The list is Android 15's and iOS 18's, as far as each has a meaning on
//! an atomos machine (decision 0274, point 1): what the person's
//! surroundings tell -- where the machine is, what its camera sees and its
//! microphone hears, what its screen shows --, what runs on the person's
//! behalf unseen, what reaches the person unasked, the devices around and
//! plugged in, the person's files and another app's secrets. Each resource
//! is reached through one mediator (decision 0274, point 1's table), which
//! asks this crate's [`crate::decision`] whether a subject may, and never
//! decides itself.
//!
//! The first four are **sensors** ([`Resource::senses`]): what the machine
//! perceives of the person and the person's surroundings. On a machine with
//! persons only the person at it allows them, never a project ahead of time
//! (the owner, 2026-12-22, ~22:29; [`crate::table::Machine`]).
//!
//! Some resources are per object: a grant for another's secrets names
//! their owner, a grant for a file names the document, a grant for a device
//! names the device ([`Resource::per_object`]).

use std::fmt;
use std::str::FromStr;

/// A sensitive resource, as the store writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Resource {
    /// Where the machine is: the location service's position, precise or
    /// approximate (decision 0201), through the portal's `Location`.
    Location,
    /// What a camera sees: a camera's node on PipeWire, through the
    /// portal's `Camera` (decision 0223).
    Camera,
    /// What a microphone hears: an audio source's node on PipeWire, through
    /// the permission service's PipeWire access agent (no portal's call
    /// reaches a microphone: xdg-desktop-portal's `Device` is read by
    /// nothing since 1.19).
    Microphone,
    /// What the screen shows: a picture of it or a stream of it, through
    /// the portal's `Screenshot` and `ScreenCast`, the compositor's
    /// capture behind them (decision 0219).
    Screen,
    /// Running while no window of the app is open, and starting with the
    /// session, through the portal's `Background`.
    Background,
    /// Telling the person something unasked, through the notification
    /// service (rulebook R21.2).
    Notifications,
    /// The Bluetooth devices around: finding them and connecting to them.
    Bluetooth,
    /// A device plugged in -- USB, HID -- named by the device, through the
    /// portal's `Usb`.
    Devices,
    /// A file of the person's outside the app's own, named by the
    /// document, through the document portal (rulebook R22.14).
    Files,
    /// Another's secrets -- an app's or a unit's of the person's --, named
    /// by their owner, through the person's Secret
    /// Service (the owner, 2026-12-22, option c).
    Secrets,
    /// Keys pressed while another window has the keyboard, through the
    /// portal's `GlobalShortcuts` (roadmap M22.82).
    Shortcuts,
}

/// How much of a resource a grant gives, or a request asks.
///
/// Only the location coarsens: `Approximate` is a position coarsened to a
/// city's grid (decision 0201, point 4). Every other resource is given
/// whole or not at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Access {
    /// The location coarsened to a city's grid.
    Approximate,
    /// The resource whole: the location precise, every other resource as
    /// it is.
    Whole,
}

atomos_error::error! {
    /// A word that names no resource.
    #[error(
        "{0:?} is no resource: location, camera, microphone, screen, background, notifications, \
         bluetooth, devices, files, secrets or shortcuts"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unknown(pub String);
}

impl Resource {
    /// Every resource, in the order the store sorts them.
    pub const ALL: [Self; 11] = [
        Self::Location,
        Self::Camera,
        Self::Microphone,
        Self::Screen,
        Self::Background,
        Self::Notifications,
        Self::Bluetooth,
        Self::Devices,
        Self::Files,
        Self::Secrets,
        Self::Shortcuts,
    ];

    /// The word the store and the interfaces write it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Location => "location",
            Self::Camera => "camera",
            Self::Microphone => "microphone",
            Self::Screen => "screen",
            Self::Background => "background",
            Self::Notifications => "notifications",
            Self::Bluetooth => "bluetooth",
            Self::Devices => "devices",
            Self::Files => "files",
            Self::Secrets => "secrets",
            Self::Shortcuts => "shortcuts",
        }
    }

    /// Whether a grant for it names one object -- whose secrets, a
    /// document, a device -- rather than the resource as a whole.
    #[must_use]
    pub fn per_object(self) -> bool {
        matches!(self, Self::Devices | Self::Files | Self::Secrets)
    }

    /// Whether it is a sensor: the location, a camera, a microphone, the
    /// screen -- what the machine perceives of the person and the person's
    /// surroundings, which on a machine with persons the person at it alone
    /// allows (the owner, 2026-12-22, ~22:29: "camera, microphone, location,
    /// screen and the like").
    #[must_use]
    pub fn senses(self) -> bool {
        matches!(
            self,
            Self::Location | Self::Camera | Self::Microphone | Self::Screen
        )
    }

    /// Whether it may be given coarsened ([`Access::Approximate`]): the
    /// location alone.
    #[must_use]
    pub fn coarsens(self) -> bool {
        self == Self::Location
    }

    /// What of `access` it gives: the location as asked, every other
    /// resource whole, which it cannot give less of.
    #[must_use]
    pub fn given(self, access: Access) -> Access {
        if self.coarsens() {
            access
        } else {
            Access::Whole
        }
    }
}

impl Access {
    /// The word a verdict's reason says it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Approximate => "approximate",
            Self::Whole => "whole",
        }
    }
}

impl fmt::Display for Access {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

impl fmt::Display for Resource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

impl FromStr for Resource {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Unknown> {
        Self::ALL
            .into_iter()
            .find(|resource| resource.word() == word)
            .ok_or_else(|| Unknown(word.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use super::{Access, Resource, Unknown};

    #[test]
    fn every_resource_reads_back_from_its_word() {
        for resource in Resource::ALL {
            assert_eq!(Resource::from_str(resource.word()), Ok(resource));
            assert_eq!(resource.to_string(), resource.word());
        }
    }

    #[test]
    fn a_word_of_no_resource_is_refused_and_named() {
        let refused = Resource::from_str("contacts");
        assert_eq!(refused, Err(Unknown("contacts".to_owned())));
        assert!(
            refused
                .unwrap_err()
                .to_string()
                .starts_with("\"contacts\" is no resource: location, ")
        );
        assert!(Resource::from_str("Location").is_err());
    }

    #[test]
    fn the_resources_are_listed_in_the_order_they_sort() {
        let mut sorted = Resource::ALL;
        sorted.sort();
        assert_eq!(sorted, Resource::ALL);
    }

    #[test]
    fn devices_files_and_secrets_alone_name_an_object() {
        let named: Vec<Resource> = Resource::ALL
            .into_iter()
            .filter(|resource| resource.per_object())
            .collect();
        assert_eq!(
            named,
            [Resource::Devices, Resource::Files, Resource::Secrets]
        );
    }

    /// Requirement: the sensors are the four the owner named (2026-12-22,
    /// ~22:29). Technique: every resource, partitioned. Oracle: his words.
    #[test]
    fn the_location_a_camera_a_microphone_and_the_screen_are_the_sensors() {
        let sensors: Vec<Resource> = Resource::ALL
            .into_iter()
            .filter(|resource| resource.senses())
            .collect();
        assert_eq!(
            sensors,
            [
                Resource::Location,
                Resource::Camera,
                Resource::Microphone,
                Resource::Screen
            ]
        );
    }

    #[test]
    fn the_location_alone_coarsens() {
        let coarsening: Vec<Resource> = Resource::ALL
            .into_iter()
            .filter(|resource| resource.coarsens())
            .collect();
        assert_eq!(coarsening, [Resource::Location]);
    }

    #[test]
    fn only_the_location_is_given_approximately() {
        for resource in Resource::ALL {
            assert_eq!(resource.given(Access::Whole), Access::Whole);
            let approximate = resource.given(Access::Approximate);
            assert_eq!(approximate == Access::Approximate, resource.coarsens());
        }
    }

    #[test]
    fn approximate_is_less_than_whole() {
        assert_eq!(Access::Approximate.to_string(), "approximate");
        assert_eq!(Access::Whole.to_string(), "whole");
        assert!(Access::Approximate < Access::Whole);
        assert_eq!(Access::Approximate.min(Access::Whole), Access::Approximate);
    }
}
