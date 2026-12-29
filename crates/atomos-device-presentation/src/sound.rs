// SPDX-License-Identifier: Apache-2.0

//! A sound device as a person is shown it, the same in every part of the
//! desktop that shows one -- the quick settings, Settings' Sound page and
//! the apps that record: its icon by its level and its muting ([`icon`]),
//! what its button does and is called ([`Press`]), its name among the
//! others of its direction ([`names`]), and the nouns
//! the desktop names a device and its volume by ([`messages`]).
//!
//! # The icon
//!
//! One look for one state: muted is its own icon at any level, a volume at
//! nought that is not muted is the lowest level's, and the level picks one
//! of three thirds of the range, rounded up -- gnome-shell's
//! `StreamSlider.getIcon` (`ceil(3 * volume / norm)`), with the muted icon
//! kept for muting alone, where gnome-shell and GNOME Settings both draw a
//! silent device as a muted one. The names are the icon theme's
//! (`audio-volume-*`, `microphone-sensitivity-*`); the fifth, an
//! overamplified volume, is never reached, as no part of the desktop sets
//! a volume above the norm (the owner's ruling D-20261224-0550).
//!
//! # The name
//!
//! A device is shown by the connector a person knows it by, where that is
//! enough to tell it from the others, and by that connector and the card
//! it is on where it is not:
//!
//! | The entry | Its name |
//! | --- | --- |
//! | no port | the device's own description |
//! | a port of the machine's own card, whose description no other entry shows | the port alone: "Speakers" |
//! | any other port on a card | the port and the card: "Analog Output – USB Headset" |
//! | such a port on a card that says no description | the port and the device: "Analog Output – USB Headset Analog Stereo" |
//! | a port without a card | the device's own description |
//! | a name another entry has too -- two of the same headset | the first by the name alone, each other with its number behind: "Analog Output – USB Headset 2" |
//!
//! Twins are told apart in the order of what tells them apart for good,
//! the place each is plugged into -- its card's bus path, before the
//! server's name of it ([`Entry`]'s `identity`) -- never in the order they
//! are listed, nor by the server's names alone, which it numbers in the
//! order the devices came: the first keeps the name,
//! the second is "… 2", the third "… 3", the same in every list. A device
//! keeps its number while the twins before it in that order stay plugged
//! -- of two, while the other does. A number whose name another entry has
//! already, a device a person named "USB Headset 2", is passed over, so
//! that no two names are alike. GNOME and KDE both show two such devices
//! by one name; neither numbers them (the coordinator's ruling on finding
//! 5 of the soundnames review).
//!
//! This is KDE's rule (plasma-pa's `DeviceListItem.qml`: the short port
//! name where it is unambiguous) with GNOME's distinguishing form
//! (gnome-shell's `${description} – ${origin}`, `js/ui/status/volume.js`):
//! a port alone only on the machine's own card, whose card says nothing a
//! person needs ("Built-in Audio"), as a headset's port ("Analog Output",
//! "Headphone") names a connector and not the thing on the person's
//! head -- the hybrid the coordinator ratified on the soundnames review
//! (decision 0215, amended 2026-12-28). The separator is gnome-shell's spaced en dash (U+2013), where
//! GNOME Settings writes a hyphen (`cc-device-combo-row.c`): one form for
//! both surfaces, the typographic one. It is no message: a name is made of
//! the server's own words, which no catalogue translates, as gnome-shell's
//! template is untranslated too.

use atomos_gettext::Message;

/// A direction of the sound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Direction {
    /// What sounds: speakers, headphones.
    Output,
    /// What listens: a microphone.
    Input,
}

impl Direction {
    /// Both, outputs first.
    pub const ALL: [Self; 2] = [Self::Output, Self::Input];

    /// The icons of its levels, from muted to high: the icon theme's names.
    const fn icons(self) -> [&'static str; 4] {
        match self {
            Self::Output => [
                "audio-volume-muted-symbolic",
                "audio-volume-low-symbolic",
                "audio-volume-medium-symbolic",
                "audio-volume-high-symbolic",
            ],
            Self::Input => [
                "microphone-sensitivity-muted-symbolic",
                "microphone-sensitivity-low-symbolic",
                "microphone-sensitivity-medium-symbolic",
                "microphone-sensitivity-high-symbolic",
            ],
        }
    }

    /// The noun of its device: "Output Device", "Input Device".
    #[must_use]
    pub const fn device(self) -> Message {
        match self {
            Self::Output => messages::OUTPUT_DEVICE,
            Self::Input => messages::INPUT_DEVICE,
        }
    }

    /// The noun of its device with its access key, as a row that chooses
    /// it is labelled: "_Output Device", "_Input Device".
    #[must_use]
    pub const fn device_keyed(self) -> Message {
        match self {
            Self::Output => messages::OUTPUT_DEVICE_KEYED,
            Self::Input => messages::INPUT_DEVICE_KEYED,
        }
    }
}

/// The icon of a volume of `direction` at `level` percent, `muted` or
/// not: muted, the muted icon at any level; else the low one to a third of
/// the norm, nought among it, the medium one to two thirds, the high one
/// above.
#[must_use]
pub const fn icon(direction: Direction, level: u8, muted: bool) -> &'static str {
    let [silent, low, medium, high] = direction.icons();
    match (muted, level) {
        (true, _) => silent,
        (false, 0..=33) => low,
        (false, 34..=66) => medium,
        (false, _) => high,
    }
}

/// What pressing a volume's button does -- the button its icon is on.
/// One decision for every surface that shows a volume (the coordinator's
/// ruling on finding 4 of the soundnames review): a device not muted is
/// muted, whatever its level, a silent one too, whose icon is the lowest
/// level's and not the muted one; a muted one is unmuted, and raised to
/// [`RAISED`] where it is silent, so that unmuting is heard. GNOME
/// Settings' `mute_cb` raised a silent device instead of muting it, where
/// its icon drew a silent device as muted; gnome-shell's mutes it, and
/// raises one it unmutes silent (`icon-clicked`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Press {
    /// The device is muted.
    Mute,
    /// The device is unmuted.
    Unmute,
}

/// The level a silent device is raised to as it is unmuted: gnome-shell's
/// `UNMUTE_DEFAULT_VOLUME`, a quarter of the norm.
pub const RAISED: u8 = 25;

impl Press {
    /// What the button of a device `muted` or not does.
    #[must_use]
    pub const fn of(muted: bool) -> Self {
        if muted { Self::Unmute } else { Self::Mute }
    }

    /// The act that leaves a device `muted` or not: what a change of its
    /// muting asks, by its button or by any other way.
    #[must_use]
    pub const fn to(muted: bool) -> Self {
        if muted { Self::Mute } else { Self::Unmute }
    }

    /// The level it raises a device at `level` to: [`RAISED`] where it
    /// unmutes a silent one; none else.
    #[must_use]
    pub const fn raised(self, level: u8) -> Option<u8> {
        match (self, level) {
            (Self::Unmute, 0) => Some(RAISED),
            (Self::Unmute | Self::Mute, _) => None,
        }
    }

    /// The muting it asks.
    #[must_use]
    pub const fn muted(self) -> bool {
        matches!(self, Self::Mute)
    }

    /// The button's tooltip and accessible name: what pressing it does.
    #[must_use]
    pub const fn label(self) -> Message {
        match self {
            Self::Mute => messages::MUTE,
            Self::Unmute => messages::UNMUTE,
        }
    }
}

/// The card a device is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Card<'a> {
    /// Its description, as its server names it: "Built-in Audio".
    pub description: &'a str,
    /// Whether it is the machine's own, built in: its form factor
    /// `internal`.
    pub built_in: bool,
}

/// What an entry of a list of devices is made of: a device, or the port
/// of a device it stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'a> {
    /// The device's own description, as its server names it: "Built-in
    /// Audio Analog Stereo".
    pub device: &'a str,
    /// The port: the one the entry stands for, or the device's active one
    /// where the entry is the whole device -- its description, "Speakers".
    pub port: Option<&'a str>,
    /// The card the device is on, where it is on one.
    pub card: Option<Card<'a>>,
    /// What tells the entry apart from every other for good, by which twins
    /// are numbered: its card's bus path, the place it is plugged into,
    /// first, where the card says one.
    pub identity: &'a str,
}

impl Entry<'_> {
    /// The port, where it has one a person can read.
    fn port(&self) -> Option<&str> {
        self.port.filter(|port| !port.is_empty())
    }
}

/// The separator of a port's description and its card's.
const SEPARATOR: &str = " \u{2013} ";

/// The names of `entries`, each among the others, in their order (the
/// module's table), twins numbered by their identity.
#[must_use]
pub fn names(entries: &[Entry<'_>]) -> Vec<String> {
    let named = plain(entries);
    named
        .iter()
        .zip(entries)
        .map(|(name, entry)| {
            let mut twins: Vec<&str> = named
                .iter()
                .zip(entries)
                .filter(|(other, _)| *other == name)
                .map(|(_, twin)| twin.identity)
                .collect();
            if twins.len() < 2 {
                return name.clone();
            }
            twins.sort_unstable();
            let rank = twins.partition_point(|identity| *identity < entry.identity);
            // The first by the name alone; each other by the next number
            // from 2 whose name no entry has of its own.
            match rank.checked_sub(1) {
                None => name.clone(),
                Some(after) => (2..)
                    .map(|number| format!("{name} {number}"))
                    .filter(|numbered| !named.contains(numbered))
                    .nth(after)
                    .unwrap_or_default(),
            }
        })
        .collect()
}

/// The names of `entries` by the table, twins not yet told apart.
fn plain(entries: &[Entry<'_>]) -> Vec<String> {
    entries
        .iter()
        .enumerate()
        .map(|(place, entry)| {
            let Some(port) = entry.port() else {
                return entry.device.to_owned();
            };
            let Some(card) = entry.card else {
                return entry.device.to_owned();
            };
            let shared = entries
                .iter()
                .enumerate()
                .any(|(other, them)| other != place && them.port() == Some(port));
            if card.built_in && !shared {
                port.to_owned()
            } else if card.description.is_empty() {
                format!("{port}{SEPARATOR}{}", entry.device)
            } else {
                format!("{port}{SEPARATOR}{}", card.description)
            }
        })
        .collect()
}

/// The desktop's words of sound devices.
pub mod messages {
    use atomos_gettext::Message;

    /// The device sound goes to: a menu's heading, a row's title, a
    /// list's name.
    pub const OUTPUT_DEVICE: Message = Message::new("Output Device");
    /// The same, with its access key, as a row that chooses it has it.
    pub const OUTPUT_DEVICE_KEYED: Message = Message::new("_Output Device");
    /// The device sound comes from.
    pub const INPUT_DEVICE: Message = Message::new("Input Device");
    /// The same, with its access key.
    pub const INPUT_DEVICE_KEYED: Message = Message::new("_Input Device");
    /// How loud a device sounds or listens: a scale's name.
    pub const VOLUME: Message = Message::new("Volume");
    /// A volume's button that mutes it: its tooltip and name.
    pub const MUTE: Message = Message::new("Mute");
    /// A volume's button that unmutes it.
    pub const UNMUTE: Message = Message::new("Unmute");
    /// The input device the session chooses, where a person chose none.
    pub const DEFAULT_MICROPHONE: Message = Message::new("Default Microphone");
    /// An input device a person chose and that is not connected, `%s` its
    /// name.
    pub const NOT_CONNECTED: Message = Message::new("%s (not connected)");
    /// Where the input device a person chose is not connected as a
    /// recording starts, `%s` its name.
    pub const MICROPHONE_MISSING: Message =
        Message::new("\"%s\" is not connected: recording from the default microphone");

    /// Every message, in this order.
    pub const ALL: [Message; 10] = [
        OUTPUT_DEVICE,
        OUTPUT_DEVICE_KEYED,
        INPUT_DEVICE,
        INPUT_DEVICE_KEYED,
        VOLUME,
        MUTE,
        UNMUTE,
        DEFAULT_MICROPHONE,
        NOT_CONNECTED,
        MICROPHONE_MISSING,
    ];

    /// The note a translator reads beside `message`, where it has one.
    #[must_use]
    pub fn note(message: Message) -> Option<&'static str> {
        match message {
            MICROPHONE_MISSING | NOT_CONNECTED => {
                Some("Translators: %s is the name of a microphone, such as \"Built-in Audio\".")
            }
            _ => None,
        }
    }
}
