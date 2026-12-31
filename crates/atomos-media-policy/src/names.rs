// SPDX-License-Identifier: Apache-2.0

//! What a sound card and its nodes are called: the names programs find
//! them by -- PipeWire's `device.name` and `node.name`, which its
//! PulseAudio server shows as a card's and a sink's name and keys the
//! defaults by -- and the descriptions a person reads.
//!
//! The rules are WirePlumber's (0.5.21, `monitors/alsa.lua`,
//! `prepareDevice` and `createNode`), so that a program that kept a sink's
//! name under WirePlumber finds it under the policy: a card is
//! `alsa_card.<its place>`, a node `alsa_output.<its place>.<profile>` or
//! `alsa_input.<its place>.<profile>`, each with every byte but letters,
//! digits, `_`, `-` and `.` made `_`, and a second of a name made unique by
//! `.2` to `.99`. A card's place is where udev's `path_id` would put it
//! ([`place`]), read from the kernel's path of the card's device, as the
//! policy hears of a card by the kernel's announcement and never asks
//! udev's database.

use std::fmt::Write as _;

/// How many of one name may stand side by side before the last is refused:
/// WirePlumber's count, `.2` to `.99`.
pub const MOST_ALIKE: u32 = 99;

/// Whether a card plays or records through a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stream {
    /// `playback`: a sink.
    Playback,
    /// `capture`: a source.
    Capture,
}

impl Stream {
    /// The stream as ALSA's plugin says it (`api.alsa.pcm.stream`).
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        match word {
            "playback" => Some(Self::Playback),
            "capture" => Some(Self::Capture),
            _ => None,
        }
    }

    /// The prefix of a node's name of this stream.
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Playback => "alsa_output",
            Self::Capture => "alsa_input",
        }
    }

    /// The media class of a node of this stream.
    #[must_use]
    pub const fn media_class(self) -> &'static str {
        match self {
            Self::Playback => "Audio/Sink",
            Self::Capture => "Audio/Source",
        }
    }
}

/// `name` with every byte that is no ASCII letter, digit, `_`, `-` or `.`
/// made `_`, as WirePlumber sanitises a name (`[^%w_%-%.]`); bytes beyond
/// ASCII each become one `_`.
#[must_use]
pub fn sanitised(name: &str) -> String {
    name.chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.') {
                character
            } else {
                '_'
            }
        })
        .collect()
}

/// Where a card is, as udev's `path_id` builtin names a place
/// (`ID_PATH`), from the kernel's path of its device below `/devices`
/// (`DEVPATH` without the card's own `sound/cardN`): `pci-0000:00:1f.3` for
/// a card on the PCI bus, `pci-0000:00:14.0-usb-0:2:1.0` for one on a USB
/// port behind it -- the port's chain and the interface, the bus's number
/// left out as `path_id` leaves it --, and `platform-<name>` for a card of
/// the platform's. None for a path no such part names.
#[must_use]
pub fn place(device_path: &str) -> Option<String> {
    let mut place = String::new();
    let mut usb = false;
    for part in device_path.split('/').filter(|part| !part.is_empty()) {
        if usb {
            // An interface, `<bus>-<ports>:<configuration>.<interface>`,
            // is the last part `path_id` reads below a USB controller.
            if let Some((bus_and_ports, interface)) = part.split_once(':')
                && let Some((_bus, ports)) = bus_and_ports.split_once('-')
                && !ports.is_empty()
                && interface.contains('.')
            {
                let _ = write!(place, "-usb-0:{ports}:{interface}");
                return Some(place);
            }
        } else if is_pci_address(part) {
            place = format!("pci-{part}");
        } else if part
            .strip_prefix("usb")
            .is_some_and(|bus| !bus.is_empty() && bus.bytes().all(|byte| byte.is_ascii_digit()))
        {
            usb = !place.is_empty();
        } else if part == "platform" {
            place.clear();
        } else if place.is_empty()
            && device_path.split('/').any(|step| step == "platform")
            && !part.starts_with("sound")
        {
            place = format!("platform-{part}");
        }
    }
    (!place.is_empty() && !usb).then_some(place)
}

/// Whether `part` is a PCI function's address, `dddd:bb:dd.f` in hex.
fn is_pci_address(part: &str) -> bool {
    part.len() == 12
        && part.bytes().enumerate().all(|(at, byte)| match at {
            4 | 7 => byte == b':',
            10 => byte == b'.',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// A card's name, `alsa_card.<place>`, sanitised.
#[must_use]
pub fn card(place: &str) -> String {
    format!("alsa_card.{}", sanitised(place))
}

/// A node's name for the card named `card` -- its `alsa_card.` taken off
/// -- the stream `stream` and the profile's device `profile`
/// (`device.profile.name`), sanitised.
#[must_use]
pub fn node(card: &str, stream: Stream, profile: &str) -> String {
    let place = card.strip_prefix("alsa_card.").unwrap_or(card);
    sanitised(&format!("{}.{place}.{profile}", stream.prefix()))
}

/// Whether the node named `node` is one [`node`] names for the card named
/// `card`, of either stream and any profile, made unique or not -- how a
/// policy started again knows the nodes the one before left lingering of a
/// card.
#[must_use]
pub fn of_card(node: &str, card: &str) -> bool {
    let place = card.strip_prefix("alsa_card.").unwrap_or(card);
    [Stream::Playback, Stream::Capture]
        .into_iter()
        .any(|stream| {
            node.strip_prefix(stream.prefix())
                .and_then(|rest| rest.strip_prefix('.'))
                .and_then(|rest| rest.strip_prefix(place))
                .is_some_and(|rest| rest.starts_with('.'))
        })
}

/// `name`, or the first of `name.2` to `name.99` that `taken` does not
/// hold; none where all of them are taken.
#[must_use]
pub fn unique(name: &str, taken: impl Fn(&str) -> bool) -> Option<String> {
    if !taken(name) {
        return Some(name.to_owned());
    }
    (2..=MOST_ALIKE)
        .map(|counter| format!("{name}.{counter}"))
        .find(|candidate| !taken(candidate))
}

/// What a card is to a person, as WirePlumber says it: `Built-in Audio`
/// for a card inside the machine, `Loopback` for ALSA's loopback card, a
/// card's product name where it has one, else ALSA's name of the card.
#[must_use]
pub fn card_description(internal: bool, alsa_name: Option<&str>, product: Option<&str>) -> String {
    if alsa_name == Some("Loopback") {
        "Loopback".to_owned()
    } else if internal {
        "Built-in Audio".to_owned()
    } else {
        product
            .or(alsa_name)
            .filter(|name| !name.is_empty())
            .unwrap_or("Unknown device")
            .to_owned()
    }
}

/// What a node is to a person: its card's description and its profile's
/// (`Built-in Audio Analog Stereo`), every `:` made a space, as
/// WirePlumber's `buildNodeDescription` writes it for a profile that has a
/// description; the card's alone where the profile has none.
#[must_use]
pub fn node_description(card: &str, profile: Option<&str>) -> String {
    let description = match profile.filter(|profile| !profile.is_empty()) {
        Some(profile) => format!("{card} {profile}"),
        None => card.to_owned(),
    };
    description.replace(':', " ")
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        MOST_ALIKE, Stream, card, card_description, node, node_description, of_card, place, unique,
    };

    /// Verifies: REQ-MEDIAPOLICY-3. Technique: partition, a card on the PCI
    /// bus. Oracle: specification, udev's `path_id`.
    #[test]
    fn a_card_on_the_pci_bus_is_named_by_its_function_as_path_id_names_it() {
        let place = place("/devices/pci0000:00/0000:00:1f.3").expect("a PCI function");
        assert_eq!(place, "pci-0000:00:1f.3");
        assert_eq!(card(&place), "alsa_card.pci-0000_00_1f.3");
        assert_eq!(
            node(&card(&place), Stream::Playback, "analog-stereo"),
            "alsa_output.pci-0000_00_1f.3.analog-stereo"
        );
        assert_eq!(
            node(&card(&place), Stream::Capture, "analog-stereo"),
            "alsa_input.pci-0000_00_1f.3.analog-stereo"
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-18. Technique: partition, a node of the
    /// card of either stream, made unique, one of another card whose place
    /// begins as this one's, one of no card. Oracle: specification, the
    /// names [`node`] gives.
    #[test]
    fn a_node_is_known_as_its_card_s_by_its_name() {
        let card = card("pci-0000:00:1f.3");
        for stream in [Stream::Playback, Stream::Capture] {
            assert!(of_card(&node(&card, stream, "analog-stereo"), &card));
        }
        assert!(of_card(
            "alsa_output.pci-0000_00_1f.3.analog-stereo.2",
            &card
        ));
        assert!(!of_card(
            "alsa_output.pci-0000_00_1f.30.analog-stereo",
            &card
        ));
        assert!(!of_card("alsa_output.pci-0000_00_1f.3", &card));
        assert!(!of_card(
            "bluez_output.pci-0000_00_1f.3.analog-stereo",
            &card
        ));
        assert!(!of_card("speakers", &card));
    }

    /// Verifies: REQ-MEDIAPOLICY-3. Technique: partition, a card behind a
    /// bridge. Oracle: specification, udev's `path_id`.
    #[test]
    fn a_card_behind_a_bridge_is_named_by_its_own_function() {
        assert_eq!(
            place("/devices/pci0000:00/0000:00:01.0/0000:01:00.1").as_deref(),
            Some("pci-0000:01:00.1")
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-3. Technique: partition, a USB card. Oracle:
    /// specification, udev's `path_id`.
    #[test]
    fn a_usb_card_is_named_by_its_controller_its_ports_and_its_interface() {
        assert_eq!(
            place("/devices/pci0000:00/0000:00:14.0/usb1/1-2/1-2:1.0").as_deref(),
            Some("pci-0000:00:14.0-usb-0:2:1.0")
        );
        assert_eq!(
            place("/devices/pci0000:00/0000:00:14.0/usb3/3-1/3-1.4/3-1.4:1.0").as_deref(),
            Some("pci-0000:00:14.0-usb-0:1.4:1.0")
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-3. Technique: partition, the invalid class of
    /// a USB path cut short. Oracle: specification.
    #[test]
    fn a_usb_path_without_its_interface_is_no_place() {
        assert_eq!(place("/devices/pci0000:00/0000:00:14.0/usb1/1-2"), None);
    }

    /// Verifies: REQ-MEDIAPOLICY-3. Technique: partition, a platform card.
    /// Oracle: specification, udev's `path_id`.
    #[test]
    fn a_card_of_the_platform_is_named_by_its_device() {
        assert_eq!(
            place("/devices/platform/sof-audio").as_deref(),
            Some("platform-sof-audio")
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-3. Technique: partition, the invalid classes:
    /// a virtual card and an empty path. Oracle: specification.
    #[test]
    fn a_virtual_card_is_no_place() {
        assert_eq!(place("/devices/virtual/sound"), None);
        assert_eq!(place(""), None);
    }

    /// Verifies: REQ-MEDIAPOLICY-3. Technique: boundary, the second, the
    /// ninety-ninth and the hundredth of a name. Oracle: specification.
    #[test]
    fn a_second_card_of_one_name_is_counted_and_the_hundredth_refused() {
        assert_eq!(unique("a", |_| false).as_deref(), Some("a"));
        assert_eq!(unique("a", |name| name == "a").as_deref(), Some("a.2"));
        assert_eq!(
            unique("a", |name| name == "a" || name == "a.2").as_deref(),
            Some("a.3")
        );
        assert_eq!(unique("a", |_| true), None);
    }

    /// Verifies: REQ-MEDIAPOLICY-3. Technique: partition, each source of a
    /// card's description. Oracle: specification.
    #[test]
    fn a_card_is_described_as_wireplumber_describes_it() {
        assert_eq!(
            card_description(true, Some("HDA Intel PCH"), None),
            "Built-in Audio"
        );
        assert_eq!(card_description(true, Some("Loopback"), None), "Loopback");
        assert_eq!(
            card_description(false, Some("USB Audio"), Some("Jabra Link 380")),
            "Jabra Link 380"
        );
        assert_eq!(
            card_description(false, Some("USB Audio"), None),
            "USB Audio"
        );
        assert_eq!(card_description(false, None, Some("")), "Unknown device");
    }

    /// Verifies: REQ-MEDIAPOLICY-3. Technique: partition, a profile description
    /// present, empty and absent. Oracle: specification.
    #[test]
    fn a_node_is_described_by_its_card_and_its_profile_with_no_colon() {
        assert_eq!(
            node_description("Built-in Audio", Some("Analog Stereo")),
            "Built-in Audio Analog Stereo"
        );
        assert_eq!(
            node_description("Built-in Audio", Some("HiFi: Speaker")),
            "Built-in Audio HiFi  Speaker"
        );
        assert_eq!(node_description("USB Audio", None), "USB Audio");
        assert_eq!(node_description("USB Audio", Some("")), "USB Audio");
    }

    /// Verifies: REQ-MEDIAPOLICY-3. Technique: partition, ALSA's stream words
    /// and others. Oracle: specification.
    #[test]
    fn a_stream_is_read_from_alsa_s_word_and_nothing_else() {
        assert_eq!(Stream::of_word("playback"), Some(Stream::Playback));
        assert_eq!(Stream::of_word("capture"), Some(Stream::Capture));
        assert_eq!(Stream::of_word("Playback"), None);
        assert_eq!(Stream::Playback.media_class(), "Audio/Sink");
        assert_eq!(Stream::Capture.media_class(), "Audio/Source");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-MEDIAPOLICY-3. Technique: property, any card's words.
        /// Oracle: invariant, the bytes WirePlumber's pattern keeps.
        /// Every name the policy writes is of the bytes WirePlumber's
        /// pattern keeps, whatever a card says of itself.
        #[test]
        fn every_name_is_of_the_kept_bytes_alone(
            place in ".{0,40}",
            profile in ".{0,40}",
        ) {
            for name in [card(&place), node(&card(&place), Stream::Playback, &profile)] {
                prop_assert!(name.bytes().all(|byte| byte.is_ascii_alphanumeric()
                    || matches!(byte, b'_' | b'-' | b'.')), "{name:?}");
            }
        }

        /// Verifies: REQ-MEDIAPOLICY-3. Technique: property, any names taken.
        /// Oracle: invariant, never a taken name.
        /// A name made unique is never one already taken.
        #[test]
        fn a_unique_name_is_never_a_taken_one(taken in proptest::collection::btree_set(
            prop_oneof![Just("a".to_owned()), (2..120_u32).prop_map(|n| format!("a.{n}"))],
            0..120,
        )) {
            let all_taken = taken.contains("a")
                && (2..=MOST_ALIKE).all(|n| taken.contains(&format!("a.{n}")));
            let made = unique("a", |name| taken.contains(name));
            prop_assert!(made.map_or(all_taken, |name| !taken.contains(&name)));
        }
    }
}
