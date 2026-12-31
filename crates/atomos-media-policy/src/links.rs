// SPDX-License-Identifier: Apache-2.0

//! Where a stream goes, and by which links: a stream that asks to be
//! connected (`node.autoconnect`) is linked to the node it names, or to the
//! session's default of its direction; it is moved when that node goes,
//! unless it asked to stay unlinked then (`node.dont-reconnect`); and its
//! ports are linked to the target's one channel to one channel, as
//! WirePlumber's `si-standard-link` links them.
//!
//! The policy lays a stream's ports out in the target's channels before it
//! links them (`PortConfig`, the stream mixed into the target's layout as
//! WirePlumber's `si-audio-adapter` does), so that each channel meets its
//! own. Where two nodes' channels do not say the same positions -- a USB
//! card's `AUX0` and `AUX1` -- the ports left over are linked in their
//! order, as WirePlumber links them.

/// Which way a stream's sound goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Way {
    /// A program plays: `Stream/Output/Audio`, linked to a sink.
    Playback,
    /// A program records: `Stream/Input/Audio`, linked from a source.
    Capture,
}

impl Way {
    /// The way of a stream of the media class `class`; none for a node
    /// that is no stream of sound.
    #[must_use]
    pub fn of_class(class: &str) -> Option<Self> {
        match class {
            "Stream/Output/Audio" => Some(Self::Playback),
            "Stream/Input/Audio" => Some(Self::Capture),
            _ => None,
        }
    }

    /// The media class of the nodes a stream of this way is linked to.
    #[must_use]
    pub const fn target_class(self) -> &'static str {
        match self {
            Self::Playback => "Audio/Sink",
            Self::Capture => "Audio/Source",
        }
    }
}

/// What a stream asks of where it goes, read from its properties.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Wish {
    /// The node it names (`target.object`, or the older `node.target`):
    /// a `node.name` or an `object.serial`.
    pub target: Option<String>,
    /// Whether it stays unlinked once its node is gone
    /// (`node.dont-reconnect`).
    pub stays: bool,
    /// Whether a stream that records asks to record a sink, from its
    /// monitor, rather than a source (`stream.capture.sink`): as PipeWire's
    /// PulseAudio server asks for a sink's `.monitor`, and a level meter.
    pub monitor: bool,
}

/// A node a stream may be linked to, as the policy holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target<'a> {
    /// Its global.
    pub id: u32,
    /// Its `node.name`.
    pub name: &'a str,
    /// Its `object.serial`.
    pub serial: Option<u64>,
}

/// Where a stream that wishes `wish` goes among `targets` -- the nodes of
/// its target's class -- with `default` the session's default of its way,
/// and `before` the node it was linked to, if it was: the node it names
/// while that is there; the default otherwise; and nothing for a stream
/// that named a node, was linked to it, and asked to stay unlinked once it
/// went.
#[must_use]
pub fn target(
    wish: &Wish,
    targets: &[Target<'_>],
    default: Option<u32>,
    before: Option<u32>,
) -> Option<u32> {
    if let Some(named) = &wish.target {
        let found = targets.iter().find(|target| {
            target.name == named
                || target
                    .serial
                    .is_some_and(|serial| named.parse::<u64>() == Ok(serial))
        });
        if let Some(found) = found {
            return Some(found.id);
        }
    }
    let gone = before.is_some_and(|before| targets.iter().all(|target| target.id != before));
    if wish.stays && gone {
        return None;
    }
    default.filter(|default| targets.iter().any(|target| target.id == *default))
}

/// A port, as the policy links it: its global and the channel it carries,
/// where its node said one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Port<'a> {
    /// Its global.
    pub id: u32,
    /// Its channel, as its global names it (`audio.channel`: `FL`, `AUX0`):
    /// two ports carry the same channel where their names are the same.
    pub channel: Option<&'a str>,
}

/// The links from the ports `from` -- a playing stream's outputs, or a
/// source's -- to the ports `to` -- a sink's inputs, or a recording
/// stream's --, each a pair of globals: every port of `from` to the port of
/// `to` of its channel, and the ports left on both sides in their order.
#[must_use]
pub fn links(from: &[Port<'_>], to: &[Port<'_>]) -> Vec<(u32, u32)> {
    let mut taken = vec![false; to.len()];
    let mut out = Vec::new();
    let mut left = Vec::new();
    for port in from {
        let matched = port.channel.and_then(|channel| {
            to.iter()
                .zip(taken.iter_mut())
                .find(|(other, taken)| !**taken && other.channel == Some(channel))
        });
        match matched {
            Some((other, taken)) => {
                *taken = true;
                out.push((port.id, other.id));
            }
            None => left.push(port.id),
        }
    }
    let unmatched = to
        .iter()
        .zip(&taken)
        .filter(|(_, taken)| !**taken)
        .map(|(port, _)| port.id);
    out.extend(left.into_iter().zip(unmatched));
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Port, Target, Way, Wish, links, target};

    fn port(id: u32, channel: Option<&str>) -> Port<'_> {
        Port { id, channel }
    }

    const SINKS: [Target<'static>; 2] = [
        Target {
            id: 40,
            name: "alsa_output.pci.analog-stereo",
            serial: Some(400),
        },
        Target {
            id: 41,
            name: "alsa_output.usb.analog-stereo",
            serial: Some(410),
        },
    ];

    /// Verifies: REQ-MEDIAPOLICY-5. Technique: decision table, a target named
    /// by name, by serial, unknown or none. Oracle: specification.
    #[test]
    fn a_stream_goes_to_the_node_it_names_by_name_or_serial_else_to_the_default() {
        let named = Wish {
            target: Some("alsa_output.usb.analog-stereo".to_owned()),
            stays: false,
            monitor: false,
        };
        assert_eq!(target(&named, &SINKS, Some(40), None), Some(41));
        let by_serial = Wish {
            target: Some("410".to_owned()),
            stays: false,
            monitor: false,
        };
        assert_eq!(target(&by_serial, &SINKS, Some(40), None), Some(41));
        assert_eq!(target(&Wish::default(), &SINKS, Some(40), None), Some(40));
        let unknown = Wish {
            target: Some("nowhere".to_owned()),
            stays: false,
            monitor: false,
        };
        assert_eq!(target(&unknown, &SINKS, Some(40), None), Some(40));
    }

    /// Verifies: REQ-MEDIAPOLICY-6. Technique: decision table,
    /// `node.dont-reconnect` set and unset. Oracle: specification.
    #[test]
    fn a_stream_whose_node_went_moves_to_the_default_unless_it_asked_to_stay() {
        let named = Wish {
            target: Some("alsa_output.usb.analog-stereo".to_owned()),
            stays: false,
            monitor: false,
        };
        assert_eq!(target(&named, &SINKS[..1], Some(40), Some(41)), Some(40));
        let stays = Wish {
            stays: true,
            ..named
        };
        assert_eq!(target(&stays, &SINKS[..1], Some(40), Some(41)), None);
        assert_eq!(
            target(&stays, &SINKS[..1], Some(40), None),
            Some(40),
            "a stream never linked is linked to the default"
        );
        assert_eq!(target(&Wish::default(), &SINKS, None, None), None);
        assert_eq!(
            target(&Wish::default(), &SINKS[..1], Some(41), None),
            None,
            "a default that is no target of its class"
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-5. Technique: partition, each class of a
    /// stream and one of none. Oracle: specification.
    #[test]
    fn a_stream_s_classes_are_read_and_its_target_s_class_named() {
        assert_eq!(Way::of_class("Stream/Output/Audio"), Some(Way::Playback));
        assert_eq!(Way::of_class("Stream/Input/Audio"), Some(Way::Capture));
        assert_eq!(Way::of_class("Audio/Sink"), None);
        assert_eq!(Way::Playback.target_class(), "Audio/Sink");
        assert_eq!(Way::Capture.target_class(), "Audio/Source");
    }

    /// Verifies: REQ-MEDIAPOLICY-5. Technique: partition, positions alike,
    /// positions apart, unequal counts. Oracle: specification.
    #[test]
    fn channels_meet_their_own_and_the_rest_meet_in_order() {
        const FRONT_LEFT: &str = "FL";
        const FRONT_RIGHT: &str = "FR";
        assert_eq!(
            links(
                &[port(1, Some(FRONT_RIGHT)), port(2, Some(FRONT_LEFT))],
                &[port(11, Some(FRONT_LEFT)), port(12, Some(FRONT_RIGHT))],
            ),
            vec![(1, 12), (2, 11)]
        );
        assert_eq!(
            links(
                &[port(1, Some(FRONT_LEFT)), port(2, Some(FRONT_RIGHT))],
                &[port(11, None), port(12, None)],
            ),
            vec![(1, 11), (2, 12)],
            "a USB card's unnamed channels by order"
        );
        assert_eq!(
            links(
                &[port(1, Some(FRONT_LEFT))],
                &[port(11, Some(FRONT_LEFT)), port(12, None)]
            ),
            vec![(1, 11)]
        );
        assert_eq!(links(&[], &[port(11, None)]), vec![]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-MEDIAPOLICY-5. Technique: property, any ports of
        /// either side. Oracle: invariant, no port twice and as many links as
        /// the smaller side.
        /// No port is linked twice, and as many links are made as the
        /// smaller side has ports.
        #[test]
        fn every_port_is_linked_once_at_most(
            from in proptest::collection::vec(proptest::option::of(0..4_u8), 0..8),
            to in proptest::collection::vec(proptest::option::of(0..4_u8), 0..8),
        ) {
            let channel = |n: u8| ["MONO", "FL", "FR"][usize::from(n % 3)];
            let from: Vec<Port<'_>> = from.iter().zip(0..).map(|(c, id)| port(id, c.map(channel))).collect();
            let to: Vec<Port<'_>> = to.iter().zip(100..).map(|(c, id)| port(id, c.map(channel))).collect();
            let made = links(&from, &to);
            prop_assert_eq!(made.len(), from.len().min(to.len()));
            let mut outs: Vec<u32> = made.iter().map(|(out, _)| *out).collect();
            let mut ins: Vec<u32> = made.iter().map(|(_, input)| *input).collect();
            outs.sort_unstable();
            outs.dedup();
            ins.sort_unstable();
            ins.dedup();
            prop_assert_eq!(outs.len(), made.len());
            prop_assert_eq!(ins.len(), made.len());
        }
    }
}
