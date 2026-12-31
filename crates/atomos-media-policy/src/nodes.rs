// SPDX-License-Identifier: Apache-2.0

//! The properties of a card's node, as the policy asks the daemon's
//! `adapter` factory to make it: what the card's device said of the node
//! (its object's properties), and what the policy adds -- the device it
//! belongs to, its factory, its priority, class, name, nick and
//! description -- as WirePlumber's `monitors/alsa.lua` adds them in its
//! `createNode` (0.5.21), so that a node is called and ranked the same
//! under the policy as under WirePlumber and what a program or a person
//! kept still finds it.
//!
//! WirePlumber's rules from configuration files have no counterpart: the
//! policy reads no file a person may write (decision 0332). Its split PCM
//! nodes (`api.alsa.split.position`, a UCM card whose one PCM carries two
//! devices) are not made: such a node is made whole, as on a card UCM does
//! not split.

use crate::names::{self, Stream};

/// What a card's node is made of: its object's properties and the
/// policy's additions, in the order they were set, each key once.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Made {
    /// Each property, key and value.
    pub properties: Vec<(String, String)>,
}

impl Made {
    /// The value of `key`, where it is set.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.properties
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }

    /// `key` set to `value`, replacing what it was.
    fn set(&mut self, key: &str, value: impl Into<String>) {
        let value = value.into();
        match self.properties.iter_mut().find(|(name, _)| name == key) {
            Some((_, old)) => *old = value,
            None => self.properties.push((key.to_owned(), value)),
        }
    }

    /// `key` set to `value` where it is not set yet.
    fn or_set(&mut self, key: &str, value: impl FnOnce() -> String) {
        if self.get(key).is_none() {
            self.set(key, value());
        }
    }
}

/// `value`, where it says something.
fn nonempty(value: Option<&str>) -> Option<&str> {
    value.filter(|value| !value.is_empty())
}

/// Whether `profile` is one of HDMI's.
fn is_hdmi(profile: &str) -> bool {
    profile.starts_with("hdmi-") || ucm_hdmi(profile)
}

/// Whether `profile` is UCM's name of an HDMI device: `HDMI: `, or `HDMI`
/// and one digit and `: `, inside it.
fn ucm_hdmi(profile: &str) -> bool {
    profile.split("HDMI").skip(1).any(|rest| {
        rest.strip_prefix(|letter: char| letter.is_ascii_digit())
            .unwrap_or(rest)
            .starts_with(": ")
    })
}

/// Whether `profile` is UCM's playback profile of its `HiFi` verb,
/// `HiFi<…>: sink`, which ranks as an analog one.
fn hifi_sink(profile: &str) -> bool {
    profile
        .strip_prefix("HiFi")
        .and_then(|rest| rest.strip_suffix(": sink"))
        .is_some_and(|between| !between.is_empty())
}

/// The node `object` of a card's device whose properties `device` gives,
/// made by `factory` (`api.alsa.pcm.sink` or `.source`), the device
/// exported as the global `device_global`; `taken` says whether a node
/// name is held already. None where every name the node may have is
/// taken.
#[must_use]
pub fn made<'a>(
    device: impl Fn(&str) -> Option<&'a str>,
    object: &[(String, String)],
    factory: &str,
    device_global: u32,
    taken: impl Fn(&str) -> bool,
) -> Option<Made> {
    let mut made = Made::default();
    for (key, value) in object {
        made.set(key, value.clone());
    }
    made.set("device.id", device_global.to_string());
    made.set("factory.name", factory);
    made.set("node.pause-on-idle", "false");
    // The node outlives the policy that made it: its PCM runs in the
    // daemon, so a listener hears on through the policy's restart, and the
    // policy started again knows it by its name (REQ-MEDIAPOLICY-18).
    made.set("object.linger", "true");
    let dev = made
        .get("api.alsa.pcm.device")
        .or_else(|| made.get("alsa.device"))
        .unwrap_or("0")
        .to_owned();
    let subdev = made
        .get("api.alsa.pcm.subdevice")
        .or_else(|| made.get("alsa.subdevice"))
        .unwrap_or("0")
        .to_owned();
    let capture = made.get("api.alsa.pcm.stream") == Some("capture");
    let stream_word = made
        .get("api.alsa.pcm.stream")
        .unwrap_or("unknown")
        .to_owned();
    let profile = made
        .get("device.profile.name")
        .map_or_else(|| format!("{stream_word}.{dev}.{subdev}"), str::to_owned);
    let profile_description = made.get("device.profile.description").map(str::to_owned);
    if made.get("priority.driver").is_none() {
        let priority = priority(&dev, &subdev, capture, &profile, device("device.bus"));
        made.set("priority.driver", priority.to_string());
        made.set("priority.session", priority.to_string());
    }
    let stream = if capture {
        Stream::Capture
    } else {
        Stream::Playback
    };
    made.or_set("media.class", || stream.media_class().to_owned());
    if made.get("node.name").is_none() {
        let card = device("device.name").unwrap_or("unnamed-device");
        let name = names::unique(&names::node(card, stream, &profile), taken)?;
        made.set("node.name", name);
    }
    let nick = nonempty(made.get("node.nick"))
        .or_else(|| nonempty(made.get("hdmi.product.name")))
        .or_else(|| nonempty(made.get("api.alsa.pcm.name")))
        .or_else(|| nonempty(made.get("alsa.name")))
        .or_else(|| nonempty(profile_description.as_deref()))
        .or_else(|| device("device.nick"))
        .map(str::to_owned);
    let nick = match nick.as_deref() {
        Some("USB Audio") => device("device.nick").map(str::to_owned),
        _ => nick,
    };
    if let Some(nick) = nick {
        made.set("node.nick", nick.replace(':', " "));
    }
    if made.get("node.description").is_none() {
        let description = description(&device, &made, &dev, &subdev, &profile);
        made.set("node.description", description);
    }
    for (key, value) in [
        "api.alsa.card.name",
        "api.alsa.card.longname",
        "alsa.card",
        "alsa.card_name",
        "alsa.long_card_name",
        "alsa.driver_name",
        "alsa.mixer_name",
        "alsa.components",
        "alsa.id",
        "device.form-factor",
    ]
    .into_iter()
    .filter_map(|key| device(key).map(|value| (key, value)))
    {
        made.set(key, value);
    }
    Some(made)
}

/// A card's node's priority as WirePlumber ranks it: the first PCM device
/// above the others, a source above a sink, each further device and
/// subdevice below the one before, a professional profile far above,
/// analog above digital above the rest, and a USB card above one inside.
fn priority(dev: &str, subdev: &str, capture: bool, profile: &str, bus: Option<&str>) -> i64 {
    let number = |word: &str| word.parse::<i64>().unwrap_or(0);
    let mut priority: i64 = if dev == "0" { 1000 } else { 744 };
    if capture {
        priority += 1000;
    }
    priority -= number(dev) * 16 + number(subdev);
    if profile.starts_with("pro-") {
        priority += 500;
    } else if profile.starts_with("analog-") {
        priority += 9;
    } else if profile.starts_with("iec958-") {
        priority += 8;
    } else if hifi_sink(profile) {
        priority += 9;
    }
    if bus == Some("usb") {
        priority += 100;
    }
    priority
}

/// A node's description, as WirePlumber's `buildNodeDescription` writes
/// it: its card's, and its profile's where it has one -- with the product
/// on an HDMI port and, for UCM's HDMI, the channels --, else the PCM it
/// opens where it is not the card's first.
fn description<'a>(
    device: &impl Fn(&str) -> Option<&'a str>,
    made: &Made,
    dev: &str,
    subdev: &str,
    profile: &str,
) -> String {
    let card = nonempty(device("device.description")).unwrap_or("unknown");
    let pcm = nonempty(made.get("api.alsa.pcm.name"))
        .or_else(|| nonempty(made.get("api.alsa.pcm.id")))
        .unwrap_or(dev);
    let description = match made.get("device.profile.description") {
        Some(profile_description) => {
            let mut written = names::node_description(card, Some(profile_description));
            let product = nonempty(made.get("hdmi.product.name"))
                .or_else(|| nonempty(made.get("alsa.name")))
                .filter(|product| {
                    is_hdmi(profile)
                        && !product.contains("HDMI")
                        && Some(*product) != nonempty(device("device.description"))
                        && *product != profile_description
                });
            if let Some(product) = product {
                written = format!("{written} [{product}]");
            }
            written + &channels(profile, made)
        }
        None if subdev != "0" => format!("{card} ({pcm} {subdev})"),
        None if dev != "0" => format!("{card} ({pcm})"),
        None => card.to_owned(),
    };
    description.replace(':', " ")
}

/// For UCM's HDMI profile, the node's channels as words (` (Stereo)`, ` (5.1
/// Surround)`); nothing for any other, as ACP's profiles say them already.
fn channels(profile: &str, made: &Made) -> String {
    if !ucm_hdmi(profile) {
        return String::new();
    }
    let Some(channels) = made
        .get("audio.channels")
        .and_then(|channels| channels.parse::<u32>().ok())
    else {
        return String::new();
    };
    match channels {
        1 => " (Mono)".to_owned(),
        2 => " (Stereo)".to_owned(),
        _ => {
            let low = u32::try_from(
                made.get("audio.position")
                    .unwrap_or("")
                    .matches("LFE")
                    .count(),
            )
            .unwrap_or(u32::MAX);
            format!(" ({}.{low} Surround)", channels.saturating_sub(low))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::{Made, made};

    /// A lookup of properties from pairs.
    fn device<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<&'a str> {
        let map: BTreeMap<&str, &str> = pairs.iter().copied().collect();
        move |key| map.get(key).copied()
    }

    /// Owned pairs.
    fn object(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    const BUILT_IN: [(&str, &str); 5] = [
        ("device.name", "alsa_card.pci-0000_00_1f.3"),
        ("device.description", "Built-in Audio"),
        ("device.nick", "HDA Intel PCH"),
        ("device.bus", "pci"),
        ("alsa.card_name", "HDA Intel PCH"),
    ];

    /// Verifies: REQ-MEDIAPOLICY-3, REQ-MEDIAPOLICY-18. Technique: partition,
    /// an analog sink of a PCI card. Oracle: specification, WirePlumber's
    /// `createNode`.
    #[test]
    fn an_analog_sink_is_named_ranked_and_described_as_wireplumber_does() {
        let made = made(
            device(&BUILT_IN),
            &object(&[
                ("api.alsa.path", "front:0"),
                ("api.alsa.pcm.card", "0"),
                ("api.alsa.pcm.stream", "playback"),
                ("device.profile.name", "analog-stereo"),
                ("device.profile.description", "Analog Stereo"),
                ("card.profile.device", "3"),
                ("alsa.name", "ALC257 Analog"),
            ]),
            "api.alsa.pcm.sink",
            44,
            |_| false,
        )
        .expect("a name free");
        assert_eq!(
            made.get("node.name"),
            Some("alsa_output.pci-0000_00_1f.3.analog-stereo")
        );
        assert_eq!(
            made.get("node.description"),
            Some("Built-in Audio Analog Stereo")
        );
        assert_eq!(made.get("node.nick"), Some("ALC257 Analog"));
        assert_eq!(made.get("priority.session"), Some("1009"));
        assert_eq!(made.get("priority.driver"), Some("1009"));
        assert_eq!(made.get("media.class"), Some("Audio/Sink"));
        assert_eq!(made.get("device.id"), Some("44"));
        assert_eq!(made.get("factory.name"), Some("api.alsa.pcm.sink"));
        assert_eq!(made.get("node.pause-on-idle"), Some("false"));
        assert_eq!(made.get("object.linger"), Some("true"));
        assert_eq!(made.get("alsa.card_name"), Some("HDA Intel PCH"));
        assert_eq!(made.get("card.profile.device"), Some("3"));
    }

    /// Verifies: REQ-MEDIAPOLICY-3. Technique: partition, a USB card's source
    /// whose name is taken. Oracle: specification, WirePlumber's `createNode`.
    #[test]
    fn an_hdmi_source_on_usb_and_a_taken_name() {
        let usb = [
            ("device.name", "alsa_card.usb-0d8c_0014-00"),
            ("device.description", "USB Audio Device"),
            ("device.nick", "USB Device 0x0d8c:0x0014"),
            ("device.bus", "usb"),
        ];
        let made = made(
            device(&usb),
            &object(&[
                ("api.alsa.pcm.stream", "capture"),
                ("alsa.device", "1"),
                ("device.profile.name", "mono-fallback"),
                ("alsa.name", "USB Audio"),
            ]),
            "api.alsa.pcm.source",
            7,
            |name| name == "alsa_input.usb-0d8c_0014-00.mono-fallback",
        )
        .expect("a name free");
        assert_eq!(
            made.get("node.name"),
            Some("alsa_input.usb-0d8c_0014-00.mono-fallback.2")
        );
        assert_eq!(made.get("media.class"), Some("Audio/Source"));
        assert_eq!(
            made.get("priority.session"),
            Some((744 + 1000 - 16 + 100).to_string().as_str())
        );
        assert_eq!(
            made.get("node.nick"),
            Some("USB Device 0x0d8c 0x0014"),
            "USB Audio is the card's nick, its : made a space"
        );
        assert_eq!(made.get("node.description"), Some("USB Audio Device (1)"));
    }

    /// Verifies: REQ-MEDIAPOLICY-3. Technique: partition, an HDMI sink and a
    /// UCM card's node. Oracle: specification, WirePlumber's `createNode`.
    #[test]
    fn hdmi_nodes_carry_their_product_and_ucm_s_their_channels() {
        let made = made(
            device(&BUILT_IN),
            &object(&[
                ("api.alsa.pcm.stream", "playback"),
                ("device.profile.name", "hdmi-stereo-extra1"),
                (
                    "device.profile.description",
                    "Digital Stereo (HDMI 2) Output",
                ),
                ("hdmi.product.name", "DELL U2720Q"),
            ]),
            "api.alsa.pcm.sink",
            44,
            |_| false,
        )
        .expect("a name free");
        assert_eq!(
            made.get("node.description"),
            Some("Built-in Audio Digital Stereo (HDMI 2) Output [DELL U2720Q]")
        );
        let ucm = made_with_profile(
            "HiFi: HDMI1: sink",
            &[
                ("audio.channels", "6"),
                ("audio.position", "[ FL, FR, FC, LFE, RL, RR ]"),
            ],
        );
        assert_eq!(
            ucm.get("node.description"),
            Some("Built-in Audio HDMI 1 Output (5.1 Surround)")
        );
        assert_eq!(
            ucm.get("priority.session"),
            Some("1009"),
            "HiFi's sink ranks as analog"
        );
        let stereo = made_with_profile("HiFi: HDMI1: sink", &[("audio.channels", "2")]);
        assert_eq!(
            stereo.get("node.description"),
            Some("Built-in Audio HDMI 1 Output (Stereo)")
        );
        let mono = made_with_profile("HDMI: x", &[("audio.channels", "1")]);
        assert_eq!(
            mono.get("node.description"),
            Some("Built-in Audio HDMI 1 Output (Mono)")
        );
        let unsaid = made_with_profile("HDMI2: x", &[]);
        assert_eq!(
            unsaid.get("node.description"),
            Some("Built-in Audio HDMI 1 Output")
        );
        let pro = made_with_profile("pro-output-0", &[]);
        assert_eq!(pro.get("priority.session"), Some("1500"));
        let digital = made_with_profile("iec958-stereo", &[]);
        assert_eq!(digital.get("priority.session"), Some("1008"));
    }

    /// A built-in card's sink of the profile `profile` described as UCM's
    /// HDMI output, with `more`.
    fn made_with_profile(profile: &str, more: &[(&str, &str)]) -> Made {
        let mut pairs = vec![
            ("api.alsa.pcm.stream", "playback"),
            ("device.profile.name", profile),
            ("device.profile.description", "HDMI 1 Output"),
        ];
        pairs.extend_from_slice(more);
        made(
            device(&BUILT_IN),
            &object(&pairs),
            "api.alsa.pcm.sink",
            44,
            |_| false,
        )
        .expect("a name free")
    }

    /// Verifies: REQ-MEDIAPOLICY-3. Technique: partition, a node of no profile.
    /// Oracle: specification.
    #[test]
    fn a_node_without_a_profile_is_described_by_its_pcm() {
        let of = |pairs: &[(&str, &str)]| {
            made(device(&[]), &object(pairs), "api.alsa.pcm.sink", 1, |_| {
                false
            })
            .expect("a name free")
        };
        let first = of(&[]);
        assert_eq!(first.get("node.description"), Some("unknown"));
        assert_eq!(
            first.get("node.name"),
            Some("alsa_output.unnamed-device.unknown.0.0")
        );
        assert_eq!(first.get("node.nick"), None);
        let sub = of(&[
            ("api.alsa.pcm.subdevice", "2"),
            ("api.alsa.pcm.name", "pcm"),
        ]);
        assert_eq!(sub.get("node.description"), Some("unknown (pcm 2)"));
        let kept = of(&[
            ("node.name", "own"),
            ("node.description", "Own"),
            ("priority.driver", "5"),
            ("media.class", "Audio/Duplex"),
        ]);
        assert_eq!(kept.get("node.name"), Some("own"));
        assert_eq!(kept.get("node.description"), Some("Own"));
        assert_eq!(kept.get("priority.session"), None);
        assert_eq!(kept.get("media.class"), Some("Audio/Duplex"));
    }

    /// Verifies: REQ-MEDIAPOLICY-3. Technique: boundary, every name of a node
    /// taken. Oracle: specification.
    #[test]
    fn a_node_whose_every_name_is_taken_is_not_made() {
        assert_eq!(
            made(device(&BUILT_IN), &[], "api.alsa.pcm.sink", 1, |_| true),
            None
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-MEDIAPOLICY-3. Technique: property, any properties a
        /// card's device says. Oracle: invariant, each key once and a name of
        /// the kept bytes.
        /// Whatever a card's device says, the node made has each key once,
        /// a name of the allowed letters, a class, and the device's global.
        #[test]
        fn a_node_made_has_each_key_once_and_a_clean_name(
            pairs in proptest::collection::vec(
                (prop_oneof![
                    Just("device.profile.name".to_owned()),
                    Just("api.alsa.pcm.stream".to_owned()),
                    Just("alsa.device".to_owned()),
                    Just("device.profile.description".to_owned()),
                    Just("audio.channels".to_owned()),
                    "[a-z.]{1,12}",
                ], ".{0,16}"),
                0..12,
            ),
            global in any::<u32>(),
        ) {
            let made = made(device(&BUILT_IN), &pairs, "api.alsa.pcm.sink", global, |_| false);
            let made = made.expect("nothing taken");
            let mut keys: Vec<&str> = made.properties.iter().map(|(key, _)| key.as_str()).collect();
            let count = keys.len();
            keys.sort_unstable();
            keys.dedup();
            prop_assert_eq!(keys.len(), count);
            let global = global.to_string();
            prop_assert_eq!(made.get("device.id"), Some(global.as_str()));
            prop_assert!(made.get("media.class").is_some());
            if pairs.iter().all(|(key, _)| key != "node.name") {
                let name = made.get("node.name").expect("a name");
                prop_assert!(name.chars().all(|letter| letter.is_ascii_alphanumeric() || "_.-".contains(letter)));
            }
        }
    }
}
