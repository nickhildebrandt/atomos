// SPDX-License-Identifier: Apache-2.0

//! A sound card: the hardware behind one or more devices, its profiles --
//! the configurations it can be put in, each with its outputs and inputs
//! (`Analog Stereo Duplex`, `Digital Stereo (HDMI) Output`, `Off`) -- the
//! one active, and its ports with the profiles each is part of. A device
//! names its card by its index ([`crate::Device::card`]).

use crate::{Error, Read};

/// A profile of a card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// Its name, which the server knows it by.
    pub name: String,
    /// What a person is shown.
    pub description: String,
    /// How many outputs it gives the card.
    pub outputs: u32,
    /// How many inputs it gives the card.
    pub inputs: u32,
    /// Its priority: the higher, the better the server holds it.
    pub priority: u32,
    /// Whether it can be chosen: not where the hardware it needs is not
    /// there (`PA_AVAILABLE_NO`).
    pub available: bool,
}

/// A port of a card, and the profiles it is part of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardPort {
    /// Its name, which its device's port of the same name is.
    pub name: String,
    /// The names of the profiles it is part of.
    pub profiles: Vec<String>,
}

/// A card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    /// Its index, which its devices name.
    pub index: u32,
    /// Its name, which the server knows it by.
    pub name: String,
    /// What a person is shown, its `device.description` property: "Built-in
    /// Audio", a headset's product name; empty where it says none.
    pub description: String,
    /// What it is built as, its `device.form_factor` property where it says
    /// one: `internal` for the machine's own.
    pub form_factor: Option<String>,
    /// Where it is plugged in, its `device.bus_path` property where it says
    /// one: "pci-0000:00:14.0-usb-0:2:1.0", the same each time the same
    /// device is plugged into the same port, which tells two of one
    /// headset apart for good.
    pub bus_path: Option<String>,
    /// Its profiles.
    pub profiles: Vec<Profile>,
    /// The name of its active profile.
    pub active: Option<String>,
    /// Its ports.
    pub ports: Vec<CardPort>,
}

/// The cards a reply to [`crate::Request::Cards`] lists, as a version of
/// [`crate::OLDEST`] or later writes them (`pulsecore/protocol-native.c`'s
/// `card_fill_tagstruct`).
///
/// # Errors
///
/// [`Error`] where the reply is not a list of cards.
pub fn cards(values: &[u8]) -> Result<Vec<Card>, Error> {
    let mut read = Read::new(values);
    let mut cards = Vec::new();
    while !read.done() {
        cards.push(card(&mut read)?);
    }
    Ok(cards)
}

/// One card of a list.
fn card(read: &mut Read<'_>) -> Result<Card, Error> {
    let index = read.number()?;
    let name = read.string()?.unwrap_or_default();
    // Its module, its driver.
    read.number()?;
    read.string()?;
    let count = read.number()?;
    let mut profiles = Vec::new();
    for _ in 0..count {
        let name = read.string()?.unwrap_or_default();
        let description = read.string()?.unwrap_or_default();
        let outputs = read.number()?;
        let inputs = read.number()?;
        let priority = read.number()?;
        let available = read.number()? != 0;
        profiles.push(Profile {
            name,
            description,
            outputs,
            inputs,
            priority,
            available,
        });
    }
    let active = read.string()?;
    let mut properties = read.properties()?;
    let count = read.number()?;
    let mut ports = Vec::new();
    for _ in 0..count {
        let name = read.string()?.unwrap_or_default();
        // Its description, priority, availability, direction and
        // properties.
        read.string()?;
        read.number()?;
        read.number()?;
        read.byte()?;
        read.properties()?;
        let count = read.number()?;
        let mut names = Vec::new();
        for _ in 0..count {
            names.push(read.string()?.unwrap_or_default());
        }
        // Its latency offset, availability group and type.
        read.signed()?;
        read.string()?;
        read.number()?;
        ports.push(CardPort {
            name,
            profiles: names,
        });
    }
    Ok(Card {
        index,
        name,
        description: properties.remove("device.description").unwrap_or_default(),
        form_factor: properties.remove("device.form_factor"),
        bus_path: properties.remove("device.bus_path"),
        profiles,
        active,
        ports,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use super::{Card, CardPort, Profile, cards};
    use crate::{Error, Written};

    /// A card as `protocol-native.c` writes it at version 35: two profiles,
    /// the second not available, and one port in the first.
    pub(crate) fn written_card(index: u32, name: &str) -> Vec<u8> {
        let mut written = Written::default();
        written.number(index);
        written.string(name);
        written.number(u32::MAX);
        written.string("PipeWire");
        written.number(2);
        for (profile, available) in [("output:analog-stereo", 1), ("output:hdmi-stereo", 0)] {
            written.string(profile);
            written.string(&format!("{profile} described"));
            written.number(1);
            written.number(0);
            written.number(6500);
            written.number(available);
        }
        written.string("output:analog-stereo");
        written.properties(&BTreeMap::from([
            (
                String::from("device.description"),
                String::from("Built-in Audio"),
            ),
            (String::from("device.form_factor"), String::from("internal")),
            (String::from("device.bus"), String::from("pci")),
            (
                String::from("device.bus_path"),
                String::from("pci-0000:00:1f.3"),
            ),
        ]));
        written.number(1);
        written.string("analog-output-speaker");
        written.string("Speakers");
        written.number(100);
        written.number(2);
        written.byte(1);
        written.properties(&BTreeMap::new());
        written.number(1);
        written.string("output:analog-stereo");
        written.signed(0);
        written.none();
        written.number(0);
        written.0
    }

    #[test]
    fn a_list_of_cards_is_read_whole_with_profiles_and_ports() {
        // Requirement: M22.137, the profiles of a device's card. Technique:
        // partition (an available profile, one that is not) and boundary
        // (a list cut anywhere). Oracle: card_fill_tagstruct at version 35.
        let values = written_card(3, "alsa_card.pci");
        let read = cards(&values).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            read,
            [Card {
                index: 3,
                name: String::from("alsa_card.pci"),
                description: String::from("Built-in Audio"),
                form_factor: Some(String::from("internal")),
                bus_path: Some(String::from("pci-0000:00:1f.3")),
                profiles: vec![
                    Profile {
                        name: String::from("output:analog-stereo"),
                        description: String::from("output:analog-stereo described"),
                        outputs: 1,
                        inputs: 0,
                        priority: 6500,
                        available: true,
                    },
                    Profile {
                        name: String::from("output:hdmi-stereo"),
                        description: String::from("output:hdmi-stereo described"),
                        outputs: 1,
                        inputs: 0,
                        priority: 6500,
                        available: false,
                    },
                ],
                active: Some(String::from("output:analog-stereo")),
                ports: vec![CardPort {
                    name: String::from("analog-output-speaker"),
                    profiles: vec![String::from("output:analog-stereo")],
                }],
            }]
        );
        assert_eq!(cards(&[]), Ok(Vec::new()));
        for end in 1..values.len() {
            assert!(cards(&values[..end]).is_err(), "{end}");
        }
        assert!(matches!(cards(&[b'B', 0]), Err(Error::Type(..))));
    }
}
