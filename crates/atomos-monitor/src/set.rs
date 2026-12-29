// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `mutter`: `src/backends/meta-monitor.c`, `src/backends/meta-monitor-manager.c`;
//! `kwin`: `src/outputconfigurationstore.cpp`; read in behaviour and not translated, a monitor
//! known by its EDID and the connector compared only between twins.
//!
//! A set of monitors, recognised by who they are (decision 0341).
//!
//! A monitor is known by what its EDID says of it -- its maker, product and
//! serial number -- not by the connector it is on: a dock numbers the
//! connectors behind it anew from one plugging to the next and from one of
//! its ports to another (`DP-5` today, `DP-7` tomorrow), and a
//! configuration keyed by the connector, as Mutter's `MetaMonitorSpec` and
//! R22.41's first words keyed it, is lost each time. The connector enters a
//! monitor's [`Key`] only where nothing else tells it apart: between two
//! monitors of the same set that say the same maker, product and serial --
//! two of one model that give no serial, the commonest desk of two -- and
//! for a monitor with no EDID at all. `KWin` 6 identifies an output the same
//! way: by its EDID, and by its connector only among outputs whose EDIDs
//! are alike.
//!
//! The [`Set`] is the sorted keys of the monitors counted: every connected
//! one, but the machine's own panel while its lid is closed and another
//! monitor is connected ([`counted`]), as Mutter leaves a closed laptop's
//! panel out. Each set is a configuration of its own: the laptop alone,
//! the laptop at the desk, the desk with the lid closed.
//!
//! Where a set was remembered under other connectors -- the same monitors,
//! the dock on another port -- [`correspondence`] finds which monitor was
//! which: the monitors alike in all but the connector are matched in the
//! connectors' natural order, the only order a renumbering keeps.

use crate::Identity;

/// What a monitor of a set is remembered by: its maker, product and serial
/// as its EDID says them, and its connector only where those leave it alike
/// to another monitor of the set, or where it has no EDID. Its texts are
/// printable ASCII, trimmed and never empty, as the EDID reader keeps a
/// monitor's texts: what is written of it in the monitors' files and the
/// journal is nothing but letters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    manufacturer: Option<String>,
    product: Option<u16>,
    serial: Option<String>,
    connector: Option<String>,
}

/// `text` kept to printable ASCII and spaces, trimmed; none where nothing
/// is left.
fn printable(text: Option<&str>) -> Option<String> {
    let kept: String = text?
        .chars()
        .filter(|character| character.is_ascii_graphic() || *character == ' ')
        .collect();
    let kept = kept.trim();
    (!kept.is_empty()).then(|| kept.to_owned())
}

impl Key {
    /// The key of a monitor of `manufacturer`, `product` and `serial` --
    /// those its EDID gives -- and, where it needs one, `connector`: each
    /// text kept to printable ASCII and trimmed, and none where nothing of
    /// it is left.
    #[must_use]
    pub fn of(
        manufacturer: Option<&str>,
        product: Option<u16>,
        serial: Option<&str>,
        connector: Option<&str>,
    ) -> Self {
        Self {
            manufacturer: printable(manufacturer),
            product,
            serial: printable(serial),
            connector: printable(connector),
        }
    }

    /// The maker's PNP ID.
    #[must_use]
    pub fn manufacturer(&self) -> Option<&str> {
        self.manufacturer.as_deref()
    }

    /// The maker's product code.
    #[must_use]
    pub const fn product(&self) -> Option<u16> {
        self.product
    }

    /// The serial number.
    #[must_use]
    pub fn serial(&self) -> Option<&str> {
        self.serial.as_deref()
    }

    /// The connector, where nothing else tells the monitor apart.
    #[must_use]
    pub fn connector(&self) -> Option<&str> {
        self.connector.as_deref()
    }

    /// The monitor wherever it is plugged: the key without its connector,
    /// where its EDID says who it is; the key as it is for a monitor
    /// without EDID, which its connector alone names. What a monitor's
    /// own settings -- a person's scale, the mode it was last shown in --
    /// are remembered by, in every set it is part of.
    #[must_use]
    pub fn monitor(&self) -> Self {
        Self {
            connector: if self.identified() {
                None
            } else {
                self.connector.clone()
            },
            ..self.clone()
        }
    }

    /// The key without its connector: what the monitor is, wherever it is
    /// plugged.
    fn make(&self) -> (Option<&str>, Option<u16>, Option<&str>) {
        (
            self.manufacturer.as_deref(),
            self.product,
            self.serial.as_deref(),
        )
    }

    /// Whether its EDID said anything of it.
    fn identified(&self) -> bool {
        self.manufacturer.is_some() || self.product.is_some() || self.serial.is_some()
    }
}

impl std::fmt::Display for Key {
    /// `DEL 0xa0b1 (CN0X1)`, `DEL 0xa0b1 on DP-5`, `a monitor without EDID
    /// on HDMI-A-1`: the maker, the product and the serial where the EDID
    /// gives them, and the connector where the key holds one.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if !self.identified() {
            formatter.write_str("a monitor without EDID")?;
        }
        let mut words = Vec::new();
        if let Some(manufacturer) = &self.manufacturer {
            words.push(manufacturer.clone());
        }
        if let Some(product) = self.product {
            words.push(format!("{product:#06x}"));
        }
        if let Some(serial) = &self.serial {
            words.push(format!("({serial})"));
        }
        formatter.write_str(&words.join(" "))?;
        match &self.connector {
            Some(connector) => write!(formatter, " on {connector}"),
            None => Ok(()),
        }
    }
}

/// A set of monitors: the keys of the monitors counted, sorted, no two
/// alike.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Set(Vec<Key>);

impl Set {
    /// The set of `keys`, where no two are alike; none otherwise.
    #[must_use]
    pub fn of(mut keys: Vec<Key>) -> Option<Self> {
        keys.sort();
        let before = keys.len();
        keys.dedup();
        (keys.len() == before).then_some(Self(keys))
    }

    /// The set of `keys` as they stand, where each is before the next in
    /// their order: how a file names a set, whose monitors are named by
    /// their places in it, so that a set out of order is refused and never
    /// sorted anew under its places.
    #[must_use]
    pub(crate) fn in_order(keys: Vec<Key>) -> Option<Self> {
        keys.windows(2)
            .all(|pair| pair[0] < pair[1])
            .then_some(Self(keys))
    }

    /// Its keys, sorted.
    #[must_use]
    pub fn keys(&self) -> &[Key] {
        &self.0
    }

    /// How many monitors it has.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it has none: a machine with no monitor counted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The place of `key` among its keys.
    #[must_use]
    pub fn position(&self, key: &Key) -> Option<usize> {
        self.0.binary_search(key).ok()
    }

    /// The places of its monitors in the order of who they are: by maker,
    /// product and serial, and monitors alike in all of those in their
    /// connectors' natural order -- the only order a renumbering of the
    /// connectors keeps. The same monitors on other connectors stand in
    /// the same order, monitor for monitor, which is how
    /// [`correspondence`] matches them; the keys' own order does not
    /// (`DP-10` sorts before `DP-9`).
    #[must_use]
    pub fn natural_order(&self) -> Vec<usize> {
        let mut places: Vec<usize> = (0..self.len()).collect();
        places.sort_by_key(|&place| {
            let key = &self.0[place];
            (key.make(), natural(key.connector.as_deref()))
        });
        places
    }
}

impl std::fmt::Display for Set {
    /// Its monitors, one after the other: `BOE 0x0a3e, DEL 0xa0b1 (CN0X1)`;
    /// `no monitor` for none.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0.is_empty() {
            return formatter.write_str("no monitor");
        }
        let keys: Vec<String> = self.0.iter().map(ToString::to_string).collect();
        formatter.write_str(&keys.join(", "))
    }
}

/// A set recognised: the set, and the key of each monitor it was
/// recognised from, in their order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recognised {
    /// The set.
    pub set: Set,
    /// Each monitor's key, in the order of the monitors given.
    pub keys: Vec<Key>,
}

/// Why monitors make no set: two on connectors of one name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unrecognised {
    /// Two monitors on connectors named alike: a connector names one place
    /// on the machine, a second device's named with its device.
    #[error(
        "two monitors are on connectors named {0}: a second device's connectors are named with their device"
    )]
    Connector(String),
}

/// The set `monitors` make, each monitor's key its maker, product and
/// serial, and its connector where another of `monitors` says the same
/// three or it has no EDID.
///
/// # Errors
///
/// [`Unrecognised::Connector`] where two monitors are on connectors named
/// alike -- the same name on two devices --, which would tell two twins,
/// or two monitors without EDID, apart by nothing: one would be lost.
pub fn recognise(monitors: &[Identity]) -> Result<Recognised, Unrecognised> {
    let repeated = monitors.iter().enumerate().find_map(|(place, identity)| {
        monitors[..place]
            .iter()
            .any(|other| other.connector == identity.connector)
            .then(|| identity.connector.clone())
    });
    if let Some(connector) = repeated {
        return Err(Unrecognised::Connector(connector));
    }
    let unplugged = |identity: &Identity| {
        Key::of(
            identity.manufacturer.as_deref(),
            identity.product,
            identity.serial.as_deref(),
            None,
        )
    };
    let keys: Vec<Key> = monitors
        .iter()
        .map(|identity| {
            let key = unplugged(identity);
            let alike = monitors
                .iter()
                .filter(|other| unplugged(other) == key)
                .count();
            if alike > 1 || !key.identified() {
                Key {
                    connector: printable(Some(&identity.connector)),
                    ..key
                }
            } else {
                key
            }
        })
        .collect();
    let mut sorted = keys.clone();
    // The connectors are apart, so no two keys are alike: two monitors
    // alike in all else hold their connectors.
    sorted.sort();
    Ok(Recognised {
        set: Set(sorted),
        keys,
    })
}

/// Which of the connected monitors, each by whether it is the machine's own
/// panel, count in its set: all of them, but the panels while the lid is
/// closed and a monitor that is no panel is connected, which is how a
/// closed laptop at a desk is used (Mutter's `is_lid_closed`).
#[must_use]
pub fn counted(built_in: &[bool], lid_closed: bool) -> Vec<bool> {
    let docked = built_in.iter().any(|&panel| !panel);
    built_in
        .iter()
        .map(|&panel| !(panel && lid_closed && docked))
        .collect()
}

/// A connector's name in its natural order: its letters, then the number
/// it ends in as a number, so that `DP-10` comes after `DP-9`.
pub(crate) fn natural(connector: Option<&str>) -> (String, u64, String) {
    let name = connector.unwrap_or_default();
    let digits = name.len() - name.trim_end_matches(|c: char| c.is_ascii_digit()).len();
    let (stem, number) = name.split_at(name.len() - digits);
    (
        stem.to_owned(),
        number.parse().unwrap_or(u64::MAX),
        name.to_owned(),
    )
}

/// Where each monitor of `remembered` is in `now`, by its place in each
/// set's keys, where the two are the same monitors on other connectors: the
/// same makers, products and serials, as many of each. Monitors alike in
/// all but the connector are matched in their connectors' natural order; a
/// monitor without EDID, which only its connector names, only to itself.
/// None where the monitors differ.
#[must_use]
pub fn correspondence(remembered: &Set, now: &Set) -> Option<Vec<usize>> {
    if remembered.len() != now.len() {
        return None;
    }
    let (from, to) = (remembered.natural_order(), now.natural_order());
    let mut found = vec![0; remembered.len()];
    for (&was, &is) in from.iter().zip(&to) {
        if remembered.0[was].monitor() != now.0[is].monitor() {
            return None;
        }
        found[was] = is;
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop, proptest};

    use super::{Key, Recognised, Set, Unrecognised, correspondence, counted, natural};
    use crate::Identity;

    /// The set `monitors` make, their connectors apart.
    fn recognise(monitors: &[Identity]) -> Recognised {
        super::recognise(monitors).expect("connectors apart")
    }

    fn monitor(connector: &str, product: u16, serial: Option<&str>) -> Identity {
        Identity {
            connector: connector.to_owned(),
            manufacturer: Some(String::from("DEL")),
            product: Some(product),
            serial: serial.map(str::to_owned),
        }
    }

    fn bare(connector: &str) -> Identity {
        Identity {
            connector: connector.to_owned(),
            manufacturer: None,
            product: None,
            serial: None,
        }
    }

    /// Verifies: REQ-DISPLAY-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_monitor_is_known_by_its_edid_wherever_it_is_plugged() {
        let at_home = recognise(&[monitor("DP-5", 0xa0b1, Some("CN0X1")), bare("eDP-1")]);
        let elsewhere = recognise(&[bare("eDP-1"), monitor("DP-7", 0xa0b1, Some("CN0X1"))]);
        assert_eq!(at_home.set, elsewhere.set);
        assert_eq!(at_home.keys[0].connector(), None);
        assert_eq!(at_home.keys[0], elsewhere.keys[1]);
        // A monitor without EDID is known by its connector alone.
        assert_eq!(at_home.keys[1].connector(), Some("eDP-1"));
    }

    /// Verifies: REQ-DISPLAY-1. Technique: partition. Oracle: specification.
    #[test]
    fn two_monitors_alike_in_all_else_are_told_apart_by_their_connectors() {
        let desk = recognise(&[monitor("DP-1", 0x4142, None), monitor("DP-2", 0x4142, None)]);
        assert_eq!(desk.set.len(), 2);
        assert_eq!(
            desk.keys
                .iter()
                .map(|key| key.connector())
                .collect::<Vec<_>>(),
            [Some("DP-1"), Some("DP-2")]
        );
        // Their serials tell them apart where they give them.
        let served = recognise(&[
            monitor("DP-1", 0x4142, Some("A")),
            monitor("DP-2", 0x4142, Some("B")),
        ]);
        assert!(served.keys.iter().all(|key| key.connector().is_none()));
    }

    /// Verifies: REQ-DISPLAY-1. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_closed_lid_leaves_the_panel_out_only_where_another_monitor_is_there() {
        assert_eq!(counted(&[true, false], true), [false, true]);
        assert_eq!(counted(&[true, false], false), [true, true]);
        assert_eq!(counted(&[true], true), [true]);
        assert_eq!(counted(&[], true), Vec::<bool>::new());
    }

    /// Verifies: REQ-DISPLAY-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_set_and_its_keys_read_as_a_person_reads_them() {
        let recognised = recognise(&[
            monitor("DP-1", 0xa0b1, Some("CN0X1")),
            monitor("DP-2", 0x4142, None),
            monitor("DP-3", 0x4142, None),
            bare("HDMI-A-1"),
        ]);
        assert_eq!(
            recognised.set.to_string(),
            "a monitor without EDID on HDMI-A-1, DEL 0x4142 on DP-2, DEL 0x4142 on DP-3, \
             DEL 0xa0b1 (CN0X1)"
        );
        assert_eq!(
            Set::of(Vec::new()).map(|set| set.to_string()).as_deref(),
            Some("no monitor")
        );
    }

    /// Verifies: REQ-DISPLAY-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_set_of_two_keys_alike_is_none() {
        let key = Key::of(Some("DEL"), None, None, None);
        assert_eq!(Set::of(vec![key.clone(), key.clone()]), None);
        let set = Set::of(vec![key.clone()]).expect("one key");
        assert_eq!((set.len(), set.is_empty()), (1, false));
        assert_eq!(set.position(&key), Some(0));
    }

    /// Verifies: REQ-DISPLAY-1. Technique: partition. Oracle: specification.
    #[test]
    fn connectors_are_ordered_by_the_number_they_end_in() {
        let mut names = ["DP-10", "DP-9", "DP-1", "HDMI-A-1", "DP"];
        names.sort_by_key(|name| natural(Some(name)));
        assert_eq!(names, ["DP", "DP-1", "DP-9", "DP-10", "HDMI-A-1"]);
    }

    /// Verifies: REQ-DISPLAY-1. Technique: partition. Oracle: specification.
    #[test]
    fn the_same_monitors_on_other_connectors_correspond_in_their_connectors_order() {
        let remembered = recognise(&[
            monitor("DP-5", 0x4142, None),
            monitor("DP-6", 0x4142, None),
            monitor("DP-4", 0xa0b1, Some("X")),
        ]);
        let now = recognise(&[
            monitor("DP-10", 0x4142, None),
            monitor("DP-9", 0x4142, None),
            monitor("DP-8", 0xa0b1, Some("X")),
        ]);
        assert_ne!(remembered.set, now.set);
        let found = correspondence(&remembered.set, &now.set).expect("the same monitors");
        let place = |set: &Set, key: &Key| set.position(key).expect("in the set");
        // DP-5 was the first of the two, as DP-9 is now.
        assert_eq!(
            found[place(&remembered.set, &remembered.keys[0])],
            place(&now.set, &now.keys[1])
        );
        assert_eq!(
            found[place(&remembered.set, &remembered.keys[2])],
            place(&now.set, &now.keys[2])
        );
        // Another monitor, or one more: no correspondence.
        let other = recognise(&[monitor("DP-1", 0x4143, None), monitor("DP-2", 0x4142, None)]);
        let pair = recognise(&[monitor("DP-1", 0x4142, None), monitor("DP-2", 0x4142, None)]);
        assert_eq!(correspondence(&other.set, &pair.set), None);
        assert_eq!(correspondence(&remembered.set, &pair.set), None);
        // A monitor without EDID is its connector: the panel without EDID
        // on eDP-1 is no projector without EDID on HDMI-A-1.
        let bare = |connector: &str| Identity {
            connector: connector.to_owned(),
            manufacturer: None,
            product: None,
            serial: None,
        };
        let with_panel = recognise(&[bare("eDP-1"), monitor("DP-1", 0x4142, Some("X"))]);
        let with_projector = recognise(&[bare("HDMI-A-1"), monitor("DP-2", 0x4142, Some("X"))]);
        assert_eq!(correspondence(&with_panel.set, &with_projector.set), None);
        let again = recognise(&[bare("eDP-1"), monitor("DP-2", 0x4142, Some("X"))]);
        assert!(correspondence(&with_panel.set, &again.set).is_some());
    }

    /// Verifies: REQ-DISPLAY-1. Technique: partition. Oracle: specification.
    #[test]
    fn two_monitors_on_connectors_named_alike_are_refused_never_merged() {
        // Two twins without serials on DP-1 of two devices.
        let refused =
            super::recognise(&[monitor("DP-1", 0x4142, None), monitor("DP-1", 0x4142, None)]);
        assert_eq!(refused, Err(Unrecognised::Connector(String::from("DP-1"))));
        assert_eq!(
            refused.map_err(|why| why.to_string()),
            Err(String::from(
                "two monitors are on connectors named DP-1: a second device's connectors are named with their device"
            ))
        );
        // Named with their devices, they are two.
        let named = recognise(&[
            monitor("card0-DP-1", 0x4142, None),
            monitor("card1-DP-1", 0x4142, None),
        ]);
        assert_eq!(named.set.len(), 2);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-DISPLAY-1. Technique: property, metamorphic. Oracle: relation.
        #[test]
        fn a_set_is_the_same_whatever_order_its_monitors_are_found_in(
            products in prop::collection::vec((0_u16..3, any::<bool>()), 0..6),
            turn in 0_usize..6,
        ) {
            let monitors: Vec<Identity> = products
                .iter()
                .enumerate()
                .map(|(place, &(product, serial))| {
                    monitor(&format!("DP-{place}"), product, serial.then_some("S"))
                })
                .collect();
            let mut turned = monitors.clone();
            let count = turned.len();
            turned.rotate_left(turn.min(count));
            let (one, other) = (recognise(&monitors), recognise(&turned));
            assert_eq!(&one.set, &other.set);
            assert_eq!(one.set.len(), monitors.len());
            // Every monitor's key is in the set, and a renumbering of every
            // connector still corresponds.
            for key in &one.keys {
                assert!(one.set.position(key).is_some());
            }
            let moved: Vec<Identity> = monitors
                .iter()
                .enumerate()
                .map(|(place, identity)| Identity {
                    connector: format!("DP-{}", place + 20),
                    ..identity.clone()
                })
                .collect();
            let moved = recognise(&moved);
            let found = correspondence(&one.set, &moved.set).expect("the same monitors");
            for (was, is) in one.keys.iter().zip(&moved.keys) {
                let (was, is) = (one.set.position(was), moved.set.position(is));
                assert_eq!(was.map(|was| found[was]), is);
            }
        }
    }
}
