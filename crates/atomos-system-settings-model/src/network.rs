// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-control-center`: `panels/network/net-device-ethernet.c`,
//! `panels/network/panel-common.c`; ported to Rust, made of the atomos Network Manager's model
//! and read only.
//!
//! The Network page: GNOME Settings' network panel (`panels/network/`) for
//! the wired networks, made of the atomos Network Manager's model as its
//! Varlink interface streams it (`de.ts13.atomos.NetworkManager.Subscribe`,
//! decision 0136) in place of NetworkManager's devices and connections.
//!
//! The networks are the plan's: the image's configuration declares them,
//! and nothing on the interface changes them (A-10) -- so the page shows
//! each network, the state of its link and its addresses, and says that
//! the configuration owns them, where upstream offers to edit a
//! connection. A network is a row under **Wired**, its status upstream's
//! words for the device's state (`panel_device_status_to_localized_string`,
//! `panels/network/panel-common.c`) -- "Cable unplugged" for a link the
//! plan holds up without a carrier that carries a cable, as the Network
//! Manager's link model says it --, its addresses at its end.
//!
//! The stream is followed as the interface says: a snapshot is the whole
//! truth of the kinds asked for; a later answer of the same lineage, at a
//! generation not below the last seen, carries whole objects and the keys
//! of objects taken away; an answer of another lineage, or of an earlier
//! generation, follows a restart that lost what was seen, and the page
//! subscribes again ([`Applied::Resubscribe`]).

use std::collections::{BTreeMap, BTreeSet};

use atomos_gettext::Message;
use serde::Deserialize;

use crate::text::Text;
use crate::view::{Group, Kind, Row, View};

/// The kinds the page subscribes to.
pub const KINDS: [&str; 2] = ["network", "link"];

/// The page's messages: upstream's, and the port's own.
pub(crate) mod messages {
    use atomos_gettext::Message;

    /// The wired networks' group.
    pub(crate) const WIRED: Message = Message::new("Wired");
    /// What the configuration owns: the port's.
    pub(crate) const DECLARED: Message = Message::new(
        "These networks are part of the system configuration and change with a new version of it.",
    );
    /// No network declared: the port's.
    pub(crate) const NONE: Message = Message::new("No wired network is configured.");
    /// A network configured on its link.
    pub(crate) const CONNECTED: Message = Message::new("Connected");
    /// A network whose link is being brought to what the plan declares.
    pub(crate) const CONNECTING: Message = Message::new("Connecting");
    /// A link the plan holds administratively down.
    pub(crate) const DISABLED: Message = Message::new("Disabled");
    /// A link the plan holds up without a carrier that carries a cable:
    /// upstream's words for an Ethernet device without one in any managed
    /// state (`panel_device_status_to_localized_string`).
    pub(crate) const CABLE_UNPLUGGED: Message = Message::new("Cable unplugged");
    /// A link up as the plan declares, its network not configured on it,
    /// and no cable said to be out.
    pub(crate) const STATUS_UNKNOWN: Message = Message::new("Status unknown");
    /// A link the machine does not have.
    pub(crate) const UNAVAILABLE: Message = Message::new("Unavailable");
    /// A link the plan does not manage.
    pub(crate) const UNMANAGED: Message = Message::new("Unmanaged");
    /// A link in conflict with the plan.
    pub(crate) const FAILED: Message = Message::new("Connection failed");
}

/// Why an answer could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The reply's parameters are not `Subscribe`'s.
    #[error("the network manager's answer is not its model's")]
    Malformed(#[source] atomos_json::Error),
}

/// A network of the plan.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Network {
    /// Its name.
    pub name: String,
    /// The link it is on.
    pub link: String,
    /// Whether it is configured on the link.
    pub configured: bool,
    /// Its addresses.
    pub addresses: Vec<String>,
}

/// A link.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Link {
    /// Its name.
    pub name: String,
    /// What it is: the plan's word for a link it declares, the kernel's
    /// for one it does not.
    pub kind: String,
    /// Whether it is administratively up, as the kernel says it
    /// (`IFF_UP`), not whether it has a carrier.
    pub up: bool,
    /// Whether it has a carrier, as the kernel says it: on where a driver
    /// tracks none, and none where the kernel does not have the link.
    pub carrier: Option<bool>,
    /// The bond or bridge it is in.
    pub master: Option<String>,
    /// The link it is on, for a VLAN device or a macvlan link.
    pub parent: Option<String>,
    /// Its state as the reconciler compares it.
    pub state: String,
}

/// One object of an answer: a network or a link, or, with neither, the
/// object of its key taken away.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Object {
    /// Its kind's word.
    pub kind: String,
    /// Its key.
    pub key: String,
    /// The network, for the kind `network`.
    pub network: Option<Network>,
    /// The link, for the kind `link`.
    pub link: Option<Link>,
}

/// One answer of the stream.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Answer {
    /// The model's generation.
    pub generation: u64,
    /// The model's lineage.
    pub lineage: String,
    /// Whether this is the whole truth of the kinds asked for.
    pub snapshot: bool,
    /// The objects.
    pub objects: Vec<Object>,
}

/// An answer's parameters, a JSON object.
///
/// # Errors
///
/// [`Error::Malformed`] where they are no answer of `Subscribe`'s form.
pub fn read(input: &[u8]) -> Result<Answer, Error> {
    atomos_json::from_slice(input).map_err(Error::Malformed)
}

/// What became of an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// It was taken in.
    Taken,
    /// It follows a restart that lost what was seen: subscribe again.
    Resubscribe,
}

/// The networks and links as the stream told them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Networks {
    /// The lineage followed and the last generation seen, once a snapshot
    /// came.
    followed: Option<(String, u64)>,
    /// The networks the configuration declares, by key.
    declared: BTreeMap<String, Network>,
    /// The links by key.
    links: BTreeMap<String, Link>,
}

impl Networks {
    /// Takes `answer` in.
    pub fn apply(&mut self, answer: Answer) -> Applied {
        if answer.snapshot {
            self.declared.clear();
            self.links.clear();
        } else {
            match &self.followed {
                Some((lineage, seen))
                    if *lineage == answer.lineage && answer.generation >= *seen => {}
                _ => return Applied::Resubscribe,
            }
        }
        self.followed = Some((answer.lineage, answer.generation));
        for object in answer.objects {
            match object.kind.as_str() {
                "network" => match object.network {
                    Some(network) => {
                        self.declared.insert(object.key, network);
                    }
                    None => {
                        self.declared.remove(&object.key);
                    }
                },
                "link" => match object.link {
                    Some(link) => {
                        self.links.insert(object.key, link);
                    }
                    None => {
                        self.links.remove(&object.key);
                    }
                },
                _ => {}
            }
        }
        Applied::Taken
    }

    /// What the page shows.
    #[must_use]
    pub fn view(&self) -> View {
        // By name, in the desktop's one order of names (decision 0205), each
        // row keyed by its object's key: two networks may share a name,
        // never a key.
        let mut networks: Vec<(&String, &Network)> = self.declared.iter().collect();
        networks.sort_by(|one, other| {
            atomos_matching::compare_names(&one.1.name, &other.1.name).then(one.0.cmp(other.0))
        });
        let rows = if networks.is_empty() {
            vec![Row::new("none", Text::of(messages::NONE), Kind::Notice)]
        } else {
            networks
                .into_iter()
                .map(|(key, network)| {
                    let addresses = (!network.addresses.is_empty())
                        .then(|| Text::verbatim(&network.addresses.join(", ")));
                    Row::new(key, Text::verbatim(&network.name), Kind::Value(addresses))
                        .under(Text::of(self.status(network)))
                        .with_icon("network-wired-symbolic")
                })
                .collect()
        };
        View {
            groups: vec![Group {
                key: "wired",
                title: Some(Text::of(messages::WIRED)),
                description: Some(Text::of(messages::DECLARED)),
                header: Vec::new(),
                rows,
            }],
            status: None,
        }
    }

    /// The link of the name `name`.
    fn link(&self, name: &str) -> Option<&Link> {
        self.links.values().find(|link| link.name == name)
    }

    /// Whether `link` carries a cable, so that its carrier is a cable's: a
    /// card (the plan's `ethernet`) does; a bond or a bridge does where a
    /// member or port that carries one names it as its master; a VLAN
    /// device or a macvlan link does where the link it is on carries one.
    /// A wireless link's carrier is its association, which the Wi-Fi page
    /// says (M22.77); a dummy, a `WireGuard` link, a bridge without such a
    /// port and a link the plan does not declare carry none. Each link is
    /// looked at once, whatever an answer says of masters and parents.
    fn cabled(&self, link: &Link) -> bool {
        let mut seen = BTreeSet::new();
        let mut pending = vec![link];
        while let Some(link) = pending.pop() {
            if !seen.insert(link.name.as_str()) {
                continue;
            }
            match link.kind.as_str() {
                "ethernet" => return true,
                "bond" | "bridge" => pending.extend(
                    self.links
                        .values()
                        .filter(|member| member.master.as_deref() == Some(link.name.as_str())),
                ),
                "vlan" | "macvlan" => {
                    pending.extend(link.parent.as_deref().and_then(|parent| self.link(parent)));
                }
                _ => {}
            }
        }
        false
    }

    /// Whether `link` is one the plan holds up whose cable is out: upstream
    /// says "Cable unplugged" of an Ethernet device managed and without a
    /// carrier (`panel-common.c`), and here of every link that carries a
    /// cable ([`Networks::cabled`]). A link held down is "Disabled", never
    /// unplugged: a card's driver stops it, and with it the carrier.
    fn unplugged(&self, link: &Link) -> bool {
        link.up
            && link.carrier == Some(false)
            && matches!(link.state.as_str(), "held" | "settling")
            && self.cabled(link)
    }

    /// A network's status: its cable out, configured, or what its link
    /// is. A cable out is said first, as upstream says it: the kernel
    /// keeps a network's addresses on a card whose cable is pulled, so
    /// "configured" alone cannot be trusted to say that the cable is in.
    fn status(&self, network: &Network) -> Message {
        let link = self.link(&network.link);
        if link.is_some_and(|link| self.unplugged(link)) {
            return messages::CABLE_UNPLUGGED;
        }
        if network.configured {
            return messages::CONNECTED;
        }
        let Some(link) = link else {
            return messages::UNAVAILABLE;
        };
        match link.state.as_str() {
            "absent" | "missing" => messages::UNAVAILABLE,
            "conflict" => messages::FAILED,
            "foreign" => messages::UNMANAGED,
            _ if !link.up => messages::DISABLED,
            "settling" => messages::CONNECTING,
            _ => messages::STATUS_UNKNOWN,
        }
    }
}

/// Every message the page can show.
#[must_use]
pub(crate) fn all() -> Vec<Message> {
    vec![
        messages::WIRED,
        messages::DECLARED,
        messages::NONE,
        messages::CONNECTED,
        messages::CONNECTING,
        messages::DISABLED,
        messages::CABLE_UNPLUGGED,
        messages::STATUS_UNKNOWN,
        messages::UNAVAILABLE,
        messages::UNMANAGED,
        messages::FAILED,
    ]
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Applied, Networks, all, messages, read};
    use crate::text::Text;
    use crate::view::Kind;

    fn applied(networks: &mut Networks, json: &str) -> Applied {
        networks.apply(
            read(json.as_bytes()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        )
    }

    const SNAPSHOT: &str = r#"{"generation": 7, "lineage": "aa", "snapshot": true, "objects": [
        {"kind": "network", "key": "wan", "generation": 3,
         "network": {"name": "wan", "link": "enp1s0", "addressing": "learnt", "wayOut": true,
                     "configured": true, "addresses": ["192.0.2.7/24", "2001:db8::7/64"]}},
        {"kind": "network", "key": "lab", "generation": 4,
         "network": {"name": "lab", "link": "enp2s0", "addressing": "fixed", "wayOut": false,
                     "configured": false, "addresses": []}},
        {"kind": "link", "key": "enp2s0", "generation": 4,
         "link": {"name": "enp2s0", "index": 3, "kind": "ethernet", "managed": true, "up": false,
                  "carrier": false, "master": null, "state": "held", "addresses": []}}
    ]}"#;

    #[test]
    fn a_snapshot_shows_every_network_by_name_with_its_status_and_addresses() {
        let mut networks = Networks::default();
        assert_eq!(applied(&mut networks, SNAPSHOT), Applied::Taken);
        let shown = networks.view();
        let wired = &shown.groups[0];
        assert_eq!(wired.title, Some(Text::of(messages::WIRED)));
        assert_eq!(wired.description, Some(Text::of(messages::DECLARED)));
        let keys: Vec<&str> = wired.rows.iter().map(|row| row.key.as_str()).collect();
        assert_eq!(keys, ["lab", "wan"]);
        assert_eq!(wired.rows[0].subtitle, Some(Text::of(messages::DISABLED)));
        assert_eq!(wired.rows[0].kind, Kind::Value(None));
        assert_eq!(wired.rows[1].subtitle, Some(Text::of(messages::CONNECTED)));
        assert_eq!(
            wired.rows[1].kind,
            Kind::Value(Some(Text::verbatim("192.0.2.7/24, 2001:db8::7/64")))
        );
        assert_eq!(wired.rows[1].icon, Some("network-wired-symbolic"));
    }

    #[test]
    fn two_networks_of_one_name_keep_a_row_each_by_their_keys() {
        let mut networks = Networks::default();
        let twins = r#"{"generation": 1, "lineage": "aa", "snapshot": true, "objects": [
            {"kind": "network", "key": "b", "generation": 1,
             "network": {"name": "lan", "link": "enp1s0", "addressing": "fixed", "wayOut": false,
                         "configured": true, "addresses": []}},
            {"kind": "network", "key": "a", "generation": 1,
             "network": {"name": "lan", "link": "enp2s0", "addressing": "fixed", "wayOut": false,
                         "configured": true, "addresses": []}}
        ]}"#;
        assert_eq!(applied(&mut networks, twins), Applied::Taken);
        let keys: Vec<String> = networks.view().groups[0]
            .rows
            .iter()
            .map(|row| row.key.clone())
            .collect();
        assert_eq!(keys, ["a", "b"]);
    }

    #[test]
    fn changes_of_the_lineage_followed_are_taken_and_removals_honoured() {
        let mut networks = Networks::default();
        applied(&mut networks, SNAPSHOT);
        let change = r#"{"generation": 8, "lineage": "aa", "snapshot": false, "objects": [
            {"kind": "network", "key": "wan", "generation": 8},
            {"kind": "link", "key": "enp2s0", "generation": 8,
             "link": {"name": "enp2s0", "kind": "ethernet", "up": true, "carrier": null,
                      "state": "settling"}},
            {"kind": "lease", "key": "lab", "generation": 8}
        ]}"#;
        assert_eq!(applied(&mut networks, change), Applied::Taken);
        let shown = networks.view();
        assert_eq!(shown.groups[0].rows.len(), 1);
        assert_eq!(
            shown.groups[0].rows[0].subtitle,
            Some(Text::of(messages::CONNECTING))
        );
        let gone = r#"{"generation": 9, "lineage": "aa", "snapshot": false, "objects": [
            {"kind": "link", "key": "enp2s0", "generation": 9}
        ]}"#;
        applied(&mut networks, gone);
        assert_eq!(
            networks.view().groups[0].rows[0].subtitle,
            Some(Text::of(messages::UNAVAILABLE))
        );
    }

    #[test]
    fn an_answer_of_another_lineage_or_an_earlier_generation_asks_for_a_new_subscription() {
        let mut networks = Networks::default();
        let change = r#"{"generation": 1, "lineage": "aa", "snapshot": false, "objects": []}"#;
        assert_eq!(applied(&mut networks, change), Applied::Resubscribe);
        applied(&mut networks, SNAPSHOT);
        let other = r#"{"generation": 9, "lineage": "bb", "snapshot": false, "objects": []}"#;
        assert_eq!(applied(&mut networks, other), Applied::Resubscribe);
        let earlier = r#"{"generation": 6, "lineage": "aa", "snapshot": false, "objects": []}"#;
        assert_eq!(applied(&mut networks, earlier), Applied::Resubscribe);
        let restarted = r#"{"generation": 1, "lineage": "bb", "snapshot": true, "objects": []}"#;
        assert_eq!(applied(&mut networks, restarted), Applied::Taken);
        let none = networks.view();
        assert_eq!(none.groups[0].rows[0].kind, Kind::Notice);
        assert_eq!(none.groups[0].rows[0].title, Text::of(messages::NONE));
    }

    /// Verifies: M21.35. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_network_s_status_is_upstream_s_words_for_its_link() {
        use super::messages::{
            CABLE_UNPLUGGED, CONNECTED, CONNECTING, DISABLED, FAILED, STATUS_UNKNOWN, UNAVAILABLE,
            UNMANAGED,
        };
        // Decision 0217's table, and upstream's
        // `panel_device_status_to_localized_string`: an Ethernet device
        // managed and without a carrier says "Cable unplugged" in any
        // managed state, connected included -- here every link that carries
        // a cable (the next test); a link held down is "Disabled" here,
        // whatever its carrier (F17). A carrier `null` is none in the
        // answer: the model says none only of a link the kernel does not
        // have. Columns: configured, the link's state, up, carrier, kind.
        for (configured, state, up, carrier, kind, said) in [
            // A wired card the plan holds up, its cable out.
            (false, "held", true, "false", "ethernet", CABLE_UNPLUGGED),
            (true, "held", true, "false", "ethernet", CABLE_UNPLUGGED),
            (
                false,
                "settling",
                true,
                "false",
                "ethernet",
                CABLE_UNPLUGGED,
            ),
            // Held down: disabled, never unplugged.
            (false, "held", false, "false", "ethernet", DISABLED),
            (false, "settling", false, "null", "ethernet", DISABLED),
            // Configured, its cable in or its carrier not in the answer.
            (true, "held", true, "true", "ethernet", CONNECTED),
            (true, "held", true, "null", "ethernet", CONNECTED),
            // Up, its network not there, the cable in or the carrier not in
            // the answer: a lease not come yet, or nothing known.
            (false, "held", true, "true", "ethernet", STATUS_UNKNOWN),
            (false, "held", true, "null", "ethernet", STATUS_UNKNOWN),
            // A link whose carrier is no cable's: never unplugged.
            (true, "held", true, "false", "wireless", CONNECTED),
            (false, "held", true, "false", "wireguard", STATUS_UNKNOWN),
            (false, "held", true, "false", "dummy", STATUS_UNKNOWN),
            (false, "settling", true, "true", "ethernet", CONNECTING),
            (false, "settling", true, "null", "ethernet", CONNECTING),
            // Another link under its name: its carrier is not the plan's.
            (false, "conflict", true, "false", "ethernet", FAILED),
            (false, "absent", true, "null", "ethernet", UNAVAILABLE),
            (false, "missing", false, "null", "ethernet", UNAVAILABLE),
            (false, "foreign", true, "false", "device", UNMANAGED),
        ] {
            let mut networks = Networks::default();
            applied(&mut networks, SNAPSHOT);
            let change = format!(
                r#"{{"generation": 8, "lineage": "aa", "snapshot": false, "objects": [
                {{"kind": "network", "key": "lab", "generation": 8,
                 "network": {{"name": "lab", "link": "enp2s0", "configured": {configured},
                             "addresses": []}}}},
                {{"kind": "link", "key": "enp2s0", "generation": 8,
                 "link": {{"name": "enp2s0", "kind": "{kind}", "up": {up}, "carrier": {carrier},
                          "state": "{state}"}}}}]}}"#
            );
            assert_eq!(applied(&mut networks, &change), Applied::Taken);
            assert_eq!(
                networks.view().groups[0].rows[0].subtitle,
                Some(Text::of(said)),
                "{configured} {state} {up} {carrier} {kind}"
            );
        }
    }

    /// Verifies: M21.35. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_link_over_links_is_unplugged_only_where_a_cable_is_beneath_it() {
        use super::messages::{CABLE_UNPLUGGED, CONNECTED};
        // The coordinator's ruling on M21.35 (2026-12-25): a bridge or a
        // bond is unplugged only where a port or member that carries a
        // cable names it as master, a VLAN device or a macvlan link only
        // where the link it is on carries one. The network is configured on
        // `enp2s0`, held up without a carrier. Columns: its kind, the link
        // it is on, the links beneath, what is said.
        // A link object of `name`, of `kind`, in `master`, on `parent`.
        let of = |name: &str, kind: &str, master: &str, parent: &str| {
            format!(
                r#"{{"kind": "link", "key": "{name}", "link": {{"name": "{name}", "kind": "{kind}",
                    "up": true, "carrier": false, "master": {master}, "parent": {parent},
                    "state": "held"}}}}"#
            )
        };
        let card = |name: &str, master: &str| of(name, "ethernet", master, "null");
        for (kind, parent, beneath, said) in [
            // A bond or a bridge with a card that names it as master.
            (
                "bond",
                "null",
                vec![card("enp9s0", r#""enp2s0""#)],
                CABLE_UNPLUGGED,
            ),
            (
                "bridge",
                "null",
                vec![card("enp9s0", r#""enp2s0""#)],
                CABLE_UNPLUGGED,
            ),
            // A bridge with no port, with a port no cable is in (a link the
            // plan does not declare, said by the kernel's word), or a card
            // that names another master: no cable is its.
            ("bridge", "null", vec![], CONNECTED),
            (
                "bridge",
                "null",
                vec![of("vnet0", "veth", r#""enp2s0""#, "null")],
                CONNECTED,
            ),
            (
                "bond",
                "null",
                vec![card("enp9s0", r#""bond1""#)],
                CONNECTED,
            ),
            // A bridge over a bond of cards: a cable beneath both.
            (
                "bridge",
                "null",
                vec![
                    of("bond0", "bond", r#""enp2s0""#, "null"),
                    card("enp9s0", r#""bond0""#),
                ],
                CABLE_UNPLUGGED,
            ),
            // A VLAN device or a macvlan link on a card, or on a bond of
            // cards.
            (
                "vlan",
                r#""enp9s0""#,
                vec![card("enp9s0", "null")],
                CABLE_UNPLUGGED,
            ),
            (
                "macvlan",
                r#""enp9s0""#,
                vec![card("enp9s0", "null")],
                CABLE_UNPLUGGED,
            ),
            (
                "vlan",
                r#""bond0""#,
                vec![
                    of("bond0", "bond", "null", "null"),
                    card("enp9s0", r#""bond0""#),
                ],
                CABLE_UNPLUGGED,
            ),
            // On a wireless card, on a link the answer does not have, or on
            // none: no cable.
            (
                "vlan",
                r#""wlan0""#,
                vec![of("wlan0", "wireless", "null", "null")],
                CONNECTED,
            ),
            ("macvlan", r#""enp9s0""#, vec![], CONNECTED),
            ("vlan", "null", vec![], CONNECTED),
            // Two VLANs on each other: each looked at once, no cable.
            (
                "vlan",
                r#""vlan1""#,
                vec![of("vlan1", "vlan", "null", r#""enp2s0""#)],
                CONNECTED,
            ),
        ] {
            assert_eq!(
                status_over(kind, parent, &beneath),
                Some(Text::of(said)),
                "{kind} on {parent} over {beneath:?}"
            );
        }
    }

    /// The status of the network `lab`, configured on `enp2s0`, a link of
    /// `kind` held up without a carrier on `parent`, with the link objects
    /// `beneath` beside it.
    fn status_over(kind: &str, parent: &str, beneath: &[String]) -> Option<Text> {
        let mut networks = Networks::default();
        applied(&mut networks, SNAPSHOT);
        let mut objects = vec![
            r#"{"kind": "network", "key": "lab", "network": {"name": "lab", "link": "enp2s0",
                "configured": true, "addresses": []}}"#
                .to_owned(),
            format!(
                r#"{{"kind": "link", "key": "enp2s0", "link": {{"name": "enp2s0", "kind": "{kind}",
                    "up": true, "carrier": false, "parent": {parent}, "state": "held"}}}}"#
            ),
        ];
        objects.extend(beneath.iter().cloned());
        let change = format!(
            r#"{{"generation": 8, "lineage": "aa", "snapshot": false, "objects": [{}]}}"#,
            objects.join(",")
        );
        assert_eq!(applied(&mut networks, &change), Applied::Taken);
        networks.view().groups[0].rows[0].subtitle.clone()
    }

    /// Verifies: M21.35. Technique: partition. Oracle: specification.
    #[test]
    fn a_link_said_without_its_carrier_has_none_and_without_its_kind_is_refused() {
        // The interface's `carrier: ?bool` may be left out, as Varlink lets
        // a null field be; `kind: string` may not.
        let link = |fields: &str| {
            read(
                format!(
                    r#"{{"generation": 1, "lineage": "aa", "snapshot": true, "objects": [
                    {{"kind": "link", "key": "enp2s0", "link": {{"name": "enp2s0", {fields}}}}}]}}"#
                )
                .as_bytes(),
            )
            .map(|answer| answer.objects[0].link.clone())
        };
        let without = link(r#""kind": "ethernet", "up": true, "state": "held""#)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(without.map(|link| link.carrier), Some(None));
        // Well-formed JSON whose data is not a link's: no kind.
        assert!(matches!(
            link(r#""up": true, "carrier": false, "state": "held""#),
            Err(super::Error::Malformed(error)) if error.fault() == "a value is not what the document holds there"
        ));
    }

    #[test]
    fn an_answer_of_another_form_is_refused() {
        for json in [
            "",
            "[]",
            r#"{"generation": -1, "lineage": "a", "snapshot": true, "objects": []}"#,
        ] {
            assert!(read(json.as_bytes()).is_err(), "{json}");
        }
        assert_eq!(all().len(), 11);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn no_input_panics(input in proptest::collection::vec(any::<u8>(), 0..256)) {
            let mut networks = Networks::default();
            if let Ok(answer) = read(&input) {
                networks.apply(answer);
                let _ = networks.view();
            }
        }

        #[test]
        fn the_rows_are_the_networks_in_order_of_name_whatever_order_they_came_in(
            names in proptest::collection::btree_set("[a-z]{1,8}", 1..8),
            seed in any::<u64>(),
        ) {
            let mut listed: Vec<String> = names.iter().cloned().collect();
            let count = listed.len();
            listed.rotate_left(usize::try_from(seed % u64::try_from(count).unwrap_or(1)).unwrap_or(0));
            let objects: Vec<String> = listed.iter().map(|name| format!(
                r#"{{"kind": "network", "key": "{name}", "network": {{"name": "{name}", "link": "x", "configured": true, "addresses": []}}}}"#
            )).collect();
            let json = format!(r#"{{"generation": 1, "lineage": "l", "snapshot": true, "objects": [{}]}}"#, objects.join(","));
            let mut networks = Networks::default();
            applied(&mut networks, &json);
            let keys: Vec<String> = networks.view().groups[0].rows.iter().map(|row| row.key.clone()).collect();
            prop_assert_eq!(keys, names.into_iter().collect::<Vec<_>>());
        }
    }
}
