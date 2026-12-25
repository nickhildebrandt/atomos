// SPDX-License-Identifier: GPL-3.0-or-later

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
//! words for the device's state (`panel_device_state_to_localized_string`,
//! `panels/network/panel-common.c`), its addresses at its end.
//!
//! The stream is followed as the interface says: a snapshot is the whole
//! truth of the kinds asked for; a later answer of the same lineage, at a
//! generation not below the last seen, carries whole objects and the keys
//! of objects taken away; an answer of another lineage, or of an earlier
//! generation, follows a restart that lost what was seen, and the page
//! subscribes again ([`Applied::Resubscribe`]).

use std::collections::BTreeMap;

use atomos_gettext::Message;
use serde::Deserialize;

use crate::text::Text;
use crate::view::{Group, Kind, Row, View};

/// The kinds the page subscribes to.
pub const KINDS: [&str; 2] = ["network", "link"];

/// The page's messages: upstream's, and the port's own.
pub mod messages {
    use atomos_gettext::Message;

    /// The wired networks' group.
    pub const WIRED: Message = Message::new("Wired");
    /// What the configuration owns: the port's.
    pub const DECLARED: Message = Message::new(
        "These networks are part of the system configuration and change with a new version of it.",
    );
    /// No network declared: the port's.
    pub const NONE: Message = Message::new("No wired network is configured.");
    /// A network configured on its link.
    pub const CONNECTED: Message = Message::new("Connected");
    /// A network whose link is being brought to what the plan declares.
    pub const CONNECTING: Message = Message::new("Connecting");
    /// A link the plan holds administratively down.
    pub const DISABLED: Message = Message::new("Disabled");
    /// A link up as the plan declares, its network not configured on it:
    /// the Network Manager's link model says no more -- not whether a
    /// cable is in, which upstream's "Cable unplugged" says (roadmap
    /// M21.35 gives it the carrier).
    pub const STATUS_UNKNOWN: Message = Message::new("Status unknown");
    /// A link the machine does not have.
    pub const UNAVAILABLE: Message = Message::new("Unavailable");
    /// A link the plan does not manage.
    pub const UNMANAGED: Message = Message::new("Unmanaged");
    /// A link in conflict with the plan.
    pub const FAILED: Message = Message::new("Connection failed");
}

/// Why an answer could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The reply's parameters are not `Subscribe`'s.
    #[error("the network manager's answer is not its model's")]
    Malformed(#[source] serde_json::Error),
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
    /// Whether it is administratively up: the plan's word, not whether
    /// it has a carrier, which the Network Manager does not report yet
    /// (roadmap M21.35).
    pub up: bool,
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
    serde_json::from_slice(input).map_err(Error::Malformed)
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
                rows,
            }],
            status: None,
        }
    }

    /// A network's status: configured, or what its link is.
    fn status(&self, network: &Network) -> Message {
        if network.configured {
            return messages::CONNECTED;
        }
        let Some(link) = self.links.values().find(|link| link.name == network.link) else {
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
pub fn all() -> Vec<Message> {
    vec![
        messages::WIRED,
        messages::DECLARED,
        messages::NONE,
        messages::CONNECTED,
        messages::CONNECTING,
        messages::DISABLED,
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
         "link": {"name": "enp2s0", "index": 3, "kind": "ether", "managed": true, "up": false,
                  "master": null, "state": "held", "addresses": []}}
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
             "link": {"name": "enp2s0", "up": true, "state": "settling"}},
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

    #[test]
    fn a_link_s_state_becomes_upstream_s_words() {
        for (state, up, said) in [
            ("absent", true, messages::UNAVAILABLE),
            ("missing", false, messages::UNAVAILABLE),
            ("conflict", true, messages::FAILED),
            ("foreign", true, messages::UNMANAGED),
            ("held", false, messages::DISABLED),
            ("settling", false, messages::DISABLED),
            ("settling", true, messages::CONNECTING),
            // Up, and its network not there: unplugged, or a lease not
            // come yet -- which the link model does not tell apart.
            ("held", true, messages::STATUS_UNKNOWN),
        ] {
            let mut networks = Networks::default();
            applied(&mut networks, SNAPSHOT);
            let change = format!(
                r#"{{"generation": 8, "lineage": "aa", "snapshot": false, "objects": [
                {{"kind": "link", "key": "enp2s0", "generation": 8,
                 "link": {{"name": "enp2s0", "up": {up}, "state": "{state}"}}}}]}}"#
            );
            applied(&mut networks, &change);
            assert_eq!(
                networks.view().groups[0].rows[0].subtitle,
                Some(Text::of(said)),
                "{state} {up}"
            );
        }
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
        assert_eq!(all().len(), 10);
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
