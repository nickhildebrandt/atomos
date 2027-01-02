// SPDX-License-Identifier: Apache-2.0

//! What the tests of persons' profiles share (roadmap M21.31): a laptop's
//! plan, the profiles they change, and the profiles' directory as the
//! program writes it.

use std::collections::BTreeMap;

use atomos_network_manager::profile::layer::{Key, Stored};
use atomos_network_manager::profile::{Kind, Owner, Profile, Wired, Wlan};
use atomos_network_manager::wifi::security::Proven;
use atomos_network_plan::{Link, LinkKind, OrderedPlan, Plan, SecretReference};

use super::name;

/// A laptop's plan: its wired card `eth0` and wireless card `wlan0`
/// declared, and the wireless network `office` on `wlan0`, as the program
/// reads it.
pub(crate) fn laptop() -> OrderedPlan {
    let card = |link: &str, kind| Link {
        name: name(link),
        kind,
        master: None,
    };
    Plan {
        machine: "laptop".to_owned(),
        links: vec![
            card(
                "eth0",
                LinkKind::Ethernet {
                    card: atomos_network_plan::Card::of("52:54:00:00:00:01", |_| {
                        Some(atomos_network_plan::Found::Pci)
                    })
                    .expect("a card"),
                },
            ),
            card(
                "wlan0",
                LinkKind::Wireless {
                    card: atomos_network_plan::Card::of("52:54:00:00:00:02", |_| {
                        Some(atomos_network_plan::Found::Pci)
                    })
                    .expect("a card"),
                },
            ),
        ],
        wlans: vec![atomos_network_plan::Wlan {
            network: name("office"),
            link: name("wlan0"),
            ssid: "office".to_owned(),
            passphrase: SecretReference::try_from("office-passphrase".to_owned())
                .expect("a vault entry"),
        }],
        ..Plan::default()
    }
    .ordered()
    .expect("an order")
}

/// The wireless network `home` of uid 1000, which asks a secret.
pub(crate) fn wireless_home() -> Profile {
    Profile {
        name: "Home".to_owned(),
        owner: Owner::User(1000),
        autoconnect: true,
        kind: Kind::Wlan(Wlan {
            ssid: "686f6d65".to_owned(),
            hidden: false,
            proven: Proven::Secret,
            frequencies: Vec::new(),
            passphrase: None,
        }),
    }
}

/// Another wireless network of uid 1000's, of the same SSID.
pub(crate) fn wireless_cafe() -> Profile {
    Profile {
        name: "Cafe".to_owned(),
        ..wireless_home()
    }
}

/// The wired network of uid 1000's dock, on the card `card`, joining by
/// itself.
pub(crate) fn wired_dock(card: &str) -> Profile {
    Profile {
        name: "Dock".to_owned(),
        owner: Owner::User(1000),
        autoconnect: true,
        kind: Kind::Wired(Wired { card: name(card) }),
    }
}

/// The profiles' directory, as the program writes it: `writes` made.
pub(crate) fn directory_written(directory: &mut BTreeMap<Key, Profile>, writes: &[Stored]) {
    for write in writes {
        match write {
            Stored::Keep(profile) => {
                directory.insert(profile.key(), profile.clone());
            }
            Stored::Forget(key) => {
                directory.remove(key);
            }
        }
    }
}
