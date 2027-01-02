// SPDX-License-Identifier: Apache-2.0

//! A virtual machine's settings, derived rather than written (roadmap
//! M11.8; Q-034 as Q-404 amended it, Q-424).
//!
//! Whoever attaches a card to a virtual machine chooses its hardware
//! address, so a virtual machine's is known before the machine exists: "a
//! `vm`'s is known at build time" (Q-404). Its settings are therefore no
//! answer anybody has to give. They are a pure function of the project:
//! the build of a single virtual machine derives them, binds the image by
//! them, and writes them beside the image as the record of the cards it is
//! to be given -- what the hypervisor is told, never the other way round
//! (Q-424: "its VM meeting its hardware specification").
//!
//! ## One card per network, named by what it is for
//!
//! Each wired network the image does not bind itself (Q-119) gets a card
//! of its own and arrives on it untagged: a virtual card costs nothing, and the
//! hypervisor's switch carries a VLAN, not the guest. So the settings have
//! no bonds and no tagged networks.
//!
//! The card's address is the [framed digest](atomos_cryptography::digest::framed)
//! of the project's name, the machine's and the network's, under a domain of
//! its own: the same three names give the same address on every computer
//! and in every build, and a network added or taken away moves no other
//! network's card -- a position in a list would. Two projects of one name
//! give their machines of one name the same addresses; nothing but the
//! names is the project's to tell them apart by, and the build's collision
//! check holds every address of the project to be its own (REQ-CONFIG-505).
//!
//! ## In the administrator's quadrant
//!
//! Six bytes of the digest, of which the first octet's low four bits are set
//! to `0010`: a unicast address (I/G, the multicast bit, 0) that is locally
//! administered (U/L 1), in the quadrant IEEE 802c-2017's Structured Local
//! Address Plan gives to addresses an administrator assigns (Y and Z 0, the
//! AAI) -- not the extended local identifiers of a company ID, nor the
//! standard assigned ones of a protocol. It never takes an address a
//! manufacturer was given (IEEE's OUIs are universal), and 44 bits are the
//! digest's.
//!
//! ## No disk serials
//!
//! A virtual machine has one disk, which the installer writes with a
//! partition for each pool, marked by the GUID its list on the ESP names it
//! by ([decision 0141](../../../docs/decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md),
//! Q-370): no pool is found by a disk's serial, so the settings list no
//! pools.

use atomos_cryptography::digest::framed;
use atomos_network_plan::{Found, HardwareAddress};

use crate::{Adapter, Settings, Wiring};

/// The domain of the digest a card's address is taken from: what kind of
/// name it is, kept apart from every other name atomos derives with the
/// same fields.
const DOMAIN: &str = "atomos guest hardware address";

/// The first octet's low four bits: multicast 0, locally administered 1,
/// and the administrator's quadrant of IEEE 802c-2017 (Y and Z 0).
const ADMINISTERED_UNICAST: u8 = 0b0010;

/// The hardware address of the card the network `network` of the machine
/// `machine` of the project `project` is on, as the settings and the kernel
/// write one: six lowercase hex pairs.
#[must_use]
pub fn hardware_address(project: &str, machine: &str, network: &str) -> String {
    derived_address(project, machine, network).to_string()
}

/// [`hardware_address`], as the address it is.
fn derived_address(project: &str, machine: &str, network: &str) -> HardwareAddress {
    let digest = framed(
        DOMAIN,
        &[project.as_bytes(), machine.as_bytes(), network.as_bytes()],
    );
    let mut octets = [0u8; 6];
    octets.copy_from_slice(&digest[..6]);
    octets[0] = (octets[0] & 0xf0) | ADMINISTERED_UNICAST;
    HardwareAddress::from(octets)
}

impl Settings {
    /// The settings of the virtual machine `machine` of the project
    /// `project`: its name, and each of `networks` -- those the image does
    /// not bind itself -- untagged on a card of its own, at
    /// [`hardware_address`], found on PCI: a virtual machine's network
    /// card is a PCI device of its hypervisor's, `virtio-net-pci` on QEMU
    /// and KubeVirt alike. Nothing else: no bonds, no pools, no layout.
    #[must_use]
    pub fn derived<'a>(
        project: &str,
        machine: &str,
        networks: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        let (networks, adapters) = networks
            .into_iter()
            .map(|network| {
                let adapter = derived_address(project, machine, network);
                (
                    Wiring {
                        network: network.to_owned(),
                        socket: adapter.to_string(),
                        tagged: false,
                    },
                    Adapter {
                        adapter,
                        bus: Found::Pci,
                    },
                )
            })
            .unzip();
        Self {
            hostname: Some(machine.to_owned()),
            bonds: Vec::new(),
            networks,
            adapters,
            pools: Vec::new(),
            layout: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{DOMAIN, hardware_address};
    use crate::{Naming, Settings};

    /// A name as the image gives one: what a project, a machine and a
    /// network are called -- a network's, which names a device, 15
    /// characters at most.
    fn name() -> impl Strategy<Value = String> {
        "[a-z][a-z0-9-]{0,13}[a-z0-9]"
    }

    /// Verifies: REQ-CONFIG-504. Technique: known answers. Oracle:
    /// specification -- the framed digest as `atomos_cryptography::digest::Framed`
    /// defines it (each field its length in eight bytes, least significant
    /// first, then its bytes, the domain first), computed apart from atomos
    /// by Python's `hashlib.sha256`, its first six bytes with the first
    /// octet's low four bits set to `0010`.
    #[test]
    fn a_card_s_address_is_the_framed_digest_of_the_three_names() {
        assert_eq!(DOMAIN, "atomos guest hardware address");
        for (project, machine, network, address) in [
            ("reference", "app01", "private", "52:05:71:43:ec:69"),
            ("reference", "app01", "storage", "02:9d:08:46:8f:a7"),
            ("office", "runner", "lan", "92:9d:fb:72:f0:48"),
            // The framing keeps the fields apart: one string cut in two
            // places is two inputs.
            ("ab", "c", "x", "22:90:b1:57:af:60"),
            ("a", "bc", "x", "d2:a3:f3:7f:38:06"),
        ] {
            assert_eq!(
                hardware_address(project, machine, network),
                address,
                "{project}/{machine}/{network}"
            );
        }
    }

    /// Verifies: REQ-CONFIG-505. Technique: known answers.
    /// Oracle: a birthday search over 8,000,000 machine names, by the
    /// digest computed apart from atomos as above -- 44 bits collide, as
    /// likely as not, within about five million.
    #[test]
    fn forty_four_bits_collide_where_the_search_found_them_to() {
        assert_eq!(
            hardware_address("office", "vm2636679", "lan"),
            hardware_address("office", "vm5408168", "lan"),
        );
        assert_eq!(
            hardware_address("office", "vm2636679", "lan"),
            "32:3c:a4:a3:20:7e"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CONFIG-504. Technique: property. Oracle:
        /// invariant -- the address is the kernel's form, unicast, locally
        /// administered and in IEEE 802c's administrator's quadrant; and the
        /// same three names give the same address.
        #[test]
        fn every_address_is_an_administered_unicast_in_the_kernel_s_form(
            project in name(),
            machine in name(),
            network in name(),
        ) {
            let address = hardware_address(&project, &machine, &network);
            prop_assert!(atomos_network_plan::is_hardware_address(&address), "{}", address);
            let first = u8::from_str_radix(&address[..2], 16).expect("a hex pair");
            prop_assert_eq!(first & 0b0001, 0, "unicast: {}", address);
            prop_assert_eq!(first & 0b0010, 0b0010, "locally administered: {}", address);
            prop_assert_eq!(first & 0b1100, 0, "the administrator's quadrant: {}", address);
            prop_assert_eq!(address.clone(), hardware_address(&project, &machine, &network));
        }

        /// Verifies: REQ-CONFIG-504. Technique: property, metamorphic.
        /// Oracle: invariant -- a card's address is its network's own: a
        /// network put before it, taken away or renamed moves no other
        /// network's card; and another project or machine is another
        /// address for the same network.
        #[test]
        fn a_network_s_card_is_its_own_whatever_else_the_machine_is_on(
            project in name(),
            machine in name(),
            networks in proptest::collection::btree_set(name(), 1..6),
            other in name(),
        ) {
            let networks: Vec<&str> = networks.iter().map(String::as_str).collect();
            let derived = Settings::derived(&project, &machine, networks.iter().copied());
            let fewer = Settings::derived(&project, &machine, networks[1..].iter().copied());
            prop_assert_eq!(&derived.networks[1..], &fewer.networks[..]);
            let reversed = Settings::derived(&project, &machine, networks.iter().rev().copied());
            for wiring in &derived.networks {
                prop_assert!(reversed.networks.contains(wiring));
            }
            if other != project {
                let elsewhere = Settings::derived(&other, &machine, networks.iter().copied());
                prop_assert_ne!(&elsewhere.networks[0].socket, &derived.networks[0].socket);
            }
            if other != machine {
                let beside = Settings::derived(&project, &other, networks.iter().copied());
                prop_assert_ne!(&beside.networks[0].socket, &derived.networks[0].socket);
            }
        }

        /// Verifies: REQ-CONFIG-504, REQ-NET-888. Technique: property,
        /// round trip. Oracle: specification -- the settings file's one
        /// reader: what is derived is settings a single machine's file may
        /// say, written by the one writer and read back the same, each
        /// network untagged on a card no other network is on, found on PCI.
        #[test]
        fn derived_settings_are_a_single_machine_s_file_read_back_the_same(
            project in name(),
            machine in name(),
            networks in proptest::collection::btree_set(name(), 0..6),
        ) {
            let derived = Settings::derived(&project, &machine, networks.iter().map(String::as_str));
            prop_assert_eq!(derived.hostname.as_deref(), Some(machine.as_str()));
            prop_assert!(derived.bonds.is_empty() && derived.pools.is_empty());
            prop_assert_eq!(derived.layout.as_deref(), None);
            prop_assert_eq!(derived.networks.len(), networks.len());
            for wiring in &derived.networks {
                prop_assert!(!wiring.tagged);
                prop_assert_eq!(derived.socket_is_called(&wiring.socket), Some(wiring.network.as_str()));
                // A virtual machine's card, found on PCI (attack-r13-2).
                let card = derived.card(&wiring.socket);
                prop_assert!(
                    matches!(
                        &card,
                        Ok(atomos_network_plan::Card::PermanentAddress {
                            found: atomos_network_plan::Found::Pci,
                            ..
                        })
                    ),
                    "{:?}",
                    card
                );
            }
            prop_assert_eq!(derived.adapters.len(), networks.len());
            let written = derived.written();
            let read = Settings::read_for(&written, Naming::Itself);
            prop_assert!(read.is_ok(), "{}\n{:?}", written, read);
            prop_assert_eq!(read.ok(), Some(derived));
        }
    }
}
