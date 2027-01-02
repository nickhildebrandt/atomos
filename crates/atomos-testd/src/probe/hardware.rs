// SPDX-License-Identifier: Apache-2.0

//! The hardware addresses the prober puts on a machine's wire -- a card of
//! its own, the source of a frame it makes -- each with one user.
//!
//! **Why one user each.** What the machine keeps of a hardware address --
//! a lease of Kea's, the ingress program's record of a client that holds
//! one, the budget it holds a source to (decision 0086) -- outlives the
//! claim that made it. Two claims of one address would each meet what the
//! other left: a flood that borrows a client's source spends that
//! client's own budget, and the next claim to lease the client would ask
//! on a budget it did not spend (a review of the flood claims, 2026-12-28,
//! whose measurement 0478 is not yet on develop).
//!
//! - [`Card`]: every address of the prober's that is fixed, one variant
//!   for each user, the address its one `match` -- the table a test holds
//!   to its one rule: no address twice, and none in a family below.
//! - [`flooder`] and [`newcomer`]: the families of addresses a claim draws
//!   as it runs -- a flood's made-up clients, `a7` in the third byte, and a
//!   new client after a flood, `02:00:00:a7` before two drawn bytes. The
//!   fixed addresses are all `02:00:00:00` before their last two bytes,
//!   which neither family is.
//!
//! The name claims' clients ask from addresses the claims themselves
//! carry (`atomos_config::expectations::ASKING`, `02:00:00:00:4e:01` to
//! `:05`), and each claim's [`witness`] from one of its client's, which
//! the test holds to the same rule.

use atomos_test_world::claim::Flood;

use crate::ingress::frames::made_up;

/// A card of the prober's own with a fixed hardware address, by its one
/// user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Card {
    /// The client that holds a lease before a flood sent in its manner
    /// (`ingress:dhcp_flood*/<network>`, `dhcp-flood-withstood`): one for
    /// each manner, so that a flood that borrows its client's source
    /// spends the budget of no other flood's client.
    Known(Flood),
    /// The other device beside a reflector's flood, which announces itself
    /// into it (`reflections-withstood`).
    Another,
    /// The access concentrator the prober stands for where the machine
    /// dials by PPPoE.
    Concentrator,
    /// The host on a VLAN that asks the DHCP server of the network its port
    /// carries untagged (`ingress:dhcp_alone/<network>/<vlan>`,
    /// `dhcp-alone`).
    Tagged,
    /// The SSH auditor's client (`ssh-audited`, `ssh-identified`, an
    /// `audited` SSH server), whose address the SSH server's limit counts
    /// apart from the prober's own (`audits::Seat`).
    Auditor,
}

impl Card {
    /// Every card, each once: the table's, which its test holds.
    #[cfg(test)]
    pub(crate) const ALL: [Self; 7] = [
        Self::Known(Flood::MadeUp),
        Self::Known(Flood::SpoofedSource),
        Self::Known(Flood::DoubleTagged),
        Self::Another,
        Self::Concentrator,
        Self::Tagged,
        Self::Auditor,
    ];

    /// Its hardware address: locally administered (IEEE 802, the second
    /// bit of the first byte), so that it is never a vendor's.
    pub(crate) const fn address(self) -> [u8; 6] {
        match self {
            Self::Known(Flood::MadeUp) => [0x02, 0, 0, 0, 0xa7, 0x01],
            Self::Known(Flood::SpoofedSource) => [0x02, 0, 0, 0, 0xa7, 0x02],
            Self::Known(Flood::DoubleTagged) => [0x02, 0, 0, 0, 0xa7, 0x03],
            Self::Another => [0x02, 0, 0, 0, 0x7e, 0x01],
            Self::Concentrator => [0x02, 0, 0, 0, 0, 0x0a],
            Self::Tagged => [0x02, 0, 0, 0, 0xa1, 0x01],
            Self::Auditor => [0x02, 0, 0, 0, 0x16, 0x01],
        }
    }

    /// Its hardware address as `ip` and `udhcpc` are told it,
    /// `02:00:00:00:a7:01`.
    pub(crate) fn written(self) -> String {
        crate::ingress::hex(self.address())
    }
}

/// The hardware address of the witness of a name claim whose client asks
/// from `asking` (`names::witnessed`): the client's, `0x10` set in its last
/// byte -- a witness of each claim's own, as the names a round asks are
/// asked beside each other, each from a client of its own on one wire. A
/// client's last byte has that bit clear, or the client would be its own
/// witness: the table's test holds every client and witness apart.
pub(crate) const fn witness(asking: [u8; 6]) -> [u8; 6] {
    let [first, second, third, fourth, fifth, last] = asking;
    [first, second, third, fourth, fifth, last | 0x10]
}

/// `written`, six bytes in hexadecimal separated by colons, as `ip` and
/// `udhcpc` are told a hardware address: none where it is not one.
pub(crate) fn read(written: &str) -> Option<[u8; 6]> {
    let bytes: Vec<u8> = written
        .split(':')
        .map(|byte| {
            (byte.len() == 2 && byte.bytes().all(|digit| digit.is_ascii_hexdigit()))
                .then(|| u8::from_str_radix(byte, 16).ok())
                .flatten()
        })
        .collect::<Option<_>>()?;
    bytes.try_into().ok()
}

/// The hardware address of a flood's `index`th made-up client, `salt`
/// telling one run's from another's -- whose leases Kea may still hold:
/// `a7` in its third byte.
pub(crate) fn flooder(salt: [u8; 2], index: u32) -> [u8; 6] {
    let [_, a, b, c] = index.to_be_bytes();
    made_up([salt[0], salt[1], 0xa7, a, b, c])
}

/// The hardware address of a new client after a flood, from two `drawn`
/// bytes: `02:00:00:a7` before them.
pub(crate) fn newcomer(drawn: [u8; 2]) -> [u8; 6] {
    [0x02, 0, 0, 0xa7, drawn[0], drawn[1]]
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_test_world::claim::Flood;
    use proptest::prelude::*;

    use super::{Card, flooder, newcomer, read, witness};

    /// Every fixed address the prober puts on a wire, by its user: the
    /// cards', the name claims' clients', and each of those clients'
    /// witness.
    fn table() -> Vec<(String, [u8; 6])> {
        let asking = atomos_config::expectations::ASKING;
        let carried = [
            ("holding", asking.holding),
            ("held", asking.held),
            ("published", asking.published),
            ("never given", asking.never_given),
            ("reserved", asking.reserved),
        ];
        let clients: Vec<(&str, [u8; 6])> = carried
            .iter()
            .map(|(user, written)| {
                (
                    *user,
                    read(written).unwrap_or_else(|| panic!("{written:?} is no hardware address")),
                )
            })
            .collect();
        Card::ALL
            .iter()
            .map(|card| (format!("{card:?}"), card.address()))
            .chain(
                clients
                    .iter()
                    .map(|(user, address)| (format!("the name claims' client {user}"), *address)),
            )
            .chain(clients.iter().map(|(user, address)| {
                (
                    format!("the witness of the name claims' client {user}"),
                    witness(*address),
                )
            }))
            .collect()
    }

    #[test]
    fn every_fixed_address_of_the_prober_s_has_one_user() {
        let mut users: BTreeMap<[u8; 6], Vec<String>> = BTreeMap::new();
        for (user, address) in table() {
            users.entry(address).or_default().push(user);
        }
        let shared: Vec<_> = users.values().filter(|users| users.len() > 1).collect();
        assert_eq!(shared, Vec::<&Vec<String>>::new());
        assert_eq!(users.len(), Card::ALL.len() + 2 * 5);
        // Each locally administered and unicast, written as the address.
        for (user, address) in table() {
            assert_eq!(address[0] & 0x03, 0x02, "{user}");
            assert_eq!(
                address[..4],
                [0x02, 0, 0, 0],
                "{user}: outside both families"
            );
        }
        for card in Card::ALL {
            assert_eq!(read(&card.written()), Some(card.address()));
        }
        assert_eq!(Card::Known(Flood::MadeUp).written(), "02:00:00:00:a7:01");
    }

    #[test]
    fn a_witness_is_its_client_s_address_with_the_last_byte_s_fifth_bit_set() {
        // Partition: a client's address with the bit clear, as the five
        // the claims carry have it (the table's test holds them), and one
        // with it set, its own witness -- which that test refuses.
        assert_eq!(
            witness([0x02, 0, 0, 0, 0x4e, 0x02]),
            [0x02, 0, 0, 0, 0x4e, 0x12]
        );
        assert_eq!(
            witness([0x02, 0, 0, 0, 0x4e, 0x15]),
            [0x02, 0, 0, 0, 0x4e, 0x15]
        );
        // Read as `ip` writes it, and nothing else: six bytes of two digits.
        assert_eq!(read("02:00:00:00:4e:0a"), Some([0x02, 0, 0, 0, 0x4e, 0x0a]));
        for no in [
            "",
            "02:00:00:00:4e",
            "02:00:00:00:4e:0a:01",
            "02:00:00:00:4e:g1",
        ] {
            assert_eq!(read(no), None, "{no:?}");
        }
        assert_eq!(read("02:00:00:00:4e:1"), None);
        assert_eq!(read("02:00:00:00:4e:+1"), None);
    }

    #[test]
    fn each_flood_s_known_client_is_its_own() {
        let known: Vec<[u8; 6]> = [Flood::MadeUp, Flood::SpoofedSource, Flood::DoubleTagged]
            .into_iter()
            .map(|flood| Card::Known(flood).address())
            .collect();
        assert_eq!(
            known,
            [
                [0x02, 0, 0, 0, 0xa7, 0x01],
                [0x02, 0, 0, 0, 0xa7, 0x02],
                [0x02, 0, 0, 0, 0xa7, 0x03]
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_drawn_address_lies_in_its_family_and_meets_no_fixed_one(
            salt in any::<[u8; 2]>(),
            index in any::<u32>(),
            drawn in any::<[u8; 2]>(),
        ) {
            let (flood, new) = (flooder(salt, index), newcomer(drawn));
            prop_assert_eq!(flood[2], 0xa7);
            prop_assert_eq!(flood[0] & 0x03, 0x02);
            prop_assert_eq!(&new[..4], &[0x02, 0, 0, 0xa7]);
            prop_assert_ne!(flood, new);
            for (user, fixed) in table() {
                prop_assert_ne!(fixed, flood, "{}", user);
                prop_assert_ne!(fixed, new, "{}", user);
            }
        }
    }
}
