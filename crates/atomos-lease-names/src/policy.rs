// SPDX-License-Identifier: Apache-2.0

//! Which lease is named what (decision 0076): a pure function of the
//! leases served, the networks' files of names and who held which name
//! before, to the names answered and the leases refused theirs.
//!
//! A lease's host name is its client's own words, held to what a lease may
//! be named before any of it is answered:
//!
//! - its lease in a network this machine names, at an address inside that
//!   network's subnet;
//! - lower-cased, a final dot taken off, one label a host may be named by
//!   ([`names::label`]), alone or under the network's own domain and no
//!   other -- answered under that domain. A name of any other shape is no
//!   name at all, and nothing is said of it: a client asking for
//!   `www.example.org` or `com.` is handed its address and no name.
//!
//! And nobody's name is taken -- each of these a refusal, said:
//!
//! 1. a label the network never gives ([`Reason::Never`]);
//! 2. a name a network publishes, or answers a project machine's lease by
//!    besides its own ([`Reason::Published`]);
//! 3. the name of a machine of the project, but for the lease of the
//!    hardware address it is bound to -- for none, where that is not known
//!    ([`Reason::Reserved`]);
//! 4. a name another lease holds ([`Reason::Held`]): of the leases left
//!    asking for one name, the one that held it keeps it while its lease
//!    lasts; a name nobody held goes to the first to ask, the lease given
//!    earliest, and of two given at one second the lower address.
//!
//! A name given is answered by its address, its project machine's aliases
//! by the same address, and the address by the name.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use atomos_dns::name::Name;
use atomos_ingress_definition::leases::{Hardware, Lease};
use atomos_lease_names_definition::{self as names, Names};

/// Why a lease is refused the name it asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reason {
    /// A label the network never gives.
    Never,
    /// A name a network publishes already.
    Published,
    /// The name of a machine of the project, bound to another hardware
    /// address or to none.
    Reserved,
    /// A name another lease holds while it lasts.
    Held,
}

impl Reason {
    /// The reason as the journal says it.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::Never => "a name no client is given",
            Self::Published => "a name the network publishes already",
            Self::Reserved => {
                "the name of a machine of the project, bound to another hardware address or to \
                 none"
            }
            Self::Held => "held by another lease while it lasts",
        }
    }

    /// The reason as one word, as the journal's field and the state file
    /// write it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Published => "published",
            Self::Reserved => "reserved",
            Self::Held => "held",
        }
    }

    /// The reason [`Reason::word`] writes as `word`.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        [Self::Never, Self::Published, Self::Reserved, Self::Held]
            .into_iter()
            .find(|reason| reason.word() == word)
    }
}

/// A lease refused the name it asked for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Refusal {
    /// The name, under its network's domain.
    pub name: Name,
    /// The hardware address that asked, where Kea wrote one.
    pub hardware: Option<Hardware>,
    /// The address leased.
    pub address: Ipv4Addr,
    /// Why.
    pub reason: Reason,
}

/// A refusal as the journal says it: `refused <name> to <hardware
/// address> at <address>: <why>`, the hardware address `-` where Kea wrote
/// none.
impl std::fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "refused {} to {} at {}: {}",
            self.name,
            self.hardware.as_ref().map_or_else(
                || "-".to_owned(),
                atomos_ingress_definition::leases::written
            ),
            self.address,
            self.reason.said()
        )
    }
}

/// The lease that holds a name, by what makes it that lease and no later
/// one at its address: its address and its client's card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Holder {
    /// The address leased.
    pub address: Ipv4Addr,
    /// The client's card, where Kea wrote one.
    pub hardware: Option<Hardware>,
}

impl Holder {
    /// The holder `lease` would be.
    #[must_use]
    pub fn of(lease: &Lease) -> Self {
        Self {
            address: lease.address,
            hardware: lease.hardware,
        }
    }
}

/// What the leases are named.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Named {
    /// Each name given, and the lease that holds it.
    pub holders: BTreeMap<Name, Holder>,
    /// Each alias answered, and the address of the lease of the machine it
    /// is an alias of.
    pub aliases: BTreeMap<Name, Ipv4Addr>,
    /// Every lease refused its name.
    pub refusals: BTreeSet<Refusal>,
}

/// What `leases` are named on the networks of `networks`, the leases that
/// held a name before held to it by `held` -- the same address and the same
/// card: another client given the address since holds nothing.
#[must_use]
pub fn named<'a>(
    networks: &[Names],
    leases: impl IntoIterator<Item = &'a Lease>,
    held: &BTreeMap<Name, Holder>,
) -> Named {
    let taken: BTreeSet<&Name> = networks
        .iter()
        .flat_map(|network| {
            network.taken.iter().chain(
                network
                    .members
                    .iter()
                    .flat_map(|member| member.aliases.iter()),
            )
        })
        .collect();
    let reserved: BTreeMap<&Name, Option<Hardware>> = networks
        .iter()
        .flat_map(|network| network.members.iter())
        .map(|member| (&member.name, member.hardware))
        .collect();
    let mut out = Named::default();
    // The leases asking for each name: the first, and the others.
    let mut asking: BTreeMap<Name, (&Lease, Vec<&Lease>)> = BTreeMap::new();
    for lease in leases {
        let Some(network) = networks
            .iter()
            .find(|network| network.id == lease.subnet && network.holds(lease.address))
        else {
            continue;
        };
        let Some((label, name)) = asked(network, &lease.hostname) else {
            continue;
        };
        let refusal = |reason| Refusal {
            name: name.clone(),
            hardware: lease.hardware,
            address: lease.address,
            reason,
        };
        if network.refused.contains(&label) {
            out.refusals.insert(refusal(Reason::Never));
        } else if taken.contains(&name) {
            out.refusals.insert(refusal(Reason::Published));
        } else if reserved
            .get(&name)
            .is_some_and(|bound| bound.is_none() || *bound != lease.hardware)
        {
            out.refusals.insert(refusal(Reason::Reserved));
        } else {
            asking
                .entry(name)
                .and_modify(|(_, others)| others.push(lease))
                .or_insert((lease, Vec::new()));
        }
    }
    for (name, (first, others)) in asking {
        let holder = held.get(&name);
        let order = |lease: &Lease| {
            (
                holder != Some(&Holder::of(lease)),
                lease.start,
                lease.address,
            )
        };
        let keeper = Holder::of(others.iter().copied().fold(first, |kept, lease| {
            if order(lease) < order(kept) {
                lease
            } else {
                kept
            }
        }));
        for lease in std::iter::once(first)
            .chain(others)
            .filter(|lease| lease.address != keeper.address)
        {
            out.refusals.insert(Refusal {
                name: name.clone(),
                hardware: lease.hardware,
                address: lease.address,
                reason: Reason::Held,
            });
        }
        for member in networks
            .iter()
            .flat_map(|network| network.members.iter())
            .filter(|member| member.name == name)
        {
            for alias in &member.aliases {
                out.aliases.insert(alias.clone(), keeper.address);
            }
        }
        out.holders.insert(name, keeper);
    }
    out
}

/// The label and the whole name a lease asks for with `hostname` on
/// `network`: none where it asks for none, or for one of another shape.
fn asked(network: &Names, hostname: &str) -> Option<(String, Name)> {
    let lowered = hostname.to_ascii_lowercase();
    let lowered = lowered.strip_suffix('.').unwrap_or(&lowered);
    let (label, under) = match lowered.split_once('.') {
        Some((label, under)) => (label, Some(under)),
        None => (lowered, None),
    };
    if !names::label(label) {
        return None;
    }
    if let Some(under) = under
        && under.parse::<Name>().ok()? != network.domain
    {
        return None;
    }
    let name = Name::below(label.as_bytes(), &network.domain).ok()?;
    Some((label.to_owned(), name))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use atomos_dns::name::Name;
    use atomos_ingress_definition::leases::Lease;
    use atomos_lease_names_definition::{Member, Names};
    use proptest::prelude::*;

    use super::{Holder, Named, Reason, Refusal, named};

    fn name(text: &str) -> Name {
        text.parse()
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
    }

    /// The office's network, as its router's file says it: 192.168.10.0/24
    /// under `lan.office.example.com`, its router's name published, the
    /// desk's reserved for its card and aliased by its whole name, and the
    /// files server's reserved for nobody.
    fn office() -> Names {
        Names {
            id: 7,
            first: Ipv4Addr::new(192, 168, 10, 0),
            length: 24,
            domain: name("lan.office.example.com"),
            refused: vec![
                "wpad".to_owned(),
                "isatap".to_owned(),
                "localhost".to_owned(),
            ],
            taken: vec![name("gw.lan.office.example.com")],
            members: vec![
                Member {
                    name: name("desk.lan.office.example.com"),
                    hardware: Some([2, 0, 0, 0, 0, 10]),
                    aliases: vec![name("desk.office.example.com")],
                },
                Member {
                    name: name("files.lan.office.example.com"),
                    hardware: None,
                    aliases: Vec::new(),
                },
            ],
        }
    }

    /// A lease of `192.168.10.<host>` on the office's subnet to the card
    /// ending in `card`, asking for `hostname`, given at `start`.
    fn lease(host: u8, card: u8, hostname: &str, start: u64) -> Lease {
        Lease {
            address: Ipv4Addr::new(192, 168, 10, host),
            hardware: Some([2, 0, 0, 0, 0, card]),
            hostname: hostname.to_owned(),
            subnet: 7,
            start,
            end: start + 43_200,
        }
    }

    fn refusal(text: &str, card: u8, host: u8, reason: Reason) -> Refusal {
        Refusal {
            name: name(text),
            hardware: Some([2, 0, 0, 0, 0, card]),
            address: Ipv4Addr::new(192, 168, 10, host),
            reason,
        }
    }

    fn at(host: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 10, host)
    }

    /// The lease of `192.168.10.<host>` to the card ending in `card` as a
    /// holder.
    fn holder(host: u8, card: u8) -> Holder {
        Holder {
            address: at(host),
            hardware: Some([2, 0, 0, 0, 0, card]),
        }
    }

    /// Each name answered, and the address answering it.
    fn addresses(named: &Named) -> BTreeMap<Name, Ipv4Addr> {
        named
            .holders
            .iter()
            .map(|(name, holder)| (name.clone(), holder.address))
            .collect()
    }

    #[test]
    fn a_lease_is_named_by_its_label_under_its_network_s_domain() {
        let leases = [
            lease(100, 1, "laptop", 0),
            lease(101, 2, "PHONE.lan.office.example.com.", 0),
            lease(102, 3, "Com.", 0),
            lease(103, 4, "printer.", 0),
        ];
        let named = named(&[office()], &leases, &BTreeMap::new());
        assert_eq!(
            addresses(&named),
            BTreeMap::from([
                (name("laptop.lan.office.example.com"), at(100)),
                (name("phone.lan.office.example.com"), at(101)),
                (name("com.lan.office.example.com"), at(102)),
                (name("printer.lan.office.example.com"), at(103)),
            ])
        );
        assert!(named.aliases.is_empty());
        assert!(named.refusals.is_empty());
    }

    #[test]
    fn a_host_name_of_any_other_shape_is_no_name_and_nothing_is_said_of_it() {
        let longest = "a".repeat(63);
        let leases = [
            lease(100, 1, "", 0),
            lease(101, 2, "www.example.org", 0),
            lease(102, 3, "laptop.office.example.com", 0),
            lease(103, 4, &"a".repeat(64), 0),
            lease(104, 5, "-laptop", 0),
            lease(105, 6, "lap_top", 0),
            lease(106, 7, "laptop..", 0),
            lease(107, 8, "laptop.lan..office.example.com", 0),
            lease(108, 9, &longest, 0),
            lease(109, 11, "x.", 0),
        ];
        let named = named(&[office()], &leases, &BTreeMap::new());
        assert_eq!(
            addresses(&named),
            BTreeMap::from([
                (name(&format!("{longest}.lan.office.example.com")), at(108)),
                (name("x.lan.office.example.com"), at(109)),
            ])
        );
        assert!(named.refusals.is_empty());
    }

    #[test]
    fn a_lease_outside_every_network_named_is_named_nothing() {
        let other_subnet = Lease {
            subnet: 8,
            ..lease(100, 1, "laptop", 0)
        };
        let outside = Lease {
            address: Ipv4Addr::new(192, 168, 11, 1),
            ..lease(100, 2, "phone", 0)
        };
        assert_eq!(
            named(&[office()], &[other_subnet, outside], &BTreeMap::new()),
            Named::default()
        );
    }

    #[test]
    fn nobody_s_name_is_taken_and_each_refusal_says_why() {
        let leases = [
            lease(100, 1, "wpad", 0),
            lease(101, 2, "gw", 0),
            lease(102, 3, "desk", 0),
            lease(103, 4, "files", 0),
            lease(104, 5, "desk.office", 0),
            lease(105, 10, "desk", 5),
        ];
        let named = named(&[office()], &leases, &BTreeMap::new());
        assert_eq!(
            named.refusals.iter().cloned().collect::<Vec<_>>(),
            [
                refusal("desk.lan.office.example.com", 3, 102, Reason::Reserved),
                refusal("files.lan.office.example.com", 4, 103, Reason::Reserved),
                refusal("gw.lan.office.example.com", 2, 101, Reason::Published),
                refusal("wpad.lan.office.example.com", 1, 100, Reason::Never),
            ]
        );
        // The desk's own card is given its name, and its whole name; an
        // alias is published, so a client asking for it under the network
        // is no other shape but taken -- `desk.office` is under no domain
        // of the network's and so no name at all.
        assert_eq!(
            addresses(&named),
            BTreeMap::from([(name("desk.lan.office.example.com"), at(105))])
        );
        assert_eq!(
            named.aliases,
            BTreeMap::from([(name("desk.office.example.com"), at(105))])
        );
    }

    #[test]
    fn an_alias_is_a_name_published_and_no_lease_s() {
        let mut network = office();
        network.members[0].aliases = vec![name("mail.lan.office.example.com")];
        let named = named(&[network], &[lease(100, 1, "mail", 0)], &BTreeMap::new());
        assert_eq!(
            named.refusals.iter().cloned().collect::<Vec<_>>(),
            [refusal(
                "mail.lan.office.example.com",
                1,
                100,
                Reason::Published
            )]
        );
    }

    #[test]
    fn a_lease_without_a_hardware_address_is_named_and_is_never_a_reserved_name_s() {
        let plain = Lease {
            hardware: None,
            ..lease(100, 1, "laptop", 0)
        };
        let impostor = Lease {
            hardware: None,
            ..lease(101, 2, "desk", 0)
        };
        let named = named(&[office()], &[plain, impostor], &BTreeMap::new());
        assert_eq!(
            addresses(&named),
            BTreeMap::from([(name("laptop.lan.office.example.com"), at(100))])
        );
        assert_eq!(
            named.refusals.iter().cloned().collect::<Vec<_>>(),
            [Refusal {
                name: name("desk.lan.office.example.com"),
                hardware: None,
                address: at(101),
                reason: Reason::Reserved,
            }]
        );
    }

    #[test]
    fn a_name_nobody_held_goes_to_the_first_to_ask_and_its_holder_keeps_it() {
        let leases = [
            lease(100, 1, "laptop", 20),
            lease(101, 2, "laptop", 10),
            lease(102, 3, "laptop", 10),
        ];
        let first = named(&[office()], &leases, &BTreeMap::new());
        assert_eq!(
            addresses(&first),
            BTreeMap::from([(name("laptop.lan.office.example.com"), at(101))])
        );
        assert_eq!(
            first.refusals.iter().cloned().collect::<Vec<_>>(),
            [
                refusal("laptop.lan.office.example.com", 1, 100, Reason::Held),
                refusal("laptop.lan.office.example.com", 3, 102, Reason::Held),
            ]
        );
        // The lease that held it keeps it, whoever was given theirs first.
        let held = BTreeMap::from([(name("laptop.lan.office.example.com"), holder(100, 1))]);
        let kept = named(&[office()], &leases, &held);
        assert_eq!(kept.holders, held);
        // A holder whose lease is gone holds nothing; nor does its address
        // given to another client since, which is another lease.
        for gone in [holder(99, 1), holder(100, 4)] {
            let gone = BTreeMap::from([(name("laptop.lan.office.example.com"), gone)]);
            assert_eq!(named(&[office()], &leases, &gone).holders, first.holders);
        }
    }

    #[test]
    fn the_reasons_are_said_and_written_each_its_own_way() {
        for (reason, word, said) in [
            (Reason::Never, "never", "a name no client is given"),
            (
                Reason::Published,
                "published",
                "a name the network publishes already",
            ),
            (
                Reason::Reserved,
                "reserved",
                "the name of a machine of the project, bound to another hardware address or to none",
            ),
            (Reason::Held, "held", "held by another lease while it lasts"),
        ] {
            assert_eq!(reason.word(), word);
            assert_eq!(reason.said(), said);
            assert_eq!(Reason::of_word(word), Some(reason));
        }
        assert_eq!(Reason::of_word("taken"), None);
    }

    /// Leases on the office's network, asking for a few names among which
    /// the reserved, the published and the never given.
    fn leases() -> impl Strategy<Value = Vec<Lease>> {
        proptest::collection::vec(
            (
                any::<u8>(),
                proptest::option::of(prop_oneof![Just(10_u8), 0_u8..4]),
                prop_oneof![
                    Just("laptop"),
                    Just("phone"),
                    Just("desk"),
                    Just("files"),
                    Just("gw"),
                    Just("wpad"),
                    Just("LAPTOP."),
                    Just("x.example.org"),
                ],
                0_u64..5,
            ),
            0..24,
        )
        .prop_map(|leases| {
            let mut by_address = BTreeMap::new();
            for (host, card, hostname, start) in leases {
                by_address.insert(
                    host,
                    Lease {
                        hardware: card.map(|card| [2, 0, 0, 0, 0, card]),
                        ..lease(host, 0, hostname, start)
                    },
                );
            }
            by_address.into_values().collect()
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn each_name_is_one_address_s_and_a_refused_lease_is_never_answered(
            leases in leases(),
            held in proptest::option::of((0_u8..4, any::<u8>(), 0_u8..4)),
        ) {
            let names = ["laptop", "phone", "desk", "files"];
            let held: BTreeMap<Name, Holder> = held
                .map(|(which, host, card)| {
                    (
                        name(&format!("{}.lan.office.example.com", names[usize::from(which)])),
                        holder(host, card),
                    )
                })
                .into_iter()
                .collect();
            let named = named(&[office()], &leases, &held);
            // An address answers to one name at the most.
            let mut addresses: Vec<Ipv4Addr> = addresses(&named).into_values().collect();
            addresses.sort_unstable();
            let before = addresses.len();
            addresses.dedup();
            prop_assert_eq!(addresses.len(), before);
            // A refused lease is never the one answered by its name, and a
            // lease is refused once at the most.
            let mut refused = Vec::new();
            for refusal in &named.refusals {
                prop_assert_ne!(
                    named.holders.get(&refusal.name).map(|holder| holder.address),
                    Some(refusal.address)
                );
                refused.push(refusal.address);
            }
            refused.sort_unstable();
            let before = refused.len();
            refused.dedup();
            prop_assert_eq!(refused.len(), before);
            // A holder still asking for its name, and refused it for no
            // other reason, keeps it.
            for (held, kept) in &held {
                let asks = leases.iter().any(|lease| {
                    Holder::of(lease) == *kept
                        && super::asked(&office(), &lease.hostname)
                            .is_some_and(|(_, asked)| asked == *held)
                });
                let refused = named
                    .refusals
                    .iter()
                    .any(|refusal| refusal.address == kept.address && refusal.reason != Reason::Held);
                if asks && !refused {
                    prop_assert_eq!(named.holders.get(held), Some(kept));
                }
            }
            // Every lease asking for a name of its own shape is either
            // answered by it or refused it.
            for lease in &leases {
                let asks = !lease.hostname.contains("example.org");
                let answered = named.holders.values().any(|holder| holder.address == lease.address);
                let refused = named.refusals.iter().any(|refusal| refusal.address == lease.address);
                prop_assert_eq!(asks, answered || refused, "{:?}", lease);
            }
        }
    }
}
