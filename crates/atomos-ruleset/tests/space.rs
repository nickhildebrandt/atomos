// SPDX-License-Identifier: Apache-2.0

//! The space of packets cut into atoms, and classes as cubes of them: the
//! algebra every proof rests on, held to the sets of packets it stands
//! for.

use atomos_ruleset::rules::{Interval, families, protocols, states};
use atomos_ruleset::space::{
    Atoms, Boundaries, Class, DIMENSIONS, Dimension, Interface, NO_INTERFACE, Space,
    UNNAMED_INTERFACE, destination, reverse_path,
};
use proptest::prelude::*;

fn space() -> Space {
    Space::new(&Boundaries {
        accounts: Vec::new(),
        names: vec![
            "a".to_owned(),
            "b".to_owned(),
            "a".to_owned(),
            "lo".to_owned(),
        ],
        intervals: vec![
            (
                Dimension::DestinationPort,
                Interval {
                    first: 22,
                    last: 23,
                },
            ),
            (Dimension::DestinationPort, Interval::of(65_535)),
            (Dimension::Ipv4Source, Interval { first: 0, last: 9 }),
            (Dimension::Ipv6Source, Interval::of(u128::MAX)),
        ],
    })
}

/// Verifies: REQ-FIREWALL-2. Technique: boundary, each cut and each end of
/// a domain. Oracle: specification (a dimension's atoms partition its
/// domain at the boundaries given, and nowhere else).
#[test]
fn the_space_is_cut_at_its_boundaries_and_nowhere_else() {
    let space = space();
    let atoms = |dimension| -> Vec<Interval> {
        (0..space.size(dimension))
            .map(|atom| space.interval(dimension, atom))
            .collect()
    };
    assert_eq!(
        atoms(Dimension::DestinationPort),
        vec![
            Interval { first: 0, last: 21 },
            Interval {
                first: 22,
                last: 23
            },
            Interval {
                first: 24,
                last: 65_534
            },
            Interval::of(65_535),
        ]
    );
    assert_eq!(
        atoms(Dimension::Ipv4Source),
        vec![
            Interval { first: 0, last: 9 },
            Interval {
                first: 10,
                last: u128::from(u32::MAX)
            },
        ]
    );
    assert_eq!(
        atoms(Dimension::Ipv6Source),
        vec![
            Interval {
                first: 0,
                last: u128::MAX - 1
            },
            Interval::of(u128::MAX),
        ]
    );
    assert_eq!(
        atoms(Dimension::Family),
        vec![Interval::of(families::IPV4), Interval::of(families::IPV6)]
    );
    assert_eq!(space.size(Dimension::Flags), 64);
    assert_eq!(space.size(Dimension::State), 5);
    assert_eq!(space.size(Dimension::Destination), 5);
    assert_eq!(space.size(Dimension::ReversePath), 3);
    for dimension in [Dimension::Direction, Dimension::Source, Dimension::Fragment] {
        assert_eq!(atoms(dimension), vec![Interval::of(0), Interval::of(1)]);
    }
    for dimension in [
        Dimension::Protocol,
        Dimension::IcmpType,
        Dimension::Mark,
        Dimension::SourcePort,
        Dimension::OriginalDestinationPort,
        Dimension::Ipv4Destination,
        Dimension::Ipv6Destination,
        Dimension::HopLimit,
    ] {
        assert_eq!(space.size(dimension), 1, "{dimension:?}");
    }
    // The names: none, unnamed, the loopback, then each once.
    assert_eq!(space.size(Dimension::InputInterface), 5);
    assert_eq!(space.size(Dimension::OutputInterface), 5);
    assert_eq!(space.interface("lo"), 2);
    assert_eq!(space.interface("a"), 3);
    assert_eq!(space.interface("b"), 4);
    assert_eq!(space.interface("c"), UNNAMED_INTERFACE);
    assert_eq!(space.name(NO_INTERFACE), None);
    assert_eq!(space.name(UNNAMED_INTERFACE), None);
    assert_eq!(space.name(4), Some("b"));
    assert_eq!(
        space.named_interfaces().iter().collect::<Vec<_>>(),
        vec![2, 3, 4]
    );
    assert_eq!(
        space
            .covering(
                Dimension::DestinationPort,
                &[Interval {
                    first: 23,
                    last: 30
                }]
            )
            .iter()
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(DIMENSIONS.len(), 23);
    for (index, dimension) in DIMENSIONS.iter().enumerate() {
        assert_eq!(dimension.index(), index);
        assert_eq!(
            dimension.is_named(),
            index < 2,
            "{dimension:?} is named exactly where it is an interface"
        );
    }
}

/// Verifies: REQ-FIREWALL-2. Technique: equivalence classes over a
/// dimension of 70 atoms, more than one word. Oracle: specification (set
/// algebra).
#[test]
fn atoms_are_a_set_of_atoms_across_words() {
    let mut low = Atoms::none(70);
    assert!(low.is_empty());
    low.insert(3);
    low.insert(66);
    let high = Atoms::only(70, 66);
    assert!(low.contains(66) && !low.contains(65));
    assert_eq!(low.and(&high), high);
    assert_eq!(high.or(&Atoms::only(70, 3)), low);
    assert_eq!(low.without(&high), Atoms::only(70, 3));
    // Two sets meet where an atom is in both, in any word of them.
    assert!(low.meets(&high) && high.meets(&low));
    assert!(!Atoms::only(70, 3).meets(&high) && !Atoms::none(70).meets(&low));
    assert!(high.is_within(&low) && !low.is_within(&high));
    assert_eq!(low.complement().iter().count(), 68);
    assert_eq!(Atoms::all(70).iter().count(), 70);
    assert_eq!(low.iter().collect::<Vec<_>>(), vec![3, 66]);
    assert!(Atoms::all(70).complement().is_empty());
}

/// Every atom of a dimension is each atom of it, and no other: at the
/// edges of a word and between them. Technique: boundary values -- no
/// atom, one, a word less one, a word, a word and one, two words, a
/// dimension of 256. Oracle: the set each atom inserted one by one makes.
#[test]
fn every_atom_is_each_atom_inserted_and_no_other() {
    for size in [0, 1, 63, 64, 65, 128, 256] {
        let mut each = Atoms::none(size);
        for atom in 0..size {
            each.insert(atom);
        }
        assert_eq!(Atoms::all(size), each, "{size}");
        assert!(Atoms::all(size).complement().is_empty(), "{size}");
    }
}

/// A set's atoms are those it holds, in order, and no other: at the edges
/// of a word and between them. Technique: boundary values -- the first and
/// last atom of a word, of the next, of a dimension, an empty set, a whole
/// one. Oracle: every atom of the dimension asked in turn.
#[test]
fn a_set_s_atoms_are_those_it_holds_in_order() {
    for size in [0, 1, 63, 64, 65, 128, 130, 256] {
        let mut held = Atoms::none(size);
        let last = size.saturating_sub(1);
        for atom in [0, 1, 63, 64, 65, 127, 128, 129, last] {
            if atom < size {
                held.insert(atom);
            }
        }
        let complement = held.complement();
        for atoms in [&held, &complement, &Atoms::none(size), &Atoms::all(size)] {
            let asked: Vec<usize> = (0..size).filter(|atom| atoms.contains(*atom)).collect();
            assert_eq!(atoms.iter().collect::<Vec<_>>(), asked, "{size}");
        }
    }
}

/// A set holds atoms of its dimension alone: an atom at or past its size,
/// within its last word or beyond it, is refused where it is added, so no
/// stray bit can stand among the atoms a set yields. Technique: boundary
/// values -- the size itself, inside the last word, and past it. Oracle:
/// specification (an atom of a dimension of `size` is below `size`).
#[test]
fn an_atom_outside_its_dimension_is_refused_where_it_is_added() {
    for (size, atom) in [(0, 0), (1, 1), (63, 63), (70, 70), (70, 127), (70, 128)] {
        let refused = std::panic::catch_unwind(|| Atoms::only(size, atom))
            .expect_err("an atom outside its dimension is refused");
        // Refused by the check that names the assumption, not by an index
        // past the words that happens to lie there.
        let said = refused
            .downcast_ref::<String>()
            .expect("the refusal says why");
        assert_eq!(
            said,
            &format!("atom {atom} lies outside its dimension of {size} atoms")
        );
    }
    assert_eq!(Atoms::only(70, 69).iter().collect::<Vec<_>>(), vec![69]);
}

/// Two sets are combined only within one dimension: sets of different
/// sizes are refused by every combination in a debug build, every test's,
/// as zipping them would drop the longer's atoms. Technique: equivalence
/// classes, one word against two. Oracle: specification (set algebra is
/// over one universe).
#[test]
#[cfg(debug_assertions)]
fn sets_of_different_dimensions_are_never_combined() {
    let (short, long) = (Atoms::all(3), Atoms::all(70));
    let combined: [fn(&Atoms, &Atoms); 4] = [
        |one, two| {
            let _ = one.and(two);
        },
        |one, two| {
            let _ = one.or(two);
        },
        |one, two| {
            let _ = one.without(two);
        },
        |one, two| {
            let _ = one.meets(two);
        },
    ];
    for combine in combined {
        assert!(std::panic::catch_unwind(|| combine(&short, &long)).is_err());
        assert!(std::panic::catch_unwind(|| combine(&long, &short)).is_err());
        combine(&long, &long);
    }
}

/// Verifies: REQ-FIREWALL-2. Technique: equivalence classes over the
/// interfaces' names -- a name, a pattern's name and a name of a longer
/// pattern within it, a name no pattern begins, the loopback. Oracle:
/// specification (nft(8): a `*` at a name's end matches every name
/// beginning with what comes before it).
#[test]
fn a_pattern_is_every_interface_its_prefix_begins_and_the_atoms_part_them() {
    let space = Space::new(&Boundaries {
        accounts: Vec::new(),
        names: vec![
            "veth*".to_owned(),
            "eth0".to_owned(),
            "vethpod*".to_owned(),
            "vethx".to_owned(),
        ],
        intervals: Vec::new(),
    });
    // None, unnamed, the loopback, the two names, then the two patterns.
    assert_eq!(space.size(Dimension::InputInterface), 7);
    let (eth, vethx, veth, vethpod) = (3, 4, 5, 6);
    assert_eq!(space.interface("eth0"), eth);
    assert_eq!(space.interface("vethx"), vethx);
    // A name of neither, each to the longest pattern it begins with.
    assert_eq!(space.interface("veth12ab"), veth);
    assert_eq!(space.interface("vethpod7"), vethpod);
    assert_eq!(space.interface("wlan0"), UNNAMED_INTERFACE);
    assert_eq!(space.name(veth), None);
    assert_eq!(
        space.interface_at(veth),
        Interface::Beginning("veth".to_owned())
    );
    assert_eq!(
        space.interface_at(veth).to_string(),
        "an interface the plan does not name, its name beginning `veth`"
    );
    // The pattern holds the names and the longer pattern it begins.
    assert_eq!(
        space.matching("veth*").iter().collect::<Vec<_>>(),
        vec![vethx, veth, vethpod]
    );
    assert_eq!(
        space.matching("vethpod*").iter().collect::<Vec<_>>(),
        vec![vethpod]
    );
    assert_eq!(space.matching("eth0").iter().collect::<Vec<_>>(), vec![eth]);
    assert_eq!(space.matching("l*").iter().collect::<Vec<_>>(), vec![2]);
    // Every interface but the loopback, none and the unnamed apart.
    assert_eq!(
        space
            .any_interface_but_the_loopback()
            .iter()
            .collect::<Vec<_>>(),
        vec![UNNAMED_INTERFACE, eth, vethx, veth, vethpod]
    );
    assert_eq!(
        space.named_interfaces().iter().collect::<Vec<_>>(),
        vec![2, eth, vethx]
    );
    // What is no pattern the space models: a bare `*`, one escaped, one
    // within.
    for name in ["*", "a\\*", "a*b*", "a*b"] {
        assert_eq!(atomos_ruleset::space::prefix_of(name), None, "{name}");
    }
    assert_eq!(atomos_ruleset::space::prefix_of("veth*"), Some("veth"));
}

/// The class of the ports `ports` holds, every other dimension whole.
fn ported(space: &Space, ports: &[usize]) -> Class {
    let size = space.size(Dimension::DestinationPort);
    let mut atoms = Atoms::none(size);
    for port in ports {
        atoms.insert(*port);
    }
    space
        .everything()
        .narrowed(Dimension::DestinationPort, &atoms)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-FIREWALL-2. Technique: property, random pairs of
    /// sets of one dimension from 0 to 200 atoms -- within a word, across
    /// words and at a word's edge. Oracle: a naive model, each set the
    /// sorted atoms it was given: every combination and every question is
    /// the model's set algebra, and no atom outside the dimension is ever
    /// yielded, so the walk by words takes nothing a set does not hold.
    #[test]
    fn every_combination_of_two_sets_is_the_naive_set_algebra(
        (size, one, two) in (0_usize..200).prop_flat_map(|size| {
            let atoms = prop::collection::btree_set(0..size.max(1), 0..24);
            (Just(size), atoms.clone(), atoms)
        }),
    ) {
        let within = |atoms: &std::collections::BTreeSet<usize>| -> Vec<usize> {
            atoms.iter().copied().filter(|atom| *atom < size).collect()
        };
        let (one, two) = (within(&one), within(&two));
        let made = |atoms: &[usize]| {
            let mut set = Atoms::none(size);
            for atom in atoms {
                set.insert(*atom);
            }
            set
        };
        let (left, right) = (made(&one), made(&two));
        let both: Vec<usize> = one.iter().copied().filter(|atom| two.contains(atom)).collect();
        let either: Vec<usize> = {
            let mut either: Vec<usize> = one.iter().chain(&two).copied().collect();
            either.sort_unstable();
            either.dedup();
            either
        };
        let only: Vec<usize> = one.iter().copied().filter(|atom| !two.contains(atom)).collect();
        let rest: Vec<usize> = (0..size).filter(|atom| !one.contains(atom)).collect();
        prop_assert_eq!(left.iter().collect::<Vec<_>>(), one.clone());
        prop_assert_eq!(left.and(&right).iter().collect::<Vec<_>>(), both.clone());
        prop_assert_eq!(left.or(&right).iter().collect::<Vec<_>>(), either);
        prop_assert_eq!(left.without(&right).iter().collect::<Vec<_>>(), only.clone());
        prop_assert_eq!(left.complement().iter().collect::<Vec<_>>(), rest);
        prop_assert_eq!(left.meets(&right), !both.is_empty());
        prop_assert_eq!(left.is_within(&right), only.is_empty());
        prop_assert_eq!(left.is_empty(), one.is_empty());
        for atom in 0..size {
            prop_assert_eq!(left.contains(atom), one.contains(&atom));
        }
    }

    /// Verifies: REQ-FIREWALL-2. Technique: property, random sets of names
    /// and of patterns over a small alphabet, and random interfaces asked
    /// of them. Oracle: specification (nft(8): a pattern matches every name
    /// that begins with its prefix, a name itself alone): each interface
    /// falls in one atom, and a name's or a pattern's atoms hold that atom
    /// exactly where nftables would match the interface -- no gap, no
    /// overlap.
    #[test]
    fn the_atoms_of_names_and_patterns_part_every_interface_as_nftables_matches_it(
        named in prop::collection::vec("[ve]{1,4}", 0..5),
        prefixes in prop::collection::vec("[ve]{1,3}", 0..4),
        asked in prop::collection::vec("[vex]{0,5}", 1..12),
    ) {
        let patterns: Vec<String> = prefixes.iter().map(|prefix| format!("{prefix}*")).collect();
        let space = Space::new(&Boundaries {
        accounts: Vec::new(),
            names: named.iter().chain(&patterns).cloned().collect(),
            intervals: Vec::new(),
        });
        for interface in asked.iter().filter(|name| !name.is_empty()) {
            let atom = space.interface(interface);
            prop_assert!(atom < space.size(Dimension::InputInterface));
            for pattern in &patterns {
                let prefix = pattern.trim_end_matches('*');
                prop_assert_eq!(
                    space.matching(pattern).contains(atom),
                    interface.starts_with(prefix),
                    "{} of {}", interface, pattern
                );
            }
            for name in &named {
                prop_assert_eq!(
                    space.matching(name).contains(atom),
                    interface == name,
                    "{} of {}", interface, name
                );
            }
        }
    }

    /// Verifies: REQ-FIREWALL-2. Technique: property, random cuts of the
    /// ports, and random intervals asked of them and of the states, a
    /// dimension of points. Oracle: specification (the atoms intervals
    /// cover are every atom one of them meets, and no other: checked atom
    /// by atom).
    #[test]
    fn intervals_cover_every_atom_one_of_them_meets_and_no_other(
        cuts in prop::collection::vec((0..70_000_u128, 0..400_u128), 0..8),
        asked in prop::collection::vec((0..70_000_u128, 0..400_u128), 1..4),
    ) {
        let interval = |(first, length): &(u128, u128)| Interval {
            first: *first,
            last: first + length,
        };
        let space = Space::new(&Boundaries {
            accounts: Vec::new(),
            names: Vec::new(),
            intervals: cuts.iter().map(|cut| (Dimension::DestinationPort, interval(cut))).collect(),
        });
        let asked: Vec<Interval> = asked.iter().map(interval).collect();
        for dimension in [Dimension::DestinationPort, Dimension::State] {
            let covered = space.covering(dimension, &asked);
            for atom in 0..space.size(dimension) {
                let held = space.interval(dimension, atom);
                let meets = asked.iter().any(|one| held.first <= one.last && one.first <= held.last);
                prop_assert_eq!(covered.contains(atom), meets, "{:?} {}", dimension, atom);
            }
        }
    }

    /// Verifies: REQ-FIREWALL-2. Technique: property, random cubes over
    /// two dimensions. Oracle: specification (a cube's difference is a
    /// partition of the packets in the one and not the other: checked atom
    /// by atom).
    #[test]
    fn a_class_without_another_is_exactly_the_packets_of_the_one_alone(
        one in (prop::collection::vec(0..4_usize, 0..4), prop::collection::vec(0..5_usize, 0..5)),
        two in (prop::collection::vec(0..4_usize, 0..4), prop::collection::vec(0..5_usize, 0..5)),
    ) {
        let space = space();
        let cube = |(ports, interfaces): &(Vec<usize>, Vec<usize>)| {
            let mut named = Atoms::none(space.size(Dimension::InputInterface));
            for interface in interfaces {
                named.insert(*interface);
            }
            ported(&space, ports).narrowed(Dimension::InputInterface, &named)
        };
        let (one, two) = (cube(&one), cube(&two));
        let pieces = one.without(&two);
        for port in 0..4 {
            for interface in 0..5 {
                let point = space
                    .everything()
                    .narrowed(Dimension::DestinationPort, &Atoms::only(4, port))
                    .narrowed(Dimension::InputInterface, &Atoms::only(5, interface));
                let inside = |class: &Class| class.and(&point).is_some();
                let holding = pieces.iter().filter(|piece| inside(piece)).count();
                let expected = usize::from(inside(&one) && !inside(&two));
                prop_assert_eq!(holding, expected, "port {} interface {}", port, interface);
            }
        }
        for piece in &pieces {
            prop_assert!(!piece.is_empty() && piece.is_within(&one));
            prop_assert!(piece.and(&two).is_none());
        }
    }
}

/// Verifies: REQ-FIREWALL-2. Technique: boundary, a region that takes all,
/// one that takes none, and an empty class. Oracle: specification.
#[test]
fn a_class_without_a_region_that_covers_it_is_nothing() {
    let space = space();
    let class = ported(&space, &[1, 2]);
    assert_eq!(
        class.without_all(&[
            ported(&space, &[1]),
            ported(&space, &[2]),
            ported(&space, &[0])
        ]),
        Vec::new()
    );
    assert_eq!(
        class.without_all(&[ported(&space, &[0])]),
        vec![class.clone()]
    );
    let empty = ported(&space, &[]);
    assert!(empty.is_empty());
    // An empty class has no piece, even without what it does not meet; it
    // lies within every class, and no class with a packet lies within it.
    assert_eq!(empty.without(&ported(&space, &[0])), Vec::new());
    assert!(empty.is_within(&class) && !class.is_within(&empty));
    assert!(ported(&space, &[1]).is_within(&class) && !class.is_within(&ported(&space, &[1])));
    let set = class.set(Dimension::DestinationPort, Atoms::only(4, 3));
    assert_eq!(set, ported(&space, &[3]));
}

/// The packet `class` stands for, said.
fn said(space: &Space, class: &Class) -> String {
    class.packet(space).to_string()
}

/// The class of one packet of each point `points` gives.
fn point(space: &Space, points: &[(Dimension, u128)]) -> Class {
    points
        .iter()
        .fold(space.everything(), |class, (dimension, value)| {
            class.narrowed(
                *dimension,
                &space.covering(*dimension, &[Interval::of(*value)]),
            )
        })
}

/// The space a finding's packets are said in: two networks, an address
/// and a range, each protocol and a port.
fn speaking() -> Space {
    Space::new(&Boundaries {
        accounts: Vec::new(),
        names: vec!["private".to_owned(), "uplink".to_owned()],
        intervals: vec![
            (
                Dimension::Ipv4Source,
                Interval {
                    first: 0xc0a8_0a00,
                    last: 0xc0a8_0aff,
                },
            ),
            (Dimension::Ipv4Destination, Interval::of(0x0a00_0001)),
            (Dimension::Ipv6Destination, Interval { first: 0, last: 1 }),
            (Dimension::Protocol, Interval::of(protocols::TCP)),
            (Dimension::Protocol, Interval::of(protocols::UDP)),
            (Dimension::Protocol, Interval::of(protocols::ICMP)),
            (Dimension::Protocol, Interval::of(protocols::ICMPV6)),
            (Dimension::Protocol, Interval::of(47)),
            (Dimension::DestinationPort, Interval::of(22)),
            (Dimension::SourcePort, Interval::of(1)),
            (Dimension::IcmpType, Interval::of(8)),
        ],
    })
}

/// Verifies: REQ-FIREWALL-3. Technique: equivalence classes, a connection's
/// packets, their flags and interfaces a finding's packet is said in. Oracle: specification
/// (nftables' and the RFCs' names, a host address past a prefix's first).
#[test]
fn a_connection_is_said_as_one_packet_a_person_reads() {
    let space = speaking();
    let interfaces = |input: usize, output: usize| {
        space
            .everything()
            .narrowed(
                Dimension::InputInterface,
                &Atoms::only(space.size(Dimension::InputInterface), input),
            )
            .narrowed(
                Dimension::OutputInterface,
                &Atoms::only(space.size(Dimension::OutputInterface), output),
            )
    };
    let tcp = point(
        &space,
        &[
            (Dimension::Family, families::IPV4),
            (Dimension::Protocol, protocols::TCP),
            (Dimension::Ipv4Source, 0xc0a8_0a00),
            (Dimension::Ipv4Destination, 0x0a00_0001),
            (Dimension::SourcePort, 1),
            (Dimension::DestinationPort, 22),
            (Dimension::State, states::NEW),
            (Dimension::Flags, 2),
        ],
    );
    let private = space.interface("private");
    let uplink = space.interface("uplink");
    assert_eq!(
        said(
            &space,
            &tcp.clone().and(&interfaces(private, uplink)).expect("both")
        ),
        "tcp from 192.168.10.1 port 1 to 10.0.0.1 port 22 (new, flags syn), in on private, out \
         on uplink"
    );
    let established = tcp
        .clone()
        .set(
            Dimension::State,
            space.covering(Dimension::State, &[Interval::of(states::ESTABLISHED)]),
        )
        .set(
            Dimension::Flags,
            space.covering(Dimension::Flags, &[Interval::of(0b1_0011)]),
        );
    assert_eq!(
        said(
            &space,
            &established
                .and(&interfaces(UNNAMED_INTERFACE, NO_INTERFACE))
                .expect("both")
        ),
        "tcp from 192.168.10.1 port 1 to 10.0.0.1 port 22 (established, flags fin|syn|ack), in \
         on an interface the plan does not name"
    );
    let flagless = tcp.set(
        Dimension::State,
        space.covering(Dimension::State, &[Interval::of(states::UNTRACKED)]),
    );
    let flagless = flagless.set(
        Dimension::Flags,
        space.covering(Dimension::Flags, &[Interval::of(0)]),
    );
    // What arrives on no interface -- what the machine sends -- says none.
    assert!(said(&space, &flagless).ends_with("(untracked, flags none)"));
}

/// Verifies: REQ-FIREWALL-2. Technique: equivalence classes, no socket,
/// an account no name is, and each account named, twice and in order.
/// Oracle: specification (`meta skuid`: the owner of the socket a packet
/// leaves by, of none where no process opened it).
#[test]
fn the_owners_of_sockets_are_atoms_of_their_own_and_a_sent_packet_says_its_owner() {
    use atomos_ruleset::space::{NO_SOCKET, Owner, UNNAMED_ACCOUNT};
    let space = Space::new(&Boundaries {
        accounts: vec![
            "unbound".to_owned(),
            "root".to_owned(),
            "unbound".to_owned(),
        ],
        ..Boundaries::default()
    });
    assert_eq!(space.size(Dimension::SocketUser), 4);
    assert_eq!(space.account("unbound"), 2);
    assert_eq!(space.account("root"), 3);
    assert_eq!(space.account("nobody"), UNNAMED_ACCOUNT);
    assert_eq!(space.owner_at(NO_SOCKET), Owner::None);
    assert_eq!(space.owner_at(UNNAMED_ACCOUNT), Owner::Unnamed);
    assert_eq!(space.owner_at(2), Owner::Named("unbound".to_owned()));
    let sent = |atom: usize| {
        space
            .everything()
            .narrowed(
                Dimension::InputInterface,
                &Atoms::only(space.size(Dimension::InputInterface), NO_INTERFACE),
            )
            .narrowed(
                Dimension::OutputInterface,
                &Atoms::only(space.size(Dimension::OutputInterface), UNNAMED_INTERFACE),
            )
            .narrowed(
                Dimension::SocketUser,
                &Atoms::only(space.size(Dimension::SocketUser), atom),
            )
            .packet(&space)
            .to_string()
    };
    assert!(
        sent(2).ends_with("out on an interface the plan does not name, sent by unbound"),
        "{}",
        sent(2)
    );
    assert!(sent(UNNAMED_ACCOUNT).ends_with(", sent by an account the plan does not name"));
    assert!(sent(NO_SOCKET).ends_with("out on an interface the plan does not name"));
    assert_eq!(Owner::None.to_string(), "no process's socket");
}

/// Verifies: REQ-FIREWALL-3. Technique: equivalence classes, each other
/// protocol and family a finding's packet is said in. Oracle:
/// specification (nftables' and the RFCs' names).
#[test]
fn a_packet_of_every_other_protocol_is_said_as_a_person_reads_it() {
    let space = speaking();
    let udp = point(
        &space,
        &[
            (Dimension::Family, families::IPV4),
            (Dimension::Protocol, protocols::UDP),
            (Dimension::State, states::RELATED),
        ],
    );
    assert!(said(&space, &udp).starts_with("udp from 0.0.0.1 port 0 to 0.0.0.1 port 1 (related)"));
    let echo = point(
        &space,
        &[
            (Dimension::Family, families::IPV4),
            (Dimension::Protocol, protocols::ICMP),
            (Dimension::IcmpType, 8),
            (Dimension::State, states::INVALID),
        ],
    );
    assert!(said(&space, &echo).starts_with("icmp from 0.0.0.1 to 0.0.0.1 type 8 (invalid)"));
    let six = point(
        &space,
        &[
            (Dimension::Family, families::IPV6),
            (Dimension::Protocol, protocols::ICMPV6),
            (Dimension::Ipv6Destination, 0),
        ],
    );
    // One atom of every hop limit, which a value past its first stands for.
    assert!(
        said(&space, &six).starts_with("icmpv6 from ::1 to :: type 1 (invalid, hop limit 1)"),
        "{}",
        said(&space, &six)
    );
    let other = point(&space, &[(Dimension::Protocol, 47)]);
    assert!(said(&space, &other).starts_with("protocol 47 from 0.0.0.1 to 0.0.0.1 (invalid)"));
    let packet = space.everything().packet(&space);
    assert_eq!(
        packet.interface(Dimension::InputInterface),
        &Interface::None
    );
    assert_eq!(
        space.interface_at(space.interface("private")),
        Interface::Named("private".to_owned())
    );
    assert_eq!(packet.number(Dimension::Destination), destination::ARRIVAL);
    assert_eq!(packet.number(Dimension::ReversePath), reverse_path::STRICT);
    assert_eq!(packet.number(Dimension::InputInterface), 0);
    assert_eq!(Interface::None.to_string(), "none");
}
