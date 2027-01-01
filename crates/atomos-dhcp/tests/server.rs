// SPDX-License-Identifier: Apache-2.0

//! The server, row by row of RFC 2131's section 4.3 -- a discovery, a
//! request in each of its four states, a decline, a release, an inform --
//! then the probe before an offer, the leases it keeps and what it does
//! without them, and the properties that hold over any order of messages,
//! restarts and steps of the wall clock: no address held by two clients on
//! the wire, no acknowledgement before its lease is kept.

mod common;

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_dhcp::lease::SHORTEST;
use atomos_dhcp::message::{self, HardwareAddress, Kind, Message, Op};
use atomos_dhcp::option;
use atomos_dhcp::server::kept::{HostName, Record};
use atomos_dhcp::server::network::{Declared, LEASE, MEMORY_LEASE, Network, Range, Refusal, Told};
use atomos_dhcp::server::{
    ClientKey, Destination, Event, Input, Keeping, MOST_PER_CARD, Now, OFFER_HOLD, Output, Reply,
    Server,
};
use atomos_packet::arp::Packet;
use atomos_syscall_process::random::Seeded;
use proptest::prelude::{any, prop_assert_eq, proptest};

use common::server::{
    BEGIN, HOLDER, KEPT, KEPT_SECONDS, OTHER, PROBING, SERVER_CARD, answer, asked, declared,
    holding, kept, key, later, lease, network, nothing, offered_to, renewing, replies, reply,
    selecting, served_after_probes, told,
};
use common::{CARD, Constant, Counting, SERVER};

/// What the one refusal among `out` says in its Message option (RFC 2131,
/// Table 3): one line of ASCII.
fn refusal(out: &[Output]) -> &str {
    let message = &reply(out).message;
    assert_eq!(message.kind, Kind::Nak, "{out:?}");
    let said = message
        .options
        .get(option::MESSAGE)
        .expect("a refusal says why");
    assert!(
        said.iter().all(|byte| (b' '..=b'~').contains(byte)),
        "{said:?}"
    );
    std::str::from_utf8(said).expect("ASCII")
}

mod discovery {
    use super::*;

    #[test]
    fn a_discovery_is_offered_its_address_after_a_probe_with_every_option_the_network_declares() {
        let mut server = kept(Vec::new());
        let out = told(&mut server, BEGIN, asked(Kind::Discover, CARD, &[]));
        // Nothing vouches for any address of a server keeping nothing: the
        // offer waits for the probe.
        nothing(&replies(&out));
        let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        let probes: Vec<&Packet> = out
            .iter()
            .filter_map(|output| match output {
                Output::Arp(packet) => Some(packet),
                _ => None,
            })
            .collect();
        assert_eq!(probes.len(), 3, "three probes (RFC 5227, section 2.1.1)");
        let offer = reply(&out);
        let address = offer.message.your_address;
        for packet in probes {
            assert_eq!(*packet, Packet::probe(SERVER_CARD.0, address));
        }
        let message = &offer.message;
        assert_eq!(message.kind, Kind::Offer);
        assert_eq!(message.op, Op::Reply);
        assert_eq!(message.transaction, 0x1234_5678);
        assert_eq!(message.hardware, CARD);
        assert!(network().normal().holds(address), "{address}");
        let options = &message.options;
        assert_eq!(options.server_identifier(), Some(Ok(SERVER)));
        assert_eq!(
            options.get(option::LEASE_TIME),
            Some(&43_200u32.to_be_bytes()[..]),
            "twelve hours"
        );
        assert_eq!(
            options.get(option::RENEWAL_TIME),
            Some(&21_600u32.to_be_bytes()[..])
        );
        assert_eq!(
            options.get(option::REBINDING_TIME),
            Some(&37_800u32.to_be_bytes()[..])
        );
        assert_eq!(
            options.get(option::SUBNET_MASK),
            Some(&[255, 255, 255, 0][..])
        );
        for code in [
            option::ROUTER,
            option::DOMAIN_NAME_SERVER,
            option::NTP_SERVERS,
        ] {
            assert_eq!(
                options.get(code),
                Some(&SERVER.octets()[..]),
                "option {code}"
            );
        }
        assert_eq!(
            options.get(option::DOMAIN_NAME),
            Some(&b"office.example"[..])
        );
        // Unicast to the address offered, at the client's card: it asked for
        // no broadcast.
        assert_eq!(
            offer.to,
            Destination {
                hardware: CARD,
                address
            }
        );
        // The offer reads back as itself.
        assert_eq!(message::read(&message.bytes()), Ok(message.clone()));
    }

    #[test]
    fn a_client_asking_for_a_broadcast_is_answered_by_one_and_its_identifier_echoed() {
        let mut server = kept(Vec::new());
        let mut discover = asked(
            Kind::Discover,
            CARD,
            &[(option::CLIENT_IDENTIFIER, &[255, 1, 2, 3, 4])],
        );
        discover.broadcast = true;
        let out = told(&mut server, BEGIN, discover);
        let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        let offer = reply(&out);
        assert!(offer.message.broadcast);
        assert_eq!(
            offer.to,
            Destination {
                hardware: HardwareAddress::BROADCAST,
                address: Ipv4Addr::BROADCAST
            }
        );
        assert_eq!(
            offer.message.options.client_identifier(),
            Some(&[255, 1, 2, 3, 4][..]),
            "RFC 6842"
        );
    }

    #[test]
    fn allocation_is_the_same_for_a_client_whatever_the_server_remembers() {
        let first = offered_to(&mut kept(Vec::new()), BEGIN, CARD);
        let again = offered_to(&mut kept(Vec::new()), later(BEGIN, LEASE * 3), CARD);
        assert_eq!(first, again, "drawn from the client's key alone");
        let other = offered_to(&mut kept(Vec::new()), BEGIN, OTHER);
        assert_ne!(first, other, "another key, another place");
    }

    /// Verifies: REQ-DHCP-10. Technique: partition. Oracle: specification
    /// (decision 0292, point 2, as amended: FNV-1a of 64 bits, its offset
    /// basis and prime draft-eastlake-fnv's), the places worked out from
    /// the definition outside the code; and atomos-checksum's FNV-1a, the
    /// workspace's one (roadmap M0.296).
    #[test]
    fn a_new_client_is_first_offered_the_address_its_key_s_fnv_1a_places_it_at() {
        let normal = network().normal();
        // FNV-1a of 64 bits of each key -- 1 and the card's six bytes --
        // modulo the normal part's 35 addresses, from 192.0.2.100.
        for (card, first) in [
            (CARD, Ipv4Addr::new(192, 0, 2, 134)),
            (OTHER, Ipv4Addr::new(192, 0, 2, 116)),
            (HOLDER, Ipv4Addr::new(192, 0, 2, 115)),
        ] {
            assert_eq!(offered_to(&mut kept(Vec::new()), BEGIN, card), first);
        }
        for card in [CARD, OTHER, HOLDER] {
            let hash = atomos_checksum::fnv::hash(key(card).bytes(), atomos_checksum::fnv::START);
            let place = u32::try_from(hash % u64::from(normal.size())).expect("within the range");
            assert_eq!(
                offered_to(&mut kept(Vec::new()), BEGIN, card),
                normal.at(place),
                "{card}"
            );
        }
    }

    #[test]
    fn an_offered_address_waits_for_its_client_and_no_other_is_offered_it_meanwhile() {
        let mut server = kept(Vec::new());
        let address = offered_to(&mut server, BEGIN, CARD);
        // Another client whose place is the same address -- asked for --
        // is offered another while the offer waits.
        let out = told(
            &mut server,
            BEGIN,
            asked(
                Kind::Discover,
                OTHER,
                &[(option::REQUESTED_ADDRESS, &address.octets())],
            ),
        );
        let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        assert_ne!(reply(&out).message.your_address, address);
        // Once the wait is over it may be.
        let after = later(BEGIN, OFFER_HOLD);
        let out = told(
            &mut server,
            after,
            asked(
                Kind::Discover,
                HOLDER,
                &[(option::REQUESTED_ADDRESS, &address.octets())],
            ),
        );
        let (out, _) = served_after_probes(&mut server, after, out, &BTreeMap::new());
        assert_eq!(reply(&out).message.your_address, address);
    }

    #[test]
    fn the_encrypted_resolvers_are_told_where_the_router_resolves_and_never_beside_named_ones() {
        let resolver = atomos_dhcp::dnr::Instance::new(
            1,
            "router.office.example".parse().expect("a name"),
            vec![SERVER],
            atomos_dns::svcb::Params::new([atomos_dns::svcb::Param::Alpn(vec![b"dot".to_vec()])])
                .expect("parameters"),
        )
        .expect("an instance");
        let mut encrypted = declared();
        encrypted.told.encrypted_resolvers = vec![resolver.clone()];
        let network = Network::new(encrypted.clone()).expect("the network");
        // Asked for option 162, it is told beside the router as resolver;
        // not asked, it is not.
        for (asked_for, told) in [(&[1, 3, 6, 162][..], true), (&[1, 3, 6][..], false)] {
            let (mut server, _) = Server::start(network.clone(), Keeping::Kept(Vec::new()), BEGIN);
            let out = told_to(
                &mut server,
                asked(
                    Kind::Discover,
                    CARD,
                    &[(option::PARAMETER_REQUEST_LIST, asked_for)],
                ),
            );
            let options = &reply(&out).message.options;
            assert_eq!(
                options.get(option::ENCRYPTED_DNS).map(<[u8]>::to_vec),
                told.then(|| atomos_dhcp::dnr::bytes(std::slice::from_ref(&resolver))),
            );
            assert_eq!(
                options.get(option::DOMAIN_NAME_SERVER),
                Some(&SERVER.octets()[..])
            );
        }
        // Beside the resolvers a network names, refused.
        let mut both = encrypted;
        both.told.name_servers = vec![Ipv4Addr::new(192, 0, 2, 53)];
        assert_eq!(Network::new(both), Err(Refusal::EncryptedBesideNamed));
        // A network pointed at the site's resolvers: option 6, no 15, no 162.
        let mut named = declared();
        named.told = Told {
            name_servers: vec![Ipv4Addr::new(192, 0, 2, 53), Ipv4Addr::new(192, 0, 2, 54)],
            domain: None,
            encrypted_resolvers: Vec::new(),
        };
        let (mut server, _) = Server::start(
            Network::new(named).expect("the network"),
            Keeping::Kept(Vec::new()),
            BEGIN,
        );
        let out = told_to(
            &mut server,
            asked(
                Kind::Discover,
                CARD,
                &[(option::PARAMETER_REQUEST_LIST, &[1, 3, 6, 15, 162])],
            ),
        );
        let options = &reply(&out).message.options;
        assert_eq!(
            options.get(option::DOMAIN_NAME_SERVER),
            Some(&[192, 0, 2, 53, 192, 0, 2, 54][..]),
            "the resolvers the network names"
        );
        assert!(!options.contains(option::DOMAIN_NAME), "no domain declared");
        assert!(
            !options.contains(option::ENCRYPTED_DNS),
            "no encrypted resolver"
        );
    }

    /// The reply to `message` at [`BEGIN`], its probes through.
    fn told_to(server: &mut Server, message: Message) -> Vec<Output> {
        let out = told(server, BEGIN, message);
        served_after_probes(server, BEGIN, out, &BTreeMap::new()).0
    }

    #[test]
    fn rapid_commit_leases_at_once_kept_first() {
        let mut server = kept(Vec::new());
        let out = told(
            &mut server,
            BEGIN,
            asked(Kind::Discover, CARD, &[(option::RAPID_COMMIT, &[])]),
        );
        let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        let Some(Output::Keep {
            record,
            then: Some(ack),
        }) = out
            .iter()
            .find(|output| matches!(output, Output::Keep { .. }))
        else {
            panic!("the lease kept with its acknowledgement: {out:?}");
        };
        assert_eq!(ack.message.kind, Kind::Ack);
        assert!(ack.message.options.rapid_commit(), "RFC 4039, section 4");
        assert_eq!(record.address(), ack.message.your_address);
    }
}

mod request {
    use super::*;

    #[test]
    fn selecting_this_server_takes_the_offer_and_is_acknowledged_only_once_kept() {
        let mut server = kept(Vec::new());
        let address = offered_to(&mut server, BEGIN, CARD);
        let out = told(&mut server, BEGIN, selecting(CARD, address));
        let [
            Output::Keep {
                record,
                then: Some(ack),
            },
            Output::Leased(fact),
            ..,
        ] = out.as_slice()
        else {
            panic!("kept, then told: {out:?}");
        };
        assert_eq!(
            *record,
            lease(CARD, address, BEGIN.wall.as_secs() + LEASE.as_secs())
        );
        assert_eq!(ack.message.kind, Kind::Ack);
        assert_eq!(ack.message.your_address, address);
        assert_eq!(fact.address, address);
        assert_eq!(fact.hardware, CARD);
        assert_eq!(fact.expires, BEGIN.wall.as_secs() + LEASE.as_secs());
    }

    #[test]
    fn selecting_another_server_frees_the_offer_and_is_not_answered() {
        let mut server = kept(Vec::new());
        let address = offered_to(&mut server, BEGIN, CARD);
        let elsewhere = asked(
            Kind::Request,
            CARD,
            &[
                (option::REQUESTED_ADDRESS, &address.octets()),
                (option::SERVER_IDENTIFIER, &[192, 0, 2, 2]),
            ],
        );
        nothing(&told(&mut server, BEGIN, elsewhere));
        // The address is free for another at once.
        let out = told(
            &mut server,
            BEGIN,
            asked(
                Kind::Discover,
                OTHER,
                &[(option::REQUESTED_ADDRESS, &address.octets())],
            ),
        );
        let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        assert_eq!(reply(&out).message.your_address, address);
    }

    #[test]
    fn init_reboot_is_acknowledged_for_the_client_s_own_and_refused_for_another_s() {
        let address = Ipv4Addr::new(192, 0, 2, 120);
        let mut server = kept(vec![
            lease(CARD, address, BEGIN.wall.as_secs() + KEPT_SECONDS),
            lease(
                OTHER,
                Ipv4Addr::new(192, 0, 2, 121),
                BEGIN.wall.as_secs() + KEPT_SECONDS,
            ),
        ]);
        let reboot = |card| {
            asked(
                Kind::Request,
                card,
                &[(option::REQUESTED_ADDRESS, &address.octets())],
            )
        };
        // Its own: acknowledged at once -- kept, nothing probed.
        let out = told(&mut server, BEGIN, reboot(CARD));
        assert_eq!(reply(&out).message.kind, Kind::Ack);
        assert!(!out.iter().any(|output| matches!(output, Output::Arp(_))));
        // Of a client it has no record of: silent (section 4.3.2).
        nothing(&told(&mut server, BEGIN, reboot(HOLDER)));
        // Another's, asked by a client it knows: refused, by broadcast.
        let out = told(&mut server, BEGIN, reboot(OTHER));
        let refusal = reply(&out);
        assert_eq!(refusal.message.kind, Kind::Nak);
        assert_eq!(refusal.message.your_address, Ipv4Addr::UNSPECIFIED);
        assert_eq!(
            refusal.to.address,
            Ipv4Addr::BROADCAST,
            "RFC 2131, section 4.1"
        );
        assert_eq!(
            refusal.message.options.server_identifier(),
            Some(Ok(SERVER))
        );
        assert!(!refusal.message.options.contains(option::LEASE_TIME));
    }

    /// Verifies: REQ-DHCP-5. Technique: decision-table. Oracle:
    /// specification (RFC 2131, section 4.3.2; decision 0292, point 1, as
    /// amended by dhcp-1, D-20261231-1108-3).
    #[test]
    fn init_reboot_is_judged_by_its_network_before_the_server_s_record() {
        let own = Ipv4Addr::new(192, 0, 2, 120);
        let elsewhere = Ipv4Addr::new(198, 51, 100, 7);
        // Who asks -- a client the server has a record of, or one it has
        // none of --, the address it remembers, and what it is answered.
        for (card, address, answered) in [
            // A record, the right network: its own address, or another free
            // one -- the written departure from the section's SHOULD, every
            // client keeping its address --, acknowledged; another's
            // refused.
            (CARD, own, Some(Kind::Ack)),
            (CARD, Ipv4Addr::new(192, 0, 2, 122), Some(Kind::Ack)),
            (CARD, Ipv4Addr::new(192, 0, 2, 121), Some(Kind::Nak)),
            // A record, another network: refused.
            (CARD, elsewhere, Some(Kind::Nak)),
            // No record, the right network: not answered, whatever the
            // address (the section's MUST).
            (HOLDER, own, None),
            (HOLDER, Ipv4Addr::new(192, 0, 2, 50), None),
            // No record, another network: refused all the same.
            (HOLDER, elsewhere, Some(Kind::Nak)),
        ] {
            let mut server = kept(vec![
                lease(CARD, own, BEGIN.wall.as_secs() + KEPT_SECONDS),
                lease(
                    OTHER,
                    Ipv4Addr::new(192, 0, 2, 121),
                    BEGIN.wall.as_secs() + KEPT_SECONDS,
                ),
            ]);
            let reboot = asked(
                Kind::Request,
                card,
                &[(option::REQUESTED_ADDRESS, &address.octets())],
            );
            let out = told(&mut server, BEGIN, reboot);
            let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
            let kinds: Vec<Kind> = replies(&out)
                .iter()
                .map(|reply| reply.message.kind)
                .collect();
            assert_eq!(
                kinds,
                answered.into_iter().collect::<Vec<Kind>>(),
                "{card} asking for {address}"
            );
        }
        // Off the network, the refusal says so, to every card.
        for card in [CARD, HOLDER] {
            let mut server = holding(CARD, own);
            let reboot = asked(
                Kind::Request,
                card,
                &[(option::REQUESTED_ADDRESS, &elsewhere.octets())],
            );
            let out = told(&mut server, BEGIN, reboot);
            assert_eq!(refusal(&out), "requested address is not on this network");
            assert_eq!(reply(&out).to.address, Ipv4Addr::BROADCAST);
        }
    }

    /// Verifies: REQ-DHCP-6. Technique: partition. Oracle: specification
    /// (RFC 2131, section 4.3.2 and Table 3).
    #[test]
    fn a_request_off_the_network_or_off_the_range_is_refused_saying_which() {
        let mut server = kept(Vec::new());
        for (address, said) in [
            (
                Ipv4Addr::new(198, 51, 100, 7),
                "requested address is not on this network",
            ),
            (
                Ipv4Addr::new(192, 0, 2, 50),
                "requested address is not leased by this server",
            ),
            // The reserve, which a server keeping its leases never hands a
            // new client.
            (
                Ipv4Addr::new(192, 0, 2, 139),
                "requested address is not leased by this server",
            ),
        ] {
            let out = told(&mut server, BEGIN, renewing(CARD, address));
            assert_eq!(refusal(&out), said, "{address}");
        }
    }

    /// Verifies: REQ-DHCP-6. Technique: scenario. Oracle: specification
    /// (RFC 2131, sections 4.1 and 4.3.2, Table 3).
    #[test]
    fn renewing_is_acknowledged_by_unicast_to_the_address_held_and_extends_the_lease() {
        let address = Ipv4Addr::new(192, 0, 2, 120);
        let mut server = holding(CARD, address);
        let now = later(BEGIN, LEASE / 2);
        let out = told(&mut server, now, renewing(CARD, address));
        let ack = reply(&out);
        assert_eq!(ack.message.kind, Kind::Ack);
        assert_eq!(
            ack.to,
            Destination {
                hardware: CARD,
                address
            }
        );
        assert!(out.contains(&Output::Keep {
            record: lease(CARD, address, now.wall.as_secs() + LEASE.as_secs()),
            then: Some(ack.clone()),
        }));
        // Rebinding -- broadcast, the same fields -- is answered alike, and a
        // renewal of another's address refused.
        let out = told(&mut server, now, renewing(OTHER, address));
        assert_eq!(refusal(&out), "requested address is in use");
    }

    #[test]
    fn a_request_of_none_of_the_four_states_is_not_answered() {
        let mut server = holding(CARD, Ipv4Addr::new(192, 0, 2, 120));
        // A server identifier without the address asked for, and the address
        // held beside one asked for.
        let mut both = renewing(CARD, Ipv4Addr::new(192, 0, 2, 120));
        both.options
            .insert(option::REQUESTED_ADDRESS, vec![192, 0, 2, 120]);
        for message in [
            asked(
                Kind::Request,
                CARD,
                &[(option::SERVER_IDENTIFIER, &SERVER.octets())],
            ),
            both,
            asked(Kind::Request, CARD, &[]),
        ] {
            nothing(&told(&mut server, BEGIN, message));
        }
    }

    #[test]
    fn a_client_s_lease_told_of_another_card_is_told_ended_first() {
        let address = Ipv4Addr::new(192, 0, 2, 120);
        let identifier: &[u8] = &[255, 0, 0, 0, 1];
        let reboot = |card| {
            let mut renewal = asked(
                Kind::Request,
                card,
                &[(option::CLIENT_IDENTIFIER, identifier)],
            );
            renewal.client_address = address;
            renewal
        };
        let mut server = kept(Vec::new());
        let out = told(&mut server, BEGIN, reboot(CARD));
        let (out, now) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        assert_eq!(reply(&out).message.kind, Kind::Ack);
        let out = told(&mut server, now, reboot(OTHER));
        assert_eq!(reply(&out).message.kind, Kind::Ack);
        let ended = out
            .iter()
            .position(|output| *output == Output::Ended(address))
            .expect("the lease told ended");
        let leased = out
            .iter()
            .position(|output| matches!(output, Output::Leased(fact) if fact.hardware == OTHER))
            .expect("the lease told of the other card");
        assert!(ended < leased);
    }

    #[test]
    fn a_new_lease_ends_the_client_s_other_and_both_are_kept() {
        let old = Ipv4Addr::new(192, 0, 2, 120);
        let new = Ipv4Addr::new(192, 0, 2, 121);
        let mut server = kept(vec![
            lease(CARD, old, BEGIN.wall.as_secs() + KEPT_SECONDS),
            Record::Held {
                address: new,
                by: HOLDER,
                expires: BEGIN.wall.as_secs() - 1,
            },
        ]);
        // The hold ran out before the start: its record vouches no longer,
        // and the client asks for it.
        let out = told(
            &mut server,
            BEGIN,
            asked(
                Kind::Request,
                CARD,
                &[(option::REQUESTED_ADDRESS, &new.octets())],
            ),
        );
        let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        assert!(out.contains(&Output::Ended(old)));
        assert!(out.contains(&Output::Keep {
            record: lease(CARD, old, BEGIN.wall.as_secs()),
            then: None
        }));
        assert_eq!(reply(&out).message.your_address, new);
    }
}

mod decline_release_inform {
    use super::*;

    #[test]
    fn a_decline_holds_the_address_for_a_lease_s_time_and_says_so_once() {
        let address = Ipv4Addr::new(192, 0, 2, 120);
        let mut server = holding(CARD, address);
        let decline = asked(
            Kind::Decline,
            CARD,
            &[
                (option::REQUESTED_ADDRESS, &address.octets()),
                (option::SERVER_IDENTIFIER, &SERVER.octets()),
            ],
        );
        let out = told(&mut server, BEGIN, decline.clone());
        // Judged by a probe, which nobody answers.
        let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        assert!(out.contains(&Output::Ended(address)));
        let ended = out
            .iter()
            .position(|output| {
                *output
                    == Output::Keep {
                        record: lease(CARD, address, BEGIN.wall.as_secs()),
                        then: None,
                    }
            })
            .expect("the lease kept ended");
        let declined = out
            .iter()
            .position(|output| {
                *output
                    == Output::Keep {
                        record: Record::Declined {
                            address,
                            by: CARD,
                            expires: BEGIN.wall.as_secs() + LEASE.as_secs(),
                        },
                        then: None,
                    }
            })
            .expect("the decline kept");
        assert!(ended < declined, "the end kept before the hold");
        assert!(out.contains(&Output::Said(Event::Declined { address, by: CARD })));
        // Nobody is offered it while it is held, its client neither.
        let out = told(
            &mut server,
            BEGIN,
            asked(
                Kind::Discover,
                CARD,
                &[(option::REQUESTED_ADDRESS, &address.octets())],
            ),
        );
        let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        assert_ne!(reply(&out).message.your_address, address);
    }

    #[test]
    fn a_decline_offered_again_once_its_hold_ended_is_not_said_again() {
        let mut server = kept(Vec::new());
        let address = offered_to(&mut server, BEGIN, CARD);
        let decline = asked(
            Kind::Decline,
            CARD,
            &[(option::REQUESTED_ADDRESS, &address.octets())],
        );
        let out = told(&mut server, BEGIN, decline.clone());
        let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        assert!(out.contains(&Output::Said(Event::Declined { address, by: CARD })));
        let after = later(BEGIN, LEASE);
        assert_eq!(offered_to(&mut server, after, CARD), address);
        let out = told(&mut server, after, decline);
        let (out, _) = served_after_probes(&mut server, after, out, &BTreeMap::new());
        assert!(!out.iter().any(|output| matches!(output, Output::Said(_))));
    }

    #[test]
    fn a_decline_of_a_lease_ended_but_not_yet_woken_for_tells_its_end() {
        let address = Ipv4Addr::new(192, 0, 2, 120);
        let mut server = holding(CARD, address);
        let after = later(BEGIN, KEPT);
        let decline = asked(
            Kind::Decline,
            CARD,
            &[(option::REQUESTED_ADDRESS, &address.octets())],
        );
        let out = told(&mut server, after, decline);
        let (out, _) = served_after_probes(&mut server, after, out, &BTreeMap::new());
        assert!(out.contains(&Output::Ended(address)));
    }

    #[test]
    fn a_decline_of_an_address_offered_holds_it_too() {
        let mut server = kept(Vec::new());
        let address = offered_to(&mut server, BEGIN, CARD);
        let decline = asked(
            Kind::Decline,
            CARD,
            &[(option::REQUESTED_ADDRESS, &address.octets())],
        );
        // Judged by a probe: held where nobody answers, as where another
        // card does; kept where only the client's own card does.
        let out = told(&mut server, BEGIN, decline.clone());
        let (out, now) =
            served_after_probes(&mut server, BEGIN, out, &BTreeMap::from([(address, CARD)]));
        assert!(out.contains(&Output::Said(Event::DeclinedButAnswered { address })));
        let out = told(&mut server, now, decline);
        let (out, now) = served_after_probes(&mut server, now, out, &BTreeMap::new());
        assert!(out.contains(&Output::Said(Event::Declined { address, by: CARD })));
        assert!(!out.contains(&Output::Ended(address)), "no lease ended");
        assert_eq!(
            reply(&told(&mut server, now, selecting(CARD, address)))
                .message
                .kind,
            Kind::Nak
        );
    }

    #[test]
    fn a_decline_of_an_address_not_the_client_s_changes_nothing() {
        let address = Ipv4Addr::new(192, 0, 2, 120);
        let mut server = holding(CARD, address);
        let decline = asked(
            Kind::Decline,
            OTHER,
            &[(option::REQUESTED_ADDRESS, &address.octets())],
        );
        nothing(&told(&mut server, BEGIN, decline));
        let mut elsewhere = asked(
            Kind::Decline,
            CARD,
            &[
                (option::REQUESTED_ADDRESS, &address.octets()),
                (option::SERVER_IDENTIFIER, &[192, 0, 2, 2]),
            ],
        );
        nothing(&told(&mut server, BEGIN, elsewhere.clone()));
        elsewhere.options.remove(option::REQUESTED_ADDRESS);
        nothing(&told(&mut server, BEGIN, elsewhere));
        assert_eq!(
            reply(&told(&mut server, BEGIN, renewing(CARD, address)))
                .message
                .kind,
            Kind::Ack
        );
    }

    #[test]
    fn a_release_ends_the_lease_and_the_address_stays_the_client_s_next() {
        let address = Ipv4Addr::new(192, 0, 2, 120);
        let mut server = holding(CARD, address);
        let mut release = asked(
            Kind::Release,
            CARD,
            &[(option::SERVER_IDENTIFIER, &SERVER.octets())],
        );
        release.client_address = address;
        // Another client's release of it, or one naming no server, is not
        // taken.
        let mut theirs = release.clone();
        theirs.hardware = OTHER;
        nothing(&told(&mut server, BEGIN, theirs));
        let mut unnamed = release.clone();
        unnamed.options.remove(option::SERVER_IDENTIFIER);
        nothing(&told(&mut server, BEGIN, unnamed));
        // Taken once a probe finds nobody answering for the address.
        let out = told(&mut server, BEGIN, release);
        nothing(&out);
        let (out, now) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        assert!(out.contains(&Output::Ended(address)));
        assert!(out.contains(&Output::Keep {
            record: lease(CARD, address, now.wall.as_secs()),
            then: None
        }));
        // Offered again to it, at once: nothing to probe, the record its own.
        let out = told(&mut server, now, asked(Kind::Discover, CARD, &[]));
        assert_eq!(reply(&out).message.your_address, address);
    }

    /// A release of `card`'s lease of `address`, as anybody on the link can
    /// send it.
    fn release_of(card: HardwareAddress, address: Ipv4Addr) -> Message {
        let mut release = asked(
            Kind::Release,
            card,
            &[(option::SERVER_IDENTIFIER, &SERVER.octets())],
        );
        release.client_address = address;
        release
    }

    #[test]
    fn a_release_of_a_lease_whose_address_a_card_answers_for_keeps_it_said_once() {
        let address = Ipv4Addr::new(192, 0, 2, 120);
        let mut server = holding(CARD, address);
        for answering in [CARD, HOLDER] {
            let out = told(&mut server, BEGIN, release_of(CARD, address));
            let (out, now) = served_after_probes(
                &mut server,
                BEGIN,
                out,
                &BTreeMap::from([(address, answering)]),
            );
            assert!(!out.contains(&Output::Ended(address)), "{out:?}");
            let said = out.contains(&Output::Said(Event::ReleasedButAnswered { address }));
            assert_eq!(said, answering == CARD, "said once");
            assert_eq!(
                reply(&told(&mut server, now, renewing(CARD, address)))
                    .message
                    .kind,
                Kind::Ack
            );
        }
    }

    #[test]
    fn a_decline_of_a_lease_is_judged_by_who_answers_for_its_address() {
        let address = Ipv4Addr::new(192, 0, 2, 120);
        let decline = asked(
            Kind::Decline,
            CARD,
            &[(option::REQUESTED_ADDRESS, &address.octets())],
        );
        // Only the lease's own card answers: forged, said once and ignored.
        let mut server = holding(CARD, address);
        let out = told(&mut server, BEGIN, decline.clone());
        nothing(&out);
        let answering = BTreeMap::from([(address, CARD)]);
        let (out, now) = served_after_probes(&mut server, BEGIN, out, &answering);
        assert_eq!(
            out.iter()
                .filter(|output| matches!(output, Output::Said(_) | Output::Ended(_)))
                .collect::<Vec<_>>(),
            [&Output::Said(Event::DeclinedButAnswered { address })]
        );
        let out = told(&mut server, now, decline.clone());
        let (out, now) = served_after_probes(&mut server, now, out, &answering);
        assert!(!out.iter().any(|output| matches!(output, Output::Said(_))));
        assert_eq!(
            reply(&told(&mut server, now, renewing(CARD, address)))
                .message
                .kind,
            Kind::Ack
        );
        // Another card answers, or none does: held, as RFC 2131 says.
        for answering in [BTreeMap::from([(address, HOLDER)]), BTreeMap::new()] {
            let mut server = holding(CARD, address);
            let out = told(&mut server, BEGIN, decline.clone());
            let (out, _) = served_after_probes(&mut server, BEGIN, out, &answering);
            assert!(out.contains(&Output::Ended(address)));
            assert!(out.contains(&Output::Said(Event::Declined { address, by: CARD })));
        }
    }

    #[test]
    fn a_lease_declined_and_held_is_probed_again_before_another_is_offered_it() {
        let mut server = kept(Vec::new());
        let address = offered_to(&mut server, BEGIN, CARD);
        let out = told(&mut server, BEGIN, selecting(CARD, address));
        assert_eq!(reply(&out).message.kind, Kind::Ack);
        let decline = asked(
            Kind::Decline,
            CARD,
            &[(option::REQUESTED_ADDRESS, &address.octets())],
        );
        let out = told(&mut server, BEGIN, decline);
        let (_, _) = served_after_probes(
            &mut server,
            BEGIN,
            out,
            &BTreeMap::from([(address, HOLDER)]),
        );
        let after = later(BEGIN, LEASE);
        let out = told(
            &mut server,
            after,
            asked(
                Kind::Discover,
                OTHER,
                &[(option::REQUESTED_ADDRESS, &address.octets())],
            ),
        );
        nothing(&replies(&out));
        let (out, _) = served_after_probes(&mut server, after, out, &BTreeMap::new());
        let probed = out
            .iter()
            .position(
                |output| matches!(output, Output::Arp(probe) if probe.target_address == address),
            )
            .expect("probed");
        let offered = out
            .iter()
            .position(|output| matches!(output, Output::Send(_)))
            .expect("offered");
        assert!(probed < offered);
    }

    /// Verifies: REQ-DHCP-6. Technique: boundary. Oracle: decision 0292,
    /// point 1 (two leases a card), and RFC 2131, Table 3.
    #[test]
    fn a_card_holds_two_leases_at_once_whatever_it_calls_itself() {
        let mut server = kept(Vec::new());
        let named = |identifier: u8, kind| {
            asked(
                kind,
                CARD,
                &[(option::CLIENT_IDENTIFIER, &[255, 0, identifier][..])],
            )
        };
        for identifier in 0..2 {
            let out = told(&mut server, BEGIN, named(identifier, Kind::Discover));
            let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
            let address = reply(&out).message.your_address;
            let mut select = named(identifier, Kind::Request);
            select
                .options
                .insert(option::SERVER_IDENTIFIER, SERVER.octets().to_vec());
            select
                .options
                .insert(option::REQUESTED_ADDRESS, address.octets().to_vec());
            assert_eq!(
                reply(&told(&mut server, BEGIN, select)).message.kind,
                Kind::Ack
            );
        }
        // An identifier leased on another card, taken to this one: nothing
        // offered.
        let mut moved = named(9, Kind::Discover);
        moved.hardware = OTHER;
        moved.options.insert(option::RAPID_COMMIT, Vec::new());
        let out = told(&mut server, BEGIN, moved);
        let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        assert_eq!(reply(&out).message.kind, Kind::Ack);
        nothing(&told(&mut server, BEGIN, named(9, Kind::Discover)));
        // A third identifier, or none: nothing offered, a request refused.
        for third in [named(2, Kind::Discover), asked(Kind::Discover, CARD, &[])] {
            nothing(&told(&mut server, BEGIN, third));
        }
        // A request of a third identifier for an address nobody answers
        // for: refused once its probe ends.
        let address = Ipv4Addr::new(192, 0, 2, 130);
        let mut request = named(2, Kind::Request);
        request.client_address = address;
        let out = told(&mut server, BEGIN, request.clone());
        let (out, now) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        assert_eq!(refusal(&out), "this card holds as many leases as it may");
        // The card answering for the address it names, itself: it holds it,
        // and is acknowledged whatever leases others took in its name.
        let now = later(now, OFFER_HOLD);
        let out = told(&mut server, now, request);
        let (out, _) =
            served_after_probes(&mut server, now, out, &BTreeMap::from([(address, CARD)]));
        assert_eq!(reply(&out).message.kind, Kind::Ack);
    }

    #[test]
    fn an_inform_is_told_the_network_s_options_without_a_lease_by_unicast() {
        let mut server = kept(Vec::new());
        let held = Ipv4Addr::new(192, 0, 2, 7);
        let mut inform = asked(
            Kind::Inform,
            CARD,
            &[(option::PARAMETER_REQUEST_LIST, &[1, 3, 6])],
        );
        inform.client_address = held;
        let out = told(&mut server, BEGIN, inform.clone());
        let ack = reply(&out);
        assert_eq!(ack.message.kind, Kind::Ack);
        assert_eq!(ack.message.your_address, Ipv4Addr::UNSPECIFIED);
        assert!(
            !ack.message.options.contains(option::LEASE_TIME),
            "RFC 2131, section 4.3.5"
        );
        assert_eq!(
            ack.message.options.get(option::ROUTER),
            Some(&SERVER.octets()[..])
        );
        assert_eq!(
            ack.to,
            Destination {
                hardware: CARD,
                address: held
            }
        );
        // From off the network, or the server's own address: not answered.
        for address in [Ipv4Addr::new(198, 51, 100, 7), SERVER] {
            inform.client_address = address;
            nothing(&told(&mut server, BEGIN, inform.clone()));
        }
    }

    #[test]
    fn what_no_client_sends_and_what_a_relay_sends_are_not_answered() {
        let mut server = kept(Vec::new());
        let mut relayed = asked(Kind::Discover, CARD, &[]);
        relayed.relay_address = Ipv4Addr::new(10, 0, 0, 1);
        let out = told(&mut server, BEGIN, relayed.clone());
        assert_eq!(
            out,
            [Output::Said(Event::Relayed {
                relay: Ipv4Addr::new(10, 0, 0, 1)
            })]
        );
        // Said once.
        nothing(&told(&mut server, BEGIN, relayed));
        for message in [
            Message::new(Kind::Offer, 1, CARD),
            asked(Kind::Decline, CARD, &[]),
            asked(Kind::Discover, HardwareAddress([0; 6]), &[]),
            asked(Kind::Discover, HardwareAddress::BROADCAST, &[]),
            asked(Kind::Discover, CARD, &[(option::CLIENT_IDENTIFIER, &[])]),
        ] {
            nothing(&told(&mut server, BEGIN, message));
        }
        let mut reply = asked(Kind::Discover, CARD, &[]);
        reply.op = Op::Reply;
        nothing(&told(&mut server, BEGIN, reply));
        // A server's kinds of message, sent as a client's.
        for kind in [Kind::Offer, Kind::Ack, Kind::Nak, Kind::ForceRenew] {
            let mut message = asked(kind, CARD, &[]);
            message.op = Op::Request;
            nothing(&told(&mut server, BEGIN, message));
        }
    }
}

mod replies {
    use super::*;

    /// The codes of `message`'s options, in order.
    fn codes(message: &Message) -> Vec<u8> {
        message.options.codes().collect()
    }

    /// A message of `shape` to a server holding [`CARD`]'s lease of
    /// 192.0.2.120 -- 0 its renewal, acknowledged; 1 an inform; 2 another
    /// client's renewal of the address, refused; 3 its discovery with Rapid
    /// Commit, acknowledged at once --, its client's identifier in it where
    /// `identified` (the one the server keys the client by all the same),
    /// and the Parameter Request List `wanted` where there is one: the
    /// message, and the reply.
    fn answered(shape: u8, identified: bool, wanted: Option<&[u8]>) -> (Message, Reply) {
        let held = Ipv4Addr::new(192, 0, 2, 120);
        let mut server = holding(CARD, held);
        let mut message = match shape {
            0 => renewing(CARD, held),
            1 => {
                let mut inform = asked(Kind::Inform, CARD, &[]);
                inform.client_address = held;
                inform
            }
            2 => renewing(OTHER, held),
            _ => asked(Kind::Discover, CARD, &[(option::RAPID_COMMIT, &[])]),
        };
        if identified {
            message.options.insert(
                option::CLIENT_IDENTIFIER,
                key(message.hardware).bytes().to_vec(),
            );
        }
        if let Some(wanted) = wanted {
            message
                .options
                .insert(option::PARAMETER_REQUEST_LIST, wanted.to_vec());
        }
        let sent = reply(&told(&mut server, BEGIN, message.clone())).clone();
        (message, sent)
    }

    /// Verifies: REQ-DHCP-8. Technique: partition. Oracle: specification
    /// (RFC 6842, section 3).
    #[test]
    fn the_client_s_identifier_is_echoed_in_an_acknowledgement_and_a_refusal() {
        for (shape, kind) in [
            (0, Kind::Ack),
            (1, Kind::Ack),
            (2, Kind::Nak),
            (3, Kind::Ack),
        ] {
            let (asked, sent) = answered(shape, true, None);
            assert_eq!(sent.message.kind, kind);
            assert_eq!(
                sent.message.options.client_identifier(),
                asked.options.client_identifier(),
                "{kind}"
            );
            assert!(asked.options.client_identifier().is_some());
            // None sent, none echoed.
            let (_, unsent) = answered(shape, false, None);
            assert_eq!(unsent.message.kind, kind);
            assert!(
                !unsent.message.options.contains(option::CLIENT_IDENTIFIER),
                "{kind}"
            );
        }
    }

    /// `codes` as a reply sends them, by a list that names `wanted` of them:
    /// the list's order, each at its first mention, then the rest in the
    /// order `codes` holds them -- but the subnet mask before the router
    /// where both are sent, just before it where the list puts the router
    /// first (RFC 2132, sections 3.3 and 9.8).
    fn in_the_list_s_order(codes: &[u8], wanted: &[u8]) -> Vec<u8> {
        let mut named: Vec<u8> = Vec::new();
        for code in wanted {
            if codes.contains(code) && !named.contains(code) {
                named.push(*code);
            }
        }
        let rest = codes.iter().copied().filter(|code| !named.contains(code));
        let mut order: Vec<u8> = named.iter().copied().chain(rest).collect();
        let at = |order: &[u8], code| order.iter().position(|present| *present == code);
        if let (Some(mask), Some(router)) =
            (at(&order, option::SUBNET_MASK), at(&order, option::ROUTER))
            && router < mask
        {
            order.remove(mask);
            order.insert(router, option::SUBNET_MASK);
        }
        order
    }

    /// The codes of the options on the wire of `bytes`, a message as it is
    /// sent: after the fixed part and the magic cookie (RFC 2131, section
    /// 3), each option's code, its length and its value, up to End.
    fn codes_on_the_wire(bytes: &[u8]) -> Vec<u8> {
        let mut rest = bytes.get(240..).expect("a message's options");
        let mut codes = Vec::new();
        while let [code, tail @ ..] = rest {
            match *code {
                option::PAD => rest = tail,
                option::END => break,
                _ => {
                    let [length, value @ ..] = tail else {
                        panic!("option {code} has no length: {bytes:?}");
                    };
                    codes.push(*code);
                    rest = value
                        .get(usize::from(*length)..)
                        .expect("an option's value whole");
                }
            }
        }
        codes
    }

    /// Verifies: REQ-DHCP-7. Technique: partition. Oracle: specification
    /// (RFC 2132, sections 3.3 and 9.8).
    #[test]
    fn an_acknowledgement_lists_the_options_asked_for_first_in_their_order() {
        // The router named before the mask: the mask just before it all the
        // same (section 3.3, a MUST).
        let (_, sent) = answered(0, false, Some(&[42, 6, 3, 1, 6, 99]));
        assert_eq!(
            codes(&sent.message),
            [
                option::NTP_SERVERS,
                option::DOMAIN_NAME_SERVER,
                option::SUBNET_MASK,
                option::ROUTER,
                option::SERVER_IDENTIFIER,
                option::LEASE_TIME,
                option::RENEWAL_TIME,
                option::REBINDING_TIME,
                option::DOMAIN_NAME,
            ]
        );
    }

    /// Verifies: REQ-DHCP-7. Technique: partition. Oracle: specification
    /// (RFC 2132, section 3.3: "If both the subnet mask and the router
    /// option are specified in a DHCP reply, the subnet mask option MUST
    /// be first").
    #[test]
    fn the_subnet_mask_goes_on_the_wire_before_the_router_whatever_the_list_asks() {
        // The router named and the mask not; the router before the mask;
        // both in the list's order; no list.
        for wanted in [
            Some(&[3, 6][..]),
            Some(&[3, 1][..]),
            Some(&[1, 3][..]),
            None,
        ] {
            for shape in [0, 1, 3] {
                let (_, sent) = answered(shape, false, wanted);
                let on_the_wire = codes_on_the_wire(&sent.message.bytes());
                assert_eq!(
                    on_the_wire,
                    [&[option::MESSAGE_TYPE][..], &codes(&sent.message)].concat(),
                    "{wanted:?}"
                );
                let at = |code| on_the_wire.iter().position(|present| *present == code);
                let (Some(mask), Some(router)) = (at(option::SUBNET_MASK), at(option::ROUTER))
                else {
                    panic!("{wanted:?}, shape {shape}: {on_the_wire:?}");
                };
                assert_eq!(
                    mask + 1,
                    router,
                    "{wanted:?}, shape {shape}: {on_the_wire:?}"
                );
            }
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-DHCP-7. Technique: property. Oracle: specification
        /// (RFC 2132, sections 3.3 and 9.8).
        ///
        /// Whatever list a client sends -- codes the server has, codes it
        /// has not, a code twice, none -- the reply's options are the ones
        /// the list names, each at its first mention, then the rest in the
        /// order a reply to no list has them, the subnet mask before the
        /// router where both are sent; an acknowledgement, an answer to an
        /// inform, a refusal and a Rapid Commit alike.
        #[test]
        fn the_options_come_in_the_order_the_client_asks_for_them_the_rest_after(
            shape in 0..4u8,
            wanted in proptest::collection::vec(any::<u8>(), 0..24),
        ) {
            let plain = codes(&answered(shape, true, None).1.message);
            let ordered = codes(&answered(shape, true, Some(&wanted)).1.message);
            prop_assert_eq!(ordered, in_the_list_s_order(&plain, &wanted));
        }
    }
}

mod probe {
    use super::*;

    #[test]
    fn an_address_a_card_answers_for_is_held_said_once_and_another_offered() {
        let mut server = kept(Vec::new());
        let place = offered_to(&mut kept(Vec::new()), BEGIN, CARD);
        let answering = BTreeMap::from([(place, HOLDER)]);
        let out = told(&mut server, BEGIN, asked(Kind::Discover, CARD, &[]));
        let (out, now) = served_after_probes(&mut server, BEGIN, out, &answering);
        assert!(out.contains(&Output::Said(Event::Answered {
            address: place,
            by: HOLDER
        })));
        assert!(out.iter().any(|output| matches!(
            output,
            Output::Keep {
                record: Record::Held { address, by: HOLDER, .. },
                then: None
            } if *address == place
        )));
        let offer = reply(&out);
        assert_ne!(offer.message.your_address, place);
        // Asked again later, the held address is neither probed nor said.
        let out = told(
            &mut server,
            now,
            asked(
                Kind::Discover,
                OTHER,
                &[(option::REQUESTED_ADDRESS, &place.octets())],
            ),
        );
        let (out, _) = served_after_probes(&mut server, now, out, &answering);
        assert!(!out.iter().any(|output| matches!(output, Output::Said(_))));
        assert_ne!(reply(&out).message.your_address, place);
    }

    #[test]
    fn the_client_itself_answering_for_the_address_it_asks_again_is_no_holder() {
        let address = Ipv4Addr::new(192, 0, 2, 120);
        let mut server = kept(Vec::new());
        let out = told(&mut server, BEGIN, renewing(CARD, address));
        let (out, _) =
            served_after_probes(&mut server, BEGIN, out, &BTreeMap::from([(address, CARD)]));
        assert_eq!(reply(&out).message.kind, Kind::Ack);
        // Another card answering refuses the request.
        let mut server = kept(Vec::new());
        let out = told(&mut server, BEGIN, renewing(CARD, address));
        let (out, _) = served_after_probes(
            &mut server,
            BEGIN,
            out,
            &BTreeMap::from([(address, HOLDER)]),
        );
        assert_eq!(reply(&out).message.kind, Kind::Nak);
    }

    #[test]
    fn a_kept_lease_vouches_until_its_end_and_an_expired_one_only_for_its_own_client() {
        let address = Ipv4Addr::new(192, 0, 2, 120);
        // Unexpired at the start: the address is its client's, and never
        // probed for it.
        let mut server = holding(CARD, address);
        let out = told(&mut server, BEGIN, asked(Kind::Discover, CARD, &[]));
        assert_eq!(reply(&out).message.your_address, address);
        // Expired at the start -- the wall clock may have stepped while the
        // server was away: offered to its own client at once, to another
        // after a probe.
        let records = vec![lease(CARD, address, BEGIN.wall.as_secs() - 1)];
        let mut server = kept(records.clone());
        let out = told(&mut server, BEGIN, asked(Kind::Discover, CARD, &[]));
        assert_eq!(reply(&out).message.your_address, address);
        let mut server = kept(records);
        let out = told(
            &mut server,
            BEGIN,
            asked(
                Kind::Discover,
                OTHER,
                &[(option::REQUESTED_ADDRESS, &address.octets())],
            ),
        );
        // Probed first.
        nothing(&replies(&out));
        let (out, _) =
            served_after_probes(&mut server, BEGIN, out, &BTreeMap::from([(address, CARD)]));
        assert_ne!(reply(&out).message.your_address, address, "still held");
    }

    #[test]
    fn a_probe_under_way_answers_its_client_s_newest_message_and_probes_are_bounded() {
        let mut server = kept(Vec::new());
        let mut first = asked(Kind::Discover, CARD, &[]);
        first.transaction = 1;
        let out = told(&mut server, BEGIN, first);
        let mut again = asked(Kind::Discover, CARD, &[]);
        again.transaction = 2;
        nothing(&told(&mut server, BEGIN, again));
        let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        assert_eq!(reply(&out).message.transaction, 2);
        // Past the most at once, a client is answered only when it asks again.
        let mut server = kept(Vec::new());
        let most = atomos_dhcp::server::MOST_PROBES;
        let cards: Vec<HardwareAddress> = (0..=u8::try_from(most).expect("small"))
            .map(|card| HardwareAddress([2, 0, 0, 0, 1, card]))
            .collect();
        let mut out = Vec::new();
        for card in &cards {
            out.extend(told(&mut server, BEGIN, asked(Kind::Discover, *card, &[])));
        }
        let (out, now) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        assert_eq!(replies(&out).len(), most);
        let last = cards[most];
        assert!(
            !replies(&out)
                .iter()
                .any(|offer| offer.message.hardware == last)
        );
        let out = told(&mut server, now, asked(Kind::Discover, last, &[]));
        let (out, _) = served_after_probes(&mut server, now, out, &BTreeMap::new());
        assert_eq!(reply(&out).message.hardware, last);
    }
}

#[test]
fn a_card_a_probe_found_holding_an_address_is_acknowledged_for_it() {
    let address = offered_to(&mut kept(Vec::new()), BEGIN, CARD);
    let mut server = kept(Vec::new());
    let out = told(&mut server, BEGIN, asked(Kind::Discover, CARD, &[]));
    let (out, now) = served_after_probes(
        &mut server,
        BEGIN,
        out,
        &BTreeMap::from([(address, HOLDER)]),
    );
    assert!(out.contains(&Output::Keep {
        record: Record::Held {
            address,
            by: HOLDER,
            expires: BEGIN.wall.as_secs() + LEASE.as_secs()
        },
        then: None
    }));
    assert_ne!(reply(&out).message.your_address, address);
    // The card holding it renews: its own once it answers for it, kept and
    // acknowledged.
    let out = told(&mut server, now, renewing(HOLDER, address));
    nothing(&replies(&out));
    let (out, now) =
        served_after_probes(&mut server, now, out, &BTreeMap::from([(address, HOLDER)]));
    let ack = reply(&out);
    assert_eq!(ack.message.kind, Kind::Ack);
    assert!(out.contains(&Output::Keep {
        record: lease(HOLDER, address, now.wall.as_secs() + LEASE.as_secs()),
        then: Some(ack.clone())
    }));
}

#[test]
fn a_request_while_its_client_s_probe_is_under_way_is_answered_once_it_ends() {
    let address = Ipv4Addr::new(192, 0, 2, 120);
    let reboot = |card| renewing(card, address);
    let mut server = kept(Vec::new());
    let first = told(&mut server, BEGIN, reboot(CARD));
    // Asked again meanwhile: nothing yet; another client asking for the
    // address under probe is refused.
    nothing(&told(&mut server, BEGIN, reboot(CARD)));
    assert_eq!(
        reply(&told(&mut server, BEGIN, reboot(OTHER))).message.kind,
        Kind::Nak
    );
    let (out, _) = served_after_probes(&mut server, BEGIN, first, &BTreeMap::new());
    assert_eq!(replies(&out).len(), 1);
    assert_eq!(reply(&out).message.kind, Kind::Ack);
}

#[test]
fn a_probe_begun_a_moment_after_another_waits_its_own_time() {
    let mut server = kept(Vec::new());
    let mut out = told(&mut server, BEGIN, asked(Kind::Discover, CARD, &[]));
    let moment = later(BEGIN, PROBING / 40);
    out.extend(told(&mut server, moment, asked(Kind::Discover, OTHER, &[])));
    let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
    let offered: Vec<HardwareAddress> = replies(&out)
        .iter()
        .map(|offer| offer.message.hardware)
        .collect();
    assert_eq!(offered, [CARD, OTHER]);
}

#[test]
fn a_hold_ended_is_probed_again_and_its_holder_found_again_is_not_said_again() {
    let address = offered_to(&mut kept(Vec::new()), BEGIN, CARD);
    let holder = BTreeMap::from([(address, HOLDER)]);
    let mut server = kept(Vec::new());
    let out = told(&mut server, BEGIN, asked(Kind::Discover, CARD, &[]));
    let (out, _) = served_after_probes(&mut server, BEGIN, out, &holder);
    assert!(out.contains(&Output::Said(Event::Answered {
        address,
        by: HOLDER
    })));
    let after = later(BEGIN, LEASE);
    let out = told(&mut server, after, asked(Kind::Discover, CARD, &[]));
    let (out, _) = served_after_probes(&mut server, after, out, &holder);
    assert!(out.iter().any(|output| matches!(
        output,
        Output::Arp(probe) if probe.target_address == address
    )));
    assert!(!out.iter().any(|output| matches!(output, Output::Said(_))));
    assert_ne!(reply(&out).message.your_address, address);
}

mod memory {
    use super::*;

    /// A server serving from memory, started at [`BEGIN`].
    fn from_memory() -> Server {
        let (server, out) = Server::start(network(), Keeping::Memory, BEGIN);
        assert_eq!(out, [Output::Said(Event::FromMemory)]);
        assert!(server.serves_from_memory());
        server
    }

    #[test]
    fn a_new_client_is_given_a_reserve_address_for_ten_minutes_unkept() {
        let mut server = from_memory();
        let out = told(&mut server, BEGIN, asked(Kind::Discover, CARD, &[]));
        // Probed first.
        nothing(&replies(&out));
        let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        let address = reply(&out).message.your_address;
        assert!(network().reserve().holds(address), "{address}");
        let out = told(&mut server, BEGIN, selecting(CARD, address));
        let [Output::Send(ack), Output::Leased(_), ..] = out.as_slice() else {
            panic!("acknowledged unkept: {out:?}");
        };
        assert_eq!(
            ack.message.options.get(option::LEASE_TIME),
            Some(&600u32.to_be_bytes()[..])
        );
        assert_eq!(MEMORY_LEASE, Duration::from_mins(10));
    }

    /// Verifies: REQ-DHCP-6. Technique: partition. Oracle: decision 0292,
    /// point 6, and RFC 2131, Table 3.
    #[test]
    fn a_client_asking_for_its_own_address_again_is_answered_after_a_probe() {
        let address = Ipv4Addr::new(192, 0, 2, 120);
        // It answers for the address itself, as a client renewing does:
        // acknowledged, and renewed later without a probe.
        let mut server = from_memory();
        let out = told(&mut server, BEGIN, renewing(CARD, address));
        nothing(&replies(&out));
        let (out, now) =
            served_after_probes(&mut server, BEGIN, out, &BTreeMap::from([(address, CARD)]));
        assert_eq!(reply(&out).message.kind, Kind::Ack);
        let later = later(now, MEMORY_LEASE / 2);
        assert_eq!(
            reply(&told(&mut server, later, renewing(CARD, address)))
                .message
                .kind,
            Kind::Ack
        );
        // Nobody answers: the address may be a kept lease's whose client is
        // away -- refused. Another card answers: refused, and held.
        for (answering, held, said) in [
            (
                BTreeMap::new(),
                false,
                "lease records unavailable; discover again",
            ),
            (
                BTreeMap::from([(address, HOLDER)]),
                true,
                "requested address is in use",
            ),
        ] {
            let mut server = from_memory();
            let out = told(&mut server, BEGIN, renewing(CARD, address));
            let (out, _) = served_after_probes(&mut server, BEGIN, out, &answering);
            assert_eq!(refusal(&out), said);
            assert_eq!(
                out.contains(&Output::Said(Event::Answered {
                    address,
                    by: HOLDER
                })),
                held
            );
        }
        // A discovery asking for an address of the normal part is offered
        // one of the reserve.
        let mut server = from_memory();
        let out = told(
            &mut server,
            BEGIN,
            asked(
                Kind::Discover,
                CARD,
                &[(option::REQUESTED_ADDRESS, &address.octets())],
            ),
        );
        let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        assert!(network().reserve().holds(reply(&out).message.your_address));
    }

    /// Verifies: REQ-DHCP-10. Technique: partition. Oracle: specification
    /// (decision 0292, point 2, as amended: FNV-1a of 64 bits, its offset
    /// basis and prime draft-eastlake-fnv's), the places worked out from
    /// the definition outside the code.
    #[test]
    fn a_new_client_from_memory_is_first_offered_the_reserve_address_its_key_places_it_at() {
        // 192.0.2.100 to .140: 41 addresses, the normal part .100 to .135,
        // the reserve .136 to .140 -- five, which do not divide the normal
        // part's 36, so a place reduced by the normal part's size lands
        // elsewhere than one reduced by the reserve's.
        let mut wider = declared();
        wider.last = Ipv4Addr::new(192, 0, 2, 140);
        let network = Network::new(wider).expect("41 addresses");
        assert_eq!((network.normal().size(), network.reserve().size()), (36, 5));
        // FNV-1a of 64 bits of each key -- 1 and the card's six bytes --
        // modulo the reserve's 5, from 192.0.2.136.
        for (card, first) in [
            (CARD, Ipv4Addr::new(192, 0, 2, 140)),
            (OTHER, Ipv4Addr::new(192, 0, 2, 137)),
            (HOLDER, Ipv4Addr::new(192, 0, 2, 136)),
        ] {
            let (mut server, _) = Server::start(network.clone(), Keeping::Memory, BEGIN);
            assert_eq!(offered_to(&mut server, BEGIN, card), first, "{card}");
        }
    }

    #[test]
    fn a_short_range_has_no_reserve_and_a_new_client_none_from_memory() {
        let mut short = declared();
        short.last = Ipv4Addr::new(192, 0, 2, 106);
        let network = Network::new(short).expect("seven addresses");
        assert_eq!(network.reserve().size(), 0);
        let (mut server, _) = Server::start(network, Keeping::Memory, BEGIN);
        let out = told(&mut server, BEGIN, asked(Kind::Discover, CARD, &[]));
        assert_eq!(out, [Output::Said(Event::Exhausted)]);
    }

    #[test]
    fn the_kept_place_back_wins_where_its_lease_lasts_and_the_rest_is_kept() {
        let contested = Ipv4Addr::new(192, 0, 2, 120);
        let mut server = from_memory();
        // A client taken in from memory at an address the kept leases give
        // another, and one at an address they do not.
        let out = told(&mut server, BEGIN, renewing(CARD, contested));
        served_after_probes(
            &mut server,
            BEGIN,
            out,
            &BTreeMap::from([(contested, CARD)]),
        );
        let out = told(&mut server, BEGIN, asked(Kind::Discover, OTHER, &[]));
        let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        let reserve = reply(&out).message.your_address;
        told(&mut server, BEGIN, selecting(OTHER, reserve));
        let elsewhere = Ipv4Addr::new(192, 0, 2, 121);
        let records = vec![
            lease(HOLDER, contested, BEGIN.wall.as_secs() + KEPT_SECONDS),
            lease(HOLDER, elsewhere, BEGIN.wall.as_secs() - 3600),
        ];
        let out = server.step(BEGIN, Input::Kept(records.clone()), &mut Constant(0));
        assert!(!server.serves_from_memory());
        assert!(out.contains(&Output::Ended(contested)));
        assert!(out.contains(&Output::Said(Event::Merged { taken_back: 1 })));
        assert!(out.contains(&Output::Keep {
            record: lease(OTHER, reserve, BEGIN.wall.as_secs() + 600),
            then: None
        }));
        assert!(out.contains(&Output::Keep {
            record: Record::Held {
                address: contested,
                by: CARD,
                expires: BEGIN.wall.as_secs() + 600
            },
            then: None
        }));
        let reboot = asked(
            Kind::Request,
            HOLDER,
            &[(option::REQUESTED_ADDRESS, &contested.octets())],
        );
        // A server started again from the kept place meanwhile tells the
        // kept lease, and gives the address to neither client while the
        // lease from memory lasts.
        let mut place = records;
        place.extend(out.iter().filter_map(|output| match output {
            Output::Keep { record, .. } => Some(record.clone()),
            _ => None,
        }));
        let (mut again, at_start) = Server::start(network(), Keeping::Kept(place), BEGIN);
        assert!(at_start.iter().any(|output| matches!(
            output,
            Output::Leased(fact) if fact.address == contested && fact.hardware == HOLDER
        )));
        for asking in [reboot.clone(), renewing(CARD, contested)] {
            assert_eq!(
                reply(&told(&mut again, BEGIN, asking)).message.kind,
                Kind::Nak
            );
        }
        let ended = later(BEGIN, MEMORY_LEASE);
        assert_eq!(
            reply(&told(&mut again, ended, reboot.clone())).message.kind,
            Kind::Ack
        );
        // The kept lease's client is not answered while the client taken
        // back still answers for the address; it is once it no longer does.
        let out = told(&mut server, BEGIN, reboot.clone());
        let (out, now) = served_after_probes(
            &mut server,
            BEGIN,
            out,
            &BTreeMap::from([(contested, CARD)]),
        );
        nothing(&replies(&out));
        let out = told(&mut server, now, reboot);
        let (out, _) = served_after_probes(&mut server, now, out, &BTreeMap::new());
        assert_eq!(reply(&out).message.kind, Kind::Ack);
        // A kept lease of an address memory did not serve is the kept
        // client's again.
        let out = told(&mut server, BEGIN, asked(Kind::Discover, HOLDER, &[]));
        assert_eq!(reply(&out).message.your_address, contested);
        // The client taken back is refused at its renewal, and the other
        // renewed for twelve hours, kept.
        let now = later(BEGIN, MEMORY_LEASE / 2);
        assert_eq!(
            reply(&told(&mut server, now, renewing(CARD, contested)))
                .message
                .kind,
            Kind::Nak
        );
        let out = told(&mut server, now, renewing(OTHER, reserve));
        assert!(out.contains(&Output::Keep {
            record: lease(OTHER, reserve, now.wall.as_secs() + LEASE.as_secs()),
            then: Some(reply(&out).clone())
        }));
        // Told the kept place again, a server keeping changes nothing.
        nothing(&server.step(now, Input::Kept(Vec::new()), &mut Constant(0)));
    }

    #[test]
    fn a_kept_lease_that_lasts_wins_over_a_lease_from_memory_that_ended() {
        let address = Ipv4Addr::new(192, 0, 2, 120);
        let mut server = from_memory();
        let out = told(&mut server, BEGIN, renewing(CARD, address));
        served_after_probes(&mut server, BEGIN, out, &BTreeMap::from([(address, CARD)]));
        // Back once the lease from memory ended, before it was woken for --
        // and, on a second server, after.
        let back = later(BEGIN, MEMORY_LEASE);
        let records = vec![lease(HOLDER, address, back.wall.as_secs() + KEPT_SECONDS)];
        let mut woken = server.clone();
        assert!(
            woken
                .step(back, Input::Woken, &mut Constant(0))
                .contains(&Output::Ended(address))
        );
        let out = woken.step(back, Input::Kept(records.clone()), &mut Constant(0));
        assert!(!out.contains(&Output::Ended(address)));
        assert!(out.contains(&Output::Said(Event::Merged { taken_back: 0 })));
        let out = server.step(back, Input::Kept(records), &mut Constant(0));
        assert!(out.contains(&Output::Ended(address)));
        assert!(out.iter().any(|output| matches!(
            output,
            Output::Leased(fact) if fact.address == address && fact.hardware == HOLDER
        )));
        assert!(out.contains(&Output::Said(Event::Merged { taken_back: 0 })));
        assert_eq!(
            reply(&told(&mut server, back, renewing(HOLDER, address)))
                .message
                .kind,
            Kind::Ack
        );
    }

    #[test]
    fn a_release_whose_lease_the_kept_place_took_back_meanwhile_ends_nothing_more() {
        let address = Ipv4Addr::new(192, 0, 2, 120);
        let mut server = from_memory();
        let out = told(&mut server, BEGIN, renewing(CARD, address));
        served_after_probes(&mut server, BEGIN, out, &BTreeMap::from([(address, CARD)]));
        let mut release = asked(
            Kind::Release,
            CARD,
            &[(option::SERVER_IDENTIFIER, &SERVER.octets())],
        );
        release.client_address = address;
        let probing = told(&mut server, BEGIN, release);
        // The place back while the release's probe is under way: the kept
        // lease takes the address, and the probe's end changes nothing.
        let records = vec![lease(HOLDER, address, BEGIN.wall.as_secs() + KEPT_SECONDS)];
        let merged = server.step(BEGIN, Input::Kept(records), &mut Constant(0));
        assert!(merged.contains(&Output::Ended(address)));
        let (out, now) = served_after_probes(&mut server, BEGIN, probing, &BTreeMap::new());
        assert!(!out.contains(&Output::Ended(address)));
        assert!(
            !out.iter()
                .any(|output| matches!(output, Output::Keep { .. }))
        );
        let reboot = asked(
            Kind::Request,
            HOLDER,
            &[(option::REQUESTED_ADDRESS, &address.octets())],
        );
        let after = later(now, MEMORY_LEASE);
        assert_eq!(
            reply(&told(&mut server, after, reboot)).message.kind,
            Kind::Ack
        );
    }

    #[test]
    fn an_expired_kept_lease_yields_to_the_client_holding_the_address_from_memory() {
        let address = Ipv4Addr::new(192, 0, 2, 120);
        let mut server = from_memory();
        let out = told(&mut server, BEGIN, renewing(CARD, address));
        served_after_probes(&mut server, BEGIN, out, &BTreeMap::from([(address, CARD)]));
        let records = vec![lease(HOLDER, address, BEGIN.wall.as_secs() - 60)];
        let out = server.step(BEGIN, Input::Kept(records), &mut Constant(0));
        assert!(out.contains(&Output::Said(Event::Merged { taken_back: 0 })));
        assert_eq!(
            reply(&told(&mut server, BEGIN, renewing(CARD, address)))
                .message
                .kind,
            Kind::Ack
        );
    }
}

mod records_at_a_start {
    use super::*;

    #[test]
    fn after_a_lost_lease_store_every_client_keeps_its_address() {
        let mut server = kept(Vec::new());
        let cards = [CARD, OTHER, HOLDER];
        let held: Vec<Ipv4Addr> = cards
            .iter()
            .map(|card| {
                let address = offered_to(&mut server, BEGIN, *card);
                let out = told(&mut server, BEGIN, selecting(*card, address));
                assert_eq!(reply(&out).message.kind, Kind::Ack);
                address
            })
            .collect();
        // Started again, its store lost.
        let mut server = kept(Vec::new());
        let holding: BTreeMap<Ipv4Addr, HardwareAddress> =
            held.iter().copied().zip(cards).collect();
        for (card, address) in cards.into_iter().zip(held) {
            let asking = [(option::REQUESTED_ADDRESS, &address.octets()[..])];
            // INIT-REBOOT from a client it has no record of: silent (RFC
            // 2131, section 4.3.2).
            nothing(&told(
                &mut server,
                BEGIN,
                asked(Kind::Request, card, &asking),
            ));
            // The client discovers, asking for its address: offered it once
            // it answers for it itself, and acknowledged.
            let out = told(&mut server, BEGIN, asked(Kind::Discover, card, &asking));
            let (out, now) = served_after_probes(&mut server, BEGIN, out, &holding);
            assert_eq!(reply(&out).message.your_address, address);
            let out = told(&mut server, now, selecting(card, address));
            assert_eq!(reply(&out).message.kind, Kind::Ack);
            assert_eq!(reply(&out).message.your_address, address);
        }
    }

    #[test]
    fn a_kept_end_past_the_boot_clock_s_end_is_its_end() {
        let address = Ipv4Addr::new(192, 0, 2, 120);
        let now = Now {
            boot: LEASE,
            wall: Duration::ZERO,
        };
        let (server, out) = Server::start(
            network(),
            Keeping::Kept(vec![lease(CARD, address, u64::MAX)]),
            now,
        );
        assert!(out.iter().any(|output| matches!(
            output,
            Output::Leased(fact) if fact.address == address && fact.expires == u64::MAX
        )));
        assert_eq!(server.wake(), Some(Duration::MAX));
    }

    #[test]
    fn a_kept_hold_that_lasts_holds_one_that_ended_or_off_the_range_nothing() {
        let held = Ipv4Addr::new(192, 0, 2, 120);
        let lapsed = Ipv4Addr::new(192, 0, 2, 121);
        let declined = Ipv4Addr::new(192, 0, 2, 122);
        let off = Ipv4Addr::new(192, 0, 2, 7);
        let mut server = kept(vec![
            Record::Held {
                address: held,
                by: HOLDER,
                expires: BEGIN.wall.as_secs() + 60,
            },
            Record::Held {
                address: lapsed,
                by: HOLDER,
                expires: BEGIN.wall.as_secs() - 60,
            },
            Record::Declined {
                address: declined,
                by: CARD,
                expires: BEGIN.wall.as_secs() + 60,
            },
            lease(OTHER, off, BEGIN.wall.as_secs() + KEPT_SECONDS),
        ]);
        let request = renewing;
        // Held by another card, and declined by the asking one: refused.
        for address in [held, declined] {
            assert_eq!(
                reply(&told(&mut server, BEGIN, request(CARD, address)))
                    .message
                    .kind,
                Kind::Nak
            );
        }
        let out = told(&mut server, BEGIN, request(CARD, lapsed));
        let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        assert_eq!(reply(&out).message.kind, Kind::Ack);
        // The lease off the range is of a network no longer declared so:
        // neither told nor kept to.
        assert_eq!(
            reply(&told(&mut server, BEGIN, renewing(OTHER, off)))
                .message
                .kind,
            Kind::Nak
        );
    }

    /// A network of some eight thousand addresses, and its clients' cards
    /// and normal addresses by number.
    fn wide() -> (
        Network,
        impl Fn(usize) -> HardwareAddress,
        impl Fn(usize) -> Ipv4Addr,
    ) {
        let mut wide = declared();
        wide.prefix = 19;
        wide.own = Ipv4Addr::new(192, 0, 0, 1);
        wide.first = Ipv4Addr::new(192, 0, 0, 10);
        wide.last = Ipv4Addr::new(192, 0, 31, 200);
        let network = Network::new(wide).expect("a wide network");
        let normal = network.normal();
        let card = |index: usize| {
            let [.., high, low] = u32::try_from(index).expect("small").to_be_bytes();
            HardwareAddress([0x02, 0, 0, 0x20, high, low])
        };
        let address = move |index: usize| normal.at(u32::try_from(index).expect("small"));
        (network, card, address)
    }

    /// Verifies: REQ-DHCP-6. Technique: boundary. Oracle: decision 0292,
    /// point 1 (4,096 leases at most), and RFC 2131, Table 3.
    #[test]
    fn with_as_many_leases_lasting_as_a_network_holds_a_new_client_is_refused() {
        let (network, card, address) = wide();
        let most = atomos_dhcp::server::network::MOST_LEASES;
        let lasting = BEGIN.wall.as_secs() + KEPT_SECONDS;
        let records = (0..most)
            .map(|index| lease(card(index), address(index), lasting))
            .collect();
        let (mut server, out) = Server::start(network, Keeping::Kept(records), BEGIN);
        assert_eq!(
            out.iter()
                .filter(|output| matches!(output, Output::Leased(_)))
                .count(),
            most
        );
        assert_eq!(
            told(&mut server, BEGIN, asked(Kind::Discover, CARD, &[])),
            [Output::Said(Event::Exhausted)]
        );
        assert_eq!(
            refusal(&told(
                &mut server,
                BEGIN,
                renewing(CARD, address(most + 200))
            )),
            "no address is left to lease"
        );
        // A client of the network renews still.
        let out = told(&mut server, BEGIN, renewing(card(7), address(7)));
        assert_eq!(reply(&out).message.kind, Kind::Ack);
    }

    #[test]
    fn past_as_many_leases_as_a_network_holds_the_ended_are_forgotten_lowest_first_at_one_end() {
        let (network, card, address) = wide();
        let most = atomos_dhcp::server::network::MOST_LEASES;
        // Fifty ended leases above as many lasting as leave room for forty:
        // ten past the most.
        let records = (0..most + 10)
            .map(|index| {
                let expires = if index < most - 40 {
                    BEGIN.wall.as_secs() + KEPT_SECONDS
                } else {
                    BEGIN.wall.as_secs() - 60
                };
                lease(card(index), address(index), expires)
            })
            .collect();
        let (mut server, _) = Server::start(network, Keeping::Kept(records), BEGIN);
        // The client of an ended lease remembered is offered its address
        // again at once; one of an ended lease forgotten is probed for a
        // place of its own.
        let kept = most - 30;
        let out = told(&mut server, BEGIN, asked(Kind::Discover, card(kept), &[]));
        assert_eq!(reply(&out).message.your_address, address(kept));
        let forgotten = most - 31;
        let out = told(
            &mut server,
            BEGIN,
            asked(Kind::Discover, card(forgotten), &[]),
        );
        nothing(&replies(&out));
        let (out, _) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        assert_ne!(reply(&out).message.your_address, address(forgotten));
    }
}

mod time {
    use super::*;

    #[test]
    fn a_lease_s_end_is_told_when_the_boot_clock_reaches_it_whatever_the_wall_clock_does() {
        let address = Ipv4Addr::new(192, 0, 2, 120);
        let (mut server, _) = Server::start(
            network(),
            Keeping::Kept(vec![lease(
                CARD,
                address,
                BEGIN.wall.as_secs() + KEPT_SECONDS,
            )]),
            BEGIN,
        );
        assert_eq!(server.wake(), Some(BEGIN.boot + KEPT));
        // The wall clock a day ahead: nothing ends.
        let stepped = Now {
            boot: BEGIN.boot + OFFER_HOLD,
            wall: BEGIN.wall + Duration::from_hours(24),
        };
        assert!(
            !server
                .step(stepped, Input::Woken, &mut Constant(0))
                .contains(&Output::Ended(address))
        );
        assert_eq!(
            reply(&told(&mut server, stepped, renewing(OTHER, address)))
                .message
                .kind,
            Kind::Nak
        );
        let ended = later(BEGIN, KEPT);
        assert!(
            server
                .step(ended, Input::Woken, &mut Constant(0))
                .contains(&Output::Ended(address))
        );
    }

    #[test]
    fn a_lease_ended_but_not_yet_woken_for_is_told_ended_before_another_takes_it() {
        let address = Ipv4Addr::new(192, 0, 2, 120);
        let mut server = kept(Vec::new());
        let out = told(&mut server, BEGIN, renewing(CARD, address));
        let (_, now) = served_after_probes(&mut server, BEGIN, out, &BTreeMap::new());
        let after = later(now, LEASE);
        let out = told(&mut server, after, renewing(OTHER, address));
        let ended = out
            .iter()
            .position(|output| *output == Output::Ended(address))
            .expect("the first lease told ended");
        let leased = out
            .iter()
            .position(|output| matches!(output, Output::Leased(fact) if fact.hardware == OTHER))
            .expect("the second told");
        assert!(ended < leased);
    }

    #[test]
    fn exhaustion_is_said_once_until_an_address_is_offered_again() {
        let mut short = declared();
        short.last = Ipv4Addr::new(192, 0, 2, 100);
        let (mut server, _) = Server::start(
            Network::new(short).expect("one address"),
            Keeping::Kept(Vec::new()),
            BEGIN,
        );
        let address = offered_to(&mut server, BEGIN, CARD);
        told(&mut server, BEGIN, selecting(CARD, address));
        assert_eq!(
            told(&mut server, BEGIN, asked(Kind::Discover, OTHER, &[])),
            [Output::Said(Event::Exhausted)]
        );
        nothing(&told(&mut server, BEGIN, asked(Kind::Discover, OTHER, &[])));
        let after = later(BEGIN, LEASE);
        let out = told(&mut server, after, asked(Kind::Discover, OTHER, &[]));
        let (out, _) = served_after_probes(&mut server, after, out, &BTreeMap::new());
        assert_eq!(reply(&out).message.your_address, address);
    }
}

mod network_and_records {
    use atomos_dhcp::server::kept::{self, Error, HOST_NAME};

    use super::*;

    #[test]
    fn a_network_is_refused_where_its_range_or_its_own_address_is_no_host_s() {
        let refused = |change: fn(&mut Declared)| {
            let mut declared = declared();
            change(&mut declared);
            Network::new(declared).expect_err("refused")
        };
        assert_eq!(refused(|d| d.prefix = 15), Refusal::Prefix(15));
        assert_eq!(refused(|d| d.prefix = 31), Refusal::Prefix(31));
        assert_eq!(
            refused(|d| d.own = Ipv4Addr::new(192, 0, 2, 0)),
            Refusal::Own(Ipv4Addr::new(192, 0, 2, 0))
        );
        assert_eq!(
            refused(|d| d.last = Ipv4Addr::new(192, 0, 2, 255)),
            Refusal::Outside(Ipv4Addr::new(192, 0, 2, 255))
        );
        assert_eq!(
            refused(|d| d.first = Ipv4Addr::new(198, 51, 100, 1)),
            Refusal::Outside(Ipv4Addr::new(198, 51, 100, 1))
        );
        assert_eq!(
            refused(|d| d.first = Ipv4Addr::new(192, 0, 2, 140)),
            Refusal::Backwards {
                first: Ipv4Addr::new(192, 0, 2, 140),
                last: Ipv4Addr::new(192, 0, 2, 139)
            }
        );
        assert_eq!(
            refused(|d| d.own = Ipv4Addr::new(192, 0, 2, 110)),
            Refusal::HoldsOwn(Ipv4Addr::new(192, 0, 2, 110))
        );
        assert_eq!(
            refused(|d| d.told.name_servers = vec![Ipv4Addr::new(224, 0, 0, 1)]),
            Refusal::NameServer(Ipv4Addr::new(224, 0, 0, 1))
        );
        assert_eq!(
            refused(|d| d.told.name_servers = vec![Ipv4Addr::new(192, 0, 2, 53); 17]),
            Refusal::NameServers(17)
        );
        assert_eq!(
            refused(|d| d.lease = SHORTEST / 2),
            Refusal::Lease(SHORTEST / 2)
        );
        assert_eq!(
            refused(|d| d.lease = Duration::from_secs(1 << 32)),
            Refusal::Lease(Duration::from_secs(1 << 32))
        );
    }

    #[test]
    fn a_range_s_last_eighth_is_its_reserve() {
        let network = network();
        let (normal, reserve): (Range, Range) = (network.normal(), network.reserve());
        assert_eq!((normal.size(), reserve.size()), (35, 5));
        assert_eq!(normal.at(0), Ipv4Addr::new(192, 0, 2, 100));
        assert_eq!(reserve.at(0), Ipv4Addr::new(192, 0, 2, 135));
        assert!(network.in_range(Ipv4Addr::new(192, 0, 2, 139)));
        assert!(!network.in_range(Ipv4Addr::new(192, 0, 2, 140)));
    }

    #[test]
    fn a_record_reads_back_as_itself_and_the_last_of_an_address_is_what_is_known() {
        let leased = Record::Lease {
            address: Ipv4Addr::new(192, 0, 2, 120),
            client: ClientKey::of(&[255, 0, 1]).expect("a key"),
            hardware: CARD,
            host_name: HostName::of(b"laptop"),
            expires: 1_798_632_000,
        };
        let held = Record::Held {
            address: Ipv4Addr::new(192, 0, 2, 120),
            by: HOLDER,
            expires: 1_798_632_001,
        };
        let declined = Record::Declined {
            address: Ipv4Addr::new(192, 0, 2, 120),
            by: CARD,
            expires: 1_798_632_002,
        };
        let unnamed = lease(CARD, Ipv4Addr::new(192, 0, 2, 122), 1_798_632_000);
        for record in [&leased, &held, &declined, &unnamed] {
            assert_eq!(kept::read(&record.bytes()).as_ref(), Ok(record));
        }
        // An address's last lease, and its last hold made after it.
        assert_eq!(
            kept::fold([leased.clone(), held.clone(), declined.clone()]),
            [leased.clone(), declined.clone()]
        );
        // A lease made after a hold ends it.
        assert_eq!(
            kept::fold([held, unnamed.clone(), leased.clone()]),
            [leased, unnamed]
        );
    }

    #[test]
    fn a_record_is_refused_where_it_breaks_its_form() {
        let leased = Record::Lease {
            address: Ipv4Addr::new(192, 0, 2, 120),
            client: ClientKey::of(&[1]).expect("a key"),
            hardware: CARD,
            host_name: HostName::of(b"a"),
            expires: 1,
        }
        .bytes();
        let changed = |at: usize, byte: u8| {
            let mut bytes = leased.clone();
            bytes[at] = byte;
            kept::read(&bytes)
        };
        assert_eq!(changed(0, 4), Err(Error::Kind(4)));
        assert_eq!(kept::read(&leased[..10]), Err(Error::Short));
        assert_eq!(kept::read(&leased[..leased.len() - 1]), Err(Error::Short));
        assert_eq!(changed(19, 0), Err(Error::Key));
        assert_eq!(changed(22, b'_'), Err(Error::HostName));
        let mut trailing = leased.clone();
        trailing.push(0);
        assert_eq!(kept::read(&trailing), Err(Error::Trailing(1)));
    }

    #[test]
    fn the_fuzzer_s_seeds_are_a_lease_and_a_hold_as_the_server_keeps_them() {
        let seeds = [
            (
                "lease",
                Record::Lease {
                    address: Ipv4Addr::new(192, 0, 2, 120),
                    client: key(CARD),
                    hardware: CARD,
                    host_name: HostName::of(b"laptop"),
                    expires: 1_798_632_000,
                },
            ),
            (
                "held",
                Record::Held {
                    address: Ipv4Addr::new(192, 0, 2, 121),
                    by: HOLDER,
                    expires: 1_798_632_001,
                },
            ),
            (
                "declined",
                Record::Declined {
                    address: Ipv4Addr::new(192, 0, 2, 122),
                    by: CARD,
                    expires: 1_798_632_002,
                },
            ),
        ];
        for (file, record) in seeds {
            let bytes = record.bytes();
            atomos_testkit::golden::held(
                format!(
                    "{}/../../fuzz/corpus/read_dhcp4_kept_lease/{file}",
                    env!("CARGO_MANIFEST_DIR")
                ),
                &bytes,
            );
            assert_eq!(kept::read(&bytes), Ok(record));
        }
    }

    #[test]
    fn a_host_name_keeps_letters_digits_dots_and_hyphens_alone() {
        let name = |asked: &[u8]| HostName::of(asked).map(|name| name.as_str().to_owned());
        assert_eq!(
            name(b"Lap top_1.home-net"),
            Some("Laptop1.home-net".to_owned())
        );
        assert_eq!(name(b"$(reboot)"), Some("reboot".to_owned()));
        assert_eq!(name(b"__"), None);
        assert_eq!(
            name(&[b'a'; HOST_NAME]).map(|name| name.len()),
            Some(HOST_NAME)
        );
        assert_eq!(name(&[b'a'; HOST_NAME + 1]), None);
        assert_eq!(ClientKey::of(&[]), None);
        assert_eq!(ClientKey::of(&[0; 256]), None);
    }
}

/// One client of the simulated link: its card, the address it holds and
/// until when on the true clock, and the last offer it heard.
#[derive(Debug, Clone, Default)]
struct Machine {
    holds: Option<(Ipv4Addr, Duration)>,
    offered: Option<Ipv4Addr>,
    /// Whether the server restarted since it was acknowledged.
    restarted: bool,
    /// Whether the kept place back took its address from it.
    taken_back: bool,
}

impl Machine {
    /// Whether the server may refuse it the address it holds: one the kept
    /// place back gave another, or one of the reserve -- what a server
    /// serving from memory hands out without a record -- asked for of a
    /// server started since.
    fn may_be_refused(&self) -> bool {
        self.taken_back
            || (self.restarted
                && self
                    .holds
                    .is_some_and(|(address, _)| small().reserve().holds(address)))
    }
}

/// The cards of the simulated link's clients.
fn card(index: usize) -> HardwareAddress {
    HardwareAddress([
        0x02,
        0x00,
        0x00,
        0x00,
        0x10,
        u8::try_from(index).unwrap_or(0),
    ])
}

/// The simulated link: a server, its clients, its kept place, the true
/// clock -- which neither of the server's clocks need agree with past a
/// restart or a step.
struct Link {
    server: Server,
    machines: Vec<Machine>,
    disk: Vec<Record>,
    /// Whether the disk is away: the server serves from memory.
    away: bool,
    truth: Duration,
    now: Now,
    /// Whether probes reach the wire: the breaker takes them off.
    probes_sent: bool,
    /// The machine asking for the address it holds, which is to be
    /// acknowledged.
    asking_own: Option<usize>,
    /// What the model was told: each address leased, to which card, until
    /// when on the wall clock.
    told: BTreeMap<Ipv4Addr, (HardwareAddress, u64)>,
    /// The addresses told ended since the step began.
    ended: Vec<Ipv4Addr>,
    /// Whether the forger is asking: what it is answered changes no
    /// machine.
    forging: bool,
}

/// A small network, so that clients meet: 192.0.2.100 to .109, of which
/// .109 is the reserve.
fn small() -> Network {
    let mut declared = declared();
    declared.last = Ipv4Addr::new(192, 0, 2, 109);
    Network::new(declared).expect("ten addresses")
}

impl Link {
    fn new(machines: usize, probes_sent: bool) -> Self {
        let (server, _) = Server::start(small(), Keeping::Kept(Vec::new()), BEGIN);
        Self {
            server,
            machines: vec![Machine::default(); machines],
            disk: Vec::new(),
            away: false,
            truth: BEGIN.boot,
            now: BEGIN,
            probes_sent,
            asking_own: None,
            told: BTreeMap::new(),
            ended: Vec::new(),
            forging: false,
        }
    }

    /// Time passing, on every clock.
    fn pass(&mut self, after: Duration) {
        self.truth += after;
        self.now = later(self.now, after);
        for machine in &mut self.machines {
            if machine.holds.is_some_and(|(_, until)| until <= self.truth) {
                machine.holds = None;
            }
        }
    }

    /// The server restarted: after a reboot its boot clock begins again;
    /// the wall clock stepped by `step` seconds, forward or back; its kept
    /// place there, lost, or away.
    fn restart(&mut self, reboot: bool, step: i64, place: u8) -> Result<(), String> {
        if reboot {
            self.now.boot = Duration::ZERO;
        }
        self.now.wall = if step >= 0 {
            self.now.wall + Duration::from_secs(step.unsigned_abs())
        } else {
            self.now
                .wall
                .saturating_sub(Duration::from_secs(step.unsigned_abs()))
        };
        let keeping = match place % 3 {
            0 => Keeping::Kept(self.disk.clone()),
            1 => {
                self.disk.clear();
                Keeping::Kept(Vec::new())
            }
            _ => Keeping::Memory,
        };
        self.away = matches!(keeping, Keeping::Memory);
        for machine in &mut self.machines {
            machine.restarted = true;
        }
        self.told.clear();
        let (server, out) = Server::start(small(), keeping, self.now);
        self.server = server;
        self.deliver(out)
    }

    /// The kept place back.
    fn back(&mut self) -> Result<(), String> {
        if !self.away {
            return Ok(());
        }
        self.away = false;
        let out = self
            .server
            .step(self.now, Input::Kept(self.disk.clone()), &mut Counting(3));
        for output in &out {
            if let Output::Ended(address) = output {
                for machine in &mut self.machines {
                    if machine.holds.is_some_and(|(held, _)| held == *address) {
                        machine.taken_back = true;
                    }
                }
            }
        }
        self.deliver(out)
    }

    /// Machine `index`'s message of the action `action`.
    fn act(&mut self, index: usize, action: u8) -> Result<(), String> {
        let machine = self.machines[index].clone();
        let card = card(index);
        // Any address of the range, or just past it: what a client asks
        // for that it may not have.
        let any = Ipv4Addr::new(192, 0, 2, 100 + (action / 7) % 11);
        let message = match (action % 7, machine.holds, machine.offered) {
            (5, _, _) => asked(
                Kind::Discover,
                card,
                &[(option::REQUESTED_ADDRESS, &any.octets())],
            ),
            (6, _, _) => asked(
                Kind::Request,
                card,
                &[(option::REQUESTED_ADDRESS, &any.octets())],
            ),
            (1, _, Some(offered)) => selecting(card, offered),
            (2, Some((address, _)), _) => renewing(card, address),
            (3, Some((address, _)), _) => asked(
                Kind::Request,
                card,
                &[(option::REQUESTED_ADDRESS, &address.octets())],
            ),
            (4, Some((address, _)), _) => {
                self.machines[index].holds = None;
                let mut release = asked(
                    Kind::Release,
                    card,
                    &[(option::SERVER_IDENTIFIER, &SERVER.octets())],
                );
                release.client_address = address;
                release
            }
            _ => asked(Kind::Discover, card, &[]),
        };
        // A renewal: an INIT-REBOOT of a client the server has no record of
        // is answered by nothing (RFC 2131, section 4.3.2).
        let own = action % 7 == 2 && machine.holds.is_some();
        self.asking_own = (own && !machine.may_be_refused()).then_some(index);
        let out = self
            .server
            .step(self.now, Input::Received(message), &mut Counting(7));
        self.deliver(out)?;
        match (self.asking_own.take(), machine.holds) {
            (Some(_), Some((address, _))) => Err(format!(
                "{address} asked for by the client holding it and not acknowledged"
            )),
            _ => Ok(()),
        }
    }

    /// A forger's message, knowing machine `index`'s card, its identifier
    /// and the address it holds: a release or a decline of its lease
    /// (`varied` even or odd), or a discovery from its card under an
    /// identifier of the forger's -- none of which ends a lease whose
    /// address its card answers for.
    fn forge(&mut self, index: usize, varied: u8) -> Result<(), String> {
        let machine = self.machines[index].clone();
        let card = card(index);
        let held = machine.holds.map(|(address, _)| address);
        let message = match (varied % 3, held) {
            (0, Some(address)) => {
                let mut release = asked(
                    Kind::Release,
                    card,
                    &[(option::SERVER_IDENTIFIER, &SERVER.octets())],
                );
                release.client_address = address;
                release
            }
            (1, Some(address)) => asked(
                Kind::Decline,
                card,
                &[(option::REQUESTED_ADDRESS, &address.octets())],
            ),
            _ => asked(
                Kind::Discover,
                card,
                &[
                    (option::CLIENT_IDENTIFIER, &[255, varied][..]),
                    (option::RAPID_COMMIT, &[]),
                ],
            ),
        };
        self.ended.clear();
        self.forging = true;
        let out = self
            .server
            .step(self.now, Input::Received(message), &mut Counting(17));
        let delivered = self.deliver(out);
        self.forging = false;
        delivered?;
        let still = self.machines[index].holds.map(|(address, _)| address);
        match (held, still) {
            (Some(address), Some(now))
                if address == now && !machine.restarted && self.ended.contains(&address) =>
            {
                Err(format!("{address} ended by a forged message while held"))
            }
            _ => Ok(()),
        }
    }

    /// How many leases each card was told it holds that last: by the wall
    /// clock's seconds, which never count one the server holds ended.
    fn lasting(&self) -> BTreeMap<HardwareAddress, usize> {
        let wall = self.now.wall.as_secs();
        let mut lasting = BTreeMap::new();
        for (card, expires) in self.told.values() {
            if *expires > wall {
                *lasting.entry(*card).or_insert(0) += 1;
            }
        }
        lasting
    }

    /// What the server asks, done as an engine does it -- and its probes
    /// carried through on the link, each holder answering -- checking the
    /// properties at each reply.
    fn deliver(&mut self, mut out: Vec<Output>) -> Result<(), String> {
        loop {
            let mut heard = Vec::new();
            for output in out {
                match output {
                    Output::Keep { record, then } => {
                        if self.away {
                            return Err("kept while the place is away".to_owned());
                        }
                        self.disk.push(record.clone());
                        if let Some(reply) = then {
                            self.reply(&reply, Some(&record))?;
                        }
                    }
                    Output::Send(reply) => self.reply(&reply, None)?,
                    Output::Leased(fact) => {
                        self.told
                            .insert(fact.address, (fact.hardware, fact.expires));
                    }
                    Output::Ended(address) => {
                        self.told.remove(&address);
                        self.ended.push(address);
                    }
                    Output::Arp(packet) if self.probes_sent => {
                        for (index, machine) in self.machines.iter().enumerate() {
                            if machine
                                .holds
                                .is_some_and(|(address, _)| address == packet.target_address)
                            {
                                heard.push(answer(card(index), &packet));
                            }
                        }
                    }
                    _ => {}
                }
            }
            out = Vec::new();
            for packet in heard {
                out.extend(
                    self.server
                        .step(self.now, Input::Heard(packet), &mut Counting(11)),
                );
            }
            if out.is_empty() {
                let Some(at) = self
                    .server
                    .wake()
                    .filter(|at| *at >= self.now.boot && *at < self.now.boot + PROBING)
                else {
                    return Ok(());
                };
                self.pass(at.saturating_sub(self.now.boot));
                out = self.server.step(self.now, Input::Woken, &mut Counting(13));
            }
        }
    }

    /// A reply carried to its client, `kept` the record kept before it.
    fn reply(&mut self, reply: &Reply, kept: Option<&Record>) -> Result<(), String> {
        let message = &reply.message;
        let Some(index) = self
            .machines
            .iter()
            .enumerate()
            .position(|(index, _)| card(index) == message.hardware)
        else {
            return Err(format!("a reply to no client: {message:?}"));
        };
        let address = message.your_address;
        let others = |machines: &[Machine]| {
            machines.iter().enumerate().any(|(other, machine)| {
                other != index && machine.holds.is_some_and(|(held, _)| held == address)
            })
        };
        if self.forging {
            // Held to the same: nobody else's address, nothing unkept.
            let kept_first = kept.is_some() || self.server.serves_from_memory();
            return match message.kind {
                Kind::Offer | Kind::Ack if others(&self.machines) => {
                    Err(format!("{address} given the forger while another holds it"))
                }
                Kind::Ack if !kept_first => Err(format!("{address} acknowledged unkept")),
                _ => Ok(()),
            };
        }
        match message.kind {
            Kind::Offer => {
                if others(&self.machines) {
                    return Err(format!("{address} offered while another holds it"));
                }
                self.machines[index].offered = Some(address);
            }
            Kind::Ack if !address.is_unspecified() => {
                if others(&self.machines) {
                    return Err(format!("{address} leased while another holds it"));
                }
                let from_memory = self.server.serves_from_memory();
                let kept_first = kept.is_some_and(|record| {
                    matches!(record, Record::Lease { address: kept, hardware, .. }
                        if *kept == address && *hardware == message.hardware)
                });
                if !from_memory && !kept_first {
                    return Err(format!("{address} acknowledged before it was kept"));
                }
                let seconds = message
                    .options
                    .get(option::LEASE_TIME)
                    .and_then(|value| option::seconds(value).ok())
                    .unwrap_or(0);
                self.machines[index].holds = Some((
                    address,
                    self.truth + Duration::from_secs(u64::from(seconds)),
                ));
                self.machines[index].offered = None;
                self.machines[index].restarted = false;
                self.machines[index].taken_back = false;
                if self.asking_own == Some(index) {
                    self.asking_own = None;
                }
            }
            Kind::Nak => {
                self.machines[index].holds = None;
                self.machines[index].offered = None;
            }
            _ => {}
        }
        Ok(())
    }
}

/// One step of the simulation, drawn: what happens, to which machine, how,
/// and a number of seconds.
type Step = (u8, u8, u8, u16);

/// One step of the simulation: an action of a machine, time passing, a
/// restart, the kept place back, a forger's message.
fn simulated(link: &mut Link, (what, index, varied, seconds): Step) -> Result<(), String> {
    let index = usize::from(index) % link.machines.len();
    // What the forger did grants no card more leases that last than it may
    // hold -- past those the card held before: kept leases brought back,
    // which the server grants none of, and the address a card renews after
    // answering for it itself, which it holds whatever the forger took in
    // its name.
    let granting = |link: &mut Link, act: fn(&mut Link, usize, u8) -> Result<(), String>| {
        let before = link.lasting();
        act(link, index, varied)?;
        for (card, count) in link.lasting() {
            if count > MOST_PER_CARD && count > before.get(&card).copied().unwrap_or(0) {
                return Err(format!("{count} leases of one card"));
            }
        }
        Ok(())
    };
    match what % 9 {
        0..=4 => link.act(index, varied),
        8 => granting(link, Link::forge),
        5 => {
            link.pass(Duration::from_secs(u64::from(seconds) * 4));
            let out = link.server.step(link.now, Input::Woken, &mut Counting(5));
            link.deliver(out)
        }
        6 => {
            let step = i64::from(seconds) * 8 - 262_144;
            link.restart(varied % 2 == 0, step, varied / 2)
        }
        _ => link.back(),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Whatever the clients send, in whatever order, whatever time passes
    /// and however often the server restarts -- with its kept place, without
    /// it, from memory and its place back, its wall clock stepped by up to
    /// three days either way: no address is offered or leased to a client
    /// while another holds it on the link, and no acknowledgement leaves
    /// before its lease is kept, but from memory; and a client asking for
    /// the address it holds is acknowledged, but where the kept place back
    /// gave it another, or it is of the reserve and the server started
    /// since; a forger who knows every card, identifier and address ends no
    /// lease whose card answers for it, and gets no card more than two
    /// leases that last.
    #[test]
    fn no_address_is_held_by_two_clients_and_none_acknowledged_unkept(
        machines in 2usize..6,
        steps in proptest::collection::vec(
            (any::<u8>(), any::<u8>(), any::<u8>(), any::<u16>()),
            1..80,
        ),
    ) {
        let mut link = Link::new(machines, true);
        for step in steps {
            prop_assert_eq!(simulated(&mut link, step), Ok(()));
        }
    }
}

#[test]
fn without_its_probes_on_the_wire_a_server_that_lost_its_leases_hands_out_a_held_address() {
    // The breaker of the property above: the same link, the probes kept
    // off the wire -- as a server without them would be. A client holds its
    // address, the server restarts with its place lost, and another client
    // asks for that address.
    for probes_sent in [true, false] {
        let mut link = Link::new(2, probes_sent);
        assert_eq!(simulated(&mut link, (0, 0, 0, 0)), Ok(()), "discovered");
        assert_eq!(simulated(&mut link, (0, 0, 1, 0)), Ok(()), "selected");
        let Some((held, _)) = link.machines[0].holds else {
            panic!("the first client holds an address");
        };
        assert_eq!(link.restart(false, 0, 1), Ok(()), "its place lost");
        let out = link.server.step(
            link.now,
            Input::Received(asked(
                Kind::Discover,
                card(1),
                &[(option::REQUESTED_ADDRESS, &held.octets())],
            )),
            &mut Counting(1),
        );
        let verdict = link.deliver(out);
        if probes_sent {
            assert_eq!(verdict, Ok(()));
            assert_ne!(link.machines[1].offered, Some(held));
        } else {
            assert_eq!(
                verdict,
                Err(format!("{held} offered while another holds it"))
            );
        }
    }
}

#[test]
fn without_its_probes_on_the_wire_the_property_fails_over_the_same_runs() {
    // The property's own runs, drawn from one seeded stream rather than by
    // proptest: none fails with the probes on the wire, and some do with
    // them off -- what holds the property to the probe.
    let mut stream = Seeded::new(0x0dd5_eed5);
    let mut next = move || stream.draw() >> 33;
    let runs: Vec<(usize, Vec<Step>)> = (0..200)
        .map(|_| {
            let machines = 2 + usize::try_from(next() % 4).unwrap_or(0);
            let steps = (0..=next() % 80)
                .map(|_| {
                    let bits = next();
                    (
                        u8::try_from(bits & 0xff).unwrap_or(0),
                        u8::try_from((bits >> 8) & 0xff).unwrap_or(0),
                        u8::try_from((bits >> 16) & 0xff).unwrap_or(0),
                        u16::try_from(next() & 0xffff).unwrap_or(0),
                    )
                })
                .collect();
            (machines, steps)
        })
        .collect();
    let failing = |probes_sent: bool| {
        runs.iter()
            .filter(|(machines, steps)| {
                let mut link = Link::new(*machines, probes_sent);
                steps
                    .iter()
                    .any(|step| simulated(&mut link, *step).is_err())
            })
            .count()
    };
    assert_eq!(failing(true), 0);
    assert!(failing(false) > 0, "no run noticed the probes gone");
}
