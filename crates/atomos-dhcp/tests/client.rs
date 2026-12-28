// SPDX-License-Identifier: Apache-2.0

//! The client of one link, driven as its engine drives it: what it is told,
//! and what it asks -- the four messages and Rapid Commit's two, INIT-REBOOT,
//! the times of renewing, rebinding and retransmitting, refusals, conflicts,
//! the carrier, and what a message says on a foreign network and on the
//! project's own (RFC 2131, RFC 4039, RFC 6842, RFC 7844).

mod common;

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use atomos_dhcp::Randomness;
use atomos_dhcp::acd::Authority;
use atomos_dhcp::client::{Client, Configuration, Destination, Input, Loss, Output, Probe};
use atomos_dhcp::lease::{Lifetime, Link};
use atomos_dhcp::message::{self, Kind, Message, Op};
use atomos_dhcp::option;
use atomos_dhcp::privacy::{Identity, Proof, Standing};
use atomos_hardware_address::HardwareAddress;
use atomos_publicsuffix::SuffixList;
use proptest::prelude::*;

use common::{CARD, Constant, Counting, OFFERED, SERVER, milliseconds, reply, seconds};

/// What the client asks when it asks nothing.
const NOTHING: [Output; 0] = [];

/// Another server on the link.
const OTHER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

/// Another card.
const NEIGHBOUR: HardwareAddress = HardwareAddress([0x52, 0x54, 0x00, 0x65, 0x43, 0x21]);

/// The client of a foreign network.
fn foreign() -> Configuration {
    Configuration {
        hardware: CARD,
        standing: Standing::Foreign,
        link: Link {
            most_mtu: 1500,
            ipv6: true,
            way_out: true,
        },
        suffixes: Arc::new(SuffixList::default()),
        remembered: None,
    }
}

/// The client of the project's own network, proved by its server's
/// certificate.
fn own() -> Configuration {
    Configuration {
        standing: Standing::Own {
            proof: Proof::ServerCertificate([7; 32]),
            identity: Identity {
                association: 0x0102_0304,
                duid: vec![0, 4, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
                host_name: "gw01".to_owned(),
            },
        },
        ..foreign()
    }
}

/// The messages `out` sends, and where to.
fn sent(out: &[Output]) -> Vec<(&Message, Destination)> {
    out.iter()
        .filter_map(|output| match output {
            Output::Send { message, to } => Some((message, *to)),
            _ => None,
        })
        .collect()
}

/// The one message `out` sends.
fn only(out: &[Output]) -> &Message {
    let sent = sent(out);
    let [(message, _)] = sent.as_slice() else {
        panic!("one message is sent: {out:?}")
    };
    message
}

/// The time `out` asks to be woken at.
fn wake(out: &[Output]) -> Duration {
    out.iter()
        .find_map(|output| match output {
            Output::Wake(at) => Some(*at),
            _ => None,
        })
        .unwrap_or_else(|| panic!("a wake is asked: {out:?}"))
}

/// A client of `configuration` that discovered at nought, was offered
/// `OFFERED`, asked for it and was acknowledged at nought: probing it. Its
/// transaction.
fn probing(client: &mut Client, random: &mut dyn Randomness) -> u32 {
    let out = client.step(Duration::ZERO, Input::Started, random);
    let out = client.step(wake(&out), Input::Woken, random);
    let transaction = only(&out).transaction;
    let out = client.step(
        Duration::ZERO,
        Input::Received(reply(Kind::Offer, transaction, &[])),
        random,
    );
    assert_eq!(only(&out).kind, Kind::Request);
    let out = client.step(
        Duration::ZERO,
        Input::Received(reply(Kind::Ack, transaction, &[])),
        random,
    );
    assert_eq!(
        out,
        [Output::Probe {
            address: OFFERED,
            authority: Authority::Learnt
        }]
    );
    transaction
}

/// A client of `configuration` bound at nought to `OFFERED` for an hour:
/// with no randomness, renewing at 1,800 s, rebinding at 3,150 s.
fn bound(configuration: Configuration) -> Client {
    let mut client = Client::new(configuration);
    let mut random = Constant(0);
    probing(&mut client, &mut random);
    let out = client.step(Duration::ZERO, Input::Probed(Probe::Clear), &mut random);
    assert!(
        matches!(out.as_slice(), [Output::Bound(lease), Output::Wake(at)]
            if lease.address == OFFERED && *at == seconds(1_800)),
        "{out:?}"
    );
    client
}

#[test]
fn a_client_discovers_requests_probes_and_binds() {
    let mut random = Constant(0);
    let mut client = Client::new(foreign());
    assert!(client.lease().is_none());
    let out = client.step(seconds(1), Input::Started, &mut random);
    // The first discovery after a moment of up to 50 ms: none, here.
    assert_eq!(out, [Output::Wake(seconds(1))]);
    let out = client.step(seconds(1), Input::Woken, &mut random);
    let discovery = only(&out);
    assert_eq!(discovery.kind, Kind::Discover);
    assert_eq!(discovery.op, Op::Request);
    assert_eq!(discovery.hardware, CARD);
    assert!(!discovery.broadcast);
    assert_eq!(sent(&out)[0].1, Destination::Broadcast);
    assert_eq!(wake(&out), seconds(3));
    let transaction = discovery.transaction;
    let out = client.step(
        seconds(2),
        Input::Received(reply(Kind::Offer, transaction, &[])),
        &mut random,
    );
    let request = only(&out);
    assert_eq!(request.kind, Kind::Request);
    assert_eq!(request.transaction, transaction);
    assert_eq!(request.options.requested_address(), Some(Ok(OFFERED)));
    assert_eq!(request.options.server_identifier(), Some(Ok(SERVER)));
    assert_eq!(request.client_address, Ipv4Addr::UNSPECIFIED);
    assert_eq!(sent(&out)[0].1, Destination::Broadcast);
    let out = client.step(
        seconds(3),
        Input::Received(reply(Kind::Ack, transaction, &[])),
        &mut random,
    );
    assert_eq!(
        out,
        [Output::Probe {
            address: OFFERED,
            authority: Authority::Learnt
        }]
    );
    // The request's retransmission falls due while the probe runs, and
    // does nothing: the probe decides.
    assert_eq!(client.step(seconds(4), Input::Woken, &mut random), NOTHING);
    let out = client.step(seconds(4), Input::Probed(Probe::Clear), &mut random);
    let [Output::Bound(lease), Output::Wake(at)] = out.as_slice() else {
        panic!("{out:?}")
    };
    assert_eq!(lease.address, OFFERED);
    assert_eq!(lease.prefix_length, 24);
    assert_eq!(lease.router, Some(SERVER));
    assert_eq!(
        lease.lifetime,
        Lifetime::Finite {
            renew: seconds(1_803),
            rebind: seconds(3_153),
            expire: seconds(3_603),
        }
    );
    assert_eq!(*at, seconds(1_803));
    assert_eq!(client.lease(), Some(lease));
}

#[test]
fn a_foreign_network_hears_the_anonymity_profile() {
    let mut random = Counting(1);
    let mut client = Client::new(foreign());
    let out = client.step(Duration::ZERO, Input::Started, &mut random);
    let out = client.step(wake(&out), Input::Woken, &mut random);
    let discovery = only(&out);
    // The card's address as the identifier, no host name, no largest
    // message, no Rapid Commit (RFC 7844, sections 3.3 to 3.7).
    assert_eq!(
        discovery.options.client_identifier(),
        Some([1, 0x52, 0x54, 0x00, 0x12, 0x34, 0x56].as_slice())
    );
    for absent in [
        option::HOST_NAME,
        option::MAXIMUM_MESSAGE_SIZE,
        option::RAPID_COMMIT,
        option::REQUESTED_ADDRESS,
    ] {
        assert!(!discovery.options.contains(absent), "{absent}");
    }
    let mut asked = discovery
        .options
        .get(option::PARAMETER_REQUEST_LIST)
        .expect("the options asked for")
        .to_vec();
    asked.sort_unstable();
    assert_eq!(
        asked,
        [
            option::SUBNET_MASK,
            option::ROUTER,
            option::DOMAIN_NAME_SERVER,
            option::DOMAIN_NAME,
            option::INTERFACE_MTU,
            option::CAPTIVE_PORTAL,
            option::DOMAIN_SEARCH,
            option::CLASSLESS_STATIC_ROUTE,
        ]
    );
    // The bytes read back as they were written.
    assert_eq!(message::read(&discovery.bytes()).as_ref(), Ok(discovery));
}

#[test]
fn a_foreign_network_hears_options_in_an_order_drawn_each_time() {
    let orders = |start: u8| {
        let mut random = Counting(start);
        let mut client = Client::new(foreign());
        let out = client.step(Duration::ZERO, Input::Started, &mut random);
        let out = client.step(wake(&out), Input::Woken, &mut random);
        let discovery = only(&out).clone();
        (
            discovery.options.codes().collect::<Vec<_>>(),
            discovery
                .options
                .get(option::PARAMETER_REQUEST_LIST)
                .map(<[u8]>::to_vec),
        )
    };
    let drawn: Vec<_> = (0..8).map(|start| orders(start * 31)).collect();
    assert!(drawn.iter().any(|order| order.0 != drawn[0].0));
    assert!(drawn.iter().any(|order| order.1 != drawn[0].1));
}

#[test]
fn the_project_s_own_network_hears_who_the_machine_is() {
    let mut random = Counting(9);
    let mut client = Client::new(own());
    let out = client.step(Duration::ZERO, Input::Started, &mut random);
    let out = client.step(wake(&out), Input::Woken, &mut random);
    let discovery = only(&out);
    let mut identifier = vec![255, 1, 2, 3, 4];
    identifier.extend_from_slice(&[0, 4, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    assert_eq!(
        discovery.options.client_identifier(),
        Some(identifier.as_slice())
    );
    assert_eq!(
        discovery.options.get(option::HOST_NAME),
        Some(b"gw01".as_slice())
    );
    // A 1,500-byte link carries a message of 1,472 bytes in its IPv4 and
    // UDP headers.
    assert_eq!(
        discovery.options.get(option::MAXIMUM_MESSAGE_SIZE),
        Some(1_472u16.to_be_bytes().as_slice())
    );
    assert!(discovery.options.rapid_commit());
    assert_eq!(
        discovery.options.get(option::PARAMETER_REQUEST_LIST),
        Some(
            [
                option::SUBNET_MASK,
                option::ROUTER,
                option::DOMAIN_NAME_SERVER,
                option::DOMAIN_NAME,
                option::INTERFACE_MTU,
                option::NTP_SERVERS,
                option::DOMAIN_SEARCH,
                option::CLASSLESS_STATIC_ROUTE,
            ]
            .as_slice()
        )
    );
    // The options in the order of their codes, every time.
    let codes: Vec<u8> = discovery.options.codes().collect();
    let mut sorted = codes.clone();
    sorted.sort_unstable();
    assert_eq!(codes, sorted);
}

#[test]
fn a_link_of_a_small_mtu_still_takes_the_messages_every_client_takes() {
    let mut configuration = own();
    configuration.link.most_mtu = 296;
    let mut random = Constant(0);
    let mut client = Client::new(configuration);
    let out = client.step(Duration::ZERO, Input::Started, &mut random);
    let out = client.step(wake(&out), Input::Woken, &mut random);
    assert_eq!(
        only(&out).options.get(option::MAXIMUM_MESSAGE_SIZE),
        Some(576u16.to_be_bytes().as_slice())
    );
}

#[test]
fn rapid_commit_binds_in_two_messages_on_the_project_s_own_network() {
    let mut random = Constant(0);
    let mut client = Client::new(own());
    let out = client.step(Duration::ZERO, Input::Started, &mut random);
    let out = client.step(wake(&out), Input::Woken, &mut random);
    let transaction = only(&out).transaction;
    let committed = reply(Kind::Ack, transaction, &[(option::RAPID_COMMIT, &[])]);
    // An acknowledgement without the option is no answer to a discovery.
    let out = client.step(
        Duration::ZERO,
        Input::Received(reply(Kind::Ack, transaction, &[])),
        &mut random,
    );
    assert!(matches!(out.as_slice(), [Output::Ignored(_)]), "{out:?}");
    let out = client.step(Duration::ZERO, Input::Received(committed), &mut random);
    assert_eq!(
        out,
        [Output::Probe {
            address: OFFERED,
            authority: Authority::Learnt
        }]
    );
}

#[test]
fn rapid_commit_is_never_taken_on_a_foreign_network() {
    let mut random = Constant(0);
    let mut client = Client::new(foreign());
    let out = client.step(Duration::ZERO, Input::Started, &mut random);
    let out = client.step(wake(&out), Input::Woken, &mut random);
    let transaction = only(&out).transaction;
    let out = client.step(
        Duration::ZERO,
        Input::Received(reply(
            Kind::Ack,
            transaction,
            &[(option::RAPID_COMMIT, &[])],
        )),
        &mut random,
    );
    assert_eq!(
        out,
        [Output::Ignored(
            "a DHCPACK where none is awaited".to_owned()
        )]
    );
}

#[test]
fn discoveries_are_sent_again_doubling_to_a_minute_and_never_given_up() {
    let mut random = Constant(0);
    let mut client = Client::new(foreign());
    let out = client.step(Duration::ZERO, Input::Started, &mut random);
    let mut now = wake(&out);
    let mut transaction = None;
    let mut waits = Vec::new();
    let mut flags = Vec::new();
    let mut unanswered = 0;
    for _ in 0..10 {
        let out = client.step(now, Input::Woken, &mut random);
        let discovery = only(&out);
        assert_eq!(discovery.kind, Kind::Discover);
        // One transaction for all of them, its seconds counting.
        assert_eq!(
            *transaction.get_or_insert(discovery.transaction),
            discovery.transaction
        );
        assert_eq!(u64::from(discovery.seconds), now.as_secs());
        flags.push(discovery.broadcast);
        unanswered += out
            .iter()
            .filter(|output| **output == Output::Unanswered)
            .count();
        let next = wake(&out);
        waits.push(next.saturating_sub(now).as_secs());
        now = next;
    }
    assert_eq!(waits, [2, 4, 8, 16, 32, 64, 64, 64, 64, 64]);
    // The broadcast flag from the third on: two went unanswered.
    assert_eq!(
        flags,
        [false, false, true, true, true, true, true, true, true, true]
    );
    // That the link has no server, once, as the fourth goes out.
    assert_eq!(unanswered, 1);
}

#[test]
fn a_retransmission_waits_up_to_a_second_more_at_random() {
    let mut random = Constant(0xff);
    let mut client = Client::new(foreign());
    let out = client.step(Duration::ZERO, Input::Started, &mut random);
    assert_eq!(wake(&out), milliseconds(50));
    let out = client.step(milliseconds(50), Input::Woken, &mut random);
    assert_eq!(wake(&out), milliseconds(3_050));
}

#[test]
fn an_early_or_unasked_wake_does_nothing() {
    let mut random = Constant(0);
    let mut client = Client::new(foreign());
    assert_eq!(client.step(seconds(5), Input::Woken, &mut random), NOTHING);
    let out = client.step(Duration::ZERO, Input::Started, &mut random);
    let out = client.step(wake(&out), Input::Woken, &mut random);
    assert_eq!(client.step(seconds(1), Input::Woken, &mut random), NOTHING);
    // Started again while discovering: nothing new.
    assert_eq!(
        client.step(seconds(1), Input::Started, &mut random),
        NOTHING
    );
    assert_eq!(wake(&out), seconds(2));
}

#[test]
fn requests_are_sent_four_times_and_then_the_client_discovers_anew() {
    let mut random = Counting(3);
    let mut client = Client::new(foreign());
    let out = client.step(Duration::ZERO, Input::Started, &mut random);
    let out = client.step(wake(&out), Input::Woken, &mut random);
    let transaction = only(&out).transaction;
    let mut out = client.step(
        seconds(1),
        Input::Received(reply(Kind::Offer, transaction, &[])),
        &mut random,
    );
    for _ in 0..3 {
        assert_eq!(only(&out).kind, Kind::Request);
        out = client.step(wake(&out), Input::Woken, &mut random);
    }
    assert_eq!(only(&out).kind, Kind::Request);
    let out = client.step(wake(&out), Input::Woken, &mut random);
    let discovery = only(&out);
    assert_eq!(discovery.kind, Kind::Discover);
    assert_ne!(discovery.transaction, transaction);
}

#[test]
fn an_offer_the_policy_refuses_is_passed_over() {
    let mut random = Constant(0);
    let mut client = Client::new(foreign());
    let out = client.step(Duration::ZERO, Input::Started, &mut random);
    let out = client.step(wake(&out), Input::Woken, &mut random);
    let transaction = only(&out).transaction;
    let mut offer = reply(Kind::Offer, transaction, &[]);
    offer.your_address = Ipv4Addr::BROADCAST;
    let out = client.step(Duration::ZERO, Input::Received(offer), &mut random);
    assert_eq!(
        out,
        [Output::Ignored(
            "an offer: 255.255.255.255 is no unicast address a host may hold".to_owned()
        )]
    );
    // Still discovering: a good offer after it is taken.
    let out = client.step(
        Duration::ZERO,
        Input::Received(reply(Kind::Offer, transaction, &[])),
        &mut random,
    );
    assert_eq!(only(&out).kind, Kind::Request);
}

#[test]
fn an_acknowledgement_the_policy_refuses_binds_nothing() {
    let mut random = Constant(0);
    let mut client = Client::new(foreign());
    let out = client.step(Duration::ZERO, Input::Started, &mut random);
    let out = client.step(wake(&out), Input::Woken, &mut random);
    let transaction = only(&out).transaction;
    client.step(
        Duration::ZERO,
        Input::Received(reply(Kind::Offer, transaction, &[])),
        &mut random,
    );
    let mut acknowledgement = reply(Kind::Ack, transaction, &[]);
    acknowledgement.options.remove(option::LEASE_TIME);
    let out = client.step(
        Duration::ZERO,
        Input::Received(acknowledgement),
        &mut random,
    );
    assert_eq!(
        out,
        [Output::Ignored(
            "an acknowledgement: the lease's time (option 51) is missing or malformed".to_owned()
        )]
    );
}

#[test]
fn an_answer_of_another_server_or_address_is_not_the_offer_s() {
    let mut random = Constant(0);
    let mut client = Client::new(foreign());
    let out = client.step(Duration::ZERO, Input::Started, &mut random);
    let out = client.step(wake(&out), Input::Woken, &mut random);
    let transaction = only(&out).transaction;
    client.step(
        Duration::ZERO,
        Input::Received(reply(Kind::Offer, transaction, &[])),
        &mut random,
    );
    let mut other = reply(Kind::Ack, transaction, &[]);
    other
        .options
        .insert(option::SERVER_IDENTIFIER, OTHER.octets().to_vec());
    let mut malformed = reply(Kind::Ack, transaction, &[]);
    malformed
        .options
        .insert(option::SERVER_IDENTIFIER, vec![192, 0, 2]);
    let mut elsewhere = reply(Kind::Ack, transaction, &[]);
    elsewhere.your_address = Ipv4Addr::new(192, 0, 2, 101);
    let mut refusal = reply(Kind::Nak, transaction, &[]);
    refusal
        .options
        .insert(option::SERVER_IDENTIFIER, OTHER.octets().to_vec());
    for answer in [other, malformed, elsewhere, refusal] {
        let out = client.step(Duration::ZERO, Input::Received(answer), &mut random);
        assert!(matches!(out.as_slice(), [Output::Ignored(_)]), "{out:?}");
    }
    // The offer's own answer is still taken.
    let out = client.step(
        Duration::ZERO,
        Input::Received(reply(Kind::Ack, transaction, &[])),
        &mut random,
    );
    assert!(matches!(out.as_slice(), [Output::Probe { .. }]), "{out:?}");
}

#[test]
fn a_reply_to_another_client_is_discarded() {
    let mut random = Constant(0);
    let mut client = Client::new(foreign());
    let out = client.step(Duration::ZERO, Input::Started, &mut random);
    let out = client.step(wake(&out), Input::Woken, &mut random);
    let transaction = only(&out).transaction;
    let mut request = reply(Kind::Offer, transaction, &[]);
    request.op = Op::Request;
    let mut card = reply(Kind::Offer, transaction, &[]);
    card.hardware = NEIGHBOUR;
    let identifier = [1, 0x52, 0x54, 0x00, 0x65, 0x43, 0x21];
    for (message, why) in [
        (request, "a client's message"),
        (
            reply(Kind::Offer, transaction ^ 1, &[]),
            "a reply to another transaction or card",
        ),
        (card, "a reply to another transaction or card"),
        (
            reply(
                Kind::Offer,
                transaction,
                &[(option::CLIENT_IDENTIFIER, &identifier)],
            ),
            "a reply to another client's identifier (RFC 6842)",
        ),
    ] {
        let out = client.step(Duration::ZERO, Input::Received(message), &mut random);
        assert_eq!(out, [Output::Ignored(why.to_owned())]);
    }
    // One that echoes the client's own identifier is the client's.
    let out = client.step(
        Duration::ZERO,
        Input::Received(reply(
            Kind::Offer,
            transaction,
            &[(
                option::CLIENT_IDENTIFIER,
                &[1, 0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            )],
        )),
        &mut random,
    );
    assert_eq!(only(&out).kind, Kind::Request);
}

#[test]
fn a_refusal_while_requesting_starts_anew_then_waits_doubling_to_a_minute() {
    let mut random = Constant(0);
    let mut client = Client::new(foreign());
    let mut now = Duration::ZERO;
    let mut waits = Vec::new();
    let out = client.step(now, Input::Started, &mut random);
    let mut at = wake(&out);
    for _ in 0..8 {
        now = at;
        let out = client.step(now, Input::Woken, &mut random);
        let transaction = only(&out).transaction;
        client.step(
            now,
            Input::Received(reply(Kind::Offer, transaction, &[])),
            &mut random,
        );
        // A refusal without the server's identifier is the server's too.
        let mut refusal = reply(Kind::Nak, transaction, &[]);
        refusal.options.remove(option::SERVER_IDENTIFIER);
        let out = client.step(now, Input::Received(refusal), &mut random);
        assert_eq!(sent(&out), []);
        at = wake(&out);
        waits.push(at.saturating_sub(now).as_secs());
    }
    assert_eq!(waits, [0, 2, 4, 8, 16, 32, 64, 64]);
}

#[test]
fn a_forcerenew_is_never_taken() {
    let mut random = Constant(0);
    let mut client = bound(foreign());
    let out = client.step(
        seconds(10),
        Input::Received(reply(Kind::ForceRenew, 0, &[])),
        &mut random,
    );
    assert!(
        matches!(out.as_slice(), [Output::Ignored(why)] if why.contains("RFC 3203")),
        "{out:?}"
    );
    // Not even as the reply it would claim to be.
    let out = client.step(
        seconds(10),
        Input::Received(reply(Kind::Ack, 0, &[])),
        &mut random,
    );
    assert!(matches!(out.as_slice(), [Output::Ignored(_)]), "{out:?}");
}

#[test]
fn a_lease_is_renewed_from_its_server_at_half_the_time_left() {
    let mut random = Counting(1);
    let mut client = bound(foreign());
    let mut now = seconds(1_800);
    let mut transaction = None;
    let mut times = Vec::new();
    loop {
        let out = client.step(now, Input::Woken, &mut random);
        let (request, to) = sent(&out)[0];
        if to == Destination::Broadcast {
            break;
        }
        assert_eq!(to, Destination::Server(SERVER));
        assert_eq!(request.kind, Kind::Request);
        assert_eq!(request.client_address, OFFERED);
        assert!(!request.options.contains(option::REQUESTED_ADDRESS));
        assert!(!request.options.contains(option::SERVER_IDENTIFIER));
        assert_eq!(
            *transaction.get_or_insert(request.transaction),
            request.transaction
        );
        now = wake(&out);
        times.push(now.as_secs());
    }
    // Half of what is left until rebinding, a minute at least, never past
    // rebinding.
    assert_eq!(times, [2_475, 2_812, 2_981, 3_065, 3_125, 3_150]);
}

#[test]
fn a_renewed_lease_is_confirmed_and_its_times_begin_anew() {
    let mut random = Constant(0);
    let mut client = bound(foreign());
    let out = client.step(seconds(1_800), Input::Woken, &mut random);
    let transaction = only(&out).transaction;
    let out = client.step(
        seconds(1_801),
        Input::Received(reply(Kind::Ack, transaction, &[])),
        &mut random,
    );
    assert_eq!(
        out,
        [Output::Probe {
            address: OFFERED,
            authority: Authority::Confirmed
        }]
    );
    let out = client.step(seconds(1_801), Input::Probed(Probe::Clear), &mut random);
    assert!(
        matches!(out.as_slice(), [Output::Renewed(lease), Output::Wake(at)]
            if lease.address == OFFERED && *at == seconds(3_601)),
        "{out:?}"
    );
}

#[test]
fn a_lease_is_rebound_from_any_server_and_lost_at_its_end() {
    let mut random = Counting(1);
    let mut client = bound(foreign());
    let out = client.step(seconds(1_800), Input::Woken, &mut random);
    let renewal = only(&out).transaction;
    let mut now = seconds(3_150);
    let mut times = Vec::new();
    let mut transaction = None;
    loop {
        let out = client.step(now, Input::Woken, &mut random);
        if let [Output::Lost { address, loss }, ..] = out.as_slice() {
            assert_eq!((*address, *loss), (OFFERED, Loss::Expired));
            assert!(client.lease().is_none());
            // A discovery after the lease's end, not its address asked for
            // again.
            assert!(
                matches!(out[1..], [Output::Wake(at)] if at >= now && at <= now + milliseconds(50)),
                "{out:?}"
            );
            let out = client.step(wake(&out), Input::Woken, &mut random);
            let discovery = only(&out);
            assert_eq!(discovery.kind, Kind::Discover);
            assert!(!discovery.options.contains(option::REQUESTED_ADDRESS));
            break;
        }
        let (request, to) = sent(&out)[0];
        assert_eq!(to, Destination::Broadcast);
        assert_eq!(request.client_address, OFFERED);
        assert_ne!(request.transaction, renewal);
        assert_eq!(
            *transaction.get_or_insert(request.transaction),
            request.transaction
        );
        now = wake(&out);
        times.push(now.as_secs());
    }
    assert_eq!(times, [3_375, 3_487, 3_547, 3_600]);
}

#[test]
fn another_address_acknowledged_while_rebinding_replaces_the_lease() {
    let mut random = Constant(0);
    let mut client = bound(foreign());
    let out = client.step(seconds(3_150), Input::Woken, &mut random);
    let transaction = only(&out).transaction;
    let mut acknowledgement = reply(Kind::Ack, transaction, &[]);
    acknowledgement.your_address = Ipv4Addr::new(192, 0, 2, 150);
    acknowledgement
        .options
        .insert(option::SERVER_IDENTIFIER, OTHER.octets().to_vec());
    let out = client.step(
        seconds(3_200),
        Input::Received(acknowledgement),
        &mut random,
    );
    assert_eq!(
        out,
        [Output::Probe {
            address: Ipv4Addr::new(192, 0, 2, 150),
            authority: Authority::Learnt
        }]
    );
    let out = client.step(seconds(3_200), Input::Probed(Probe::Clear), &mut random);
    assert!(
        matches!(out.as_slice(), [
            Output::Lost { address, loss: Loss::Replaced },
            Output::Bound(lease),
            Output::Wake(_),
        ] if *address == OFFERED && lease.server == OTHER),
        "{out:?}"
    );
}

#[test]
fn a_refusal_while_renewing_loses_the_lease() {
    let mut random = Constant(0);
    let mut client = bound(foreign());
    let out = client.step(seconds(1_800), Input::Woken, &mut random);
    let transaction = only(&out).transaction;
    let out = client.step(
        seconds(1_801),
        Input::Received(reply(Kind::Nak, transaction, &[])),
        &mut random,
    );
    assert_eq!(
        out,
        [
            Output::Lost {
                address: OFFERED,
                loss: Loss::Refused
            },
            Output::Wake(seconds(1_801)),
        ]
    );
    let out = client.step(seconds(1_801), Input::Woken, &mut random);
    assert_eq!(only(&out).kind, Kind::Discover);
}

#[test]
fn a_lease_without_an_end_is_never_renewed() {
    let mut random = Constant(0);
    let mut client = Client::new(foreign());
    let out = client.step(Duration::ZERO, Input::Started, &mut random);
    let out = client.step(wake(&out), Input::Woken, &mut random);
    let transaction = only(&out).transaction;
    let forever = u32::MAX.to_be_bytes();
    let extra: [(u8, &[u8]); 1] = [(option::LEASE_TIME, &forever)];
    client.step(
        Duration::ZERO,
        Input::Received(reply(Kind::Offer, transaction, &extra)),
        &mut random,
    );
    client.step(
        Duration::ZERO,
        Input::Received(reply(Kind::Ack, transaction, &extra)),
        &mut random,
    );
    let out = client.step(Duration::ZERO, Input::Probed(Probe::Clear), &mut random);
    assert!(
        matches!(out.as_slice(), [Output::Bound(lease)] if lease.lifetime == Lifetime::Infinite),
        "{out:?}"
    );
}

#[test]
fn a_remembered_address_is_asked_for_by_init_reboot() {
    let mut random = Constant(0);
    let mut client = Client::new(Configuration {
        remembered: Some(OFFERED),
        ..own()
    });
    let out = client.step(seconds(4), Input::Started, &mut random);
    let request = only(&out);
    assert_eq!(request.kind, Kind::Request);
    assert_eq!(request.options.requested_address(), Some(Ok(OFFERED)));
    assert!(!request.options.contains(option::SERVER_IDENTIFIER));
    assert_eq!(request.client_address, Ipv4Addr::UNSPECIFIED);
    assert_eq!(sent(&out)[0].1, Destination::Broadcast);
    assert_eq!(wake(&out), seconds(5));
    let transaction = request.transaction;
    // Another address is no answer to it.
    let mut elsewhere = reply(Kind::Ack, transaction, &[]);
    elsewhere.your_address = Ipv4Addr::new(192, 0, 2, 101);
    let out = client.step(seconds(4), Input::Received(elsewhere), &mut random);
    assert!(matches!(out.as_slice(), [Output::Ignored(_)]), "{out:?}");
    let out = client.step(
        seconds(4),
        Input::Received(reply(Kind::Ack, transaction, &[])),
        &mut random,
    );
    // Only remembered, not held: probed as any server's address, as
    // another host may have taken it while the machine was away.
    assert_eq!(
        out,
        [Output::Probe {
            address: OFFERED,
            authority: Authority::Learnt
        }]
    );
}

#[test]
fn an_init_reboot_refused_or_unanswered_falls_back_to_a_discovery() {
    let mut random = Constant(0);
    let configuration = Configuration {
        remembered: Some(OFFERED),
        ..foreign()
    };
    let mut refused = Client::new(configuration.clone());
    let out = refused.step(Duration::ZERO, Input::Started, &mut random);
    let transaction = only(&out).transaction;
    let out = refused.step(
        Duration::ZERO,
        Input::Received(reply(Kind::Nak, transaction, &[])),
        &mut random,
    );
    assert_eq!(out, [Output::Wake(Duration::ZERO)]);
    let out = refused.step(Duration::ZERO, Input::Woken, &mut random);
    assert_eq!(only(&out).kind, Kind::Discover);
    assert!(!only(&out).options.contains(option::REQUESTED_ADDRESS));
    let mut unanswered = Client::new(configuration);
    unanswered.step(Duration::ZERO, Input::Started, &mut random);
    let out = unanswered.step(seconds(1), Input::Woken, &mut random);
    let discovery = only(&out);
    assert_eq!(discovery.kind, Kind::Discover);
    assert!(!discovery.options.contains(option::REQUESTED_ADDRESS));
}

#[test]
fn a_conflict_found_by_the_probe_is_declined_and_waited_out() {
    let mut random = Constant(0);
    let mut client = Client::new(foreign());
    let mut transaction = probing(&mut client, &mut random);
    let mut now = Duration::ZERO;
    let mut waits = Vec::new();
    for _ in 0..11 {
        let out = client.step(
            now,
            Input::Probed(Probe::Conflict { by: NEIGHBOUR }),
            &mut random,
        );
        let decline = only(&out);
        assert_eq!(decline.kind, Kind::Decline);
        assert_eq!(decline.transaction, transaction);
        assert_eq!(decline.options.requested_address(), Some(Ok(OFFERED)));
        assert_eq!(decline.options.server_identifier(), Some(Ok(SERVER)));
        assert!(!decline.options.contains(option::PARAMETER_REQUEST_LIST));
        assert_eq!(sent(&out)[0].1, Destination::Broadcast);
        assert!(client.lease().is_none());
        let at = wake(&out);
        waits.push(at.saturating_sub(now).as_secs());
        // Nothing before the wait is over; a discovery after it, offered the
        // same address again.
        assert_eq!(client.step(now, Input::Woken, &mut random), NOTHING);
        now = at;
        let out = client.step(now, Input::Woken, &mut random);
        assert_eq!(only(&out).kind, Kind::Discover);
        transaction = only(&out).transaction;
        client.step(
            now,
            Input::Received(reply(Kind::Offer, transaction, &[])),
            &mut random,
        );
        client.step(
            now,
            Input::Received(reply(Kind::Ack, transaction, &[])),
            &mut random,
        );
    }
    // Ten seconds (RFC 2131), a minute from the tenth conflict on (RFC
    // 5227).
    assert_eq!(waits, [10, 10, 10, 10, 10, 10, 10, 10, 10, 60, 60]);
}

#[test]
fn a_conflict_while_bound_declines_the_address_and_loses_it() {
    let mut random = Constant(0);
    let mut client = bound(foreign());
    let out = client.step(seconds(60), Input::Conflicted, &mut random);
    let decline = only(&out);
    assert_eq!(decline.kind, Kind::Decline);
    assert!(out.contains(&Output::Lost {
        address: OFFERED,
        loss: Loss::Conflicted
    }));
    assert_eq!(wake(&out), seconds(70));
    // Twice: nothing more to lose.
    assert_eq!(
        client.step(seconds(61), Input::Conflicted, &mut random),
        NOTHING
    );
}

#[test]
fn a_conflict_found_renewing_loses_the_lease_held() {
    let mut random = Constant(0);
    let mut client = bound(foreign());
    let out = client.step(seconds(1_800), Input::Woken, &mut random);
    let transaction = only(&out).transaction;
    client.step(
        seconds(1_800),
        Input::Received(reply(Kind::Ack, transaction, &[])),
        &mut random,
    );
    let out = client.step(
        seconds(1_800),
        Input::Probed(Probe::Conflict { by: NEIGHBOUR }),
        &mut random,
    );
    assert_eq!(
        out[0],
        Output::Lost {
            address: OFFERED,
            loss: Loss::Conflicted
        }
    );
    assert_eq!(only(&out).kind, Kind::Decline);
}

#[test]
fn a_probe_s_outcome_is_heard_only_while_probing() {
    let mut random = Constant(0);
    let mut client = bound(foreign());
    assert_eq!(
        client.step(seconds(5), Input::Probed(Probe::Clear), &mut random),
        NOTHING
    );
    assert_eq!(
        client.step(
            seconds(5),
            Input::Probed(Probe::Conflict { by: NEIGHBOUR }),
            &mut random
        ),
        NOTHING
    );
    assert!(client.lease().is_some());
}

#[test]
fn the_carrier_lost_pauses_a_client_without_a_lease() {
    let mut random = Constant(0);
    let mut client = Client::new(foreign());
    // Idle: losing the carrier changes nothing but the carrier.
    assert_eq!(
        client.step(Duration::ZERO, Input::CarrierLost, &mut random),
        NOTHING
    );
    assert_eq!(
        client.step(Duration::ZERO, Input::CarrierRegained, &mut random),
        NOTHING
    );
    let out = client.step(Duration::ZERO, Input::Started, &mut random);
    client.step(wake(&out), Input::Woken, &mut random);
    assert_eq!(
        client.step(seconds(1), Input::CarrierLost, &mut random),
        NOTHING
    );
    // No wake while paused.
    assert_eq!(client.step(seconds(2), Input::Woken, &mut random), NOTHING);
    let out = client.step(seconds(30), Input::CarrierRegained, &mut random);
    assert_eq!(out, [Output::Wake(seconds(30))]);
    let out = client.step(seconds(30), Input::Woken, &mut random);
    let discovery = only(&out);
    assert_eq!(discovery.kind, Kind::Discover);
    assert_eq!(discovery.seconds, 0);
    // Paused again, and started by the engine rather than the carrier.
    client.step(seconds(31), Input::CarrierLost, &mut random);
    let out = client.step(seconds(40), Input::Started, &mut random);
    assert_eq!(out, [Output::Wake(seconds(40))]);
}

#[test]
fn the_carrier_regained_asks_for_the_held_address_again_and_probes_it_whole() {
    let mut random = Constant(0);
    let mut client = bound(foreign());
    assert_eq!(
        client.step(seconds(10), Input::CarrierLost, &mut random),
        NOTHING
    );
    let out = client.step(seconds(20), Input::CarrierRegained, &mut random);
    let request = only(&out);
    assert_eq!(request.kind, Kind::Request);
    assert_eq!(request.options.requested_address(), Some(Ok(OFFERED)));
    assert_eq!(wake(&out), seconds(21));
    let transaction = request.transaction;
    // A link newly connected probes before it uses an address, whatever a
    // server says (RFC 5227, section 2.1): learnt, not confirmed.
    let out = client.step(
        seconds(20),
        Input::Received(reply(Kind::Ack, transaction, &[])),
        &mut random,
    );
    assert_eq!(
        out,
        [Output::Probe {
            address: OFFERED,
            authority: Authority::Learnt
        }]
    );
    let out = client.step(seconds(20), Input::Probed(Probe::Clear), &mut random);
    assert!(matches!(out.first(), Some(Output::Renewed(_))), "{out:?}");
}

#[test]
fn the_carrier_regained_and_unanswered_probes_the_lease_held_and_keeps_it() {
    let mut random = Constant(0);
    let mut client = bound(foreign());
    client.step(seconds(10), Input::CarrierLost, &mut random);
    client.step(seconds(20), Input::CarrierRegained, &mut random);
    // A second unanswered: the address the card holds probed, as the link
    // is newly connected (RFC 5227, section 2.1) ...
    let out = client.step(seconds(21), Input::Woken, &mut random);
    assert_eq!(
        out,
        [Output::Probe {
            address: OFFERED,
            authority: Authority::Learnt
        }]
    );
    // ... and nobody else holding it, the lease kept as it was -- nothing to
    // configure anew -- and renewed when its time comes.
    let out = client.step(
        milliseconds(21_450),
        Input::Probed(Probe::Clear),
        &mut random,
    );
    assert_eq!(out, [Output::Wake(seconds(1_800))]);
    assert!(client.lease().is_some());
    // Another card holding it meanwhile: declined and lost.
    let mut taken = bound(foreign());
    taken.step(seconds(10), Input::CarrierLost, &mut random);
    taken.step(seconds(20), Input::CarrierRegained, &mut random);
    taken.step(seconds(21), Input::Woken, &mut random);
    let out = taken.step(
        milliseconds(21_450),
        Input::Probed(Probe::Conflict { by: NEIGHBOUR }),
        &mut random,
    );
    assert_eq!(
        out[0],
        Output::Lost {
            address: OFFERED,
            loss: Loss::Conflicted
        }
    );
    assert_eq!(only(&out).kind, Kind::Decline);
    assert!(taken.lease().is_none());
    // Regained while discovering, or idle: nothing.
    let mut idle = Client::new(foreign());
    let out = idle.step(Duration::ZERO, Input::Started, &mut random);
    idle.step(wake(&out), Input::Woken, &mut random);
    assert_eq!(
        idle.step(seconds(1), Input::CarrierRegained, &mut random),
        NOTHING
    );
}

#[test]
fn a_lease_that_ends_without_a_carrier_waits_for_it() {
    let mut random = Constant(0);
    let mut client = bound(foreign());
    client.step(seconds(10), Input::CarrierLost, &mut random);
    // Still renewed: the kernel keeps the address while the carrier is
    // away.
    let out = client.step(seconds(1_800), Input::Woken, &mut random);
    assert_eq!(only(&out).kind, Kind::Request);
    // Ended with no carrier: lost, and paused -- no wake.
    let out = client.step(seconds(3_600), Input::Woken, &mut random);
    assert_eq!(
        out,
        [Output::Lost {
            address: OFFERED,
            loss: Loss::Expired
        }]
    );
    let out = client.step(seconds(4_000), Input::CarrierRegained, &mut random);
    assert_eq!(out, [Output::Wake(seconds(4_000))]);
}

#[test]
fn another_network_loses_the_lease_and_is_told_nothing_of_the_last() {
    let mut random = Constant(0);
    let mut client = bound(own());
    // From the project's own network to a foreign one, the card's address
    // randomised there.
    let elsewhere = HardwareAddress([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let foreign_there = Configuration {
        hardware: elsewhere,
        ..foreign()
    };
    let out = client.step(
        seconds(60),
        Input::NetworkChanged(Box::new(foreign_there.clone())),
        &mut random,
    );
    assert_eq!(
        out,
        [
            Output::Lost {
                address: OFFERED,
                loss: Loss::Moved
            },
            Output::Wake(seconds(60)),
        ]
    );
    let out = client.step(seconds(60), Input::Woken, &mut random);
    let discovery = only(&out);
    assert_eq!(discovery.hardware, elsewhere);
    assert_eq!(
        discovery.options.client_identifier(),
        Some([0x01, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55].as_slice())
    );
    for told in [
        option::HOST_NAME,
        option::MAXIMUM_MESSAGE_SIZE,
        option::RAPID_COMMIT,
        option::REQUESTED_ADDRESS,
    ] {
        assert!(!discovery.options.contains(told), "{told}");
    }
    // A network recognised: its own remembered address asked for again.
    let mut back = bound(foreign());
    let out = back.step(
        seconds(60),
        Input::NetworkChanged(Box::new(Configuration {
            remembered: Some(Ipv4Addr::new(192, 0, 2, 77)),
            ..own()
        })),
        &mut random,
    );
    let request = only(&out);
    assert_eq!(request.kind, Kind::Request);
    assert_eq!(
        request.options.requested_address(),
        Some(Ok(Ipv4Addr::new(192, 0, 2, 77)))
    );
    // An idle client takes the configuration and is not started by it.
    let mut idle = Client::new(foreign());
    assert_eq!(
        idle.step(
            seconds(1),
            Input::NetworkChanged(Box::new(own())),
            &mut random
        ),
        NOTHING
    );
    let out = idle.step(seconds(2), Input::Started, &mut random);
    let out = idle.step(wake(&out), Input::Woken, &mut random);
    assert!(only(&out).options.contains(option::HOST_NAME));
}

#[test]
fn while_renewing_only_the_lease_s_server_answers() {
    let mut random = Constant(0);
    let mut client = bound(foreign());
    let out = client.step(seconds(1_800), Input::Woken, &mut random);
    let transaction = only(&out).transaction;
    for kind in [Kind::Ack, Kind::Nak] {
        let mut other = reply(kind, transaction, &[]);
        other
            .options
            .insert(option::SERVER_IDENTIFIER, OTHER.octets().to_vec());
        let out = client.step(seconds(1_801), Input::Received(other), &mut random);
        assert!(matches!(out.as_slice(), [Output::Ignored(_)]), "{out:?}");
        // Nor one that names no server (RFC 2131, table 3).
        let mut nameless = reply(kind, transaction, &[]);
        nameless.options.remove(option::SERVER_IDENTIFIER);
        let out = client.step(seconds(1_801), Input::Received(nameless), &mut random);
        assert!(matches!(out.as_slice(), [Output::Ignored(_)]), "{out:?}");
    }
    assert!(client.lease().is_some());
    // Rebinding asks any server, and any may refuse.
    let out = client.step(seconds(3_150), Input::Woken, &mut random);
    let transaction = only(&out).transaction;
    let mut other = reply(Kind::Nak, transaction, &[]);
    other
        .options
        .insert(option::SERVER_IDENTIFIER, OTHER.octets().to_vec());
    let out = client.step(seconds(3_151), Input::Received(other), &mut random);
    assert_eq!(
        out[0],
        Output::Lost {
            address: OFFERED,
            loss: Loss::Refused
        }
    );
}

#[test]
fn a_forgotten_network_is_given_its_lease_back() {
    let mut random = Constant(0);
    let mut client = bound(foreign());
    let out = client.step(seconds(60), Input::Released, &mut random);
    let release = only(&out);
    assert_eq!(release.kind, Kind::Release);
    assert_eq!(release.client_address, OFFERED);
    assert_eq!(release.options.server_identifier(), Some(Ok(SERVER)));
    assert!(!release.options.contains(option::PARAMETER_REQUEST_LIST));
    assert_eq!(sent(&out)[0].1, Destination::Server(SERVER));
    assert_eq!(
        out[1],
        Output::Lost {
            address: OFFERED,
            loss: Loss::Released
        }
    );
    assert!(client.lease().is_none());
    // Idle: no wake, no messages, and released twice gives nothing back.
    assert_eq!(
        client.step(seconds(1_800), Input::Woken, &mut random),
        NOTHING
    );
    assert_eq!(
        client.step(seconds(61), Input::Released, &mut random),
        NOTHING
    );
    let out = client.step(
        seconds(62),
        Input::Received(reply(Kind::Offer, 0, &[])),
        &mut random,
    );
    assert!(matches!(out.as_slice(), [Output::Ignored(_)]), "{out:?}");
    // Started again: from the start.
    let out = client.step(seconds(70), Input::Started, &mut random);
    assert_eq!(out, [Output::Wake(seconds(70))]);
}

#[test]
fn the_carrier_lost_while_probing_abandons_the_probe_and_keeps_the_lease_s_times() {
    // Renewing, another address acknowledged, and the carrier lost while it
    // is probed: the probe never ends, and the lease held keeps its times --
    // renewed, rebound, and lost at its end, as though never probed.
    let mut random = Constant(0);
    let mut client = bound(foreign());
    let out = client.step(seconds(1_800), Input::Woken, &mut random);
    let transaction = only(&out).transaction;
    let mut acknowledgement = reply(Kind::Ack, transaction, &[]);
    acknowledgement.your_address = Ipv4Addr::new(192, 0, 2, 150);
    let out = client.step(
        seconds(1_801),
        Input::Received(acknowledgement),
        &mut random,
    );
    assert!(matches!(out.as_slice(), [Output::Probe { .. }]), "{out:?}");
    let out = client.step(seconds(1_802), Input::CarrierLost, &mut random);
    assert_eq!(only(&out).kind, Kind::Request);
    let mut now = wake(&out);
    let lost = loop {
        let out = client.step(now, Input::Woken, &mut random);
        if let Some(lost) = out
            .iter()
            .find(|output| matches!(output, Output::Lost { .. }))
        {
            break (lost.clone(), now);
        }
        now = wake(&out);
        assert!(now <= seconds(3_600), "{out:?}");
    };
    assert_eq!(
        lost,
        (
            Output::Lost {
                address: OFFERED,
                loss: Loss::Expired
            },
            seconds(3_600)
        )
    );
    // The probe's outcome, heard late, is no longer awaited.
    assert_eq!(
        client.step(seconds(3_601), Input::Probed(Probe::Clear), &mut random),
        NOTHING
    );
}

#[test]
fn the_carrier_regained_while_probing_asks_for_the_held_address_again() {
    // An acknowledgement heard while the carrier was away -- the engine's
    // race -- is probed; the carrier back asks again from the start.
    let mut random = Constant(0);
    let mut client = bound(foreign());
    client.step(seconds(10), Input::CarrierLost, &mut random);
    let out = client.step(seconds(1_800), Input::Woken, &mut random);
    let transaction = only(&out).transaction;
    let out = client.step(
        seconds(1_801),
        Input::Received(reply(Kind::Ack, transaction, &[])),
        &mut random,
    );
    assert!(matches!(out.as_slice(), [Output::Probe { .. }]), "{out:?}");
    let out = client.step(seconds(1_802), Input::CarrierRegained, &mut random);
    let request = only(&out);
    assert_eq!(request.options.requested_address(), Some(Ok(OFFERED)));
    assert_eq!(request.client_address, Ipv4Addr::UNSPECIFIED);
}

#[test]
fn a_request_says_the_seconds_of_the_discovery_whose_offer_it_answers() {
    // RFC 2131, section 4.4.1: the discovery sent at nought and again at
    // two seconds; the offer heard at five is asked for with the two -- the
    // seconds a standby answered by --, again and again.
    let mut random = Constant(0);
    let mut client = Client::new(foreign());
    let out = client.step(Duration::ZERO, Input::Started, &mut random);
    let out = client.step(wake(&out), Input::Woken, &mut random);
    let out = client.step(wake(&out), Input::Woken, &mut random);
    let discovery = only(&out);
    assert_eq!(discovery.seconds, 2);
    let transaction = discovery.transaction;
    let out = client.step(
        seconds(5),
        Input::Received(reply(Kind::Offer, transaction, &[])),
        &mut random,
    );
    assert_eq!(only(&out).seconds, 2);
    let out = client.step(wake(&out), Input::Woken, &mut random);
    assert_eq!(only(&out).kind, Kind::Request);
    assert_eq!(only(&out).seconds, 2);
    // A decline and a release say none (RFC 2131, table 5).
    let mut client = bound(foreign());
    let out = client.step(seconds(1_850), Input::Woken, &mut random);
    assert_eq!(only(&out).seconds, 0);
    let out = client.step(seconds(1_900), Input::Conflicted, &mut random);
    assert_eq!(only(&out).kind, Kind::Decline);
    assert_eq!(only(&out).seconds, 0);
    let mut client = bound(foreign());
    let out = client.step(seconds(60), Input::Released, &mut random);
    assert_eq!(only(&out).seconds, 0);
}

#[test]
fn a_foreign_network_hears_one_order_of_options_a_transaction() {
    // RFC 7844, sections 3.1 and 3.6: an order drawn as a transaction
    // begins, its retransmissions alike -- one that differed would tell a
    // randomising client apart --, the next transaction's its own.
    let mut random = Counting(5);
    let mut client = Client::new(foreign());
    let order = |out: &[Output]| {
        let message = only(out);
        (
            message.transaction,
            message.options.codes().collect::<Vec<_>>(),
            message
                .options
                .get(option::PARAMETER_REQUEST_LIST)
                .map(<[u8]>::to_vec),
        )
    };
    let out = client.step(Duration::ZERO, Input::Started, &mut random);
    let mut out = client.step(wake(&out), Input::Woken, &mut random);
    let first = order(&out);
    for _ in 0..4 {
        out = client.step(wake(&out), Input::Woken, &mut random);
        assert_eq!(order(&out), first);
    }
    // The next transactions' orders their own.
    let mut others = Vec::new();
    for _ in 0..4 {
        let transaction = order(&out).0;
        out = client.step(
            wake(&out),
            Input::Received(reply(Kind::Offer, transaction, &[])),
            &mut random,
        );
        for _ in 0..4 {
            out = client.step(wake(&out), Input::Woken, &mut random);
        }
        assert_eq!(only(&out).kind, Kind::Discover);
        others.push(order(&out));
    }
    assert!(others.iter().any(|other| other.1 != first.1));
    assert!(others.iter().any(|other| other.2 != first.2));
}

#[test]
fn the_largest_message_is_told_the_project_s_own_network_with_or_without_a_name() {
    // The largest message a matter of the link, the host name of the
    // machine: a machine without a name says none, and still how much it
    // takes (RFC 2132, sections 3.14 and 9.10).
    let mut configuration = own();
    if let Standing::Own { identity, .. } = &mut configuration.standing {
        identity.host_name = String::new();
    }
    let mut random = Constant(0);
    let mut client = Client::new(configuration);
    let out = client.step(Duration::ZERO, Input::Started, &mut random);
    let out = client.step(wake(&out), Input::Woken, &mut random);
    let discovery = only(&out);
    assert!(!discovery.options.contains(option::HOST_NAME));
    assert_eq!(
        discovery.options.get(option::MAXIMUM_MESSAGE_SIZE),
        Some(1_472u16.to_be_bytes().as_slice())
    );
}

/// An input drawn for the property: its kind, and a byte that varies it.
fn input(kind: u8, varied: u8, transaction: u32) -> Input {
    let extra: &[(u8, &[u8])] = &[];
    match kind % 12 {
        0 => Input::Started,
        1 => Input::Woken,
        2 => Input::Received(reply(Kind::Offer, transaction, extra)),
        3 => Input::Received(reply(Kind::Ack, transaction, extra)),
        4 => Input::Received(reply(Kind::Nak, transaction, extra)),
        5 => Input::Probed(Probe::Clear),
        6 => Input::Probed(Probe::Conflict { by: NEIGHBOUR }),
        7 => Input::Conflicted,
        8 if varied.is_multiple_of(2) => Input::CarrierLost,
        8 => Input::CarrierRegained,
        9 => Input::NetworkChanged(Box::new(foreign())),
        10 => Input::Released,
        _ => Input::Received(reply(
            Kind::Ack,
            transaction,
            &[(option::RAPID_COMMIT, &[])],
        )),
    }
}

/// What `message` of its kind must and must not carry (RFC 2131, table 5),
/// and on a foreign network what it must not tell (RFC 7844): why not,
/// where it breaks a rule.
fn breaks_a_rule(message: &Message, own_network: bool) -> Option<String> {
    let options = &message.options;
    let has = |code: u8| options.contains(code);
    let renewing = message.client_address != Ipv4Addr::UNSPECIFIED;
    let broken = match message.kind {
        Kind::Discover => renewing || has(option::SERVER_IDENTIFIER),
        // Selecting: the server and the address; INIT-REBOOT: the address
        // alone; renewing and rebinding: neither, the address its own.
        Kind::Request if renewing => {
            has(option::REQUESTED_ADDRESS) || has(option::SERVER_IDENTIFIER)
        }
        Kind::Request => !has(option::REQUESTED_ADDRESS),
        Kind::Decline => {
            renewing || !has(option::REQUESTED_ADDRESS) || !has(option::SERVER_IDENTIFIER)
        }
        Kind::Release => {
            !renewing || has(option::REQUESTED_ADDRESS) || !has(option::SERVER_IDENTIFIER)
        }
        _ => true,
    };
    if broken {
        return Some(format!(
            "a {} out of RFC 2131's table 5: {message:?}",
            message.kind
        ));
    }
    let asks = matches!(message.kind, Kind::Discover | Kind::Request);
    if has(option::PARAMETER_REQUEST_LIST) != asks {
        return Some(format!(
            "a {} with the options asked for wrong",
            message.kind
        ));
    }
    if matches!(message.kind, Kind::Decline | Kind::Release) && message.seconds != 0 {
        return Some(format!("a {} that says seconds", message.kind));
    }
    let identifier = options.client_identifier().unwrap_or_default();
    if own_network {
        if identifier.first() != Some(&255)
            || has(option::HOST_NAME) != asks
            || has(option::MAXIMUM_MESSAGE_SIZE) != asks
        {
            return Some(format!("a {} that hides the machine at home", message.kind));
        }
    } else if identifier != [&[1][..], &message.hardware.0[..]].concat()
        || has(option::HOST_NAME)
        || has(option::MAXIMUM_MESSAGE_SIZE)
        || has(option::RAPID_COMMIT)
    {
        return Some(format!(
            "a {} that tells a foreign network more than RFC 7844 lets",
            message.kind
        ));
    }
    None
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Whatever the engine tells it, in whatever order: every message it
    /// sends reads back as it was written, carries what its kind must and
    /// nothing it must not -- on a foreign network nothing RFC 7844 keeps
    /// back, after the network changed too --, and every bound lease was
    /// probed clear first.
    #[test]
    fn any_order_of_inputs_keeps_the_rules(
        own_network in any::<bool>(),
        seed in any::<u8>(),
        steps in proptest::collection::vec((any::<u8>(), any::<u8>(), 0u64..5_000), 1..60),
    ) {
        let configuration = if own_network { own() } else { foreign() };
        let mut random = Counting(seed);
        let mut client = Client::new(configuration);
        let mut now = Duration::ZERO;
        let mut transaction = 0;
        let mut own_now = own_network;
        for (kind, varied, later) in steps {
            now += Duration::from_secs(later);
            let given = input(kind, varied, transaction);
            let clear = given == Input::Probed(Probe::Clear);
            if matches!(given, Input::NetworkChanged(_)) {
                own_now = false;
            }
            let out = client.step(now, given, &mut random);
            for output in &out {
                match output {
                    Output::Send { message, .. } => {
                        transaction = message.transaction;
                        prop_assert_eq!(message::read(&message.bytes()), Ok(message.clone()));
                        prop_assert_eq!(breaks_a_rule(message, own_now), None);
                    }
                    Output::Bound(_) | Output::Renewed(_) => prop_assert!(clear),
                    Output::Wake(at) => prop_assert!(*at >= now),
                    _ => {}
                }
            }
        }
    }
}
