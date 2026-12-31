// SPDX-License-Identifier: Apache-2.0

//! The reflector of multicast DNS held to what it may pass (decision 0284,
//! network-isolation research section 5.1) and to RFC 6762 and RFC 6763 for
//! what it re-sends.
//!
//! The world of every test: a router providing `printers` (10.0.2.0/24),
//! `office` (10.0.1.0/24) and `guests` (10.0.3.0/24). A route from
//! `office` to `printers` narrowed to IPP (tcp/631) makes the pair
//! printers -> office; `office` is isolated, and its file server at
//! 10.0.1.10 opens SMB (tcp/445) to it, which makes the pair office ->
//! office for that one address. Nothing reaches `guests`, and nothing of
//! `office` reaches `printers`.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use atomos_dns::message::{
    self, CLASS_IN, Data, Flag, Flags, Message, Question, Record, TYPE_A, TYPE_ANY, TYPE_NSEC,
    TYPE_PTR, TYPE_SRV, TYPE_TXT,
};
use atomos_dns::name::Name;
use atomos_interface_name::InterfaceName;
use atomos_mdns::browse::PORT;
use atomos_mdns::link::{Datagram, Link, Nonconforming, Way, conforming};
use atomos_reflect::mdns::{
    self, AMPLIFICATION, Allowance, DATAGRAM, Ignored, LEGACY_TTL, LEGACY_WINDOW, LONGEST,
    MOST_ADDRESSES, MOST_LEGACY, MOST_NAMES, MOST_PASSED, MOST_QUESTIONS, REPEATED_WITHIN,
    Reflector, Sent,
};
use atomos_reflect::table::{Network, Pair, Port, Ports, Reach, Table, Transport};
use proptest::prelude::*;

use common::record;

/// The cache-flush bit of a record's class (RFC 6762 section 10.2).
const FLUSH: u16 = 0x8000;

const PRINTER: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 5);
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 10);
const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 20);

fn tcp(number: u16) -> Port {
    Port {
        transport: Transport::Tcp,
        number,
    }
}

fn network(name: &str, third: u8) -> Network {
    Network {
        name: InterfaceName::read(name.as_bytes())
            .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused))),
        address: Ipv4Addr::new(10, 0, third, 1),
        prefix: 24,
        routers: Vec::new(),
    }
}

/// The world described at the top of the file.
fn printers_and_office() -> Table {
    Table {
        search_port: 61_900,
        networks: vec![
            network("printers", 2),
            network("office", 1),
            network("guests", 3),
        ],
        pairs: vec![
            Pair {
                announcer: "printers".to_owned(),
                listener: "office".to_owned(),
                reach: vec![Reach {
                    host: None,
                    ports: Ports::Listed(BTreeSet::from([tcp(631)])),
                }],
            },
            Pair {
                announcer: "office".to_owned(),
                listener: "office".to_owned(),
                reach: vec![Reach {
                    host: Some(SERVER),
                    ports: Ports::Listed(BTreeSet::from([tcp(445)])),
                }],
            },
        ],
    }
}

fn reflector() -> Reflector {
    Reflector::new(printers_and_office(), PORT)
}

fn name(text: &str) -> Name {
    text.parse().expect("a name")
}

fn flushed(mut record: Record) -> Record {
    record.class |= FLUSH;
    record
}

/// A DNS-SD service's records (RFC 6763 sections 4-6): its type's
/// pointer, its SRV, its TXT and its host's address.
fn service(instance: &str, kind: &str, host: &str, address: Ipv4Addr, port: u16) -> Vec<Record> {
    let full = format!("{instance}.{kind}.local");
    vec![
        record(&format!("{kind}.local"), 4_500, Data::Pointer(name(&full))),
        flushed(record(
            &full,
            120,
            Data::Service {
                priority: 0,
                weight: 0,
                port,
                target: name(host),
            },
        )),
        flushed(record(
            &full,
            4_500,
            Data::Text(vec![b"txtvers=1".to_vec()]),
        )),
        flushed(record(host, 120, Data::Address4(address))),
    ]
}

fn response(answers: Vec<Record>) -> Vec<u8> {
    Message {
        flags: Flags::default()
            .with(Flag::Response, true)
            .with(Flag::Authoritative, true),
        answers,
        ..Message::default()
    }
    .bytes()
    .expect("a response")
}

fn query(id: u16, questions: Vec<Question>) -> Message {
    Message {
        id,
        questions,
        ..Message::default()
    }
}

fn at(address: Ipv4Addr) -> SocketAddrV4 {
    SocketAddrV4::new(address, PORT)
}

/// Every record of the multicast messages sent into `network`, read back.
fn into(sent: &[Sent], network: &str) -> Vec<Record> {
    sent.iter()
        .filter_map(|sent| match sent {
            Sent::Multicast {
                network: into,
                bytes,
            } if into == network => Some(message::read(bytes).expect("a message")),
            _ => None,
        })
        .flat_map(|message| message.answers.into_iter().chain(message.additionals))
        .collect()
}

fn names_of(records: &[Record]) -> BTreeSet<(String, u16)> {
    records
        .iter()
        .map(|record| (record.name.to_string(), record.kind()))
        .collect()
}

fn ipp_and_ssh() -> Vec<Record> {
    let mut records = service("Laser", "_ipp._tcp", "laser.local", PRINTER, 631);
    records.extend(service("Laser", "_ssh._tcp", "laser.local", PRINTER, 22));
    records
}

#[test]
fn an_announcement_reaches_a_listener_only_on_a_port_it_may_reach() {
    // Partition (allowed port, port not allowed); oracle: research section
    // 5.1 -- SRV kept where its target's address and port are allowed,
    // TXT and PTR only with a kept SRV, the A record for a kept target.
    let mut reflector = reflector();
    let now = Instant::now();
    let outcome = reflector
        .heard("printers", at(PRINTER), &response(ipp_and_ssh()), now)
        .expect("reflected");
    let passed = names_of(&into(&outcome.sent, "office"));
    assert_eq!(
        passed,
        BTreeSet::from([
            ("_ipp._tcp.local".to_owned(), TYPE_PTR),
            ("Laser._ipp._tcp.local".to_owned(), 33),
            ("Laser._ipp._tcp.local".to_owned(), 16),
            ("laser.local".to_owned(), 1),
        ])
    );
    assert_eq!(
        outcome.withheld, 3,
        "ssh's three records; its A, said again, passes once"
    );
    assert!(
        outcome
            .sent
            .iter()
            .all(|sent| matches!(sent, Sent::Multicast { network, .. } if network == "office")),
        "into office alone: guests and printers are no listeners of printers"
    );
}

#[test]
fn nothing_of_a_listener_is_reflected_where_it_is_no_announcer() {
    // Partition (a client's announcement on a network whose only pair
    // reaches its server); oracle: one way by construction -- office's
    // clients announce to nobody, and printers hears nothing of office.
    let mut reflector = reflector();
    let outcome = reflector
        .heard(
            "office",
            at(CLIENT),
            &response(service("Desk", "_ipp._tcp", "desk.local", CLIENT, 631)),
            Instant::now(),
        )
        .expect("heard");
    assert!(outcome.sent.is_empty(), "{:?}", outcome.sent);
    assert_eq!(outcome.withheld, 4);
}

#[test]
fn within_an_isolated_network_only_its_server_s_opening_is_announced() {
    // Partition (the server's opening, another port of the server, another
    // address on the server's name); oracle: research section 5.1 for T =
    // S -- the allowances of section 2, an address and its ports.
    let mut reflector = reflector();
    let mut records = service("Files", "_smb._tcp", "files.local", SERVER, 445);
    records.extend(service("Files", "_http._tcp", "files.local", SERVER, 80));
    records.push(record(
        "files.local",
        120,
        Data::Address4(Ipv4Addr::new(10, 0, 1, 11)),
    ));
    let outcome = reflector
        .heard("office", at(SERVER), &response(records), Instant::now())
        .expect("reflected");
    let passed = into(&outcome.sent, "office");
    assert_eq!(
        names_of(&passed),
        BTreeSet::from([
            ("_smb._tcp.local".to_owned(), TYPE_PTR),
            ("Files._smb._tcp.local".to_owned(), 33),
            ("Files._smb._tcp.local".to_owned(), 16),
            ("files.local".to_owned(), 1),
        ])
    );
    let addresses: Vec<Data> = passed
        .iter()
        .filter(|record| record.kind() == 1)
        .map(|record| record.data.clone())
        .collect();
    assert_eq!(
        addresses,
        [Data::Address4(SERVER)],
        "the A record of an address no client reaches is withheld"
    );
}

#[test]
fn a_target_s_address_heard_before_lets_its_service_pass_and_none_heard_withholds_it() {
    // State transition (address unknown, then learnt); oracle: research
    // section 5.1 -- a target's address is the message's or one heard on
    // S before.
    let mut reflector = reflector();
    let now = Instant::now();
    let records = service("Laser", "_ipp._tcp", "laser.local", PRINTER, 631);
    let without_address = records[..3].to_vec();
    let first = reflector
        .heard(
            "printers",
            at(PRINTER),
            &response(without_address.clone()),
            now,
        )
        .expect("heard");
    assert!(first.sent.is_empty(), "no address known yet");
    reflector
        .heard(
            "printers",
            at(PRINTER),
            &response(records[3..].to_vec()),
            now,
        )
        .expect("heard");
    let second = reflector
        .heard("printers", at(PRINTER), &response(without_address), now)
        .expect("reflected");
    assert_eq!(into(&second.sent, "office").len(), 3);
}

#[test]
fn records_of_no_dns_sd_service_and_of_ipv6_are_withheld() {
    // Partition (AAAA, HINFO, an SRV of no transport, a class other than
    // IN); oracle: research section 5.1's list and Q-570 (IPv4 alone).
    let mut reflector = reflector();
    let mut records = service("Laser", "_ipp._tcp", "laser.local", PRINTER, 631);
    records.push(record(
        "laser.local",
        120,
        Data::Address6("fe80::1".parse().expect("an address")),
    ));
    records.push(record(
        "laser.local",
        120,
        Data::Other {
            kind: 13,
            data: vec![1, b'x', 1, b'y'],
        },
    ));
    records.push(record(
        "Odd._ipp._sctp.local",
        120,
        Data::Service {
            priority: 0,
            weight: 0,
            port: 631,
            target: name("laser.local"),
        },
    ));
    let mut chaos = record("laser.local", 120, Data::Address4(PRINTER));
    chaos.class = 3;
    records.push(chaos);
    let outcome = reflector
        .heard("printers", at(PRINTER), &response(records), Instant::now())
        .expect("reflected");
    assert_eq!(into(&outcome.sent, "office").len(), 4);
    assert_eq!(outcome.withheld, 4);
}

#[test]
fn a_reflected_record_keeps_its_ttl_and_its_cache_flush_bit() {
    // Property of each record passed; oracle: RFC 6762 sections 10 and
    // 10.2 -- the listener's cache holds what the announcer's would.
    let mut reflector = reflector();
    let records = service("Laser", "_ipp._tcp", "laser.local", PRINTER, 631);
    let outcome = reflector
        .heard(
            "printers",
            at(PRINTER),
            &response(records.clone()),
            Instant::now(),
        )
        .expect("reflected");
    assert_eq!(into(&outcome.sent, "office"), records);
    let sent = match &outcome.sent[0] {
        Sent::Multicast { bytes, .. } => message::read(bytes).expect("a message"),
        Sent::Unicast { .. } | Sent::Asked { .. } => panic!("a multicast was meant"),
    };
    assert_eq!(
        sent.id, 0,
        "RFC 6762 section 18.1: multicast responses carry id 0"
    );
    assert!(sent.flags.has(Flag::Response) && sent.flags.has(Flag::Authoritative));
    assert!(
        sent.questions.is_empty(),
        "section 6: no questions in a response"
    );
}

#[test]
fn a_goodbye_passes_only_for_a_record_passed_and_then_is_forgotten() {
    // State transition (passed, goodbye, goodbye again; never passed);
    // oracle: RFC 6762 section 10.1 -- a goodbye withdraws what was
    // announced, and only that.
    let mut reflector = reflector();
    let now = Instant::now();
    let records = service("Laser", "_ipp._tcp", "laser.local", PRINTER, 631);
    reflector
        .heard("printers", at(PRINTER), &response(records.clone()), now)
        .expect("reflected");
    let goodbye: Vec<Record> = records[..3]
        .iter()
        .map(|record| Record {
            ttl: 0,
            ..record.clone()
        })
        .collect();
    // A second on, as a goodbye within the second of its record's
    // multicast may not be multicast (RFC 6762 section 6).
    let later = now + REPEATED_WITHIN;
    let first = reflector
        .heard("printers", at(PRINTER), &response(goodbye.clone()), later)
        .expect("reflected");
    assert_eq!(into(&first.sent, "office"), goodbye);
    let again = reflector
        .heard("printers", at(PRINTER), &response(goodbye), later)
        .expect("heard");
    assert!(again.sent.is_empty(), "already forgotten");
    let never = service("Other", "_ipp._tcp", "other.local", PRINTER, 631)
        .into_iter()
        .map(|record| Record { ttl: 0, ..record })
        .collect();
    let unknown = reflector
        .heard("printers", at(PRINTER), &response(never), now)
        .expect("heard");
    assert!(
        unknown.sent.is_empty(),
        "never passed, so no goodbye passes"
    );
}

#[test]
fn enumeration_reverse_and_nsec_records_follow_the_services_kept() {
    // Partition (each record type tied to a kept name, and the same tied
    // to a withheld one); oracle: RFC 6763 section 9 (enumeration), RFC
    // 6762 sections 4 (reverse names) and 6.1 (NSEC), as research section
    // 5.1 ties them to kept SRVs.
    let mut reflector = reflector();
    let mut records = ipp_and_ssh();
    let enumeration = "_services._dns-sd._udp.local";
    records.push(record(
        enumeration,
        4_500,
        Data::Pointer(name("_ipp._tcp.local")),
    ));
    records.push(record(
        enumeration,
        4_500,
        Data::Pointer(name("_ssh._tcp.local")),
    ));
    records.push(record(
        "5.2.0.10.in-addr.arpa",
        120,
        Data::Pointer(name("laser.local")),
    ));
    records.push(record(
        "5.2.0.10.in-addr.arpa",
        120,
        Data::Pointer(name("other.local")),
    ));
    records.push(record(
        "laser.local",
        120,
        Data::Other {
            kind: TYPE_NSEC,
            data: vec![0, 0, 4, 0x40, 0, 0, 8],
        },
    ));
    records.push(record(
        "elsewhere.local",
        120,
        Data::Other {
            kind: TYPE_NSEC,
            data: vec![0, 0, 4, 0x40, 0, 0, 8],
        },
    ));
    records.push(record(
        "_universal._sub._ipp._tcp.local",
        120,
        Data::Pointer(name("Laser._ipp._tcp.local")),
    ));
    let outcome = reflector
        .heard("printers", at(PRINTER), &response(records), Instant::now())
        .expect("reflected");
    let passed = into(&outcome.sent, "office");
    let has = |owner: &str, data: &Data| {
        passed
            .iter()
            .any(|record| record.name == name(owner) && record.data == *data)
    };
    assert!(has(enumeration, &Data::Pointer(name("_ipp._tcp.local"))));
    assert!(!has(enumeration, &Data::Pointer(name("_ssh._tcp.local"))));
    assert!(has(
        "5.2.0.10.in-addr.arpa",
        &Data::Pointer(name("laser.local"))
    ));
    assert!(!has(
        "5.2.0.10.in-addr.arpa",
        &Data::Pointer(name("other.local"))
    ));
    assert!(
        passed
            .iter()
            .any(|record| record.kind() == TYPE_NSEC && record.name == name("laser.local"))
    );
    assert!(
        !passed
            .iter()
            .any(|record| record.name == name("elsewhere.local"))
    );
    assert!(
        has(
            "_universal._sub._ipp._tcp.local",
            &Data::Pointer(name("Laser._ipp._tcp.local"))
        ),
        "a subtype's pointer to a kept instance"
    );
}

#[test]
fn an_nsec_whose_next_name_is_compressed_is_reflected_with_a_pointer_into_its_own_message() {
    // Technique: a device's own encoding (an NSEC's next name compressed
    // against its owner, as RFC 6762 section 18.14 lets multicast DNS write
    // it). Oracle: section 18.14 and decision 0284 -- the record re-sent
    // keeps its type bitmap and names its next name by a pointer the
    // reflector made into the message it writes, never one into the
    // message it heard; the one reader, which follows a pointer only back,
    // reads it whole.
    let bitmap: &[u8] = &[0, 4, 0x40, 0, 0, 8];
    let mut records = ipp_and_ssh();
    let nsec = record(
        "laser.local",
        120,
        Data::Other {
            kind: TYPE_NSEC,
            data: [name("laser.local").wire(), bitmap].concat(),
        },
    );
    records.push(nsec.clone());
    let heard = Message {
        flags: Flags::default()
            .with(Flag::Response, true)
            .with(Flag::Authoritative, true),
        answers: records,
        ..Message::default()
    }
    .multicast_bytes()
    .expect("a response");
    assert!(
        heard.ends_with(bitmap),
        "the NSEC last, its bitmap at the end"
    );
    assert_eq!(
        heard[heard.len() - bitmap.len() - 2] & 0xC0,
        0xC0,
        "compressed"
    );
    let outcome = reflector()
        .heard("printers", at(PRINTER), &heard, Instant::now())
        .expect("reflected");
    let sent: Vec<&Vec<u8>> = outcome
        .sent
        .iter()
        .filter_map(|sent| match sent {
            Sent::Multicast { network, bytes } if network == "office" => Some(bytes),
            _ => None,
        })
        .collect();
    let read: Vec<Record> = into(&outcome.sent, "office")
        .into_iter()
        .filter(|record| record.kind() == TYPE_NSEC)
        .collect();
    assert_eq!(read, [nsec], "{:?}", outcome.sent);
    let with_nsec = sent
        .iter()
        .find(|bytes| bytes.ends_with(bitmap))
        .expect("the NSEC last in its datagram");
    let pointer = &with_nsec[with_nsec.len() - bitmap.len() - 2..with_nsec.len() - bitmap.len()];
    let to = usize::from(u16::from_be_bytes([pointer[0] & 0x3F, pointer[1]]));
    assert_eq!(pointer[0] & 0xC0, 0xC0, "the next name a pointer");
    assert!(
        to < with_nsec.len() - bitmap.len() - 2,
        "back, into its own message"
    );
    assert_eq!(&with_nsec[to..to + 6], b"\x05laser", "to the name it names");
}

#[test]
fn a_question_goes_to_each_network_its_asker_reaches_and_within_its_own_to_the_host_alone() {
    // Partition (questions of IN, ANY and another class; the
    // unicast-response bit; known answers; a network the asker reaches
    // elsewhere and its own); oracle: research section 5.1 -- into another
    // network the bit cleared (RFC 6762 section 5.4) so that answers come
    // multicast, no known answer (T's records are not S's), only into the
    // announcers of the asker's network -- and decision 0284 (review
    // finding 3): within the asker's own network, by unicast to the host
    // its pair reaches, the bit set, never back to the group.
    let mut reflector = reflector();
    let mut asked = query(
        7,
        vec![
            Question {
                name: name("_ipp._tcp.local"),
                kind: TYPE_PTR,
                class: CLASS_IN | 0x8000,
            },
            Question {
                name: name("laser.local"),
                kind: TYPE_ANY,
                class: 255,
            },
            Question {
                name: name("chaos.local"),
                kind: 16,
                class: 3,
            },
        ],
    );
    asked.answers = service("Desk", "_ipp._tcp", "desk.local", CLIENT, 631);
    let outcome = reflector
        .heard(
            "office",
            at(CLIENT),
            &asked.bytes().expect("a query"),
            Instant::now(),
        )
        .expect("passed on");
    let mut multicast = Vec::new();
    let mut asked_of = Vec::new();
    for sent in &outcome.sent {
        match sent {
            Sent::Multicast { network, bytes } => {
                multicast.push((network.as_str(), message::read(bytes).expect("a query")));
            }
            Sent::Asked { network, to, bytes } => {
                asked_of.push((
                    network.as_str(),
                    *to,
                    message::read(bytes).expect("a query"),
                ));
            }
            Sent::Unicast { .. } => panic!("no answer is due"),
        }
    }
    let asked_as = |unicast: u16| {
        [
            Question {
                name: name("_ipp._tcp.local"),
                kind: TYPE_PTR,
                class: CLASS_IN | unicast,
            },
            Question {
                name: name("laser.local"),
                kind: TYPE_ANY,
                class: 255 | unicast,
            },
        ]
    };
    assert_eq!(multicast.len(), 1, "{:?}", outcome.sent);
    assert_eq!(multicast[0].0, "printers", "into the other network");
    assert_eq!(asked_of.len(), 1, "{:?}", outcome.sent);
    assert_eq!(
        (asked_of[0].0, asked_of[0].1),
        ("office", SocketAddrV4::new(SERVER, PORT)),
        "the host alone"
    );
    for (passed, unicast) in [(&multicast[0].1, 0), (&asked_of[0].2, 0x8000)] {
        assert_eq!(passed.id, 0);
        assert!(!passed.flags.has(Flag::Response));
        assert!(passed.answers.is_empty() && passed.additionals.is_empty());
        assert_eq!(passed.questions, asked_as(unicast));
    }
}

#[test]
fn a_question_from_a_network_that_reaches_none_or_of_nothing_goes_nowhere() {
    // Partition (a network no pair listens on; a query of no question of
    // class IN); oracle: research section 5.1 -- questions go only to the
    // networks the asker reaches.
    let mut reflector = reflector();
    let asked = query(
        1,
        vec![Question {
            name: name("_ipp._tcp.local"),
            kind: TYPE_PTR,
            class: CLASS_IN,
        }],
    );
    let from_printers = reflector
        .heard(
            "printers",
            at(PRINTER),
            &asked.bytes().expect("a query"),
            Instant::now(),
        )
        .expect("heard");
    assert!(from_printers.sent.is_empty(), "printers listens to nothing");
    let nothing = query(
        1,
        vec![Question {
            name: name("chaos.local"),
            kind: 16,
            class: 3,
        }],
    );
    let of_nothing = reflector
        .heard(
            "office",
            at(CLIENT),
            &nothing.bytes().expect("a query"),
            Instant::now(),
        )
        .expect("heard");
    assert!(of_nothing.sent.is_empty(), "no question of class IN or ANY");
}

#[test]
fn only_the_first_questions_of_a_long_query_are_passed_on() {
    // Boundary (MOST_QUESTIONS and one more); oracle: the bound documented
    // on MOST_QUESTIONS.
    let mut reflector = reflector();
    let questions = (0..=MOST_QUESTIONS)
        .map(|index| Question {
            name: name(&format!("host{index}.local")),
            kind: 1,
            class: CLASS_IN,
        })
        .collect();
    let outcome = reflector
        .heard(
            "office",
            at(CLIENT),
            &query(2, questions).bytes().expect("a query"),
            Instant::now(),
        )
        .expect("passed on");
    let Sent::Multicast { bytes, .. } = &outcome.sent[0] else {
        panic!("a question is sent to the group");
    };
    let passed = message::read(bytes).expect("a query");
    assert_eq!(passed.questions.len(), MOST_QUESTIONS);
    assert_eq!(passed.questions[0].name, name("host0.local"));
}

#[test]
fn a_probe_is_never_passed_on() {
    // Partition (a query with an authority section); oracle: RFC 6762
    // section 8.1 -- a probe names the asker's own records, which are not
    // the announcer's to see.
    let mut reflector = reflector();
    let mut probe = query(
        0,
        vec![Question {
            name: name("desk.local"),
            kind: TYPE_ANY,
            class: CLASS_IN,
        }],
    );
    probe.authorities = vec![record("desk.local", 120, Data::Address4(CLIENT))];
    assert_eq!(
        reflector.heard(
            "office",
            at(CLIENT),
            &probe.bytes().expect("a probe"),
            Instant::now()
        ),
        Err(Ignored::Probe)
    );
}

#[test]
fn a_legacy_question_is_answered_by_unicast_as_rfc_6762_asks() {
    // State transition (legacy query waiting, answered, window passed);
    // oracle: RFC 6762 section 6.7 -- the query's id and questions
    // repeated as they were asked, a question of a class not passed on
    // among them, TTL at most 10 s, no cache-flush bit (section 10.2), to
    // the asker's own port.
    let mut reflector = reflector();
    let now = Instant::now();
    let asker = SocketAddrV4::new(CLIENT, 40_000);
    let question = Question {
        name: name("_ipp._tcp.local"),
        kind: TYPE_PTR,
        class: CLASS_IN,
    };
    let chaos = Question {
        name: name("version.local"),
        kind: 16,
        class: 3,
    };
    let legacy = query(0x1234, vec![question.clone(), chaos.clone()]);
    let passed = reflector
        .heard("office", asker, &legacy.bytes().expect("a query"), now)
        .expect("passed on");
    let Some(Sent::Multicast { bytes, .. }) = passed.sent.first() else {
        panic!("{passed:?}");
    };
    assert_eq!(
        message::read(bytes).expect("a query").questions,
        std::slice::from_ref(&question),
        "passed on: of the internet's class alone"
    );
    let records = service("Laser", "_ipp._tcp", "laser.local", PRINTER, 631);
    let outcome = reflector
        .heard("printers", at(PRINTER), &response(records.clone()), now)
        .expect("reflected");
    let unicast: Vec<Message> = outcome
        .sent
        .iter()
        .filter_map(|sent| match sent {
            Sent::Unicast { network, to, bytes } => {
                assert_eq!((network.as_str(), *to), ("office", asker));
                Some(message::read(bytes).expect("an answer"))
            }
            Sent::Multicast { .. } | Sent::Asked { .. } => None,
        })
        .collect();
    assert_eq!(unicast.len(), 1);
    let answer = &unicast[0];
    assert_eq!(answer.id, 0x1234);
    assert_eq!(answer.questions, [question, chaos]);
    assert_eq!(answer.answers.len(), 1, "the PTR asked for");
    assert_eq!(answer.additionals.len(), 3, "its SRV, TXT and address");
    for record in answer.answers.iter().chain(&answer.additionals) {
        assert!(record.ttl <= LEGACY_TTL);
        assert_eq!(record.class, CLASS_IN, "no cache-flush bit");
    }
    let later = reflector
        .heard(
            "printers",
            at(PRINTER),
            &response(records),
            now + LEGACY_WINDOW,
        )
        .expect("reflected");
    assert!(
        later
            .sent
            .iter()
            .all(|sent| matches!(sent, Sent::Multicast { .. })),
        "the window has passed"
    );
}

#[test]
fn a_legacy_answer_fits_one_datagram_and_answers_only_what_was_asked() {
    // Boundary (more additional records than a datagram holds) and
    // partition (records answering no question of the asker's); oracle:
    // RFC 6762 section 6.7 and DATAGRAM.
    let mut reflector = reflector();
    let now = Instant::now();
    let asker = SocketAddrV4::new(CLIENT, 40_001);
    let legacy = query(
        9,
        vec![Question {
            name: name("_ipp._tcp.local"),
            kind: TYPE_PTR,
            class: CLASS_IN,
        }],
    );
    reflector
        .heard("office", asker, &legacy.bytes().expect("a query"), now)
        .expect("passed on");
    let mut records = Vec::new();
    for index in 0..12 {
        let mut service = service(
            &format!("Laser{index}"),
            "_ipp._tcp",
            "laser.local",
            PRINTER,
            631,
        );
        service[2].data = Data::Text(vec![vec![b'x'; 200]]);
        records.extend(service);
    }
    let outcome = reflector
        .heard("printers", at(PRINTER), &response(records), now)
        .expect("reflected");
    let Some(Sent::Unicast { bytes, .. }) = outcome
        .sent
        .iter()
        .find(|sent| matches!(sent, Sent::Unicast { .. }))
    else {
        panic!("an answer to the asker");
    };
    assert!(bytes.len() <= DATAGRAM, "{} bytes", bytes.len());
    let answer = message::read(bytes).expect("an answer");
    assert!(!answer.answers.is_empty(), "the pointers asked for");
    assert!(
        answer
            .answers
            .iter()
            .all(|record| record.kind() == TYPE_PTR)
    );
    let unasked = query(
        10,
        vec![Question {
            name: name("_http._tcp.local"),
            kind: TYPE_PTR,
            class: CLASS_IN,
        }],
    );
    let mut fresh = Reflector::new(printers_and_office(), PORT);
    fresh
        .heard("office", asker, &unasked.bytes().expect("a query"), now)
        .expect("passed on");
    let none = fresh
        .heard(
            "printers",
            at(PRINTER),
            &response(service("Laser", "_ipp._tcp", "laser.local", PRINTER, 631)),
            now,
        )
        .expect("reflected");
    assert!(
        none.sent
            .iter()
            .all(|sent| matches!(sent, Sent::Multicast { .. }))
    );
}

#[test]
fn the_oldest_legacy_question_gives_way_to_a_new_one_beyond_the_bound() {
    // Boundary (MOST_LEGACY waiting, and one more, all of one host);
    // oracle: the bound documented on MOST_LEGACY -- the oldest is dropped
    // -- and AMPLIFICATION's: one host, whichever of its ports, is
    // answered from the oldest query waiting on, within twice the
    // response.
    let mut reflector = reflector();
    let now = Instant::now();
    let asked = query(
        3,
        vec![Question {
            name: name("_ipp._tcp.local"),
            kind: TYPE_PTR,
            class: CLASS_IN,
        }],
    )
    .bytes()
    .expect("a query");
    for port in 0..=u16::try_from(MOST_LEGACY).expect("a port's count") {
        reflector
            .heard(
                "office",
                SocketAddrV4::new(CLIENT, 30_000 + port),
                &asked,
                now,
            )
            .expect("passed on");
    }
    let outcome = reflector
        .heard(
            "printers",
            at(PRINTER),
            &response(service("Laser", "_ipp._tcp", "laser.local", PRINTER, 631)),
            now,
        )
        .expect("reflected");
    let askers: BTreeSet<u16> = outcome
        .sent
        .iter()
        .filter_map(|sent| match sent {
            Sent::Unicast { to, .. } => Some(to.port()),
            Sent::Multicast { .. } | Sent::Asked { .. } => None,
        })
        .collect();
    assert!((1..=AMPLIFICATION).contains(&askers.len()), "{askers:?}");
    assert_eq!(askers.first(), Some(&30_001), "the oldest gave way");
}

#[test]
fn what_is_not_a_client_s_multicast_dns_is_ignored() {
    // Partition of the reasons to ignore; oracle: RFC 6762 sections 6 (a
    // response's source port), 11 (on the link) and 18 (a message), and
    // the reflector's own addresses (no loop).
    let mut reflector = reflector();
    let now = Instant::now();
    let announcement = response(service("Laser", "_ipp._tcp", "laser.local", PRINTER, 631));
    let heard = |reflector: &mut Reflector, network: &str, from: SocketAddrV4, bytes: &[u8]| {
        reflector.heard(network, from, bytes, now).err()
    };
    assert_eq!(
        heard(
            &mut reflector,
            "printers",
            at(Ipv4Addr::new(10, 0, 2, 1)),
            &announcement
        ),
        Some(Ignored::Own)
    );
    assert_eq!(
        heard(
            &mut reflector,
            "printers",
            at(Ipv4Addr::new(10, 0, 1, 1)),
            &announcement
        ),
        Some(Ignored::Own),
        "the router's address on another network"
    );
    let mut table = printers_and_office();
    let partner = Ipv4Addr::new(10, 0, 2, 2);
    table.networks[0].routers = vec![partner];
    assert_eq!(table.networks[0].name.as_str(), "printers");
    assert_eq!(
        heard(
            &mut Reflector::new(table, PORT),
            "printers",
            at(partner),
            &announcement
        ),
        Some(Ignored::Own),
        "its router pair partner's, whose reflector would pass it back"
    );
    assert_eq!(
        heard(
            &mut reflector,
            "printers",
            at(Ipv4Addr::new(192, 168, 9, 9)),
            &announcement
        ),
        Some(Ignored::OffLink)
    );
    assert_eq!(
        heard(
            &mut reflector,
            "printers",
            at(Ipv4Addr::new(10, 0, 2, 255)),
            &announcement
        ),
        Some(Ignored::OffLink),
        "the broadcast address is no client's"
    );
    assert_eq!(
        heard(
            &mut reflector,
            "printers",
            SocketAddrV4::new(PRINTER, 40_000),
            &announcement
        ),
        Some(Ignored::Port)
    );
    assert!(matches!(
        heard(&mut reflector, "printers", at(PRINTER), b"\x00\x01"),
        Some(Ignored::Malformed(_))
    ));
    assert_eq!(
        heard(&mut reflector, "lobby", at(PRINTER), &announcement),
        Some(Ignored::Unknown)
    );
}

#[test]
fn as_it_stops_the_reflector_says_goodbye_to_what_it_passed_and_has_not_expired() {
    // State transition (passed; stopped; expired); oracle: RFC 6762
    // section 10.1 -- a responder that leaves sends goodbyes, TTL 0, for
    // what it announced.
    let mut reflector = reflector();
    let now = Instant::now();
    let records = service("Laser", "_ipp._tcp", "laser.local", PRINTER, 631);
    reflector
        .heard("printers", at(PRINTER), &response(records.clone()), now)
        .expect("reflected");
    let goodbyes = reflector.goodbyes(now + REPEATED_WITHIN);
    let said: BTreeSet<(String, u16, u32)> = into(&goodbyes, "office")
        .iter()
        .map(|record| (record.name.to_string(), record.kind(), record.ttl))
        .collect();
    let expected: BTreeSet<(String, u16, u32)> = records
        .iter()
        .map(|record| (record.name.to_string(), record.kind(), 0))
        .collect();
    assert_eq!(said, expected);
    let expired = now + Duration::from_secs(4_501);
    reflector.expire(expired);
    assert!(reflector.goodbyes(expired).is_empty(), "everything expired");
}

#[test]
fn a_record_expires_at_its_ttl_and_must_be_heard_anew() {
    // State transition (passed, its SRV expired, its TXT alone heard);
    // oracle: RFC 6762 section 10 -- a record lasts its TTL.
    let mut reflector = reflector();
    let now = Instant::now();
    let records = service("Laser", "_ipp._tcp", "laser.local", PRINTER, 631);
    reflector
        .heard("printers", at(PRINTER), &response(records.clone()), now)
        .expect("reflected");
    let later = now + Duration::from_secs(121);
    reflector.expire(later);
    let outcome = reflector
        .heard(
            "printers",
            at(PRINTER),
            &response(vec![records[2].clone()]),
            later,
        )
        .expect("heard");
    assert!(
        outcome.sent.is_empty(),
        "its SRV expired, so its TXT is no kept instance's"
    );
}

#[test]
fn a_service_whose_srv_outlives_its_address_stays_an_instance_its_text_is_passed_for() {
    // State transition (passed, its address expired, its TXT alone heard),
    // the metamorphic twin of the test above: the SRV lasts as long as the
    // TXT here, so what expires is the address alone. Oracle: RFC 6762
    // section 10 -- each record lasts its own TTL, and an instance is known
    // while its SRV is.
    let mut reflector = reflector();
    let now = Instant::now();
    let mut records = service("Laser", "_ipp._tcp", "laser.local", PRINTER, 631);
    records[1].ttl = 4_500;
    reflector
        .heard("printers", at(PRINTER), &response(records.clone()), now)
        .expect("reflected");
    let later = now + Duration::from_secs(121);
    reflector.expire(later);
    let outcome = reflector
        .heard(
            "printers",
            at(PRINTER),
            &response(vec![records[2].clone()]),
            later,
        )
        .expect("heard");
    assert_eq!(
        into(&outcome.sent, "office"),
        [records[2].clone()],
        "its SRV lasts, so its TXT is a kept instance's"
    );
}

#[test]
fn a_service_s_transport_is_its_name_s_and_its_port_is_allowed_by_it_alone() {
    // Equivalence partitioning of an instance's transport label (RFC 6763
    // section 7): `_udp`, `_tcp`, neither -- against a pair reaching UDP's
    // 5060 alone. Oracle: decision 0284 -- an SRV is kept where its port of
    // the service's transport is allowed.
    let mut table = printers_and_office();
    table.pairs[0].reach[0].ports = Ports::Listed(BTreeSet::from([Port {
        transport: Transport::Udp,
        number: 5060,
    }]));
    let mut reflector = Reflector::new(table, PORT);
    let now = Instant::now();
    for (kind, passed) in [
        ("_sip._udp", true),
        ("_sip._tcp", false),
        ("_sip._sctp", false),
    ] {
        let records = service("Phone", kind, "phone.local", PRINTER, 5060);
        let outcome = reflector
            .heard("printers", at(PRINTER), &response(records.clone()), now)
            .expect("heard");
        let srv_passed = into(&outcome.sent, "office").contains(&records[1]);
        assert_eq!(srv_passed, passed, "{kind}");
    }
}

#[test]
fn a_legacy_answer_of_more_pointers_than_a_datagram_holds_keeps_the_first_that_fit() {
    // Boundary: the answers alone longer than DATAGRAM, each a pointer to
    // an instance of a 60-byte name. Oracle: RFC 6762 section 6.7 -- a
    // legacy question is answered in one datagram -- and DATAGRAM.
    let mut reflector = reflector();
    let now = Instant::now();
    let asker = SocketAddrV4::new(CLIENT, 40_001);
    let legacy = query(
        11,
        vec![Question {
            name: name("_ipp._tcp.local"),
            kind: TYPE_PTR,
            class: CLASS_IN,
        }],
    );
    reflector
        .heard("office", asker, &legacy.bytes().expect("a query"), now)
        .expect("passed on");
    let mut pointers = Vec::new();
    let mut records = Vec::new();
    for index in 0..20 {
        let service = service(
            &format!("{index:0>60}"),
            "_ipp._tcp",
            "laser.local",
            PRINTER,
            631,
        );
        pointers.push(service[0].clone());
        records.extend(service);
    }
    let outcome = reflector
        .heard("printers", at(PRINTER), &response(records), now)
        .expect("reflected");
    let Some(Sent::Unicast { bytes, .. }) = outcome
        .sent
        .iter()
        .find(|sent| matches!(sent, Sent::Unicast { .. }))
    else {
        panic!("an answer to the asker");
    };
    assert!(bytes.len() <= DATAGRAM, "{} bytes", bytes.len());
    let answer = message::read(bytes).expect("an answer");
    let names: Vec<&Name> = answer.answers.iter().map(|record| &record.name).collect();
    assert!(
        !names.is_empty() && names.len() < pointers.len(),
        "{} of {} pointers",
        names.len(),
        pointers.len()
    );
    assert!(
        answer
            .answers
            .iter()
            .zip(&pointers)
            .all(|(answered, pointer)| answered.data == pointer.data),
        "the first pointers, in order"
    );
}

#[test]
fn responses_are_cut_into_datagrams_and_a_record_no_message_holds_is_left_out() {
    // Boundary (DATAGRAM, a record longer than it, a record longer than
    // LONGEST); oracle: RFC 6762 section 17 and the bounds documented.
    let long_text = |bytes: usize| {
        record(
            "Laser._ipp._tcp.local",
            120,
            Data::Text(vec![vec![b'x'; 255]; bytes / 256]),
        )
    };
    // Each about 23 bytes, its name's own label and a pointer to `local`.
    let small: Vec<Record> = (0..120)
        .map(|index| record(&format!("host{index}.local"), 120, Data::Address4(PRINTER)))
        .collect();
    let messages = mdns::responses(&small[..80], &small[80..], Allowance::own()).datagrams;
    assert!(messages.len() > 1);
    let mut read = Vec::new();
    for bytes in &messages {
        assert!(bytes.len() <= DATAGRAM);
        let message = message::read(bytes).expect("a response");
        read.extend(message.answers);
        read.extend(message.additionals);
    }
    assert_eq!(read, small, "every record, in order");
    let alone = mdns::responses(
        &[small[0].clone(), long_text(4_000), small[1].clone()],
        &[],
        Allowance::own(),
    )
    .datagrams;
    assert_eq!(alone.len(), 3);
    assert!(alone[1].len() > DATAGRAM && alone[1].len() <= LONGEST);
    let left_out =
        mdns::responses(&[long_text(9_500)], &[small[0].clone()], Allowance::own()).datagrams;
    assert_eq!(left_out.len(), 1);
    assert_eq!(
        message::read(&left_out[0]).expect("a response").additionals,
        [small[0].clone()]
    );
}

#[test]
fn the_pairs_together_pass_no_more_than_the_bound_of_records() {
    // Boundary (MOST_PASSED records remembered, then one more, by the same
    // pair and by another); oracle: the bound documented on MOST_PASSED --
    // every pair's together, memory no announcer can grow however many
    // pairs the table has -- and its end once what was passed expired.
    let mut reflector = reflector();
    let now = Instant::now();
    reflector
        .heard(
            "printers",
            at(PRINTER),
            &response(vec![record("laser.local", 4_500, Data::Address4(PRINTER))]),
            now,
        )
        .expect("learnt");
    let srv = |index: usize| {
        record(
            &format!("L{index}._ipp._tcp.local"),
            4_500,
            Data::Service {
                priority: 0,
                weight: 0,
                port: 631,
                target: name("laser.local"),
            },
        )
    };
    let mut passed = 0;
    for chunk in (0..MOST_PASSED).collect::<Vec<_>>().chunks(32) {
        let outcome = reflector
            .heard(
                "printers",
                at(PRINTER),
                &response(chunk.iter().map(|index| srv(*index)).collect()),
                now,
            )
            .expect("reflected");
        passed += into(&outcome.sent, "office").len();
    }
    assert_eq!(passed, MOST_PASSED);
    let beyond = reflector
        .heard(
            "printers",
            at(PRINTER),
            &response(vec![srv(MOST_PASSED)]),
            now,
        )
        .expect("heard");
    assert!(beyond.sent.is_empty(), "beyond the bound");
    let server = |now: Instant, reflector: &mut Reflector| {
        let records = service("Files", "_smb._tcp", "nas.local", SERVER, 445);
        let outcome = reflector
            .heard("office", at(SERVER), &response(records), now)
            .expect("heard");
        into(&outcome.sent, "office").len()
    };
    assert_eq!(server(now, &mut reflector), 0, "another pair beyond it too");
    let later = now + Duration::from_secs(4_501);
    reflector.expire(later);
    assert_eq!(server(later, &mut reflector), 4, "room again");
}

#[test]
fn a_qm_answer_within_a_network_with_no_room_left_is_withheld_and_counted() {
    // Boundary (another pair holding MOST_PASSED records, then a host's
    // answer within office to a QM asker); oracle: the bound documented on
    // MOST_PASSED, every pair's together, and Outcome::withheld's own
    // words -- a record with no room left to remember it as multicast is
    // held back and counted, never dropped unsaid.
    let mut reflector = reflector();
    let now = Instant::now();
    reflector
        .heard(
            "printers",
            at(PRINTER),
            &response(vec![record("laser.local", 4_500, Data::Address4(PRINTER))]),
            now,
        )
        .expect("learnt");
    for chunk in (0..MOST_PASSED).collect::<Vec<_>>().chunks(32) {
        let records = chunk
            .iter()
            .map(|index| {
                record(
                    &format!("L{index}._ipp._tcp.local"),
                    4_500,
                    Data::Service {
                        priority: 0,
                        weight: 0,
                        port: 631,
                        target: name("laser.local"),
                    },
                )
            })
            .collect();
        reflector
            .heard("printers", at(PRINTER), &response(records), now)
            .expect("reflected");
    }
    let asked = query(
        9,
        vec![Question {
            name: name("_smb._tcp.local"),
            kind: TYPE_PTR,
            class: CLASS_IN,
        }],
    )
    .bytes()
    .expect("a query");
    reflector
        .heard("office", at(CLIENT), &asked, now)
        .expect("asked");
    let files = service("Files", "_smb._tcp", "server.local", SERVER, 445);
    let answered = reflector
        .heard_directly_within("office", at(SERVER), &response(files), usize::MAX, now)
        .expect("answered");
    assert!(
        into(&answered.sent, "office").is_empty(),
        "no room to remember it as multicast: {:?}",
        answered.sent
    );
    assert_eq!(answered.withheld, 4, "each record counted as withheld");
}

#[test]
fn a_question_past_the_budget_of_bytes_goes_nowhere_and_is_counted_for_each_place() {
    // Verifies: REQ-NET-865. Technique: boundary -- a question asked within
    // office, which goes to printers' group and to office's server, with
    // no byte of the budget left. Oracle: the budget's rule -- what it
    // does not hold is not sent, and is counted for each place it would
    // have gone to.
    let mut reflector = reflector();
    let asked = query(
        3,
        vec![Question {
            name: name("_smb._tcp.local"),
            kind: TYPE_PTR,
            class: CLASS_IN,
        }],
    )
    .bytes()
    .expect("a query");
    let outcome = reflector
        .heard_within("office", at(CLIENT), &asked, 0, Instant::now())
        .expect("heard");
    assert_eq!(
        (outcome.sent.len(), outcome.over_bytes),
        (0, 2),
        "{outcome:?}"
    );
}

#[test]
fn a_unicast_answer_past_the_budget_of_bytes_is_counted_and_not_sent() {
    // Verifies: REQ-NET-865. Technique: boundary -- a host's answer within
    // office to a question asking for a unicast answer (RFC 6762 section
    // 5.4), with 20 bytes of the budget left: a header's twelve, and no
    // record. Oracle: the budget's rule -- an answer that would hold no
    // record is not sent, and the records it was to answer with are
    // counted as past the budget.
    let mut reflector = reflector();
    let now = Instant::now();
    let asked = query(
        9,
        vec![Question {
            name: name("_smb._tcp.local"),
            kind: TYPE_PTR,
            class: CLASS_IN | message::MULTICAST_BIT,
        }],
    )
    .bytes()
    .expect("a query");
    reflector
        .heard("office", at(CLIENT), &asked, now)
        .expect("asked");
    let files = service("Files", "_smb._tcp", "server.local", SERVER, 445);
    let answered = reflector
        .heard_directly_within("office", at(SERVER), &response(files), 20, now)
        .expect("answered");
    assert_eq!(
        (answered.sent.len(), answered.over_bytes),
        (0, 1),
        "the one pointer answering: {answered:?}"
    );
}

#[test]
fn a_unicast_answer_within_a_network_whose_pair_holds_the_bound_is_withheld() {
    // Boundary (office's own pair holding MOST_PASSED records, then a
    // host's answer within office to a question asking for a unicast
    // answer); oracle: the bound documented on MOST_PASSED -- what the
    // pair has no room for is judged withheld for an asker alone too, as
    // it would be multicast, and counted.
    let mut reflector = reflector();
    let now = Instant::now();
    let seed = service("Seed", "_smb._tcp", "server.local", SERVER, 445);
    let mut passed = into(
        &reflector
            .heard("office", at(SERVER), &response(seed), now)
            .expect("passed")
            .sent,
        "office",
    )
    .len();
    for chunk in (passed..MOST_PASSED).collect::<Vec<_>>().chunks(32) {
        let records = chunk
            .iter()
            .map(|index| {
                record(
                    &format!("S{index}._smb._tcp.local"),
                    4_500,
                    Data::Service {
                        priority: 0,
                        weight: 0,
                        port: 445,
                        target: name("server.local"),
                    },
                )
            })
            .collect();
        let outcome = reflector
            .heard("office", at(SERVER), &response(records), now)
            .expect("passed");
        passed += into(&outcome.sent, "office").len();
    }
    assert_eq!(passed, MOST_PASSED);
    let asked = query(
        9,
        vec![Question {
            name: name("_smb._tcp.local"),
            kind: TYPE_PTR,
            class: CLASS_IN | message::MULTICAST_BIT,
        }],
    )
    .bytes()
    .expect("a query");
    reflector
        .heard("office", at(CLIENT), &asked, now)
        .expect("asked");
    let files = service("Files", "_smb._tcp", "files.local", SERVER, 445);
    let answered = reflector
        .heard_directly_within("office", at(SERVER), &response(files), usize::MAX, now)
        .expect("answered");
    assert_eq!(
        (answered.sent.len(), answered.withheld),
        (0, 4),
        "{answered:?}"
    );
}

#[test]
fn a_record_no_datagram_holds_alone_is_never_passed() {
    // Boundary (a TXT record whose message alone is DATAGRAM bytes long,
    // and one byte longer). Oracle: the bound documented on MOST_PASSED --
    // what is remembered is at most a datagram each -- and RFC 6763
    // section 6.1, which keeps a TXT record far below it.
    let header = response(Vec::new()).len();
    let fixed = name("Laser._ipp._tcp.local").wire_length() + 10;
    // Strings of at most 255 bytes, each after its length (RFC 6763
    // section 6.1), filling `length` bytes of data.
    let strings = |length: usize| -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut left = length;
        while left > 0 {
            let taken = left.min(256);
            out.push(vec![b'x'; taken - 1]);
            left -= taken;
        }
        out
    };
    for (extra, passes) in [(0, true), (1, false)] {
        let mut records = ipp_and_ssh();
        let txt = records
            .iter_mut()
            .find(|record| {
                record.kind() == TYPE_TXT && record.name == name("Laser._ipp._tcp.local")
            })
            .expect("the printer's TXT");
        txt.data = Data::Text(strings(DATAGRAM - header - fixed + extra));
        let alone = response(vec![txt.clone()]);
        assert_eq!(alone.len(), DATAGRAM + extra, "{extra}");
        let outcome = reflector()
            .heard("printers", at(PRINTER), &response(records), Instant::now())
            .expect("reflected");
        let passed = into(&outcome.sent, "office")
            .iter()
            .any(|record| record.kind() == TYPE_TXT);
        assert_eq!(passed, passes, "{extra}");
    }
}

#[test]
fn the_names_and_addresses_learnt_are_bounded() {
    // Boundary (MOST_NAMES names, MOST_ADDRESSES addresses of one); oracle:
    // the bounds documented -- a service whose target was not learnt for
    // want of room is withheld.
    let mut reflector = reflector();
    let now = Instant::now();
    let addresses: Vec<Record> = (0..MOST_NAMES)
        .map(|index| record(&format!("h{index}.local"), 4_500, Data::Address4(PRINTER)))
        .collect();
    for chunk in addresses.chunks(64) {
        reflector
            .heard("printers", at(PRINTER), &response(chunk.to_vec()), now)
            .expect("learnt");
    }
    let service_of = |host: &str| {
        record(
            "Late._ipp._tcp.local",
            4_500,
            Data::Service {
                priority: 0,
                weight: 0,
                port: 631,
                target: name(host),
            },
        )
    };
    let unknown = reflector
        .heard(
            "printers",
            at(PRINTER),
            &response(vec![
                record("late.local", 4_500, Data::Address4(PRINTER)),
                service_of("late.local"),
            ]),
            now,
        )
        .expect("heard");
    assert!(
        into(&unknown.sent, "office").is_empty(),
        "no room to learn late.local"
    );
    let many: Vec<Record> = (0..=MOST_ADDRESSES)
        .map(|index| {
            record(
                "h0.local",
                4_500,
                Data::Address4(Ipv4Addr::new(
                    10,
                    0,
                    2,
                    100 + u8::try_from(index).expect("small"),
                )),
            )
        })
        .collect();
    reflector
        .heard("printers", at(PRINTER), &response(many), now)
        .expect("learnt");
    let kept = reflector
        .heard(
            "printers",
            at(PRINTER),
            &response(vec![service_of("h0.local")]),
            now,
        )
        .expect("reflected");
    assert_eq!(into(&kept.sent, "office").len(), 1, "h0.local is known");
}

#[test]
fn a_cache_flush_record_replaces_the_addresses_learnt_and_a_goodbye_forgets_one() {
    // State transition of the addresses learnt; oracle: RFC 6762 sections
    // 10.1 (goodbye) and 10.2 (cache flush).
    let mut reflector = reflector();
    let now = Instant::now();
    let other = Ipv4Addr::new(10, 0, 2, 6);
    let srv = record(
        "Laser._ipp._tcp.local",
        120,
        Data::Service {
            priority: 0,
            weight: 0,
            port: 631,
            target: name("laser.local"),
        },
    );
    reflector
        .heard(
            "printers",
            at(PRINTER),
            &response(vec![record("laser.local", 120, Data::Address4(other))]),
            now,
        )
        .expect("learnt");
    reflector
        .heard(
            "printers",
            at(PRINTER),
            &response(vec![record("laser.local", 0, Data::Address4(other))]),
            now,
        )
        .expect("forgotten");
    let forgotten = reflector
        .heard("printers", at(PRINTER), &response(vec![srv.clone()]), now)
        .expect("heard");
    assert!(forgotten.sent.is_empty(), "its only address said goodbye");
    reflector
        .heard(
            "printers",
            at(PRINTER),
            &response(vec![
                record("laser.local", 120, Data::Address4(other)),
                flushed(record("laser.local", 120, Data::Address4(PRINTER))),
            ]),
            now,
        )
        .expect("learnt");
    let kept = reflector
        .heard("printers", at(PRINTER), &response(vec![srv]), now)
        .expect("reflected");
    assert_eq!(into(&kept.sent, "office").len(), 1);
}

#[test]
fn a_cache_flush_keeps_the_addresses_its_own_message_says() {
    // State transition (two flushed addresses of one name in one message,
    // one said goodbye to; then one flushed alone in a later message, the
    // other said goodbye to). Oracle: RFC 6762 section 10.2 -- a flush
    // keeps what came with it, and removes what came before -- and the
    // documented rule that an SRV passes while its target has an address.
    let other = Ipv4Addr::new(10, 0, 2, 6);
    let srv = record(
        "Laser._ipp._tcp.local",
        120,
        Data::Service {
            priority: 0,
            weight: 0,
            port: 631,
            target: name("laser.local"),
        },
    );
    let address = |at: Ipv4Addr, ttl: u32| flushed(record("laser.local", ttl, Data::Address4(at)));
    let now = Instant::now();
    let mut reflector = reflector();
    let mut hear = |records: Vec<Record>| {
        reflector
            .heard("printers", at(PRINTER), &response(records), now)
            .expect("heard")
    };
    hear(vec![address(PRINTER, 120), address(other, 120)]);
    hear(vec![address(PRINTER, 0)]);
    let kept = hear(vec![srv.clone()]);
    assert_eq!(
        into(&kept.sent, "office").len(),
        1,
        "the other address stayed"
    );
    hear(vec![address(PRINTER, 120)]);
    hear(vec![address(PRINTER, 0)]);
    let withheld = hear(vec![srv]);
    assert!(
        withheld.sent.is_empty(),
        "the later flush removed the other address: {:?}",
        withheld.sent
    );
}

/// The address on `printers` of host `host` of the property: one of
/// four, beside the router's.
fn host_at(host: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 2, 10 + host)
}

/// One reach of a generated pair: any client or one of the property's
/// hosts, every port or a few of a small vocabulary.
fn a_reach() -> impl Strategy<Value = Reach> {
    let ports = prop_oneof![
        Just(Ports::Every),
        prop::collection::btree_set(
            (any::<bool>(), prop::sample::select(vec![22_u16, 445, 631])).prop_map(
                |(udp, number)| Port {
                    transport: if udp { Transport::Udp } else { Transport::Tcp },
                    number,
                }
            ),
            1..4
        )
        .prop_map(Ports::Listed),
    ];
    (prop::option::of(0_u8..4), ports).prop_map(|(host, ports)| Reach {
        host: host.map(host_at),
        ports,
    })
}

/// One generated service: its host, its port, and whether it is over UDP.
fn a_service() -> impl Strategy<Value = (u8, u16, bool)> {
    (
        0_u8..4,
        prop::sample::select(vec![22_u16, 445, 631]),
        any::<bool>(),
    )
}

/// One record of a small vocabulary, for the property below.
fn a_record() -> impl Strategy<Value = Record> {
    let hosts = prop::sample::select(vec!["a.local", "b.local", "c.local"]);
    let instances = prop::sample::select(vec![
        "One._ipp._tcp.local",
        "Two._ssh._tcp.local",
        "Three._smb._tcp.local",
        "Four._x._udp.local",
    ]);
    let ttl = prop::sample::select(vec![0_u32, 120]);
    prop_oneof![
        (hosts.clone(), 1_u8..12, ttl.clone()).prop_map(|(host, last, ttl)| record(
            host,
            ttl,
            Data::Address4(Ipv4Addr::new(10, 0, 2, last))
        )),
        (
            instances.clone(),
            hosts,
            prop::sample::select(vec![22_u16, 445, 631, 5_000]),
            ttl.clone()
        )
            .prop_map(|(instance, host, port, ttl)| record(
                instance,
                ttl,
                Data::Service {
                    priority: 0,
                    weight: 0,
                    port,
                    target: name(host)
                }
            )),
        (instances.clone(), ttl.clone()).prop_map(|(instance, ttl)| record(
            instance,
            ttl,
            Data::Text(vec![b"k=v".to_vec()])
        )),
        (instances, ttl).prop_map(|(instance, ttl)| {
            let full = name(instance);
            let kind = full.parent().expect("a type").to_string();
            record(&kind, ttl, Data::Pointer(full))
        }),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn reflected_records_are_always_within_the_reachable_set(
        messages in prop::collection::vec(prop::collection::vec(a_record(), 1..8), 1..6)
    ) {
        // Property (invariant of research section 5.1, "a device sees an
        // announcement only if it may reach what is announced"); oracle:
        // a model of what printers -> office allows -- tcp/631 at any
        // client address of printers -- over every address heard so far.
        let mut reflector = Reflector::new(printers_and_office(), PORT);
        let now = Instant::now();
        let mut heard_addresses: Vec<(Name, Ipv4Addr)> = Vec::new();
        for records in messages {
            for record in &records {
                if let Data::Address4(address) = record.data {
                    heard_addresses.push((record.name.clone(), address));
                }
            }
            let outcome = reflector
                .heard("printers", at(PRINTER), &response(records), now)
                .expect("heard");
            for sent in &outcome.sent {
                let Sent::Multicast { network, .. } = sent else {
                    return Err(TestCaseError::fail("no legacy query waits"));
                };
                prop_assert_eq!(network.as_str(), "office");
            }
            for record in into(&outcome.sent, "office") {
                if record.ttl == 0 {
                    continue;
                }
                if let Data::Service { port, target, .. } = &record.data {
                    prop_assert_eq!(*port, 631);
                    prop_assert!(record.name.to_string().contains("._tcp."));
                    prop_assert!(heard_addresses.iter().any(|(host, _)| host == target));
                }
                if let Data::Address4(address) = record.data {
                    prop_assert!(address.octets()[..3] == [10, 0, 2] && address.octets()[3] != 1);
                }
            }
        }
    }

    #[test]
    fn the_records_reflected_are_exactly_those_of_the_services_the_listener_may_reach(
        reach in prop::collection::vec(a_reach(), 1..4),
        services in prop::collection::vec(a_service(), 1..8),
    ) {
        // Property (research section 5.1 both ways: what is reflected is
        // allowed, and what is allowed is reflected), over generated
        // reaches -- any client or one host, every port or a few -- and
        // generated services, each announced whole in one response.
        // Oracle: a model written here from the definitions -- a service
        // reaches the listener where one reach names its host or none and
        // its port or every port; its PTR, SRV and TXT and its host's
        // address then pass, and nothing else -- and the pair's one way:
        // the same response heard on the listener passes nothing back.
        let table = Table {
            search_port: 61_900,
            networks: vec![network("printers", 2), network("office", 1)],
            pairs: vec![Pair {
                announcer: "printers".to_owned(),
                listener: "office".to_owned(),
                reach: reach.clone(),
            }],
        };
        let mut reflector = Reflector::new(table, PORT);
        // Each host announces its own services, and its address once.
        let mut by_host: BTreeMap<u8, Vec<Record>> = BTreeMap::new();
        for (index, (host, number, udp)) in services.iter().enumerate() {
            let kind = if *udp { "_svc._udp" } else { "_svc._tcp" };
            let announced = by_host.entry(*host).or_default();
            let first = announced.is_empty();
            announced.extend(
                service(&format!("S{index}"), kind, &format!("h{host}.local"), host_at(*host), *number)
                    .into_iter()
                    .filter(|record| record.kind() != TYPE_A || first),
            );
        }
        let allowed = |host: u8, number: u16, udp: bool| {
            reach.iter().any(|one| {
                one.host.is_none_or(|only| only == host_at(host))
                    && match &one.ports {
                        Ports::Every => true,
                        Ports::Listed(listed) => listed.contains(&Port {
                            transport: if udp { Transport::Udp } else { Transport::Tcp },
                            number,
                        }),
                    }
            })
        };
        let mut expected = BTreeSet::new();
        for (index, (host, number, udp)) in services.iter().enumerate() {
            if !allowed(*host, *number, *udp) {
                continue;
            }
            let kind = if *udp { "_svc._udp" } else { "_svc._tcp" };
            let instance = format!("S{index}.{kind}.local");
            expected.insert((format!("{kind}.local"), TYPE_PTR));
            expected.insert((instance.clone(), TYPE_SRV));
            expected.insert((instance, TYPE_TXT));
            expected.insert((format!("h{host}.local"), TYPE_A));
        }
        let now = Instant::now();
        let mut reflected = BTreeSet::new();
        for (host, records) in &by_host {
            let outcome = reflector
                .heard("printers", at(host_at(*host)), &response(records.clone()), now)
                .expect("heard");
            reflected.extend(names_of(&into(&outcome.sent, "office")));
            let back = reflector
                .heard("office", at(CLIENT), &response(records.clone()), now)
                .expect("heard");
            prop_assert!(back.sent.is_empty(), "{:?}", back.sent);
        }
        prop_assert_eq!(reflected, expected);
    }

    #[test]
    fn nothing_from_the_router_s_own_address_is_ever_reflected(
        records in prop::collection::vec(a_record(), 1..8),
        own in prop::sample::select(vec![
            Ipv4Addr::new(10, 0, 1, 1),
            Ipv4Addr::new(10, 0, 2, 1),
            Ipv4Addr::new(10, 0, 3, 1),
        ]),
        network in prop::sample::select(vec!["printers", "office", "guests"]),
    ) {
        // Property (no loop: a reflected packet is never reflected again,
        // research section 5.1); oracle: what the router sends has its own
        // address as its source, and is ignored wherever it is heard.
        let mut reflector = Reflector::new(printers_and_office(), PORT);
        prop_assert_eq!(
            reflector.heard(network, at(own), &response(records), Instant::now()),
            Err(Ignored::Own)
        );
    }
}

/// `records` as their goodbyes (RFC 6762 section 10.1): each with TTL 0.
fn goodbyes_of(records: &[Record]) -> Vec<Record> {
    records
        .iter()
        .map(|record| Record {
            ttl: 0,
            ..record.clone()
        })
        .collect()
}

#[test]
fn a_name_claimed_on_the_listener_is_passed_into_it_from_no_other_network() {
    // Technique: state transition (a name claimed on office by a response
    // and by a probe; the claim's TTL ending) over a partition of what
    // printers announces (the claimed name's address, the records of other
    // names) and of pairs (into office from printers, within office).
    // Oracle: decision 0284 as amended (review finding 1) -- a name a
    // responder on T has claimed is withheld from T when it comes from
    // elsewhere, for as long as the claim's TTL; RFC 6762 section 8.1, a
    // probe's authority records name what is being claimed.
    let mut reflector = reflector();
    let now = Instant::now();
    let own = flushed(record("laser.local", 120, Data::Address4(CLIENT)));
    reflector
        .heard("office", at(CLIENT), &response(vec![own]), now)
        .expect("heard");
    let laser = service("Laser", "_ipp._tcp", "laser.local", PRINTER, 631);
    let outcome = reflector
        .heard("printers", at(PRINTER), &response(laser.clone()), now)
        .expect("heard");
    let passed = names_of(&into(&outcome.sent, "office"));
    assert!(
        !passed.contains(&("laser.local".to_owned(), TYPE_A)),
        "claimed: {passed:?}"
    );
    assert!(passed.contains(&("Laser._ipp._tcp.local".to_owned(), TYPE_SRV)));
    assert_eq!(outcome.withheld, 1, "the claimed name's address alone");
    // A probe claims what it names before any response says it.
    let mut probe = query(
        0,
        vec![Question {
            name: name("desk.local"),
            kind: TYPE_ANY,
            class: CLASS_IN,
        }],
    );
    probe.authorities = vec![record("desk.local", 120, Data::Address4(CLIENT))];
    assert_eq!(
        reflector.heard("office", at(CLIENT), &probe.bytes().expect("a probe"), now),
        Err(Ignored::Probe)
    );
    let desk = service("Desk", "_ipp._tcp", "desk.local", PRINTER, 631);
    let outcome = reflector
        .heard("printers", at(PRINTER), &response(desk), now)
        .expect("heard");
    assert!(
        !names_of(&into(&outcome.sent, "office")).contains(&("desk.local".to_owned(), TYPE_A)),
        "claimed by a probe"
    );
    // Within office, its own host's names are its own.
    let files = service("Files", "_smb._tcp", "server.local", SERVER, 445);
    let outcome = reflector
        .heard("office", at(SERVER), &response(files), now)
        .expect("heard");
    assert!(
        names_of(&into(&outcome.sent, "office")).contains(&("server.local".to_owned(), TYPE_A)),
        "claimed by the host itself, within its network"
    );
    // The claim ends with its TTL.
    let past_its_ttl = now + Duration::from_secs(121);
    reflector.expire(past_its_ttl);
    let outcome = reflector
        .heard("printers", at(PRINTER), &response(laser), past_its_ttl)
        .expect("heard");
    assert!(
        names_of(&into(&outcome.sent, "office")).contains(&("laser.local".to_owned(), TYPE_A)),
        "no longer claimed"
    );
}

#[test]
fn while_a_network_s_claims_find_no_room_nothing_from_elsewhere_passes_into_it() {
    // Technique: boundary value -- as many names claimed on office as are
    // remembered, and one more -- and state transition (the claim that
    // found no room ending). Oracle: decision 0284 as amended (review
    // finding 1): the claims are bounded, and what is not known never
    // passes for unclaimed.
    let mut reflector = reflector();
    let now = Instant::now();
    let names: Vec<usize> = (0..mdns::MOST_CLAIMED).collect();
    for chunk in names.chunks(64) {
        let claims = chunk
            .iter()
            .map(|index| {
                flushed(record(
                    &format!("n{index}.local"),
                    120,
                    Data::Address4(CLIENT),
                ))
            })
            .collect();
        reflector
            .heard("office", at(CLIENT), &response(claims), now)
            .expect("heard");
    }
    let passes = |reflector: &mut Reflector, instance: &str, at_time: Instant| {
        let outcome = reflector
            .heard(
                "printers",
                at(PRINTER),
                &response(service(instance, "_ipp._tcp", "laser.local", PRINTER, 631)),
                at_time,
            )
            .expect("heard");
        into(&outcome.sent, "office").len()
    };
    assert_eq!(passes(&mut reflector, "One", now), 4, "at the bound");
    let one_more = flushed(record("extra.local", 60, Data::Address4(CLIENT)));
    reflector
        .heard("office", at(CLIENT), &response(vec![one_more]), now)
        .expect("heard");
    assert_eq!(passes(&mut reflector, "Two", now), 0, "past the bound");
    let later = now + Duration::from_secs(61);
    reflector.expire(later);
    assert_eq!(
        passes(&mut reflector, "Three", later),
        4,
        "the claim that found no room ended"
    );
}

#[test]
fn a_server_s_reach_passes_only_what_the_server_says_of_itself() {
    // Technique: error guessing -- another client of office announcing the
    // server's service and address, and its goodbye -- and state transition
    // (passed by the server, said goodbye to by another, by the server).
    // Oracle: decision 0284 (review finding 2): a reach of one host admits
    // what that host says of itself alone, its leaving too.
    let mut reflector = reflector();
    let now = Instant::now();
    let files = service("Files", "_smb._tcp", "server.local", SERVER, 445);
    let spoken_for = reflector
        .heard("office", at(CLIENT), &response(files.clone()), now)
        .expect("heard");
    assert!(into(&spoken_for.sent, "office").is_empty(), "spoken for");
    let said = reflector
        .heard("office", at(SERVER), &response(files.clone()), now)
        .expect("heard");
    assert_eq!(into(&said.sent, "office").len(), 4, "said by itself");
    let gone = goodbyes_of(&files);
    // A second on: a goodbye within the second of its record's multicast
    // may not be multicast (RFC 6762 section 6).
    let later = now + REPEATED_WITHIN;
    let forged = reflector
        .heard("office", at(CLIENT), &response(gone.clone()), later)
        .expect("heard");
    assert!(
        into(&forged.sent, "office").is_empty(),
        "a goodbye spoken for"
    );
    let left = reflector
        .heard("office", at(SERVER), &response(gone), later)
        .expect("heard");
    assert_eq!(into(&left.sent, "office").len(), 4, "its own goodbye");
    assert!(
        reflector.goodbyes(later + REPEATED_WITHIN).is_empty(),
        "nothing left to say"
    );
}

#[test]
fn a_shared_record_is_said_goodbye_to_by_the_last_of_its_senders_alone() {
    // Technique: state transition (a service type's enumeration said by
    // two printers; its goodbye from the first, from the first again, from
    // the second twice in one message). Oracle: RFC 6763 section 9 -- the
    // enumeration is shared, every responder of the type says it -- and
    // decision 0284: a goodbye passes where its record was passed, from
    // its sender, once none of its senders says it.
    let mut reflector = reflector();
    let now = Instant::now();
    let enumeration = record(
        "_services._dns-sd._udp.local",
        4_500,
        Data::Pointer(name("_ipp._tcp.local")),
    );
    let inkjet = Ipv4Addr::new(10, 0, 2, 6);
    // A second apart: the shared record is not multicast again within one
    // (RFC 6762 section 6).
    let later = now + REPEATED_WITHIN;
    let last = later + REPEATED_WITHIN;
    for (sender, instance, host, at_when) in [
        (PRINTER, "Laser", "laser.local", now),
        (inkjet, "Inkjet", "inkjet.local", later),
    ] {
        let mut records = service(instance, "_ipp._tcp", host, sender, 631);
        records.push(enumeration.clone());
        let outcome = reflector
            .heard("printers", at(sender), &response(records), at_when)
            .expect("heard");
        assert!(
            into(&outcome.sent, "office").contains(&enumeration),
            "{instance}"
        );
    }
    let gone = goodbyes_of(std::slice::from_ref(&enumeration));
    for _ in 0..2 {
        let outcome = reflector
            .heard("printers", at(PRINTER), &response(gone.clone()), last)
            .expect("heard");
        assert!(
            into(&outcome.sent, "office").is_empty(),
            "another still says it"
        );
    }
    let outcome = reflector
        .heard(
            "printers",
            at(inkjet),
            &response([gone.clone(), gone.clone()].concat()),
            last,
        )
        .expect("heard");
    assert_eq!(into(&outcome.sent, "office"), gone, "the last, said once");
}

/// What `sent` holds for the askers of the test of a host's answer within
/// its network: no unicast answer to the QM asker; a unicast response to the QU one (RFC
/// 6762 section 6: id 0, no question, its cache-flush bits); and section
/// 6.7's answer to the legacy one, repeating `asked`.
fn each_unicast_answer_is_its_askers_own(
    sent: &[Sent],
    (multicast_asker, unicast_asker, legacy): (SocketAddrV4, SocketAddrV4, SocketAddrV4),
    asked: &Question,
) {
    let mut to = Vec::new();
    for one in sent {
        if let Sent::Unicast {
            network,
            to: asker,
            bytes,
        } = one
        {
            assert_eq!(network, "office");
            to.push((*asker, message::read(bytes).expect("an answer")));
        }
    }
    assert_eq!(to.len(), 2, "{sent:?}");
    assert!(
        !to.iter().any(|(asker, _)| *asker == multicast_asker),
        "the QM asker hears the multicast"
    );
    let (_, plain) = to
        .iter()
        .find(|(asker, _)| *asker == unicast_asker)
        .expect("the QU asker");
    assert_eq!(
        (plain.id, plain.questions.len()),
        (0, 0),
        "RFC 6762 section 6"
    );
    assert!(
        plain
            .answers
            .iter()
            .chain(&plain.additionals)
            .any(Record::cache_flush)
    );
    let (_, old) = to
        .iter()
        .find(|(asker, _)| *asker == legacy)
        .expect("the legacy asker");
    assert_eq!(
        (old.id, old.questions.clone()),
        (9, vec![asked.clone()]),
        "section 6.7"
    );
    assert!(
        old.answers
            .iter()
            .chain(&old.additionals)
            .all(|record| record.ttl <= LEGACY_TTL && !record.cache_flush())
    );
}

#[test]
fn a_host_s_answer_within_its_network_is_multicast_to_a_qm_asker_and_sent_to_the_others_alone() {
    // Technique: state transition (asked within office by an asker on port
    // 5353 asking for a multicast answer, one asking for a unicast answer,
    // and a legacy one; answered by the host to the machine's own address;
    // the window ending) over a partition of answers (one to the
    // questions, one to none, one of another device's). Oracle: decision
    // 0284 as amended 2026-12-30 (mdnsqm-1 (a)) -- a QM question answered
    // by multicast into the asker's network and remembered as passed, so
    // that its goodbye follows; a QU question (RFC 6762 section 5.4) by a
    // unicast response (section 6: id 0, no question) and a legacy one by
    // section 6.7's answer (its id and question, TTLs of at most 10 s, no
    // cache-flush), each to its asker alone and remembered nowhere.
    let mut reflector = reflector();
    let now = Instant::now();
    let question = |class: u16| Question {
        name: name("_smb._tcp.local"),
        kind: TYPE_PTR,
        class,
    };
    let multicast_asker = at(CLIENT);
    let unicast_asker = at(Ipv4Addr::new(10, 0, 1, 21));
    let legacy = SocketAddrV4::new(CLIENT, 40_000);
    for (asker, class) in [
        (multicast_asker, CLASS_IN),
        (unicast_asker, CLASS_IN | message::MULTICAST_BIT),
        (legacy, CLASS_IN),
    ] {
        let the_query = query(9, vec![question(class)]).bytes().expect("a query");
        let outcome = reflector
            .heard("office", asker, &the_query, now)
            .expect("asked");
        let asked_of: Vec<(&str, SocketAddrV4)> = outcome
            .sent
            .iter()
            .filter_map(|sent| match sent {
                Sent::Asked { network, to, .. } => Some((network.as_str(), *to)),
                Sent::Multicast { .. } | Sent::Unicast { .. } => None,
            })
            .collect();
        assert_eq!(asked_of, [("office", at(SERVER))], "{:?}", outcome.sent);
    }
    let files = service("Files", "_smb._tcp", "server.local", SERVER, 445);
    let other = Ipv4Addr::new(10, 0, 1, 30);
    let spoken_for = reflector
        .heard_directly_within(
            "office",
            at(other),
            &response(files.clone()),
            usize::MAX,
            now,
        )
        .expect("heard");
    assert!(spoken_for.sent.is_empty(), "another device's answer");
    let answered = reflector
        .heard_directly_within(
            "office",
            at(SERVER),
            &response(files.clone()),
            usize::MAX,
            now,
        )
        .expect("answered");
    assert_eq!(
        into(&answered.sent, "office").len(),
        4,
        "multicast into office: {:?}",
        answered.sent
    );
    each_unicast_answer_is_its_askers_own(
        &answered.sent,
        (multicast_asker, unicast_asker, legacy),
        &question(CLASS_IN),
    );
    let again = reflector
        .heard_directly_within(
            "office",
            at(SERVER),
            &response(files.clone()),
            usize::MAX,
            now,
        )
        .expect("answered again");
    assert!(
        into(&again.sent, "office").is_empty(),
        "not multicast again within the second"
    );
    assert_eq!(again.repeated, 4);
    let goodbyes = reflector.goodbyes(now + REPEATED_WITHIN);
    assert_eq!(
        into(&goodbyes, "office").len(),
        4,
        "what was multicast is said goodbye to"
    );
    let printing = service("Print", "_ipp._tcp", "server.local", SERVER, 445);
    let unasked = reflector
        .heard_directly_within("office", at(SERVER), &response(printing), usize::MAX, now)
        .expect("answered");
    assert!(unasked.sent.is_empty(), "an answer to no question asked");
    let after = now + LEGACY_WINDOW;
    reflector.expire(after);
    let late = reflector
        .heard_directly_within("office", at(SERVER), &response(files), usize::MAX, after)
        .expect("answered");
    assert!(late.sent.is_empty(), "the window ended");
}

#[test]
fn what_comes_to_the_machine_s_own_address_but_a_host_s_answer_is_ignored() {
    // Technique: equivalence partitioning of a datagram at the machine's
    // own address: a query, a response from another port, from the
    // router's own address, from beyond the link, on an unknown network,
    // no message, and a response on a network with no pair within it.
    // Oracle: the module's rules -- only the answers to the questions it
    // asked within a network come there.
    let mut reflector = reflector();
    let now = Instant::now();
    let files = response(service("Files", "_smb._tcp", "server.local", SERVER, 445));
    let asked = query(
        1,
        vec![Question {
            name: name("_smb._tcp.local"),
            kind: TYPE_PTR,
            class: CLASS_IN,
        }],
    )
    .bytes()
    .expect("a query");
    for (network, from, bytes, ignored) in [
        ("office", at(SERVER), &asked, Ignored::Misplaced),
        (
            "office",
            SocketAddrV4::new(SERVER, 40_000),
            &files,
            Ignored::Port,
        ),
        (
            "office",
            at(Ipv4Addr::new(10, 0, 1, 1)),
            &files,
            Ignored::Own,
        ),
        ("office", at(PRINTER), &files, Ignored::OffLink),
        ("elsewhere", at(SERVER), &files, Ignored::Unknown),
    ] {
        assert_eq!(
            reflector.heard_directly_within(network, from, bytes, usize::MAX, now),
            Err(ignored)
        );
    }
    assert!(matches!(
        reflector.heard_directly_within("office", at(SERVER), &[0_u8; 3], usize::MAX, now),
        Err(Ignored::Malformed(_))
    ));
    let none_within = reflector
        .heard_directly_within("printers", at(PRINTER), &files, usize::MAX, now)
        .expect("heard");
    assert_eq!((none_within.sent.len(), none_within.withheld), (0, 0));
}

/// A record a responder on printers may say, the name office claims
/// (`claimed.local`) among the names, with or without its cache-flush bit.
fn a_claimable_record() -> impl Strategy<Value = Record> {
    let claimed = prop::sample::select(vec!["claimed.local", "a.local"]);
    prop_oneof![
        a_record(),
        (
            claimed.clone(),
            1_u8..12,
            prop::sample::select(vec![0_u32, 120])
        )
            .prop_map(|(host, last, ttl)| record(
                host,
                ttl,
                Data::Address4(Ipv4Addr::new(10, 0, 2, last))
            )),
        (claimed, prop::sample::select(vec![22_u16, 631])).prop_map(|(host, port)| record(
            "Claimed._ipp._tcp.local",
            120,
            Data::Service {
                priority: 0,
                weight: 0,
                port,
                target: name(host),
            }
        )),
    ]
    .prop_flat_map(|record| (Just(record), any::<bool>()))
    .prop_map(|(record, flush)| if flush { flushed(record) } else { record })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn no_announcement_from_elsewhere_changes_what_a_listener_resolves_for_a_name_claimed_there(
        messages in prop::collection::vec(
            (prop::collection::vec(a_claimable_record(), 1..8), 2_u8..12, 0_u64..120),
            1..8,
        )
    ) {
        // Property (decision 0284 as amended, review finding 1): no
        // sequence of announcements on printers, from any of its devices,
        // with or without the cache-flush bit, of the claimed name or of
        // others, changes what office resolves for a name a responder on
        // office claimed. Oracle: not one record of that name is passed
        // into office while the claim lasts.
        let mut reflector = reflector();
        let now = Instant::now();
        let claim = flushed(record("claimed.local", 4_500, Data::Address4(CLIENT)));
        reflector
            .heard("office", at(CLIENT), &response(vec![claim]), now)
            .expect("heard");
        for (records, last, after) in messages {
            let outcome = reflector
                .heard(
                    "printers",
                    at(Ipv4Addr::new(10, 0, 2, last)),
                    &response(records),
                    now + Duration::from_secs(after),
                )
                .expect("heard");
            for record in into(&outcome.sent, "office") {
                prop_assert_ne!(record.name.clone(), name("claimed.local"), "{:?}", record);
            }
        }
    }
}

/// Whether `sent` conforms as the traffic classification judges a
/// machine's own multicast DNS (`atomos_mdns::link::conforming`, the
/// judgement `traffic:encrypted` asks): from port 5353, to the group or to
/// its peer's port, on the link of the router's three networks.
fn conforms(sent: &Sent) -> Result<(), Nonconforming> {
    let table = printers_and_office();
    let own: Vec<Ipv4Addr> = table
        .networks
        .iter()
        .map(|network| network.address)
        .collect();
    let networks: Vec<(Ipv4Addr, u8)> = table
        .networks
        .iter()
        .map(|network| (network.address, network.prefix))
        .collect();
    let (bytes, way) = match sent {
        Sent::Multicast { bytes, .. } => (bytes, Way::Group { from: PORT }),
        Sent::Unicast { to, bytes, .. } | Sent::Asked { to, bytes, .. } => (
            bytes,
            Way::Unicast {
                from: PORT,
                to: to.port(),
            },
        ),
    };
    conforming(
        &Datagram {
            bytes,
            whole: true,
            way,
        },
        &Link {
            own: &own,
            networks: &networks,
        },
    )
    .map(drop)
}

/// Verifies: STD-SEC-59. Technique: partition. Oracle: specification.
///
/// RFC 6762 sections 3 and 4 as `traffic:encrypted` holds a machine's own
/// multicast DNS to them (archreview-r32 R32-11; review finding 1 of
/// linkclassify): of owner names within `local.`, a reverse name on a
/// network the router provides, one beyond them, an instance and a target
/// beyond `local.`, only those within the zones pass, and every datagram
/// sent conforms as `atomos_mdns::link::conforming` judges it.
#[test]
fn a_record_beyond_the_link_s_zones_is_never_passed_on() {
    let mut reflector = reflector();
    let now = Instant::now();
    let mut records = service("Laser", "_ipp._tcp", "laser.local", PRINTER, 631);
    records.push(record(
        "5.2.0.10.in-addr.arpa",
        120,
        Data::Pointer(name("laser.local")),
    ));
    records.push(record(
        "5.0.0.192.in-addr.arpa",
        120,
        Data::Pointer(name("laser.local")),
    ));
    records.push(record(
        "Laser._ipp._tcp.example.com",
        120,
        Data::Service {
            priority: 0,
            weight: 0,
            port: 631,
            target: name("laser.local"),
        },
    ));
    records.push(record(
        "Wide._ipp._tcp.local",
        120,
        Data::Service {
            priority: 0,
            weight: 0,
            port: 631,
            target: name("laser.example.com"),
        },
    ));
    records.push(record("laser.example.com", 120, Data::Address4(PRINTER)));
    let outcome = reflector
        .heard("printers", at(PRINTER), &response(records), now)
        .expect("reflected");
    for sent in &outcome.sent {
        assert_eq!(conforms(sent), Ok(()), "{sent:?}");
    }
    let passed = names_of(&into(&outcome.sent, "office"));
    assert!(passed.contains(&("5.2.0.10.in-addr.arpa".to_owned(), TYPE_PTR)));
    assert!(passed.contains(&("Laser._ipp._tcp.local".to_owned(), TYPE_SRV)));
    assert!(
        passed.contains(&("Wide._ipp._tcp.local".to_owned(), TYPE_SRV)),
        "an instance of the link's own, whose target's name it says"
    );
    for beyond in [
        "5.0.0.192.in-addr.arpa",
        "Laser._ipp._tcp.example.com",
        "laser.example.com",
    ] {
        assert!(
            !passed.iter().any(|(owner, _)| owner == beyond),
            "{beyond} in {passed:?}"
        );
    }
    assert_eq!(outcome.withheld, 3, "each counted as withheld");
}

/// Verifies: STD-SEC-59. Technique: partition. Oracle: specification.
///
/// RFC 6762 sections 3 and 4 for a question, as for a record, and section
/// 6.7 (a legacy answer repeats its questions as asked): a question beyond
/// the zones goes nowhere, one beside it within them is passed on alone,
/// and a legacy asker of both is answered by no unicast; every datagram
/// sent conforms as `atomos_mdns::link::conforming` judges it.
#[test]
fn a_question_beyond_the_link_s_zones_is_never_passed_on_nor_repeated() {
    let mut reflector = reflector();
    let now = Instant::now();
    let ipp = Question {
        name: name("_ipp._tcp.local"),
        kind: TYPE_PTR,
        class: CLASS_IN,
    };
    let wide = Question {
        name: name("printer.example.com"),
        kind: TYPE_A,
        class: CLASS_IN,
    };
    let only_beyond = query(1, vec![wide.clone()]).bytes().expect("a query");
    let nothing = reflector
        .heard(
            "office",
            SocketAddrV4::new(CLIENT, 40_000),
            &only_beyond,
            now,
        )
        .expect("heard");
    assert_eq!(
        nothing.sent,
        [],
        "the review's failure: a wide-area name asked"
    );
    let both = query(2, vec![ipp.clone(), wide]).bytes().expect("a query");
    let passed_on = reflector
        .heard("office", SocketAddrV4::new(CLIENT, 40_000), &both, now)
        .expect("heard");
    let [
        Sent::Multicast { network, bytes },
        Sent::Asked {
            to, bytes: asked, ..
        },
    ] = passed_on.sent.as_slice()
    else {
        panic!("{passed_on:?}");
    };
    assert_eq!((network.as_str(), *to.ip()), ("printers", SERVER));
    assert_eq!(
        message::read(bytes).expect("a query").questions,
        std::slice::from_ref(&ipp)
    );
    assert_eq!(
        message::read(asked).expect("a query").questions[0].name,
        ipp.name,
        "within the office, to its server alone"
    );
    let answered = reflector
        .heard(
            "printers",
            at(PRINTER),
            &response(service("Laser", "_ipp._tcp", "laser.local", PRINTER, 631)),
            now,
        )
        .expect("reflected");
    assert!(
        answered
            .sent
            .iter()
            .all(|sent| matches!(sent, Sent::Multicast { .. })),
        "no legacy answer: {answered:?}"
    );
    for sent in passed_on.sent.iter().chain(&answered.sent) {
        assert_eq!(conforms(sent), Ok(()), "{sent:?}");
    }
}

/// Verifies: STD-SEC-59. Technique: state-transition. Oracle: specification.
///
/// RFC 6762 section 6.7 within a network that keeps its clients apart
/// (decision 0284), against sections 3 and 4: asked, then answered at the
/// router's own address, a legacy asker of a name beyond the zones is
/// answered by no unicast and an asker not legacy by a unicast response;
/// every datagram sent, the goodbyes too, conforms as
/// `atomos_mdns::link::conforming` judges it.
#[test]
fn within_an_isolated_network_a_legacy_question_beyond_the_zones_is_answered_by_nobody() {
    let mut reflector = reflector();
    let now = Instant::now();
    let within = reflector
        .heard(
            "office",
            SocketAddrV4::new(CLIENT, 40_001),
            &query(
                3,
                vec![
                    Question {
                        name: name("_smb._tcp.local"),
                        kind: TYPE_PTR,
                        class: CLASS_IN,
                    },
                    Question {
                        name: name("files.example.com"),
                        kind: TYPE_A,
                        class: CLASS_IN,
                    },
                ],
            )
            .bytes()
            .expect("a query"),
            now,
        )
        .expect("heard");
    assert!(
        within
            .sent
            .iter()
            .any(|sent| matches!(sent, Sent::Asked { to, .. } if *to.ip() == SERVER)),
        "{within:?}"
    );
    let files = service("Files", "_smb._tcp", "files.local", SERVER, 445);
    let back = reflector
        .heard_directly_within(
            "office",
            at(SERVER),
            &response(files.clone()),
            usize::MAX,
            now,
        )
        .expect("heard");
    assert_eq!(back.sent, [], "the legacy asker is not answered");
    reflector
        .heard(
            "office",
            at(CLIENT),
            &query(
                0,
                vec![Question {
                    name: name("_smb._tcp.local"),
                    kind: TYPE_PTR,
                    class: CLASS_IN,
                }],
            )
            .bytes()
            .expect("a query"),
            now,
        )
        .expect("heard");
    let answer = reflector
        .heard_directly_within("office", at(SERVER), &response(files), usize::MAX, now)
        .expect("heard");
    assert!(
        !into(&answer.sent, "office").is_empty(),
        "a QM asker answered by multicast: {answer:?}"
    );
    for sent in answer
        .sent
        .iter()
        .chain(&within.sent)
        .chain(&reflector.goodbyes(now + REPEATED_WITHIN))
    {
        assert_eq!(conforms(sent), Ok(()), "{sent:?}");
    }
}

/// One name a datagram speaks of: within the link's zones, or beyond them.
fn a_spoken_name() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec![
        "laser.local",
        "files.local",
        "laser.example.com",
        "One._ipp._tcp.local",
        "Two._smb._tcp.local",
        "Wide._ipp._tcp.example.com",
        "_ipp._tcp.local",
        "_smb._tcp.local",
        "_services._dns-sd._udp.local",
        "5.2.0.10.in-addr.arpa",
        "10.1.0.10.in-addr.arpa",
        "5.0.0.192.in-addr.arpa",
        "printer.example.com",
    ])
}

/// One record of any of the types the reflector passes, of a name within
/// the link's zones or beyond them, with or without the cache-flush bit.
fn a_spoken_record() -> impl Strategy<Value = Record> {
    let ttl = prop::sample::select(vec![0_u32, 120]);
    let address = prop::sample::select(vec![PRINTER, SERVER, CLIENT]);
    let data = prop_oneof![
        address.prop_map(Data::Address4),
        (a_spoken_name(), prop::sample::select(vec![445_u16, 631])).prop_map(|(target, port)| {
            Data::Service {
                priority: 0,
                weight: 0,
                port,
                target: name(target),
            }
        }),
        a_spoken_name().prop_map(|pointed| Data::Pointer(name(pointed))),
        Just(Data::Text(vec![b"k=v".to_vec()])),
    ];
    (a_spoken_name(), ttl, data, any::<bool>()).prop_map(|(owner, ttl, data, flush)| {
        let record = record(owner, ttl, data);
        if flush { flushed(record) } else { record }
    })
}

/// One datagram heard: on which network, whether at the router's own
/// address, from whom and which port, and whether a response of records
/// or a query of questions.
fn a_heard_datagram() -> impl Strategy<Value = (&'static str, bool, SocketAddrV4, Vec<u8>, u64)> {
    let network = prop::sample::select(vec!["printers", "office"]);
    let from = (
        prop::sample::select(vec![PRINTER, SERVER, CLIENT]),
        prop::sample::select(vec![PORT, 40_000]),
    )
        .prop_map(|(address, port)| SocketAddrV4::new(address, port));
    let response = prop::collection::vec(a_spoken_record(), 1..8).prop_map(response);
    let asked = (
        any::<u16>(),
        prop::collection::vec((a_spoken_name(), any::<bool>()), 1..4),
    )
        .prop_map(|(id, names)| {
            let questions = names
                .into_iter()
                .map(|(asked, unicast)| Question {
                    name: name(asked),
                    kind: TYPE_ANY,
                    class: if unicast { CLASS_IN | FLUSH } else { CLASS_IN },
                })
                .collect();
            query(id, questions).bytes().expect("a query")
        });
    (
        network,
        any::<bool>(),
        from,
        prop_oneof![response, asked],
        0_u64..3,
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: STD-SEC-59. Technique: property. Oracle: invariant.
    ///
    /// The reflector passes on nothing the classification refuses (review
    /// finding 1 of linkclassify; the coordinator's ruling of 2026-12-24: a
    /// gateway flagged by its own test must not land): whatever its devices
    /// and clients say, of names within the link's zones or beyond them, by
    /// group or at the router's own address, legacy or not, every datagram
    /// it sends -- its goodbyes too -- conforms as
    /// `atomos_mdns::link::conforming` judges it, independent of how the
    /// reflector builds what it sends.
    #[test]
    fn everything_the_reflector_sends_conforms_as_the_traffic_classification_judges_it(
        heard in prop::collection::vec(a_heard_datagram(), 1..12)
    ) {
        let mut reflector = reflector();
        let mut now = Instant::now();
        for (network, directly, from, datagram, after) in heard {
            now += Duration::from_secs(after);
            let outcome = if directly {
                reflector.heard_directly_within(network, from, &datagram, usize::MAX, now)
            } else {
                reflector.heard(network, from, &datagram, now)
            };
            for sent in outcome.map_or_default(|outcome| outcome.sent) {
                prop_assert_eq!(conforms(&sent), Ok(()), "{:?}", sent);
            }
        }
        for sent in reflector.goodbyes(now + REPEATED_WITHIN) {
            prop_assert_eq!(conforms(&sent), Ok(()), "{:?}", sent);
        }
    }
}
