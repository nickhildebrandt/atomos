// SPDX-License-Identifier: Apache-2.0

//! What the mDNS reflector sends for one datagram heard, against the
//! datagram (archreview-r123 R123-7; decision 0284, amended 2026-12-30): at
//! most [`AMPLIFICATION`] times its bytes and its datagrams to any one
//! place, its names compressed as multicast DNS compresses them; and a
//! record multicast into a network at most once a second (RFC 6762 section
//! 6), however often it is heard.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use atomos_dns::message::{CLASS_IN, Data, Flags, Message, Question, Record, TYPE_PTR, TYPE_SRV};
use atomos_dns::name::Name;
use atomos_interface_name::InterfaceName;
use atomos_mdns::browse::PORT;
use atomos_reflect::mdns::{
    AMPLIFICATION, Allowance, DATAGRAM, MOST_PASSED, MOST_QUESTIONS, REPEATED_WITHIN, Reflector,
    Sent, responses,
};
use atomos_reflect::ssdp;
use atomos_reflect::table::{Network, Pair, Port, Ports, Reach, Table, Transport};

/// The printer, on `printers`.
const PRINTER: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 5);

/// A client, on `office`.
const ASKING: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 20);

/// The cache-flush bit of a record's class (RFC 6762 section 10.2).
const UNIQUE: u16 = 0x8000;

/// `printers` announcing into `office`, which may reach IPP's port alone:
/// archreview-r123 F2's table.
fn ipp_from_printers_into_office() -> Table {
    let on = |name: &str, third: u8| Network {
        name: InterfaceName::read(name.as_bytes())
            .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused))),
        address: Ipv4Addr::new(10, 0, third, 1),
        prefix: 24,
        routers: Vec::new(),
    };
    Table {
        search_port: 61_900,
        networks: vec![on("printers", 2), on("office", 1)],
        pairs: vec![Pair {
            announcer: "printers".to_owned(),
            listener: "office".to_owned(),
            reach: vec![Reach {
                host: None,
                ports: Ports::Listed(
                    [Port {
                        transport: Transport::Tcp,
                        number: 631,
                    }]
                    .into(),
                ),
            }],
        }],
    }
}

/// `text` as a name.
fn named(text: &str) -> Name {
    text.parse().expect("a name")
}

/// archreview-r123 F2's response: `services` IPP instances, each its shared
/// PTR and its unique SRV, all on one host whose name is `labels` labels of
/// 63 bytes under `local.`, and the host's address first.
fn printers_answer(labels: usize, services: usize) -> Message {
    let mut host = String::new();
    for label in 0..labels {
        host.push(char::from(
            b'a' + u8::try_from(label).expect("a few labels"),
        ));
        host.push_str(&"h".repeat(62));
        host.push('.');
    }
    host.push_str("local");
    let host = named(&host);
    let kind = named("_ipp._tcp.local");
    let mut answers = vec![Record {
        name: host.clone(),
        class: CLASS_IN | UNIQUE,
        ttl: 120,
        data: Data::Address4(PRINTER),
    }];
    for service in 0..services {
        let instance = named(&format!("p{service}._ipp._tcp.local"));
        answers.push(Record {
            name: kind.clone(),
            class: CLASS_IN,
            ttl: 4_500,
            data: Data::Pointer(instance.clone()),
        });
        answers.push(Record {
            name: instance,
            class: CLASS_IN | UNIQUE,
            ttl: 120,
            data: Data::Service {
                priority: 0,
                weight: 0,
                port: 631,
                target: host.clone(),
            },
        });
    }
    Message {
        flags: Flags::from_bits(0x8400),
        answers,
        ..Message::default()
    }
}

/// The longest of F2's responses on a host of `labels` labels that a
/// responder writes in at most `limit` bytes, its names compressed (RFC
/// 6762 section 18.14), and its records.
fn longest_heard(labels: usize, limit: usize) -> (Vec<u8>, usize) {
    let mut longest = (Vec::new(), 0);
    for services in 1.. {
        let message = printers_answer(labels, services);
        let bytes = message.multicast_bytes().expect("written");
        if bytes.len() > limit {
            break;
        }
        longest = (bytes, message.answers.len());
    }
    longest
}

/// What `sent` holds for each place it goes to: its bytes and datagrams,
/// and the records they carry.
fn by_place(sent: &[Sent]) -> BTreeMap<String, (usize, usize, usize)> {
    let mut places: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    for one in sent {
        let (place, bytes) = match one {
            Sent::Multicast { network, bytes } => (format!("the group on {network}"), bytes),
            Sent::Unicast { to, bytes, .. } | Sent::Asked { to, bytes, .. } => {
                (to.to_string(), bytes)
            }
        };
        assert!(bytes.len() <= DATAGRAM, "{} bytes to {place}", bytes.len());
        let read = atomos_dns::message::read(bytes).expect("a message sent reads");
        let counted = places.entry(place).or_default();
        counted.0 += bytes.len();
        counted.1 += 1;
        counted.2 += read.answers.len() + read.additionals.len();
    }
    places
}

/// Verifies: REQ-NET-864. Technique: boundary -- archreview-r123 F2's two
/// longest inputs, a response of 1,441 bytes in one datagram and one of
/// 8,978 bytes near RFC 6762 section 17's 9,000, on a host whose name is
/// three labels of 63 bytes, which each further datagram must state anew.
/// Oracle: the factor's statement -- to each place at most
/// [`AMPLIFICATION`] times the bytes and the datagrams heard, and every
/// record a responder can say in one datagram passed whole. Before the
/// writer compressed names, the reflector sent 6.50 and 7.29 times them.
#[test]
fn f2_s_responses_pass_whole_within_the_factor_of_their_bytes_and_datagrams() {
    for (limit, length) in [(DATAGRAM, 1_441), (9_000, 8_978)] {
        let (heard, records) = longest_heard(3, limit);
        assert_eq!(
            heard.len(),
            length,
            "F2's input, written as a responder writes it"
        );
        let mut reflector = Reflector::new(ipp_from_printers_into_office(), PORT);
        let outcome = reflector
            .heard(
                "printers",
                SocketAddrV4::new(PRINTER, PORT),
                &heard,
                Instant::now(),
            )
            .expect("reflected");
        let places = by_place(&outcome.sent);
        assert_eq!(
            places.keys().collect::<Vec<_>>(),
            ["the group on office"],
            "{places:?}"
        );
        for (place, (bytes, datagrams, passed)) in &places {
            assert!(
                *bytes <= AMPLIFICATION * heard.len()
                    && *datagrams <= AMPLIFICATION * heard.len().div_ceil(DATAGRAM),
                "{bytes} bytes in {datagrams} datagrams to {place} for {length}"
            );
            assert_eq!(
                (*passed, outcome.amplified),
                (records, 0),
                "every record of {length} bytes passed"
            );
        }
    }
}

/// Verifies: REQ-NET-864. Technique: boundary of the allowance. Oracle:
/// the allowance's statement -- what is packed for a datagram of `n` bytes
/// is at most [`AMPLIFICATION`] times `n` bytes, the records past it left
/// out and counted, and [`Allowance::own`] leaves out none.
#[test]
fn what_is_packed_stops_at_the_allowance_and_counts_what_it_leaves_out() {
    let message = printers_answer(1, 20);
    let records = message.answers.len();
    let whole = responses(&message.answers, &[], Allowance::own());
    assert_eq!((whole.sent.len(), whole.left), (records, 0));
    let written: usize = whole.datagrams.iter().map(Vec::len).sum();
    // Heard as a third of what it writes: the allowance is two thirds.
    let heard = written / 3;
    let cut = responses(&message.answers, &[], Allowance::of(heard));
    let sent: usize = cut.datagrams.iter().map(Vec::len).sum();
    assert!(sent <= AMPLIFICATION * heard, "{sent} of {heard}");
    assert!(
        !cut.sent.is_empty() && cut.left > 0,
        "{} and {}",
        cut.sent.len(),
        cut.left
    );
    assert_eq!(cut.sent.len() + cut.left, records);
    assert_eq!(
        cut.sent,
        message.answers[..cut.sent.len()].iter().collect::<Vec<_>>(),
        "the first records, in order"
    );
}

/// Verifies: REQ-NET-866. Technique: boundary of the second -- one
/// response heard ten times in a second, then once more a second after the
/// first. Oracle: RFC 6762 section 6, "a Multicast DNS responder MUST NOT
/// ... multicast a record on a given interface until at least one second
/// has elapsed since the last time that record was multicast on that
/// particular interface": one copy into the listener, each repeat withheld
/// and counted, and a copy again once the second has passed.
#[test]
fn a_response_heard_ten_times_in_a_second_is_multicast_into_a_network_once() {
    let message = printers_answer(0, 1);
    let heard = message.multicast_bytes().expect("written");
    let records = message.answers.len();
    let mut reflector = Reflector::new(ipp_from_printers_into_office(), PORT);
    let start = Instant::now();
    let mut copies = 0;
    let mut repeated = 0;
    for tenth in 0..10 {
        let outcome = reflector
            .heard(
                "printers",
                SocketAddrV4::new(PRINTER, PORT),
                &heard,
                start + Duration::from_millis(100 * tenth),
            )
            .expect("heard");
        copies += by_place(&outcome.sent)
            .values()
            .map(|(_, _, passed)| passed)
            .sum::<usize>();
        repeated += outcome.repeated;
    }
    assert_eq!((copies, repeated), (records, 9 * records));
    let again = reflector
        .heard(
            "printers",
            SocketAddrV4::new(PRINTER, PORT),
            &heard,
            start + REPEATED_WITHIN,
        )
        .expect("heard");
    assert_eq!(
        (by_place(&again.sent).len(), again.repeated),
        (1, 0),
        "a second after it was multicast"
    );
}

/// A legacy query (RFC 6762 section 6.7) for IPP's printers, of `id`.
fn legacy_query(id: u16) -> Vec<u8> {
    Message {
        id,
        questions: vec![Question {
            name: named("_ipp._tcp.local"),
            kind: TYPE_PTR,
            class: CLASS_IN,
        }],
        ..Message::default()
    }
    .bytes()
    .expect("written")
}

/// The datagrams `sent` sends to `host`, at any of its ports.
fn to_host(sent: &[Sent], host: Ipv4Addr) -> Vec<&Vec<u8>> {
    sent.iter()
        .filter_map(|sent| match sent {
            Sent::Unicast { to, bytes, .. } if *to.ip() == host => Some(bytes),
            _ => None,
        })
        .collect()
}

/// Verifies: REQ-NET-864. Technique: partition of the askers of one host
/// -- legacy queries from three of its ports, then one response heard.
/// Oracle: the factor's statement -- to one host, whichever of its ports,
/// at most [`AMPLIFICATION`] times the response's bytes, the rest counted
/// -- and RFC 6762 section 18.14, "In legacy unicast responses generated
/// to answer legacy queries, name compression MUST NOT be performed on SRV
/// records": the SRV's target written whole in each answer.
#[test]
fn legacy_answers_to_one_host_stay_within_the_factor_and_write_an_srv_s_target_whole() {
    let mut reflector = Reflector::new(ipp_from_printers_into_office(), PORT);
    let now = Instant::now();
    for port in [40_000, 40_001, 40_002] {
        let asked = reflector
            .heard(
                "office",
                SocketAddrV4::new(ASKING, port),
                &legacy_query(port),
                now,
            )
            .expect("asked");
        assert_eq!(by_place(&asked.sent).len(), 1, "passed into printers");
    }
    let message = printers_answer(1, 30);
    let heard = message.multicast_bytes().expect("written");
    let outcome = reflector
        .heard("printers", SocketAddrV4::new(PRINTER, PORT), &heard, now)
        .expect("reflected");
    let answers = to_host(&outcome.sent, ASKING);
    let bytes: usize = answers.iter().map(|answer| answer.len()).sum();
    assert!(
        !answers.is_empty() && bytes <= AMPLIFICATION * heard.len(),
        "{bytes} bytes in {} answers for {}",
        answers.len(),
        heard.len()
    );
    assert!(answers.len() < 3 && outcome.amplified > 0, "{outcome:?}");
    let host = message.answers[0].name.wire();
    for answer in answers {
        let whole = answer.windows(host.len()).filter(|at| *at == host).count();
        let read = atomos_dns::message::read(answer).expect("an answer reads");
        let services = read
            .answers
            .iter()
            .chain(&read.additionals)
            .filter(|record| matches!(record.data, Data::Service { .. }))
            .count();
        assert!(services > 0, "{read:?}");
        // Each SRV's target is the host's name whole -- the address
        // before them may point into the services' type for `local`, but
        // no target into it.
        assert!(
            whole >= services,
            "the SRV's target compressed: {whole} of {services}"
        );
    }
}

/// Verifies: REQ-NET-865. Technique: boundary of what the budget of bytes
/// has left -- none, and a response's worth. Oracle: the engine's rule:
/// what does not fit is left out and counted before anything is
/// remembered as multicast, so that the same response heard again once
/// the budget has bytes passes whole.
#[test]
fn a_response_past_the_budget_is_counted_and_passes_once_the_budget_holds_it() {
    let message = printers_answer(0, 1);
    let heard = message.multicast_bytes().expect("written");
    let mut reflector = Reflector::new(ipp_from_printers_into_office(), PORT);
    let now = Instant::now();
    let from = SocketAddrV4::new(PRINTER, PORT);
    let none = reflector
        .heard_within("printers", from, &heard, 0, now)
        .expect("heard");
    assert_eq!(
        (none.sent.len(), none.over_bytes, none.repeated),
        (0, message.answers.len(), 0)
    );
    let again = reflector
        .heard_within("printers", from, &heard, heard.len() * 2, now)
        .expect("heard");
    assert_eq!(
        (
            by_place(&again.sent)
                .values()
                .map(|(_, _, passed)| *passed)
                .sum::<usize>(),
            again.over_bytes
        ),
        (message.answers.len(), 0),
        "not taken for a repeat"
    );
}

/// Verifies: REQ-NET-864. Technique: boundary -- a query of
/// [`MOST_QUESTIONS`] questions, each a name of 251 bytes sharing no label
/// with another but `local`, about 8,100 bytes heard, more than a datagram
/// of [`DATAGRAM`] holds written again. Oracle: the factor's statement --
/// the query passed on holds the first questions a datagram holds, in
/// their order, and each left out is counted as amplified.
#[test]
fn a_query_no_datagram_holds_whole_is_passed_on_with_its_first_questions() {
    let questions: Vec<Question> = (0..MOST_QUESTIONS)
        .map(|index| {
            let labels: Vec<String> = (0..4)
                .map(|label| format!("q{index:02}l{label}{}", "x".repeat(55)))
                .collect();
            Question {
                name: named(&format!("{}.local", labels.join("."))),
                kind: TYPE_PTR,
                class: CLASS_IN,
            }
        })
        .collect();
    let heard = Message {
        questions: questions.clone(),
        ..Message::default()
    }
    .bytes()
    .expect("written");
    let mut reflector = Reflector::new(ipp_from_printers_into_office(), PORT);
    let outcome = reflector
        .heard(
            "office",
            SocketAddrV4::new(ASKING, PORT),
            &heard,
            Instant::now(),
        )
        .expect("heard");
    let [Sent::Multicast { network, bytes }] = &outcome.sent[..] else {
        panic!("one query passed on: {:?}", outcome.sent);
    };
    assert_eq!(network, "printers");
    assert!(bytes.len() <= DATAGRAM, "{} bytes", bytes.len());
    let passed = atomos_dns::message::read(bytes).expect("a query").questions;
    assert!(
        !passed.is_empty() && passed.len() < MOST_QUESTIONS,
        "{} questions",
        passed.len()
    );
    assert_eq!(passed[..], questions[..passed.len()]);
    assert_eq!(outcome.amplified, MOST_QUESTIONS - passed.len());
}

/// An mDNS response of `answers`.
fn responding(answers: Vec<Record>) -> Vec<u8> {
    Message {
        flags: Flags::from_bits(0x8400),
        answers,
        ..Message::default()
    }
    .multicast_bytes()
    .expect("written")
}

/// The records multicast in `sent`, of every datagram.
fn multicast(sent: &[Sent]) -> Vec<Record> {
    sent.iter()
        .filter_map(|sent| match sent {
            Sent::Multicast { bytes, .. } => Some(bytes),
            Sent::Unicast { .. } | Sent::Asked { .. } => None,
        })
        .flat_map(|bytes| {
            let read = atomos_dns::message::read(bytes).expect("a message sent reads");
            read.answers.into_iter().chain(read.additionals)
        })
        .collect()
}

/// Verifies: REQ-NET-865, REQ-NET-866. Technique: state transition -- a
/// service passed, its SRV's goodbye heard two seconds on with no byte of
/// the budget left, then the reflector stopping. Oracle: decision 0284 as
/// amended 2026-12-30 and the engine's rule (`release`): a goodbye the
/// budget cuts short is counted and not sent, and its record stays
/// passed, so that the goodbye said as the reflector stops names it.
#[test]
fn a_goodbye_past_the_budget_leaves_its_record_to_the_goodbye_said_at_the_stop() {
    let message = printers_answer(0, 1);
    let srv = message.answers[2].clone();
    assert_eq!(srv.kind(), TYPE_SRV);
    let mut reflector = Reflector::new(ipp_from_printers_into_office(), PORT);
    let from = SocketAddrV4::new(PRINTER, PORT);
    let start = Instant::now();
    let passed = reflector
        .heard(
            "printers",
            from,
            &message.multicast_bytes().expect("written"),
            start,
        )
        .expect("heard");
    assert_eq!(multicast(&passed.sent).len(), message.answers.len());
    let later = start + 2 * REPEATED_WITHIN;
    let goodbye = responding(vec![Record {
        ttl: 0,
        ..srv.clone()
    }]);
    let cut = reflector
        .heard_within("printers", from, &goodbye, 0, later)
        .expect("heard");
    assert_eq!((cut.sent.len(), cut.over_bytes), (0, 1), "{cut:?}");
    let said = multicast(&reflector.goodbyes(later));
    assert!(
        said.iter()
            .any(|record| record.name == srv.name && record.kind() == TYPE_SRV && record.ttl == 0),
        "{said:?}"
    );
}

/// Verifies: REQ-NET-866. Technique: boundary -- [`MOST_PASSED`] records
/// multicast into office, their goodbyes multicast there a second and more
/// on, which frees the passed table and fills the table of what was
/// multicast within the second; then a new record, at once and a second
/// later. Oracle: the bound documented on [`MOST_PASSED`] for both tables
/// -- a record there is no room to remember as multicast is withheld and
/// counted, and passes once the second has gone.
#[test]
fn a_record_with_no_room_left_among_those_multicast_within_the_second_is_withheld() {
    let host = named("laser.local");
    let srv = |index: usize, ttl: u32| Record {
        name: named(&format!("L{index}._ipp._tcp.local")),
        class: CLASS_IN,
        ttl,
        data: Data::Service {
            priority: 0,
            weight: 0,
            port: 631,
            target: host.clone(),
        },
    };
    let mut reflector = Reflector::new(ipp_from_printers_into_office(), PORT);
    let from = SocketAddrV4::new(PRINTER, PORT);
    let start = Instant::now();
    let address = Record {
        name: host.clone(),
        class: CLASS_IN,
        ttl: 4_500,
        data: Data::Address4(PRINTER),
    };
    reflector
        .heard("printers", from, &responding(vec![address]), start)
        .expect("learnt");
    let heard_all = |reflector: &mut Reflector, ttl: u32, now: Instant| -> usize {
        let indices: Vec<usize> = (0..MOST_PASSED).collect();
        indices
            .chunks(32)
            .map(|chunk| {
                let records = chunk.iter().map(|index| srv(*index, ttl)).collect();
                let outcome = reflector
                    .heard("printers", from, &responding(records), now)
                    .expect("heard");
                multicast(&outcome.sent).len()
            })
            .sum()
    };
    assert_eq!(heard_all(&mut reflector, 4_500, start), MOST_PASSED);
    let later = start + 2 * REPEATED_WITHIN;
    assert_eq!(heard_all(&mut reflector, 0, later), MOST_PASSED, "goodbyes");
    let new = responding(vec![srv(MOST_PASSED, 4_500)]);
    let unroomed = reflector
        .heard("printers", from, &new, later)
        .expect("heard");
    assert_eq!(
        (unroomed.sent.len(), unroomed.withheld),
        (0, 1),
        "{unroomed:?}"
    );
    let roomed = reflector
        .heard("printers", from, &new, later + REPEATED_WITHIN)
        .expect("heard");
    assert_eq!(multicast(&roomed.sent).len(), 1, "{roomed:?}");
}

/// The SSDP reflector's table: `printers` announcing into `office`, every
/// port.
fn ssdp_from_printers_into_office() -> Table {
    let mut table = ipp_from_printers_into_office();
    table.pairs[0].reach[0].ports = Ports::Every;
    table
}

/// Verifies: REQ-NET-864. Technique: partition of the searches waiting --
/// one host searching from five ports. Oracle: the SSDP reflector's
/// factor ([`ssdp::AMPLIFICATION`]): of one answer heard, at most that
/// many copies, of at most that many times its bytes, go to one host, the
/// rest counted.
#[test]
fn an_ssdp_answer_goes_to_one_host_at_most_twice() {
    let mut reflector = ssdp::Reflector::new(ssdp_from_printers_into_office(), ssdp::PORT);
    let now = Instant::now();
    let target = "urn:schemas-upnp-org:device:Printer:1";
    let search = format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n\
         MX: 2\r\nST: {target}\r\n\r\n"
    );
    for port in 50_000..50_005 {
        reflector
            .heard(
                "office",
                SocketAddrV4::new(ASKING, port),
                search.as_bytes(),
                now,
            )
            .expect("searched");
    }
    let answer = format!(
        "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: \
         http://10.0.2.5:631/d.xml\r\nST: {target}\r\nUSN: \
         uuid:00000000-0000-0000-0000-000000000005::{target}\r\n\r\n"
    );
    let outcome = reflector
        .answered(
            "printers",
            SocketAddrV4::new(PRINTER, ssdp::PORT),
            answer.as_bytes(),
            now,
        )
        .expect("answered");
    let copies = outcome
        .sent
        .iter()
        .filter(|sent| matches!(sent, ssdp::Sent::Unicast { to, .. } if *to.ip() == ASKING))
        .count();
    assert_eq!(
        (copies, outcome.amplified),
        (ssdp::AMPLIFICATION, 5 - ssdp::AMPLIFICATION)
    );
}
