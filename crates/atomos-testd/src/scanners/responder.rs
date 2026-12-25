// SPDX-License-Identifier: Apache-2.0

//! The multicast DNS responder of the scanners `serve-scanners` stands up
//! (RFC 6762, RFC 6763): each scanner an instance of `_uscans._tcp`, eSCL
//! over TLS, with its host's address, its port, and its TXT record as the
//! Mopria eSCL specification has a device publish it -- `txtvers`, `ty`,
//! `rs`, `UUID`, `pdl`, `cs`, `is`, `duplex`.
//!
//! Each scanner is a responder of its own, as each device is: it answers
//! a query about itself alone, from its own address and port 5353, after a
//! delay of its own between 20 and 120 ms ([`delay`]), as RFC 6762 section
//! 6 has every responder delay an answer to a question many may answer --
//! so that a browse gathers ten answers as they come, as on a network of
//! ten devices, and not one that holds them all. A query is answered as a
//! responder answers it, by where it came from:
//!
//! - **From a port other than 5353**, a legacy unicast query (RFC 6762
//!   section 6.7) -- what the scan service's browse sends: answered to its
//!   source by unicast, its identifier and its questions echoed, no record
//!   kept longer than [`LEGACY_TTL`] and none marked to flush a cache.
//! - **From port 5353**, a querier's: answered to the group, by multicast,
//!   each record kept as long as section 10 has it and the unique ones
//!   marked to flush a cache -- or by unicast to its source where a question
//!   asks for a unicast response (section 5.4).
//!
//! A question for the service's instances is answered with a pointer to
//! the scanner's, and its service, text and address records beside it as
//! additional records (RFC 6763 section 12.1), so that a browse has nothing
//! left to ask; a question for its service or text record, or for its
//! host's address, with that record, and a service record's address beside
//! it (section 12.2). A question about anything else is passed over in
//! silence, as a responder says nothing it has no answer to (RFC 6762
//! section 6).

use std::io::{PipeWriter, Write};
use std::net::{SocketAddr, SocketAddrV4, UdpSocket};
use std::os::fd::AsFd;
use std::time::Duration;

use atomos_dns::message::{
    CLASS_ANY, CLASS_IN, Data, Flag, Flags, MULTICAST_BIT, Message, Question, Record, TYPE_ANY,
};
use atomos_dns::name::Name;
use atomos_json::{Value, json};
use atomos_mdns::browse::{MULTICAST, PORT};
use atomos_syscall::event::{self, PollFd, PollFlags};
use atomos_syscall::io::retry_on_intr;

use super::{host, model, uuid};

/// The service a scanner that speaks eSCL over TLS is an instance of.
pub(crate) const SERVICE: &str = "_uscans._tcp.local";

/// The longest a record of a legacy unicast answer may be kept (RFC 6762
/// section 6.7).
pub(crate) const LEGACY_TTL: u32 = 10;

/// How long a record about a host -- its address, an instance's service --
/// may be kept (RFC 6762 section 10).
const HOST_TTL: u32 = 120;

/// How long any other record may be kept (RFC 6762 section 10).
const OTHER_TTL: u32 = 4_500;

/// A scanner as the network learns of it: its number and where its eSCL
/// is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Advertised {
    /// Its number, from one.
    pub(crate) index: usize,
    /// Its address and port.
    pub(crate) at: SocketAddrV4,
}

/// The records of `scanner`: its instance's pointer, service and text
/// records, and its host's address, kept as long as `legacy` says -- a
/// legacy unicast answer's or a multicast one's.
fn records(scanner: &Advertised, legacy: bool) -> Option<[Record; 4]> {
    let service: Name = SERVICE.parse().ok()?;
    let instance = Name::below(model(scanner.index).as_bytes(), &service).ok()?;
    let host: Name = host(scanner.index).parse().ok()?;
    // A record that is the device's alone is marked to flush what a cache
    // holds of it, but in a legacy unicast answer (RFC 6762 section 10.2).
    let (unique, host_ttl, other_ttl) = if legacy {
        (CLASS_IN, LEGACY_TTL, LEGACY_TTL)
    } else {
        (CLASS_IN | MULTICAST_BIT, HOST_TTL, OTHER_TTL)
    };
    let text = [
        "txtvers=1".to_owned(),
        format!("ty={}", model(scanner.index)),
        "rs=eSCL".to_owned(),
        format!("UUID={}", uuid(scanner.index)),
        "pdl=image/jpeg,application/pdf".to_owned(),
        "cs=color,grayscale".to_owned(),
        "is=platen".to_owned(),
        "duplex=F".to_owned(),
    ];
    Some([
        Record {
            name: service,
            class: CLASS_IN,
            ttl: other_ttl,
            data: Data::Pointer(instance.clone()),
        },
        Record {
            name: instance.clone(),
            class: unique,
            ttl: host_ttl,
            data: Data::Service {
                priority: 0,
                weight: 0,
                port: scanner.at.port(),
                target: host.clone(),
            },
        },
        Record {
            name: instance,
            class: unique,
            ttl: other_ttl,
            data: Data::Text(text.map(String::into_bytes).to_vec()),
        },
        Record {
            name: host,
            class: unique,
            ttl: host_ttl,
            data: Data::Address4(*scanner.at.ip()),
        },
    ])
}

/// Whether `question` asks for `record`: its owner, its type or any, in its
/// class or any.
fn asks_for(question: &Question, record: &Record) -> bool {
    question.name == record.name
        && (question.kind == TYPE_ANY || question.kind == record.kind())
        && matches!(question.multicast_class(), CLASS_IN | CLASS_ANY)
}

/// The soonest a responder answers a question many may answer (RFC 6762
/// section 6).
pub(crate) const SOONEST: Duration = Duration::from_millis(20);
/// The latest a responder answers a question many may answer (RFC 6762
/// section 6).
pub(crate) const LATEST: Duration = Duration::from_millis(120);

/// How long the scanner numbered `index` waits before it answers the
/// query identified by `id`: from [`SOONEST`] to [`LATEST`], spread a
/// millisecond apart over the scanners by their numbers and over the
/// queries by their identifiers -- the same for the same, so that a run is
/// read again as it ran, where RFC 6762 has a device draw it at random.
pub(crate) fn delay(index: usize, id: u16) -> Duration {
    // 101 moments, a prime many: any ten scanners in a row each answer a
    // query at a moment of its own.
    let spread = index.wrapping_mul(37).wrapping_add(usize::from(id)) % 101;
    SOONEST + LATEST.saturating_sub(SOONEST) / 100 * u32::try_from(spread).unwrap_or(0)
}

/// What `scanner` answers `query`, which came from `from`, and where the
/// answer goes -- none where it is not asked about, or `query` is no query.
pub(crate) fn answered(
    query: &Message,
    from: SocketAddr,
    scanner: &Advertised,
) -> Option<(Message, SocketAddr)> {
    if query.flags.has(Flag::Response) {
        return None;
    }
    let legacy = from.port() != PORT;
    let known = records(scanner, legacy)?;
    let mut answers: Vec<Record> = Vec::new();
    for record in &known {
        if query
            .questions
            .iter()
            .any(|question| asks_for(question, record))
            && !answers.contains(record)
        {
            answers.push(record.clone());
        }
    }
    if answers.is_empty() {
        return None;
    }
    // Beside a pointer, its instance's every record and its host's address;
    // beside a service, its host's address (RFC 6763 sections 12.1 and
    // 12.2).
    let mut additionals: Vec<Record> = Vec::new();
    for answer in &answers {
        let beside: Vec<&Record> = match &answer.data {
            Data::Pointer(_) => known.iter().skip(1).collect(),
            Data::Service { target, .. } => known
                .iter()
                .filter(|record| record.name == *target)
                .collect(),
            _ => Vec::new(),
        };
        for record in beside {
            if !answers.contains(record) && !additionals.contains(record) {
                additionals.push(record.clone());
            }
        }
    }
    let unicast = legacy || query.questions.iter().any(Question::unicast_response);
    let flags = Flags::default()
        .with(Flag::Response, true)
        .with(Flag::Authoritative, true);
    let response = Message {
        // A legacy querier is answered as a unicast DNS server answers:
        // its identifier and its questions echoed (RFC 6762 section 6.7);
        // a multicast answer carries neither (section 18.1, 6).
        id: if legacy { query.id } else { 0 },
        flags,
        questions: if legacy {
            query.questions.clone()
        } else {
            Vec::new()
        },
        answers,
        authorities: Vec::new(),
        additionals,
    };
    Some((response, if unicast { from } else { MULTICAST }))
}

/// An answer a scanner is to send: where the scanner is among those
/// asked, its number, the response, where it goes, and after how long.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Due {
    /// Where the scanner is among those asked.
    pub(crate) position: usize,
    /// Its number, from one.
    pub(crate) index: usize,
    /// The response.
    pub(crate) response: Message,
    /// Where it goes.
    pub(crate) to: SocketAddr,
    /// How long the scanner waits before it sends it ([`delay`]).
    pub(crate) delay: Duration,
}

/// What the responder makes of `datagram`, heard from `from`: the line it
/// says of it -- none of a response, its own or another responder's,
/// which is no question -- and the answer each of `scanners` is to send.
pub(crate) fn heard(
    datagram: &[u8],
    from: SocketAddr,
    scanners: &[Advertised],
) -> (Option<Value>, Vec<Due>) {
    let Ok(query) = atomos_mdns::message::read(datagram) else {
        let line = json!({ "mdns": "passed over", "from": from.to_string() });
        return (Some(line), Vec::new());
    };
    if query.flags.has(Flag::Response) {
        return (None, Vec::new());
    }
    let questions: Vec<String> = query
        .questions
        .iter()
        .map(|question| format!("{} {}", question.name, question.kind))
        .collect();
    let due = scanners
        .iter()
        .enumerate()
        .filter_map(|(position, scanner)| {
            let (response, to) = answered(&query, from, scanner)?;
            Some(Due {
                position,
                index: scanner.index,
                response,
                to,
                delay: delay(scanner.index, query.id),
            })
        })
        .collect();
    let line = json!({ "mdns": "asked", "from": from.to_string(), "questions": questions });
    (Some(line), due)
}

/// What is said of `due` once it was sent from `sent_from`, or of why it
/// could not be.
pub(crate) fn sent(due: &Due, sent_from: Option<SocketAddr>, why: Option<&str>) -> Value {
    json!({
        "mdns": if why.is_none() { "answered" } else { "unsent" },
        "scanner": due.index,
        "sentFrom": sent_from.map(|at| at.to_string()),
        "to": due.to.to_string(),
        "id": due.response.id,
        "delayMicros": u64::try_from(due.delay.as_micros()).ok(),
        "answers": due.response.answers.len(),
        "additionals": due.response.additionals.len(),
        "why": why,
    })
}

/// The next query heard on `socket`, into `datagram` -- its length and its
/// source -- waited for beside `woken`, where a byte written ([`end`]) or
/// the writing end closed says the responder is to end.
///
/// # Errors
///
/// That the responder is to end, or why the wait or the socket failed.
pub(crate) fn next(
    socket: &UdpSocket,
    woken: &impl AsFd,
    datagram: &mut [u8],
) -> Result<(usize, SocketAddr), String> {
    let mut waited = [
        PollFd::new(socket, PollFlags::IN),
        PollFd::new(woken, PollFlags::IN),
    ];
    retry_on_intr(|| event::poll(&mut waited, None))
        .map_err(crate::behind::failed("the wait for a query"))?;
    // Told to end wins over a query heard at the same moment.
    if waited[1]
        .revents()
        .intersects(PollFlags::IN | PollFlags::HUP)
    {
        return Err(ENDED.to_owned());
    }
    socket
        .recv_from(datagram)
        .map_err(crate::behind::failed("the queries' socket"))
}

/// Tells the responder waiting beside the pipe's reading end to end, by a
/// byte written. The writing end's close alone is no sure word: a process
/// another thread forks meanwhile holds a copy of it until its exec, and
/// the close is not seen while it does.
pub(crate) fn end(mut waking: PipeWriter) {
    // A write that failed leaves the close, which says the same once every
    // copy is gone.
    let _ = waking.write_all(b"\n");
}

/// Why the responder ends where it was told to: the orders ended.
const ENDED: &str = "the orders ended";

/// What is said where the responder ends, and why.
pub(crate) fn ended(why: &str) -> Value {
    json!({ "mdns": "ended", "why": why })
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::time::Duration;

    use atomos_dns::message::{
        CLASS_IN, Data, Flag, Flags, MULTICAST_BIT, Message, Question, Record, TYPE_A, TYPE_AAAA,
        TYPE_ANY, TYPE_PTR, TYPE_SRV, TYPE_TXT,
    };
    use atomos_dns::name::Name;
    use atomos_json::json;
    use atomos_mdns::browse::{MULTICAST, instances};
    use proptest::prelude::*;

    use super::{Advertised, LATEST, LEGACY_TTL, SERVICE, SOONEST, answered, delay, heard, sent};

    /// The scanners `count` of them stand at, from 10.231.0.11, port 443.
    fn standing(count: usize) -> Vec<Advertised> {
        (1..=count)
            .map(|index| Advertised {
                index,
                at: SocketAddrV4::new(
                    Ipv4Addr::new(10, 231, 0, 10 + u8::try_from(index).expect("small")),
                    443,
                ),
            })
            .collect()
    }

    /// A query of `questions`, its identifier 0x1234.
    fn query(questions: &[(&str, u16)], unicast: bool) -> Message {
        Message {
            id: 0x1234,
            questions: questions
                .iter()
                .map(|(name, kind)| Question {
                    name: name.parse().expect("a name"),
                    kind: *kind,
                    class: if unicast {
                        CLASS_IN | MULTICAST_BIT
                    } else {
                        CLASS_IN
                    },
                })
                .collect(),
            ..Message::default()
        }
    }

    /// Where the scan service's browse asks from: an ephemeral port.
    fn browse() -> SocketAddr {
        "10.231.0.1:40001".parse().expect("an address")
    }

    /// Each answer of `scanners` to `asked`, written and read back as the
    /// browse reads it.
    fn read_back(asked: &Message, scanners: &[Advertised]) -> Vec<Message> {
        scanners
            .iter()
            .filter_map(|scanner| answered(asked, browse(), scanner))
            .map(|(response, _)| {
                atomos_mdns::message::read(&response.bytes().expect("written")).expect("read back")
            })
            .collect()
    }

    // Requirement: the responder answers every query it hears, and ends
    // when it is told to -- the orders' end, a byte in its pipe -- even
    // with a query waiting beside and a copy of the pipe's writing end
    // held, as a process forked meanwhile holds one, so that serve-scanners
    // ends as one program. Technique: state transition -- a query heard,
    // then told to end. Oracle: specification, the bytes and source of
    // what was sent, and the reason said.
    #[test]
    fn the_responder_hears_each_query_and_ends_when_it_is_told_to() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket");
        let asker = std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket");
        let (woken, waking) = std::io::pipe().expect("a pipe");
        // A copy of the writing end, as a process forked meanwhile holds
        // one until its exec: the close alone would not be seen.
        let held = waking.try_clone().expect("a copy");
        let mut datagram = [0_u8; 16];
        asker
            .send_to(
                b"query",
                atomos_testkit::port::Port::of_datagrams(&socket)
                    .map(|port| port.address())
                    .expect("bound"),
            )
            .expect("sent");
        let (length, from) = super::next(&socket, &woken, &mut datagram).expect("heard");
        assert_eq!(&datagram[..length], b"query");
        assert_eq!(
            from,
            atomos_testkit::port::Port::of_datagrams(&asker)
                .map(|port| port.address())
                .expect("bound")
        );
        asker
            .send_to(
                b"another",
                atomos_testkit::port::Port::of_datagrams(&socket)
                    .map(|port| port.address())
                    .expect("bound"),
            )
            .expect("sent");
        super::end(waking);
        assert_eq!(
            super::next(&socket, &woken, &mut datagram),
            Err("the orders ended".to_owned())
        );
        drop(held);
        assert_eq!(
            super::ended("the orders ended"),
            json!({ "mdns": "ended", "why": "the orders ended" })
        );
    }

    #[test]
    fn a_browse_s_legacy_query_is_answered_by_each_scanner_with_itself_whole_to_its_source() {
        // Requirement: a legacy unicast query, the scan service's browse,
        // is answered by each scanner to its source, its identifier and
        // questions echoed, no record kept past ten seconds or marked to
        // flush, the instance whole (RFC 6762 section 6.7, RFC 6763
        // section 12.1). Technique: partition -- ten scanners, asked by
        // both of eSCL's services. Oracle: reference -- what the scan
        // service's browse makes of the ten answers is what it finds.
        let scanners = standing(10);
        let asked = query(
            &[(SERVICE, TYPE_PTR), ("_uscan._tcp.local", TYPE_PTR)],
            false,
        );
        for scanner in &scanners {
            let (response, to) = answered(&asked, browse(), scanner).expect("an answer");
            assert_eq!(to, browse(), "by unicast, to its source");
            assert_eq!(response.id, 0x1234, "its identifier echoed");
            assert_eq!(response.questions, asked.questions, "its questions echoed");
            assert!(response.flags.has(Flag::Response));
            assert!(response.flags.has(Flag::Authoritative));
            assert_eq!(response.answers.len(), 1, "a pointer to itself");
            assert_eq!(
                response.additionals.len(),
                3,
                "its service, text and address"
            );
            for record in response.answers.iter().chain(&response.additionals) {
                assert!(record.ttl <= LEGACY_TTL, "{record:?}");
                assert!(!record.cache_flush(), "{record:?}");
            }
        }
        let service: Name = SERVICE.parse().expect("a name");
        let found = instances(
            &read_back(&asked, &scanners),
            std::slice::from_ref(&service),
        );
        assert_eq!(found.len(), 10);
        // The browse keeps its instances in the order of their names.
        for scanner in &scanners {
            let named = format!("Simulated scanner {}", scanner.index);
            let instance = found
                .iter()
                .find(|instance| instance.instance == named)
                .unwrap_or_else(|| panic!("{named} not found: {found:?}"));
            assert_eq!(instance.port, 443);
            assert_eq!(instance.addresses, [std::net::IpAddr::V4(*scanner.at.ip())]);
            assert_eq!(
                instance.text.value_text("UUID"),
                Some(format!("00000000-0000-4000-8000-{:012}", scanner.index))
            );
            assert_eq!(instance.text.value_text("rs").as_deref(), Some("eSCL"));
            assert_eq!(
                instance.text.value_text("ty"),
                Some(format!("Simulated scanner {}", scanner.index))
            );
        }
    }

    // Requirement: a querier on port 5353 is answered at the group, its
    // records kept as long as RFC 6762 section 10 has them and the
    // device's own marked to flush, and by unicast where a question asks
    // for it (section 5.4). Technique: partition -- a question asking for
    // a multicast answer and one asking for a unicast one. Oracle:
    // specification, RFC 6762's sections 5.4, 10 and 18.1.
    #[test]
    fn a_querier_on_the_mdns_port_is_answered_at_the_group_or_where_it_asks() {
        let [scanner] = standing(1)[..] else {
            panic!("one scanner");
        };
        let querier: SocketAddr = "10.231.0.1:5353".parse().expect("an address");
        let (response, to) =
            answered(&query(&[(SERVICE, TYPE_PTR)], false), querier, &scanner).expect("one");
        assert_eq!(to, MULTICAST, "to the group");
        assert_eq!(response.id, 0, "no identifier");
        assert!(response.questions.is_empty(), "no question");
        // The pointer is shared, the rest the device's own.
        assert!(response.answers.iter().all(|record| !record.cache_flush()));
        assert!(response.additionals.iter().all(Record::cache_flush));
        let ttls: Vec<u32> = response
            .additionals
            .iter()
            .map(|record| record.ttl)
            .collect();
        assert_eq!(ttls, [120, 4_500, 120]);
        assert_eq!(response.answers[0].ttl, 4_500);
        // A unicast response asked for goes to the querier.
        let (_, to) =
            answered(&query(&[(SERVICE, TYPE_PTR)], true), querier, &scanner).expect("one");
        assert_eq!(to, querier);
    }

    // Requirement: a question for one record of a scanner's is answered by
    // that scanner alone, with that record, a service's address beside it,
    // each record once (RFC 6763 section 12.2). Technique: partition --
    // its service, its text, its host's address in another case, any of
    // its instance's, the same record asked twice, and a pointer asked
    // beside the service it points to. Oracle:
    // specification, RFC 6763 section 12.2 and RFC 6762 section 16's
    // names compared without case.
    #[test]
    fn one_record_asked_is_answered_with_it_and_its_address_beside_a_service() {
        let scanners = standing(3);
        let instance = "Simulated scanner 2._uscans._tcp.local";
        let asked = |questions: &[(&str, u16)]| -> Vec<Message> {
            scanners
                .iter()
                .filter_map(|scanner| answered(&query(questions, false), browse(), scanner))
                .map(|(response, _)| response)
                .collect()
        };
        // Its own scanner answers, the others pass it over.
        let [response] = &asked(&[(instance, TYPE_SRV)])[..] else {
            panic!("one answer");
        };
        assert_eq!(response.answers.len(), 1);
        let host: Name = "scanner-2.local".parse().expect("a name");
        assert!(matches!(
            &response.answers[0].data,
            Data::Service { port: 443, target, .. } if *target == host
        ));
        assert_eq!(response.additionals.len(), 1);
        assert_eq!(
            response.additionals[0].data,
            Data::Address4(Ipv4Addr::new(10, 231, 0, 12))
        );
        let [response] = &asked(&[(instance, TYPE_TXT)])[..] else {
            panic!("one answer");
        };
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.additionals, [] as [Record; 0]);
        let [response] = &asked(&[("SCANNER-3.local", TYPE_A)])[..] else {
            panic!("one answer, whatever the case");
        };
        assert_eq!(
            response.answers[0].data,
            Data::Address4(Ipv4Addr::new(10, 231, 0, 13))
        );
        let [response] = &asked(&[(instance, TYPE_ANY)])[..] else {
            panic!("one answer");
        };
        assert_eq!(response.answers.len(), 2, "its service and text");
        // The same record asked twice is answered once.
        let [response] = &asked(&[(instance, TYPE_TXT), (instance, TYPE_ANY)])[..] else {
            panic!("one answer");
        };
        assert_eq!(response.answers.len(), 2);
        // A pointer and the service it points to asked at once: each
        // record once, among the answers or beside them, never both --
        // every scanner answers the pointer, the second its service too.
        let responses = asked(&[(SERVICE, TYPE_PTR), (instance, TYPE_SRV)]);
        let kinds = |records: &[Record]| -> Vec<u16> { records.iter().map(Record::kind).collect() };
        assert_eq!(responses.len(), 3);
        assert_eq!(kinds(&responses[1].answers), [TYPE_PTR, TYPE_SRV]);
        assert_eq!(kinds(&responses[1].additionals), [TYPE_TXT, TYPE_A]);
        assert_eq!(kinds(&responses[0].answers), [TYPE_PTR]);
        assert_eq!(
            kinds(&responses[0].additionals),
            [TYPE_SRV, TYPE_TXT, TYPE_A]
        );
    }

    // Requirement: what a responder has no answer to is passed over in
    // silence, and a response is no question (RFC 6762 section 6).
    // Technique: partition -- each class of what no scanner is: the plain
    // eSCL service, another service, a type it has none of, another host,
    // no question, another class than the Internet's, and a response.
    // Oracle: specification, no answer.
    #[test]
    fn what_no_scanner_is_and_what_is_no_query_are_passed_over() {
        let [scanner] = standing(1)[..] else {
            panic!("one scanner");
        };
        for questions in [
            &[("_uscan._tcp.local", TYPE_PTR)][..],
            &[("_ipp._tcp.local", TYPE_PTR)],
            &[("scanner-1.local", TYPE_AAAA)],
            &[("scanner-9.local", TYPE_A)],
            &[],
        ] {
            assert_eq!(
                answered(&query(questions, false), browse(), &scanner),
                None,
                "{questions:?}"
            );
        }
        // Another class than the Internet's.
        let mut chaos = query(&[(SERVICE, TYPE_PTR)], false);
        chaos.questions[0].class = 3;
        assert_eq!(answered(&chaos, browse(), &scanner), None);
        // A response, its own or another responder's, is no question.
        let mut response = query(&[(SERVICE, TYPE_PTR)], false);
        response.flags = Flags::default().with(Flag::Response, true);
        assert_eq!(answered(&response, browse(), &scanner), None);
    }

    #[test]
    fn each_scanner_waits_its_own_delay_between_20_and_120_ms_the_same_for_the_same() {
        // Requirement: each scanner answers a shared question after a
        // delay between 20 and 120 ms (RFC 6762 section 6), the same for
        // the same, so that a run is read again as it ran.
        // Technique: boundary values and equivalence -- every scanner of
        // the test's ten, for queries whose identifiers cover a whole cycle
        // of the spread. Oracle: RFC 6762 section 6's range, and ten
        // scanners asked one query answering at different moments.
        let mut seen = std::collections::BTreeSet::new();
        for id in 0..=202_u16 {
            for index in 1..=10 {
                let waited = delay(index, id);
                assert!((SOONEST..=LATEST).contains(&waited), "{waited:?}");
                assert_eq!(waited, delay(index, id), "the same for the same");
                seen.insert(waited);
            }
            let moments: std::collections::BTreeSet<Duration> =
                (1..=10).map(|index| delay(index, id)).collect();
            assert_eq!(moments.len(), 10, "ten moments for query {id}");
        }
        assert_eq!(seen.len(), 101, "every millisecond of the range");
        assert_eq!(seen.first(), Some(&SOONEST));
        assert_eq!(seen.last(), Some(&LATEST));
        assert_eq!(delay(usize::MAX, u16::MAX), delay(usize::MAX, u16::MAX));
    }

    // Requirement: every query heard is said with where it came from and
    // what it asks, and answered by each scanner asked about, from its own
    // place among them, after its own delay; a response is passed over
    // unsaid, and what reads as no message is said passed over -- the
    // lines the scanners' acceptance reads. Technique: partition -- a
    // query about the scanners, one about nothing of theirs, a response,
    // and bytes that are no message. Oracle: specification, the lines
    // the acceptance reads.
    #[test]
    fn every_datagram_heard_is_said_and_answered_by_each_scanner_asked_about() {
        let scanners = standing(3);
        let asked = query(&[(SERVICE, TYPE_PTR)], false);
        let bytes = asked.bytes().expect("written");
        let (line, due) = heard(&bytes, browse(), &scanners);
        assert_eq!(
            line,
            Some(json!({
                "mdns": "asked",
                "from": "10.231.0.1:40001",
                "questions": ["_uscans._tcp.local 12"],
            }))
        );
        assert_eq!(due.len(), 3);
        for (position, answer) in due.iter().enumerate() {
            assert_eq!(answer.position, position);
            assert_eq!(answer.index, position + 1);
            assert_eq!(answer.to, browse(), "to its source");
            assert_eq!(answer.delay, delay(position + 1, 0x1234), "its own delay");
            assert_eq!(answer.response.id, 0x1234);
        }
        // Asked about nothing of theirs: said, and answered by none.
        let other = query(&[("_ipp._tcp.local", TYPE_PTR)], false);
        let (line, due) = heard(&other.bytes().expect("written"), browse(), &scanners);
        assert_eq!(line.map(|line| line["mdns"].clone()), Some(json!("asked")));
        assert_eq!(due.len(), 0, "answered by none");
        // A response: neither said nor answered.
        let mut response = asked;
        response.flags = Flags::default().with(Flag::Response, true);
        let (line, due) = heard(&response.bytes().expect("written"), browse(), &scanners);
        assert_eq!((line, due.len()), (None, 0));
        // No message at all.
        let (line, due) = heard(&[0], browse(), &scanners);
        assert_eq!(
            line,
            Some(json!({ "mdns": "passed over", "from": "10.231.0.1:40001" }))
        );
        assert_eq!(due.len(), 0, "answered by none");
    }

    // Requirement: every answer sent is said with the scanner, where it
    // was sent from and to, the query's identifier, the delay waited and
    // how many records it held; one that could not be sent says why.
    // Technique: partition -- sent, and not sent. Oracle: specification,
    // the lines the acceptance reads.
    #[test]
    fn every_answer_is_said_as_sent_or_with_why_it_was_not() {
        let scanners = standing(2);
        let bytes = query(&[(SERVICE, TYPE_PTR)], false)
            .bytes()
            .expect("written");
        let (_, due) = heard(&bytes, browse(), &scanners);
        let from: SocketAddr = "10.231.0.12:5353".parse().expect("an address");
        let line = sent(&due[1], Some(from), None);
        assert_eq!(
            line,
            json!({
                "mdns": "answered",
                "scanner": 2,
                "sentFrom": "10.231.0.12:5353",
                "to": "10.231.0.1:40001",
                "id": 0x1234,
                "delayMicros": u64::try_from(due[1].delay.as_micros()).expect("small"),
                "answers": 1,
                "additionals": 3,
                "why": null,
            })
        );
        let line = sent(&due[1], None, Some("Network is unreachable"));
        assert_eq!(line["mdns"], json!("unsent"));
        assert_eq!(line["sentFrom"], json!(null));
        assert_eq!(line["why"], json!("Network is unreachable"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_scanner_standing_anywhere_is_found_by_the_browse_where_it_stands(
            lasts in proptest::collection::btree_set(1_u8..=254, 1..=20),
        ) {
            // Requirement: every scanner, wherever on its network it
            // stands, is found by the scan service's browse where it
            // stands. Technique: property, oracle by the browse's own
            // reading: any set of scanners, at any addresses of the
            // network, is found whole and nowhere else.
            let scanners: Vec<Advertised> = lasts
                .iter()
                .enumerate()
                .map(|(offset, last)| Advertised {
                    index: offset + 1,
                    at: SocketAddrV4::new(Ipv4Addr::new(192, 168, 231, *last), 443),
                })
                .collect();
            let read = read_back(&query(&[(SERVICE, TYPE_PTR)], false), &scanners);
            let service: Name = SERVICE.parse().expect("a name");
            let mut found: Vec<(String, std::net::IpAddr)> = instances(&read, &[service])
                .into_iter()
                .map(|instance| (instance.text.value_text("UUID").unwrap_or_default(), instance.addresses[0]))
                .collect();
            found.sort();
            let mut expected: Vec<(String, std::net::IpAddr)> = scanners
                .iter()
                .map(|scanner| (super::uuid(scanner.index), std::net::IpAddr::V4(*scanner.at.ip())))
                .collect();
            expected.sort();
            prop_assert_eq!(found, expected);
        }
    }
}
