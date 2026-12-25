// SPDX-License-Identifier: Apache-2.0

//! The reflector at work on the loopback: its sockets bound to the card and
//! joined to the group, what it hears reflected, what it counts said, and
//! how it ends (decision 0284).
//!
//! Every test runs in a network of its own
//! (`atomos_testkit::network_namespace::isolated`), the loopback alone, on
//! the protocols' own ports and the search port a machine's table names:
//! the reflector binds its group's address and every address with
//! `SO_REUSEADDR`, which another test's reflector -- or a responder of the
//! machine, on 5353 and 1900 -- would share in a network they had in common,
//! and nothing it sends reaches a service of the machine it runs on (§7).
//! On the loopback a multicast is heard by every socket joined there, the
//! reflector's own included, which is how a test sees what it sends -- from
//! 127.0.0.1, the router's address in the table -- beside what a "device"
//! at 127.0.0.2 sent.

mod common;

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_dns::message::{self, CLASS_IN, Data, Flag, Flags, Message, Question, TYPE_PTR};
use atomos_event_loop::{EventSource, Poll, PostAction, Sender, Token, TokenFactory, channel};
use atomos_journal::entry::FieldName;
use atomos_journal::message::reflect::{
    REFLECTION_IN_FORCE, REFLECTOR_CARD_ABSENT, REFLECTOR_COUNTS, REFLECTOR_LOOP_FAILED,
};
use atomos_journal::notify::Supervisor;
use atomos_journal::{Priority, Recorded, Recording};
use atomos_reflect::serving::{
    FROM, IGNORED, INTO, NETWORK, PROTOCOL, Protocol, Reflecting, Settings, UNSENT,
};
use atomos_reflect::table::{Network, Pair, Port, Ports, Reach, Table, Transport};
use atomos_syscall::net::{self, AddressFamily, SocketType, sockopt};
use atomos_testkit::network_namespace::isolated;
use atomos_testkit::timeout::Timeout;

use common::{SEARCH_PORT, record};

const ROUTER: Ipv4Addr = Ipv4Addr::LOCALHOST;
const DEVICE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const ASKER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);

/// What systemd is told, shared with the thread the reflector serves in.
#[derive(Clone, Default)]
struct Told(Arc<Mutex<Vec<String>>>, Option<Duration>);

impl Supervisor for Told {
    fn tell(&mut self, state: &str) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(state.to_owned());
    }

    fn watchdog(&self) -> Option<Duration> {
        self.1
    }
}

impl Told {
    fn said(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// The loopback as a network of the table, and an absent card beside it.
fn networks() -> Vec<Network> {
    vec![
        Network {
            name: "lo".to_owned(),
            address: ROUTER,
            prefix: 8,
            routers: Vec::new(),
        },
        Network {
            name: "atomosgone0".to_owned(),
            address: Ipv4Addr::new(10, 9, 9, 1),
            prefix: 24,
            routers: Vec::new(),
        },
    ]
}

/// A table that lets the loopback's clients reach `port` at the device,
/// and the absent network the same, which nothing can be sent into.
fn looped(port: Port) -> Table {
    let reach = vec![Reach {
        host: Some(DEVICE),
        ports: Ports::Listed([port].into()),
    }];
    Table {
        search_port: SEARCH_PORT,
        networks: networks(),
        pairs: vec![
            Pair {
                announcer: "lo".to_owned(),
                listener: "lo".to_owned(),
                reach: reach.clone(),
            },
            Pair {
                announcer: "lo".to_owned(),
                listener: "atomosgone0".to_owned(),
                reach,
            },
        ],
    }
}

/// A socket of the test's own: bound to `bound`, reusing it beside the
/// reflector's where it is the group's, joined to `group` on the loopback,
/// its multicast leaving by the loopback.
fn socket(bound: SocketAddrV4, group: Option<Ipv4Addr>) -> Uninterrupted<UdpSocket> {
    let made = net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("a socket");
    sockopt::set_socket_reuseaddr(&made, true).expect("reused");
    net::bind(&made, &bound).expect("bound");
    sockopt::set_ip_multicast_if(&made, 1, Ipv4Addr::UNSPECIFIED).expect("the loopback");
    let socket = UdpSocket::from(made);
    if let Some(group) = group {
        socket.join_multicast_v4(&group, &ROUTER).expect("joined");
    }
    Uninterrupted::new(socket, Timeout::Answer.duration())
}

/// The next datagram on `socket` from `from`, the others passed over,
/// within the answer's bound.
fn from(socket: &mut Uninterrupted<UdpSocket>, sender: Ipv4Addr) -> (Vec<u8>, SocketAddrV4) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    socket.set_deadline(Some(deadline));
    let mut buffer = vec![0_u8; 10_000];
    loop {
        let (length, came) = socket
            .received(|socket| socket.recv_from(&mut buffer))
            .expect("a datagram within the bound");
        if let SocketAddr::V4(came) = came
            && *came.ip() == sender
        {
            return (buffer[..length].to_vec(), came);
        }
    }
}

/// The sum of the field `what` over every entry of what was counted.
fn counted(journal: &Recording, what: &FieldName) -> u64 {
    journal
        .of(&REFLECTOR_COUNTS)
        .iter()
        .flat_map(|entry| &entry.fields)
        .filter(|(name, _)| name == what.word())
        .filter_map(|(_, count)| count.parse::<u64>().ok())
        .sum()
}

/// Whether `entry` is at `priority` and holds each of `fields`.
fn carries(entry: &Recorded, priority: Priority, fields: &[(FieldName, &str)]) -> bool {
    entry.priority == priority
        && fields.iter().all(|(name, value)| {
            entry
                .fields
                .iter()
                .any(|(held, its)| held == name.word() && its == value)
        })
}

/// The reflector of `settings` and `table`, serving in a thread until the
/// sender returned is used; the thread gives its exit code and journal.
fn serving(
    settings: Settings,
    table: Table,
    told: &Told,
) -> (Sender<()>, JoinHandle<(u8, Recording)>) {
    let mut journal = Recording::default();
    let reflecting = Reflecting::open(settings, table, &mut journal).expect("opened");
    // The end is made in the thread that waits for it, as a loop's sources
    // are, and its sender handed back.
    let (handing, handed) = std::sync::mpsc::channel();
    let mut told = told.clone();
    let thread = std::thread::spawn(move || {
        let (end, ended) = channel(1.try_into().expect("one")).expect("a channel");
        handing.send(end).expect("handed");
        let code = reflecting.serve(ended, &mut told, &mut journal);
        (code, journal)
    });
    let end = handed
        .recv_timeout(Timeout::Start.duration())
        .expect("the end handed");
    (end, thread)
}

fn announcement() -> Vec<u8> {
    Message {
        flags: Flags::default()
            .with(Flag::Response, true)
            .with(Flag::Authoritative, true),
        answers: vec![
            record(
                "_ipp._tcp.local",
                4_500,
                Data::Pointer("Laser._ipp._tcp.local".parse().expect("a name")),
            ),
            record(
                "Laser._ipp._tcp.local",
                120,
                Data::Service {
                    priority: 0,
                    weight: 0,
                    port: 631,
                    target: "laser.local".parse().expect("a name"),
                },
            ),
            record("laser.local", 120, Data::Address4(DEVICE)),
        ],
        ..Message::default()
    }
    .bytes()
    .expect("an announcement")
}

/// `question`, sent by `asker` to the group until the reflector, started
/// in its thread, puts it to `device` -- the first may come before it
/// waits -- as the device heard it, and where from.
fn put_to_the_device(
    question: &Message,
    (asker, group): (&Uninterrupted<UdpSocket>, SocketAddrV4),
    device: &mut Uninterrupted<UdpSocket>,
) -> (Message, SocketAddrV4) {
    loop {
        asker
            .get_ref()
            .send_to(&question.bytes().expect("a query"), group)
            .expect("asked");
        let (bytes, came) = from(device, ROUTER);
        if let Some(put) = message::read(&bytes)
            .ok()
            .filter(|message| !message.flags.has(Flag::Response))
        {
            return (put, came);
        }
    }
}

/// The reflector's journal says the absent card, the pair, the datagram
/// sent to that card and the one too long, and its counts.
fn the_journal_says_what_it_did(journal: &Recording) {
    assert!(
        journal
            .of(&REFLECTOR_CARD_ABSENT)
            .iter()
            .any(|entry| carries(entry, Priority::Warning, &[(NETWORK, "atomosgone0")])),
        "{journal:?}"
    );
    assert!(
        journal.of(&REFLECTION_IN_FORCE).iter().any(|entry| carries(
            entry,
            Priority::Info,
            &[(PROTOCOL, "mdns"), (FROM, "lo"), (INTO, "lo")]
        )),
        "{journal:?}"
    );
    assert!(
        counted(journal, &UNSENT) > 0,
        "into the absent card: {journal:?}"
    );
    assert!(
        counted(journal, &IGNORED) > 0,
        "the datagram too long: {journal:?}"
    );
    assert!(
        journal
            .of(&REFLECTOR_COUNTS)
            .iter()
            .all(|entry| entry.priority == Priority::Info),
        "{journal:?}"
    );
}

#[test]
fn multicast_dns_heard_from_a_device_is_reflected_from_the_router_and_said_goodbye_to() {
    // State transition over the reflector's life (ready, asking within the
    // network, answering a legacy question by unicast, reflecting,
    // ending); oracle: RFC 6762 sections 5.4, 6.7, 10.1 and 11 and the
    // module's rules -- within a network the question asked of the host
    // alone by unicast from the router's address, its answer to the asker
    // alone, what is announced sent from the router's address on the
    // protocol's port, READY, WATCHDOG and STOPPING told, goodbyes as it
    // stops, what it counted said.
    isolated(Timeout::Start, || {
        let port = atomos_reflect::mdns::PORT;
        let settings = Settings {
            protocol: Protocol::Mdns,
            port,
            tick: Duration::from_millis(10),
            // The loopback takes no multicast from the router's address in: what
            // the reflector sends is heard by the test's listener as looped back.
            looped: true,
        };
        let group = SocketAddrV4::new(atomos_reflect::mdns::GROUP, port);
        let mut listener = socket(group, Some(*group.ip()));
        let mut device = socket(SocketAddrV4::new(DEVICE, port), None);
        let mut asker = socket(SocketAddrV4::new(ASKER, 0), None);
        let told = Told(Arc::default(), Some(Duration::from_millis(20)));
        let (end, thread) = serving(
            settings,
            looped(Port {
                transport: Transport::Tcp,
                number: 631,
            }),
            &told,
        );
        let question = Message {
            id: 0x4242,
            questions: vec![Question {
                name: "_ipp._tcp.local".parse().expect("a name"),
                kind: TYPE_PTR,
                class: CLASS_IN,
            }],
            ..Message::default()
        };
        let (put, came) = put_to_the_device(&question, (&asker, group), &mut device);
        assert_eq!(came.port(), port, "from the protocol's port");
        assert_eq!(
            put.questions,
            [Question {
                class: CLASS_IN | 0x8000,
                ..question.questions[0].clone()
            }],
            "the question asked of the device alone, its answer by unicast"
        );
        device
            .get_ref()
            .send_to(&announcement(), came)
            .expect("answered");
        let (answer, _) = from(&mut asker, ROUTER);
        let answer = message::read(&answer).expect("a legacy answer");
        assert_eq!(answer.id, 0x4242, "RFC 6762 section 6.7");
        assert_eq!(answer.answers.len(), 1, "the pointer asked for");
        device
            .get_ref()
            .send_to(&announcement(), group)
            .expect("announced");
        let (reflected, came) = from(&mut listener, ROUTER);
        assert_eq!(came.port(), port, "from the protocol's port");
        let reflected = message::read(&reflected).expect("a response");
        assert!(
            reflected.questions.is_empty(),
            "no question went to the group"
        );
        assert_eq!(reflected.answers.len(), 3);
        device
            .get_ref()
            .send_to(&vec![0_u8; atomos_reflect::mdns::LONGEST + 1], group)
            .expect("sent");
        // A sign of life is told at a tick, which a fast run may not have
        // reached yet: waited for, within the answer's bound.
        let deadline = Instant::now() + Timeout::Answer.duration();
        while !told.said().iter().any(|state| state == "WATCHDOG=1") {
            assert!(Instant::now() < deadline, "no sign of life told");
            std::thread::yield_now();
        }
        end.send(()).expect("ended");
        let goodbye = loop {
            let (bytes, _) = from(&mut listener, ROUTER);
            let message = message::read(&bytes).expect("a response");
            if message.answers.iter().all(|record| record.ttl == 0) {
                break message;
            }
        };
        assert_eq!(goodbye.answers.len(), 3);
        let (code, journal) = thread.join().expect("the thread");
        assert_eq!(code, 0);
        let said = told.said();
        assert_eq!(said.first().map(String::as_str), Some("READY=1"));
        assert!(said.iter().any(|state| state == "WATCHDOG=1"));
        assert_eq!(said.last().map(String::as_str), Some("STOPPING=1"));
        the_journal_says_what_it_did(&journal);
    });
}

#[test]
fn an_ssdp_announcement_and_a_search_s_answer_are_passed_where_the_device_is_reached() {
    // State transition (announced, searched, answered); oracle: UDA 2.0
    // sections 1.2 and 1.3 and research section 5.1 -- the NOTIFY
    // re-sent into the listener, the M-SEARCH asked of the device alone
    // by unicast from the search port (within the network: decision 0284)
    // and passed as it came into the other network the asker reaches,
    // whose card is not there and so not sent, the unicast answer relayed
    // to the asker from SSDP's port.
    isolated(Timeout::Start, || {
        let port = atomos_reflect::ssdp::PORT;
        let settings = Settings {
            protocol: Protocol::Ssdp,
            port,
            tick: Duration::from_millis(10),
            // The loopback takes no multicast from the router's address in: what
            // the reflector sends is heard by the test's listener as looped back.
            looped: true,
        };
        let group = SocketAddrV4::new(*atomos_reflect::ssdp::MULTICAST.ip(), port);
        let mut listener = socket(group, Some(*group.ip()));
        let mut device = socket(SocketAddrV4::new(DEVICE, port), None);
        let mut asker = socket(SocketAddrV4::new(ASKER, 0), None);
        let mut table = looped(Port {
            transport: Transport::Tcp,
            number: 8_080,
        });
        // The loopback's clients reach the absent network, and nothing is
        // announced into it: the search is the one datagram not sent.
        table.pairs[1] = Pair {
            announcer: "atomosgone0".to_owned(),
            listener: "lo".to_owned(),
            reach: vec![Reach {
                host: None,
                ports: Ports::Listed(
                    [Port {
                        transport: Transport::Tcp,
                        number: 8_080,
                    }]
                    .into(),
                ),
            }],
        };
        let search_port = table.search_port;
        let told = Told::default();
        let (end, thread) = serving(settings, table, &told);
        let location = "LOCATION: http://127.0.0.2:8080/device.xml\r\n";
        let notify = format!(
            "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nCACHE-CONTROL: max-age=1800\r\n\
             {location}NT: urn:schemas-upnp-org:device:MediaServer:1\r\nNTS: ssdp:alive\r\nUSN: \
             uuid:1::urn:schemas-upnp-org:device:MediaServer:1\r\n\r\n"
        );
        let mut reflected = None;
        while reflected.is_none() {
            device
                .get_ref()
                .send_to(notify.as_bytes(), group)
                .expect("announced");
            let (bytes, came) = from(&mut listener, ROUTER);
            reflected = (bytes == notify.as_bytes()).then_some(came);
        }
        assert_eq!(reflected.map(|came| came.port()), Some(port));
        let search = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n\
                      MX: 1\r\nST: upnp:rootdevice\r\n\r\n";
        asker
            .get_ref()
            .send_to(search.as_bytes(), group)
            .expect("searched");
        let (passed, came) = from(&mut device, ROUTER);
        assert_eq!(
            String::from_utf8_lossy(&passed),
            format!(
                "M-SEARCH * HTTP/1.1\r\nHOST: {}\r\nMAN: \"ssdp:discover\"\r\nST: \
                 upnp:rootdevice\r\n\r\n",
                SocketAddrV4::new(DEVICE, port)
            ),
            "a unicast search of the device (UDA 2.0 section 1.3.2)"
        );
        assert_eq!(came.port(), search_port, "from the search port");
        let answer = format!(
            "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\n{location}ST: \
             upnp:rootdevice\r\nUSN: uuid:1::upnp:rootdevice\r\n\r\n"
        );
        device
            .get_ref()
            .send_to(answer.as_bytes(), came)
            .expect("answered");
        let (relayed, came) = from(&mut asker, ROUTER);
        assert_eq!(relayed, answer.as_bytes());
        assert_eq!(came.port(), port, "from SSDP's port");
        end.send(()).expect("ended");
        let (code, journal) = thread.join().expect("the thread");
        assert_eq!(code, 0);
        assert_eq!(
            counted(&journal, &UNSENT),
            1,
            "the search into the absent card: {journal:?}"
        );
    });
}

#[test]
fn a_card_whose_own_address_is_taken_keeps_the_reflector_from_starting() {
    // Partition (the socket at the router's own address cannot be bound,
    // the group's can); oracle: §6a and decision 0284 -- the failure is
    // returned, and no reflector starts that could not hear the answers to
    // the questions it asks within an isolated network.
    isolated(Timeout::Start, || {
        let port = atomos_reflect::mdns::PORT;
        let _taken = UdpSocket::bind(SocketAddrV4::new(ROUTER, port)).expect("bound");
        let settings = Settings {
            protocol: Protocol::Mdns,
            port,
            tick: Duration::from_millis(10),
            looped: true,
        };
        let mut journal = Recording::default();
        let opened = Reflecting::open(
            settings,
            looped(Port {
                transport: Transport::Tcp,
                number: 631,
            }),
            &mut journal,
        );
        assert_eq!(
            opened.err().map(|error| error.kind()),
            Some(std::io::ErrorKind::AddrInUse)
        );
    });
}

/// An end that cannot be waited for: its registration fails.
struct Unregistrable;

impl EventSource for Unregistrable {
    type Event = ();
    type Ret = ();

    fn process_events<F>(&mut self, _: Token, _: F) -> std::io::Result<PostAction>
    where
        F: FnMut(Self::Event) -> Self::Ret,
    {
        Ok(PostAction::Continue)
    }

    fn register(
        &mut self,
        _: &mut Poll,
        _: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        Err(atomos_event_loop::Error::Source(std::io::Error::other(
            "refused",
        )))
    }

    fn reregister(
        &mut self,
        _: &mut Poll,
        _: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        Ok(())
    }

    fn unregister(&mut self, _: &mut Poll) -> Result<(), atomos_event_loop::Error> {
        Ok(())
    }
}

#[test]
fn a_loop_that_cannot_wait_ends_the_reflector_with_a_failure_said() {
    // Partition (the loop fails); oracle: the documented exit code 1 and
    // §6a -- a failure is said, never swallowed.
    isolated(Timeout::Start, || {
        let settings = Settings {
            protocol: Protocol::Mdns,
            port: atomos_reflect::mdns::PORT,
            tick: Duration::from_millis(10),
            // The loopback takes no multicast from the router's address in: what
            // the reflector sends is heard by the test's listener as looped back.
            looped: true,
        };
        let mut journal = Recording::default();
        let reflecting = Reflecting::open(
            settings,
            looped(Port {
                transport: Transport::Tcp,
                number: 631,
            }),
            &mut journal,
        )
        .expect("opened");
        let mut told = Told::default();
        assert_eq!(reflecting.serve(Unregistrable, &mut told, &mut journal), 1);
        assert!(
            journal
                .of(&REFLECTOR_LOOP_FAILED)
                .iter()
                .any(|entry| entry.priority == Priority::Error),
            "{journal:?}"
        );
        assert_eq!(told.said(), ["STOPPING=1"]);
    });
}
