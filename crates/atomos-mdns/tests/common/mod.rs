// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share: the service a scanner is
//! found as, its instances, the questions and records about them, and a
//! responder of the test's own -- on the loopback, or joined to an mDNS
//! group on one card.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::thread::JoinHandle;

use atomos_cryptography::tls::Uninterrupted;
use atomos_dns::message::{CLASS_IN, Data, Flag, Flags, Message, Question, Record};
use atomos_dns::name::Name;
use atomos_error::said;
use atomos_mdns::message;
use atomos_syscall::net::{self, AddressFamily, SocketType, sockopt};
use atomos_testkit::port::Port;
use atomos_testkit::timeout::Timeout;

/// `text` as a name, which it is.
pub(crate) fn name(text: &str) -> Name {
    text.parse().expect("a name")
}

/// The service browsed for: eSCL's, a network scanner's (`_uscans` is it
/// over TLS).
pub(crate) fn uscan() -> Name {
    name("_uscan._tcp.local")
}

/// The instance `label` of [`uscan`].
pub(crate) fn instance(label: &str) -> Name {
    Name::below(label.as_bytes(), &uscan()).expect("an instance")
}

/// The question for the records of `kind` of `name`.
pub(crate) fn question(name: &Name, kind: u16) -> Question {
    Question {
        name: name.clone(),
        kind,
        class: CLASS_IN,
    }
}

/// A response's flags, authoritative as every mDNS response is (RFC 6762
/// section 18.4).
pub(crate) fn responding() -> Flags {
    Flags::default()
        .with(Flag::Response, true)
        .with(Flag::Authoritative, true)
}

/// A record of `owner` saying `data`, kept two minutes.
pub(crate) fn record(owner: &Name, data: Data) -> Record {
    Record {
        name: owner.clone(),
        class: CLASS_IN,
        ttl: 120,
        data,
    }
}

/// The records of a complete instance `label` on `host` at 192.0.2.`last`,
/// port 80.
pub(crate) fn complete(label: &str, host: &str, last: u8) -> Vec<Record> {
    let named = instance(label);
    vec![
        record(&uscan(), Data::Pointer(named.clone())),
        record(
            &named,
            Data::Service {
                priority: 0,
                weight: 0,
                port: 80,
                target: name(host),
            },
        ),
        record(&named, Data::Text(vec![b"rs=eSCL".to_vec()])),
        record(&name(host), Data::Address4(Ipv4Addr::new(192, 0, 2, last))),
    ]
}

/// The legacy unicast response to `query`: its identifier and its
/// questions echoed (RFC 6762 section 6.7), `answers` and `additionals`.
pub(crate) fn reply(query: &Message, answers: Vec<Record>, additionals: Vec<Record>) -> Vec<u8> {
    Message {
        id: query.id,
        flags: responding(),
        questions: query.questions.clone(),
        answers,
        authorities: Vec::new(),
        additionals,
    }
    .bytes()
    .unwrap_or_else(|error| panic!("the answer could not be written: {}", said(&error)))
}

/// `bytes` sent from `socket` to `to`.
pub(crate) fn sent(socket: &UdpSocket, bytes: &[u8], to: SocketAddr) {
    socket
        .send_to(bytes, to)
        .unwrap_or_else(|error| panic!("the responder could not answer: {}", said(&error)));
}

/// A query as the responder heard it, and where it came from.
pub(crate) type Heard = (Message, SocketAddr);

/// A network card a group is joined on: its index, and its IPv4 address,
/// by which IPv4 names it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Card {
    /// Its index.
    pub(crate) index: u32,
    /// Its IPv4 address.
    pub(crate) address: Ipv4Addr,
}

/// The loopback, as a card a group is joined on.
pub(crate) const LOOPBACK: Card = Card {
    index: 1,
    address: Ipv4Addr::LOCALHOST,
};

/// A responder of the test's own: its address, the card a group's address
/// is reached by, and the thread that answers there.
pub(crate) struct Responder {
    /// Where it listens.
    pub(crate) address: SocketAddr,
    interface: u32,
    thread: JoinHandle<Vec<Heard>>,
}

impl Responder {
    /// A responder on a socket it binds to 127.0.0.1:0 and reads its port
    /// back from (§5d rule 37), which hands each query, where it came from
    /// and the socket to `answer`, until an empty datagram tells it to end.
    pub(crate) fn started(
        answer: impl FnMut(&Message, SocketAddr, &UdpSocket) + Send + 'static,
    ) -> Self {
        Self::started_at(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), answer)
    }

    /// A responder as [`Responder::started`] makes one, on a socket bound
    /// to `loopback` -- IPv4's or IPv6's, port nought -- instead.
    pub(crate) fn started_at(
        loopback: SocketAddr,
        answer: impl FnMut(&Message, SocketAddr, &UdpSocket) + Send + 'static,
    ) -> Self {
        let socket = UdpSocket::bind(loopback).expect("the responder's socket");
        Self::on(socket, 0, answer)
    }

    /// A responder of `group`, an mDNS group's address, on `card` alone: its socket bound to the group's address -- at
    /// the port `group` names, or one the kernel picks and it reads back
    /// for port nought (§5d rule 37) -- shared with every other responder
    /// there (`SO_REUSEADDR`), and joined to the group on that card. IPv6's
    /// is bound to the card besides, by the scope of its link-local group:
    /// it hears nothing that came by another. IPv4's hears the group on
    /// every card some socket joined it on; `answer` tells by where a
    /// query came from.
    pub(crate) fn joined(
        group: SocketAddr,
        card: Card,
        answer: impl FnMut(&Message, SocketAddr, &UdpSocket) + Send + 'static,
    ) -> Self {
        let made = match group {
            SocketAddr::V4(_) => net::socket(AddressFamily::INET, SocketType::DGRAM, None),
            SocketAddr::V6(_) => net::socket(AddressFamily::INET6, SocketType::DGRAM, None),
        }
        .unwrap_or_else(|error| panic!("the responder's socket: {}", said(&error)));
        sockopt::set_socket_reuseaddr(&made, true)
            .unwrap_or_else(|error| panic!("the port shared: {}", said(&error)));
        let bound = match group {
            SocketAddr::V4(group) => net::bind(&made, &group),
            SocketAddr::V6(group) => sockopt::set_ipv6_v6only(&made, true).and_then(|()| {
                let mut scoped = group;
                scoped.set_scope_id(card.index);
                net::bind(&made, &scoped)
            }),
        };
        bound.unwrap_or_else(|error| panic!("the responder bound: {}", said(&error)));
        let socket = UdpSocket::from(made);
        let joined = match group.ip() {
            IpAddr::V4(address) => socket.join_multicast_v4(&address, &card.address),
            IpAddr::V6(address) => socket.join_multicast_v6(&address, card.index),
        };
        joined.unwrap_or_else(|error| panic!("the group joined: {}", said(&error)));
        Self::on(socket, card.index, answer)
    }

    /// A responder on `socket`, whose group, where it is bound to one, is
    /// reached by the card of `interface`.
    fn on(
        socket: UdpSocket,
        interface: u32,
        mut answer: impl FnMut(&Message, SocketAddr, &UdpSocket) + Send + 'static,
    ) -> Self {
        // The socket, held by the responder's thread until it is told to
        // end, holds the port.
        let address = Port::of_datagrams(&socket)
            .expect("the responder's address")
            .address();
        let thread = std::thread::spawn(move || {
            let mut heard = Vec::new();
            let mut bounded = Uninterrupted::new(&socket, Timeout::Answer.duration());
            let mut datagram = vec![0; 9_000];
            loop {
                let (length, from) = bounded
                    .received(|socket| socket.recv_from(&mut datagram))
                    .unwrap_or_else(|error| {
                        panic!("the responder heard nothing: {}", said(&error))
                    });
                if length == 0 {
                    return heard;
                }
                let query = message::read(&datagram[..length])
                    .unwrap_or_else(|error| panic!("the browse sent no message: {}", said(&error)));
                answer(&query, from, &socket);
                heard.push((query, from));
            }
        });
        Self {
            address,
            interface,
            thread,
        }
    }

    /// The responder told to end, and what it heard. A group's responder is
    /// told at the group, out of its card: every other responder that hears
    /// the group there ends with it.
    pub(crate) fn ended(self) -> Vec<Heard> {
        let telling = match self.address {
            SocketAddr::V4(_) => UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)),
            SocketAddr::V6(_) => UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)),
        }
        .expect("a socket to tell it");
        let out = match self.address {
            SocketAddr::V4(address) if address.ip().is_multicast() => {
                sockopt::set_ip_multicast_if(&telling, self.interface, Ipv4Addr::UNSPECIFIED)
            }
            SocketAddr::V6(address) if address.ip().is_multicast() => {
                sockopt::set_ipv6_multicast_if(&telling, self.interface)
            }
            _ => Ok(()),
        };
        out.unwrap_or_else(|error| panic!("the card to tell it by: {}", said(&error)));
        telling.send_to(&[], self.address).expect("the end told");
        self.thread
            .join()
            .expect("the responder heard what the test expects")
    }
}
