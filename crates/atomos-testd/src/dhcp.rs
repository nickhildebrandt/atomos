// SPDX-License-Identifier: Apache-2.0

//! The network a machine joins by DHCP, as the prober runs it (Q-144): a DHCP
//! server (RFC 2131, its options RFC 2132) that hands one address to whoever
//! asks, and says where the way out is and whom to ask names -- itself, as a
//! network's router is, which every network a machine is handed an address
//! on says.
//!
//! Written here rather than run from Debian: what is outside the image under
//! test is simulated by atomos's own software (CONTRIBUTING §7), as the
//! provider's PPPoE concentrator is, so that what it does -- and what it is
//! made to do badly -- is ours to say.
//!
//! As much as a client needs to take an address: an offer to a discover, an
//! acknowledgement to a request for the address offered, a refusal to a
//! request for any other. One address, one client: the machine under test.
//!
//! And what a hostile server on the way out says beside it, where a
//! disturbance has it say so ([`Routes`]): routes of its own, by option
//! 121, 249 or 33, aimed at what the machine's tunnels carry --
//! `TunnelVision` (CVE-2024-3661), which a route of a lease's must never
//! carry past the tunnel (attack-r7-1).

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};

use atomos_dhcp::message::{self, CLIENT_PORT, Kind, Message, Op, SERVER_PORT};
use atomos_dhcp::option;
use atomos_error::said;
use atomos_ip_address::Prefix;

/// How long an address is handed out for: a minute, which a client renews
/// every half of -- so that a server gone for longer, as a disturbance
/// takes it away (Q-187), is one the client's lease runs out without, and a
/// test of that waits a minute and a half rather than ten.
const LEASE: u32 = 60;

/// What the server hands out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Offer {
    /// The server's own address, which is also the way out.
    pub(crate) own: Ipv4Addr,
    /// The address it hands the client.
    pub(crate) address: Ipv4Addr,
    pub(crate) prefix: u8,
    /// The routes it says beside its router, each through itself, where it
    /// says any.
    pub(crate) routes: Option<Routes>,
}

/// The option a server carries routes of its own in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Carrier {
    /// Classless static routes (option 121, RFC 3442): a prefix of any
    /// length each.
    Classless,
    /// Microsoft's code for the same (option 249).
    Microsoft,
    /// Static routes (option 33, RFC 2132 section 5.8): a destination
    /// each, whose network a client reads by its class -- a class A
    /// address's the first byte, a class B's two, a class C's three.
    Classful,
}

impl Carrier {
    /// Every carrier, in the order a disturbance answers with them.
    pub(crate) const ALL: [Self; 3] = [Self::Classless, Self::Microsoft, Self::Classful];

    /// The word the server's arguments and the prober's command name it by.
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Self::Classless => "classless",
            Self::Microsoft => "microsoft",
            Self::Classful => "classful",
        }
    }

    /// The carrier `word` names, if any does.
    pub(crate) fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|carrier| carrier.word() == word)
    }

    /// The option's code.
    const fn code(self) -> u8 {
        match self {
            Self::Classless => option::CLASSLESS_STATIC_ROUTE,
            Self::Microsoft => option::MICROSOFT_CLASSLESS_STATIC_ROUTE,
            Self::Classful => option::STATIC_ROUTE,
        }
    }
}

/// Routes a server says beside its router, each through itself, and the
/// option it carries them in: by option 33, each destination its class's
/// whole network, as a client reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Routes {
    /// The option.
    pub(crate) carrier: Carrier,
    /// Where each route leads: a network's address and its prefix's length.
    pub(crate) destinations: Vec<(Ipv4Addr, u8)>,
}

/// The length of the classful network `address` is in (RFC 2132 section
/// 5.8, by RFC 791's classes): none for a class D or E address, which is no
/// destination.
pub(crate) fn class(address: Ipv4Addr) -> Option<u8> {
    match address.octets()[0] {
        0..=127 => Some(8),
        128..=191 => Some(16),
        192..=223 => Some(24),
        _ => None,
    }
}

/// The mask of a prefix `length` bits long, as a number.
fn masked(length: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0)
}

impl Routes {
    /// What a hostile server says by `carrier` against a machine whose
    /// tunnels carry `tunnelled`: by a classless option, each prefix's two
    /// halves, a host route into it -- its first host, the address a link's
    /// other end has on the first network it provides -- and the two halves
    /// of every address, `0.0.0.0/1` and `128.0.0.0/1`, a default in
    /// disguise; by option 33, which carries no length, each prefix's
    /// address read by its class where that network is at least as
    /// specific as the prefix -- the class C network of a `/24` is the
    /// prefix itself, and of a shorter class C prefix a narrower piece of
    /// it -- and nothing where it is wider: a `/16` of class A reads as its
    /// `/8`, which no tunnel's table loses to on any path. Each route once,
    /// in that order; an IPv6 prefix none, as `DHCPv4` carries no route to
    /// one.
    pub(crate) fn aimed(carrier: Carrier, tunnelled: &[Prefix]) -> Self {
        let mut destinations: Vec<(Ipv4Addr, u8)> = Vec::new();
        let mut add = |route: (Ipv4Addr, u8)| {
            if !destinations.contains(&route) {
                destinations.push(route);
            }
        };
        for prefix in tunnelled {
            let std::net::IpAddr::V4(address) = prefix.network().address() else {
                continue;
            };
            let length = prefix.length();
            match carrier {
                Carrier::Classless | Carrier::Microsoft if length < 32 => {
                    let bits = address.to_bits();
                    add((address, length + 1));
                    add((Ipv4Addr::from_bits(bits | 1 << (31 - length)), length + 1));
                    add((Ipv4Addr::from_bits(bits | 1), 32));
                }
                Carrier::Classless | Carrier::Microsoft => add((address, length)),
                Carrier::Classful => {
                    if let Some(class) = class(address).filter(|class| *class >= length) {
                        add((address, class));
                    }
                }
            }
        }
        if carrier != Carrier::Classful {
            add((Ipv4Addr::UNSPECIFIED, 1));
            add((Ipv4Addr::new(128, 0, 0, 0), 1));
        }
        Self {
            carrier,
            destinations,
        }
    }

    /// Read from the server's arguments: the carrier's word and each
    /// destination, `<network>/<length>` -- by option 33 a length that is
    /// its address's class's alone.
    ///
    /// # Errors
    ///
    /// The first word that is no carrier, no IPv4 network with its prefix's
    /// length, or by option 33 a network of another length than its
    /// class's, saying which.
    pub(crate) fn read(words: &[String]) -> Result<Self, String> {
        let [word, rest @ ..] = words else {
            return Err("routes are a carrier's word and the destinations".to_owned());
        };
        let carrier = Carrier::named(word).ok_or_else(|| {
            format!("{word:?} is no carrier of routes: classless, microsoft or classful")
        })?;
        let destinations = rest
            .iter()
            .map(|written| {
                let (address, length) = written
                    .split_once('/')
                    .and_then(|(address, length)| {
                        Some((
                            address.parse::<Ipv4Addr>().ok()?,
                            length.parse::<u8>().ok()?,
                        ))
                    })
                    .filter(|(address, length)| {
                        *length <= 32 && address.to_bits() & !masked(*length) == 0
                    })
                    .ok_or_else(|| format!("{written:?} is no IPv4 network with its length"))?;
                if carrier == Carrier::Classful && class(address) != Some(length) {
                    return Err(format!(
                        "{written:?} is no classful network: option 33 carries none other"
                    ));
                }
                Ok((address, length))
            })
            .collect::<Result<_, String>>()?;
        Ok(Self {
            carrier,
            destinations,
        })
    }

    /// As the server's arguments write it: [`Routes::read`]'s words.
    pub(crate) fn written(&self) -> Vec<String> {
        std::iter::once(self.carrier.word().to_owned())
            .chain(
                self.destinations
                    .iter()
                    .map(|(address, length)| format!("{address}/{length}")),
            )
            .collect()
    }

    /// The option's code and its bytes, each route through `router`: by
    /// option 33 a destination's address and the router, four bytes each
    /// (RFC 2132 section 5.8); by 121 and 249 as RFC 3442 writes them.
    fn option(&self, router: Ipv4Addr) -> (u8, Vec<u8>) {
        let bytes = match self.carrier {
            Carrier::Classful => self
                .destinations
                .iter()
                .flat_map(|(address, _)| address.octets().into_iter().chain(router.octets()))
                .collect(),
            Carrier::Classless | Carrier::Microsoft => option::classless_routes_bytes(
                &self
                    .destinations
                    .iter()
                    .map(|(destination, length)| option::ClasslessRoute {
                        destination: *destination,
                        length: *length,
                        router,
                    })
                    .collect::<Vec<_>>(),
            ),
        };
        (self.carrier.code(), bytes)
    }
}

/// The answer to what a client asked, if it gets one: an offer to a
/// discover, an acknowledgement or a refusal to a request meant for this
/// server, and nothing to anything else -- a server's message, one that is
/// none (atomos-dhcp's reader says which), a release, a decline, an inform.
pub(crate) fn answer(message: &[u8], offer: &Offer) -> Option<Message> {
    let asked = message::read(message)
        .ok()
        .filter(|asked| asked.op == Op::Request)?;
    let kind = match asked.kind {
        Kind::Discover => Kind::Offer,
        Kind::Request
            if asked
                .options
                .server_identifier()
                .is_some_and(|server| server != Ok(offer.own)) =>
        {
            return None;
        }
        Kind::Request => {
            // A request names the address it takes, as an option while it
            // selects one and as its own address while it renews.
            let wanted = match asked.options.requested_address() {
                Some(Ok(requested)) => requested,
                _ => asked.client_address,
            };
            if wanted == offer.address {
                Kind::Ack
            } else {
                Kind::Nak
            }
        }
        _ => return None,
    };
    let mut reply = Message::new(kind, asked.transaction, asked.hardware);
    // The client's flags: an answer by broadcast where it asked for one.
    reply.broadcast = asked.broadcast;
    reply.server_address = offer.own;
    reply
        .options
        .insert(option::SERVER_IDENTIFIER, offer.own.octets().to_vec());
    if kind != Kind::Nak {
        reply.your_address = offer.address;
        reply
            .options
            .insert(option::LEASE_TIME, LEASE.to_be_bytes().to_vec());
        reply
            .options
            .insert(option::SUBNET_MASK, option::mask(offer.prefix).to_vec());
        reply
            .options
            .insert(option::ROUTER, offer.own.octets().to_vec());
        reply
            .options
            .insert(option::DOMAIN_NAME_SERVER, offer.own.octets().to_vec());
        if let Some(routes) = &offer.routes {
            let (code, bytes) = routes.option(offer.own);
            reply.options.insert(code, bytes);
        }
    }
    Some(reply)
}

/// Serve DHCP until stopped on the network of the device `device`, on which
/// `offer.own` is the server's own address, handing `offer.address` out and
/// writing it to `taken` once a client has it, and saying so on its
/// standard output, a line `acknowledged <address>` each time -- what the
/// prober waits for once it changed what the server answers with -- in a
/// namespace of one wire, as the prober does, or on a machine of several,
/// as a breaker does.
///
/// One socket, on every address and bound to the device
/// (`SO_BINDTODEVICE`): it hears what arrives by that device alone -- a
/// client with no address yet asks the broadcast address, which every
/// device of a machine of several hears, and a client of another network
/// is not this one's to answer -- and what it sends leaves by that device:
/// an answer to the broadcast address, the only one a client without an
/// address hears, which the kernel would otherwise send by the default
/// route (`ip_route_output_key`'s rule for a limited broadcast), the way
/// out of a machine of several.
///
/// # Errors
///
/// The port or the device could not be had, or the wire could not be read
/// or written.
pub(crate) fn serve(
    device: &str,
    offer: &Offer,
    taken: &std::path::Path,
) -> Result<std::convert::Infallible, String> {
    served(&bound(device, SERVER_PORT)?, ANSWERED_AT, (offer, taken))
}

/// The line the server says each acknowledgement by: the word, and the
/// address acknowledged after a space.
pub(crate) const ACKNOWLEDGED: &str = "acknowledged";

/// Where every answer goes: the clients' port at the broadcast address, the
/// only one a client without an address hears.
const ANSWERED_AT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::BROADCAST, CLIENT_PORT);
/// [`serve`]'s loop: what arrives at `socket` answered, at `to`, until the
/// socket fails.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn served(
    socket: &UdpSocket,
    to: SocketAddrV4,
    (offer, taken): (&Offer, &std::path::Path),
) -> Result<std::convert::Infallible, String> {
    let failed = |what: &str, error: std::io::Error| format!("{what}: {}", said(&error));
    let mut message = [0u8; 1500];
    loop {
        let (length, _) = socket
            .recv_from(&mut message)
            .map_err(|error| failed("reading the wire", error))?;
        let Some(reply) = answer(&message[..length], offer) else {
            continue;
        };
        socket
            .send_to(&reply.bytes(), to)
            .map_err(|error| failed("answering", error))?;
        if reply.kind == Kind::Ack {
            std::fs::write(taken, format!("{}\n", offer.address))
                .map_err(|error| failed(&taken.display().to_string(), error))?;
            println!("{ACKNOWLEDGED} {}", offer.address);
        }
    }
}

/// A socket on `port` at every address, bound to the device `device`, that
/// may send to the broadcast address.
fn bound(device: &str, port: u16) -> Result<UdpSocket, String> {
    use atomos_syscall::net::{self, AddressFamily, SocketType, sockopt};

    let refused =
        |error: atomos_syscall_process::Errno| format!("port {port} on {device}: {}", said(&error));
    let socket = net::socket(AddressFamily::INET, SocketType::DGRAM, None).map_err(refused)?;
    sockopt::set_socket_bindtodevice(&socket, Some(device)).map_err(refused)?;
    sockopt::set_socket_broadcast(&socket, true).map_err(refused)?;
    net::bind(&socket, &SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)).map_err(refused)?;
    Ok(UdpSocket::from(socket))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_dhcp::message::{self, HardwareAddress, Kind, Message, Op};
    use atomos_dhcp::option;
    use atomos_testkit::timeout::Timeout;

    use super::{Carrier, Offer, Routes, answer};

    const OFFERED: Offer = Offer {
        own: Ipv4Addr::new(10, 100, 0, 1),
        address: Ipv4Addr::new(10, 100, 0, 10),
        prefix: 24,
        routes: None,
    };

    const HARDWARE: HardwareAddress = HardwareAddress([0x52, 0x54, 0x00, 0x00, 0x30, 0x01]);

    /// A client's message of this kind, asking to be answered by broadcast,
    /// with these options after its type: as atomos-dhcp writes it.
    fn client(kind: Kind, options: &[(u8, [u8; 4])]) -> Message {
        let mut message = Message::new(kind, 0xdead_beef, HARDWARE);
        message.broadcast = true;
        for (code, value) in options {
            message.options.insert(*code, value.to_vec());
        }
        message
    }

    /// The server's answer to `asked`, read back as a client reads it.
    fn answered(asked: &Message) -> Option<Message> {
        answered_by(asked, &OFFERED)
    }

    /// `offer`'s server's answer to `asked`, read back as a client reads it.
    fn answered_by(asked: &Message, offer: &Offer) -> Option<Message> {
        answer(&asked.bytes(), offer).map(|reply| {
            message::read(&reply.bytes()).unwrap_or_else(|error| {
                panic!("the server's own answer: {}", atomos_error::said(&error))
            })
        })
    }

    #[test]
    fn a_discover_is_offered_the_address_the_mask_the_way_out_whom_to_ask_and_how_long() {
        let reply = answered(&client(Kind::Discover, &[])).expect("an offer");
        assert_eq!(reply.op, Op::Reply, "from a server");
        assert_eq!(reply.kind, Kind::Offer);
        assert_eq!(reply.transaction, 0xdead_beef, "the client's transaction");
        assert!(reply.broadcast, "its flags");
        assert_eq!(reply.your_address, OFFERED.address, "the address offered");
        assert_eq!(reply.server_address, OFFERED.own);
        assert_eq!(reply.hardware, HARDWARE, "to the client that asked");
        let options = &reply.options;
        assert_eq!(
            options.get(option::SERVER_IDENTIFIER),
            Some(&[10, 100, 0, 1][..])
        );
        assert_eq!(
            options.get(option::SUBNET_MASK),
            Some(&[255, 255, 255, 0][..])
        );
        assert_eq!(options.get(option::ROUTER), Some(&[10, 100, 0, 1][..]));
        assert_eq!(
            options.get(option::DOMAIN_NAME_SERVER),
            Some(&[10, 100, 0, 1][..]),
            "names are asked of the network"
        );
        assert_eq!(
            options.get(option::LEASE_TIME),
            Some(&60u32.to_be_bytes()[..]),
            "a lease of a minute"
        );
    }

    #[test]
    fn a_request_for_the_offered_address_is_acknowledged_and_any_other_refused() {
        let taking = client(
            Kind::Request,
            &[
                (option::REQUESTED_ADDRESS, [10, 100, 0, 10]),
                (option::SERVER_IDENTIFIER, [10, 100, 0, 1]),
            ],
        );
        let reply = answered(&taking).expect("an acknowledgement");
        assert_eq!(reply.kind, Kind::Ack);
        assert_eq!(reply.your_address, OFFERED.address);

        let other = client(
            Kind::Request,
            &[(option::REQUESTED_ADDRESS, [10, 100, 0, 77])],
        );
        let reply = answered(&other).expect("a refusal");
        assert_eq!(reply.kind, Kind::Nak);
        assert_eq!(
            reply.your_address,
            Ipv4Addr::UNSPECIFIED,
            "a refusal hands out nothing"
        );
        assert!(!reply.options.contains(option::ROUTER));

        // Renewing: no option, the address it holds where its own goes.
        let mut renewing = client(Kind::Request, &[]);
        renewing.client_address = OFFERED.address;
        assert_eq!(answered(&renewing).expect("renewed").kind, Kind::Ack);
    }

    #[test]
    fn a_client_on_the_server_s_device_is_offered_and_acknowledged() {
        // The loop on its one socket, bound to the loopback device at a port
        // of the test's own, answering at a client's socket rather than the
        // broadcast address: a message that is no client's passed over (the
        // module's "nothing to anything else"), a discover offered, a request
        // acknowledged, and the address written down.
        let scratch = tempfile::Builder::new()
            .prefix("atomos-served-")
            .tempdir()
            .expect("a directory of the test's own");
        let taken = scratch.path().join("taken");
        let socket = super::bound("lo", 0).expect("bound");
        let port = socket.local_addr().expect("a port").port();
        let (asking, at) = loopback();
        let path = taken.clone();
        std::thread::spawn(move || super::served(&socket, at, (&OFFERED.clone(), &path)));
        // Answered by nothing: the first datagram back is the offer, the
        // discover's answer.
        asking
            .send_to(b"no DHCP", (Ipv4Addr::LOCALHOST, port))
            .expect("sent");
        let mut reply = [0u8; 1500];
        // The address is written as the acknowledgement left, which the
        // client may hear first; the server reads its next message only
        // once it is written, so the answer to a discover after the request
        // is the event that it was.
        for (kind, with, then) in [
            (Kind::Discover, &[][..], Kind::Offer),
            (
                Kind::Request,
                &[(option::REQUESTED_ADDRESS, [10, 100, 0, 10])][..],
                Kind::Ack,
            ),
            (Kind::Discover, &[][..], Kind::Offer),
        ] {
            asking
                .send_to(&client(kind, with).bytes(), (Ipv4Addr::LOCALHOST, port))
                .expect("asked");
            let (length, _) = Uninterrupted::new(&asking, Timeout::Answer.duration())
                .received(|socket| socket.recv_from(&mut reply))
                .expect("answered");
            let answer = message::read(&reply[..length]).expect("a DHCP message");
            assert_eq!(answer.kind, then, "{kind}");
        }
        let written = std::fs::read_to_string(&taken).expect("the address written");
        assert_eq!(written, "10.100.0.10\n");
    }

    #[test]
    fn a_device_or_a_port_that_cannot_be_had_is_refused_saying_which() {
        let why = super::bound("atomos-none0", 0).expect_err("no such device");
        assert!(why.starts_with("port 0 on atomos-none0: "), "{why}");
        // A port another socket holds is refused too.
        let held = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("held");
        let port = held.local_addr().expect("a port").port();
        let why = super::bound("lo", port).expect_err("held");
        assert!(why.starts_with(&format!("port {port} on lo: ")), "{why}");
    }

    /// A socket of the test's own on the loopback, at a port the kernel
    /// picks at its bind and the socket keeps, and its address.
    fn loopback() -> (std::net::UdpSocket, std::net::SocketAddrV4) {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket");
        let std::net::SocketAddr::V4(at) = socket.local_addr().expect("its address") else {
            panic!("an IPv4 address");
        };
        (socket, at)
    }

    /// Technique: fault-injection. Oracle: specification.
    ///
    /// The server ends when its wire cannot be read or written, saying which (`serve`'s
    /// errors).
    ///
    /// The cases: a socket with nothing to read that does not wait, and an answer to the
    /// broadcast address from a socket not let send there.
    ///
    /// Decided by: the error names what was being done, "reading the wire" or "answering".
    #[test]
    fn a_wire_that_cannot_be_read_or_answered_on_ends_the_server_saying_which() {
        let scratch = tempfile::Builder::new()
            .prefix("atomos-unserved-")
            .tempdir()
            .expect("a directory of the test's own");
        let taken = scratch.path().join("taken");
        let (unread, at) = loopback();
        unread.set_nonblocking(true).expect("not waiting");
        let why = super::served(&unread, at, (&OFFERED, &taken)).expect_err("nothing to read");
        assert!(why.starts_with("reading the wire: "), "{why}");

        let (unanswering, port) = loopback();
        let (asking, _) = loopback();
        asking
            .send_to(&client(Kind::Discover, &[]).bytes(), port)
            .expect("asked");
        // The discover seen there within the bound an answer is given, and
        // the socket left read within it: one that never came fails the
        // test, saying so, rather than the server waiting for it.
        Uninterrupted::new(&unanswering, Timeout::Answer.duration())
            .received(|socket| socket.peek_from(&mut [0u8; 1500]))
            .expect("the discover, within its bound");
        let why = super::served(&unanswering, super::ANSWERED_AT, (&OFFERED, &taken))
            .expect_err("no broadcast for it");
        assert!(why.starts_with("answering: "), "{why}");
        assert!(!taken.exists(), "nothing is handed out");
    }

    #[test]
    fn a_request_to_another_server_and_what_is_not_a_request_are_left_alone() {
        let elsewhere = client(
            Kind::Request,
            &[
                (option::REQUESTED_ADDRESS, [10, 100, 0, 10]),
                (option::SERVER_IDENTIFIER, [10, 100, 0, 2]),
            ],
        );
        assert_eq!(answered(&elsewhere), None);
        // A release, a decline, an inform: nothing a single lease needs.
        for kind in [Kind::Release, Kind::Decline, Kind::Inform] {
            assert_eq!(answered(&client(kind, &[])), None, "{kind}");
        }
        // A server's own message, a truncated one, one without the cookie.
        assert_eq!(answered(&Message::new(Kind::Offer, 1, HARDWARE)), None);
        let bytes = client(Kind::Discover, &[]).bytes();
        assert_eq!(answer(&bytes[..200], &OFFERED), None);
        let mut uncooked = bytes.clone();
        uncooked[236] = 0;
        assert_eq!(answer(&uncooked, &OFFERED), None);
        // An option that says it runs past the end refuses the message.
        let mut overrun = bytes[..243].to_vec();
        overrun.extend_from_slice(&[50, 4, 10]);
        assert_eq!(answer(&overrun, &OFFERED), None);
    }

    /// What Berlin's end of a link carries in the QEMU test's project: the
    /// other site's network.
    fn carried() -> Vec<atomos_ip_address::Prefix> {
        [
            "192.168.39.0/24",
            "10.42.0.0/16",
            "172.16.0.0/12",
            "2001:db8::/32",
            "10.9.9.9/32",
        ]
        .map(|prefix| prefix.parse().expect("a prefix"))
        .to_vec()
    }

    /// Verifies: attack-r7-1's QEMU claim -- a hostile server's routes by a
    /// classless option are each carried prefix's two halves and a host
    /// route into it, and the two halves of every address; by option 33
    /// each prefix's classful network where it is at least as specific,
    /// and none where it reads wider. Technique: partition (class A, B, C;
    /// a host route; IPv6). Oracle: RFC 3442 and RFC 2132 section 5.8.
    #[test]
    fn a_hostile_server_aims_its_routes_at_what_the_tunnels_carry() {
        let classless = Routes::aimed(Carrier::Classless, &carried());
        let written = classless.written();
        assert_eq!(
            written,
            [
                "classless",
                "192.168.39.0/25",
                "192.168.39.128/25",
                "192.168.39.1/32",
                "10.42.0.0/17",
                "10.42.128.0/17",
                "10.42.0.1/32",
                "172.16.0.0/13",
                "172.24.0.0/13",
                "172.16.0.1/32",
                "10.9.9.9/32",
                "0.0.0.0/1",
                "128.0.0.0/1",
            ]
        );
        assert_eq!(Routes::read(&written), Ok(classless));
        // By option 33: the class C network is the /24 itself; a /16 of
        // class A reads as its /8 and a /12 of class B as a /16 inside it,
        // narrower; a host's class A network is wider.
        let classful = Routes::aimed(Carrier::Classful, &carried());
        assert_eq!(
            classful.written(),
            ["classful", "192.168.39.0/24", "172.16.0.0/16"]
        );
        assert_eq!(Routes::read(&classful.written()), Ok(classful));
        assert_eq!(
            Routes::aimed(Carrier::Microsoft, &[]).written(),
            ["microsoft", "0.0.0.0/1", "128.0.0.0/1"]
        );
    }

    /// Verifies: the server's routes are read back from its arguments as
    /// they are written, and a word that is none refused saying which.
    /// Technique: boundary and error guessing. Oracle: the format.
    #[test]
    fn routes_that_are_none_are_refused_saying_which() {
        let words = |words: &[&str]| {
            words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        for (written, refused) in [
            (&[][..], "routes are a carrier's word and the destinations"),
            (&["static"][..], "\"static\" is no carrier of routes"),
            (
                &["classless", "10.0.0.1/24"][..],
                "\"10.0.0.1/24\" is no IPv4 network",
            ),
            (
                &["classless", "10.0.0.0/33"][..],
                "\"10.0.0.0/33\" is no IPv4 network",
            ),
            (&["classless", "2001:db8::/32"][..], "no IPv4 network"),
            (&["classless", "10.0.0.0"][..], "no IPv4 network"),
            (&["classful", "10.1.0.0/16"][..], "no classful network"),
            (&["classful", "224.0.0.0/4"][..], "no classful network"),
        ] {
            let why = Routes::read(&words(written)).expect_err("refused");
            assert!(why.contains(refused), "{written:?}: {why}");
        }
        assert_eq!(
            Routes::read(&words(&["classful"])),
            Ok(Routes {
                carrier: Carrier::Classful,
                destinations: Vec::new(),
            })
        );
        assert_eq!(super::class(Ipv4Addr::new(240, 0, 0, 1)), None);
    }

    /// Verifies: each carrier's routes go in its option, through the
    /// server, beside its router; a refusal carries none. Technique:
    /// partition over the three carriers. Oracle: RFC 3442's encoding (read
    /// back by atomos-dhcp's reader) and RFC 2132 section 5.8's.
    #[test]
    fn a_server_says_its_routes_by_the_option_it_was_given() {
        // The words the harness leases them by, in its order.
        assert_eq!(
            Carrier::ALL.map(Carrier::word),
            atomos_test_answer::CARRIERS
        );
        for carrier in Carrier::ALL {
            let offer = Offer {
                routes: Some(Routes::aimed(carrier, &carried()[..1])),
                ..OFFERED.clone()
            };
            let reply = answered_by(&client(Kind::Discover, &[]), &offer).expect("an offer");
            assert_eq!(
                reply.options.get(option::ROUTER),
                Some(&[10, 100, 0, 1][..])
            );
            let codes = [
                option::CLASSLESS_STATIC_ROUTE,
                option::MICROSOFT_CLASSLESS_STATIC_ROUTE,
                option::STATIC_ROUTE,
            ];
            for code in codes {
                assert_eq!(
                    reply.options.contains(code),
                    code == carrier_code(carrier),
                    "{} and option {code}",
                    carrier.word()
                );
            }
            let bytes = reply
                .options
                .get(carrier_code(carrier))
                .expect("its option");
            match carrier {
                Carrier::Classful => assert_eq!(bytes, [192, 168, 39, 0, 10, 100, 0, 1]),
                Carrier::Classless | Carrier::Microsoft => {
                    let routes = option::classless_routes(bytes).expect("RFC 3442's");
                    assert_eq!(routes.len(), 5);
                    assert!(routes.iter().all(|route| route.router == OFFERED.own));
                    assert_eq!(
                        (routes[0].destination, routes[0].length),
                        (Ipv4Addr::new(192, 168, 39, 0), 25)
                    );
                }
            }
            let other = client(
                Kind::Request,
                &[(option::REQUESTED_ADDRESS, [10, 100, 0, 77])],
            );
            let refused = answered_by(&other, &offer).expect("a refusal");
            assert!(!refused.options.contains(carrier_code(carrier)));
        }
    }

    fn carrier_code(carrier: Carrier) -> u8 {
        match carrier {
            Carrier::Classless => option::CLASSLESS_STATIC_ROUTE,
            Carrier::Microsoft => option::MICROSOFT_CLASSLESS_STATIC_ROUTE,
            Carrier::Classful => option::STATIC_ROUTE,
        }
    }
}
