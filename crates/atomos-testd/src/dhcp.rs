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

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};

use atomos_dhcp::message::{self, CLIENT_PORT, Kind, Message, Op, SERVER_PORT};
use atomos_dhcp::option;
use atomos_error::said;

/// How long an address is handed out for: a minute, which a client renews
/// every half of -- so that a server gone for longer, as a disturbance
/// takes it away (Q-187), is one the client's lease runs out without, and a
/// test of that waits a minute and a half rather than ten.
const LEASE: u32 = 60;

/// What the server hands out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Offer {
    /// The server's own address, which is also the way out.
    pub(crate) own: Ipv4Addr,
    /// The address it hands the client.
    pub(crate) address: Ipv4Addr,
    pub(crate) prefix: u8,
}

/// The answer to what a client asked, if it gets one: an offer to a
/// discover, an acknowledgement or a refusal to a request meant for this
/// server, and nothing to anything else -- a server's message, one that is
/// none (atomos-dhcp's reader says which), a release, a decline, an inform.
pub(crate) fn answer(message: &[u8], offer: Offer) -> Option<Message> {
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
    }
    Some(reply)
}

/// Serve DHCP until stopped on the network of the device `device`, on which
/// `offer.own` is the server's own address, handing `offer.address` out and
/// writing it to `taken` once a client has it -- in a namespace of one wire,
/// as the prober does, or on a machine of several, as a breaker does.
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
    offer: Offer,
    taken: &std::path::Path,
) -> Result<std::convert::Infallible, String> {
    served(&bound(device, SERVER_PORT)?, ANSWERED_AT, (offer, taken))
}

/// Where every answer goes: the clients' port at the broadcast address, the
/// only one a client without an address hears.
const ANSWERED_AT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::BROADCAST, CLIENT_PORT);

/// [`serve`]'s loop: what arrives at `socket` answered, at `to`, until the
/// socket fails.
fn served(
    socket: &UdpSocket,
    to: SocketAddrV4,
    (offer, taken): (Offer, &std::path::Path),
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
        }
    }
}

/// A socket on `port` at every address, bound to the device `device`, that
/// may send to the broadcast address.
fn bound(device: &str, port: u16) -> Result<UdpSocket, String> {
    use socket2::{Domain, Socket, Type};

    let refused = |error: std::io::Error| format!("port {port} on {device}: {}", said(&error));
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).map_err(refused)?;
    socket
        .bind_device(Some(device.as_bytes()))
        .map_err(refused)?;
    socket.set_broadcast(true).map_err(refused)?;
    socket
        .bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())
        .map_err(refused)?;
    Ok(socket.into())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_dhcp::message::{self, HardwareAddress, Kind, Message, Op};
    use atomos_dhcp::option;
    use atomos_testkit::timeout::Timeout;

    use super::{Offer, answer};

    const OFFERED: Offer = Offer {
        own: Ipv4Addr::new(10, 100, 0, 1),
        address: Ipv4Addr::new(10, 100, 0, 10),
        prefix: 24,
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
        answer(&asked.bytes(), OFFERED).map(|reply| {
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
        // broadcast address: a discover offered, a request acknowledged, and
        // the address written down.
        let scratch = tempfile::Builder::new()
            .prefix("atomos-served-")
            .tempdir()
            .expect("a directory of the test's own");
        let taken = scratch.path().join("taken");
        let socket = super::bound("lo", 0).expect("bound");
        let port = socket.local_addr().expect("a port").port();
        let asking = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a client");
        let std::net::SocketAddr::V4(at) = asking.local_addr().expect("its address") else {
            panic!("an IPv4 address");
        };
        let path = taken.clone();
        std::thread::spawn(move || super::served(&socket, at, (OFFERED, &path)));
        let mut reply = [0u8; 1500];
        for (kind, with, then) in [
            (Kind::Discover, &[][..], Kind::Offer),
            (
                Kind::Request,
                &[(option::REQUESTED_ADDRESS, [10, 100, 0, 10])][..],
                Kind::Ack,
            ),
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
        // Written as the acknowledgement left, which the client may hear
        // first.
        let mut written = String::new();
        for _ in 0..100 {
            written = std::fs::read_to_string(&taken).unwrap_or_default();
            if !written.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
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

    /// Technique: partition. Oracle: observation.
    ///
    /// The server serves on its network's device, and says the device it could not have
    /// (`serve`'s errors).
    ///
    /// The cases: a device no machine has.
    ///
    /// Decided by: the refusal names the server's port and the device, as `bound` says it.
    #[test]
    fn a_server_on_a_device_that_is_not_there_says_its_port_and_the_device() {
        let scratch = tempfile::Builder::new()
            .prefix("atomos-serve-")
            .tempdir()
            .expect("a directory of the test's own");
        let why = super::serve("atomos-none0", OFFERED, &scratch.path().join("taken"))
            .expect_err("no such device");
        assert!(why.starts_with("port 67 on atomos-none0: "), "{why}");
        assert!(
            !scratch.path().join("taken").exists(),
            "nothing is handed out"
        );
    }

    /// Technique: state-transition. Oracle: specification.
    ///
    /// A message that is no client's is passed over and the next answered (the module's
    /// "nothing to anything else").
    ///
    /// The cases: an unanswered datagram before a discover.
    ///
    /// Decided by: the first datagram back is the offer, RFC 2131's answer to the discover.
    #[test]
    fn what_is_no_client_s_message_is_passed_over_and_the_next_answered() {
        let scratch = tempfile::Builder::new()
            .prefix("atomos-passed-over-")
            .tempdir()
            .expect("a directory of the test's own");
        let taken = scratch.path().join("taken");
        let (server, port) = loopback();
        let (asking, at) = loopback();
        std::thread::spawn(move || super::served(&server, at, (OFFERED, &taken)));
        asking.send_to(b"no DHCP", port).expect("sent");
        asking
            .send_to(&client(Kind::Discover, &[]).bytes(), port)
            .expect("asked");
        let mut reply = [0u8; 1500];
        let (length, _) = Uninterrupted::new(&asking, Timeout::Answer.duration())
            .received(|socket| socket.recv_from(&mut reply))
            .expect("answered");
        let answer = message::read(&reply[..length]).expect("a DHCP message");
        assert_eq!(answer.kind, Kind::Offer, "the discover's, first");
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
        let why = super::served(&unread, at, (OFFERED, &taken)).expect_err("nothing to read");
        assert!(why.starts_with("reading the wire: "), "{why}");

        let (unanswering, port) = loopback();
        let (asking, _) = loopback();
        asking
            .send_to(&client(Kind::Discover, &[]).bytes(), port)
            .expect("asked");
        let why = super::served(&unanswering, super::ANSWERED_AT, (OFFERED, &taken))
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
        assert_eq!(answer(&bytes[..200], OFFERED), None);
        let mut uncooked = bytes.clone();
        uncooked[236] = 0;
        assert_eq!(answer(&uncooked, OFFERED), None);
        // An option that says it runs past the end refuses the message.
        let mut overrun = bytes[..243].to_vec();
        overrun.extend_from_slice(&[50, 4, 10]);
        assert_eq!(answer(&overrun, OFFERED), None);
    }
}
