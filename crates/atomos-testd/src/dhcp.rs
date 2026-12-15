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

use atomos_journal::said;

/// The port a server is asked on, and the one a client is answered on.
const SERVER_PORT: u16 = 67;
const CLIENT_PORT: u16 = 68;

/// The four bytes after the fixed header that say the rest are options.
const COOKIE: [u8; 4] = [99, 130, 83, 99];

/// Where the options begin: the fixed header, and the cookie.
const OPTIONS: usize = 240;

const DISCOVER: u8 = 1;
const OFFER: u8 = 2;
const REQUEST: u8 = 3;
const ACK: u8 = 5;
const NAK: u8 = 6;

const SUBNET_MASK: u8 = 1;
const ROUTER: u8 = 3;
const DOMAIN_NAME_SERVER: u8 = 6;
const REQUESTED_ADDRESS: u8 = 50;
const LEASE_TIME: u8 = 51;
const MESSAGE_TYPE: u8 = 53;
const SERVER_ID: u8 = 54;
const END: u8 = 255;
const PAD: u8 = 0;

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

/// What a client sent, as far as the server needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Asked {
    kind: u8,
    /// The client's hardware address, which the answer is addressed to.
    pub(crate) hardware: [u8; 6],
    /// The address it asks for, if it names one.
    requested: Option<Ipv4Addr>,
    /// The server it answers, if it names one.
    server: Option<Ipv4Addr>,
}

/// What a client's message asks, or `None` for one that is not a client's
/// DHCP message.
pub(crate) fn asked(message: &[u8]) -> Option<Asked> {
    // A request from a client on Ethernet, with the cookie where it belongs.
    if message.len() < OPTIONS || message[0] != 1 || message[1] != 1 || message[2] != 6 {
        return None;
    }
    if message[236..OPTIONS] != COOKIE {
        return None;
    }
    let mut asked = Asked {
        kind: 0,
        hardware: message[28..34].try_into().ok()?,
        requested: None,
        server: None,
    };
    let mut at = OPTIONS;
    while at < message.len() {
        let code = message[at];
        if code == END {
            break;
        }
        if code == PAD {
            at += 1;
            continue;
        }
        let length = usize::from(*message.get(at + 1)?);
        let value = message.get(at + 2..at + 2 + length)?;
        let address = || <[u8; 4]>::try_from(value).ok().map(Ipv4Addr::from);
        match code {
            MESSAGE_TYPE => asked.kind = *value.first()?,
            REQUESTED_ADDRESS => asked.requested = address(),
            SERVER_ID => asked.server = address(),
            _ => {}
        }
        at += 2 + length;
    }
    (asked.kind != 0).then_some(asked)
}

/// The answer to what a client asked, if it gets one: an offer to a
/// discover, an acknowledgement or a refusal to a request meant for this
/// server, and nothing to anything else.
pub(crate) fn answer(message: &[u8], offer: Offer) -> Option<Vec<u8>> {
    let asked = asked(message)?;
    let kind = match asked.kind {
        DISCOVER => OFFER,
        REQUEST if asked.server.is_some_and(|server| server != offer.own) => return None,
        REQUEST => {
            // A request names the address it takes, as an option while it
            // selects one and as its own address while it renews.
            let renewing = Ipv4Addr::from(<[u8; 4]>::try_from(&message[12..16]).ok()?);
            let wanted = asked.requested.unwrap_or(renewing);
            if wanted == offer.address { ACK } else { NAK }
        }
        _ => return None,
    };

    let mut reply = vec![0u8; OPTIONS];
    reply[0] = 2; // from a server
    reply[1] = 1; // on Ethernet
    reply[2] = 6;
    reply[4..8].copy_from_slice(&message[4..8]); // the client's transaction
    reply[10..12].copy_from_slice(&message[10..12]); // and its flags
    if kind != NAK {
        reply[16..20].copy_from_slice(&offer.address.octets());
    }
    reply[20..24].copy_from_slice(&offer.own.octets());
    reply[28..44].copy_from_slice(&message[28..44]);
    reply[236..OPTIONS].copy_from_slice(&COOKIE);

    let mask = u32::MAX
        .checked_shl(32 - u32::from(offer.prefix))
        .unwrap_or(0);
    let mut option = |code: u8, value: &[u8]| {
        reply.push(code);
        reply.push(u8::try_from(value.len()).unwrap_or(u8::MAX));
        reply.extend_from_slice(value);
    };
    option(MESSAGE_TYPE, &[kind]);
    option(SERVER_ID, &offer.own.octets());
    if kind != NAK {
        option(LEASE_TIME, &LEASE.to_be_bytes());
        option(SUBNET_MASK, &mask.to_be_bytes());
        option(ROUTER, &offer.own.octets());
        option(DOMAIN_NAME_SERVER, &offer.own.octets());
    }
    reply.push(END);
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
pub(crate) fn serve(device: &str, offer: Offer, taken: &std::path::Path) -> Result<(), String> {
    let socket = bound(device, SERVER_PORT)?;
    let to = SocketAddrV4::new(Ipv4Addr::BROADCAST, CLIENT_PORT);
    served(&socket, to, (offer, taken))
}

/// [`serve`]'s loop: what arrives at `socket` answered, at `to`, until the
/// socket fails.
fn served(
    socket: &UdpSocket,
    to: SocketAddrV4,
    (offer, taken): (Offer, &std::path::Path),
) -> Result<(), String> {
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
            .send_to(&reply, to)
            .map_err(|error| failed("answering", error))?;
        // The message type is the first option the reply carries.
        if reply.get(OPTIONS + 2) == Some(&ACK) {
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
    use atomos_testkit::timeout::Timeout;

    use super::{ACK, DISCOVER, NAK, OFFER, OPTIONS, Offer, REQUEST, answer, asked};

    const OFFERED: Offer = Offer {
        own: Ipv4Addr::new(10, 100, 0, 1),
        address: Ipv4Addr::new(10, 100, 0, 10),
        prefix: 24,
    };

    const HARDWARE: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x30, 0x01];

    /// A client's message of this kind, with these options after its type.
    fn client(kind: u8, options: &[(u8, &[u8])]) -> Vec<u8> {
        let mut message = vec![0u8; OPTIONS];
        message[0] = 1;
        message[1] = 1;
        message[2] = 6;
        message[4..8].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        message[10] = 0x80; // answer by broadcast
        message[28..34].copy_from_slice(&HARDWARE);
        message[236..OPTIONS].copy_from_slice(&[99, 130, 83, 99]);
        message.extend_from_slice(&[53, 1, kind]);
        for (code, value) in options {
            message.push(*code);
            message.push(u8::try_from(value.len()).expect("short"));
            message.extend_from_slice(value);
        }
        message.push(255);
        message
    }

    /// The options of a server's reply, by code.
    fn options(reply: &[u8]) -> std::collections::BTreeMap<u8, Vec<u8>> {
        let mut found = std::collections::BTreeMap::new();
        let mut at = OPTIONS;
        while reply[at] != 255 {
            let length = usize::from(reply[at + 1]);
            found.insert(reply[at], reply[at + 2..at + 2 + length].to_vec());
            at += 2 + length;
        }
        found
    }

    #[test]
    fn a_discover_is_offered_the_address_the_mask_the_way_out_whom_to_ask_and_how_long() {
        let reply = answer(&client(DISCOVER, &[]), OFFERED).expect("an offer");
        assert_eq!(reply[0], 2, "from a server");
        assert_eq!(
            &reply[4..8],
            &[0xde, 0xad, 0xbe, 0xef],
            "the client's transaction"
        );
        assert_eq!(reply[10], 0x80, "its flags");
        assert_eq!(&reply[16..20], &[10, 100, 0, 10], "the address offered");
        assert_eq!(&reply[28..34], &HARDWARE, "to the client that asked");
        let options = options(&reply);
        assert_eq!(options[&53], [OFFER]);
        assert_eq!(options[&54], [10, 100, 0, 1]);
        assert_eq!(options[&1], [255, 255, 255, 0]);
        assert_eq!(options[&3], [10, 100, 0, 1]);
        assert_eq!(
            options[&6],
            [10, 100, 0, 1],
            "names are asked of the network"
        );
        assert_eq!(options[&51], 60u32.to_be_bytes(), "a lease of a minute");
    }

    #[test]
    fn a_request_for_the_offered_address_is_acknowledged_and_any_other_refused() {
        let taking = client(REQUEST, &[(50, &[10, 100, 0, 10]), (54, &[10, 100, 0, 1])]);
        let reply = answer(&taking, OFFERED).expect("an acknowledgement");
        assert_eq!(options(&reply)[&53], [ACK]);
        assert_eq!(&reply[16..20], &[10, 100, 0, 10]);

        let other = client(REQUEST, &[(50, &[10, 100, 0, 77])]);
        let reply = answer(&other, OFFERED).expect("a refusal");
        assert_eq!(options(&reply)[&53], [NAK]);
        assert_eq!(&reply[16..20], &[0, 0, 0, 0], "a refusal hands out nothing");
        assert!(!options(&reply).contains_key(&3));

        // Renewing: no option, the address it holds where its own goes.
        let mut renewing = client(REQUEST, &[]);
        renewing[12..16].copy_from_slice(&[10, 100, 0, 10]);
        assert_eq!(
            options(&answer(&renewing, OFFERED).expect("renewed"))[&53],
            [ACK]
        );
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
            (DISCOVER, &[][..], OFFER),
            (REQUEST, &[(50, &[10, 100, 0, 10][..])][..], ACK),
        ] {
            asking
                .send_to(&client(kind, with), (Ipv4Addr::LOCALHOST, port))
                .expect("asked");
            let (length, _) = Uninterrupted::new(&asking, Timeout::Answer.duration())
                .received(|socket| socket.recv_from(&mut reply))
                .expect("answered");
            assert_eq!(options(&reply[..length])[&53], [then], "{kind}");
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

    #[test]
    fn a_request_to_another_server_and_what_is_not_a_request_are_left_alone() {
        let elsewhere = client(REQUEST, &[(50, &[10, 100, 0, 10]), (54, &[10, 100, 0, 2])]);
        assert_eq!(answer(&elsewhere, OFFERED), None);
        // A release, a decline, an inform: nothing a single lease needs.
        for kind in [4, 7, 8] {
            assert_eq!(answer(&client(kind, &[]), OFFERED), None, "{kind}");
        }
        // A server's own message, a truncated one, one without the cookie.
        let mut from_a_server = client(DISCOVER, &[]);
        from_a_server[0] = 2;
        assert_eq!(answer(&from_a_server, OFFERED), None);
        assert_eq!(answer(&client(DISCOVER, &[])[..200], OFFERED), None);
        let mut uncooked = client(DISCOVER, &[]);
        uncooked[236] = 0;
        assert_eq!(answer(&uncooked, OFFERED), None);
        // An option that says it runs past the end is not read past it, and
        // the message is not one.
        let mut overrun = client(DISCOVER, &[]);
        overrun.truncate(overrun.len() - 1);
        overrun.extend_from_slice(&[50, 4, 10]);
        assert_eq!(asked(&overrun), None);
    }
}
