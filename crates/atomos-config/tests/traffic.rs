// SPDX-License-Identifier: Apache-2.0

//! The classification of a run's wires (`traffic:encrypted`; STD-SEC-59):
//! every frame and flow of the machine's own is an encrypted or
//! authenticated protocol, a row of the link's own protocols or of §12's
//! exemptions, or what the configuration declares -- and anything else a
//! finding. Frames are made here byte by byte as RFC 791, 793, 768, 792,
//! 826, 1332, 1877, 2131, 2132, 2516, 3376, 5905 and 8915 lay them out,
//! which is the oracle of every test below -- and multicast DNS's messages
//! as RFC 1035 section 4.1 and RFC 6762 lay them out, carried over IPv6 as
//! RFC 8200 lays it out.

use std::net::Ipv4Addr;

use atomos_config::expectations::traffic::{
    Answered, CLAIM, Card, Clear, Declared, Error, NamesAsked, Sent, Speaks, Taken, Verdict,
    answered, classified, declared_in, findings, read, sent, taken,
};
use atomos_config::expectations::{Breaker, Check, Expectation, Level, Origin, wire};
use atomos_config::schema::firewall::{Port, Protocol};
use atomos_dns::edns::Edns;
use atomos_dns::message::{
    CLASS_IN, Data, Flag, Flags, HEADER, Message, Question, Record, TYPE_A, TYPE_PTR,
};
use atomos_dns::name::Name;
use proptest::collection::vec;
use proptest::prelude::*;

const MACHINE: [u8; 6] = [0x52, 0x54, 0x00, 0xa0, 0x00, 0x00];
const CLIENT: [u8; 6] = [0x52, 0x54, 0x00, 0xa1, 0x00, 0x00];
const OFFICE: [u8; 4] = [192, 168, 10, 1];
const LAPTOP: [u8; 4] = [192, 168, 10, 131];
const UPLINK: [u8; 4] = [198, 18, 0, 10];
/// Multicast DNS's group and port (RFC 6762 section 3), as atomos-mdns has
/// them.
const GROUP: [u8; 4] = atomos_mdns::browse::GROUP.octets();
const MDNS_PORT: u16 = atomos_mdns::browse::PORT;
const WORLD: [u8; 4] = [203, 0, 113, 80];
/// The router of the machine's own project on the uplink, which runs that
/// network and answers names there.
const PROJECT_ROUTER: [u8; 4] = [198, 18, 0, 1];

/// An IPv4 packet of `protocol` from `from` to `to`, carrying `segment`.
fn ip(protocol: u8, from: [u8; 4], to: [u8; 4], segment: &[u8]) -> Vec<u8> {
    let total = u16::try_from(20 + segment.len()).expect("small");
    let mut out = vec![0x45, 0];
    out.extend(total.to_be_bytes());
    out.extend([0, 0, 0, 0, 64, protocol, 0, 0]);
    out.extend(from);
    out.extend(to);
    out.extend(segment);
    out
}

/// A TCP or UDP segment from port `from` to port `to`, opening a TCP
/// conversation where `opens`, carrying `payload`.
fn segment(protocol: Protocol, from: u16, to: u16, opens: bool, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(from.to_be_bytes());
    out.extend(to.to_be_bytes());
    match protocol {
        Protocol::Tcp => {
            out.extend([0; 8]);
            out.push(5 << 4);
            out.push(if opens { 0x02 } else { 0x18 });
            out.extend([0; 6]);
        }
        Protocol::Udp => {
            let length = u16::try_from(8 + payload.len()).expect("small");
            out.extend(length.to_be_bytes());
            out.extend([0, 0]);
        }
    }
    out.extend(payload);
    out
}

/// An Ethernet frame from `card` of the `EtherType` `kind`.
fn ethernet(card: [u8; 6], kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x52, 0x54, 0x00, 0xff, 0xff, 0xff];
    out.extend(card);
    out.extend(kind.to_be_bytes());
    out.extend(payload);
    out
}

/// The layer 2 update an access point sends in the name of `station`, to
/// `to`, its six bytes as given (IEEE 802.11F; Linux's mac80211).
fn layer2_update(station: [u8; 6], to: [u8; 6], said: [u8; 6]) -> Vec<u8> {
    let mut out = to.to_vec();
    out.extend(station);
    out.extend(6_u16.to_be_bytes());
    out.extend(said);
    out
}

/// The layer 2 update's six bytes: LLC's null DSAP, SSAP 1, XID with the
/// final bit, and XID's information.
const XID: [u8; 6] = [0x00, 0x01, 0xaf, 0x81, 0x01, 0x00];

/// A frame from `card` of `protocol` from `from` to `to`.
fn frame(
    card: [u8; 6],
    protocol: Protocol,
    (from, to): (([u8; 4], u16), ([u8; 4], u16)),
    opens: bool,
    payload: &[u8],
) -> Vec<u8> {
    let number = match protocol {
        Protocol::Tcp => 6,
        Protocol::Udp => 17,
    };
    ethernet(
        card,
        0x0800,
        &ip(
            number,
            from.0,
            to.0,
            &segment(protocol, from.1, to.1, opens, payload),
        ),
    )
}

/// An ICMP message of `kind` from `from` to `to`, of the identifier 1.
fn icmp(card: [u8; 6], kind: u8, from: [u8; 4], to: [u8; 4]) -> Vec<u8> {
    echo(card, kind, (from, to), 1)
}

/// An ICMP message of `kind` from `from` to `to`, of the identifier `id`.
fn echo(card: [u8; 6], kind: u8, (from, to): ([u8; 4], [u8; 4]), id: u16) -> Vec<u8> {
    let mut message = vec![kind, 0, 0, 0];
    message.extend(id.to_be_bytes());
    message.extend([0, 1]);
    ethernet(card, 0x0800, &ip(1, from, to, &message))
}

/// A `WireGuard` message of `kind`, `length` bytes long (the protocol's
/// whitepaper, section 5.4).
fn wireguard(kind: u8, length: usize) -> Vec<u8> {
    let mut out = vec![kind, 0, 0, 0];
    out.resize(length, 7);
    out
}

/// An ARP reply from `card`, which says it has `address`.
fn arp(card: [u8; 6], address: [u8; 4]) -> Vec<u8> {
    let mut body = vec![0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x02];
    body.extend(card);
    body.extend(address);
    body.extend([0; 10]);
    ethernet(card, 0x0806, &body)
}

/// `frames` as QEMU's `filter-dump` writes them, a second apart.
fn capture(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 128, 0, 0, 0, 1, 0, 0, 0,
    ];
    for (second, frame) in (0u32..).zip(frames) {
        let length = u32::try_from(frame.len()).expect("small");
        out.extend(second.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(length.to_le_bytes());
        out.extend(length.to_le_bytes());
        out.extend(frame);
    }
    out
}

/// The same, as a machine of the other byte order writes them: every word
/// of the header and of each record big-endian.
fn capture_big_endian(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![
        0xa1, 0xb2, 0xc3, 0xd4, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 128, 0, 0, 0, 1,
    ];
    for (second, frame) in (0u32..).zip(frames) {
        let length = u32::try_from(frame.len()).expect("small");
        out.extend(second.to_be_bytes());
        out.extend(0u32.to_be_bytes());
        out.extend(length.to_be_bytes());
        out.extend(length.to_be_bytes());
        out.extend(frame);
    }
    out
}

/// A router's declaration: SSH, the resolver, DHCP and the clock it serves,
/// NTS's key exchange, a service of the operator's own on tcp/5201, a
/// `WireGuard` access, the reflector's ports -- and names asked as `names`
/// says; providing the office's network, 192.168.10.0/24, alone -- the
/// uplink it is a client of, which its project's router runs, and whose
/// names under `office.example.com` its own resolver asks that router.
fn declared_router(names: NamesAsked) -> Declared {
    Declared {
        answers: vec![
            (Port::tcp(22), Speaks::Ssh),
            (Port::udp(53), Speaks::Dns),
            (Port::tcp(53), Speaks::Dns),
            (Port::udp(67), Speaks::Dhcp),
            (Port::udp(123), Speaks::Ntp),
            (Port::tcp(4460), Speaks::Tls),
            (Port::tcp(5201), Speaks::Service),
            (Port::udp(51820), Speaks::WireGuard),
            (Port::udp(1900), Speaks::Discovery),
            (Port::udp(MDNS_PORT), Speaks::Discovery),
            (Port::udp(61_900), Speaks::Discovery),
        ],
        names,
        provides: vec![(Ipv4Addr::from(OFFICE), 24)],
        project_resolvers: vec![Ipv4Addr::from(PROJECT_ROUTER)],
        project_zones: vec!["office.example.com".to_owned()],
    }
}

/// What `frames` say the machine said that it may not, declared as
/// `declared`: the machine having said, to ARP, that the office's address
/// and the uplink's are its.
fn found_as(frames: &[Vec<u8>], declared: &Declared) -> Vec<String> {
    let mut all = vec![arp(MACHINE, OFFICE), arp(MACHINE, UPLINK)];
    all.extend(frames.iter().cloned());
    let mut captured = read(&capture(&all[..1])).expect("read");
    // Read card by card as a run reads its cards, and joined.
    captured.extend(read(&capture(&all[1..])).expect("read"));
    findings(&captured, &[Card(MACHINE)], declared)
}

/// The same, of a router asking names over TLS.
fn found(frames: &[Vec<u8>]) -> Vec<String> {
    found_as(frames, &declared_router(NamesAsked::OverTls))
}

/// What the machine answers on `port` of `protocol` when the laptop opens
/// it, saying `said`.
fn answered_on(protocol: Protocol, port: u16, said: &[u8]) -> Vec<String> {
    found(&[
        frame(
            CLIENT,
            protocol,
            ((LAPTOP, 40000), (OFFICE, port)),
            true,
            b"?",
        ),
        frame(
            MACHINE,
            protocol,
            ((OFFICE, port), (LAPTOP, 40000)),
            false,
            said,
        ),
    ])
}

/// What the machine asks of the world on `port` of `protocol`, saying
/// `said`, names asked as `names` says.
fn asked(protocol: Protocol, port: u16, said: &[u8], names: NamesAsked) -> Vec<String> {
    asked_after(&[], protocol, port, said, names)
}

/// The same, after `before`.
fn asked_after(
    before: &[Vec<u8>],
    protocol: Protocol,
    port: u16,
    said: &[u8],
    names: NamesAsked,
) -> Vec<String> {
    let mut frames = before.to_vec();
    frames.push(frame(
        MACHINE,
        protocol,
        ((UPLINK, 41000), (WORLD, port)),
        true,
        said,
    ));
    found_as(&frames, &declared_router(names))
}

/// A DHCP server's reply from `card` to the machine, carrying `options`
/// behind BOOTP's 236 bytes and the magic cookie (RFC 2131, section 2).
fn dhcp_reply_naming(card: [u8; 6], options: &[u8]) -> Vec<u8> {
    let mut reply = vec![2, 1, 6, 0];
    reply.resize(236, 0);
    reply.extend([99, 130, 83, 99]);
    reply.extend(options);
    frame(
        card,
        Protocol::Udp,
        (([198, 18, 0, 1], 67), (UPLINK, 68)),
        false,
        &reply,
    )
}

/// An IPCP packet of `code` from `card`, in a PPPoE session, carrying
/// `options` (RFC 1332, section 3).
fn ipcp(card: [u8; 6], code: u8, options: &[u8]) -> Vec<u8> {
    let length = u16::try_from(4 + options.len()).expect("small");
    let mut session = vec![0x11, 0x00, 0x00, 0x01];
    session.extend((length + 2).to_be_bytes());
    session.extend(0x8021u16.to_be_bytes());
    session.extend([code, 1]);
    session.extend(length.to_be_bytes());
    session.extend(options);
    ethernet(card, 0x8864, &session)
}

/// An NTP header of version 4, then an extension field of `field`.
fn ntp(field: Option<u16>) -> Vec<u8> {
    let mut out = vec![0x23];
    out.extend([0; 47]);
    if let Some(field) = field {
        out.extend(field.to_be_bytes());
        out.extend(36u16.to_be_bytes());
        out.extend([0; 32]);
    }
    out
}

/// The name `text` writes.
fn named(text: &str) -> Name {
    text.parse().expect("a name")
}

/// A DNS message (RFC 1035 section 4.1) of the id 0 and `flags`, asking
/// `questions` -- each a name and a type, of class IN -- and answering
/// `answers` -- each a name and what it says, of class IN, kept two
/// minutes.
fn message(flags: Flags, questions: &[(&str, u16)], answers: &[(&str, Data)]) -> Message {
    Message {
        flags,
        questions: questions
            .iter()
            .map(|(name, kind)| Question {
                name: named(name),
                kind: *kind,
                class: CLASS_IN,
            })
            .collect(),
        answers: answers
            .iter()
            .map(|(name, data)| Record {
                name: named(name),
                class: CLASS_IN,
                ttl: 120,
                data: data.clone(),
            })
            .collect(),
        ..Message::default()
    }
}

/// [`message`] on the wire.
fn dns(flags: Flags, questions: &[(&str, u16)], answers: &[(&str, Data)]) -> Vec<u8> {
    message(flags, questions, answers)
        .bytes()
        .expect("a message")
}

/// A standard query's flags: none (RFC 1035 section 4.1.1).
const QUERY: Flags = Flags::from_bits(0);
/// A response's, with authority, as multicast DNS answers (RFC 6762 section
/// 18.4).
const RESPONSE: Flags = QUERY
    .with(Flag::Response, true)
    .with(Flag::Authoritative, true);

/// What the printer's name says: its address.
fn printer() -> Data {
    Data::Address4(Ipv4Addr::new(192, 168, 10, 7))
}

/// A printer's announcement of its address, `printer.local`.
fn announcement() -> Vec<u8> {
    dns(RESPONSE, &[], &[("printer.local", printer())])
}

/// A query for the printers on the link, `_ipp._tcp.local`.
fn browse() -> Vec<u8> {
    dns(QUERY, &[("_ipp._tcp.local", TYPE_PTR)], &[])
}

/// A legacy question for `printer.local`'s address answered, the question
/// repeated (RFC 6762 section 6.7).
fn legacy_answer() -> Vec<u8> {
    let asked = message(QUERY, &[("printer.local", TYPE_A)], &[]);
    let mut answer = Message::reply_to(&asked);
    answer.flags = answer.flags.with(Flag::Authoritative, true);
    answer.answers.push(Record {
        name: named("printer.local"),
        class: CLASS_IN,
        ttl: 120,
        data: printer(),
    });
    answer.bytes().expect("a message")
}

/// An IPv6 packet (RFC 8200 section 3) from `card`, from `from` to `to`, its
/// next header `next`, carrying `payload`.
fn ipv6(card: [u8; 6], next: u8, (from, to): (&str, &str), payload: &[u8]) -> Vec<u8> {
    let address = |text: &str| {
        text.parse::<std::net::Ipv6Addr>()
            .expect("an address")
            .octets()
    };
    let mut packet = vec![0x60, 0, 0, 0];
    packet.extend(u16::try_from(payload.len()).expect("small").to_be_bytes());
    packet.extend([next, 255]);
    packet.extend(address(from));
    packet.extend(address(to));
    packet.extend(payload);
    ethernet(card, 0x86dd, &packet)
}

/// A UDP datagram over IPv6 from `card`, from `from` to `to`, saying `said`.
fn udp6(card: [u8; 6], (from, to): ((&str, u16), (&str, u16)), said: &[u8]) -> Vec<u8> {
    ipv6(
        card,
        17,
        (from.0, to.0),
        &segment(Protocol::Udp, from.1, to.1, false, said),
    )
}

/// Why `said` is no DNS message, as atomos-dns's one reader says it (decision
/// 0271): the oracle of what the classification refuses as none.
fn unread(said: &[u8]) -> String {
    atomos_dns::message::read(said)
        .expect_err("no message")
        .to_string()
}

/// `frames` as QEMU's `filter-dump` writes them with a snapshot length of
/// `kept`: of each, its first `kept` bytes, and its own length beside them.
fn capture_kept(frames: &[Vec<u8>], kept: usize) -> Vec<u8> {
    let mut out = capture(&[]);
    for (second, frame) in (0u32..).zip(frames) {
        let kept = &frame[..frame.len().min(kept)];
        out.extend(second.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(u32::try_from(kept.len()).expect("small").to_le_bytes());
        out.extend(u32::try_from(frame.len()).expect("small").to_le_bytes());
        out.extend(kept);
    }
    out
}

const NONE: [String; 0] = [];

/// The finding of a plain NTP question to the world: its first byte, then
/// thirty-nine of the header's noughts, each a dot.
const PLAIN_NTP: &str = "udp/123 at 203.0.113.80 asked in the clear: \
     #.......................................";

/// Verifies: STD-SEC-59. Technique: partition.
/// Oracle: specification (pcap's header, the magic number and link type 1).
#[test]
fn a_capture_that_is_not_pcap_s_is_refused_by_what_it_is() {
    // Class: P.
    // Malformed inputs, each refused.
    assert!(matches!(read(b"short"), Err(Error::Short)));
    assert!(matches!(read(&[0u8; 24]), Err(Error::NotPcap)));
    let mut other = capture(&[]);
    other[20] = 113;
    assert!(matches!(read(&other), Err(Error::NotEthernet)));
    // A big-endian capture is read as the same frames as a little-endian
    // one; one record longer than what follows it ends the reading there.
    let frames = [arp(MACHINE, UPLINK), icmp(MACHINE, 8, UPLINK, WORLD)];
    let declared = declared_router(NamesAsked::OverTls);
    let little = read(&capture(&frames)).expect("pcap's");
    let big = read(&capture_big_endian(&frames)).expect("pcap's, big-endian");
    let unknown = ["ICMP type 8 to 203.0.113.80, which no row names"];
    assert_eq!(findings(&little, &[Card(MACHINE)], &declared), unknown);
    assert_eq!(findings(&big, &[Card(MACHINE)], &declared), unknown);
    // A frame of IPv4's EtherType too short for its packet's header, and
    // one whose IP header is not version 4's, hold no packet: a finding,
    // never a frame passed over. One too short for Ethernet's own header
    // names no card, and is no frame of the machine's.
    let unread = [
        ethernet(MACHINE, 0x0800, &[]),
        ethernet(
            MACHINE,
            0x0800,
            &ip(1, UPLINK, WORLD, &[8, 0, 0, 0, 0, 1, 0, 1]),
        )
        .into_iter()
        .enumerate()
        .map(|(at, byte)| if at == 14 { 0x65 } else { byte })
        .collect(),
        vec![0x52, 0x54],
    ];
    let nothing = read(&capture(&unread)).expect("pcap's");
    assert_eq!(
        classified(&nothing, &[Card(MACHINE)], &declared),
        [Verdict::Finding(
            "a frame of EtherType 0x0800 that holds no packet the classification reads".to_owned()
        )]
    );
    let mut cut = capture(&frames);
    cut.truncate(cut.len() - 1);
    let cut = read(&cut).expect("pcap's, its last record cut short");
    assert_eq!(findings(&cut, &[Card(MACHINE)], &declared), NONE);
    assert_eq!("52:54:00:a0:00:00".parse::<Card>(), Ok(Card(MACHINE)));
    for wrong in ["52:54:00:a0:00", "52:54:00:a0:00:0g", "525:4:00:a0:00:00"] {
        assert_eq!(
            wrong.parse::<Card>(),
            Err(Error::Hardware(wrong.to_owned()))
        );
    }
}

/// Verifies: STD-SEC-59, STD-SEC-52. Technique: decision-table.
/// Oracle: specification (each protocol's first bytes: RFC 8446's record, RFC 4253's banner).
#[test]
fn what_the_machine_answers_is_held_to_the_protocol_its_opening_declares() {
    // Class: P.
    // What an opening declares x what was said.
    let tls = [0x16, 0x03, 0x03, 0x00, 0x7a];
    assert_eq!(
        answered_on(Protocol::Tcp, 22, b"SSH-2.0-OpenSSH_10.0"),
        NONE
    );
    assert_eq!(answered_on(Protocol::Tcp, 4460, &tls), NONE);
    // A refusal in TLS, as a server answers an auditor's offer of TLS 1.0.
    assert_eq!(
        answered_on(
            Protocol::Tcp,
            4460,
            &[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46]
        ),
        NONE
    );
    assert_eq!(
        answered_on(Protocol::Tcp, 5201, b"N"),
        NONE,
        "the operator's own"
    );
    assert_eq!(answered_on(Protocol::Udp, 53, b"\x12\x34\x81\x80"), NONE);
    assert_eq!(answered_on(Protocol::Tcp, 53, b"\x00\x1c\x12\x34"), NONE);
    assert_eq!(
        answered_on(Protocol::Udp, 123, &ntp(None)),
        NONE,
        "ntp-served"
    );
    assert_eq!(answered_on(Protocol::Udp, 123, &ntp(Some(0x0104))), NONE);
    // WireGuard, each message at the length of its type.
    for (kind, length) in [(2, 92), (3, 64), (4, 32), (4, 1440)] {
        assert_eq!(
            answered_on(Protocol::Udp, 51820, &wireguard(kind, length)),
            NONE,
            "{kind}"
        );
    }
    // DHCP answered to a relay agent, from its port to the agent's.
    let mut offer = vec![2, 1, 6, 1];
    offer.extend([0; 40]);
    assert_eq!(answered_on(Protocol::Udp, 67, &offer), NONE);
    assert_eq!(
        answered_on(Protocol::Udp, 67, b"hello"),
        ["udp/67 answered 192.168.10.131 other than in dhcp: hello"]
    );
    assert_eq!(
        answered_on(Protocol::Tcp, 22, &tls),
        ["tcp/22 answered 192.168.10.131 other than in ssh: ....z"]
    );
    assert_eq!(
        answered_on(Protocol::Tcp, 4460, b"SSH-2.0-OpenSSH_10.0"),
        ["tcp/4460 answered 192.168.10.131 other than in tls: SSH-2.0-OpenSSH_10.0"]
    );
    assert_eq!(
        answered_on(Protocol::Udp, 51820, b"hello"),
        ["udp/51820 answered 192.168.10.131 other than in wireguard: hello"]
    );
    // A message of WireGuard's type at a length none of its messages has,
    // and a type it does not have.
    for (kind, length) in [(1, 100), (2, 93), (3, 63), (4, 33), (4, 16), (5, 148)] {
        assert_eq!(
            answered_on(Protocol::Udp, 51820, &wireguard(kind, length)).len(),
            1,
            "{kind}, {length}"
        );
    }
    assert_eq!(
        answered_on(Protocol::Tcp, 80, b"HTTP/1.1 308 Permanent Redirect\r\n"),
        [
            "tcp/80 answered 192.168.10.131 on a port no opening names: HTTP/1.1 308 Permanent Redirect"
        ]
    );
    assert_eq!(
        answered_on(Protocol::Tcp, 443, &tls),
        ["tcp/443 answered 192.168.10.131 on a port no opening names: ....z"],
        "encrypted, and on a port nothing opened"
    );
}

/// Verifies: STD-SEC-59. Technique: decision-table.
/// Oracle: specification (RFC 8915's extension field types, RFC 7858's port).
#[test]
fn what_the_machine_asks_is_encrypted_or_its_declared_way_of_asking_names() {
    // Class: P.
    // "DNS over TLS, NTS, never
    // unencrypted", and Q-243, never plain NTP for its own clock. The table
    // is over protocol x the declared way of asking names.
    let over = NamesAsked::OverTls;
    assert_eq!(
        asked(Protocol::Tcp, 853, &[0x16, 0x03, 0x01, 0x02, 0x00], over),
        NONE
    );
    assert_eq!(
        asked(Protocol::Tcp, 22, b"SSH-2.0-OpenSSH_10.0", over),
        NONE
    );
    assert_eq!(asked(Protocol::Udp, 51820, &wireguard(1, 148), over), NONE);
    for field in [0x0104, 0x0204, 0x0304, 0x0404] {
        assert_eq!(asked(Protocol::Udp, 123, &ntp(Some(field)), over), NONE);
    }
    assert_eq!(asked(Protocol::Udp, 123, &ntp(None), over), [PLAIN_NTP]);
    assert_eq!(
        asked(Protocol::Udp, 123, &ntp(Some(0x0101)), over),
        [PLAIN_NTP],
        "an extension field that is not NTS's"
    );
    assert_eq!(
        asked(Protocol::Tcp, 80, b"GET /update HTTP/1.1\r\n", over),
        ["tcp/80 at 203.0.113.80 asked in the clear: GET /update HTTP/1.1"]
    );
    // Names in the clear: never of a resolver its own asks upstream,
    // declared or not (STD-SEC-59, Q-634).
    let question = b"\x12\x34\x01\x00";
    let in_the_clear = ["udp/53 at 203.0.113.80 asked in the clear: .4.."];
    assert_eq!(asked(Protocol::Udp, 53, question, over), in_the_clear);
    assert_eq!(
        asked_after(
            &[dhcp_reply_naming(CLIENT, &[6, 4, 203, 0, 113, 80, 255])],
            Protocol::Udp,
            53,
            question,
            over
        ),
        in_the_clear,
        "a machine that runs its own resolver asks nobody in the clear"
    );
    assert_eq!(
        asked(Protocol::Udp, MDNS_PORT, b"\x00\x00\x84\x00", over),
        ["udp/5353 at 203.0.113.80 asked in the clear: ...."],
        "multicast DNS beyond its group is none of the link's"
    );
}

/// A frame of a PPP session of the PPP protocol `number`.
fn ppp(number: u16) -> Vec<u8> {
    let mut session = vec![0x11, 0x00, 0x00, 0x01, 0x00, 0x04];
    session.extend(number.to_be_bytes());
    session.extend([1, 1, 0, 4]);
    ethernet(MACHINE, 0x8864, &session)
}

/// Verifies: STD-SEC-59. Technique: decision-table, boundary.
/// Oracle: specification (RFC 2132's option 6, RFC 1877's options 129 and 131, RFC 1332's
/// Configure-Ack).
#[test]
fn a_capture_tells_the_ppp_protocols_its_sessions_carried_by_their_card() {
    // Verifies: REQ-PPPOE-5
    // Class: P.
    // What a line came to is read from the wire, which no end of it can
    // speak for: every frame of a PPPoE session by the card it came from
    // and its PPP protocol -- IPv4's for a packet of IP -- in order, and
    // nothing of a frame outside a session. Technique: equivalence
    // partitioning over what a frame carries -- a session's control, its
    // authentication, its IPCP, its IP, ARP, plain IP. Oracle: RFC 1661
    // section 2, RFC 2516 section 5.
    let mut in_session = vec![0x11, 0x00, 0x00, 0x01];
    let packet = ip(
        17,
        UPLINK,
        WORLD,
        &segment(Protocol::Udp, 4000, 53, false, b"a"),
    );
    in_session.extend(
        u16::try_from(packet.len() + 2)
            .expect("small")
            .to_be_bytes(),
    );
    in_session.extend(0x0021u16.to_be_bytes());
    in_session.extend(&packet);
    let frames = [
        ppp(0xc021),
        arp(CLIENT, LAPTOP),
        ppp(0xc023),
        ipcp(CLIENT, 1, &[]),
        ethernet(MACHINE, 0x8864, &in_session),
        ethernet(MACHINE, 0x0800, &packet),
    ];
    let read = read(&capture(&frames)).expect("a capture");
    assert_eq!(
        read.in_sessions(),
        [
            (MACHINE, 0xc021),
            (MACHINE, 0xc023),
            (CLIENT, 0x8021),
            (MACHINE, 0x0021)
        ]
    );
}

#[test]
fn a_joined_network_s_resolver_is_asked_in_the_clear_only_where_the_network_named_it() {
    // Class: P.
    // The `dns-joined` row passes a question only to a resolver the capture
    // shows a network naming to the machine. The table is over who named
    // the resolver -- nobody, another resolver, a DHCP server, the
    // provider's IPCP, the machine itself -- and each protocol's options
    // are taken at their bounds.
    let question = b"\x12\x34\x01\x00";
    let joined = |before: &[Vec<u8>]| {
        asked_after(
            before,
            Protocol::Udp,
            53,
            question,
            NamesAsked::OfTheNetwork,
        )
    };
    let unnamed = ["udp/53 at 203.0.113.80 asked in the clear: .4.."];
    assert_eq!(joined(&[]), unnamed, "a resolver nobody named");
    // DHCP: a pad, the message's type, two resolvers -- the world's the
    // second -- and the end.
    let both = [0, 53, 1, 5, 6, 8, 198, 18, 0, 1, 203, 0, 113, 80, 255];
    assert_eq!(joined(&[dhcp_reply_naming(CLIENT, &both)]), NONE);
    assert_eq!(
        joined(&[dhcp_reply_naming(CLIENT, &[6, 4, 198, 18, 0, 1, 255])]),
        unnamed,
        "another resolver named"
    );
    assert_eq!(
        joined(&[dhcp_reply_naming(MACHINE, &both)]),
        unnamed,
        "named by the machine's own card"
    );
    for cut in [
        // After the end, behind an option longer than what is left, and
        // behind a lone pad.
        vec![255, 6, 4, 203, 0, 113, 80],
        vec![53, 9, 5, 6, 4, 203, 0, 113, 80],
        vec![6, 8, 203, 0, 113, 80],
    ] {
        assert_eq!(
            joined(&[dhcp_reply_naming(CLIENT, &cut)]),
            unnamed,
            "{cut:?}"
        );
    }
    let mut request = dhcp_reply_naming(CLIENT, &both);
    request[42] = 1;
    assert_eq!(joined(&[request]), unnamed, "a client's request");
    let mut cookie = dhcp_reply_naming(CLIENT, &both);
    cookie[42 + 236] = 0;
    assert_eq!(joined(&[cookie]), unnamed, "no magic cookie");
    // IPCP: its address, then the primary's and the secondary's resolver
    // agreed.
    let agreed = [
        3, 6, 198, 18, 0, 10, 129, 6, 198, 18, 0, 1, 131, 6, 203, 0, 113, 80,
    ];
    assert_eq!(joined(&[ipcp(CLIENT, 2, &agreed)]), NONE);
    assert_eq!(
        joined(&[ipcp(CLIENT, 2, &[129, 6, 203, 0, 113, 80])]),
        NONE,
        "the primary"
    );
    for (code, options) in [
        // Asked for, not agreed; an option shorter than its own header;
        // one longer than the packet; a resolver's option of another
        // length.
        (1, agreed.to_vec()),
        (2, vec![3, 1, 131, 6, 203, 0, 113, 80]),
        (2, vec![3, 30, 131, 6, 203, 0, 113, 80]),
        (2, vec![131, 8, 203, 0, 113, 80, 0, 0]),
    ] {
        assert_eq!(
            joined(&[ipcp(CLIENT, code, &options)]),
            unnamed,
            "{code}: {options:?}"
        );
    }
    assert_eq!(
        joined(&[ipcp(MACHINE, 2, &agreed)]),
        unnamed,
        "agreed by the machine's own card"
    );
}

/// Verifies: STD-SEC-59. Technique: decision-table.
/// Oracle: specification (the declaration, and RFC 1035's port 53 over UDP and TCP).
#[test]
fn a_resolver_of_the_project_is_asked_in_the_clear_alone_and_as_its_debt() {
    // Class: P.
    // The `dns-project` row (Q-634, M5.132): until the project's router
    // offers DNS over TLS, a machine asks it on port 53 -- a client its
    // project's router serves, and a router asking the project's names of
    // another that runs a network it joins. The row passes a question to
    // an address the configuration names as its project's resolver, and to
    // no other. The table is over the address asked -- the
    // project's resolver, a foreign one, a router the configuration does
    // not name as its project's -- x the port x the way names are asked.
    let question = b"\x12\x34\x01\x00";
    let of = |to: [u8; 4], protocol: Protocol, port: u16, declared: &Declared| {
        let frames = [frame(
            MACHINE,
            protocol,
            ((UPLINK, 41000), (to, port)),
            true,
            question,
        )];
        let mut all = vec![arp(MACHINE, OFFICE), arp(MACHINE, UPLINK)];
        all.extend(frames);
        let verdicts = classified(
            &read(&capture(&all)).expect("read"),
            &[Card(MACHINE)],
            declared,
        );
        verdicts
            .into_iter()
            .filter(|verdict| !matches!(verdict, Verdict::Clear(Clear::Arp)))
            .collect::<Vec<_>>()
    };
    for names in [NamesAsked::OverTls, NamesAsked::OfTheNetwork] {
        let declared = declared_router(names);
        // Any question of a machine that runs no resolver; one that runs
        // its own asks there for the project's names alone, which a
        // question with no name it can read is not (below).
        for protocol in [Protocol::Udp, Protocol::Tcp] {
            let expected = if names == NamesAsked::OfTheNetwork {
                Verdict::Clear(Clear::DnsProject)
            } else {
                Verdict::Finding(format!(
                    "{}/53 at 198.18.0.1 asked in the clear: .4..",
                    protocol.word()
                ))
            };
            assert_eq!(
                of(PROJECT_ROUTER, protocol, 53, &declared),
                [expected],
                "{names:?} {protocol:?}"
            );
        }
        // Another port of the project's router is no question for a name.
        assert_eq!(
            of(PROJECT_ROUTER, Protocol::Tcp, 80, &declared),
            [Verdict::Finding(
                "tcp/80 at 198.18.0.1 asked in the clear: .4..".to_owned()
            )],
            "{names:?}"
        );
        // Breaker: a foreign resolver stays a finding beside the project's.
        assert_eq!(
            of(WORLD, Protocol::Udp, 53, &declared),
            [Verdict::Finding(
                "udp/53 at 203.0.113.80 asked in the clear: .4..".to_owned()
            )],
            "{names:?}"
        );
        // Breaker: a router on the uplink that the configuration does not
        // name as its project's -- another project's -- is a foreign one.
        let elsewhere = Declared {
            project_resolvers: Vec::new(),
            ..declared_router(names)
        };
        assert_eq!(
            of(PROJECT_ROUTER, Protocol::Udp, 53, &elsewhere),
            [Verdict::Finding(
                "udp/53 at 198.18.0.1 asked in the clear: .4..".to_owned()
            )],
            "{names:?}"
        );
    }
    // A resolver both the project names and a network hands out is the
    // project's: its debt ends with M5.132, not with M3.196.
    let handed = [
        dhcp_reply_naming(CLIENT, &[6, 4, 198, 18, 0, 1, 255]),
        frame(
            MACHINE,
            Protocol::Udp,
            ((UPLINK, 41000), (PROJECT_ROUTER, 53)),
            false,
            question,
        ),
    ];
    let mut all = vec![arp(MACHINE, OFFICE), arp(MACHINE, UPLINK)];
    all.extend(handed);
    assert!(
        classified(
            &read(&capture(&all)).expect("read"),
            &[Card(MACHINE)],
            &declared_router(NamesAsked::OfTheNetwork),
        )
        .contains(&Verdict::Clear(Clear::DnsProject))
    );
}

/// Verifies: STD-SEC-59. Technique: boundary.
/// Oracle: specification (RFC 1035's question section, and its message length over TCP).
#[test]
fn a_machine_that_runs_its_own_resolver_asks_the_project_s_router_for_its_zones_alone() {
    // Class: P.
    // The `dns-project` row for a machine that runs its own resolver: it
    // asks the project's for the project's names alone, and a name of the
    // world asked there in the clear is a finding. The names at the zone's
    // edge -- the zone itself, a name below it in another
    // case, a name that ends in its last label alone, the root -- over UDP
    // and TCP, and a question too short to read.
    // A query for `name`'s address, recursion desired, as a resolver asks.
    let query = |name: &str| {
        let mut asked = message(
            Flags::default().with(Flag::RecursionDesired, true),
            &[(name, TYPE_A)],
            &[],
        );
        asked.id = 0x1234;
        asked.bytes().expect("a message")
    };
    // Over TCP after its length (RFC 1035 section 4.2.2).
    let carried = |said: &[u8], protocol: Protocol| {
        if protocol == Protocol::Tcp {
            let mut framed = Vec::new();
            atomos_dns::tcp::write(&mut framed, said).expect("framed");
            framed
        } else {
            said.to_vec()
        }
    };
    let asked_for = |said: &[u8], protocol: Protocol| {
        let mut all = vec![arp(MACHINE, OFFICE), arp(MACHINE, UPLINK)];
        all.push(frame(
            MACHINE,
            protocol,
            ((UPLINK, 41000), (PROJECT_ROUTER, 53)),
            true,
            &carried(said, protocol),
        ));
        classified(
            &read(&capture(&all)).expect("read"),
            &[Card(MACHINE)],
            &declared_router(NamesAsked::OverTls),
        )
        .into_iter()
        .filter(|verdict| !matches!(verdict, Verdict::Clear(Clear::Arp)))
        .collect::<Vec<_>>()
    };
    // A question too short to read: the header, and its name cut within its
    // first label.
    let cut = query("office")[..HEADER + 3].to_vec();
    for protocol in [Protocol::Udp, Protocol::Tcp] {
        for within in ["office.example.com", "desk.OFFICE.Example.COM"] {
            assert_eq!(
                asked_for(&query(within), protocol),
                [Verdict::Clear(Clear::DnsProject)],
                "{protocol:?} {within:?}"
            );
        }
        for beyond in [
            query("example.com"),
            query("backoffice.example.com"),
            query("."),
            cut.clone(),
        ] {
            assert!(
                matches!(
                    asked_for(&beyond, protocol).as_slice(),
                    [Verdict::Finding(why)] if why.contains(" at 198.18.0.1 asked in the clear: ")
                ),
                "{protocol:?} {beyond:?}"
            );
        }
    }
}

/// Verifies: STD-SEC-59. Technique: exhaustive.
/// Oracle: specification (the roadmap's table and the calendar).
#[test]
fn a_debt_row_names_its_question_and_its_roadmap_row_and_lapses_at_its_day() {
    // Class: B.
    // The owner's rule of 2026-12-22: exceptions expire and cannot be
    // forgotten. A row that is no fact of its protocol but an open question
    // (`dns-joined`, `dns-project`) carries its question, the roadmap row that ends it --
    // not yet built -- and its last day, which passed fails this test.
    // Every row is checked.
    let roadmap = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/planning/roadmap.md"),
    )
    .expect("the roadmap");
    let today = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs()
        / 86_400;
    let indebted: Vec<Clear> = Clear::LINK
        .into_iter()
        .chain(Clear::EXEMPT)
        .filter(|clear| clear.row().debt.is_some())
        .collect();
    assert_eq!(indebted, [Clear::DnsJoined, Clear::DnsProject]);
    for clear in indebted {
        let debt = clear.row().debt.expect("a debt");
        assert_ne!(debt.question, "");
        let line = roadmap
            .lines()
            .find(|line| line.starts_with(&format!("| {} |", debt.row)))
            .unwrap_or_else(|| {
                panic!(
                    "{} names {}, no row of the roadmap",
                    clear.row().id,
                    debt.row
                )
            });
        let done: u32 = line
            .rsplit('|')
            .nth(2)
            .and_then(|cell| cell.trim().parse().ok())
            .unwrap_or_else(|| panic!("{line}: no figure of how far it is"));
        assert!(
            done < 90,
            "{}: {} is built; the row goes",
            clear.row().id,
            debt.row
        );
        let day: Vec<i64> = debt
            .until
            .split('-')
            .map(|part| part.parse().expect("a number"))
            .collect();
        let [year, month, day] = day.as_slice() else {
            panic!("{} is no day", debt.until);
        };
        assert!(
            i64::try_from(today).expect("small") <= days_since_1970(*year, *month, *day),
            "{} lapsed on {}: answer {} and build {}, or the owner extends it",
            clear.row().id,
            debt.until,
            debt.question,
            debt.row
        );
    }
}

/// The days from 1970-01-01 to `year-month-day` of the proleptic Gregorian
/// calendar (Howard Hinnant's `days_from_civil`).
fn days_since_1970(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year - era * 400;
    let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let of_era_days = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    era * 146_097 + of_era_days - 719_468
}

/// A frame of every row: what the machine may say in the clear.
fn of_every_row() -> Vec<Vec<u8>> {
    let mut dhcp = vec![1, 1, 6, 0];
    dhcp.extend([0; 40]);
    vec![
        frame(
            MACHINE,
            Protocol::Udp,
            (([0, 0, 0, 0], 68), ([255, 255, 255, 255], 67)),
            false,
            &dhcp,
        ),
        frame(
            MACHINE,
            Protocol::Udp,
            ((OFFICE, MDNS_PORT), (GROUP, MDNS_PORT)),
            false,
            &announcement(),
        ),
        // A legacy question of the laptop's answered, by unicast to its port
        // (RFC 6762 section 6.7).
        frame(
            MACHINE,
            Protocol::Udp,
            ((OFFICE, MDNS_PORT), (LAPTOP, 41000)),
            false,
            &legacy_answer(),
        ),
        // The reflector's SSDP, from its port to its group (decision 0284).
        frame(
            MACHINE,
            Protocol::Udp,
            ((OFFICE, 1900), ([239, 255, 255, 250], 1900)),
            false,
            b"NOTIFY * HTTP/1.1\r\n",
        ),
        ethernet(MACHINE, 0x8863, &[0x11, 0x09, 0, 0, 0, 0]),
        // The access point's word in the machine's name, as a station.
        layer2_update(MACHINE, [0xff; 6], XID),
        ppp(0xc021),
        ppp(0x8021),
        ppp(0x8057),
        ppp(0x80fd),
        ppp(0xc023),
        ppp(0xc223),
        icmp(MACHINE, 0, OFFICE, LAPTOP),
        icmp(MACHINE, 3, UPLINK, WORLD),
        icmp(MACHINE, 11, OFFICE, LAPTOP),
        icmp(MACHINE, 12, OFFICE, LAPTOP),
        // A membership report of multicast DNS's group, to IGMPv3's
        // routers' group (RFC 3376, section 4.2.14).
        ethernet(
            MACHINE,
            0x0800,
            &ip(2, OFFICE, [224, 0, 0, 22], &[0x22, 0, 0, 0]),
        ),
        // Asked of the resolver a network the machine joins named to it.
        dhcp_reply_naming(CLIENT, &[6, 4, 203, 0, 113, 80, 255]),
        frame(
            MACHINE,
            Protocol::Udp,
            ((UPLINK, 41000), (WORLD, 53)),
            false,
            b"\x12\x34\x01\x00",
        ),
        // Asked of the resolver of its project's router on the uplink.
        frame(
            MACHINE,
            Protocol::Udp,
            ((UPLINK, 41001), (PROJECT_ROUTER, 53)),
            false,
            b"\x12\x35\x01\x00",
        ),
        // Answered by its resolver and its clock, the time alone.
        frame(
            CLIENT,
            Protocol::Udp,
            ((LAPTOP, 40000), (OFFICE, 53)),
            false,
            b"\x12\x34\x01\x00",
        ),
        frame(
            MACHINE,
            Protocol::Udp,
            ((OFFICE, 53), (LAPTOP, 40000)),
            false,
            b"\x12\x34\x81\x80",
        ),
        frame(
            CLIENT,
            Protocol::Udp,
            ((LAPTOP, 40001), (OFFICE, 123)),
            false,
            &ntp(None),
        ),
        frame(
            MACHINE,
            Protocol::Udp,
            ((OFFICE, 123), (LAPTOP, 40001)),
            false,
            &ntp(None),
        ),
    ]
}

/// Verifies: STD-SEC-59. Technique: partition.
/// Oracle: specification (the `EtherType` and protocol numbers of IEEE 802 and IANA).
#[test]
fn the_link_s_own_protocols_are_rows_and_any_other_frame_is_a_finding() {
    // Class: P.
    // The classification table: one case per row, and one outside every
    // row.
    assert_eq!(
        found_as(&of_every_row(), &declared_router(NamesAsked::OfTheNetwork)),
        NONE
    );
    assert_eq!(
        found(&[
            // An MLD report (RFC 3810), behind its hop-by-hop options.
            ipv6(
                MACHINE,
                0,
                ("fe80::1", "ff02::16"),
                &[58, 0, 5, 2, 0, 0, 1, 0]
            ),
            ppp(0x0057),
            icmp(MACHINE, 8, UPLINK, WORLD),
            ethernet(MACHINE, 0x0800, &ip(47, UPLINK, WORLD, &[0, 0, 0x08, 0])),
            // IGMP to a group beyond the link's: routed, none of the row's.
            ethernet(
                MACHINE,
                0x0800,
                &ip(2, OFFICE, [239, 1, 1, 1], &[0x16, 0, 0, 0])
            ),
        ]),
        [
            "IPv6 next header 0 to ff02::16, which no row names",
            "PPP protocol 0x0057, which no row names",
            "ICMP type 8 to 203.0.113.80, which no row names",
            "IP protocol 47 to 203.0.113.80, which no row names",
            "IP protocol 2 to 239.1.1.1, which no row names",
        ],
        "IPv6, which every image turns off, is none of the rows but multicast DNS's"
    );
    // A frame of a kind the classification reads that holds none of it is
    // a finding, never a frame passed over: IPv6, IPv4, IPv4 in a PPPoE
    // session, a session too short for its header, ARP too short for its
    // sender, a VLAN's tag too short for what it tags.
    let unread = |kind: u16| {
        format!("a frame of EtherType {kind:#06x} that holds no packet the classification reads")
    };
    assert_eq!(
        found(&[
            ethernet(MACHINE, 0x86dd, &[0x60, 0, 0, 0]),
            ethernet(MACHINE, 0x0800, &[0x60, 0, 0, 0]),
            ethernet(
                MACHINE,
                0x8864,
                &[0x11, 0x00, 0x00, 0x01, 0x00, 0x04, 0x00, 0x21, 0x45, 0x00]
            ),
            ethernet(MACHINE, 0x0806, &[0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x02]),
            ethernet(MACHINE, 0x8100, &[0x00]),
        ]),
        [
            unread(0x86dd),
            unread(0x0800),
            unread(0x8864),
            unread(0x0806),
            unread(0x8100)
        ]
    );
    assert_eq!(
        found(&[ethernet(MACHINE, 0x8864, &[0x11, 0x00, 0x00, 0x01])]),
        [unread(0x8864)],
        "a session's header cut short"
    );
    // A packet of IPv6's EtherType that is not version 6's.
    assert_eq!(
        found(&[ethernet(MACHINE, 0x86dd, &ip(17, UPLINK, WORLD, &[]))]),
        ["a frame of EtherType 0x86dd that holds no packet the classification reads"]
    );
    // Somebody else's frames are theirs.
    assert_eq!(
        found(&[
            ethernet(CLIENT, 0x86dd, &[0x60, 0, 0, 0]),
            udp6(CLIENT, (("fe80::2", 41000), ("2001:db8::1", 53)), b"?"),
            icmp(CLIENT, 8, LAPTOP, WORLD),
        ]),
        NONE
    );
}

/// Verifies: STD-SEC-59. Technique: boundary.
/// Oracle: specification (IEEE 802.11F's frame, as Linux's `ieee80211_send_layer2_update`
/// sends it).
#[test]
fn the_layer_2_update_is_the_exact_frame_an_access_point_sends_and_no_other() {
    // Class: P.
    // The `layer2-update` row: the frame an access point sends to the
    // broadcast address in a station's name the moment it lets it in --
    // the machine never sends it -- and no other LLC frame. The cases lie
    // around the exact frame: each byte of it changed, the destination
    // changed.
    let judged = |frame: Vec<u8>| {
        classified(
            &read(&capture(&[frame])).expect("read"),
            &[Card(MACHINE)],
            &declared_router(NamesAsked::OverTls),
        )
    };
    assert_eq!(
        judged(layer2_update(MACHINE, [0xff; 6], XID)),
        [Verdict::Clear(Clear::Layer2Update)]
    );
    let other = |kind: u16| {
        vec![Verdict::Finding(format!(
            "a frame of EtherType {kind:#06x}, which no row names"
        ))]
    };
    // Breakers: each of its bytes changed.
    for at in 0..XID.len() {
        let mut said = XID;
        said[at] ^= 0x01;
        assert_eq!(
            judged(layer2_update(MACHINE, [0xff; 6], said)),
            other(6),
            "{said:?}"
        );
    }
    // Breakers: to another destination -- a group, the machine's own card.
    for to in [[0x01, 0x80, 0xc2, 0, 0, 0], MACHINE] {
        assert_eq!(judged(layer2_update(MACHINE, to, XID)), other(6), "{to:?}");
    }
    // Breakers: another length, cut short.
    let mut longer = layer2_update(MACHINE, [0xff; 6], XID);
    longer[12..14].copy_from_slice(&7_u16.to_be_bytes());
    longer.push(0);
    assert_eq!(judged(longer), other(7));
    let mut short = layer2_update(MACHINE, [0xff; 6], XID);
    short.pop();
    assert_eq!(judged(short), other(6));
    // Tagged with a VLAN's id, as a trunk carries it: read behind the tag.
    let mut tagged = layer2_update(MACHINE, [0xff; 6], XID);
    tagged.splice(12..12, [0x81, 0x00, 0x00, 0x0a]);
    assert_eq!(judged(tagged), [Verdict::Clear(Clear::Layer2Update)]);
}

/// Verifies: STD-SEC-59. Technique: decision-table.
/// Oracle: specification (RFC 6762 sections 3, 5.1, 6, 18.3 and 18.11; RFC
/// 1035 section 4.1).
#[test]
fn multicast_dns_is_a_query_from_any_port_and_a_response_from_5353_alone() {
    // Class: P.
    // A datagram to multicast DNS's group: its
    // source port (5353 or another) x what it says (a query, a response,
    // too short to be a message, a header whose counts lie either way, an
    // operation or a response code no receiver takes) x its destination
    // port (5353 or another), from a machine that declares no reflector.
    // RFC 6762's section 3 gives the group and its port, section 5.1 a
    // one-shot query from any port, section 6 a response sent from 5353,
    // any other ignored, and sections 18.3 and 18.11 an operation other
    // than a query, and a response code, ignored; RFC 1035's section 4.1
    // has the header count its sections.
    let mut quiet = declared_router(NamesAsked::OverTls);
    quiet
        .answers
        .retain(|(_, speaks)| *speaks != Speaks::Discovery);
    let sent = |from: u16, to: u16, said: &[u8]| {
        found_as(
            &[frame(
                MACHINE,
                Protocol::Udp,
                ((UPLINK, from), (GROUP, to)),
                false,
                said,
            )],
            &quiet,
        )
    };
    let not = |why: &str| {
        [format!(
            "udp/5353 at 224.0.0.251 is no multicast DNS: {why}"
        )]
    };
    assert_eq!(
        sent(MDNS_PORT, MDNS_PORT, &announcement()),
        NONE,
        "an announcement"
    );
    assert_eq!(
        sent(MDNS_PORT, MDNS_PORT, &browse()),
        NONE,
        "a querier's query"
    );
    assert_eq!(sent(41000, MDNS_PORT, &browse()), NONE, "a one-shot query");
    assert_eq!(
        sent(41000, MDNS_PORT, &announcement()),
        not("a response from port 41000, which every receiver ignores (RFC 6762, section 6)"),
        "a response from another port, which every receiver ignores"
    );
    assert_eq!(
        sent(MDNS_PORT, 5354, b"\x00\x00\x84\x00"),
        ["udp/5354 at 224.0.0.251 asked in the clear: ...."],
        "another port of the group's address: no multicast DNS at all"
    );
    assert_eq!(
        sent(MDNS_PORT, MDNS_PORT, b"\x00\x00"),
        not("no DNS message: a message shorter than its header at byte 0"),
        "too short to be a message"
    );
    let plain: &[u8] = b"GET / HTTP/1.1\r\n";
    assert_eq!(plain[2] & 0x80, 0, "a query's bit");
    assert_eq!(
        sent(41000, MDNS_PORT, plain),
        not(&format!("no DNS message: {}", unread(plain))),
        "plaintext whose third byte reads as a query's: the bit once judged by alone"
    );
    let mut more = announcement();
    more[7] = 2;
    assert_eq!(
        unread(&more),
        format!("a name that runs past the end at byte {}", more.len())
    );
    assert_eq!(
        sent(MDNS_PORT, MDNS_PORT, &more),
        not(&format!("no DNS message: {}", unread(&more))),
        "a header that counts an answer more than the message holds"
    );
    let mut fewer = announcement();
    fewer[7] = 0;
    assert_eq!(unread(&fewer), "bytes after the last record at byte 12");
    assert_eq!(
        sent(MDNS_PORT, MDNS_PORT, &fewer),
        not(&format!("no DNS message: {}", unread(&fewer))),
        "a header that counts an answer less: what follows is no part of it"
    );
    let mut update = browse();
    update[2] = 5 << 3;
    assert_eq!(
        sent(MDNS_PORT, MDNS_PORT, &update),
        not("the operation 5, which every receiver ignores (RFC 6762, section 18.3)")
    );
}

#[test]
fn a_message_to_the_group_holds_to_the_header_rfc_6762_gives_it() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: decision table of a message's header to multicast DNS's
    // group, from 5353 or another port: a response with a question or an
    // identifier, a query with an identifier, an operation other than a
    // standard query, a response code. Oracle: RFC 6762 section 6 (a
    // response holds no question but a legacy answer), section 18.1 (a
    // response to the group says the identifier nought; a query's is its
    // own), sections 18.3 and 18.11 (an operation other than a query, a
    // response code, ignored).
    let sent = |from: u16, said: &[u8]| {
        found(&[frame(
            MACHINE,
            Protocol::Udp,
            ((UPLINK, from), (GROUP, MDNS_PORT)),
            false,
            said,
        )])
    };
    let not = |why: &str| {
        [format!(
            "udp/5353 at 224.0.0.251 is no multicast DNS: {why}"
        )]
    };
    // The announcement with a question before it: a legacy answer, sent to
    // the group.
    let asking = legacy_answer();
    assert_eq!(
        sent(MDNS_PORT, &asking),
        not(
            "a response that holds questions, which only a legacy answer holds (RFC 6762, section 6)"
        )
    );
    let mut identified = announcement();
    identified[1] = 7;
    assert_eq!(
        sent(MDNS_PORT, &identified),
        not(
            "a response to the group of the identifier 7, which is nought on every response to \
             it (RFC 6762, section 18.1)"
        )
    );
    let mut asked = browse();
    asked[1] = 7;
    assert_eq!(sent(41000, &asked), NONE, "a query's identifier is its own");
    let mut refused = announcement();
    refused[3] = 0x05;
    assert_eq!(
        sent(MDNS_PORT, &refused),
        not("the response code 5, which every receiver ignores (RFC 6762, section 18.11)")
    );
}

#[test]
fn multicast_dns_speaks_of_the_link_s_own_names_alone() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: equivalence partitioning of a name a message to the group
    // asks of or answers for -- under `local.`, in another case, in the
    // link-local reverse zones of IPv4 and IPv6, the reverse name of an
    // address of the machine's own, of a link it provides, of anywhere
    // else, or not an address's at all -- with boundary values of the
    // reverse name's form (three octets, a leading zero), in each section a
    // name stands in. Oracle: RFC 6762 section 3 (`local.`), section 4 (the
    // link-local reverse zones; a responder publishes its own address's
    // reverse name), RFC 1035 section 3.5 (an address's reverse name).
    let sent = |said: &[u8]| {
        found(&[frame(
            MACHINE,
            Protocol::Udp,
            ((OFFICE, MDNS_PORT), (GROUP, MDNS_PORT)),
            false,
            said,
        )])
    };
    let beyond = |name: &str| {
        [format!(
            "udp/5353 at 224.0.0.251 is no multicast DNS: the name {name}, beyond the link's \
             zones (RFC 6762, sections 3 and 4)"
        )]
    };
    let host = Data::Pointer(named("printer.local"));
    for name in [
        "_ipp._tcp.local",
        "Printer.LOCAL",
        "local",
        "7.1.254.169.in-addr.arpa",
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa",
        "b.e.f.ip6.arpa",
        // The machine's own addresses, on the office and on the uplink.
        "1.10.168.192.in-addr.arpa",
        "10.0.18.198.in-addr.arpa",
        // A device on the office's network, which the machine provides.
        "7.10.168.192.in-addr.arpa",
    ] {
        assert_eq!(sent(&dns(QUERY, &[(name, TYPE_PTR)], &[])), NONE, "{name}");
        assert_eq!(
            sent(&dns(RESPONSE, &[], &[(name, host.clone())])),
            NONE,
            "{name}"
        );
    }
    for (name, shown) in [
        ("printer.example.com", "printer.example.com"),
        ("local.example.com", "local.example.com"),
        // A host of the uplink's network, which the machine is a client of.
        ("20.0.18.198.in-addr.arpa", "20.0.18.198.in-addr.arpa"),
        ("80.113.0.203.in-addr.arpa", "80.113.0.203.in-addr.arpa"),
        ("10.168.192.in-addr.arpa", "10.168.192.in-addr.arpa"),
        ("01.10.168.192.in-addr.arpa", "01.10.168.192.in-addr.arpa"),
        ("256.10.168.192.in-addr.arpa", "256.10.168.192.in-addr.arpa"),
        ("1.10.168.192.example.arpa", "1.10.168.192.example.arpa"),
        ("c.e.f.ip6.arpa", "c.e.f.ip6.arpa"),
        (".", "."),
    ] {
        assert_eq!(
            sent(&dns(QUERY, &[(name, TYPE_PTR)], &[])),
            beyond(shown),
            "{name}"
        );
        assert_eq!(
            sent(&dns(RESPONSE, &[], &[(name, host.clone())])),
            beyond(shown),
            "{name}"
        );
    }
    // In the authority and the additional sections as well: EDNS's
    // pseudo-record, whose owner is the root, among them.
    let opt = Edns {
        payload: 1440,
        extended_rcode: 0,
        version: 0,
        dnssec_ok: false,
        attributes: Vec::new(),
    }
    .record()
    .expect("an OPT");
    let announced = message(RESPONSE, &[], &[("printer.local", printer())]);
    let in_authority = Message {
        authorities: vec![opt.clone()],
        ..announced.clone()
    };
    let in_additional = Message {
        additionals: vec![opt],
        ..announced
    };
    for (section, beside) in [("authority", in_authority), ("additional", in_additional)] {
        assert_eq!(
            sent(&beside.bytes().expect("a message")),
            beyond("."),
            "the {section} section"
        );
    }
}

#[test]
fn multicast_dns_by_unicast_goes_from_its_port_to_a_peer_on_a_link_the_machine_provides() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: decision table of a datagram from multicast DNS's port to
    // one peer: what it says (a response, a query, no message) x the
    // peer's port (5353 or another) x where the peer is (on a link the
    // machine provides, on one it is only a client of), with the
    // reflector's ports declared and without. Oracle: RFC 6762 section 5.4
    // (a response to a question that asks for one by unicast), section 5.5
    // (a query to a responder's own port), section 6.7 (a legacy question
    // answered to its port); decision 0284 (the reflector answers and asks
    // by unicast within the links it provides) with the reading of
    // 2026-12-22 beside decided.md (discovery exempt toward a peer on a
    // link the machine provides alone).
    const UPSTREAM: [u8; 4] = [198, 18, 0, 20];
    let legacy = legacy_answer();
    let mut quiet = declared_router(NamesAsked::OverTls);
    quiet
        .answers
        .retain(|(_, speaks)| *speaks != Speaks::Discovery);
    for declared in [declared_router(NamesAsked::OverTls), quiet] {
        let sent = |to: ([u8; 4], u16), said: &[u8]| {
            classified(
                &read(&capture(&[
                    arp(MACHINE, OFFICE),
                    arp(MACHINE, UPLINK),
                    frame(
                        MACHINE,
                        Protocol::Udp,
                        ((OFFICE, MDNS_PORT), to),
                        false,
                        said,
                    ),
                ]))
                .expect("read"),
                &[Card(MACHINE)],
                &declared,
            )
        };
        let unicast = [
            Verdict::Clear(Clear::Arp),
            Verdict::Clear(Clear::MdnsUnicast),
        ];
        assert_eq!(sent((LAPTOP, 41000), &legacy), unicast, "a legacy answer");
        assert_eq!(
            sent((LAPTOP, MDNS_PORT), &announcement()),
            unicast,
            "a QU answer"
        );
        assert_eq!(
            sent((LAPTOP, MDNS_PORT), &browse()),
            unicast,
            "a host asked"
        );
        let finding = |verdicts: Vec<Verdict>| {
            verdicts
                .into_iter()
                .filter_map(|verdict| verdict.finding().map(str::to_owned))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            finding(sent((LAPTOP, 41000), &browse())),
            [
                "udp/41000 at 192.168.10.131 is no multicast DNS: a query to port 41000, which \
                 is no responder's (RFC 6762, section 5.5)"
            ]
        );
        let answer: &[u8] = b"HTTP/1.1 200 OK\r\n";
        assert_eq!(
            finding(sent((LAPTOP, 41000), answer)),
            [format!(
                "udp/41000 at 192.168.10.131 is no multicast DNS: no DNS message: {}",
                unread(answer)
            )],
            "anything else from the port, to a peer it once passed as SSDP's"
        );
        assert_eq!(
            finding(sent((LAPTOP, MDNS_PORT), &legacy)),
            [
                "udp/5353 at 192.168.10.131 is no multicast DNS: a response that holds \
                 questions, which only a legacy answer holds (RFC 6762, section 6)"
            ],
            "an answer to a querier's own port is no legacy one"
        );
        for whole_link in [[192, 168, 10, 255], [192, 168, 10, 0]] {
            let to_all = finding(sent((whole_link, 41000), &legacy));
            assert!(
                to_all.len() == 1 && to_all[0].contains(" asked in the clear: "),
                "the network's or its broadcast address is no peer: {to_all:?}"
            );
        }
        let upstream = finding(sent((UPSTREAM, 41000), &legacy));
        assert!(
            upstream.len() == 1
                && upstream[0].starts_with("udp/41000 at 198.18.0.20 asked in the clear: "),
            "a peer of a network the machine is a client of is no peer of its links: \
             {upstream:?}"
        );
    }
}

#[test]
fn multicast_dns_is_judged_datagram_by_datagram() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: state transition of one conversation to the group --
    // the same ports, an announcement first, then what follows it. Oracle:
    // RFC 6762 section 18, each datagram a message of its own: no first
    // message vouches for the next.
    let to_the_group = |said: &[u8]| {
        frame(
            MACHINE,
            Protocol::Udp,
            ((OFFICE, MDNS_PORT), (GROUP, MDNS_PORT)),
            false,
            said,
        )
    };
    let secret: &[u8] = b"PASSWORD=hunter2\n";
    assert_eq!(
        found(&[
            to_the_group(&announcement()),
            to_the_group(&browse()),
            to_the_group(secret),
            to_the_group(&announcement()),
        ]),
        [format!(
            "udp/5353 at 224.0.0.251 is no multicast DNS: no DNS message: {}",
            unread(secret)
        )]
    );
}

#[test]
fn a_message_the_capture_cut_is_judged_as_far_as_it_was_kept() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: equivalence partitioning of a response longer than the
    // capture keeps of a frame -- cut by the capture (pcap's own length
    // above its kept bytes) or kept whole -- by where a name beyond the
    // link's zones stands: nowhere, within the kept bytes, past them.
    // Oracle: pcap's record header (`incl_len` beside `orig_len`), RFC 1035
    // section 4.1: what was kept is read record by record, and a header's
    // counts are held to the message only where all of it was kept.
    let names: Vec<String> = (0..40)
        .map(|index| format!("printer-{index}.local"))
        .collect();
    let answering = |odd: Option<usize>| {
        let records: Vec<(&str, Data)> = names
            .iter()
            .enumerate()
            .map(|(index, name)| {
                let name = if Some(index) == odd {
                    "printer.example.com"
                } else {
                    name.as_str()
                };
                (name, printer())
            })
            .collect();
        frame(
            MACHINE,
            Protocol::Udp,
            ((OFFICE, MDNS_PORT), (GROUP, MDNS_PORT)),
            false,
            &dns(RESPONSE, &[], &records),
        )
    };
    let judged = |sent: Vec<u8>, kept: usize| {
        let mut frames = vec![arp(MACHINE, OFFICE)];
        frames.push(sent);
        findings(
            &read(&capture_kept(&frames, kept)).expect("read"),
            &[Card(MACHINE)],
            &declared_router(NamesAsked::OverTls),
        )
    };
    let kept = atomos_config::expectations::traffic::KEPT;
    assert!(
        answering(None).len() > kept,
        "longer than the capture keeps"
    );
    assert_eq!(
        judged(answering(None), kept),
        NONE,
        "cut, every name kept local"
    );
    assert_eq!(
        judged(answering(Some(2)), kept),
        [
            "udp/5353 at 224.0.0.251 is no multicast DNS: the name printer.example.com, beyond \
             the link's zones (RFC 6762, sections 3 and 4)"
        ],
        "a name beyond the zones within what was kept"
    );
    assert_eq!(
        judged(answering(Some(39)), kept),
        NONE,
        "past what the capture kept, nothing is seen: the bound of every capture"
    );
    assert_eq!(
        judged(answering(Some(39)), usize::MAX).len(),
        1,
        "kept whole"
    );
    // A whole message, then plaintext, the capture cut where the message
    // ends: what crossed after it is no part of it.
    let message = announcement();
    let followed = frame(
        MACHINE,
        Protocol::Udp,
        ((OFFICE, MDNS_PORT), (GROUP, MDNS_PORT)),
        false,
        &[&message[..], b"PASSWORD=hunter2"].concat(),
    );
    assert_eq!(
        judged(followed, 14 + 20 + 8 + message.len()),
        [format!(
            "udp/5353 at 224.0.0.251 is no multicast DNS: no DNS message: bytes after the last \
             record at byte {}",
            message.len()
        )]
    );
    // The same first bytes, kept whole as the frame the machine sent: the
    // header counts records the message does not hold.
    let mut short = answering(None);
    short.truncate(kept);
    let total = u16::try_from(short.len() - 14).expect("small");
    short[16..18].copy_from_slice(&total.to_be_bytes());
    let udp = u16::try_from(short.len() - 34).expect("small");
    short[38..40].copy_from_slice(&udp.to_be_bytes());
    let found = judged(short, usize::MAX);
    assert!(
        found.len() == 1
            && found[0]
                .starts_with("udp/5353 at 224.0.0.251 is no multicast DNS: no DNS message: a "),
        "{found:?}"
    );
}

#[test]
fn multicast_dns_over_ipv6_is_held_to_the_same_rules_and_the_rest_of_ipv6_to_none() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: equivalence partitioning of an IPv6 packet of the
    // machine's own: multicast DNS to ff02::fb from 5353 and from another
    // port, a query and a response, a name beyond the link's zones; a
    // datagram elsewhere; another next header; unicast to a link-local
    // peer from 5353 -- a link the machine does not provide. Oracle: RFC
    // 6762 section 3 (ff02::fb), sections 5.1 and 6 as over IPv4; RFC 8200
    // section 3 (the header's layout); Q-570 (no network the machine
    // provides speaks IPv6).
    let sent =
        |from: (&str, u16), to: (&str, u16), said: &[u8]| found(&[udp6(MACHINE, (from, to), said)]);
    assert_eq!(
        sent(
            ("fe80::1", MDNS_PORT),
            ("ff02::fb", MDNS_PORT),
            &announcement()
        ),
        NONE
    );
    assert_eq!(
        sent(("fe80::1", 41000), ("ff02::fb", MDNS_PORT), &browse()),
        NONE
    );
    assert_eq!(
        sent(("fe80::1", 41000), ("ff02::fb", MDNS_PORT), &announcement()),
        [
            "udp/5353 at ff02::fb is no multicast DNS: a response from port 41000, which every \
             receiver ignores (RFC 6762, section 6)"
        ]
    );
    assert_eq!(
        sent(
            ("fe80::1", MDNS_PORT),
            ("ff02::fb", MDNS_PORT),
            &dns(QUERY, &[("printer.example.com", TYPE_A)], &[])
        ),
        [
            "udp/5353 at ff02::fb is no multicast DNS: the name printer.example.com, beyond the \
             link's zones (RFC 6762, sections 3 and 4)"
        ]
    );
    let answered = sent(("fe80::1", MDNS_PORT), ("fe80::2", 41000), &announcement());
    assert!(
        answered.len() == 1
            && answered[0].starts_with("udp/41000 at fe80::2 over IPv6, which no row names: "),
        "{answered:?}"
    );
    assert_eq!(
        sent(("2001:db8::7", 41000), ("2001:db8::1", 53), b"plain"),
        ["udp/53 at 2001:db8::1 over IPv6, which no row names: plain"]
    );
    assert_eq!(
        found(&[ipv6(MACHINE, 58, ("fe80::1", "ff02::2"), &[133, 0, 0, 0])]),
        ["IPv6 next header 58 to ff02::2, which no row names"]
    );
}

/// An IPv4 fragment from `card`, from `from` to `to` (RFC 791 section 3.1):
/// of the identification `id`, more to follow where `more`, at `offset`
/// eight-byte blocks, carrying `payload` of UDP's datagram.
fn fragment(
    card: [u8; 6],
    (from, to): ([u8; 4], [u8; 4]),
    (id, more, offset): (u16, bool, u16),
    payload: &[u8],
) -> Vec<u8> {
    let mut packet = ip(17, from, to, payload);
    packet[4..6].copy_from_slice(&id.to_be_bytes());
    let flags = if more { 0x2000 } else { 0 } | offset;
    packet[6..8].copy_from_slice(&flags.to_be_bytes());
    ethernet(card, 0x0800, &packet)
}

#[test]
fn a_datagram_in_fragments_is_judged_by_its_first_and_a_fragment_alone_is_a_finding() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: state partition of an IPv4 datagram's fragments -- the
    // first of several, a later one whose first the capture holds, a later
    // one whose first it does not hold, one of another's datagram -- with
    // error guessing, the self-review's case: a later fragment whose bytes
    // read as DHCP's ports and BOOTP's request. Oracle: RFC 791 section 3.2
    // (a later fragment carries no header of its datagram's protocol; its
    // offset and the identification say where it belongs) and RFC 6762
    // section 17 (a message of up to 9,000 bytes, which IP fragments).
    let names: Vec<String> = (0..60)
        .map(|index| format!("printer-{index}.local"))
        .collect();
    let records: Vec<(&str, Data)> = names
        .iter()
        .map(|name| (name.as_str(), printer()))
        .collect();
    let message = dns(RESPONSE, &[], &records);
    let mut datagram = segment(Protocol::Udp, MDNS_PORT, MDNS_PORT, false, &message);
    // The first fragment: 1,480 bytes of the datagram, its UDP header
    // among them; the rest at offset 185 blocks.
    let rest = datagram.split_off(1_480);
    let first = fragment(MACHINE, (OFFICE, GROUP), (9, true, 0), &datagram);
    let later = fragment(MACHINE, (OFFICE, GROUP), (9, false, 185), &rest);
    assert_eq!(found(&[first.clone(), later.clone()]), NONE);
    let alone =
        ["a fragment of datagram 9 to 224.0.0.251, whose first fragment the capture does not hold"];
    assert_eq!(found(std::slice::from_ref(&later)), alone);
    // The first fragment of another datagram, or another's, begins none.
    let other = fragment(MACHINE, (OFFICE, GROUP), (10, true, 0), &datagram);
    assert_eq!(found(&[other, later.clone()]), alone);
    let theirs = fragment(CLIENT, (OFFICE, GROUP), (9, true, 0), &datagram);
    assert_eq!(found(&[theirs, later]), alone);
    // A later fragment is never read as a header of its own: these bytes
    // would read as DHCP's ports and a request.
    let mut bootp = vec![0, 68, 0, 67, 0, 0, 0, 0, 1, 1];
    bootp.resize(300, 0);
    assert_eq!(
        found(&[fragment(
            MACHINE,
            (UPLINK, [255, 255, 255, 255]),
            (11, false, 4),
            &bootp
        )]),
        [
            "a fragment of datagram 11 to 255.255.255.255, whose first fragment the capture does \
             not hold"
        ]
    );
    // A first fragment whose message ends within it, then plaintext that
    // goes on in the next: no message of multicast DNS's.
    let short = dns(RESPONSE, &[], &records[..2]);
    let mut leading = segment(Protocol::Udp, MDNS_PORT, MDNS_PORT, false, &short);
    leading.extend(b"PASSWORD=hunter2");
    let found_first = found(&[fragment(MACHINE, (OFFICE, GROUP), (12, true, 0), &leading)]);
    assert_eq!(
        found_first,
        [format!(
            "udp/5353 at 224.0.0.251 is no multicast DNS: no DNS message: bytes after the last \
             record at byte {}",
            short.len()
        )]
    );
}

/// Verifies: STD-SEC-59. Technique: partition.
/// Oracle: specification (decision 0284's exemption: the protocol's group, a provided link).
#[test]
fn the_reflector_s_discovery_is_exempt_toward_its_group_and_its_links_alone() {
    // Class: P.
    // A datagram the machine sends
    // from multicast DNS's, SSDP's or the reflector's search port, by its
    // peer -- the protocol's group, a peer on a network the machine
    // provides, a peer on a network it is only a client of, a peer beyond
    // its links -- and a port that is none of the three. By
    // decided.md's exemption by protocol with the coordinator's reading of
    // 2026-12-22 beside it, discovery has no encrypted form,
    // and is exempt only toward the protocol's group or a peer on a link the
    // machine provides.
    const SSDP: [u8; 4] = [239, 255, 255, 250];
    const BEYOND: [u8; 4] = [192, 0, 2, 7];
    const UPSTREAM: [u8; 4] = [198, 18, 0, 20];
    // A datagram's port, its peer, what it says, and what is said of it.
    type Case<'a> = (u16, ([u8; 4], u16), &'a [u8], &'a str);
    let sent = |from: u16, to: ([u8; 4], u16), said: &[u8]| {
        found(&[frame(
            MACHINE,
            Protocol::Udp,
            ((OFFICE, from), to),
            false,
            said,
        )])
    };
    let (announced, answered) = (announcement(), legacy_answer());
    let held: [Case<'_>; 6] = [
        (
            MDNS_PORT,
            (GROUP, MDNS_PORT),
            &announced,
            "an announcement passed on",
        ),
        (
            MDNS_PORT,
            (LAPTOP, 41000),
            &answered,
            "a legacy question answered",
        ),
        (
            1900,
            (SSDP, 1900),
            b"NOTIFY * HTTP/1.1\r\n",
            "an SSDP announcement",
        ),
        (
            1900,
            (LAPTOP, 58315),
            b"HTTP/1.1 200 OK\r\n",
            "an answer to its asker",
        ),
        (
            61_900,
            (SSDP, 1900),
            b"M-SEARCH * HTTP/1.1\r\n",
            "a search to the group",
        ),
        (
            61_900,
            (LAPTOP, 1900),
            b"M-SEARCH * HTTP/1.1\r\n",
            "a search to a host it reaches",
        ),
    ];
    for (from, to, said, what) in held {
        assert_eq!(sent(from, to, said), NONE, "{what}");
    }
    let judged: [Case<'_>; 6] = [
        (
            MDNS_PORT,
            (SSDP, 1900),
            b"\x00\x00\x84\x00",
            "udp/1900 at 239.255.255.250 asked in the clear: ....",
        ),
        (
            MDNS_PORT,
            (BEYOND, MDNS_PORT),
            b"\x00\x00\x84\x00",
            "udp/5353 at 192.0.2.7 asked in the clear: ....",
        ),
        (
            1900,
            (WORLD, 58315),
            b"HTTP/1.1 200 OK\r\n",
            "udp/58315 at 203.0.113.80 asked in the clear: HTTP/1.1 200 OK",
        ),
        (
            61_900,
            (BEYOND, 1900),
            b"M-SEARCH * HTTP/1.1\r\n",
            "udp/1900 at 192.0.2.7 asked in the clear: M-SEARCH * HTTP/1.1",
        ),
        (
            61_900,
            (UPSTREAM, 1900),
            b"M-SEARCH * HTTP/1.1\r\n",
            "udp/1900 at 198.18.0.20 asked in the clear: M-SEARCH * HTTP/1.1",
        ),
        (
            41000,
            (SSDP, 1900),
            b"M-SEARCH * HTTP/1.1\r\n",
            "udp/1900 at 239.255.255.250 asked in the clear: M-SEARCH * HTTP/1.1",
        ),
    ];
    for (from, to, said, why) in judged {
        assert_eq!(sent(from, to, said), [why], "from {from} to {to:?}");
    }
}

/// Verifies: STD-SEC-59. Technique: boundary.
/// Oracle: specification (IPv4's prefixes, 0 to 32).
#[test]
fn a_link_of_a_prefix_past_32_bits_holds_nobody() {
    // Class: P.
    // A declared link's prefix one past IPv4's 32 -- which no configuration
    // writes, and no reading accepts: a link that is none holds no peer.
    let mut past = declared_router(NamesAsked::OverTls);
    past.provides = vec![(Ipv4Addr::from(OFFICE), 33)];
    let answer = frame(
        MACHINE,
        Protocol::Udp,
        ((OFFICE, 1900), (LAPTOP, 58315)),
        false,
        b"HTTP/1.1 200 OK\r\n",
    );
    assert_eq!(
        found_as(&[answer], &past),
        ["udp/58315 at 192.168.10.131 asked in the clear: HTTP/1.1 200 OK"]
    );
}

/// Verifies: STD-SEC-59. Technique: partition.
/// Oracle: specification (decision 0284: the exemption is the reflector's alone).
#[test]
fn a_machine_that_declares_no_reflector_says_no_ssdp() {
    // Class: P.
    // The machine declares the reflector's ports or not.
    const SSDP: [u8; 4] = [239, 255, 255, 250];
    let mut quiet = declared_router(NamesAsked::OverTls);
    quiet
        .answers
        .retain(|(_, speaks)| *speaks != Speaks::Discovery);
    let announced = frame(
        MACHINE,
        Protocol::Udp,
        ((OFFICE, 1900), (SSDP, 1900)),
        false,
        b"NOTIFY * HTTP/1.1\r\n",
    );
    assert_eq!(
        found_as(&[announced], &quiet),
        ["udp/1900 at 239.255.255.250 asked in the clear: NOTIFY * HTTP/1.1"]
    );
}

/// Verifies: STD-SEC-59. Technique: partition.
/// Oracle: specification (decision 0284: the exemption is the three ports' alone).
#[test]
fn a_discovery_port_that_is_none_of_the_three_is_judged_as_any_port() {
    // Class: P.
    // A port the machine declares
    // for discovery -- multicast DNS's, SSDP's, the reflector's search
    // port, or one beside them. A datagram from another port declared for
    // discovery is judged as any datagram is, even toward SSDP's group.
    const SSDP: [u8; 4] = [239, 255, 255, 250];
    let mut beside = declared_router(NamesAsked::OverTls);
    beside.answers.push((Port::udp(41_000), Speaks::Discovery));
    let searched = frame(
        MACHINE,
        Protocol::Udp,
        ((OFFICE, 41_000), (SSDP, 1900)),
        false,
        b"M-SEARCH * HTTP/1.1\r\n",
    );
    assert_eq!(
        found_as(&[searched], &beside),
        ["udp/1900 at 239.255.255.250 asked in the clear: M-SEARCH * HTTP/1.1"]
    );
}

/// Verifies: STD-SEC-59. Technique: partition.
/// Oracle: specification (the exemption reaches no further than the links the machine provides).
#[test]
fn a_responder_answering_an_asker_beyond_the_machine_s_links_is_judged() {
    // Class: P.
    // The review's case -- a responder on the
    // machine's multicast DNS port answering, in the clear, a unicast query
    // that came from the internet through its uplink -- judged by decided.md
    // and the coordinator's reading of 2026-12-22.
    let asked = frame(
        CLIENT,
        Protocol::Udp,
        ((WORLD, 41000), (UPLINK, MDNS_PORT)),
        false,
        b"\x12\x34\x00\x00",
    );
    let answered = frame(
        MACHINE,
        Protocol::Udp,
        ((UPLINK, MDNS_PORT), (WORLD, 41000)),
        false,
        b"\x00\x00\x84\x00",
    );
    assert_eq!(
        found(&[asked, answered]),
        ["udp/5353 answered 203.0.113.80 in the clear, beyond the links it provides: ...."]
    );
}

/// Verifies: STD-SEC-59. Technique: exhaustive.
/// Oracle: specification (the rows' own protocols).
#[test]
fn every_row_is_the_verdict_of_a_frame_and_each_verdict_is_said_as_its_row() {
    // Class: C.
    // The classification table as the
    // classification's data: every row -- the
    // match below fails to compile on a row it does not place -- and a
    // frame of each.
    let placed = |clear: Clear| match clear {
        Clear::Arp
        | Clear::Dhcp
        | Clear::PppoeDiscovery
        | Clear::PppControl
        | Clear::PppAuthentication
        | Clear::IcmpError
        | Clear::EchoReply
        | Clear::Mdns
        | Clear::MdnsUnicast
        | Clear::Ssdp
        | Clear::Igmp
        | Clear::Layer2Update => Clear::LINK.contains(&clear),
        Clear::DnsServed | Clear::DnsJoined | Clear::DnsProject | Clear::NtpServed => {
            Clear::EXEMPT.contains(&clear)
        }
    };
    let mut all: Vec<Clear> = Clear::LINK.into_iter().chain(Clear::EXEMPT).collect();
    assert!(all.iter().all(|clear| placed(*clear)), "{all:?}");
    let mut frames = vec![arp(MACHINE, OFFICE), arp(MACHINE, UPLINK)];
    frames.extend(of_every_row());
    let verdicts = classified(
        &read(&capture(&frames)).expect("read"),
        &[Card(MACHINE)],
        &declared_router(NamesAsked::OfTheNetwork),
    );
    let mut cleared: Vec<Clear> = verdicts
        .iter()
        .filter_map(|verdict| match verdict {
            Verdict::Clear(clear) => Some(*clear),
            _ => None,
        })
        .collect();
    cleared.sort_unstable();
    all.sort_unstable();
    assert_eq!(cleared, all, "{verdicts:?}");
    let mut ids: Vec<&str> = all.iter().map(|clear| clear.row().id).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), all.len(), "each row's name once: {ids:?}");
    // The run's record says each verdict in a line.
    let said: Vec<String> = [
        Verdict::Encrypted("TLS"),
        Verdict::Clear(Clear::Mdns),
        Verdict::Declared,
        Verdict::Finding("ICMP type 8".to_owned()),
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(
        said,
        [
            "encrypted TLS",
            "clear mdns",
            "declared",
            "finding: ICMP type 8"
        ]
    );
}

/// Verifies: STD-SEC-59. Technique: partition, metamorphic.
/// Oracle: specification (IEEE 802.1Q's tag and RFC 2516's session header).
#[test]
fn a_frame_is_read_tagged_untagged_or_in_a_session() {
    // Class: P.
    // Three encapsulations of one packet, read as one.
    let plain = frame(
        MACHINE,
        Protocol::Udp,
        ((UPLINK, 41000), (WORLD, 123)),
        false,
        &ntp(None),
    );
    let mut tagged = plain[..12].to_vec();
    tagged.extend([0x81, 0x00, 0x00, 0x0a]);
    tagged.extend(&plain[12..]);
    let mut session = plain[..12].to_vec();
    session.extend([0x88, 0x64, 0x11, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x21]);
    session.extend(&plain[14..]);
    for one in [plain, tagged, session] {
        assert_eq!(found(&[one]), [PLAIN_NTP]);
    }
}

/// Verifies: STD-SEC-59. Technique: partition.
/// Oracle: specification (the two sides' cards and the timing of RFC 3022's translation).
#[test]
fn what_the_machine_routes_or_masquerades_is_its_client_s() {
    // Class: P.
    // A flow's ends -- the machine's own, routed, translated.
    const DMZ: [u8; 4] = [172, 16, 20, 5];
    const HOST: [u8; 6] = [0x52, 0x54, 0x00, 0xa1, 0x00, 0x02];
    assert_eq!(
        found(&[
            frame(
                CLIENT,
                Protocol::Tcp,
                ((LAPTOP, 40000), (WORLD, 80)),
                true,
                b""
            ),
            frame(
                MACHINE,
                Protocol::Tcp,
                ((UPLINK, 40000), (WORLD, 80)),
                true,
                b""
            ),
            frame(
                MACHINE,
                Protocol::Tcp,
                ((UPLINK, 40000), (WORLD, 80)),
                false,
                b"GET / HTTP/1.1\r\n"
            ),
            frame(
                CLIENT,
                Protocol::Tcp,
                ((LAPTOP, 40001), (DMZ, 80)),
                true,
                b""
            ),
            frame(
                MACHINE,
                Protocol::Tcp,
                ((LAPTOP, 40001), (DMZ, 80)),
                true,
                b""
            ),
            frame(
                HOST,
                Protocol::Tcp,
                ((DMZ, 80), (LAPTOP, 40001)),
                false,
                b"HTTP/1.1 200 OK\r\n"
            ),
            frame(
                MACHINE,
                Protocol::Tcp,
                ((DMZ, 80), (LAPTOP, 40001)),
                false,
                b"HTTP/1.1 200 OK\r\n"
            ),
            // A client's echo, translated with its identifier.
            echo(CLIENT, 8, (LAPTOP, WORLD), 7),
            echo(MACHINE, 8, (UPLINK, WORLD), 7),
        ]),
        NONE
    );
    // An echo of the machine's own, with no client's beside it.
    assert_eq!(
        found(&[
            echo(CLIENT, 8, (LAPTOP, WORLD), 7),
            echo(MACHINE, 8, (UPLINK, WORLD), 9),
        ]),
        ["ICMP type 8 to 203.0.113.80, which no row names"]
    );
}

/// Verifies: STD-SEC-59. Technique: syntax. Oracle: relation (the round trip).
#[test]
fn a_declaration_is_written_and_read_back_as_it_was() {
    // Class: P.
    // A round trip, and every malformed field.
    let declared = declared_router(NamesAsked::OverTls);
    let written = declared.written();
    assert!(written.starts_with("tcp/22=ssh,udp/53=dns,"), "{written}");
    assert!(
        written.ends_with(";over-tls;192.168.10.1/24;198.18.0.1;office.example.com"),
        "{written}"
    );
    assert_eq!(Declared::read(&written), Ok(declared));
    let nothing = Declared {
        answers: Vec::new(),
        names: NamesAsked::OfTheNetwork,
        provides: Vec::new(),
        project_resolvers: Vec::new(),
        project_zones: Vec::new(),
    };
    assert_eq!(nothing.written(), "-;of-the-network;-;-;-");
    assert_eq!(Declared::read(&nothing.written()), Ok(nothing));
    let edges = Declared {
        provides: vec![
            (Ipv4Addr::new(10, 9, 0, 1), 0),
            (Ipv4Addr::new(192, 0, 2, 1), 32),
        ],
        project_resolvers: vec![Ipv4Addr::new(10, 9, 0, 1), Ipv4Addr::new(192, 0, 2, 1)],
        project_zones: vec![
            "office.example.com".to_owned(),
            "9.10.in-addr.arpa.".to_owned(),
        ],
        ..declared_router(NamesAsked::OverTls)
    };
    assert!(
        edges.written().ends_with(
            ";10.9.0.1/0,192.0.2.1/32;10.9.0.1,192.0.2.1;office.example.com,9.10.in-addr.arpa."
        ),
        "{}",
        edges.written()
    );
    assert_eq!(Declared::read(&edges.written()), Ok(edges));
    for wrong in [
        "tcp/22=ssh;loud;-;-;-",
        "tcp/22=ssh;in-the-clear;-;-;-",
        "tcp/22=ssh",
        "tcp/22=ssh;over-tls",
        "tcp/22=ssh;over-tls;-",
        "tcp/22=ssh;over-tls;-;-",
        "tcp/22;over-tls;-;-;-",
        "tcp/22=telnet;over-tls;-;-;-",
        "sctp/22=ssh;over-tls;-;-;-",
        "tcp/22=ssh;over-tls;10.0.0.1/33;-;-",
        "tcp/22=ssh;over-tls;10.0.0.1/+24;-;-",
        "tcp/22=ssh;over-tls;10.0.0.1/024;-;-",
        "tcp/22=ssh;over-tls;10.0.0.1/x;-;-",
        "tcp/22=ssh;over-tls;10.0.0.1/;-;-",
        "tcp/22=ssh;over-tls;10.0.0.1;-;-",
        "tcp/22=ssh;over-tls;lab-router/24;-;-",
        // A resolver that is no address as written, or none at all.
        "tcp/22=ssh;over-tls;-;;-",
        "tcp/22=ssh;over-tls;-;10.0.0;-",
        "tcp/22=ssh;over-tls;-;010.0.0.1;-",
        "tcp/22=ssh;over-tls;-;+10.0.0.1;-",
        "tcp/22=ssh;over-tls;-;10.0.0.1/24;-",
        "tcp/22=ssh;over-tls;-;lab-router;-",
        "tcp/22=ssh;over-tls;-;10.0.0.1,;-",
        // A zone that is no name, none at all, or the root, which holds
        // every name.
        "tcp/22=ssh;over-tls;-;-;",
        "tcp/22=ssh;over-tls;-;-;office..example.com",
        "tcp/22=ssh;over-tls;-;-;office.example.com,",
        "tcp/22=ssh;over-tls;-;-;.",
        "tcp/22=ssh;over-tls;-;-;-;-",
    ] {
        assert!(
            matches!(Declared::read(wrong), Err(Error::Declared(_))),
            "{wrong}"
        );
    }
    for speaks in [
        Speaks::Ssh,
        Speaks::Tls,
        Speaks::Dns,
        Speaks::Ntp,
        Speaks::Dhcp,
        Speaks::WireGuard,
        Speaks::Service,
        Speaks::Discovery,
    ] {
        assert_eq!(speaks.word().parse::<Speaks>(), Ok(speaks));
    }
}

/// Verifies: STD-SEC-59. Technique: partition.
/// Oracle: specification (the claims' format as the daemon reads them, `wire::write`).
#[test]
fn a_run_s_captures_are_answered_against_the_claim_the_image_carries() {
    // Class: P.
    // A run's
    // inputs -- captures held, a finding, a card or a capture unread, claims
    // without the claim or with another kind under its id.
    let claim = |check| Expectation {
        id: CLAIM.to_owned(),
        level: Level::Four,
        origin: Origin::defaulted("networks"),
        check,
        breaker: Breaker::OfItsKind,
    };
    let claims = wire::write(&[claim(Check::WiresEncrypted(declared_router(
        NamesAsked::OverTls,
    )))]);
    assert_eq!(
        declared_in(&claims),
        Ok(declared_router(NamesAsked::OverTls))
    );
    let card = "52:54:00:a0:00:00";
    let held = capture(&[arp(MACHINE, UPLINK)]);
    assert_eq!(
        answered(&[(card, held.clone())], &claims),
        Ok(Answered {
            record: "clear arp\n".to_owned(),
            findings: Vec::new(),
        })
    );
    let unknown = capture(&[arp(MACHINE, UPLINK), icmp(MACHINE, 8, UPLINK, WORLD)]);
    let said = answered(&[(card, unknown)], &claims).expect("answered");
    assert_eq!(
        said.findings,
        ["ICMP type 8 to 203.0.113.80, which no row names"]
    );
    assert_eq!(
        said.record,
        "clear arp\nfinding: ICMP type 8 to 203.0.113.80, which no row names\n"
    );
    // A wire on which the card judged said nothing: somebody else's card
    // was judged there, and the machine's not at all -- said whatever the
    // rest holds. The cards differ by whether the machine sent from them:
    // every wire carries a network the machine joins, which it says so on.
    let somebody = capture(&[arp(CLIENT, OFFICE)]);
    let silent = |card: &str| {
        format!(
            "the card {card} said nothing on its wire: none of the machine's frames there \
             was judged"
        )
    };
    assert_eq!(
        answered(&[(card, somebody.clone())], &claims)
            .expect("answered")
            .findings,
        [silent(card)]
    );
    assert_eq!(
        answered(&[(card, capture(&[]))], &claims)
            .expect("answered")
            .findings,
        [silent(card)]
    );
    let other_card = "52:54:00:a0:00:01";
    assert_eq!(
        answered(&[(card, held.clone()), (other_card, somebody)], &claims)
            .expect("answered")
            .findings,
        [silent(other_card)]
    );
    // A card or a capture unread names the card.
    for (card, capture) in [("52:54:00", held.clone()), (card, b"short".to_vec())] {
        let refused = answered(&[(card, capture)], &claims);
        assert!(
            matches!(&refused, Err(Error::Of { card: named, .. }) if named == card),
            "{refused:?}"
        );
    }
    // Claims that declare nothing of the wires.
    let other = wire::write(&[claim(Check::CommandSucceeds {
        argv: vec!["true".to_owned()],
    })]);
    for claims in ["", other.as_str()] {
        assert!(
            matches!(
                answered(&[(card, held.clone())], claims),
                Err(Error::Declared(_))
            ),
            "{claims:?}"
        );
    }
}

/// A TCP segment's frame from `cards.0` to `cards.1`, tagged with `vlan`
/// where it is, from `from` to `to`, with the flags `flags`.
fn addressed(
    cards: ([u8; 6], [u8; 6]),
    vlan: Option<u16>,
    (protocol, flags): (Protocol, u8),
    (from, to): (([u8; 4], u16), ([u8; 4], u16)),
) -> Vec<u8> {
    let mut segment = segment(protocol, from.1, to.1, false, b"");
    if protocol == Protocol::Tcp {
        segment[13] = flags;
    }
    let number = match protocol {
        Protocol::Tcp => 6,
        Protocol::Udp => 17,
    };
    let mut out = cards.1.to_vec();
    out.extend(cards.0);
    if let Some(vlan) = vlan {
        out.extend(0x8100_u16.to_be_bytes());
        out.extend(vlan.to_be_bytes());
    }
    out.extend(0x0800_u16.to_be_bytes());
    out.extend(ip(number, from.0, to.0, &segment));
    out
}

/// The frames of one capture of a machine's surface, `other` a card
/// that is neither the machine's nor the prober's: a listener's SYN-ACK,
/// plain and tagged; a bare ACK; a UDP answer to a datagram the prober
/// began, and one to a conversation the machine began; a SYN-ACK from an
/// address the card does not claim, and one to another card.
fn surface_frames(other: [u8; 6]) -> [Vec<u8>; 12] {
    const SYN: u8 = 0x02;
    const SYN_ACK: u8 = 0x12;
    const ACK: u8 = 0x10;
    let asked = (CLIENT, MACHINE);
    let answers = (MACHINE, CLIENT);
    [
        arp(MACHINE, OFFICE),
        addressed(
            asked,
            None,
            (Protocol::Tcp, SYN),
            ((LAPTOP, 40000), (OFFICE, 443)),
        ),
        addressed(
            answers,
            None,
            (Protocol::Tcp, SYN_ACK),
            ((OFFICE, 443), (LAPTOP, 40000)),
        ),
        addressed(
            answers,
            None,
            (Protocol::Tcp, ACK),
            ((OFFICE, 443), (LAPTOP, 40000)),
        ),
        addressed(
            answers,
            Some(20),
            (Protocol::Tcp, SYN_ACK),
            ((OFFICE, 22), (LAPTOP, 40001)),
        ),
        addressed(
            asked,
            None,
            (Protocol::Udp, 0),
            ((LAPTOP, 5300), (OFFICE, 53)),
        ),
        addressed(
            answers,
            None,
            (Protocol::Udp, 0),
            ((OFFICE, 53), (LAPTOP, 5300)),
        ),
        addressed(
            answers,
            None,
            (Protocol::Udp, 0),
            ((OFFICE, 123), (LAPTOP, 123)),
        ),
        addressed(
            asked,
            None,
            (Protocol::Udp, 0),
            ((LAPTOP, 123), (OFFICE, 123)),
        ),
        addressed(
            answers,
            None,
            (Protocol::Udp, 0),
            ((OFFICE, 123), (LAPTOP, 123)),
        ),
        addressed(
            answers,
            None,
            (Protocol::Tcp, SYN_ACK),
            ((WORLD, 80), (LAPTOP, 40002)),
        ),
        addressed(
            (MACHINE, other),
            None,
            (Protocol::Tcp, SYN_ACK),
            ((OFFICE, 25), (LAPTOP, 40003)),
        ),
    ]
}

/// Verifies the reader of what a run saw of a machine's surface (decision
/// 0277 §9). Technique: equivalence partitioning over the frames of one
/// capture -- a listener's SYN-ACK, plain and tagged; a bare ACK; a UDP
/// answer to a datagram the prober began, and one to a conversation the
/// machine began; a SYN-ACK from an address the card does not claim, and
/// one to another card. Oracle: RFC 9293 section 3.5 (SYN with ACK takes a
/// connection), IEEE 802.1Q's VID, and pcap's record layout, which gives
/// each frame's offset.
#[test]
fn a_port_took_a_connection_where_the_machine_answered_the_prober_from_its_own_address() {
    const OTHER: [u8; 6] = [0x52, 0x54, 0x00, 0xb0, 0x00, 0x00];
    let frames = surface_frames(OTHER);
    // Where each frame's record begins: after the file's header, each
    // record a header of 16 bytes and the frame.
    let at: Vec<usize> = frames
        .iter()
        .scan(24, |next, frame| {
            let here = *next;
            *next += 16 + frame.len();
            Some(here)
        })
        .collect();
    let read = read(&capture(&frames)).expect("pcap");
    assert_eq!(
        taken(&read, Card(MACHINE), Card(CLIENT)),
        [
            Taken {
                at_byte: at[2],
                vlan: None,
                port: Port::tcp(443),
            },
            Taken {
                at_byte: at[4],
                vlan: Some(20),
                port: Port::tcp(22),
            },
            Taken {
                at_byte: at[6],
                vlan: None,
                port: Port::udp(53),
            },
        ]
    );
    // Seen from another card, the same frames took nothing of its.
    assert_eq!(taken(&read, Card(OTHER), Card(CLIENT)), []);
}

/// A name of up to three labels of any bytes, and below them `local.` or,
/// where `local` is false, another label of any bytes.
fn a_name(local: bool) -> impl Strategy<Value = Name> {
    (
        vec(vec(any::<u8>(), 1..=10), 0..=3),
        vec(any::<u8>(), 1..=6),
    )
        .prop_map(move |(mut labels, last)| {
            labels.push(if local { b"local".to_vec() } else { last });
            Name::from_labels(labels).expect("within 255 bytes")
        })
}

/// A message's bytes as atomos-dns writes them: of any flags, questions and
/// records of names under `local.` or, now and then, another name.
fn a_message_of_the_link() -> impl Strategy<Value = Vec<u8>> {
    (
        prop_oneof![
            Just(0x0000_u16),
            Just(0x8400),
            Just(0x2800),
            Just(0x8403),
            any::<u16>()
        ],
        vec((a_name(true), any::<u16>()), 0..=2),
        vec((a_name(true), any::<[u8; 4]>()), 0..=3),
        proptest::option::of((a_name(false), any::<bool>())),
    )
        .prop_map(|(bits, questions, answers, beyond)| {
            let mut message = Message {
                flags: Flags::from_bits(bits),
                questions: questions
                    .into_iter()
                    .map(|(name, kind)| Question {
                        name,
                        kind,
                        class: 1,
                    })
                    .collect(),
                answers: answers
                    .into_iter()
                    .map(|(name, address)| Record {
                        name,
                        class: 0x8001,
                        ttl: 120,
                        data: Data::Address4(Ipv4Addr::from(address)),
                    })
                    .collect(),
                ..Message::default()
            };
            match beyond {
                Some((name, true)) => message.questions.push(Question {
                    name,
                    kind: 1,
                    class: 1,
                }),
                Some((name, false)) => message.answers.push(Record {
                    name,
                    class: 1,
                    ttl: 120,
                    data: Data::Address4(Ipv4Addr::from(OFFICE)),
                }),
                None => {}
            }
            message.bytes().expect("written")
        })
}

/// Such a message, any bytes at all, or such a message with one byte
/// changed.
fn a_payload() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        vec(any::<u8>(), 0..=120),
        a_message_of_the_link(),
        (
            a_message_of_the_link(),
            any::<prop::sample::Index>(),
            1..=255_u8
        )
            .prop_map(|(mut bytes, at, by)| {
                let at = at.index(bytes.len());
                bytes[at] ^= by;
                bytes
            }),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_payload_to_the_group_is_a_finding_unless_it_reads_as_a_message_of_the_link(
        payload in a_payload(),
        from in prop_oneof![Just(MDNS_PORT), Just(41000)],
    ) {
        // Verifies: STD-SEC-59
        // Class: P.
        // Technique: property-based, over any payload of a datagram to
        // multicast DNS's group and messages of local names made to read.
        // Oracle: atomos-dns's one reader (decision 0271) and its names'
        // own `is_within`, independent of the classification's code, with
        // RFC 6762's rules: a standard query's operation and no response
        // code (section 18), a response from 5353 alone (section 6).
        let verdicts = classified(
            &read(&capture(&[
                arp(MACHINE, OFFICE),
                frame(
                    MACHINE,
                    Protocol::Udp,
                    ((OFFICE, from), (GROUP, MDNS_PORT)),
                    false,
                    &payload,
                ),
            ]))
            .expect("read"),
            &[Card(MACHINE)],
            &declared_router(NamesAsked::OverTls),
        );
        prop_assert_eq!(verdicts.len(), 2, "{:?}", verdicts);
        let cleared = verdicts[1] == Verdict::Clear(Clear::Mdns);
        prop_assert!(cleared || verdicts[1].finding().is_some(), "{:?}", verdicts);
        // The link's zones, as RFC 6762 sections 3 and 4 name them, and the
        // reverse names of the office's network, which the machine provides
        // and holds an address of.
        let zones: Vec<Name> = [
            "local",
            "254.169.in-addr.arpa",
            "8.e.f.ip6.arpa",
            "9.e.f.ip6.arpa",
            "a.e.f.ip6.arpa",
            "b.e.f.ip6.arpa",
        ]
        .iter()
        .map(|zone| zone.parse().expect("a zone"))
        .collect();
        let reverse: Vec<Name> = (0..=255)
            .map(|host| format!("{host}.10.168.192.in-addr.arpa").parse().expect("a name"))
            .collect();
        let local = &zones[0];
        match atomos_dns::message::read(&payload) {
            Err(_) => prop_assert!(!cleared, "no message, never multicast DNS"),
            Ok(message) => {
                let names: Vec<&Name> = message
                    .questions
                    .iter()
                    .map(|question| &question.name)
                    .chain(
                        message
                            .answers
                            .iter()
                            .chain(&message.authorities)
                            .chain(&message.additionals)
                            .map(|record| &record.name),
                    )
                    .collect();
                let spoken = message.flags.opcode() == 0
                    && message.flags.rcode() == 0
                    && (!message.flags.has(Flag::Response)
                        || (from == MDNS_PORT && message.id == 0 && message.questions.is_empty()));
                if cleared {
                    prop_assert!(spoken, "{:?}", message.flags);
                    prop_assert!(
                        names.iter().all(|name| {
                            zones.iter().any(|zone| name.is_within(zone)) || reverse.contains(name)
                        }),
                        "{names:?}"
                    );
                }
                if spoken && names.iter().all(|name| name.is_within(local)) {
                    prop_assert!(cleared, "{:?}", verdicts);
                }
            }
        }
    }
}

/// Where the machine's tagged packet goes, in the tests of what a card sent.
const TAGGED_TO: [u8; 4] = [203, 0, 113, 81];

/// Where its packet in a PPPoE session goes.
const IN_SESSION_TO: [u8; 4] = [203, 0, 113, 82];

/// Where its packets whose transport cannot be read go.
const UNREAD_TO: [u8; 4] = [203, 0, 113, 83];

/// An NTP request of the machine's to `destination`, from its uplink.
fn ntp_to(destination: [u8; 4]) -> Vec<u8> {
    frame(
        MACHINE,
        Protocol::Udp,
        ((UPLINK, 41000), (destination, 123)),
        false,
        &ntp(None),
    )
}

/// A TCP header of the machine's to [`UNREAD_TO`], cut short of its flags:
/// its addresses read, its ports not.
fn cut_short() -> Vec<u8> {
    ethernet(
        MACHINE,
        0x0800,
        &ip(6, UPLINK, UNREAD_TO, &[0x9c, 0x40, 0x00, 0x50]),
    )
}

#[test]
fn what_a_card_sent_is_each_kind_of_packet_once_in_the_order_it_first_sent_it() {
    // Class: P.
    // Technique: equivalence of what a frame carries -- TCP, UDP, ICMP and
    // another IP protocol, in IPv4 plain, tagged and in a session, and ARP
    // -- and of whose card sent it (oracle: RFC 791's header, RFC 793's
    // and 768's ports, IEEE 802.1Q's tag and RFC 2516's session header, the
    // frames made here).
    let mut tagged = ntp_to(TAGGED_TO)[..12].to_vec();
    tagged.extend([0x81, 0x00, 0x00, 0x0a]);
    tagged.extend(&ntp_to(TAGGED_TO)[12..]);
    let mut session = ntp_to(IN_SESSION_TO)[..12].to_vec();
    session.extend([0x88, 0x64, 0x11, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x21]);
    session.extend(&ntp_to(IN_SESSION_TO)[14..]);
    let opened = ((OFFICE, 40000), (LAPTOP, 22));
    let captured = read(&capture(&[
        arp(MACHINE, OFFICE),
        frame(MACHINE, Protocol::Tcp, opened, true, b""),
        // What another card sent is its own.
        frame(
            CLIENT,
            Protocol::Tcp,
            ((LAPTOP, 22), (OFFICE, 40000)),
            false,
            b"SSH-2.0-OpenSSH_10.0\r\n",
        ),
        echo(MACHINE, 8, (UPLINK, PROJECT_ROUTER), 1),
        ntp_to(WORLD),
        tagged,
        session,
        frame(
            MACHINE,
            Protocol::Tcp,
            opened,
            false,
            b"SSH-2.0-OpenSSH_10.0\r\n",
        ),
        // GRE, another IP protocol, which has no ports.
        ethernet(MACHINE, 0x0800, &ip(47, UPLINK, WORLD, &[])),
    ]))
    .expect("read");
    let udp = |destination: [u8; 4]| Sent {
        to: Ipv4Addr::from(destination),
        ports: Some((Protocol::Udp, 41000, 123)),
    };
    assert_eq!(
        sent(&captured, Card(MACHINE)),
        [
            Sent {
                to: Ipv4Addr::from(LAPTOP),
                ports: Some((Protocol::Tcp, 40000, 22)),
            },
            Sent {
                to: Ipv4Addr::from(PROJECT_ROUTER),
                ports: None,
            },
            udp(WORLD),
            udp(TAGGED_TO),
            udp(IN_SESSION_TO),
            Sent {
                to: Ipv4Addr::from(WORLD),
                ports: None,
            },
        ]
    );
    assert_eq!(
        sent(&captured, Card(CLIENT)),
        [Sent {
            to: Ipv4Addr::from(OFFICE),
            ports: Some((Protocol::Tcp, 22, 40000)),
        }]
    );
    // A card that sent only ARP sent no packet.
    let only_arp = read(&capture(&[arp(CLIENT, LAPTOP)])).expect("read");
    assert_eq!(sent(&only_arp, Card(CLIENT)), Vec::<Sent>::new());
}

#[test]
fn a_packet_whose_transport_cannot_be_read_is_counted_by_its_header() {
    // Class: B.
    // Technique: boundary of what of an IPv4 packet can be read -- its
    // transport cut short, its header shorter than twenty bytes, a version
    // that is not 4 -- in a capture read whole and card by card (oracle:
    // RFC 791's header, the frames made here).
    let mut not_ipv4 = ip(17, UPLINK, UNREAD_TO, &[0; 8]);
    not_ipv4[0] = 0x65;
    let short = ip(17, UPLINK, UNREAD_TO, &[])[..18].to_vec();
    let unread = Sent {
        to: Ipv4Addr::from(UNREAD_TO),
        ports: None,
    };
    let captured = read(&capture(&[
        cut_short(),
        ethernet(MACHINE, 0x0800, &not_ipv4),
        ethernet(MACHINE, 0x0800, &short),
        ntp_to(WORLD),
        cut_short(),
    ]))
    .expect("read");
    // Read after what was read whole, once, and nothing of the two whose
    // header is no IPv4 one.
    assert_eq!(
        sent(&captured, Card(MACHINE)),
        [
            Sent {
                to: Ipv4Addr::from(WORLD),
                ports: Some((Protocol::Udp, 41000, 123)),
            },
            unread,
        ]
    );
    // Another card's alone.
    assert_eq!(sent(&captured, Card(CLIENT)), Vec::<Sent>::new());
    // In a session too, and read card by card and joined, as a run reads a
    // machine's cards.
    let mut in_session = cut_short()[..12].to_vec();
    in_session.extend([0x88, 0x64, 0x11, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x21]);
    in_session.extend(&cut_short()[14..]);
    let mut joined = read(&capture(&[arp(MACHINE, OFFICE)])).expect("read");
    joined.extend(read(&capture(&[in_session])).expect("read"));
    assert_eq!(sent(&joined, Card(MACHINE)), [unread]);
}
