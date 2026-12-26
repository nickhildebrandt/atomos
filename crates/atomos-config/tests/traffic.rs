// SPDX-License-Identifier: Apache-2.0

//! The classification of a run's wires (`traffic:encrypted`; STD-SEC-59):
//! every frame and flow of the machine's own is an encrypted or
//! authenticated protocol, a row of the link's own protocols or of §12's
//! exemptions, or what the configuration declares -- and anything else a
//! finding. Frames are made here byte by byte as RFC 791, 793, 768, 792,
//! 826, 1332, 1877, 2131, 2132, 2516, 3376, 5905 and 8915 lay them out,
//! which is the oracle of every test below.

use std::net::Ipv4Addr;

use atomos_config::expectations::traffic::{
    Answered, CLAIM, Card, Clear, Declared, Error, NamesAsked, Sent, Speaks, Taken, Verdict,
    answered, classified, declared_in, findings, read, sent, taken,
};
use atomos_config::expectations::{Breaker, Check, Expectation, Level, Origin, wire};
use atomos_config::schema::firewall::{Port, Protocol};

const MACHINE: [u8; 6] = [0x52, 0x54, 0x00, 0xa0, 0x00, 0x00];
const CLIENT: [u8; 6] = [0x52, 0x54, 0x00, 0xa1, 0x00, 0x00];
const OFFICE: [u8; 4] = [192, 168, 10, 1];
const LAPTOP: [u8; 4] = [192, 168, 10, 131];
const UPLINK: [u8; 4] = [198, 18, 0, 10];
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
            (Port::udp(5353), Speaks::Discovery),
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

const NONE: [String; 0] = [];

/// The finding of a plain NTP question to the world: its first byte, then
/// thirty-nine of the header's noughts, each a dot.
const PLAIN_NTP: &str = "udp/123 at 203.0.113.80 asked in the clear: \
     #.......................................";

#[test]
fn a_capture_that_is_not_pcap_s_is_refused_by_what_it_is() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: partition of malformed inputs (oracle: pcap's header,
    // the magic number and link type 1).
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
    // A frame too short for its header, and one whose IP header is not
    // version 4's, are read as nothing.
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
    assert_eq!(classified(&nothing, &[Card(MACHINE)], &declared), []);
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

#[test]
fn what_the_machine_answers_is_held_to_the_protocol_its_opening_declares() {
    // Verifies: STD-SEC-59, STD-SEC-52
    // Class: P.
    // Technique: decision table over
    // what an opening declares x what was said (oracle: each protocol's
    // first bytes -- RFC 8446's record, RFC 4253's banner).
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

#[test]
fn what_the_machine_asks_is_encrypted_or_its_declared_way_of_asking_names() {
    // Verifies: STD-SEC-59
    // Class: P.
    // "DNS over TLS, NTS, never
    // unencrypted", and Q-243, never plain NTP for its own clock. Technique: decision table
    // over protocol x the declared way of asking names (oracle: RFC 8915's
    // extension field types, RFC 7858's port).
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
        asked(Protocol::Udp, 5353, b"\x00\x00\x84\x00", over),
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

#[test]
fn a_joined_network_s_resolver_is_asked_in_the_clear_only_where_the_network_named_it() {
    // Verifies: STD-SEC-59
    // Class: P.
    // The `dns-joined` row passes a question only to a resolver the capture
    // shows a network naming to the machine. Technique: decision table over
    // who named the resolver -- nobody, another resolver, a DHCP server, the
    // provider's IPCP, the machine itself -- and boundary values of each
    // protocol's options (oracle: RFC 2132's option 6, RFC 1877's options
    // 129 and 131, RFC 1332's Configure-Ack).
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

#[test]
fn a_resolver_of_the_project_is_asked_in_the_clear_alone_and_as_its_debt() {
    // Verifies: STD-SEC-59
    // Class: P.
    // The `dns-project` row (Q-634, M5.132): until the project's router
    // offers DNS over TLS, a machine asks it on port 53 -- a client its
    // project's router serves, and a router asking the project's names of
    // another that runs a network it joins. The row passes a question to
    // an address the configuration names as its project's resolver, and to
    // no other. Technique: decision table over the address asked -- the
    // project's resolver, a foreign one, a router the configuration does
    // not name as its project's -- x the port x the way names are asked
    // (oracle: the declaration, and RFC 1035's port 53 over UDP and TCP).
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

#[test]
fn a_machine_that_runs_its_own_resolver_asks_the_project_s_router_for_its_zones_alone() {
    // Verifies: STD-SEC-59
    // Class: P.
    // The `dns-project` row for a machine that runs its own resolver: it
    // asks the project's for the project's names alone, and a name of the
    // world asked there in the clear is a finding. Technique: boundary
    // values of the name -- the zone itself, a name below it in another
    // case, a name that ends in its last label alone, the root -- over UDP
    // and TCP, and a question too short to read (oracle: RFC 1035's
    // question section, and its message length over TCP).
    let question_for = |name: &[u8], protocol: Protocol| {
        let mut message = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        message.extend(name);
        message.extend([0, 1, 0, 1]);
        if protocol == Protocol::Tcp {
            let mut framed = u16::try_from(message.len())
                .expect("short")
                .to_be_bytes()
                .to_vec();
            framed.extend(message);
            framed
        } else {
            message
        }
    };
    let asked_for = |name: &[u8], protocol: Protocol| {
        let mut all = vec![arp(MACHINE, OFFICE), arp(MACHINE, UPLINK)];
        all.push(frame(
            MACHINE,
            protocol,
            ((UPLINK, 41000), (PROJECT_ROUTER, 53)),
            true,
            &question_for(name, protocol),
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
    for protocol in [Protocol::Udp, Protocol::Tcp] {
        for within in [
            &b"\x06office\x07example\x03com\x00"[..],
            b"\x04desk\x06OFFICE\x07Example\x03COM\x00",
        ] {
            assert_eq!(
                asked_for(within, protocol),
                [Verdict::Clear(Clear::DnsProject)],
                "{protocol:?} {within:?}"
            );
        }
        for beyond in [
            &b"\x07example\x03com\x00"[..],
            b"\x0abackoffice\x07example\x03com\x00",
            b"\x00",
            b"\x06office",
        ] {
            assert!(
                matches!(
                    asked_for(beyond, protocol).as_slice(),
                    [Verdict::Finding(why)] if why.contains(" at 198.18.0.1 asked in the clear: ")
                ),
                "{protocol:?} {beyond:?}"
            );
        }
    }
}

#[test]
fn a_debt_row_names_its_question_and_its_roadmap_row_and_lapses_at_its_day() {
    // Verifies: STD-SEC-59
    // Class: B.
    // The owner's rule of 2026-12-22: exceptions expire and cannot be
    // forgotten. A row that is no fact of its protocol but an open question
    // (`dns-joined`, `dns-project`) carries its question, the roadmap row that ends it --
    // not yet built -- and its last day, which passed fails this test.
    // Technique: property over every row (oracle: the roadmap's table and
    // the calendar).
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
            ((OFFICE, 5353), ([224, 0, 0, 251], 5353)),
            false,
            b"\x00\x00\x84\x00",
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

#[test]
fn the_link_s_own_protocols_are_rows_and_any_other_frame_is_a_finding() {
    // Verifies: STD-SEC-59
    // Class: P.
    // The classification table.
    // Technique: one case per row, and one outside every row (oracle: the
    // EtherType and protocol numbers of IEEE 802 and IANA).
    assert_eq!(
        found_as(&of_every_row(), &declared_router(NamesAsked::OfTheNetwork)),
        NONE
    );
    assert_eq!(
        found(&[
            ethernet(MACHINE, 0x86dd, &[0x60, 0, 0, 0]),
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
            "a frame of EtherType 0x86dd, which no row names",
            "PPP protocol 0x0057, which no row names",
            "ICMP type 8 to 203.0.113.80, which no row names",
            "IP protocol 47 to 203.0.113.80, which no row names",
            "IP protocol 2 to 239.1.1.1, which no row names",
        ],
        "IPv6, which every image turns off, is none of the rows"
    );
    // Somebody else's frames are theirs.
    assert_eq!(
        found(&[
            ethernet(CLIENT, 0x86dd, &[0x60, 0, 0, 0]),
            icmp(CLIENT, 8, LAPTOP, WORLD),
        ]),
        NONE
    );
}

#[test]
fn the_layer_2_update_is_the_exact_frame_an_access_point_sends_and_no_other() {
    // Verifies: STD-SEC-59
    // Class: P.
    // The `layer2-update` row: the frame an access point sends to the
    // broadcast address in a station's name the moment it lets it in --
    // the machine never sends it -- and no other LLC frame. Technique:
    // boundary values around the exact frame, each byte of it changed, the
    // destination changed (oracle: Linux's
    // `ieee80211_send_layer2_update`, after IEEE 802.11F).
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

#[test]
fn multicast_dns_is_a_query_from_any_port_and_a_response_from_5353_alone() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: decision table of a datagram to multicast DNS's group: its
    // source port (5353 or another) x what it says (a query, a response,
    // too short to say) x its destination port (5353 or another), from a
    // machine that declares no reflector. Oracle: RFC 6762 section 3 (the
    // group and its port), section 5.1 (a one-shot query from any port) and
    // section 6 (a response is sent from 5353, and any other ignored).
    const GROUP: [u8; 4] = [224, 0, 0, 251];
    const QUERY: &[u8] = b"\x12\x34\x00\x00";
    const RESPONSE: &[u8] = b"\x00\x00\x84\x00";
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
    assert_eq!(sent(5353, 5353, RESPONSE), NONE, "an announcement");
    assert_eq!(sent(5353, 5353, QUERY), NONE, "a querier's query");
    assert_eq!(sent(41000, 5353, QUERY), NONE, "a one-shot query");
    assert_eq!(
        sent(41000, 5353, RESPONSE),
        ["udp/5353 at 224.0.0.251 asked in the clear: ...."],
        "a response from another port, which every receiver ignores"
    );
    assert_eq!(
        sent(5353, 5354, RESPONSE),
        ["udp/5354 at 224.0.0.251 asked in the clear: ...."],
        "another port of the group's address"
    );
    assert_eq!(
        sent(5353, 5353, b"\x00\x00"),
        ["udp/5353 at 224.0.0.251 asked in the clear: .."],
        "too short to say what it is"
    );
}

#[test]
fn the_reflector_s_discovery_is_exempt_toward_its_group_and_its_links_alone() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: equivalence partitioning of a datagram the machine sends
    // from multicast DNS's, SSDP's or the reflector's search port by its
    // peer -- the protocol's group, a peer on a network the machine
    // provides, a peer on a network it is only a client of, a peer beyond
    // its links -- and of a port that is none of the three. Oracle:
    // decided.md's exemption by protocol with the coordinator's reading of
    // 2026-12-22 beside it (decision 0284): discovery has no encrypted form,
    // and is exempt only toward the protocol's group or a peer on a link the
    // machine provides.
    const MDNS_GROUP: [u8; 4] = [224, 0, 0, 251];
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
    let held: [Case<'_>; 6] = [
        (
            5353,
            (MDNS_GROUP, 5353),
            b"\x00\x00\x84\x00",
            "an announcement passed on",
        ),
        (
            5353,
            (LAPTOP, 41000),
            b"\x12\x34\x84\x00",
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
            5353,
            (SSDP, 1900),
            b"\x00\x00\x84\x00",
            "udp/1900 at 239.255.255.250 asked in the clear: ....",
        ),
        (
            5353,
            (BEYOND, 5353),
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

#[test]
fn a_link_of_a_prefix_past_32_bits_holds_nobody() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: boundary values of a declared link's prefix, one past
    // IPv4's 32 -- which no configuration writes, and no reading accepts.
    // Oracle: IPv4's prefixes, 0 to 32: a link that is none holds no peer.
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

#[test]
fn a_machine_that_declares_no_reflector_says_no_ssdp() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: equivalence partitioning of the machine -- declaring the
    // reflector's ports or not. Oracle: decision 0284, the exemption is the
    // reflector's alone.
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

#[test]
fn a_discovery_port_that_is_none_of_the_three_is_judged_as_any_port() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: equivalence partitioning of a port the machine declares
    // for discovery -- multicast DNS's, SSDP's, the reflector's search
    // port, or one beside them. Oracle: decision 0284, the exemption is the
    // three ports' alone: a datagram from another port declared for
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

#[test]
fn a_responder_answering_an_asker_beyond_the_machine_s_links_is_judged() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: error guessing, the review's case -- a responder on the
    // machine's multicast DNS port answering, in the clear, a unicast query
    // that came from the internet through its uplink. Oracle: the exemption
    // reaches no further than the links the machine provides (decided.md,
    // the coordinator's reading of 2026-12-22).
    let asked = frame(
        CLIENT,
        Protocol::Udp,
        ((WORLD, 41000), (UPLINK, 5353)),
        false,
        b"\x12\x34\x00\x00",
    );
    let answered = frame(
        MACHINE,
        Protocol::Udp,
        ((UPLINK, 5353), (WORLD, 41000)),
        false,
        b"\x00\x00\x84\x00",
    );
    assert_eq!(
        found(&[asked, answered]),
        ["udp/5353 answered 203.0.113.80 in the clear, beyond the links it provides: ...."]
    );
}

#[test]
fn every_row_is_the_verdict_of_a_frame_and_each_verdict_is_said_as_its_row() {
    // Verifies: STD-SEC-59
    // Class: C.
    // The classification table as the
    // classification's data. Technique: exhaustive over the rows -- the
    // match below fails to compile on a row it does not place -- and a
    // frame of each (oracle: the rows' own protocols).
    let placed = |clear: Clear| match clear {
        Clear::Arp
        | Clear::Dhcp
        | Clear::PppoeDiscovery
        | Clear::PppControl
        | Clear::PppAuthentication
        | Clear::IcmpError
        | Clear::EchoReply
        | Clear::Mdns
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

#[test]
fn a_frame_is_read_tagged_untagged_or_in_a_session() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: equivalence of three encapsulations of one packet
    // (oracle: IEEE 802.1Q's tag and RFC 2516's session header).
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

#[test]
fn what_the_machine_routes_or_masquerades_is_its_client_s() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: state partition of a flow's ends -- the machine's own,
    // routed, translated (oracle: the two sides' cards and the timing of
    // RFC 3022's translation).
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

#[test]
fn a_declaration_is_written_and_read_back_as_it_was() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: round trip, and every malformed field (oracle: the
    // declaration itself).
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

#[test]
fn a_run_s_captures_are_answered_against_the_claim_the_image_carries() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: partition of a run's
    // inputs -- captures held, a finding, a card or a capture unread, claims
    // without the claim or with another kind under its id (oracle: the
    // claims' format as the daemon reads them, `wire::write`).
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
    // rest holds. Technique: partition of the cards by whether the machine
    // sent from them (oracle: every wire carries a network the machine
    // joins, which it says so on).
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
