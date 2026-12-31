// SPDX-License-Identifier: Apache-2.0

//! SSDP read and reflected (decision 0284). The reader is held to `UPnP`
//! Device Architecture 2.0: the three messages a reflector meets -- an
//! announcement (section 1.2.2 `ssdp:alive`, 1.2.3 `ssdp:byebye`, 1.2.4
//! `ssdp:update`), a search (1.3.2) and its answer (1.3.3) -- each with the
//! fields its section requires, once; and to the module's documented
//! bounds, each at its edge. The reflector is a state machine driven by
//! what it hears, held to the module's documented transitions: an
//! announcement passed where its pair allows its `LOCATION`, a leaving
//! passed only after its announcement was, a search passed to each network
//! its asker's reaches and its answers relayed while it waits.
//!
//! Each test names its technique and its oracle in its first comment.

mod common;

use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use atomos_reflect::ssdp::{
    self, GATEWAY_TYPES, Ignored, Kind, LONGEST, LONGEST_NAME, LONGEST_REMEMBERED, LONGEST_WAIT,
    Location, MOST_ANNOUNCED, MOST_DEVICES, MOST_FIELDS, MOST_SEARCHES, MULTICAST, Malformed,
    Message, Outcome, PORT, REMEMBERED, Reflector, Sent, Subtype,
};
use proptest::collection::vec;
use proptest::prelude::*;

use common::{
    BEYOND, CAMERA, GUEST, IOT, IOT_PARTNER, IOT_ROUTER, LAN, LAN_ROUTER, LAPTOP, MILLISECOND, NAS,
    PHONE, PRINTER, SECOND, routed,
};

/// What a printer's announcements and answers name it by.
const PRINTER_USN: &str =
    "uuid:2fac1234-31f8-11b4-a222-08002b34c003::urn:schemas-upnp-org:device:Printer:1";
/// The printer's description, on a port the route from LAN allows.
const PRINTER_LOCATION: &str = "http://192.168.2.20:631/description.xml";
/// The camera's description, on the one port the guests may reach.
const CAMERA_LOCATION: &str = "http://192.168.2.30:8080/description.xml";
/// The device type the printer is searched by.
const PRINTER_TYPE: &str = "urn:schemas-upnp-org:device:Printer:1";
/// SSDP's group and port, as `HOST` writes it.
const GROUP: (&str, &str) = ("HOST", "239.255.255.250:1900");

/// A header: `start`, then each of `fields` as `NAME: value`, each line
/// ended by CRLF, and the blank line.
fn datagram(start: &str, fields: &[(&str, &str)]) -> Vec<u8> {
    let mut text = format!("{start}\r\n");
    for (name, value) in fields {
        write!(text, "{name}: {value}\r\n").expect("a String takes text");
    }
    text.push_str("\r\n");
    text.into_bytes()
}

/// The fields of an announcement of subtype `nts` (UDA 2.0 sections 1.2.2
/// to 1.2.4): `HOST`, `CACHE-CONTROL`, `NT`, `NTS`, `USN`, the `LOCATION`
/// where given, and `SERVER`.
fn announcing<'a>(
    nts: &'a str,
    usn: &'a str,
    location: Option<&'a str>,
) -> Vec<(&'a str, &'a str)> {
    let mut fields = vec![
        GROUP,
        ("CACHE-CONTROL", "max-age=1800"),
        ("NT", PRINTER_TYPE),
        ("NTS", nts),
        ("USN", usn),
    ];
    fields.extend(location.map(|location| ("LOCATION", location)));
    fields.push(("SERVER", "Linux/6.12 UPnP/2.0 Printer/1.0"));
    fields
}

/// An `ssdp:alive` of `usn` at `location`.
fn alive(usn: &str, location: &str) -> Vec<u8> {
    datagram(
        "NOTIFY * HTTP/1.1",
        &announcing("ssdp:alive", usn, Some(location)),
    )
}

/// An `ssdp:byebye` of `usn`.
fn byebye(usn: &str) -> Vec<u8> {
    datagram("NOTIFY * HTTP/1.1", &announcing("ssdp:byebye", usn, None))
}

/// The fields of a search for `target`, its answers to wait `mx` seconds
/// at most (UDA 2.0 section 1.3.2).
fn searching_fields<'a>(target: &'a str, mx: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        GROUP,
        ("MAN", "\"ssdp:discover\""),
        ("MX", mx),
        ("ST", target),
    ]
}

/// A search for `target`, waiting `mx` seconds at most.
fn searching(target: &str, mx: &str) -> Vec<u8> {
    datagram("M-SEARCH * HTTP/1.1", &searching_fields(target, mx))
}

/// The fields of an answer for `target`, the device at `location` (UDA
/// 2.0 section 1.3.3).
fn answering_fields<'a>(target: &'a str, location: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("CACHE-CONTROL", "max-age=1800"),
        ("EXT", ""),
        ("LOCATION", location),
        ("SERVER", "Linux/6.12 UPnP/2.0 Printer/1.0"),
        ("ST", target),
        ("USN", PRINTER_USN),
    ]
}

/// An answer for `target`, the device at `location`.
fn answering(target: &str, location: &str) -> Vec<u8> {
    datagram("HTTP/1.1 200 OK", &answering_fields(target, location))
}

/// `bytes` read, which are a message.
fn readable(bytes: &[u8]) -> Message {
    ssdp::read(bytes).unwrap_or_else(|error| {
        panic!(
            "{}: {:?}",
            atomos_error::said(&error),
            String::from_utf8_lossy(bytes)
        )
    })
}

/// A kind's start line, its fields, and the names of those it requires.
type Required<'a> = (&'a str, Vec<(&'a str, &'a str)>, &'a [&'a str]);

/// A millisecond before `end`: the last moment of a window.
fn before(end: Duration) -> Duration {
    end.checked_sub(MILLISECOND)
        .expect("a window of more than a millisecond")
}

/// A client's socket: `address`, port `port`.
fn client(address: Ipv4Addr, port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(address, port)
}

/// A device's socket, which speaks from SSDP's port.
fn device(address: Ipv4Addr) -> SocketAddrV4 {
    SocketAddrV4::new(address, PORT)
}

/// What a datagram heard on the group came to, where it was not ignored.
fn heard(
    reflector: &mut Reflector,
    network: &str,
    from: SocketAddrV4,
    bytes: &[u8],
    now: Instant,
) -> Outcome {
    reflector
        .heard(network, from, bytes, now)
        .unwrap_or_else(|ignored| panic!("ignored as {ignored:?}"))
}

/// What a datagram heard on the search port came to, where it was not
/// ignored.
fn answered(
    reflector: &mut Reflector,
    network: &str,
    from: SocketAddrV4,
    bytes: &[u8],
    now: Instant,
) -> Outcome {
    reflector
        .answered(network, from, bytes, now)
        .unwrap_or_else(|ignored| panic!("ignored as {ignored:?}"))
}

/// An announcement passed into `network`.
fn announced_into(network: &str, bytes: &[u8]) -> Sent {
    Sent::Multicast {
        network: network.to_owned(),
        bytes: bytes.to_vec(),
    }
}

/// An outcome of `sent`, withheld from `withheld` pairs.
fn outcome(sent: Vec<Sent>, withheld: usize) -> Outcome {
    Outcome {
        sent,
        withheld,
        amplified: 0,
    }
}

/// The networks `outcome`'s datagrams leave by, each with its kind.
fn destinations(outcome: &Outcome) -> Vec<(&'static str, &str)> {
    outcome
        .sent
        .iter()
        .map(|sent| match sent {
            Sent::Multicast { network, .. } => ("multicast", network.as_str()),
            Sent::Search { network, .. } => ("search", network.as_str()),
            Sent::Unicast { network, .. } => ("unicast", network.as_str()),
            Sent::Searched { network, .. } => ("searched", network.as_str()),
        })
        .collect()
}

// Reading -----------------------------------------------------------------

#[test]
fn an_announcement_of_each_subtype_reads_with_its_fields() {
    // Technique: partition (each NTS: alive, update, byebye). Oracle: UDA
    // 2.0 sections 1.2.2 to 1.2.4 -- alive and update name a LOCATION, a
    // byebye none; each names its USN.
    let message = readable(&alive(PRINTER_USN, PRINTER_LOCATION));
    assert_eq!(message.kind(), Kind::Notify);
    assert_eq!(message.subtype(), Some(Subtype::Alive));
    assert_eq!(message.unique_name(), Some(PRINTER_USN));
    assert_eq!(
        message.location(),
        Some(Location {
            at: SocketAddrV4::new(PRINTER, 631)
        })
    );
    assert_eq!(message.wait(), None, "an announcement has no MX");
    assert_eq!(message.header(), alive(PRINTER_USN, PRINTER_LOCATION));
    let update = datagram(
        "NOTIFY * HTTP/1.1",
        &announcing("ssdp:update", PRINTER_USN, Some(PRINTER_LOCATION)),
    );
    let message = readable(&update);
    assert_eq!(message.subtype(), Some(Subtype::Update));
    assert!(message.location().is_some());
    let message = readable(&byebye(PRINTER_USN));
    assert_eq!(message.subtype(), Some(Subtype::Byebye));
    assert_eq!(message.location(), None, "a leaving names no LOCATION");
    assert_eq!(message.unique_name(), Some(PRINTER_USN));
    let with_location = datagram(
        "NOTIFY * HTTP/1.1",
        &announcing("ssdp:byebye", PRINTER_USN, Some(PRINTER_LOCATION)),
    );
    assert_eq!(
        readable(&with_location).subtype(),
        Some(Subtype::Byebye),
        "a LOCATION a leaving need not have is no fault"
    );
}

#[test]
fn a_search_reads_with_its_wait_capped_at_five_seconds() {
    // Technique: boundary of MX (1, 5, 6, 999 accepted; the cap at 5).
    // Oracle: UDA 2.0 section 1.3.2 -- MX is 1 to 5, and a value above 5
    // is read as 5.
    for (mx, wait) in [
        ("1", 1),
        ("5", 5),
        ("6", LONGEST_WAIT),
        ("999", LONGEST_WAIT),
        (" 3 ", 3),
    ] {
        let message = readable(&searching("ssdp:all", mx));
        assert_eq!(message.kind(), Kind::Search);
        assert_eq!(message.wait(), Some(wait), "{mx:?}");
    }
    let message = readable(&searching(PRINTER_TYPE, "2"));
    assert_eq!(message.field("ST"), Some(PRINTER_TYPE));
    assert_eq!(message.subtype(), None, "a search has no NTS");
    assert_eq!(message.location(), None);
    assert_eq!(message.unique_name(), None);
}

#[test]
fn a_search_answer_reads_with_any_reason_phrase() {
    // Technique: partition of the status line (a reason phrase, none,
    // another). Oracle: UDA 2.0 section 1.3.3 and RFC 9112 section 4 -- a
    // status line is the version, the code and any reason phrase.
    for start in ["HTTP/1.1 200 OK", "HTTP/1.1 200", "HTTP/1.1 200 Alles gut"] {
        let message = readable(&datagram(
            start,
            &answering_fields(PRINTER_TYPE, PRINTER_LOCATION),
        ));
        assert_eq!(message.kind(), Kind::Answer, "{start}");
        assert_eq!(message.subtype(), None);
        assert_eq!(message.wait(), None, "an answer has no MX");
        assert_eq!(message.unique_name(), Some(PRINTER_USN));
        assert_eq!(
            message.location().map(|location| location.at),
            Some(SocketAddrV4::new(PRINTER, 631))
        );
    }
}

#[test]
fn start_lines_of_no_ssdp_message_are_refused() {
    // Technique: partition (another method, version, target, code; a
    // case changed; a byte more). Oracle: UDA 2.0 sections 1.2 and 1.3 --
    // the three start lines, exactly.
    for start in [
        "",
        "NOTIFY * HTTP/1.0",
        "notify * HTTP/1.1",
        "NOTIFY / HTTP/1.1",
        "NOTIFY * HTTP/1.1 ",
        "M-SEARCH * HTTP/1.1x",
        "GET / HTTP/1.1",
        "HTTP/1.1 404 Not Found",
        "HTTP/1.1 2000",
        "HTTP/1.1 200OK",
        "HTTP/1.0 200 OK",
    ] {
        assert_eq!(
            ssdp::read(&datagram(
                start,
                &announcing("ssdp:alive", PRINTER_USN, Some(PRINTER_LOCATION))
            )),
            Err(Malformed::StartLine),
            "{start:?}"
        );
    }
}

#[test]
fn required_fields_missing_or_said_twice_are_refused() {
    // Technique: combinatorial (each kind with each of its required fields
    // left out, and given twice in another case). Oracle: UDA 2.0 -- the
    // REQUIRED fields of sections 1.2.2 (HOST, NT, NTS, USN, LOCATION),
    // 1.2.3 (HOST, NT, NTS, USN), 1.3.2 (HOST, MAN, MX, ST) and 1.3.3
    // (LOCATION, ST, USN), each once.
    let cases: [Required<'_>; 4] = [
        (
            "NOTIFY * HTTP/1.1",
            announcing("ssdp:alive", PRINTER_USN, Some(PRINTER_LOCATION)),
            &["HOST", "NT", "NTS", "USN", "LOCATION"],
        ),
        (
            "NOTIFY * HTTP/1.1",
            announcing("ssdp:byebye", PRINTER_USN, None),
            &["HOST", "NT", "NTS", "USN"],
        ),
        (
            "M-SEARCH * HTTP/1.1",
            searching_fields("ssdp:all", "2"),
            &["HOST", "MAN", "MX", "ST"],
        ),
        (
            "HTTP/1.1 200 OK",
            answering_fields(PRINTER_TYPE, PRINTER_LOCATION),
            &["LOCATION", "ST", "USN"],
        ),
    ];
    for (start, fields, required) in cases {
        assert!(
            ssdp::read(&datagram(start, &fields)).is_ok(),
            "{start} whole"
        );
        for name in required {
            let without: Vec<_> = fields
                .iter()
                .copied()
                .filter(|(field, _)| field != name)
                .collect();
            assert_eq!(
                ssdp::read(&datagram(start, &without)),
                Err(Malformed::Required(name)),
                "{start} without {name}"
            );
            let lowercase = name.to_ascii_lowercase();
            let mut twice = fields.clone();
            let value = fields
                .iter()
                .find(|(field, _)| field == name)
                .map_or("", |(_, value)| *value);
            twice.push((&lowercase, value));
            assert_eq!(
                ssdp::read(&datagram(start, &twice)),
                Err(Malformed::Required(name)),
                "{start} with {name} twice"
            );
        }
    }
}

#[test]
fn field_values_a_message_may_not_have_are_refused() {
    // Technique: partition and boundary of each checked value: HOST another
    // group, port or none; MAN unquoted or another; NTS another; MX empty,
    // 0 in any digits, four digits, signed, fractional, a word -- beside
    // 999, the largest accepted. Oracle: UDA 2.0 sections 1.2 and 1.3.2:
    // HOST is the group's address and port, MAN is "ssdp:discover" in
    // quotes, NTS one of the three, MX an integer of at least 1.
    for host in [
        "239.255.255.250",
        "239.255.255.250:1901",
        "239.255.255.251:1900",
        "",
    ] {
        let mut fields = announcing("ssdp:alive", PRINTER_USN, Some(PRINTER_LOCATION));
        fields[0] = ("HOST", host);
        assert_eq!(
            ssdp::read(&datagram("NOTIFY * HTTP/1.1", &fields)),
            Err(Malformed::Value("HOST")),
            "{host:?}"
        );
        let mut fields = searching_fields("ssdp:all", "1");
        fields[0] = ("HOST", host);
        assert_eq!(
            ssdp::read(&datagram("M-SEARCH * HTTP/1.1", &fields)),
            Err(Malformed::Value("HOST")),
            "{host:?}"
        );
    }
    for man in ["ssdp:discover", "\"ssdp:all\"", "\"SSDP:DISCOVER\""] {
        let mut fields = searching_fields("ssdp:all", "1");
        fields[1] = ("MAN", man);
        assert_eq!(
            ssdp::read(&datagram("M-SEARCH * HTTP/1.1", &fields)),
            Err(Malformed::Value("MAN")),
            "{man:?}"
        );
    }
    for nts in ["ssdp:propchange", "SSDP:ALIVE", ""] {
        let fields = announcing(nts, PRINTER_USN, Some(PRINTER_LOCATION));
        assert_eq!(
            ssdp::read(&datagram("NOTIFY * HTTP/1.1", &fields)),
            Err(Malformed::Value("NTS")),
            "{nts:?}"
        );
    }
    for mx in [
        "", "0", "00", "000", "1000", "-1", "+1", "1.5", "five", "0x5",
    ] {
        assert_eq!(
            ssdp::read(&searching("ssdp:all", mx)),
            Err(Malformed::Value("MX")),
            "{mx:?}"
        );
    }
    for mx in ["999", "001"] {
        assert!(ssdp::read(&searching("ssdp:all", mx)).is_ok(), "{mx:?}");
    }
}

#[test]
fn lines_end_in_crlf_or_a_bare_lf() {
    // Technique: partition of the line ending (CRLF throughout, LF
    // throughout, the two mixed). Oracle: the module's documented
    // tolerance -- a bare LF taken as most devices' stacks take it (RFC
    // 9112 section 2.2 lets a recipient do so) -- and the fields read the
    // same whichever ending.
    let crlf = alive(PRINTER_USN, PRINTER_LOCATION);
    let text = String::from_utf8(crlf.clone()).expect("ASCII");
    let lf = text.replace("\r\n", "\n");
    let mixed = text.replacen("\r\n", "\n", 3);
    let crlf = readable(&crlf);
    for other in [lf.as_bytes(), mixed.as_bytes()] {
        let read = readable(other);
        assert_eq!(read.header(), other, "the header as it came");
        for name in [
            "HOST",
            "NT",
            "NTS",
            "USN",
            "LOCATION",
            "CACHE-CONTROL",
            "SERVER",
        ] {
            assert_eq!(read.field(name), crlf.field(name), "{name}");
        }
    }
}

#[test]
fn the_header_ends_at_its_first_blank_line_and_no_body_is_kept() {
    // Technique: partition (a body after the blank line, of bytes the
    // header may not hold; a bare-LF blank line before a CRLF one).
    // Oracle: the module's documented rule -- the header read to its blank
    // line, any body ignored, the header alone forwarded -- and RFC 9112
    // section 2.1: the header section ends at the first empty line.
    let header = alive(PRINTER_USN, PRINTER_LOCATION);
    let mut with_body = header.clone();
    with_body.extend_from_slice(b"<root>\x80\xff\x00</root>\r\n\r\n");
    let read = readable(&with_body);
    assert_eq!(read.header(), header);
    assert_eq!(
        ssdp::read(read.header()),
        Ok(read.clone()),
        "the header alone reads the same"
    );
    let mut early = b"NOTIFY * HTTP/1.1\n".to_vec();
    for (name, value) in announcing("ssdp:byebye", PRINTER_USN, None) {
        early.extend_from_slice(format!("{name}: {value}\n").as_bytes());
    }
    early.extend_from_slice(b"\nX-AFTER: 1\r\n\r\n");
    let read = readable(&early);
    assert!(
        read.header().ends_with(b"\n\n"),
        "it ends at the LF blank line"
    );
    assert_eq!(read.field("X-AFTER"), None, "past the end is no field");
}

#[test]
fn a_header_of_longest_bytes_reads_and_one_byte_more_is_too_long() {
    // Technique: boundary (exactly LONGEST bytes with each ending; one byte
    // more; no end at all; nothing). Oracle: the module's documented
    // bound -- at most 8 KiB of header (network-isolation research section
    // 5.1), a header without its end refused.
    for ending in ["\r\n", "\n"] {
        let sized = |length: usize| -> Vec<u8> {
            let mut text = String::from("NOTIFY * HTTP/1.1");
            text.push_str(ending);
            for (name, value) in announcing("ssdp:alive", PRINTER_USN, Some(PRINTER_LOCATION)) {
                write!(text, "{name}: {value}{ending}").expect("a String takes text");
            }
            text.push_str("X-PADDING: ");
            let rest = length - text.len() - 2 * ending.len();
            text.push_str(&"a".repeat(rest));
            text.push_str(ending);
            text.push_str(ending);
            assert_eq!(text.len(), length);
            text.into_bytes()
        };
        let longest = sized(LONGEST);
        assert_eq!(readable(&longest).header().len(), LONGEST, "{ending:?}");
        assert_eq!(
            ssdp::read(&sized(LONGEST + 1)),
            Err(Malformed::TooLong),
            "{ending:?}"
        );
    }
    let unended = b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n";
    assert_eq!(ssdp::read(unended), Err(Malformed::TooLong));
    assert_eq!(ssdp::read(b""), Err(Malformed::TooLong));
}

#[test]
fn thirty_two_fields_read_and_thirty_three_are_too_many() {
    // Technique: boundary (MOST_FIELDS and one more). Oracle: the module's
    // documented bound of 32 fields.
    let mut fields = announcing("ssdp:alive", PRINTER_USN, Some(PRINTER_LOCATION));
    let names: Vec<String> = (fields.len()..=MOST_FIELDS)
        .map(|index| format!("X-FIELD-{index}"))
        .collect();
    for name in &names[1..] {
        fields.push((name, "1"));
    }
    assert_eq!(fields.len(), MOST_FIELDS);
    assert!(ssdp::read(&datagram("NOTIFY * HTTP/1.1", &fields)).is_ok());
    fields.push((&names[0], "1"));
    assert_eq!(
        ssdp::read(&datagram("NOTIFY * HTTP/1.1", &fields)),
        Err(Malformed::TooManyFields)
    );
}

#[test]
fn bytes_outside_visible_ascii_are_refused_in_the_header() {
    // Technique: partition (NUL, a vertical tab, DEL, a byte above ASCII,
    // in a value and in the start line; a tab beside them, accepted).
    // Oracle: the module's documented rule -- visible ASCII, a space and a
    // tab alone.
    for byte in [0x00_u8, 0x0b, 0x7f, 0x80, 0xff] {
        let mut bytes = alive(PRINTER_USN, PRINTER_LOCATION);
        let at = bytes
            .windows(5)
            .position(|five| five == b"Linux")
            .expect("SERVER");
        bytes[at] = byte;
        assert_eq!(ssdp::read(&bytes), Err(Malformed::Byte), "{byte:#04x}");
        let mut bytes = alive(PRINTER_USN, PRINTER_LOCATION);
        bytes[0] = byte;
        assert_eq!(
            ssdp::read(&bytes),
            Err(Malformed::Byte),
            "{byte:#04x} first"
        );
    }
    let mut fields = announcing("ssdp:alive", PRINTER_USN, Some(PRINTER_LOCATION));
    fields.push(("X-TABBED", "a\tb"));
    assert_eq!(
        readable(&datagram("NOTIFY * HTTP/1.1", &fields)).field("X-TABBED"),
        Some("a\tb")
    );
}

#[test]
fn field_lines_without_a_name_are_refused() {
    // Technique: partition (no colon; nothing before it; a space or a tab
    // in the name; a name of a byte no token holds; a carriage return in a
    // value; a line folded onto the one before). Oracle: RFC 9112 section
    // 5, by atomos-http's one field grammar -- a field line is a token, a
    // colon, the value; no whitespace between the name and the colon, no
    // control but a tab in the value, no obsolete folding.
    for line in [
        "NO COLON",
        "NOCOLON",
        ": value",
        "X FIELD: 1",
        "HOST\t: 1",
        "X(FIELD): 1",
        "X-RETURN: a\rb",
        " X-FOLDED: 1",
    ] {
        let mut text = String::from_utf8(alive(PRINTER_USN, PRINTER_LOCATION)).expect("ASCII");
        text.insert_str(text.len() - 2, &format!("{line}\r\n"));
        assert_eq!(
            ssdp::read(text.as_bytes()),
            Err(Malformed::Field),
            "{line:?}"
        );
    }
}

#[test]
fn field_names_compare_without_regard_to_case_and_values_are_trimmed() {
    // Technique: partition (a name in lower, upper and mixed case; a value
    // with spaces and tabs around it, and one with a colon in it).
    // Oracle: RFC 9110 section 5.1 (names are case-insensitive) and RFC
    // 9112 section 5.1 (whitespace around a value is not part of it).
    let bytes = datagram(
        "NOTIFY * HTTP/1.1",
        &[
            ("host", "239.255.255.250:1900"),
            ("Nt", PRINTER_TYPE),
            ("nts", "ssdp:alive"),
            ("usn", PRINTER_USN),
            ("Location", "  \thttp://192.168.2.20:631/description.xml\t "),
        ],
    );
    let read = readable(&bytes);
    assert_eq!(
        read.field("LOCATION"),
        Some(PRINTER_LOCATION),
        "trimmed, its colons kept"
    );
    assert_eq!(read.field("location"), Some(PRINTER_LOCATION));
    assert_eq!(read.field("NT"), Some(PRINTER_TYPE));
    assert_eq!(read.field("CACHE-CONTROL"), None);
}

#[test]
fn every_malformation_says_what_is_wrong() {
    // Technique: partition (each variant of `Malformed`). Oracle: §6, an
    // error names its subject -- the bound, the field.
    for (error, names) in [
        (Malformed::TooLong, "8192"),
        (Malformed::Byte, "visible ASCII"),
        (Malformed::StartLine, "start line"),
        (Malformed::Field, "field grammar"),
        (Malformed::TooManyFields, "32"),
        (Malformed::Required("USN"), "USN"),
        (Malformed::Value("MX"), "MX"),
    ] {
        let said = atomos_error::said(&error);
        assert!(said.contains(names), "{said:?} names {names:?}");
    }
}

#[test]
fn locations_of_http_and_https_with_an_ipv4_host_are_read() {
    // Technique: partition and boundary (each scheme and its default port;
    // a port named, the lowest and highest, an empty one; the scheme in any
    // case; the authority ended by a path, a query, a fragment or nothing).
    // Oracle: RFC 3986 sections 3.1 (the scheme case-insensitive) and 3.2
    // (authority, host, port), RFC 9110 sections 4.2.1 and 4.2.2 (80 for
    // http, 443 for https).
    for (url, port) in [
        ("http://192.168.2.20/description.xml", 80),
        ("https://192.168.2.20/description.xml", 443),
        ("http://192.168.2.20:49152/description.xml", 49_152),
        ("http://192.168.2.20:1", 1),
        ("https://192.168.2.20:65535/", u16::MAX),
        ("HTTP://192.168.2.20:8080", 8_080),
        ("HtTpS://192.168.2.20", 443),
        ("http://192.168.2.20?x=1", 80),
        ("http://192.168.2.20#top", 80),
        ("http://192.168.2.20/a@b", 80),
        // An empty port is none (RFC 3986 section 3.2.3).
        ("http://192.168.2.20:/", 80),
    ] {
        assert_eq!(
            ssdp::location(url),
            Some(Location {
                at: SocketAddrV4::new(PRINTER, port)
            }),
            "{url}"
        );
    }
}

#[test]
fn locations_naming_no_ipv4_host_and_port_are_refused() {
    // Technique: partition and boundary (port 0, 65536, a word; a host
    // name, IPv6, userinfo; another scheme, none, a text shorter than a
    // scheme, a multibyte character where the scheme would end).
    // Oracle: the module's documented rule -- an http or https URL with an
    // IPv4 address as its host, as only an address says what is reached
    // -- and RFC 3986 section 3.2.1 (userinfo precedes an '@').
    for url in [
        "http://192.168.2.20:0/",
        "http://192.168.2.20:65536/",
        "http://192.168.2.20:http/",
        "http://printer.local/description.xml",
        // An IPv6 literal, read as one whatever its port: no IPv4 address.
        "http://[fe80::1]/description.xml",
        "http://[2001:db8::1]:8080/description.xml",
        "http://[fe80::1/description.xml",
        "http://192.168.2/",
        "http://user@192.168.2.20/",
        "http://user:secret@192.168.2.20/",
        "ftp://192.168.2.20/",
        "192.168.2.20:80",
        "http:/",
        "",
        "http\u{e9}://192.168.2.20/",
    ] {
        assert_eq!(ssdp::location(url), None, "{url:?}");
    }
}

#[test]
fn each_gateway_type_is_found_in_nt_st_and_usn_without_regard_to_case() {
    // Technique: combinatorial (each GATEWAY_TYPES entry, in each field
    // that names a type, in lower and upper case) and a partition beside
    // it (a type of no gateway). Oracle: IGD 1.0 and 2.0's device and
    // service types, as the module lists them, and its documented rule
    // that they are found whatever their case -- devices write
    // `InternetGatewayDevice`, the list `internetgatewaydevice`.
    for part in GATEWAY_TYPES {
        for spelled in [part.to_owned(), part.to_ascii_uppercase()] {
            let urn = format!("urn:schemas-upnp-org{spelled}1");
            let usn = format!("uuid:0000-1111::{urn}");
            let mut notify = announcing("ssdp:alive", PRINTER_USN, Some(PRINTER_LOCATION));
            notify[2] = ("NT", &urn);
            let search = searching(&urn, "1");
            let answer = datagram(
                "HTTP/1.1 200 OK",
                &[
                    ("LOCATION", PRINTER_LOCATION),
                    ("ST", "upnp:rootdevice"),
                    ("USN", &usn),
                ],
            );
            for bytes in [datagram("NOTIFY * HTTP/1.1", &notify), search, answer] {
                assert!(
                    readable(&bytes).names_a_gateway(),
                    "{}",
                    String::from_utf8_lossy(&bytes)
                );
            }
        }
    }
    for bytes in [
        alive(PRINTER_USN, PRINTER_LOCATION),
        searching("urn:schemas-upnp-org:device:MediaServer:1", "1"),
        answering("upnp:rootdevice", PRINTER_LOCATION),
        searching("urn:example-com:device:wandevicemanager:1", "1"),
    ] {
        assert!(
            !readable(&bytes).names_a_gateway(),
            "{}",
            String::from_utf8_lossy(&bytes)
        );
    }
}

#[test]
fn names_types_and_unique_names_longer_than_their_bound_are_refused() {
    // Technique: boundary (NT, ST and USN of LONGEST_NAME bytes, and one
    // more). Oracle: the module's documented bound -- what is remembered
    // of a message is held to it -- above UDA 2.0 section 1.1.4's UUIDs
    // and URNs, which are a few dozen bytes.
    for (extra, refused) in [(0, false), (1, true)] {
        let long = format!("urn:{}", "x".repeat(LONGEST_NAME - 4 + extra));
        assert_eq!(long.len(), LONGEST_NAME + extra);
        let unique = format!("uuid:{}", "y".repeat(LONGEST_NAME - 5 + extra));
        let mut typed = announcing("ssdp:alive", PRINTER_USN, Some(PRINTER_LOCATION));
        typed[2] = ("NT", &long);
        let named = announcing("ssdp:alive", &unique, Some(PRINTER_LOCATION));
        for (bytes, field) in [
            (datagram("NOTIFY * HTTP/1.1", &typed), "NT"),
            (datagram("NOTIFY * HTTP/1.1", &named), "USN"),
            (searching(&long, "1"), "ST"),
        ] {
            let read = ssdp::read(&bytes);
            if refused {
                assert_eq!(read, Err(Malformed::Value(field)), "{field}");
            } else {
                assert!(read.is_ok(), "{field}: {read:?}");
            }
        }
    }
}

#[test]
fn a_gateway_s_device_is_never_reflected_by_any_of_its_messages() {
    // Technique: state transition over one device's messages (its typed
    // gateway announcement, then its root device's, its UUID's, and its
    // answer to a search for root devices) and a partition beside it (the
    // same UUID on another network, a device of no gateway). Oracle:
    // research section 5.1 and decision 0085 -- no part of an Internet
    // Gateway Device is ever reflected -- and UDA 2.0 section 1.1.4: every
    // message of a device carries its UUID in USN.
    let now = Instant::now();
    let mut reflector = Reflector::new(routed(), PORT);
    let igd = "urn:schemas-upnp-org:device:InternetGatewayDevice:2";
    let message = |nt: &str, usn: &str| {
        let mut fields = announcing("ssdp:alive", usn, Some(PRINTER_LOCATION));
        fields[2] = ("NT", nt);
        datagram("NOTIFY * HTTP/1.1", &fields)
    };
    let typed = message(igd, &format!("uuid:gw::{igd}"));
    assert_eq!(
        reflector.heard(IOT, device(PRINTER), &typed, now),
        Err(Ignored::Gateway)
    );
    for bytes in [
        message("upnp:rootdevice", "UUID:GW::upnp:rootdevice"),
        message("uuid:gw", "uuid:gw"),
    ] {
        assert_eq!(
            reflector.heard(IOT, device(PRINTER), &bytes, now),
            Err(Ignored::Gateway),
            "{}",
            String::from_utf8_lossy(&bytes)
        );
    }
    let mut fields = answering_fields("upnp:rootdevice", PRINTER_LOCATION);
    fields[5] = ("USN", "uuid:gw::upnp:rootdevice");
    let answer = datagram("HTTP/1.1 200 OK", &fields);
    assert_eq!(
        reflector.answered(IOT, device(PRINTER), &answer, now),
        Err(Ignored::Gateway)
    );
    // The same UUID said on another network is another network's device.
    let elsewhere = message(PRINTER_TYPE, &format!("uuid:gw::{PRINTER_TYPE}"));
    assert!(reflector.heard(LAN, device(NAS), &elsewhere, now).is_ok());
    // Forgotten once it is no longer announced, and judged anew.
    reflector.expire(now + LONGEST_REMEMBERED);
    assert_eq!(
        reflector.heard(IOT, device(PRINTER), &elsewhere, now + LONGEST_REMEMBERED),
        Ok(outcome(vec![announced_into(LAN, &elsewhere)], 1))
    );
}

#[test]
fn a_root_device_s_message_passes_only_once_its_device_s_type_is_known() {
    // Technique: state transition (a root device's and a UUID's message
    // of a device not yet known; its typed announcement; the same two
    // again; its typed announcement expired) and a boundary (MOST_DEVICES
    // devices known on one network, then one more). Oracle: the module's
    // documented rule -- what is not known never passes for no gateway --
    // and its bound.
    let now = Instant::now();
    let mut reflector = Reflector::new(routed(), PORT);
    let root = |uuid: &str| {
        let unique = format!("{uuid}::upnp:rootdevice");
        let mut fields = announcing("ssdp:alive", &unique, Some(PRINTER_LOCATION));
        fields[2] = ("NT", "upnp:rootdevice");
        datagram("NOTIFY * HTTP/1.1", &fields)
    };
    let typed = |uuid: &str| alive(&format!("{uuid}::{PRINTER_TYPE}"), PRINTER_LOCATION);
    assert_eq!(
        reflector.heard(IOT, device(PRINTER), &root("uuid:printer"), now),
        Err(Ignored::Untyped)
    );
    assert_eq!(
        heard(
            &mut reflector,
            IOT,
            device(PRINTER),
            &typed("uuid:printer"),
            now
        ),
        outcome(vec![announced_into(LAN, &typed("uuid:printer"))], 1)
    );
    assert_eq!(
        heard(
            &mut reflector,
            IOT,
            device(PRINTER),
            &root("uuid:printer"),
            now
        ),
        outcome(vec![announced_into(LAN, &root("uuid:printer"))], 1)
    );
    let later = now + REMEMBERED;
    reflector.expire(later);
    assert_eq!(
        reflector.heard(IOT, device(PRINTER), &root("uuid:printer"), later),
        Err(Ignored::Untyped),
        "its type expired with its announcement"
    );
    for index in 0..MOST_DEVICES {
        assert!(
            reflector
                .heard(
                    IOT,
                    device(PRINTER),
                    &typed(&format!("uuid:d{index}")),
                    later
                )
                .is_ok()
        );
    }
    let beyond = format!("uuid:d{MOST_DEVICES}");
    assert!(
        reflector
            .heard(IOT, device(PRINTER), &typed(&beyond), later)
            .is_ok(),
        "a typed message passes, remembered or not"
    );
    assert_eq!(
        reflector.heard(IOT, device(PRINTER), &root(&beyond), later),
        Err(Ignored::Untyped),
        "beyond the bound, not remembered"
    );
    assert!(
        reflector
            .heard(IOT, device(PRINTER), &root("uuid:d0"), later)
            .is_ok()
    );
}

// Reflecting announcements --------------------------------------------------

#[test]
fn an_alive_passes_only_into_listeners_allowed_its_location_as_its_sender_says_it() {
    // Technique: state transition (an alive heard from the start state)
    // over a partition of LOCATIONs: allowed into one listener, into the
    // other, into neither, an address of another network, a host name,
    // https's default port -- and of senders: the LOCATION's own device,
    // another device of the network speaking for it. Oracle: the module's
    // documented rule -- an announcement passed into each network whose
    // pair allows its LOCATION's address and TCP port (network-isolation
    // research section 5.1), withheld from the others -- and decision 0284
    // (review finding 2): a reach of one host admits the host alone, a
    // route's any device.
    let now = Instant::now();
    let cases = [
        (PRINTER_LOCATION, PRINTER, vec![LAN], 1),
        (CAMERA_LOCATION, CAMERA, vec![GUEST], 1),
        (CAMERA_LOCATION, PRINTER, vec![], 2),
        ("http://192.168.2.30:80/d.xml", PRINTER, vec![LAN], 1),
        ("http://192.168.2.20:9100/d.xml", PRINTER, vec![], 2),
        ("http://192.168.1.50:631/d.xml", PRINTER, vec![], 2),
        ("http://printer.local:631/d.xml", PRINTER, vec![], 2),
        ("https://192.168.2.20/d.xml", PRINTER, vec![], 2),
    ];
    for (location, sender, into_networks, withheld) in cases {
        let mut reflector = Reflector::new(routed(), PORT);
        let bytes = alive(PRINTER_USN, location);
        let sent = into_networks
            .iter()
            .map(|network| announced_into(network, &bytes))
            .collect();
        assert_eq!(
            heard(&mut reflector, IOT, device(sender), &bytes, now),
            outcome(sent, withheld),
            "{location} from {sender}"
        );
    }
}

#[test]
fn a_byebye_passes_only_from_the_sender_whose_alive_was_passed() {
    // Technique: state transition (alive passed, then byebye from another
    // device of the network, then from the device itself). Oracle:
    // decision 0284 (review finding 2) -- what is passed of a device is its
    // own, its leaving too: another device cannot make the listener forget
    // it.
    let now = Instant::now();
    let mut reflector = Reflector::new(routed(), PORT);
    let bytes = alive(PRINTER_USN, PRINTER_LOCATION);
    assert_eq!(
        heard(&mut reflector, IOT, device(PRINTER), &bytes, now),
        outcome(vec![announced_into(LAN, &bytes)], 1)
    );
    let leaving = byebye(PRINTER_USN);
    assert_eq!(
        heard(&mut reflector, IOT, device(CAMERA), &leaving, now),
        outcome(vec![], 2),
        "spoken for"
    );
    assert_eq!(
        heard(&mut reflector, IOT, device(PRINTER), &leaving, now),
        outcome(vec![announced_into(LAN, &leaving)], 1),
        "said by itself"
    );
}

#[test]
fn an_update_passes_as_an_alive_does() {
    // Technique: partition (ssdp:update, allowed and not). Oracle: UDA 2.0
    // section 1.2.4 -- an update names its LOCATION as an alive does --
    // and the module's rule for an announcement.
    let now = Instant::now();
    let mut reflector = Reflector::new(routed(), PORT);
    let update = datagram(
        "NOTIFY * HTTP/1.1",
        &announcing("ssdp:update", PRINTER_USN, Some(PRINTER_LOCATION)),
    );
    assert_eq!(
        heard(&mut reflector, IOT, device(PRINTER), &update, now),
        outcome(vec![announced_into(LAN, &update)], 1)
    );
    assert_eq!(
        heard(
            &mut reflector,
            IOT,
            device(PRINTER),
            &byebye(PRINTER_USN),
            now
        ),
        outcome(vec![announced_into(LAN, &byebye(PRINTER_USN))], 1),
        "an update passed is remembered as an alive is"
    );
}

#[test]
fn a_byebye_passes_only_where_its_alive_passed_and_is_then_forgotten() {
    // Technique: state transition (byebye before any alive; alive; byebye;
    // byebye again; another device's byebye). Oracle: the module's
    // documented rule -- a leaving passed only where the announcement it
    // ends was, which is then forgotten -- and UDA 2.0 section 1.2.3: a
    // byebye ends what its USN announced.
    let now = Instant::now();
    let mut reflector = Reflector::new(routed(), PORT);
    let leaving = byebye(PRINTER_USN);
    assert_eq!(
        heard(&mut reflector, IOT, device(PRINTER), &leaving, now),
        outcome(vec![], 2),
        "nothing passed yet"
    );
    let announced = alive(PRINTER_USN, PRINTER_LOCATION);
    assert_eq!(
        heard(&mut reflector, IOT, device(PRINTER), &announced, now),
        outcome(vec![announced_into(LAN, &announced)], 1)
    );
    assert_eq!(
        heard(
            &mut reflector,
            IOT,
            device(PRINTER),
            &byebye("uuid:another"),
            now
        ),
        outcome(vec![], 2),
        "another device's leaving"
    );
    assert_eq!(
        heard(&mut reflector, IOT, device(PRINTER), &leaving, now),
        outcome(vec![announced_into(LAN, &leaving)], 1)
    );
    assert_eq!(
        heard(&mut reflector, IOT, device(PRINTER), &leaving, now),
        outcome(vec![], 2),
        "forgotten"
    );
}

#[test]
fn announcements_go_one_way_along_the_pairs() {
    // Technique: partition of the network heard on (one that announces to
    // itself alone, one that announces to nobody). Oracle: the table's
    // documented meaning -- a pair is one way, and an announcement is
    // passed into a network only along a pair whose announcer it came
    // from; nothing goes into IOT, which no pair listens on.
    let now = Instant::now();
    let mut reflector = Reflector::new(routed(), PORT);
    let from_nas = alive(
        "uuid:nas::upnp:rootdevice",
        "http://192.168.1.10:5000/d.xml",
    );
    assert_eq!(
        heard(&mut reflector, LAN, device(NAS), &from_nas, now),
        outcome(vec![announced_into(LAN, &from_nas)], 0),
        "the server, into its own network alone"
    );
    let from_laptop = alive(
        "uuid:laptop::upnp:rootdevice",
        "http://192.168.1.50:5000/d.xml",
    );
    assert_eq!(
        heard(&mut reflector, LAN, device(LAPTOP), &from_laptop, now),
        outcome(vec![], 1)
    );
    let from_phone = alive(
        "uuid:phone::upnp:rootdevice",
        "http://192.168.3.40:8080/d.xml",
    );
    assert_eq!(
        heard(&mut reflector, GUEST, device(PHONE), &from_phone, now),
        outcome(vec![], 0)
    );
}

#[test]
fn a_pair_passes_no_more_than_its_bound_of_devices() {
    // Technique: boundary (MOST_ANNOUNCED devices, then one more) and a
    // state transition (a device known again; a leaving that makes room).
    // Oracle: the module's documented bound -- beyond MOST_ANNOUNCED
    // remembered a new announcement is not passed, so that no announcer
    // grows the reflector's memory without bound.
    let now = Instant::now();
    let mut reflector = Reflector::new(routed(), PORT);
    let usn = |index: usize| format!("uuid:device-{index}::upnp:rootdevice");
    for index in 0..MOST_ANNOUNCED {
        let bytes = alive(&usn(index), PRINTER_LOCATION);
        assert_eq!(
            heard(&mut reflector, IOT, device(PRINTER), &bytes, now),
            outcome(vec![announced_into(LAN, &bytes)], 1),
            "{index}"
        );
    }
    let beyond = alive(&usn(MOST_ANNOUNCED), PRINTER_LOCATION);
    assert_eq!(
        heard(&mut reflector, IOT, device(PRINTER), &beyond, now),
        outcome(vec![], 2)
    );
    let again = alive(&usn(0), PRINTER_LOCATION);
    assert_eq!(
        heard(&mut reflector, IOT, device(PRINTER), &again, now),
        outcome(vec![announced_into(LAN, &again)], 1)
    );
    let leaving = byebye(&usn(1));
    assert_eq!(
        heard(&mut reflector, IOT, device(PRINTER), &leaving, now),
        outcome(vec![announced_into(LAN, &leaving)], 1)
    );
    assert_eq!(
        heard(&mut reflector, IOT, device(PRINTER), &beyond, now),
        outcome(vec![announced_into(LAN, &beyond)], 1),
        "a leaving made room"
    );
}

/// Whether an alive heard with `cache_control` at `now` is remembered
/// after an expiry `after` later: whether its leaving is then passed.
fn remembered_after(cache_control: Option<&str>, after: Duration) -> bool {
    let now = Instant::now();
    let mut reflector = Reflector::new(routed(), PORT);
    let mut fields = announcing("ssdp:alive", PRINTER_USN, Some(PRINTER_LOCATION));
    fields.retain(|(name, _)| *name != "CACHE-CONTROL");
    fields.extend(cache_control.map(|value| ("CACHE-CONTROL", value)));
    let bytes = datagram("NOTIFY * HTTP/1.1", &fields);
    assert_eq!(
        heard(&mut reflector, IOT, device(PRINTER), &bytes, now)
            .sent
            .len(),
        1
    );
    reflector.expire(now + after);
    let passed = heard(
        &mut reflector,
        IOT,
        device(PRINTER),
        &byebye(PRINTER_USN),
        now + after,
    );
    !passed.sent.is_empty()
}

#[test]
fn announcements_expire_at_their_max_age_capped_at_a_day() {
    // Technique: boundary (a millisecond before the end and at it) over a
    // partition of CACHE-CONTROL: absent, max-age=100, in another case
    // and spacing beside another directive, unreadable, past a day.
    // Oracle: UDA 2.0 section 1.2.2 -- max-age is how long an
    // advertisement is valid, 1,800 seconds the least recommended -- and
    // the module's documented REMEMBERED and LONGEST_REMEMBERED.
    let hundred = SECOND * 100;
    for (cache_control, lasting) in [
        (None, REMEMBERED),
        (Some("max-age=100"), hundred),
        (Some("no-cache, MAX-AGE = 100"), hundred),
        (Some("no-cache"), REMEMBERED),
        (Some("max-age=soon"), REMEMBERED),
        (Some("max-age=86401"), LONGEST_REMEMBERED),
        (Some("max-age=99999999999999999999"), REMEMBERED),
    ] {
        assert!(
            remembered_after(cache_control, before(lasting)),
            "{cache_control:?} kept"
        );
        assert!(
            !remembered_after(cache_control, lasting),
            "{cache_control:?} forgotten"
        );
    }
}

// Reflecting searches ---------------------------------------------------------

#[test]
fn a_search_goes_to_each_network_its_asker_reaches_and_within_its_own_to_the_host_alone() {
    // Technique: partition of the network asked on (one reaching two
    // networks, its own among them; one reaching one; one reaching none).
    // Oracle: the table's documented meaning -- a listener's questions go
    // to its announcers, from the search port -- the one-way rule (nothing
    // asked on IOT goes anywhere), and decision 0284 (review finding 3):
    // within the asker's own network, a unicast search (UDA 2.0 section
    // 1.3.2: HOST the host's address and port, no MX) of the host its pair
    // reaches, never the group.
    let now = Instant::now();
    let mut reflector = Reflector::new(routed(), PORT);
    let bytes = searching(PRINTER_TYPE, "2");
    let search = |network: &str| Sent::Search {
        network: network.to_owned(),
        bytes: bytes.clone(),
    };
    let to_the_nas = SocketAddrV4::new(NAS, 1900);
    let unicast = format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: {to_the_nas}\r\nMAN: \"ssdp:discover\"\r\nST: \
         {PRINTER_TYPE}\r\n\r\n"
    )
    .into_bytes();
    assert_eq!(
        heard(&mut reflector, LAN, client(LAPTOP, 50_000), &bytes, now),
        outcome(
            vec![
                search(IOT),
                Sent::Searched {
                    network: LAN.to_owned(),
                    to: to_the_nas,
                    bytes: unicast,
                },
            ],
            0
        )
    );
    assert_eq!(
        heard(&mut reflector, GUEST, client(PHONE, 50_000), &bytes, now),
        outcome(vec![search(IOT)], 0)
    );
    assert_eq!(
        heard(&mut reflector, IOT, client(PRINTER, 50_000), &bytes, now),
        outcome(vec![], 0)
    );
}

#[test]
fn answers_reach_the_asker_only_while_its_search_waits() {
    // Technique: boundary (a millisecond before MX + 1 s and at it, for MX
    // 2 and for MX 6, which waits as 5). Oracle: UDA 2.0 section 1.3.2 --
    // devices answer within MX seconds, MX capped at 5 -- and the module's
    // documented second of grace.
    for (mx, waits) in [("2", SECOND * 3), ("6", SECOND * 6)] {
        for (after, relayed) in [(before(waits), true), (waits, false)] {
            let now = Instant::now();
            let mut reflector = Reflector::new(routed(), PORT);
            let asker = client(LAPTOP, 50_000);
            heard(
                &mut reflector,
                LAN,
                asker,
                &searching(PRINTER_TYPE, mx),
                now,
            );
            let answer = answering(PRINTER_TYPE, PRINTER_LOCATION);
            let expected = if relayed {
                vec![Sent::Unicast {
                    network: LAN.to_owned(),
                    to: asker,
                    bytes: answer.clone(),
                }]
            } else {
                Vec::new()
            };
            assert_eq!(
                answered(&mut reflector, IOT, device(PRINTER), &answer, now + after),
                outcome(expected, 0),
                "MX {mx}, {after:?} after"
            );
        }
    }
}

#[test]
fn answers_pass_only_for_the_target_searched_or_ssdp_all() {
    // Technique: partition of ST (the type searched, another, ssdp:all).
    // Oracle: UDA 2.0 section 1.3.3 -- an answer's ST is what was searched
    // for, and ssdp:all searches for everything.
    let now = Instant::now();
    let mut reflector = Reflector::new(routed(), PORT);
    heard(
        &mut reflector,
        LAN,
        client(LAPTOP, 50_000),
        &searching(PRINTER_TYPE, "3"),
        now,
    );
    heard(
        &mut reflector,
        LAN,
        client(LAPTOP, 50_001),
        &searching("ssdp:all", "3"),
        now,
    );
    let printer = answering(PRINTER_TYPE, PRINTER_LOCATION);
    let answer = answered(&mut reflector, IOT, device(PRINTER), &printer, now);
    let askers: Vec<_> = answer
        .sent
        .iter()
        .filter_map(|sent| match sent {
            Sent::Unicast { to, .. } => Some(to.port()),
            _ => None,
        })
        .collect();
    assert_eq!(
        askers,
        [50_000, 50_001],
        "the type searched, and everything"
    );
    let other = answering(
        "urn:schemas-upnp-org:device:MediaServer:1",
        PRINTER_LOCATION,
    );
    assert_eq!(
        destinations(&answered(&mut reflector, IOT, device(PRINTER), &other, now)),
        [("unicast", LAN)]
    );
}

#[test]
fn answers_pass_only_where_their_location_is_allowed() {
    // Technique: partition (a LOCATION one asker's network may reach, the
    // other's, none, a host name; an answer heard on a network no search
    // went to). Oracle: the module's documented rule -- an answer passed
    // to each asker whose network's pair allows its device, as an
    // announcement is.
    let now = Instant::now();
    let mut reflector = Reflector::new(routed(), PORT);
    let (laptop, phone) = (client(LAPTOP, 50_000), client(PHONE, 50_000));
    heard(
        &mut reflector,
        LAN,
        laptop,
        &searching("ssdp:all", "3"),
        now,
    );
    heard(
        &mut reflector,
        GUEST,
        phone,
        &searching("ssdp:all", "3"),
        now,
    );
    let unicast = |network: &str, to: SocketAddrV4, bytes: &[u8]| Sent::Unicast {
        network: network.to_owned(),
        to,
        bytes: bytes.to_vec(),
    };
    let printer = answering(PRINTER_TYPE, PRINTER_LOCATION);
    assert_eq!(
        answered(&mut reflector, IOT, device(PRINTER), &printer, now),
        outcome(vec![unicast(LAN, laptop, &printer)], 1)
    );
    let camera = answering(PRINTER_TYPE, CAMERA_LOCATION);
    assert_eq!(
        answered(&mut reflector, IOT, device(CAMERA), &camera, now),
        outcome(vec![unicast(GUEST, phone, &camera)], 1)
    );
    let nowhere = answering(PRINTER_TYPE, "http://192.168.2.20:9100/");
    assert_eq!(
        answered(&mut reflector, IOT, device(PRINTER), &nowhere, now),
        outcome(vec![], 2)
    );
    let named = answering(PRINTER_TYPE, "http://printer.local:631/");
    assert_eq!(
        answered(&mut reflector, IOT, device(PRINTER), &named, now),
        outcome(vec![], 1)
    );
    assert_eq!(
        answered(
            &mut reflector,
            GUEST,
            device(PHONE),
            &answering(PRINTER_TYPE, "http://192.168.3.40/"),
            now
        ),
        outcome(vec![], 0),
        "no search went to the guests"
    );
}

#[test]
fn the_oldest_search_gives_way_beyond_the_bound() {
    // Technique: boundary (MOST_SEARCHES waiting, then one more) and a
    // state transition (the oldest evicted). Oracle: the module's
    // documented bound -- a new search takes the place of the oldest.
    let now = Instant::now();
    let mut reflector = Reflector::new(routed(), PORT);
    let first = client(PHONE, 50_000);
    heard(
        &mut reflector,
        GUEST,
        first,
        &searching("urn:first", "5"),
        now,
    );
    let other = searching("urn:other", "5");
    for _ in 1..MOST_SEARCHES {
        heard(&mut reflector, GUEST, client(PHONE, 50_001), &other, now);
    }
    let answer = answering("urn:first", CAMERA_LOCATION);
    assert_eq!(
        destinations(&answered(&mut reflector, IOT, device(CAMERA), &answer, now)),
        [("unicast", GUEST)],
        "the first of MOST_SEARCHES still waits"
    );
    heard(&mut reflector, GUEST, client(PHONE, 50_001), &other, now);
    assert_eq!(
        answered(&mut reflector, IOT, device(CAMERA), &answer, now),
        outcome(vec![], 0),
        "given way"
    );
}

#[test]
fn expiry_forgets_searches_whose_wait_ended() {
    // Technique: state transition (searches expired, then the bound met
    // again) with a control run without the expiry. Oracle: the module's
    // documented `expire` -- searches past their wait are forgotten --
    // observed through the bound: what was forgotten no longer takes a
    // place.
    for expiring in [true, false] {
        let now = Instant::now();
        let mut reflector = Reflector::new(routed(), PORT);
        let first = client(PHONE, 50_000);
        heard(
            &mut reflector,
            GUEST,
            first,
            &searching("urn:first", "5"),
            now,
        );
        for _ in 1..MOST_SEARCHES {
            heard(
                &mut reflector,
                GUEST,
                client(PHONE, 50_001),
                &searching("urn:other", "1"),
                now,
            );
        }
        let later = now + SECOND * 2;
        if expiring {
            reflector.expire(later);
        }
        heard(
            &mut reflector,
            GUEST,
            client(PHONE, 50_001),
            &searching("urn:other", "1"),
            later,
        );
        let answer = answering("urn:first", CAMERA_LOCATION);
        let relayed = answered(&mut reflector, IOT, device(CAMERA), &answer, later);
        assert_eq!(
            relayed.sent.len(),
            usize::from(expiring),
            "expired: {expiring}"
        );
    }
}

// What is ignored ---------------------------------------------------------------

#[test]
fn messages_heard_where_their_kind_does_not_come_are_misplaced() {
    // Technique: partition (an answer to the group; an announcement and a
    // search to the search port). Oracle: UDA 2.0 sections 1.2 and 1.3 --
    // announcements and searches are multicast, an answer is unicast to
    // the searcher -- as the module's `Misplaced` documents.
    let now = Instant::now();
    let mut reflector = Reflector::new(routed(), PORT);
    let answer = answering(PRINTER_TYPE, PRINTER_LOCATION);
    assert_eq!(
        reflector.heard(IOT, device(PRINTER), &answer, now),
        Err(Ignored::Misplaced)
    );
    for bytes in [
        alive(PRINTER_USN, PRINTER_LOCATION),
        searching("ssdp:all", "1"),
    ] {
        assert_eq!(
            reflector.answered(IOT, device(PRINTER), &bytes, now),
            Err(Ignored::Misplaced)
        );
    }
}

#[test]
fn datagrams_from_no_client_of_the_link_are_ignored() {
    // Technique: partition of the source (the router's own address on the
    // network and on another, and its pair partner's; beyond every network; the network's
    // broadcast and own address; a client of another network) and of the
    // network (one the table does not name), for both ports. Oracle: the
    // module's documented rules -- the reflector's own packets are never
    // reflected, nor a packet from no client's address on the link.
    let now = Instant::now();
    let mut table = routed();
    table.networks[1].routers = vec![IOT_PARTNER];
    let mut reflector = Reflector::new(table, PORT);
    let bytes = alive(PRINTER_USN, PRINTER_LOCATION);
    let answer = answering(PRINTER_TYPE, PRINTER_LOCATION);
    for (network, from, ignored) in [
        (IOT, IOT_ROUTER, Ignored::Own),
        (IOT, LAN_ROUTER, Ignored::Own),
        (IOT, IOT_PARTNER, Ignored::Own),
        (IOT, BEYOND, Ignored::OffLink),
        (IOT, Ipv4Addr::new(192, 168, 2, 255), Ignored::OffLink),
        (IOT, Ipv4Addr::new(192, 168, 2, 0), Ignored::OffLink),
        (IOT, LAPTOP, Ignored::OffLink),
        ("wan", PRINTER, Ignored::Unknown),
    ] {
        assert_eq!(
            reflector.heard(network, device(from), &bytes, now),
            Err(ignored),
            "{network} {from}"
        );
        assert_eq!(
            reflector.answered(network, device(from), &answer, now),
            Err(ignored),
            "{network} {from}"
        );
    }
}

#[test]
fn malformed_messages_and_gateways_are_ignored() {
    // Technique: partition (no SSDP message; an IGD's announcement, search
    // and answer). Oracle: the module's documented rules -- no message is
    // reflected that does not read, and no part of an Internet Gateway
    // Device in either direction (network-isolation research section
    // 5.1).
    let now = Instant::now();
    let mut reflector = Reflector::new(routed(), PORT);
    assert_eq!(
        reflector.heard(IOT, device(PRINTER), b"GET / HTTP/1.1\r\n\r\n", now),
        Err(Ignored::Malformed(Malformed::StartLine))
    );
    assert_eq!(
        reflector.answered(IOT, device(PRINTER), b"HTTP/1.1 200 OK\r\n", now),
        Err(Ignored::Malformed(Malformed::TooLong))
    );
    let gateway = "urn:schemas-upnp-org:device:InternetGatewayDevice:2";
    let mut notify = announcing("ssdp:alive", PRINTER_USN, Some(PRINTER_LOCATION));
    notify[2] = ("NT", gateway);
    let notify = datagram("NOTIFY * HTTP/1.1", &notify);
    assert_eq!(
        reflector.heard(IOT, device(PRINTER), &notify, now),
        Err(Ignored::Gateway)
    );
    assert_eq!(
        reflector.heard(LAN, client(LAPTOP, 50_000), &searching(gateway, "1"), now),
        Err(Ignored::Gateway)
    );
    heard(
        &mut reflector,
        LAN,
        client(LAPTOP, 50_000),
        &searching("ssdp:all", "1"),
        now,
    );
    assert_eq!(
        reflector.answered(
            IOT,
            device(PRINTER),
            &answering(gateway, PRINTER_LOCATION),
            now
        ),
        Err(Ignored::Gateway)
    );
}

#[test]
fn ssdp_s_group_is_its_registered_address_and_port() {
    // Technique: partition (the constant). Oracle: UDA 2.0 section 1.1.2
    // -- 239.255.255.250, port 1900, over IPv4.
    assert_eq!(
        MULTICAST,
        SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1_900)
    );
    assert_eq!(PORT, 1_900);
}

/// A message of `kind`'s required fields and of `extra` fields of other
/// names, each line ended by CRLF or LF.
fn a_readable_ssdp_message() -> impl Strategy<Value = Vec<u8>> {
    let extra = vec(("X-[A-Z0-9-]{1,10}", "[ -~]{0,24}"), 0..8);
    (0_usize..3, extra, any::<bool>()).prop_map(|(kind, extra, bare)| {
        let (start, mut fields) = match kind {
            0 => (
                "NOTIFY * HTTP/1.1",
                announcing("ssdp:alive", PRINTER_USN, Some(PRINTER_LOCATION)),
            ),
            1 => ("M-SEARCH * HTTP/1.1", searching_fields("ssdp:all", "3")),
            _ => (
                "HTTP/1.1 200 OK",
                answering_fields(PRINTER_TYPE, PRINTER_LOCATION),
            ),
        };
        let mut seen = std::collections::BTreeSet::new();
        for (name, value) in &extra {
            if seen.insert(name.to_ascii_uppercase()) {
                fields.push((name, value));
            }
        }
        let bytes = datagram(start, &fields);
        if bare {
            String::from_utf8(bytes)
                .expect("ASCII")
                .replace("\r\n", "\n")
                .into_bytes()
        } else {
            bytes
        }
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn ssdp_reading_refuses_or_rereads_its_own_header(input in vec(any::<u8>(), 0..600)) {
        // Technique: property (any bytes). Oracle: §5d rule 17 -- a reader
        // reads or refuses, never panics -- and the module's rule that the
        // header is what is forwarded: a prefix of the input, within
        // LONGEST, read again as the same message.
        if let Ok(read) = ssdp::read(&input) {
            prop_assert!(input.starts_with(read.header()));
            prop_assert!(read.header().len() <= LONGEST);
            prop_assert_eq!(ssdp::read(read.header()), Ok(read.clone()));
        }
    }

    #[test]
    fn generated_ssdp_messages_read_with_their_fields(bytes in a_readable_ssdp_message()) {
        // Technique: property (generated messages of each kind, of extra
        // fields, of either line ending). Oracle: UDA 2.0 -- a message with
        // its required fields reads, whatever fields it adds -- and the
        // round trip of its header.
        let read = ssdp::read(&bytes);
        prop_assert!(read.is_ok(), "{:?}", String::from_utf8_lossy(&bytes));
        if let Ok(read) = read {
            prop_assert_eq!(read.header(), &bytes[..]);
            prop_assert_eq!(ssdp::read(read.header()), Ok(read.clone()));
        }
    }
}

#[test]
fn an_answer_within_a_network_reaches_the_asker_only_from_the_host_itself() {
    // Technique: error guessing -- another client of the network answering
    // a search within it for the host, its LOCATION the host's -- against
    // the host's own answer. Oracle: decision 0284 (review findings 2 and
    // 3): a search within a network is asked of its host alone, and only
    // the host's own answer reaches the asker, by unicast.
    let now = Instant::now();
    let mut reflector = Reflector::new(routed(), PORT);
    let asker = client(LAPTOP, 50_000);
    heard(
        &mut reflector,
        LAN,
        asker,
        &searching(PRINTER_TYPE, "2"),
        now,
    );
    let answer = answering(PRINTER_TYPE, "http://192.168.1.10:8200/d.xml");
    let other_client = Ipv4Addr::new(192, 168, 1, 60);
    assert_eq!(
        answered(&mut reflector, LAN, device(other_client), &answer, now),
        outcome(vec![], 1),
        "spoken for"
    );
    assert_eq!(
        answered(&mut reflector, LAN, device(NAS), &answer, now),
        outcome(
            vec![Sent::Unicast {
                network: LAN.to_owned(),
                to: asker,
                bytes: readable(&answer).header().to_vec(),
            }],
            0
        ),
        "said by itself"
    );
}
