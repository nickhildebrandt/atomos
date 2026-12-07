// SPDX-License-Identifier: Apache-2.0

//! What public DNS says of a site that asks Let's Encrypt for a certificate
//! (Q-202), asked from the build machine as the build runs: Let's Encrypt
//! gives a certificate to a name it finds there, and only where no CAA record
//! keeps it from issuing one (RFC 8659).
//!
//! Like the [advisories](crate::advisories), never a reason to stop: the
//! build machine is not the one that boots the image, and what it is told can
//! change before the machine asks. Unlike them, said as warnings of the
//! catalogue, which a configuration may acknowledge -- what it is told is
//! about the operator's own names. Asked of the resolver the build machine
//! itself asks, over UDP and, for an answer too long for that, TCP; where it
//! answers nothing, nothing is said, and nothing more asked. Names under the domains reserved for examples
//! and tests (RFC 2606, RFC 6761) are never asked about: no public DNS has
//! them, and a test of atomos asks the internet nothing.

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

use crate::schema::{Certificate, Config};
use crate::warnings::{self, Warning};

/// How long to wait for the resolver, as [`crate::advisories`] does.
const PATIENCE: Duration = Duration::from_millis(1500);

/// Where the build machine's resolvers are named.
const RESOLV_CONF: &str = "/etc/resolv.conf";

/// The record types asked for.
const A: u16 = 1;
const AAAA: u16 = 28;
const CAA: u16 = 257;

/// The name the response code gives a name that does not exist.
const NXDOMAIN: u8 = 3;

/// The identifier every question carries and its answer has to echo: one
/// question to one address, over a connection nobody else writes into.
const QUERY_ID: [u8; 2] = [0xa7, 0x06];

/// The domains no public DNS has (RFC 2606, RFC 6761).
const RESERVED: [&str; 7] = [
    "example",
    "example.com",
    "example.net",
    "example.org",
    "test",
    "invalid",
    "localhost",
];

/// Who Let's Encrypt is, in a CAA record's `issue` property.
const LETS_ENCRYPT: &str = "letsencrypt.org";

/// What public DNS says of every site of Let's Encrypt's, asked of the build
/// machine's own resolver: nothing where it has none, or none answers.
#[must_use]
pub fn checked(config: &Config) -> Vec<Warning> {
    checked_by(config, std::fs::read_to_string(RESOLV_CONF).ok().as_deref())
}

/// What the first resolver `resolv_conf` names says of every site of Let's
/// Encrypt's: nothing where there is no such file, or it names none.
fn checked_by(config: &Config, resolv_conf: Option<&str>) -> Vec<Warning> {
    let Some(resolver) = resolv_conf.and_then(first_nameserver) else {
        return Vec::new();
    };
    checked_at(config, resolver)
}

/// The first resolver a `resolv.conf` names, where it names one.
fn first_nameserver(text: &str) -> Option<SocketAddr> {
    text.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        (words.next() == Some("nameserver"))
            .then(|| words.next()?.parse::<IpAddr>().ok())
            .flatten()
            .map(|address| SocketAddr::new(address, 53))
    })
}

/// What `resolver` says of every site of Let's Encrypt's.
#[must_use]
pub fn checked_at(config: &Config, resolver: SocketAddr) -> Vec<Warning> {
    let Some(domain) = &config.domain else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for site in config
        .served()
        .into_iter()
        .filter(crate::schema::Served::site)
    {
        let Some(certificate) = site
            .certificate
            .filter(|certificate| certificate.value == Certificate::Public)
        else {
            continue;
        };
        let name = site.site_name(&domain.value);
        if reserved(&name) {
            continue;
        }
        let line = certificate.defined.line();
        // A resolver that answers nothing is asked nothing more: each
        // question would wait as long again, for nothing.
        let Some(found) = addressed(resolver, &name) else {
            break;
        };
        if !found {
            out.push(Warning::new(
                &warnings::PUBLIC_NAME_UNKNOWN,
                format!(
                    "{name} has no address in public DNS, asked from this machine \
                     (apps.certificate, line {line}): Let's Encrypt looks it up there \
                     before it gives it a certificate, and finds nothing to ask"
                ),
            ));
        }
        match issuers(resolver, &name) {
            Some(Issuers::Unsaid) => out.push(Warning::new(
                &warnings::CAA_MISSING,
                format!(
                    "no CAA record says who may issue a certificate for {name} \
                     (apps.certificate, line {line}): every authority there is may, \
                     whoever asks it"
                ),
            )),
            Some(Issuers::Others(at)) => out.push(Warning::new(
                &warnings::CAA_REFUSES_LETS_ENCRYPT,
                format!(
                    "the CAA record of {at} names who may issue a certificate for {name}, and \
                     Let's Encrypt is not among them (apps.certificate, line {line}): it \
                     will refuse to give the site one"
                ),
            )),
            Some(Issuers::LetsEncrypt) | None => {}
        }
    }
    out
}

/// Whether `name` is under a domain reserved for examples and tests.
fn reserved(name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    RESERVED
        .iter()
        .any(|domain| name == *domain || name.ends_with(&format!(".{domain}")))
}

/// Whether public DNS has an address for `name`; None where the resolver
/// did not say.
fn addressed(resolver: SocketAddr, name: &str) -> Option<bool> {
    let mut found = false;
    for kind in [A, AAAA] {
        let answer = asked(resolver, name, kind)?;
        found |= answer.records.iter().any(|(record, _)| *record == kind);
    }
    Some(found)
}

/// Who the CAA records relevant to a name let issue for it (RFC 8659, 3).
#[derive(Debug, PartialEq, Eq)]
enum Issuers {
    /// No CAA record at the name or above it: anybody.
    Unsaid,
    /// Let's Encrypt, among others or alone -- or anybody, as a set with no
    /// `issue` property says.
    LetsEncrypt,
    /// Others, by the set at this name.
    Others(String),
}

/// Who may issue for `name`: the CAA set at the name, or at the nearest
/// name above it that has one. None where the resolver did not say.
fn issuers(resolver: SocketAddr, name: &str) -> Option<Issuers> {
    let mut at = name.trim_end_matches('.');
    loop {
        let answer = asked(resolver, at, CAA)?;
        let issue: Vec<String> = answer
            .records
            .iter()
            .filter(|(kind, _)| *kind == CAA)
            .filter_map(|(_, data)| issue_of(data))
            .collect();
        let set = answer.records.iter().any(|(kind, _)| *kind == CAA);
        if set {
            let allowed = issue.is_empty()
                || issue.iter().any(|issuer| {
                    issuer
                        .split(';')
                        .next()
                        .is_some_and(|domain| domain.trim().eq_ignore_ascii_case(LETS_ENCRYPT))
                });
            return Some(if allowed {
                Issuers::LetsEncrypt
            } else {
                Issuers::Others(at.to_owned())
            });
        }
        // Never empty: the name's last dot was trimmed, and each name
        // asked is a suffix of it.
        let (_, above) = at.split_once('.')?;
        at = above;
        if !at.contains('.') {
            // A top-level domain's own set is the registry's, not the
            // operator's, and asking it is asking nobody about this name.
            return Some(Issuers::Unsaid);
        }
    }
}

/// The value of a CAA record's `issue` property, where it is one: a flags
/// byte, the tag's length, the tag, and the value.
fn issue_of(data: &[u8]) -> Option<String> {
    let length = usize::from(*data.get(1)?);
    let tag = data.get(2..2 + length)?;
    let value = data.get(2 + length..)?;
    tag.eq_ignore_ascii_case(b"issue")
        .then(|| String::from_utf8_lossy(value).into_owned())
}

/// What a resolver answered: each record of the answer section, by its
/// type, with its data -- none for a name that does not exist.
#[derive(Debug)]
struct Answer {
    records: Vec<(u16, Vec<u8>)>,
}

/// One question to `resolver`, over TCP: None where it answered nothing a
/// resolver would, or said it failed.
fn asked(resolver: SocketAddr, name: &str, kind: u16) -> Option<Answer> {
    let message = question(name, kind)?;
    match over_udp(resolver, &message) {
        Some(reply) if reply.get(2).is_some_and(|flags| flags & TRUNCATED == 0) => read(&reply),
        // Cut short, or nothing over UDP: TCP, which an answer too long for
        // one packet needs, and which every resolver is to answer.
        _ => read(&over_tcp(resolver, &message)?),
    }
}

/// The header's bit that says an answer was cut short to fit one packet.
const TRUNCATED: u8 = 0x02;

/// `message` asked over UDP, twice where the first goes unanswered -- the
/// first a resolver behind a busy router loses, as some do: the reply, where
/// one came.
fn over_udp(resolver: SocketAddr, message: &[u8]) -> Option<Vec<u8>> {
    let local = if resolver.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    let socket = UdpSocket::bind(local).ok()?;
    socket.connect(resolver).ok()?;
    socket.set_read_timeout(Some(PATIENCE)).ok()?;
    for _ in 0..2 {
        socket.send(message).ok()?;
        let mut reply = [0u8; 4096];
        match socket.recv(&mut reply) {
            Ok(length) if reply[..length].starts_with(&QUERY_ID) => {
                return Some(reply[..length].to_vec());
            }
            // Nothing listens there: the port said so.
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => return None,
            _ => {}
        }
    }
    None
}

/// `message` asked over TCP, framed with its length: the reply, where one
/// came.
fn over_tcp(resolver: SocketAddr, message: &[u8]) -> Option<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&resolver, PATIENCE).ok()?;
    stream.set_read_timeout(Some(PATIENCE)).ok()?;
    stream.set_write_timeout(Some(PATIENCE)).ok()?;
    let mut framed = u16::try_from(message.len()).ok()?.to_be_bytes().to_vec();
    framed.extend_from_slice(message);
    stream.write_all(&framed).ok()?;
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).ok()?;
    let mut reply = vec![0u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut reply).ok()?;
    Some(reply)
}

/// A question for `name` of `kind`; None for a name no question can carry.
fn question(name: &str, kind: u16) -> Option<Vec<u8>> {
    let mut message = Vec::with_capacity(64);
    message.extend_from_slice(&QUERY_ID);
    // A standard query, recursion desired; one question.
    message.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        let length = u8::try_from(label.len())
            .ok()
            .filter(|length| *length < 64)?;
        message.push(length);
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&kind.to_be_bytes());
    message.extend_from_slice(&[0, 1]);
    Some(message)
}

/// A response, read: its records -- none for a name that does not exist --
/// or None where it is not the answer to the question asked, or says it
/// failed.
fn read(message: &[u8]) -> Option<Answer> {
    if message.get(..2)? != QUERY_ID || message.get(2)? & 0x80 == 0 {
        return None;
    }
    let code = message.get(3)? & 0x0f;
    if code == NXDOMAIN {
        return Some(Answer {
            records: Vec::new(),
        });
    }
    if code != 0 {
        return None;
    }
    let count = |at: usize| {
        Some(u16::from_be_bytes([
            *message.get(at)?,
            *message.get(at + 1)?,
        ]))
    };
    let (questions, answers) = (count(4)?, count(6)?);
    let mut at = 12;
    for _ in 0..questions {
        at = past_name(message, at)? + 4;
    }
    let mut records = Vec::new();
    for _ in 0..answers {
        at = past_name(message, at)?;
        let kind = count(at)?;
        let length = usize::from(count(at + 8)?);
        let data = message.get(at + 10..at + 10 + length)?.to_vec();
        records.push((kind, data));
        at += 10 + length;
    }
    Some(Answer { records })
}

/// Where a name written at `at` ends: its labels and the root, or a pointer
/// to a name written before.
fn past_name(message: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let length = *message.get(at)?;
        if length == 0 {
            return Some(at + 1);
        }
        if length & 0xc0 == 0xc0 {
            return Some(at + 2);
        }
        at += 1 + usize::from(length);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{Read as _, Write as _};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};

    use super::{AAAA, CAA, NXDOMAIN, QUERY_ID, checked_at, checked_by, first_nameserver};

    /// A resolver of the test's own: every question it is asked, by name
    /// and type, answered with the records the table gives it -- a name not
    /// in the table does not exist. Over UDP and TCP on one port, both
    /// halves its own: a question is asked over UDP first, and a port only
    /// half held is one another test's resolver can answer on.
    fn resolver(table: BTreeMap<(String, u16), Vec<Vec<u8>>>) -> SocketAddr {
        let (listener, datagrams) = std::iter::repeat_with(|| {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port of its own");
            let port = listener.local_addr().expect("its address").port();
            UdpSocket::bind((Ipv4Addr::LOCALHOST, port))
                .ok()
                .map(|datagrams| (listener, datagrams))
        })
        .take(64)
        .flatten()
        .next()
        .expect("a port free over both");
        let at = listener.local_addr().expect("its address");
        let over_udp = table.clone();
        std::thread::spawn(move || {
            let mut asked = [0u8; 512];
            while let Ok((length, from)) = datagrams.recv_from(&mut asked) {
                let (name, end) = name_of(&asked[..length], 12);
                let kind = u16::from_be_bytes([asked[end], asked[end + 1]]);
                let known = over_udp.keys().any(|(known, _)| *known == name);
                let records = over_udp.get(&(name, kind)).cloned().unwrap_or_default();
                let mut reply = answered(&asked[..end + 4], known, &records, kind);
                // Too long for a datagram, as a resolver cuts it: the header
                // and the question, said to be cut short -- asked again
                // over TCP.
                if reply.len() > 512 {
                    reply = answered(&asked[..end + 4], known, &[], kind);
                    reply[2] |= super::TRUNCATED;
                }
                let _ = datagrams.send_to(&reply, from);
            }
        });
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    return;
                };
                let mut length = [0u8; 2];
                if stream.read_exact(&mut length).is_err() {
                    continue;
                }
                let mut asked = vec![0u8; usize::from(u16::from_be_bytes(length))];
                if stream.read_exact(&mut asked).is_err() {
                    continue;
                }
                let (name, end) = name_of(&asked, 12);
                let kind = u16::from_be_bytes([asked[end], asked[end + 1]]);
                let known = table.keys().any(|(known, _)| *known == name);
                let records = table.get(&(name, kind)).cloned().unwrap_or_default();
                let _ = stream.write_all(&answered(&asked[..end + 4], known, &records, kind));
            }
        });
        at
    }

    fn name_of(message: &[u8], mut at: usize) -> (String, usize) {
        let mut labels = Vec::new();
        while message[at] != 0 {
            let length = usize::from(message[at]);
            labels.push(String::from_utf8_lossy(&message[at + 1..=at + length]).into_owned());
            at += 1 + length;
        }
        (labels.join("."), at + 1)
    }

    /// An answer to `question`: its records, each owned by a pointer to the
    /// question's name.
    fn answered(question: &[u8], known: bool, records: &[Vec<u8>], kind: u16) -> Vec<u8> {
        let mut message = question.to_vec();
        message[2] = 0x81;
        message[3] = if known { 0x80 } else { 0x80 | NXDOMAIN };
        let count = u16::try_from(records.len()).expect("few");
        message[6..8].copy_from_slice(&count.to_be_bytes());
        for data in records {
            message.extend_from_slice(&[0xc0, 12]);
            message.extend_from_slice(&kind.to_be_bytes());
            message.extend_from_slice(&[0, 1, 0, 0, 0x0e, 0x10]);
            message.extend_from_slice(&u16::try_from(data.len()).expect("short").to_be_bytes());
            message.extend_from_slice(data);
        }
        let mut framed = u16::try_from(message.len())
            .expect("short")
            .to_be_bytes()
            .to_vec();
        framed.extend_from_slice(&message);
        framed
    }

    fn caa(tag: &str, value: &str) -> Vec<u8> {
        let mut data = vec![0, u8::try_from(tag.len()).expect("short")];
        data.extend_from_slice(tag.as_bytes());
        data.extend_from_slice(value.as_bytes());
        data
    }

    fn config(domain: &str) -> crate::Config {
        crate::parse(
            "gw.yaml",
            &format!(
                "name: gw\ndomain: {domain}\nnetworks:\n  - name: uplink\n    role: consumer\n    \
                 address: dhcp\n    public: true\napps:\n  - name: shop\n    description: A \
                 thing\n    command: [/usr/bin/thing]\n    isolated: false\n    port: 8080\n    \
                 certificate: public\n  - name: wiki\n    description: A thing\n    command: \
                 [/usr/bin/thing]\n    isolated: false\n    port: 8081\nacme:\n  email: \
                 ops@office.example.com\nvault:\n  unlock: passphrase\n"
            ),
        )
        .expect("parses")
    }

    /// A resolver's table: each name and type it has, and the records.
    type Table<'a> = [((&'a str, u16), Vec<Vec<u8>>)];

    fn said(table: &Table<'_>, domain: &str) -> Vec<(String, String)> {
        let table = table
            .iter()
            .map(|((name, kind), records)| (((*name).to_owned(), *kind), records.clone()))
            .collect();
        checked_at(&config(domain), resolver(table))
            .into_iter()
            .map(|warning| (warning.id().to_owned(), warning.text))
            .collect()
    }

    #[test]
    fn a_name_in_public_dns_whose_caa_lets_let_s_encrypt_issue_is_nothing_to_say() {
        let said = said(
            &[
                (("shop.shop.de", 1), vec![vec![192, 0, 2, 1]]),
                (
                    ("shop.de", CAA),
                    vec![caa("issue", "letsencrypt.org; validationmethods=http-01")],
                ),
            ],
            "shop.de",
        );
        assert_eq!(said, Vec::new(), "{said:?}");
    }

    #[test]
    fn a_name_public_dns_does_not_have_is_said() {
        let said = said(
            &[(("shop.de", CAA), vec![caa("issue", "letsencrypt.org")])],
            "shop.de",
        );
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].0, "public-name-unknown");
        assert!(
            said[0]
                .1
                .starts_with("shop.shop.de has no address in public DNS, asked from this machine (apps.certificate, line 14)"),
            "{}",
            said[0].1
        );
    }

    #[test]
    fn an_address_of_either_family_is_an_address() {
        let said = said(
            &[
                (
                    ("shop.shop.de", AAAA),
                    vec![vec![
                        0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                    ]],
                ),
                (("shop.de", CAA), vec![caa("issue", "letsencrypt.org")]),
            ],
            "shop.de",
        );
        assert_eq!(said, Vec::new(), "{said:?}");
    }

    #[test]
    fn an_answer_too_long_for_a_datagram_is_asked_again_over_tcp() {
        // Records enough that the answer is cut short over UDP: read over
        // TCP whole, they name other authorities alone -- which only the
        // whole answer says, an answer that never came saying nothing.
        let records: Vec<Vec<u8>> = (0..40)
            .map(|n| caa("issue", &format!("ca{n}.example")))
            .collect();
        let said = said(
            &[
                (("shop.shop.de", 1), vec![vec![192, 0, 2, 1]]),
                (("shop.de", CAA), records),
            ],
            "shop.de",
        );
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].0, "caa-refuses-lets-encrypt");
    }

    #[test]
    fn no_caa_record_at_the_name_or_above_it_is_said() {
        let said = said(
            &[(("shop.shop.de", 1), vec![vec![192, 0, 2, 1]])],
            "shop.de",
        );
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].0, "caa-missing");
        assert!(
            said[0].1.contains("every authority there is may"),
            "{}",
            said[0].1
        );
    }

    #[test]
    fn a_caa_record_naming_others_alone_is_said_where_it_is() {
        // The nearest set decides: the name's own over its domain's.
        let said = said(
            &[
                (("shop.shop.de", 1), vec![vec![192, 0, 2, 1]]),
                (
                    ("shop.shop.de", CAA),
                    vec![
                        caa("issue", "digicert.com"),
                        caa("iodef", "mailto:x@shop.de"),
                    ],
                ),
                (("shop.de", CAA), vec![caa("issue", "letsencrypt.org")]),
            ],
            "shop.de",
        );
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].0, "caa-refuses-lets-encrypt");
        assert!(
            said[0].1.starts_with("the CAA record of shop.shop.de"),
            "{}",
            said[0].1
        );
        // A set that names nobody to issue lets anybody.
        let said = self::said(
            &[
                (("shop.shop.de", 1), vec![vec![192, 0, 2, 1]]),
                (("shop.de", CAA), vec![caa("iodef", "mailto:x@shop.de")]),
            ],
            "shop.de",
        );
        assert_eq!(said, Vec::new(), "{said:?}");
    }

    #[test]
    fn names_for_examples_are_never_asked_about_and_a_silent_resolver_says_nothing() {
        // Nothing listens on the port: were a question asked, it would say
        // nothing either; reserved names are not asked at all.
        for domain in ["office.example.com", "lab.test", "x.example"] {
            assert_eq!(said(&[], domain).len(), 0, "{domain}");
        }
        let nobody = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let at = nobody.local_addr().expect("its address");
        drop(nobody);
        assert_eq!(checked_at(&config("shop.de"), at), Vec::new());
    }

    #[test]
    fn an_answer_over_udp_is_read_and_one_cut_short_is_asked_again_over_tcp() {
        // A resolver on UDP alone answers, as most do; one that cuts its
        // answer short says so, and TCP has the rest -- here, on the same
        // port, the whole answer.
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port of its own");
        let at = tcp.local_addr().expect("its address");
        let udp = std::net::UdpSocket::bind(at).expect("the same port, for UDP");
        let address = vec![192, 0, 2, 1];
        let whole = address.clone();
        std::thread::spawn(move || {
            for truncated in [false, true] {
                let mut asked = [0u8; 512];
                let Ok((length, from)) = udp.recv_from(&mut asked) else {
                    return;
                };
                let framed = answered(&asked[..length], true, std::slice::from_ref(&address), 1);
                let mut reply = framed[2..].to_vec();
                if truncated {
                    reply[2] |= super::TRUNCATED;
                }
                let _ = udp.send_to(&reply, from);
            }
        });
        std::thread::spawn(move || {
            let Ok((mut stream, _)) = tcp.accept() else {
                return;
            };
            let mut length = [0u8; 2];
            let _ = stream.read_exact(&mut length);
            let mut asked = vec![0u8; usize::from(u16::from_be_bytes(length))];
            let _ = stream.read_exact(&mut asked);
            let _ = stream.write_all(&answered(&asked, true, &[whole], 1));
        });
        for over in ["UDP", "TCP, after UDP cut it short"] {
            let answer = super::asked(at, "shop.shop.de", 1).expect(over);
            assert_eq!(answer.records, vec![(1, vec![192, 0, 2, 1])], "{over}");
        }
    }

    #[test]
    fn the_resolver_is_the_first_one_resolv_conf_names() {
        assert_eq!(
            first_nameserver(
                "# the machine's\nsearch lan\nnameserver 192.168.1.1\nnameserver ::1\n"
            ),
            Some(SocketAddr::from((Ipv4Addr::new(192, 168, 1, 1), 53)))
        );
        assert_eq!(first_nameserver("nameserver nowhere\n"), None);
        assert_eq!(first_nameserver(""), None);
        // No file, or one that names nobody: nobody is asked, nothing said.
        for resolv_conf in [None, Some("search lan\n")] {
            assert_eq!(checked_by(&config("shop.de"), resolv_conf), Vec::new());
        }
    }

    #[test]
    fn a_resolver_of_either_family_is_asked_from_an_address_of_its_own() {
        // Nothing listens on IPv6's loopback there: refused, or never sent
        // where the family is not there at all -- no reply either way.
        let message = super::question("shop.de", 1).expect("a question");
        for resolver in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 9)),
        ] {
            assert_eq!(super::over_udp(resolver, &message), None, "{resolver}");
        }
    }

    #[test]
    fn a_reply_to_another_question_or_a_failure_is_no_answer() {
        let mut reply = vec![0xff, 0xff, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(super::read(&reply).is_none(), "another identifier");
        reply[..2].copy_from_slice(&QUERY_ID);
        reply[3] = 0x82;
        assert!(super::read(&reply).is_none(), "SERVFAIL");
        reply[3] = 0x80;
        assert!(super::read(&reply).is_some_and(|answer| answer.records.is_empty()));
        assert!(
            super::question(&"x".repeat(64), 1).is_none(),
            "a label too long"
        );
        assert_eq!(super::issue_of(&[0, 5]), None, "a tag that is not there");
    }
}
