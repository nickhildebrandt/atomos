// SPDX-License-Identifier: Apache-2.0

//! The TLS observer held to RFC 9846's and RFC 5246's records and
//! handshake: hellos and certificates read however records and segments
//! split them, and every record or message it cannot read said.

use atomos_budget::{Budget, Limits};
use proptest::prelude::*;

use super::hello::{
    self, ClientHello, Extension, Malformed, SUPPORTED_GROUPS, SUPPORTED_VERSIONS, ServerHello,
    grease, read_certificates, read_client_hello, read_server_hello,
};
use super::{Bounds, Observer, RECORD_HEADER};
use crate::Direction;
use crate::event::Event;

// The writers of hellos and their extensions, by which the tests make
// what a peer sends: test code alone, the inverse of the readers.

/// `bytes` after their length in two octets.
fn long(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u16::try_from(bytes.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// `bytes` after their length in one octet.
fn short(out: &mut Vec<u8>, bytes: &[u8]) {
    out.push(u8::try_from(bytes.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(bytes);
}

/// `extensions`, each its type and data, after their length.
fn extensions(out: &mut Vec<u8>, extensions: &[Extension]) {
    let mut list = Vec::new();
    for extension in extensions {
        list.extend_from_slice(&extension.kind.to_be_bytes());
        long(&mut list, &extension.data);
    }
    long(out, &list);
}

/// `hello`'s body.
pub(crate) fn client(hello: &ClientHello) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&hello.legacy_version.to_be_bytes());
    out.extend_from_slice(&hello.random);
    short(&mut out, &hello.session);
    let ciphers: Vec<u8> = hello.ciphers.iter().flat_map(|c| c.to_be_bytes()).collect();
    long(&mut out, &ciphers);
    short(&mut out, &hello.compressions);
    extensions(&mut out, &hello.extensions);
    out
}

/// `hello`'s body.
pub(crate) fn server(hello: &ServerHello) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&hello.legacy_version.to_be_bytes());
    out.extend_from_slice(&hello.random);
    short(&mut out, &hello.session);
    out.extend_from_slice(&hello.cipher.to_be_bytes());
    out.push(hello.compression);
    extensions(&mut out, &hello.extensions);
    out
}

/// An extension whose data is a list of two-byte values behind a
/// length of two bytes.
pub(crate) fn listed(kind: u16, values: &[u16]) -> Extension {
    let mut data = Vec::new();
    let values: Vec<u8> = values.iter().flat_map(|v| v.to_be_bytes()).collect();
    long(&mut data, &values);
    Extension { kind, data }
}

/// The server name extension naming `name`.
pub(crate) fn server_name(name: &[u8]) -> Extension {
    let mut entry = vec![0];
    long(&mut entry, name);
    let mut data = Vec::new();
    long(&mut data, &entry);
    Extension {
        kind: hello::SERVER_NAME,
        data,
    }
}

/// The ALPN extension offering `protocols`.
pub(crate) fn alpn(protocols: &[&[u8]]) -> Extension {
    let mut list = Vec::new();
    for protocol in protocols {
        short(&mut list, protocol);
    }
    let mut data = Vec::new();
    long(&mut data, &list);
    Extension {
        kind: hello::ALPN,
        data,
    }
}

/// The `supported_versions` extension of a client offering `versions`.
pub(crate) fn versions(versions: &[u16]) -> Extension {
    let values: Vec<u8> = versions.iter().flat_map(|v| v.to_be_bytes()).collect();
    let mut data = Vec::new();
    short(&mut data, &values);
    Extension {
        kind: hello::SUPPORTED_VERSIONS,
        data,
    }
}

/// The point formats extension offering `formats`.
pub(crate) fn point_formats(formats: &[u8]) -> Extension {
    let mut data = Vec::new();
    short(&mut data, formats);
    Extension {
        kind: hello::POINT_FORMATS,
        data,
    }
}

/// A record of `kind` holding `body`, of version 3.3.
fn record(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 3, 3];
    out.extend_from_slice(&u16::try_from(body.len()).expect("short").to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// A handshake message of `kind` holding `body`.
fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len()).expect("short").to_be_bytes();
    let mut out = vec![kind, length[1], length[2], length[3]];
    out.extend_from_slice(body);
    out
}

/// A client's hello offering TLS 1.3 and 1.2 for `example.test`.
fn a_client_hello() -> ClientHello {
    ClientHello {
        legacy_version: 0x0303,
        random: [1; 32],
        session: vec![2; 32],
        ciphers: vec![0x1301, 0x1302, 0xc02f],
        compressions: vec![0],
        extensions: vec![
            server_name(b"example.test"),
            listed(SUPPORTED_GROUPS, &[0x001d, 0x0017]),
            alpn(&[b"h2", b"http/1.1"]),
            versions(&[0x0304, 0x0303]),
        ],
    }
}

/// A server's hello choosing `version` (TLS 1.3 by `supported_versions`).
fn a_server_hello(version: u16) -> ServerHello {
    let mut extensions = Vec::new();
    if version == hello::TLS_1_3 {
        extensions.push(Extension {
            kind: SUPPORTED_VERSIONS,
            data: version.to_be_bytes().to_vec(),
        });
    }
    ServerHello {
        legacy_version: 0x0303,
        random: [3; 32],
        session: vec![2; 32],
        cipher: 0x1301,
        compression: 0,
        extensions,
    }
}

/// Self-signed Ed25519 certificates of `CN=<name>`, serial `0xC0FFEE`,
/// valid from 2026-12-21 for a day, by name: frozen, certificates alone,
/// each key thrown away once it signed. Only atomos-pki's profiles and
/// the cryptography's own tests call the encoder, and no profile writes a
/// serial its caller chooses (decision 0346). OpenSSL 3.5.10 made each:
///
/// ```text
/// openssl genpkey -algorithm ed25519 -out key.pem
/// openssl req -x509 -new -key key.pem -subj "/CN=<name>" -set_serial 0xC0FFEE \
///     -not_before 20261221000000Z -not_after 20261222000000Z \
///     -outform DER -out certificate.der
/// base64 -w0 certificate.der
/// ```
const CERTIFICATES: [(&str, &str); 9] = [
    (
        "a.example.test",
        "MIIBNjCB6aADAgECAgQAwP/uMAUGAytlcDAZMRcwFQYDVQQDDA5hLmV4YW1wbGUudGVzdDAeFw0yNjEyMjEwMDAwMDBaFw0yNjEyMjIwMDAwMDBaMBkxFzAVBgNVBAMMDmEuZXhhbXBsZS50ZXN0MCowBQYDK2VwAyEAbbyl9kJjrMMXlTKCL+anaEzsG/HrQPPo8kJuYVNo03SjUzBRMB0GA1UdDgQWBBRlP6TKLy07AcwLPZ5+9yECvwcykjAfBgNVHSMEGDAWgBRlP6TKLy07AcwLPZ5+9yECvwcykjAPBgNVHRMBAf8EBTADAQH/MAUGAytlcANBAMvSQcHw8r+u9pH1wKAm8sUqqyNxwnI8YU+vn17gJh54ajSAynfCCEWxAtUB5q64emnX7i5DEJcvunw0H+qmSwk=",
    ),
    (
        "an authority",
        "MIIBMjCB5aADAgECAgQAwP/uMAUGAytlcDAXMRUwEwYDVQQDDAxhbiBhdXRob3JpdHkwHhcNMjYxMjIxMDAwMDAwWhcNMjYxMjIyMDAwMDAwWjAXMRUwEwYDVQQDDAxhbiBhdXRob3JpdHkwKjAFBgMrZXADIQA33W5GsyKwya2WUT2bh6nYa61gojpPpRpwBYVP4yhBbKNTMFEwHQYDVR0OBBYEFKdQujGR6TDP60byKPmtLW0MKJmrMB8GA1UdIwQYMBaAFKdQujGR6TDP60byKPmtLW0MKJmrMA8GA1UdEwEB/wQFMAMBAf8wBQYDK2VwA0EAsj4EYt9J8M6dDnVdBd7+/8u2e15Mev1ie9jYCqFPxnJHk/ztdtq8PsxCZ9YujPzN9gdUpSqw/bgzsvPfTLWlCQ==",
    ),
    (
        "one",
        "MIIBIDCB06ADAgECAgQAwP/uMAUGAytlcDAOMQwwCgYDVQQDDANvbmUwHhcNMjYxMjIxMDAwMDAwWhcNMjYxMjIyMDAwMDAwWjAOMQwwCgYDVQQDDANvbmUwKjAFBgMrZXADIQAIhRGqvHUtzzyZHLmbns8GkofQHtmizz4jD9yh5IhnIaNTMFEwHQYDVR0OBBYEFNkVaYmrw7whSCEw01LIprTYzuIHMB8GA1UdIwQYMBaAFNkVaYmrw7whSCEw01LIprTYzuIHMA8GA1UdEwEB/wQFMAMBAf8wBQYDK2VwA0EAOxFEwpjl1+2IR3xlWaO3k7OHSjQ6OOGyHetJ5cWNJF44W9ANqjT1TWCAktCE0iPWTVsx+CZuMv52ErKDmSL4Cw==",
    ),
    (
        "two",
        "MIIBIDCB06ADAgECAgQAwP/uMAUGAytlcDAOMQwwCgYDVQQDDAN0d28wHhcNMjYxMjIxMDAwMDAwWhcNMjYxMjIyMDAwMDAwWjAOMQwwCgYDVQQDDAN0d28wKjAFBgMrZXADIQAqbr9URQ2rCcLkkkFt7bfuB8EGDH1poJwSlwpLp/W0uaNTMFEwHQYDVR0OBBYEFJL34VHIQ780W2ALdTJrgylZ6gZzMB8GA1UdIwQYMBaAFJL34VHIQ780W2ALdTJrgylZ6gZzMA8GA1UdEwEB/wQFMAMBAf8wBQYDK2VwA0EAUFYLO+Sj53eSgGMJaM5HPrhVMs6UsQ7Gk+msUgKGv/aTjsMgFs0lTWk1ZmL2kUbnfH/X5cwo05b1rDzSpLgKBA==",
    ),
    (
        "first.test",
        "MIIBLjCB4aADAgECAgQAwP/uMAUGAytlcDAVMRMwEQYDVQQDDApmaXJzdC50ZXN0MB4XDTI2MTIyMTAwMDAwMFoXDTI2MTIyMjAwMDAwMFowFTETMBEGA1UEAwwKZmlyc3QudGVzdDAqMAUGAytlcAMhAP3tMcvIT39zj6QG3A1XE9DKmY+aMvAEN2Dsas/Ngs/Oo1MwUTAdBgNVHQ4EFgQUUbW5Foz9GKAZgdH48SHZUqqaH9EwHwYDVR0jBBgwFoAUUbW5Foz9GKAZgdH48SHZUqqaH9EwDwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQCgTv/v6oY71k+eDsEpu8AmN7+BaaonxdxHbgPiRoSn+CVj+csnb39xcIPxdrm0EoWs5txgEAohqfCHTeSr6eME",
    ),
    (
        "second.test",
        "MIIBMDCB46ADAgECAgQAwP/uMAUGAytlcDAWMRQwEgYDVQQDDAtzZWNvbmQudGVzdDAeFw0yNjEyMjEwMDAwMDBaFw0yNjEyMjIwMDAwMDBaMBYxFDASBgNVBAMMC3NlY29uZC50ZXN0MCowBQYDK2VwAyEAL9A3iSrFsaDUJA7QsyR3pFZenrSomP+KQhqP/Q3KG0ujUzBRMB0GA1UdDgQWBBSsUw5Z+Rsv2ZtMi2wQsTXYiHD4QDAfBgNVHSMEGDAWgBSsUw5Z+Rsv2ZtMi2wQsTXYiHD4QDAPBgNVHRMBAf8EBTADAQH/MAUGAytlcANBABnp4FX8SR87AnfHI/a1iRCnotNMLP4uAVXx+RhjNa4mWfFv7tjeuLt8S1iDA21yJDzmDqLqH6bv4GxJyrKhEgQ=",
    ),
    (
        "third.test",
        "MIIBLjCB4aADAgECAgQAwP/uMAUGAytlcDAVMRMwEQYDVQQDDAp0aGlyZC50ZXN0MB4XDTI2MTIyMTAwMDAwMFoXDTI2MTIyMjAwMDAwMFowFTETMBEGA1UEAwwKdGhpcmQudGVzdDAqMAUGAytlcAMhAG7fBp+ULmDiDGomMWmKcJH0ztEnRZerL2jC4A3Y3w8Eo1MwUTAdBgNVHQ4EFgQU7tpZXRHXBm+fc1GY1CE44xv0H3QwHwYDVR0jBBgwFoAU7tpZXRHXBm+fc1GY1CE44xv0H3QwDwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQDgSafwcdAVkGd0pIFP9tHTSIeDp6MdC4+Qpc/8tw/Dk3MTqJbnmbMd07qbV7jNtP7EC1gAkr8oehoxRAaM1wgM",
    ),
    (
        "one.test",
        "MIIBKjCB3aADAgECAgQAwP/uMAUGAytlcDATMREwDwYDVQQDDAhvbmUudGVzdDAeFw0yNjEyMjEwMDAwMDBaFw0yNjEyMjIwMDAwMDBaMBMxETAPBgNVBAMMCG9uZS50ZXN0MCowBQYDK2VwAyEAsp9QryIL+ydsrwHFOb+fkN5IDr7Ex/Ch0cXDXrBh6Z2jUzBRMB0GA1UdDgQWBBSQQLcJwejZi1fvbLgEd3If7B8tozAfBgNVHSMEGDAWgBSQQLcJwejZi1fvbLgEd3If7B8tozAPBgNVHRMBAf8EBTADAQH/MAUGAytlcANBAKcsVwUTIGHHfFbvaDJEJJN385/WU/cm5pVSDMRbYjPhxrMNNii8pHtYO22q0tCNl8ozQo7Gstmvff8Dou5+xwo=",
    ),
    (
        "two.test",
        "MIIBKjCB3aADAgECAgQAwP/uMAUGAytlcDATMREwDwYDVQQDDAh0d28udGVzdDAeFw0yNjEyMjEwMDAwMDBaFw0yNjEyMjIwMDAwMDBaMBMxETAPBgNVBAMMCHR3by50ZXN0MCowBQYDK2VwAyEA7lFhHBKStBx/JW66sqYU6wdq5Q6KfrrzQKMpDqH+062jUzBRMB0GA1UdDgQWBBS5cpS7vvXRD3nTGdT3ksDbAmtPszAfBgNVHSMEGDAWgBS5cpS7vvXRD3nTGdT3ksDbAmtPszAPBgNVHRMBAf8EBTADAQH/MAUGAytlcANBAIDIX1vSL93KiXtOoy8KrP9IA85tVp5/9dMKxU4qOANMKwojOJVL3iUBvhSnd50rbniQJJ1Tw4Qg+vJC7ED5ggA=",
    ),
];

/// A certificate of `name`, signed by itself, as DER.
fn certificate(name: &str) -> Vec<u8> {
    let (_, base64) = CERTIFICATES
        .iter()
        .find(|(named, _)| *named == name)
        .expect("a frozen certificate of the name");
    atomos_cryptography::base64::decode(base64).expect("base64")
}

/// TLS 1.2's certificate message body of `certificates`.
fn certificates(certificates: &[Vec<u8>]) -> Vec<u8> {
    let mut list = Vec::new();
    for der in certificates {
        list.extend_from_slice(&u32::try_from(der.len()).expect("short").to_be_bytes()[1..]);
        list.extend_from_slice(der);
    }
    let mut out = u32::try_from(list.len()).expect("short").to_be_bytes()[1..].to_vec();
    out.extend_from_slice(&list);
    out
}

fn unbounded() -> Observer {
    Observer::new(Budget::new(Limits::UNLIMITED), Bounds::STANDARD)
}

/// What `observer` makes of `bytes` from `direction`, its events.
fn read(observer: &mut Observer, direction: Direction, bytes: &[u8]) -> Vec<Event> {
    let mut events = Vec::new();
    observer.read(direction, bytes, &mut events);
    events
}

/// A whole TLS 1.2 handshake in the clear, each direction's bytes: the
/// client's hello; the server's hello and certificates in one record,
/// then its `ChangeCipherSpec`, then application data.
fn handshake_1_2() -> (Vec<u8>, Vec<u8>) {
    let to_server = record(22, &message(1, &client(&a_client_hello())));
    let mut flight = message(2, &server(&a_server_hello(0x0303)));
    flight.extend(message(
        11,
        &certificates(&[certificate("a.example.test"), certificate("an authority")]),
    ));
    let mut to_client = record(22, &flight);
    to_client.extend(record(20, &[1]));
    to_client.extend(record(22, &[0xee; 40]));
    to_client.extend(record(23, &[0xdd; 100]));
    (to_server, to_client)
}

/// Verifies: REQ-IDS-29, REQ-IDS-31. Technique: scenario. Oracle: specification.
#[test]
fn a_handshake_of_tls_1_2_gives_both_hellos_and_the_certificates_and_counts_its_data() {
    let (to_server, to_client) = handshake_1_2();
    let mut observer = unbounded();
    assert_eq!(read(&mut observer, Direction::ToServer, &to_server), []);
    assert_eq!(read(&mut observer, Direction::ToClient, &to_client), []);
    let said = observer.said();
    assert_eq!(said.client_hello.as_ref(), Some(&a_client_hello()));
    assert_eq!(said.server_hello.as_ref(), Some(&a_server_hello(0x0303)));
    assert_eq!(said.certificates.len(), 2);
    let leaf = &said.certificates[0];
    assert_eq!(leaf.subject, "CN=a.example.test");
    assert_eq!(leaf.issuer, "CN=a.example.test");
    assert_eq!(leaf.serial, "00:C0:FF:EE");
    assert_eq!(leaf.der, certificate_der_of(&said.certificates[0].der));
    assert_eq!(said.certificates[1].subject, "CN=an authority");
    // The encrypted handshake record after the change is not read, and the
    // application data is counted.
    assert_eq!(said.application_data, 100);
    // The client's direction is still in the clear: a record of no
    // content type of TLS is read, and said.
    assert_eq!(
        read(&mut observer, Direction::ToServer, &record(99, &[0])),
        [Event::TlsRecordType]
    );
}

/// `der`, read and written again: a certificate's DER is kept as it came.
fn certificate_der_of(der: &[u8]) -> Vec<u8> {
    atomos_cryptography::certificate::Certificate::read_der(der)
        .expect("read")
        .der()
        .expect("DER")
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-IDS-29. Technique: property. Oracle: relation.
    /// However the segments fall, the observer sees what it sees of the
    /// whole stream.
    #[test]
    fn a_handshake_split_anywhere_reads_as_it_does_whole(
        cuts in proptest::collection::vec(0_usize..2_000, 0..6)
    ) {
        let (to_server, to_client) = handshake_1_2();
        let mut whole = unbounded();
        let whole_events = [
            read(&mut whole, Direction::ToServer, &to_server),
            read(&mut whole, Direction::ToClient, &to_client),
        ].concat();
        let mut split = unbounded();
        let mut events = Vec::new();
        for (direction, bytes) in [(Direction::ToServer, &to_server), (Direction::ToClient, &to_client)] {
            let mut cuts: Vec<usize> = cuts.iter().map(|cut| cut % (bytes.len() + 1)).collect();
            cuts.sort_unstable();
            let mut from = 0;
            for cut in cuts.into_iter().chain([bytes.len()]) {
                events.extend(read(&mut split, direction, &bytes[from..cut]));
                from = cut;
            }
        }
        prop_assert_eq!(events, whole_events);
        prop_assert_eq!(split.said(), whole.said());
    }

    /// Verifies: REQ-IDS-29. Technique: property. Oracle: invariant.
    /// No bytes make the observer panic, and every hello it reads is one
    /// its reader reads from the message's bytes.
    #[test]
    fn any_bytes_are_read_or_said_never_a_panic(
        to_server in proptest::collection::vec(any::<u8>(), 0..400),
        to_client in proptest::collection::vec(any::<u8>(), 0..400),
    ) {
        let mut observer = unbounded();
        let _ = read(&mut observer, Direction::ToServer, &to_server);
        let _ = read(&mut observer, Direction::ToClient, &to_client);
        let mut framed = vec![22, 3, 1];
        framed.extend_from_slice(&u16::try_from(to_server.len()).expect("short").to_be_bytes());
        framed.extend_from_slice(&to_server);
        let _ = read(&mut observer, Direction::ToServer, &framed);
    }

    /// Verifies: REQ-IDS-29, REQ-IDS-32. Technique: property. Oracle: relation.
    /// A client's hello written reads back as itself, holding no more
    /// than the most kept for its message.
    #[test]
    fn a_written_hello_reads_back(
        ciphers in proptest::collection::vec(any::<u16>(), 0..40),
        extensions in proptest::collection::vec((any::<u16>(), 0_usize..3), 0..20),
        session in proptest::collection::vec(any::<u8>(), 0..33),
    ) {
        let hello = ClientHello {
            legacy_version: 0x0303,
            random: [9; 32],
            session,
            ciphers,
            compressions: vec![0],
            extensions: extensions
                .into_iter()
                .map(|(kind, length)| Extension { kind, data: vec![1; length] })
                .collect(),
        };
        let body = client(&hello);
        let read = read_client_hello(&body);
        prop_assert!(read.as_ref().is_ok_and(|read| read.held() <= hello::most_held(body.len())));
        prop_assert_eq!(read, Ok(hello));
    }

    /// Verifies: REQ-IDS-32. Technique: property. Oracle: invariant.
    /// A server's hello read holds no more than the most kept for its
    /// message.
    #[test]
    fn a_server_hello_holds_no_more_than_is_kept_for_it(
        extensions in proptest::collection::vec((any::<u16>(), 0_usize..3), 0..20),
        session in proptest::collection::vec(any::<u8>(), 0..33),
    ) {
        let written = ServerHello {
            session,
            extensions: extensions
                .into_iter()
                .map(|(kind, length)| Extension { kind, data: vec![1; length] })
                .collect(),
            ..a_server_hello(0x0303)
        };
        let body = server(&written);
        let read = read_server_hello(&body);
        prop_assert!(read.is_ok_and(|read| read.held() <= hello::most_held(body.len())));
    }
}

/// Verifies: REQ-IDS-29. Technique: partition. Oracle: specification.
#[test]
fn a_message_over_two_records_and_two_messages_in_one_are_read() {
    let body = message(1, &client(&a_client_hello()));
    let (first, second) = body.split_at(10);
    let mut stream = record(22, first);
    stream.extend(record(22, second));
    let mut observer = unbounded();
    assert_eq!(read(&mut observer, Direction::ToServer, &stream), []);
    assert_eq!(observer.said().client_hello, Some(a_client_hello()));
    // A second hello, which answers a HelloRetryRequest, is not the one
    // fingerprinted.
    let mut again = a_client_hello();
    again.random = [5; 32];
    assert_eq!(
        read(
            &mut observer,
            Direction::ToServer,
            &record(22, &message(1, &client(&again)))
        ),
        []
    );
    assert_eq!(observer.said().client_hello, Some(a_client_hello()));
}

/// Verifies: REQ-IDS-29. Technique: state-transition. Oracle: specification.
#[test]
fn a_server_hello_of_tls_1_3_ends_the_reading_of_the_server_s_handshake() {
    let mut observer = unbounded();
    let _ = read(
        &mut observer,
        Direction::ToServer,
        &record(22, &message(1, &client(&a_client_hello()))),
    );
    let mut flight = record(22, &message(2, &server(&a_server_hello(hello::TLS_1_3))));
    // TLS 1.3's encrypted extensions and certificates ride in application
    // data: counted, never read.
    flight.extend(record(23, &[0xaa; 50]));
    assert_eq!(read(&mut observer, Direction::ToClient, &flight), []);
    assert_eq!(
        observer
            .said()
            .server_hello
            .as_ref()
            .map(ServerHello::chosen_version),
        Some(hello::TLS_1_3)
    );
    assert_eq!(observer.said().certificates, []);
    // The client's next flight is application data too, and no event: it
    // follows a hello of TLS 1.3.
    assert_eq!(
        read(&mut observer, Direction::ToServer, &record(23, &[0xbb; 20])),
        []
    );
    assert_eq!(observer.said().application_data, 70);
    // Nothing more is read of an ended reading, and nothing said.
    assert_eq!(
        read(&mut observer, Direction::ToServer, &record(22, &[0; 4])),
        []
    );
}

/// Verifies: REQ-IDS-29. Technique: partition. Oracle: specification.
#[test]
fn every_record_it_cannot_read_is_said_and_ends_its_direction() {
    // Partition of the records: of a type TLS lacks; of a version whose
    // first byte is not 3, said and read on; longer than TLS allows;
    // SSL 2.0's hello; application data and a heartbeat before the
    // handshake ended; an alert, read past.
    let cases: [(Vec<u8>, Vec<Event>, bool); 6] = [
        (vec![99, 3, 3, 0, 0], vec![Event::TlsRecordType], true),
        (
            {
                let mut bytes = record(22, &message(1, &client(&a_client_hello())));
                bytes[1] = 2;
                bytes
            },
            vec![Event::TlsRecordVersion],
            false,
        ),
        (
            vec![22, 3, 3, 0x48, 0x01],
            vec![Event::TlsRecordLength],
            true,
        ),
        (
            vec![0x80, 0x2e, 1, 3, 1],
            vec![Event::TlsVersion2Hello],
            true,
        ),
        (
            record(23, &[1; 9]),
            vec![Event::TlsDataBeforeHandshake],
            false,
        ),
        (record(24, &[1; 3]), vec![Event::TlsHeartbeatInClear], false),
    ];
    for (bytes, events, ends) in cases {
        let mut observer = unbounded();
        assert_eq!(
            read(&mut observer, Direction::ToServer, &bytes),
            events,
            "{bytes:?}"
        );
        // An ended reading reads nothing more.
        let after = read(
            &mut observer,
            Direction::ToServer,
            &record(22, &message(1, &client(&a_client_hello()))),
        );
        assert_eq!(
            observer.said().client_hello.is_some(),
            !ends && after.is_empty() && bytes[0] != 23,
            "{bytes:?}"
        );
    }
    let mut observer = unbounded();
    assert_eq!(
        read(&mut observer, Direction::ToClient, &record(21, &[2, 40])),
        []
    );
    assert_eq!(
        read(
            &mut observer,
            Direction::ToClient,
            &record(22, &message(2, &server(&a_server_hello(0x0303))))
        ),
        []
    );
    assert!(observer.said().server_hello.is_some());
    // Early data, which a client's hello of TLS 1.3 said it sends, is no
    // data before the handshake; without the hello's word it is.
    for (extensions, events) in [
        (
            vec![Extension {
                kind: hello::EARLY_DATA,
                data: Vec::new(),
            }],
            Vec::new(),
        ),
        (Vec::new(), vec![Event::TlsDataBeforeHandshake]),
    ] {
        let mut early = a_client_hello();
        early.extensions.extend(extensions);
        let mut flight = record(22, &message(1, &client(&early)));
        flight.extend(record(23, &[7; 30]));
        let mut observer = unbounded();
        assert_eq!(read(&mut observer, Direction::ToServer, &flight), events);
        assert_eq!(observer.said().application_data, 30);
    }
    // A record of exactly the longest length is taken.
    assert_eq!(
        read(
            &mut unbounded(),
            Direction::ToClient,
            &[22, 3, 3, 0x48, 0x00]
        ),
        []
    );
}

/// Verifies: REQ-IDS-29. Technique: boundary, partition. Oracle: specification.
#[test]
fn a_message_longer_than_its_bound_and_malformed_messages_are_said() {
    let mut bounded = Observer::new(
        Budget::new(Limits::UNLIMITED),
        Bounds {
            message: 16,
            certificates: 1,
        },
    );
    assert_eq!(
        read(
            &mut bounded,
            Direction::ToServer,
            &record(22, &message(1, &[0; 17]))
        ),
        [Event::TlsMessageLength]
    );
    let mut observer = unbounded();
    assert_eq!(
        read(
            &mut observer,
            Direction::ToServer,
            &record(22, &message(1, &[3, 3, 0]))
        ),
        [Event::TlsHelloMalformed]
    );
    let mut observer = unbounded();
    assert_eq!(
        read(
            &mut observer,
            Direction::ToClient,
            &record(22, &message(2, &[3, 3, 0]))
        ),
        [Event::TlsHelloMalformed]
    );
    // An extension twice, a server name list that does not read.
    let mut twice = a_client_hello();
    twice.extensions.push(server_name(b"other.test"));
    twice.extensions.push(Extension {
        kind: 0,
        data: vec![0, 9, 0],
    });
    twice.extensions.remove(0);
    let mut observer = unbounded();
    assert_eq!(
        read(
            &mut observer,
            Direction::ToServer,
            &record(22, &message(1, &client(&twice)))
        ),
        [Event::TlsExtensionRepeated]
    );
    let mut repeated = a_server_hello(0x0303);
    repeated.extensions = vec![
        Extension {
            kind: 5,
            data: Vec::new(),
        },
        Extension {
            kind: 5,
            data: Vec::new(),
        },
    ];
    let mut observer = unbounded();
    assert_eq!(
        read(
            &mut observer,
            Direction::ToClient,
            &record(22, &message(2, &server(&repeated)))
        ),
        [Event::TlsExtensionRepeated]
    );
    let mut unnamed = a_client_hello();
    unnamed.extensions[0] = Extension {
        kind: 0,
        data: vec![0, 4, 0, 0, 9, b'a'],
    };
    let mut observer = unbounded();
    assert_eq!(
        read(
            &mut observer,
            Direction::ToServer,
            &record(22, &message(1, &client(&unnamed)))
        ),
        [Event::TlsServerNameMalformed]
    );
}

/// Verifies: REQ-IDS-31. Technique: boundary. Oracle: specification.
#[test]
fn certificates_that_do_not_read_and_more_than_its_bound_are_said() {
    let mut bounded = Observer::new(
        Budget::new(Limits::UNLIMITED),
        Bounds {
            message: 1 << 16,
            certificates: 1,
        },
    );
    let two = certificates(&[certificate("one"), certificate("two")]);
    assert_eq!(
        read(
            &mut bounded,
            Direction::ToClient,
            &record(22, &message(11, &two))
        ),
        [Event::TlsCertificatesMany]
    );
    assert_eq!(bounded.said().certificates.len(), 1);
    for body in [vec![0, 0, 9, 1], certificates(&[vec![0x30, 0x03, 1, 2, 3]])] {
        let mut observer = unbounded();
        assert_eq!(
            read(
                &mut observer,
                Direction::ToClient,
                &record(22, &message(11, &body))
            ),
            [Event::TlsCertificateMalformed],
            "{body:?}"
        );
    }
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn an_exhausted_budget_ends_the_reading_and_is_said() {
    // Work: fewer units than the bytes handed.
    let mut observer = Observer::new(
        Budget::new(Limits {
            bytes: u64::MAX,
            work: 4,
        }),
        Bounds::STANDARD,
    );
    assert_eq!(
        read(&mut observer, Direction::ToServer, &[22, 3, 3, 0, 1]),
        [Event::Exhausted]
    );
    assert_eq!(read(&mut observer, Direction::ToServer, &[22]), []);
    // Memory: too little to hold a record's header.
    let mut observer = Observer::new(
        Budget::new(Limits {
            bytes: 2,
            work: u64::MAX,
        }),
        Bounds::STANDARD,
    );
    assert_eq!(
        read(&mut observer, Direction::ToServer, &[22, 3]),
        [Event::Exhausted]
    );
}

/// Verifies: REQ-IDS-29. Technique: syntax. Oracle: specification.
#[test]
fn the_hello_readers_refuse_each_field_that_runs_past_its_message() {
    let body = client(&a_client_hello());
    // Every cut of the message short of its end breaks a field; past its
    // fixed fields (two and 32 bytes, the session, the suites and the
    // compression methods) a cut at the end of the methods is a hello of
    // no extensions.
    let fixed = 2 + 32 + 33 + 2 + 6 + 2;
    for cut in 0..body.len() {
        let read = read_client_hello(&body[..cut]);
        if cut == fixed {
            assert!(read.is_ok());
        } else {
            assert!(read.is_err(), "{cut}");
        }
    }
    let mut trailing = body.clone();
    trailing.push(0);
    assert_eq!(
        read_client_hello(&trailing),
        Err(Malformed {
            field: "extensions"
        })
    );
    let mut odd = body;
    odd[2 + 32 + 33 + 1] = 5;
    assert!(read_client_hello(&odd).is_err());
    let server_body = server(&a_server_hello(hello::TLS_1_3));
    for cut in 0..server_body.len() {
        assert_eq!(
            read_server_hello(&server_body[..cut]).is_ok(),
            cut == 2 + 32 + 33 + 2 + 1,
            "{cut}"
        );
    }
    assert_eq!(
        Malformed { field: "random" }.to_string(),
        "a random that runs past its message or holds what it may not"
    );
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn lists_of_the_shortest_entries_are_made_within_what_is_kept_for_them() {
    // Certificates of none, three bytes each, are counted before they are
    // refused; extensions of no data are four bytes each: the lists made
    // for them stay within the most kept for their messages.
    let list = vec![0; 3 * 21_845];
    let mut body = u32::try_from(list.len()).expect("short").to_be_bytes()[1..].to_vec();
    body.extend_from_slice(&list);
    assert_eq!(hello::entries(&list, 0, 3), 21_845);
    assert!(21_845 * std::mem::size_of::<Vec<u8>>() <= hello::most_listed(body.len()));
    assert!(read_certificates(&body).is_err());
    let list = vec![0; 4 * 16_383];
    assert_eq!(hello::entries(&list, 2, 2), 16_383);
    assert!(16_383 * std::mem::size_of::<Extension>() <= hello::most_held(list.len()));
    // An entry cut short is not counted.
    assert_eq!(hello::entries(&[0, 0, 0, 0, 0, 0, 0, 2, 9], 2, 2), 1);
    assert_eq!(hello::entries(&[0, 0, 0, 2, 9], 2, 2), 0);
}

/// Verifies: REQ-IDS-31. Technique: partition. Oracle: specification.
#[test]
fn certificates_are_read_in_their_order_and_a_broken_list_refused() {
    let list = certificates(&[vec![1, 2], vec![3]]);
    assert_eq!(read_certificates(&list), Ok(vec![vec![1, 2], vec![3]]));
    assert_eq!(read_certificates(&[0, 0, 0]), Ok(Vec::new()));
    for broken in [
        vec![0, 0],
        vec![0, 0, 4, 0, 0, 2, 1],
        vec![0, 0, 3, 0, 0, 0],
        vec![0, 0, 0, 7],
    ] {
        assert!(read_certificates(&broken).is_err(), "{broken:?}");
    }
}

/// [`a_client_hello`] with `extension` its one extension.
fn with(extension: Extension) -> ClientHello {
    ClientHello {
        extensions: vec![extension],
        ..a_client_hello()
    }
}

/// [`a_client_hello`] with one extension of `kind` holding `data`.
fn sent(kind: u16, data: &[u8]) -> ClientHello {
    with(Extension {
        kind,
        data: data.to_vec(),
    })
}

/// Verifies: REQ-IDS-29. Technique: partition. Oracle: specification.
#[test]
fn a_hello_s_extensions_are_read_where_whole_and_given_up_where_not() {
    let hello = a_client_hello();
    assert_eq!(hello.server_name(), Some(&b"example.test"[..]));
    assert_eq!(hello.protocols(), [&b"h2"[..], b"http/1.1"]);
    assert_eq!(hello.versions(), [0x0304, 0x0303]);
    assert_eq!(hello.groups(), [0x001d, 0x0017]);
    assert_eq!(hello.point_formats(), Vec::<u8>::new());
    assert_eq!(hello.signature_algorithms(), Vec::<u16>::new());
    assert!(!hello.repeats_an_extension());
    // A name of another type first, then a host's name.
    let named = sent(0, &[0, 10, 1, 0, 1, b'x', 0, 0, 3, b'a', b'.', b'b']);
    assert_eq!(named.server_name(), Some(&b"a.b"[..]));
    let unnamed = sent(0, &[0, 4, 1, 0, 1, b'x']);
    assert_eq!(unnamed.server_name(), None);
    assert_eq!(sent(0, &[0]).server_name(), None);
    assert_eq!(sent(0, &[0, 1, 0]).server_name(), None);
    assert_eq!(sent(0, &[0, 2, 0, 0]).server_name(), None);
    assert_eq!(sent(16, &[0]).protocols(), Vec::<&[u8]>::new());
    assert_eq!(sent(16, &[0, 2, 5, b'a']).protocols(), Vec::<&[u8]>::new());
    assert_eq!(sent(43, &[3, 3, 4, 3]).versions(), Vec::<u16>::new());
    assert_eq!(sent(10, &[0, 1, 0]).groups(), Vec::<u16>::new());
    assert_eq!(sent(11, &[]).point_formats(), Vec::<u8>::new());
    assert_eq!(sent(11, &[2, 0, 1]).point_formats(), [0, 1]);
    assert_eq!(
        sent(13, &[0, 3, 4, 3, 5]).signature_algorithms(),
        Vec::<u16>::new()
    );
    assert_eq!(
        with(listed(13, &[0x0403, 0x0804])).signature_algorithms(),
        [0x0403, 0x0804]
    );
}

/// Verifies: REQ-IDS-29. Technique: partition. Oracle: specification.
#[test]
fn a_server_s_version_is_its_extension_s_two_bytes_else_its_own() {
    // A server's version: the extension's two bytes, else its own.
    let mut chosen = a_server_hello(0x0303);
    assert_eq!(chosen.chosen_version(), 0x0303);
    assert_eq!(chosen.extension(SUPPORTED_VERSIONS), None);
    chosen.extensions.push(Extension {
        kind: SUPPORTED_VERSIONS,
        data: vec![3],
    });
    assert_eq!(chosen.chosen_version(), 0x0303);
    assert!(!chosen.repeats_an_extension());
}

/// Verifies: REQ-IDS-30. Technique: exhaustive. Oracle: specification.
#[test]
fn grease_is_the_sixteen_values_rfc_8701_reserves() {
    let greased: Vec<u16> = (0..=u16::MAX).filter(|value| grease(*value)).collect();
    assert_eq!(greased.len(), 16);
    assert_eq!(greased[0], 0x0a0a);
    assert_eq!(greased[15], 0xfafa);
    assert!(!grease(0x0a1a));
    assert_eq!(RECORD_HEADER, 5);
}

/// Verifies: REQ-IDS-29, REQ-IDS-32. Technique: state-transition. Oracle: specification.
#[test]
fn a_retry_request_chooses_nothing_and_only_the_first_hello_and_certificates_are_read() {
    let mut observer = unbounded();
    let _ = read(
        &mut observer,
        Direction::ToServer,
        &record(22, &message(1, &client(&a_client_hello()))),
    );
    // A HelloRetryRequest and the compatibility mode's change after it:
    // still in the clear, and nothing chosen.
    let mut retry = a_server_hello(hello::TLS_1_3);
    retry.random = hello::RETRY;
    let mut flight = record(22, &message(2, &server(&retry)));
    flight.extend(record(20, &[1]));
    assert_eq!(read(&mut observer, Direction::ToClient, &flight), []);
    assert_eq!(observer.said().server_hello, None);
    // The hello that chooses TLS 1.2, a second hello after it, and two
    // messages of certificates: the first of each read.
    let mut flight = message(2, &server(&a_server_hello(0x0303)));
    let mut other = a_server_hello(0x0303);
    other.cipher = 0x1302;
    flight.extend(message(2, &server(&other)));
    flight.extend(message(11, &certificates(&[certificate("first.test")])));
    flight.extend(message(
        11,
        &certificates(&[certificate("second.test"), certificate("third.test")]),
    ));
    assert_eq!(
        read(&mut observer, Direction::ToClient, &record(22, &flight)),
        []
    );
    let said = observer.said();
    assert_eq!(said.server_hello, Some(a_server_hello(0x0303)));
    assert_eq!(said.certificates.len(), 1);
    assert_eq!(said.certificates[0].subject, "CN=first.test");
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn work_is_the_bytes_read_and_an_encrypted_record_s_body_is_passed_over() {
    // Records of a segment cost the segment's bytes once.
    let (to_server, _) = handshake_1_2();
    let mut stream = to_server.clone();
    for _ in 0..200 {
        stream.extend(record(21, &[]));
    }
    let mut exact = Observer::new(
        Budget::new(Limits {
            bytes: u64::MAX,
            work: stream.len() as u64,
        }),
        Bounds::STANDARD,
    );
    assert_eq!(read(&mut exact, Direction::ToServer, &stream), []);
    // After the change of ciphers, only each record's header is read: a
    // mebibyte of application data costs its headers, its length counted.
    let mut flight = record(20, &[1]);
    let headers = 64;
    for _ in 0..headers {
        flight.extend(record(23, &[0xcc; 16 << 10]));
    }
    let mut observer = Observer::new(
        Budget::new(Limits {
            bytes: 1 << 16,
            work: (to_server.len() + 6 + headers * RECORD_HEADER) as u64,
        }),
        Bounds::STANDARD,
    );
    assert_eq!(read(&mut observer, Direction::ToServer, &to_server), []);
    for piece in flight.chunks(1000) {
        assert_eq!(read(&mut observer, Direction::ToServer, piece), []);
    }
    assert_eq!(observer.said().application_data, (headers << 14) as u64);
    // What is said is kept within the budget: a hello the budget cannot
    // keep ends the reading.
    let mut tight = Observer::new(
        Budget::new(Limits {
            bytes: 2 * to_server.len() as u64,
            work: u64::MAX,
        }),
        Bounds::STANDARD,
    );
    assert_eq!(
        read(&mut tight, Direction::ToServer, &to_server),
        [Event::Exhausted]
    );
    assert_eq!(tight.said().client_hello, None);
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn whatever_its_memory_a_reading_ends_whole_or_says_it_was_exhausted() {
    // Every bound of memory from none to enough, over a server's flight:
    // its hello and certificates are kept whole, or the reading ends
    // where the budget had no more, and says so.
    let mut flight = message(2, &server(&a_server_hello(0x0303)));
    flight.extend(message(
        11,
        &certificates(&[certificate("one.test"), certificate("two.test")]),
    ));
    let flight = record(22, &flight);
    let mut endings = std::collections::BTreeSet::new();
    // Enough for the most a hello and a list of certificates the length of
    // the flight may be kept as, and for the records and messages held.
    let enough = hello::most_held(flight.len()) + hello::most_listed(flight.len());
    for bytes in 0..(enough + 4 * flight.len() + 4096) as u64 {
        let budget = Budget::new(Limits {
            bytes,
            work: u64::MAX,
        });
        let mut observer = Observer::new(budget, Bounds::STANDARD);
        let events = read(&mut observer, Direction::ToClient, &flight);
        let said = observer.said();
        let ending = (
            said.server_hello.is_some(),
            said.certificates.len(),
            events == [Event::Exhausted],
        );
        assert!(
            matches!(ending, (true, 2, false) | (_, 0 | 1, true)),
            "{bytes}: {ending:?}"
        );
        endings.insert(ending);
    }
    // The reading ends at each of its keepings: before the hello's, before
    // each certificate's, and whole.
    assert_eq!(
        endings.into_iter().collect::<Vec<_>>(),
        [
            (false, 0, true),
            (true, 0, true),
            (true, 1, true),
            (true, 2, false)
        ]
    );
}
