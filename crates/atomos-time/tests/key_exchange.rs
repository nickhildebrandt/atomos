// SPDX-License-Identifier: Apache-2.0

//! NTS's key exchange as the time service makes it (RFC 8915 §4), against
//! a server a test stands up on the loopback: TLS 1.3 with `ntske/1`
//! agreed, the answer written record by record as RFC 8915 lays them out,
//! and the keys both ends draw from TLS's exporter shown to be the same by
//! one sealing what the other opens.

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::thread::JoinHandle;

use atomos_cryptography::nts::{Algorithm, Key};
use atomos_cryptography::tls::{Dates, NTS_PROTOCOL, NtsClient, Server, Uninterrupted};
use atomos_ntp::key_exchange::{self, Direction};
use atomos_testkit::timeout::Timeout;
use atomos_time::key_exchange::{Error, exchange, exchanged};

use common::nts::record;

/// An answer agreeing `NTPv4` and AES-SIV-CMAC-256, handing two cookies, and
/// naming `server` and `port` where given.
fn agreeing(server: Option<&str>, port: Option<u16>) -> Vec<u8> {
    let mut out = record(true, 1, &[0, 0]);
    out.extend(record(true, 4, &15_u16.to_be_bytes()));
    out.extend(record(false, 5, b"first cookie"));
    out.extend(record(false, 5, b"second cookie"));
    if let Some(server) = server {
        out.extend(record(true, 6, server.as_bytes()));
    }
    if let Some(port) = port {
        out.extend(record(true, 7, &port.to_be_bytes()));
    }
    out.extend(record(true, 0, &[]));
    out
}

/// A key exchange's server on the loopback, bound to port 0 and held by
/// its listener (§5d rule 37): the request read whole, `reply` written in
/// two parts, and the client-to-server key it draws from the exporter
/// handed back.
fn served(server: Server, reply: Vec<u8>) -> (SocketAddr, JoinHandle<Option<Key>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
    let address = listener.local_addr().expect("its address");
    let serving = std::thread::spawn(move || {
        let (accepted, _) = listener.accept().expect("a connection");
        let mut tls = server
            .accept(Uninterrupted::new(accepted, Timeout::Answer.duration()))
            .ok()?;
        let request = key_exchange::request();
        let mut asked = vec![0_u8; request.len()];
        tls.read_exact(&mut asked).ok()?;
        assert_eq!(asked, request);
        let (first, rest) = reply.split_at(reply.len() / 2);
        tls.write_all(first).ok()?;
        tls.flush().ok()?;
        tls.write_all(rest).ok()?;
        let drawn = tls
            .exported(
                key_exchange::EXPORTER_LABEL,
                &key_exchange::context(Algorithm::SivCmac256, Direction::ClientToServer),
                32,
            )
            .ok()?;
        tls.close();
        Key::new(Algorithm::SivCmac256, drawn).ok()
    });
    (address, serving)
}

fn dates() -> Dates {
    Dates {
        epoch: 0,
        unsynchronised: false,
    }
}

#[test]
fn a_key_exchange_agrees_the_keys_the_server_draws_too() {
    let server =
        Server::self_certified_speaking("localhost", Some(NTS_PROTOCOL)).expect("a server");
    let client = NtsClient::trusting_only(server.certificate().as_bytes()).expect("a client");
    let (address, serving) = served(server, agreeing(None, None));
    let agreed = exchange(
        &client,
        "localhost",
        false,
        address,
        dates(),
        Timeout::Answer.duration(),
    )
    .expect("agreed");
    let servers = serving.join().expect("served").expect("the server's key");
    assert_eq!(agreed.server, "localhost");
    assert_eq!(agreed.port, 123);
    assert_eq!(
        agreed.cookies,
        [b"first cookie".to_vec(), b"second cookie".to_vec()]
    );
    assert_eq!(agreed.client_to_server.algorithm(), Algorithm::SivCmac256);
    // What the client seals, the server's key opens: one key at both ends.
    let sealed = agreed
        .client_to_server
        .seal(b"nonce", b"header", b"request")
        .expect("sealed");
    assert_eq!(
        servers.open(b"nonce", b"header", &sealed).expect("opened"),
        b"request"
    );
    // And the other direction's key is another.
    assert!(
        agreed
            .server_to_client
            .open(b"nonce", b"header", &sealed)
            .is_err()
    );
}

/// Requirement: the clock of a machine of the project -- `nearby` -- is
/// asked as atomos's machines ask each other, in the highest post-quantum
/// exchange alone, and agrees keys so (D-20261227-1555-8). Technique: the
/// same exchange asked nearby. Oracle: the keys agreed, which the server
/// drew too.
#[test]
fn a_nearby_clock_agrees_keys_in_the_highest_exchange() {
    let server =
        Server::self_certified_speaking("localhost", Some(NTS_PROTOCOL)).expect("a server");
    let client = NtsClient::trusting_only(server.certificate().as_bytes()).expect("a client");
    let (address, serving) = served(server, agreeing(None, None));
    let agreed = exchange(
        &client,
        "localhost",
        true,
        address,
        dates(),
        Timeout::Answer.duration(),
    )
    .expect("agreed");
    let servers = serving.join().expect("served").expect("the server's key");
    let sealed = agreed
        .client_to_server
        .seal(b"nonce", b"header", b"request")
        .expect("sealed");
    assert_eq!(
        servers.open(b"nonce", b"header", &sealed).expect("opened"),
        b"request"
    );
}

#[test]
fn the_server_and_port_an_answer_names_are_where_the_time_is_asked() {
    let server =
        Server::self_certified_speaking("localhost", Some(NTS_PROTOCOL)).expect("a server");
    let client = NtsClient::trusting_only(server.certificate().as_bytes()).expect("a client");
    let (address, serving) = served(server, agreeing(Some("ntp.example"), Some(1123)));
    let agreed = exchange(
        &client,
        "localhost",
        false,
        address,
        dates(),
        Timeout::Answer.duration(),
    )
    .expect("agreed");
    assert!(serving.join().expect("served").is_some());
    assert_eq!((agreed.server.as_str(), agreed.port), ("ntp.example", 1123));
}

#[test]
fn a_server_that_agrees_no_protocol_or_proves_another_name_is_refused() {
    let server = Server::self_certified_speaking("localhost", None).expect("a server");
    let client = NtsClient::trusting_only(server.certificate().as_bytes()).expect("a client");
    let (address, serving) = served(server, agreeing(None, None));
    let error = exchange(
        &client,
        "localhost",
        false,
        address,
        dates(),
        Timeout::Answer.duration(),
    )
    .expect_err("no ntske/1");
    assert!(
        matches!(error, Error::Tls(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert!(serving.join().expect("ended").is_none());

    let server =
        Server::self_certified_speaking("localhost", Some(NTS_PROTOCOL)).expect("a server");
    let client = NtsClient::trusting_only(server.certificate().as_bytes()).expect("a client");
    let (address, serving) = served(server, agreeing(None, None));
    let error = exchange(
        &client,
        "elsewhere.example",
        false,
        address,
        dates(),
        Timeout::Answer.duration(),
    )
    .expect_err("another name");
    assert!(
        matches!(error, Error::Tls(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert!(serving.join().expect("ended").is_none());
}

#[test]
fn no_server_listening_is_said_as_no_connection() {
    // A port held bound and never listening refuses (§5d rule 37).
    let (_held, at) = atomos_testkit::listening::refusing();
    let address = SocketAddr::V4(at);
    let client = NtsClient::trusting_only(
        Server::self_certified("localhost")
            .expect("a server")
            .certificate()
            .as_bytes(),
    )
    .expect("a client");
    let error = exchange(
        &client,
        "localhost",
        false,
        address,
        dates(),
        Timeout::Answer.duration(),
    )
    .expect_err("refused");
    assert!(
        matches!(error, Error::Unconnected { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert!(error.to_string().contains("no connection to 127.0.0.1"));
}

/// A stream that hands out `answer` a byte at a time and takes whatever is
/// written.
struct Trickle {
    answer: Vec<u8>,
    at: usize,
    written: Vec<u8>,
}

impl Read for Trickle {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let Some(byte) = self.answer.get(self.at) else {
            return Ok(0);
        };
        buffer[0] = *byte;
        self.at += 1;
        Ok(1)
    }
}

impl Write for Trickle {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.written.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn an_answer_is_read_to_its_end_however_it_trickles_in() {
    let mut whole = agreeing(None, None);
    // What follows the end is never read as the answer's.
    whole.extend_from_slice(b"after");
    let mut stream = Trickle {
        answer: whole,
        at: 0,
        written: Vec::new(),
    };
    let response = exchanged(&mut stream).expect("read");
    assert_eq!(response.cookies.len(), 2);
    assert_eq!(stream.written, key_exchange::request());
    assert_eq!(stream.at, agreeing(None, None).len());
}

#[test]
fn an_answer_cut_short_or_refused_is_said_as_such() {
    let mut cut = Trickle {
        answer: agreeing(None, None)[..10].to_vec(),
        at: 0,
        written: Vec::new(),
    };
    assert!(matches!(exchanged(&mut cut), Err(Error::Closed)));
    let mut refused = Trickle {
        answer: [record(true, 2, &1_u16.to_be_bytes()), record(true, 0, &[])].concat(),
        at: 0,
        written: Vec::new(),
    };
    let error = exchanged(&mut refused).expect_err("refused");
    assert!(
        matches!(error, Error::Answer(_)),
        "{}",
        atomos_error::said(&error)
    );
}

/// A stream that hands out `answer` whole at its first read and takes
/// whatever is written.
struct Whole(std::io::Cursor<Vec<u8>>);

impl Read for Whole {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buffer)
    }
}

impl Write for Whole {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn bytes_after_the_end_of_the_answer_make_it_none() {
    let mut whole = Whole(std::io::Cursor::new(agreeing(None, None)));
    assert!(exchanged(&mut whole).is_ok());
    let mut trailing = Whole(std::io::Cursor::new(
        [agreeing(None, None), vec![0, 0, 0, 0]].concat(),
    ));
    let error = exchanged(&mut trailing).expect_err("trailing");
    assert!(
        matches!(error, Error::Answer(key_exchange::Error::Trailing)),
        "{}",
        atomos_error::said(&error)
    );
}

/// A stream whose writes fail.
struct Broken;

impl Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Ok(0)
    }
}

impl Write for Broken {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_request_that_cannot_be_sent_is_said_as_the_connection_failing() {
    let error = exchanged(&mut Broken).expect_err("broken");
    assert!(
        matches!(error, Error::Carried(_)),
        "{}",
        atomos_error::said(&error)
    );
    let mut buffer = [0_u8; 1];
    assert_eq!(Broken.read(&mut buffer).ok(), Some(0));
    assert!(Broken.flush().is_ok());
}

#[test]
fn a_connection_that_closes_is_no_server() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port");
    let address = listener.local_addr().expect("its address");
    let closing = std::thread::spawn(move || drop(listener.accept()));
    let client = NtsClient::trusting_only(
        Server::self_certified("localhost")
            .expect("a server")
            .certificate()
            .as_bytes(),
    )
    .expect("a client");
    let error = exchange(
        &client,
        "localhost",
        false,
        address,
        dates(),
        Timeout::Answer.duration(),
    )
    .expect_err("closed");
    assert!(
        matches!(error, Error::Tls(_)),
        "{}",
        atomos_error::said(&error)
    );
    closing.join().expect("closed");
}
