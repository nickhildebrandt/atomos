// SPDX-License-Identifier: Apache-2.0

//! The client against an API server of the test's on the loopback: mutual
//! TLS by the test's authorities -- the client trusting the servers'
//! authority alone and presenting a certificate the clients' authority
//! issued, which the server asks every client for -- an object read, one
//! written over the version it names, a refusal read as the API's
//! `Status`, and every answer bounded.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, SystemTime};

use atomos_cryptography::tls::{self, Server, Uninterrupted};
use atomos_kubernetes::{Client, Error, MOST_ANSWERED};
use atomos_testkit::timeout::Timeout;
use atomos_vault::authority::{Issued, Root};

/// A request as the test's server heard it: its head and its body.
#[derive(Debug)]
struct Heard {
    head: String,
    body: Vec<u8>,
}

/// The test's authorities and the certificates they issued.
struct Authorities {
    root: String,
    server: Issued,
    client: Issued,
}

fn authorities() -> Authorities {
    let now = SystemTime::now();
    let root = Root::made("lab", "localhost", now).expect("a root");
    Authorities {
        root: root.certificate().expect("its certificate"),
        server: root
            .servers(now)
            .and_then(|servers| servers.server(&["localhost"], now))
            .expect("the server's"),
        client: root
            .clients(now)
            .and_then(|clients| clients.client("holder.localhost", now))
            .expect("the client's"),
    }
}

/// The client's certificate and key, as the holder's credential holds them.
fn certified(issued: &Issued) -> tls::Certified {
    let pem = format!("{}{}", issued.certificate(), issued.key().expose_secret());
    let pem = atomos_secret::bytes(pem.as_bytes());
    tls::Certified::read(pem.expose_secret(), &pem).expect("certified")
}

/// A server answering each connection's one request with the next of
/// `answers` -- a status and a body -- or holding it unanswered where the
/// answer is `None`; what it heard sent back.
fn serve(
    authorities: &Authorities,
    answers: Vec<Option<(u16, Vec<u8>)>>,
) -> (SocketAddr, Receiver<Heard>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
    let address = listener.local_addr().expect("its port");
    let server = Server::presenting_and_asking(
        authorities.server.certificate().as_bytes(),
        authorities.server.key().expose_secret().as_bytes(),
        authorities.root.as_bytes(),
    )
    .expect("a server");
    let (told, heard) = mpsc::channel();
    std::thread::spawn(move || {
        for answer in answers {
            let Ok((connection, _)) = listener.accept() else {
                return;
            };
            let Ok(mut stream) =
                server.accept(Uninterrupted::new(connection, Timeout::Answer.duration()))
            else {
                continue;
            };
            let request = read_request(&mut stream);
            let _ = told.send(request);
            let Some((status, body)) = answer else {
                // Held unanswered until the client gives up.
                let mut rest = Vec::new();
                let _ = stream.read_to_end(&mut rest);
                continue;
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(&body);
            let _ = stream.flush();
            stream.close();
        }
    });
    (address, heard)
}

/// A request's head and body, read from `stream`.
fn read_request(stream: &mut impl std::io::Read) -> Heard {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    let mut body = vec![0_u8; length];
    let _ = stream.read_exact(&mut body);
    Heard { head, body }
}

fn client(authorities: &Authorities, address: SocketAddr, within: Duration) -> Client {
    Client::new(
        &format!("https://localhost:{}/", address.port()),
        &authorities.root,
        &certified(&authorities.client),
        within,
    )
    .expect("a client")
}

const LEASE: &[u8] = br#"{"kind":"Lease","apiVersion":"coordination.k8s.io/v1","metadata":{"name":"db","namespace":"shop","resourceVersion":"8"}}"#;

/// Verifies: REQ-KUBERNETES-1. Technique: scenario. Oracle: specification.
#[test]
fn an_object_is_read_and_written_over_mutual_tls_with_the_api_s_media_type() {
    let authorities = authorities();
    let (address, heard) = serve(
        &authorities,
        vec![Some((200, LEASE.to_vec())), Some((200, LEASE.to_vec()))],
    );
    let client = client(&authorities, address, Timeout::Answer.duration());
    let path = "/apis/coordination.k8s.io/v1/namespaces/shop/leases/db";
    assert_eq!(client.get(path).expect("read"), LEASE);
    let request = heard
        .recv_timeout(Timeout::Answer.duration())
        .expect("heard");
    assert!(
        request
            .head
            .starts_with(&format!("GET {path} HTTP/1.1\r\n")),
        "{}",
        request.head
    );
    assert!(
        request
            .head
            .to_ascii_lowercase()
            .contains("accept: application/json"),
        "{}",
        request.head
    );
    assert_eq!(client.replace(path, LEASE).expect("written"), LEASE);
    let request = heard
        .recv_timeout(Timeout::Answer.duration())
        .expect("heard");
    assert!(
        request
            .head
            .starts_with(&format!("PUT {path} HTTP/1.1\r\n")),
        "{}",
        request.head
    );
    assert!(
        request
            .head
            .to_ascii_lowercase()
            .contains("content-type: application/json"),
        "{}",
        request.head
    );
    assert_eq!(request.body, LEASE);
}

/// Verifies: REQ-KUBERNETES-2. Technique: partition. Oracle: specification.
#[test]
fn a_refusal_is_read_as_the_api_s_status_or_known_by_its_code() {
    let authorities = authorities();
    let conflict = br#"{"kind":"Status","apiVersion":"v1","status":"Failure","message":"the object has been modified","reason":"Conflict","code":409}"#;
    let (address, _heard) = serve(
        &authorities,
        vec![
            Some((409, conflict.to_vec())),
            Some((404, b"<html>not found</html>".to_vec())),
        ],
    );
    let client = client(&authorities, address, Timeout::Answer.duration());
    let refused = client.replace("/x", b"{}").expect_err("refused");
    assert!(refused.conflict(), "{refused:?}");
    assert_eq!(
        refused.to_string(),
        "the API server refused: HTTP 409 Conflict: the object has been modified"
    );
    let absent = client.get("/y").expect_err("refused");
    assert!(absent.absent() && !absent.conflict());
    assert_eq!(absent.to_string(), "the API server refused: HTTP 404");
}

/// Verifies: REQ-KUBERNETES-1. Technique: boundary. Oracle: specification.
#[test]
fn an_answer_past_its_bound_in_time_or_size_is_none() {
    let authorities = authorities();
    let longest = usize::try_from(MOST_ANSWERED).expect("a length");
    let (address, _heard) = serve(
        &authorities,
        vec![
            None,
            Some((200, vec![b' '; longest + 1])),
            Some((200, vec![b' '; longest])),
        ],
    );
    let client = client(&authorities, address, Duration::from_millis(500));
    assert!(matches!(client.get("/slow"), Err(Error::Unanswered(_))));
    let client = self::client(&authorities, address, Timeout::Answer.duration());
    assert!(matches!(client.get("/long"), Err(Error::Unread(_))));
    assert_eq!(client.get("/longest").expect("read").len(), longest);
}

/// Verifies: REQ-KUBERNETES-1. Technique: partition. Oracle: specification.
#[test]
fn a_server_another_authority_vouches_for_and_an_authority_that_is_none_are_refused() {
    let authorities = authorities();
    let stranger = self::authorities();
    let (address, _heard) = serve(&stranger, vec![Some((200, LEASE.to_vec()))]);
    let client = client(&authorities, address, Timeout::Answer.duration());
    assert!(matches!(client.get("/x"), Err(Error::Unanswered(_))));
    let refused = Client::new(
        "https://localhost:1",
        "no certificate",
        &certified(&authorities.client),
        Duration::from_secs(1),
    )
    .expect_err("refused");
    assert_eq!(
        refused.to_string(),
        "no client of the API server could be made"
    );
}
