// SPDX-License-Identifier: Apache-2.0

//! The client against an API server of the test's on the loopback, asked
//! by the policy of the program that reaches a cluster's API servers today
//! (`atomos_http_agent::policy::CLUSTER`), as it is: mutual TLS -- the client
//! trusting the servers' authority alone and presenting a certificate the
//! cluster's clients' authority issued it as a user of its own
//! (`Cluster::user`), which the server asks every client for -- an object
//! read, one written over the version it names, a refusal read as the
//! API's `Status`, and every answer bounded.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, SystemTime};

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_cryptography::tls::{self, Server, Uninterrupted};
use atomos_http_agent::policy;
use atomos_kubernetes::object::{Name, Namespace};
use atomos_kubernetes::secret::{self, Applied, Key};
use atomos_kubernetes::{Client, Error, FIELD_MANAGER, MOST_ANSWERED, MOST_WIPED};
use atomos_testkit::timeout::Timeout;
use atomos_vault::authority::{Cluster, ClusterFile, Issued, Root};

/// A request as the test's server heard it: its head and its body.
#[derive(Debug)]
struct Heard {
    head: String,
    body: Vec<u8>,
}

/// The test's authorities and the certificates they issued: the API
/// server's by an authority of the test's, the client's by a cluster's
/// clients' authority.
struct Authorities {
    servers: String,
    server: Issued,
    clients: String,
    client: tls::Certified,
}

fn authorities() -> Authorities {
    let now = SystemTime::now();
    let root = Root::made("lab", "localhost", now).expect("a root");
    let cluster = Cluster::made("lab", now).expect("a cluster's authorities");
    let clients = cluster
        .files()
        .find(|(file, _)| *file == ClusterFile::ClientCertificate)
        .map(|(_, pem)| pem.expose_secret().to_owned())
        .expect("the clients' authority");
    Authorities {
        servers: root.certificate().expect("its certificate"),
        server: root
            .servers(now)
            .and_then(|servers| servers.server(&["localhost"], now))
            .expect("the server's"),
        clients,
        client: certified(&cluster),
    }
}

/// A certificate and key the cluster's clients' authority issues the
/// program `de.ts13.atomos.KubernetesTest` as a user of its own, read as a
/// program reads its credential.
fn certified(cluster: &Cluster) -> tls::Certified {
    let user = cluster
        .user(atomos_namespace::name!("KubernetesTest"), SystemTime::now())
        .expect("issued");
    let pem = atomos_secret::bytes(user.expose_secret().as_bytes());
    tls::Certified::read(pem.expose_secret(), &pem).expect("certified")
}

/// A server presenting `server`'s certificate and asking every client for
/// one the authority `clients` issued, answering each connection's one
/// request with the next of `answers` -- a status and a body -- or holding
/// it unanswered where the answer is `None`; what it heard sent back.
fn serve(
    server: &Issued,
    clients: &str,
    answers: Vec<Option<(u16, Vec<u8>)>>,
) -> (SocketAddr, Receiver<Heard>) {
    serve_saying(server, clients, "", answers)
}

/// [`serve`], each answer's head saying `said` too: header lines, each
/// ending in CRLF.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn serve_saying(
    server: &Issued,
    clients: &str,
    said: &'static str,
    answers: Vec<Option<(u16, Vec<u8>)>>,
) -> (SocketAddr, Receiver<Heard>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
    let address = listener.local_addr().expect("its port");
    let server = Server::presenting_and_asking(
        server.certificate().as_bytes(),
        server.key().expose_secret().as_bytes(),
        clients.as_bytes(),
        unchecked(),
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
                "HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\n{said}\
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

/// Nothing judged by revocation: every authority of these tests is the
/// test's own.
fn unchecked() -> Checked {
    Checked::Not(Unchecked::TestAuthority)
}

fn client(authorities: &Authorities, address: SocketAddr) -> Client {
    Client::new(
        policy::CLUSTER,
        &format!("https://localhost:{}/", address.port()),
        &authorities.servers,
        &authorities.client,
        unchecked(),
    )
    .expect("a client")
}

const LEASE: &[u8] = br#"{"kind":"Lease","apiVersion":"coordination.k8s.io/v1","metadata":{"name":"db","namespace":"shop","resourceVersion":"8"}}"#;

/// Verifies: REQ-KUBERNETES-1, REQ-KUBERNETES-7. Technique: scenario.
/// Oracle: specification (Kubernetes' API conventions: `GET` and `PUT` of
/// JSON).
#[test]
fn an_object_is_read_and_written_over_mutual_tls_with_the_api_s_media_type() {
    let authorities = authorities();
    let (address, heard) = serve(
        &authorities.server,
        &authorities.clients,
        vec![Some((200, LEASE.to_vec())), Some((200, LEASE.to_vec()))],
    );
    let client = client(&authorities, address);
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

/// Verifies: REQ-KUBERNETES-2. Technique: partition -- a refusal whose
/// body is a `Status`, and one whose body is none. Oracle: specification
/// (Kubernetes' API conventions, the `Status` kind).
#[test]
fn a_refusal_is_read_as_the_api_s_status_or_known_by_its_code() {
    let authorities = authorities();
    let conflict = br#"{"kind":"Status","apiVersion":"v1","status":"Failure","message":"the object has been modified","reason":"Conflict","code":409}"#;
    let (address, _heard) = serve(
        &authorities.server,
        &authorities.clients,
        vec![
            Some((409, conflict.to_vec())),
            Some((404, b"<html>not found</html>".to_vec())),
            Some((307, Vec::new())),
        ],
    );
    let client = client(&authorities, address);
    let refused = client.replace("/x", b"{}").expect_err("refused");
    assert!(refused.conflict(), "{refused:?}");
    assert_eq!(
        refused.to_string(),
        "the API server refused: HTTP 409 Conflict: the object has been modified"
    );
    let absent = client.get("/y").expect_err("refused");
    assert!(absent.absent() && !absent.conflict());
    assert_eq!(absent.to_string(), "the API server refused: HTTP 404");
    // A redirect is not followed: it is an answer that is no success.
    let redirected = client.get("/z").expect_err("refused");
    assert_eq!(redirected.to_string(), "the API server refused: HTTP 307");
}

/// Verifies: REQ-KUBERNETES-1, REQ-KUBERNETES-8. Technique: boundary -- an
/// answer that never comes within the policy's deadline, a body one byte
/// past [`MOST_ANSWERED`] and one exactly as long; and one byte past
/// [`MOST_WIPED`] on an apply's answer and on a refusal's body, which are
/// read in place into secret memory. Oracle: specification.
#[test]
fn an_answer_past_its_bound_in_time_or_size_is_none() {
    let authorities = authorities();
    let longest = usize::try_from(MOST_ANSWERED).expect("a length");
    let (address, _heard) = serve(
        &authorities.server,
        &authorities.clients,
        vec![
            None,
            Some((200, vec![b' '; longest + 1])),
            Some((200, vec![b' '; longest])),
            Some((200, vec![b' '; MOST_WIPED + 1])),
            Some((404, vec![b' '; MOST_WIPED + 1])),
        ],
    );
    let client = client(&authorities, address);
    assert!(matches!(client.get("/slow"), Err(Error::Unanswered(_))));
    assert!(matches!(client.get("/long"), Err(Error::Unread(_))));
    assert_eq!(client.get("/longest").expect("read").len(), longest);
    let (namespace, name) = names();
    let applied = Applied::new(
        namespace.clone(),
        name.clone(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    )
    .expect("within the API's bound");
    assert!(matches!(
        client.apply_secret(&applied),
        Err(Error::Unread(_))
    ));
    assert!(matches!(
        client.delete_secret(&namespace, &name),
        Err(Error::Unread(_))
    ));
}

/// Verifies: REQ-KUBERNETES-1, REQ-KUBERNETES-7. Technique: partition --
/// a server another authority vouches for, a client whose certificate
/// another cluster's clients' authority issued, an authority that is no
/// certificate, and a policy that would take plain HTTP or follow a
/// redirect. Oracle: specification.
#[test]
fn a_server_or_a_client_another_authority_vouches_for_and_an_unfit_policy_are_refused() {
    let authorities = authorities();
    let stranger = self::authorities();
    // A server that would take the client, certified by another authority
    // than the one the client trusts: the client refuses it.
    let (address, heard) = serve(
        &stranger.server,
        &authorities.clients,
        vec![Some((200, LEASE.to_vec()))],
    );
    let client = client(&authorities, address);
    let refused = client.get("/x").expect_err("refused");
    // The client's own verdict on the server's chain, in OpenSSL's words:
    // no root it trusts issued it.
    let verdict = match &refused {
        Error::Unanswered(atomos_http_agent::Failure::Connection { cause, .. }) => {
            Some(cause.to_string())
        }
        _ => None,
    };
    assert_eq!(
        verdict.as_deref(),
        Some(
            "TLS with localhost: certificate verify failed: unable to get local issuer \
             certificate"
        ),
        "{refused:?}"
    );
    assert!(heard.try_recv().is_err(), "the server heard a request");
    // The server asks for the cluster's clients alone: a user another
    // cluster's authority issued is refused at the handshake.
    let (address, _heard) = serve(
        &authorities.server,
        &authorities.clients,
        vec![Some((200, LEASE.to_vec()))],
    );
    let foreign = Client::new(
        policy::CLUSTER,
        &format!("https://localhost:{}", address.port()),
        &authorities.servers,
        &stranger.client,
        unchecked(),
    )
    .expect("a client");
    assert!(matches!(foreign.get("/x"), Err(Error::Unanswered(_))));
    let refused = Client::new(
        policy::CLUSTER,
        "https://localhost:1",
        "no certificate",
        &authorities.client,
        unchecked(),
    )
    .expect_err("refused");
    assert_eq!(
        refused.to_string(),
        "no client of the API server could be made"
    );
    for (unfit, program) in [
        (policy::LOCATION, "atomos-location"),
        (policy::LINKED_SCANNER, "atomos-scand"),
    ] {
        let refused = Client::new(
            unfit,
            "https://localhost:1",
            &authorities.servers,
            &authorities.client,
            unchecked(),
        )
        .expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!("the policy of {program} would take plain HTTP or follow a redirect")
        );
    }
}

const SECRET: &[u8] = br#"{"kind":"Secret","apiVersion":"v1","metadata":{"name":"shop-secrets","namespace":"shop","resourceVersion":"812","labels":{"app.kubernetes.io/managed-by":"atomos"},"annotations":{"atomos.ts13.de/generation":"3"}},"data":{"token":"aHVudGVyMg=="},"type":"Opaque"}"#;

fn names() -> (Namespace, Name) {
    (
        Namespace::read("shop").expect("a namespace"),
        Name::read("shop-secrets").expect("a name"),
    )
}

/// Verifies: REQ-KUBERNETES-8. Technique: scenario. Oracle: specification
/// (Kubernetes' server-side apply: a `PATCH` of the type
/// `application/apply-patch+yaml`, its manager named by `fieldManager`,
/// `force` not asked; a `DELETE` of the object's path).
#[test]
fn a_secret_is_applied_as_atomos_never_forced_and_deleted_by_its_name() {
    let authorities = authorities();
    let (address, heard) = serve(
        &authorities.server,
        &authorities.clients,
        vec![
            Some((201, SECRET.to_vec())),
            Some((200, SECRET.to_vec())),
            Some((
                404,
                br#"{"kind":"Status","code":404,"reason":"NotFound"}"#.to_vec(),
            )),
            Some((200, LEASE.to_vec())),
        ],
    );
    let client = client(&authorities, address);
    let (namespace, name) = names();
    let applied = Applied::new(
        namespace.clone(),
        name.clone(),
        BTreeMap::from([(
            "app.kubernetes.io/managed-by".to_owned(),
            "atomos".to_owned(),
        )]),
        BTreeMap::from([("atomos.ts13.de/generation".to_owned(), "3".to_owned())]),
        BTreeMap::from([(
            Key::read("token").expect("a key"),
            atomos_secret::bytes(b"hunter2"),
        )]),
    )
    .expect("within the API's bound");
    let secret = client.apply_secret(&applied).expect("applied");
    assert_eq!(secret.name(), &name);
    assert_eq!(
        secret.keys().iter().map(Key::as_str).collect::<Vec<_>>(),
        ["token"]
    );
    let request = heard
        .recv_timeout(Timeout::Answer.duration())
        .expect("heard");
    // The manager every apply of atomos's names, as the brief of M5.37
    // states it.
    assert_eq!(FIELD_MANAGER, "atomos");
    assert!(
        request.head.starts_with(&format!(
            "PATCH /api/v1/namespaces/shop/secrets/shop-secrets?fieldManager={FIELD_MANAGER} \
             HTTP/1.1\r\n"
        )),
        "{}",
        request.head
    );
    assert!(
        request
            .head
            .to_ascii_lowercase()
            .contains("\r\ncontent-type: application/apply-patch+yaml\r\n"),
        "{}",
        request.head
    );
    assert_eq!(request.body, applied.body().expose_secret());
    client.delete_secret(&namespace, &name).expect("deleted");
    let request = heard
        .recv_timeout(Timeout::Answer.duration())
        .expect("heard");
    assert!(
        request.head.starts_with(&format!(
            "DELETE {} HTTP/1.1\r\n",
            secret::path(&namespace, &name)
        )),
        "{}",
        request.head
    );
    let absent = client
        .delete_secret(&namespace, &name)
        .expect_err("refused");
    assert!(absent.absent(), "{absent:?}");
    // An answer to an apply that is no Secret is said so.
    let misread = client.apply_secret(&applied).expect_err("misread");
    assert_eq!(misread.to_string(), "the API server's answer is no Secret");
    assert!(matches!(misread, Error::Misread(_)));
}

/// Verifies: REQ-KUBERNETES-9. Technique: partition -- a refusal whose
/// `Retry-After` and `Status` ask for a wait, one whose header alone asks,
/// one that asks for none. Oracle: specification (Kubernetes' API
/// conventions: a 429 and a 503 say the wait in `Retry-After`; RFC 9110
/// 10.2.3).
#[test]
fn a_refusal_carries_the_wait_its_server_asks_for() {
    let authorities = authorities();
    let throttled = br#"{"kind":"Status","code":429,"reason":"TooManyRequests","details":{"retryAfterSeconds":5}}"#;
    let (address, _heard) = serve_saying(
        &authorities.server,
        &authorities.clients,
        "Retry-After: 2\r\n",
        vec![
            Some((429, throttled.to_vec())),
            Some((503, b"<html>unavailable</html>".to_vec())),
        ],
    );
    let client = client(&authorities, address);
    let refused = client.get("/x").expect_err("refused");
    assert_eq!(refused.retry_after(), Some(Duration::from_secs(2)));
    assert_eq!(
        refused.to_string(),
        "the API server refused: HTTP 429 TooManyRequests (asked again after 2 s)"
    );
    let unavailable = client.get("/y").expect_err("refused");
    assert_eq!(unavailable.retry_after(), Some(Duration::from_secs(2)));
    let (address, _heard) = serve(
        &authorities.server,
        &authorities.clients,
        vec![Some((429, throttled.to_vec())), Some((404, Vec::new()))],
    );
    let client = self::client(&authorities, address);
    assert_eq!(
        client.get("/x").expect_err("refused").retry_after(),
        Some(Duration::from_secs(5))
    );
    assert_eq!(client.get("/y").expect_err("refused").retry_after(), None);
}
