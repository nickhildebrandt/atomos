// SPDX-License-Identifier: Apache-2.0

//! The conversation with a registry, held against one the test stands up
//! itself: HTTPS on the loopback, certified by a key of its own that the
//! client is told to trust, and nothing else does. What a real registry
//! answers is the network tests'; what each answer does to the client is
//! here, where it runs on every build.

#![cfg(test)]

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use openssl::ssl::{SslAcceptor, SslMethod};

use super::{Client, Error, render};
use crate::digest::Digest;
use crate::manifest::{Descriptor, Document};
use crate::reference::{Reference, Version};

/// One request, as the registry heard it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Heard {
    method: String,
    path: String,
    authorization: Option<String>,
}

/// What the registry answers: its status, its headers and its body.
type Answered = (u16, Vec<(&'static str, String)>, Vec<u8>);

/// How the registry answers a request, knowing its own port.
type Answering = dyn Fn(&Heard, u16) -> Answered + Send + Sync;

/// A registry on the loopback, until this is dropped.
struct Registry {
    port: u16,
    pem: String,
    heard: Arc<Mutex<Vec<Heard>>>,
    stop: Arc<AtomicBool>,
    serving: Option<JoinHandle<()>>,
}

impl Registry {
    /// Answering every request as `answer` says, one connection at a time.
    fn start(answer: Box<Answering>) -> Self {
        let (certificate, key) = self_certified();
        let mut acceptor =
            SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).expect("an acceptor");
        acceptor
            .set_certificate(&certificate)
            .expect("its certificate");
        acceptor.set_private_key(&key).expect("its key");
        let acceptor = acceptor.build();
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let heard = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let serving = std::thread::spawn({
            let (heard, stop) = (Arc::clone(&heard), Arc::clone(&stop));
            move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(stream) = stream else { continue };
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                    let Ok(mut tls) = acceptor.accept(stream) else {
                        continue;
                    };
                    let Some(request) = heard_from(&mut tls) else {
                        continue;
                    };
                    heard.lock().expect("the log").push(request.clone());
                    let (status, headers, body) = answer(&request, port);
                    let _ = tls.write_all(&response(&request, status, &headers, &body));
                    let _ = tls.shutdown();
                }
            }
        });
        Self {
            port,
            pem: String::from_utf8(certificate.to_pem().expect("PEM")).expect("text"),
            heard,
            stop,
            serving: Some(serving),
        }
    }

    /// A client of `library/x` on this registry, trusting its key alone.
    fn client(&self) -> Client {
        let reference =
            Reference::parse(&format!("localhost:{}/library/x:latest", self.port)).expect("named");
        let mut client = Client::new(&reference);
        client.agent =
            atomos_https::agent_trusting_only(super::config(true), &self.pem).expect("an agent");
        client
    }

    /// The requests heard so far, by method and path.
    fn heard(&self) -> Vec<String> {
        self.heard
            .lock()
            .expect("the log")
            .iter()
            .map(|heard| format!("{} {}", heard.method, heard.path))
            .collect()
    }

    /// Where its tokens come from.
    fn realm(&self) -> String {
        format!("https://localhost:{}/token", self.port)
    }
}

impl Drop for Registry {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(serving) = self.serving.take() {
            let _ = serving.join();
        }
    }
}

/// A key and a certificate for `localhost`, the certificate its own issuer:
/// the one root the client trusts.
fn self_certified() -> (
    openssl::x509::X509,
    openssl::pkey::PKey<openssl::pkey::Private>,
) {
    use openssl::x509::extension::SubjectAlternativeName;
    let key = openssl::pkey::PKey::generate_ed25519().expect("a key");
    let mut name = openssl::x509::X509NameBuilder::new().expect("a name");
    name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, "localhost")
        .expect("named");
    let name = name.build();
    let mut builder = openssl::x509::X509Builder::new().expect("a builder");
    builder.set_version(2).expect("version 3");
    let serial = openssl::bn::BigNum::from_u32(1)
        .and_then(|number| number.to_asn1_integer())
        .expect("a serial");
    builder.set_serial_number(&serial).expect("its serial");
    builder.set_subject_name(&name).expect("its subject");
    builder.set_issuer_name(&name).expect("its issuer");
    builder.set_pubkey(&key).expect("its key");
    let from = openssl::asn1::Asn1Time::days_from_now(0).expect("now");
    let to = openssl::asn1::Asn1Time::days_from_now(1).expect("tomorrow");
    builder.set_not_before(&from).expect("from");
    builder.set_not_after(&to).expect("to");
    let alternative = SubjectAlternativeName::new()
        .dns("localhost")
        .build(&builder.x509v3_context(None, None))
        .expect("its name");
    builder.append_extension(alternative).expect("named");
    builder
        .sign(&key, openssl::hash::MessageDigest::null())
        .expect("signed");
    (builder.build(), key)
}

/// The request line and the authorization of one request, the rest of its
/// head read past.
fn heard_from(stream: &mut impl std::io::Read) -> Option<Heard> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut words = line.split_whitespace();
    let (method, path) = (words.next()?.to_owned(), words.next()?.to_owned());
    let mut authorization = None;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).ok()? == 0 || header.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':')
            && name.eq_ignore_ascii_case("authorization")
        {
            authorization = Some(value.trim().to_owned());
        }
    }
    Some(Heard {
        method,
        path,
        authorization,
    })
}

/// An answer as it goes on the wire, the connection closed after it: a
/// `HEAD` with the length of what a `GET` would have, and no body.
fn response(heard: &Heard, status: u16, headers: &[(&str, String)], body: &[u8]) -> Vec<u8> {
    use std::fmt::Write as _;
    let mut out = format!("HTTP/1.1 {status} Said\r\nConnection: close\r\n");
    for (name, value) in headers {
        let _ = write!(out, "{name}: {value}\r\n");
    }
    if !headers.iter().any(|(name, _)| *name == "Content-Length") {
        let _ = write!(out, "Content-Length: {}\r\n", body.len());
    }
    out.push_str("\r\n");
    let mut out = out.into_bytes();
    if heard.method != "HEAD" {
        out.extend_from_slice(body);
    }
    out
}

const MANIFEST_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

/// An image manifest of no layers.
fn manifest() -> Vec<u8> {
    format!(
        r#"{{"schemaVersion":2,"mediaType":"{MANIFEST_TYPE}","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:{}","size":2}},"layers":[]}}"#,
        "0".repeat(64)
    )
    .into_bytes()
}

const BLOB: &[u8] = b"a layer, as far as anybody here knows";

/// A registry as Docker Hub's: a request without the token is told where to
/// get one -- its own `/token`, which gives `t0ken` -- and a request with it
/// gets the manifest, by tag or by digest, or the blob.
fn guarded(heard: &Heard, port: u16) -> Answered {
    let manifest = manifest();
    let named = render(&openssl::sha::sha256(&manifest));
    let blob = render(&openssl::sha::sha256(BLOB));
    if heard.path.starts_with("/token") {
        return (200, Vec::new(), br#"{"token":"t0ken"}"#.to_vec());
    }
    if heard.authorization.as_deref() != Some("Bearer t0ken") {
        let challenge = format!(
            r#"Bearer realm="https://localhost:{port}/token",service="test",scope="repository:library/x:pull""#
        );
        return (401, vec![("WWW-Authenticate", challenge)], Vec::new());
    }
    let path = heard.path.as_str();
    if path == "/v2/library/x/manifests/latest"
        || path == format!("/v2/library/x/manifests/{named}")
    {
        let headers = vec![
            ("Content-Type", format!("{MANIFEST_TYPE}; charset=utf-8")),
            ("Docker-Content-Digest", named),
        ];
        return (200, headers, manifest);
    }
    if path == format!("/v2/library/x/blobs/{blob}") {
        return (200, Vec::new(), BLOB.to_vec());
    }
    (
        404,
        Vec::new(),
        br#"{"errors":[{"code":"NOT_FOUND"}]}"#.to_vec(),
    )
}

#[test]
fn a_registry_that_asks_for_a_token_is_given_one_and_serves_what_it_names() {
    let registry = Registry::start(Box::new(guarded));
    let mut client = registry.client();
    assert!(format!("{client:?}").contains("authenticated: false"));
    let manifest = manifest();
    let named = render(&openssl::sha::sha256(&manifest));

    // Asked without the token, told where it is, asked again with it.
    let (document, digest, body) = client
        .document(&Version::Tag("latest".to_owned()))
        .expect("the manifest");
    assert!(matches!(document, Document::Manifest(_)));
    assert_eq!(
        (digest.as_str(), body.as_slice()),
        (named.as_str(), &manifest[..])
    );
    assert_eq!(
        registry.heard(),
        [
            "GET /v2/library/x/manifests/latest",
            "GET /token?scope=repository:library/x:pull&service=test",
            "GET /v2/library/x/manifests/latest",
        ]
    );
    assert!(
        client
            .token_source()
            .is_some_and(|source| source.starts_with(&registry.realm()))
    );
    // The token is held, and never shown.
    let shown = format!("{client:?}");
    assert!(
        shown.contains("authenticated: true") && !shown.contains("t0ken"),
        "{shown}"
    );

    // What the tag names, asked without fetching it: its digest, its type
    // without parameters, and its length.
    let entry = client.named("latest").expect("asked").expect("said");
    assert_eq!(
        entry,
        Descriptor {
            media_type: MANIFEST_TYPE.to_owned(),
            digest: named.clone(),
            size: manifest.len() as u64,
            platform: None,
        }
    );
    // By digest, held to it; as an index's entry; and a blob.
    client
        .document(&Version::Digest(named.clone()))
        .expect("by digest");
    assert_eq!(client.manifest(&entry).expect("the entry"), manifest);
    let blob = Digest::parse(&render(&openssl::sha::sha256(BLOB))).expect("a digest");
    assert_eq!(
        client.blob(&blob, BLOB.len() as u64).expect("the blob"),
        BLOB
    );
    // A blob the registry does not have: said with what it said.
    let missing = Digest::parse(&format!("sha256:{}", "1".repeat(64))).expect("a digest");
    let error = client.blob(&missing, 1000).expect_err("not there");
    assert!(
        matches!(&error, Error::Status { status: 404, detail, .. } if detail.contains("NOT_FOUND")),
        "{error:?}"
    );
}

#[test]
fn a_client_told_where_tokens_come_from_asks_there_first_and_elsewhere_if_it_moved() {
    let registry = Registry::start(Box::new(guarded));
    let mut client = registry.client().tokens_from(registry.realm());
    client
        .document(&Version::Tag("latest".to_owned()))
        .expect("the manifest");
    assert_eq!(
        registry.heard(),
        ["GET /token", "GET /v2/library/x/manifests/latest"]
    );

    // An address that gives no token any more: asked, and the registry's
    // refusal says where to ask instead.
    let registry = Registry::start(Box::new(guarded));
    let moved = format!("https://localhost:{}/moved", registry.port);
    let mut client = registry.client().tokens_from(moved);
    client
        .document(&Version::Tag("latest".to_owned()))
        .expect("the manifest");
    assert_eq!(
        registry.heard(),
        [
            "GET /moved",
            "GET /v2/library/x/manifests/latest",
            "GET /token?scope=repository:library/x:pull&service=test",
            "GET /v2/library/x/manifests/latest",
        ]
    );
}

/// What `client` says when asked for the manifest `library/x:latest`.
fn asked(registry: &Registry) -> Result<(Document, String, Vec<u8>), Error> {
    registry
        .client()
        .document(&Version::Tag("latest".to_owned()))
}

/// [`guarded`], but for what its token endpoint answers: `token`.
fn tokens(token: (u16, &'static [u8])) -> Box<Answering> {
    Box::new(move |heard: &Heard, port: u16| {
        if heard.path.starts_with("/token") {
            (token.0, Vec::new(), token.1.to_vec())
        } else {
            guarded(heard, port)
        }
    })
}

#[test]
fn what_a_token_endpoint_says_wrong_is_said_and_both_spellings_are_taken() {
    let refused = asked(&Registry::start(tokens((500, b""))));
    assert!(
        matches!(&refused, Err(Error::Status { status: 500, .. })),
        "{refused:?}"
    );
    for (body, said) in [
        (&b"not json"[..], "not a token"),
        (&b"{}"[..], "carries no token"),
    ] {
        let answer = asked(&Registry::start(tokens((200, body))));
        assert!(
            matches!(&answer, Err(Error::Status { detail, .. }) if detail.contains(said)),
            "{answer:?}"
        );
    }
    // Docker Hub's own spelling.
    asked(&Registry::start(tokens((
        200,
        br#"{"access_token":"t0ken"}"#,
    ))))
    .expect("the manifest");
}

#[test]
fn a_registry_that_refuses_without_saying_how_or_why_is_said_to() {
    // No challenge to follow.
    let bare = asked(&Registry::start(Box::new(|_: &Heard, _: u16| {
        (401, Vec::new(), Vec::new())
    })));
    assert!(
        matches!(&bare, Err(Error::Unauthenticated { header, .. }) if header.is_empty()),
        "{bare:?}"
    );
    // A failure with nothing said: said as the status alone.
    let silent = asked(&Registry::start(Box::new(|_: &Heard, _: u16| {
        (500, Vec::new(), Vec::new())
    })));
    assert!(
        matches!(&silent, Err(Error::Status { status: 500, detail, .. }) if detail.is_empty()),
        "{silent:?}"
    );
    // A tag the registry names with no digest, or one that is none: not
    // said, and asked for as before.
    for digest in [None, Some("md5:nothing")] {
        let registry = Registry::start(Box::new(move |_: &Heard, _: u16| {
            let headers =
                digest.map_or_default(|digest| vec![("Docker-Content-Digest", digest.to_owned())]);
            (200, headers, Vec::new())
        }));
        assert_eq!(registry.client().named("latest").expect("asked"), None);
    }
}

#[test]
fn a_host_is_looked_up_once_for_as_long_as_the_client_lasts() {
    // The archive's agent, over plain HTTP: asked twice, the second time from
    // what the first found.
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = listener.local_addr().expect("its address").port();
    let serving = std::thread::spawn(move || {
        for stream in listener.incoming().take(2) {
            let mut stream = stream.expect("a connection");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = heard_from(&mut stream);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    let agent = super::archive_agent();
    for _ in 0..2 {
        let answer = agent
            .get(&format!("http://localhost:{port}/"))
            .call()
            .expect("an answer");
        assert_eq!(answer.status().as_u16(), 200);
    }
    serving.join().expect("served");
}

/// A registry that asks for no token and answers every manifest with `size`
/// bytes: the manifest, and after it the spaces JSON allows there.
fn padded(size: usize) -> Box<Answering> {
    Box::new(move |heard: &Heard, _: u16| {
        if !heard.path.starts_with("/v2/library/x/manifests/") {
            return (404, Vec::new(), Vec::new());
        }
        let mut body = manifest();
        body.resize(size, b' ');
        (200, vec![("Content-Type", MANIFEST_TYPE.to_owned())], body)
    })
}

#[test]
fn a_manifest_is_read_up_to_four_mebibytes_and_not_past() {
    // Larger than any manifest is, and still one: read.
    let within = asked(&Registry::start(padded(2 << 20)));
    assert!(within.is_ok(), "{within:?}");
    // One byte past the limit: refused while it comes.
    let past = asked(&Registry::start(padded((4 << 20) + 1)));
    assert!(matches!(past, Err(Error::Request { .. })), "{past:?}");
}

#[test]
fn a_body_past_what_was_declared_and_a_registry_gone_are_no_answers() {
    let registry = Registry::start(Box::new(guarded));
    let mut client = registry.client();
    client
        .document(&Version::Tag("latest".to_owned()))
        .expect("the manifest");
    // More than the manifest said the blob is: refused while it comes.
    let blob = Digest::parse(&render(&openssl::sha::sha256(BLOB))).expect("a digest");
    let longer = client.blob(&blob, 3).expect_err("longer than said");
    assert!(matches!(longer, Error::Request { .. }), "{longer:?}");
    // The registry gone: nothing answers where it was.
    drop(registry);
    let gone = client
        .document(&Version::Tag("latest".to_owned()))
        .expect_err("nobody there");
    assert!(matches!(gone, Error::Request { .. }), "{gone:?}");
}
