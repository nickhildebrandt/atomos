// SPDX-License-Identifier: Apache-2.0

//! The two requests made over HTTP -- the dyndns2 update and the question
//! for the public address -- asked of a server on the loopback that answers
//! as a provider does: what the request carries, and what each answer
//! makes of it. Plain HTTP here, which the configuration check refuses for
//! a real provider and the program's own client too; its TLS is
//! `atomos-https`'s, on the machine's trust store, tested there.

use std::net::{Ipv4Addr, TcpListener};
use std::time::Duration;

use atomos_dyndns::dyndns2::{self, LATER, Outcome};
use atomos_dyndns::{address, service};
use atomos_http::{Request, Version};
use atomos_testkit::http::{Answer, Asked, Origin, Server, Settings};
use atomos_testkit::timeout::Timeout;

const DOMAIN: &str = "office.example.com";
const ADDRESS: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

/// A server on the loopback that answers every request with `status` and
/// `body`, as a provider does: its base address, and the server, which
/// keeps what it heard.
fn serve_http(status: u16, body: impl AsRef<[u8]>) -> (String, Server<impl Origin>) {
    let body = body.as_ref().to_vec();
    let server = Server::start(
        move |_: &Asked<'_>| {
            Answer::new(status)
                .with("Content-Type", "text/plain")
                .with_body(body.clone())
        },
        Settings::closing("the provider"),
    );
    (format!("http://{}", server.address()), server)
}

/// The one request `server` heard, its head read by the one reader of
/// HTTP/1.1's heads.
fn heard(server: &Server<impl Origin>) -> Request {
    server.record(|record| {
        assert_eq!(record.exchanges.len(), 1, "{record:?}");
        record.exchanges[0].request.clone()
    })
}

fn agent() -> ureq::Agent {
    atomos_https::agent(
        ureq::Agent::config_builder().timeout_global(Some(Timeout::Answer.duration())),
    )
}

#[test]
fn the_update_carries_the_domain_the_address_and_the_account() {
    let (base, served) = serve_http(200, "good 203.0.113.7\n");
    let outcome = dyndns2::send(
        &agent(),
        &format!("{base}/nic/update"),
        ("office", "pass:word"),
        DOMAIN,
        ADDRESS,
    );
    let request = heard(&served);
    assert_eq!(
        outcome.map_err(|error| error.to_string()),
        Ok(Outcome::Kept)
    );
    assert_eq!(
        (request.method(), request.target(), request.version()),
        (
            "GET",
            "/nic/update?hostname=office.example.com&myip=203.0.113.7",
            Version::Http11
        )
    );
    let header = |name: &str| {
        request
            .fields()
            .text(name)
            .unwrap_or_else(|| panic!("no {name} in {request:?}"))
    };
    // "office:pass:word": Basic splits at the first colon, so a colon in the
    // password is the password's.
    assert_eq!(header("Authorization"), "Basic b2ZmaWNlOnBhc3M6d29yZA==");
    assert_eq!(header("User-Agent"), atomos_dyndns::USER_AGENT);
    assert!(atomos_dyndns::USER_AGENT.starts_with("atomos atomos-dyndns/"));
}

#[test]
fn each_answer_of_the_provider_is_read_as_it_means() {
    for (status, body, expected) in [
        (200, "nochg 203.0.113.7", Outcome::Unchanged),
        (
            200,
            "badauth",
            Outcome::Stop("badauth: the account and password are not one the provider knows"),
        ),
        (
            401,
            "",
            Outcome::Stop("HTTP 401: the account and password are not one the provider knows"),
        ),
        (
            200,
            "911",
            Outcome::Later(LATER, "911: the provider has a problem of its own"),
        ),
        (
            429,
            "",
            Outcome::Later(LATER, "HTTP 429: the provider asks to be asked less often"),
        ),
    ] {
        let (base, served) = serve_http(status, body);
        let outcome = dyndns2::send(&agent(), &base, ("office", "secret"), DOMAIN, ADDRESS);
        heard(&served);
        assert_eq!(
            outcome.map_err(|error| error.to_string()),
            Ok(expected),
            "{status} {body:?}"
        );
    }
}

#[test]
fn a_provider_that_fails_is_asked_again_rather_than_obeyed() {
    let (base, served) = serve_http(503, "busy");
    let outcome = dyndns2::send(&agent(), &base, ("office", "secret"), DOMAIN, ADDRESS);
    heard(&served);
    let why = outcome
        .expect_err("an error, which is asked again a minute later")
        .to_string();
    assert!(why.contains("503"), "{why}");
}

#[test]
fn the_address_is_the_body_alone_and_nothing_else() {
    let (base, served) = serve_http(200, "203.0.113.7\n");
    assert_eq!(
        service::asked(&agent(), &base).map_err(|error| error.to_string()),
        Ok(ADDRESS)
    );
    let request = heard(&served);
    assert_eq!(
        request.fields().text("User-Agent"),
        Some(atomos_dyndns::USER_AGENT),
        "{request:?}"
    );

    for body in ["<html>203.0.113.7</html>", "2001:db8::1", ""] {
        let (base, served) = serve_http(200, body);
        let why = service::asked(&agent(), &base)
            .expect_err("no address")
            .to_string();
        heard(&served);
        assert!(why.contains("no IPv4 address"), "{body:?}: {why}");
    }
}

#[test]
fn an_answer_longer_than_any_is_refused_and_where_it_came_from_said() {
    // Read to a bound, as an answer is a line: one past it is no answer of
    // a provider's, nor an address.
    // Boundary: each fetcher's bound, and a byte past it.
    let longest = "x".repeat(4096);
    let (base, served) = serve_http(200, &longest);
    let kept = dyndns2::send(&agent(), &base, ("office", "secret"), DOMAIN, ADDRESS);
    heard(&served);
    assert!(
        kept.is_ok(),
        "{:?}",
        kept.map_err(|error| atomos_error::said(&error))
    );
    let long = "x".repeat(4097);
    let (base, served) = serve_http(200, &long);
    let why = atomos_error::said(
        &dyndns2::send(&agent(), &base, ("office", "secret"), DOMAIN, ADDRESS)
            .expect_err("too long"),
    );
    heard(&served);
    assert_eq!(
        why,
        format!("reading what {base} answered: the answer is longer than the 4096 bytes it may be")
    );
    let longest = "x".repeat(1024);
    let (base, served) = serve_http(200, &longest);
    let why = service::asked(&agent(), &base)
        .expect_err("no address")
        .to_string();
    heard(&served);
    assert!(why.contains("no IPv4 address"), "{why}");
    let long = "x".repeat(1025);
    let (base, served) = serve_http(200, &long);
    let why = atomos_error::said(&service::asked(&agent(), &base).expect_err("too long"));
    heard(&served);
    assert_eq!(
        why,
        format!("reading what {base} answered: the answer is longer than the 1024 bytes it may be")
    );
}

#[test]
fn an_answer_that_is_no_text_is_refused_and_never_read_as_one() {
    // Partition: a provider's answer and an address, each with a byte in it
    // that no UTF-8 text has. Read as text past that byte, the first would
    // be the update taken and the second some other refusal.
    let (base, served) = serve_http(200, b"good 203.0.113.7\xff");
    let why = atomos_error::said(
        &dyndns2::send(&agent(), &base, ("office", "secret"), DOMAIN, ADDRESS)
            .expect_err("no text"),
    );
    heard(&served);
    assert_eq!(
        why,
        format!("{base} answered something that is no UTF-8 text")
    );
    let (base, served) = serve_http(200, b"203.0.113.7\xff\n");
    let why = atomos_error::said(&service::asked(&agent(), &base).expect_err("no text"));
    heard(&served);
    assert_eq!(
        why,
        format!("{base} answered something that is no UTF-8 text")
    );
}

#[test]
fn a_server_that_is_not_there_is_said_by_its_address() {
    // The local end of a connection the test holds: nothing listens on its
    // port, so asking it is refused, and nothing else can take the port
    // while the connection lasts -- one bound and let go is free for a test
    // beside this one to take at once, which then answers.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
    let held = std::net::TcpStream::connect(listener.local_addr().expect("its address"))
        .expect("a connection");
    let base = format!("http://{}", held.local_addr().expect("its end"));
    let why = service::asked(&agent(), &base)
        .expect_err("nobody there")
        .to_string();
    assert!(why.starts_with(&format!("asking {base}: ")), "{why}");
}

#[test]
fn the_loopback_s_address_is_the_kernel_s_answer() {
    assert_eq!(
        address::of_interface("lo").expect("the kernel answers"),
        [Ipv4Addr::LOCALHOST]
    );
    assert_eq!(
        address::of_interface("no-such-link").expect("the kernel answers"),
        Vec::<Ipv4Addr>::new()
    );
}

#[test]
fn a_watch_returns_when_its_patience_is_spent() {
    let watch = address::Watch::new().expect("listening");
    let started = std::time::Instant::now();
    watch.wait(Duration::from_millis(200)).expect("waited");
    assert!(started.elapsed() < Duration::from_secs(10));
}
