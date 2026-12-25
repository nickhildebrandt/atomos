// SPDX-License-Identifier: Apache-2.0

//! The two requests made over HTTP -- the dyndns2 update and the question
//! for the public address -- asked of a server on the loopback that answers
//! as a provider does: what the request carries, and what each answer
//! makes of it. Plain HTTP here, which the configuration check refuses for
//! a real provider and the program's own client too; its TLS is
//! `atomos-https`'s, on the machine's trust store, tested there.

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;
use atomos_dyndns::address;
use atomos_dyndns::dyndns2::{self, LATER, Outcome};
use atomos_testkit::timeout::Timeout;

const DOMAIN: &str = "office.example.com";
const ADDRESS: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

/// A server that answers one request with `status` and `body`, and hands
/// back the request's head.
fn serve_http(
    status: &'static str,
    body: impl AsRef<[u8]> + Send + 'static,
) -> (String, JoinHandle<String>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
    let port = listener.local_addr().expect("its address").port();
    let handle = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("a client");
        let mut stream = Uninterrupted::new(stream, Timeout::Answer.duration());
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).expect("the request");
            head.push(byte[0]);
        }
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n",
            body.as_ref().len()
        )
        .expect("answered");
        stream.write_all(body.as_ref()).expect("its body");
        String::from_utf8(head).expect("text")
    });
    (format!("http://{}:{port}", Ipv4Addr::LOCALHOST), handle)
}

fn agent() -> ureq::Agent {
    atomos_https::agent(
        ureq::Agent::config_builder().timeout_global(Some(Timeout::Answer.duration())),
    )
}

#[test]
fn the_update_carries_the_domain_the_address_and_the_account() {
    let (base, served) = serve_http("200 OK", "good 203.0.113.7\n");
    let outcome = dyndns2::send(
        &agent(),
        &format!("{base}/nic/update"),
        ("office", "pass:word"),
        DOMAIN,
        ADDRESS,
    );
    let head = served.join().expect("served");
    assert_eq!(
        outcome.map_err(|error| error.to_string()),
        Ok(Outcome::Kept)
    );
    let lines: Vec<&str> = head.lines().collect();
    assert_eq!(
        lines[0],
        "GET /nic/update?hostname=office.example.com&myip=203.0.113.7 HTTP/1.1"
    );
    let header = |name: &str| {
        lines
            .iter()
            .find_map(|line| {
                let (said, value) = line.split_once(": ")?;
                said.eq_ignore_ascii_case(name).then_some(value)
            })
            .unwrap_or_else(|| panic!("no {name} in {head}"))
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
        ("200 OK", "nochg 203.0.113.7", Outcome::Unchanged),
        (
            "200 OK",
            "badauth",
            Outcome::Stop("badauth: the account and password are not one the provider knows"),
        ),
        (
            "401 Unauthorized",
            "",
            Outcome::Stop("HTTP 401: the account and password are not one the provider knows"),
        ),
        (
            "200 OK",
            "911",
            Outcome::Later(LATER, "911: the provider has a problem of its own"),
        ),
        (
            "429 Too Many Requests",
            "",
            Outcome::Later(LATER, "HTTP 429: the provider asks to be asked less often"),
        ),
    ] {
        let (base, served) = serve_http(status, body);
        let outcome = dyndns2::send(&agent(), &base, ("office", "secret"), DOMAIN, ADDRESS);
        served.join().expect("served");
        assert_eq!(
            outcome.map_err(|error| error.to_string()),
            Ok(expected),
            "{status} {body:?}"
        );
    }
}

#[test]
fn a_provider_that_fails_is_asked_again_rather_than_obeyed() {
    let (base, served) = serve_http("503 Service Unavailable", "busy");
    let outcome = dyndns2::send(&agent(), &base, ("office", "secret"), DOMAIN, ADDRESS);
    served.join().expect("served");
    let why = outcome
        .expect_err("an error, which is asked again a minute later")
        .to_string();
    assert!(why.contains("503"), "{why}");
}

#[test]
fn the_address_is_the_body_alone_and_nothing_else() {
    let (base, served) = serve_http("200 OK", "203.0.113.7\n");
    assert_eq!(
        address::asked(&agent(), &base).map_err(|error| error.to_string()),
        Ok(ADDRESS)
    );
    let head = served.join().expect("served");
    assert!(head.contains(atomos_dyndns::USER_AGENT), "{head}");

    for body in ["<html>203.0.113.7</html>", "2001:db8::1", ""] {
        let (base, served) = serve_http("200 OK", body);
        let why = address::asked(&agent(), &base)
            .expect_err("no address")
            .to_string();
        served.join().expect("served");
        assert!(why.contains("no IPv4 address"), "{body:?}: {why}");
    }
}

#[test]
fn an_answer_longer_than_any_is_refused_and_where_it_came_from_said() {
    // Read to a bound, as an answer is a line: one past it is no answer of
    // a provider's, nor an address.
    // Boundary: each fetcher's bound, and a byte past it.
    let longest: &'static str = "x".repeat(4096).leak();
    let (base, served) = serve_http("200 OK", longest);
    let kept = dyndns2::send(&agent(), &base, ("office", "secret"), DOMAIN, ADDRESS);
    served.join().expect("served");
    assert!(
        kept.is_ok(),
        "{:?}",
        kept.map_err(|error| atomos_error::said(&error))
    );
    let long: &'static str = "x".repeat(4097).leak();
    let (base, served) = serve_http("200 OK", long);
    let why = atomos_error::said(
        &dyndns2::send(&agent(), &base, ("office", "secret"), DOMAIN, ADDRESS)
            .expect_err("too long"),
    );
    served.join().expect("served");
    assert_eq!(
        why,
        format!("reading what {base} answered: the answer is longer than the 4096 bytes it may be")
    );
    let longest: &'static str = "x".repeat(1024).leak();
    let (base, served) = serve_http("200 OK", longest);
    let why = address::asked(&agent(), &base)
        .expect_err("no address")
        .to_string();
    served.join().expect("served");
    assert!(why.contains("no IPv4 address"), "{why}");
    let long: &'static str = "x".repeat(1025).leak();
    let (base, served) = serve_http("200 OK", long);
    let why = atomos_error::said(&address::asked(&agent(), &base).expect_err("too long"));
    served.join().expect("served");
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
    let (base, served) = serve_http("200 OK", b"good 203.0.113.7\xff".as_slice());
    let why = atomos_error::said(
        &dyndns2::send(&agent(), &base, ("office", "secret"), DOMAIN, ADDRESS)
            .expect_err("no text"),
    );
    served.join().expect("served");
    assert_eq!(
        why,
        format!("{base} answered something that is no UTF-8 text")
    );
    let (base, served) = serve_http("200 OK", b"203.0.113.7\xff\n".as_slice());
    let why = atomos_error::said(&address::asked(&agent(), &base).expect_err("no text"));
    served.join().expect("served");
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
    let why = address::asked(&agent(), &base)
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
