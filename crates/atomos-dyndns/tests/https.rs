// SPDX-License-Identifier: Apache-2.0

//! The two requests made over HTTP -- the dyndns2 update and the question
//! for the public address -- asked of a server on the loopback that answers
//! as a provider does: what the request carries, and what each answer
//! makes of it. Plain HTTP here, which the configuration check refuses for
//! a real provider and the program's own client too; its TLS is
//! `atomos-https`'s, on the machine's trust store, tested there.

use std::net::{Ipv4Addr, TcpListener};
use std::time::Duration;

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_dyndns::dyndns2::{self, LATER, Outcome};
use atomos_dyndns::{address, service};
use atomos_http::Request;
use atomos_interface_name::InterfaceName;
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

/// The service's client, over plain HTTP to a test's provider at `base` on
/// the loopback -- which it reaches -- within the harness's bound.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's provider on the loopback, asked over plain HTTP within the harness's bound (CONTRIBUTING.md §5d rule 38)"
)]
fn provider_client(base: &str) -> atomos_https::Client {
    atomos_https::Client::new(
        atomos_http_agent::policy::DYNDNS
            .plain("a test's provider on the loopback")
            .within(Timeout::Answer.duration()),
        Checked::Not(Unchecked::TestAuthority),
    )
    .reaching(base)
}

#[test]
fn the_update_carries_the_domain_the_address_and_the_account() {
    let (base, served) = serve_http(200, "good 203.0.113.7\n");
    let outcome = dyndns2::send(
        &provider_client(&base),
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
        (request.method(), request.target()),
        (
            "GET",
            "/nic/update?hostname=office.example.com&myip=203.0.113.7"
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
        let outcome = dyndns2::send(
            &provider_client(&base),
            &base,
            ("office", "secret"),
            DOMAIN,
            ADDRESS,
        );
        heard(&served);
        assert_eq!(
            outcome.map_err(|error| error.to_string()),
            Ok(expected),
            "{status} {body:?}"
        );
    }
}

/// Partition of the statuses no outcome is read from: a server's failure
/// and a client's error other than the account's refusal and too many
/// requests, each an error said with its status -- asked again a minute
/// later -- and its body never read as a return code. The oracle is RFC
/// 9110, section 15: a status says how the body is to be read.
#[test]
fn a_provider_that_fails_is_asked_again_rather_than_obeyed() {
    for number in [503, 404] {
        let (base, served) = serve_http(number, "good 203.0.113.7");
        let outcome = dyndns2::send(
            &provider_client(&base),
            &base,
            ("office", "secret"),
            DOMAIN,
            ADDRESS,
        );
        heard(&served);
        let error = outcome.expect_err("an error, which is asked again a minute later");
        let dyndns2::Error::Status { server, status } = &error else {
            panic!("{}", atomos_error::said(&error));
        };
        assert_eq!((server.as_str(), *status), (base.as_str(), number));
        assert_eq!(error.to_string(), format!("{base} answered HTTP {number}"));
    }
}

#[test]
fn the_address_is_the_body_alone_and_nothing_else() {
    let (base, served) = serve_http(200, "203.0.113.7\n");
    assert_eq!(
        service::asked(&provider_client(&base), &base).map_err(|error| atomos_error::said(&error)),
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
        let why = service::asked(&provider_client(&base), &base)
            .expect_err("no address")
            .to_string();
        heard(&served);
        assert!(why.contains("no IPv4 address"), "{body:?}: {why}");
    }
}

/// Partition of the statuses: an answer that is no success is no address,
/// whatever its body says -- an error said with its status and the
/// address asked without its query, which may carry a token (§6). The
/// oracle is RFC 9110, section 15.
#[test]
fn an_address_answered_with_a_failure_is_none() {
    for number in [404, 500] {
        let (base, served) = serve_http(number, "203.0.113.7\n");
        let asked = format!("{base}/ip?token=s3cr3t");
        let error = service::asked(&provider_client(&base), &asked).expect_err("no address");
        heard(&served);
        let service::Error::Status { url, status } = &error else {
            panic!("{}", atomos_error::said(&error));
        };
        assert_eq!((url.clone(), *status), (format!("{base}/ip"), number));
        let said = atomos_error::said(&error);
        assert_eq!(said, format!("{base}/ip answered HTTP {number}"));
        assert!(!said.contains("s3cr3t"), "{said}");
    }
}

/// `length` bytes of no return code and no address.
fn unreadable(length: u64) -> String {
    "x".repeat(usize::try_from(length).expect("a small length"))
}

/// Whether `why` says an answer of `whom` was refused for being longer
/// than `most` bytes, and where it came from: the loopback, at a port
/// each server of the bound's run chooses.
fn longer_than(whom: &str, most: u64, why: &str) -> bool {
    let at = why
        .strip_prefix(&format!(
            "reading what {whom} answered: the answer of 127.0.0.1:"
        ))
        .and_then(|rest| rest.strip_suffix(&format!(" is longer than the {most} bytes it may be")));
    at.is_some_and(|port| port.parse::<u16>().is_ok())
}

/// Boundary of the provider's bound, 4096 bytes: an answer as long is read
/// whole -- and, no return code, waited after -- and one a byte longer is
/// refused, said with where it came from. Read to a bound, as an answer is
/// a line: one past it is no answer of a provider's. The oracle is the
/// bound (`atomos_testkit::bound::holds`).
#[test]
fn a_provider_s_answer_longer_than_any_is_refused_and_where_it_came_from_said() {
    let read = atomos_testkit::bound::holds(
        dyndns2::ANSWER.most(),
        |length| {
            let (base, served) = serve_http(200, unreadable(length));
            let outcome = dyndns2::send(
                &provider_client(&base),
                &base,
                ("office", "secret"),
                DOMAIN,
                ADDRESS,
            );
            heard(&served);
            outcome
        },
        |error| {
            matches!(
                error,
                dyndns2::Error::Unread {
                    why: atomos_http_agent::Unread::Oversized { most: 4096, .. },
                    ..
                }
            ) && longer_than("the provider's server", 4096, &atomos_error::said(error))
        },
    );
    assert_eq!(
        read,
        Outcome::Later(LATER, "an answer this client does not know")
    );
}

/// Boundary of the address's bound, 1024 bytes: an answer as long is read
/// whole -- and is no address -- and one a byte longer is refused, said with
/// where it came from. The oracle is the bound
/// (`atomos_testkit::bound::holds`).
#[test]
fn an_address_longer_than_any_is_refused_and_where_it_came_from_said() {
    let read = atomos_testkit::bound::holds(
        service::ANSWER.most(),
        |length| {
            let (base, served) = serve_http(200, unreadable(length));
            let asked = service::asked(&provider_client(&base), &base);
            heard(&served);
            // Read whole, an answer of no address is what was read.
            match asked {
                Err(service::Error::NotAddress { body, .. }) => Ok(body),
                Ok(address) => Ok(address.to_string()),
                Err(error) => Err(error),
            }
        },
        |error| {
            matches!(
                error,
                service::Error::Unread {
                    why: atomos_http_agent::Unread::Oversized { most: 1024, .. },
                    ..
                }
            ) && longer_than("the address service", 1024, &atomos_error::said(error))
        },
    );
    assert_eq!(read, unreadable(1024));
}

#[test]
fn an_answer_that_is_no_text_is_refused_and_never_read_as_one() {
    // Partition: a provider's answer and an address, each with a byte in it
    // that no UTF-8 text has. Read as text past that byte, the first would
    // be the update taken and the second some other refusal.
    let (base, served) = serve_http(200, b"good 203.0.113.7\xff".as_slice());
    let why = atomos_error::said(
        &dyndns2::send(
            &provider_client(&base),
            &base,
            ("office", "secret"),
            DOMAIN,
            ADDRESS,
        )
        .expect_err("no text"),
    );
    heard(&served);
    assert_eq!(
        why,
        format!("{base} answered something that is no UTF-8 text")
    );
    let (base, served) = serve_http(200, b"203.0.113.7\xff\n".as_slice());
    let why =
        atomos_error::said(&service::asked(&provider_client(&base), &base).expect_err("no text"));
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
    let at = held.local_addr().expect("its end");
    let base = format!("http://{at}");
    let why = atomos_error::said(
        &service::asked(&provider_client(&base), &base).expect_err("nobody there"),
    );
    assert_eq!(
        why,
        format!(
            "asking the address service: no connection to {at} could be made: Connection \
             refused (os error 111)"
        )
    );
    // The provider's server, by the host and port the client names, never
    // its address's query, which may carry a token (§6).
    let server = format!("{base}/nic/update?token=s3cr3t");
    let refused = dyndns2::send(
        &provider_client(&base),
        &server,
        ("office", "secret"),
        DOMAIN,
        ADDRESS,
    )
    .expect_err("nobody there");
    assert!(
        matches!(&refused, dyndns2::Error::Unasked { .. }),
        "{}",
        atomos_error::said(&refused)
    );
    let why = atomos_error::said(&refused);
    assert_eq!(
        why,
        format!(
            "asking the provider's server: no connection to {at} could be made: Connection \
             refused (os error 111)"
        )
    );
    assert!(!why.contains("s3cr3t"), "{why}");
}

#[test]
fn the_loopback_s_address_is_the_kernel_s_answer() {
    assert_eq!(
        address::of_interface(&InterfaceName::LOOPBACK).expect("the kernel answers"),
        [Ipv4Addr::LOCALHOST]
    );
    assert_eq!(
        address::of_interface(&InterfaceName::new("no-such-link")).expect("the kernel answers"),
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
