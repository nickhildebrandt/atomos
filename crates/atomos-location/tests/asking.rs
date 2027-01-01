// SPDX-License-Identifier: Apache-2.0

//! A lookup asked of a service on the loopback, as the Geolocation API
//! answers: the request posted with the program's User-Agent and the key in
//! the query, a position read, "not found" taken as an answer, a plain
//! address refused before anything is sent, and every failure said with the
//! host alone -- never with the key.

use std::net::TcpListener;

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_http_agent::Failure;
use atomos_http_agent::policy::LOCATION;
use atomos_location::asking::{Asker, Error};
use atomos_location::lookup::{Answer, LARGEST_ANSWER, Query, request};
use atomos_testkit::http::{self, Asked, Exchange, Origin, Server, Settings};
use atomos_testkit::timeout::Timeout;

/// A client as the program's, over plain HTTP to the test's service and
/// bounded by the tests' answer time, reaching `url`'s host.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's lookup service on the loopback, asked over plain HTTP within the harness's bound (CONTRIBUTING.md §5d rule 38)"
)]
fn client(url: &str) -> atomos_https::Client {
    atomos_https::Client::new(
        LOCATION
            .plain("a test's lookup service on the loopback")
            .within(Timeout::Answer.duration()),
        Checked::Not(Unchecked::TestAuthority),
    )
    .reaching(url)
}

/// A service on the loopback that answers every request with `status` and
/// `body`: its address, and the server, which keeps what it heard.
fn answering(status: u16, body: Vec<u8>) -> (String, Server<impl Origin>) {
    let server = Server::start(
        move |_: &Asked<'_>| {
            http::Answer::new(status)
                .with("Content-Type", "application/json")
                .with_body(body.clone())
        },
        Settings::closing("the location service"),
    );
    (format!("http://{}/v1/geolocate", server.address()), server)
}

/// The one request `server` heard: its head, read by the one reader of
/// HTTP/1.1's heads, and its body, read after its Content-Length.
fn heard(server: &Server<impl Origin>) -> Exchange {
    server.record(|record| {
        assert_eq!(record.exchanges.len(), 1, "{record:?}");
        record.exchanges[0].clone()
    })
}

#[test]
fn a_position_is_asked_with_the_program_s_name_and_the_key_in_the_query() {
    let (url, service) = answering(
        200,
        br#"{"location":{"lat":52.52,"lng":13.405},"accuracy":120.0}"#.to_vec(),
    );
    let asker = Asker::new(client(&url), &url, Some("a-key_1"));
    assert_eq!(format!("{asker:?}"), r#"Asker { host: "127.0.0.1", .. }"#);
    let answer = asker.ask(&request(Query::Address)).expect("an answer");
    let Answer::Found {
        position,
        by_address,
    } = answer
    else {
        panic!("a position: {answer:?}");
    };
    assert_eq!(
        (position.latitude(), position.longitude(), position.radius()),
        (52.52, 13.405, 120.0)
    );
    assert!(!by_address);
    let heard = heard(&service);
    assert_eq!(
        (heard.request.method(), heard.request.target()),
        ("POST", "/v1/geolocate?key=a-key_1")
    );
    assert_eq!(
        heard.request.fields().text("User-Agent"),
        Some(concat!("atomos-location/", env!("CARGO_PKG_VERSION")))
    );
    assert_eq!(heard.body, request(Query::Address));
}

#[test]
fn not_found_is_an_answer_and_a_service_without_a_key_is_asked_without_one() {
    let (url, service) = answering(
        404,
        br#"{"error":{"code":404,"message":"Not found"}}"#.to_vec(),
    );
    let answer = Asker::new(client(&url), &url, None)
        .ask(b"{}")
        .expect("an answer");
    assert_eq!(answer, Answer::NotFound);
    let heard = heard(&service);
    assert_eq!(
        (heard.request.method(), heard.request.target()),
        ("POST", "/v1/geolocate")
    );
}

#[test]
fn an_answer_as_long_as_the_largest_is_read_and_one_byte_longer_is_refused() {
    // Boundary: the bound an answer is read within, and a byte past it --
    // a position, and after it the spaces JSON allows there.
    let answer = atomos_testkit::bound::holds(
        LARGEST_ANSWER,
        |length| {
            let mut padded =
                br#"{"location":{"lat":52.52,"lng":13.405},"accuracy":120.0}"#.to_vec();
            padded.resize(usize::try_from(length).expect("a length"), b' ');
            let (url, service) = answering(200, padded);
            let answer = Asker::new(client(&url), &url, Some("secret")).ask(b"{}");
            heard(&service);
            answer
        },
        |error| {
            matches!(
                error,
                Error::Unread {
                    why: atomos_http_agent::Unread::Oversized { most, .. },
                    ..
                } if *most == LARGEST_ANSWER
            )
        },
    );
    let Answer::Found { position, .. } = answer else {
        panic!("a position: {answer:?}");
    };
    assert_eq!(
        (position.latitude(), position.longitude(), position.radius()),
        (52.52, 13.405, 120.0)
    );
    // Said with the host and port, once, and the bound.
    let error = Error::Unread {
        why: atomos_http_agent::Unread::Oversized {
            at: "127.0.0.1:443".to_owned(),
            most: LARGEST_ANSWER,
        },
    };
    assert_eq!(
        atomos_error::said(&error),
        "the location service's answer could not be read: the answer of 127.0.0.1:443 is \
         longer than the 65536 bytes it may be"
    );
}

/// The program's policy asks over HTTPS alone: a plain lookup address --
/// whose query would carry the key in the clear -- is refused before
/// anything is sent, and said with its host alone. The oracle is the
/// service's listening socket, which no connection reached.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn a_plain_lookup_address_is_refused_before_anything_is_sent() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
    let url = format!(
        "http://{}/v1/geolocate",
        listener.local_addr().expect("its address")
    );
    let error = Asker::new(
        atomos_https::Client::new(LOCATION, Checked::Not(Unchecked::TestAuthority)).reaching(&url),
        &url,
        Some("secret"),
    )
    .ask(b"{}")
    .expect_err("refused");
    let said = atomos_error::said(&error);
    assert!(
        matches!(
            error,
            Error::Unasked {
                why: Failure::Insecure { .. },
                ..
            }
        ),
        "{said}"
    );
    assert_eq!(
        said,
        "the location service could not be asked: the address of 127.0.0.1 is a plain HTTP \
         one, and the request is made over HTTPS alone"
    );
    // No connection waits to be taken: the socket is not ready for reading.
    let mut watched = [atomos_syscall::event::PollFd::new(
        &listener,
        atomos_syscall::event::PollFlags::IN,
    )];
    let at_once = atomos_syscall::time::Timespec::from(std::time::Duration::ZERO);
    assert_eq!(
        atomos_syscall::event::poll(&mut watched, Some(&at_once)).expect("polled"),
        0
    );
}

#[test]
fn every_failure_is_said_with_the_host_and_never_with_the_key() {
    let said = |error: &Error| atomos_error::said(error);
    // Another status than an answer's.
    let (url, service) = answering(403, b"{}".to_vec());
    let error = Asker::new(client(&url), &url, Some("secret"))
        .ask(b"{}")
        .expect_err("refused");
    heard(&service);
    assert!(
        matches!(error, Error::Status { status: 403, .. }),
        "{}",
        said(&error)
    );
    assert_eq!(said(&error), "127.0.0.1 answered with HTTP 403");
    // An answer that is none.
    let (url, service) = answering(200, b"[]".to_vec());
    let error = Asker::new(client(&url), &url, Some("secret"))
        .ask(b"{}")
        .expect_err("no answer");
    heard(&service);
    assert!(matches!(error, Error::Answer { .. }), "{}", said(&error));
    assert_eq!(
        said(&error),
        "127.0.0.1's answer: the answer is not a JSON object"
    );
    // Nobody to ask.
    let (_held, refusing) = atomos_testkit::listening::refusing();
    let url = format!("http://{refusing}/v1/geolocate");
    let error = Asker::new(client(&url), &url, Some("secret"))
        .ask(b"{}")
        .expect_err("refused");
    assert!(matches!(error, Error::Unasked { .. }), "{}", said(&error));
    assert_eq!(
        said(&error),
        format!(
            "the location service could not be asked: no connection to {refusing} could be \
             made: Connection refused (os error 111)"
        )
    );
    assert!(!said(&error).contains("secret"), "{}", said(&error));
    let debug = format!("{error:?}");
    assert!(!debug.contains("secret"), "{}", said(&error));
}
