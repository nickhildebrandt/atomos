// SPDX-License-Identifier: Apache-2.0

//! A lookup asked of a service on the loopback, as the Geolocation API
//! answers: the request posted with the program's User-Agent and the key in
//! the query, a position read, "not found" taken as an answer, and every
//! failure said with the host alone -- never with the key.

use atomos_http::Version;
use atomos_https::{Client, Configuration, Timeouts};
use atomos_location::asking::{Asker, Error};
use atomos_location::lookup::{Answer, LARGEST_ANSWER, Query, request};
use atomos_testkit::http::{self, Asked, Exchange, Origin, Server, Settings};
use atomos_testkit::timeout::Timeout;

/// A client as the program's, bounded by the tests' answer time.
fn client() -> Client {
    Client::new(Configuration {
        timeouts: Timeouts {
            whole: Some(Timeout::Answer.duration()),
            ..Timeouts::default()
        },
        ..Configuration::default()
    })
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
    let asker = Asker::new(client(), &url, Some("a-key_1"));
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
        (
            heard.request.method(),
            heard.request.target(),
            heard.request.version()
        ),
        ("POST", "/v1/geolocate?key=a-key_1", Version::Http11)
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
    let answer = Asker::new(client(), &url, None)
        .ask(b"{}")
        .expect("an answer");
    assert_eq!(answer, Answer::NotFound);
    let heard = heard(&service);
    assert_eq!(
        (
            heard.request.method(),
            heard.request.target(),
            heard.request.version()
        ),
        ("POST", "/v1/geolocate", Version::Http11)
    );
}

#[test]
fn every_failure_is_said_with_the_host_and_never_with_the_key() {
    let said = |error: &Error| atomos_error::said(error);
    // Another status than an answer's.
    let (url, service) = answering(403, b"{}".to_vec());
    let error = Asker::new(client(), &url, Some("secret"))
        .ask(b"{}")
        .expect_err("refused");
    heard(&service);
    assert!(
        matches!(error, Error::Status { status: 403, .. }),
        "{}",
        said(&error)
    );
    assert_eq!(said(&error), "127.0.0.1 answered with HTTP 403");
    // An answer longer than any the protocol has.
    let (url, service) = answering(
        200,
        vec![b' '; usize::try_from(LARGEST_ANSWER).expect("a length") + 1],
    );
    let error = Asker::new(client(), &url, Some("secret"))
        .ask(b"{}")
        .expect_err("too long");
    heard(&service);
    assert!(matches!(error, Error::Unread { .. }), "{}", said(&error));
    assert!(
        said(&error).starts_with("127.0.0.1's answer could not be read: "),
        "{}",
        said(&error)
    );
    // An answer that is none.
    let (url, service) = answering(200, b"[]".to_vec());
    let error = Asker::new(client(), &url, Some("secret"))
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
    let error = Asker::new(
        client(),
        &format!("http://{refusing}/v1/geolocate"),
        Some("secret"),
    )
    .ask(b"{}")
    .expect_err("refused");
    assert!(matches!(error, Error::Unasked { .. }), "{}", said(&error));
    assert!(
        said(&error).starts_with("127.0.0.1 could not be asked: "),
        "{}",
        said(&error)
    );
    assert!(!said(&error).contains("secret"), "{}", said(&error));
    let debug = format!("{error:?}");
    assert!(!debug.contains("secret"), "{}", said(&error));
}
