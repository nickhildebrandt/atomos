// SPDX-License-Identifier: Apache-2.0

//! A lookup asked of a service on the loopback, as the Geolocation API
//! answers: the request posted with the program's User-Agent and the key in
//! the query, a position read, "not found" taken as an answer, and every
//! failure said with the host alone -- never with the key.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::thread::JoinHandle;

use atomos_cryptography::tls::Uninterrupted;
use atomos_location::asking::{Asker, Error};
use atomos_location::lookup::{Answer, LARGEST_ANSWER, Query, request};
use atomos_testkit::timeout::Timeout;

/// An agent as the program's, bounded by the tests' answer time.
fn agent() -> ureq::Agent {
    atomos_https::agent(
        ureq::Agent::config_builder().timeout_global(Some(Timeout::Answer.duration())),
    )
}

/// A request as the service heard it.
#[derive(Debug)]
struct Heard {
    line: String,
    agent: Option<String>,
    body: Vec<u8>,
}

/// A service on the loopback that answers one request with `status` and
/// `body`: its address, and what it heard once it answered.
fn answering(status: &str, body: Vec<u8>) -> (String, JoinHandle<Heard>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
    let address = listener.local_addr().expect("its address");
    let status = status.to_owned();
    let thread = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("the lookup's connection");
        let mut reader = BufReader::new(Uninterrupted::new(
            stream.try_clone().expect("the connection twice"),
            Timeout::Answer.duration(),
        ));
        let mut line = String::new();
        reader.read_line(&mut line).expect("the request's line");
        let (mut agent, mut length) = (None, 0);
        loop {
            let mut header = String::new();
            reader.read_line(&mut header).expect("a header");
            let header = header.trim_end();
            if header.is_empty() {
                break;
            }
            let (name, value) = header.split_once(": ").expect("a header's name and value");
            match name.to_ascii_lowercase().as_str() {
                "user-agent" => agent = Some(value.to_owned()),
                "content-length" => length = value.parse().expect("a length"),
                _ => {}
            }
        }
        let mut heard = vec![0; length];
        reader.read_exact(&mut heard).expect("the request's body");
        let mut writer = Uninterrupted::new(stream, Timeout::Answer.duration());
        let answered = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n",
            body.len()
        );
        writer
            .write_all(answered.as_bytes())
            .expect("the answer's head");
        // A client that stopped reading a body too long for it is no
        // failure of the service's.
        let _ = writer.write_all(&body);
        Heard {
            line: line.trim_end().to_owned(),
            agent,
            body: heard,
        }
    });
    (format!("http://{address}/v1/geolocate"), thread)
}

#[test]
fn a_position_is_asked_with_the_program_s_name_and_the_key_in_the_query() {
    let (url, service) = answering(
        "200 OK",
        br#"{"location":{"lat":52.52,"lng":13.405},"accuracy":120.0}"#.to_vec(),
    );
    let asker = Asker::new(agent(), &url, Some("a-key_1"));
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
    let heard = service.join().expect("the service");
    assert_eq!(heard.line, "POST /v1/geolocate?key=a-key_1 HTTP/1.1");
    assert_eq!(
        heard.agent.as_deref(),
        Some(concat!("atomos-location/", env!("CARGO_PKG_VERSION")))
    );
    assert_eq!(heard.body, request(Query::Address));
}

#[test]
fn not_found_is_an_answer_and_a_service_without_a_key_is_asked_without_one() {
    let (url, service) = answering(
        "404 Not Found",
        br#"{"error":{"code":404,"message":"Not found"}}"#.to_vec(),
    );
    let answer = Asker::new(agent(), &url, None)
        .ask(b"{}")
        .expect("an answer");
    assert_eq!(answer, Answer::NotFound);
    assert_eq!(
        service.join().expect("the service").line,
        "POST /v1/geolocate HTTP/1.1"
    );
}

#[test]
fn an_answer_as_long_as_the_largest_is_read_and_one_byte_longer_is_refused() {
    // Boundary: the bound an answer is read within, and a byte past it.
    let largest = usize::try_from(LARGEST_ANSWER).expect("a length");
    // A position, and after it the spaces JSON allows there.
    let mut padded = br#"{"location":{"lat":52.52,"lng":13.405},"accuracy":120.0}"#.to_vec();
    padded.resize(largest, b' ');
    let (url, service) = answering("200 OK", padded);
    let answer = Asker::new(agent(), &url, Some("secret"))
        .ask(b"{}")
        .expect("an answer");
    service.join().expect("the service");
    let Answer::Found { position, .. } = answer else {
        panic!("a position: {answer:?}");
    };
    assert_eq!(
        (position.latitude(), position.longitude(), position.radius()),
        (52.52, 13.405, 120.0)
    );
    let (url, service) = answering("200 OK", vec![b' '; largest + 1]);
    let error = Asker::new(agent(), &url, Some("secret"))
        .ask(b"{}")
        .expect_err("too long");
    service.join().expect("the service");
    assert!(
        matches!(
            error,
            Error::Unread {
                why: atomos_https::Unread::Oversized { most },
                ..
            } if most == LARGEST_ANSWER
        ),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        atomos_error::said(&error),
        "127.0.0.1's answer could not be read: the answer is longer than the 65536 bytes it may be"
    );
}

#[test]
fn every_failure_is_said_with_the_host_and_never_with_the_key() {
    let said = |error: &Error| atomos_error::said(error);
    // Another status than an answer's.
    let (url, service) = answering("403 Forbidden", b"{}".to_vec());
    let error = Asker::new(agent(), &url, Some("secret"))
        .ask(b"{}")
        .expect_err("refused");
    service.join().expect("the service");
    assert!(
        matches!(error, Error::Status { status: 403, .. }),
        "{}",
        said(&error)
    );
    assert_eq!(said(&error), "127.0.0.1 answered with HTTP 403");
    // An answer that is none.
    let (url, service) = answering("200 OK", b"[]".to_vec());
    let error = Asker::new(agent(), &url, Some("secret"))
        .ask(b"{}")
        .expect_err("no answer");
    service.join().expect("the service");
    assert!(matches!(error, Error::Answer { .. }), "{}", said(&error));
    assert_eq!(
        said(&error),
        "127.0.0.1's answer: the answer is not a JSON object"
    );
    // Nobody to ask.
    let (_held, refusing) = atomos_testkit::listening::refusing();
    let error = Asker::new(
        agent(),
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
