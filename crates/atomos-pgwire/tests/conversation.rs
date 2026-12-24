// SPDX-License-Identifier: Apache-2.0

//! A whole conversation through the crate's interface, as a pooler has it
//! with a client and a server: the client's startup packet and its
//! messages cut from one stream and read; the server's login and answers
//! read; and a script of statements classified by what it leaves behind.

use std::collections::BTreeSet;

use atomos_pgwire::backend::{self, Authentication, Severity, Status};
use atomos_pgwire::classifier::{self, Pin};
use atomos_pgwire::frame;
use atomos_pgwire::frontend::{self, Message, Target};
use atomos_pgwire::startup::{self, CancelKey, Packet, Startup, Version};

/// The messages cut from one stream, each its tag and body.
fn cut(stream: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut rest = stream;
    let mut said = Vec::new();
    while let frame::Next::Whole(next) = frame::next(rest, frame::LONGEST).unwrap() {
        said.push((next.tag, next.body.to_vec()));
        rest = &rest[next.size()..];
    }
    assert!(rest.is_empty(), "the stream ends with a whole message");
    said
}

#[test]
fn a_client_s_conversation_is_read_as_it_was_written() {
    let sent = Startup {
        version: Version::V3_2,
        parameters: vec![
            ("user".to_owned(), "app_runtime".to_owned()),
            ("database".to_owned(), "app".to_owned()),
        ],
    };
    let packet = startup::write(&sent);
    assert_eq!(
        startup::length(&packet[..3]),
        Ok(None),
        "the length waits for its four bytes"
    );
    assert_eq!(startup::length(&packet[..4]), Ok(Some(packet.len())));
    assert_eq!(startup::length(&packet), Ok(Some(packet.len())));
    assert_eq!(startup::read(&packet), Ok(Packet::Startup(sent)));

    let mut stream = frontend::write_query(b"SET work_mem = '8MB'");
    stream.extend(frontend::write_parse(b"s1", b"SELECT $1", &[23]));
    stream.extend(frontend::write_bind(
        b"",
        b"s1",
        b"\0\0\0\x01\0\0\0\x0242\0\0",
    ));
    stream.extend(frontend::write_describe(Target::Portal, b""));
    stream.extend(frontend::write_execute(b"", 0));
    stream.extend(frontend::write_close(Target::Statement, b"s1"));
    stream.extend(frontend::write_sync());
    stream.extend(frontend::write_terminate());
    let said = cut(&stream);
    let read: Vec<Message<'_>> = said
        .iter()
        .map(|(tag, body)| frontend::read(*tag, body).unwrap())
        .collect();
    assert_eq!(read.len(), 8);
    assert_eq!(
        read[0],
        Message::Query {
            sql: b"SET work_mem = '8MB'"
        }
    );
    assert_eq!(
        read[1],
        Message::Parse {
            statement: b"s1",
            sql: b"SELECT $1",
            types: vec![23]
        }
    );
    assert!(matches!(
        read[2],
        Message::Bind {
            statement: b"s1",
            ..
        }
    ));
    assert_eq!(read[6], Message::Sync);
    assert_eq!(read[7], Message::Terminate);

    let key = CancelKey::new(&[9; 32]).unwrap();
    let cancel = startup::write_cancel(&startup::Cancel {
        process: 42,
        key: key.clone(),
    });
    assert_eq!(
        startup::read(&cancel),
        Ok(Packet::Cancel(startup::Cancel { process: 42, key }))
    );
}

#[test]
fn a_server_s_login_and_answers_are_read_as_they_were_written() {
    let mut stream = backend::write_authentication_ok();
    stream.extend(backend::write_parameter_status(b"TimeZone", b"UTC"));
    stream.extend(backend::write_backend_key_data(42, &[9; 32]));
    stream.extend(backend::write_ready_for_query(Status::Idle));
    stream.extend(backend::write_parse_complete());
    stream.extend(backend::write_error(Severity::Error, "42P05", "taken"));
    stream.extend(backend::write_ready_for_query(Status::Failed));
    let said = cut(&stream);
    let read: Vec<backend::Message<'_>> = said
        .iter()
        .map(|(tag, body)| backend::read(*tag, body).unwrap())
        .collect();
    assert_eq!(
        read[0],
        backend::Message::Authentication(Authentication::Ok)
    );
    assert_eq!(
        read[1],
        backend::Message::ParameterStatus {
            name: b"TimeZone",
            value: b"UTC"
        }
    );
    assert!(matches!(
        read[2],
        backend::Message::BackendKeyData { process: 42, .. }
    ));
    assert_eq!(read[4], backend::Message::ParseComplete);
    let backend::Message::ErrorResponse(fields) = &read[5] else {
        panic!("the sixth message is the error: {:?}", read[5]);
    };
    assert_eq!(fields.code(), Some(&b"42P05"[..]));
    assert_eq!(
        read[6],
        backend::Message::ReadyForQuery {
            status: Status::Failed
        }
    );
}

#[test]
fn a_script_of_statements_is_classified_by_what_each_leaves() {
    let script = b"BEGIN; SET LOCAL statement_timeout = '5s'; \
        CREATE FUNCTION two() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; SELECT 2; END; \
        SET search_path = app; LISTEN jobs; SELECT pg_advisory_lock(1); COMMIT";
    let statements = classifier::classify(script, true).unwrap();
    let texts: Vec<String> = statements
        .iter()
        .map(|statement| {
            String::from_utf8_lossy(&script[statement.start..statement.end]).into_owned()
        })
        .collect();
    assert_eq!(texts.len(), 9, "{texts:?}");
    assert_eq!(
        texts[3..5],
        ["SELECT 2", "END"],
        "a function's body is cut at its semicolons too"
    );
    assert!(
        statements[1].effects.settings.is_empty(),
        "SET LOCAL ends with the transaction"
    );
    assert!(statements[2].effects.catalogue);
    assert_eq!(
        statements[5].effects.settings,
        BTreeSet::from(["search_path".to_owned()])
    );
    let all = classifier::effects_of(script);
    assert_eq!(all.pins, BTreeSet::from([Pin::Listen, Pin::AdvisoryLock]));
}
