// SPDX-License-Identifier: Apache-2.0

//! A message's round trip, by property: every call and every reply, with
//! every kind of parameter, written and read back is itself; and whatever
//! bytes come, reading them ends -- read, or refused -- and what is read
//! writes back to what reads the same. A reply written into secret memory
//! is, byte for byte, the one written into a vector, and its NUL.

use atomos_json::{Map, Number, Value};
use atomos_varlink::message::{Call, Message, Reply, read};
use proptest::collection::{btree_map, vec};
use proptest::prelude::{Just, Strategy, any, prop_assert_eq, prop_oneof, proptest};

/// A JSON value, nested a little.
fn value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|number| Value::Number(Number::from(number))),
        any::<u64>().prop_map(|number| Value::Number(Number::from(number))),
        ".{0,12}".prop_map(Value::String),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            vec(inner.clone(), 0..4).prop_map(Value::Array),
            btree_map("[a-zA-Z_][a-zA-Z0-9_]{0,6}", inner, 0..4)
                .prop_map(|fields| Value::Object(fields.into_iter().collect())),
        ]
    })
}

/// Parameters: an object of named values.
fn parameters() -> impl Strategy<Value = Map<String, Value>> {
    btree_map("[a-zA-Z_][a-zA-Z0-9_]{0,8}", value(), 0..5)
        .prop_map(|fields| fields.into_iter().collect())
}

/// A name of an interface's member: `org.example.Thing`.
fn member() -> impl Strategy<Value = String> {
    (
        "[a-z][a-z0-9]{0,6}(\\.[a-z][a-z0-9]{0,6}){1,3}",
        "[A-Z][A-Za-z0-9]{0,10}",
    )
        .prop_map(|(interface, name)| format!("{interface}.{name}"))
}

fn calls() -> impl Strategy<Value = Call> {
    (member(), parameters(), any::<[bool; 3]>()).prop_map(
        |(method, parameters, [oneway, more, upgrade])| Call {
            method,
            parameters,
            oneway,
            more,
            upgrade,
        },
    )
}

fn replies() -> impl Strategy<Value = Reply> {
    (parameters(), any::<bool>(), proptest::option::of(member())).prop_map(
        |(parameters, continues, error)| Reply {
            parameters,
            continues,
            error,
        },
    )
}

proptest! {
    // A message is read and written in microseconds: more cases than the
    // tier's, for the reader every caller of every service goes through.
    #![proptest_config(atomos_testkit::properties::with_cases(512))]

    #[test]
    fn a_call_written_reads_back_as_itself(call in calls()) {
        prop_assert_eq!(read(&call.json()).expect("a call"), Message::Call(call));
    }

    #[test]
    fn a_reply_written_reads_back_as_itself(reply in replies()) {
        prop_assert_eq!(read(&reply.json()).expect("a reply"), Message::Reply(reply));
    }

    #[test]
    fn a_reply_written_into_secret_memory_is_the_one_json_writes(reply in replies()) {
        let mut written = reply.json();
        written.push(0);
        let secret = reply.secret_frame();
        prop_assert_eq!(secret.expose_secret(), written.as_slice());
    }

    #[test]
    fn whatever_is_read_writes_back_to_itself(bytes in vec(any::<u8>(), 0..256)) {
        if let Ok(message) = read(&bytes) {
            let written = match &message {
                Message::Call(call) => call.json(),
                Message::Reply(reply) => reply.json(),
            };
            prop_assert_eq!(read(&written).expect("written"), message);
        }
    }
}
