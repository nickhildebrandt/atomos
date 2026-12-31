// SPDX-License-Identifier: Apache-2.0

//! A subject and its details as a caller hands them over the bus, read
//! into what the kernel is then asked about -- never into a user -- and
//! held to their bounds.

use atomos_authority_model::subject::{
    Claim, DETAILS, Details, Error, KEY, TOTAL, VALUE, details, read,
};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use proptest::prelude::*;

/// A subject of `kind` with `fields`, as `(sa{sv})`.
fn claimed(kind: &str, fields: Vec<(&str, Value)>) -> Value {
    Value::Struct(vec![
        Value::String(kind.to_owned()),
        Value::Array(Array::variant_dictionary(
            fields
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value)),
        )),
    ])
}

/// The details `entries`, as `a{ss}`.
fn shown(entries: &[(&str, &str)]) -> Value {
    Value::Array(Array::string_dictionary(
        entries
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
    ))
}

/// Verifies: REQ-SEC-9. A process is named by a pidfd, or by its pid and
/// its start time together, and a bus connection by its unique name; a
/// `uid` the caller gives beside either is carried as the user the
/// process must run as. Technique:
/// equivalence partitioning by kind and by the fields given. Oracle:
/// polkit's subject forms (`polkit_subject_from_string`) and the
/// CVE-2018-1116 class.
#[test]
fn each_subject_form_names_what_the_kernel_is_asked_about() {
    let uid = ("uid", Value::Int32(1000));
    assert_eq!(
        read(&claimed(
            "unix-process",
            vec![("pidfd", Value::UnixFd(2)), uid.clone()]
        )),
        Ok(Claim::Pidfd {
            index: 2,
            uid: Some(1000)
        })
    );
    assert_eq!(
        read(&claimed(
            "unix-process",
            vec![
                ("pid", Value::Uint32(42)),
                ("start-time", Value::Uint64(9000)),
                uid.clone(),
                ("other", Value::Boolean(true)),
            ]
        )),
        Ok(Claim::Started {
            pid: 42,
            start: 9000,
            uid: Some(1000)
        })
    );
    // A pidfd is taken before a pid beside it.
    assert_eq!(
        read(&claimed(
            "unix-process",
            vec![("pid", Value::Uint32(42)), ("pidfd", Value::UnixFd(0))]
        )),
        Ok(Claim::Pidfd {
            index: 0,
            uid: None
        })
    );
    let name = claimed("system-bus-name", vec![("name", Value::from(":1.42"))]);
    assert_eq!(read(&name), Ok(Claim::BusName(":1.42")));
}

/// Verifies: REQ-SEC-9. A process named so that the kernel cannot be
/// asked about the one meant -- its pid alone, a start time of 0, nothing
/// -- is refused, as is a known field of another type, a field given
/// twice, a bus name that is no unique one and any other kind. Technique:
/// one breaker per refusal. Oracle: the module's table, and polkit's
/// `start-time` 0 meaning "look it up".
#[test]
fn a_subject_not_named_so_the_kernel_can_be_asked_is_refused() {
    let process = |fields| read(&claimed("unix-process", fields)).map(|_| ());
    for fields in [
        vec![("pid", Value::Uint32(42))],
        vec![("pid", Value::Uint32(42)), ("start-time", Value::Uint64(0))],
        vec![("pid", Value::Uint32(0)), ("start-time", Value::Uint64(9))],
        vec![("start-time", Value::Uint64(9))],
        vec![],
    ] {
        assert_eq!(process(fields.clone()), Err(Error::Unnamed), "{fields:?}");
    }
    assert_eq!(
        process(vec![("pidfd", Value::Uint32(3))]),
        Err(Error::Field("pidfd"))
    );
    assert_eq!(
        process(vec![("pid", Value::Int32(42))]),
        Err(Error::Field("pid"))
    );
    assert_eq!(
        process(vec![
            ("pid", Value::Uint32(42)),
            ("start-time", Value::Uint32(9))
        ]),
        Err(Error::Field("start-time"))
    );
    // A user's type other than polkit's `i`, and a value below 0 that is
    // not its `-1`, are refused; `-1` holds nothing.
    let started = |uid| {
        let subject = claimed(
            "unix-process",
            vec![
                ("pid", Value::Uint32(42)),
                ("start-time", Value::Uint64(9)),
                ("uid", uid),
            ],
        );
        read(&subject).map(|claim| match claim {
            Claim::Started { uid, .. } => uid,
            other => panic!("{other:?} is no process named by its start"),
        })
    };
    assert_eq!(started(Value::Uint32(1000)), Err(Error::Field("uid")));
    assert_eq!(started(Value::Int32(-2)), Err(Error::Field("uid")));
    assert_eq!(started(Value::Int32(-1)), Ok(None));
    assert_eq!(
        process(vec![("pid", Value::Uint32(42)), ("pid", Value::Uint32(43))]),
        Err(Error::Twice("pid".to_owned()))
    );
    let bus = |fields| read(&claimed("system-bus-name", fields)).map(|_| ());
    for name in [
        "org.freedesktop.PolicyKit1",
        ":1",
        ":1..2",
        ":1.a b",
        "",
        &format!(":1.{}", "2".repeat(254)),
    ] {
        assert_eq!(
            bus(vec![("name", Value::from(name))]),
            Err(Error::BusName(name.chars().take(64).collect())),
            "{name}"
        );
    }
    assert_eq!(
        bus(vec![("name", Value::Uint32(1))]),
        Err(Error::Field("name"))
    );
    assert_eq!(bus(vec![]), Err(Error::Unnamed));
    assert_eq!(
        read(&claimed(
            "unix-session",
            vec![("session-id", Value::from("1"))]
        )),
        Err(Error::Kind("unix-session".to_owned()))
    );
}

/// Verifies: REQ-SEC-9. Whatever is no `(sa{sv})` is refused by its shape.
/// Technique: one breaker per part of the shape. Oracle: polkit's
/// `CheckAuthorization` signature.
#[test]
fn whatever_is_no_subject_s_shape_is_refused() {
    let entries = |array: Array| Value::Struct(vec![Value::from("unix-process"), array.into()]);
    let not_entries = Array::new(Type::String, vec![Value::from("pid")]).expect("strings");
    for value in [
        Value::from("unix-process"),
        Value::Struct(vec![Value::from("unix-process")]),
        Value::Struct(vec![Value::Uint32(1), shown(&[])]),
        entries(not_entries),
        entries(Array::string_dictionary([(
            "pid".to_owned(),
            "42".to_owned(),
        )])),
    ] {
        assert_eq!(read(&value), Err(Error::Shape), "{value:?}");
    }
}

/// Verifies: REQ-SEC-9. Details read within their bounds, every bound
/// taken at it and refused one past it, a key given twice refused, and
/// whatever is no `a{ss}` refused. Technique: boundary value analysis.
/// Oracle: the module's bounds.
#[test]
fn details_are_read_within_their_bounds_and_refused_beyond_them() {
    assert_eq!(
        details(&shown(&[("unit", "a.service"), ("verb", "start")])),
        Ok(Details::from([
            ("unit".to_owned(), "a.service".to_owned()),
            ("verb".to_owned(), "start".to_owned()),
        ]))
    );
    let key = "k".repeat(KEY);
    let value = "v".repeat(VALUE);
    assert_eq!(
        details(&shown(&[(&key, &value)])).map(|details| details.len()),
        Ok(1)
    );
    let long_key = "k".repeat(KEY + 1);
    let long_value = "v".repeat(VALUE + 1);
    assert_eq!(details(&shown(&[(&long_key, "")])), Err(Error::Large));
    assert_eq!(details(&shown(&[("k", &long_value)])), Err(Error::Large));
    let keys: Vec<String> = (0..=DETAILS).map(|index| format!("k{index}")).collect();
    let many: Vec<(&str, &str)> = keys.iter().map(|key| (key.as_str(), "")).collect();
    assert_eq!(
        details(&shown(&many[..DETAILS])).map(|d| d.len()),
        Ok(DETAILS)
    );
    assert_eq!(details(&shown(&many)), Err(Error::Large));
    // Eight values of 4 KiB fill the total; one byte more is beyond it.
    let filled: Vec<(String, String)> = (0..8)
        .map(|index| (format!("{index}"), "v".repeat(TOTAL / 8 - 1)))
        .collect();
    let value_of = |entries: Vec<(String, String)>| Value::Array(Array::string_dictionary(entries));
    assert_eq!(details(&value_of(filled.clone())).map(|d| d.len()), Ok(8));
    let mut over = filled;
    over.push(("x".to_owned(), String::new()));
    assert_eq!(details(&value_of(over)), Err(Error::Large));
    assert_eq!(
        details(&shown(&[("unit", "a"), ("unit", "b")])),
        Err(Error::Repeated("unit".to_owned()))
    );
    let not_entries = Array::new(Type::String, vec![Value::from("unit")]).expect("strings");
    let not_strings = Array::variant_dictionary([("unit".to_owned(), Value::from("a.service"))]);
    for value in [Value::from("unit"), not_entries.into(), not_strings.into()] {
        assert_eq!(details(&value), Err(Error::Details), "{value:?}");
    }
}

/// Every refusal says what was wrong, a caller's text cut short.
#[test]
fn each_refusal_says_what_was_wrong() {
    for (error, text) in [
        (Error::Shape, "the subject is no (sa{sv})"),
        (
            Error::Kind("unix-session".to_owned()),
            "the subject's kind \"unix-session\" is none the authority resolves: unix-process \
             and system-bus-name are",
        ),
        (
            Error::Field("pid"),
            "the subject's field pid is not of its type",
        ),
        (
            Error::Unnamed,
            "the subject names its process neither by a pidfd nor by its pid and start time",
        ),
        (
            Error::BusName("x".to_owned()),
            "the subject's bus name \"x\" is no unique name",
        ),
        (Error::Details, "the details are no a{ss}"),
        (
            Error::Large,
            "the details are larger than an authority takes",
        ),
        (
            Error::Repeated("unit".to_owned()),
            "the details give \"unit\" twice",
        ),
        (
            Error::Twice("pid".to_owned()),
            "the subject gives its field \"pid\" twice",
        ),
    ] {
        assert_eq!(error.to_string(), text);
    }
    let long = "x".repeat(100);
    assert_eq!(
        read(&claimed(
            "system-bus-name",
            vec![("name", Value::from(long.as_str()))]
        )),
        Err(Error::BusName("x".repeat(64)))
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SEC-9. Whatever fields a process subject gives, a
    /// claim read names its process by a pidfd or by a pid and a start
    /// time both above 0, and carries a user only as the one its process
    /// must run as -- polkit's `-1` none, a value below it refused.
    /// Technique: property over the fields' presence and values. Oracle:
    /// the CVE-2018-1116 class -- the user is the kernel's alone, a user
    /// given only held against it.
    #[test]
    fn a_process_claim_never_rests_on_a_pid_alone(
        pid in proptest::option::of(0u32..4),
        start in proptest::option::of(0u64..4),
        uid in proptest::option::of(any::<i32>()),
    ) {
        let mut fields = Vec::new();
        fields.extend(pid.map(|pid| ("pid", Value::Uint32(pid))));
        fields.extend(start.map(|start| ("start-time", Value::Uint64(start))));
        fields.extend(uid.map(|uid| ("uid", Value::Int32(uid))));
        match read(&claimed("unix-process", fields)) {
            Ok(Claim::Started { pid: read_pid, start: read_start, uid: read_uid }) => {
                prop_assert!(read_pid > 0 && read_start > 0);
                prop_assert_eq!((Some(read_pid), Some(read_start)), (pid, start));
                prop_assert_eq!(read_uid, uid.filter(|uid| *uid != -1).map(i32::cast_unsigned));
            }
            Ok(other) => prop_assert!(false, "{:?}", other),
            Err(Error::Field("uid")) => prop_assert!(uid.is_some_and(|uid| uid < -1)),
            Err(error) => prop_assert_eq!(error, Error::Unnamed),
        }
    }
}
