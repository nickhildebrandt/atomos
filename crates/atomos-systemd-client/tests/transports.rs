// SPDX-License-Identifier: Apache-2.0

//! The client's calls made over each synchronous transport -- a system bus
//! of the test's own, atomos's broker, whose policy lets the test's
//! manager alone own systemd's name, and a private socket as systemd's --
//! each refusal read as its error; and the readings of what the
//! recordings do not hold: the manager's signals, a unit listed with its
//! job, the properties of a service and a timer, and answers of another
//! shape.
//!
//! Requirement: one client of systemd's manager, its answers and refusals
//! typed (the brief, item 1). Techniques: equivalence partitions of each
//! answer -- a value, each refusal systemd names, another error, another
//! shape, no answer -- over each transport, and state transitions of a
//! job's end and a service's main process.

use std::collections::VecDeque;
use std::os::unix::net::UnixListener;
use std::sync::mpsc;
use std::time::Duration;

use atomos_dbus::authentication::Guid;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{BUS, PROPERTIES};
use atomos_dbus::value::{Array, Value};
use atomos_error::said;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_systemd_client::manager::{self, JobRemoved, Mode};
use atomos_systemd_client::service::{self, MainEnded};
use atomos_systemd_client::unit::{self, ActiveState, Listed, LoadState, UnitPath};
use atomos_systemd_client::{Call, Error, timer};
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::timeout::Timeout;

/// The manager's name, as the specification gives it: the test's own
/// oracle, not the client's constant.
const SYSTEMD: &str = "org.freedesktop.systemd1";

/// Its manager's interface.
const MANAGER: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.Manager");

/// A job's object, as the played manager names it.
const JOB: &str = "/org/freedesktop/systemd1/job/42";

/// How the played manager answers `call`: by its member.
fn answer_of(call: &Message) -> Message {
    let member = call.member().map_or_default(ToString::to_string);
    let error = |name: &'static str, text: &str| {
        Message::error(
            call,
            ReverseDomainName::standard(Standard::FreeDesktop, name),
            text,
        )
    };
    match member.as_str() {
        "StartUnit" => Message::method_return(call).and_then(|reply| {
            reply.with_body(vec![Value::ObjectPath(
                ObjectPath::read(JOB).expect("a job"),
            )])
        }),
        "GetUnit" => error(
            "org.freedesktop.systemd1.NoSuchUnit",
            "Unit absent.service not loaded.",
        ),
        "FreezeUnit" => error("org.freedesktop.DBus.Error.AccessDenied", "Access denied"),
        "ThawUnit" => error(
            "org.freedesktop.DBus.Error.InteractiveAuthorizationRequired",
            "Interactive authentication required.",
        ),
        "RestartUnit" => error(
            "org.freedesktop.systemd1.UnitMasked",
            "Unit masked.service is masked.",
        ),
        // A text where a job belongs.
        _ => Message::method_return(call).and_then(|reply| reply.with_body(vec!["no job".into()])),
    }
    .expect("an answer")
}

/// systemd's manager played on `bus`: each call answered by
/// [`answer_of`], until the bus goes.
fn played_on(bus: &Bus) {
    let patience = Timeout::Answer.duration();
    let mut connection = bus.connect();
    assert_eq!(
        connection
            .request_name(
                const { ReverseDomainName::standard(Standard::FreeDesktop, SYSTEMD) },
                4,
                patience,
            )
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        1
    );
    std::thread::spawn(move || {
        while let Ok(received) = connection.receive(patience) {
            if let Some(call) = received.filter(|call| call.kind() == Kind::MethodCall) {
                if call.member().is_some_and(|member| *member == "Subscribe") {
                    // Never answered: the caller waits out its own bound.
                    continue;
                }
                let _ = connection.send(&answer_of(&call), patience);
            }
        }
    });
}

/// What `call` came to over `transport`, its error said.
fn made<A>(
    call: Call<A>,
    transport: &mut impl atomos_systemd_client::Transport,
) -> Result<A, String> {
    call.on(transport, Timeout::Answer.duration())
        .map_err(|error| said(&error))
}

#[test]
fn over_the_bus_each_answer_is_read_and_each_refusal_is_its_error() {
    let bus = Bus::configured("systemd-client", Configuration::system().owning(SYSTEMD));
    played_on(&bus);
    let mut connection = bus.connect();
    let job = manager::start_unit("a.service", Mode::Replace)
        .expect("a call")
        .on(&mut connection, Timeout::Answer.duration())
        .expect("a job");
    assert_eq!(job.path().to_string(), JOB);
    assert!(matches!(
        manager::unit("absent.service")
            .expect("a call")
            .on(&mut connection, Timeout::Answer.duration()),
        Err(Error::NoSuchUnit { text }) if text == "Unit absent.service not loaded."
    ));
    assert_eq!(
        made(
            manager::freeze_unit("a.service").expect("a call"),
            &mut connection
        ),
        Err("the call was denied to its caller: Access denied".to_owned())
    );
    assert_eq!(
        made(
            manager::thaw_unit("a.service").expect("a call"),
            &mut connection
        ),
        Err(
            "systemd's manager would have the call authorised by asking a person: Interactive \
             authentication required."
                .to_owned()
        )
    );
    assert_eq!(
        made(
            manager::restart_unit("masked.service", Mode::Replace).expect("a call"),
            &mut connection
        ),
        Err(
            "the call was refused as org.freedesktop.systemd1.UnitMasked: Unit \
             masked.service is masked."
                .to_owned()
        )
    );
    assert_eq!(
        made(
            manager::stop_unit("a.service", Mode::Replace).expect("a call"),
            &mut connection
        ),
        Err("systemd's manager's answer to StopUnit is not of its method's shape".to_owned())
    );
    // No answer within the caller's bound: the transport's own error.
    let unanswered = manager::subscribe()
        .expect("a call")
        .on(&mut connection, Duration::from_millis(50))
        .expect_err("unanswered");
    assert!(matches!(unanswered, Error::Bus(_)), "{unanswered:?}");
    assert_eq!(
        said(&unanswered),
        "systemd's manager could not be asked: the bus did not answer within 50ms"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn over_the_private_socket_the_call_is_made_without_a_bus() {
    // Partition: the other transport, a manager's private socket, as root
    // speaks to it (the hardware harness to a person's manager).
    let directory = atomos_testkit::shallow::directory("systemd-client")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let socket = directory.path().join("private");
    let listener = UnixListener::bind(&socket).unwrap_or_else(|error| panic!("{}", said(&error)));
    let (heard, called) = mpsc::channel();
    let manager = std::thread::spawn(move || {
        let within = Timeout::Answer.duration();
        let (stream, _) = listener.accept().expect("a connection");
        let mut connection =
            PeerConnection::accept(stream.into(), Guid::new([7; 16]), within).expect("accepted");
        let call = connection.receive(within).expect("read").expect("a call");
        let _ = heard.send((
            call.member().map_or_default(ToString::to_string),
            call.body().map_or_default(<[Value]>::to_vec),
        ));
        connection
            .send(&answer_of(&call), within)
            .expect("answered");
    });
    let mut connection = PeerConnection::open(
        &format!("unix:path={}", socket.display()),
        Timeout::Answer.duration(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let job = manager::start_unit("poweroff.target", Mode::ReplaceIrreversibly)
        .expect("a call")
        .on(&mut connection, Timeout::Answer.duration())
        .expect("a job");
    assert_eq!(job.path().to_string(), JOB);
    assert_eq!(
        called.recv_timeout(Timeout::Answer.duration()),
        Ok((
            "StartUnit".to_owned(),
            vec!["poweroff.target".into(), "replace-irreversibly".into()]
        ))
    );
    manager.join().expect("the manager");
}

#[test]
fn every_mode_of_a_job_is_sent_as_systemd_spells_it() {
    // Oracle: `systemctl(1)`'s `--job-mode=` and `org.freedesktop.systemd1(5)`'s
    // StartUnit, the words the manager takes.
    for (mode, word) in [
        (Mode::Fail, "fail"),
        (Mode::Replace, "replace"),
        (Mode::ReplaceIrreversibly, "replace-irreversibly"),
        (Mode::Isolate, "isolate"),
    ] {
        let call = manager::start_unit("default.target", mode).expect("a call");
        assert_eq!(
            call.message().body().expect("its body"),
            &["default.target".into(), word.into()][..],
            "{mode:?}"
        );
    }
}

/// A reply to `call` of `body`.
fn reply<A>(call: &Call<A>, body: Vec<Value>) -> Message {
    let sent = Message::read(
        &call
            .message()
            .encode(std::num::NonZeroU32::MIN)
            .expect("written"),
    )
    .expect("read");
    Message::method_return(&sent)
        .and_then(|reply| reply.with_body(body))
        .expect("a reply")
}

/// What `call`'s answer reads `body` as, its error said.
fn read_as<A>(call: Call<A>, body: Vec<Value>) -> Result<A, String> {
    let answer = reply(&call, body);
    let (_, reading) = call.into_parts();
    reading.read(&answer).map_err(|error| said(&error))
}

/// `value` as a property's answer, `(v)`.
fn variant(value: Value) -> Vec<Value> {
    vec![Value::Variant(Box::new(value))]
}

#[test]
fn the_properties_of_a_service_are_asked_of_its_unit_and_read_typed() {
    // Partition: each property's type, `u`, `i`, `s` and `t`; and a value
    // of another type, which is no answer of the property.
    let path = UnitPath::of("a.service");
    let asked = |call: &Message| {
        (
            call.path().map_or_default(ToString::to_string),
            call.member().map_or_default(ToString::to_string),
            call.body().map_or_default(<[Value]>::to_vec),
        )
    };
    let call = service::MAIN_PID.of(&path).expect("a call");
    assert_eq!(
        asked(call.message()),
        (
            "/org/freedesktop/systemd1/unit/a_2eservice".to_owned(),
            "Get".to_owned(),
            vec!["org.freedesktop.systemd1.Service".into(), "MainPID".into()]
        )
    );
    assert_eq!(read_as(call, variant(Value::Uint32(42))), Ok(42));
    assert_eq!(
        read_as(
            service::CONTROL_GROUP.of(&path).expect("a call"),
            variant("/system.slice/a.service".into())
        ),
        Ok("/system.slice/a.service".to_owned())
    );
    assert_eq!(
        read_as(
            service::RESULT.of(&path).expect("a call"),
            variant("success".into())
        ),
        Ok("success".to_owned())
    );
    assert_eq!(
        read_as(
            service::EXEC_MAIN_CODE.of(&path).expect("a call"),
            variant(Value::Int32(1))
        ),
        Ok(1)
    );
    assert_eq!(
        read_as(
            service::EXEC_MAIN_STATUS.of(&path).expect("a call"),
            variant(Value::Int32(3))
        ),
        Ok(3)
    );
    // Oracle: org.freedesktop.systemd1(5), `RuntimeMaxUSec` a `t`, infinity
    // `UINT64_MAX`.
    let runtime = service::RUNTIME_MAX.of(&path).expect("a call");
    assert_eq!(
        asked(runtime.message()).2,
        vec![
            "org.freedesktop.systemd1.Service".into(),
            "RuntimeMaxUSec".into()
        ]
    );
    assert_eq!(
        read_as(runtime, variant(Value::Uint64(900_000_000))),
        Ok(900_000_000)
    );
    // Oracle: org.freedesktop.systemd1(5), `NRestarts` a `u` and
    // `ExecMainStartTimestampMonotonic` a `t`, each asked by its name.
    let restarts = service::N_RESTARTS.of(&path).expect("a call");
    assert_eq!(
        asked(restarts.message()).2,
        vec![
            "org.freedesktop.systemd1.Service".into(),
            "NRestarts".into()
        ]
    );
    assert_eq!(read_as(restarts, variant(Value::Uint32(20))), Ok(20));
    let started = service::EXEC_MAIN_START_MONOTONIC
        .of(&path)
        .expect("a call");
    assert_eq!(
        asked(started.message()).2,
        vec![
            "org.freedesktop.systemd1.Service".into(),
            "ExecMainStartTimestampMonotonic".into()
        ]
    );
    assert_eq!(
        read_as(started, variant(Value::Uint64(14_203_117))),
        Ok(14_203_117)
    );
    // A value of another type is no answer of either.
    assert!(
        read_as(
            service::N_RESTARTS.of(&path).expect("a call"),
            variant(Value::Int32(20))
        )
        .is_err()
    );
}

/// `(ss)`: an empty file system's place and options, as systemd says it.
fn laid(place: &str, options: &str) -> Value {
    Value::Struct(vec![place.into(), options.into()])
}

/// `(ssbt)`: a bind's source, place, whether it is left out where its
/// source is missing, and its mount flags, as systemd says it.
fn bind(source: &str, place: &str, if_present: bool, flags: u64) -> Value {
    Value::Struct(vec![
        source.into(),
        place.into(),
        Value::Boolean(if_present),
        Value::Uint64(flags),
    ])
}

/// Verifies: M4.318. Technique: partition. Oracle:
/// org.freedesktop.systemd1(5), `TemporaryFileSystem` an `a(ss)`,
/// `BindPaths` and `BindReadOnlyPaths` each an `a(ssbt)`, as systemd 257
/// said them of `sshd-keygen.service` over the bus in QEMU (2026-12-30).
///
/// Each list is asked of the service by its name and read entry by entry,
/// an empty one as none.
#[test]
fn the_mounts_of_a_service_s_namespace_are_read_entry_by_entry() {
    let path = UnitPath::of("sshd-keygen.service");
    let laid_type = Type::Struct(vec![Type::String, Type::String]);
    let bind_type = Type::Struct(vec![
        Type::String,
        Type::String,
        Type::Boolean,
        Type::Uint64,
    ]);
    let temporary = service::TEMPORARY_FILE_SYSTEMS.of(&path).expect("a call");
    assert_eq!(
        temporary.message().body().map_or_default(<[Value]>::to_vec),
        vec![
            "org.freedesktop.systemd1.Service".into(),
            "TemporaryFileSystem".into()
        ]
    );
    let two = Array::new(
        laid_type,
        vec![laid("/run", ""), laid("/dev/shm", "mode=1777")],
    )
    .expect("an a(ss)");
    assert_eq!(
        read_as(temporary, variant(Value::Array(two))),
        Ok(vec![
            service::Laid {
                place: "/run".to_owned(),
                options: String::new(),
            },
            service::Laid {
                place: "/dev/shm".to_owned(),
                options: "mode=1777".to_owned(),
            },
        ])
    );
    let keep = "/run/atomos-keyring/keep";
    for (property, name) in [
        (&service::BIND_PATHS, "BindPaths"),
        (&service::BIND_READ_ONLY_PATHS, "BindReadOnlyPaths"),
    ] {
        let call = property.of(&path).expect("a call");
        assert_eq!(
            call.message().body().map_or_default(<[Value]>::to_vec),
            vec!["org.freedesktop.systemd1.Service".into(), name.into()]
        );
        let one = Array::new(bind_type.clone(), vec![bind(keep, keep, false, 16_384)])
            .expect("an a(ssbt)");
        assert_eq!(
            read_as(call, variant(Value::Array(one))),
            Ok(vec![service::Bound {
                source: keep.to_owned(),
                place: keep.to_owned(),
                if_present: false,
                mount_flags: 16_384,
            }])
        );
        let none = Array::new(bind_type.clone(), Vec::new()).expect("an a(ssbt)");
        assert_eq!(
            read_as(
                property.of(&path).expect("a call"),
                variant(Value::Array(none))
            ),
            Ok(Vec::new())
        );
    }
}

/// Verifies: M4.318. Technique: partition. Oracle:
/// org.freedesktop.systemd1(5), the three lists' types as
/// [`the_mounts_of_a_service_s_namespace_are_read_entry_by_entry`] has them.
///
/// An entry of another shape, a field of another type, and a value that
/// is no list make the list no answer.
#[test]
fn a_list_of_a_service_s_namespace_of_another_shape_is_no_answer() {
    let path = UnitPath::of("sshd-keygen.service");
    let keep = "/run/atomos-keyring/keep";
    // A list of one entry of `fields`, typed as they are.
    let listed = |fields: Vec<Value>| {
        Value::Array(
            Array::new(
                Type::Struct(fields.iter().map(Value::type_of).collect()),
                vec![Value::Struct(fields)],
            )
            .expect("a list"),
        )
    };
    let number = || Value::Uint32(1);
    // An empty file system said with a third field, or a place or options
    // as a number; and a text where the list is: no answer.
    for fields in [
        vec!["/run".into(), "".into(), "".into()],
        vec![number(), "".into()],
        vec!["/run".into(), number()],
    ] {
        let list = variant(listed(fields));
        let call = service::TEMPORARY_FILE_SYSTEMS.of(&path).expect("a call");
        assert!(read_as(call, list).is_err());
    }
    let call = service::TEMPORARY_FILE_SYSTEMS.of(&path).expect("a call");
    assert!(read_as(call, variant("/run".into())).is_err());
    // A bind said as an empty file system is; a source or a place as a
    // number, whether it is left out as a text, its flags as a `u`; and a
    // text where the list is: no answer of either list.
    let no = || Value::Boolean(false);
    for property in [&service::BIND_PATHS, &service::BIND_READ_ONLY_PATHS] {
        for fields in [
            vec![keep.into(), keep.into()],
            vec![number(), keep.into(), no(), Value::Uint64(0)],
            vec![keep.into(), number(), no(), Value::Uint64(0)],
            vec![keep.into(), keep.into(), "no".into(), Value::Uint64(0)],
            vec![keep.into(), keep.into(), no(), Value::Uint32(16_384)],
        ] {
            let call = property.of(&path).expect("a call");
            assert!(read_as(call, variant(listed(fields))).is_err());
        }
        let call = property.of(&path).expect("a call");
        assert!(read_as(call, variant(keep.into())).is_err());
    }
}

#[test]
fn the_properties_of_a_timer_and_a_unit_are_read_typed_and_another_type_is_none() {
    let path = UnitPath::of("a.timer");
    let call = timer::NEXT_ELAPSE_REALTIME.of(&path).expect("a call");
    assert_eq!(
        call.message().body().expect("its body"),
        &[
            "org.freedesktop.systemd1.Timer".into(),
            "NextElapseUSecRealtime".into()
        ][..]
    );
    assert_eq!(
        read_as(call, variant(Value::Uint64(1_766_000_000_000_000))),
        Ok(1_766_000_000_000_000)
    );
    assert_eq!(
        read_as(
            timer::LAST_TRIGGER.of(&path).expect("a call"),
            variant(Value::Uint64(0))
        ),
        Ok(0)
    );
    assert_eq!(
        read_as(
            timer::RESULT.of(&path).expect("a call"),
            variant("success".into())
        ),
        Ok("success".to_owned())
    );
    assert_eq!(
        read_as(
            unit::SUB_STATE.of(&path).expect("a call"),
            variant("waiting".into())
        ),
        Ok("waiting".to_owned())
    );
    assert_eq!(
        read_as(
            unit::FREEZER_STATE.of(&path).expect("a call"),
            variant("frozen".into())
        ),
        Ok("frozen".to_owned())
    );
    let success = unit::SUCCESS_ACTION.of(&path).expect("a call");
    assert_eq!(
        success.message().body().expect("its body"),
        &[
            "org.freedesktop.systemd1.Unit".into(),
            "SuccessAction".into()
        ][..]
    );
    assert_eq!(
        read_as(success, variant("reboot".into())),
        Ok("reboot".to_owned())
    );
    assert_eq!(timer::LAST_TRIGGER.name(), "LastTriggerUSec");
    assert_eq!(
        format!("{:?}", timer::LAST_TRIGGER),
        "Property { interface: \"org.freedesktop.systemd1.Timer\", name: \"LastTriggerUSec\", .. }"
    );
    // Another type, a value not in a variant, two values: not the
    // property's answer.
    let shapeless = "systemd's manager's answer to Get is not of its method's shape".to_owned();
    for body in [
        variant(Value::Uint32(0)),
        vec![Value::Uint64(0)],
        vec![Value::Uint64(0), Value::Uint64(0)],
    ] {
        assert_eq!(
            read_as(timer::LAST_TRIGGER.of(&path).expect("a call"), body),
            Err(shapeless.clone())
        );
    }
    assert_eq!(
        read_as(
            unit::ACTIVE_STATE.of(&path).expect("a call"),
            variant("sleeping".into())
        ),
        Err(shapeless)
    );
}

#[test]
fn every_state_is_read_from_the_word_systemd_spells_it_by() {
    for state in ActiveState::ALL {
        assert_eq!(ActiveState::read(state.word()), Some(state));
    }
    for state in LoadState::ALL {
        assert_eq!(LoadState::read(state.word()), Some(state));
    }
    assert_eq!(
        ActiveState::ALL.map(ActiveState::word),
        [
            "active",
            "reloading",
            "inactive",
            "failed",
            "activating",
            "deactivating",
            "maintenance",
            "refreshing"
        ]
    );
    assert_eq!(
        LoadState::ALL.map(LoadState::word),
        [
            "stub",
            "loaded",
            "not-found",
            "bad-setting",
            "error",
            "merged",
            "masked"
        ]
    );
    assert_eq!(ActiveState::read("Active"), None);
    assert_eq!(LoadState::read(""), None);
}

/// A unit listed, `(ssssssouso)`, its job `job`.
fn listed(job: (u32, &str, &str)) -> Value {
    Value::Struct(vec![
        "a.service".into(),
        "A".into(),
        "loaded".into(),
        "activating".into(),
        "start".into(),
        "".into(),
        Value::ObjectPath(
            ObjectPath::read("/org/freedesktop/systemd1/unit/a_2eservice").expect("a path"),
        ),
        Value::Uint32(job.0),
        job.1.into(),
        Value::ObjectPath(ObjectPath::read(job.2).expect("a path")),
    ])
}

#[test]
fn a_unit_listed_with_its_job_has_it_and_a_list_of_another_shape_is_none() {
    let call = || manager::units_by_patterns(&[ActiveState::Failed], &[]).expect("a call");
    assert_eq!(
        call().message().body().expect("its body"),
        &[
            Value::Array(Array::new(Type::String, vec!["failed".into()]).expect("as")),
            Value::Array(Array::new(Type::String, Vec::new()).expect("as")),
        ][..]
    );
    let units = |items: Vec<Value>| {
        vec![Value::Array(
            Array::new(items[0].type_of(), items).expect("an array"),
        )]
    };
    assert_eq!(
        read_as(call(), units(vec![listed((7, "start", JOB))])),
        Ok(vec![Listed {
            name: "a.service".to_owned(),
            description: "A".to_owned(),
            load_state: LoadState::Loaded,
            active_state: ActiveState::Activating,
            sub_state: "start".to_owned(),
            following: String::new(),
            path: UnitPath::of("a.service"),
            job: Some((7, "start".to_owned(), ObjectPath::read(JOB).expect("a job"))),
        }])
    );
    let shapeless = Err(
        "systemd's manager's answer to ListUnitsByPatterns is not of its method's shape".to_owned(),
    );
    // A unit of nine fields; a unit whose object is not a unit's; no list.
    let Value::Struct(mut short) = listed((0, "", "/")) else {
        unreachable!("a structure");
    };
    short.pop();
    let Value::Struct(mut elsewhere) = listed((0, "", "/")) else {
        unreachable!("a structure");
    };
    elsewhere[6] =
        Value::ObjectPath(ObjectPath::read("/org/freedesktop/systemd1").expect("a path"));
    assert_eq!(
        read_as(call(), units(vec![Value::Struct(short)])),
        shapeless
    );
    assert_eq!(
        read_as(call(), units(vec![Value::Struct(elsewhere)])),
        shapeless
    );
    assert_eq!(read_as(call(), Vec::new()), shapeless);
}

#[test]
fn an_answer_of_another_kind_or_shape_is_none_of_its_method_s() {
    // `GetUnitByPIDFD` with an invocation of numbers, `GetNameOwner` with a
    // well-known name, `GetUnit` with an object not a unit's, a method that
    // answers nothing answered with something.
    let pidfd = std::fs::File::open("/dev/null").expect("a descriptor");
    let placed = manager::unit_of_process(pidfd.into()).expect("a call");
    assert_eq!(placed.message().unix_fds(), 1);
    let unit_path = Value::ObjectPath(
        ObjectPath::read("/org/freedesktop/systemd1/unit/a_2eservice").expect("a path"),
    );
    assert_eq!(
        read_as(
            placed,
            vec![
                unit_path.clone(),
                "a.service".into(),
                Value::Array(Array::new(Type::Uint32, Vec::new()).expect("au")),
            ]
        ),
        Err("systemd's manager's answer to GetUnitByPIDFD is not of its method's shape".to_owned())
    );
    // Too few values: `GetUnitByPIDFD` without its invocation, `GetAll`
    // without its properties.
    let pidfd = std::fs::File::open("/dev/null").expect("a descriptor");
    assert_eq!(
        read_as(
            manager::unit_of_process(pidfd.into()).expect("a call"),
            vec![unit_path.clone(), "a.service".into()]
        ),
        Err("systemd's manager's answer to GetUnitByPIDFD is not of its method's shape".to_owned())
    );
    assert_eq!(
        read_as(
            unit::described(&UnitPath::of("a.service")).expect("a call"),
            Vec::new()
        ),
        Err("systemd's manager's answer to GetAll is not of its method's shape".to_owned())
    );
    assert_eq!(
        read_as(manager::owner().expect("a call"), vec![SYSTEMD.into()]),
        Err("systemd's manager's answer to GetNameOwner is not of its method's shape".to_owned())
    );
    assert_eq!(
        read_as(
            manager::unit("a.service").expect("a call"),
            vec![Value::ObjectPath(
                ObjectPath::read("/org/freedesktop/systemd1").expect("a path")
            )]
        ),
        Err("systemd's manager's answer to GetUnit is not of its method's shape".to_owned())
    );
    assert_eq!(
        read_as(
            manager::freeze_unit("a.service").expect("a call"),
            vec![unit_path]
        ),
        Err("systemd's manager's answer to FreezeUnit is not of its method's shape".to_owned())
    );
    // A call or a signal handed in as an answer.
    let call = manager::subscribe().expect("a call");
    let signal =
        Message::signal("/org/freedesktop/systemd1", MANAGER, "Reloading").expect("a signal");
    let (message, reading) = call.into_parts();
    assert_eq!(reading.method(), "Subscribe");
    assert_eq!(
        format!("{reading:?}"),
        "Answer { method: \"Subscribe\", .. }"
    );
    for answer in [&message, &signal] {
        assert!(matches!(
            reading.read(answer),
            Err(Error::Unexpected {
                method: "Subscribe"
            })
        ));
    }
}

/// The manager's `JobRemoved` of the job [`JOB`], ended as `result`, sent
/// by `sender`.
fn job_removed(sender: &str, result: &str) -> Message {
    job_removed_of(JOB, sender, result)
}

/// The manager's `JobRemoved` of the job `job`, ended as `result`, sent by
/// `sender`.
fn job_removed_of(job: &str, sender: &str, result: &str) -> Message {
    Message::signal("/org/freedesktop/systemd1", MANAGER, "JobRemoved")
        .and_then(|signal| signal.with_sender(sender))
        .and_then(|signal| {
            signal.with_body(vec![
                Value::Uint32(42),
                Value::ObjectPath(ObjectPath::read(job).expect("a job")),
                "a.service".into(),
                result.into(),
            ])
        })
        .expect("a signal")
}

#[test]
fn a_job_s_end_is_heard_from_the_manager_alone() {
    let rule: MatchRule = manager::jobs_removed().expect("a rule");
    let done = job_removed(":1.1", "done");
    assert_eq!(
        rule.to_string(),
        "type='signal',sender='org.freedesktop.systemd1',interface='org.freedesktop.systemd1.Manager',member='JobRemoved'"
    );
    let heard = JobRemoved::read(&done, ":1.1").expect("its end");
    assert_eq!(heard.id, 42);
    assert_eq!(heard.job.path().to_string(), JOB);
    assert_eq!(heard.unit, "a.service");
    assert!(heard.done());
    assert!(
        !JobRemoved::read(&job_removed(":1.1", "failed"), ":1.1")
            .expect("its end")
            .done()
    );
    // Another sender, another signal, a body of another shape.
    assert_eq!(JobRemoved::read(&done, ":1.2"), None);
    let reloading = Message::signal("/org/freedesktop/systemd1", MANAGER, "Reloading")
        .and_then(|signal| signal.with_sender(":1.1"))
        .and_then(|signal| signal.with_body(vec![Value::Boolean(true)]))
        .expect("a signal");
    assert_eq!(JobRemoved::read(&reloading, ":1.1"), None);
    let garbled = Message::signal("/org/freedesktop/systemd1", MANAGER, "JobRemoved")
        .and_then(|signal| signal.with_sender(":1.1"))
        .and_then(|signal| signal.with_body(vec![Value::Uint32(42)]))
        .expect("a signal");
    assert_eq!(JobRemoved::read(&garbled, ":1.1"), None);
}

/// The bus's `NameOwnerChanged` of `name`, from `sender`, to `owner`.
fn owner_changed(sender: &str, name: &str, owner: &str) -> Message {
    Message::signal("/org/freedesktop/DBus", BUS, "NameOwnerChanged")
        .and_then(|signal| signal.with_sender(sender))
        .and_then(|signal| signal.with_body(vec![name.into(), "".into(), owner.into()]))
        .expect("a signal")
}

#[test]
fn the_manager_came_where_the_bus_says_its_name_is_held() {
    let rule = manager::owner_changed().expect("a rule");
    let held = owner_changed("org.freedesktop.DBus", SYSTEMD, ":1.7");
    assert!(manager::came(&held));
    assert!(rule.matches(&held));
    // Its release, another name, a sender that is not the bus, or a call:
    // not its coming.
    assert!(!manager::came(&owner_changed(
        "org.freedesktop.DBus",
        SYSTEMD,
        ""
    )));
    assert!(!manager::came(&owner_changed(
        "org.freedesktop.DBus",
        "org.example.Other",
        ":1.7"
    )));
    assert!(!manager::came(&owner_changed(":1.9", SYSTEMD, ":1.7")));
    let other = owner_changed("org.freedesktop.DBus", "org.example.Other", ":1.7");
    assert!(!rule.matches(&other));
    assert!(!manager::came(
        manager::start_unit("a.target", Mode::Replace)
            .expect("a call")
            .message()
    ));
    // Who holds the name now: the new owner, nobody, or no word of it.
    assert_eq!(manager::owner_now(&held).as_deref(), Some(":1.7"));
    assert_eq!(
        manager::owner_now(&owner_changed("org.freedesktop.DBus", SYSTEMD, "")).as_deref(),
        Some("")
    );
    assert_eq!(manager::owner_now(&other), None);
    assert_eq!(
        manager::owner_now(&owner_changed(":1.9", SYSTEMD, ":1.7")),
        None
    );
}

#[test]
fn a_job_s_end_is_waited_for_and_what_came_before_it_is_kept_in_order() {
    // The played manager answers each start with the job [`JOB`]; for
    // `a.service` it then says the end of another job and the end of its
    // own, for `silent.service` nothing.
    let patience = Timeout::Answer.duration();
    let bus = Bus::configured(
        "systemd-client-job",
        Configuration::system().owning(SYSTEMD),
    );
    let mut played = bus.connect();
    assert_eq!(
        played
            .request_name(
                const { ReverseDomainName::standard(Standard::FreeDesktop, SYSTEMD) },
                4,
                patience,
            )
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        1
    );
    let manager = played.unique_name().to_string();
    let sender = manager.clone();
    std::thread::spawn(move || {
        while let Ok(received) = played.receive(patience) {
            let Some(call) = received.filter(|call| call.kind() == Kind::MethodCall) else {
                continue;
            };
            let started = Message::method_return(&call)
                .and_then(|reply| {
                    reply.with_body(vec![Value::ObjectPath(
                        ObjectPath::read(JOB).expect("a job"),
                    )])
                })
                .expect("an answer");
            let _ = played.send(&started, patience);
            if call.body().ok().and_then(|body| body.first().cloned()) == Some("a.service".into()) {
                let other = job_removed_of("/org/freedesktop/systemd1/job/41", &sender, "done");
                let _ = played.send(&other, patience);
                let _ = played.send(&job_removed(&sender, "done"), patience);
            }
        }
    });
    let mut connection = bus.connect();
    connection
        .add_match(&manager::jobs_removed().expect("a rule"), patience)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut deferred = VecDeque::new();
    let job = made(
        manager::start_unit("a.service", Mode::Replace).expect("a call"),
        &mut connection,
    )
    .expect("a job");
    let removed = manager::ended(&mut connection, &job, &manager, patience, &mut deferred)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .expect("its end");
    assert_eq!(removed.job, job);
    assert!(removed.done());
    let before: Vec<String> = deferred
        .iter()
        .filter_map(|message| JobRemoved::read(message, &manager))
        .map(|removed| removed.job.path().to_string())
        .collect();
    assert_eq!(before, ["/org/freedesktop/systemd1/job/41"]);
    let silent = made(
        manager::start_unit("silent.service", Mode::Replace).expect("a call"),
        &mut connection,
    )
    .expect("a job");
    let within = Duration::from_millis(50);
    let unended = manager::ended(&mut connection, &silent, &manager, within, &mut deferred)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(unended, None);
}

/// The manager's change of the service `a.service`'s interface, `interface`,
/// sent by `sender`: its main process `main`, ended with `code`.
fn changed(sender: &str, interface: &str, main: u32, code: i32) -> Message {
    let properties = Array::dictionary(
        Type::String,
        Type::Variant,
        vec![
            (
                "MainPID".into(),
                Value::Variant(Box::new(Value::Uint32(main))),
            ),
            (
                "ExecMainCode".into(),
                Value::Variant(Box::new(Value::Int32(code))),
            ),
            (
                "ExecMainStatus".into(),
                Value::Variant(Box::new(Value::Int32(3))),
            ),
        ],
    )
    .expect("a{sv}");
    let invalidated = Array::new(Type::String, Vec::new()).expect("as");
    Message::signal(
        "/org/freedesktop/systemd1/unit/a_2eservice",
        PROPERTIES,
        "PropertiesChanged",
    )
    .and_then(|signal| signal.with_sender(sender))
    .and_then(|signal| {
        signal.with_body(vec![
            interface.into(),
            Value::Array(properties),
            Value::Array(invalidated),
        ])
    })
    .expect("a signal")
}

#[test]
fn a_service_s_main_process_ended_is_heard_from_the_manager_alone() {
    let path = UnitPath::of("a.service");
    assert_eq!(
        service::changes(&path).expect("a rule").to_string(),
        "type='signal',sender='org.freedesktop.systemd1',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged',path='/org/freedesktop/systemd1/unit/a_2eservice',arg0='org.freedesktop.systemd1.Service'"
    );
    let service = "org.freedesktop.systemd1.Service";
    assert_eq!(
        MainEnded::read(&changed(":1.1", service, 0, 1), ":1.1"),
        Some(MainEnded {
            unit: path,
            code: 1,
            status: 3
        })
    );
    // Still running; no code yet; another interface; another sender.
    for (message, manager) in [
        (changed(":1.1", service, 7, 1), ":1.1"),
        (changed(":1.1", service, 0, 0), ":1.1"),
        (
            changed(":1.1", "org.freedesktop.systemd1.Unit", 0, 1),
            ":1.1",
        ),
        (changed(":1.1", service, 0, 1), ":1.2"),
    ] {
        assert_eq!(MainEnded::read(&message, manager), None);
    }
    // A change of another shape: its interface alone.
    let shapeless = Message::signal(
        "/org/freedesktop/systemd1/unit/a_2eservice",
        PROPERTIES,
        "PropertiesChanged",
    )
    .and_then(|signal| signal.with_sender(":1.1"))
    .and_then(|signal| signal.with_body(vec![service.into()]))
    .expect("a signal");
    assert_eq!(MainEnded::read(&shapeless, ":1.1"), None);
    assert_eq!(MainEnded::told(&shapeless), None);
    // On the manager's private socket no message carries a sender: told
    // whoever sent it, never read as the bus's manager's.
    let unsent = Message::signal(
        "/org/freedesktop/systemd1/unit/a_2eservice",
        PROPERTIES,
        "PropertiesChanged",
    )
    .and_then(|signal| signal.with_body(changed(":1.1", service, 0, 1).body()?.to_vec()))
    .expect("a signal");
    assert!(unsent.sender().is_none());
    assert_eq!(MainEnded::read(&unsent, ":1.1"), None);
    assert_eq!(
        MainEnded::told(&unsent),
        Some(MainEnded {
            unit: UnitPath::of("a.service"),
            code: 1,
            status: 3
        })
    );
    assert_eq!(MainEnded::told(&changed(":1.1", service, 7, 1)), None);
}

#[test]
fn a_unit_s_object_is_one_step_below_the_units_and_names_its_unit() {
    assert_eq!(
        UnitPath::of("atomos-portal.service").to_string(),
        "/org/freedesktop/systemd1/unit/atomos_2dportal_2eservice"
    );
    // A first digit, an underscore and a byte past ASCII are escaped; a
    // later digit is not; the empty name is a lone `_`.
    assert_eq!(
        UnitPath::of("1a_b2\u{e9}.service").as_ref(),
        "/org/freedesktop/systemd1/unit/_31a_5fb2_c3_a9_2eservice"
    );
    assert_eq!(
        UnitPath::of("").as_ref(),
        "/org/freedesktop/systemd1/unit/_"
    );
    assert_eq!(UnitPath::of("").name().as_deref(), Some(""));
    for elsewhere in [
        "/org/freedesktop/systemd1",
        "/org/freedesktop/systemd1/unit",
        "/org/freedesktop/systemd1/unit/",
        "/org/freedesktop/systemd1/unit/a/b",
        "/org/freedesktop/systemd1/units/a",
        "/org/freedesktop/systemd1/job/7",
    ] {
        assert_eq!(UnitPath::read(elsewhere), None, "{elsewhere}");
    }
    // An `_` that begins no escape is itself, as systemd reads it; bytes
    // that are no UTF-8 are no name.
    assert_eq!(
        UnitPath::read("/org/freedesktop/systemd1/unit/a_zz")
            .expect("a unit's object")
            .name()
            .as_deref(),
        Some("a_zz")
    );
    assert_eq!(
        UnitPath::read("/org/freedesktop/systemd1/unit/_ff")
            .expect("a unit's object")
            .name(),
        None
    );
}

#[test]
fn every_error_says_what_failed() {
    assert_eq!(
        said(&Error::Unexpected { method: "GetUnit" }),
        "systemd's manager's answer to GetUnit is not of its method's shape"
    );
    let message = Message::method_call("not a path", "Get").expect_err("refused");
    assert!(
        said(&Error::Message(message))
            .starts_with("a message to or from systemd's manager broke the protocol: ")
    );
    let value = Array::new(Type::String, vec![Value::Uint32(1)]).expect_err("refused");
    assert!(
        said(&Error::Value(value))
            .starts_with("a value of a call to systemd's manager could not be made: ")
    );
    let rule = MatchRule::new()
        .member("Not a member")
        .expect_err("refused");
    assert!(
        said(&Error::Rule(rule))
            .starts_with("a match rule of systemd's manager's signals could not be made: ")
    );
}
