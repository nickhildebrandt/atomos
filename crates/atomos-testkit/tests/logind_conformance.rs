// SPDX-License-Identifier: Apache-2.0

//! The stand-in held to systemd 257's logind: each method by the partition
//! of its checks, in `src/login`'s order and with its words; each property
//! by its value; each signal logind sends of itself. The oracle is
//! systemd 257.13's source as the module's comments name it, and
//! `org.freedesktop.login1(5)` for the signatures.
//!
//! Its own process: each test holds a bus, logind and connections, which a
//! test binary's descriptors are shared by.

use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::time::Duration;

use atomos_dbus::connection::Connection;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::PROPERTIES;
use atomos_dbus::value::Value;
use atomos_namespace::ReverseDomainName;
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::logind::{
    Departure, INTERFACE, Inhibitor, Logind, MANAGER, Member, NAME, NULL, PATH, SEAT, SESSION,
    Seat, Session, State, USER, User, escaped,
};
use atomos_testkit::timeout::Timeout;

/// How long an answer is waited for.
const PATIENCE: Duration = Timeout::Answer.duration();

/// The test's system bus, logind's name the test's.
fn logind_bus() -> Bus {
    Bus::configured("logind-test", Configuration::system().owning(NAME.word()))
}

/// A machine of session `31` of user 1000 on `seat0`.
fn machine() -> State {
    State::of(Session::graphical("31", 1000))
}

/// Session `31`'s object.
const SESSION_31: &str = "/org/freedesktop/login1/session/_331";

/// A client of `bus` that hears every signal logind sends.
fn listener(bus: &Bus) -> Connection {
    let mut client = bus.connect();
    let rule = MatchRule::new().kind(Kind::Signal);
    client.add_match(&rule, PATIENCE).expect("matched");
    client
}

/// The call of `member` of `interface` on logind's object `path` with
/// `body`, addressed to logind.
fn call_of(path: &str, interface: ReverseDomainName, member: &str, body: Vec<Value>) -> Message {
    Message::method_call(path, member)
        .and_then(|call| call.with_interface(interface))
        .and_then(|call| call.with_destination(NAME.word()))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// `member` of `interface` called on logind's object `path` with `body`:
/// its answer, or the error's name and words.
fn ask(
    client: &mut Connection,
    path: &str,
    interface: ReverseDomainName,
    member: &str,
    body: Vec<Value>,
) -> Result<Message, String> {
    let call = call_of(path, interface, member, body);
    // A refusal said as the connection says it: another failure says
    // itself in the assertion that expected a refusal.
    client
        .call(&call, PATIENCE)
        .map_err(|error| atomos_error::said(&error))
}

/// The first value of `answer`'s body.
fn first(answer: &Message) -> Value {
    answer.body().expect("its body")[0].clone()
}

/// Property `name` of `interface` on `path`, or the error.
fn get(client: &mut Connection, path: &str, interface: &str, name: &str) -> Result<Value, String> {
    ask(
        client,
        path,
        PROPERTIES,
        "Get",
        vec![interface.into(), name.into()],
    )
    .map(|answer| first(&answer).variant().expect("a variant").clone())
}

/// The refusal `name` with the words `text`.
fn refusal(name: &str, text: &str) -> Result<(), String> {
    Err(format!("the call was refused as {name}: {text}"))
}

/// [`ask`]'s outcome without the answer: its refusal's name and words.
fn outcome_of(
    client: &mut Connection,
    path: &str,
    interface: ReverseDomainName,
    member: &str,
    body: Vec<Value>,
) -> Result<(), String> {
    ask(client, path, interface, member, body).map(drop)
}

/// [`outcome_of`] of session `31`.
fn of_session(client: &mut Connection, member: &str, body: Vec<Value>) -> Result<(), String> {
    outcome_of(client, SESSION_31, SESSION, member, body)
}

/// An object path as a value.
fn path(text: &str) -> Value {
    Value::ObjectPath(atomos_dbus::names::ObjectPath::read(text).expect("a path"))
}

/// `answer` without the answer: its refusal's name and words.
fn refusal_of(answer: Result<Message, String>) -> Result<(), String> {
    answer.map(drop)
}

/// The next signal `client` hears: its member and body.
fn next_signal(client: &mut Connection) -> (String, Vec<Value>) {
    loop {
        let message = client
            .receive(PATIENCE)
            .expect("read")
            .expect("a signal in time");
        if message.kind() == Kind::Signal
            && message.sender().map(AsRef::as_ref) != Some("org.freedesktop.DBus")
        {
            return (
                message.member().map_or_default(ToString::to_string),
                message.body().expect("its body").to_vec(),
            );
        }
    }
}

/// `PropertiesChanged`'s changed values, by name.
fn changed(body: &[Value]) -> Vec<(String, Value)> {
    body[1]
        .array()
        .expect("a dictionary")
        .entries()
        .map(|(name, value)| {
            (
                name.string().expect("a name").to_owned(),
                value.variant().expect("a variant").clone(),
            )
        })
        .collect()
}

/// Verifies: a session, a user and the caller's session are found as
/// logind finds them, and one it does not keep is refused with its words.
/// Technique: partition (an ID kept, one not, the caller's spellings, a
/// machine of no session). Oracle: `logind-dbus.c`'s `get_sender_session`,
/// `method_get_session`, `method_get_session_by_pid` and `get_user`.
#[test]
fn a_session_or_user_is_found_by_its_id_and_an_unknown_one_refused() {
    let bus = logind_bus();
    let logind = Logind::start(&bus, machine());
    let mut client = bus.connect();
    for id in ["31", "", "self", "auto"] {
        let found = ask(&mut client, PATH, MANAGER, "GetSession", vec![id.into()]).expect("found");
        assert_eq!(first(&found), path(SESSION_31), "{id:?}");
    }
    assert_eq!(
        outcome_of(&mut client, PATH, MANAGER, "GetSession", vec!["99".into()]),
        refusal(
            "org.freedesktop.login1.NoSuchSession",
            "No session '99' known"
        )
    );
    for pid in [0_u32, 4242] {
        let found = ask(
            &mut client,
            PATH,
            MANAGER,
            "GetSessionByPID",
            vec![pid.into()],
        )
        .expect("found");
        assert_eq!(first(&found), path(SESSION_31));
    }
    let user = ask(&mut client, PATH, MANAGER, "GetUser", vec![1000_u32.into()]).expect("found");
    assert_eq!(first(&user), path("/org/freedesktop/login1/user/_1000"));
    assert_eq!(
        outcome_of(&mut client, PATH, MANAGER, "GetUser", vec![7_u32.into()]),
        refusal(
            "org.freedesktop.login1.NoSuchUser",
            "User ID 7 is not logged in or lingering"
        )
    );
    drop(logind);
    let _empty = Logind::start(&bus, State::default());
    for id in ["", "self"] {
        assert_eq!(
            outcome_of(&mut client, PATH, MANAGER, "GetSession", vec![id.into()]),
            refusal(
                "org.freedesktop.login1.NoSessionForPID",
                "Caller does not belong to any known session."
            ),
            "{id:?}"
        );
    }
    assert_eq!(
        outcome_of(
            &mut client,
            PATH,
            MANAGER,
            "GetSession",
            vec!["auto".into()]
        ),
        refusal(
            "org.freedesktop.login1.NoSessionForPID",
            "Caller does not belong to any known session and doesn't own any suitable session."
        )
    );
    assert_eq!(
        outcome_of(
            &mut client,
            PATH,
            MANAGER,
            "GetSessionByPID",
            vec![0_u32.into()]
        ),
        refusal(
            "org.freedesktop.login1.NoSessionForPID",
            "Caller does not belong to any known session."
        )
    );
    assert_eq!(
        outcome_of(
            &mut client,
            PATH,
            MANAGER,
            "GetSessionByPID",
            vec![9_u32.into()]
        ),
        refusal(
            "org.freedesktop.login1.NoSessionForPID",
            "PID 9 does not belong to any known session"
        )
    );
}

/// Verifies: every property the table lists is answered with the state's
/// value and of the table's type, on its own object alone. Technique:
/// partition over the objects and their properties (a seat and none, a
/// display and none). Oracle: `INTERFACE`'s signatures, and the state.
#[test]
fn every_listed_property_is_the_state_s_value_of_its_listed_type() {
    let bus = logind_bus();
    let mut state = machine();
    state.docked = true;
    state.inhibitors = vec![
        Inhibitor::block("handle-lid-switch:idle", 0),
        Inhibitor {
            mode: "block-weak".to_owned(),
            ..Inhibitor::block("sleep", 0)
        },
    ];
    let session_path = state.sessions[0].path();
    let seat_path = state.seats[0].path();
    let user_path = state.users[0].path();
    let logind = Logind::start(&bus, state);
    let mut client = bus.connect();
    let expected: Vec<(&str, &str, Value)> = vec![
        (PATH, "Docked", true.into()),
        (PATH, "LidClosed", false.into()),
        (PATH, "BlockInhibited", "idle:handle-lid-switch".into()),
        (PATH, "BlockWeakInhibited", "sleep".into()),
        (PATH, "DelayInhibited", "".into()),
        (&seat_path, "Id", "seat0".into()),
        (
            &user_path,
            "Display",
            Value::Struct(vec!["31".into(), path(SESSION_31)]),
        ),
        (&session_path, "Id", "31".into()),
        (&session_path, "VTNr", 2_u32.into()),
        (
            &session_path,
            "Seat",
            Value::Struct(vec!["seat0".into(), path(&seat_path)]),
        ),
        (&session_path, "Class", "user".into()),
        (&session_path, "Active", true.into()),
        (&session_path, "IdleHint", false.into()),
        (&session_path, "IdleSinceHint", 0_u64.into()),
        (&session_path, "IdleSinceHintMonotonic", 0_u64.into()),
        (&session_path, "LockedHint", false.into()),
    ];
    let mut answered = 0;
    for listed in INTERFACE {
        let Member::Property {
            interface,
            name,
            signature,
        } = listed
        else {
            continue;
        };
        let (object, _, value) = expected
            .iter()
            .find(|(object, property, _)| {
                property == name
                    && match *interface {
                        of if of == MANAGER.word() => *object == PATH,
                        of if of == SEAT.word() => *object == seat_path,
                        of if of == USER.word() => *object == user_path,
                        _ => *object == session_path,
                    }
            })
            .unwrap_or_else(|| panic!("{interface}.{name} expected"));
        let read = get(&mut client, object, interface, name).expect("read");
        assert_eq!(&read, value, "{interface}.{name}");
        assert_eq!(read.type_of().to_string(), *signature, "{interface}.{name}");
        answered += 1;
    }
    assert_eq!(answered, expected.len());
    // A session without a seat, a user without a display.
    logind.change(|state| {
        state.sessions[0].seat = None;
        state.users[0].display = None;
    });
    let nowhere = || Value::Struct(vec!["".into(), path("/")]);
    assert_eq!(
        get(&mut client, &session_path, SESSION.word(), "Seat"),
        Ok(nowhere())
    );
    assert_eq!(
        get(&mut client, &user_path, USER.word(), "Display"),
        Ok(nowhere())
    );
}

/// Verifies: what logind does not serve is refused as sd-bus refuses it --
/// an object, a method, a property, an interface not the object's, a
/// signature not the method's -- and what polkit denies as a denial.
/// Technique: partition over the refusals. Oracle: sd-bus's
/// `bus-objects.c` words, and `EACCES` as sd-bus says an errno.
#[test]
fn what_logind_does_not_serve_or_polkit_refuses_is_refused_with_sd_bus_s_words() {
    let bus = logind_bus();
    let mut state = machine();
    state.denied = vec!["Suspend".to_owned()];
    let user_path = state.users[0].path();
    let _logind = Logind::start(&bus, state);
    let mut client = bus.connect();
    let nowhere = "/org/freedesktop/login1/session/_399";
    assert_eq!(
        outcome_of(&mut client, nowhere, SESSION, "Lock", Vec::new()),
        refusal(
            "org.freedesktop.DBus.Error.UnknownObject",
            &format!("Unknown object '{nowhere}'.")
        )
    );
    assert_eq!(
        outcome_of(&mut client, PATH, MANAGER, "PowerOff", vec![true.into()]),
        refusal(
            "org.freedesktop.DBus.Error.UnknownMethod",
            "Unknown method PowerOff or interface org.freedesktop.login1.Manager."
        )
    );
    assert_eq!(
        outcome_of(&mut client, PATH, SESSION, "Lock", Vec::new()),
        refusal(
            "org.freedesktop.DBus.Error.UnknownMethod",
            "Unknown method Lock or interface org.freedesktop.login1.Session."
        )
    );
    assert_eq!(
        outcome_of(&mut client, &user_path, USER, "Terminate", Vec::new()),
        refusal(
            "org.freedesktop.DBus.Error.UnknownMethod",
            "Unknown method Terminate or interface org.freedesktop.login1.User."
        )
    );
    assert_eq!(
        outcome_of(
            &mut client,
            PATH,
            MANAGER,
            "GetSession",
            vec![31_u32.into()]
        ),
        refusal(
            "org.freedesktop.DBus.Error.InvalidArgs",
            "Invalid arguments 'u' to call org.freedesktop.login1.Manager.GetSession(), \
             expecting 's'."
        )
    );
    assert_eq!(
        outcome_of(&mut client, PATH, MANAGER, "Suspend", vec![false.into()]),
        refusal(
            "org.freedesktop.DBus.Error.AccessDenied",
            "Permission denied"
        )
    );
}

/// Verifies: a property logind does not serve, or asked for otherwise than
/// sd-bus reads it, is refused with sd-bus's words; one asked with more
/// than its two texts is read. Technique: partition over the refusals.
/// Oracle: sd-bus's `bus-objects.c` (`object_find_and_run`).
#[test]
fn a_property_not_served_or_not_named_is_refused_with_sd_bus_s_words() {
    let bus = logind_bus();
    let _logind = Logind::start(&bus, machine());
    let mut client = bus.connect();
    for (object, interface, name) in [
        (PATH, MANAGER, "HandleLidSwitch"),
        (PATH, SESSION, "Active"),
    ] {
        assert_eq!(
            get(&mut client, object, interface.word(), name).map(drop),
            refusal(
                "org.freedesktop.DBus.Error.UnknownProperty",
                &format!("Unknown interface {interface} or property {name}.")
            )
        );
    }
    assert_eq!(
        outcome_of(
            &mut client,
            PATH,
            PROPERTIES,
            "GetAll",
            vec![MANAGER.word().into()]
        ),
        refusal(
            "org.freedesktop.DBus.Error.UnknownMethod",
            "Unknown method GetAll or interface org.freedesktop.DBus.Properties."
        )
    );
    assert_eq!(
        outcome_of(
            &mut client,
            PATH,
            PROPERTIES,
            "Get",
            vec![MANAGER.word().into()]
        ),
        refusal(
            "org.freedesktop.DBus.Error.InvalidArgs",
            "Expected interface and member parameters"
        )
    );
    // A property read with more than its two texts is read.
    assert_eq!(
        outcome_of(
            &mut client,
            PATH,
            PROPERTIES,
            "Get",
            vec![MANAGER.word().into(), "Docked".into(), 1_u32.into()]
        ),
        Ok(())
    );
}

/// Verifies: a method asked without an interface finds none, as sd-bus
/// finds none. Oracle: sd-bus's `object_find_and_run`, and the C
/// library's word of a missing text.
#[test]
fn a_method_asked_without_an_interface_is_unknown() {
    let bus = logind_bus();
    let _logind = Logind::start(&bus, machine());
    let mut client = bus.connect();
    let call = Message::method_call(PATH, "Suspend")
        .and_then(|call| call.with_destination(NAME.word()))
        .and_then(|call| call.with_body(vec![false.into()]))
        .expect("a call");
    assert_eq!(
        client
            .call(&call, PATIENCE)
            .map(drop)
            .map_err(|error| atomos_error::said(&error)),
        refusal(
            "org.freedesktop.DBus.Error.UnknownMethod",
            "Unknown method Suspend or interface (null)."
        )
    );
}

/// Verifies: a session's devices are its controller's alone, each taken
/// once, given as `/dev/null` with whether the session is behind, paused
/// and given back -- and every other order refused with logind's words.
/// Technique: state transition (no controller, controller, taken, paused,
/// released), and partition of the refusals. Oracle: `method_take_control`,
/// `session_set_controller`'s `-EBUSY`, `method_take_device`,
/// `session_device_new`'s `-ENODEV`, `method_release_device`,
/// `method_pause_device_complete`.
#[test]
fn a_session_s_devices_are_taken_by_its_one_controller_once_each() {
    let bus = logind_bus();
    let _logind = Logind::start(&bus, machine());
    let mut controller = bus.connect();
    let mut other = bus.connect();
    let not_in_control = || {
        refusal(
            "org.freedesktop.login1.NotInControl",
            "You are not in control of this session",
        )
    };
    assert_eq!(
        of_session(&mut controller, "TakeDevice", device(NULL)),
        not_in_control()
    );
    assert_eq!(
        of_session(&mut controller, "TakeControl", vec![true.into()]),
        refusal(
            "org.freedesktop.DBus.Error.AccessDenied",
            "Only owner of session may take control"
        )
    );
    for _ in 0..2 {
        ask(
            &mut controller,
            SESSION_31,
            SESSION,
            "TakeControl",
            vec![false.into()],
        )
        .expect("in control, and again");
    }
    assert_eq!(
        of_session(&mut other, "TakeControl", vec![false.into()]),
        refusal("System.Error.EBUSY", "Device or resource busy")
    );
    assert_eq!(
        of_session(&mut controller, "TakeDevice", device((13, 64))),
        refusal("System.Error.ENODEV", "No such device")
    );
    let mut taken = ask(
        &mut controller,
        SESSION_31,
        SESSION,
        "TakeDevice",
        device(NULL),
    )
    .expect("taken");
    assert_eq!(taken.body().expect("its body")[1], false.into(), "in front");
    let descriptor: OwnedFd = taken.take_fds().remove(0);
    let mut nothing = Vec::new();
    std::fs::File::from(descriptor)
        .read_to_end(&mut nothing)
        .expect("/dev/null read");
    assert_eq!(nothing, [0_u8; 0]);
    assert_eq!(
        of_session(&mut controller, "TakeDevice", device(NULL)),
        refusal(
            "org.freedesktop.login1.DeviceIsTaken",
            "Device already taken"
        )
    );
    for member in ["PauseDeviceComplete", "ReleaseDevice"] {
        assert_eq!(
            of_session(&mut other, member, device(NULL)),
            not_in_control()
        );
        ask(&mut controller, SESSION_31, SESSION, member, device(NULL)).expect("done");
    }
    for member in ["PauseDeviceComplete", "ReleaseDevice"] {
        assert_eq!(
            of_session(&mut controller, member, device(NULL)),
            refusal("org.freedesktop.login1.DeviceNotTaken", "Device not taken")
        );
    }
}

/// Verifies: control is released by its controller alone, with the
/// devices it took, and taken again after; the caller's session is reached
/// by its aliases. Technique: state-transition (no controller, in control,
/// released, in control again) and partition (the controller and another;
/// `self`, `auto` and an alias of no session). Oracle:
/// `method_release_control`, `session_drop_controller` and
/// `session_object_find`'s aliases, systemd 257.13.
#[test]
fn control_is_released_by_its_controller_alone_and_taken_again() {
    let bus = logind_bus();
    let logind = Logind::start(&bus, machine());
    let mut controller = bus.connect();
    let mut other = bus.connect();
    let not_in_control = refusal(
        "org.freedesktop.login1.NotInControl",
        "You are not in control of this session",
    );
    let auto = format!("{PATH}/session/auto");
    let released =
        |client: &mut Connection| outcome_of(client, &auto, SESSION, "ReleaseControl", Vec::new());
    assert_eq!(released(&mut controller), not_in_control);
    ask(
        &mut controller,
        &auto,
        SESSION,
        "TakeControl",
        vec![false.into()],
    )
    .expect("in control");
    ask(
        &mut controller,
        SESSION_31,
        SESSION,
        "TakeDevice",
        device(NULL),
    )
    .expect("taken");
    assert_eq!(released(&mut other), not_in_control);
    released(&mut controller).expect("released");
    let session = &logind.state().sessions[0];
    assert_eq!((&session.controller, &session.taken), (&None, &Vec::new()));
    // Nobody in control: another takes it, by the other alias.
    ask(
        &mut other,
        &format!("{PATH}/session/self"),
        SESSION,
        "TakeControl",
        vec![false.into()],
    )
    .expect("in control again");
    assert_eq!(
        logind.state().sessions[0].controller.as_deref(),
        Some(other.unique_name().to_string().as_str())
    );
    // An alias of no session's, and the aliases where there is none.
    for (state, alias) in [(machine(), "other"), (State::default(), "auto")] {
        logind.change(|kept| *kept = state);
        let path = format!("{PATH}/session/{alias}");
        assert_eq!(
            outcome_of(
                &mut controller,
                &path,
                SESSION,
                "ReleaseControl",
                Vec::new()
            ),
            refusal(
                "org.freedesktop.DBus.Error.UnknownObject",
                &format!("Unknown object '{path}'.")
            )
        );
    }
}

/// The arguments of a device's numbers.
fn device(numbers: (u32, u32)) -> Vec<Value> {
    vec![numbers.0.into(), numbers.1.into()]
}

/// Verifies: device numbers no device has are refused before anything
/// else, a session of a class that takes none is refused, and so is a
/// session another user owns. Technique: boundary (the last major and
/// minor, one past each) and partition (each class; owner and not).
/// Oracle: `DEVICE_MAJOR_VALID`, `DEVICE_MINOR_VALID`,
/// `SESSION_CLASS_CAN_TAKE_DEVICE`, `method_take_control`'s owner check.
#[test]
fn numbers_of_no_device_a_class_of_none_and_another_s_session_are_refused() {
    let bus = logind_bus();
    let mut state = machine();
    state.sessions[0].class = "background".to_owned();
    let logind = Logind::start(&bus, state);
    let mut client = bus.connect();
    let invalid = refusal(
        "org.freedesktop.DBus.Error.InvalidArgs",
        "Device major/minor is not valid.",
    );
    for member in ["TakeDevice", "ReleaseDevice", "PauseDeviceComplete"] {
        for numbers in [(1 << 12, 0), (0, 1 << 20)] {
            assert_eq!(
                of_session(&mut client, member, device(numbers)),
                invalid,
                "{member} {numbers:?}"
            );
        }
    }
    let last = ((1 << 12) - 1, (1 << 20) - 1);
    let unsupported = refusal(
        "org.freedesktop.DBus.Error.NotSupported",
        "Session class doesn't support taking device control.",
    );
    assert_eq!(
        of_session(&mut client, "TakeDevice", device(last)),
        unsupported
    );
    for class in ["user", "user-early", "greeter", "lock-screen"] {
        logind.change(|state| state.sessions[0].class = class.to_owned());
        assert_eq!(
            of_session(&mut client, "TakeDevice", device(last)),
            refusal(
                "org.freedesktop.login1.NotInControl",
                "You are not in control of this session",
            ),
            "{class}"
        );
    }
    logind.change(|state| state.sessions[0].foreign = true);
    assert_eq!(
        of_session(&mut client, "TakeControl", vec![false.into()]),
        refusal(
            "org.freedesktop.DBus.Error.AccessDenied",
            "Only owner of session may take control"
        )
    );
}

/// Verifies: a session behind is told so with its device, one without a
/// seat is given none, nor is a session given another seat's device.
/// Technique: partition (in front, behind; no seat, its seat, another).
/// Oracle: `method_take_device`'s `!sd->active`, and `session_device_new`'s
/// `-EPERM` said by sd-bus.
#[test]
fn a_device_of_a_session_behind_is_inactive_and_one_without_a_seat_has_none() {
    let bus = logind_bus();
    let mut state = machine();
    state.sessions[0].active = false;
    state.seats.push(Seat {
        id: "seat1".to_owned(),
        terminals: false,
        devices: vec![(13, 64)],
    });
    let logind = Logind::start(&bus, state);
    let mut client = bus.connect();
    ask(
        &mut client,
        SESSION_31,
        SESSION,
        "TakeControl",
        vec![false.into()],
    )
    .expect("in control");
    let taken = ask(&mut client, SESSION_31, SESSION, "TakeDevice", device(NULL)).expect("taken");
    assert_eq!(taken.body().expect("its body")[1], true.into(), "behind");
    let not_permitted = refusal(
        "org.freedesktop.DBus.Error.AccessDenied",
        "Operation not permitted",
    );
    assert_eq!(
        of_session(&mut client, "TakeDevice", device((13, 64))),
        not_permitted,
        "seat1's"
    );
    logind.change(|state| state.sessions[0].seat = None);
    assert_eq!(
        of_session(&mut client, "TakeDevice", device((13, 64))),
        not_permitted,
        "no seat"
    );
}

/// Verifies: a controller whose connection leaves the bus is dropped, and
/// its devices with it -- its session has neither -- and another
/// connection takes control and the same device anew. Technique: state
/// transition (in control, gone). Oracle:
/// `session_set_controller`'s bus track, `session_drop_controller`.
#[test]
fn a_controller_that_leaves_the_bus_is_dropped_with_its_devices() {
    let bus = logind_bus();
    let logind = Logind::start(&bus, machine());
    let mut controller = bus.connect();
    let mut other = listener(&bus);
    ask(
        &mut controller,
        SESSION_31,
        SESSION,
        "TakeControl",
        vec![false.into()],
    )
    .expect("in control");
    ask(
        &mut controller,
        SESSION_31,
        SESSION,
        "TakeDevice",
        device(NULL),
    )
    .expect("taken");
    drop(controller);
    // Dropped, with the device it took, once logind heard the bus say it
    // left: waited for on what logind's thread tells it did.
    logind
        .changed()
        .awaited("the controller that left dropped", Timeout::Answer, || {
            logind.state().sessions[0].controller.is_none()
        });
    assert_eq!(logind.state().sessions[0].taken, [(0_u32, 0_u32); 0]);
    ask(
        &mut other,
        SESSION_31,
        SESSION,
        "TakeControl",
        vec![false.into()],
    )
    .expect("in control");
    ask(&mut other, SESSION_31, SESSION, "TakeDevice", device(NULL)).expect("taken anew");
    let session = &logind.state().sessions[0];
    assert_eq!(
        session.controller.as_deref(),
        Some(other.unique_name().as_ref())
    );
    assert_eq!(session.taken, [NULL]);
}

/// Verifies: a hint changed is announced with its value, and one set to
/// what it is is not; `Lock` and `Unlock` send the signal of their name,
/// before their answer. Technique: state transition (each hint to true,
/// to true again). Oracle: `session_set_locked_hint`,
/// `session_set_idle_hint`, `session_send_lock`.
#[test]
fn a_hint_changed_is_announced_and_a_lock_is_signalled_before_its_answer() {
    let bus = logind_bus();
    let logind = Logind::start(&bus, machine());
    let mut client = listener(&bus);
    for _ in 0..2 {
        ask(
            &mut client,
            SESSION_31,
            SESSION,
            "SetLockedHint",
            vec![true.into()],
        )
        .expect("told");
    }
    let (member, body) = next_signal(&mut client);
    assert_eq!(member, "PropertiesChanged");
    assert_eq!(changed(&body), [("LockedHint".to_owned(), true.into())]);
    for _ in 0..2 {
        ask(
            &mut client,
            SESSION_31,
            SESSION,
            "SetIdleHint",
            vec![true.into()],
        )
        .expect("told");
    }
    let (_, body) = next_signal(&mut client);
    let idle = changed(&body);
    let names: Vec<&str> = idle.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        ["IdleHint", "IdleSinceHint", "IdleSinceHintMonotonic"]
    );
    let since = logind.state().sessions[0].idle_since;
    assert!(since.0 > 0 && since.1 > 0, "{since:?}");
    assert_eq!(idle[1].1, since.0.into());
    for member in ["Lock", "Unlock"] {
        ask(&mut client, SESSION_31, SESSION, member, Vec::new()).expect("answered");
        // The signal came first: it is read already.
        assert!(client.pending(), "{member} signalled before its answer");
        assert_eq!(next_signal(&mut client).0, member);
    }
    // The second of each hint announced nothing: the next signal is the
    // test's own.
    logind.send(atomos_testkit::logind::session_new(
        "32",
        "/org/freedesktop/login1/session/_332",
    ));
    assert_eq!(next_signal(&mut client).0, "SessionNew");
    let state = logind.state();
    assert!(state.sessions[0].locked_hint && state.sessions[0].idle_hint);
}

/// Verifies: a hint or brightness of a session another user owns is
/// refused with logind's words; a hint, a lock, an idle hint of a class or
/// type without it too; and a lock of another's session polkit denies,
/// before its class is looked at, while its owner is asked no polkit.
/// Technique: partition (owner and not; each class; graphical and not;
/// denied and granted). Oracle: `method_set_locked_hint`,
/// `method_set_idle_hint`, `method_lock`, `method_set_brightness`,
/// `SESSION_CLASS_CAN_LOCK`, `SESSION_CLASS_CAN_IDLE`,
/// `SESSION_TYPE_IS_GRAPHICAL`.
#[test]
fn hints_and_locks_are_refused_to_others_and_to_sessions_without_them() {
    let classes = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(classes.path().join("backlight/panel")).expect("a device");
    let bus = logind_bus();
    let mut state = machine();
    state.sessions[0].foreign = true;
    state.classes = Some(classes.path().to_owned());
    let logind = Logind::start(&bus, state);
    let mut client = bus.connect();
    let mut asked = |member: &str, body: Vec<Value>| of_session(&mut client, member, body);
    let denied = |text: &str| refusal("org.freedesktop.DBus.Error.AccessDenied", text);
    let unsupported = |text: &str| refusal("org.freedesktop.DBus.Error.NotSupported", text);
    assert_eq!(
        asked("SetLockedHint", vec![true.into()]),
        denied("Only owner of session may set locked hint")
    );
    assert_eq!(
        asked("SetIdleHint", vec![true.into()]),
        denied("Only owner of session may set idle hint")
    );
    assert_eq!(
        asked(
            "SetBrightness",
            vec!["backlight".into(), "panel".into(), 1_u32.into()]
        ),
        denied("Only owner of session may change brightness.")
    );
    let no_lock = "Session does not support lock screen.";
    let no_idle = "Idle hint control is not supported on non-graphical and non-user sessions.";
    logind.change(|state| {
        state.sessions[0].foreign = false;
        state.sessions[0].class = "greeter".to_owned();
    });
    assert_eq!(
        asked("SetLockedHint", vec![true.into()]),
        unsupported(no_lock)
    );
    assert_eq!(asked("Lock", Vec::new()), unsupported(no_lock));
    assert_eq!(asked("Unlock", Vec::new()), unsupported(no_lock));
    assert_eq!(
        asked("SetIdleHint", vec![true.into()]),
        Ok(()),
        "a greeter idles"
    );
    logind.change(|state| state.sessions[0].class = "background".to_owned());
    assert_eq!(
        asked("SetIdleHint", vec![false.into()]),
        unsupported(no_idle)
    );
    logind.change(|state| {
        state.sessions[0].class = "user-early".to_owned();
        state.sessions[0].kind = "tty".to_owned();
        state.denied = vec!["Lock".to_owned()];
    });
    assert_eq!(
        asked("SetIdleHint", vec![false.into()]),
        unsupported(no_idle)
    );
    assert_eq!(asked("SetLockedHint", vec![true.into()]), Ok(()));
    for kind in ["x11", "mir"] {
        logind.change(|state| state.sessions[0].kind = kind.to_owned());
        assert_eq!(asked("SetIdleHint", vec![false.into()]), Ok(()), "{kind}");
    }
    // The owner is asked no polkit; another is.
    assert_eq!(asked("Lock", Vec::new()), Ok(()));
    logind.change(|state| state.sessions[0].foreign = true);
    assert_eq!(asked("Lock", Vec::new()), denied("Permission denied"));
    assert_eq!(asked("Unlock", Vec::new()), Ok(()));
    logind.change(|state| state.sessions[0].class = "greeter".to_owned());
    assert_eq!(
        asked("Lock", Vec::new()),
        denied("Permission denied"),
        "polkit first"
    );
}

/// `Inhibit`'s arguments: `what` held back in `mode`, by a test.
fn inhibit(what: &str, mode: &str) -> Vec<Value> {
    vec![what.into(), "a test".into(), "to see".into(), mode.into()]
}

/// Verifies: a what, a mode or a delay logind does not know is refused
/// with its words, before polkit is asked; polkit's denial comes then.
/// Technique: partition of the refusals. Oracle: `method_inhibit`,
/// `inhibit_what_from_string`, `inhibit_mode_from_string`.
#[test]
fn an_inhibitor_logind_does_not_know_is_refused_before_polkit_is_asked() {
    let bus = logind_bus();
    let mut state = machine();
    state.denied = vec!["Inhibit".to_owned()];
    let _logind = Logind::start(&bus, state);
    let mut client = bus.connect();
    for (what, mode, text) in [
        ("", "block", "Invalid what specification "),
        ("sleep:nap", "block", "Invalid what specification sleep:nap"),
        ("sleep", "late", "Invalid mode specification late"),
        (
            "idle",
            "delay",
            "Delay inhibitors only supported for shutdown and sleep",
        ),
    ] {
        assert_eq!(
            outcome_of(&mut client, PATH, MANAGER, "Inhibit", inhibit(what, mode)),
            refusal("org.freedesktop.DBus.Error.InvalidArgs", text),
            "{what} {mode}"
        );
    }
    assert_eq!(
        outcome_of(
            &mut client,
            PATH,
            MANAGER,
            "Inhibit",
            inhibit("idle", "block")
        ),
        refusal(
            "org.freedesktop.DBus.Error.AccessDenied",
            "Permission denied"
        )
    );
}

/// Verifies: an inhibitor is handed out as a descriptor and listed while
/// its holder holds it, its mode's property announced as it starts and as
/// it is let go -- a weak block as a block; a sleep underway refuses one of
/// sleep. Technique: state transition (handed, held, let go). Oracle:
/// `method_inhibit`, `inhibitor_start`, `inhibitor_stop`,
/// `bus_manager_send_inhibited_change`, `method_list_inhibitors`.
#[test]
fn an_inhibitor_is_held_by_its_descriptor_and_listed_while_it_is() {
    let bus = logind_bus();
    let mut state = machine();
    state.inhibitors = vec![Inhibitor::block("handle-power-key", 0)];
    let logind = Logind::start(&bus, state);
    let mut client = listener(&bus);
    let mut answer = ask(
        &mut client,
        PATH,
        MANAGER,
        "Inhibit",
        inhibit("sleep:shutdown", "delay"),
    )
    .expect("inhibited");
    let (member, body) = next_signal(&mut client);
    assert_eq!(member, "PropertiesChanged");
    assert_eq!(
        changed(&body),
        [("DelayInhibited".to_owned(), "shutdown:sleep".into())]
    );
    let held = answer.take_fds().remove(0);
    assert_eq!(logind.inhibitors(), (1, 1));
    let listed = ask(&mut client, PATH, MANAGER, "ListInhibitors", Vec::new()).expect("listed");
    let items = first(&listed).array().expect("an array").items().to_vec();
    let uid = atomos_syscall::process::getuid().as_raw();
    assert_eq!(
        items,
        [
            Value::Struct(vec![
                "handle-power-key".into(),
                "a test".into(),
                "held by the test".into(),
                "block".into(),
                0_u32.into(),
                1_u32.into(),
            ]),
            Value::Struct(vec![
                "shutdown:sleep".into(),
                "a test".into(),
                "to see".into(),
                "delay".into(),
                uid.into(),
                std::process::id().into(),
            ]),
        ]
    );
    // Let go once every copy of the descriptor is closed -- the stand-in's
    // own, of the answer it sent, too: the announcement says when.
    drop(held);
    let (_, body) = next_signal(&mut client);
    assert_eq!(changed(&body), [("DelayInhibited".to_owned(), "".into())]);
    assert_eq!(logind.inhibitors(), (1, 0));
    let listed = ask(&mut client, PATH, MANAGER, "ListInhibitors", Vec::new()).expect("listed");
    assert_eq!(first(&listed).array().expect("an array").items().len(), 1);
    logind.sleep(true);
    assert_eq!(
        next_signal(&mut client),
        ("PrepareForSleep".to_owned(), vec![true.into()])
    );
    assert_eq!(
        outcome_of(
            &mut client,
            PATH,
            MANAGER,
            "Inhibit",
            inhibit("sleep", "delay")
        ),
        refusal(
            "org.freedesktop.login1.OperationInProgress",
            "The operation inhibition has been requested for is already running"
        )
    );
    let weak = ask(
        &mut client,
        PATH,
        MANAGER,
        "Inhibit",
        inhibit("idle", "block-weak"),
    )
    .expect("not of sleep");
    // A weak block is announced as a block, of the blocks' value.
    let blocks = || vec![("BlockInhibited".to_owned(), Value::from("handle-power-key"))];
    let (_, body) = next_signal(&mut client);
    assert_eq!(changed(&body), blocks());
    drop(weak);
    let (_, body) = next_signal(&mut client);
    assert_eq!(changed(&body), blocks());
    logind.sleep(false);
    assert_eq!(
        next_signal(&mut client),
        ("PrepareForSleep".to_owned(), vec![false.into()])
    );
    // The record, taken before the call and read apart from the stand-in,
    // holds it as the stand-in does: every call, each time it is read.
    let record = logind.record();
    ask(&mut client, PATH, MANAGER, "Suspend", vec![false.into()]).expect("answered");
    assert_eq!(logind.bodies("Suspend"), [vec![Value::from(false)]]);
    assert_eq!(record.calls(), logind.calls());
    assert_eq!(
        record.calls().last().map(|call| call.member.as_str()),
        Some("Suspend")
    );
}

/// Verifies: the inhibitors others hold, replaced, announce each mode
/// whose inhibitors changed -- a weak block as a block -- even where what
/// they hold back did not, and nothing where none did. Technique: state
/// transition. Oracle: `inhibitor_start` and `inhibitor_stop`'s
/// `bus_manager_send_inhibited_change`.
#[test]
fn inhibitors_replaced_announce_each_mode_whose_inhibitors_changed() {
    let bus = logind_bus();
    let logind = Logind::start(&bus, machine());
    let mut client = listener(&bus);
    let mut announced = |property: &str, value: &str| {
        let (_, body) = next_signal(&mut client);
        assert_eq!(changed(&body), [(property.to_owned(), value.into())]);
    };
    let idle = |uid| Inhibitor::block("idle", uid);
    let weak = Inhibitor {
        mode: "block-weak".to_owned(),
        ..Inhibitor::block("sleep", 0)
    };
    let delay = Inhibitor {
        mode: "delay".to_owned(),
        ..Inhibitor::block("shutdown", 0)
    };
    logind.set_inhibitors(vec![idle(1000)]);
    announced("BlockInhibited", "idle");
    logind.set_inhibitors(vec![idle(0)]);
    announced("BlockInhibited", "idle");
    logind.set_inhibitors(vec![idle(0), weak.clone()]);
    announced("BlockInhibited", "idle");
    logind.set_inhibitors(vec![idle(0), weak.clone(), delay.clone()]);
    announced("DelayInhibited", "shutdown");
    logind.set_inhibitors(vec![idle(0), weak, delay]);
    logind.set_active("31", false);
    let (_, body) = next_signal(&mut client);
    assert_eq!(changed(&body), [("Active".to_owned(), false.into())]);
    assert!(!logind.state().sessions[0].active);
}

/// `member` of `interface` called on logind's object `path` with `body`,
/// and what `client` reads in the order it came until the answer: the
/// signals logind sent before it -- their members and bodies -- and the
/// answer, the bus keeping the order of one sender's messages.
fn said_before(
    client: &mut Connection,
    (path, interface, member): (&str, ReverseDomainName, &str),
    body: Vec<Value>,
) -> (Vec<(String, Vec<Value>)>, Message) {
    let call = call_of(path, interface, member, body);
    let serial = client.send(&call, PATIENCE).expect("sent");
    let mut said = Vec::new();
    loop {
        let message = client
            .receive(PATIENCE)
            .expect("read")
            .expect("the answer in time");
        if message.reply_serial() == Some(serial) {
            return (said, message);
        }
        if message.sender().map(AsRef::as_ref) != Some("org.freedesktop.DBus") {
            said.push((
                message.member().map_or_default(ToString::to_string),
                message.body().expect("its body").to_vec(),
            ));
        }
    }
}

/// Verifies: every change the stand-in announces -- a session switched, a
/// sleep begun, the inhibitors others hold, a change the test announces
/// itself -- is said before the answer to any call made after it, and the
/// answer is of the state it says: changed and said as one step, as
/// logind's one thread does, never changed at once and said after calls
/// answered between. Technique: state transition, each announcing change
/// once, its witness asked at once and the stream read in order. Oracle:
/// logind's single-threaded loop (`sd-event`): a change's
/// `PropertiesChanged` or `PrepareForSleep` is sent in the turn that makes
/// it, before the next call is read.
#[test]
fn a_change_announced_is_said_before_the_answer_to_any_call_after_it() {
    let bus = logind_bus();
    let logind = Logind::start(&bus, machine());
    let mut client = listener(&bus);
    let asked =
        |interface: ReverseDomainName, name: &str| vec![interface.word().into(), name.into()];
    let value = |answer: &Message| first(answer).variant().expect("a variant").clone();
    let one_change = |said: &[(String, Vec<Value>)]| -> Vec<(String, Value)> {
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].0, "PropertiesChanged");
        changed(&said[0].1)
    };
    logind.set_active("31", false);
    let (said, answer) = said_before(
        &mut client,
        (SESSION_31, PROPERTIES, "Get"),
        asked(SESSION, "Active"),
    );
    assert_eq!(one_change(&said), [("Active".to_owned(), false.into())]);
    assert_eq!(value(&answer), false.into());
    logind.sleep(true);
    let (said, answer) = said_before(
        &mut client,
        (PATH, MANAGER, "Inhibit"),
        inhibit("sleep", "delay"),
    );
    assert_eq!(said, [("PrepareForSleep".to_owned(), vec![true.into()])]);
    assert_eq!(
        answer.error_name().map(AsRef::as_ref),
        Some("org.freedesktop.login1.OperationInProgress")
    );
    logind.set_inhibitors(vec![Inhibitor::block("idle", 0)]);
    let (said, answer) = said_before(
        &mut client,
        (PATH, PROPERTIES, "Get"),
        asked(MANAGER, "BlockInhibited"),
    );
    assert_eq!(
        one_change(&said),
        [("BlockInhibited".to_owned(), "idle".into())]
    );
    assert_eq!(value(&answer), "idle".into());
    logind.announce(|state| {
        state.lid_closed = true;
        vec![atomos_testkit::logind::properties_changed(
            PATH,
            MANAGER,
            vec![("LidClosed", true.into())],
            &[],
        )]
    });
    let (said, answer) = said_before(
        &mut client,
        (PATH, PROPERTIES, "Get"),
        asked(MANAGER, "LidClosed"),
    );
    assert_eq!(one_change(&said), [("LidClosed".to_owned(), true.into())]);
    assert_eq!(value(&answer), true.into());
}

/// Verifies: a brightness is written to the device's file whole, and every
/// other case refused in logind's order. Technique: partition (each
/// subsystem; a name of no file, of a path, of a dot; no seat; behind; no
/// such device). Oracle: `method_set_brightness`.
#[test]
fn a_brightness_is_written_to_its_device_and_every_other_case_refused() {
    let classes = tempfile::tempdir().expect("a directory");
    for subsystem in ["backlight", "leds"] {
        std::fs::create_dir_all(classes.path().join(subsystem).join("panel")).expect("a device");
    }
    let bus = logind_bus();
    let mut state = machine();
    state.classes = Some(classes.path().to_owned());
    let logind = Logind::start(&bus, state);
    let mut client = bus.connect();
    let set = |client: &mut Connection, subsystem: &str, name: &str| {
        ask(
            client,
            SESSION_31,
            SESSION,
            "SetBrightness",
            vec![subsystem.into(), name.into(), 42_u32.into()],
        )
    };
    for subsystem in ["backlight", "leds"] {
        set(&mut client, subsystem, "panel").expect("written");
        let written = std::fs::read_to_string(
            classes
                .path()
                .join(subsystem)
                .join("panel")
                .join("brightness"),
        )
        .expect("the level");
        assert_eq!(written, "42\n");
    }
    assert_eq!(
        refusal_of(set(&mut client, "drm", "panel")),
        refusal(
            "org.freedesktop.DBus.Error.NotSupported",
            "Subsystem type drm not supported, must be one of 'backlight' or 'leds'."
        )
    );
    for name in ["", ".", "..", "a/b"] {
        assert_eq!(
            refusal_of(set(&mut client, "backlight", name)),
            refusal(
                "org.freedesktop.DBus.Error.InvalidArgs",
                &format!("Not a valid device name {name}, refusing.")
            )
        );
    }
    assert_eq!(
        refusal_of(set(&mut client, "backlight", "absent")),
        refusal(
            "System.Error.ENODEV",
            "Failed to open device backlight:absent: No such device"
        )
    );
    logind.change(|state| state.sessions[0].active = false);
    assert_eq!(
        refusal_of(set(&mut client, "backlight", "panel")),
        refusal(
            "org.freedesktop.login1.NotYourDevice",
            "Session is not in foreground, refusing."
        )
    );
    logind.change(|state| state.sessions[0].seat = None);
    assert_eq!(
        refusal_of(set(&mut client, "backlight", "panel")),
        refusal(
            "org.freedesktop.login1.NotYourDevice",
            "Your session has no seat, refusing."
        )
    );
    logind.change(|state| {
        state.sessions[0].seat = Some("seat0".to_owned());
        state.sessions[0].active = true;
        state.classes = None;
    });
    assert_eq!(
        refusal_of(set(&mut client, "backlight", "panel")),
        refusal(
            "System.Error.ENODEV",
            "Failed to open device backlight:panel: No such device"
        )
    );
}

/// Verifies: a seat switches to a terminal of its, and refuses the
/// terminal 0, one past its 63 and any on a seat without terminals; polkit
/// denies a switch after the terminal 0 is refused. Technique: boundary
/// (0, 1, 63, 64) and partition (a seat with terminals, one without;
/// denied). Oracle: `method_switch_to`, `seat_switch_to`.
#[test]
fn a_seat_switches_to_its_terminals_alone() {
    let bus = logind_bus();
    let mut state = machine();
    state.seats.push(Seat {
        id: "seat1".to_owned(),
        terminals: false,
        devices: Vec::new(),
    });
    let logind = Logind::start(&bus, state);
    let mut client = bus.connect();
    let seat0 = "/org/freedesktop/login1/seat/seat0";
    let switch = |client: &mut Connection, seat: &str, terminal: u32| {
        outcome_of(client, seat, SEAT, "SwitchTo", vec![terminal.into()])
    };
    assert_eq!(switch(&mut client, seat0, 1), Ok(()));
    assert_eq!(switch(&mut client, seat0, 63), Ok(()));
    let invalid = |text: &str| refusal("org.freedesktop.DBus.Error.InvalidArgs", text);
    assert_eq!(
        switch(&mut client, seat0, 0),
        invalid("Invalid virtual terminal")
    );
    assert_eq!(switch(&mut client, seat0, 64), invalid("Invalid argument"));
    assert_eq!(
        switch(&mut client, "/org/freedesktop/login1/seat/seat1", 2),
        invalid("Invalid argument")
    );
    logind.change(|state| state.denied = vec!["SwitchTo".to_owned()]);
    assert_eq!(
        switch(&mut client, seat0, 0),
        invalid("Invalid virtual terminal")
    );
    assert_eq!(
        switch(&mut client, seat0, 1),
        refusal(
            "org.freedesktop.DBus.Error.AccessDenied",
            "Permission denied"
        )
    );
    assert_eq!(logind.bodies("SwitchTo").len(), 7);
}

/// Verifies: `Activate` brings its session to the front of its seat and
/// the seat's other session behind, each change announced; a session in
/// front already, or on no seat, changes nothing; polkit is asked of the
/// session's owner too. Technique: state transition (behind, in front, in
/// front again) and partition (a seat, none; denied). Oracle:
/// `method_activate`'s `check_polkit_chvt`, `session_activate`,
/// `seat_set_active`.
#[test]
fn a_session_activated_is_its_seat_s_one_in_front_and_each_change_is_announced() {
    let bus = logind_bus();
    let mut state = machine();
    state.sessions[0].active = false;
    state.sessions.push(Session::graphical("32", 1000));
    let mut seatless = Session::graphical("33", 1000);
    seatless.seat = None;
    seatless.active = false;
    state.sessions.push(seatless);
    let logind = Logind::start(&bus, state);
    let mut client = listener(&bus);
    assert_eq!(of_session(&mut client, "Activate", Vec::new()), Ok(()));
    // In the seat's order: 31 to the front, then 32 behind.
    for active in [true, false] {
        let (member, body) = next_signal(&mut client);
        assert_eq!(member, "PropertiesChanged");
        assert_eq!(changed(&body), [("Active".to_owned(), active.into())]);
    }
    let actives = |logind: &Logind| -> Vec<bool> {
        logind
            .state()
            .sessions
            .iter()
            .map(|session| session.active)
            .collect()
    };
    assert_eq!(actives(&logind), [true, false, false]);
    // In front again, and on no seat: nothing changed, nothing announced,
    // so the next signal is the test's own.
    assert_eq!(of_session(&mut client, "Activate", Vec::new()), Ok(()));
    assert_eq!(
        outcome_of(
            &mut client,
            "/org/freedesktop/login1/session/_333",
            SESSION,
            "Activate",
            Vec::new()
        ),
        Ok(())
    );
    logind.send(atomos_testkit::logind::session_new(
        "34",
        "/org/freedesktop/login1/session/_334",
    ));
    assert_eq!(next_signal(&mut client).0, "SessionNew");
    assert_eq!(actives(&logind), [true, false, false]);
    logind.change(|state| state.denied = vec!["Activate".to_owned()]);
    assert_eq!(
        of_session(&mut client, "Activate", Vec::new()),
        refusal(
            "org.freedesktop.DBus.Error.AccessDenied",
            "Permission denied"
        )
    );
}

/// Verifies: a fault departs from logind's answer -- instead of it, or
/// before it, to the state the fault left -- and leaves every other call
/// to logind. Technique: partition (instead, before, none). Oracle: the
/// fault's own words.
#[test]
fn a_fault_answers_instead_of_logind_or_before_it() {
    let bus = logind_bus();
    let logind = Logind::faulty(
        &bus,
        machine(),
        |call: &Message, state: &mut State| match call.member().map(AsRef::as_ref) {
            Some("GetUser") => Some(Departure::Instead(vec![atomos_testkit::bus::answer(
                call,
                vec!["no path".into()],
            )])),
            Some("ListInhibitors") => {
                state.inhibitors = vec![Inhibitor::block("idle", 0)];
                Some(Departure::Before(vec![
                    Message::signal("/", atomos_namespace::name!("Test"), "First")
                        .expect("a signal"),
                ]))
            }
            _ => None,
        },
    );
    let mut client = listener(&bus);
    let user = ask(&mut client, PATH, MANAGER, "GetUser", vec![1000_u32.into()]).expect("answered");
    assert_eq!(first(&user), "no path".into());
    let listed = ask(&mut client, PATH, MANAGER, "ListInhibitors", Vec::new()).expect("listed");
    assert_eq!(next_signal(&mut client).0, "First");
    assert_eq!(first(&listed).array().expect("an array").items().len(), 1);
    ask(&mut client, PATH, MANAGER, "GetSession", vec!["31".into()]).expect("logind's");
    let me = client.unique_name().to_string();
    assert_eq!(logind.callers("GetSession"), std::slice::from_ref(&me));
    assert_eq!(
        logind
            .calls()
            .iter()
            .map(|call| call.member.as_str())
            .collect::<Vec<_>>(),
        ["GetUser", "ListInhibitors", "GetSession"]
    );
}

/// Waits until the bus says logind's name is nobody's.
fn let_go(client: &mut Connection) {
    loop {
        let message = client
            .receive(PATIENCE)
            .expect("read")
            .expect("the bus's word in time");
        let body = message.body().expect("its body");
        if message.member().map(AsRef::as_ref) == Some("NameOwnerChanged")
            && body.first() == Some(&NAME.word().into())
            && body.get(2) == Some(&"".into())
        {
            return;
        }
    }
}

/// Verifies: logind leaving the bus lets its name go, and a stopped one is
/// gone -- its watch of an inhibitor still held ended with it. Technique:
/// state transition (serving, released; serving, stopped). Oracle: the
/// bus's `GetNameOwner`.
#[test]
fn logind_leaving_lets_its_name_go() {
    let bus = logind_bus();
    let mut client = listener(&bus);
    let logind = Logind::start(&bus, machine());
    logind.release();
    let_go(&mut client);
    let mut again = Logind::start(&bus, machine());
    assert!(
        client
            .name_owner(NAME.word(), PATIENCE)
            .expect("asked")
            .is_some()
    );
    let mut held = ask(
        &mut client,
        PATH,
        MANAGER,
        "Inhibit",
        vec![
            "idle".into(),
            "a test".into(),
            "to hold".into(),
            "block".into(),
        ],
    )
    .expect("inhibited");
    again.stop();
    let_go(&mut client);
    assert_eq!(again.inhibitors(), (1, 1), "held still, unwatched");
    drop(held.take_fds());
    drop(logind);
}

/// Verifies: a session logind does not keep, brought to the front, fails
/// the test that asks it, saying which. Technique: fault injection. Oracle:
/// the stand-in's own words.
#[test]
#[should_panic(expected = "logind keeps no session 99")]
fn a_session_logind_does_not_keep_fails_the_test_that_moves_it() {
    let bus = logind_bus();
    let logind = Logind::start(&bus, machine());
    logind.set_active("99", true);
}

/// Verifies: every method the table lists, asked with arguments it takes,
/// is answered with a body of the table's output signature -- the table
/// the oracle holds to `org.freedesktop.login1(5)`, so every answer is of
/// the manual's shape. Technique: partition over the table's methods, each
/// asked once. Oracle: `INTERFACE`'s outputs.
#[test]
fn every_listed_method_answers_with_its_listed_signature() {
    let classes = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(classes.path().join("backlight/panel")).expect("a device");
    let bus = logind_bus();
    let mut state = machine();
    state.classes = Some(classes.path().to_owned());
    let _logind = Logind::start(&bus, state);
    let mut client = bus.connect();
    let seat0 = "/org/freedesktop/login1/seat/seat0";
    // In an order each holds in: control before a device, a device taken
    // before it is paused and given back, and control released after.
    let asked: Vec<(&str, ReverseDomainName, &str, Vec<Value>)> = vec![
        (PATH, MANAGER, "GetSession", vec!["31".into()]),
        (PATH, MANAGER, "GetSessionByPID", vec![0_u32.into()]),
        (PATH, MANAGER, "GetUser", vec![1000_u32.into()]),
        (PATH, MANAGER, "ListInhibitors", Vec::new()),
        (PATH, MANAGER, "Inhibit", inhibit("idle", "block")),
        (PATH, MANAGER, "Suspend", vec![false.into()]),
        (seat0, SEAT, "SwitchTo", vec![2_u32.into()]),
        (SESSION_31, SESSION, "Activate", Vec::new()),
        (SESSION_31, SESSION, "Lock", Vec::new()),
        (SESSION_31, SESSION, "Unlock", Vec::new()),
        (SESSION_31, SESSION, "SetIdleHint", vec![true.into()]),
        (SESSION_31, SESSION, "SetLockedHint", vec![true.into()]),
        (SESSION_31, SESSION, "TakeControl", vec![false.into()]),
        (SESSION_31, SESSION, "TakeDevice", device(NULL)),
        (SESSION_31, SESSION, "PauseDeviceComplete", device(NULL)),
        (SESSION_31, SESSION, "ReleaseDevice", device(NULL)),
        (
            SESSION_31,
            SESSION,
            "SetBrightness",
            vec!["backlight".into(), "panel".into(), 1_u32.into()],
        ),
        (SESSION_31, SESSION, "ReleaseControl", Vec::new()),
    ];
    for (path, interface, member, body) in asked.clone() {
        let output = INTERFACE
            .iter()
            .find_map(|listed| match listed {
                Member::Method {
                    interface: of,
                    name,
                    output,
                    ..
                } if *of == interface.word() && *name == member => Some(*output),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{interface}.{member} is the table's"));
        let answer = ask(&mut client, path, interface, member, body).expect("answered");
        assert_eq!(
            answer.signature().to_string(),
            output,
            "{interface}.{member}"
        );
    }
    // Every method of the table asked, none twice.
    let mut listed: Vec<(&str, &str)> = INTERFACE
        .iter()
        .filter_map(|listed| match listed {
            Member::Method {
                interface, name, ..
            } => Some((*interface, *name)),
            _ => None,
        })
        .collect();
    let mut covered: Vec<(&str, &str)> = asked
        .iter()
        .map(|(_, interface, member, _)| (interface.word(), *member))
        .collect();
    listed.sort_unstable();
    covered.sort_unstable();
    assert_eq!(covered, listed);
}

/// Verifies: the signals logind sends are of the table's signatures.
/// Technique: partition over the signals. Oracle: `INTERFACE`.
#[test]
fn every_signal_logind_sends_is_of_its_listed_signature() {
    let null = || OwnedFd::from(std::fs::File::open("/dev/null").expect("/dev/null"));
    let sent = [
        atomos_testkit::logind::prepare_for_sleep(true),
        atomos_testkit::logind::session_new("31", SESSION_31),
        atomos_testkit::logind::pause_device(SESSION_31, NULL, "pause"),
        atomos_testkit::logind::resume_device(SESSION_31, NULL, null()),
        atomos_testkit::logind::lock(SESSION_31),
        atomos_testkit::logind::unlock(SESSION_31),
    ];
    for signal in &sent {
        let (interface, member) = (
            signal
                .interface()
                .map(ToString::to_string)
                .expect("an interface"),
            signal.member().map(ToString::to_string).expect("a member"),
        );
        let listed = INTERFACE.iter().find_map(|listed| match listed {
            Member::Signal {
                interface: of,
                name,
                signature,
            } if *of == interface && *name == member => Some(*signature),
            _ => None,
        });
        assert_eq!(
            listed,
            Some(signal.signature().to_string().as_str()),
            "{interface}.{member}"
        );
    }
}

/// Verifies: a label is escaped as sd-bus escapes one in an object path:
/// letters kept, a digit kept but first, every other byte as `_` and two
/// hexadecimal digits, and nothing as `_`. Technique: partition and
/// property (every escape is a valid object path element). Oracle:
/// `bus_label_escape`, and paths logind is seen to use (`_31` for session
/// `1`).
#[test]
fn a_label_is_escaped_as_sd_bus_escapes_it() {
    assert_eq!(escaped("1"), "_31");
    assert_eq!(escaped("31"), "_331");
    assert_eq!(escaped("c1"), "c1");
    assert_eq!(escaped("seat-1"), "seat_2d1");
    assert_eq!(escaped(""), "_");
    for byte in 0_u8..=255 {
        let label = format!("a{}", char::from(byte));
        let path = format!("/org/freedesktop/login1/session/{}", escaped(&label));
        assert!(
            atomos_dbus::names::ObjectPath::read(&path).is_ok(),
            "{label:?} escaped as {path}"
        );
    }
    let user = User {
        uid: 1000,
        display: None,
    };
    assert_eq!(user.path(), "/org/freedesktop/login1/user/_1000");
}
