// SPDX-License-Identifier: Apache-2.0

//! The session manager's objects, answered without a bus: every method of
//! gnome-session's subset taken as GTK and the shell call it, and every
//! wrong call refused by the D-Bus Specification's standard error, in the
//! description's own words.
//!
//! Technique: equivalence partitions of each method's arguments -- the
//! method's own signature, another, none -- and of the objects -- the
//! manager's, a held inhibition's, one let go, none. Oracle: the
//! interface's description, and the D-Bus Specification's errors.

use std::num::NonZeroU32;

use atomos_dbus::message::{Flags as MessageFlags, Kind, Message};
use atomos_dbus::value::Value;
use atomos_namespace::ReverseDomainName;
use atomos_session_manager::ending::{End, Mode};
use atomos_session_manager::inhibition::{Held, Inhibition, Limits};
use atomos_session_manager::interface::{
    CAN_REBOOT, CAN_SHUTDOWN, CAN_SUSPEND, Handled, INHIBITOR, MANAGER, Objects, cookie_of, handled,
};
use atomos_session_manager::logind::Action;
use atomos_session_manager_interface::Flags;
use atomos_session_manager_interface::gnome::{self, GENERAL_ERROR, NAME, PATH};

const INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";

/// An inhibition's interface, as a test calls it.
const INHIBITION: ReverseDomainName = INHIBITOR.name();

/// The session manager's objects, described.
fn objects() -> Objects {
    Objects::new().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A call of `member` of `interface` on `path` with `body`, as the bus
/// hands it on: sent, with a serial and a sender.
fn call(
    path: &str,
    interface: Option<ReverseDomainName>,
    member: &str,
    body: Vec<Value>,
) -> Message {
    let mut call = Message::method_call(path, member).expect("a call");
    if let Some(interface) = interface {
        call = call.with_interface(interface).expect("an interface");
    }
    let call = call
        .with_sender(":1.7")
        .and_then(|call| call.with_body(body))
        .expect("a call");
    Message::read(&call.encode(NonZeroU32::MIN).expect("encoded")).expect("read back")
}

/// One inhibition held, by `:1.7`, cookie 1.
fn one_held() -> Held {
    let mut held = Held::new(Limits::SESSION);
    held.hold(Inhibition {
        holder: ":1.7".to_owned(),
        application: "de.ts13.atomos.Files".to_owned(),
        reason: "Copying".to_owned(),
        flags: Flags::LOGOUT,
        toplevel: 0,
    })
    .expect("held");
    held
}

/// What `call` asks, `held` being held.
fn handled_of(call: &Message, held: &Held) -> Handled {
    handled(call, held, &objects()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The error `call` is answered at once with, its name and its text.
fn refused_with(call: &Message, held: &Held) -> (String, String) {
    match handled_of(call, held) {
        Handled::Answer(answer) if answer.kind() == Kind::Error => (
            answer.error_name().map_or_default(ToString::to_string),
            answer.error_text().map_or_default(ToOwned::to_owned),
        ),
        other => panic!("refused at once, not {other:?}"),
    }
}

/// The error's name `call` is answered at once with.
fn refused_as(call: &Message, held: &Held) -> String {
    refused_with(call, held).0
}

/// Verifies: R23.15, D-20261229-0227. Technique: example. Oracle: the
/// interface crate's description -- the three methods it describes are the
/// manager's first, each as described, and the `Can` methods are named by
/// logind's table.
#[test]
fn the_manager_serves_the_interface_crate_s_three_methods_as_described() {
    assert_eq!(MANAGER.name(), gnome::NAME);
    assert_eq!(&MANAGER.methods()[..3], gnome::DESCRIBED.methods());
    for (method, action) in [
        (CAN_SHUTDOWN, Action::PowerOff),
        (CAN_REBOOT, Action::Restart),
        (CAN_SUSPEND, Action::Suspend),
    ] {
        assert_eq!(method.name(), action.calls().asked_as);
        assert_eq!(MANAGER.method(method.name()), Some(&method));
    }
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn gtk_s_inhibit_is_taken_whole_from_its_sender() {
    // The interface named or not: GDBus names it, a plain caller need not.
    for interface in [Some(NAME), None] {
        let asked = call(
            PATH,
            interface,
            "Inhibit",
            vec![
                "de.ts13.atomos.Files".into(),
                3_u32.into(),
                "Copying".into(),
                5_u32.into(),
            ],
        );
        match handled_of(&asked, &Held::new(Limits::SESSION)) {
            Handled::Inhibit(inhibition) => assert_eq!(
                inhibition,
                Inhibition {
                    holder: ":1.7".to_owned(),
                    application: "de.ts13.atomos.Files".to_owned(),
                    reason: "Copying".to_owned(),
                    flags: Flags::of(5).expect("flags"),
                    toplevel: 3,
                }
            ),
            other => panic!("an inhibition, not {other:?}"),
        }
    }
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn an_inhibition_without_a_sender_is_refused() {
    // A peer-to-peer caller has no connection the inhibition could be held
    // for: no bus names it.
    let asked = Message::method_call(PATH, "Inhibit")
        .and_then(|call| call.with_interface(NAME))
        .and_then(|call| call.with_body(vec!["a".into(), 0_u32.into(), "b".into(), 1_u32.into()]))
        .expect("a call");
    let asked = Message::read(&asked.encode(NonZeroU32::MIN).expect("encoded")).expect("read");
    assert_eq!(
        refused_as(&asked, &Held::new(Limits::SESSION)),
        GENERAL_ERROR.word()
    );
    let given = Message::method_call(PATH, "Uninhibit")
        .and_then(|call| call.with_body(vec![1_u32.into()]))
        .expect("a call");
    let given = Message::read(&given.encode(NonZeroU32::MIN).expect("encoded")).expect("read");
    assert_eq!(refused_as(&given, &one_held()), INVALID_ARGS);
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn the_ends_and_their_questions_are_handed_to_the_service() {
    let held = Held::new(Limits::SESSION);
    for (member, body, end, mode) in [
        ("Logout", vec![Value::Uint32(0)], End::Logout, Mode::Normal),
        (
            "Logout",
            vec![Value::Uint32(1)],
            End::Logout,
            Mode::NoConfirmation,
        ),
        ("Logout", vec![Value::Uint32(2)], End::Logout, Mode::Force),
        ("Shutdown", Vec::new(), End::PowerOff, Mode::Normal),
        ("Reboot", Vec::new(), End::Restart, Mode::Normal),
    ] {
        assert!(
            matches!(
                handled_of(&call(PATH, Some(NAME), member, body), &held),
                Handled::End(asked, how) if asked == end && how == mode
            ),
            "{member}"
        );
    }
    // gnome-session main's three questions, each the table's row.
    for (member, action) in [
        ("CanShutdown", Action::PowerOff),
        ("CanReboot", Action::Restart),
        ("CanSuspend", Action::Suspend),
    ] {
        assert!(
            matches!(
                handled_of(&call(PATH, Some(NAME), member, Vec::new()), &held),
                Handled::Can(asked) if asked == action
            ),
            "{member}"
        );
        assert_eq!(action.calls().asked_as, member);
    }
    assert!(matches!(
        handled_of(&call(PATH, None, "Suspend", Vec::new()), &held),
        Handled::Suspend
    ));
    assert!(matches!(
        handled_of(&call(PATH, None, "Uninhibit", vec![9_u32.into()]), &held),
        Handled::Uninhibit { cookie: 9, holder } if holder == ":1.7"
    ));
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn a_method_with_arguments_not_its_own_is_refused_as_invalid() {
    let held = one_held();
    for (path, interface, member, body) in [
        (PATH, Some(NAME), "Inhibit", vec![Value::from("only one")]),
        (
            PATH,
            Some(NAME),
            "Inhibit",
            vec![1_u32.into(), 0_u32.into(), "b".into(), 1_u32.into()],
        ),
        (PATH, Some(NAME), "Uninhibit", vec!["seven".into()]),
        (PATH, Some(NAME), "IsInhibited", vec![64_u32.into()]),
        (PATH, Some(NAME), "GetInhibitors", vec![1_u32.into()]),
        (PATH, Some(NAME), "Logout", vec!["now".into()]),
        (PATH, Some(NAME), "Shutdown", vec![1_u32.into()]),
        (PATH, Some(NAME), "CanReboot", vec![true.into()]),
        (PATH, Some(NAME), "CanSuspend", vec![1_u32.into()]),
        (PATH, Some(NAME), "Suspend", vec![true.into()]),
        (
            "/org/gnome/SessionManager/Inhibitor1",
            Some(INHIBITION),
            "GetFlags",
            vec![1_u32.into()],
        ),
        (
            PATH,
            Some(atomos_dbus::specified::PROPERTIES),
            "GetAll",
            Vec::new(),
        ),
    ] {
        assert_eq!(
            refused_as(&call(path, interface, member, body), &held),
            INVALID_ARGS,
            "{member} at {path}"
        );
    }
    // Said in the description's words: what the method takes, never what
    // the caller sent.
    assert_eq!(
        refused_with(
            &call(PATH, Some(NAME), "Inhibit", vec!["only one".into()]),
            &held
        ),
        (
            INVALID_ARGS.to_owned(),
            "Inhibit of org.gnome.SessionManager takes (susu)".to_owned()
        )
    );
    assert_eq!(
        refused_with(&call(PATH, Some(NAME), "Logout", vec![3_u32.into()]), &held),
        (
            INVALID_ARGS.to_owned(),
            "a logout's mode is 0, 1 or 2".to_owned()
        )
    );
    assert_eq!(
        refused_with(
            &call(
                PATH,
                Some(NAME),
                "Inhibit",
                vec![
                    "de.ts13.atomos.Files".into(),
                    0_u32.into(),
                    "Copying".into(),
                    64_u32.into(),
                ]
            ),
            &held
        ),
        (
            GENERAL_ERROR.word().to_owned(),
            "the flags 0x40 name nothing an inhibition holds off".to_owned()
        )
    );
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn an_inhibition_s_object_answers_its_own_methods_alone() {
    let held = one_held();
    let path = "/org/gnome/SessionManager/Inhibitor1";
    let answered = |member: &str| match handled_of(&call(path, None, member, Vec::new()), &held) {
        Handled::Answer(answer) => answer.body().expect("a body").to_vec(),
        other => panic!("answered, not {other:?}"),
    };
    assert_eq!(
        answered("GetClientId"),
        [Value::ObjectPath(atomos_dbus::names::ObjectPath::root())]
    );
    assert_eq!(answered("GetFlags"), [Value::Uint32(1)]);
    assert_eq!(answered("GetAppId"), [Value::from("de.ts13.atomos.Files")]);
    assert_eq!(answered("GetReason"), [Value::from("Copying")]);
    assert_eq!(answered("GetToplevelXid"), [Value::Uint32(0)]);
    assert_eq!(
        refused_with(&call(path, Some(INHIBITION), "Inhibit", Vec::new()), &held),
        (
            "org.freedesktop.DBus.Error.UnknownMethod".to_owned(),
            "the interface org.gnome.SessionManager.Inhibitor has no such method".to_owned()
        )
    );
    // A cookie no inhibition holds: no object.
    assert_eq!(
        refused_with(
            &call(
                "/org/gnome/SessionManager/Inhibitor2",
                Some(INHIBITION),
                "GetAppId",
                Vec::new()
            ),
            &held
        ),
        (
            "org.freedesktop.DBus.Error.UnknownObject".to_owned(),
            "no object is served at this path".to_owned()
        )
    );
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn an_inhibition_s_path_names_its_cookie_in_decimal_alone() {
    // Partition: a cookie, none, a leading zero, a sign, letters, another
    // object.
    assert_eq!(cookie_of("/org/gnome/SessionManager/Inhibitor42"), Some(42));
    assert_eq!(
        cookie_of("/org/gnome/SessionManager/Inhibitor4294967295"),
        Some(u32::MAX)
    );
    for path in [
        "/org/gnome/SessionManager/Inhibitor",
        "/org/gnome/SessionManager/Inhibitor0",
        "/org/gnome/SessionManager/Inhibitor07",
        "/org/gnome/SessionManager/Inhibitor+7",
        "/org/gnome/SessionManager/Inhibitorx",
        "/org/gnome/SessionManager/Inhibitor4294967296",
        "/org/gnome/SessionManager",
    ] {
        assert_eq!(cookie_of(path), None, "{path}");
    }
}

/// Verifies: R23.15. Technique: partition. Oracle: specification -- a
/// call that expects no answer is given none.
#[test]
fn what_is_no_call_or_expects_no_answer_is_not_answered() {
    let signal = Message::signal(PATH, NAME, "InhibitorAdded").expect("a signal");
    assert!(matches!(
        handled_of(&signal, &Held::new(Limits::SESSION)),
        Handled::Nothing
    ));
    let quiet = Message::method_call(PATH, "IsInhibited")
        .and_then(|call| call.with_interface(NAME))
        .and_then(|call| call.with_sender(":1.7"))
        .and_then(|call| call.with_body(vec![1_u32.into()]))
        .expect("a call")
        .with_flags(MessageFlags::NO_REPLY_EXPECTED);
    let quiet = Message::read(&quiet.encode(NonZeroU32::MIN).expect("encoded")).expect("read");
    assert!(matches!(
        handled_of(&quiet, &Held::new(Limits::SESSION)),
        Handled::Quiet
    ));
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn a_call_whose_arguments_do_not_read_is_refused() {
    // A body of `Inhibit`'s signature whose app's identifier holds no
    // terminating NUL.
    let good = call(
        PATH,
        Some(NAME),
        "Inhibit",
        vec![
            "org.example.Broken".into(),
            0_u32.into(),
            "Copying".into(),
            1_u32.into(),
        ],
    );
    let mut bytes = good.encode(NonZeroU32::MIN).expect("encoded");
    let identifier = b"org.example.Broken\0";
    let at = bytes
        .windows(identifier.len())
        .position(|window| window == identifier)
        .expect("the identifier in the body");
    bytes[at + identifier.len() - 1] = b'x';
    let broken = Message::read(&bytes).expect("the header reads; the body is read when asked for");
    assert_eq!(
        refused_with(&broken, &Held::new(Limits::SESSION)),
        (
            INVALID_ARGS.to_owned(),
            "Inhibit of org.gnome.SessionManager takes (susu)".to_owned()
        )
    );
}
