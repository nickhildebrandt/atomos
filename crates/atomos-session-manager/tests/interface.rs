// SPDX-License-Identifier: Apache-2.0

//! The session manager's objects, answered without a bus: every method of
//! gnome-session's subset taken as GTK and the shell call it, and every
//! wrong call refused by the D-Bus Specification's standard error.
//!
//! Technique: equivalence partitions of each method's arguments -- the
//! method's own signature, another, none -- and of the objects -- the
//! manager's, a held inhibition's, one let go, none. Oracle: the
//! interface's introspection, and the D-Bus Specification's errors.

use std::num::NonZeroU32;

use atomos_dbus::message::{Kind, Message};
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_session_manager::ending::{End, Mode};
use atomos_session_manager::inhibition::{Flags, Held, Inhibition, Limits};
use atomos_session_manager::interface::{
    GENERAL_ERROR, Handled, INHIBITOR, NAME, PATH, cookie_of, handled,
};
use atomos_session_manager::logind::Action;

const INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";

/// An inhibition's interface, as a test calls it.
const INHIBITION: ReverseDomainName = ReverseDomainName::standard(Standard::Gnome, INHIBITOR);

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

/// The error `call` is answered at once with.
fn refused_as(call: &Message, held: &Held) -> String {
    match handled(call, held).expect("handled") {
        Handled::Answer(answer) if answer.kind() == Kind::Error => {
            answer.error_name().map_or_default(ToString::to_string)
        }
        other => panic!("refused at once, not {other:?}"),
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
        match handled(&asked, &Held::new(Limits::SESSION)).expect("handled") {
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

/// Verifies: R23.15, D-20261227-1526-19. Technique: partition. Oracle:
/// specification -- gnome-session's three `Logout` modes, `normal` and
/// `no confirmation` read alike, and `Shutdown` and `Reboot` as `no
/// confirmation` (the owner: the person asked only where work holds the
/// end off).
#[test]
fn the_ends_and_their_questions_are_handed_to_the_service() {
    let held = Held::new(Limits::SESSION);
    for (member, body, end, mode) in [
        ("Logout", vec![Value::Uint32(0)], End::Logout, Mode::Heeding),
        ("Logout", vec![Value::Uint32(1)], End::Logout, Mode::Heeding),
        ("Logout", vec![Value::Uint32(2)], End::Logout, Mode::Force),
        ("Shutdown", Vec::new(), End::PowerOff, Mode::Heeding),
        ("Reboot", Vec::new(), End::Restart, Mode::Heeding),
    ] {
        assert!(
            matches!(
                handled(&call(PATH, Some(NAME), member, body), &held).expect("handled"),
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
                handled(&call(PATH, Some(NAME), member, Vec::new()), &held).expect("handled"),
                Handled::Can(asked) if asked == action
            ),
            "{member}"
        );
        assert_eq!(action.calls().asked_as, member);
    }
    assert!(matches!(
        handled(&call(PATH, None, "Suspend", Vec::new()), &held).expect("handled"),
        Handled::Suspend
    ));
    assert!(matches!(
        handled(&call(PATH, None, "Uninhibit", vec![9_u32.into()]), &held).expect("handled"),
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
            PATH,
            Some(atomos_dbus::specified::INTROSPECTABLE),
            "Introspect",
            vec![1_u32.into()],
        ),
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
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn an_inhibition_s_object_answers_its_own_methods_alone() {
    let held = one_held();
    let path = "/org/gnome/SessionManager/Inhibitor1";
    let answered = |member: &str| match handled(&call(path, None, member, Vec::new()), &held)
        .expect("handled")
    {
        Handled::Answer(answer) => answer.body().expect("a body").to_vec(),
        other => panic!("answered, not {other:?}"),
    };
    assert_eq!(
        answered("GetClientId"),
        [Value::ObjectPath(atomos_dbus::names::ObjectPath::root())]
    );
    assert_eq!(answered("GetFlags"), [Value::Uint32(1)]);
    assert_eq!(
        refused_as(&call(path, Some(INHIBITION), "Inhibit", Vec::new()), &held),
        "org.freedesktop.DBus.Error.UnknownMethod"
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

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn what_is_no_call_is_not_answered() {
    let signal = Message::signal(PATH, NAME, "InhibitorAdded").expect("a signal");
    assert!(matches!(
        handled(&signal, &Held::new(Limits::SESSION)).expect("handled"),
        Handled::Nothing
    ));
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn a_call_whose_arguments_do_not_read_is_refused() {
    // A body that says a string and holds no terminating NUL.
    let good = call(PATH, Some(NAME), "Logout", vec!["text".into()]);
    let mut bytes = good.encode(NonZeroU32::MIN).expect("encoded");
    let last = bytes.len() - 1;
    bytes[last] = b'x';
    let broken = Message::read(&bytes).expect("the header reads; the body is read when asked for");
    assert_eq!(
        refused_as(&broken, &Held::new(Limits::SESSION)),
        INVALID_ARGS
    );
}
