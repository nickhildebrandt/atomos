// SPDX-License-Identifier: Apache-2.0

//! The apps' inhibitions held and forwarded (decision 0209; roadmap
//! M22.94), on a session laid out for the service: two buses of the
//! test's own, logind played on the system one.
//!
//! What holds (rule R23.15): an app's inhibition, asked as GTK asks it,
//! holds off at logind what it names -- decision 0209's mapping, in
//! `block` mode -- for exactly as long as the app holds it. Oracle:
//! logind's own rule that an inhibitor holds while its descriptor is
//! open, read from the end the
//! played logind kept (`let_go`), and the contract GTK and the shell read
//! of gnome-session's interface.

mod common;

use atomos_dbus::message::{self, Message};
use atomos_dbus::value::Value;
use atomos_journal::message::session_manager::{
    SESSION_INHIBITION_HELD, SESSION_INHIBITION_NOT_FORWARDED, SESSION_INHIBITION_REFUSED,
    SESSION_INHIBITION_RELEASED,
};
use atomos_session_manager_interface::Flags;
use atomos_session_manager_interface::gnome::{self, GENERAL_ERROR, NAME, PATH};
use atomos_testkit::timeout::Timeout;

use common::{
    IDLE, INHIBITION, LOGOUT, SUSPEND, SWITCH, Said, Session, awaited_let_go, inhibit_by, let_go,
    refused, value,
};

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn an_inhibition_asked_as_gtk_asks_is_forwarded_to_logind_in_block_mode_in_the_app_s_name() {
    // Technique: partition over GTK's reasons as the kit gives them
    // (decision 0209's table): Writing, Playing, Unsaved -- each a
    // logind `what` by decision 0209's mapping.
    let mut session = Session::serving(&Said::desktop());
    let writing = session.inhibit("de.ts13.atomos.Files", "Copying 3 files", LOGOUT | SUSPEND);
    let playing = session.inhibit("de.ts13.atomos.SoundRecorder", "Playing", IDLE | SUSPEND);
    let unsaved = session.inhibit("de.ts13.atomos.TextEditor", "Unsaved changes", LOGOUT);
    assert!(writing != 0 && playing != 0 && unsaved != 0);
    assert_eq!(
        session.logind.calls("Inhibit"),
        [
            vec![
                Value::from("shutdown:sleep"),
                "de.ts13.atomos.Files".into(),
                "Copying 3 files".into(),
                "block".into()
            ],
            vec![
                Value::from("sleep:idle"),
                "de.ts13.atomos.SoundRecorder".into(),
                "Playing".into(),
                "block".into()
            ],
            vec![
                Value::from("shutdown"),
                "de.ts13.atomos.TextEditor".into(),
                "Unsaved changes".into(),
                "block".into()
            ],
        ]
    );
    let inhibitors = session.inhibitors.lock().expect("the inhibitors");
    assert!(
        inhibitors.iter().all(|kept| !let_go(kept)),
        "every one held"
    );
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn an_inhibition_given_back_is_let_go_at_logind_and_the_rest_hold() {
    let mut session = Session::serving(&Said::desktop());
    let first = session.inhibit("de.ts13.atomos.Files", "Copying", LOGOUT | SUSPEND);
    let _second = session.inhibit("de.ts13.atomos.Files", "Moving", SUSPEND);
    session
        .call("Uninhibit", vec![first.into()])
        .expect("given back");
    awaited_let_go(&session.inhibitors, &[0], "the first let go at logind");
    assert!(!let_go(
        &session.inhibitors.lock().expect("the inhibitors")[1]
    ));
    assert_eq!(
        value(session.call("IsInhibited", vec![LOGOUT.into()])),
        Value::Boolean(false)
    );
    assert_eq!(
        value(session.call("IsInhibited", vec![SUSPEND.into()])),
        Value::Boolean(true)
    );
    session.journal.awaited(
        &SESSION_INHIBITION_RELEASED,
        &format!("inhibition {first} of de.ts13.atomos.Files "),
    );
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn an_app_that_leaves_the_bus_lets_go_of_all_it_held_and_another_s_hold() {
    // Requirement 0209: "the process's end closes its bus connection, and
    // the session manager lets go of what that connection held" -- a crash
    // among the ends.
    let mut session = Session::serving(&Said::desktop());
    let mut leaving = session.bus.connect();
    inhibit_by(&mut leaving, "de.ts13.atomos.Files", "Copying", LOGOUT);
    inhibit_by(&mut leaving, "de.ts13.atomos.Files", "Moving", SUSPEND);
    session.inhibit("de.ts13.atomos.TextEditor", "Unsaved changes", LOGOUT);
    drop(leaving);
    awaited_let_go(
        &session.inhibitors,
        &[0, 1],
        "both of the leaving app's let go",
    );
    assert!(!let_go(
        &session.inhibitors.lock().expect("the inhibitors")[2]
    ));
    let listed = value(session.call("GetInhibitors", Vec::new()));
    assert_eq!(listed.array().map(|paths| paths.items().len()), Some(1));
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn only_the_connection_that_holds_an_inhibition_gives_it_back() {
    let mut session = Session::serving(&Said::desktop());
    let cookie = session.inhibit("de.ts13.atomos.Files", "Copying", LOGOUT);
    let mut stranger = session.bus.connect();
    assert_eq!(
        refused(Session::call_by(
            &mut stranger,
            "Uninhibit",
            vec![cookie.into()]
        )),
        GENERAL_ERROR.word()
    );
    assert_eq!(
        refused(session.call("Uninhibit", vec![(cookie + 1).into()])),
        GENERAL_ERROR.word()
    );
    assert!(!let_go(
        &session.inhibitors.lock().expect("the inhibitors")[0]
    ));
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn a_switch_alone_is_held_by_the_session_and_asks_nothing_of_logind() {
    // Boundary of the mapping: GTK's SWITCH has no counterpart at logind.
    let mut session = Session::serving(&Said::desktop());
    let cookie = session.inhibit("de.ts13.atomos.Files", "Copying", SWITCH);
    assert_eq!(session.logind.calls("Inhibit"), Vec::<Vec<Value>>::new());
    assert_eq!(
        value(session.call("IsInhibited", vec![SWITCH.into()])),
        Value::Boolean(true)
    );
    session.journal.awaited(
        &SESSION_INHIBITION_HELD,
        &format!("inhibition {cookie} of de.ts13.atomos.Files (0x2, \"Copying\"): held by the session alone"),
    );
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn an_inhibition_logind_refuses_is_held_by_the_session_and_said() {
    let mut session = Session::serving(&Said {
        refused: vec!["Inhibit"],
        ..Said::desktop()
    });
    let cookie = session.inhibit("de.ts13.atomos.Files", "Copying", LOGOUT | SUSPEND);
    assert_ne!(cookie, 0);
    assert_eq!(
        value(session.call("IsInhibited", vec![LOGOUT.into()])),
        Value::Boolean(true)
    );
    session.journal.awaited(
        &SESSION_INHIBITION_NOT_FORWARDED,
        "shutdown:sleep for de.ts13.atomos.Files",
    );
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn flags_that_name_nothing_are_refused_and_hold_nothing() {
    // Partition: no bit, a bit nobody defines, every defined bit.
    let mut session = Session::serving(&Said::desktop());
    for flags in [0_u32, 32, 1 << 31] {
        let asked = session.call(
            "Inhibit",
            vec![
                "de.ts13.atomos.Files".into(),
                0_u32.into(),
                "x".into(),
                flags.into(),
            ],
        );
        assert_eq!(refused(asked), GENERAL_ERROR.word(), "{flags:#x}");
    }
    assert_ne!(session.inhibit("de.ts13.atomos.Files", "every", 31), 0);
    assert_eq!(
        refused(session.call("IsInhibited", vec![0_u32.into()])),
        "org.freedesktop.DBus.Error.InvalidArgs"
    );
    assert_eq!(
        refused(session.call("Inhibit", vec!["only one".into()])),
        "org.freedesktop.DBus.Error.InvalidArgs"
    );
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn a_connection_is_held_to_thirty_two_inhibitions() {
    // Boundary: the 32nd held, the 33rd refused; another connection still
    // holds its own.
    let mut session = Session::serving(&Said::desktop());
    for count in 0..32 {
        session.inhibit("de.ts13.atomos.Files", &format!("Copying {count}"), SWITCH);
    }
    assert_eq!(
        refused(session.call(
            "Inhibit",
            vec![
                "de.ts13.atomos.Files".into(),
                0_u32.into(),
                "one more".into(),
                SWITCH.into()
            ]
        )),
        GENERAL_ERROR.word()
    );
    session.journal.awaited(
        &SESSION_INHIBITION_REFUSED,
        "de.ts13.atomos.Files refused: the connection already holds 32 inhibitions",
    );
    let mut other = session.bus.connect();
    assert_ne!(
        inhibit_by(&mut other, "de.ts13.atomos.Clocks", "Ringing", IDLE),
        0
    );
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn each_inhibition_is_an_object_the_shell_reads_and_its_coming_and_going_is_announced() {
    let mut session = Session::serving(&Said::desktop());
    let rule = atomos_dbus::matching::MatchRule::new()
        .kind(atomos_dbus::message::Kind::Signal)
        .path(PATH)
        .expect("a rule");
    let mut listener = session.bus.connect();
    listener
        .add_match(&rule, Timeout::Answer.duration())
        .expect("matched");
    let cookie = session.inhibit("de.ts13.atomos.Files", "Copying 3 files", LOGOUT | SUSPEND);
    let path = format!("/org/gnome/SessionManager/Inhibitor{cookie}");
    let listed = value(session.call("GetInhibitors", Vec::new()));
    assert_eq!(
        listed.array().map(|paths| paths
            .items()
            .iter()
            .filter_map(Value::string_or_path)
            .map(str::to_owned)
            .collect::<Vec<_>>()),
        Some(vec![path.clone()])
    );
    for (member, expected) in [
        ("GetAppId", Value::from("de.ts13.atomos.Files")),
        ("GetReason", "Copying 3 files".into()),
        ("GetFlags", (LOGOUT | SUSPEND).into()),
        ("GetToplevelXid", 0_u32.into()),
    ] {
        assert_eq!(
            value(Session::call_at(
                &mut session.app,
                &path,
                INHIBITION,
                member,
                Vec::new()
            )),
            expected,
            "{member}"
        );
    }
    assert_eq!(
        value(Session::call_at(
            &mut session.app,
            PATH,
            atomos_dbus::specified::PROPERTIES,
            "Get",
            vec![NAME.word().into(), "InhibitedActions".into()]
        )),
        Value::Variant(Box::new((LOGOUT | SUSPEND).into()))
    );
    session
        .call("Uninhibit", vec![cookie.into()])
        .expect("given back");
    assert_eq!(
        refused(Session::call_at(
            &mut session.app,
            &path,
            INHIBITION,
            "GetAppId",
            Vec::new()
        )),
        "org.freedesktop.DBus.Error.UnknownObject"
    );
    // Each read as the bus hands it on, within one deadline for the four.
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    let mut heard = Vec::new();
    while heard.len() < 4 {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let signal = listener
            .receive(left)
            .expect("read")
            .unwrap_or_else(|| panic!("the four announcements, not only {heard:?}, in time"));
        if signal.kind() == atomos_dbus::message::Kind::Signal
            && signal.path().map(ToString::to_string).as_deref() == Some(PATH)
        {
            heard.push(signal.member().map_or_default(ToString::to_string));
        }
    }
    assert_eq!(
        heard,
        [
            "InhibitorAdded",
            "PropertiesChanged",
            "InhibitorRemoved",
            "PropertiesChanged"
        ]
    );
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn an_inhibitor_logind_hands_without_its_descriptor_is_none_and_said() {
    let mut session = Session::serving(&Said {
        no_descriptor: true,
        ..Said::desktop()
    });
    assert_ne!(
        session.inhibit("de.ts13.atomos.Files", "Copying", LOGOUT),
        0
    );
    session.journal.awaited(
        &SESSION_INHIBITION_NOT_FORWARDED,
        "shutdown for de.ts13.atomos.Files",
    );
}

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn an_app_that_names_no_identifier_is_named_by_its_connection_at_logind() {
    // Boundary: GTK hands an application without an identifier's empty one.
    let mut session = Session::serving(&Said::desktop());
    session.inhibit("", "Copying", LOGOUT);
    let unique = session.app.unique_name().to_string();
    assert_eq!(
        session.logind.calls("Inhibit"),
        [vec![
            Value::from("shutdown"),
            unique.as_str().into(),
            "Copying".into(),
            "block".into()
        ]]
    );
}

/// A call made by the interface crate, which every name in it is fixed
/// for.
fn made(call: Result<Message, message::Error>) -> Message {
    call.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The service's answer to `call`, made by the interface crate, asked by
/// the app.
fn answer_to(session: &mut Session, call: Result<Message, message::Error>) -> Message {
    session
        .app
        .call(&made(call), Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("answered: {}", atomos_error::said(&error)))
}

/// Whether the service answers that anything holds off `flags`, asked and
/// read by the interface crate.
fn inhibits(session: &mut Session, flags: Flags) -> bool {
    gnome::inhibited(&answer_to(session, gnome::is_inhibited(flags)))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: R23.15, D-20261229-0227. Technique: example. Oracle: the
/// interface crate's description -- its calls, as Chromium's engine and
/// GTK make them, are answered by the service as its readers read them.
#[test]
fn the_interface_crate_s_calls_are_answered_as_it_reads_them() {
    let mut session = Session::serving(&Said::desktop());
    let asked = gnome::Inhibit {
        application: "org.chromium.Chromium".to_owned(),
        toplevel: 0,
        reason: "Playing audio".to_owned(),
        flags: Flags::SUSPEND.union(Flags::IDLE),
    };
    let cookie = gnome::cookie(&answer_to(&mut session, asked.call()))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_ne!(cookie, 0);
    assert!(inhibits(&mut session, Flags::IDLE));
    assert!(!inhibits(&mut session, Flags::LOGOUT));
    assert_eq!(
        session.logind.calls("Inhibit"),
        [vec![
            Value::from("sleep:idle"),
            "org.chromium.Chromium".into(),
            "Playing audio".into(),
            "block".into()
        ]]
    );
    assert_eq!(
        answer_to(&mut session, gnome::uninhibit(cookie))
            .body()
            .ok(),
        Some(&[][..])
    );
    assert!(!inhibits(&mut session, Flags::IDLE));
    awaited_let_go(&session.inhibitors, &[0], "the inhibition let go at logind");
}
