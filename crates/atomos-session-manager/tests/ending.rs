// SPDX-License-Identifier: Apache-2.0

//! The session's end (the owner, 2026-12-20, Q-629 Q-c: "make logout or
//! shutdown ask with the list of busy apps"; decision 0209; the
//! coordinator's ruling of 2026-12-23 on archreview-r31 R31-8), on a
//! session laid out for the service with logind and the shell's dialog
//! played.
//!
//! Technique: state transitions of the end -- nothing held, held with no
//! shell, held and asked, answered each way, the shell gone while it
//! asks -- each held to its oracle: what logind was asked (gnome-session's
//! calls of it) and what the dialog was opened with (gnome-session's
//! contract with GNOME Shell's `EndSessionDialog`).

mod common;

use std::time::Duration;

use atomos_dbus::names::ObjectPath;
use atomos_dbus::value::{Array, Value};
use atomos_journal::Priority;
use atomos_journal::message::session_manager::{
    SESSION_END_ALLOWANCE_UNKNOWN, SESSION_END_ASKED, SESSION_END_CONFIRMED,
    SESSION_END_DIALOG_NOT_CLOSED, SESSION_END_MADE, SESSION_END_NOT_CONFIRMED,
    SESSION_END_NOT_MADE,
};
use atomos_session_manager::interface::GENERAL_ERROR;
use atomos_testkit::timeout::Timeout;

use common::{
    IDLE, LOGOUT, SESSION, SUSPEND, Said, Session, dialog_signal, let_go, refused, shell, value,
};

/// The calls of the dialog's `Open` made so far.
fn opened(shell: &common::Peer) -> Vec<Vec<Value>> {
    shell.calls("Open")
}

/// `Open`'s arguments for `kind`, listing the inhibitions `cookies`, the
/// person asked for the service's minute and a half at most: with nothing
/// listed the dialog stays open gnome-session's minute, with apps listed a
/// minute beyond the question's own time -- the service closes it before
/// a dialog that confirms at zero, as GNOME Shell's does, could end the
/// session.
fn open_of(kind: u32, cookies: &[u32]) -> Vec<Value> {
    let seconds_open: u32 = if cookies.is_empty() { 60 } else { 90 + 60 };
    let paths = cookies
        .iter()
        .map(|cookie| {
            ObjectPath::read(&format!("/org/gnome/SessionManager/Inhibitor{cookie}"))
                .expect("a path")
        })
        .collect();
    vec![
        kind.into(),
        0_u32.into(),
        seconds_open.into(),
        Array::of_paths(paths).into(),
    ]
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn a_logout_with_nothing_held_ends_the_graphical_session_alone_at_once() {
    let mut session = Session::serving(&Said::desktop());
    session
        .call("Logout", vec![0_u32.into()])
        .expect("logged out");
    assert_eq!(session.logind.calls("GetUser"), [vec![Value::Uint32(1000)]]);
    assert_eq!(session.logind.paths("Terminate"), [SESSION]);
    assert_eq!(session.logind.calls("PowerOff"), Vec::<Vec<Value>>::new());
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn a_power_off_and_a_restart_with_nothing_held_are_asked_of_logind_interactively() {
    let mut session = Session::serving(&Said::desktop());
    session.call("Shutdown", Vec::new()).expect("powered off");
    session.call("Reboot", Vec::new()).expect("restarted");
    assert_eq!(
        session.logind.calls("PowerOff"),
        [vec![Value::Boolean(true)]]
    );
    assert_eq!(session.logind.calls("Reboot"), [vec![Value::Boolean(true)]]);
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn an_inhibition_of_idle_or_suspend_alone_does_not_hold_the_end() {
    // Partition: only LOGOUT holds the session's end off.
    let mut session = Session::serving(&Said::desktop());
    session.inhibit("de.ts13.atomos.SoundRecorder", "Playing", IDLE | SUSPEND);
    session
        .call("Logout", vec![1_u32.into()])
        .expect("logged out");
    assert_eq!(session.logind.paths("Terminate"), [SESSION]);
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn a_held_end_with_no_shell_to_ask_is_refused_and_the_session_kept() {
    let mut session = Session::serving(&Said::desktop());
    session.inhibit("de.ts13.atomos.Files", "Copying 3 files", LOGOUT | SUSPEND);
    for (member, body) in [
        ("Logout", vec![Value::Uint32(0)]),
        ("Logout", vec![Value::Uint32(1)]),
        ("Shutdown", Vec::new()),
        ("Reboot", Vec::new()),
    ] {
        assert_eq!(
            refused(session.call(member, body)),
            GENERAL_ERROR.word(),
            "{member}"
        );
    }
    assert_eq!(session.logind.paths("Terminate"), Vec::<String>::new());
    assert_eq!(session.logind.calls("PowerOff"), Vec::<Vec<Value>>::new());
    session.journal.awaited(
        &SESSION_END_NOT_MADE,
        "busy apps hold the logout off (de.ts13.atomos.Files), and no shell is there to ask the person",
    );
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn a_normal_logout_is_asked_of_the_person_through_the_shell_even_with_nothing_held() {
    // gnome-session's `normal` mode: GNOME Shell's menu calls `Logout(0)`
    // and `Shutdown()` and leaves the question to the dialog.
    let mut session = Session::serving(&Said::desktop());
    let dialog = shell(&session, false);
    session.call("Logout", vec![0_u32.into()]).expect("asked");
    assert_eq!(opened(&dialog), [open_of(0, &[])]);
    for (member, body) in [("Logout", vec![Value::Uint32(1)]), ("Shutdown", Vec::new())] {
        assert_eq!(
            refused(session.call(member, body)),
            GENERAL_ERROR.word(),
            "{member} while the person is asked"
        );
    }
    dialog.emit(dialog_signal("ConfirmedLogout"));
    session.awaited("the session terminated", || {
        session.logind.paths("Terminate") == [SESSION]
    });
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn a_logout_without_confirmation_and_nothing_held_comes_at_once_though_a_shell_is_there() {
    // Partition of gnome-session's `no confirmation` mode: nothing held.
    let mut session = Session::serving(&Said::desktop());
    let dialog = shell(&session, false);
    session
        .call("Logout", vec![1_u32.into()])
        .expect("logged out");
    assert_eq!(session.logind.paths("Terminate"), [SESSION]);
    assert_eq!(opened(&dialog), Vec::<Vec<Value>>::new());
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn a_question_unanswered_in_its_time_is_closed_and_the_session_kept() {
    let mut session = Session::laid(&Said::desktop(), None, Duration::from_millis(200));
    let dialog = shell(&session, false);
    session.inhibit("de.ts13.atomos.Files", "Copying 3 files", LOGOUT);
    session.call("Logout", vec![0_u32.into()]).expect("asked");
    // The dialog is told to stay open a minute beyond the question's time:
    // the service's close comes first.
    assert_eq!(opened(&dialog)[0][2], Value::Uint32(60));
    session.awaited("the dialog closed", || {
        dialog.calls("Close") == [Vec::<Value>::new()]
    });
    session
        .journal
        .awaited(&SESSION_END_NOT_CONFIRMED, "logout");
    assert_eq!(session.logind.paths("Terminate"), Vec::<String>::new());
    // The person may ask again.
    session
        .call("Logout", vec![0_u32.into()])
        .expect("asked again");
    assert_eq!(opened(&dialog).len(), 2);
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn a_forced_logout_asks_nobody_whatever_is_held() {
    let mut session = Session::serving(&Said::desktop());
    session.inhibit("de.ts13.atomos.Files", "Copying 3 files", LOGOUT);
    session
        .call("Logout", vec![2_u32.into()])
        .expect("logged out");
    assert_eq!(session.logind.paths("Terminate"), [SESSION]);
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn a_held_logout_opens_the_shell_s_dialog_with_the_busy_apps_and_a_cancel_keeps_the_session() {
    let mut session = Session::serving(&Said::desktop());
    let dialog = shell(&session, false);
    let files = session.inhibit("de.ts13.atomos.Files", "Copying 3 files", LOGOUT | SUSPEND);
    let _playing = session.inhibit("de.ts13.atomos.SoundRecorder", "Playing", IDLE);
    let editor = session.inhibit("de.ts13.atomos.TextEditor", "Unsaved changes", LOGOUT);
    session.call("Logout", vec![0_u32.into()]).expect("asked");
    assert_eq!(opened(&dialog), [open_of(0, &[files, editor])]);
    // Another end while the person is asked is refused.
    assert_eq!(
        refused(session.call("Shutdown", Vec::new())),
        GENERAL_ERROR.word()
    );
    dialog.emit(dialog_signal("Canceled"));
    session
        .journal
        .awaited(&SESSION_END_NOT_CONFIRMED, "logout");
    assert_eq!(session.logind.paths("Terminate"), Vec::<String>::new());
    // Asked again, as the person may.
    session
        .call("Logout", vec![0_u32.into()])
        .expect("asked again");
    assert_eq!(opened(&dialog).len(), 2);
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn a_confirmed_logout_ends_the_graphical_session() {
    let mut session = Session::serving(&Said::desktop());
    let dialog = shell(&session, false);
    session.inhibit("de.ts13.atomos.Files", "Copying 3 files", LOGOUT);
    session.call("Logout", vec![0_u32.into()]).expect("asked");
    session
        .journal
        .awaited(&SESSION_END_ASKED, "de.ts13.atomos.Files");
    dialog.emit(dialog_signal("ConfirmedLogout"));
    session.awaited("the session terminated", || {
        session.logind.paths("Terminate") == [SESSION]
    });
    session.journal.awaited(&SESSION_END_CONFIRMED, "logout");
    session.journal.awaited(&SESSION_END_MADE, "logout");
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn a_restart_chosen_in_a_power_off_s_dialog_is_asked_of_logind_the_apps_inhibitors_held() {
    // GNOME's dialog lets the person choose another end than was asked.
    // logind does not hold a person's own end off by their own inhibitors,
    // so the session keeps holding them: were logind to refuse the end,
    // the machine's sleep is still held off.
    let mut session = Session::serving(&Said::desktop());
    let dialog = shell(&session, false);
    let cookie = session.inhibit("de.ts13.atomos.Files", "Copying 3 files", LOGOUT | SUSPEND);
    session.call("Shutdown", Vec::new()).expect("asked");
    assert_eq!(opened(&dialog), [open_of(1, &[cookie])]);
    dialog.emit(dialog_signal("ConfirmedReboot"));
    session.awaited("the machine restarted", || {
        session.logind.calls("Reboot") == [vec![Value::Boolean(true)]]
    });
    assert!(!let_go(
        &session.inhibitors.lock().expect("the inhibitors")[0]
    ));
    assert_eq!(session.logind.calls("PowerOff"), Vec::<Vec<Value>>::new());
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn only_the_shell_that_was_asked_answers_for_the_person() {
    let mut session = Session::serving(&Said::desktop());
    let dialog = shell(&session, false);
    session.inhibit("de.ts13.atomos.Files", "Copying 3 files", LOGOUT);
    session.call("Logout", vec![0_u32.into()]).expect("asked");
    // A stranger's signal of the same name and interface is not heard: its
    // call after it is answered once the service has read the signal, as
    // the bus keeps one sender's messages in order, and the person is
    // still being asked.
    let mut stranger = session.bus.connect();
    stranger
        .send(
            &dialog_signal("ConfirmedLogout"),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    assert_eq!(
        refused(Session::call_by(&mut stranger, "Shutdown", Vec::new())),
        GENERAL_ERROR.word()
    );
    assert_eq!(session.logind.paths("Terminate"), Vec::<String>::new());
    // A signal of the dialog's interface that answers nothing is not heard
    // either.
    dialog.emit(dialog_signal("Opened"));
    dialog.emit(dialog_signal("Closed"));
    session
        .journal
        .awaited(&SESSION_END_NOT_CONFIRMED, "logout");
    assert_eq!(session.logind.paths("Terminate"), Vec::<String>::new());
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn the_shell_gone_while_it_asks_keeps_the_session() {
    let mut session = Session::serving(&Said::desktop());
    let mut dialog = shell(&session, false);
    session.inhibit("de.ts13.atomos.Files", "Copying 3 files", LOGOUT);
    session.call("Logout", vec![0_u32.into()]).expect("asked");
    dialog.stop();
    session
        .journal
        .awaited(&SESSION_END_NOT_CONFIRMED, "logout");
    assert_eq!(session.logind.paths("Terminate"), Vec::<String>::new());
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn a_shell_that_refuses_to_ask_refuses_the_end() {
    let mut session = Session::serving(&Said::desktop());
    let dialog = shell(&session, true);
    session.inhibit("de.ts13.atomos.Files", "Copying 3 files", LOGOUT);
    assert_eq!(
        refused(session.call("Reboot", Vec::new())),
        GENERAL_ERROR.word()
    );
    session
        .journal
        .awaited(&SESSION_END_NOT_MADE, "the shell did not ask the person");
    assert_eq!(session.logind.calls("Reboot"), Vec::<Vec<Value>>::new());
    // A dialog that opened after all is told to close.
    session.journal.awaited(&SESSION_END_DIALOG_NOT_CLOSED, "");
    assert_eq!(dialog.calls("Close"), [Vec::<Value>::new()]);
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn logind_s_refusal_of_an_end_is_the_call_s_answer() {
    let mut session = Session::serving(&Said {
        refused: vec!["Terminate", "PowerOff"],
        ..Said::desktop()
    });
    assert_eq!(
        refused(session.call("Logout", vec![2_u32.into()])),
        GENERAL_ERROR.word()
    );
    assert_eq!(
        refused(session.call("Shutdown", Vec::new())),
        GENERAL_ERROR.word()
    );
    session
        .journal
        .awaited(&SESSION_END_NOT_MADE, "logind refused the power-off");
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn a_person_without_a_graphical_session_has_none_to_log_out_of() {
    let mut session = Session::serving(&Said {
        display: "/",
        ..Said::desktop()
    });
    assert_eq!(
        refused(session.call("Logout", vec![0_u32.into()])),
        GENERAL_ERROR.word()
    );
    assert_eq!(session.logind.paths("Terminate"), Vec::<String>::new());
}

/// Verifies: R23.15. Technique: boundary. Oracle: specification.
#[test]
fn a_logout_s_mode_is_one_of_gnome_session_s_three() {
    // Boundary: 2 is the last mode, 3 none.
    let mut session = Session::serving(&Said::desktop());
    assert_eq!(
        refused(session.call("Logout", vec![3_u32.into()])),
        "org.freedesktop.DBus.Error.InvalidArgs"
    );
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn whether_the_machine_may_end_is_logind_s_word_for_the_person() {
    // Partition over logind's four answers: yes and challenge let the
    // person, no and na do not -- gnome-session's reading.
    for (word, allowed) in [
        ("yes", true),
        ("challenge", true),
        ("no", false),
        ("na", false),
    ] {
        let mut session = Session::serving(&Said {
            can: word,
            ..Said::desktop()
        });
        for member in ["CanShutdown", "CanReboot"] {
            assert_eq!(
                value(session.call(member, Vec::new())),
                Value::Boolean(allowed),
                "{member} where logind says {word}"
            );
        }
    }
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn a_logout_logind_cannot_name_the_person_for_is_refused() {
    let mut session = Session::serving(&Said {
        refused: vec!["GetUser"],
        ..Said::desktop()
    });
    assert_eq!(
        refused(session.call("Logout", vec![2_u32.into()])),
        GENERAL_ERROR.word()
    );
    session
        .journal
        .awaited(&SESSION_END_NOT_MADE, "logind refused the logout");
    // Refused with the call that asked: a warning.
    assert_eq!(
        session.journal.priorities_of(&SESSION_END_NOT_MADE),
        [Priority::Warning]
    );
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn a_confirmed_end_logind_refuses_is_said_and_the_session_goes_on() {
    let mut session = Session::serving(&Said {
        refused: vec!["PowerOff"],
        ..Said::desktop()
    });
    let dialog = shell(&session, false);
    session.inhibit("de.ts13.atomos.Files", "Copying 3 files", LOGOUT);
    session.call("Shutdown", Vec::new()).expect("asked");
    dialog.emit(dialog_signal("ConfirmedShutdown"));
    session.journal.awaited(&SESSION_END_CONFIRMED, "power-off");
    session
        .journal
        .awaited(&SESSION_END_NOT_MADE, "logind refused the power-off");
    // Confirmed by the person, and no call to answer them: an error.
    assert_eq!(
        session.journal.priorities_of(&SESSION_END_NOT_MADE),
        [Priority::Error]
    );
    // The session goes on, the machine's sleep held off still.
    assert!(!let_go(
        &session.inhibitors.lock().expect("the inhibitors")[0]
    ));
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn whether_the_machine_may_end_is_false_where_logind_cannot_say() {
    let mut session = Session::serving(&Said {
        refused: vec!["CanReboot"],
        ..Said::desktop()
    });
    assert_eq!(
        value(session.call("CanReboot", Vec::new())),
        Value::Boolean(false)
    );
    session.journal.awaited(&SESSION_END_ALLOWANCE_UNKNOWN, "");
}
