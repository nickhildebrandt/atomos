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
//! calls of it), what the dialog was opened with (gnome-session's
//! contract with GNOME Shell's `EndSessionDialog`), and when the person is
//! asked at all (the owner, 2026-12-27 15:26, D-20261227-1526-19: at once
//! where no app's work holds the end off, asked where one does).

mod common;

use std::time::Duration;

use atomos_dbus::names::ObjectPath;
use atomos_dbus::value::{Array, Value};
use atomos_journal::Priority;
use atomos_journal::message::session_manager::{
    SESSION_ACTION_CALLER_REFUSED, SESSION_ACTION_WORD_UNKNOWN, SESSION_END_ALLOWANCE_UNKNOWN,
    SESSION_END_ASKED, SESSION_END_CONFIRMED, SESSION_END_DIALOG_NOT_CLOSED, SESSION_END_MADE,
    SESSION_END_NOT_CONFIRMED, SESSION_END_NOT_MADE, SESSION_SUSPEND_MADE,
    SESSION_SUSPEND_NOT_MADE,
};
use atomos_session_manager::interface::GENERAL_ERROR;
use atomos_testkit::timeout::Timeout;

use common::{
    IDLE, LOGOUT, SESSION, SUSPEND, Said, Session, dialog_signal, let_go, refused, refused_with,
    shell, value,
};

/// The calls of the dialog's `Open` made so far.
fn opened(shell: &common::Peer) -> Vec<Vec<Value>> {
    shell.calls("Open")
}

/// `Open`'s arguments for `kind`, listing the inhibitions `cookies`, the
/// person asked for the service's minute and a half at most: the dialog
/// told to stay open a minute beyond the question's own time -- the
/// service closes it before a dialog that confirms at zero, as GNOME
/// Shell's does, could end the session.
fn open_of(kind: u32, cookies: &[u32]) -> Vec<Value> {
    let seconds_open: u32 = 90 + 60;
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
fn a_held_end_with_no_shell_to_ask_is_refused_naming_the_apps_and_the_session_kept() {
    let mut session = Session::serving(&Said::desktop());
    session.inhibit("de.ts13.atomos.Files", "Copying 3 files", LOGOUT | SUSPEND);
    for (member, body, end) in [
        ("Logout", vec![Value::Uint32(0)], "logout"),
        ("Logout", vec![Value::Uint32(1)], "logout"),
        ("Shutdown", Vec::new(), "power-off"),
        ("Reboot", Vec::new(), "restart"),
    ] {
        assert_eq!(
            refused_with(session.call(member, body)),
            (
                GENERAL_ERROR.word().to_owned(),
                format!(
                    "busy apps hold the {end} off (de.ts13.atomos.Files), and no desktop shell \
                     is there to ask the person"
                )
            ),
            "{member}"
        );
    }
    assert_eq!(session.logind.paths("Terminate"), Vec::<String>::new());
    assert_eq!(session.logind.calls("PowerOff"), Vec::<Vec<Value>>::new());
    session.journal.awaited(
        &SESSION_END_NOT_MADE,
        "busy apps hold the logout off (de.ts13.atomos.Files), and no desktop shell is there to \
         ask the person",
    );
}

/// Verifies: R23.15, D-20261227-1526-19. Technique: decision table (each
/// way to ask an end, with nothing held). Oracle: the owner's rule -- an
/// end with nothing held comes at once, a shell there to ask or not.
#[test]
fn an_end_with_nothing_held_comes_at_once_in_every_mode_though_a_shell_is_there() {
    // gnome-session asks in its `normal` mode, `Shutdown` and `Reboot`
    // whatever is held; atomos asks only where work holds the end off.
    for (member, body) in [
        ("Logout", vec![Value::Uint32(0)]),
        ("Logout", vec![Value::Uint32(1)]),
        ("Logout", vec![Value::Uint32(2)]),
    ] {
        let mut session = Session::serving(&Said::desktop());
        let dialog = shell(&session, false);
        session.call(member, body).expect("logged out");
        assert_eq!(session.logind.paths("Terminate"), [SESSION], "{member}");
        assert_eq!(opened(&dialog), Vec::<Vec<Value>>::new());
    }
    let mut session = Session::serving(&Said::desktop());
    let dialog = shell(&session, false);
    // What holds the idle and the sleep off holds no end off.
    session.inhibit("de.ts13.atomos.SoundRecorder", "Playing", IDLE | SUSPEND);
    session.call("Shutdown", Vec::new()).expect("powered off");
    session.call("Reboot", Vec::new()).expect("restarted");
    assert_eq!(
        session.logind.calls("PowerOff"),
        [vec![Value::Boolean(true)]]
    );
    assert_eq!(session.logind.calls("Reboot"), [vec![Value::Boolean(true)]]);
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
    let (name, text) = refused_with(session.call("Reboot", Vec::new()));
    assert_eq!(name, GENERAL_ERROR.word());
    assert!(
        text.starts_with(
            "busy apps hold the restart off (de.ts13.atomos.Files), and the desktop shell did \
             not ask the person: "
        ),
        "{text}"
    );
    session.journal.awaited(
        &SESSION_END_NOT_MADE,
        "and the desktop shell did not ask the person",
    );
    assert_eq!(session.logind.calls("Reboot"), Vec::<Vec<Value>>::new());
    // A dialog that opened after all is told to close.
    session.journal.awaited(&SESSION_END_DIALOG_NOT_CLOSED, "");
    assert_eq!(dialog.calls("Close"), [Vec::<Value>::new()]);
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification --
/// logind's own error passed on by its name, so that the shell says why
/// where the end was asked.
#[test]
fn logind_s_refusal_of_an_end_is_the_call_s_answer_by_logind_s_own_name() {
    let mut session = Session::serving(&Said {
        refused: vec!["Terminate", "PowerOff", "Reboot"],
        ..Said::desktop()
    });
    for (member, body) in [
        ("Logout", vec![Value::Uint32(1)]),
        ("Shutdown", Vec::new()),
        ("Reboot", Vec::new()),
    ] {
        assert_eq!(
            refused_with(session.call(member, body)),
            (
                "org.freedesktop.DBus.Error.AccessDenied".to_owned(),
                "refused by the test".to_owned()
            ),
            "{member}"
        );
    }
    session
        .journal
        .awaited(&SESSION_END_NOT_MADE, "logind refused the power-off");
    session
        .journal
        .awaited(&SESSION_END_NOT_MADE, "logind refused the restart");
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification --
/// the bus's word for logind is not logind's: passed on, the shell would
/// read it as said of the session manager.
#[test]
fn an_end_logind_did_not_answer_is_refused_with_the_session_manager_s_own_error() {
    let mut session = Session::serving(&Said {
        unanswered: vec!["PowerOff"],
        ..Said::desktop()
    });
    let (name, text) = refused_with(session.call("Shutdown", Vec::new()));
    assert_eq!(name, GENERAL_ERROR.word());
    assert!(
        text.starts_with("logind refused the power-off: ") && text.contains("NoReply"),
        "{text}"
    );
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

/// Verifies: R23.15. Technique: partition. Oracle: specification.
#[test]
fn whether_the_machine_may_take_an_action_is_logind_s_word_as_gnome_session_reads_it() {
    // Partition over logind's words, each class of gnome-session main's
    // `can_take_action` and a word of none, for each of its three
    // questions; oracle: its `GsmActionAvailability` numbers and the
    // method of logind's each is asked by.
    for (word, availability) in [
        ("yes", 3_u32),
        ("challenge", 2),
        ("inhibited", 2),
        ("inhibitor-blocked", 1),
        ("challenge-inhibitor-blocked", 1),
        ("no", 0),
        ("na", 0),
        ("maybe", 0),
    ] {
        let mut session = Session::serving(&Said {
            can: word,
            ..Said::desktop()
        });
        for (member, asked) in [
            ("CanShutdown", "CanPowerOff"),
            ("CanReboot", "CanReboot"),
            ("CanSuspend", "CanSuspend"),
        ] {
            assert_eq!(
                value(session.call(member, Vec::new())),
                Value::Uint32(availability),
                "{member} where logind says {word}"
            );
            assert_eq!(session.logind.calls(asked).len(), 1, "{asked} asked once");
        }
        if word == "maybe" {
            session.journal.awaited(
                &SESSION_ACTION_WORD_UNKNOWN,
                "logind said \"maybe\" to CanSuspend, a word not known: the machine may not suspend",
            );
        }
    }
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn logind_s_refusal_to_say_is_forwarded_with_its_own_name_and_words() {
    // gnome-session answers 0 here; the session manager refuses with
    // logind's own error, so the shell can say why.
    // The polkit actions as systemd 257's org.freedesktop.login1.policy
    // declares them.
    for (member, asked, verb, polkit) in [
        ("CanShutdown", "CanPowerOff", "power off", "power-off"),
        ("CanReboot", "CanReboot", "restart", "reboot"),
        ("CanSuspend", "CanSuspend", "suspend", "suspend"),
    ] {
        let mut session = Session::serving(&Said {
            refused: vec![asked],
            ..Said::desktop()
        });
        assert_eq!(
            refused_with(session.call(member, Vec::new())),
            (
                "org.freedesktop.DBus.Error.AccessDenied".to_owned(),
                "refused by the test".to_owned()
            ),
            "{member}"
        );
        session.journal.awaited(
            &SESSION_END_ALLOWANCE_UNKNOWN,
            &format!("logind did not say whether the machine may {verb}: "),
        );
        session.journal.awaited(
            &SESSION_END_ALLOWANCE_UNKNOWN,
            &format!(
                "(polkit's actions org.freedesktop.login1.{polkit}, \
             org.freedesktop.login1.{polkit}-multiple-sessions, \
             org.freedesktop.login1.{polkit}-ignore-inhibit)"
            ),
        );
        // Asked again, as each opening of the power menu asks, the same
        // refusal is answered again and not said again: the journal holds
        // the known state once.
        assert_eq!(
            refused_with(session.call(member, Vec::new())).0,
            "org.freedesktop.DBus.Error.AccessDenied",
            "{member}"
        );
        assert_eq!(
            session
                .journal
                .of(&SESSION_END_ALLOWANCE_UNKNOWN)
                .iter()
                .filter(|text| {
                    text.contains(&format!(
                        "logind did not say whether the machine may {verb}: "
                    ))
                })
                .count(),
            1,
            "{member}"
        );
    }
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn the_bus_s_word_for_logind_is_refused_as_not_answered_not_passed_on() {
    // The bus's NoReply for logind is not logind's word: passed on, the
    // shell would read it as said of the session manager.
    let mut session = Session::serving(&Said {
        unanswered: vec!["CanSuspend"],
        ..Said::desktop()
    });
    let (name, text) = refused_with(session.call("CanSuspend", Vec::new()));
    assert_eq!(name, GENERAL_ERROR.word());
    assert!(
        text.starts_with("logind did not answer: ") && text.contains("NoReply"),
        "{text}"
    );
    session.journal.awaited(
        &SESSION_END_ALLOWANCE_UNKNOWN,
        "logind did not say whether the machine may suspend: ",
    );
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn an_answer_of_logind_s_of_another_shape_is_refused_as_not_answered() {
    let mut session = Session::serving(&Said {
        shapeless: vec!["CanPowerOff"],
        ..Said::desktop()
    });
    let (name, text) = refused_with(session.call("CanShutdown", Vec::new()));
    assert_eq!(name, GENERAL_ERROR.word());
    assert!(
        text.starts_with(
            "logind did not answer: the answer to CanPowerOff is not of its method's shape"
        ),
        "{text}"
    );
    session.journal.awaited(
        &SESSION_END_ALLOWANCE_UNKNOWN,
        "logind did not say whether the machine may power off: ",
    );
}

/// Verifies: R23.15. Technique: state-transition. Oracle: specification.
#[test]
fn a_suspend_is_asked_of_logind_interactively_at_once_whatever_the_session_holds() {
    // gnome-session main's `Suspend`: no dialog; logind honours the apps'
    // inhibitors, which it holds as the session's `block` ones.
    let mut session = Session::serving(&Said::desktop());
    let dialog = shell(&session, false);
    session.inhibit("de.ts13.atomos.Files", "Copying 3 files", LOGOUT | SUSPEND);
    let answer = session.call("Suspend", Vec::new()).expect("suspended");
    assert_eq!(answer.body().expect("a body"), []);
    assert_eq!(
        session.logind.calls("Suspend"),
        [vec![Value::Boolean(true)]]
    );
    assert_eq!(opened(&dialog), Vec::<Vec<Value>>::new());
    session.journal.awaited(&SESSION_SUSPEND_MADE, "");
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn a_suspend_logind_refuses_is_refused_with_logind_s_own_error() {
    let mut session = Session::serving(&Said {
        refused: vec!["Suspend"],
        ..Said::desktop()
    });
    assert_eq!(
        refused_with(session.call("Suspend", Vec::new())),
        (
            "org.freedesktop.DBus.Error.AccessDenied".to_owned(),
            "refused by the test".to_owned()
        )
    );
    session
        .journal
        .awaited(&SESSION_SUSPEND_NOT_MADE, "logind refused the suspend: ");
    session.journal.awaited(
        &SESSION_SUSPEND_NOT_MADE,
        "(polkit's actions org.freedesktop.login1.suspend, ",
    );
}

/// The text a call of the machine's `action` is refused with, asked by a
/// process outside the shell's top bar (roadmap M22.377), the caller's
/// unique name left out: its start, and its end, which says why.
fn denied(action: &str, why: &str) -> (String, String) {
    (
        format!(
            "only the shell's top bar (atomos-shell-panel.service) may ask the machine's \
             {action}: :1."
        ),
        format!(" may not ask: {why}"),
    )
}

/// Why the test's own process is admitted by none of the rules: it is in
/// no process of the top bar's unit of its user's session slice.
fn outside() -> String {
    let uid = atomos_testkit::peers::own_uid();
    format!(
        "process {} of user {uid} is admitted by none of the rules: not in \
         atomos-shell-panel.service of user {uid}'s session slice",
        std::process::id()
    )
}

/// Verifies: R23.15, M22.377 (the coordinator's ruling of 2026-12-26 on
/// the panelsuspend review, finding 2). Technique: equivalence classes of
/// the caller's unit. Oracle: specification -- the shell's top bar alone
/// may ask the machine to suspend, power off or restart; logind is not
/// asked for another caller.
#[test]
fn the_machine_s_actions_are_taken_from_the_shell_s_top_bar_alone() {
    let mut session = Session::serving(&Said::desktop());
    // An app's process -- of a unit of the person's own manager, none of
    // the system's --: refused with the bus's word, said, logind unasked.
    session.placed(&common::app());
    for (member, action) in [
        ("Suspend", "suspend"),
        ("Shutdown", "power-off"),
        ("Reboot", "restart"),
    ] {
        let (name, text) = refused_with(session.call(member, Vec::new()));
        assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied");
        let (start, end) = denied(action, &outside());
        assert!(text.starts_with(&start) && text.ends_with(&end), "{text}");
        session
            .journal
            .awaited(&SESSION_ACTION_CALLER_REFUSED, &format!("refused: {start}"));
    }
    for asked in ["Suspend", "PowerOff", "Reboot"] {
        assert_eq!(session.logind.calls(asked), Vec::<Vec<Value>>::new());
    }
    // What it may ask still: the questions, and the end of its own
    // session.
    assert_eq!(
        value(session.call("CanSuspend", Vec::new())),
        Value::Uint32(3)
    );
    session
        .call("Logout", vec![0_u32.into()])
        .expect("logged out");
    assert_eq!(session.logind.paths("Terminate"), [SESSION]);
    // The top bar's unit of another user's session slice, and one of the
    // system's own slice; the session slice, which holds no unit's
    // process; and no group at all.
    let uid = atomos_testkit::peers::own_uid();
    let other = uid.wrapping_add(1);
    for (group, member, action) in [
        (
            format!(
                "/user.slice/user-{other}.slice/user-{other}-session.slice/atomos-shell-panel.service"
            ),
            "Suspend",
            "suspend",
        ),
        (
            "/system.slice/atomos-shell-panel.service".to_owned(),
            "Reboot",
            "restart",
        ),
        (
            format!("/user.slice/user-{uid}.slice/user-{uid}-session.slice"),
            "Suspend",
            "suspend",
        ),
        ("/nowhere".to_owned(), "Suspend", "suspend"),
    ] {
        session.placed(&group);
        let (_, text) = refused_with(session.call(member, Vec::new()));
        let (start, end) = denied(action, &outside());
        assert!(
            text.starts_with(&start) && text.ends_with(&end),
            "{group}: {text}"
        );
    }
    // The top bar's group whose processes do not read.
    let panel = common::panel();
    session.placed(&panel);
    std::fs::write(
        common::rooted(session.roots.path())
            .groups
            .join(panel.trim_start_matches('/'))
            .join("cgroup.procs"),
        "forty-two\n",
    )
    .expect("written");
    let (_, text) = refused_with(session.call("Suspend", Vec::new()));
    assert!(
        text.contains(" may not ask: the processes of user "),
        "{text}"
    );
    assert_eq!(session.logind.calls("Suspend"), Vec::<Vec<Value>>::new());
    // The top bar's process: served.
    session.placed(&panel);
    session.call("Suspend", Vec::new()).expect("suspended");
    assert_eq!(
        session.logind.calls("Suspend"),
        [vec![Value::Boolean(true)]]
    );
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
        "org.freedesktop.DBus.Error.AccessDenied"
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
