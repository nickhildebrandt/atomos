// SPDX-License-Identifier: GPL-3.0-or-later

//! The signals: confirmed before ending, forcing to stop and pausing, as
//! upstream confirms them, and sent at once to resume; offered for the
//! person's own processes alone; and a refusal said, but for a process
//! that ended meanwhile.

use std::cell::Cell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::wait::{LIVENESS, completed};
use atomos_syscall_process::Errno;
use atomos_system_monitor::sampler::{Asked, Sampler};
use atomos_system_monitor::window::Window;
use atomos_system_monitor_model::signal::{self, Action, Target};

use super::source::{self, Scripted};
use super::{drained, said, until, window};

/// The tests of this module.
pub(crate) fn signals_tests() -> Vec<Test> {
    vec![
        Test::new("ending_a_process_is_confirmed_first", confirmed),
        Test::new("a_cancelled_confirmation_sends_nothing", cancelled),
        Test::new("several_processes_are_ended_together", several),
        Test::new("each_signal_asks_its_own_question", questions),
        Test::new("resuming_is_sent_without_a_question", resumed),
        Test::new("another_user_s_process_cannot_be_signalled", another_user),
        Test::new("a_refused_signal_is_said", refused),
        Test::new("a_process_that_ended_meanwhile_is_no_failure", gone),
        Test::new("a_signal_with_nothing_to_send_to_asks_nothing", nothing),
        Test::new("ctrl_c_in_the_search_copies_and_sends_nothing", copied),
        Test::new("ctrl_c_in_the_list_resumes_the_selection", resumed_by_key),
        Test::new("without_the_kill_dialog_nothing_is_asked", unconfirmed),
        Test::new(
            "a_user_database_that_hangs_holds_the_table_and_not_the_signal",
            names_held,
        ),
    ]
}

/// A window of a scripted machine whose signals the test reads.
fn signalled() -> (Window, std::sync::Arc<std::sync::Mutex<source::Signals>>) {
    let scripted = Scripted::new();
    let signals = scripted.signals();
    (window(Some(Box::new(scripted))), signals)
}

/// The action bar's End Process button, whose sensitivity is the
/// signals' action's.
fn end_button(window: &Window) -> gtk::Button {
    super::descendants(window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.action_name().as_deref() == Some("win.send-signal"))
        .unwrap_or_else(|| panic!("no End Process button"))
}

/// Asks for the signal of `word`.
fn ask(window: &Window, word: &str) {
    WidgetExt::activate_action(window, "win.send-signal", Some(&word.to_variant()))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
}

/// The alert shown over `window`.
fn alert(window: &Window) -> adw::AlertDialog {
    window
        .visible_dialog()
        .and_downcast::<adw::AlertDialog>()
        .unwrap_or_else(|| panic!("no alert"))
}

/// Answers the alert over `window` with `response`, and waits for what
/// follows.
fn answer(window: &Window, response: &str) {
    alert(window).emit_by_name::<()>("response", &[&response]);
    alert(window).close();
    drained();
    until("the signals are sent", || {
        !window.is_sending() && !window.is_reading()
    });
}

/// Ending Firefox asks first, in upstream's words, and sends `SIGTERM`
/// on the person's word.
fn confirmed() {
    let (window, signals) = signalled();
    window.processes_page().select(0, true);
    assert!(window.processes_page().signallable());
    ask(&window, "end");
    let dialog = alert(&window);
    assert_eq!(dialog.heading().as_deref(), Some("End firefox?"));
    assert_eq!(
        dialog.body(),
        "Ending processes can result in data loss, crashes, and system failures"
    );
    assert_eq!(dialog.default_response().as_deref(), Some("cancel"));
    assert_eq!(
        dialog.response_appearance("apply"),
        adw::ResponseAppearance::Destructive
    );
    assert_eq!(source::sent(&signals), []);
    answer(&window, "apply");
    until("the signal is sent", || !source::sent(&signals).is_empty());
    assert_eq!(source::sent(&signals), [(1290, Action::End)]);
    window.destroy();
}

/// Cancelling sends nothing.
fn cancelled() {
    let (window, signals) = signalled();
    window.processes_page().select(0, true);
    ask(&window, "force-stop");
    answer(&window, "cancel");
    assert_eq!(source::sent(&signals), []);
    window.destroy();
}

/// Two selected processes: one question for both, and a signal to each.
fn several() {
    let (window, signals) = signalled();
    let page = window.processes_page();
    page.select(0, true);
    page.select(1, false);
    drained();
    ask(&window, "end");
    assert_eq!(
        alert(&window).heading().as_deref(),
        Some("End 2 Selected Processes?")
    );
    answer(&window, "apply");
    until("both signals are sent", || {
        source::sent(&signals).len() == 2
    });
    assert_eq!(
        source::sent(&signals),
        [(1290, Action::End), (812, Action::End)]
    );
    window.destroy();
}

/// Forcing to stop and pausing ask their own questions, with their own
/// buttons.
fn questions() {
    let (window, _) = signalled();
    window.processes_page().select(1, true);
    for (word, heading, button) in [
        ("force-stop", "Force Stop gnome-shell?", "_Force Stop"),
        ("pause", "Temporarily Stop gnome-shell?", "_Pause"),
    ] {
        ask(&window, word);
        let dialog = alert(&window);
        assert_eq!(dialog.heading().as_deref(), Some(heading));
        assert_eq!(dialog.response_label("apply"), button);
        answer(&window, "cancel");
    }
    window.destroy();
}

/// Resuming needs no question.
fn resumed() {
    let (window, signals) = signalled();
    window.processes_page().select(2, true);
    ask(&window, "resume");
    assert!(window.visible_dialog().is_none());
    until("the signal is sent", || !source::sent(&signals).is_empty());
    assert_eq!(source::sent(&signals), [(1305, Action::Resume)]);
    // A word that names no signal does nothing: no send began, which is
    // counted from the asking on, and none ended since.
    ask(&window, "hang-up");
    assert!(window.visible_dialog().is_none());
    assert!(!window.is_sending());
    assert_eq!(source::sent(&signals).len(), 1);
    window.destroy();
}

/// Bob's process, listed with all processes, cannot be signalled: the
/// signals are disabled while it is selected.
fn another_user() {
    let (window, signals) = signalled();
    WidgetExt::activate_action(
        &window,
        "win.show-whose-processes",
        Some(&"all".to_variant()),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let page = window.processes_page();
    let sshd = page
        .rows()
        .iter()
        .position(|row| row.pid() == super::source::SSHD)
        .and_then(|position| u32::try_from(position).ok())
        .unwrap_or_else(|| panic!("no sshd"));
    page.select(sshd, true);
    drained();
    assert!(!page.signallable());
    assert!(!end_button(&window).is_sensitive());
    page.select(0, true);
    drained();
    assert!(end_button(&window).is_sensitive());
    assert_eq!(source::sent(&signals), []);
    window.destroy();
}

/// A signal the system refused is said in an alert, with the process's ID
/// and the C library's words.
fn refused() {
    let (window, signals) = signalled();
    source::refuse(&signals, Some(signal::Error::NotPermitted));
    window.processes_page().select(0, true);
    ask(&window, "resume");
    until("the refusal is said", || window.visible_dialog().is_some());
    let dialog = alert(&window);
    assert_eq!(dialog.heading().as_deref(), Some("Cannot Kill Process"));
    assert_eq!(
        dialog.body(),
        "Kill failed on 1290: Operation not permitted"
    );
    assert_eq!(dialog.response_label("close"), "_Close");
    dialog.close();
    drained();
    source::refuse(
        &signals,
        Some(signal::Error::Failed {
            source: Errno::INVAL,
        }),
    );
    ask(&window, "resume");
    until("the refusal is said", || window.visible_dialog().is_some());
    assert_eq!(
        alert(&window).body(),
        "Kill failed on 1290: Invalid argument"
    );
    alert(&window).close();
    drained();
    window.destroy();
}

/// A process that ended before its signal reached it is said nowhere.
fn gone() {
    let (window, signals) = signalled();
    source::refuse(&signals, Some(signal::Error::Gone));
    window.processes_page().select(0, true);
    // Counted as sending from the asking on, synchronously.
    ask(&window, "resume");
    until("the signal sent, and what refused it taken in", || {
        !window.is_sending()
    });
    assert_eq!(source::sent(&signals).len(), 1);
    until("the refresh after it is read", || !window.is_reading());
    assert!(window.visible_dialog().is_none());
    window.destroy();
}

/// A signal asked for before anything is selected -- in a window that
/// has read nothing yet, and in one without a source -- asks nothing and
/// sends nothing, even with its action enabled.
fn nothing() {
    let scripted = Scripted::new();
    let signals = scripted.signals();
    let unread = Window::new(
        &super::registered(),
        &super::fresh_settings(),
        Some(Box::new(scripted)),
    );
    unread.present();
    // The action is withheld while nothing is selected; enabled, it still
    // asks nothing.
    unread.action_set_enabled("win.send-signal", true);
    ask(&unread, "end");
    assert!(unread.visible_dialog().is_none());
    assert_eq!(source::sent(&signals), []);
    unread.destroy();
    let sourceless = window(None);
    sourceless.action_set_enabled("win.send-signal", true);
    ask(&sourceless, "end");
    assert!(sourceless.visible_dialog().is_none());
    sourceless.destroy();
}

/// Ctrl+C in the search copies what is selected there, and resumes no
/// process, though one is selected: upstream's Resume key is the list's
/// own, not the application's.
fn copied() {
    let (window, signals) = signalled();
    window.processes_page().select(0, true);
    WidgetExt::activate_action(&window, "win.search", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let entry = window.processes_page().search_entry();
    entry.set_text("fire");
    drained();
    entry.select_region(0, -1);
    assert!(entry.grab_focus());
    assert!(super::pressed(
        &window,
        gtk::gdk::Key::c,
        gtk::gdk::ModifierType::CONTROL_MASK
    ));
    let copied = window
        .clipboard()
        .content()
        .and_then(|content| content.value(glib::Type::STRING).ok())
        .and_then(|value| value.get::<String>().ok());
    assert_eq!(copied.as_deref(), Some("fire"));
    // No send began, which is counted from the key on.
    assert!(!window.is_sending());
    assert_eq!(source::sent(&signals), []);
    assert!(window.visible_dialog().is_none());
    window.destroy();
}

/// Ctrl+C in the process list resumes the processes selected, without a
/// question.
fn resumed_by_key() {
    let (window, signals) = signalled();
    window.processes_page().select(0, true);
    let list = super::descendants(window.processes_page().upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::ColumnView>().ok())
        .unwrap_or_else(|| panic!("no process list"));
    WidgetExt::activate_action(&window, "win.show-page", Some(&"processes".to_variant()))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert!(list.grab_focus());
    assert!(super::pressed(
        &window,
        gtk::gdk::Key::c,
        gtk::gdk::ModifierType::CONTROL_MASK
    ));
    until("the signal is sent", || !source::sent(&signals).is_empty());
    assert_eq!(source::sent(&signals), [(1290, Action::Resume)]);
    window.destroy();
}

/// With the kill dialog turned off in the preferences, ending, forcing to
/// stop and pausing are sent at once, as upstream sends them.
fn unconfirmed() {
    let (window, signals) = signalled();
    window
        .settings()
        .set_boolean(atomos_system_monitor::settings::keys::KILL_DIALOG, false)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.processes_page().select(0, true);
    for word in ["end", "force-stop", "pause"] {
        ask(&window, word);
        assert!(window.visible_dialog().is_none(), "{word} asked");
    }
    until("the signals are sent", || source::sent(&signals).len() == 3);
    // Each is sent on a worker of its own, so they arrive in any order.
    let mut sent = source::sent(&signals);
    sent.sort_by_key(|(pid, action)| (*pid, format!("{action:?}")));
    assert_eq!(
        sent,
        [
            (1290, Action::End),
            (1290, Action::ForceStop),
            (1290, Action::Pause)
        ]
    );
    window.destroy();
}

/// A user database that does not answer -- its service stalled behind its
/// socket -- holds the table that asks it for its names, and not the End
/// a person chose meanwhile: the signal is sent while the table still
/// waits, and the table comes once the database answers.
fn names_held() {
    let (machine, held) = Scripted::names_held();
    let signals = machine.signals();
    let sampler = Sampler::new(Box::new(machine));
    let tabled = Rc::new(Cell::new(false));
    glib::spawn_future_local({
        let sampler = sampler.clone();
        let tabled = Rc::clone(&tabled);
        async move {
            let reading = sampler
                .read(Asked {
                    table: Some(None),
                    ..Asked::default()
                })
                .await;
            assert!(
                reading.and_then(|reading| reading.table).is_some(),
                "the table, its names answered"
            );
            tabled.set(true);
        }
    });
    let holding = held.holding.clone();
    assert!(
        completed(
            "the table asks for its names",
            gio::spawn_blocking(move || holding.taken(LIVENESS.duration())),
        )
        .unwrap_or(false),
        "the table's names are asked of the database it holds"
    );
    let firefox = Target {
        pid: source::FIREFOX,
        start_ticks: 0,
        uid: source::ADA,
        name: String::from("firefox"),
    };
    let refused = completed("the End is sent", {
        let sampler = sampler.clone();
        async move { sampler.send(vec![firefox], Action::End).await }
    });
    assert!(refused.is_empty(), "{refused:?}");
    assert_eq!(source::sent(&signals), [(source::FIREFOX, Action::End)]);
    assert!(!tabled.get(), "the table still waits for its names");
    held.multiplexer.release();
    until("the table is read", || tabled.get());
}
