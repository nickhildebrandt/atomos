// SPDX-License-Identifier: GPL-3.0-or-later

//! The greeter against the real login daemon: `atomos-login`'s server on a
//! socket of the test's own, with a PAM stack of the test's own -- the
//! password checked by `pam_exec` and a shell that accepts `right`, a line
//! said by `pam_echo` -- and an attempts' file of its own (integration
//! tests of the greeter's reader with the daemon's writer; the oracle: what
//! the window shows, the sessions the daemon started and the attempts it
//! counted). The connection is made as the greeter makes its own, to the
//! daemon's socket by its path, and given to the greeter served in the
//! test's process.
//!
//! A visible prompt is not among them: no module of Debian's
//! `libpam-modules` asks one once the account is named, which the greeter
//! always names. The daemon's turning of PAM's echo-on prompt into the
//! interface's "visible" is held by its own unit test
//! (`authentication::tests::a_visible_prompt_is_asked_as_visible_and_its_answer_comes_back`),
//! the greeter's showing of one by
//! `conversation::a_visible_prompt_shows_what_is_typed`.

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_greeter_model::conversation::{ALLOWED_FAILURES, Finish};
use atomos_greeter_model::text;
use atomos_journal::Priority;
use atomos_journal::message::login::{
    LOGIN_AUTHENTICATED, LOGIN_GUESS_FAILED, LOGIN_PASSWORD_COMPROMISED, LOGIN_SESSION_STARTED,
};
use atomos_login::server::COMPROMISED;
use atomos_password_policy::throttle::{FIRST_WAIT, FREE};
use atomos_testkit::timeout::Timeout;

use crate::fakes::{Daemon, NOW, Peer, Relay, Rig, checked};
use crate::until;

pub(crate) fn daemon_tests() -> Vec<Test> {
    vec![
        Test::new(
            "daemon::the_right_password_starts_the_session",
            the_right_password_starts_the_session,
        ),
        Test::new(
            "daemon::wrong_passwords_are_counted_and_said",
            wrong_passwords_are_counted_and_said,
        ),
        Test::new(
            "daemon::a_person_locked_out_is_shown_the_seconds",
            a_person_locked_out_is_shown_the_seconds,
        ),
        Test::new("daemon::a_module_s_line_is_shown", a_module_s_line_is_shown),
        Test::new(
            "daemon::a_compromised_password_is_said_before_the_session",
            a_compromised_password_is_said_before_the_session,
        ),
        Test::new(
            "daemon::going_back_spends_no_guess",
            going_back_spends_no_guess,
        ),
        Test::new(
            "daemon::an_account_unknown_is_a_failure",
            an_account_unknown_is_a_failure,
        ),
        Test::new(
            "daemon::the_connection_ended_mid_conversation_fails_closed",
            the_connection_ended_mid_conversation_fails_closed,
        ),
        Test::new(
            "daemon::a_minute_without_the_user_database_keeps_the_greeter_and_a_person_signs_in_after",
            a_minute_without_the_user_database_keeps_the_greeter_and_a_person_signs_in_after,
        ),
    ]
}

/// The greeter on a connection to `daemon`, the people listed.
fn greeter(daemon: &Daemon) -> Rig {
    // The test's end of a pair stands unused: the daemon is the real one.
    let (peer, _) = Peer::pair();
    let rig = Rig::on(peer, daemon.connect(), Timeout::Answer.duration());
    rig.until_page("people");
    rig
}

/// Alice chosen, and her password asked for.
fn alice_asked(rig: &Rig) {
    rig.choose(0);
    rig.until_open();
    assert_eq!(rig.window.prompt().name_label().label(), "Alice Example");
}

fn the_right_password_starts_the_session() {
    let daemon = Daemon::serve(&checked("", "right", ""), "");
    let rig = greeter(&daemon);
    let list = rig.window.people_list();
    assert!(list.row_at_index(1).is_some() && list.row_at_index(2).is_none());
    alice_asked(&rig);
    assert_eq!(
        rig.window
            .prompt()
            .password_entry()
            .placeholder_text()
            .as_deref(),
        Some("Password")
    );
    rig.answer("right");
    rig.until_finished(Finish::Started);
    assert_eq!(daemon.sessions(), ["alice"]);
    assert_eq!(daemon.attempts(), "");
}

fn wrong_passwords_are_counted_and_said() {
    let daemon = Daemon::serve(&checked("", "right", ""), "");
    let rig = greeter(&daemon);
    alice_asked(&rig);
    // Each wrong guess is said by the daemon to the process's journal, as
    // `pam_deny` ends the stack.
    let failed = "the greeter asked to authenticate alice: failed (PAM_AUTH_ERR)";
    for _ in 1..ALLOWED_FAILURES {
        rig.answer("wrong");
        // Judged, the line is emptied; asked again, the failure is said.
        until("asked again", || rig.warned() && rig.is_open());
        let guess = journal::awaited(Sought::Message(&LOGIN_GUESS_FAILED));
        assert_eq!(guess.priority, Priority::Notice);
        assert_eq!(guess.text, failed);
    }
    rig.answer("wrong");
    until("the third failure is read", || {
        rig.warned() && !rig.is_open()
    });
    let last = journal::awaited(Sought::Message(&LOGIN_GUESS_FAILED));
    assert_eq!(last.priority, Priority::Notice);
    assert_eq!(last.text, failed);
    assert_eq!(
        rig.message(),
        "Sorry, that didn\u{2019}t work. Please try again."
    );
    rig.until_page("people");
    assert_eq!(daemon.attempts(), format!("alice 3 {NOW}\n"));
    assert_eq!(daemon.sessions(), Vec::<String>::new());
}

fn a_person_locked_out_is_shown_the_seconds() {
    let daemon = Daemon::serve(&checked("", "right", ""), &format!("alice {FREE} {NOW}\n"));
    let rig = greeter(&daemon);
    rig.choose(0);
    until("the wait is said", || {
        rig.message() == format!("Too many failed attempts. Try again in 0:{FIRST_WAIT}.")
    });
    assert!(!rig.window.prompt().password_entry().is_sensitive());
    rig.escape();
    rig.until_page("people");
    // Bob is not held by her failures.
    rig.choose(1);
    rig.until_open();
    assert_eq!(rig.window.prompt().name_label().label(), "Bob Example");
    assert_eq!(daemon.sessions(), Vec::<String>::new());
}

fn a_module_s_line_is_shown() {
    let daemon = Daemon::serve(
        &checked("auth optional pam_echo.so Welcome\n", "right", ""),
        "",
    );
    let rig = greeter(&daemon);
    alice_asked(&rig);
    assert_eq!(rig.message(), "Welcome");
    assert!(!rig.warned());
    rig.answer("right");
    rig.until_finished(Finish::Started);
}

fn a_compromised_password_is_said_before_the_session() {
    let daemon = Daemon::serve(&checked("", "password1234", ""), "");
    let rig = greeter(&daemon);
    alice_asked(&rig);
    rig.answer("password1234");
    until("the warning is said", || rig.message() == COMPROMISED);
    assert!(rig.warned());
    // The daemon says the authentication, and the password's warning, to
    // the process's journal.
    let authenticated = journal::awaited(Sought::Message(&LOGIN_AUTHENTICATED));
    assert_eq!(authenticated.priority, Priority::Notice);
    assert_eq!(
        authenticated.text,
        "the greeter asked to authenticate alice: authenticated"
    );
    let compromised = journal::awaited(Sought::Message(&LOGIN_PASSWORD_COMPROMISED));
    assert_eq!(compromised.priority, Priority::Warning);
    assert_eq!(
        compromised.text,
        "the password of alice is on the list of compromised passwords: it is to be changed"
    );
    assert_eq!(daemon.sessions(), Vec::<String>::new(), "read first");
    rig.until_finished(Finish::Started);
    assert_eq!(daemon.sessions(), ["alice"]);
    let started = journal::awaited(Sought::Message(&LOGIN_SESSION_STARTED));
    assert_eq!(started.priority, Priority::Notice);
    assert_eq!(started.text, "the session of alice is started");
}

fn going_back_spends_no_guess() {
    let daemon = Daemon::serve(&checked("", "right", ""), "");
    let rig = greeter(&daemon);
    alice_asked(&rig);
    rig.type_in("half");
    rig.escape();
    until("the list opens", || rig.window.people_list().is_sensitive());
    assert_eq!(daemon.attempts(), "");
    alice_asked(&rig);
    rig.answer("right");
    rig.until_finished(Finish::Started);
}

fn an_account_unknown_is_a_failure() {
    let daemon = Daemon::serve(&checked("", "right", ""), "");
    let rig = greeter(&daemon);
    rig.window.not_listed_button().emit_clicked();
    rig.answer("carol");
    until("the failure is said", || {
        rig.message() == "Sorry, that didn\u{2019}t work. Please try again."
    });
    rig.until_page("people");
    assert_eq!(daemon.sessions(), Vec::<String>::new());
}

fn the_connection_ended_mid_conversation_fails_closed() {
    // The daemon's side of the connection cut while the answer is judged,
    // as the daemon's process ending cuts it: a cable between the two,
    // whose daemon's end is shut down.
    let daemon = Daemon::serve(
        &checked(
            "",
            "right",
            "auth optional pam_exec.so quiet /bin/sleep 2\n",
        ),
        "",
    );
    let (peer, _) = Peer::pair();
    let (relay, stream) = Relay::to(daemon.connect());
    let rig = Rig::on(peer, stream, Timeout::Answer.duration());
    rig.until_page("people");
    alice_asked(&rig);
    rig.answer("right");
    relay.cut();
    until("the error is said", || {
        rig.message() == "Authentication error"
    });
    assert_eq!(rig.typed(), "");
    rig.until_finished(Finish::Unavailable);
    // The daemon judged the answer right, and started no session: none was
    // asked for.
    assert_eq!(daemon.sessions(), Vec::<String>::new());
}

fn a_minute_without_the_user_database_keeps_the_greeter_and_a_person_signs_in_after() {
    // Decision 0317 point 4 as the coordinator ruled on review: systemd's
    // user database not answering the daemon for a minute and more -- the
    // greeter's listing asked again every RELISTING, thirteen times -- the
    // greeter says so in plain words on its one connection and never ends,
    // so its unit never starts it again; once the database answers, the
    // list is shown on that same connection and alice signs in.
    let daemon = Daemon::serve(&checked("", "right", ""), "");
    daemon.answering(false);
    let (peer, _) = Peer::pair();
    let rig = Rig::on(peer, daemon.connect(), Timeout::Answer.duration());
    let unreadable = text::ACCOUNTS_UNREADABLE.english(None);
    until("the accounts said unreadable", || {
        rig.message() == unreadable
    });
    let first = daemon.asked();
    for listing in 1..=12 {
        // Each RELISTING after the one before: a minute after the first
        // once the twelfth is asked.
        until(&format!("listing {listing} asked again"), || {
            daemon.asked() >= first + listing
        });
        assert_eq!(rig.message(), unreadable);
        assert!(rig.warned());
        assert_eq!(rig.window.page().as_deref(), Some("prompt"));
        assert_eq!(*rig.finished.borrow(), []);
    }
    daemon.answering(true);
    rig.until_page("people");
    assert_eq!(rig.message(), "");
    alice_asked(&rig);
    rig.answer("right");
    rig.until_finished(Finish::Started);
    assert_eq!(daemon.sessions(), ["alice"]);
    assert_eq!(daemon.attempts(), "");
}
