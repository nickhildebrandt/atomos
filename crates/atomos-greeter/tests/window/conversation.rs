// SPDX-License-Identifier: GPL-3.0-or-later

//! A login's paths against a daemon the test plays (scenario tests of the
//! use cases of `docs/desktop/ports/greeter.md`, each driven through the
//! window's widgets and keys alone). The oracle of each is twofold: the
//! calls the greeter writes on the connection, read back frame by frame
//! as the daemon reads them, and what the window shows -- the page, the
//! entry, the message line.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_desktop_kit::clipboard;
use atomos_desktop_testkit::harness::Test;
use atomos_greeter_model::conversation::{ALLOWED_FAILURES, Finish, SHORTEST_READING};
use atomos_json::json;

use crate::fakes::{Rig, password, step};
use crate::{drained, ran_for, until};

pub(crate) fn conversation_tests() -> Vec<Test> {
    vec![
        Test::new(
            "conversation::the_people_are_listed_by_their_names",
            the_people_are_listed_by_their_names,
        ),
        Test::new(
            "conversation::the_right_password_starts_the_person_s_session",
            the_right_password_starts_the_person_s_session,
        ),
        Test::new(
            "conversation::a_wrong_password_is_said_and_asked_again",
            a_wrong_password_is_said_and_asked_again,
        ),
        Test::new(
            "conversation::the_third_failure_goes_back_to_the_list",
            the_third_failure_goes_back_to_the_list,
        ),
        Test::new(
            "conversation::a_wait_counts_its_seconds_down",
            a_wait_counts_its_seconds_down,
        ),
        Test::new(
            "conversation::what_the_modules_say_is_shown",
            what_the_modules_say_is_shown,
        ),
        Test::new(
            "conversation::notes_without_a_prompt_are_read_before_the_session",
            notes_without_a_prompt_are_read_before_the_session,
        ),
        Test::new(
            "conversation::a_visible_prompt_shows_what_is_typed",
            a_visible_prompt_shows_what_is_typed,
        ),
        Test::new(
            "conversation::not_listed_asks_for_the_account",
            not_listed_asks_for_the_account,
        ),
        Test::new(
            "conversation::an_empty_list_asks_for_the_account_at_once",
            an_empty_list_asks_for_the_account_at_once,
        ),
        Test::new(
            "conversation::escape_cancels_a_prompt",
            escape_cancels_a_prompt,
        ),
        Test::new(
            "conversation::going_back_while_judged_cancels_what_follows",
            going_back_while_judged_cancels_what_follows,
        ),
        Test::new(
            "conversation::an_empty_answer_is_not_sent",
            an_empty_answer_is_not_sent,
        ),
        Test::new(
            "conversation::a_session_refused_is_said",
            a_session_refused_is_said,
        ),
        Test::new(
            "conversation::the_list_shows_that_the_automatic_login_failed",
            the_list_shows_that_the_automatic_login_failed,
        ),
        Test::new(
            "conversation::an_unavailable_service_is_said",
            an_unavailable_service_is_said,
        ),
        Test::new(
            "conversation::a_password_shown_and_copied_is_copied_as_a_secret",
            a_password_shown_and_copied_is_copied_as_a_secret,
        ),
    ]
}

/// The list's names, top to bottom, as its rows name them to a screen
/// reader.
fn names(rig: &Rig) -> Vec<String> {
    let list = rig.window.people_list();
    let mut names = Vec::new();
    let mut index = 0;
    while let Some(row) = list.row_at_index(index) {
        let name = crate::descendants(row.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .filter(|label| label.has_css_class("user-widget-label"))
            .map(|label| label.label().to_string())
            .collect::<Vec<_>>()
            .join("|");
        names.push(name);
        index += 1;
    }
    names
}

fn the_people_are_listed_by_their_names() {
    // Equivalence classes of a person's name: one given, none (the
    // account shown); the order is the names' as shown, not the daemon's.
    let mut rig = Rig::listed();
    rig.until_page("people");
    assert_eq!(names(&rig), ["Alice Example", "bob"]);
    let first = rig
        .window
        .people_list()
        .row_at_index(0)
        .unwrap_or_else(|| panic!("a first row"));
    assert_eq!(
        GtkWindowExt::focus(&rig.window),
        Some(first.upcast()),
        "the list takes the keys"
    );
    assert!(rig.window.not_listed_button().is_visible());
    assert_eq!(
        rig.window.not_listed_button().label().as_deref(),
        Some("Not listed?")
    );
    assert!(rig.peer.quiet());
}

/// Verifies: M22.17. Technique: a worked example -- the greeter told the
/// automatic login failed, as the unit of a machine that logs its person
/// in starts it. Oracle: the coordinator's note of 2027-01-01 08:3x (one
/// plain sentence on the login screen that the automatic login failed):
/// the list shows it, as its message line's warning, with the people to
/// sign in.
fn the_list_shows_that_the_automatic_login_failed() {
    let mut rig = Rig::told(atomos_greeter_model::text::AUTOMATIC_LOGIN_FAILED);
    rig.list(&crate::fakes::people());
    rig.until_page("people");
    let line = rig.window.people_line();
    assert!(line.is_visible());
    assert_eq!(line.label(), "The automatic login failed.");
    assert!(line.has_css_class("login-dialog-message-warning"));
    assert_eq!(names(&rig), ["Alice Example", "bob"]);
}

fn the_right_password_starts_the_person_s_session() {
    let mut rig = Rig::listed();
    rig.choose(0);
    rig.peer.expect("Begin", &json!({"account": "alice"}));
    // While the daemon is asked, the entry is closed and the spinner turns.
    let prompt = rig.window.prompt();
    assert!(prompt.spinner().is_visible());
    assert!(!prompt.password_entry().is_sensitive());
    assert_eq!(prompt.name_label().label(), "Alice Example");
    rig.peer.reply(&password());
    rig.until_open();
    assert_eq!(prompt.shown_entry(), Some(prompt.password_entry().upcast()));
    assert!(
        GtkWindowExt::focus(&rig.window)
            .is_some_and(|focus| focus.is_ancestor(&prompt.password_entry())),
        "the entry takes the keys"
    );
    assert_eq!(
        prompt.password_entry().placeholder_text().as_deref(),
        Some("Password")
    );
    assert!(!prompt.spinner().is_visible());
    rig.type_in("right");
    // A breaker of the copy GTK's own buffer hands out: GTK holds a mask of
    // the password, the daemon is answered with the password itself.
    assert_eq!(prompt.password_entry().text(), "*****");
    rig.enter();
    rig.peer.expect("Answer", &json!({"answer": "right"}));
    assert_eq!(rig.typed(), "", "the answer is emptied once sent");
    rig.peer.reply(&step(&json!([]), None));
    rig.peer.expect("StartSession", &json!({}));
    rig.peer.reply(&json!({}));
    rig.until_finished(Finish::Started);
    assert!(prompt.spinner().is_visible(), "the session is waited for");
    assert!(!prompt.back_button().is_visible(), "nothing to go back to");
    assert!(rig.peer.quiet());
}

fn a_wrong_password_is_said_and_asked_again() {
    let mut rig = Rig::asked();
    rig.answer("wrong");
    rig.peer.expect("Answer", &json!({"answer": "wrong"}));
    rig.peer
        .refuse("AuthenticationFailed", &json!({"notes": []}));
    // Asked again at once, the failure said, the entry empty.
    rig.peer.expect("Begin", &json!({"account": "alice"}));
    until("the failure is said", || {
        rig.message() == "Sorry, that didn\u{2019}t work. Please try again."
    });
    assert!(rig.warned());
    assert_eq!(rig.typed(), "");
    rig.peer.reply(&password());
    rig.until_open();
    assert!(rig.warned(), "the failure stays said while asked again");
    // A module's own words replace the greeter's.
    rig.answer("wrong");
    rig.peer.expect("Answer", &json!({"answer": "wrong"}));
    rig.peer.refuse(
        "AuthenticationFailed",
        &json!({"notes": [{"kind": "error", "text": "The account is new: ask again."}]}),
    );
    rig.peer.expect("Begin", &json!({"account": "alice"}));
    until("the module's words are said", || {
        rig.message() == "The account is new: ask again."
    });
    // Typing fades the line once the person has read it; the next screen
    // shows it in full again.
    rig.peer.reply(&password());
    rig.until_open();
    rig.type_in("r");
    drained();
    assert_eq!(rig.message(), "The account is new: ask again.");
    assert!(rig.peer.quiet(), "nothing is sent while typing");
}

fn the_third_failure_goes_back_to_the_list() {
    let mut rig = Rig::asked();
    for failure in 1..=ALLOWED_FAILURES {
        rig.answer("wrong");
        rig.peer.expect("Answer", &json!({"answer": "wrong"}));
        rig.peer
            .refuse("AuthenticationFailed", &json!({"notes": []}));
        if failure < ALLOWED_FAILURES {
            rig.peer.expect("Begin", &json!({"account": "alice"}));
            rig.peer.reply(&password());
            rig.until_open();
        }
    }
    // The third is read, with the entry closed, and the list follows.
    until("the failure is said", || rig.warned());
    assert!(!rig.window.prompt().password_entry().is_sensitive());
    assert!(rig.peer.quiet(), "no fourth attempt is begun");
    ran_for(SHORTEST_READING / 2);
    assert_eq!(rig.window.page().as_deref(), Some("prompt"));
    rig.until_page("people");
    assert!(rig.finished.borrow().is_empty(), "no session");
    // The count starts again with the list.
    rig.choose(0);
    rig.peer.expect("Begin", &json!({"account": "alice"}));
}

fn a_wait_counts_its_seconds_down() {
    let mut rig = Rig::listed();
    rig.choose(0);
    rig.peer.expect("Begin", &json!({"account": "alice"}));
    // Every line the message shows, recorded with its moment as the counter
    // sets it: the test follows the counter's own changes, whenever the
    // main loop gets to run them.
    let lines: Rc<RefCell<Vec<(Instant, String)>>> = Rc::default();
    let recording = lines.clone();
    rig.window
        .prompt()
        .message_label()
        .connect_label_notify(move |label| {
            recording
                .borrow_mut()
                .push((Instant::now(), label.label().to_string()));
        });
    let refused = Instant::now();
    rig.peer.refuse("LockedOut", &json!({"seconds": 2}));
    until("the wait is said", || rig.message().starts_with("Too many"));
    assert!(rig.warned());
    assert!(!rig.window.prompt().password_entry().is_sensitive());
    // At its end the person is asked again, without a word.
    rig.peer.expect("Begin", &json!({"account": "alice"}));
    let lines = lines.borrow();
    let waits: Vec<(Instant, u64)> = lines
        .iter()
        .filter(|(_, line)| !line.is_empty())
        .map(|(at, line)| (*at, seconds_shown(line)))
        .collect();
    // The whole wait first, then each second fewer, each shown no sooner
    // than its second has begun: the counter shows what is left when it
    // turns, so a turn the loop runs late shows less, never more -- the
    // count at every moment is the model's (conversation.rs's unit tests,
    // on a clock of their own).
    assert_eq!(waits.first().map(|(_, left)| *left), Some(2), "{lines:?}");
    for pair in waits.windows(2) {
        assert!(pair[1].1 < pair[0].1, "{lines:?}");
    }
    for (at, left) in &waits {
        assert!(
            at.duration_since(refused) >= Duration::from_secs(2 - left),
            "{lines:?}"
        );
    }
    // Then the line emptied, once, and no sooner than the wait's end.
    let (emptied, last) = lines.last().expect("the lines");
    assert_eq!(last, "", "{lines:?}");
    assert_eq!(lines.iter().filter(|(_, line)| line.is_empty()).count(), 1);
    assert!(emptied.duration_since(refused) >= Duration::from_secs(2));
    drop(lines);
    rig.peer.reply(&password());
    rig.until_open();
    assert_eq!(rig.message(), "");
    // A wait can be left for the list.
    rig.answer("wrong");
    rig.peer.expect("Answer", &json!({"answer": "wrong"}));
    rig.peer.refuse("LockedOut", &json!({"seconds": 3600}));
    until("the hour is said", || rig.message().ends_with("60:00."));
    rig.escape();
    rig.until_page("people");
    assert!(rig.peer.quiet());
}

fn what_the_modules_say_is_shown() {
    let mut rig = Rig::listed();
    rig.choose(1);
    rig.peer.expect("Begin", &json!({"account": "bob"}));
    rig.peer.reply(&step(
        &json!([{"kind": "information", "text": "Welcome"}]),
        Some(("secret", "Passwort:")),
    ));
    rig.until_open();
    assert_eq!(rig.message(), "Welcome");
    assert!(!rig.warned(), "information is no warning");
    let prompt = rig.window.prompt();
    assert_eq!(prompt.name_label().label(), "bob");
    assert_eq!(
        prompt.password_entry().placeholder_text().as_deref(),
        Some("Passwort"),
        "a module's own prompt is shown in its words"
    );
    rig.answer("right");
    rig.peer.expect("Answer", &json!({"answer": "right"}));
    rig.peer.reply(&step(
        &json!([
            {"kind": "information", "text": "One more"},
            {"kind": "error", "text": "Your token is about to expire"}
        ]),
        Some(("secret", "PIN:")),
    ));
    rig.until_open();
    assert_eq!(rig.message(), "One more\nYour token is about to expire");
    assert!(rig.warned(), "an error makes the line a warning");
    assert_eq!(
        prompt.password_entry().placeholder_text().as_deref(),
        Some("PIN")
    );
}

fn notes_without_a_prompt_are_read_before_the_session() {
    let mut rig = Rig::asked();
    rig.answer("right");
    rig.peer.expect("Answer", &json!({"answer": "right"}));
    rig.peer.reply(&step(
        &json!([{"kind": "error", "text": "Change it now."}]),
        None,
    ));
    until("the note is shown", || rig.message() == "Change it now.");
    assert!(rig.peer.quiet(), "the session waits until the note is read");
    ran_for(SHORTEST_READING / 2);
    assert!(rig.peer.quiet());
    rig.peer.expect("StartSession", &json!({}));
    rig.peer.reply(&json!({}));
    rig.until_finished(Finish::Started);
}

fn a_visible_prompt_shows_what_is_typed() {
    let mut rig = Rig::listed();
    rig.choose(0);
    rig.peer.expect("Begin", &json!({"account": "alice"}));
    rig.peer
        .reply(&step(&json!([]), Some(("visible", "Code: "))));
    rig.until_open();
    let prompt = rig.window.prompt();
    assert_eq!(prompt.shown_entry(), Some(prompt.visible_entry().upcast()));
    assert!(WidgetExt::is_visible(&prompt.visible_entry()));
    assert_eq!(
        prompt.visible_entry().placeholder_text().as_deref(),
        Some("Code")
    );
    rig.answer("123 456");
    rig.peer.expect("Answer", &json!({"answer": "123 456"}));
    assert_eq!(rig.typed(), "");
    // A visible prompt may be answered empty: "press Enter to go on".
    rig.peer
        .reply(&step(&json!([]), Some(("visible", "Press Enter"))));
    rig.until_open();
    rig.enter();
    rig.peer.expect("Answer", &json!({"answer": ""}));
    rig.peer.reply(&password());
    rig.until_open();
    assert_eq!(prompt.shown_entry(), Some(prompt.password_entry().upcast()));
}

fn not_listed_asks_for_the_account() {
    let mut rig = Rig::listed();
    rig.window.not_listed_button().emit_clicked();
    drained();
    let prompt = rig.window.prompt();
    assert_eq!(rig.window.page().as_deref(), Some("prompt"));
    assert_eq!(prompt.shown_entry(), Some(prompt.visible_entry().upcast()));
    assert_eq!(
        prompt.visible_entry().placeholder_text().as_deref(),
        Some("Username")
    );
    assert!(
        prompt.back_button().is_visible(),
        "the list is there to go back to"
    );
    // Blank names nothing; the account is named without its spaces.
    rig.answer("   ");
    assert!(rig.peer.quiet());
    rig.answer("  carol ");
    rig.peer.expect("Begin", &json!({"account": "carol"}));
    assert_eq!(prompt.name_label().label(), "carol");
    // An account the daemon does not know is a failure like any other.
    rig.peer
        .refuse("NoSuchPerson", &json!({"account": "carol"}));
    until("the failure is said", || {
        rig.message() == "Sorry, that didn\u{2019}t work. Please try again."
    });
    rig.until_page("people");
    // Escape goes back from naming too.
    rig.window.not_listed_button().emit_clicked();
    drained();
    rig.type_in("dave");
    rig.escape();
    assert_eq!(rig.window.page().as_deref(), Some("people"));
    assert_eq!(rig.typed(), "", "going back empties the entry");
    assert!(rig.peer.quiet());
}

fn an_empty_list_asks_for_the_account_at_once() {
    let mut rig = crate::fakes::Rig::new();
    rig.list(&json!([]));
    rig.until_page("prompt");
    let prompt = rig.window.prompt();
    assert_eq!(
        prompt.visible_entry().placeholder_text().as_deref(),
        Some("Username")
    );
    assert!(!prompt.back_button().is_visible(), "no list to go back to");
    rig.escape();
    assert_eq!(rig.window.page().as_deref(), Some("prompt"));
    rig.answer("alice");
    rig.peer.expect("Begin", &json!({"account": "alice"}));
}

fn escape_cancels_a_prompt() {
    let mut rig = Rig::asked();
    rig.type_in("half a passw");
    rig.escape();
    rig.peer.expect("Cancel", &json!({}));
    assert_eq!(rig.typed(), "", "going back empties the entry");
    rig.peer.reply(&json!({}));
    rig.until_page("people");
    // The back button does what Escape does; an attempt the daemon had
    // already ended is ended all the same.
    rig.choose(0);
    rig.peer.expect("Begin", &json!({"account": "alice"}));
    rig.peer.reply(&password());
    rig.until_open();
    rig.window.prompt().back_button().emit_clicked();
    drained();
    rig.peer.expect("Cancel", &json!({}));
    rig.peer.refuse("NotAuthenticating", &json!({}));
    rig.until_page("people");
    assert!(rig.said.entries().is_empty(), "nothing went wrong");
}

fn going_back_while_judged_cancels_what_follows() {
    // Gone back while the answer is judged: a prompt that follows is
    // cancelled, a failure needs nothing more.
    let mut rig = Rig::asked();
    rig.answer("right");
    rig.peer.expect("Answer", &json!({"answer": "right"}));
    rig.escape();
    assert_eq!(rig.window.page().as_deref(), Some("people"));
    assert!(!rig.window.people_list().is_sensitive(), "the list waits");
    rig.peer.reply(&step(&json!([]), None));
    rig.peer.expect("Cancel", &json!({}));
    rig.peer.reply(&json!({}));
    until("the list opens", || rig.window.people_list().is_sensitive());
    rig.choose(1);
    rig.peer.expect("Begin", &json!({"account": "bob"}));
    rig.escape();
    rig.peer
        .refuse("AuthenticationFailed", &json!({"notes": []}));
    until("the list opens", || rig.window.people_list().is_sensitive());
    assert!(rig.peer.quiet(), "nothing to cancel");
    assert!(rig.finished.borrow().is_empty(), "no session");
}

fn an_empty_answer_is_not_sent() {
    let mut rig = Rig::asked();
    rig.enter();
    assert!(rig.peer.quiet(), "a stray Enter is no guess");
    assert!(rig.window.prompt().password_entry().is_sensitive());
}

fn a_session_refused_is_said() {
    let mut rig = Rig::asked();
    rig.answer("right");
    rig.peer.expect("Answer", &json!({"answer": "right"}));
    rig.peer.reply(&step(&json!([]), None));
    rig.peer.expect("StartSession", &json!({}));
    rig.peer.refuse("SessionFailed", &json!({}));
    until("the failure is said", || {
        rig.message() == "The session could not be started."
    });
    rig.until_page("people");
    assert!(rig.finished.borrow().is_empty());
}

fn an_unavailable_service_is_said() {
    let mut rig = Rig::listed();
    rig.choose(0);
    rig.peer.expect("Begin", &json!({"account": "alice"}));
    rig.peer.refuse("Unavailable", &json!({}));
    until("the error is said", || {
        rig.message() == "Authentication error"
    });
    rig.until_page("people");
    assert!(rig.finished.borrow().is_empty(), "the greeter stays");
    ran_for(Duration::from_millis(50));
    assert!(rig.peer.quiet());
}

/// The whole seconds `line`, a wait's message, says are left: its
/// `m:ss`.
fn seconds_shown(line: &str) -> u64 {
    let shown = line
        .strip_prefix("Too many failed attempts. Try again in ")
        .and_then(|rest| rest.strip_suffix('.'))
        .unwrap_or_else(|| panic!("a wait's message: {line:?}"));
    let (minutes, seconds) = shown
        .split_once(':')
        .unwrap_or_else(|| panic!("minutes and seconds: {shown:?}"));
    let number = |text: &str| -> u64 { text.parse().unwrap_or_else(|_| panic!("{text:?}")) };
    number(minutes) * 60 + number(seconds)
}

/// Verifies: R22.37. Technique: state-transition. Oracle: specification.
///
/// The prompt's password, which GTK holds as a mask while it is hidden, is
/// not copied hidden; shown, it is copied whole -- the person's, not the
/// mask -- and as a secret, which no clipboard history keeps. The hidden
/// half holds GTK's own refusal, which the kit's guard repeats; only the
/// shown half, copied marked, shows the guard at work.
fn a_password_shown_and_copied_is_copied_as_a_secret() {
    let rig = Rig::asked();
    rig.type_in("right");
    let prompt = rig.window.prompt();
    let entry = prompt.password_entry();
    let text = entry
        .delegate()
        .and_downcast::<gtk::Text>()
        .unwrap_or_else(|| panic!("the entry types into a text"));
    let held = || {
        let board = entry.clipboard();
        let copied = glib::MainContext::default()
            .block_on(board.read_text_future())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (
            copied.map(String::from),
            clipboard::is_secret(&board.formats()),
        )
    };
    entry.clipboard().set_text("before");
    drained();
    text.select_region(0, -1);
    text.emit_by_name::<()>("copy-clipboard", &[]);
    drained();
    assert_eq!(held(), (Some("before".to_owned()), false));
    text.activate_action("misc.toggle-visibility", None)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    text.select_region(0, -1);
    text.emit_by_name::<()>("copy-clipboard", &[]);
    drained();
    assert_eq!(held(), (Some("right".to_owned()), true));
}
