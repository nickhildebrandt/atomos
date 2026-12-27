// SPDX-License-Identifier: GPL-3.0-or-later

//! The breakers of the greeter's security claims (fault injection by a
//! daemon the test plays, each fault one the claim names):
//!
//! - **Fail closed.** A daemon that closes the connection, answers late,
//!   answers out of sequence, answers in a shape no call is answered in,
//!   calls the greeter, or says more replies follow ends the attempt: the
//!   person reads "Authentication error", the entry is empty and closed,
//!   the cause is said to the journal, and the greeter ends unavailable --
//!   its unit starts it again with a new connection. The oracle: the
//!   window, the journal, the greeter's end, and the calls on the wire.
//! - **No session without `StartSession`'s success.** No reply but a step
//!   without a prompt to the call awaited leads to `StartSession`, and
//!   only its success ends the greeter as started.
//! - **The answer is the daemon's alone.** What is typed is written once,
//!   to the daemon, emptied from the entry at once and on every change of
//!   what is shown; a long one waits for the socket rather than being cut.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_greeter_model::conversation::{Finish, SHORTEST_READING};
use atomos_login_client::connection::{self, Heard, Login};
use atomos_testkit::timeout::Timeout;
use serde_json::json;

use crate::fakes::{Peer, Rig, password, step};
use crate::{drained, ran_for, until};

pub(crate) fn breaker_tests() -> Vec<Test> {
    vec![
        Test::new(
            "breakers::a_daemon_that_closes_ends_the_attempt",
            a_daemon_that_closes_ends_the_attempt,
        ),
        Test::new(
            "breakers::a_daemon_that_answers_late_ends_the_attempt",
            a_daemon_that_answers_late_ends_the_attempt,
        ),
        Test::new(
            "breakers::a_reply_out_of_sequence_is_refused",
            a_reply_out_of_sequence_is_refused,
        ),
        Test::new(
            "breakers::a_reply_in_another_call_s_shape_is_refused",
            a_reply_in_another_call_s_shape_is_refused,
        ),
        Test::new(
            "breakers::an_error_no_call_is_answered_with_is_refused",
            an_error_no_call_is_answered_with_is_refused,
        ),
        Test::new(
            "breakers::a_call_from_the_daemon_ends_the_connection",
            a_call_from_the_daemon_ends_the_connection,
        ),
        Test::new(
            "breakers::more_replies_end_the_connection",
            more_replies_end_the_connection,
        ),
        Test::new(
            "breakers::a_message_past_the_longest_ends_the_connection",
            a_message_past_the_longest_ends_the_connection,
        ),
        Test::new(
            "breakers::a_message_that_is_no_json_ends_the_connection",
            a_message_that_is_no_json_ends_the_connection,
        ),
        Test::new(
            "breakers::a_reply_cut_short_ends_the_connection",
            a_reply_cut_short_ends_the_connection,
        ),
        Test::new(
            "breakers::a_reply_beside_the_awaited_one_ends_the_connection",
            a_reply_beside_the_awaited_one_ends_the_connection,
        ),
        Test::new(
            "breakers::no_session_starts_on_a_failure",
            no_session_starts_on_a_failure,
        ),
        Test::new(
            "breakers::a_step_out_of_sequence_starts_no_session",
            a_step_out_of_sequence_starts_no_session,
        ),
        Test::new(
            "breakers::every_change_of_the_screen_empties_the_entry",
            every_change_of_the_screen_empties_the_entry,
        ),
        Test::new(
            "breakers::a_revealed_password_is_hidden_again",
            a_revealed_password_is_hidden_again,
        ),
        Test::new(
            "breakers::a_long_answer_waits_for_the_socket",
            a_long_answer_waits_for_the_socket,
        ),
        Test::new(
            "breakers::a_write_to_an_ended_connection_is_lost",
            a_write_to_an_ended_connection_is_lost,
        ),
    ]
}

/// Holds the greeter ended as the claim says: "Authentication error" read
/// with the entry empty and closed, `cause` said to the journal, then the
/// greeter's end as unavailable; no session.
#[track_caller]
fn failed_closed(rig: &mut Rig, cause: &str) {
    until("the error is said", || {
        rig.message() == "Authentication error"
    });
    assert!(rig.warned());
    assert_eq!(rig.typed(), "");
    let prompt = rig.window.prompt();
    assert!(prompt.shown_entry().is_none(), "no entry to type in");
    assert!(!prompt.back_button().is_visible(), "nothing to go back to");
    assert!(rig.said.holds(cause), "{:?}", rig.said.lines());
    // Read first: the end waits.
    assert!(rig.finished.borrow().is_empty());
    rig.until_finished(Finish::Unavailable);
    assert!(!rig.finished.borrow().contains(&Finish::Started));
}

fn a_daemon_that_closes_ends_the_attempt() {
    // Closed while the answer is judged: the daemon killed mid-conversation.
    let mut rig = Rig::asked();
    rig.answer("right");
    rig.peer.expect("Answer", &json!({"answer": "right"}));
    rig.peer.close();
    failed_closed(&mut rig, "the login daemon's connection failed");
    // Closed while the list is shown: nothing under way, the end all the
    // same.
    let mut rig = Rig::listed();
    rig.peer.close();
    failed_closed(&mut rig, "the login daemon's connection failed");
}

/// Fault injection, a daemon that answers past the greeter's bound; oracle
/// the claim "fail closed" (the module's): the attempt ends as
/// [`failed_closed`] holds, and a reply that comes after the end is not
/// read.
fn a_daemon_that_answers_late_ends_the_attempt() {
    let mut rig = Rig::within(Duration::from_millis(300));
    rig.list(&crate::fakes::people());
    rig.choose(0);
    rig.peer.expect("Begin", &json!({"account": "alice"}));
    failed_closed(&mut rig, "the login daemon did not answer within 300ms");
    // What comes after the end is not read. The reply is in the greeter's
    // socket when the write returns (a socket pair queues it on the other
    // end before `write` comes back), so a read of the greeter's still on
    // the main context is ready now and is run by the settling: nothing a
    // while could add.
    rig.peer.reply(&password());
<<<<<<< 0f483eae02
    settled();
||||||| 9cf6fc58702b
    for_a_while(Duration::from_millis(50));
=======
    ran_for(Duration::from_millis(50));
>>>>>>> caa90019f4
    assert_eq!(rig.message(), "Authentication error");
}

fn a_reply_out_of_sequence_is_refused() {
    let mut rig = Rig::listed();
    rig.peer.reply(&json!({}));
    failed_closed(&mut rig, "the login daemon replied where no call was made");
}

fn a_reply_in_another_call_s_shape_is_refused() {
    let mut rig = Rig::listed();
    rig.choose(0);
    rig.peer.expect("Begin", &json!({"account": "alice"}));
    rig.peer.reply(&json!({"people": []}));
    failed_closed(&mut rig, "the login daemon's reply is refused");
}

fn an_error_no_call_is_answered_with_is_refused() {
    // A refusal that `Begin` is never answered with by a daemon that took
    // the greeter for the greeter.
    let mut rig = Rig::listed();
    rig.choose(0);
    rig.peer.expect("Begin", &json!({"account": "alice"}));
    rig.peer.refuse("NotPermitted", &json!({}));
    failed_closed(
        &mut rig,
        "the login daemon answered Begin with de.ts13.atomos.Login.NotPermitted, which ends the connection",
    );
    // And one of another interface altogether.
    let mut rig = Rig::new();
    rig.peer.expect("ListPeople", &json!({}));
    rig.peer
        .send(b"{\"error\":\"org.varlink.service.MethodNotFound\",\"parameters\":{}}\0");
    failed_closed(&mut rig, "the login daemon's reply is refused");
}

fn a_call_from_the_daemon_ends_the_connection() {
    let mut rig = Rig::new();
    rig.peer.expect("ListPeople", &json!({}));
    rig.peer
        .send(b"{\"method\":\"de.ts13.atomos.Login.ListPeople\"}\0");
    failed_closed(&mut rig, "the login daemon sent a call");
}

fn more_replies_end_the_connection() {
    let mut rig = Rig::new();
    rig.peer.expect("ListPeople", &json!({}));
    rig.peer
        .send(b"{\"parameters\":{\"people\":[]},\"continues\":true}\0");
    failed_closed(&mut rig, "the login daemon said more replies follow");
}

fn a_message_past_the_longest_ends_the_connection() {
    let mut rig = Rig::new();
    rig.peer.expect("ListPeople", &json!({}));
    rig.peer.send(&vec![b' '; connection::LONGEST + 1]);
    failed_closed(&mut rig, "the login daemon's connection failed");
}

fn a_message_that_is_no_json_ends_the_connection() {
    let mut rig = Rig::new();
    rig.peer.expect("ListPeople", &json!({}));
    rig.peer.send(b"{\"parameters\":\0");
    failed_closed(&mut rig, "the login daemon's connection failed");
}

fn a_reply_cut_short_ends_the_connection() {
    // The daemon ended in the middle of a message.
    let mut rig = Rig::new();
    rig.peer.expect("ListPeople", &json!({}));
    rig.peer.send(b"{\"parameters\":{\"people\":[");
    rig.peer.close();
    failed_closed(&mut rig, "the login daemon's connection failed");
}

fn a_reply_beside_the_awaited_one_ends_the_connection() {
    // A failure, and a step that asks nothing more in the same write: the
    // step answers no call, and is not taken for the answer to the `Begin`
    // the failure leads to.
    let mut rig = Rig::asked();
    rig.answer("wrong");
    rig.peer.expect("Answer", &json!({"answer": "wrong"}));
    rig.peer.send(
        b"{\"error\":\"de.ts13.atomos.Login.AuthenticationFailed\",\"parameters\":{\"notes\":[]}}\0\
          {\"parameters\":{\"step\":{\"notes\":[]}}}\0",
    );
    failed_closed(
        &mut rig,
        "the login daemon sent more replies than calls were made",
    );
    assert!(rig.peer.quiet(), "neither Begin nor StartSession");
}

fn no_session_starts_on_a_failure() {
    // Every refusal of an answer, and a step that still asks: none leads
    // to `StartSession`.
    let mut rig = Rig::asked();
    for refusal in [
        json!({"error": "AuthenticationFailed", "parameters": {"notes": []}}),
        json!({"error": "LockedOut", "parameters": {"seconds": 1}}),
    ] {
        rig.answer("wrong");
        rig.peer.expect("Answer", &json!({"answer": "wrong"}));
        rig.peer.refuse(
            refusal["error"].as_str().unwrap_or_default(),
            &refusal["parameters"],
        );
        rig.peer.expect("Begin", &json!({"account": "alice"}));
        rig.peer.reply(&password());
        rig.until_open();
    }
    rig.answer("right");
    rig.peer.expect("Answer", &json!({"answer": "right"}));
    rig.peer.reply(&step(&json!([]), Some(("secret", "PIN: "))));
    rig.until_open();
    assert!(rig.peer.quiet(), "a prompt is no success");
    rig.escape();
    rig.peer.expect("Cancel", &json!({}));
    rig.peer.refuse("NotAuthenticated", &json!({}));
    failed_closed(
        &mut rig,
        "the login daemon answered Cancel with de.ts13.atomos.Login.NotAuthenticated",
    );
}

fn a_step_out_of_sequence_starts_no_session() {
    // A step that comes after a failure was already answered -- no call
    // awaits it -- is the daemon's fault, not a success.
    let mut rig = Rig::asked();
    rig.answer("wrong");
    rig.peer.expect("Answer", &json!({"answer": "wrong"}));
    rig.peer
        .refuse("AuthenticationFailed", &json!({"notes": []}));
    rig.peer.expect("Begin", &json!({"account": "alice"}));
    rig.peer.reply(&password());
    rig.until_open();
    rig.peer.reply(&step(&json!([]), None));
    failed_closed(&mut rig, "the login daemon replied where no call was made");
    assert!(rig.peer.quiet(), "no StartSession");
}

fn every_change_of_the_screen_empties_the_entry() {
    // What is typed is let go of by every screen: a failure, a wait's
    // second, a note, going back, the list, naming.
    let mut rig = Rig::asked();
    let prompt = rig.window.prompt();
    rig.type_in("left behind");
    rig.escape();
    assert_eq!(rig.typed(), "");
    rig.peer.expect("Cancel", &json!({}));
    rig.peer.reply(&json!({}));
    rig.until_page("people");
    rig.window.not_listed_button().emit_clicked();
    drained();
    rig.type_in("left behind");
    rig.escape();
    assert_eq!(rig.typed(), "");
    rig.choose(0);
    rig.peer.expect("Begin", &json!({"account": "alice"}));
    rig.peer.reply(&password());
    rig.until_open();
    rig.answer("wrong");
    rig.peer.expect("Answer", &json!({"answer": "wrong"}));
    rig.peer.refuse("LockedOut", &json!({"seconds": 2}));
    until("the wait is said", || rig.message().starts_with("Too many"));
    // Typed into a closed entry by a program, it is gone at the next
    // second.
    let said = rig.message();
    prompt.password_entry().set_text("left behind");
    until("a second is counted", || rig.message() != said);
    assert_eq!(rig.typed(), "");
    rig.peer.expect("Begin", &json!({"account": "alice"}));
    prompt.password_entry().set_text("left behind");
    rig.peer.reply(&step(
        &json!([{"kind": "information", "text": "Touch the key"}]),
        Some(("secret", "Password: ")),
    ));
    rig.until_open();
    assert_eq!(rig.typed(), "");
    ran_for(SHORTEST_READING / 20);
}

fn a_revealed_password_is_hidden_again() {
    let mut rig = Rig::asked();
    let prompt = rig.window.prompt();
    let text = crate::descendants(prompt.password_entry().upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::Text>().ok())
        .unwrap_or_else(|| panic!("the password entry types into a text"));
    text.set_visibility(true);
    rig.answer("wrong");
    assert!(!text.property::<bool>("visibility"), "hidden again");
    rig.peer.expect("Answer", &json!({"answer": "wrong"}));
}

fn a_long_answer_waits_for_the_socket() {
    // An answer longer than the socket's buffer holds: written as the
    // socket takes it, whole, with nothing lost.
    let (mut peer, stream) = Peer::pair();
    let heard: Rc<RefCell<Vec<Heard>>> = Rc::default();
    let hearing = heard.clone();
    let login = Login::new(stream, Timeout::Answer.duration(), move |what| {
        hearing.borrow_mut().push(what);
    });
    let answer = "x".repeat(4 * 1024 * 1024);
    login.call_with_secret("de.ts13.atomos.Login.Answer", "answer", &answer);
    let (method, parameters) = peer.called();
    assert_eq!(method, "Answer");
    assert_eq!(
        parameters["answer"].as_str().map(str::len),
        Some(answer.len())
    );
    peer.reply(&json!({"step": {"notes": []}}));
    until("the reply is heard", || !heard.borrow().is_empty());
    assert!(matches!(heard.borrow()[0], Heard::Reply(_)));
    assert!(!login.is_lost());
    assert_eq!(format!("{login:?}"), "Login { lost: false, .. }");
}

fn a_write_to_an_ended_connection_is_lost() {
    let (mut peer, stream) = Peer::pair();
    let heard: Rc<RefCell<Vec<Heard>>> = Rc::default();
    let hearing = heard.clone();
    let login = Login::new(stream, Timeout::Answer.duration(), move |what| {
        hearing.borrow_mut().push(what);
    });
    peer.close();
    login.call("de.ts13.atomos.Login.ListPeople", serde_json::Map::new());
    until("the loss is heard", || !heard.borrow().is_empty());
    assert!(login.is_lost());
    drained();
    assert_eq!(heard.borrow().len(), 1, "lost once");
    assert!(matches!(
        heard.borrow()[0],
        Heard::Lost(connection::Error::Connection(_))
    ));
    // A call on a lost connection goes nowhere, and is heard of no more.
    login.call("de.ts13.atomos.Login.ListPeople", serde_json::Map::new());
    drained();
    assert_eq!(heard.borrow().len(), 1);
}
