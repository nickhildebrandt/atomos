// SPDX-License-Identifier: Apache-2.0

//! The daemon served on a socket of the test's own, against Linux-PAM with
//! a stack of the test's: whom it answers, what a right and a wrong
//! password lead to, every account's growing wait, shared by every way a
//! person comes to the machine, answers in their normal form, a right
//! password on the list of compromised passwords said to be changed, and
//! the session started for the person authenticated and nobody else. And
//! the program PAM runs for the console and polkit, `atomos-login verify`,
//! against the same daemon -- started as `pam_exec` starts it, and by
//! `pam_exec` itself in a transaction of the test's.

mod common;

use std::time::Duration;

use atomos_json::{Value, json};
use atomos_login::caller::Caller;
use atomos_login::server::COMPROMISED;
use atomos_password_policy::throttle::{FIRST_WAIT, FREE};
use atomos_testkit::timeout::Timeout;

use common::{Bed, Made};

fn alice() -> Caller {
    Caller::Session {
        account: "alice".to_owned(),
    }
}

/// The step a reply carries.
fn step(answer: Result<Value, (String, Value)>) -> Value {
    answer.expect("a step")["step"].clone()
}

/// Verifies: REQ-LOGIN-41. Technique: partition. Oracle: specification.
#[test]
fn the_greeter_lists_the_persons_and_not_the_services() {
    let bed = Bed::new(&Made::default());
    let mut greeter = bed.connect(Caller::Greeter);
    assert_eq!(
        greeter.call("ListPeople", &json!({})),
        Ok(json!({"people": [
            {"account": "alice", "name": "Alice Example"},
            {"account": "bob", "name": "Bob Example"},
        ]}))
    );
    // Shown, the daemon tells where its accounts and stack are, nothing
    // of its throttle.
    let shown = format!("{:?}", bed.daemon);
    assert!(
        shown.starts_with("Daemon { accounts: Lookup { database: Database { socket: \""),
        "{shown}"
    );
    assert!(shown.ends_with(", .. }"), "{shown}");
}

/// Verifies: REQ-LOGIN-40. Technique: state-transition. Oracle: specification.
#[test]
fn the_right_password_starts_the_session_of_that_person_only() {
    let bed = Bed::new(&Made::default());
    let mut greeter = bed.connect(Caller::Greeter);
    // Asked before anybody is authenticated: refused.
    assert_eq!(
        greeter.refused("StartSession", &json!({})),
        "de.ts13.atomos.Login.NotAuthenticated"
    );
    let asked = step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(asked["prompt"]["style"], "secret");
    // Not yet answered: no session.
    assert_eq!(
        greeter.refused("StartSession", &json!({})),
        "de.ts13.atomos.Login.NotAuthenticated"
    );
    let done = step(greeter.call("Answer", &json!({"answer": "right"})));
    assert_eq!(done, json!({"notes": []}));
    assert_eq!(greeter.call("StartSession", &json!({})), Ok(json!({})));
    assert_eq!(*bed.started.accounts.lock().expect("held"), ["alice"]);
    // Once: a second start needs a second authentication.
    assert_eq!(
        greeter.refused("StartSession", &json!({})),
        "de.ts13.atomos.Login.NotAuthenticated"
    );
    assert_eq!(bed.attempts(), "");
}

/// Verifies: REQ-LOGIN-14, REQ-LOGIN-40. Technique: partition. Oracle: specification.
#[test]
fn a_wrong_password_fails_counts_and_starts_nothing() {
    let bed = Bed::new(&Made::default());
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "bob"})));
    assert_eq!(
        greeter.call("Answer", &json!({"answer": "wrong"})),
        Err((
            "de.ts13.atomos.Login.AuthenticationFailed".to_owned(),
            json!({"notes": []})
        ))
    );
    assert_eq!(
        greeter.refused("StartSession", &json!({})),
        "de.ts13.atomos.Login.NotAuthenticated"
    );
    assert!(bed.started.accounts.lock().expect("held").is_empty());
    assert_eq!(bed.attempts(), format!("bob 1 {}\n", common::NOW));
}

/// `count` wrong answers for `account` on `client`.
fn wrong(client: &mut common::Client, account: &str, count: u32) {
    for _ in 0..count {
        step(client.call("Begin", &json!({"account": account})));
        assert_eq!(
            client.refused("Answer", &json!({"answer": "wrong"})),
            "de.ts13.atomos.Login.AuthenticationFailed"
        );
    }
}

/// Verifies: REQ-LOGIN-12, REQ-LOGIN-15. Technique: boundary, partition.
/// Oracle: specification (five free failures, then the first wait).
#[test]
fn five_failures_make_that_account_wait_and_no_other() {
    let bed = Bed::new(&Made::default());
    let mut greeter = bed.connect(Caller::Greeter);
    wrong(&mut greeter, "alice", FREE);
    // The right password is not even asked for: alice waits, at the
    // greeter and at her lock screen alike.
    assert_eq!(
        greeter.call("Begin", &json!({"account": "alice"})),
        Err((
            "de.ts13.atomos.Login.LockedOut".to_owned(),
            json!({"seconds": FIRST_WAIT})
        ))
    );
    let mut lock = bed.connect(alice());
    assert_eq!(
        lock.refused("Begin", &json!({})),
        "de.ts13.atomos.Login.LockedOut"
    );
    // Bob is not held by her failures: nobody locks another out.
    step(greeter.call("Begin", &json!({"account": "bob"})));
    step(greeter.call("Answer", &json!({"answer": "right"})));
    assert_eq!(bed.attempts(), format!("alice 5 {}\n", common::NOW));
}

/// Verifies: REQ-LOGIN-12. Technique: state-transition, boundary. Oracle: specification.
#[test]
fn the_right_password_ends_the_account_s_run() {
    let bed = Bed::new(&Made::default());
    let mut greeter = bed.connect(Caller::Greeter);
    wrong(&mut greeter, "alice", FREE - 1);
    assert_eq!(bed.attempts(), format!("alice 4 {}\n", common::NOW));
    step(greeter.call("Begin", &json!({"account": "alice"})));
    step(greeter.call("Answer", &json!({"answer": "right"})));
    assert_eq!(bed.attempts(), "");
    // Four more are free again.
    wrong(&mut greeter, "alice", FREE - 1);
    step(greeter.call("Begin", &json!({"account": "alice"})));
}

/// Verifies: REQ-LOGIN-15, REQ-LOGIN-30. Technique: partition. Oracle: specification.
#[test]
fn the_greeter_the_lock_screen_and_root_count_against_one_account() {
    // Root is PAM's program for the console's login and polkit's helper:
    // failures there and at the greeter and the lock screen are one run,
    // so that nobody gains by changing the way they come.
    let bed = Bed::new(&Made::default());
    let mut console = bed.connect(Caller::Root);
    wrong(&mut console, "alice", 2);
    let mut greeter = bed.connect(Caller::Greeter);
    wrong(&mut greeter, "alice", 2);
    let mut lock = bed.connect(alice());
    step(lock.call("Begin", &json!({})));
    lock.refused("Answer", &json!({"answer": "wrong"}));
    for refused in [
        console.refused("Begin", &json!({"account": "alice"})),
        greeter.refused("Begin", &json!({"account": "alice"})),
        lock.refused("Begin", &json!({})),
    ] {
        assert_eq!(refused, "de.ts13.atomos.Login.LockedOut");
    }
    assert_eq!(bed.attempts(), format!("alice 5 {}\n", common::NOW));
}

/// Verifies: REQ-LOGIN-39, REQ-LOGIN-41. Technique: partition. Oracle: specification.
#[test]
fn root_authenticates_any_person_and_starts_no_session() {
    let bed = Bed::new(&Made::default());
    let mut root = bed.connect(Caller::Root);
    for account in ["alice", "bob"] {
        step(root.call("Begin", &json!({"account": account})));
        let done = step(root.call("Answer", &json!({"answer": "right"})));
        assert_eq!(done, json!({"notes": []}));
        // The program that asked opens its own session.
        assert_eq!(
            root.refused("StartSession", &json!({})),
            "de.ts13.atomos.Login.NotPermitted"
        );
    }
    // It names a person; the list of people is the greeter's alone; an
    // account that is no person's is none.
    assert_eq!(
        root.refused("Begin", &json!({})),
        "de.ts13.atomos.Login.NotPermitted"
    );
    assert_eq!(
        root.refused("ListPeople", &json!({})),
        "de.ts13.atomos.Login.NotPermitted"
    );
    assert_eq!(
        root.refused("Begin", &json!({"account": "atomos-greeter"})),
        "de.ts13.atomos.Login.NoSuchPerson"
    );
    assert!(bed.started.accounts.lock().expect("held").is_empty());
}

/// Verifies: REQ-LOGIN-2, REQ-LOGIN-30. Technique: partition. Oracle: specification.
#[test]
fn an_answer_is_judged_in_its_normal_form() {
    // Full-width letters, as an input method writes them, and a ligature:
    // the stack is handed "right", wherever it was typed.
    let bed = Bed::new(&Made::default());
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    let done = step(greeter.call(
        "Answer",
        &json!({"answer": "\u{FF52}\u{FF49}\u{FF47}\u{FF48}\u{FF54}"}),
    ));
    assert_eq!(done.get("prompt"), None);
    let mut root = bed.connect(Caller::Root);
    step(root.call("Begin", &json!({"account": "bob"})));
    let done = step(root.call("Answer", &json!({"answer": "r\u{FF49}ght"})));
    assert_eq!(done.get("prompt"), None);
}

/// Verifies: REQ-LOGIN-21. Technique: partition. Oracle: specification.
#[test]
fn a_right_password_on_the_list_of_compromised_passwords_is_said_to_be_changed() {
    let bed = Bed::new(&Made {
        stack: common::CHECKED_LISTED,
        ..Made::default()
    });
    let compromised = json!({"notes": [{"kind": "error", "text": COMPROMISED}]});
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": common::LISTED}))),
        compromised
    );
    // The person is in all the same: changing it is asked, not forced
    // by a lock.
    assert_eq!(greeter.call("StartSession", &json!({})), Ok(json!({})));
    let mut lock = bed.connect(alice());
    step(lock.call("Begin", &json!({})));
    assert_eq!(
        step(lock.call("Answer", &json!({"answer": common::LISTED}))),
        compromised
    );
    // A wrong answer is no evidence of anything.
    step(lock.call("Begin", &json!({})));
    assert_eq!(
        lock.call("Answer", &json!({"answer": "wrong"})),
        Err((
            "de.ts13.atomos.Login.AuthenticationFailed".to_owned(),
            json!({"notes": []})
        ))
    );
}

/// Verifies: REQ-LOGIN-14. Technique: state-transition. Oracle: specification.
#[test]
fn an_authentication_given_up_spends_no_guess() {
    let bed = Bed::new(&Made::default());
    let mut greeter = bed.connect(Caller::Greeter);
    for _ in 0..2 * FREE {
        step(greeter.call("Begin", &json!({"account": "alice"})));
        assert_eq!(greeter.call("Cancel", &json!({})), Ok(json!({})));
    }
    assert_eq!(
        greeter.refused("Cancel", &json!({})),
        "de.ts13.atomos.Login.NotAuthenticating"
    );
    assert_eq!(
        greeter.refused("Answer", &json!({"answer": "right"})),
        "de.ts13.atomos.Login.NotAuthenticating"
    );
    // Begun again while one is under way, and on a connection that closes.
    for _ in 0..2 * FREE {
        step(greeter.call("Begin", &json!({"account": "alice"})));
    }
    drop(greeter);
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    step(greeter.call("Answer", &json!({"answer": "right"})));
    // A person authenticated and then let go.
    assert_eq!(greeter.call("Cancel", &json!({})), Ok(json!({})));
    assert_eq!(
        greeter.refused("StartSession", &json!({})),
        "de.ts13.atomos.Login.NotAuthenticated"
    );
    assert_eq!(bed.attempts(), "");
}

/// Verifies: REQ-LOGIN-38. Technique: partition. Oracle: specification.
#[test]
fn a_lock_screen_authenticates_its_own_person_and_nobody_else() {
    let bed = Bed::new(&Made::default());
    let mut lock = bed.connect(alice());
    assert_eq!(
        lock.refused("ListPeople", &json!({})),
        "de.ts13.atomos.Login.NotPermitted"
    );
    assert_eq!(
        lock.refused("Begin", &json!({"account": "bob"})),
        "de.ts13.atomos.Login.NotPermitted"
    );
    step(lock.call("Begin", &json!({})));
    assert_eq!(
        step(lock.call("Answer", &json!({"answer": "right"}))),
        json!({"notes": []})
    );
    // Unlocked, not logged in: a lock screen starts no session.
    assert_eq!(
        lock.refused("StartSession", &json!({})),
        "de.ts13.atomos.Login.NotPermitted"
    );
    step(lock.call("Begin", &json!({"account": "alice"})));
    lock.refused("Answer", &json!({"answer": "wrong"}));
    assert!(bed.started.accounts.lock().expect("held").is_empty());
}

/// Verifies: REQ-LOGIN-41. Technique: partition. Oracle: specification.
#[test]
fn the_greeter_names_a_person_of_this_machine() {
    let bed = Bed::new(&Made::default());
    let mut greeter = bed.connect(Caller::Greeter);
    assert_eq!(
        greeter.refused("Begin", &json!({})),
        "de.ts13.atomos.Login.NotPermitted"
    );
    for account in ["root", "atomos-greeter", "mallory"] {
        assert_eq!(
            greeter.call("Begin", &json!({"account": account})),
            Err((
                "de.ts13.atomos.Login.NoSuchPerson".to_owned(),
                json!({"account": account})
            ))
        );
    }
}

/// Verifies: REQ-LOGIN-36. Technique: partition. Oracle: specification.
#[test]
fn anybody_else_is_closed_unanswered() {
    let bed = Bed::new(&Made::default());
    let mut other = bed.connect(Caller::Other);
    // Closed already, or about to be: the write may find nobody.
    let _ = std::io::Write::write_all(&mut other.stream, &common::frame("ListPeople", &json!({})));
    assert_eq!(other.reply(), None);
}

/// Verifies: REQ-LOGIN-44, REQ-LOGIN-14. Technique: fault-injection. Oracle: specification.
#[test]
fn a_user_database_that_does_not_answer_lets_no_password_in() {
    // Decision 0317 point 4, looked at for the block accountlookup2: the
    // daemon knows the greeter and its persons only from systemd's user
    // database, and reads no file where it does not answer. What each way
    // in by a password meets then:
    let mut bed = Bed::new(&Made {
        database_answers: false,
        ..Made::default()
    });
    // The login screen of a daemon the database never answered: the
    // greeter is told apart by its account's uid, which only the database
    // says, so its connection is closed unanswered.
    let mut greeter = bed.connect(Caller::Greeter);
    let _ = std::io::Write::write_all(
        &mut greeter.stream,
        &common::frame("ListPeople", &json!({})),
    );
    assert_eq!(greeter.reply(), None);
    // A person's lock screen alike.
    let mut lock = bed.connect(alice());
    let _ = std::io::Write::write_all(&mut lock.stream, &common::frame("Begin", &json!({})));
    assert_eq!(lock.reply(), None);
    // The text console and polkit's dialog, which ask through `verify` as
    // root: nobody can be looked up, unavailable, and no guess is counted.
    assert_eq!(
        verified(&bed, Some("alice"), "right"),
        (Some(3), String::new())
    );
    let mut root = bed.connect(Caller::Root);
    assert_eq!(
        root.refused("Begin", &json!({"account": "alice"})),
        "de.ts13.atomos.Login.Unavailable"
    );
    assert_eq!(bed.attempts(), "");
    // Once it answers, the next connection is served as ever.
    bed.answering();
    let mut greeter = bed.connect(Caller::Greeter);
    let listed = Ok(json!({"people": [
        {"account": "alice", "name": "Alice Example"},
        {"account": "bob", "name": "Bob Example"},
    ]}));
    assert_eq!(greeter.call("ListPeople", &json!({})), listed);
    assert_eq!(
        verified(&bed, Some("alice"), "right"),
        (Some(0), String::new())
    );
}

#[test]
fn a_greeter_once_named_stays_answered_while_the_user_database_does_not() {
    // Decision 0317 point 4 as the coordinator ruled on review: the
    // greeter the database named once is still the greeter while it does
    // not answer -- its connection kept, and a new one of a greeter started
    // again taken -- told that nobody can be listed just now, as often as
    // it asks, and listed once the database answers again; nobody is
    // authenticated meanwhile, and no guess is counted.
    let mut bed = Bed::new(&Made::default());
    let mut greeter = bed.connect(Caller::Greeter);
    let listed = Ok(json!({"people": [
        {"account": "alice", "name": "Alice Example"},
        {"account": "bob", "name": "Bob Example"},
    ]}));
    assert_eq!(greeter.call("ListPeople", &json!({})), listed);
    bed.silenced();
    for _ in 0..3 {
        assert_eq!(
            greeter.refused("ListPeople", &json!({})),
            "de.ts13.atomos.Login.Unavailable"
        );
    }
    assert_eq!(
        greeter.refused("Begin", &json!({"account": "alice"})),
        "de.ts13.atomos.Login.Unavailable"
    );
    let mut again = bed.connect(Caller::Greeter);
    assert_eq!(
        again.refused("ListPeople", &json!({})),
        "de.ts13.atomos.Login.Unavailable"
    );
    // A person's lock screen is still told apart only by the database.
    let mut lock = bed.connect(alice());
    let _ = std::io::Write::write_all(&mut lock.stream, &common::frame("Begin", &json!({})));
    assert_eq!(lock.reply(), None);
    assert_eq!(bed.attempts(), "");
    // Answering again: the same connection lists, and its person signs in.
    bed.answering();
    assert_eq!(greeter.call("ListPeople", &json!({})), listed);
    let asked = step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(asked["prompt"]["style"], "secret");
    let done = step(greeter.call("Answer", &json!({"answer": "right"})));
    assert_eq!(done, json!({"notes": []}));
    assert_eq!(greeter.call("StartSession", &json!({})), Ok(json!({})));
    assert_eq!(
        *bed.started.accounts.lock().expect("not poisoned"),
        ["alice"]
    );
}

#[test]
fn a_module_that_cannot_reach_what_it_needs_fails_closed_and_counts_nothing() {
    let bed = Bed::new(&Made {
        stack: "auth required pam_debug.so auth=authinfo_unavail\n",
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    for _ in 0..2 * FREE {
        assert_eq!(
            greeter.refused("Begin", &json!({"account": "alice"})),
            "de.ts13.atomos.Login.Unavailable"
        );
    }
    assert_eq!(bed.attempts(), "");
}

/// Verifies: REQ-LOGIN-42. Technique: partition. Oracle: specification.
#[test]
fn an_expired_account_is_refused_without_a_guess_spent() {
    let bed = Bed::new(&Made {
        stack: "auth required pam_permit.so\n\
                account required pam_debug.so acct=acct_expired\n",
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    assert_eq!(
        greeter.refused("Begin", &json!({"account": "alice"})),
        "de.ts13.atomos.Login.AuthenticationFailed"
    );
    assert_eq!(bed.attempts(), "");
}

#[test]
fn what_the_modules_say_reaches_the_greeter() {
    let bed = Bed::new(&Made {
        stack: "auth optional pam_echo.so Welcome\n\
                auth required pam_permit.so\n\
                account required pam_permit.so\n",
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    assert_eq!(
        step(greeter.call("Begin", &json!({"account": "alice"}))),
        json!({"notes": [{"kind": "information", "text": "Welcome"}]})
    );
}

/// Verifies: REQ-LOGIN-44. Technique: fault-injection. Oracle: specification.
///
/// Boundary of the daemon's wait for PAM's next step, 500 ms, the bound
/// under test: a module that has not returned when it ends. Oracle: the
/// daemon fails closed (desktop-quality SE-24) -- a step that does not come
/// within its time is the system's failure, said as `Unavailable`. The
/// module is held by the test until the verdict is in (`HELD`), so that
/// only the bound can have ended the wait, by its cause, however loaded
/// the machine (§5d rule 45); nothing is to arrive before it.
#[test]
fn a_module_that_takes_too_long_fails_closed() {
    let bed = Bed::new(&Made {
        stack: "auth required pam_exec.so quiet HELD\n",
        step_within: Duration::from_millis(500),
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    assert_eq!(
        greeter.refused("Begin", &json!({"account": "alice"})),
        "de.ts13.atomos.Login.Unavailable"
    );
    bed.release();
}

/// Verifies: REQ-LOGIN-44, REQ-LOGIN-45. Technique: fault-injection. Oracle: specification.
///
/// Boundary of the daemon's wait for a person's answer, 200 ms, the bound
/// under test: an answer sent once the transaction has ended for want of
/// it. Oracle: the daemon fails closed (desktop-quality SE-24), and an
/// answer it never judged spends no guess. The transaction ends only once
/// the bound has ended its wait for the answer, and the answer is sent only
/// once the daemon counts it ended: late by construction, never by a pause
/// taken to be long enough (§5d rule 45).
#[test]
fn an_answer_that_comes_too_late_fails_closed() {
    let bed = Bed::new(&Made {
        answer_within: Duration::from_millis(200),
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    // No answer within its time: the transaction ends, and its place is
    // given back -- the answer that comes now finds none to take it.
    assert!(
        bed.daemon
            .running
            .emptied_within(Timeout::Answer.duration()),
        "still running: {}",
        bed.daemon.running.taken()
    );
    assert_eq!(
        greeter.refused("Answer", &json!({"answer": "right"})),
        "de.ts13.atomos.Login.Unavailable"
    );
    assert_eq!(bed.attempts(), "");
}

#[test]
fn a_session_systemd_did_not_take_is_said() {
    let bed = Bed::new(&Made {
        refuse: true,
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    step(greeter.call("Answer", &json!({"answer": "right"})));
    assert_eq!(
        greeter.refused("StartSession", &json!({})),
        "de.ts13.atomos.Login.SessionFailed"
    );
}

/// Verifies: REQ-LOGIN-19. Technique: fault-injection. Oracle: specification.
#[test]
fn a_guess_that_cannot_be_counted_is_not_made() {
    let bed = Bed::new(&Made {
        attempts_in_missing_directory: true,
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    // Not even the right password goes to PAM where its failure could not
    // be on the disk first: no guess is ever free.
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(
        greeter.refused("Answer", &json!({"answer": "right"})),
        "de.ts13.atomos.Login.Unavailable"
    );
    assert!(bed.started.accounts.lock().expect("held").is_empty());
}

/// Verifies: REQ-LOGIN-49. Technique: partition. Oracle: specification.
///
/// State transition of a connection's silence, idle and under way. Oracle:
/// the daemon's contract (`server`'s connection) -- an idle connection is
/// kept however long it is silent, and one silent past an answer's and a
/// step's time with an authentication under way is closed and its place
/// given back. The idle pause is the subject, a lower bound that load only
/// lengthens. Under way, the bound under test is the silence the daemon
/// keeps, held by its cause -- the daemon's close, which the test reads
/// until -- never by how soon it came (§5d rule 45): its step's time is a
/// category, so that the first prompt comes within it however loaded the
/// machine, and the client waits past the silence.
#[test]
fn an_idle_connection_is_kept_and_one_silent_under_way_is_closed() {
    let idle = Bed::new(&Made {
        answer_within: Duration::from_millis(100),
        step_within: Duration::from_millis(100),
        ..Made::default()
    });
    let mut listing = idle.connect(Caller::Greeter);
    // Idle -- the greeter on its list -- for several times an answer's and
    // a step's time, the connection is still served: the compositor
    // handed the greeter the one it has.
    #[expect(
        clippy::disallowed_methods,
        reason = "idle for several times an answer's and a step's time: the idle connection kept is the test's subject"
    )]
    std::thread::sleep(Duration::from_millis(600));
    assert!(listing.call("ListPeople", &json!({})).is_ok());
    // Silent past an answer's and a step's time with an authentication
    // under way, the daemon ends it, and its place is free again.
    let bed = Bed::new(&Made {
        answer_within: Duration::from_millis(100),
        step_within: atomos_testkit::timeout::Timeout::Answer.duration(),
        ..Made::default()
    });
    let mut greeter = bed
        .connect(Caller::Greeter)
        .waiting(atomos_testkit::timeout::Timeout::Start);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(greeter.reply(), None);
    assert!(
        bed.daemon.served.emptied_within(Timeout::Answer.duration()),
        "still served: {}",
        bed.daemon.served.taken()
    );
}

/// Verifies: REQ-LOGIN-50. Technique: syntax. Oracle: specification (Varlink's error names).
#[test]
fn varlink_s_own_interface_is_answered() {
    let bed = Bed::new(&Made::default());
    let mut greeter = bed.connect(Caller::Greeter);
    greeter.send(&atomos_login::protocol::write(&atomos_login::protocol::Reply::Done)[..0]);
    let raw = |client: &mut common::Client, text: &str| {
        let mut frame = text.as_bytes().to_vec();
        frame.push(0);
        client.send(&frame);
        client.reply()
    };
    let info = raw(&mut greeter, r#"{"method":"org.varlink.service.GetInfo"}"#);
    assert_eq!(
        info.expect("answered").expect("info")["product"],
        "atomos-login"
    );
    let description = raw(
        &mut greeter,
        r#"{"method":"org.varlink.service.GetInterfaceDescription","parameters":{"interface":"de.ts13.atomos.Login"}}"#,
    );
    assert_eq!(
        description.expect("answered").expect("a description")["description"],
        atomos_login::protocol::DESCRIPTION
    );
    let other = raw(
        &mut greeter,
        r#"{"method":"org.varlink.service.GetInterfaceDescription","parameters":{"interface":"org.example"}}"#,
    );
    assert_eq!(
        other.expect("answered").expect_err("refused").0,
        "org.varlink.service.InterfaceNotFound"
    );
    // A call refused goes on; a oneway call is not answered.
    let refused = raw(&mut greeter, r#"{"method":"de.ts13.atomos.Login.Nothing"}"#);
    assert_eq!(
        refused.expect("answered").expect_err("refused").0,
        "org.varlink.service.MethodNotFound"
    );
    greeter.send(b"{\"method\":\"de.ts13.atomos.Login.Cancel\",\"oneway\":true}\0");
    assert_eq!(
        raw(
            &mut greeter,
            r#"{"method":"de.ts13.atomos.Login.ListPeople"}"#
        )
        .expect("answered")
        .expect("people")["people"][0]["account"],
        "alice"
    );
    // What is no call at all ends the connection.
    assert_eq!(raw(&mut greeter, "not a call"), None);
}

/// Verifies: REQ-LOGIN-50. Technique: boundary. Oracle: specification.
#[test]
fn a_frame_longer_than_the_daemon_reads_ends_the_connection() {
    let bed = Bed::new(&Made::default());
    let mut greeter = bed.connect(Caller::Greeter);
    let long = vec![b' '; atomos_login::protocol::LONGEST + 1];
    // The daemon stops reading and closes; what it did not read may be
    // refused by the kernel, which is the client's to bear.
    let _ = std::io::Write::write_all(&mut greeter.stream, &long);
    assert_eq!(greeter.reply(), None);
}

/// Verifies: REQ-LOGIN-47. Technique: boundary. Oracle: specification.
///
/// Boundary of the transactions running at once, `MOST_RUNNING`: one more
/// Begin than the most, each given up while its module blocks. Oracle: the
/// authentication's contract -- a transaction given up runs on until its
/// module returns, at most `MOST_RUNNING` run, and a further one is not
/// begun. The modules are held by the test until the count is read
/// (`HELD`), so that every one begun still runs then, however long the
/// Begins took (§5d rule 45); the step's time, 50 ms, only keeps the test
/// short, as no step is to come within it.
#[test]
fn no_more_transactions_run_than_the_most() {
    // A module that blocks: each Begin is given up while its transaction
    // runs on, and a client that begins anew leaves it behind.
    let bed = Bed::new(&Made {
        stack: "auth required pam_exec.so quiet HELD\n",
        step_within: Duration::from_millis(50),
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    for _ in 0..=atomos_login::authentication::MOST_RUNNING {
        assert_eq!(
            greeter.refused("Begin", &json!({"account": "alice"})),
            "de.ts13.atomos.Login.Unavailable"
        );
    }
    // The last was not begun: as many run as the most, no more.
    assert_eq!(
        bed.daemon.running.taken(),
        atomos_login::authentication::MOST_RUNNING
    );
    // Their modules return, their places are given back.
    bed.release();
    assert!(
        bed.daemon
            .running
            .emptied_within(Timeout::Answer.duration()),
        "still running: {}",
        bed.daemon.running.taken()
    );
}

#[test]
fn a_reply_to_a_client_gone_ends_the_connection() {
    let bed = Bed::new(&Made {
        stack: "auth required pam_exec.so quiet SLEEPER\n",
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    // The greeter reads nothing more before it asks, so that its reply is
    // refused whenever the daemon writes it (EPIPE, as the socket's other
    // end will read no more): not only where the client was gone first.
    greeter
        .stream
        .shutdown(std::net::Shutdown::Read)
        .expect("its reading ended");
    greeter.send(&common::frame("Begin", &json!({"account": "alice"})));
    drop(greeter);
    // The daemon's reply finds nobody, and its place is given back: as
    // many connections as it serves are served again.
    assert!(
        bed.daemon.served.emptied_within(Timeout::Answer.duration()),
        "still served: {}",
        bed.daemon.served.taken()
    );
}

/// Verifies: REQ-LOGIN-48. Technique: boundary. Oracle: specification.
#[test]
fn no_more_connections_are_served_than_the_most() {
    let bed = Bed::new(&Made::default());
    let mut held = Vec::new();
    for _ in 0..atomos_login::server::MOST_CONNECTIONS {
        let mut greeter = bed.connect(Caller::Greeter);
        // Answered: the connection is served.
        greeter.call("ListPeople", &json!({})).expect("people");
        held.push(greeter);
    }
    let mut refused = bed.connect(Caller::Greeter);
    let _ = std::io::Write::write_all(
        &mut refused.stream,
        &common::frame("ListPeople", &json!({})),
    );
    assert_eq!(refused.reply(), None);
    drop(held);
}

/// Verifies: REQ-LOGIN-48. Technique: boundary, partition. Oracle: specification.
#[test]
fn the_greeter_keeps_a_place_that_lock_screens_cannot_take() {
    let bed = Bed::new(&Made::default());
    let mut held = Vec::new();
    for _ in 1..atomos_login::server::MOST_CONNECTIONS {
        let mut lock = bed.connect(alice());
        // Answered: the connection is served.
        assert_eq!(
            lock.refused("ListPeople", &json!({})),
            "de.ts13.atomos.Login.NotPermitted"
        );
        held.push(lock);
    }
    // One lock screen more is refused; the greeter is still served.
    let mut refused = bed.connect(alice());
    let _ = std::io::Write::write_all(
        &mut refused.stream,
        &common::frame("ListPeople", &json!({})),
    );
    assert_eq!(refused.reply(), None);
    let mut greeter = bed.connect(Caller::Greeter);
    greeter.call("ListPeople", &json!({})).expect("people");
    drop(held);
}

/// Verifies: REQ-LOGIN-14, REQ-LOGIN-44. Technique: fault-injection. Oracle: specification.
///
/// State transition of a guess: counted when the answer is handed on, and
/// kept where the verdict never comes. Oracle: the throttle of decision
/// 0270 -- an answer that may have been judged spends its guess. The module
/// after the judging one is held by the test until the verdict is in
/// (`HELD`), so that only the daemon's wait for the step can have ended it,
/// by its cause, however loaded the machine (§5d rule 45); that wait is a
/// category, so that the first prompt comes within it too, and the client
/// waits past it.
#[test]
fn a_verdict_that_never_comes_keeps_the_guess_counted() {
    // The right password, and then a module that outlasts the daemon's
    // wait: the answer may have been judged, so its failure stays.
    let bed = Bed::new(&Made {
        stack: "auth [success=1 default=ignore] pam_exec.so expose_authtok quiet CHECKER\n\
                auth requisite pam_deny.so\n\
                auth required pam_exec.so quiet HELD\n\
                account required pam_permit.so\n",
        step_within: atomos_testkit::timeout::Timeout::Answer.duration(),
        ..Made::default()
    });
    let mut greeter = bed
        .connect(Caller::Greeter)
        .waiting(atomos_testkit::timeout::Timeout::Start);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(
        greeter.refused("Answer", &json!({"answer": "right"})),
        "de.ts13.atomos.Login.Unavailable"
    );
    assert_eq!(bed.attempts(), format!("alice 1 {}\n", common::NOW));
    bed.release();
}

/// Verifies: REQ-LOGIN-46. Technique: state-transition. Oracle: specification.
#[test]
fn a_prompt_after_a_judged_answer_keeps_its_guess_counted() {
    // A module that judges the answer and goes on, and one after it that
    // asks again (`pam_stress` prompts for a password of its own): the
    // second prompt may follow the first answer's judging, so its failure
    // stays counted -- through the prompt, and when the caller gives up.
    let bed = Bed::new(&Made {
        stack: "auth required pam_exec.so expose_authtok quiet CHECKER\n\
                auth required pam_stress.so\n\
                account required pam_permit.so\n",
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    let again = step(greeter.call("Answer", &json!({"answer": "wrong"})));
    assert!(again.get("prompt").is_some(), "{again:?}");
    assert_eq!(bed.attempts(), format!("alice 1 {}\n", common::NOW));
    greeter.call("Cancel", &json!({})).expect("cancelled");
    assert_eq!(bed.attempts(), format!("alice 1 {}\n", common::NOW));
}

/// Verifies: REQ-LOGIN-55. Technique: fault-injection. Oracle: specification.
#[test]
fn a_success_that_cannot_be_written_still_lets_the_person_in() {
    // The right password, and a module that puts a directory where the
    // attempts' file is while PAM judges: the run's end cannot be written,
    // which is said, and the person is authenticated all the same -- the
    // failure stays counted on the disk, the side that fails closed.
    let bed = Bed::new(&Made {
        stack: "auth [success=1 default=ignore] pam_exec.so expose_authtok quiet CHECKER\n\
                auth requisite pam_deny.so\n\
                auth required pam_exec.so quiet /bin/sh -c [rm ATTEMPTS && mkdir ATTEMPTS]\n\
                account required pam_permit.so\n",
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    let done = step(greeter.call("Answer", &json!({"answer": "right"})));
    assert_eq!(done.get("prompt"), None);
    assert!(bed.directory.path().join("attempts").is_dir());
}

/// Verifies: REQ-LOGIN-53. Technique: partition.
/// Oracle: observation (`PAM_RUSER` as Linux-PAM's `pam_exec` hands it on).
#[test]
fn pam_is_told_who_asks() {
    // A stack that admits only what the greeter asks: pam_exec hands its
    // program PAM_RUSER, the asker's account.
    let stack = "auth requisite pam_exec.so quiet /bin/sh -c [test \"$PAM_RUSER\" = atomos-greeter]\n\
                 auth [success=1 default=ignore] pam_exec.so expose_authtok quiet CHECKER\n\
                 auth requisite pam_deny.so\n\
                 auth required pam_permit.so\n\
                 account required pam_permit.so\n";
    let bed = Bed::new(&Made {
        stack,
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    let done = step(greeter.call("Answer", &json!({"answer": "right"})));
    assert_eq!(done.get("prompt"), None);
    // The control: alice's lock screen asks as alice, and the stack says no.
    let mut lock = bed.connect(alice());
    assert!(lock.call("Begin", &json!({})).is_err());
}

/// Verifies: REQ-LOGIN-42. Technique: partition. Oracle: specification.
#[test]
fn an_expired_password_is_refused_and_spends_no_guess() {
    // The right password of an account whose password has expired: refused
    // with what the module says, not changed -- the daemon is not root --
    // and no failure counted.
    let bed = Bed::new(&Made {
        stack: "auth [success=1 default=ignore] pam_exec.so expose_authtok quiet CHECKER\n\
                auth requisite pam_deny.so\n\
                auth required pam_permit.so\n\
                account required pam_debug.so acct=new_authtok_reqd\n",
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(
        greeter.refused("Answer", &json!({"answer": "right"})),
        "de.ts13.atomos.Login.AuthenticationFailed"
    );
    assert_eq!(
        greeter.refused("StartSession", &json!({})),
        "de.ts13.atomos.Login.NotAuthenticated"
    );
    assert_eq!(bed.attempts(), "");
}

/// Verifies: REQ-LOGIN-18, REQ-LOGIN-12. Technique: state-transition. Oracle: specification.
#[test]
fn an_answer_after_its_account_began_to_wait_is_refused() {
    let bed = Bed::new(&Made::default());
    let mut waiting = bed.connect(Caller::Greeter);
    step(waiting.call("Begin", &json!({"account": "alice"})));
    let mut console = bed.connect(Caller::Root);
    wrong(&mut console, "alice", FREE);
    // Begun before, answered after: the right password is not judged.
    assert_eq!(
        waiting.refused("Answer", &json!({"answer": "right"})),
        "de.ts13.atomos.Login.LockedOut"
    );
    assert_eq!(
        waiting.refused("StartSession", &json!({})),
        "de.ts13.atomos.Login.NotAuthenticated"
    );
}

/// The program, which PAM runs as `atomos-login verify`.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-login");

/// `atomos-login verify` run against `bed`'s daemon as `pam_exec` runs
/// it -- the account in `PAM_USER`, where one is given, `password` on its
/// standard input with the NUL `pam_exec` writes after it -- taken by the
/// daemon for root: its exit code and what it said.
fn verified(bed: &Bed, account: Option<&str>, password: &str) -> (Option<i32>, String) {
    verified_bytes(bed, account, format!("{password}\0").into_bytes())
}

/// `verify` run as [`verified`] does, `written` on its standard input as
/// it is.
fn verified_bytes(bed: &Bed, account: Option<&str>, written: Vec<u8>) -> (Option<i32>, String) {
    bed.callers
        .lock()
        .expect("not poisoned")
        .push_back(Caller::Root);
    let mut run = atomos_testkit::run::Run::new(PROGRAM)
        .args([
            "verify".as_ref(),
            "--socket".as_ref(),
            bed.socket.as_os_str(),
        ])
        .env_remove("PAM_USER")
        .stdin(written);
    if let Some(account) = account {
        run = run.env("PAM_USER", account);
    }
    let out = run
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

/// Verifies: REQ-LOGIN-32, REQ-LOGIN-30. Technique: partition.
/// Oracle: specification (the exit codes the requirement gives).
#[test]
fn verify_is_zero_for_the_right_password_alone_and_counts_with_the_greeter() {
    let bed = Bed::new(&Made::default());
    assert_eq!(
        verified(&bed, Some("alice"), "right"),
        (Some(0), String::new())
    );
    // In its normal form, as at the greeter.
    assert_eq!(
        verified(&bed, Some("alice"), "\u{FF52}ight"),
        (Some(0), String::new())
    );
    for _ in 0..FREE {
        assert_eq!(
            verified(&bed, Some("alice"), "wrong"),
            (Some(1), String::new())
        );
    }
    // The console's failures hold the greeter, and the greeter's wait
    // holds the console.
    let mut greeter = bed.connect(Caller::Greeter);
    assert_eq!(
        greeter.refused("Begin", &json!({"account": "alice"})),
        "de.ts13.atomos.Login.LockedOut"
    );
    assert_eq!(
        verified(&bed, Some("alice"), "right"),
        (
            Some(2),
            format!("Too many failed attempts: the next is taken in {FIRST_WAIT} s.\n")
        )
    );
    // No person of this machine, and no account at all.
    assert_eq!(verified(&bed, Some("nobody"), "right").0, Some(1));
    assert_eq!(verified(&bed, None, "right").0, Some(3));
}

/// Verifies: REQ-LOGIN-33. Technique: partition. Oracle: specification.
#[test]
fn verify_refuses_what_is_no_password_pam_gave_without_asking() {
    let bed = Bed::new(&Made::default());
    // No UTF-8, and more than PAM ever hands a module: refused, and the
    // daemon never asked -- the account's run is untouched.
    assert_eq!(
        verified_bytes(&bed, Some("alice"), b"r\xffght\0".to_vec()),
        (Some(1), String::new())
    );
    assert_eq!(
        verified_bytes(&bed, Some("alice"), vec![b'a'; 4096]),
        (Some(1), String::new())
    );
    assert_eq!(bed.attempts(), "");
}

/// Verifies: REQ-LOGIN-32, REQ-LOGIN-34, REQ-LOGIN-21. Technique: partition, fault-injection.
/// Oracle: specification.
#[test]
fn verify_says_what_the_daemon_says_and_fails_closed() {
    let bed = Bed::new(&Made {
        stack: common::CHECKED_LISTED,
        ..Made::default()
    });
    assert_eq!(
        verified(&bed, Some("alice"), common::LISTED),
        (Some(0), format!("{COMPROMISED}\n"))
    );
    // A module that says why it refused: said, and refused.
    let bed = Bed::new(&Made {
        stack: "auth requisite pam_echo.so No, says the module.\n\
                auth required pam_deny.so\n\
                account required pam_permit.so\n",
        ..Made::default()
    });
    assert_eq!(
        verified(&bed, Some("alice"), "right"),
        (Some(1), "No, says the module.\n".to_owned())
    );
    // A daemon that fails closed, and one that is not there.
    let bed = Bed::new(&Made {
        stack: "auth required pam_debug.so auth=authinfo_unavail\n\
                account required pam_permit.so\n",
        ..Made::default()
    });
    assert_eq!(verified(&bed, Some("alice"), "right").0, Some(3));
    std::fs::remove_file(&bed.socket).expect("removed");
    assert_eq!(verified(&bed, Some("alice"), "right").0, Some(3));
}

/// A conversation of a program of the machine's: every secret prompt
/// answered with the password, every line said kept.
struct Typed {
    password: &'static str,
    said: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
}

impl atomos_pam::Conversation for Typed {
    fn converse(
        &mut self,
        messages: &[atomos_pam::Message],
    ) -> Option<Vec<Option<atomos_pam::Answer>>> {
        use atomos_pam::Style;
        Some(
            messages
                .iter()
                .map(|message| {
                    if message.style == Style::Secret {
                        Some(atomos_secret::bytes(self.password.as_bytes()))
                    } else {
                        self.said.borrow_mut().push(message.text.clone());
                        None
                    }
                })
                .collect(),
        )
    }
}

/// A transaction of the service `console`, whose stack is the one every
/// program of the machine's is given (decision 0270): `pam_exec` runs
/// `atomos-login verify` with the password, and its verdict is PAM's.
fn console(bed: &Bed, password: &'static str) -> (Result<(), atomos_pam::Status>, Vec<String>) {
    let pam = bed.directory.path().join("pam.d");
    std::fs::write(
        pam.join("console"),
        format!(
            "auth required pam_exec.so expose_authtok seteuid stdout quiet {PROGRAM} verify --socket {}\n\
             account required pam_permit.so\n",
            bed.socket.display()
        ),
    )
    .expect("the stack");
    bed.callers
        .lock()
        .expect("not poisoned")
        .push_back(Caller::Root);
    let said = std::rc::Rc::default();
    let typed = Typed {
        password,
        said: std::rc::Rc::clone(&said),
    };
    let ended = atomos_pam::Pam::start("console", Some("alice"), typed, Some(&pam))
        .and_then(|mut started| started.authenticate(atomos_pam::Flags::DISALLOW_NULL_AUTHTOK));
    (ended, said.take())
}

/// Verifies: REQ-LOGIN-30, REQ-LOGIN-32. Technique: scenario.
/// Oracle: reference (Linux-PAM's `pam_exec`, which reads the program's exit code).
#[test]
fn a_program_of_the_machine_s_authenticates_through_pam_exec_and_the_daemon() {
    let bed = Bed::new(&Made::default());
    assert_eq!(console(&bed, "right").0, Ok(()));
    for _ in 0..FREE {
        assert!(console(&bed, "wrong").0.is_err());
    }
    assert_eq!(bed.attempts(), format!("alice 5 {}\n", common::NOW));
    // The right password is not judged while alice waits, and the program
    // is told why.
    let (ended, said) = console(&bed, "right");
    assert!(ended.is_err());
    assert_eq!(
        said,
        [format!(
            "Too many failed attempts: the next is taken in {FIRST_WAIT} s."
        )]
    );
}

/// Verifies: REQ-LOGIN-48. Technique: fault-injection (a client that stops
/// reading before its reply). Oracle: specification (a connection whose
/// reply cannot be written is ended, its place given back).
/// A greeter that shut its reading end down asks for the persons: the
/// reply cannot be written, the daemon ends the connection -- the client
/// sees it hung up -- and the next greeter is answered.
#[test]
fn a_connection_whose_reply_cannot_be_written_is_ended_and_the_next_answered() {
    use atomos_syscall::event::{PollFd, PollFlags};
    let bed = Bed::new(&Made::default());
    let mut deaf = bed.connect(Caller::Greeter);
    deaf.stream
        .shutdown(std::net::Shutdown::Read)
        .expect("its reading end shut down");
    deaf.send(&common::frame("ListPeople", &json!({})));
    let mut hung = [PollFd::new(&deaf.stream, PollFlags::empty())];
    let ready = atomos_syscall::event::poll(
        &mut hung,
        Some(&atomos_syscall::time::Timespec::from(
            Timeout::Answer.duration(),
        )),
    )
    .expect("polled");
    assert_eq!(ready, 1, "the daemon ended the connection");
    assert!(hung[0].revents().contains(PollFlags::HUP));
    let mut greeter = bed.connect(Caller::Greeter);
    assert!(greeter.call("ListPeople", &json!({})).is_ok());
}
