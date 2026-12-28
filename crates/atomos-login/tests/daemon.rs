// SPDX-License-Identifier: Apache-2.0

//! The daemon served on a socket of the test's own, against Linux-PAM with
//! a stack of the test's: whom it answers, what a right and a wrong
//! password lead to, every account's growing wait, shared by every way a
//! person comes to the machine, answers in their normal form, a right
//! password on the list of compromised passwords said to be changed, and
//! the session started for the person authenticated and nobody else. And
//! the program PAM runs for the console and polkit, `atomos-login verify`,
//! against the same daemon -- started as `pam_exec` starts it, and by
//! `pam_exec` itself in a transaction of the test's. What the daemon says
//! of each attempt is read by its message's identity and its fields -- the
//! account, the caller, the failures in a row -- never by its words.

mod common;

use std::time::Duration;

use atomos_journal::Priority;
use atomos_journal::detail::Detail;
use atomos_journal::entry::FieldName;
use atomos_journal::message::Message;
use atomos_journal::message::login::{
    ACCOUNT, CALLER, FAILURES, LOGIN_ATTEMPT_NOT_COUNTED, LOGIN_ATTEMPT_NOT_SETTLED,
    LOGIN_AUTHENTICATED, LOGIN_CONNECTIONS_FULL, LOGIN_FAILED_CLOSED, LOGIN_GUESS_FAILED,
    LOGIN_LOCKED_OUT, LOGIN_PASSWORD_COMPROMISED, LOGIN_REFUSED, LOGIN_SESSION_NOT_STARTED,
    LOGIN_SESSION_STARTED, LOGIN_TRANSACTIONS_FULL, STATUS, WAIT,
};
use atomos_json::{Value, json};
use atomos_login::caller::Caller;
use atomos_login::server::COMPROMISED;
use atomos_password_policy::throttle::{FIRST_WAIT, FREE};

use common::{Bed, Made};

fn alice() -> Caller {
    Caller::Session {
        account: "alice".to_owned(),
    }
}

/// `pairs` as a recorded entry holds its fields, in order.
fn fields(pairs: &[(FieldName, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(name, value)| (name.word().to_owned(), (*value).to_owned()))
        .collect()
}

/// The fields of an entry about `account`, asked by `caller`, the
/// throttle holding `failures` for it: every attempt's, with `more` after
/// them.
fn about(
    account: &str,
    caller: &str,
    failures: u32,
    more: &[(FieldName, &str)],
) -> Vec<(String, String)> {
    let failures = failures.to_string();
    let mut said = fields(&[
        (ACCOUNT, account),
        (CALLER, caller),
        (FAILURES, failures.as_str()),
    ]);
    said.extend(fields(more));
    said
}

/// The fields of each entry of `message` `bed`'s daemon said, in order,
/// each said at `priority`.
fn said_of(bed: &Bed, message: &Message, priority: Priority) -> Vec<Vec<(String, String)>> {
    bed.said()
        .of(message)
        .into_iter()
        .map(|entry| {
            assert_eq!(entry.priority, priority, "{entry:?}");
            entry.fields.clone()
        })
        .collect()
}

/// The step a reply carries.
fn step(answer: Result<Value, (String, Value)>) -> Value {
    answer.expect("a step")["step"].clone()
}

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
    assert!(shown.starts_with("Daemon { passwd: \""), "{shown}");
    assert!(shown.ends_with(", .. }"), "{shown}");
}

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
    // Said: the person authenticated, by the greeter, and the session; the
    // connection answered is a trace at debug, said where the detail is
    // raised alone.
    assert_eq!(
        bed.said().said(),
        [LOGIN_AUTHENTICATED.name, LOGIN_SESSION_STARTED.name]
    );
    for message in [&LOGIN_AUTHENTICATED, &LOGIN_SESSION_STARTED] {
        assert_eq!(
            said_of(&bed, message, Priority::Notice),
            [about("alice", "greeter", 0, &[])]
        );
    }
}

/// Verifies: decision 0352. Technique: equivalence-partitioning (the
/// detail raised, and normal). Oracle: specification.
///
/// A connection answered is a trace: said at debug, once a connection,
/// the kind of its caller a technical field, where the daemon's detail is
/// raised; nothing of it at the normal detail.
#[test]
fn a_connection_answered_is_a_trace_said_at_debug_with_its_caller() {
    for detail in [Detail::Debug, Detail::Normal] {
        let bed = Bed::new(&Made {
            detail,
            ..Made::default()
        });
        let mut greeter = bed.connect(Caller::Greeter);
        step(greeter.call("Begin", &json!({"account": "bob"})));
        let traces: Vec<_> = bed
            .said()
            .entries
            .into_iter()
            .filter(|entry| matches!(entry.priority, Priority::Debug(_)))
            .collect();
        match detail {
            Detail::Debug => {
                let [trace] = traces.as_slice() else {
                    panic!("one trace: {traces:?}");
                };
                assert_eq!(trace.text, "atomos-login: a connection is answered");
                assert_eq!(trace.message, None);
                assert_eq!(
                    trace.fields,
                    [(CALLER.word().to_owned(), Caller::Greeter.word().to_owned())]
                );
                assert_eq!(trace.personal, Vec::<String>::new());
            }
            Detail::Normal => assert_eq!(traces, []),
        }
    }
}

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
    // Said as a wrong guess, with PAM's verdict and the run it is in.
    assert_eq!(bed.said().said(), [LOGIN_GUESS_FAILED.name]);
    assert_eq!(
        said_of(&bed, &LOGIN_GUESS_FAILED, Priority::Notice),
        [about("bob", "greeter", 1, &[(STATUS, "PAM_AUTH_ERR")])]
    );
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
    // What an administrator reads after the attack: each failure with
    // the run it makes, each refusal with its wait, bob let in.
    let guesses: Vec<_> = (1..=FREE)
        .map(|failures| about("alice", "greeter", failures, &[(STATUS, "PAM_AUTH_ERR")]))
        .collect();
    assert_eq!(
        said_of(&bed, &LOGIN_GUESS_FAILED, Priority::Notice),
        guesses
    );
    let wait = FIRST_WAIT.to_string();
    assert_eq!(
        said_of(&bed, &LOGIN_LOCKED_OUT, Priority::Notice),
        [
            about("alice", "greeter", FREE, &[(WAIT, wait.as_str())]),
            about("alice", "lock-screen", FREE, &[(WAIT, wait.as_str())]),
        ]
    );
    assert_eq!(
        said_of(&bed, &LOGIN_AUTHENTICATED, Priority::Notice),
        [about("bob", "greeter", 0, &[])]
    );
}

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
    // One run, whoever asked: each failure says who and how many so far.
    let guessed: Vec<(String, String)> = said_of(&bed, &LOGIN_GUESS_FAILED, Priority::Notice)
        .iter()
        .map(|fields| (fields[1].1.clone(), fields[2].1.clone()))
        .collect();
    assert_eq!(
        guessed,
        [
            ("root", "1"),
            ("root", "2"),
            ("greeter", "3"),
            ("greeter", "4"),
            ("lock-screen", "5"),
        ]
        .map(|(caller, failures)| (caller.to_owned(), failures.to_owned()))
    );
}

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
    // Said each time it was right, of the account, never the password.
    assert_eq!(
        said_of(&bed, &LOGIN_PASSWORD_COMPROMISED, Priority::Warning),
        [
            about("alice", "greeter", 0, &[]),
            about("alice", "lock-screen", 0, &[]),
        ]
    );
    let text = bed.said();
    assert!(
        text.entries
            .iter()
            .all(|entry| !entry.text.contains(common::LISTED)),
        "{text:?}"
    );
}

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

#[test]
fn anybody_else_is_closed_unanswered() {
    let bed = Bed::new(&Made::default());
    let mut other = bed.connect(Caller::Other);
    // Closed already, or about to be: the write may find nobody.
    let _ = std::io::Write::write_all(&mut other.stream, &common::frame("ListPeople", &json!({})));
    assert_eq!(other.reply(), None);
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
    let closed = about("alice", "greeter", 0, &[(STATUS, "PAM_AUTHINFO_UNAVAIL")]);
    assert_eq!(
        said_of(&bed, &LOGIN_FAILED_CLOSED, Priority::Notice),
        vec![closed; usize::try_from(2 * FREE).expect("a count")]
    );
}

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
    assert_eq!(bed.said().said(), [LOGIN_REFUSED.name]);
    assert_eq!(
        said_of(&bed, &LOGIN_REFUSED, Priority::Notice),
        [about(
            "alice",
            "greeter",
            0,
            &[(STATUS, "PAM_ACCT_EXPIRED")]
        )]
    );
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

#[test]
fn a_module_that_takes_too_long_fails_closed() {
    let bed = Bed::new(&Made {
        stack: "auth required pam_exec.so quiet SLEEPER\n",
        step_within: Duration::from_millis(500),
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    assert_eq!(
        greeter.refused("Begin", &json!({"account": "alice"})),
        "de.ts13.atomos.Login.Unavailable"
    );
}

#[test]
fn an_answer_that_comes_too_late_fails_closed() {
    let bed = Bed::new(&Made {
        answer_within: Duration::from_millis(200),
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): the daemon's time for an answer, 200 ms, let pass before the answer is sent; the event would be the transaction's end its timer causes, which the daemon says to nobody but its count of transactions running"
    )]
    std::thread::sleep(Duration::from_secs(1));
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
    assert_eq!(
        bed.said().said(),
        [LOGIN_AUTHENTICATED.name, LOGIN_SESSION_NOT_STARTED.name]
    );
    assert_eq!(
        said_of(&bed, &LOGIN_SESSION_NOT_STARTED, Priority::Error),
        [about("alice", "greeter", 0, &[])]
    );
}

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
    assert_eq!(bed.said().said(), [LOGIN_ATTEMPT_NOT_COUNTED.name]);
    assert_eq!(
        said_of(&bed, &LOGIN_ATTEMPT_NOT_COUNTED, Priority::Error),
        [about("alice", "greeter", 0, &[])]
    );
}

#[test]
fn an_idle_connection_is_kept_and_one_silent_under_way_is_closed() {
    let bed = Bed::new(&Made {
        answer_within: Duration::from_millis(100),
        step_within: Duration::from_millis(100),
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    // Idle -- the greeter on its list -- for several times an answer's and
    // a step's time, the connection is still served: the compositor
    // handed the greeter the one it has.
    #[expect(
        clippy::disallowed_methods,
        reason = "idle for several times an answer's and a step's time: the idle connection kept is the test's subject"
    )]
    std::thread::sleep(Duration::from_millis(600));
    assert!(greeter.call("ListPeople", &json!({})).is_ok());
    // Silent past an answer's and a step's time with an authentication
    // under way, the daemon ends it, and its place is free again.
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(greeter.reply(), None);
    let deadline = std::time::Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
    while bed.daemon.served.load(std::sync::atomic::Ordering::SeqCst) > 0 {
        assert!(std::time::Instant::now() < deadline, "still served");
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the daemon's count of connections served, read every 50 ms until it is nought; the event would be the daemon's word as it gives a connection's place back, which its count does not say"
        )]
        std::thread::sleep(Duration::from_millis(50));
    }
}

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

#[test]
fn no_more_transactions_run_than_the_most() {
    // A module that blocks: each Begin is given up while its transaction
    // runs on, and a client that begins anew leaves it behind.
    let bed = Bed::new(&Made {
        stack: "auth required pam_exec.so quiet SLEEPER\n",
        step_within: Duration::from_millis(50),
        ..Made::default()
    });
    let running = || bed.daemon.running.load(std::sync::atomic::Ordering::SeqCst);
    let mut greeter = bed.connect(Caller::Greeter);
    for _ in 0..=atomos_login::authentication::MOST_RUNNING {
        assert_eq!(
            greeter.refused("Begin", &json!({"account": "alice"})),
            "de.ts13.atomos.Login.Unavailable"
        );
    }
    // The last was not begun: as many run as the most, no more.
    assert_eq!(running(), atomos_login::authentication::MOST_RUNNING);
    assert_eq!(bed.said().said(), [LOGIN_TRANSACTIONS_FULL.name]);
    assert_eq!(
        said_of(&bed, &LOGIN_TRANSACTIONS_FULL, Priority::Warning),
        [about("alice", "greeter", 0, &[])]
    );
    // Their modules return, their places are given back.
    let deadline = std::time::Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
    while running() > 0 {
        assert!(std::time::Instant::now() < deadline, "still running");
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the daemon's count of transactions running, read every 50 ms until it is nought; the event would be the daemon's word as a transaction gives its place back, which its count does not say"
        )]
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_reply_to_a_client_gone_ends_the_connection() {
    let bed = Bed::new(&Made {
        stack: "auth required pam_exec.so quiet SLEEPER\n",
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    greeter.send(&common::frame("Begin", &json!({"account": "alice"})));
    drop(greeter);
    // The daemon's reply finds nobody, and its place is given back: as
    // many connections as it serves are served again.
    let deadline = std::time::Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
    while bed.daemon.served.load(std::sync::atomic::Ordering::SeqCst) > 0 {
        assert!(std::time::Instant::now() < deadline, "still served");
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the daemon's count of connections served, read every 50 ms until it is nought; the event would be the daemon's word as it gives a connection's place back, which its count does not say"
        )]
        std::thread::sleep(Duration::from_millis(50));
    }
}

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
    assert_eq!(
        said_of(&bed, &LOGIN_CONNECTIONS_FULL, Priority::Warning),
        [fields(&[(CALLER, "greeter")])]
    );
}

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
    assert_eq!(
        said_of(&bed, &LOGIN_CONNECTIONS_FULL, Priority::Warning),
        [fields(&[(CALLER, "lock-screen")])]
    );
}

#[test]
fn a_verdict_that_never_comes_keeps_the_guess_counted() {
    // The right password, and then a module that outlasts the daemon's
    // wait: the answer may have been judged, so its failure stays.
    let bed = Bed::new(&Made {
        stack: "auth [success=1 default=ignore] pam_exec.so expose_authtok quiet CHECKER\n\
                auth requisite pam_deny.so\n\
                auth required pam_exec.so quiet SLEEPER\n\
                account required pam_permit.so\n",
        step_within: Duration::from_millis(500),
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(
        greeter.refused("Answer", &json!({"answer": "right"})),
        "de.ts13.atomos.Login.Unavailable"
    );
    assert_eq!(bed.attempts(), format!("alice 1 {}\n", common::NOW));
}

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
    // Said, before the person: the run is ended while the daemon runs.
    assert_eq!(
        bed.said().said(),
        [LOGIN_ATTEMPT_NOT_SETTLED.name, LOGIN_AUTHENTICATED.name]
    );
    assert_eq!(
        said_of(&bed, &LOGIN_ATTEMPT_NOT_SETTLED, Priority::Error),
        [about("alice", "greeter", 0, &[])]
    );
}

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
