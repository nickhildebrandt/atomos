// SPDX-License-Identifier: Apache-2.0

//! The daemon served on a socket of the test's own, against Linux-PAM with
//! a stack of the test's: whom it answers, what a right and a wrong
//! password lead to, every account's growing wait, shared by every way a
//! person comes to the machine, answers in their normal form, a right
//! password on the list of compromised passwords said to be changed, and
//! the session started for the person authenticated and nobody else; a
//! connection the daemon has no descriptor for waited out and said. And
//! the program PAM runs for the console and polkit, `atomos-login verify`,
//! against the same daemon -- started as `pam_exec` starts it, and by
//! `pam_exec` itself in a transaction of the test's. What the daemon says
//! of each attempt is read by its message's identity and its fields -- the
//! account, the caller, the failures in a row -- never by its words.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use atomos_journal::detail::Detail;
use atomos_journal::entry::FieldName;
use atomos_journal::message::login::{
    ACCOUNT, CALLER, FAILURES, LOGIN_ATTEMPT_NOT_COUNTED, LOGIN_ATTEMPT_NOT_SETTLED,
    LOGIN_AUTHENTICATED, LOGIN_CONNECTIONS_FULL, LOGIN_FAILED_CLOSED, LOGIN_GUESS_FAILED,
    LOGIN_LOCKED_OUT, LOGIN_OFFLINE_TRIES_USED_UP, LOGIN_OFFLINE_TRY_WAITS,
    LOGIN_PASSWORD_COMPROMISED, LOGIN_REFUSED, LOGIN_SESSION_NOT_STARTED, LOGIN_SESSION_STARTED,
    LOGIN_STEP_MISSING, LOGIN_STORE_KEY_HANDED, LOGIN_STORE_KEY_NOT_HANDED,
    LOGIN_STORE_KEY_NOT_OPENED, LOGIN_STORE_KEY_PREVIOUS_WRONG, LOGIN_STORE_KEY_REPLACED,
    LOGIN_STORE_KEY_RESEALED, LOGIN_STORE_KEY_SET_ASIDE, LOGIN_TPM_START_UNORDERLY,
    LOGIN_TRANSACTIONS_FULL, STATUS, WAIT,
};
use atomos_journal::message::user_database::USER_DATABASE_NOT_ANSWERING;
use atomos_journal::{Priority, Recorded};
use atomos_json::{Value, json};
use atomos_login::caller::Caller;
use atomos_login::server::{
    self, COMPROMISED, NOT_HANDED, NOT_KNOWN, NOT_OPENED, PREVIOUS, PREVIOUS_WRONG, REPLACED,
    SET_ASIDE, opens_later, stays_locked,
};
use atomos_login::store_key;
use atomos_password_policy::throttle::{FIRST_WAIT, FREE};
use atomos_secret::{KEY, SecretBox, SecretString};
use atomos_testkit::descriptors::Full;
use atomos_testkit::timeout::Timeout;

use common::{Bed, Fault, Held, Made};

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
fn said_of(
    bed: &Bed,
    message: &atomos_catalogue::Entry,
    priority: Priority,
) -> Vec<Vec<(String, String)>> {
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
    assert!(
        shown.starts_with("Daemon { accounts: Lookup { database: Database { socket: \""),
        "{shown}"
    );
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
    // Said: the person authenticated, by the greeter; the person's store
    // key handed to their store before they are told; and the session. The
    // connection answered is a trace at debug, said where the detail is
    // raised alone.
    assert_eq!(
        bed.said().said(),
        [
            LOGIN_AUTHENTICATED.id,
            LOGIN_STORE_KEY_HANDED.id,
            LOGIN_SESSION_STARTED.id
        ]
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
    assert_eq!(bed.said().said(), [LOGIN_GUESS_FAILED.id]);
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
fn a_user_database_that_does_not_answer_lets_no_password_in() {
    // Decision 0317 point 4: the daemon knows the greeter and its persons
    // only from systemd's user database, and reads no file where it does
    // not answer. What each way in by a password meets then:
    let mut bed = Bed::new(&Made {
        database: Held::Silent,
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
    // The silence said, as what lists nobody and lets no password in.
    assert!(
        bed.said().said().contains(&USER_DATABASE_NOT_ANSWERING.id),
        "{:?}",
        bed.said()
    );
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

/// Verifies: decision 0317 point 4 (each `Begin` asks its one account's
/// record). Technique: boundary of the listing -- more users than a listing
/// holds. Oracle: the daemon's replies: a person's lock screen, told apart
/// by its own user's record, is asked her password and unlocks, and the
/// greeter, signing her in by her account's name, is too, while the whole
/// listing the greeter asks for is unavailable. Each `Begin` asks the one
/// account's record; the listing is `ListPeople`'s alone.
#[test]
fn a_person_begins_by_her_own_record_while_the_listing_fails() {
    let bed = Bed::new(&Made {
        database: Held::Overflowing,
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    assert_eq!(
        greeter.refused("ListPeople", &json!({})),
        "de.ts13.atomos.Login.Unavailable"
    );
    let mut lock = bed.connect(alice());
    let asked = step(lock.call("Begin", &json!({})));
    assert_eq!(asked["prompt"]["style"], "secret");
    assert_eq!(
        step(lock.call("Answer", &json!({"answer": "right"}))),
        json!({"notes": []})
    );
    let asked = step(greeter.call("Begin", &json!({"account": "bob"})));
    assert_eq!(asked["prompt"]["style"], "secret");
    // An account that is no person's is none, asked by its name alone.
    assert_eq!(
        greeter.refused("Begin", &json!({"account": "u0"})),
        "de.ts13.atomos.Login.NoSuchPerson"
    );
}

/// Verifies: decision 0317 point 4 -- a `Begin` for an account by a name
/// no person's account may have is answered as no person, and the user
/// database is not asked of it: systemd answers such a name as an invalid
/// parameter, which the daemon would take for a database that does not
/// answer. Technique: equivalence classes of names systemd refuses, from
/// root, which names any account it is handed (`atomos-login verify`).
/// Oracle: the replies, the database's count of calls, and the journal:
/// nothing said of a silent database.
#[test]
fn a_begin_by_a_name_no_person_may_have_is_no_person_and_never_asked() {
    let bed = Bed::new(&Made::default());
    let mut root = bed.connect(Caller::Root);
    let before = bed.database_calls();
    for account in ["1000", ".", "a/b"] {
        assert_eq!(
            root.refused("Begin", &json!({"account": account})),
            "de.ts13.atomos.Login.NoSuchPerson",
            "{account}"
        );
    }
    assert_eq!(bed.database_calls(), before);
    assert!(
        bed.said().of(&USER_DATABASE_NOT_ANSWERING).is_empty(),
        "{:?}",
        bed.said()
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
    assert_eq!(bed.said().said(), [LOGIN_REFUSED.id]);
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
        stack: "auth required pam_exec.so quiet HOLDER\n",
        step_within: common::STEP_OUTLASTED,
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    assert_eq!(
        greeter.refused("Begin", &json!({"account": "alice"})),
        "de.ts13.atomos.Login.Unavailable"
    );
    bed.let_go();
}

/// Verifies: REQ-LOGIN-44. Technique: fault-injection. Oracle: specification.
///
/// A module that outlasts the daemon's bound for a step: the `Begin` is
/// refused as unavailable, and the daemon says one entry of the
/// catalogue's `login-step-missing`, at warning, with the account and the
/// caller as its fields and the bound in its words.
#[test]
fn a_begin_given_up_for_a_step_pam_did_not_take_is_said_in_the_catalogue_s_words() {
    let bed = Bed::new(&Made {
        stack: "auth required pam_exec.so quiet HOLDER\n",
        step_within: common::STEP_OUTLASTED,
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    assert_eq!(
        greeter.refused("Begin", &json!({"account": "alice"})),
        "de.ts13.atomos.Login.Unavailable"
    );
    // Said before the refusal was written: here by the time it is read.
    assert_eq!(
        said_of(&bed, &LOGIN_STEP_MISSING, Priority::Warning),
        [about("alice", "greeter", 0, &[])]
    );
    let said = bed.said();
    assert_eq!(
        said.of(&LOGIN_STEP_MISSING)[0].text,
        "the greeter asked to authenticate alice: failed closed (no step of PAM's within 0.5 s)"
    );
    bed.let_go();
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
        [
            LOGIN_AUTHENTICATED.id,
            LOGIN_STORE_KEY_HANDED.id,
            LOGIN_SESSION_NOT_STARTED.id
        ]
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
    assert_eq!(bed.said().said(), [LOGIN_ATTEMPT_NOT_COUNTED.id]);
    assert_eq!(
        said_of(&bed, &LOGIN_ATTEMPT_NOT_COUNTED, Priority::Error),
        [about("alice", "greeter", 0, &[])]
    );
}

#[test]
fn an_idle_connection_is_kept_and_one_silent_under_way_is_closed() {
    // The connection's silence bound is short; PAM's steps and the
    // person's answers keep the liveness bounds, so that the step the test
    // begins with comes however loaded the machine is (a tenth of a second
    // given to PAM's first prompt ran out under load, 2026-12-27).
    let bed = Bed::new(&Made {
        silent_within: Duration::from_millis(100),
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    // Idle -- the greeter on its list -- for several times the silence
    // bound, the connection is still served: the compositor handed the
    // greeter the one it has.
    #[expect(
        clippy::disallowed_methods,
        reason = "idle for several times the silence bound: the idle connection kept is the test's subject"
    )]
    std::thread::sleep(Duration::from_millis(600));
    assert!(greeter.call("ListPeople", &json!({})).is_ok());
    // Silent past the bound with an authentication under way, the daemon
    // ends it.
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(greeter.reply(), None);
    // Its place is given back before its end is heard: a greeter that
    // sees its connection end can take the place again at once.
    assert_eq!(bed.daemon.served.taken(), 0);
}

#[test]
fn varlink_s_own_interface_is_answered() {
    let bed = Bed::new(&Made::default());
    let mut greeter = bed.connect(Caller::Greeter);
    greeter.send(
        &atomos_login::protocol::write(atomos_login::protocol::Reply::Done).expose_secret()[..0],
    );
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
        atomos_login::protocol::DEFINITION.description()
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
    // Each begun is given up for its step, and said so; the last is
    // refused for the place, and said so.
    let mut expected = vec![LOGIN_STEP_MISSING.id; atomos_login::authentication::MOST_RUNNING];
    expected.push(LOGIN_TRANSACTIONS_FULL.id);
    assert_eq!(bed.said().said(), expected);
    assert_eq!(
        said_of(&bed, &LOGIN_TRANSACTIONS_FULL, Priority::Warning),
        [about("alice", "greeter", 0, &[])]
    );
    // Their modules return, their places are given back.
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
        stack: "auth required pam_exec.so quiet HOLDER\n",
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    // Answered: the connection is served, and counted, before it goes.
    greeter.call("ListPeople", &json!({})).expect("people");
    greeter.send(&common::frame("Begin", &json!({"account": "alice"})));
    // Gone, though a second descriptor of its end stays open, as a child
    // forked in this process holds one until it executes its program.
    let held = greeter.held();
    drop(greeter);
    bed.let_go();
    // The module returned, the daemon's reply finds nobody, and its place
    // is given back: as many connections as it serves are served again.
    assert!(
        bed.daemon.served.emptied_within(Timeout::Answer.duration()),
        "still served: {}",
        bed.daemon.served.taken()
    );
    drop(held);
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
                auth required pam_exec.so quiet HOLDER\n\
                account required pam_permit.so\n",
        step_within: common::STEP_OUTLASTED,
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(
        greeter.refused("Answer", &json!({"answer": "right"})),
        "de.ts13.atomos.Login.Unavailable"
    );
    assert_eq!(bed.attempts(), format!("alice 1 {}\n", common::NOW));
    bed.let_go();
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
        [
            LOGIN_ATTEMPT_NOT_SETTLED.id,
            LOGIN_AUTHENTICATED.id,
            LOGIN_STORE_KEY_HANDED.id
        ]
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

/// Verifies: REQ-LOGIN-32. Technique: decision-table -- the right
/// password, in its normal form, a wrong one, an account that waits, no
/// person of the machine, no account. Oracle: specification (REQ-LOGIN-32's
/// statuses, the wait's seconds on standard output).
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
            (Some(4), String::new())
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
            Some(1),
            format!("Too many failed attempts: the next is taken in {FIRST_WAIT} s.\n")
        )
    );
    // No person of this machine, and no account at all.
    assert_eq!(verified(&bed, Some("nobody"), "right").0, Some(4));
    assert_eq!(verified(&bed, None, "right").0, Some(3));
}

/// Verifies: REQ-LOGIN-33. Technique: boundary -- bytes that are no UTF-8,
/// and more than PAM hands a module. Oracle: specification (refused with
/// REQ-LOGIN-32's 4; the daemon never asked, the account's run untouched).
#[test]
fn verify_refuses_what_is_no_password_pam_gave_without_asking() {
    let bed = Bed::new(&Made::default());
    // No UTF-8, and more than PAM ever hands a module: refused, and the
    // daemon never asked -- the account's run is untouched.
    assert_eq!(
        verified_bytes(&bed, Some("alice"), b"r\xffght\0".to_vec()),
        (Some(4), String::new())
    );
    assert_eq!(
        verified_bytes(&bed, Some("alice"), vec![b'a'; 4096]),
        (Some(4), String::new())
    );
    assert_eq!(bed.attempts(), "");
}

/// Verifies: REQ-LOGIN-34. Technique: fault-injection -- a module that
/// refuses and says why, one that fails closed, a daemon that is not
/// there. Oracle: specification (what the module said, and refused with 4;
/// 3 where there is no verdict).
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
        (Some(4), "No, says the module.\n".to_owned())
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

/// The variable that makes this program a child that sends one password's
/// frame, by the case it names, and scans its own memory for it.
const SCANNED: &str = "ATOMOS_LOGIN_TEST_SCANNED";

/// How long a password the scan's child makes is, in characters.
const PASSWORD: usize = 48;

/// How long a piece of the password the scan looks for is, wherever in it
/// the piece begins: long enough that no other bytes are one by chance --
/// 92 characters drawn twelve times --, short enough that a copy freed to
/// the allocator, which writes its own words over the first 16 bytes of
/// what was freed, is found from 28 bytes of it up -- the 32 a string
/// grown a byte at a time leaves behind among them.
const PIECE: usize = 12;

/// Requirement: a frame that carries a password leaves no copy of it in the
/// daemon's memory outside the wiped buffer it was read into -- after it is
/// answered, through PAM where an authentication is under way and by the
/// daemon alone where none is, when its connection is cut half way through
/// it, and when the daemon refuses it: no call, for what follows it, a
/// field Varlink does not define, parameters or a message that are no
/// object, or a reply in its place; or the password where the method takes
/// none, or in a form it does not take; or where Varlink's own interface
/// says it back, as the interface it was asked to describe (the
/// coordinator's test of 2026-12-27, 02-loginframes item 4a; decision
/// 0156). Technique: each case in a child of this program of
/// its own, never a thread beside other tests, in which a daemon serves a
/// greeter that sends the password's frame from secret memory -- the
/// password made there at run time -- and then the child reads every range
/// its mappings list through `/proc/self/mem`, page by page, having made
/// all the room it reads into before the case, so that the allocator hands
/// it no chunk a copy was freed into. Oracle: the kernel's view of the
/// process's memory -- secret memory and the clock's pages it refuses to
/// read, which the child counts; no page it reads may hold any twelve
/// bytes in a row of the password. A further case copies the frame into a vector,
/// and the scan must find it there: the oracle's own breaker, so that a
/// scan that finds nothing can be believed. The child prints counts and the
/// names of mappings, never a byte it read.
///
/// Three copies are atomos-json's, which leaves them unwiped, and wait for
/// it (roadmap M3.104, their carrier): the password holds no character
/// JSON escapes, a quotation mark or a reverse solidus, which it unescapes
/// into a scratch buffer of its own -- found by this scan with the frame
/// read alone; and two cases are scanned and their counts said, but not
/// judged: the password in a member named twice, which the second
/// replaces, and bytes after the call, whose error's place atomos-json
/// works out by `memchr`'s vectorised search over the input up to it,
/// which leaves pieces of it on the reading thread's stack (found by this
/// scan: gone with a scalar search in its place).
#[test]
fn a_password_s_frame_leaves_no_copy_outside_secret_memory() {
    if let Some(case) = std::env::var_os(SCANNED) {
        scanned_child(&case.to_string_lossy());
        return;
    }
    // One frame a child: a copy freed in one case could be written over by
    // the next case's allocations, and so hide.
    for case in [
        "answered",
        "unasked",
        "cut",
        "refused field",
        "refused trailer",
        "refused parameters",
        "refused array",
        "refused reply",
        "misplaced begin",
        "misplaced answer",
        "described",
        "described more",
        "refused duplicate",
        "copied",
    ] {
        let ran = atomos_testkit::run::command(std::env::current_exe().expect("this program"))
            .args([
                "--exact",
                "a_password_s_frame_leaves_no_copy_outside_secret_memory",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(SCANNED, case)
            .output()
            .expect("started");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&ran.stdout),
            String::from_utf8_lossy(&ran.stderr)
        );
        assert!(ran.status.success(), "{case}: {said}");
        // The harness writes the test's name before what the test prints,
        // on the same line.
        let counts = format!("scanned {case}:");
        let scanned = said
            .lines()
            .find_map(|line| line.find(&counts).map(|at| &line[at..]))
            .expect("the child's counts");
        println!("{scanned}");
    }
}

/// A frame of the test's own around `password`: `before`, the password as
/// a JSON string, `after` and the NUL -- written in secret memory, as a
/// client writes a secret.
fn framed(before: &str, password: &str, after: &str) -> atomos_secret::Buffer {
    let mut frame =
        atomos_secret::Buffer::with_capacity(before.len() + password.len() + after.len() + 3);
    frame.extend_from_slice(before.as_bytes());
    frame.push(b'"');
    frame.extend_from_slice(password.as_bytes());
    frame.push(b'"');
    frame.extend_from_slice(after.as_bytes());
    frame.push(0);
    frame
}

/// The child: the case sent, its memory scanned and judged.
#[expect(
    clippy::print_stdout,
    reason = "the child's counts, read by the test that started it from its output"
)]
fn scanned_child(case: &str) {
    let scanner = Scanner::new();
    // The password, made in secret memory: printable characters drawn
    // there, but for the two JSON escapes.
    let password = atomos_secret::SecretBox::<[u8; PASSWORD]>::init_with_mut(|bytes| {
        atomos_cryptography::random::private(bytes).expect("random bytes");
        for byte in bytes.iter_mut() {
            *byte = match b'!' + *byte % 92 {
                b'"' => b'}',
                b'\\' => b'~',
                printable => printable,
            };
        }
    });
    let text = std::str::from_utf8(password.expose_secret()).expect("printable");
    let bed = Bed::new(&Made::default());
    let copied = sent(case, &bed, text);
    let scan = scanner.scan(password.expose_secret());
    drop(copied);
    println!(
        "scanned {case}: {} pages read, {} not readable by the process; refused by the kernel: {:?}; holding a piece: {:?}",
        scan.read, scan.unreadable, scan.refused, scan.holding
    );
    match case {
        "copied" => assert!(!scan.holding.is_empty(), "the copy is found"),
        "refused duplicate" | "refused trailer" => {}
        _ => assert!(scan.holding.is_empty(), "no copy outside secret memory"),
    }
}

/// The scan's `case` sent to the daemon of `bed`, the password `text` in
/// it, and the daemon's answer judged; the copy the oracle's breaker
/// keeps, for its case alone.
fn sent(case: &str, bed: &Bed, text: &str) -> Option<Vec<u8>> {
    let answer = format!("{}.Answer", atomos_login::protocol::INTERFACE);
    let frame = atomos_varlink::message::secret_call(&answer, "answer", text);
    let call = format!(r#"{{"method":"{answer}","parameters":{{"answer":"#);
    let described =
        r#"{"method":"org.varlink.service.GetInterfaceDescription","parameters":{"interface":"#;
    let mut greeter = bed.connect(Caller::Greeter);
    match case {
        // An authentication under way: the answer read, normalised, kept
        // for the list's check, handed to PAM -- the tests' stack, whose
        // `pam_exec` gives it to its checker -- and refused.
        "answered" => {
            let asked = step(greeter.call("Begin", &json!({"account": "alice"})));
            assert_eq!(asked["prompt"]["style"], "secret");
            refused_with(
                &mut greeter,
                &[frame.expose_secret(), &[0]],
                "de.ts13.atomos.Login.AuthenticationFailed",
            );
        }
        // No authentication is under way: the answer is read, refused and
        // dropped by the daemon alone -- PAM, which keeps what it is given
        // as it likes, never sees it.
        "unasked" => refused_with(
            &mut greeter,
            &[frame.expose_secret(), &[0]],
            "de.ts13.atomos.Login.NotAuthenticating",
        ),
        // The password as the interface Varlink's own is asked to
        // describe: the daemon's reply says it back, and the greeter reads
        // that reply into secret memory too, so that its own copy is none
        // the scan finds.
        "described" => described_back(&mut greeter, described, text),
        // The same, asking for more replies, which Varlink's own interface
        // does not give: the answer made before the flag was judged goes
        // unsent.
        "described more" => refused_with(
            &mut greeter,
            &[framed(described, text, r#"},"more":true}"#).expose_secret()],
            "org.varlink.service.InvalidParameter",
        ),
        // The password in a member named twice: atomos-json replaces it by
        // the second and drops it unwiped (M3.104), so the case is said,
        // not judged.
        "refused duplicate" => refused_with(
            &mut greeter,
            &[framed(&call, text, r#","answer":"x"}}"#).expose_secret()],
            "de.ts13.atomos.Login.NotAuthenticating",
        ),
        // The frame up to the password's last byte, and the connection
        // ended: the daemon's reader comes to the end in the middle of the
        // frame, and the connection ends -- its end seen by the greeter.
        "cut" => {
            let bytes = frame.expose_secret();
            greeter.send(&bytes[..bytes.len() - 3]);
            greeter
                .stream
                .shutdown(std::net::Shutdown::Write)
                .expect("ended");
            assert_eq!(greeter.reply(), None);
        }
        // What is no call the daemon reads -- a field Varlink does not
        // define, bytes after the call, parameters that are no object, a
        // message that is no object, a reply --: its connection ended
        // unanswered.
        unread if unread.starts_with("refused ") => {
            let (before, after) = match unread {
                "refused field" => (call, r#"},"after":1}"#),
                "refused trailer" => (call, "}} after"),
                "refused parameters" => (format!(r#"{{"method":"{answer}","parameters":"#), "}"),
                "refused array" => ("[".to_owned(), "]"),
                _ => (r#"{"parameters":{"answer":"#.to_owned(), "}}"),
            };
            greeter.send(framed(&before, text, after).expose_secret());
            assert_eq!(greeter.reply(), None);
        }
        // The password where the method takes none, or in a form `Answer`
        // does not take: the call refused, and the connection kept.
        misplaced if misplaced.starts_with("misplaced ") => {
            let (method, before, after) = if misplaced == "misplaced begin" {
                ("Begin", "", "}}")
            } else {
                ("Answer", "[", "]}}")
            };
            let method = format!("{}.{method}", atomos_login::protocol::INTERFACE);
            let before = format!(r#"{{"method":"{method}","parameters":{{"answer":{before}"#);
            refused_with(
                &mut greeter,
                &[framed(&before, text, after).expose_secret()],
                "org.varlink.service.InvalidParameter",
            );
        }
        // The oracle's breaker: a copy in ordinary memory.
        _ => return Some(frame.expose_secret().to_vec()),
    }
    None
}

/// `described`, the password `text` and the call's end sent by
/// `greeter`, and the reply -- which says the password back -- read into
/// secret memory and judged there: Varlink's own interface found no
/// interface of that name.
fn described_back(greeter: &mut common::Client, described: &str, text: &str) {
    greeter.send(framed(described, text, "}}").expose_secret());
    let mut replies = atomos_varlink::framer::SecretFramer::new(1024);
    let reply = replies
        .next(&mut greeter.stream)
        .expect("read")
        .expect("a reply");
    let refused = b"\"error\":\"org.varlink.service.InterfaceNotFound\"";
    assert!(
        reply
            .expose_secret()
            .windows(refused.len())
            .any(|window| window == refused),
        "refused as an interface not found"
    );
}

/// `pieces` sent by `greeter`, and the call refused with `error`.
fn refused_with(greeter: &mut common::Client, pieces: &[&[u8]], error: &str) {
    for piece in pieces {
        greeter.send(piece);
    }
    assert_eq!(
        greeter.reply().expect("answered").expect_err("refused").0,
        error
    );
}

/// A scan of this process's memory, its room all made before the case it
/// judges runs: once it reads, it asks the allocator for nothing, so that
/// no chunk a copy was freed into is handed to the scan and written over
/// before it is read.
struct Scanner {
    /// The size of a page.
    page: usize,
    /// `/proc/self/maps`, read into room made beforehand.
    maps: String,
    /// A page and the bytes of the page before it a piece may begin in.
    window: Vec<u8>,
    /// The pages the kernel refused to read: their mapping's line and the
    /// error's number, one entry each.
    refused: Vec<(usize, i32)>,
    /// The pages that hold a piece of the password: their mapping's line.
    holding: Vec<usize>,
}

/// What a scan found, said by counts and the names of mappings alone.
struct Scan {
    /// The pages read.
    read: usize,
    /// The pages of mappings the process may not read itself, passed by.
    unreadable: usize,
    /// The pages the kernel refused to read, by their mapping's name and
    /// the error.
    refused: std::collections::BTreeMap<String, usize>,
    /// The pages that hold a piece of the password, by their mapping's
    /// name.
    holding: std::collections::BTreeMap<String, usize>,
}

/// The name of the mapping `line` of `/proc/self/maps` describes.
fn mapping(line: &str) -> &str {
    line.split_whitespace().nth(5).unwrap_or("[anonymous]")
}

impl Scanner {
    /// A scanner with room for what it reads.
    fn new() -> Self {
        let page = atomos_syscall_process::memory::page_size().expect("the page size");
        Self {
            page,
            maps: String::with_capacity(1 << 22),
            window: vec![0; page + PIECE - 1],
            refused: Vec::with_capacity(1 << 16),
            holding: Vec::with_capacity(1 << 16),
        }
    }

    /// Every page of this process's readable mappings read through
    /// `/proc/self/mem`, and searched for every piece of [`PIECE`] bytes in
    /// a row of `password`, wherever it begins -- across the end of one
    /// page and the start of the next in a mapping too.
    fn scan(mut self, password: &[u8]) -> Scan {
        use std::io::Read as _;
        use std::os::unix::fs::FileExt as _;
        // The bytes a piece begins with, so that most bytes read are passed
        // over at one look: on the stack, as the scan asks the allocator
        // for nothing.
        let mut begins = [false; 256];
        for piece in password.windows(PIECE) {
            begins[usize::from(piece[0])] = true;
        }
        let room = self.maps.capacity();
        std::fs::File::open("/proc/self/maps")
            .expect("the mappings")
            .read_to_string(&mut self.maps)
            .expect("read");
        assert_eq!(
            self.maps.capacity(),
            room,
            "the mappings read into their room"
        );
        let memory = std::fs::File::open("/proc/self/mem").expect("the memory");
        let (mut read, mut unreadable) = (0, 0);
        for (number, line) in self.maps.lines().enumerate() {
            let mut fields = line.split_whitespace();
            let (start, end) = fields
                .next()
                .and_then(|range| range.split_once('-'))
                .expect("a range");
            let readable = fields.next().expect("permissions").starts_with('r');
            let start = u64::from_str_radix(start, 16).expect("an address");
            let end = u64::from_str_radix(end, 16).expect("an address");
            let pages = usize::try_from((end - start) / self.page as u64).expect("a count");
            if !readable {
                unreadable += pages;
                continue;
            }
            // The bytes before the first page of a mapping are none of its.
            let mut carried = 0;
            for index in 0..pages {
                let at = start + (index * self.page) as u64;
                let count = match memory.read_at(&mut self.window[carried..carried + self.page], at)
                {
                    Ok(count) => count,
                    Err(error) => {
                        self.refused
                            .push((number, error.raw_os_error().unwrap_or(0)));
                        carried = 0;
                        continue;
                    }
                };
                read += 1;
                let length = carried + count;
                let seen = &self.window[..length];
                let holds = length >= PIECE
                    && (0..=length - PIECE).any(|at| {
                        begins[usize::from(seen[at])]
                            && password
                                .windows(PIECE)
                                .any(|piece| seen[at..at + PIECE] == *piece)
                    });
                if holds {
                    self.holding.push(number);
                }
                let kept = length.min(PIECE - 1);
                self.window.copy_within(length - kept..length, 0);
                carried = kept;
            }
        }
        // Read: what was found is named, now that the allocator may be
        // asked again.
        let lines: Vec<&str> = self.maps.lines().collect();
        let mut scan = Scan {
            read,
            unreadable,
            refused: std::collections::BTreeMap::new(),
            holding: std::collections::BTreeMap::new(),
        };
        for (number, errno) in self.refused {
            let error = std::io::Error::from_raw_os_error(errno);
            *scan
                .refused
                .entry(format!(
                    "{}: {}",
                    mapping(lines[number]),
                    atomos_error::said(&error)
                ))
                .or_default() += 1;
        }
        for number in self.holding {
            *scan
                .holding
                .entry(mapping(lines[number]).to_owned())
                .or_default() += 1;
        }
        scan
    }
}

/// The test that runs alone in a child, its table of descriptors full.
const CHILD: &str = "ATOMOS_LOGIN_DAEMON_CHILD";

/// A line of a run of failures to accept on the bed's socket: how many
/// failures it says, and the pause it says the socket is asked again
/// after, in milliseconds; `None` for any other line.
fn failures(text: &str) -> Option<(u64, u64)> {
    let rest = text.strip_prefix("socket: a connection could not be accepted, ")?;
    let (count, rest) = rest.split_once(" time(s) in a row: ")?;
    let (error, pause) = rest.rsplit_once("; asked again in ")?;
    assert!(error.ends_with("(os error 24)"), "{text}");
    Some((
        count.parse().expect("a count"),
        pause
            .strip_suffix(" ms")
            .and_then(|pause| pause.parse().ok())
            .expect("a pause"),
    ))
}

/// Requirement: a connection the daemon has no descriptor for is refused
/// and asked for again after a pause, never at once, and said at the
/// error level at each doubling of that pause, never at each failure;
/// once a descriptor is free, it is accepted and answered, and the run's
/// end is said (REQ-SERVING-2). Technique: fault injection, the process's
/// table of descriptors held full in a child of its own. Oracle:
/// accept(2)'s `EMFILE`, and atomos-serving's pauses and lines.
#[test]
fn a_connection_the_daemon_has_no_descriptor_for_is_waited_out_said_and_answered() {
    let name = "a_connection_the_daemon_has_no_descriptor_for_is_waited_out_said_and_answered";
    if std::env::var_os(CHILD).is_none() {
        let output =
            atomos_testkit::run::Run::new(std::env::current_exe().expect("the test binary"))
                .args(["--exact", name, "--test-threads=1"])
                .env(CHILD, "1")
                .timeout(Timeout::Answer)
                .stderr_to_stdout()
                .output()
                .expect("the test again");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        return;
    }
    let bed = Bed::new(&Made::default());
    let heard = &bed.heard;
    // A connection nobody answers is closed: the daemon's loop runs, its
    // own descriptors taken before the table is held full.
    assert!(bed.connect(Caller::Other).reply().is_none());
    // Every descriptor held but the one the client's stream takes, and the
    // stream takes it: no other thread of this process asks for one
    // meanwhile -- the daemon's loop accepts only a connection waiting,
    // and none waits before this one -- so the daemon meets the table
    // full, however the threads are scheduled. Its client's second
    // descriptor, its reader's, is taken once the table is free again.
    let mut full = Full::held();
    full.free();
    let stream = bed.connected(Caller::Greeter);
    let first = loop {
        let entry = heard
            .recv_timeout(Timeout::Answer.duration())
            .expect("the refusal said");
        if failures(&entry.text).is_some() {
            break entry;
        }
    };
    // Descriptors free again: the client is taken, and answered.
    drop(full);
    let mut greeter = common::Client::over(stream);
    assert_eq!(
        greeter.call("ListPeople", &json!({})),
        Ok(json!({"people": [
            {"account": "alice", "name": "Alice Example"},
            {"account": "bob", "name": "Bob Example"},
        ]}))
    );
    let said: Vec<Recorded> = std::iter::once(first).chain(heard.try_iter()).collect();
    let refusals: Vec<(Priority, (u64, u64))> = said
        .iter()
        .filter_map(|entry| failures(&entry.text).map(|run| (entry.priority, run)))
        .collect();
    // A line at the first, second, fourth, eighth failure and on, each
    // saying the pause of its own failure: 10 ms doubled for each before
    // it, a second at the most.
    for (index, (priority, (count, pause))) in refusals.iter().enumerate() {
        assert_eq!(*priority, Priority::Error, "{said:?}");
        assert_eq!(*count, 1 << index, "{said:?}");
        assert_eq!(*pause, (10 << (count - 1).min(7)).min(1000), "{said:?}");
    }
    let resumed: Vec<&Recorded> = said
        .iter()
        .filter(|entry| entry.text.contains("accepting again"))
        .collect();
    let [resumed] = resumed.as_slice() else {
        panic!("the run's end said once: {said:?}");
    };
    assert_eq!(resumed.priority, Priority::Info);
    let failed: u64 = resumed
        .text
        .strip_prefix("socket: accepting again, after ")
        .and_then(|rest| rest.strip_suffix(" failure(s) in a row"))
        .and_then(|count| count.parse().ok())
        .expect("how many failed");
    // Every doubling the run reached was said, and no failure past it.
    let last = refusals.last().map_or(0, |(_, (count, _))| *count);
    assert!(last <= failed && failed < 2 * last, "{said:?}");
}

/// alice's R when the tests seal it before her login.
const SEALED: [u8; KEY] = [0x5a; KEY];

/// The store key S that [`SEALED`] derives, which her store is handed.
fn sealed() -> [u8; KEY] {
    let keys = atomos_tpm::person::keys(&SecretBox::new(Box::new(SEALED))).expect("derived");
    *keys.store.expose_secret()
}

/// The persons' records in `bed`.
fn persons(bed: &Bed) -> std::path::PathBuf {
    bed.directory.path().join(common::PERSONS)
}

/// alice's record in `bed`, named under the machine's naming key -- made
/// here, as the daemon makes it with the first record, where there is none.
fn alice_s_record(bed: &Bed) -> std::path::PathBuf {
    record_of(bed, 1000)
}

/// bob's user id.
const BOB: u32 = 1001;

/// Where the record of the person `uid` is, the naming key made where
/// there is none yet.
fn record_of(bed: &Bed, uid: u32) -> std::path::PathBuf {
    let names = persons(bed).join(store_key::NAMES);
    let sealer = common::Sealer(std::sync::Arc::clone(&bed.sealed));
    if !names.exists() {
        std::fs::create_dir_all(persons(bed)).expect("the persons' directory");
        let naming = SecretBox::new(Box::new([0x33; KEY]));
        let text = store_key::Sealer::names(&sealer, &naming).expect("sealed");
        std::fs::write(&names, text).expect("the naming key");
    }
    let text = std::fs::read_to_string(&names).expect("the naming key");
    let naming = store_key::Sealer::naming(&sealer, &text).expect("opened");
    persons(bed).join(atomos_tpm::person::record_name(&naming, uid).expect("named"))
}

/// Where alice's record is set aside at the tests' second.
fn alice_s_aside(bed: &Bed) -> std::path::PathBuf {
    let mut aside = alice_s_record(bed).into_os_string();
    aside.push(format!(".locked-{}", common::NOW));
    std::path::PathBuf::from(aside)
}

/// alice's record written as `text` before her login.
fn kept_before(bed: &Bed, text: &str) {
    std::fs::write(alice_s_record(bed), text).expect("her record");
}

/// alice's record of [`SEALED`] sealed under `password` before her
/// login, by the stand-in TPM: her password since changed elsewhere, where
/// it is not `right`.
fn sealed_before(bed: &Bed, password: &str) {
    sealed_before_of(bed, 1000, password);
}

/// The record of the person `uid` sealed under `password` before their
/// login, as [`sealed_before`] seals alice's.
fn sealed_before_of(bed: &Bed, uid: u32, password: &str) {
    let text = store_key::Sealer::seal(
        &common::Sealer(std::sync::Arc::clone(&bed.sealed)),
        &SecretBox::new(Box::new(SEALED)),
        &SecretString::from(password),
    )
    .expect("sealed");
    std::fs::write(record_of(bed, uid), text).expect("the record");
}

/// alice logs in at the greeter, which starts her session.
fn logged_in(bed: &Bed) {
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": "right"}))),
        json!({"notes": []})
    );
    assert_eq!(greeter.call("StartSession", &json!({})), Ok(json!({})));
}

/// The reply that asks for the password before, `told` before it.
fn asked_before(told: &[Value]) -> Value {
    json!({"notes": told, "prompt": {"style": "secret", "text": PREVIOUS}})
}

/// The reply that lets a person in with their store shut, told when they
/// are asked again for the password before: `seconds` from now at the
/// latest.
fn locked_for(seconds: u64) -> Value {
    json!({"notes": [{"kind": "error", "text": stays_locked(seconds)}]})
}

/// The reply that lets a person in with their store shut, the password the
/// sign-in took not tried at it, told when it opens: `seconds` from now at
/// the latest.
fn opens_for(seconds: u64) -> Value {
    json!({"notes": [{"kind": "error", "text": opens_later(seconds)}]})
}

/// The reply that lets a person in whose store could not be opened.
fn not_opened() -> Value {
    json!({"notes": [{"kind": "error", "text": NOT_OPENED}]})
}

/// Verifies: REQ-SECRETS-79, REQ-VAULT-356. Technique: scenario. Oracle: the coordinator's rulings of 2026-12-30 20:10 and 2026-12-31 12:4x (D-20261230-0939, D-20261230-0240-6 as amended).
///
/// One person's wrong tries hold that person alone: bob's password was
/// changed elsewhere, and his wrong passwords before are tried until his
/// own wait and his share of the TPM's count hold the next -- he is let
/// in, his store shut, told when he is asked again, as the entry says,
/// once the TPM has healed one of his --; once it has, his own wait alone
/// holds him, as the entry says; alice then signs in, and her store opens
/// at once. The machine's gate holds every person: at 28 of
/// the TPM's 32 failures, alice's own password is not tried at her store
/// -- she is let in, it shut, told when it opens, as the entry says.
#[test]
fn one_person_s_wrong_tries_hold_that_person_alone_and_the_gate_holds_everyone() {
    let bed = Bed::new(&Made::default());
    sealed_before(&bed, "right");
    sealed_before_of(&bed, BOB, "bob's before");
    let mut bob = bed.connect(Caller::Greeter);
    step(bob.call("Begin", &json!({"account": "bob"})));
    assert_eq!(
        step(bob.call("Answer", &json!({"answer": "right"}))),
        asked_before(&[])
    );
    let wrong = [json!({"kind": "error", "text": PREVIOUS_WRONG})];
    for typo in ["one", "two", "three", "four"] {
        assert_eq!(
            step(bob.call("Answer", &json!({"answer": typo}))),
            asked_before(&wrong)
        );
    }
    let quarter = common::figures(0).interval.as_secs();
    assert_eq!(
        step(bob.call("Answer", &json!({"answer": "five"}))),
        locked_for(quarter)
    );
    assert_eq!(bob.call("StartSession", &json!({})), Ok(json!({})));
    assert_eq!(bed.sealed.failures.load(Ordering::SeqCst), 5);
    let line = format!("bob 5 {}\n", common::NOW);
    assert_eq!(bed.offline(), format!("{line}= 5 bob bob bob bob bob\n"));
    assert_eq!(
        said_of(&bed, &LOGIN_OFFLINE_TRY_WAITS, Priority::Notice),
        [about("bob", "greeter", 0, &[(WAIT, "900")])]
    );
    let said = bed.said().of(&LOGIN_OFFLINE_TRY_WAITS)[0].text.clone();
    assert!(
        said.contains(
            "waits 900 s for its own wrong tries, 5 of them in the TPM's count and not yet \
             healed, its share"
        ),
        "{said}"
    );
    // Again at once: his password before is not asked while his wait and
    // his share hold him, and he is let in, told when; where the TPM's
    // figures cannot be read, he is let in, told his store could not be
    // opened.
    for (unread, told) in [(false, locked_for(quarter)), (true, not_opened())] {
        bed.sealed.unread.store(unread, Ordering::SeqCst);
        let mut again = bed.connect(Caller::Greeter);
        step(again.call("Begin", &json!({"account": "bob"})));
        assert_eq!(
            step(again.call("Answer", &json!({"answer": "right"}))),
            told
        );
    }
    bed.sealed.unread.store(false, Ordering::SeqCst);
    // The TPM heals one -- the oldest on the ledger, his --: his share holds
    // him no more, his own wait still does, and the entry says so without
    // the share.
    bed.sealed.failures.store(4, Ordering::SeqCst);
    let mut again = bed.connect(Caller::Greeter);
    step(again.call("Begin", &json!({"account": "bob"})));
    assert_eq!(
        step(again.call("Answer", &json!({"answer": "right"}))),
        locked_for(FIRST_WAIT)
    );
    let said = bed
        .said()
        .of(&LOGIN_OFFLINE_TRY_WAITS)
        .last()
        .map(|entry| entry.text.clone());
    assert!(
        said.as_deref()
            .is_some_and(|text| text.contains("waits 30 s for its own wrong tries; let in")),
        "{said:?}"
    );
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": "right"}))),
        json!({"notes": []})
    );
    assert_eq!(bed.handed.keys(), [sealed()]);
    // The machine's gate: 28 failures, whoever's.
    bed.sealed.failures.store(28, Ordering::SeqCst);
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": "right"}))),
        opens_for(900)
    );
    assert_eq!(greeter.call("StartSession", &json!({})), Ok(json!({})));
    assert_eq!(bed.handed.keys(), [sealed()], "nothing more handed");
    assert_eq!(
        said_of(&bed, &LOGIN_OFFLINE_TRIES_USED_UP, Priority::Notice),
        [about("alice", "greeter", 0, &[(WAIT, "900")])]
    );
    // The rise to 28 is nobody's, the newest: bob's four stand as they
    // were, before it.
    let nobody = " -".repeat(24);
    assert_eq!(
        bed.offline(),
        format!("{line}= 28 bob bob bob bob{nobody}\n")
    );
}

/// Verifies: REQ-VAULT-356. Technique: fault-injection. Oracle: decision
/// 0270 (a verdict the file could not keep is said, and counts again after
/// a restart, the side that fails closed) and the review of 38-personwait
/// (finding 5).
///
/// A right password's try at the TPM is given back; where its line cannot
/// be written then, the person is let in, the key handed, and it is said
/// as a sign-in's verdict that could not be kept is.
#[test]
fn a_try_given_back_whose_line_cannot_be_written_is_said() {
    let bed = Bed::new(&Made::default());
    sealed_before(&bed, "right");
    *bed.sealed.in_the_way.lock().expect("not poisoned") =
        Some(bed.directory.path().join(atomos_login::offline::OFFLINE));
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": "right"}))),
        json!({"notes": []})
    );
    assert_eq!(bed.handed.keys(), [sealed()]);
    assert_eq!(
        said_of(&bed, &LOGIN_ATTEMPT_NOT_SETTLED, Priority::Error),
        [about("alice", "greeter", 0, &[])]
    );
}

/// Verifies: REQ-VAULT-356. Technique: partition. Oracle: attack-r46, item 4 as ruled, and D-20261223-0423-2 (detect and warn).
///
/// At its start the daemon says a start of the TPM that followed no
/// shutdown, as a security event with the TPM's count, the gate and its
/// lockout; an orderly start, and a TPM whose figures cannot be read, say
/// nothing.
#[test]
fn a_start_of_the_tpm_after_no_shutdown_is_said_as_a_security_event() {
    let bed = Bed::new(&Made {
        fault: Fault::Unorderly,
        ..Made::default()
    });
    bed.sealed.failures.store(3, Ordering::SeqCst);
    server::started(&bed.daemon);
    let said = bed.said();
    let entries = said.of(&LOGIN_TPM_START_UNORDERLY);
    assert_eq!(entries.len(), 1, "{said:?}");
    assert_eq!(entries[0].priority, Priority::Warning);
    assert_eq!(
        entries[0].text,
        "the TPM's last start followed no shutdown: it counts 3 failures, the machine's gate \
         stands at 28 and its lockout at 32"
    );
    for fault in [Fault::None, Fault::Unread] {
        let bed = Bed::new(&Made {
            fault,
            ..Made::default()
        });
        server::started(&bed.daemon);
        assert!(bed.said().entries.is_empty(), "{fault:?}");
    }
}

/// Verifies: REQ-SECRETS-79, REQ-SECRETS-78. Technique: scenario. Oracle: specification.
///
/// The first login makes the store key, and every login and unlock hands
/// the same one to the person's store before the person is told they are
/// in.
#[test]
fn a_first_login_makes_the_store_key_and_every_login_and_unlock_hands_the_same() {
    let bed = Bed::new(&Made::default());
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    step(greeter.call("Answer", &json!({"answer": "right"})));
    // Opened, made here, and handed before the person is told.
    assert_eq!(bed.handed.uids(), [1000]);
    assert_eq!(greeter.call("StartSession", &json!({})), Ok(json!({})));
    assert_eq!(bed.handed.uids(), [1000]);
    assert!(alice_s_record(&bed).is_file());
    // The lock screen's unlock, after a suspend dropped it at the store:
    // handed again at once, the same key.
    let mut lock = bed.connect(alice());
    step(lock.call("Begin", &json!({})));
    step(lock.call("Answer", &json!({"answer": "right"})));
    // And a later login.
    logged_in(&bed);
    let keys = bed.handed.keys();
    assert_eq!(bed.handed.uids(), [1000, 1000, 1000]);
    assert!(keys.iter().all(|key| *key == keys[0]), "one key");
    assert_eq!(bed.sealed.openings(), 2);
    assert_eq!(
        said_of(&bed, &LOGIN_STORE_KEY_HANDED, Priority::Notice),
        [
            about("alice", "greeter", 0, &[]),
            about("alice", "lock-screen", 0, &[]),
            about("alice", "greeter", 0, &[]),
        ]
    );
}

/// Verifies: REQ-SECRETS-81. Technique: partition. Oracle: specification.
#[test]
fn a_wrong_password_and_the_console_never_ask_the_tpm() {
    let bed = Bed::new(&Made::default());
    sealed_before(&bed, "right");
    let mut greeter = bed.connect(Caller::Greeter);
    wrong(&mut greeter, "alice", 2);
    // The console and polkit, through `atomos-login verify`: the right
    // password opens nothing of the store key there.
    let mut console = bed.connect(Caller::Root);
    step(console.call("Begin", &json!({"account": "alice"})));
    step(console.call("Answer", &json!({"answer": "right"})));
    assert_eq!(bed.sealed.openings(), 0);
    assert_eq!(bed.handed.uids(), Vec::<u32>::new());
}

/// Verifies: REQ-SECRETS-80. Technique: state-transition. Oracle: specification.
///
/// A password changed elsewhere asks for the one before: a typo is said
/// and asked again, counted as a guess, nothing changed; a cancel changes
/// nothing either, and the next login asks again without the TPM asked
/// with the password that opened nothing; the right one opens the key,
/// which is sealed anew.
#[test]
fn a_password_changed_elsewhere_asks_for_the_one_before_until_it_opens_the_key() {
    let bed = Bed::new(&Made::default());
    sealed_before(&bed, "before");
    let written = std::fs::read(alice_s_record(&bed)).expect("her file");
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": "right"}))),
        asked_before(&[])
    );
    // Not yet authenticated to start a session.
    assert_eq!(
        greeter.refused("StartSession", &json!({})),
        "de.ts13.atomos.Login.NotAuthenticated"
    );
    assert_eq!(bed.sealed.openings(), 1);
    // A typo: said, asked again, the guess counted, nothing changed.
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": "befor"}))),
        asked_before(&[json!({"kind": "error", "text": PREVIOUS_WRONG})])
    );
    // On her line of tries at the TPM, never the sign-ins': the one PAM
    // took, which the TPM refused, and the typo.
    assert_eq!(bed.attempts(), "");
    let tries = format!("alice 2 {}\n= 2 alice alice\n", common::NOW);
    assert_eq!(bed.offline(), tries);
    assert_eq!(
        std::fs::read(alice_s_record(&bed)).expect("her file"),
        written
    );
    assert_eq!(
        said_of(&bed, &LOGIN_STORE_KEY_PREVIOUS_WRONG, Priority::Notice),
        [about("alice", "greeter", 0, &[])]
    );
    // Let go, and asked again at the next login: the TPM is not asked with
    // a password that opened nothing before -- each such try is a failure
    // it counts -- and the password before is asked for at once.
    assert_eq!(greeter.call("Cancel", &json!({})), Ok(json!({})));
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": "right"}))),
        asked_before(&[])
    );
    assert_eq!(bed.sealed.openings(), 2);
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": "before"}))),
        json!({"notes": []})
    );
    assert_eq!(bed.sealed.openings(), 3);
    assert_eq!(bed.handed.keys(), [sealed()]);
    assert_eq!(greeter.call("StartSession", &json!({})), Ok(json!({})));
    assert_eq!(bed.attempts(), "");
    // The right one given back whole: her two wrong tries stay, on her
    // line and the ledger.
    assert_eq!(bed.offline(), tries);
    assert_eq!(
        said_of(&bed, &LOGIN_STORE_KEY_RESEALED, Priority::Notice),
        [about("alice", "greeter", 0, &[])]
    );
    // Sealed anew: the next login asks nothing more.
    logged_in(&bed);
    assert_eq!(bed.handed.keys(), [sealed(), sealed()]);
}

/// Verifies: REQ-SECRETS-80. Technique: scenario. Oracle: specification.
///
/// An empty answer says the person does not know the password before:
/// asked once more what that means, a cancel there changes nothing, and
/// only an empty answer again sets the key aside -- kept, never deleted
/// -- and makes a new one; no guess is counted for either.
#[test]
fn a_person_who_does_not_know_the_password_before_says_so_twice_before_anything_is_set_aside() {
    let bed = Bed::new(&Made::default());
    sealed_before(&bed, "before");
    let aside = alice_s_aside(&bed);
    let not_known = json!({"notes": [], "prompt": {"style": "secret", "text": NOT_KNOWN}});
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    step(greeter.call("Answer", &json!({"answer": "right"})));
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": ""}))),
        not_known
    );
    assert_eq!(greeter.call("Cancel", &json!({})), Ok(json!({})));
    assert!(!aside.exists(), "a cancel sets nothing aside");
    step(greeter.call("Begin", &json!({"account": "alice"})));
    step(greeter.call("Answer", &json!({"answer": "right"})));
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": ""}))),
        not_known
    );
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": ""}))),
        json!({"notes": [{"kind": "information", "text": SET_ASIDE}]})
    );
    assert_eq!(greeter.call("StartSession", &json!({})), Ok(json!({})));
    let keys = bed.handed.keys();
    assert_eq!(keys.len(), 1);
    assert_ne!(keys[0], sealed());
    assert!(aside.is_file(), "kept aside");
    assert_eq!(bed.attempts(), "");
    assert_eq!(
        said_of(&bed, &LOGIN_STORE_KEY_SET_ASIDE, Priority::Warning),
        [about("alice", "greeter", 0, &[])]
    );
    // The new key is the one the password opens since.
    logged_in(&bed);
    assert_eq!(bed.handed.keys(), [keys[0], keys[0]]);
}

/// Verifies: REQ-SECRETS-80. Technique: fault-injection. Oracle: specification.
///
/// A file gone by the second empty answer: nothing is set aside, a new key
/// is made and handed, and it is said. A file that cannot be set aside --
/// its directory not the daemon's to write -- is left as it is, no key is
/// made or handed, the person is let in, and it is said.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_file_gone_or_kept_from_being_set_aside_is_said() {
    let bed = Bed::new(&Made::default());
    sealed_before(&bed, "before");
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    step(greeter.call("Answer", &json!({"answer": "right"})));
    step(greeter.call("Answer", &json!({"answer": ""})));
    std::fs::remove_file(alice_s_record(&bed)).expect("gone");
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": ""}))),
        json!({"notes": [{"kind": "information", "text": SET_ASIDE}]})
    );
    assert_eq!(bed.handed.uids(), [1000]);
    let left: Vec<String> = std::fs::read_dir(persons(&bed))
        .expect("the persons' directory")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.contains(".locked-"))
        .collect();
    assert_eq!(left, Vec::<String>::new(), "nothing set aside");
    assert!(alice_s_record(&bed).is_file(), "a new record");
    assert_eq!(
        said_of(&bed, &LOGIN_STORE_KEY_SET_ASIDE, Priority::Warning),
        [about("alice", "greeter", 0, &[])]
    );

    let bed = Bed::new(&Made::default());
    sealed_before(&bed, "before");
    let file = alice_s_record(&bed);
    let written = std::fs::read(&file).expect("her file");
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    step(greeter.call("Answer", &json!({"answer": "right"})));
    step(greeter.call("Answer", &json!({"answer": ""})));
    std::fs::set_permissions(
        persons(&bed),
        std::os::unix::fs::PermissionsExt::from_mode(0o500),
    )
    .expect("the directory kept from the daemon");
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": ""}))),
        not_opened()
    );
    std::fs::set_permissions(
        persons(&bed),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("the directory given back");
    assert_eq!(bed.handed.uids(), Vec::<u32>::new());
    assert_eq!(std::fs::read(&file).expect("her file"), written);
    assert_eq!(
        said_of(&bed, &LOGIN_STORE_KEY_NOT_OPENED, Priority::Error),
        [about("alice", "greeter", 0, &[])]
    );
}

/// Verifies: REQ-SECRETS-80. Technique: scenario. Oracle: specification.
///
/// Asked what an empty answer means, the person types the password before
/// after all: it is tried as any guess, and opens the key.
#[test]
fn the_password_before_typed_after_an_empty_answer_is_tried() {
    let bed = Bed::new(&Made::default());
    sealed_before(&bed, "before");
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    step(greeter.call("Answer", &json!({"answer": "right"})));
    step(greeter.call("Answer", &json!({"answer": ""})));
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": "before"}))),
        json!({"notes": []})
    );
    assert_eq!(bed.handed.keys(), [sealed()]);
}

/// Verifies: REQ-SECRETS-81, REQ-VAULT-356. Technique: partition, scenario. Oracle: attack-r46 (iii) as ruled -- the tries at the TPM stand on a line of their own.
///
/// Guesses at alice's sign-in -- at the console, five, which make her
/// sign-ins wait -- are not her tries at the TPM: her password before goes
/// to it all the same, and opens her key. And a right password at the
/// sign-in ends the sign-ins' run, never her line of tries at the TPM.
#[test]
fn guesses_at_the_sign_in_never_hold_the_password_before_nor_its_success_her_line() {
    let bed = Bed::new(&Made::default());
    sealed_before(&bed, "before");
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    step(greeter.call("Answer", &json!({"answer": "right"})));
    assert_eq!(bed.sealed.openings(), 1);
    let mut console = bed.connect(Caller::Root);
    wrong(&mut console, "alice", FREE);
    assert_eq!(bed.attempts(), format!("alice 5 {}\n", common::NOW));
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": "before"}))),
        json!({"notes": []})
    );
    assert_eq!(bed.handed.keys(), [sealed()]);
    assert_eq!(
        bed.offline(),
        format!("alice 1 {}\n= 1 alice\n", common::NOW)
    );
}

/// Verifies: REQ-VAULT-356, REQ-SECRETS-81. Technique: boundary, scenario. Oracle: specification.
///
/// The machine's gate (D-20261230-0939 as amended): alice's password was
/// changed elsewhere, and the TPM, at 26 failures, counts its refusal of
/// the one PAM took and one wrong password before; at 28 the next is not
/// tried -- the TPM not asked, nothing charged to her line --, and she is
/// let in, her store shut, told to sign in again after a quarter of an
/// hour, as the entry says. Once the TPM has healed one failure, the right
/// one is tried, and opens the key.
#[test]
fn the_tpm_s_count_at_the_gate_holds_the_password_before_and_says_when() {
    let bed = Bed::new(&Made::default());
    sealed_before(&bed, "before");
    bed.sealed.failures.store(26, Ordering::SeqCst);
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    step(greeter.call("Answer", &json!({"answer": "right"})));
    step(greeter.call("Answer", &json!({"answer": "one"})));
    assert_eq!(bed.sealed.openings(), 2);
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": "two"}))),
        locked_for(900)
    );
    assert_eq!(greeter.call("StartSession", &json!({})), Ok(json!({})));
    assert_eq!(bed.sealed.openings(), 2, "the TPM not asked");
    // The 26 failures the TPM held before her tries are nobody's, older
    // than hers.
    let nobody = "- ".repeat(26);
    assert_eq!(
        bed.offline(),
        format!("alice 2 {}\n= 28 {nobody}alice alice\n", common::NOW)
    );
    assert_eq!(
        said_of(&bed, &LOGIN_OFFLINE_TRIES_USED_UP, Priority::Notice),
        [about("alice", "greeter", 0, &[(WAIT, "900")])]
    );
    assert_eq!(bed.handed.uids(), Vec::<u32>::new());
    // The TPM healed one failure: at her next sign-in she is asked.
    assert_eq!(bed.sealed.failures.load(Ordering::SeqCst), 28);
    bed.sealed.failures.store(27, Ordering::SeqCst);
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": "right"}))),
        asked_before(&[])
    );
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": "before"}))),
        json!({"notes": []})
    );
    assert_eq!(bed.handed.keys(), [sealed()]);
}

/// Verifies: REQ-SECRETS-82. Technique: scenario. Oracle: specification.
///
/// A store key this machine's TPM says is not its own -- at a login, or
/// under the password before -- is set aside, never deleted, and a new one
/// made and handed; the person is told, and it is said as a security
/// event.
#[test]
fn a_store_key_another_tpm_made_is_set_aside_and_the_person_told() {
    let told = json!({"notes": [{"kind": "error", "text": REPLACED}]});
    let bed = Bed::new(&Made::default());
    kept_before(&bed, &format!("{} 1\n", common::ANOTHER_TPM_S));
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": "right"}))),
        told
    );
    let aside = alice_s_aside(&bed);
    assert_eq!(
        std::fs::read_to_string(&aside).expect("kept aside"),
        format!("{} 1\n", common::ANOTHER_TPM_S)
    );
    assert_eq!(bed.handed.uids(), [1000]);
    assert_eq!(
        said_of(&bed, &LOGIN_STORE_KEY_REPLACED, Priority::Warning),
        [about("alice", "greeter", 0, &[])]
    );
    // Under the password before, after a password changed elsewhere.
    let bed = Bed::new(&Made::default());
    sealed_before(&bed, "before");
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    step(greeter.call("Answer", &json!({"answer": "right"})));
    kept_before(&bed, &format!("{} 2\n", common::ANOTHER_TPM_S));
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": "before"}))),
        told
    );
    // The TPM judged no password: no guess is counted, but the one PAM
    // took, which it refused.
    assert_eq!(bed.attempts(), "");
    assert_eq!(
        bed.offline(),
        format!("alice 1 {}\n= 1 alice\n", common::NOW)
    );
    assert_eq!(bed.handed.uids(), [1000]);
}

/// Verifies: REQ-SECRETS-79. Technique: partition. Oracle: specification.
///
/// A transaction that took no password -- a stack that asks none -- opens
/// nothing of the store key, and says so: which answer was the password is
/// not known.
#[test]
fn a_transaction_without_one_password_opens_nothing_and_is_said() {
    let bed = Bed::new(&Made {
        stack: "auth required pam_permit.so\naccount required pam_permit.so\n",
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    assert_eq!(
        step(greeter.call("Begin", &json!({"account": "alice"}))),
        json!({"notes": []})
    );
    assert_eq!(greeter.call("StartSession", &json!({})), Ok(json!({})));
    assert_eq!(bed.handed.uids(), Vec::<u32>::new());
    assert_eq!(bed.sealed.openings(), 0);
    assert_eq!(
        said_of(&bed, &LOGIN_STORE_KEY_NOT_OPENED, Priority::Warning),
        [about("alice", "greeter", 0, &[])]
    );
}

/// Verifies: REQ-SECRETS-79, REQ-SECRETS-78. Technique: partition. Oracle: specification.
///
/// A TPM in lockout, or a store that takes nothing, still lets the person
/// in, and is said; a store the TPM refused to open for another cause than
/// a wrong password is told to the person (attack-r46, item 3), and so is
/// a key that did not reach the store, whose next unlock hands it again.
#[test]
fn a_tpm_in_lockout_or_a_store_that_takes_nothing_still_lets_the_person_in_and_is_said() {
    let bed = Bed::new(&Made {
        fault: Fault::LockedOut,
        ..Made::default()
    });
    sealed_before(&bed, "right");
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": "right"}))),
        not_opened()
    );
    assert_eq!(greeter.call("StartSession", &json!({})), Ok(json!({})));
    // And at the lock screen: unlocked, nothing handed, told.
    let mut lock = bed.connect(alice());
    step(lock.call("Begin", &json!({})));
    assert_eq!(
        step(lock.call("Answer", &json!({"answer": "right"}))),
        not_opened()
    );
    // The refusal no wrong password: nothing charged to her line or the
    // ledger.
    assert_eq!(bed.offline(), "= 0\n");
    assert_eq!(bed.handed.uids(), Vec::<u32>::new());
    assert_eq!(
        said_of(&bed, &LOGIN_STORE_KEY_NOT_OPENED, Priority::Error),
        [
            about("alice", "greeter", 0, &[]),
            about("alice", "lock-screen", 0, &[])
        ]
    );
    let bed = Bed::new(&Made {
        fault: Fault::StoresRefuse,
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": "right"}))),
        json!({"notes": [{"kind": "error", "text": NOT_HANDED}]})
    );
    assert_eq!(greeter.call("StartSession", &json!({})), Ok(json!({})));
    assert_eq!(
        said_of(&bed, &LOGIN_STORE_KEY_NOT_HANDED, Priority::Warning),
        [about("alice", "greeter", 0, &[])]
    );
    // In lockout as the password before is tried: the person is let in,
    // the guess taken back -- the TPM judged nothing --, and it is said,
    // to the person too.
    let bed = Bed::new(&Made::default());
    sealed_before(&bed, "before");
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    step(greeter.call("Answer", &json!({"answer": "right"})));
    bed.sealed
        .locked_out
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        step(greeter.call("Answer", &json!({"answer": "before"}))),
        not_opened()
    );
    assert_eq!(greeter.call("StartSession", &json!({})), Ok(json!({})));
    assert_eq!(bed.handed.uids(), Vec::<u32>::new());
    assert_eq!(bed.attempts(), "");
    assert_eq!(
        said_of(&bed, &LOGIN_STORE_KEY_NOT_OPENED, Priority::Error),
        [about("alice", "greeter", 0, &[])]
    );
}

/// A stack whose one module runs a program that reads the password and
/// ends with `status`, held for the daemon's whole life as every stack is.
fn ending_with(status: u8) -> &'static str {
    format!(
        "auth required pam_exec.so expose_authtok quiet /bin/sh -c [tr -d '\\000' >/dev/null; \
         exit {status}]\naccount required pam_permit.so\n"
    )
    .leak()
}

/// Verifies: REQ-LOGIN-32. Technique: decision-table -- a program
/// `pam_exec` runs ending with 0, and with each status `atomos-login
/// verify` gives besides: 1, 2, 3 and 4. Oracle: specification (`pam_exec(8)`:
/// the module succeeds where the program ends with 0 and fails alike for
/// every other status -- so that the renumbering of 2026-12-27, a refusal
/// 1 -> 4 and the account's wait 2 -> 1, changes no stack's verdict).
#[test]
fn pam_exec_reads_only_whether_its_program_ended_with_zero() {
    let verdict = |stack: &'static str| {
        let bed = Bed::new(&Made {
            stack,
            ..Made::default()
        });
        let mut greeter = bed.connect(Caller::Greeter);
        step(greeter.call("Begin", &json!({"account": "alice"})));
        greeter.call("Answer", &json!({"answer": "any"}))
    };
    assert!(verdict(ending_with(0)).is_ok());
    let failed = verdict(ending_with(1));
    assert!(failed.is_err(), "{failed:?}");
    for stack in [ending_with(2), ending_with(3), ending_with(4)] {
        assert_eq!(verdict(stack), failed, "{stack}");
    }
}
