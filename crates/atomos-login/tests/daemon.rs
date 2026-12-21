// SPDX-License-Identifier: Apache-2.0

//! The daemon served on a socket of the test's own, against Linux-PAM with
//! a stack of the test's: whom it answers, what a right and a wrong
//! password lead to, the machine's lockout, and the session started for
//! the person authenticated and nobody else.

mod common;

use std::time::Duration;

use atomos_login::caller::Caller;
use atomos_login::lockout::{LIMIT, WINDOW};
use serde_json::{Value, json};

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
    // of its lockout.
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
        "io.atomos.Login.NotAuthenticated"
    );
    let asked = step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(asked["prompt"]["style"], "secret");
    // Not yet answered: no session.
    assert_eq!(
        greeter.refused("StartSession", &json!({})),
        "io.atomos.Login.NotAuthenticated"
    );
    let done = step(greeter.call("Answer", &json!({"answer": "right"})));
    assert_eq!(done, json!({"notes": []}));
    assert_eq!(greeter.call("StartSession", &json!({})), Ok(json!({})));
    assert_eq!(*bed.started.accounts.lock().expect("held"), ["alice"]);
    // Once: a second start needs a second authentication.
    assert_eq!(
        greeter.refused("StartSession", &json!({})),
        "io.atomos.Login.NotAuthenticated"
    );
    assert_eq!(bed.failures(), "");
}

#[test]
fn a_wrong_password_fails_counts_and_starts_nothing() {
    let bed = Bed::new(&Made::default());
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "bob"})));
    assert_eq!(
        greeter.call("Answer", &json!({"answer": "wrong"})),
        Err((
            "io.atomos.Login.AuthenticationFailed".to_owned(),
            json!({"notes": []})
        ))
    );
    assert_eq!(
        greeter.refused("StartSession", &json!({})),
        "io.atomos.Login.NotAuthenticated"
    );
    assert!(bed.started.accounts.lock().expect("held").is_empty());
    assert_eq!(bed.failures(), format!("{}\n", common::NOW));
}

#[test]
fn four_failures_lock_the_machine_out_for_the_rest_of_the_hour() {
    let bed = Bed::new(&Made::default());
    let mut greeter = bed.connect(Caller::Greeter);
    for _ in 0..LIMIT {
        step(greeter.call("Begin", &json!({"account": "alice"})));
        greeter.refused("Answer", &json!({"answer": "wrong"}));
    }
    // The right password is not even asked for: the machine is locked
    // out, for every account and every caller.
    assert_eq!(
        greeter.call("Begin", &json!({"account": "alice"})),
        Err((
            "io.atomos.Login.LockedOut".to_owned(),
            json!({"seconds": WINDOW})
        ))
    );
    assert_eq!(
        greeter.refused("Begin", &json!({"account": "bob"})),
        "io.atomos.Login.LockedOut"
    );
    let mut lock = bed.connect(alice());
    assert_eq!(
        lock.refused("Begin", &json!({})),
        "io.atomos.Login.LockedOut"
    );
    assert_eq!(bed.failures().lines().count(), LIMIT);
}

#[test]
fn an_authentication_given_up_spends_no_guess() {
    let bed = Bed::new(&Made::default());
    let mut greeter = bed.connect(Caller::Greeter);
    for _ in 0..2 * LIMIT {
        step(greeter.call("Begin", &json!({"account": "alice"})));
        assert_eq!(greeter.call("Cancel", &json!({})), Ok(json!({})));
    }
    assert_eq!(
        greeter.refused("Cancel", &json!({})),
        "io.atomos.Login.NotAuthenticating"
    );
    assert_eq!(
        greeter.refused("Answer", &json!({"answer": "right"})),
        "io.atomos.Login.NotAuthenticating"
    );
    // Begun again while one is under way, and on a connection that closes.
    for _ in 0..2 * LIMIT {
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
        "io.atomos.Login.NotAuthenticated"
    );
    assert_eq!(bed.failures(), "");
}

#[test]
fn a_lock_screen_authenticates_its_own_person_and_nobody_else() {
    let bed = Bed::new(&Made::default());
    let mut lock = bed.connect(alice());
    assert_eq!(
        lock.refused("ListPeople", &json!({})),
        "io.atomos.Login.NotPermitted"
    );
    assert_eq!(
        lock.refused("Begin", &json!({"account": "bob"})),
        "io.atomos.Login.NotPermitted"
    );
    step(lock.call("Begin", &json!({})));
    assert_eq!(
        step(lock.call("Answer", &json!({"answer": "right"}))),
        json!({"notes": []})
    );
    // Unlocked, not logged in: a lock screen starts no session.
    assert_eq!(
        lock.refused("StartSession", &json!({})),
        "io.atomos.Login.NotPermitted"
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
        "io.atomos.Login.NotPermitted"
    );
    for account in ["root", "atomos-greeter", "mallory"] {
        assert_eq!(
            greeter.call("Begin", &json!({"account": account})),
            Err((
                "io.atomos.Login.NoSuchPerson".to_owned(),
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
    for _ in 0..2 * LIMIT {
        assert_eq!(
            greeter.refused("Begin", &json!({"account": "alice"})),
            "io.atomos.Login.Unavailable"
        );
    }
    assert_eq!(bed.failures(), "");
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
        "io.atomos.Login.AuthenticationFailed"
    );
    assert_eq!(bed.failures(), "");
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
        "io.atomos.Login.Unavailable"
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
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(
        greeter.refused("Answer", &json!({"answer": "right"})),
        "io.atomos.Login.Unavailable"
    );
    assert_eq!(bed.failures(), "");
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
        "io.atomos.Login.SessionFailed"
    );
}

#[test]
fn a_guess_that_cannot_be_counted_is_not_made() {
    let bed = Bed::new(&Made {
        failures_in_missing_directory: true,
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    // Not even the right password goes to PAM where its failure could not
    // be on the disk first: no guess is ever free.
    step(greeter.call("Begin", &json!({"account": "alice"})));
    assert_eq!(
        greeter.refused("Answer", &json!({"answer": "right"})),
        "io.atomos.Login.Unavailable"
    );
    assert!(bed.started.accounts.lock().expect("held").is_empty());
}

#[test]
fn a_connection_that_says_nothing_is_closed() {
    let bed = Bed::new(&Made {
        answer_within: Duration::from_millis(100),
        step_within: Duration::from_millis(100),
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    // Silent past an answer's and a step's time, the daemon ends it, and
    // its place is free again.
    assert_eq!(greeter.reply(), None);
    let deadline = std::time::Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
    while bed.daemon.served.load(std::sync::atomic::Ordering::SeqCst) > 0 {
        assert!(std::time::Instant::now() < deadline, "still served");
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
        r#"{"method":"org.varlink.service.GetInterfaceDescription","parameters":{"interface":"io.atomos.Login"}}"#,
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
    let refused = raw(&mut greeter, r#"{"method":"io.atomos.Login.Nothing"}"#);
    assert_eq!(
        refused.expect("answered").expect_err("refused").0,
        "org.varlink.service.MethodNotFound"
    );
    greeter.send(b"{\"method\":\"io.atomos.Login.Cancel\",\"oneway\":true}\0");
    assert_eq!(
        raw(&mut greeter, r#"{"method":"io.atomos.Login.ListPeople"}"#)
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
            "io.atomos.Login.Unavailable"
        );
    }
    // The last was not begun: as many run as the most, no more.
    assert_eq!(running(), atomos_login::authentication::MOST_RUNNING);
    // Their modules return, their places are given back.
    let deadline = std::time::Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
    while running() > 0 {
        assert!(std::time::Instant::now() < deadline, "still running");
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
            "io.atomos.Login.NotPermitted"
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
        "io.atomos.Login.Unavailable"
    );
    assert_eq!(bed.failures(), format!("{}\n", common::NOW));
}

#[test]
fn a_refund_that_cannot_be_written_still_lets_the_person_in() {
    // The right password, and a module that puts a directory where the
    // lockout's file is while PAM judges: the refund cannot be written,
    // which is said, and the person is authenticated all the same -- the
    // failure stays counted on the disk, the side that fails closed.
    let bed = Bed::new(&Made {
        stack: "auth [success=1 default=ignore] pam_exec.so expose_authtok quiet CHECKER\n\
                auth requisite pam_deny.so\n\
                auth required pam_exec.so quiet /bin/sh -c [rm FAILURES && mkdir FAILURES]\n\
                account required pam_permit.so\n",
        ..Made::default()
    });
    let mut greeter = bed.connect(Caller::Greeter);
    step(greeter.call("Begin", &json!({"account": "alice"})));
    let done = step(greeter.call("Answer", &json!({"answer": "right"})));
    assert_eq!(done.get("prompt"), None);
    assert!(bed.directory.path().join("failures").is_dir());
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
        "io.atomos.Login.AuthenticationFailed"
    );
    assert_eq!(
        greeter.refused("StartSession", &json!({})),
        "io.atomos.Login.NotAuthenticated"
    );
    assert_eq!(bed.failures(), "");
}

#[test]
fn an_answer_after_the_machine_locked_out_is_refused() {
    let bed = Bed::new(&Made::default());
    let mut waiting = bed.connect(Caller::Greeter);
    step(waiting.call("Begin", &json!({"account": "alice"})));
    let mut greeter = bed.connect(Caller::Greeter);
    for _ in 0..LIMIT {
        step(greeter.call("Begin", &json!({"account": "bob"})));
        greeter.refused("Answer", &json!({"answer": "wrong"}));
    }
    // Begun before, answered after: the right password is not judged.
    assert_eq!(
        waiting.refused("Answer", &json!({"answer": "right"})),
        "io.atomos.Login.LockedOut"
    );
    assert_eq!(
        waiting.refused("StartSession", &json!({})),
        "io.atomos.Login.NotAuthenticated"
    );
}
