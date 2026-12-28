// SPDX-License-Identifier: Apache-2.0

//! The daemon's word in the journal where it gives up an authentication for
//! a step PAM did not take: a test binary of its own, since it gives the
//! process's journal a place the test reads, which every entry the process
//! says reaches -- one test in it, so that every entry is that test's.

mod common;

use std::sync::mpsc;
use std::time::Duration;

use atomos_journal::Priority;
use atomos_journal::message::AUTHENTICATION_STEP_MISSING;
use atomos_journal::{Recorded, Sending};
use atomos_json::json;
use atomos_login::caller::Caller;
use atomos_testkit::processes::{self, Followed};
use atomos_testkit::timeout::Timeout;

use common::{Bed, Made};

/// Verifies: REQ-LOGIN-44. Technique: fault-injection. Oracle: specification.
///
/// A module that sleeps past the daemon's bound for a step: the `Begin` is
/// refused as unavailable, and the journal holds one entry of the
/// catalogue's `authentication-step-missing`, at warning, naming who asked,
/// for which account, and the bound.
#[test]
fn a_begin_given_up_for_a_step_pam_did_not_take_is_said_in_the_catalogue_s_words() {
    let (sending, said) = mpsc::channel::<Recorded>();
    assert!(
        atomos_journal::say_to(Sending(sending)),
        "the process's journal given its place before its first entry"
    );
    let bed = Bed::new(&Made {
        stack: "auth required pam_exec.so quiet HELD\n",
        step_within: Duration::from_millis(500),
        ..Made::default()
    });
    // What the test runs before the `Begin`: whatever the `Begin` starts
    // beside it is the module's.
    let before = processes::descendants(std::process::id());
    let mut greeter = bed.connect(Caller::Greeter);
    assert_eq!(
        greeter.refused("Begin", &json!({"account": "alice"})),
        "de.ts13.atomos.Login.Unavailable"
    );
    // Said before the refusal was written: here by the time it is read.
    let entries: Vec<Recorded> = said.try_iter().collect();
    let missing: Vec<&Recorded> = entries
        .iter()
        .filter(|entry| entry.message == Some(&AUTHENTICATION_STEP_MISSING))
        .collect();
    assert_eq!(missing.len(), 1, "{entries:?}");
    assert_eq!(missing[0].priority, Priority::Warning);
    assert_eq!(
        missing[0].text,
        "atomos-login: the greeter asked to authenticate alice: failed closed (no step of \
         PAM's within 0.5 s)"
    );
    // The held module, still waiting for its lock: let go, and its end
    // waited for, so that the test leaves no process of its own behind.
    let held: Vec<Followed> = processes::descendants(std::process::id())
        .into_iter()
        .filter(|process| !before.contains(process))
        .map(|process| Followed::of(process).expect("taken"))
        .collect();
    bed.release();
    for process in &held {
        assert!(
            process.ended_within(Timeout::Answer).expect("waited"),
            "the held module never ended"
        );
    }
}
