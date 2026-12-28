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
    bed.release();
}
