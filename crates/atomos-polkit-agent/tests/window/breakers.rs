// SPDX-License-Identifier: GPL-3.0-or-later

//! The breakers of the agent's security claims (decision 0244): each
//! drives the attack the claim is about and holds the agent to its
//! refusal.
//!
//! - Only polkitd is answered: a caller that is not the bus's owner of
//!   polkitd's name, or is that owner as another user than polkitd's, is
//!   refused, and no dialog is shown.
//! - A request for another session is refused: a subject in another of the
//!   person's sessions, another person's, the system's, one whose group
//!   does not read or that ended, one polkitd did not name, and a process
//!   of the person's manager while another session is their display
//!   session.
//! - A password never appears on the bus or in the journal: a monitor
//!   copies every message of the bus through a wrong and a right answer,
//!   and neither answer is in any message or any line the journal was
//!   told -- while the monitor did see the request, so it was watching.

use atomos_desktop_testkit::harness::Test;
use atomos_journal::message::polkit_agent::{
    POLKIT_AGENT_CALLER_REFUSED, POLKIT_AGENT_REQUEST_REFUSED,
};
use atomos_journal::message::user_database::{USER_DATABASE_NOT_ANSWERING, USER_RECORDS_REFUSED};
use atomos_polkit_agent::interface;
use glib::prelude::*;

use crate::fakes::{
    self, ENDED, IN_A_MANAGER_S_SLICE, IN_MANAGER, IN_OTHER_SESSION, IN_SESSION, Identity, Monitor,
    OF_ANOTHER_PERSON, OF_THE_SYSTEM, Script, UNPLACED, uid,
};
use crate::{Rig, answer, answered, drained, until};

/// The helper of the breakers.
const RIGHT: Script = Script::Password {
    right: "Tr0ub4dor&3-right",
    info: None,
    error: None,
};

pub(crate) fn breaker_tests() -> Vec<Test> {
    vec![
        Test::new(
            "breaker_a_request_from_anyone_but_polkitd_is_refused",
            breaker_a_request_from_anyone_but_polkitd_is_refused,
        ),
        Test::new(
            "breaker_a_request_from_polkitd_s_name_as_another_user_is_refused",
            breaker_a_request_from_polkitd_s_name_as_another_user_is_refused,
        ),
        Test::new(
            "breaker_a_request_for_another_session_is_refused",
            breaker_a_request_for_another_session_is_refused,
        ),
        Test::new(
            "breaker_a_password_never_appears_on_the_bus_or_in_the_journal",
            breaker_a_password_never_appears_on_the_bus_or_in_the_journal,
        ),
        Test::new(
            "a_request_the_model_refuses_is_refused",
            a_request_the_model_refuses_is_refused,
        ),
        Test::new(
            "a_request_whose_users_the_database_cannot_name_is_refused",
            a_request_whose_users_the_database_cannot_name_is_refused,
        ),
        Test::new(
            "a_request_whose_users_the_database_does_not_answer_for_is_refused",
            a_request_whose_users_the_database_does_not_answer_for_is_refused,
        ),
        Test::new(
            "a_call_while_the_database_does_not_answer_is_refused_and_recorded",
            a_call_while_the_database_does_not_answer_is_refused_and_recorded,
        ),
    ]
}

/// Holds `answer` to a refusal, and the agent to showing nothing.
fn refused(rig: &Rig, what: &str, answer: &fakes::Answer) {
    assert_eq!(
        answered(what, answer),
        Err(interface::FAILED.to_owned()),
        "{what}"
    );
    drained();
    assert!(rig.agent.shown().is_none(), "{what}: no dialog is shown");
    assert_eq!(rig.agent.waiting(), 0, "{what}: nothing waits");
}

fn breaker_a_request_from_anyone_but_polkitd_is_refused() {
    let rig = Rig::new(RIGHT);
    let intruder = fakes::connection();
    let begin = fakes::begin_arguments("1-in", Some(IN_SESSION), &[Identity::User(uid())]);
    let reply = fakes::call(&intruder, &rig.name, "BeginAuthentication", &begin);
    refused(&rig, "an intruder's request", &reply);
    let reply = fakes::call(
        &intruder,
        &rig.name,
        "CancelAuthentication",
        &("1-in",).to_variant(),
    );
    refused(&rig, "an intruder's withdrawal", &reply);
    // With polkitd gone, nobody owns its name: its old connection is
    // nobody's either.
    rig.polkitd.release();
    let reply = rig.polkitd.begin(
        &rig.name,
        "1-gone",
        Some(IN_SESSION),
        &[Identity::User(uid())],
    );
    refused(&rig, "a request after polkitd let its name go", &reply);
    assert!(rig.helper.heard().is_empty(), "the helper was never asked");
    assert!(
        !rig.said.of(&POLKIT_AGENT_CALLER_REFUSED).is_empty(),
        "{:?}",
        rig.said.all()
    );
}

fn breaker_a_request_from_polkitd_s_name_as_another_user_is_refused() {
    // polkitd's name, owned by a connection of the test's user, where the
    // agent takes polkitd to run as root's account, or as an account the
    // database does not have.
    for authority in ["root", "polkitd"] {
        let rig = Rig::with(RIGHT, authority);
        let reply = rig
            .polkitd
            .begin(&rig.name, "2-x", Some(IN_SESSION), &[Identity::User(uid())]);
        refused(&rig, "a request of polkitd's name as another user", &reply);
    }
}

fn breaker_a_request_for_another_session_is_refused() {
    let rig = Rig::new(RIGHT);
    for (subject, what) in [
        (Some(IN_OTHER_SESSION), "a subject of another session"),
        (Some(OF_ANOTHER_PERSON), "another person's subject"),
        (Some(OF_THE_SYSTEM), "a system service"),
        (Some(UNPLACED), "a subject whose groups do not read"),
        (
            Some(IN_A_MANAGER_S_SLICE),
            "a subject in a group of the manager that is no unit's",
        ),
        (Some(ENDED), "a subject that ended"),
        (None, "a request that names no subject"),
    ] {
        let reply = rig
            .polkitd
            .begin(&rig.name, "3-x", subject, &[Identity::User(uid())]);
        refused(&rig, what, &reply);
    }
    // The person's manager's process, while another session is their
    // display session, and while logind keeps no record of the person.
    rig.world.display("8");
    let reply = rig
        .polkitd
        .begin(&rig.name, "3-y", Some(IN_MANAGER), &[Identity::User(uid())]);
    refused(
        &rig,
        "a manager's subject while another session is displayed",
        &reply,
    );
    let record = rig.world.places().peer.users.join(uid().to_string());
    std::fs::remove_file(&record).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let reply = rig
        .polkitd
        .begin(&rig.name, "3-z", Some(IN_MANAGER), &[Identity::User(uid())]);
    refused(
        &rig,
        "a manager's subject while logind names no display",
        &reply,
    );
    std::fs::create_dir(&record).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let reply = rig
        .polkitd
        .begin(&rig.name, "3-w", Some(IN_MANAGER), &[Identity::User(uid())]);
    refused(
        &rig,
        "a manager's subject while the person's record does not read",
        &reply,
    );
    assert!(rig.helper.heard().is_empty(), "the helper was never asked");
    let refusals = rig.said.of(&POLKIT_AGENT_REQUEST_REFUSED);
    assert!(
        refusals.iter().any(|text| text.contains(&format!(
            "process {IN_OTHER_SESSION} is not of this session"
        ))),
        "{refusals:?}"
    );
    // Each refusal is said as what it is: a group that reads, of no unit,
    // is no group that does not read.
    for said in [
        format!(
            "process {IN_A_MANAGER_S_SLICE} is in its person's manager, and in none of its units"
        ),
        format!("the groups of process {UNPLACED} do not read"),
        format!("process {IN_MANAGER}'s person's record could not be read"),
    ] {
        assert!(
            refusals.iter().any(|text| text.contains(&said)),
            "{said}: {refusals:?}"
        );
    }
    assert!(
        !refusals.iter().any(|text| text.contains(&format!(
            "the groups of process {IN_A_MANAGER_S_SLICE} do not read"
        ))),
        "{refusals:?}"
    );
}

fn breaker_a_password_never_appears_on_the_bus_or_in_the_journal() {
    const WRONG: &str = "wr0ng-Passw0rd!x";
    const RIGHT_ANSWER: &str = "Tr0ub4dor&3-right";
    let monitor = Monitor::start();
    let rig = Rig::new(RIGHT);
    let reply = rig.polkitd.begin(
        &rig.name,
        "4-cookie",
        Some(IN_SESSION),
        &[Identity::User(uid())],
    );
    let dialog = rig.asked();
    answer(&dialog, WRONG);
    until("the helper is asked again", || {
        rig.helper.heard().len() == 2
    });
    let dialog = rig.asked();
    answer(&dialog, RIGHT_ANSWER);
    assert_eq!(answered("polkitd is answered", &reply), Ok(()));
    let heard = rig.helper.heard();
    assert_eq!(heard[0].answers, [WRONG], "the helper heard the answers");
    assert_eq!(heard[1].answers, [RIGHT_ANSWER]);
    let agent = rig.agent.clone();
    let _ = crate::completed(
        "the agent unregisters",
        async move { agent.unregister().await },
    );
    drained();
    let seen = monitor.seen();
    let contains = |haystack: &[u8], needle: &str| {
        haystack
            .windows(needle.len())
            .any(|window| window == needle.as_bytes())
    };
    assert!(
        seen.iter().any(|message| contains(message, "4-cookie")),
        "the monitor saw the request, so it watched: {} messages",
        seen.len()
    );
    for password in [WRONG, RIGHT_ANSWER] {
        assert!(
            !seen.iter().any(|message| contains(message, password)),
            "an answer is on the bus"
        );
        assert!(
            !rig.said
                .all()
                .iter()
                .any(|(_, text)| text.contains(password)),
            "an answer is in the journal"
        );
    }
    assert!(
        !rig.said.all().is_empty(),
        "the journal was told what happened"
    );
}

fn a_request_the_model_refuses_is_refused() {
    let rig = Rig::new(RIGHT);
    for (identities, what) in [
        (vec![Identity::Group(27)], "a request with no user"),
        (
            vec![Identity::User(54_321)],
            "a request of users with no account here",
        ),
    ] {
        let reply = rig
            .polkitd
            .begin(&rig.name, "5-x", Some(IN_SESSION), &identities);
        refused(&rig, what, &reply);
    }
    let reply = rig
        .polkitd
        .begin(&rig.name, "", Some(IN_SESSION), &[Identity::User(uid())]);
    refused(&rig, "a request with an empty cookie", &reply);
    assert!(
        rig.said
            .of(&POLKIT_AGENT_REQUEST_REFUSED)
            .iter()
            .any(|text| text.contains("no user offered has an account here")),
        "{:?}",
        rig.said.all()
    );
}

/// A user the database's answer for is past what a reply may hold: the
/// request is refused with the database's fault, never shown with a name
/// nobody could check -- polkitd's own account, asked before, answered.
fn a_request_whose_users_the_database_does_not_answer_for_is_refused() {
    use atomos_user_database::multiplexer::{Records, user};

    let rig = Rig::new(RIGHT);
    let mut long = user("long", 54_323);
    long["realName"] = "x".repeat(atomos_user_database::REPLY).into();
    rig.world.multiplexer().answer(Records {
        users: vec![user("root", 0), user(fakes::PERSON, uid()), long],
        ..Records::default()
    });
    let reply = rig.polkitd.begin(
        &rig.name,
        "6-y",
        Some(IN_SESSION),
        &[Identity::User(54_323)],
    );
    refused(&rig, "a user the database does not answer for", &reply);
    assert!(
        rig.said
            .of(&POLKIT_AGENT_REQUEST_REFUSED)
            .iter()
            .any(|text| {
                text.starts_with(
            "a request was refused: org.freedesktop.udisks2.filesystem-mount: the user database \
             at "
        ) && text.contains("did not answer")
            }),
        "{:?}",
        rig.said.all()
    );
}

/// A user the database answers a record for that does not read: left out
/// and said, never shown with a name nobody could check -- and where it is
/// the only one offered, the request is refused.
fn a_request_whose_users_the_database_cannot_name_is_refused() {
    use atomos_user_database::multiplexer::{Records, user};

    let rig = Rig::new(RIGHT);
    let mut broken = user("unreadable", 54_322);
    broken["homeDirectory"] = "relative".into();
    rig.world.multiplexer().answer(Records {
        users: vec![user("root", 0), user(fakes::PERSON, uid()), broken],
        ..Records::default()
    });
    let reply = rig.polkitd.begin(
        &rig.name,
        "6-x",
        Some(IN_SESSION),
        &[Identity::User(54_322)],
    );
    refused(&rig, "a user whose record does not read", &reply);
    assert!(
        rig.said
            .of(&USER_RECORDS_REFUSED)
            .iter()
            .any(|text| text.starts_with(
                "1 account(s) of the user database left out, their records refused by systemd's \
             rules; the first: the record's field homeDirectory is refused: not an absolute"
            ) && !text.contains("relative"))
            && rig
                .said
                .of(&POLKIT_AGENT_REQUEST_REFUSED)
                .iter()
                .any(|text| text.ends_with("no user offered has an account here")),
        "{:?}",
        rig.said.all()
    );
}

/// A user database that does not answer names no polkitd: its call is
/// refused, and why is said -- the database, not a stranger's call.
fn a_call_while_the_database_does_not_answer_is_refused_and_recorded() {
    use atomos_user_database::multiplexer::Records;

    let rig = Rig::new(RIGHT);
    rig.world.multiplexer().answer(Records {
        failing: Some("io.systemd.UserDatabase.ServiceNotAvailable".to_owned()),
        ..Records::default()
    });
    let reply = rig
        .polkitd
        .begin(&rig.name, "7-x", Some(IN_SESSION), &[Identity::User(uid())]);
    refused(&rig, "a call no authority could be named for", &reply);
    assert!(
        rig.said
            .of(&USER_DATABASE_NOT_ANSWERING)
            .iter()
            .any(|text| text.contains(
                "is not looked up, so no call is taken for polkitd's: the user database at"
            ) && text.contains("ServiceNotAvailable")),
        "{:?}",
        rig.said.all()
    );
    // A second call is refused as well, and said again (decision 0317).
    let again = rig
        .polkitd
        .begin(&rig.name, "7-y", Some(IN_SESSION), &[Identity::User(uid())]);
    refused(
        &rig,
        "a second call no authority could be named for",
        &again,
    );
    assert_eq!(
        rig.said.of(&USER_DATABASE_NOT_ANSWERING).len(),
        2,
        "{:?}",
        rig.said.all()
    );
}
