// SPDX-License-Identifier: GPL-3.0-or-later

//! Every path of a request, from polkitd's call to its answer.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::wait::until_undrained;
use atomos_journal::message::polkit_agent::{
    POLKIT_AGENT_AUTHENTICATION_ASKED, POLKIT_AGENT_AUTHENTICATION_ENDED,
    POLKIT_AGENT_AUTHORITY_LEFT, POLKIT_AGENT_CONVERSATION_ENDED, POLKIT_AGENT_HELPER_UNREACHED,
    POLKIT_AGENT_REGISTERED,
};
use atomos_journal::message::user_database::USER_RECORDS_REFUSED;
use atomos_polkit_agent::agent::WAITING_LIMIT;
use atomos_polkit_agent::authentication::Authentication;
use atomos_polkit_agent::dialog::Handlers;
use atomos_polkit_agent::interface;
use atomos_polkit_agent_model::accounts::Identity as AccountIdentity;
use atomos_polkit_agent_model::conversation::Outcome;
use atomos_polkit_agent_model::request::{Request, SUBJECT_PID};
use atomos_polkit_agent_model::text;

use crate::fakes::{self, IN_MANAGER, IN_SESSION, Identity, Polkitd, Script, uid};
use crate::{Rig, answer, answered, drained, until};

/// The helper of most tests: one right password.
const RIGHT: Script = Script::Password {
    right: "correct horse",
    info: None,
    error: None,
};

pub(crate) fn agent_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_agent_registers_for_its_session_and_unregisters",
            the_agent_registers_for_its_session_and_unregisters,
        ),
        Test::new(
            "the_right_password_authenticates_and_the_helper_alone_tells_polkitd",
            the_right_password_authenticates_and_the_helper_alone_tells_polkitd,
        ),
        Test::new(
            "a_user_whose_record_systemd_refuses_is_left_out_and_recorded",
            a_user_whose_record_systemd_refuses_is_left_out_and_recorded,
        ),
        Test::new(
            "a_wrong_password_says_sorry_and_asks_again",
            a_wrong_password_says_sorry_and_asks_again,
        ),
        Test::new(
            "pam_s_information_and_error_are_shown_as_pam_said_them",
            pam_s_information_and_error_are_shown_as_pam_said_them,
        ),
        Test::new(
            "cancel_and_escape_answer_polkitd_cancelled",
            cancel_and_escape_answer_polkitd_cancelled,
        ),
        Test::new(
            "requests_are_shown_one_at_a_time_in_their_order",
            requests_are_shown_one_at_a_time_in_their_order,
        ),
        Test::new(
            "a_flood_of_requests_is_refused_beyond_the_queue",
            a_flood_of_requests_is_refused_beyond_the_queue,
        ),
        Test::new(
            "polkitd_withdraws_a_request_shown_or_waiting",
            polkitd_withdraws_a_request_shown_or_waiting,
        ),
        Test::new(
            "a_helper_that_cannot_be_reached_leaves_only_the_cancel",
            a_helper_that_cannot_be_reached_leaves_only_the_cancel,
        ),
        Test::new(
            "a_helper_that_closes_or_speaks_nonsense_is_a_failure",
            a_helper_that_closes_or_speaks_nonsense_is_a_failure,
        ),
        Test::new(
            "an_answer_that_cannot_be_written_or_read_back_is_a_failure",
            an_answer_that_cannot_be_written_or_read_back_is_a_failure,
        ),
        Test::new(
            "another_identity_chosen_is_asked_for_from_the_start",
            another_identity_chosen_is_asked_for_from_the_start,
        ),
        Test::new(
            "an_answer_the_helper_would_cut_is_not_written",
            an_answer_the_helper_would_cut_is_not_written,
        ),
        Test::new(
            "a_request_withdrawn_before_the_helper_answers_closes_its_connection",
            a_request_withdrawn_before_the_helper_answers_closes_its_connection,
        ),
        Test::new(
            "a_process_of_the_person_s_manager_is_asked_for_in_the_display_session",
            a_process_of_the_person_s_manager_is_asked_for_in_the_display_session,
        ),
        Test::new(
            "unregistering_withdraws_every_request",
            unregistering_withdraws_every_request,
        ),
        Test::new(
            "a_registration_polkitd_refuses_serves_nothing",
            a_registration_polkitd_refuses_serves_nothing,
        ),
        Test::new(
            "a_polkitd_restarted_is_registered_with_again",
            a_polkitd_restarted_is_registered_with_again,
        ),
        Test::new(
            "a_polkitd_the_agent_is_not_registered_with_leaves_unsaid",
            a_polkitd_the_agent_is_not_registered_with_leaves_unsaid,
        ),
        Test::new(
            "an_outcome_asked_after_the_end_is_had_at_once",
            an_outcome_asked_after_the_end_is_had_at_once,
        ),
        Test::new(
            "the_parts_say_what_they_are_and_never_a_cookie",
            the_parts_say_what_they_are_and_never_a_cookie,
        ),
    ]
}

fn the_agent_registers_for_its_session_and_unregisters() {
    let rig = Rig::new(RIGHT);
    let registered = rig.polkitd.registered.borrow().clone();
    assert_eq!(registered.len(), 1);
    assert_eq!(registered[0].type_().as_str(), "((sa{sv})so)");
    assert_eq!(
        registered[0].to_string(),
        format!(
            "(('unix-session', {{'session-id': <'{}'>}}), 'de_DE.UTF-8', objectpath '{}')",
            fakes::SESSION,
            interface::PATH
        )
    );
    let agent = rig.agent.clone();
    crate::completed(
        "the agent unregisters",
        async move { agent.unregister().await },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unregistered = rig.polkitd.unregistered.borrow().clone();
    assert_eq!(
        unregistered[0].to_string(),
        format!(
            "(('unix-session', {{'session-id': <'{}'>}}), objectpath '{}')",
            fakes::SESSION,
            interface::PATH
        )
    );
    // No longer served: polkitd's call meets no object.
    let reply = rig
        .polkitd
        .begin(&rig.name, "1-a", Some(IN_SESSION), &[Identity::User(uid())]);
    assert!(answered("an unregistered agent answers", &reply).is_err());
}

fn the_right_password_authenticates_and_the_helper_alone_tells_polkitd() {
    let rig = Rig::new(RIGHT);
    let reply = rig.polkitd.begin(
        &rig.name,
        "1-abc-1",
        Some(IN_SESSION),
        &[Identity::User(uid())],
    );
    let dialog = rig.asked();
    // Said as asked, of the action and the process it is for.
    assert!(
        rig.said
            .of(&POLKIT_AGENT_AUTHENTICATION_ASKED)
            .iter()
            .any(
                |text| text.contains("org.freedesktop.udisks2.filesystem-mount ")
                    && text.ends_with(&format!(" process {IN_SESSION}"))
            ),
        "{:?}",
        rig.said.all()
    );
    assert_eq!(
        dialog.entry().placeholder_text().as_deref(),
        Some("Password")
    );
    assert!(dialog.person_label().is_visible());
    assert_eq!(dialog.person_label().label(), "Ada Lovelace");
    assert!(!dialog.identity_list().is_visible());
    // Nothing typed: Authenticate stays closed, and Enter gives nothing.
    assert!(!dialog.authenticate_button().is_sensitive());
    dialog.entry().emit_activate();
    answer_and_wait(&dialog, "correct horse");
    assert_eq!(answered("polkitd is answered", &reply), Ok(()));
    let heard = rig.helper.heard();
    assert_eq!(heard.len(), 1);
    assert_eq!(heard[0].account, "ada");
    assert_eq!(heard[0].cookie, "1-abc-1");
    assert_eq!(heard[0].answers, ["correct horse"]);
    until("the dialog closes", || rig.agent.shown().is_none());
    assert!(
        rig.said
            .of(&POLKIT_AGENT_AUTHENTICATION_ENDED)
            .iter()
            .any(
                |text| text.contains("org.freedesktop.udisks2.filesystem-mount ")
                    && text.ends_with(" authenticated")
            ),
        "{:?}",
        rig.said.all()
    );
}

fn a_user_whose_record_systemd_refuses_is_left_out_and_recorded() {
    use atomos_user_database::multiplexer::{Records, user};

    let rig = Rig::new(RIGHT);
    let mut ada = user("ada", uid());
    ada["realName"] = "Ada Lovelace,,,".into();
    let odd = uid() + 2;
    rig.world.multiplexer().answer(Records {
        users: vec![user("root", 0), ada, user("-", odd)],
        ..Records::default()
    });
    let reply = rig.polkitd.begin(
        &rig.name,
        "1-odd",
        Some(IN_SESSION),
        &[Identity::User(odd), Identity::User(uid())],
    );
    // The odd account is left out; the person is asked, alone.
    let dialog = rig.asked();
    assert_eq!(dialog.person_label().label(), "Ada Lovelace");
    assert!(!dialog.identity_list().is_visible());
    let left_out = rig.said.of(&USER_RECORDS_REFUSED);
    assert!(
        left_out.len() == 1
            && left_out[0].starts_with(
                "1 account(s) of the user database left out, their records refused by systemd's \
                 rules"
            ),
        "{:?}",
        rig.said.all()
    );
    answer_and_wait(&dialog, "correct horse");
    assert_eq!(answered("polkitd is answered", &reply), Ok(()));
    until("the dialog closes", || rig.agent.shown().is_none());
}

/// Answers by Enter, as a person does.
fn answer_and_wait(dialog: &atomos_polkit_agent::dialog::Dialog, text: &str) {
    dialog.entry().set_text(text);
    assert!(dialog.authenticate_button().is_sensitive());
    dialog.entry().emit_activate();
    assert!(
        !dialog.entry().is_sensitive(),
        "the entry waits for the helper"
    );
}

fn a_wrong_password_says_sorry_and_asks_again() {
    let rig = Rig::new(RIGHT);
    let reply = rig
        .polkitd
        .begin(&rig.name, "2-x", Some(IN_SESSION), &[Identity::User(uid())]);
    let dialog = rig.asked();
    answer(&dialog, "wrong");
    until("the helper is asked again", || {
        rig.helper.heard().len() == 2
    });
    until("the entry opens again", || dialog.entry().is_sensitive());
    assert!(dialog.error_label().is_visible());
    assert_eq!(dialog.error_label().label(), text::FAILED.english(None));
    assert_eq!(dialog.entry().text(), "");
    crate::pictured(&dialog, "failed", "window");
    answer(&dialog, "correct horse");
    assert_eq!(answered("polkitd is answered", &reply), Ok(()));
    let heard = rig.helper.heard();
    assert_eq!(heard[0].answers, ["wrong"]);
    assert_eq!(heard[1].answers, ["correct horse"]);
    assert_eq!(heard[1].account, "ada");
}

fn pam_s_information_and_error_are_shown_as_pam_said_them() {
    let rig = Rig::new(Script::Password {
        right: "right",
        info: Some("Touch the security key"),
        error: Some("The account is locked for 10 minutes"),
    });
    let _answer = rig
        .polkitd
        .begin(&rig.name, "3-x", Some(IN_SESSION), &[Identity::User(uid())]);
    let dialog = rig.asked();
    assert!(dialog.info_label().is_visible());
    assert_eq!(dialog.info_label().label(), "Touch the security key");
    assert!(!dialog.error_label().is_visible());
    crate::pictured(&dialog, "informed", "window");
    answer(&dialog, "wrong");
    // PAM's error is not overwritten by the failure, and the information
    // of the next conversation replaces it.
    until("PAM's error shows", || dialog.error_label().is_visible());
    assert_eq!(
        dialog.error_label().label(),
        "The account is locked for 10 minutes"
    );
    until("the next conversation informs", || {
        dialog.info_label().is_visible()
    });
    assert!(!dialog.error_label().is_visible());
}

fn cancel_and_escape_answer_polkitd_cancelled() {
    let rig = Rig::new(Script::Waiting);
    let reply = rig
        .polkitd
        .begin(&rig.name, "4-a", Some(IN_SESSION), &[Identity::User(uid())]);
    let dialog = rig.asked();
    dialog.cancel_button().emit_clicked();
    assert_eq!(
        answered("polkitd is answered", &reply),
        Err(interface::CANCELLED.to_owned())
    );
    until("the helper sees the connection closed", || {
        rig.helper.heard().first().is_some_and(|heard| heard.closed)
    });
    // Escape closes an AdwDialog as its close does.
    let reply = rig
        .polkitd
        .begin(&rig.name, "4-b", Some(IN_SESSION), &[Identity::User(uid())]);
    let dialog = rig.asked();
    assert!(dialog.close());
    assert_eq!(
        answered("polkitd is answered", &reply),
        Err(interface::CANCELLED.to_owned())
    );
    assert!(
        rig.said
            .of(&POLKIT_AGENT_AUTHENTICATION_ENDED)
            .iter()
            .any(|text| text.ends_with(" dismissed")),
        "{:?}",
        rig.said.all()
    );
}

fn requests_are_shown_one_at_a_time_in_their_order() {
    let rig = Rig::new(RIGHT);
    let first = rig.polkitd.begin(
        &rig.name,
        "5-first",
        Some(IN_SESSION),
        &[Identity::User(uid())],
    );
    let dialog = rig.asked();
    let second = rig.polkitd.begin(
        &rig.name,
        "5-second",
        Some(IN_SESSION),
        &[Identity::User(uid())],
    );
    until("the second waits", || rig.agent.waiting() == 1);
    assert_eq!(rig.shown().cookie(), "5-first");
    answer(&dialog, "correct horse");
    assert_eq!(answered("the first is answered", &first), Ok(()));
    until("the second is shown", || {
        rig.agent
            .shown()
            .is_some_and(|shown| shown.cookie() == "5-second")
    });
    let dialog = rig.asked();
    answer(&dialog, "correct horse");
    assert_eq!(answered("the second is answered", &second), Ok(()));
    assert_eq!(rig.agent.waiting(), 0);
}

fn a_flood_of_requests_is_refused_beyond_the_queue() {
    let rig = Rig::new(Script::Waiting);
    let replies: Vec<fakes::Answer> = (0..=WAITING_LIMIT)
        .map(|index| {
            rig.polkitd.begin(
                &rig.name,
                &format!("15-{index}"),
                Some(IN_SESSION),
                &[Identity::User(uid())],
            )
        })
        .collect();
    until("the queue fills", || rig.agent.waiting() == WAITING_LIMIT);
    let flood = rig.polkitd.begin(
        &rig.name,
        "15-flood",
        Some(IN_SESSION),
        &[Identity::User(uid())],
    );
    assert_eq!(
        answered("the request beyond the queue", &flood),
        Err(interface::FAILED.to_owned())
    );
    assert_eq!(rig.agent.waiting(), WAITING_LIMIT);
    let agent = rig.agent.clone();
    let _ = crate::completed(
        "the agent unregisters",
        async move { agent.unregister().await },
    );
    for reply in &replies {
        assert_eq!(
            answered("a request withdrawn", reply),
            Err(interface::CANCELLED.to_owned())
        );
    }
}

fn polkitd_withdraws_a_request_shown_or_waiting() {
    let rig = Rig::new(Script::Waiting);
    let first = rig.polkitd.begin(
        &rig.name,
        "6-first",
        Some(IN_SESSION),
        &[Identity::User(uid())],
    );
    let shown = rig.shown();
    let second = rig.polkitd.begin(
        &rig.name,
        "6-second",
        Some(IN_SESSION),
        &[Identity::User(uid())],
    );
    until("the second waits", || rig.agent.waiting() == 1);
    let withdrawn = rig.polkitd.cancel(&rig.name, "6-second");
    assert_eq!(answered("the withdrawal is answered", &withdrawn), Ok(()));
    assert_eq!(
        answered("the second is answered", &second),
        Err(interface::CANCELLED.to_owned())
    );
    assert_eq!(rig.agent.waiting(), 0);
    let withdrawn = rig.polkitd.cancel(&rig.name, "6-first");
    assert_eq!(answered("the withdrawal is answered", &withdrawn), Ok(()));
    assert_eq!(
        answered("the first is answered", &first),
        Err(interface::CANCELLED.to_owned())
    );
    until("the dialog closes", || rig.agent.shown().is_none());
    assert!(
        rig.said
            .of(&POLKIT_AGENT_AUTHENTICATION_ENDED)
            .iter()
            .any(|text| text.ends_with(" withdrawn")),
        "{:?}",
        rig.said.all()
    );
    // An identity chosen after the end opens nothing.
    shown.dialog().identity_list().set_selected(1);
    drained();
    let unknown = rig.polkitd.cancel(&rig.name, "6-none");
    assert_eq!(
        answered("an unknown cookie is answered", &unknown),
        Err(interface::FAILED.to_owned())
    );
}

fn a_helper_that_cannot_be_reached_leaves_only_the_cancel() {
    let rig = Rig::new(RIGHT);
    std::fs::remove_file(rig.world.socket())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let reply = rig
        .polkitd
        .begin(&rig.name, "7-a", Some(IN_SESSION), &[Identity::User(uid())]);
    let dialog = rig.shown().dialog();
    until("the dialog says the service is unavailable", || {
        dialog.error_label().is_visible()
    });
    assert_eq!(
        dialog.error_label().label(),
        text::UNAVAILABLE.english(None)
    );
    assert!(!dialog.entry().is_visible());
    assert!(!dialog.authenticate_button().is_sensitive());
    crate::pictured(&dialog, "unavailable", "window");
    assert!(
        !rig.said.of(&POLKIT_AGENT_HELPER_UNREACHED).is_empty(),
        "{:?}",
        rig.said.all()
    );
    dialog.cancel_button().emit_clicked();
    assert_eq!(
        answered("polkitd is answered", &reply),
        Err(interface::CANCELLED.to_owned())
    );
}

fn a_helper_that_closes_or_speaks_nonsense_is_a_failure() {
    for (script, said) in [
        (Script::Garbage, "said what does not read"),
        (Script::Silent, "closed the connection"),
    ] {
        let rig = Rig::new(script);
        let _answer =
            rig.polkitd
                .begin(&rig.name, "8-a", Some(IN_SESSION), &[Identity::User(uid())]);
        let dialog = rig.shown().dialog();
        if script == Script::Garbage {
            // The helper spoke before it said nonsense: a failure, and with
            // no answer given, not tried again.
            until("the failure shows", || dialog.error_label().is_visible());
            assert_eq!(dialog.error_label().label(), text::FAILED.english(None));
            assert!(!dialog.entry().is_visible());
            drained();
            assert_eq!(rig.helper.heard().len(), 1, "the helper is not asked again");
        } else {
            // A helper that closes without a word is the service unavailable.
            until("the dialog says so", || {
                !dialog.entry().is_visible() && dialog.error_label().is_visible()
            });
            assert_eq!(
                dialog.error_label().label(),
                text::UNAVAILABLE.english(None)
            );
        }
        assert!(
            rig.said
                .of(&POLKIT_AGENT_CONVERSATION_ENDED)
                .iter()
                .any(|text| text.contains(said)),
            "{script:?}: {:?}",
            rig.said.all()
        );
        dialog.cancel_button().emit_clicked();
        drained();
    }
}

fn an_answer_that_cannot_be_written_or_read_back_is_a_failure() {
    for (script, message, said) in [
        (
            Script::Deaf,
            &POLKIT_AGENT_HELPER_UNREACHED,
            "could not be written to",
        ),
        (
            Script::Reset,
            &POLKIT_AGENT_CONVERSATION_ENDED,
            "could not be read",
        ),
    ] {
        let rig = Rig::new(script);
        let _answer =
            rig.polkitd
                .begin(&rig.name, "9-a", Some(IN_SESSION), &[Identity::User(uid())]);
        let dialog = rig.asked();
        answer(&dialog, "secret");
        until("the failure shows", || dialog.error_label().is_visible());
        assert_eq!(dialog.error_label().label(), text::FAILED.english(None));
        until("the journal says why", || {
            rig.said.of(message).iter().any(|text| text.contains(said))
        });
        until("the conversation is tried again", || {
            rig.helper.heard().len() >= 2
        });
        dialog.cancel_button().emit_clicked();
        drained();
    }
}

fn another_identity_chosen_is_asked_for_from_the_start() {
    let rig = Rig::new(Script::Waiting);
    let reply = rig.polkitd.begin(
        &rig.name,
        "10-a",
        Some(IN_SESSION),
        &[
            Identity::User(0),
            Identity::Group(27),
            Identity::User(uid()),
        ],
    );
    let dialog = rig.asked();
    // GNOME Shell's choice: the person's own account first.
    assert!(dialog.identity_list().is_visible());
    assert!(!dialog.person_label().is_visible());
    assert_eq!(dialog.identity_list().selected(), 1);
    assert_eq!(dialog.avatar().text().as_deref(), Some("Ada Lovelace"));
    crate::pictured(&dialog, "identities", "window");
    dialog.identity_list().set_selected(0);
    assert_eq!(
        dialog.avatar().text().as_deref(),
        Some(text::ADMINISTRATOR.english(None))
    );
    until("the helper is asked for root", || {
        rig.helper
            .heard()
            .iter()
            .any(|heard| heard.account == "root")
    });
    until("the first conversation is closed", || {
        rig.helper.heard()[0].closed
    });
    let dialog = rig.asked();
    answer(&dialog, "root's");
    until("root's answer is heard", || {
        rig.helper
            .heard()
            .iter()
            .any(|heard| heard.account == "root" && heard.answers == ["root's"])
    });
    // An answer given, and another identity chosen before it is written: the
    // conversation it was for is closed, and its failure is not the new
    // one's.
    dialog.identity_list().set_selected(1);
    let dialog = rig.asked();
    answer(&dialog, "too late");
    dialog.identity_list().set_selected(0);
    until("the answer to the closed conversation is said lost", || {
        !rig.said.of(&POLKIT_AGENT_HELPER_UNREACHED).is_empty()
    });
    let dialog = rig.asked();
    assert!(
        !dialog.error_label().is_visible(),
        "no failure of the new one's"
    );
    assert_eq!(
        dialog.avatar().text().as_deref(),
        Some(text::ADMINISTRATOR.english(None))
    );
    dialog.cancel_button().emit_clicked();
    assert_eq!(
        answered("polkitd is answered", &reply),
        Err(interface::CANCELLED.to_owned())
    );
}

fn an_answer_the_helper_would_cut_is_not_written() {
    let rig = Rig::new(Script::Waiting);
    let reply = rig.polkitd.begin(
        &rig.name,
        "11-a",
        Some(IN_SESSION),
        &[Identity::User(uid())],
    );
    let dialog = rig.asked();
    answer(&dialog, &"x".repeat(511));
    assert!(dialog.error_label().is_visible());
    assert_eq!(dialog.error_label().label(), text::UNSENDABLE.english(None));
    assert!(dialog.entry().is_sensitive(), "the person may type another");
    // An answer while the helper judges the last one is not written: the
    // entry forced open, as no person can.
    answer(&dialog, "first");
    dialog.entry().set_sensitive(true);
    answer(&dialog, "second");
    until("the first answer is heard", || {
        rig.helper
            .heard()
            .first()
            .is_some_and(|heard| !heard.answers.is_empty())
    });
    drained();
    assert_eq!(rig.helper.heard()[0].answers, ["first"]);
    dialog.cancel_button().emit_clicked();
    assert!(answered("polkitd is answered", &reply).is_err());
}

fn a_request_withdrawn_before_the_helper_answers_closes_its_connection() {
    let rig = Rig::new(Script::Waiting);
    let reply = rig.polkitd.begin(
        &rig.name,
        "12-a",
        Some(IN_SESSION),
        &[Identity::User(uid())],
    );
    // Withdrawn in the iteration that began it, before the connection to
    // the helper is made: nothing dispatched after the request is shown.
    until_undrained("the request is shown", || rig.agent.shown().is_some());
    if let Some(shown) = rig.agent.shown() {
        shown.withdraw();
    }
    assert_eq!(
        answered("polkitd is answered", &reply),
        Err(interface::CANCELLED.to_owned())
    );
    until("the helper sees the connection closed", || {
        rig.helper.heard().first().is_some_and(|heard| heard.closed)
    });
    assert_eq!(rig.helper.heard()[0].answers, Vec::<String>::new());
}

fn a_process_of_the_person_s_manager_is_asked_for_in_the_display_session() {
    let rig = Rig::new(RIGHT);
    let reply = rig.polkitd.begin(
        &rig.name,
        "13-a",
        Some(IN_MANAGER),
        &[Identity::User(uid())],
    );
    let dialog = rig.asked();
    answer(&dialog, "correct horse");
    assert_eq!(answered("polkitd is answered", &reply), Ok(()));
}

fn unregistering_withdraws_every_request() {
    let rig = Rig::new(Script::Waiting);
    let first = rig.polkitd.begin(
        &rig.name,
        "14-a",
        Some(IN_SESSION),
        &[Identity::User(uid())],
    );
    rig.shown();
    let second = rig.polkitd.begin(
        &rig.name,
        "14-b",
        Some(IN_SESSION),
        &[Identity::User(uid())],
    );
    until("the second waits", || rig.agent.waiting() == 1);
    rig.polkitd.refusing.set(true);
    let agent = rig.agent.clone();
    assert!(
        crate::completed(
            "the agent unregisters",
            async move { agent.unregister().await }
        )
        .is_err()
    );
    rig.polkitd.refusing.set(false);
    assert_eq!(
        answered("the first is answered", &first),
        Err(interface::CANCELLED.to_owned())
    );
    assert_eq!(
        answered("the second is answered", &second),
        Err(interface::CANCELLED.to_owned())
    );
}

fn a_registration_polkitd_refuses_serves_nothing() {
    let rig = Rig::new(RIGHT);
    // A second registration of the same object on the same connection is
    // refused by GDBus before polkitd is asked.
    let again = atomos_polkit_agent::agent::Agent::new(
        rig.agent_connection(),
        atomos_polkit_agent::session::Session::of(&rig.world.places(), uid(), std::process::id())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        rig.settings(),
    );
    let registering = again.clone();
    let refused = crate::completed("the second registers", async move {
        registering.register().await
    });
    assert!(
        matches!(refused, Err(atomos_polkit_agent::agent::Error::Unserved(_))),
        "{refused:?}"
    );
    // polkitd refusing: the interface is withdrawn again.
    rig.polkitd.refusing.set(true);
    let refused_agent = atomos_polkit_agent::agent::Agent::new(
        fakes::connection(),
        atomos_polkit_agent::session::Session::of(&rig.world.places(), uid(), std::process::id())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        rig.settings(),
    );
    let registering = refused_agent.clone();
    let refused = crate::completed("the third registers", async move {
        registering.register().await
    });
    rig.polkitd.refusing.set(false);
    assert!(
        matches!(refused, Err(atomos_polkit_agent::agent::Error::Refused(_))),
        "{refused:?}"
    );
}

fn a_polkitd_restarted_is_registered_with_again() {
    let rig = Rig::new(Script::Waiting);
    let lost: Rc<RefCell<Vec<String>>> = Rc::default();
    let kept = lost.clone();
    // Followed twice: the second watch replaces the first.
    rig.agent.follow(|_| ());
    rig.agent
        .follow(move |error| kept.borrow_mut().push(atomos_error::said(&error)));
    let reply = rig.polkitd.begin(
        &rig.name,
        "13-a",
        Some(IN_SESSION),
        &[Identity::User(uid())],
    );
    rig.asked();
    // polkitd leaves: its request ends, withdrawn.
    rig.polkitd.release();
    assert_eq!(
        answered("the request of the polkitd gone", &reply),
        Err(interface::CANCELLED.to_owned())
    );
    assert!(
        !rig.said.of(&POLKIT_AGENT_AUTHORITY_LEFT).is_empty(),
        "{:?}",
        rig.said.all()
    );
    // Another polkitd takes the name: the agent registers with it, and
    // answers it alone.
    let again = Polkitd::start();
    until("the agent registers with the new polkitd", || {
        again.registered.borrow().len() == 1
    });
    let reply = again.begin(
        &rig.name,
        "13-b",
        Some(IN_SESSION),
        &[Identity::User(uid())],
    );
    let dialog = rig.asked();
    let stale = rig.polkitd.begin(
        &rig.name,
        "13-c",
        Some(IN_SESSION),
        &[Identity::User(uid())],
    );
    assert_eq!(
        answered("the polkitd gone asks", &stale),
        Err(interface::FAILED.to_owned())
    );
    dialog.cancel_button().emit_clicked();
    assert_eq!(
        answered("the new polkitd is answered", &reply),
        Err(interface::CANCELLED.to_owned())
    );
    // A third that refuses the agent: the program is told.
    again.release();
    let refusing = Polkitd::start();
    refusing.refusing.set(true);
    until("the refusal is told", || lost.borrow().len() == 1);
    assert!(
        lost.borrow()[0].contains("polkitd did not take the agent's registration"),
        "{:?}",
        lost.borrow()
    );
    assert!(lost.borrow().iter().all(|said| !said.contains("13-")));
}

/// polkitd's departure, seen by an agent that watches polkitd's name but
/// is registered with no polkitd:
/// it has no request to end, and says nothing -- "its requests end" would
/// be untrue. The oracle is the agent's journal and the registrations the
/// next polkitd records.
fn a_polkitd_the_agent_is_not_registered_with_leaves_unsaid() {
    let rig = Rig::new(RIGHT);
    // A second agent follows a polkitd that refuses it: the watch's first
    // word is the name's owner, which the agent registers with, refused.
    rig.polkitd.refusing.set(true);
    let follower = atomos_polkit_agent::agent::Agent::new(
        fakes::connection(),
        atomos_polkit_agent::session::Session::of(&rig.world.places(), uid(), std::process::id())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        rig.settings(),
    );
    let lost: Rc<RefCell<Vec<String>>> = Rc::default();
    let kept = lost.clone();
    follower.follow(move |error| kept.borrow_mut().push(atomos_error::said(&error)));
    until("the refusal is told", || lost.borrow().len() == 1);
    rig.polkitd.refusing.set(false);
    // The polkitd that refused leaves, and another takes its name. The
    // watch is told each change of the name's owner in the order the bus
    // made them, so once the follower is registered with the next, the
    // departure before it was heard -- with no registration.
    rig.polkitd.release();
    let next = Polkitd::start();
    until("the follower registers with the next polkitd", || {
        rig.said.of(&POLKIT_AGENT_REGISTERED).len() == 2
    });
    assert_eq!(next.registered.borrow().len(), 1);
    assert!(
        rig.said.of(&POLKIT_AGENT_AUTHORITY_LEFT).is_empty(),
        "{:?}",
        rig.said.all()
    );
    assert_eq!(lost.borrow().len(), 1, "{:?}", lost.borrow());
    let unregistering = follower.clone();
    assert!(
        crate::completed("the follower unregisters", async move {
            unregistering.unregister().await
        })
        .is_ok()
    );
}

fn the_parts_say_what_they_are_and_never_a_cookie() {
    let rig = Rig::new(Script::Waiting);
    let reply = rig.polkitd.begin(
        &rig.name,
        "14-secret-cookie",
        Some(IN_SESSION),
        &[Identity::User(uid())],
    );
    let shown = rig.shown();
    let handlers = Handlers::default();
    for (said, kind) in [
        (format!("{:?}", rig.settings()), "Settings"),
        (format!("{:?}", rig.agent), "Agent"),
        (format!("{shown:?}"), "Authentication"),
        (format!("{handlers:?}"), "Handlers"),
    ] {
        assert!(said.starts_with(kind), "{said}");
        assert!(!said.contains("14-secret-cookie"), "{said}");
    }
    shown.withdraw();
    assert_eq!(
        answered("polkitd is answered", &reply),
        Err(interface::CANCELLED.to_owned())
    );
}

fn an_outcome_asked_after_the_end_is_had_at_once() {
    let world = fakes::World::new();
    let said = fakes::Said::default();
    let request = Request::judged(
        "org.example.action".to_owned(),
        "Authentication is required".to_owned(),
        String::new(),
        vec![(SUBJECT_PID.to_owned(), IN_SESSION.to_string())],
        "16-a".to_owned(),
        &[Some(uid())],
    )
    .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    let person = AccountIdentity {
        uid: uid(),
        account: fakes::PERSON.to_owned(),
        name: "Ada Lovelace".to_owned(),
    };
    let authentication =
        Authentication::start(request, vec![person], 0, world.socket(), said.journal());
    // Withdrawn before anyone asks how it ended, and before the helper is
    // reached: it ends withdrawn, shown to nobody.
    authentication.withdraw();
    let outcome = crate::completed("the outcome", authentication.outcome());
    assert_eq!(outcome, Outcome::Withdrawn);
    assert!(
        !authentication.dialog().is_mapped(),
        "the dialog was never shown"
    );
}
