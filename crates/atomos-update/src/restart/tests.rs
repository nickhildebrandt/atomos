// SPDX-License-Identifier: Apache-2.0

//! The restart's decision against its specification: fleet-management-
//! complete §4.2.1 (a warning 15 minutes ahead), the owner's fleet question
//! 5 (a person's postponement, within the deadline) and D-20261229-2152-4
//! (a deadline only for a version marked security-critical).

#![cfg(test)]

use jiff::{SignedDuration, Timestamp};
use proptest::prelude::*;

use super::{Decision, Facts, Inhibitors, Policy, WARNING, decided};
use crate::deadline::Deadline;

/// The instant `text`, RFC 3339.
fn instant(text: &str) -> Timestamp {
    text.parse().expect("an instant")
}

/// `seconds` after `at`.
fn after(at: Timestamp, seconds: i64) -> Timestamp {
    at.checked_add(SignedDuration::from_secs(seconds))
        .expect("in range")
}

/// The deadline of the tests: Monday 2027-01-04, 12:00 UTC.
fn deadline() -> Deadline {
    Deadline {
        at: instant("2027-01-04T12:00:00Z"),
    }
}

/// Facts at `now` under `policy`, of a version with the tests' deadline,
/// nobody there, nothing held, nobody warned.
fn facts(now: Timestamp, policy: Policy) -> Facts {
    Facts {
        now,
        deadline: Some(deadline()),
        policy,
        person: false,
        inhibited: false,
        warned: None,
    }
}

#[test]
fn the_settings_line_reads_back_as_written() {
    // Technique: round trip over the line's two forms, and refusals of
    // what it once was and of any other spelling.
    for text in ["session", "unattended"] {
        assert_eq!(Policy::read(text).expect("read").to_string(), text);
    }
    for refused in ["sometimes", "any", "daily 02:00-04:00", "Session", ""] {
        assert_eq!(Policy::read(refused), None, "{refused}");
    }
}

#[test]
fn each_kind_of_machine_restarts_as_its_facts_decide() {
    // Technique: partition over the machine's facts -- no desktop, a
    // person in front of it or not; a desktop with a person; a desktop
    // with nobody -- with §4.2.1 as the oracle, a day before the deadline
    // and for a version of none.
    let now = instant("2027-01-03T12:00:00Z");
    for deadline in [Some(deadline()), None] {
        let of = |policy, person| Facts {
            deadline,
            person,
            ..facts(now, policy)
        };
        // No desktop: at once, whoever is logged in -- nobody to warn.
        for person in [false, true] {
            assert_eq!(
                decided(&of(Policy::Unattended, person)),
                Decision::Restart(Inhibitors::Honoured)
            );
        }
        // A desktop and nobody there: at once.
        assert_eq!(
            decided(&of(Policy::Session, false)),
            Decision::Restart(Inhibitors::Honoured)
        );
        // A desktop and a person: warned, fifteen minutes ahead.
        assert_eq!(
            decided(&of(Policy::Session, true)),
            Decision::Warn(after(now, 900))
        );
    }
}

#[test]
fn at_the_deadline_every_inhibitor_is_overridden_and_a_second_before_it_none() {
    // Technique: boundary values -- one second before the deadline, at it,
    // one second after -- with a block inhibitor held; oracle: the deadline
    // is the outer bound of every allowed wait (fleet question 5).
    let at = deadline().at;
    for policy in [Policy::Session, Policy::Unattended] {
        let held = |now| Facts {
            inhibited: true,
            ..facts(now, policy)
        };
        assert_eq!(decided(&held(after(at, -1))), Decision::Wait(Some(at)));
        assert_eq!(
            decided(&held(at)),
            Decision::Restart(Inhibitors::Overridden)
        );
        assert_eq!(
            decided(&held(after(at, 1))),
            Decision::Restart(Inhibitors::Overridden)
        );
    }
    // In front of a person, the same, the warning said a quarter of an hour
    // before the deadline and never earlier while the inhibitor is held.
    let person = |now, warned| Facts {
        person: true,
        inhibited: true,
        warned,
        ..facts(now, Policy::Session)
    };
    let last = after(at, -900);
    assert_eq!(
        decided(&person(after(last, -1), None)),
        Decision::Wait(Some(last))
    );
    assert_eq!(decided(&person(last, None)), Decision::Warn(at));
    assert_eq!(
        decided(&person(after(at, -1), Some(last))),
        Decision::Wait(Some(at))
    );
    assert_eq!(
        decided(&person(at, Some(last))),
        Decision::Restart(Inhibitors::Overridden)
    );
    // Unwarned at the deadline -- the version came late -- warned first: a
    // quarter of an hour, then over every inhibitor (the coordinator's
    // ruling of 2026-12-24).
    assert_eq!(decided(&person(at, None)), Decision::Warn(after(at, 900)));
    assert_eq!(
        decided(&person(after(at, 899), Some(at))),
        Decision::Wait(Some(after(at, 900)))
    );
    assert_eq!(
        decided(&person(after(at, 900), Some(at))),
        Decision::Restart(Inhibitors::Overridden)
    );
}

#[test]
fn a_version_of_no_deadline_is_held_by_an_inhibitor_for_as_long_as_it_is_held() {
    // Requirement: D-20261229-2152-4 -- only a version marked
    // security-critical enforces its restart; any other waits for the
    // machine's next restart, which an inhibitor holds. Technique: state
    // transitions of the inhibitor, with and without a person, a year on;
    // oracle: the decision waits for a change alone, and restarts once the
    // inhibitor is let go -- after the warning, where a person is there.
    let now = instant("2028-01-04T12:00:00Z");
    let unhurried = |policy, person, inhibited, warned| Facts {
        deadline: None,
        person,
        inhibited,
        warned,
        ..facts(now, policy)
    };
    for policy in [Policy::Session, Policy::Unattended] {
        assert_eq!(
            decided(&unhurried(policy, false, true, None)),
            Decision::Wait(None)
        );
        assert_eq!(
            decided(&unhurried(policy, false, false, None)),
            Decision::Restart(Inhibitors::Honoured)
        );
    }
    // A person: not warned while it is held, warned once it is let go,
    // held again after the warning without a second one.
    assert_eq!(
        decided(&unhurried(Policy::Session, true, true, None)),
        Decision::Wait(None)
    );
    assert_eq!(
        decided(&unhurried(Policy::Session, true, false, None)),
        Decision::Warn(after(now, 900))
    );
    let warned = Some(after(now, -900));
    assert_eq!(
        decided(&unhurried(Policy::Session, true, true, warned)),
        Decision::Wait(None)
    );
    assert_eq!(
        decided(&unhurried(Policy::Session, true, false, warned)),
        Decision::Restart(Inhibitors::Honoured)
    );
}

#[test]
fn a_person_warned_is_restarted_a_quarter_of_an_hour_later_unless_an_inhibitor_postpones_it() {
    // Technique: state transitions of the one warning -- said, due, held by
    // an inhibitor until the deadline, never said again -- and a warning
    // said near the deadline, whose quarter of an hour runs past it; oracle:
    // §4.2.1, fleet question 5 and the coordinator's ruling of 2026-12-24 (a
    // warning runs once; a person always gets its fifteen minutes).
    let at = deadline().at;
    let warned = instant("2027-01-03T12:00:00Z");
    let person = |now, inhibited| Facts {
        person: true,
        inhibited,
        warned: Some(warned),
        ..facts(now, Policy::Session)
    };
    let due = after(warned, 900);
    assert_eq!(
        decided(&person(after(due, -1), false)),
        Decision::Wait(Some(due))
    );
    assert_eq!(
        decided(&person(due, false)),
        Decision::Restart(Inhibitors::Honoured)
    );
    // An inhibitor holds it until the deadline, the warning standing: no
    // second one is said, and the deadline overrides it.
    assert_eq!(decided(&person(due, true)), Decision::Wait(Some(at)));
    assert_eq!(
        decided(&person(after(at, -1), true)),
        Decision::Wait(Some(at))
    );
    assert_eq!(
        decided(&person(at, true)),
        Decision::Restart(Inhibitors::Overridden)
    );
    // A warning near the deadline is of a restart a quarter of an hour
    // later, past the deadline, over every inhibitor then.
    let near = Facts {
        warned: None,
        ..person(after(at, -60), false)
    };
    assert_eq!(decided(&near), Decision::Warn(after(at, 840)));
    let late = Facts {
        warned: Some(after(at, -60)),
        ..person(after(at, 840), true)
    };
    assert_eq!(decided(&late), Decision::Restart(Inhibitors::Overridden));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_person_is_never_restarted_sooner_than_a_quarter_of_an_hour_after_the_warning_nor_held_past_it_and_the_deadline(
        warned_before in proptest::option::of(-86_400_i64..86_400),
        now_before in -86_400_i64..86_400,
        inhibited in any::<bool>(),
        security_critical in any::<bool>(),
    ) {
        // Technique: property over the moment -- a day either side of the
        // deadline -- the warning, the inhibitor and whether the version
        // has a deadline; oracle: §4.2.1, D-20261229-2152-4 and the
        // coordinator's ruling of 2026-12-24 -- without exception, a
        // restart only a quarter of an hour after the one warning, over
        // every inhibitor only from the deadline on, never over one where
        // there is none, and always once both the deadline and the quarter
        // of an hour have come.
        let at = deadline().at;
        let now = after(at, -now_before);
        let warned = warned_before.map(|before| after(at, -before)).filter(|warned| *warned <= now);
        let deadline = security_critical.then(deadline);
        let facts = Facts {
            deadline,
            person: true,
            inhibited,
            warned,
            ..facts(now, Policy::Session)
        };
        let overdue = deadline.is_some_and(|deadline| now >= deadline.at);
        let decision = decided(&facts);
        match decision {
            Decision::Restart(inhibitors) => {
                let warned = warned.expect("warned before a restart");
                prop_assert!(now >= after(warned, WARNING.as_secs()));
                prop_assert_eq!(inhibitors == Inhibitors::Overridden, overdue);
                prop_assert!(!inhibited || overdue);
            }
            Decision::Warn(restart) => {
                prop_assert_eq!(warned, None);
                prop_assert_eq!(restart, after(now, WARNING.as_secs()));
            }
            Decision::Wait(Some(until)) => prop_assert!(until > now),
            // A change alone: held, of no deadline.
            Decision::Wait(None) => prop_assert!(inhibited && deadline.is_none()),
        }
        if let Some(warned) = warned
            && overdue
            && now >= after(warned, WARNING.as_secs())
        {
            prop_assert_eq!(decision, Decision::Restart(Inhibitors::Overridden));
        }
    }
}
