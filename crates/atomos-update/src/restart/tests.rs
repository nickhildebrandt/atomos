// SPDX-License-Identifier: Apache-2.0

//! The restart's decision against its specification: fleet-management-
//! complete §4.2.1, the owner's fleet question 5 (a person's postponement
//! within the deadline, a server's window, an exploited finding overriding
//! it, a warning 15 minutes ahead) and Q-585 (a PIN machine never restarts
//! unattended).

#![cfg(test)]

use atomos_maintenance::Maintenance;
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};
use proptest::prelude::*;

use super::{Decision, Facts, Inhibitors, Policy, Restarts, Unlock, WARNING, decided, restarts};
use crate::deadline::{Deadline, Urgency};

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
fn deadline(urgency: Urgency) -> Deadline {
    Deadline {
        at: instant("2027-01-04T12:00:00Z"),
        urgency,
    }
}

/// Facts at `now` under `policy`, nobody there, nothing held, nobody warned.
fn facts<'a>(now: Timestamp, policy: &'a Policy, zone: &'a TimeZone) -> Facts<'a> {
    Facts {
        now,
        deadline: deadline(Urgency::Ordinary),
        policy,
        zone,
        unlock: Unlock::Unattended,
        person: false,
        inhibited: false,
        warned: None,
    }
}

#[test]
fn the_settings_line_reads_back_as_written() {
    // Technique: round trip over the line's three forms, and a refusal.
    for text in ["session", "any", "weekdays 02:00-04:00, sat 22:00-02:00"] {
        assert_eq!(Policy::read(text).expect("read").to_string(), text);
    }
    assert_eq!(Policy::read("sometimes"), None);
}

#[test]
fn each_kind_of_machine_restarts_as_its_facts_decide() {
    // Technique: partition over the machine's facts -- no desktop; a
    // desktop with a person there; a desktop with nobody; a PIN at every
    // start, with and without a session -- with §4.2.1 and Q-585 as the
    // oracle, a day before the deadline.
    let utc = TimeZone::UTC;
    let now = instant("2027-01-03T12:00:00Z");
    let session = Policy::Session;
    let any = Policy::Windows(Maintenance::Any);
    let night = Policy::Windows("daily 02:00-04:00".parse().expect("read"));
    // No desktop: at once where any, at the window's opening otherwise.
    assert_eq!(
        decided(&facts(now, &any, &utc)),
        Decision::Restart(Inhibitors::Honoured)
    );
    assert_eq!(
        decided(&facts(now, &night, &utc)),
        Decision::Wait(Some(instant("2027-01-04T02:00:00Z")))
    );
    // A desktop and nobody there: at once.
    assert_eq!(
        decided(&facts(now, &session, &utc)),
        Decision::Restart(Inhibitors::Honoured)
    );
    // A desktop and a person: warned, fifteen minutes ahead.
    let person = Facts {
        person: true,
        ..facts(now, &session, &utc)
    };
    assert_eq!(decided(&person), Decision::Warn(after(now, 900)));
    // A PIN at every start and nobody there: never, whatever the policy,
    // the deadline passed or not.
    for policy in [&session, &any, &night] {
        for at in [now, after(deadline(Urgency::Ordinary).at, 1)] {
            let pin = Facts {
                unlock: Unlock::Pin,
                ..facts(at, policy, &utc)
            };
            assert_eq!(decided(&pin), Decision::Wait(None), "{policy}");
        }
    }
    // A PIN and a person's session: as a person in front of a desktop; a
    // machine without one waits for whoever starts it, an administrator
    // logged in remotely or not.
    for (policy, decision) in [
        (&session, Decision::Warn(after(now, 900))),
        (&any, Decision::Wait(None)),
        (&night, Decision::Wait(None)),
    ] {
        let pin = Facts {
            unlock: Unlock::Pin,
            person: true,
            ..facts(now, policy, &utc)
        };
        assert_eq!(decided(&pin), decision, "{policy}");
    }
}

#[test]
fn at_the_deadline_every_inhibitor_is_overridden_and_a_second_before_it_none() {
    // Technique: boundary values -- one second before the deadline, at it,
    // one second after -- with a block inhibitor held; oracle: the deadline
    // is the outer bound of every allowed wait (fleet question 5).
    let utc = TimeZone::UTC;
    let session = Policy::Session;
    let any = Policy::Windows(Maintenance::Any);
    let at = deadline(Urgency::Ordinary).at;
    for policy in [&session, &any] {
        let held = |now| Facts {
            inhibited: true,
            ..facts(now, policy, &utc)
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
        ..facts(now, &session, &utc)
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
fn a_person_warned_is_restarted_a_quarter_of_an_hour_later_unless_an_inhibitor_postpones_it() {
    // Technique: state transitions of the one warning -- said, due, held by
    // an inhibitor until the deadline, never said again -- and a warning
    // said near the deadline, whose quarter of an hour runs past it; oracle:
    // §4.2.1, fleet question 5 and the coordinator's ruling of 2026-12-24 (a
    // warning runs once; a person always gets its fifteen minutes).
    let utc = TimeZone::UTC;
    let session = Policy::Session;
    let at = deadline(Urgency::Ordinary).at;
    let warned = instant("2027-01-03T12:00:00Z");
    let person = |now, inhibited| Facts {
        person: true,
        inhibited,
        warned: Some(warned),
        ..facts(now, &session, &utc)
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

#[test]
fn an_exploited_version_outside_its_windows_restarts_at_its_deadline_and_an_ordinary_one_waits() {
    // Technique: decision table over the urgency and whether the deadline
    // lies before the next window; oracle: fleet question 5 -- the window
    // is overridden by an exploited finding alone.
    let utc = TimeZone::UTC;
    // Windows on Saturdays alone: the next opens 2027-01-09, after the
    // deadline of Monday 2027-01-04.
    let saturday = Policy::Windows("sat 02:00-04:00".parse().expect("read"));
    let now = instant("2027-01-03T12:00:00Z");
    let of = |urgency, now| Facts {
        deadline: deadline(urgency),
        ..facts(now, &saturday, &utc)
    };
    let at = deadline(Urgency::Exploited).at;
    assert_eq!(
        decided(&of(Urgency::Exploited, now)),
        Decision::Wait(Some(at))
    );
    assert_eq!(
        decided(&of(Urgency::Exploited, at)),
        Decision::Restart(Inhibitors::Overridden)
    );
    let window = instant("2027-01-09T02:00:00Z");
    assert_eq!(
        decided(&of(Urgency::Ordinary, now)),
        Decision::Wait(Some(window))
    );
    assert_eq!(
        decided(&of(Urgency::Ordinary, at)),
        Decision::Wait(Some(window))
    );
    // Past the deadline, the window's restart overrides an inhibitor.
    let held = Facts {
        inhibited: true,
        ..of(Urgency::Ordinary, window)
    };
    assert_eq!(decided(&held), Decision::Restart(Inhibitors::Overridden));
}

#[test]
fn the_report_s_restart_is_the_moment_the_decision_restarts_at_or_a_person_s() {
    // Requirement: M9.63 reading 5 -- the machine's report says when it
    // restarts. Technique: equivalence partitioning over the policy and the
    // urgency, a day before the deadline and past it; oracle: the decision
    // itself, decided at the moment the report names (fleet question 5).
    let utc = TimeZone::UTC;
    let now = instant("2027-01-03T12:00:00Z");
    let night = Policy::Windows("daily 02:00-04:00".parse().expect("read"));
    let window = instant("2027-01-04T02:00:00Z");
    assert_eq!(
        restarts(&night, &utc, deadline(Urgency::Ordinary), now),
        Restarts::At(window)
    );
    assert_eq!(
        decided(&facts(window, &night, &utc)),
        Decision::Restart(Inhibitors::Honoured)
    );
    // An exploited version's deadline before the window, and past it.
    let saturday = Policy::Windows("sat 02:00-04:00".parse().expect("read"));
    let at = deadline(Urgency::Exploited).at;
    assert_eq!(
        restarts(&saturday, &utc, deadline(Urgency::Exploited), now),
        Restarts::At(at)
    );
    let late = after(at, 3_600);
    assert_eq!(
        restarts(&saturday, &utc, deadline(Urgency::Exploited), late),
        Restarts::At(late)
    );
    assert_eq!(
        restarts(&Policy::Session, &utc, deadline(Urgency::Ordinary), now),
        Restarts::Session
    );
}

/// When a machine without a desktop restarts, deciding at each moment its
/// decision names from `from` on, nothing held: the oracle's run of the
/// decision as the program runs it.
fn restarted(policy: &Policy, zone: &TimeZone, deadline: Deadline, from: Timestamp) -> Timestamp {
    let mut now = from;
    for _ in 0..16 {
        let facts = Facts {
            deadline,
            ..facts(now, policy, zone)
        };
        match decided(&facts) {
            Decision::Restart(_) => return now,
            Decision::Wait(Some(at)) => now = at,
            decision => panic!("{decision:?} without a person"),
        }
    }
    panic!("no restart from {from}")
}

/// A maintenance of one to three windows, as the crate spells them.
fn windows() -> impl Strategy<Value = Maintenance> {
    proptest::collection::vec(
        (
            proptest::sample::select(vec![
                "daily", "weekdays", "weekends", "sat", "tue-thu", "sun-mon",
            ]),
            0..24_u8,
            0..60_u8,
            1..600_u16,
        ),
        1..3,
    )
    .prop_map(|windows| {
        let text: Vec<String> = windows
            .into_iter()
            .map(|(days, hour, minute, length)| {
                let closes = (u16::from(hour) * 60 + u16::from(minute) + length) % 1440;
                format!(
                    "{days} {hour:02}:{minute:02}-{:02}:{:02}",
                    closes / 60,
                    closes % 60
                )
            })
            .collect();
        text.join(", ").parse().expect("written as it reads")
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_machine_without_a_desktop_restarts_in_a_window_and_an_exploited_version_no_later_than_its_deadline(
        maintenance in windows(),
        zone in proptest::sample::select(vec!["Europe/Berlin", "America/New_York", "Australia/Lord_Howe", "Asia/Kolkata", "America/Santiago", "UTC"]),
        start in 1_735_689_600_i64..1_924_992_000,
        days in 0_i64..10,
        exploited in any::<bool>(),
    ) {
        // Technique: property over windows, zones with daylight-saving
        // changes (Lord Howe's half hour among them), moments of 2025 to
        // 2030 and both urgencies; oracle: fleet question 5 -- in a window,
        // never before the version is written, and an exploited one by its
        // deadline. The first moment in a window is
        // [`Maintenance::opening`]'s, which atomos-maintenance proves against
        // the window's definition in civil time, the first such moment by
        // every minute before it.
        let zone = TimeZone::get(zone).expect("a zone");
        let from = Timestamp::from_second(start).expect("in range");
        let urgency = if exploited { Urgency::Exploited } else { Urgency::Ordinary };
        let deadline = Deadline { at: after(from, days * 86_400), urgency };
        let policy = Policy::Windows(maintenance.clone());
        let at = restarted(&policy, &zone, deadline, from);
        prop_assert!(at >= from);
        let opening = maintenance.opening(at, &zone);
        match urgency {
            Urgency::Exploited => {
                prop_assert!(at <= deadline.at);
                prop_assert!(opening == at || at == deadline.at);
            }
            Urgency::Ordinary => prop_assert_eq!(opening, at),
        }
        // It restarts at the first such moment: nothing earlier was due.
        let first = maintenance.opening(from, &zone);
        let expected = if exploited { first.min(deadline.at.max(from)) } else { first };
        prop_assert_eq!(at, expected);
    }

    #[test]
    fn a_person_is_never_restarted_sooner_than_a_quarter_of_an_hour_after_the_warning_nor_held_past_it_and_the_deadline(
        warned_before in proptest::option::of(-86_400_i64..86_400),
        now_before in -86_400_i64..86_400,
        inhibited in any::<bool>(),
    ) {
        // Technique: property over the moment -- a day either side of the
        // deadline -- the warning and the inhibitor; oracle: §4.2.1 and the
        // coordinator's ruling of 2026-12-24 -- without exception, a restart
        // only a quarter of an hour after the one warning, over every
        // inhibitor only from the deadline on, and always once both the
        // deadline and the quarter of an hour have come.
        let utc = TimeZone::UTC;
        let session = Policy::Session;
        let at = deadline(Urgency::Ordinary).at;
        let now = after(at, -now_before);
        let warned = warned_before.map(|before| after(at, -before)).filter(|warned| *warned <= now);
        let facts = Facts {
            person: true,
            inhibited,
            warned,
            ..facts(now, &session, &utc)
        };
        let decision = decided(&facts);
        match decision {
            Decision::Restart(inhibitors) => {
                let warned = warned.expect("warned before a restart");
                prop_assert!(now >= after(warned, WARNING.as_secs()));
                prop_assert_eq!(inhibitors == Inhibitors::Overridden, now >= at);
                prop_assert!(!inhibited || now >= at);
            }
            Decision::Warn(restart) => {
                prop_assert_eq!(warned, None);
                prop_assert_eq!(restart, after(now, WARNING.as_secs()));
            }
            Decision::Wait(until) => {
                prop_assert!(until.is_some_and(|until| until > now));
            }
        }
        if let Some(warned) = warned
            && now >= at.max(after(warned, WARNING.as_secs()))
        {
            prop_assert_eq!(decision, Decision::Restart(Inhibitors::Overridden));
        }
    }
}
