// SPDX-License-Identifier: Apache-2.0

//! The moment a session is renewed (research pppoe-experience section 4.2,
//! "Choosing the moment"; Q-588's Q1, Q3 and Q4): a pure function of the
//! learnt deadline, the week's costs, what runs now, the vetoes, the
//! window and the time, asked once a minute.
//!
//! - **Nothing is renewed without a learnt deadline** (Q-588's Q3), where
//!   the configuration says `never`, or on a router pair whose master is
//!   not known to be this machine, steadily (research section 4.2).
//! - **The latest moment is the deadline less [`GUARD`]**: a running call
//!   defers the renewal up to it, and at it the session is renewed
//!   whatever runs -- never waiting for the deadline, at which the provider
//!   would cut the line anyway (Q-588's Q4).
//! - **The window's last occurrence before the latest moment** is where the
//!   renewal is made, so that a session lives as long as its deadline
//!   allows and a line is renewed as rarely as it can be: in that
//!   occurrence's last [`ROOM`], at the first minute that carries no media
//!   flow and no sustained transfer and that no veto holds. Where the
//!   provider's deadline is a day and the window daily, a session renewed
//!   in the window cannot reach the next day's window before the guard;
//!   the occurrence it began in is then the last, and the line is renewed
//!   again at its end -- an extra renewal every few days, every one of them
//!   in the window, rather than a renewal that drifts out of it.
//! - **Where no occurrence lies before the latest moment**, or the last one
//!   passed without a quiet minute, the renewal is made at the start of the
//!   last quarter of an hour of least learnt cost before the latest moment,
//!   at its first quiet minute without a veto.
//! - **The preconditions are inputs** ([`Readiness`]): a healthy line, the
//!   credentials held, no transaction pending, and on a router pair the
//!   stable master -- facts part 2's engine and the pair (roadmap M21.11)
//!   supply, never read here.
//!
//! The window is a span of the day in the machine's timezone; the moments
//! are seconds since the Unix epoch, and a [`Zone`] says which minute of
//! the week each is. [`Offset`] is a fixed one; the machine's own zone,
//! whose change of the clocks moves the window with the day, is given by
//! part 2's engine through the same trait.
//!
//! Each decision looks at most a week before the latest moment, however
//! long the deadline: the window recurs each day and the costs each week,
//! so nothing earlier can be the last occurrence or the last quarter of
//! least cost.

use std::time::Duration;

use atomos_network_plan::{Renewal, Span, Work};

use crate::renewal::activity::{SLOT_MINUTES, WEEK, Week};

/// How long before the deadline the latest renewal is (Q-588's Q4): twice
/// the deadline's [`crate::renewal::ending::TOLERANCE`], so that a deadline
/// learnt from endings a quarter of an hour apart is never reached.
pub const GUARD: Duration = Duration::from_mins(30);

/// The shortest deadline a line is renewed before: twice [`GUARD`]. A
/// shorter one would have every session renewed within minutes of its
/// start, which the provider's own cut does no worse.
pub const SHORTEST: Duration = Duration::from_hours(1);

/// The end of a window's occurrence a renewal is made in: one quarter of
/// an hour, room for a call to end.
pub const ROOM: Duration = Duration::from_mins(15);

/// Which minute of the week a moment is, in the machine's timezone.
pub trait Zone: std::fmt::Debug {
    /// The minute of the week `at`, seconds since the epoch, is: 0 is
    /// Monday 00:00.
    fn minute_of_week(&self, at: u64) -> u16;
}

/// A timezone that is a fixed offset from UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Offset {
    /// Seconds east of UTC.
    pub seconds: i32,
}

/// The epoch, 1970-01-01, was a Thursday: three days after a Monday.
const EPOCH_MINUTE_OF_WEEK: i64 = 3 * 1440;

impl Zone for Offset {
    fn minute_of_week(&self, at: u64) -> u16 {
        let local = i64::try_from(at).unwrap_or(i64::MAX) + i64::from(self.seconds);
        let minute = (local.div_euclid(60) + EPOCH_MINUTE_OF_WEEK).rem_euclid(i64::from(WEEK));
        u16::try_from(minute).unwrap_or(0)
    }
}

/// Whether the line may be renewed now, as part 2 and the pair say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Readiness {
    /// The session carries IP and its watch is answered.
    pub healthy: bool,
    /// The engine holds the account's credentials (roadmap M7.34).
    pub credentials: bool,
    /// A transaction of the reconciler's is pending.
    pub pending: bool,
    /// The machine's place in a router pair.
    pub pair: Pair,
}

/// A machine's place in a router pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pair {
    /// It is no pair's member.
    Alone,
    /// It is its pair's master, steadily.
    StableMaster,
    /// It is a member, and not known to be the steady master: it never
    /// renews (the fail-safe is the provider's own cut).
    Other,
}

/// What a renewal is asked.
#[derive(Debug, Clone, Copy)]
pub struct Situation<'a> {
    /// Now, seconds since the epoch.
    pub now: u64,
    /// When the session was confirmed, seconds since the epoch.
    pub started: u64,
    /// The deadline learnt ([`crate::renewal::deadline::Learner::deadline`]).
    pub deadline: Option<Duration>,
    /// Whether this session is left unrenewed to see the provider's cut
    /// come at the deadline ([`crate::renewal::deadline::Learner::probing`]).
    pub probe: bool,
    /// What the plan says of renewing the session.
    pub renewal: Renewal,
    /// The week's costs.
    pub week: &'a Week,
    /// The machine's timezone.
    pub zone: &'a dyn Zone,
    /// Whether the last sample carried no media flow and no sustained
    /// transfer ([`crate::renewal::activity::Sample::quiet`]).
    pub quiet: bool,
    /// The vetoes running or due now.
    pub vetoes: &'a [Work],
    /// The preconditions.
    pub readiness: Readiness,
}

/// What the scheduler decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Renew now.
    Renew(Moment),
    /// Not yet: the renewal is planned for `planned` and made no later
    /// than `latest`.
    Wait {
        /// When it is planned, seconds since the epoch.
        planned: u64,
        /// The latest moment, seconds since the epoch.
        latest: u64,
        /// Why not now.
        because: Deferred,
    },
    /// The session is not renewed.
    Never(Unrenewed),
}

/// Which moment a renewal is made at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Moment {
    /// A quiet minute in the window.
    Window,
    /// A quiet minute of the least cost, no window fitting.
    LeastCost,
    /// The latest moment, whatever runs.
    Latest,
}

/// Why a renewal waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deferred {
    /// Its moment has not come.
    Planned,
    /// A media flow or a sustained transfer runs.
    Busy,
    /// A backup, a replication or an update runs or is due.
    Vetoed(Work),
    /// The line is not healthy, its credentials are not held, or a
    /// transaction is pending.
    NotReady,
}

/// Why a session is not renewed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unrenewed {
    /// The configuration says `never`.
    Configured,
    /// No deadline is learnt: the provider does not cut the line, or has
    /// not shown that it does (Q-588's Q3).
    NoDeadline,
    /// A router pair whose master is not known to be this machine.
    NotMaster,
    /// The deadline is shorter than [`SHORTEST`].
    Short,
    /// The session is left to the provider's cut, to see the deadline still
    /// holds: one a month ([`crate::renewal::deadline::PROBE`]).
    Probing,
}

/// When the session `situation` describes is renewed.
#[must_use]
pub fn decide(situation: &Situation<'_>) -> Decision {
    let window = match situation.renewal {
        Renewal::Never => return Decision::Never(Unrenewed::Configured),
        Renewal::Within(span) => span,
        Renewal::Learnt => situation.week.window(situation.now),
    };
    let Some(deadline) = situation.deadline else {
        return Decision::Never(Unrenewed::NoDeadline);
    };
    if deadline < SHORTEST {
        return Decision::Never(Unrenewed::Short);
    }
    if situation.readiness.pair == Pair::Other {
        return Decision::Never(Unrenewed::NotMaster);
    }
    if situation.probe {
        return Decision::Never(Unrenewed::Probing);
    }
    let latest = situation
        .started
        .saturating_add(deadline.saturating_sub(GUARD).as_secs());
    let wait = |planned: u64, because: Deferred| Decision::Wait {
        planned,
        latest,
        because,
    };
    let ready = situation.readiness;
    if !ready.healthy || !ready.credentials || ready.pending {
        return wait(situation.now, Deferred::NotReady);
    }
    if situation.now >= latest {
        return Decision::Renew(Moment::Latest);
    }
    // Every occurrence found ends after now, and so does the latest moment:
    // only a moment not yet come waits for its plan.
    let (planned, moment) = match last_occurrence(situation, window, latest) {
        Some((start, end)) => (
            start.max(end.saturating_sub(ROOM.as_secs())),
            Moment::Window,
        ),
        None => (least_cost(situation, latest), Moment::LeastCost),
    };
    if situation.now < planned {
        return wait(planned, Deferred::Planned);
    }
    if let Some(work) = situation.vetoes.first() {
        return wait(planned, Deferred::Vetoed(*work));
    }
    if !situation.quiet {
        return wait(planned, Deferred::Busy);
    }
    Decision::Renew(moment)
}

/// The seconds of two days and of a week.
const TWO_DAYS: u64 = 2 * 86_400;
const WEEK_SECONDS: u64 = 7 * 86_400;

/// The minutes from now, or from `back` before `latest` where that is
/// later, up to `latest`, each with the minute of the week it is in the
/// zone.
fn minutes(situation: &Situation<'_>, back: u64, latest: u64) -> impl Iterator<Item = (u64, u16)> {
    let zone = situation.zone;
    let from = situation.now.max(latest.saturating_sub(back));
    let first = from - from % 60;
    (first..latest)
        .step_by(60)
        .map(move |at| (at, zone.minute_of_week(at)))
}

/// The last run of minutes in `window` from now until `latest`: its start
/// and its end, seconds since the epoch. A window recurs each day, so two
/// days before `latest` hold it, whatever the clocks did.
fn last_occurrence(situation: &Situation<'_>, window: Span, latest: u64) -> Option<(u64, u64)> {
    let mut last: Option<(u64, u64)> = None;
    for (at, minute) in minutes(situation, TWO_DAYS, latest) {
        if !window.holds(minute % atomos_network_plan::DAY) {
            continue;
        }
        let end = (at + 60).min(latest);
        last = Some(match last {
            Some((start, previous)) if previous == at => (start, end),
            _ => (at, end),
        });
    }
    // An occurrence under way began before now: its start, found back to
    // at most a day before.
    last.map(|(start, end)| {
        let began = (1..=u64::from(atomos_network_plan::DAY))
            .map(|back| start.saturating_sub(back * 60))
            .take_while(|at| {
                window.holds(situation.zone.minute_of_week(*at) % atomos_network_plan::DAY)
            })
            .last()
            .unwrap_or(start);
        (began, end)
    })
}

/// The start of the last quarter of an hour of least learnt cost from now
/// until `latest`, seconds since the epoch: of the week before `latest` at
/// most, as the costs recur each week.
fn least_cost(situation: &Situation<'_>, latest: u64) -> u64 {
    let mut best: Option<(f64, u64)> = None;
    let mut previous_slot = None;
    for (at, minute) in minutes(situation, WEEK_SECONDS, latest) {
        let slot = minute / SLOT_MINUTES;
        if previous_slot == Some(slot) {
            continue;
        }
        previous_slot = Some(slot);
        let cost = situation.week.cost(minute);
        if best.is_none_or(|(least, _)| cost <= least) {
            best = Some((cost, at));
        }
    }
    best.map_or(situation.now, |(_, at)| at)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_network_plan::{Renewal, Span, Work};
    use atomos_testkit::floats;
    use proptest::prelude::proptest;

    use super::{
        Decision, Deferred, GUARD, Moment, Offset, Pair, Readiness, Situation, Unrenewed, Zone,
        decide,
    };
    use crate::renewal::activity::{SLOTS, Week};

    const HOUR: u64 = 3_600;
    const DAY: u64 = 86_400;
    /// Monday 2027-01-04 00:00 UTC.
    const MONDAY: u64 = 1_799_020_800;

    const READY: Readiness = Readiness {
        healthy: true,
        credentials: true,
        pending: false,
        pair: Pair::Alone,
    };

    fn night() -> Renewal {
        Renewal::Within(Span::from_word("03:00-05:00").expect("a span"))
    }

    fn situation<'a>(week: &'a Week, zone: &'a Offset, now: u64, started: u64) -> Situation<'a> {
        Situation {
            now,
            started,
            deadline: Some(Duration::from_secs(DAY)),
            probe: false,
            renewal: night(),
            week,
            zone,
            quiet: true,
            vetoes: &[],
            readiness: READY,
        }
    }

    /// Verifies: REQ-NET-806. Technique: partition. Oracle: specification (the
    /// epoch was a Thursday; an offset moves the minute).
    #[test]
    fn a_fixed_offset_says_the_minute_of_the_week() {
        assert_eq!(Offset { seconds: 0 }.minute_of_week(MONDAY), 0);
        assert_eq!(Offset { seconds: 0 }.minute_of_week(0), 3 * 1440);
        assert_eq!(Offset { seconds: 3_600 }.minute_of_week(MONDAY), 60);
        assert_eq!(Offset { seconds: -60 }.minute_of_week(MONDAY), 7 * 1440 - 1);
        assert_eq!(
            Offset { seconds: 0 }.minute_of_week(MONDAY + 7 * DAY - 1),
            7 * 1440 - 1
        );
    }

    /// Verifies: REQ-NET-806, REQ-NET-802. Technique: partition. Oracle:
    /// specification -- Q-588's Q2 `never`, Q3 no deadline no renewal, research
    /// section 4.2 the pair's fail-safe.
    #[test]
    fn never_no_deadline_and_a_pair_s_other_member_never_renew() {
        let (week, zone) = (Week::default(), Offset { seconds: 0 });
        let now = MONDAY + 3 * HOUR + 50 * 60;
        let base = situation(&week, &zone, now, MONDAY - DAY + 4 * HOUR);
        assert_eq!(
            decide(&Situation {
                renewal: Renewal::Never,
                ..base
            }),
            Decision::Never(Unrenewed::Configured)
        );
        assert_eq!(
            decide(&Situation {
                deadline: None,
                ..base
            }),
            Decision::Never(Unrenewed::NoDeadline)
        );
        assert_eq!(
            decide(&Situation {
                deadline: Some(Duration::from_secs(3_599)),
                ..base
            }),
            Decision::Never(Unrenewed::Short)
        );
        // An hour is renewed: this session, a day old, at once.
        assert_eq!(
            decide(&Situation {
                deadline: Some(Duration::from_hours(1)),
                ..base
            }),
            Decision::Renew(Moment::Latest)
        );
        assert_eq!(
            decide(&Situation {
                readiness: Readiness {
                    pair: Pair::Other,
                    ..READY
                },
                ..base
            }),
            Decision::Never(Unrenewed::NotMaster)
        );
        assert_eq!(
            decide(&Situation {
                readiness: Readiness {
                    pair: Pair::StableMaster,
                    ..READY
                },
                ..base
            }),
            decide(&base)
        );
    }

    /// Verifies: REQ-NET-806. Technique: boundary. Oracle: specification -- the
    /// last quarter of the window's occurrence, busy to its end, defers the
    /// renewal; once the window has passed, the quarter of least cost before the
    /// latest moment is planned, and at the latest it is renewed whatever runs.
    #[test]
    fn a_last_quarter_busy_to_the_window_s_end_falls_to_the_least_cost() {
        let (week, zone) = (Week::default(), Offset { seconds: 0 });
        // Started Sunday 06:30: the latest moment is Monday 06:00, after the
        // window's end at 05:00.
        let started = MONDAY - DAY + 6 * HOUR + 30 * 60;
        let latest = MONDAY + 6 * HOUR;
        let busy = |now: u64| {
            decide(&Situation {
                quiet: false,
                ..situation(&week, &zone, now, started)
            })
        };
        let last_quarter = MONDAY + 4 * HOUR + 45 * 60;
        for now in [last_quarter, MONDAY + 5 * HOUR - 1] {
            assert_eq!(
                busy(now),
                Decision::Wait {
                    planned: last_quarter,
                    latest,
                    because: Deferred::Busy
                },
                "{now}"
            );
        }
        // Every quarter costs alike: the last before the latest moment.
        let least = MONDAY + 5 * HOUR + 45 * 60;
        assert_eq!(
            busy(MONDAY + 5 * HOUR),
            Decision::Wait {
                planned: least,
                latest,
                because: Deferred::Planned
            }
        );
        assert_eq!(
            busy(least),
            Decision::Wait {
                planned: least,
                latest,
                because: Deferred::Busy
            }
        );
        assert_eq!(
            decide(&situation(&week, &zone, least, started)),
            Decision::Renew(Moment::LeastCost)
        );
        assert_eq!(busy(latest), Decision::Renew(Moment::Latest));
    }

    /// Verifies: REQ-NET-802, REQ-NET-806. Technique: partition. Oracle:
    /// specification -- the coordinator's ruling on the review's finding 2: the
    /// session a month left to the provider's cut is not renewed, even at its
    /// latest moment.
    #[test]
    fn a_probing_session_is_never_renewed() {
        let (week, zone) = (Week::default(), Offset { seconds: 0 });
        let started = MONDAY - DAY + 5 * HOUR;
        for now in [MONDAY + 4 * HOUR + 15 * 60, started + DAY] {
            assert_eq!(
                decide(&Situation {
                    probe: true,
                    ..situation(&week, &zone, now, started)
                }),
                Decision::Never(Unrenewed::Probing)
            );
        }
    }

    /// Verifies: REQ-NET-806, REQ-NET-807. Technique: metamorphic. Oracle:
    /// specification -- a window left to be learnt is 03:00-05:00 until a week
    /// was seen, so it decides as that span written does (research section 4.2).
    #[test]
    fn a_learnt_window_before_a_week_is_the_first_window() {
        let (week, zone) = (Week::default(), Offset { seconds: 0 });
        let started = MONDAY - DAY + 5 * HOUR;
        for now in [
            MONDAY + 3 * HOUR,
            MONDAY + 4 * HOUR + 15 * 60,
            MONDAY + 4 * HOUR + 31 * 60,
        ] {
            let written = situation(&week, &zone, now, started);
            let learnt = Situation {
                renewal: Renewal::Learnt,
                ..written
            };
            assert_eq!(decide(&learnt), decide(&written), "{now}");
        }
    }

    /// Verifies: REQ-NET-806. Technique: boundary. Oracle: specification -- a
    /// regulator's 31 days and the longest deadline learnt are renewed in the
    /// window's last occurrence before their latest moment, as a day's is.
    #[test]
    fn a_long_deadline_is_renewed_in_the_window_before_its_latest_moment() {
        let (week, zone) = (Week::default(), Offset { seconds: 0 });
        let started = MONDAY + 5 * HOUR;
        for days in [31, 400] {
            let latest = started + days * DAY - GUARD.as_secs();
            let decision = decide(&Situation {
                deadline: Some(Duration::from_secs(days * DAY)),
                ..situation(&week, &zone, MONDAY + 6 * HOUR, started)
            });
            assert_eq!(
                decision,
                Decision::Wait {
                    planned: MONDAY + days * DAY + 4 * HOUR + 15 * 60,
                    latest,
                    because: Deferred::Planned
                }
            );
        }
    }

    /// Verifies: REQ-NET-806. Technique: state transition. Oracle: specification --
    /// research section 4.2, the window and the quiet minute.
    #[test]
    fn a_session_is_renewed_in_the_last_quarter_of_the_window_before_its_deadline() {
        let (week, zone) = (Week::default(), Offset { seconds: 0 });
        // Started Sunday 05:00: the latest moment is Monday 04:30, and the
        // window's last occurrence before it Monday 03:00-04:30.
        let started = MONDAY - DAY + 5 * HOUR;
        let latest = started + DAY - GUARD.as_secs();
        let at = |now: u64| decide(&situation(&week, &zone, now, started));
        let planned = MONDAY + 4 * HOUR + 15 * 60;
        assert_eq!(
            at(MONDAY + 3 * HOUR),
            Decision::Wait {
                planned,
                latest,
                because: Deferred::Planned
            }
        );
        assert_eq!(
            at(MONDAY - DAY + 6 * HOUR),
            Decision::Wait {
                planned,
                latest,
                because: Deferred::Planned
            }
        );
        assert_eq!(
            at(planned - 1),
            Decision::Wait {
                planned,
                latest,
                because: Deferred::Planned
            }
        );
        assert_eq!(at(planned), Decision::Renew(Moment::Window));
        // A call at that minute defers it; at the latest, renewed whatever.
        let busy = Situation {
            quiet: false,
            ..situation(&week, &zone, planned, started)
        };
        assert_eq!(
            decide(&busy),
            Decision::Wait {
                planned,
                latest,
                because: Deferred::Busy
            }
        );
        let vetoed = Situation {
            vetoes: &[Work::Backup],
            ..situation(&week, &zone, planned + 60, started)
        };
        assert_eq!(
            decide(&vetoed),
            Decision::Wait {
                planned,
                latest,
                because: Deferred::Vetoed(Work::Backup)
            }
        );
        let last = Situation {
            quiet: false,
            vetoes: &[Work::Update],
            ..situation(&week, &zone, latest, started)
        };
        assert_eq!(decide(&last), Decision::Renew(Moment::Latest));
    }

    /// Verifies: REQ-NET-806. Technique: boundary. Oracle: specification -- Q-588's
    /// Q4: never waiting for the deadline.
    #[test]
    fn the_latest_moment_is_thirty_minutes_before_the_deadline() {
        let (week, zone) = (Week::default(), Offset { seconds: 0 });
        let started = MONDAY + 12 * HOUR;
        let latest = started + DAY - 1_800;
        let busy = |now| Situation {
            quiet: false,
            ..situation(&week, &zone, now, started)
        };
        assert!(matches!(decide(&busy(latest - 1)), Decision::Wait { .. }));
        assert_eq!(decide(&busy(latest)), Decision::Renew(Moment::Latest));
        assert_eq!(decide(&busy(latest + DAY)), Decision::Renew(Moment::Latest));
    }

    /// Verifies: REQ-NET-806. Technique: partition. Oracle: specification -- the
    /// preconditions, research section 4.2.
    #[test]
    fn a_line_not_ready_waits_even_at_the_latest_moment() {
        let (week, zone) = (Week::default(), Offset { seconds: 0 });
        let started = MONDAY + 12 * HOUR;
        let latest = started + DAY - 1_800;
        for readiness in [
            Readiness {
                healthy: false,
                ..READY
            },
            Readiness {
                credentials: false,
                ..READY
            },
            Readiness {
                pending: true,
                ..READY
            },
        ] {
            let now = latest + 60;
            let decided = decide(&Situation {
                readiness,
                ..situation(&week, &zone, now, started)
            });
            assert_eq!(
                decided,
                Decision::Wait {
                    planned: now,
                    latest,
                    because: Deferred::NotReady
                },
                "{readiness:?}"
            );
        }
    }

    /// Verifies: REQ-NET-806. Technique: scenario. Oracle: specification (a session
    /// renewed in the window whose next occurrence lies past the latest moment is
    /// renewed again at the end of the one it began in).
    #[test]
    fn a_session_that_cannot_reach_the_next_window_is_renewed_at_the_end_of_its_own() {
        let (week, zone) = (Week::default(), Offset { seconds: 0 });
        let started = MONDAY + 3 * HOUR + 10 * 60;
        let planned = MONDAY + 4 * HOUR + 45 * 60;
        assert!(matches!(
            decide(&situation(&week, &zone, started + 60, started)),
            Decision::Wait { planned: at, because: Deferred::Planned, .. } if at == planned
        ));
        assert_eq!(
            decide(&situation(&week, &zone, planned, started)),
            Decision::Renew(Moment::Window)
        );
    }

    /// Verifies: REQ-NET-806. Technique: scenario. Oracle: specification --
    /// research section 4.2: "if no moment is clear, take the moment of least cost
    /// before D - 30 min".
    #[test]
    fn with_no_window_before_the_latest_moment_the_least_cost_is_chosen() {
        let mut week = Week::default();
        // Every quarter seen; Monday 10:00-10:15 the cheapest.
        let zone = Offset { seconds: 0 };
        for minute in 0..=crate::renewal::activity::WEEK {
            let cost = if (600..615).contains(&(minute % 10_080)) {
                1.0
            } else {
                5.0
            };
            week.record(u64::from(minute) * 60, minute % 10_080, cost);
        }
        // A six-hour deadline from Monday 07:00: latest 12:30, no 03:00.
        let started = MONDAY + 7 * HOUR;
        let six = |now| Situation {
            deadline: Some(Duration::from_secs(6 * HOUR)),
            ..situation(&week, &zone, now, started)
        };
        let planned = MONDAY + 10 * HOUR;
        assert!(matches!(
            decide(&six(MONDAY + 8 * HOUR)),
            Decision::Wait { planned: at, because: Deferred::Planned, .. } if at == planned
        ));
        assert_eq!(decide(&six(planned)), Decision::Renew(Moment::LeastCost));
        assert!(matches!(
            decide(&Situation {
                quiet: false,
                ..six(planned)
            }),
            Decision::Wait {
                because: Deferred::Busy,
                ..
            }
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NET-806, REQ-NET-807. Technique: property. Oracle: invariant
        /// -- a renewal is made only before the latest moment or at it; one made before
        /// it in a written window is inside the window; and `never` is never renewed --
        /// Q-588's Q4 and Q2.
        #[test]
        fn a_renewal_is_before_the_latest_moment_and_in_the_window(
            started in 0u64..(14 * 86_400),
            offset in 0u64..(3 * 86_400),
            deadline_hours in 1u64..72,
            quiet in proptest::bool::ANY,
            zone_minutes in -720i32..840,
        ) {
            let week = Week::default();
            let zone = Offset { seconds: zone_minutes * 60 };
            let started = MONDAY + started;
            let now = started + offset;
            let deadline = Duration::from_secs(deadline_hours * HOUR);
            let span = Span::from_word("03:00-05:00").expect("a span");
            let asked = Situation {
                deadline: Some(deadline),
                quiet,
                ..situation(&week, &zone, now, started)
            };
            let latest = started + deadline.saturating_sub(GUARD).as_secs();
            match decide(&asked) {
                Decision::Renew(Moment::Latest) => proptest::prop_assert!(now >= latest),
                Decision::Renew(Moment::Window) => {
                    proptest::prop_assert!(now < latest);
                    proptest::prop_assert!(quiet);
                    proptest::prop_assert!(span.holds(zone.minute_of_week(now) % 1440));
                }
                Decision::Renew(Moment::LeastCost) => {
                    proptest::prop_assert!(now < latest);
                    proptest::prop_assert!(quiet);
                }
                Decision::Wait { latest: said, .. } => {
                    proptest::prop_assert_eq!(said, latest);
                    proptest::prop_assert!(now < latest);
                }
                Decision::Never(_) => proptest::prop_assert!(false, "a deadline is learnt"),
            }
            proptest::prop_assert_eq!(
                decide(&Situation { renewal: Renewal::Never, ..asked }),
                Decision::Never(Unrenewed::Configured)
            );
        }

        /// Verifies: REQ-NET-806. Technique: metamorphic. Oracle: invariant -- moving
        /// every moment by a week leaves the decision as it was, but for the moments it
        /// names, moved alike.
        #[test]
        fn a_week_later_the_same_is_decided(
            started in 0u64..(7 * 86_400),
            offset in 0u64..(2 * 86_400),
            quiet in proptest::bool::ANY,
            hours in 1u64..49,
            learnt in proptest::bool::ANY,
            costs in proptest::collection::vec(floats::within(0.0f64..100.0), SLOTS),
        ) {
            // A week learnt over the eight days before, or none: the window
            // written, or learnt from the costs; a deadline short enough that
            // no occurrence of the window lies before its latest moment, or
            // long enough that one does.
            let week = Week {
                costs,
                seen: vec![1; SLOTS],
                current: None,
                since: Some(MONDAY - 8 * DAY),
            };
            let zone = Offset { seconds: 3_600 };
            let started = MONDAY + started;
            let now = started + offset;
            let shift = 7 * DAY;
            let at = |now: u64, started: u64| Situation {
                quiet,
                deadline: Some(Duration::from_secs(hours * HOUR)),
                renewal: if learnt { Renewal::Learnt } else { night() },
                ..situation(&week, &zone, now, started)
            };
            let one = decide(&at(now, started));
            let other = decide(&at(now + shift, started + shift));
            let moved = match one {
                Decision::Wait { planned, latest, because } => Decision::Wait {
                    planned: planned + shift,
                    latest: latest + shift,
                    because,
                },
                decided => decided,
            };
            proptest::prop_assert_eq!(other, moved);
        }
    }
}
