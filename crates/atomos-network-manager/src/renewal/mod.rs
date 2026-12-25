// SPDX-License-Identifier: Apache-2.0

//! The scheduled renewal of a `PPPoE` session's knowledge (roadmap M21.33,
//! Q-588; research pppoe-experience section 4): whether and when a session
//! is renewed before its provider ends it, decided by pure parts with no
//! engine -- the engine that renews (`Event::Renew` of atomos's client) and
//! the transaction around it are part 2's (the brief pppoerenewal).
//!
//! - [`ending`]: the classes an ending falls into, one closed type, with
//!   how each is dialled again and said.
//! - [`deadline`]: the deadline learnt from the line's own endings and from
//!   RFC 1570's Time-Remaining, for every provider, and forgotten where a
//!   session outlives it.
//! - [`Line`]: the client's facts read into both -- each ending classified
//!   against what the line taught, the class counts the metrics read.
//! - [`activity`]: the quiet time, from the connection tracker's aggregates
//!   every minute, one cost per quarter of an hour of the week, no address
//!   kept.
//! - [`schedule`]: the moment, a pure function of the deadline, the costs,
//!   the vetoes, the window and the time.
//! - [`kept`]: what a line learnt, kept across a restart and a reboot in
//!   the Network Manager's state directory, and its one reader.

pub mod activity;
pub mod deadline;
pub mod ending;
pub mod kept;
pub mod schedule;

use std::time::Duration;

use atomos_network_pppoe::{Fact, Notice, STABLE};

use crate::renewal::deadline::{Learner, Lesson};
use crate::renewal::ending::{Cause, Class, Ended, FLAPPING, FLAPS};

/// A line's endings read: what it learnt, its recent short sessions, and
/// how many endings of each class it had.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Line {
    learner: Learner,
    /// When each session shorter than [`STABLE`] ended within the last
    /// [`FLAPPING`], seconds since the epoch.
    short: Vec<u64>,
    /// The endings of each class, in [`Class::ALL`]'s order.
    counts: [u64; Class::ALL.len()],
}

/// What a fact of the client's told the line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heard {
    /// The ending, classified, where the fact was one.
    pub ended: Option<Ended>,
    /// What the line taught, to be said once.
    pub lesson: Option<Lesson>,
}

impl Line {
    /// A line whose learner is `learner`: as it was kept.
    #[must_use]
    pub fn with(learner: Learner) -> Self {
        Self {
            learner,
            ..Self::default()
        }
    }

    /// What it learnt.
    #[must_use]
    pub fn learner(&self) -> &Learner {
        &self.learner
    }

    /// The endings of `class` it had.
    #[must_use]
    pub fn count(&self, class: Class) -> u64 {
        self.counts[class.index()]
    }

    /// The client's `fact`, reported at `at`, seconds since the epoch.
    pub fn fact(&mut self, at: u64, fact: &Fact) -> Heard {
        match fact {
            Fact::Ended {
                failure,
                redial,
                age,
            } => {
                let Some(cause) = ending::cause(failure) else {
                    return Heard {
                        ended: None,
                        lesson: None,
                    };
                };
                let (class, lesson) = self.classified(at, cause, *age);
                self.counts[class.index()] += 1;
                Heard {
                    ended: Some(Ended {
                        class,
                        age: *age,
                        redial: *redial,
                    }),
                    lesson,
                }
            }
            Fact::Noted(Notice::TimeRemaining { age, seconds, .. }) => Heard {
                ended: None,
                lesson: self.learner.time_remaining(at, *age, *seconds),
            },
            _ => Heard {
                ended: None,
                lesson: None,
            },
        }
    }

    /// The session carrying IP is `age` old ([`Learner::aged`]).
    pub fn aged(&mut self, age: Duration) -> Option<Lesson> {
        self.learner.aged(age)
    }

    /// An ending of `cause` at `at`, of a session `age` old, classified
    /// against what the line taught -- and teaching it.
    fn classified(
        &mut self,
        at: u64,
        cause: Cause,
        age: Option<Duration>,
    ) -> (Class, Option<Lesson>) {
        let (class, lesson) = match (cause, age) {
            (Cause::Provider, Some(age)) => {
                let (at_deadline, lesson) = self.learner.provider_ended(at, age, age >= STABLE);
                let class = if at_deadline {
                    Class::ProviderDeadline
                } else {
                    Class::ProviderEnding
                };
                (class, lesson)
            }
            (Cause::Provider, None) => (Class::ProviderEnding, None),
            (Cause::Of(Class::Planned), age) => {
                self.learner.renewed(at, age.unwrap_or_default());
                return (Class::Planned, None);
            }
            (Cause::Of(class), _) => (class, None),
        };
        self.short
            .retain(|ended| at.saturating_sub(*ended) < FLAPPING.as_secs());
        if age.is_some_and(|age| age < STABLE) {
            self.short.push(at);
        }
        if self.short.len() >= FLAPS {
            return (Class::Flapping, lesson);
        }
        (class, lesson)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_network_pppoe::{Fact, Failure, Notice};

    use super::{Heard, Line};
    use crate::renewal::deadline::{Lesson, Source};
    use crate::renewal::ending::{Class, Ended};

    const DAY: u64 = 86_400;

    fn ended(failure: Failure, age: Option<u64>) -> Fact {
        Fact::Ended {
            failure,
            redial: Some(Duration::ZERO),
            age: age.map(Duration::from_secs),
        }
    }

    /// Verifies: REQ-NET-804, REQ-NET-801. Technique: state transition. Oracle:
    /// specification -- the first provider endings are findings, the third at a
    /// like age teaches the deadline and is it, and ours is planned -- research
    /// sections 4.2 and 4.4, the coordinator's ruling of three endings.
    #[test]
    fn endings_are_classified_against_what_the_line_taught() {
        let mut line = Line::default();
        let first = line.fact(DAY, &ended(Failure::EndedByConcentrator, Some(DAY)));
        assert_eq!(
            first,
            Heard {
                ended: Some(Ended {
                    class: Class::ProviderEnding,
                    age: Some(Duration::from_secs(DAY)),
                    redial: Some(Duration::ZERO)
                }),
                lesson: None
            }
        );
        let middle = line.fact(
            2 * DAY,
            &ended(Failure::EndedByConcentrator, Some(DAY - 30)),
        );
        assert_eq!(
            middle.ended.map(|ended| ended.class),
            Some(Class::ProviderEnding)
        );
        assert_eq!(middle.lesson, None);
        let second = line.fact(
            3 * DAY,
            &ended(
                Failure::Terminated {
                    message: "Connect time expired".to_owned(),
                },
                Some(DAY - 60),
            ),
        );
        assert_eq!(
            second.ended.map(|ended| ended.class),
            Some(Class::ProviderDeadline)
        );
        assert_eq!(
            second.lesson,
            Some(Lesson::Learnt {
                deadline: Duration::from_secs(DAY - 60),
                source: Source::Endings
            })
        );
        let planned = line.fact(4 * DAY - 3_600, &ended(Failure::Renewed, Some(DAY - 3_600)));
        assert_eq!(planned.ended.map(|ended| ended.class), Some(Class::Planned));
        // Cut seven hours into the renewed session, an hour after the
        // renewed one's deadline would have been: neither at the deadline
        // nor where a cut fixed to the clock would come.
        let early = line.fact(
            4 * DAY + 6 * 3_600,
            &ended(Failure::EndedByConcentrator, Some(7 * 3_600)),
        );
        assert_eq!(
            early.ended.map(|ended| ended.class),
            Some(Class::ProviderEnding)
        );
        let outage = line.fact(4 * DAY + 7 * 3_600, &ended(Failure::LineDead, Some(600)));
        assert_eq!(outage.ended.map(|ended| ended.class), Some(Class::Outage));
        assert_eq!(line.count(Class::ProviderEnding), 3);
        assert_eq!(line.count(Class::ProviderDeadline), 1);
        assert_eq!(line.count(Class::Planned), 1);
        assert_eq!(line.count(Class::Outage), 1);
        assert_eq!(
            line.learner().deadline(),
            Some(Duration::from_secs(DAY - 60))
        );
    }

    /// Verifies: REQ-NET-804. Technique: boundary. Oracle: specification --
    /// research section 4.4: three sessions shorter than STABLE within 10 min flap.
    #[test]
    fn a_third_short_session_within_ten_minutes_flaps() {
        let mut line = Line::default();
        let class = |line: &mut Line, at: u64, age: u64| {
            line.fact(at, &ended(Failure::LineDead, Some(age)))
                .ended
                .map(|ended| ended.class)
        };
        assert_eq!(class(&mut line, 1_000, 30), Some(Class::Outage));
        assert_eq!(class(&mut line, 1_100, 59), Some(Class::Outage));
        assert_eq!(class(&mut line, 1_200, 60), Some(Class::Outage));
        assert_eq!(class(&mut line, 1_599, 10), Some(Class::Flapping));
        // Ten minutes after the first, it has left the count.
        assert_eq!(class(&mut line, 1_600, 10), Some(Class::Flapping));
        assert_eq!(class(&mut line, 2_200, 10), Some(Class::Outage));
        assert_eq!(line.count(Class::Flapping), 2);
    }

    /// Verifies: REQ-NET-804, REQ-NET-801, REQ-NET-802. Technique: partition.
    /// Oracle: specification (a stop ends no line; Time-Remaining teaches; other
    /// facts say nothing; a provider's ending of no session teaches nothing).
    #[test]
    fn a_stop_and_other_facts_classify_nothing() {
        let mut line = Line::default();
        let nothing = Heard {
            ended: None,
            lesson: None,
        };
        assert_eq!(line.fact(1, &ended(Failure::Stopped, Some(5))), nothing);
        assert_eq!(line.fact(1, &Fact::Withdrawn), nothing);
        let remaining = Fact::Noted(Notice::TimeRemaining {
            age: Duration::from_secs(100),
            seconds: 86_300,
            message: String::new(),
        });
        assert_eq!(
            line.fact(2, &remaining).lesson,
            Some(Lesson::Learnt {
                deadline: Duration::from_secs(DAY),
                source: Source::TimeRemaining
            })
        );
        let unconfirmed = line.fact(3, &ended(Failure::EndedByConcentrator, None));
        assert_eq!(
            unconfirmed.ended.map(|ended| ended.class),
            Some(Class::ProviderEnding)
        );
        assert_eq!(unconfirmed.lesson, None);
        assert_eq!(
            line.aged(Duration::from_secs(DAY + 901)),
            Some(Lesson::Forgotten {
                deadline: Duration::from_secs(DAY),
                age: Duration::from_secs(DAY + 901),
            })
        );
        let kept = Line::with(line.learner().clone());
        assert_eq!(kept.learner(), line.learner());
        assert_eq!(kept.count(Class::ProviderEnding), 0);
    }
}
