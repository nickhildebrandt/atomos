// SPDX-License-Identifier: Apache-2.0

//! Whether a transaction whose `COMMIT` was in flight when its primary
//! failed is committed: the **commit-timestamp fence** (decision 0158).
//!
//! The pooler records a transaction's id before its `COMMIT` goes out. When
//! the primary fails before the answer comes back, it asks the promoted
//! standby -- the new primary -- about that id. `pg_xact_status` alone is
//! not to be trusted there: a standby promoted before the transaction's
//! records reached it hands the same id to a new, unrelated transaction,
//! and then reports that stranger's outcome. The fence tells the two apart
//! by when each committed:
//!
//! - every commit the standby replayed carries the old primary's clock;
//! - a stranger that reused the id committed after the promotion, by the
//!   new primary's clock -- at least a failover's detection and promotion
//!   later than the last commit replayed.
//!
//! So a commit stamped at most [`Bounds::replicated`] after the last commit
//! replayed is the old primary's, and one stamped more than
//! [`Bounds::reused`] after it is a stranger's. Between the two the fence
//! does not guess: the outcome is [`Outcome::Unresolved`], which the pooler
//! reports as SQLSTATE `08007`.
//!
//! **Why a band, and not the research's rule** (the pooler research §2.4
//! compared against the last replayed commit's timestamp alone): commit
//! timestamps are not monotonic in the order of the log. A backend takes
//! its timestamp before it inserts its commit record, so a commit replayed
//! last may carry an earlier timestamp than one replayed before it, by as
//! long as a backend was held between the two steps. Read as "later than
//! the last replay, so reused", such a transaction would be reported as not
//! committed and replayed a second time. The lower bound absorbs that
//! ordinary skew; a stall beyond it ends in the band, never in a wrong
//! answer. What the fence assumes, stated: the old primary's and the new
//! primary's clocks differ by less than the time from the last replicated
//! commit to the first commit after promotion, minus
//! [`Bounds::replicated`]; and no backend is held between its commit
//! timestamp and its commit record for longer than [`Bounds::reused`].
//!
//! The statuses and timestamps come from [`PROBE`]; the decision is
//! [`resolve`], which reads no clock and does nothing.

use std::time::Duration;

/// The query that gathers the evidence for transaction `$1`, an `xid8`, on
/// the new primary: its status, its commit timestamp and the last replayed
/// commit's, both in microseconds since the Unix epoch. An id at or above
/// the query's snapshot's `xmax` -- one more than the latest transaction
/// that ended -- has not ended: it is `unfinished`, running or never handed
/// out, and `pg_xact_status` is not asked, since it refuses an id not yet
/// handed out. The snapshot cannot tell the two apart, and neither can a
/// query that hands out no id itself (the oracle test found an id running
/// above `xmax` read as never handed out); neither is a replicated commit.
pub const PROBE: &str = "SELECT CASE WHEN $1::pg_catalog.xid8 >= \
     pg_catalog.pg_snapshot_xmax(pg_catalog.pg_current_snapshot()) THEN 'unfinished' \
     ELSE pg_catalog.pg_xact_status($1::pg_catalog.xid8) END, \
     (extract(epoch FROM pg_catalog.pg_xact_commit_timestamp(pg_catalog.xid($1::pg_catalog.xid8))) * 1000000)::int8, \
     (extract(epoch FROM pg_catalog.pg_last_xact_replay_timestamp()) * 1000000)::int8";

/// What the new primary says of a transaction id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Status {
    /// `committed`.
    Committed,
    /// `aborted`, or in progress when the standby was promoted.
    Aborted,
    /// `in progress`: a transaction running on the new primary now.
    InProgress,
    /// The id has not ended on the new primary: a transaction running
    /// there now, or an id not yet handed out.
    Unfinished,
    /// `NULL`: the id is older than the commit log reaches.
    Forgotten,
}

impl Status {
    /// The status as [`PROBE`]'s first column writes it; `None` for NULL.
    #[must_use]
    pub fn read(word: Option<&[u8]>) -> Option<Status> {
        Some(match word {
            None => Status::Forgotten,
            Some(b"committed") => Status::Committed,
            Some(b"aborted") => Status::Aborted,
            Some(b"in progress") => Status::InProgress,
            Some(b"unfinished") => Status::Unfinished,
            Some(_) => return None,
        })
    }
}

/// What [`PROBE`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Evidence {
    /// The transaction id's status.
    pub status: Status,
    /// When the id's transaction committed, in microseconds since the Unix
    /// epoch; `None` where the server keeps no commit timestamp for it.
    pub committed_at: Option<i64>,
    /// When the last commit the new primary replayed as a standby
    /// committed; `None` where it never replayed one.
    pub last_replayed: Option<i64>,
}

/// The band the fence decides by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// How far after the last replayed commit a commit may be stamped and
    /// still be taken as replicated: the ordinary disorder of commit
    /// timestamps in the log, and the clocks' difference.
    pub replicated: Duration,
    /// How far after it a commit must be stamped to be taken as a
    /// stranger's: no backend is held longer between its timestamp and its
    /// commit record.
    pub reused: Duration,
}

impl Bounds {
    /// The bounds the pooler decides by until the laboratory's failovers
    /// measure them (roadmap M5.146): a quarter of a second
    /// either way of disorder and skew, and five seconds of a held backend,
    /// both far below the 23 seconds an unplanned failover took in the
    /// research's laboratory.
    pub const DEFAULT: Bounds = Bounds {
        replicated: Duration::from_millis(250),
        reused: Duration::from_secs(5),
    };
}

/// What the fence decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Outcome {
    /// The transaction committed on the old primary and was replicated.
    Committed,
    /// It did not commit, or its commit was lost with the old primary: it
    /// may be run again.
    NotCommitted,
    /// The evidence does not decide it; the client is told `08007`.
    Unresolved(Unresolved),
}

/// Why the fence could not decide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unresolved {
    /// The id is older than the commit log reaches.
    Forgotten,
    /// The server kept no commit timestamp: `track_commit_timestamp` was
    /// off when it committed.
    NoTimestamp,
    /// The new primary never replayed a commit as a standby.
    NeverReplayed,
    /// The commit was stamped inside the band, too late to be sure it was
    /// replicated and too early to be sure it was not.
    InBand,
}

/// Whether the transaction whose evidence this is committed.
#[must_use]
pub fn resolve(evidence: Evidence, bounds: Bounds) -> Outcome {
    match evidence.status {
        // Its records reached the standby and it ended without a commit,
        // or the id was never seen and nobody has it yet, or a stranger
        // holds it now: a replicated commit would have kept the id from
        // being handed out again.
        Status::Aborted | Status::Unfinished | Status::InProgress => Outcome::NotCommitted,
        Status::Forgotten => Outcome::Unresolved(Unresolved::Forgotten),
        Status::Committed => {
            let Some(committed) = evidence.committed_at else {
                return Outcome::Unresolved(Unresolved::NoTimestamp);
            };
            let Some(replayed) = evidence.last_replayed else {
                return Outcome::Unresolved(Unresolved::NeverReplayed);
            };
            let after = i128::from(committed) - i128::from(replayed);
            if after <= micros(bounds.replicated) {
                Outcome::Committed
            } else if after > micros(bounds.reused) {
                Outcome::NotCommitted
            } else {
                Outcome::Unresolved(Unresolved::InBand)
            }
        }
    }
}

/// A duration in microseconds.
fn micros(duration: Duration) -> i128 {
    i128::try_from(duration.as_micros()).unwrap_or(i128::MAX)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::{Strategy, any, proptest};

    use super::{Bounds, Evidence, Outcome, Status, Unresolved, resolve};

    const SECOND: i64 = 1_000_000;

    fn committed(at: i64, replayed: i64) -> Outcome {
        resolve(
            Evidence {
                status: Status::Committed,
                committed_at: Some(at),
                last_replayed: Some(replayed),
            },
            Bounds::DEFAULT,
        )
    }

    #[test]
    fn a_status_is_read_as_the_probe_writes_it() {
        assert_eq!(Status::read(Some(b"committed")), Some(Status::Committed));
        assert_eq!(Status::read(Some(b"aborted")), Some(Status::Aborted));
        assert_eq!(Status::read(Some(b"in progress")), Some(Status::InProgress));
        assert_eq!(Status::read(Some(b"unfinished")), Some(Status::Unfinished));
        assert_eq!(Status::read(None), Some(Status::Forgotten));
        assert_eq!(Status::read(Some(b"maybe")), None);
    }

    #[test]
    fn a_commit_stamped_before_the_last_replay_is_committed() {
        assert_eq!(committed(100 * SECOND, 100 * SECOND), Outcome::Committed);
        assert_eq!(committed(90 * SECOND, 100 * SECOND), Outcome::Committed);
    }

    #[test]
    fn a_commit_stamped_just_after_the_last_replay_is_still_committed() {
        // The last replayed commit took its timestamp first and its record
        // second, after this one's: the log's disorder.
        assert_eq!(
            committed(100 * SECOND + 200_000, 100 * SECOND),
            Outcome::Committed
        );
    }

    #[test]
    fn a_commit_stamped_long_after_the_last_replay_is_a_stranger_s() {
        assert_eq!(committed(123 * SECOND, 100 * SECOND), Outcome::NotCommitted);
    }

    #[test]
    fn a_commit_inside_the_band_is_never_guessed() {
        assert_eq!(
            committed(102 * SECOND, 100 * SECOND),
            Outcome::Unresolved(Unresolved::InBand)
        );
        assert_eq!(
            committed(105 * SECOND, 100 * SECOND),
            Outcome::Unresolved(Unresolved::InBand)
        );
    }

    #[test]
    fn an_id_that_did_not_commit_there_is_not_committed() {
        for status in [Status::Aborted, Status::Unfinished, Status::InProgress] {
            let evidence = Evidence {
                status,
                committed_at: None,
                last_replayed: None,
            };
            assert_eq!(resolve(evidence, Bounds::DEFAULT), Outcome::NotCommitted);
        }
    }

    #[test]
    fn missing_evidence_is_unresolved() {
        let evidence = |status, committed_at, last_replayed| Evidence {
            status,
            committed_at,
            last_replayed,
        };
        assert_eq!(
            resolve(evidence(Status::Forgotten, None, Some(1)), Bounds::DEFAULT),
            Outcome::Unresolved(Unresolved::Forgotten)
        );
        assert_eq!(
            resolve(evidence(Status::Committed, None, Some(1)), Bounds::DEFAULT),
            Outcome::Unresolved(Unresolved::NoTimestamp)
        );
        assert_eq!(
            resolve(evidence(Status::Committed, Some(1), None), Bounds::DEFAULT),
            Outcome::Unresolved(Unresolved::NeverReplayed)
        );
    }

    #[test]
    fn a_bound_beyond_any_count_of_microseconds_holds() {
        let bounds = Bounds {
            replicated: Duration::MAX,
            reused: Duration::MAX,
        };
        let evidence = Evidence {
            status: Status::Committed,
            committed_at: Some(i64::MAX),
            last_replayed: Some(i64::MIN),
        };
        assert_eq!(resolve(evidence, bounds), Outcome::Committed);
    }

    /// One failover, modelled: the old primary's commits, each stamped by
    /// its clock and recorded in the log up to `held` later; the standby
    /// replays the log up to a point; the new primary promotes `gap` after
    /// the old primary's last commit, its clock `skew` apart, and hands the
    /// first id it never saw to a stranger that commits after the
    /// promotion.
    #[derive(Debug, Clone)]
    struct Failover {
        /// Each commit's timestamp and how long its backend was held before
        /// its record went into the log.
        commits: Vec<(i64, i64)>,
        /// How many records, in the log's order, the standby replayed.
        replayed: usize,
        /// The time from the old primary's last commit to the promotion.
        gap: i64,
        /// The new primary's clock less the old primary's.
        skew: i64,
        /// How long after the promotion the stranger commits.
        stranger: i64,
    }

    fn failovers() -> impl Strategy<Value = Failover> {
        let bounds = Bounds::DEFAULT;
        let held = i64::try_from(bounds.reused.as_micros()).unwrap();
        let skew = i64::try_from(bounds.replicated.as_micros()).unwrap() / 2;
        (
            proptest::collection::vec((0..10 * SECOND, 0..held), 1..12),
            any::<proptest::sample::Index>(),
            (2 * SECOND + held)..60 * SECOND,
            -skew..skew,
            0..10 * SECOND,
        )
            .prop_map(|(mut commits, replayed, gap, skew, stranger)| {
                commits.sort_unstable();
                let replayed = replayed.index(commits.len() + 1);
                Failover {
                    commits,
                    replayed,
                    gap,
                    skew,
                    stranger,
                }
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_fence_never_answers_wrongly_within_its_assumptions(failover in failovers()) {
            // The log's order: by the moment each record was inserted.
            let mut log: Vec<(i64, i64, usize)> = failover
                .commits
                .iter()
                .enumerate()
                .map(|(index, &(stamped, held))| (stamped + held, stamped, index))
                .collect();
            log.sort_unstable();
            let replayed = &log[..failover.replayed];
            let last_replayed = replayed.last().map(|&(_, stamped, _)| stamped);
            let last_commit = log.iter().map(|&(inserted, _, _)| inserted).max().unwrap();
            let promoted = last_commit + failover.gap + failover.skew;
            for &(_, stamped, index) in &log {
                let was_replayed = replayed.iter().any(|&(_, _, seen)| seen == index);
                let evidence = if was_replayed {
                    Evidence { status: Status::Committed, committed_at: Some(stamped), last_replayed }
                } else {
                    // Never replicated: the id goes to a stranger, which
                    // commits on the new primary's clock.
                    Evidence {
                        status: Status::Committed,
                        committed_at: Some(promoted + failover.stranger),
                        last_replayed,
                    }
                };
                let outcome = resolve(evidence, Bounds::DEFAULT);
                if was_replayed {
                    proptest::prop_assert_ne!(outcome, Outcome::NotCommitted);
                } else {
                    proptest::prop_assert_ne!(outcome, Outcome::Committed);
                }
            }
        }
    }
}
