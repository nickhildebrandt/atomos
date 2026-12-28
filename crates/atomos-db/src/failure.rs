// SPDX-License-Identifier: Apache-2.0

//! What a database's error means for the request that met it (DAS-500,
//! DAS-505, DAS-506, DAS-800 to DAS-802): one table from SQLSTATE to the
//! answer, and one function that says whether the runner tries the whole
//! transaction again, after how long and on which connection, resolves a
//! commit whose outcome it does not know, or answers.
//!
//! A database error is read by its SQLSTATE alone -- and, for a foreign
//! key's violation, by which side of the key the statement wrote -- never by
//! its message, which is for a person and may quote a value (PG Appendix
//! A). What a service answers is an API problem of the table's: its
//! status and its `code`, never the server's message, `DETAIL`, `HINT`, a
//! constraint's or a table's name (DAS-801); the member a violated
//! constraint stands for is the service's data dictionary's to add.
//!
//! The retries are the Access Standard's alone (decision 0158): the whole
//! transaction on a serialization failure and a deadlock, 40001 and 40P01,
//! at most [`ATTEMPTS`] attempts within the request's deadline, each after
//! a pause drawn with full jitter from [`PAUSE`] doubled at each attempt;
//! a connection lost or ended before the commit was sent taken again on a
//! new connection, within the same bounds; a commit whose outcome is
//! unknown -- 08007, or a connection lost after the commit was sent --
//! resolved by reading what it wrote (DAS-505), never retried.

use std::fmt;
use std::time::Duration;

/// The most attempts of one transaction (DAS-500).
pub const ATTEMPTS: u32 = 5;

/// The pause before the second attempt, at most; each later one at most
/// twice the one before (DAS-500, API-905).
pub const PAUSE: Duration = Duration::from_millis(10);

/// A SQLSTATE: five characters, digits and upper-case letters, the first
/// two its class (PG Appendix A).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sqlstate([u8; 5]);

impl Sqlstate {
    /// The SQLSTATE `code`, where it is five digits and upper-case
    /// letters.
    #[must_use]
    pub fn new(code: &str) -> Option<Sqlstate> {
        let bytes: [u8; 5] = code.as_bytes().try_into().ok()?;
        bytes
            .iter()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase())
            .then_some(Sqlstate(bytes))
    }

    /// Its class: the first two characters.
    fn class(self) -> [u8; 2] {
        [self.0[0], self.0[1]]
    }
}

/// The code, as the server sends it.
impl fmt::Display for Sqlstate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0
            .iter()
            .try_for_each(|byte| fmt::Write::write_char(formatter, char::from(*byte)))
    }
}

/// Which side of a foreign key a statement refused with 23503 wrote: the
/// side the constraint is declared on -- a row written that refers to
/// nothing -- or the side it refers to -- a row deleted or changed that
/// another still refers to. The error does not tell them apart but by its
/// message: PostgreSQL names the referring table and the constraint in
/// both (PG §54.8, `t` and `n`; `ri_ReportViolation`), and its message is
/// never read (DAS-800). The statement does: the runner knows whether it
/// wrote the reference or removed what is referred to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Side {
    /// The referring row: a reference to nothing.
    Referring,
    /// The referred row: still referred to.
    Referred,
}

/// The API problem a service answers (API-500, API-502): its status, and
/// its `code` in the catalogue's grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Problem {
    /// `503`: still contended after the last attempt.
    Contended,
    /// `409`: a unique or exclusion constraint already holds the value.
    AlreadyExists,
    /// `422`: a reference to nothing.
    ReferenceNotFound,
    /// `409`: a deletion of what is still referred to.
    StillReferredTo,
    /// `503`: a lock not had within its bound.
    Busy,
    /// `503`: no database to answer: none reachable, a standby, no
    /// connection left.
    Unavailable,
    /// `500`: a defect, or a failure the table names no other answer for.
    Internal,
}

impl Problem {
    /// Its HTTP status.
    #[must_use]
    pub fn status(self) -> u16 {
        match self {
            Problem::AlreadyExists | Problem::StillReferredTo => 409,
            Problem::ReferenceNotFound => 422,
            Problem::Contended | Problem::Busy | Problem::Unavailable => 503,
            Problem::Internal => 500,
        }
    }

    /// Its `code` (API-502).
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Problem::Contended => "database-contended",
            Problem::AlreadyExists => "already-exists",
            Problem::ReferenceNotFound => "reference-not-found",
            Problem::StillReferredTo => "still-referred-to",
            Problem::Busy => "database-busy",
            Problem::Unavailable => "database-unavailable",
            Problem::Internal => "internal-error",
        }
    }

    /// Whether the answer carries `Retry-After` (API-903).
    #[must_use]
    pub fn retry_after(self) -> bool {
        self.status() == 503
    }
}

/// What a failure is beside its answer: what the service records of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Record {
    /// An answer like any other.
    Answer,
    /// A defect: logged with the query's name (DAS-800's table).
    Defect,
    /// An alarm: what the standards should have made impossible -- too many
    /// connections, a missing grant or an attempt on the ledger.
    Alarm,
    /// A SQLSTATE the table does not name: logged with its SQLSTATE and
    /// the query's name.
    Unclassified,
}

/// Whether the commit of the transaction that failed had been sent: past
/// it, a lost connection says nothing of whether it committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Commit {
    /// Not sent: the transaction did not commit.
    Unsent,
    /// Sent: it committed or did not, and the failure does not say which.
    Sent,
}

/// Which connection an attempt again runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Connection {
    /// The same, which the failure left usable.
    Same,
    /// A new one: the failure ended the one it met.
    New,
}

/// What the runner does after a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    /// The whole transaction again, after `after`, on `connection`.
    Retry {
        /// The pause first.
        after: Duration,
        /// Where.
        connection: Connection,
    },
    /// The commit's outcome is unknown: read what the transaction wrote --
    /// its idempotency record or its ledger entry -- before anything else
    /// (DAS-505); where it is not found, answer
    /// [`Problem::Unavailable`].
    Resolve,
    /// The request is answered.
    Answer {
        /// The problem.
        problem: Problem,
        /// What is recorded of it.
        record: Record,
    },
}

/// The attempt that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Attempt {
    /// Which it was, the first 1.
    pub number: u32,
    /// What is left of the request's deadline.
    pub left: Duration,
    /// A draw from the runner's randomness, spread evenly over its values:
    /// where in the pause's range this pause falls.
    pub draw: u32,
}

/// What a failure of SQLSTATE `state` means for the request, the
/// transaction's commit `commit` and the attempt `attempt`, a foreign key's
/// violation read by `side` -- the one table of DAS-800, and the retries of
/// DAS-500 and DAS-505.
#[must_use]
pub fn decide(state: Sqlstate, side: Option<Side>, commit: Commit, attempt: Attempt) -> Decision {
    let answer = |problem, record| Decision::Answer { problem, record };
    let again = |connection| retry(attempt, connection);
    match (&state.0, state.class()) {
        // A serialization failure and a deadlock roll the transaction back,
        // its commit too; the pooler says the same of one a failover
        // rolled back and could not replay (DAS-1000).
        (b"40001" | b"40P01", _) => again(Connection::Same),
        (b"08007", _) => Decision::Resolve,
        (b"57P01" | b"57P02" | b"57P03", _) | (_, [b'0', b'8']) => match commit {
            Commit::Unsent => again(Connection::New),
            Commit::Sent => Decision::Resolve,
        },
        (b"23505" | b"23P01", _) => answer(Problem::AlreadyExists, Record::Answer),
        (b"23503", _) => match side {
            Some(Side::Referring) => answer(Problem::ReferenceNotFound, Record::Answer),
            Some(Side::Referred) => answer(Problem::StillReferredTo, Record::Answer),
            None => answer(Problem::Internal, Record::Unclassified),
        },
        (b"23001", _) => answer(Problem::StillReferredTo, Record::Answer),
        (b"55P03", _) => answer(Problem::Busy, Record::Answer),
        (b"23514" | b"23502" | b"57014" | b"25P03" | b"25P04", _) => {
            answer(Problem::Internal, Record::Defect)
        }
        (b"25006", _) => answer(Problem::Unavailable, Record::Answer),
        (b"53300", _) => answer(Problem::Unavailable, Record::Alarm),
        (b"42501", _) => answer(Problem::Internal, Record::Alarm),
        _ => answer(Problem::Internal, Record::Unclassified),
    }
}

/// The attempt after `attempt` on `connection`, where one is left and its
/// pause ends before the deadline; else the contention's answer.
fn retry(attempt: Attempt, connection: Connection) -> Decision {
    let exhausted = Decision::Answer {
        problem: match connection {
            Connection::Same => Problem::Contended,
            Connection::New => Problem::Unavailable,
        },
        record: Record::Answer,
    };
    if attempt.number >= ATTEMPTS {
        return exhausted;
    }
    let after = pause(attempt.number, attempt.draw);
    if after >= attempt.left {
        return exhausted;
    }
    Decision::Retry { after, connection }
}

/// The pause after attempt `number`, `draw` placing it evenly in `[0,
/// PAUSE * 2^(number - 1)]`: full jitter (API-905).
#[must_use]
pub fn pause(number: u32, draw: u32) -> Duration {
    let ceiling = PAUSE.as_nanos() << number.saturating_sub(1).min(ATTEMPTS);
    let nanos = ceiling * u128::from(draw) / u128::from(u32::MAX);
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    use super::{
        ATTEMPTS, Attempt, Commit, Connection, Decision, PAUSE, Problem, Record, Side, Sqlstate,
        decide, pause,
    };

    /// The decision on `code`, the commit unsent, at a first attempt with
    /// a second left.
    fn on(code: &str, side: Option<Side>) -> Decision {
        let state = Sqlstate::new(code).expect("a SQLSTATE");
        let attempt = Attempt {
            number: 1,
            left: PAUSE * 100,
            draw: u32::MAX / 2,
        };
        decide(state, side, Commit::Unsent, attempt)
    }

    /// The answer `problem`, recorded as `record`.
    fn answer(problem: Problem, record: Record) -> Decision {
        Decision::Answer { problem, record }
    }

    /// Verifies: REQ-DATABASE-195. Technique: decision table, a row for
    /// each row of the Access Standard's table and one for a SQLSTATE it
    /// does not name. Oracle: DAS-800's table (docs/database/access.md,
    /// "Errors"), each row's answer and `code`.
    #[test]
    fn every_sqlstate_of_the_table_is_answered_as_the_table_says() {
        for (code, side, expected) in [
            (
                "23505",
                None,
                answer(Problem::AlreadyExists, Record::Answer),
            ),
            (
                "23P01",
                None,
                answer(Problem::AlreadyExists, Record::Answer),
            ),
            (
                "23503",
                Some(Side::Referring),
                answer(Problem::ReferenceNotFound, Record::Answer),
            ),
            (
                "23503",
                Some(Side::Referred),
                answer(Problem::StillReferredTo, Record::Answer),
            ),
            (
                "23503",
                None,
                answer(Problem::Internal, Record::Unclassified),
            ),
            (
                "23001",
                None,
                answer(Problem::StillReferredTo, Record::Answer),
            ),
            ("23514", None, answer(Problem::Internal, Record::Defect)),
            ("23502", None, answer(Problem::Internal, Record::Defect)),
            ("55P03", None, answer(Problem::Busy, Record::Answer)),
            ("57014", None, answer(Problem::Internal, Record::Defect)),
            ("25P03", None, answer(Problem::Internal, Record::Defect)),
            ("25P04", None, answer(Problem::Internal, Record::Defect)),
            ("25006", None, answer(Problem::Unavailable, Record::Answer)),
            ("53300", None, answer(Problem::Unavailable, Record::Alarm)),
            ("42501", None, answer(Problem::Internal, Record::Alarm)),
            (
                "42P01",
                None,
                answer(Problem::Internal, Record::Unclassified),
            ),
            ("08007", None, Decision::Resolve),
        ] {
            assert_eq!(on(code, side), expected, "{code}");
        }
        for (problem, status, code) in [
            (Problem::Contended, 503, "database-contended"),
            (Problem::AlreadyExists, 409, "already-exists"),
            (Problem::ReferenceNotFound, 422, "reference-not-found"),
            (Problem::StillReferredTo, 409, "still-referred-to"),
            (Problem::Busy, 503, "database-busy"),
            (Problem::Unavailable, 503, "database-unavailable"),
            (Problem::Internal, 500, "internal-error"),
        ] {
            assert_eq!((problem.status(), problem.code()), (status, code));
            assert_eq!(problem.retry_after(), status == 503, "{code}");
        }
    }

    /// Verifies: REQ-DATABASE-195. Technique: partition and boundary over a
    /// SQLSTATE's length and characters. Oracle: PG Appendix A (five
    /// characters, digits and upper-case letters).
    #[test]
    fn a_sqlstate_is_five_digits_and_upper_case_letters() {
        assert_eq!(Sqlstate::new("40P01").expect("a code").to_string(), "40P01");
        for refused in ["", "4000", "400010", "40p01", "40 01", "4000\u{e9}"] {
            assert_eq!(Sqlstate::new(refused), None, "{refused:?}");
        }
    }

    /// Verifies: REQ-DATABASE-196. Technique: partition over the failures
    /// that end a connection and whether the commit was sent. Oracle:
    /// DAS-505 (an unknown commit resolved, never retried) and the table's
    /// rows 57P01 and 08xxx (taken again on a new connection where the
    /// commit was not sent).
    #[test]
    fn a_lost_connection_is_taken_again_only_where_the_commit_was_not_sent() {
        let attempt = Attempt {
            number: 1,
            left: PAUSE * 100,
            draw: 0,
        };
        for code in ["57P01", "57P02", "57P03", "08000", "08006", "08P01"] {
            let state = Sqlstate::new(code).expect("a code");
            assert_eq!(
                decide(state, None, Commit::Unsent, attempt),
                Decision::Retry {
                    after: Duration::ZERO,
                    connection: Connection::New
                },
                "{code}"
            );
            assert_eq!(
                decide(state, None, Commit::Sent, attempt),
                Decision::Resolve
            );
        }
        let state = Sqlstate::new("08007").expect("a code");
        for commit in [Commit::Unsent, Commit::Sent] {
            assert_eq!(decide(state, None, commit, attempt), Decision::Resolve);
        }
        let last = Attempt {
            number: ATTEMPTS,
            ..attempt
        };
        assert_eq!(
            decide(
                Sqlstate::new("57P01").expect("a code"),
                None,
                Commit::Unsent,
                last
            ),
            answer(Problem::Unavailable, Record::Answer)
        );
    }

    /// Verifies: REQ-DATABASE-196. Technique: boundary value: a pause that
    /// ends exactly at the deadline, and one that ends before it. Oracle:
    /// DAS-500 (never retried past the request's deadline), the pause's
    /// bound at its largest draw.
    #[test]
    fn a_pause_that_reaches_the_deadline_answers_instead_of_retrying() {
        let state = Sqlstate::new("40001").expect("a code");
        let at = Attempt {
            number: 1,
            left: PAUSE,
            draw: u32::MAX,
        };
        assert_eq!(pause(at.number, at.draw), PAUSE);
        assert_eq!(
            decide(state, None, Commit::Sent, at),
            answer(Problem::Contended, Record::Answer)
        );
        let before = Attempt {
            left: PAUSE * 2,
            ..at
        };
        assert_eq!(
            decide(state, None, Commit::Sent, before),
            Decision::Retry {
                after: PAUSE,
                connection: Connection::Same
            }
        );
    }

    /// The rows of the page's table: a label, the SQLSTATE and the side of
    /// a foreign key the statement wrote.
    const ROWS: [(&str, &str, Option<Side>); 21] = [
        ("40001", "40001", None),
        ("40P01", "40P01", None),
        ("23505", "23505", None),
        ("23P01", "23P01", None),
        ("23503, a reference written", "23503", Some(Side::Referring)),
        (
            "23503, a row referred to removed",
            "23503",
            Some(Side::Referred),
        ),
        ("23001", "23001", None),
        ("23514", "23514", None),
        ("23502", "23502", None),
        ("55P03", "55P03", None),
        ("57014", "57014", None),
        ("25P03", "25P03", None),
        ("25P04", "25P04", None),
        ("08007", "08007", None),
        ("57P01", "57P01", None),
        ("08xxx", "08006", None),
        ("57P02, 57P03", "57P02", None),
        ("25006", "25006", None),
        ("53300", "53300", None),
        ("42501", "42501", None),
        ("anything else", "42P01", None),
    ];

    /// The cells of a decision that answers.
    fn answered(decision: Decision) -> String {
        match decision {
            Decision::Answer { problem, record } => {
                let recorded = match record {
                    Record::Answer => "an answer",
                    Record::Defect => "a defect",
                    Record::Alarm => "an alarm",
                    Record::Unclassified => "with its SQLSTATE",
                };
                let after = if problem.retry_after() { "yes" } else { "no" };
                format!(
                    "{} | `{}` | {after} | {recorded}",
                    problem.status(),
                    problem.code()
                )
            }
            Decision::Resolve => "resolved (DAS-505); where not found, 503 | \
                                  `database-unavailable` | yes | an answer"
                .to_owned(),
            Decision::Retry { .. } => unreachable!("the last attempt answers"),
        }
    }

    /// The page's table, written from [`decide`]: each row's first attempt
    /// with its commit not sent and sent, and what the last attempt answers.
    fn table() -> String {
        let mut rows = Vec::new();
        let table = "| SQLSTATE | Before the commit | After it | Status | `code` | \
                         `Retry-After` | Recorded as |\n| --- | --- | --- | --- | --- | --- | --- |\n"
            .to_owned();
        for (label, code, side) in ROWS {
            let state = Sqlstate::new(code).expect("a SQLSTATE");
            let first = Attempt {
                number: 1,
                left: PAUSE * 100,
                draw: 0,
            };
            let last = Attempt {
                number: ATTEMPTS,
                ..first
            };
            let said = |decision| match decision {
                Decision::Retry { connection, .. } => match connection {
                    Connection::Same => "again, on the same connection",
                    Connection::New => "again, on a new connection",
                },
                Decision::Resolve => "resolved",
                Decision::Answer { .. } => "answered",
            };
            let before = said(decide(state, side, Commit::Unsent, first));
            let after = said(decide(state, side, Commit::Sent, first));
            let answer = match decide(state, side, Commit::Sent, first) {
                Decision::Resolve => answered(Decision::Resolve),
                _ => answered(decide(state, side, Commit::Unsent, last)),
            };
            rows.push(format!("| {label} | {before} | {after} | {answer} |\n"));
        }
        table + &rows.concat()
    }

    /// Verifies: REQ-DATABASE-195, REQ-DATABASE-196. Technique: decision
    /// table: the page's table is the one this module decides by, row by
    /// row. Oracle: `docs/database/atomos-db.md`, "The answers", which a
    /// reader of the standards reads.
    #[test]
    fn the_page_s_table_of_answers_is_the_one_decided_by() {
        let page = include_str!("../../../docs/database/atomos-db.md");
        let held = page
            .split("<!-- the answers, written from atomos_db::failure -->\n")
            .nth(1)
            .and_then(|rest| rest.split("<!-- end -->").next())
            .expect("the page holds the table between its markers");
        assert_eq!(
            held,
            table(),
            "write the page's table as the test writes it"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DATABASE-196. Technique: property over every
        /// attempt, deadline and draw. Oracle: DAS-500 (the whole
        /// transaction on 40001 and 40P01 alone, at most five attempts
        /// within the deadline, a pause from 10 ms with full jitter) and
        /// DAS-506 (no violation retried).
        #[test]
        fn a_transaction_is_retried_on_a_conflict_alone_within_five_attempts_and_its_deadline(
            number in 1..=ATTEMPTS + 2,
            left in 0_u64..2_000_000_000,
            draw in any::<u32>(),
            code in "[0-9A-Z]{5}",
            sent in any::<bool>(),
        ) {
            let attempt = Attempt { number, left: Duration::from_nanos(left), draw };
            let commit = if sent { Commit::Sent } else { Commit::Unsent };
            let state = Sqlstate::new(&code).expect("a code");
            let conflict = matches!(code.as_str(), "40001" | "40P01");
            let decision = decide(state, None, commit, attempt);
            let ceiling = PAUSE * 2_u32.pow(number.saturating_sub(1).min(ATTEMPTS));
            match decision {
                Decision::Retry { after, connection } => {
                    prop_assert!(number < ATTEMPTS);
                    prop_assert!(after < attempt.left);
                    prop_assert!(after <= ceiling);
                    prop_assert!(conflict || commit == Commit::Unsent);
                    prop_assert_eq!(connection == Connection::Same, conflict);
                }
                Decision::Answer { problem: Problem::Contended, .. } => {
                    prop_assert!(conflict);
                    prop_assert!(number >= ATTEMPTS || pause(number, draw) >= attempt.left);
                }
                _ => prop_assert!(!conflict),
            }
        }

        /// Verifies: REQ-DATABASE-196. Technique: property: the pause is
        /// the draw's even place in its range. Oracle: full jitter (API-905:
        /// a pause drawn evenly from zero to the exponential bound).
        #[test]
        fn a_pause_falls_evenly_between_zero_and_its_attempt_s_bound(
            number in 1..=ATTEMPTS,
            draw in any::<u32>(),
        ) {
            let ceiling = PAUSE * 2_u32.pow(number - 1);
            prop_assert!(pause(number, draw) <= ceiling);
            prop_assert_eq!(pause(number, 0), Duration::ZERO);
            prop_assert_eq!(pause(number, u32::MAX), ceiling);
            prop_assert!(pause(number, draw) <= pause(number, draw.saturating_add(1)));
        }
    }
}
