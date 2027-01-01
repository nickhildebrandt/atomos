// SPDX-License-Identifier: Apache-2.0

//! The service's jobs: what each is, the state it is in, and how a state
//! may change (RFC 8011 section 5.3.7) -- one state machine, every change
//! through [`Job::moved`], which refuses a change the machine does not
//! have.
//!
//! ```text
//!  Create-Job          Send-Document / Print-Job
//!   Incoming ------------------------> Queued <---------------+
//!      |                                 |  printer busy,       |
//!      |                                 |  stopped, away       |
//!      |                                 v                      |
//!      |                              Sending ---- Waiting -----+
//!      |                                 |
//!      |                                 v
//!      |                              Printing ---> Completed
//!      |                                 |  \----> Unfollowed
//!      |                                 |
//!      +----------> Cancelled <----------+--------> Aborted
//! ```
//!
//! A job over -- completed, cancelled or aborted -- changes no more.

use std::time::{Duration, Instant};

/// Where a job is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// Made by Create-Job, its document not yet sent.
    Incoming,
    /// Its document held, waiting for its turn.
    Queued,
    /// Waiting to be sent again, the printer having said why not now.
    Waiting(Wait),
    /// Being sent to its printer.
    Sending,
    /// Taken by its printer, as the printer numbers it.
    Printing {
        /// The printer's number of it.
        remote: i32,
    },
    /// Printed, as its printer says.
    Completed,
    /// Taken by its printer, which did not say it was over within the time
    /// the service follows a job ([`Patience::followed`]): left to it.
    Unfollowed,
    /// Cancelled by its owner.
    Cancelled,
    /// Ended without being printed, for the reason said.
    Aborted(String),
}

/// Why a job waits to be sent again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    /// The printer is busy, or said it could not take a job for a while.
    Busy,
    /// The printer takes no job until a person starts it.
    Stopped,
    /// The printer could not be reached, or answered nothing.
    Unreachable,
}

impl Wait {
    /// How long a job waits in all for a printer that says this before it
    /// is aborted.
    #[must_use]
    pub fn patience(self, patience: &Patience) -> Duration {
        match self {
            Self::Busy | Self::Unreachable => patience.busy,
            Self::Stopped => patience.stopped,
        }
    }

    /// The keyword `job-state-reasons` says it with.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::Busy => "printer-busy",
            Self::Stopped => "printer-stopped",
            Self::Unreachable => "resources-are-not-ready",
        }
    }
}

/// How long the service waits on a printer: the first pause before a job
/// is sent again, the longest, and how long it waits in all on a busy or
/// unreachable printer and on a stopped one before the job is aborted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Patience {
    /// The first pause.
    pub first: Duration,
    /// The longest pause.
    pub longest: Duration,
    /// How long a job waits on a busy or unreachable printer.
    pub busy: Duration,
    /// How long a job waits on a stopped printer: a person has to start
    /// it.
    pub stopped: Duration,
    /// How often a job its printer took is asked after.
    pub following: Duration,
    /// How long a job its printer took is asked after before the service
    /// leaves it to the printer.
    pub followed: Duration,
    /// How long what a browse found, and what a printer said of itself,
    /// is taken as still so.
    pub fresh: Duration,
    /// How long a job created waits for its document before it is
    /// aborted: IPP's `multiple-operation-time-out`.
    pub incoming: Duration,
}

/// The service's patience on a machine.
pub const PATIENCE: Patience = Patience {
    first: Duration::from_secs(5),
    longest: Duration::from_mins(5),
    busy: Duration::from_hours(1),
    stopped: Duration::from_hours(24),
    following: Duration::from_secs(5),
    followed: Duration::from_mins(30),
    fresh: Duration::from_secs(30),
    incoming: Duration::from_mins(5),
};

impl Patience {
    /// The pause before attempt `attempt` (counted from one after the
    /// first) is made: [`Patience::first`] doubled each time, at most
    /// [`Patience::longest`].
    #[must_use]
    pub fn pause(&self, attempt: u32) -> Duration {
        let doublings = attempt.saturating_sub(1).min(20);
        self.first
            .checked_mul(1 << doublings)
            .map_or(self.longest, |pause| pause.min(self.longest))
    }
}

impl State {
    /// The number `job-state` says it with (RFC 8011 section 5.3.7).
    #[must_use]
    pub fn number(&self) -> i32 {
        match self {
            Self::Queued | Self::Waiting(_) => 3,
            Self::Incoming => 4,
            Self::Sending | Self::Printing { .. } => 5,
            Self::Cancelled => 7,
            Self::Aborted(_) => 8,
            Self::Completed | Self::Unfollowed => 9,
        }
    }

    /// Its keyword, as the journal says it.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Self::Incoming => "pending-held",
            Self::Queued | Self::Waiting(_) => "pending",
            Self::Sending | Self::Printing { .. } => "processing",
            Self::Cancelled => "canceled",
            Self::Aborted(_) => "aborted",
            Self::Completed => "completed",
            Self::Unfollowed => "unfollowed",
        }
    }

    /// The keyword `job-state-reasons` says why with.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Incoming => "job-incoming",
            Self::Queued => "job-queued",
            Self::Waiting(wait) => wait.reason(),
            Self::Sending => "job-transforming",
            Self::Printing { .. } => "job-printing",
            Self::Cancelled => "job-canceled-by-user",
            Self::Aborted(_) => "aborted-by-system",
            Self::Completed => "job-completed-successfully",
            Self::Unfollowed => "job-completed-with-warnings",
        }
    }

    /// Whether the job is over: completed, cancelled or aborted.
    #[must_use]
    pub fn is_over(&self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Unfollowed | Self::Cancelled | Self::Aborted(_)
        )
    }
}

atomos_error::error! {
    /// A change of state the machine does not have: from which, to which.
    #[error("a job {from} cannot become {to}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unmoved {
        /// The state it was in.
        pub from: &'static str,
        /// The state asked.
        pub to: &'static str,
    }
}

/// A job of the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    /// Its number on this machine, 1 at least.
    pub id: i32,
    /// Its UUID, a `urn:uuid:` URI.
    pub uuid: String,
    /// The printer it is for, by its name.
    pub printer: String,
    /// The account it is printed for: the caller's, as the kernel named
    /// it, never what the request said.
    pub account: String,
    /// The user's number the kernel named.
    pub uid: u32,
    /// Its name: `job-name`, or the document's.
    pub name: String,
    /// Its document's format.
    pub format: String,
    /// How many copies.
    pub copies: i32,
    /// Its sides, where asked.
    pub sides: Option<String>,
    /// Its colour mode, where asked.
    pub colour_mode: Option<String>,
    /// Its medium, where asked.
    pub media: Option<String>,
    /// Where it is.
    pub state: State,
    /// What the printer last said of it for a person, where anything.
    pub message: Option<String>,
    /// How many impressions are printed, as its printer says.
    pub impressions: Option<i32>,
    /// How many times it was sent and not taken.
    pub attempts: u32,
    /// Whether its owner cancelled it while it was sent or printed: its
    /// printer's worker cancels it there.
    pub withdrawn: bool,
    /// When it was made.
    pub created: Instant,
    /// When it was first sent to its printer, where it was.
    pub processing: Option<Instant>,
    /// When it came to its end, where it did.
    pub completed: Option<Instant>,
    /// The bytes its document holds of the spool, or may while it is
    /// kept.
    pub size: u64,
}

impl Job {
    /// Whether its document is being kept: it is created, and holds room
    /// of the spool.
    #[must_use]
    pub fn is_receiving(&self) -> bool {
        self.state == State::Incoming && self.size > 0
    }

    /// The job moved to `to`.
    ///
    /// # Errors
    ///
    /// [`Unmoved`] where the machine has no such change: a job over
    /// changes no more, a job is sent only from the queue or a wait, a
    /// printer takes only a job being sent, and a job completes only once
    /// its printer took it.
    pub fn moved(&mut self, to: State) -> Result<(), Unmoved> {
        let allowed = match (&self.state, &to) {
            (from, _) if from.is_over() => false,
            (_, State::Cancelled | State::Aborted(_))
            | (State::Incoming, State::Queued)
            | (State::Queued | State::Waiting(_), State::Sending)
            | (State::Sending, State::Waiting(_) | State::Printing { .. })
            | (State::Printing { .. }, State::Completed | State::Unfollowed) => true,
            _ => false,
        };
        if !allowed {
            return Err(Unmoved {
                from: self.state.word(),
                to: to.word(),
            });
        }
        if matches!(to, State::Waiting(_)) {
            self.attempts = self.attempts.saturating_add(1);
        }
        if to == State::Sending {
            self.processing.get_or_insert_with(Instant::now);
        }
        if to.is_over() {
            self.completed = Some(Instant::now());
        }
        self.state = to;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{Job, PATIENCE, Patience, State, Unmoved, Wait};

    /// One state of each kind.
    fn states() -> Vec<State> {
        vec![
            State::Incoming,
            State::Queued,
            State::Waiting(Wait::Busy),
            State::Sending,
            State::Printing { remote: 3 },
            State::Completed,
            State::Unfollowed,
            State::Cancelled,
            State::Aborted("why".to_owned()),
        ]
    }

    /// A job in `state`.
    fn job(state: State) -> Job {
        Job {
            id: 1,
            uuid: "urn:uuid:00000000-0000-4000-8000-000000000000".to_owned(),
            printer: "office".to_owned(),
            account: "alice".to_owned(),
            uid: 1000,
            name: "Report".to_owned(),
            format: "application/pdf".to_owned(),
            copies: 1,
            sides: None,
            colour_mode: None,
            media: None,
            state,
            message: None,
            impressions: None,
            attempts: 0,
            withdrawn: false,
            created: Instant::now(),
            processing: None,
            completed: None,
            size: 0,
        }
    }

    /// Verifies: RFC 8011 section 5.3.7 and the module's diagram (the
    /// state machine: each change it has, and none other). Technique:
    /// state transition, every pair of states (combinatorial, all pairs).
    /// Oracle: the diagram's edges, written out.
    #[test]
    fn a_job_moves_along_the_diagram_s_edges_alone() {
        let edges = [
            ("pending-held", "pending"),
            ("pending", "processing"),
            ("processing", "pending"),
            ("processing", "processing"),
            ("processing", "completed"),
            ("processing", "unfollowed"),
        ];
        for from in states() {
            for to in states() {
                let mut moving = job(from.clone());
                let moved = moving.moved(to.clone());
                let ends = matches!(to, State::Cancelled | State::Aborted(_));
                // Waiting and queued are both pending; sending and printing
                // both processing: the edge is told by the variants.
                let edge = matches!(
                    (&from, &to),
                    (State::Incoming, State::Queued)
                        | (State::Queued | State::Waiting(_), State::Sending)
                        | (State::Sending, State::Waiting(_) | State::Printing { .. })
                        | (State::Printing { .. }, State::Completed | State::Unfollowed)
                );
                assert!(edges.contains(&(from.word(), to.word())) || !edge);
                if from.is_over() {
                    assert_eq!(
                        moved,
                        Err(Unmoved {
                            from: from.word(),
                            to: to.word()
                        })
                    );
                    assert_eq!(moving.state, from);
                } else if ends || edge {
                    assert_eq!(moved, Ok(()), "{from:?} -> {to:?}");
                    assert_eq!(moving.state, to);
                } else {
                    assert!(moved.is_err(), "{from:?} -> {to:?}");
                }
            }
        }
        let mut waiting = job(State::Sending);
        waiting.moved(State::Waiting(Wait::Stopped)).expect("moved");
        assert_eq!(waiting.attempts, 1);
        assert_eq!(
            Unmoved {
                from: "completed",
                to: "processing"
            }
            .to_string(),
            "a job completed cannot become processing"
        );
    }

    /// Verifies: RFC 8011 section 5.3.7 and 5.3.8 (each state's number and
    /// keyword, and why it is in it). Technique: specification based.
    /// Oracle: the RFC's table.
    #[test]
    fn each_state_is_said_by_the_number_and_the_keywords_rfc_8011_gives() {
        let said: Vec<(i32, &str, &str, bool)> = states()
            .iter()
            .map(|state| {
                (
                    state.number(),
                    state.word(),
                    state.reason(),
                    state.is_over(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                (4, "pending-held", "job-incoming", false),
                (3, "pending", "job-queued", false),
                (3, "pending", "printer-busy", false),
                (5, "processing", "job-transforming", false),
                (5, "processing", "job-printing", false),
                (9, "completed", "job-completed-successfully", true),
                (9, "unfollowed", "job-completed-with-warnings", true),
                (7, "canceled", "job-canceled-by-user", true),
                (8, "aborted", "aborted-by-system", true),
            ]
        );
        assert_eq!(Wait::Stopped.reason(), "printer-stopped");
        assert_eq!(Wait::Unreachable.reason(), "resources-are-not-ready");
    }

    /// Verifies: the queue's retries (M12.72): pauses doubling from the
    /// first to the longest, an hour on a busy or absent printer, a day on
    /// a stopped one. Technique: boundary value analysis. Oracle: the
    /// doubling, written out.
    #[test]
    fn a_printer_is_asked_again_after_pauses_doubling_up_to_the_longest() {
        let pauses: Vec<u64> = (1..=9)
            .map(|attempt| PATIENCE.pause(attempt).as_secs())
            .collect();
        assert_eq!(pauses, [5, 10, 20, 40, 80, 160, 300, 300, 300]);
        assert_eq!(PATIENCE.pause(0), PATIENCE.first);
        assert_eq!(PATIENCE.pause(u32::MAX), PATIENCE.longest);
        let huge = Patience {
            first: Duration::MAX,
            ..PATIENCE
        };
        assert_eq!(huge.pause(3), PATIENCE.longest);
        assert_eq!(Wait::Busy.patience(&PATIENCE), PATIENCE.busy);
        assert_eq!(Wait::Unreachable.patience(&PATIENCE), PATIENCE.busy);
        assert_eq!(Wait::Stopped.patience(&PATIENCE), PATIENCE.stopped);
    }

    /// Verifies: RFC 8011 section 5.3.14 (a job's times: made, first sent
    /// -- kept over a retry -- and ended). Technique: state transition.
    /// Oracle: the order of the moments.
    #[test]
    fn a_job_keeps_when_it_was_first_sent_and_when_it_ended() {
        let mut moving = job(State::Queued);
        assert_eq!((moving.processing, moving.completed), (None, None));
        moving.moved(State::Sending).expect("sent");
        let first = moving.processing.expect("sent once");
        assert!(first >= moving.created);
        moving.moved(State::Waiting(Wait::Busy)).expect("waiting");
        moving.moved(State::Sending).expect("sent again");
        assert_eq!(moving.processing, Some(first));
        assert_eq!(moving.completed, None);
        moving
            .moved(State::Printing { remote: 4 })
            .expect("printing");
        moving.moved(State::Completed).expect("completed");
        assert!(moving.completed.is_some_and(|completed| completed >= first));
    }
}
