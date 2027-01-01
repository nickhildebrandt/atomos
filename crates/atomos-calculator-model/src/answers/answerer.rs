// SPDX-License-Identifier: GPL-3.0-or-later

//! The Calculator's side of the answers helper: the helper started by the
//! parent's side of the desktop's helpers (decisions 0139 and 0350) --
//! the one framed channel as its descriptor 1, the Calculator's standard
//! error as 2, no input --, each question sent and its answer waited for
//! within its bounds ([`Bounds`]) in the one wait. A helper that does not
//! answer within them, whose answer does not read, or that ended, is ended
//! and waited for, and the next question starts another: a hung or crashed
//! helper costs the one question it was asked, never the search's section
//! after it.
//!
//! A question's wait counts from when the helper can answer it: from when
//! the question came where the helper was ready then, else from the
//! helper's word that it is ready ([`answer::READY`]). The helper's start
//! -- a program run, confined -- is 2.1 to 2.4 ms of its own work at the
//! median, and on a loaded machine mostly a wait for a processor: up to
//! 1.09 s on the clock beside six busy loops a processor (measurement
//! 0554). A helper ended for its start would cost the next question the
//! same start again, and on a machine loaded so, every question after it.
//! So a helper is never ended for its start: its word is waited for by
//! [`Started::awaited`], which leaves it as it is when the time comes; a
//! question it was not ready for in time is not asked
//! ([`Failure::Starting`]), and the helper starts on for the next.
//!
//! The helper is kept between questions -- research central-search §4.2's
//! answers kept warm -- for [`IDLE`] after the last once it is ready, and
//! ended then ([`Answerer::rest`]); the answerer's drop ends it. One still
//! starting is not idle ([`Held::idles`]): it is kept whatever the time.
//!
//! Nor is a start that never ends ended: no ending and starting again
//! would answer a question then. A start makes no call that waits -- its
//! first is its word -- so one that does not end is a fault in it, which
//! every start meets and its tests with it; a process its person or a
//! debugger stopped, which goes on where it is let go; or the kernel's
//! stall over its pages, which a helper started again meets as well. It is
//! kept, one process woken by nothing -- about 1.2 MB of memory (1,168 kB
//! Pss, QA's laptop record of 2026-12-29) --, until the answerer's drop:
//! the front's end. That is the Calculator's end, which is not its idle
//! time after the last call while the front runs as long as the session --
//! as on the laptop, where the front a search started and its helper ran
//! 4.1 h. A start that never ends therefore leaves the Calculator's search
//! section empty, each question said [`Failure::Starting`], for as long as
//! the front runs. A helper started again at each question would answer
//! instead only where the one process was stopped from outside -- by its
//! person or a debugger, who let it go on where they stopped it. Every
//! question is of one origin, what the person types into the search.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_confinement::channel::Messages;
use atomos_confinement::parent::{self, Deadline, Held, Kept, Start, Started};
use atomos_syscall::fs::FileType;

use super::answer::{self, Answer, MAXIMUM_ANSWER};
use super::question::{self, MAXIMUM_QUESTION, Question};

/// The helper, as what the Calculator says of it names it.
pub const NAME: &str = "the answers helper";

/// How long the helper is kept after its last question: half a minute,
/// the questions of one search typed and read. A start costs 0.55 ms to
/// 2.7 ms (measurement 0128, confinereview1), less than a keystroke's
/// frame, so the helper is never kept for longer than a search lasts.
pub const IDLE: Duration = Duration::from_secs(30);

/// The Calculator's questions, as the helper reads them from its channel:
/// one a message, no descriptor beside it.
#[derive(Debug, Clone, Copy)]
pub struct Questions;

impl Messages for Questions {
    const LONGEST: usize = MAXIMUM_QUESTION;
    type Message<'a> = Question;
    type Malformed = question::Malformed;

    fn read(bytes: &[u8]) -> Result<Question, question::Malformed> {
        question::read(bytes)
    }

    fn descriptors(_: &Question) -> &'static [FileType] {
        &[]
    }
}

/// The helper's answers, as the Calculator reads them from its channel:
/// one a message, no descriptor beside it.
#[derive(Debug, Clone, Copy)]
pub struct Answers;

impl Messages for Answers {
    const LONGEST: usize = MAXIMUM_ANSWER;
    type Message<'a> = Answer;
    type Malformed = answer::Malformed;

    fn read(bytes: &[u8]) -> Result<Answer, answer::Malformed> {
        answer::read(bytes)
    }

    fn descriptors(_: &Answer) -> &'static [FileType] {
        &[]
    }
}

/// The helper's first message, its word that it is ready
/// ([`answer::READY`]), as the Calculator reads it: as long as an answer
/// may be, so that an answer sent before it is read and refused, never
/// cut; no descriptor beside it.
#[derive(Debug, Clone, Copy)]
pub struct Readiness;

impl Messages for Readiness {
    const LONGEST: usize = MAXIMUM_ANSWER;
    type Message<'a> = ();
    type Malformed = answer::Malformed;

    fn read(bytes: &[u8]) -> Result<(), answer::Malformed> {
        answer::ready(bytes)
    }

    fn descriptors((): &()) -> &'static [FileType] {
        &[]
    }
}

/// The bounds a question is waited for by (decision 0262 point 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// When the question came.
    pub came: Instant,
    /// How long its answer is waited for once the helper can answer it:
    /// from when it came, or, where the helper was still starting then,
    /// from the helper's word that it is ready. A ready helper that has
    /// not answered within it is taken for hung, and ended.
    pub answer_within: Duration,
    /// How long after it came an answer is still shown: the shell's
    /// deadline. A helper still starting is waited for only as long as an
    /// answer's whole wait still ends within it, so that every question is
    /// answered within it -- where it is no shorter than `answer_within`;
    /// shorter, a starting helper is not waited for at all, and a ready one
    /// is given its whole `answer_within` still.
    pub shown_within: Duration,
}

impl Bounds {
    /// The last moment a helper still starting is waited for: what is
    /// shown, less an answer's wait -- when it came where nothing is left.
    /// None where it is past the clock's end, which is no bound.
    fn ready_by(&self) -> Option<Instant> {
        self.came
            .checked_add(self.shown_within.saturating_sub(self.answer_within))
    }

    /// Whether a helper ready since `ready` may still be asked: ready by
    /// [`Self::ready_by`], so that an answer's whole wait ends within what
    /// is shown.
    fn in_time(&self, ready: Instant) -> bool {
        self.ready_by().is_none_or(|ready_by| ready <= ready_by)
    }

    /// The moment the answer is waited for until, the helper ready since
    /// `ready`: an answer's wait from when it came, or from `ready` where
    /// the helper became ready after. None where it is past the clock's
    /// end, which is no bound.
    fn deadline(&self, ready: Instant) -> Option<Instant> {
        self.came.max(ready).checked_add(self.answer_within)
    }
}

atomos_error::error! {
    /// Why a question was not answered.
    #[derive(Debug)]
    pub enum Failure {
        /// The question's wait ran out before it was asked: it waited its time
        /// behind others, and the helper was not asked it.
        #[error("the question's time ran out before the answers helper was asked it")]
        Late,
        /// The helper was still starting when an answer's wait could no longer
        /// end within what is shown: the question was not asked, and the helper
        /// is kept for the next.
        #[error("the answers helper was still starting when the question's time ran out")]
        Starting,
        /// The helper failed: it could not be started, its channel failed, it
        /// had not answered by the deadline once ready, it ended, or its
        /// answer, or its word that it is ready, does not read. It was ended.
        #[error(transparent)]
        Helper(#[from] parent::Failure<answer::Malformed>),
    }
}

impl Failure {
    /// Whether the helper is ended for it: for every failure but a
    /// question not asked, which leaves the helper as it is.
    const fn ends_the_helper(&self) -> bool {
        !matches!(self, Self::Late | Self::Starting)
    }
}

/// A helper started, and when its word that it is ready was read: none
/// while it starts.
#[derive(Debug)]
struct Helper {
    /// The helper.
    started: Started,
    /// When its word that it is ready was read.
    ready: Option<Instant>,
}

impl Held for Helper {
    fn ended(&mut self) -> bool {
        self.started.ended()
    }

    /// Idle only once it is ready: a helper still starting is kept
    /// whatever the time.
    fn idles(&self) -> bool {
        self.ready.is_some()
    }
}

/// The Calculator's side of the answers helper.
#[derive(Debug)]
pub struct Answerer {
    /// The helper's program, an absolute path of the image.
    program: PathBuf,
    /// The helper, where one is kept, ready or still starting.
    kept: Kept<(), Helper>,
    /// An answer as it is received.
    buffer: Vec<u8>,
}

impl Answerer {
    /// An answerer of the helper `program`, started at the first question.
    #[must_use]
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            kept: Kept::new(IDLE),
            buffer: Vec::with_capacity(MAXIMUM_ANSWER),
        }
    }

    /// Whether a helper is kept, ready or still starting.
    #[must_use]
    pub const fn is_running(&self) -> bool {
        self.kept.is_kept()
    }

    /// The helper's answer to `question` within `bounds`; the helper
    /// started first where none is kept.
    ///
    /// # Errors
    ///
    /// [`Failure::Late`] where the question's wait ran out before it could
    /// be asked, and [`Failure::Starting`] where the helper was still
    /// starting when it could no longer be: the question is not asked, and
    /// the helper is left as it is. Every other [`Failure`] ends the
    /// helper, and the next question starts another.
    pub fn ask(&mut self, question: &Question, bounds: &Bounds) -> Result<Answer, Failure> {
        let asked = self.answered(question, bounds);
        if asked.as_ref().is_err_and(Failure::ends_the_helper) {
            self.kept.end();
        }
        asked
    }

    /// When the helper kept, if any, is to be ended unasked
    /// ([`Answerer::rest`]).
    #[must_use]
    pub fn idle_until(&self) -> Option<Instant> {
        self.kept.idle_until()
    }

    /// The helper ended where it was not asked for [`IDLE`] once ready.
    pub fn rest(&mut self) {
        self.kept.rest(Instant::now());
    }

    /// The helper ended, where one is kept, and waited for.
    pub fn end(&mut self) {
        self.kept.end();
    }

    /// The kept helper's answer to `question` within `bounds`, one started
    /// where none is.
    fn answered(&mut self, question: &Question, bounds: &Bounds) -> Result<Answer, Failure> {
        let program = &self.program;
        let helper = self.kept.helper((), Instant::now(), || {
            Started::start(&Start {
                name: NAME,
                program,
                arguments: &[],
                input: None,
                further: &[],
            })
            .map(|started| Helper {
                started,
                ready: None,
            })
        })?;
        let ready = if let Some(ready) = helper.ready {
            ready
        } else {
            // Its word that it is ready waited for, as long as an answer's
            // whole wait would still end within what is shown; the helper
            // left starting where it does not come by then.
            let until = bounds.ready_by().map_or_else(Deadline::never, |at| {
                Deadline::at(at, bounds.shown_within.saturating_sub(bounds.answer_within))
            });
            let word = helper
                .started
                .awaited::<Readiness, answer::Malformed>(&mut self.buffer, &until)?;
            if word.is_none() {
                return Err(Failure::Starting);
            }
            *helper.ready.insert(Instant::now())
        };
        // A helper ready only once the question's time to be asked had
        // passed -- its word read late, the thread kept from a processor
        // after the wait woke, or read for an earlier question that came
        // with this one -- leaves no answer's wait within what is shown:
        // the question is not asked, and the helper kept for the next.
        if !bounds.in_time(ready) {
            return Err(Failure::Starting);
        }
        let deadline = match bounds.deadline(ready) {
            Some(at) => {
                let within = at.saturating_duration_since(Instant::now());
                if within.is_zero() {
                    return Err(Failure::Late);
                }
                Deadline::at(at, within)
            }
            None => Deadline::never(),
        };
        helper
            .started
            .send(&question.bytes(), &[], &deadline, None)?;
        let received = helper.started.receive::<Answers, answer::Malformed>(
            &mut self.buffer,
            &deadline,
            None,
        )?;
        Ok(received.message)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use proptest::prelude::*;

    use super::Bounds;
    use crate::answers::WAIT;

    /// Bounds that came now, an answer waited for `answer` and shown for
    /// `shown`.
    fn bounds(answer: Duration, shown: Duration) -> Bounds {
        Bounds {
            came: Instant::now(),
            answer_within: answer,
            shown_within: shown,
        }
    }

    /// Verifies: R21.6. Technique: partition (a helper ready before the
    /// question came, one ready after; what is shown longer than an
    /// answer's wait, shorter, and past the clock's end). Oracle:
    /// specification (the wait counts from when the helper can answer; a
    /// helper still starting is waited for while an answer's whole wait
    /// still ends within what is shown).
    #[test]
    fn the_wait_counts_from_when_the_helper_can_answer() {
        // The front's: a quarter of the shell's second.
        let quarter = WAIT;
        let second = WAIT * 4;
        let asked = bounds(quarter, second);
        let before = asked.came.checked_sub(second).expect("a second before");
        let after = asked.came + quarter;
        assert_eq!(asked.ready_by(), Some(asked.came + quarter * 3));
        assert!(asked.in_time(before) && asked.in_time(asked.came + quarter * 3));
        assert!(!asked.in_time(asked.came + second));
        assert_eq!(asked.deadline(before), Some(asked.came + quarter));
        assert_eq!(asked.deadline(after), Some(after + quarter));
        // Shown no longer than an answer's wait: nothing left to wait for
        // a start.
        let short = bounds(second, quarter);
        assert_eq!(short.ready_by(), Some(short.came));
        // Past the clock's end: no bound.
        let endless = bounds(quarter, Duration::MAX);
        assert_eq!(endless.ready_by(), None);
        assert!(endless.in_time(after));
        assert_eq!(bounds(Duration::MAX, second).deadline(after), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R21.6. Technique: property. Oracle: invariant (a
        /// question asked of a helper ready by its time is answered, or
        /// given up, within what is shown: decision 0262 point 6).
        #[test]
        fn a_question_asked_in_time_ends_within_what_is_shown(
            answer in 0_u64..10_000,
            shown in 0_u64..10_000,
            ready in 0_u64..10_000,
        ) {
            let asked = bounds(Duration::from_millis(answer), Duration::from_millis(shown));
            let ready = asked.came + Duration::from_millis(ready);
            let deadline = asked.deadline(ready).expect("a deadline");
            prop_assert!(deadline >= ready && deadline >= asked.came);
            if asked.in_time(ready) && answer <= shown {
                prop_assert!(deadline <= asked.came + Duration::from_millis(shown));
            }
        }
    }
}
