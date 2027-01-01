// SPDX-License-Identifier: GPL-3.0-or-later

//! The Calculator's side of the answers helper: the helper started by the
//! parent's side of the desktop's helpers (decisions 0139 and 0350) --
//! the one framed channel as its descriptor 1, the Calculator's standard
//! error as 2, no input --, each question sent and its answer waited for
//! by the question's deadline in the one wait. A helper that does not
//! answer by it, whose answer does not read, or that ended, is ended and
//! waited for, and the next question starts another: a hung or crashed
//! helper costs the one question it was asked, never the search's section
//! after it.
//!
//! The helper is kept between questions -- research central-search §4.2's
//! answers kept warm -- for [`IDLE`] after the last, and ended then
//! ([`Answerer::rest`]); the answerer's drop ends it. Every question is
//! of one origin, what the person types into the search.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_confinement::channel::Messages;
use atomos_confinement::parent::{self, Deadline, Kept, Start, Started};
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

atomos_error::error! {
    /// Why a question was not answered.
    #[derive(Debug)]
    pub enum Failure {
        /// The question's deadline passed before it was asked: it waited its
        /// time behind others, and the helper was not asked it.
        #[error("the question's time ran out before the answers helper was asked it")]
        Late,
        /// The helper failed: it could not be started, its channel failed, it
        /// had not answered by the deadline, it ended, or its answer does not
        /// read. It was ended.
        #[error(transparent)]
        Helper(#[from] parent::Failure<answer::Malformed>),
    }
}

/// The Calculator's side of the answers helper.
#[derive(Debug)]
pub struct Answerer {
    /// The helper's program, an absolute path of the image.
    program: PathBuf,
    /// The helper, where one is kept.
    kept: Kept<()>,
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

    /// Whether a helper is kept.
    #[must_use]
    pub const fn is_running(&self) -> bool {
        self.kept.is_kept()
    }

    /// The helper's answer to `question`, waited for `within` at most; the
    /// helper started first where none is kept.
    ///
    /// # Errors
    ///
    /// [`Failure`], saying why no answer came; the helper is ended then,
    /// and the next question starts another.
    pub fn ask(&mut self, question: &Question, within: Duration) -> Result<Answer, Failure> {
        self.asked(question, &Deadline::after(within))
    }

    /// The helper's answer to `question` by `deadline`, the question's own
    /// -- the time it came and the wait it is given -- so that one that
    /// waited behind others is given what is left of its wait, not its
    /// whole wait again; the helper started first where none is kept.
    ///
    /// # Errors
    ///
    /// [`Failure::Late`] where `deadline` passed before the question was
    /// asked: it is not asked, and the helper is left as it is. Else as
    /// [`Answerer::ask`], a deadline's failure saying what was left.
    pub fn ask_by(&mut self, question: &Question, deadline: Instant) -> Result<Answer, Failure> {
        let within = deadline.saturating_duration_since(Instant::now());
        if within.is_zero() {
            return Err(Failure::Late);
        }
        self.asked(question, &Deadline::at(deadline, within))
    }

    /// When the helper kept, if any, is to be ended unasked
    /// ([`Answerer::rest`]).
    #[must_use]
    pub fn idle_until(&self) -> Option<Instant> {
        self.kept.idle_until()
    }

    /// The helper ended where it was not asked for [`IDLE`].
    pub fn rest(&mut self) {
        self.kept.rest(Instant::now());
    }

    /// The helper ended, where one is kept, and waited for.
    pub fn end(&mut self) {
        self.kept.end();
    }

    /// The answer to `question` by `deadline`: any failure ends the
    /// helper, and the next question starts another.
    fn asked(&mut self, question: &Question, deadline: &Deadline) -> Result<Answer, Failure> {
        let asked = self.answered(question, deadline);
        if asked.is_err() {
            self.kept.end();
        }
        asked
    }

    /// The kept helper's answer to `question`, one started where none is.
    fn answered(&mut self, question: &Question, deadline: &Deadline) -> Result<Answer, Failure> {
        let program = &self.program;
        let helper = self.kept.helper((), Instant::now(), || {
            Started::start(&Start {
                name: NAME,
                program,
                arguments: &[],
                input: None,
                further: &[],
            })
        })?;
        helper.send(&question.bytes(), &[], deadline, None)?;
        let received =
            helper.receive::<Answers, answer::Malformed>(&mut self.buffer, deadline, None)?;
        Ok(received.message)
    }
}
