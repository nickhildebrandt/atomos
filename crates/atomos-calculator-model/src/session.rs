// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/math-equation.vala`; ported to Rust, a solve a job of an
//! owned snapshot that a flag cancels.
//!
//! What a solve does with the display: lib/math-equation.vala's `solve`,
//! `solve_real`, `look_for_answer`, `show_in_progress`,
//! `repeat_last_operation`, `factorize`, `factorize_real` and the half of
//! `clear` that stops a solve.
//!
//! A [`Session`] holds the [`Editor`] and is idle or solving. Upstream
//! started a thread that read the display, the variables and the
//! serialiser while the person went on typing, wrote the variables from
//! there, and on Clear only stopped waiting while the thread computed on
//! (the porting specification, 13 #2 and #3). Here [`Session::solve`] and
//! [`Session::factorise`] hand the program a [`Job`]: an owned snapshot of
//! all it reads -- the equation, the settings, clones of the variables, the
//! functions and the units, the answer -- and a flag that cancels it. The
//! program runs [`Job::run`] on a thread of its own and hands the
//! [`Outcome`] to [`Session::finish`], which shows it and returns what the
//! program applies: an assignment or a definition, the history view's entry,
//! and, for `=` pressed on an answer, the job that solves the repeated
//! operation. [`Session::clear`] cancels a running job, and an outcome of a
//! job the session no longer waits for is ignored. The model starts no
//! thread and never waits; after [`PROGRESS_DELAY`] the program calls
//! [`Session::show_progress`], which says "Calculating" while a job runs.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::budget::{Budget, Limits};
use crate::editor::{Editor, HistoryEntry, NumberMode};
use crate::equation::{self, Effect, Environment, Evaluation, LastOperation, Settings};
use crate::error::Error;
use crate::functions::Functions;
use crate::number::{Number, RandomStream};
use crate::serialiser::Serialiser;
use crate::text::{self, Text};
use crate::units::Units;
use crate::variables::Variables;

/// How long a job runs before the status line says "Calculating"
/// (`show_in_progress`'s timeout, 100 ms upstream).
pub const PROGRESS_DELAY: Duration = Duration::from_millis(100);

/// The display and the solve that may be running on it.
#[derive(Debug)]
pub struct Session {
    /// The display.
    editor: Editor,
    /// The job the session waits for, and the flag that cancels it.
    running: Option<(u64, Arc<AtomicBool>)>,
    /// The last job's number.
    jobs: u64,
}

/// A solve or a factorisation to run on the program's thread: what it
/// reads, owned, and the flag that cancels it.
#[derive(Debug)]
pub struct Job {
    /// The job's number in its session.
    number: u64,
    /// Set when the session no longer waits for it.
    cancelled: Arc<AtomicBool>,
    /// What it does.
    task: Task,
}

/// What a job does.
#[derive(Debug)]
enum Task {
    /// Evaluates the equation.
    Evaluate {
        /// To solve it, or to find the operation `=` repeats.
        repeat: bool,
        /// The equation.
        equation: String,
        /// How it is read and computed.
        settings: Settings,
        /// The names it may use.
        names: Names,
        /// The last answer, `_`.
        answer: Number,
        /// Where `rand` draws from.
        random: RandomStream,
    },
    /// Factorises an integer and writes its factors.
    Factorise {
        /// The integer.
        integer: Number,
        /// How the factors are written.
        serialiser: Serialiser,
    },
}

/// The names an expression may use, owned by a job.
#[derive(Debug)]
struct Names {
    /// The person's variables.
    variables: Variables,
    /// The person's functions.
    functions: Functions,
    /// The units.
    units: Units,
    /// The conversion keywords.
    keywords: Vec<String>,
}

/// What a job came to, for [`Session::finish`].
#[derive(Debug)]
pub struct Outcome {
    /// The job's number.
    number: u64,
    /// What it came to.
    result: Finding,
}

/// What a job found.
#[derive(Debug)]
enum Finding {
    /// The equation evaluated, or why not.
    Solved {
        /// The equation.
        equation: String,
        /// Its evaluation.
        evaluation: Result<Box<Evaluation>, Error>,
    },
    /// The operation `=` repeats, where the equation ends in one, and the
    /// names and the stream of random numbers the next job goes on with.
    Repeated {
        /// The operation.
        operation: Option<LastOperation>,
        /// The names.
        names: Names,
        /// The stream `rand` drew from, which the next job draws on from.
        random: RandomStream,
    },
    /// The factors written, `\u{d7}` between them; none where the job was
    /// cancelled, whose outcome no session waits for, or where a factor is
    /// beyond what the fixed format writes, which upstream wrote as zero.
    Factorised(Option<String>),
}

/// What the program applies once a job is finished.
#[derive(Debug, Default)]
pub struct Finished {
    /// The assignment or definition the expression asked for.
    pub effect: Option<Effect>,
    /// The solved equation for the history view (`history_signal`).
    pub history: Option<HistoryEntry>,
    /// The next job to run: the solve of the operation `=` repeated.
    pub job: Option<Job>,
}

impl Session {
    /// A session on a display.
    #[must_use]
    pub fn new(editor: Editor) -> Self {
        Self {
            editor,
            running: None,
            jobs: 0,
        }
    }

    /// The display.
    #[must_use]
    pub fn editor(&self) -> &Editor {
        &self.editor
    }

    /// The display, to edit.
    pub fn editor_mut(&mut self) -> &mut Editor {
        &mut self.editor
    }

    /// Whether a job runs (`in_solve`).
    #[must_use]
    pub fn is_solving(&self) -> bool {
        self.running.is_some()
    }

    /// Solves the display (`solve`): nothing while a job runs or for an
    /// empty display; on a shown answer, its equation back where a solve
    /// made it, and the job that finds the operation to repeat on it; else
    /// the job that evaluates the equation, its `rand` drawing from the
    /// stream `random` gives -- asked only where a job starts -- and so
    /// does the job of `=` repeated after it.
    ///
    /// # Errors
    ///
    /// What `random` answered where it gave no stream: no job starts, and
    /// the display is as it was.
    pub fn solve<E>(
        &mut self,
        variables: &Variables,
        functions: &Functions,
        units: &Units,
        keywords: &[&str],
        random: impl FnOnce() -> Result<RandomStream, E>,
    ) -> Result<Option<Job>, E> {
        if self.running.is_some() || self.editor.is_empty() {
            return Ok(None);
        }
        let random = random()?;
        let names = Names {
            variables: variables.clone(),
            functions: functions.clone(),
            units: units.clone(),
            keywords: keywords
                .iter()
                .map(|keyword| (*keyword).to_owned())
                .collect(),
        };
        Ok(Some(self.solve_with(names, random)))
    }

    /// Factorises the display's integer (`factorize`): nothing while a job
    /// runs or for an empty display; "Need an integer to factorize" for
    /// anything but an integer; else the job that factorises it.
    pub fn factorise(&mut self) -> Option<Job> {
        if self.running.is_some() || self.editor.is_empty() {
            return None;
        }
        let integer = self
            .editor
            .number()
            .filter(|number| number.is_integer() && !self.editor.is_sign_radix());
        let Some(integer) = integer else {
            self.editor
                .set_status(Some(Text::of(text::FACTORISE_INTEGER)));
            return None;
        };
        let serialiser = self.editor.serialiser().clone();
        Some(self.start(Task::Factorise {
            integer,
            serialiser,
        }))
    }

    /// Says "Calculating" while a job runs (`show_in_progress`), which the
    /// program calls [`PROGRESS_DELAY`] after it started one.
    pub fn show_progress(&mut self) {
        if self.running.is_some() {
            self.editor.set_status(Some(Text::of(text::CALCULATING)));
        }
    }

    /// Empties the display (`clear`) and cancels the running job.
    pub fn clear(&mut self) {
        self.cancel();
        self.editor.clear();
    }

    /// Shows what a job came to (`look_for_answer`): an answer as the
    /// display's, a failure on the status line with the characters it is
    /// about selected, factors as the display's text. An outcome of a job
    /// the session does not wait for changes nothing.
    pub fn finish(&mut self, outcome: Outcome) -> Finished {
        if self
            .running
            .as_ref()
            .is_none_or(|(number, _)| *number != outcome.number)
        {
            return Finished::default();
        }
        self.running = None;
        self.editor.set_solving(false);
        match outcome.result {
            Finding::Solved {
                evaluation: Ok(evaluation),
                ..
            } => {
                self.editor.set_status(None);
                let history = self.editor.set_result(
                    evaluation.value,
                    evaluation.representation_base,
                    evaluation.form,
                );
                Finished {
                    effect: evaluation.effect,
                    history: Some(history),
                    job: None,
                }
            }
            Finding::Solved {
                equation,
                evaluation: Err(error),
            } => {
                self.editor.show_error(&error, &equation);
                Finished::default()
            }
            Finding::Repeated {
                operation: Some(operation),
                names,
                random,
            } => {
                let operand = self.editor.write(&operation.operand);
                self.editor
                    .repeat_operation(&format!("{}{operand}", operation.operator));
                Finished {
                    job: Some(self.solve_with(names, random)),
                    ..Finished::default()
                }
            }
            Finding::Factorised(Some(factors)) => {
                self.editor.set_status(None);
                self.editor.set(&factors);
                Finished::default()
            }
            Finding::Repeated {
                operation: None, ..
            }
            | Finding::Factorised(None) => Finished::default(),
        }
    }

    /// Solve's body, with the names owned, on a display that is not
    /// empty and no job running.
    fn solve_with(&mut self, names: Names, random: RandomStream) -> Job {
        let repeat = self.editor.is_result();
        if repeat && self.editor.is_real_answer() {
            self.editor.undo();
        }
        if !repeat {
            self.editor.set_number_mode(NumberMode::Normal);
        }
        let task = Task::Evaluate {
            repeat,
            equation: self.editor.equation(),
            settings: self.editor.settings(),
            names,
            answer: self.editor.answer().clone(),
            random,
        };
        self.start(task)
    }

    /// Starts a job: the session solves until its outcome comes.
    fn start(&mut self, task: Task) -> Job {
        self.jobs += 1;
        let cancelled = Arc::new(AtomicBool::new(false));
        self.running = Some((self.jobs, Arc::clone(&cancelled)));
        self.editor.set_solving(true);
        Job {
            number: self.jobs,
            cancelled,
            task,
        }
    }

    /// Cancels the running job: its flag set, its outcome ignored.
    fn cancel(&mut self) {
        if let Some((_, cancelled)) = self.running.take() {
            // Ordering: Relaxed -- a cancel flag that publishes no data: the job that polls
            // it (`Budget::check`) only stops, reading nothing written here before it.
            cancelled.store(true, Ordering::Relaxed);
        }
        self.editor.set_solving(false);
    }
}

impl Drop for Session {
    /// Cancels the running job, which nobody waits for any more.
    fn drop(&mut self) {
        self.cancel();
    }
}

impl Job {
    /// Runs the job, bounded by the interactive limits and cancelled by
    /// its session (`solve_real`, `factorize_real`): on the program's
    /// thread, never the one that shows the display.
    #[must_use]
    pub fn run(self) -> Outcome {
        let mut budget = Budget::new(Limits::interactive()).cancelled_by(self.cancelled);
        let result = match self.task {
            Task::Evaluate {
                repeat,
                equation,
                settings,
                names,
                answer,
                mut random,
            } => {
                let keywords: Vec<&str> = names.keywords.iter().map(String::as_str).collect();
                let environment = Environment {
                    settings,
                    variables: &names.variables,
                    functions: &names.functions,
                    units: &names.units,
                    answer: Some(&answer),
                    keywords: &keywords,
                };
                let evaluation =
                    equation::evaluate(&equation, &environment, Some(&mut random), &mut budget);
                if repeat {
                    let operation = evaluation
                        .ok()
                        .and_then(|evaluation| evaluation.last_operation);
                    Finding::Repeated {
                        operation,
                        names,
                        random,
                    }
                } else {
                    Finding::Solved {
                        equation,
                        evaluation: evaluation.map(Box::new),
                    }
                }
            }
            Task::Factorise {
                integer,
                serialiser,
            } => Finding::Factorised(written_factors(&integer, &serialiser, &mut budget).ok()),
        };
        Outcome {
            number: self.number,
            result,
        }
    }
}

/// The prime factors of an integer as the serialiser writes them,
/// `\u{d7}` between them (`factorize_real`).
fn written_factors(
    integer: &Number,
    serialiser: &Serialiser,
    budget: &mut Budget,
) -> Result<String, Error> {
    let factors = integer.factorise(budget)?;
    factors
        .iter()
        .map(|factor| serialiser.write(factor, budget))
        .collect::<Result<Vec<String>, Error>>()
        .map(|written| written.join("\u{d7}"))
}
