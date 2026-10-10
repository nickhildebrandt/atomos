// SPDX-License-Identifier: Apache-2.0

//! The route: every step a command takes, known before the first, and each of
//! them as it runs and as it ends.
//!
//! A command adds its steps, plans the route -- which says how many there are
//! -- and walks it. A step that runs is one line with the activity indicator
//! and the time it has taken; once anything it does is logged, a line of its
//! own under it says what it is doing now; and under every running step the
//! bar over the whole route with *step 9 of 41*. A step that ends becomes a
//! line of its own, above, with the check mark and what it took; a step that
//! fails says so in the same place.
//!
//! A command may run a few steps before it can know the rest -- reading the
//! configuration is how a build learns its plan. Those are steps like any
//! other, and their lines are held until the route is planned, then said with
//! their places on it: what the reader sees is one route, numbered from one.
//!
//! Where nothing is drawn -- a pipe, a log -- a finished step is still its
//! line, and nothing else is: no indicator, no bar, no line redrawn.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use indicatif::{MultiProgress, ProgressBar, ProgressState, ProgressStyle};

use crate::Output;
use crate::look::{self, CHECK, Look};

/// A route, from the first step to the last.
pub struct Route {
    output: Output,
    shared: Arc<Shared>,
}

impl std::fmt::Debug for Route {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.shared.state();
        formatter
            .debug_struct("Route")
            .field("title", &self.shared.title)
            .field("steps", &state.steps.len())
            .field("planned", &state.planned)
            .finish_non_exhaustive()
    }
}

/// What a route and the log share: the log's lines name what a running step
/// is doing.
pub(crate) struct Shared {
    title: String,
    state: Mutex<State>,
}

struct State {
    steps: Vec<Step>,
    planned: bool,
    /// Steps that ended before the route was planned, said once it is.
    held: Vec<usize>,
    /// The bar under the running steps, once the route is planned.
    overall: Option<ProgressBar>,
    /// Running steps, in the order they began: the last is the one a log
    /// line is about.
    running: Vec<usize>,
    started: Instant,
}

struct Step {
    name: String,
    phase: Phase,
}

enum Phase {
    Waiting,
    Running {
        since: Instant,
        bar: Option<ProgressBar>,
        /// What it is doing now, under it: there once anything is logged.
        doing: Option<ProgressBar>,
    },
    Done {
        took: Duration,
        cached: bool,
    },
    Failed {
        took: Duration,
    },
}

/// How a step ended, besides failing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// It did its work.
    Done,
    /// Its result was kept from an earlier run.
    Cached,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        // Nothing that holds it can panic; a poisoned lock is still the state.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A line the log said, as what the newest running step is doing now:
    /// on a line of its own under the step's, which it never makes longer.
    pub(crate) fn said(&self, look: Look, bars: &MultiProgress, text: &str) {
        let mut state = self.state();
        let Some(&index) = state.running.last() else {
            return;
        };
        let Some(Step {
            phase:
                Phase::Running {
                    bar: Some(bar),
                    doing,
                    ..
                },
            ..
        }) = state.steps.get_mut(index)
        else {
            return;
        };
        // One line of it, without what would move the cursor.
        let line: String = text
            .lines()
            .next()
            .unwrap_or_default()
            .chars()
            .filter(|character| !character.is_control())
            .collect();
        let line = line.trim();
        if line.is_empty() {
            return;
        }
        let doing = doing.get_or_insert_with(|| {
            let doing = bars.insert_after(bar, ProgressBar::new_spinner());
            doing.set_style(doing_style(look));
            doing
        });
        doing.set_message(line.to_owned());
    }
}

impl Route {
    /// A route with nothing on it yet, under a title: `Build office_gateway`.
    pub(crate) fn new(output: Output, title: String) -> Self {
        let shared = Arc::new(Shared {
            title,
            state: Mutex::new(State {
                steps: Vec::new(),
                planned: false,
                held: Vec::new(),
                overall: None,
                running: Vec::new(),
                started: Instant::now(),
            }),
        });
        output.follow(&shared);
        Self { output, shared }
    }

    /// Put a step on the route; answers its place, counting from nought.
    ///
    /// Every step is added before the route is planned. One added later
    /// lengthens it: the count was wrong, and the bar says the right one from
    /// then on rather than stopping the command over it.
    pub fn add(&self, name: impl Into<String>) -> usize {
        let mut state = self.shared.state();
        state.steps.push(Step {
            name: name.into(),
            phase: Phase::Waiting,
        });
        let total = state.steps.len();
        if let Some(overall) = &state.overall {
            overall.set_length(total as u64);
        }
        total - 1
    }

    /// Every step is on the route: say how many there are, and the steps that
    /// already ended, with their places.
    pub fn plan(&self) {
        let mut state = self.shared.state();
        if state.planned {
            return;
        }
        state.planned = true;
        let look = self.output.look();
        let total = state.steps.len();
        self.output.emit(&format!(
            "{} {}",
            look.strong(&self.shared.title),
            look.dim(&format!(
                "\u{b7} {total} step{}",
                if total == 1 { "" } else { "s" }
            ))
        ));
        for index in std::mem::take(&mut state.held) {
            self.output
                .emit(&line(look, &state, index, self.output.width()));
        }
        if self.output.drawn() {
            let done = state
                .steps
                .iter()
                .filter(|step| matches!(step.phase, Phase::Done { .. }))
                .count();
            let overall = self
                .output
                .bars()
                .add(ProgressBar::new(total as u64).with_position(done as u64));
            overall.set_style(overall_style(look));
            overall.set_message(step_of(state.running.last().copied(), done, total));
            overall.enable_steady_tick(TICK);
            state.overall = Some(overall);
        }
    }

    /// A step begins.
    pub fn begin(&self, index: usize) {
        let mut state = self.shared.state();
        if index >= state.steps.len() {
            return;
        }
        let total = state.planned.then_some(state.steps.len());
        let look = self.output.look();
        let bar = self.output.drawn().then(|| {
            let bar = ProgressBar::new_spinner();
            let bar = match &state.overall {
                Some(overall) => self.output.bars().insert_before(overall, bar),
                None => self.output.bars().add(bar),
            };
            bar.set_style(running_style(look));
            bar.set_prefix(look.place(index, total));
            bar.enable_steady_tick(TICK);
            bar
        });
        let Some(step) = state.steps.get_mut(index) else {
            return;
        };
        if let Some(bar) = &bar {
            bar.set_message(step.name.clone());
        }
        step.phase = Phase::Running {
            since: Instant::now(),
            bar,
            doing: None,
        };
        state.running.push(index);
        if let Some(overall) = &state.overall {
            let done = overall.position();
            overall.set_message(step_of(
                Some(index),
                usize::try_from(done).unwrap_or(0),
                state.steps.len(),
            ));
        }
    }

    /// How far a step that moves bytes is: `done` of `total`.
    pub fn bytes(&self, index: usize, done: u64, total: u64) {
        let state = self.shared.state();
        let Some(Step {
            phase: Phase::Running { bar: Some(bar), .. },
            ..
        }) = state.steps.get(index)
        else {
            return;
        };
        if bar.length() != Some(total) {
            bar.set_length(total);
            bar.set_style(bytes_style(self.output.look()));
        }
        bar.set_position(done);
    }

    /// A step ended.
    pub fn end(&self, index: usize, how: Ended) {
        self.ended(index, |took| match how {
            Ended::Done => Phase::Done {
                took,
                cached: false,
            },
            Ended::Cached => Phase::Done { took, cached: true },
        });
    }

    /// A step failed: said in its place, and the route stops there. What
    /// failed is the error's to say, which the command says next.
    pub fn fail(&self, index: usize) {
        self.ended(index, |took| Phase::Failed { took });
    }

    fn ended(&self, index: usize, phase: impl FnOnce(Duration) -> Phase) {
        let mut state = self.shared.state();
        let Some(step) = state.steps.get_mut(index) else {
            return;
        };
        let took = match std::mem::replace(&mut step.phase, Phase::Waiting) {
            Phase::Running { since, bar, doing } => {
                for bar in bar.iter().chain(&doing) {
                    bar.finish_and_clear();
                    self.output.bars().remove(bar);
                }
                since.elapsed()
            }
            _ => Duration::ZERO,
        };
        step.phase = phase(took);
        let failed = matches!(step.phase, Phase::Failed { .. });
        state.running.retain(|running| *running != index);
        if let Some(overall) = &state.overall {
            if !failed {
                overall.inc(1);
            }
            let done = usize::try_from(overall.position()).unwrap_or(0);
            overall.set_message(step_of(
                state.running.last().copied(),
                done,
                state.steps.len(),
            ));
        }
        let (look, width) = (self.output.look(), self.output.width());
        if state.planned {
            self.output.emit(&line(look, &state, index, width));
        } else if failed {
            // The route will not be planned now. What did end is said first,
            // in its order: it is part of what the reader needs.
            for held in std::mem::take(&mut state.held) {
                self.output.emit(&line(look, &state, held, width));
            }
            self.output.emit(&line(look, &state, index, width));
        } else {
            state.held.push(index);
        }
    }

    /// Run a step: begin it, do it, end it -- or fail it, and answer why.
    ///
    /// # Errors
    ///
    /// What the step returned.
    pub fn run<T, E>(&self, index: usize, step: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
        self.begin(index);
        let result = step();
        match &result {
            Ok(_) => self.end(index, Ended::Done),
            Err(_) => self.fail(index),
        }
        result
    }

    /// Put a step on the route and run it at once: the steps a command takes
    /// before it knows the rest.
    ///
    /// # Errors
    ///
    /// What the step returned.
    pub fn step<T, E>(
        &self,
        name: impl Into<String>,
        step: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        let index = self.add(name);
        self.run(index, step)
    }

    /// The route is walked: take the bar away.
    pub fn finish(&self) {
        let mut state = self.shared.state();
        if let Some(overall) = state.overall.take() {
            overall.finish_and_clear();
            self.output.bars().remove(&overall);
        }
    }

    /// How long the route has taken so far.
    #[must_use]
    pub fn elapsed(&self) -> Duration {
        self.shared.state().started.elapsed()
    }
}

impl Drop for Route {
    /// Nothing of a route outlives it on the screen: a command that stops
    /// halfway leaves its lines, not its indicators -- and the lines of the
    /// steps that ended before it knew its length, which would otherwise never
    /// be said.
    fn drop(&mut self) {
        let mut state = self.shared.state();
        if !state.planned {
            let (look, width) = (self.output.look(), self.output.width());
            for held in std::mem::take(&mut state.held) {
                self.output.emit(&line(look, &state, held, width));
            }
        }
        for step in &mut state.steps {
            if let Phase::Running { bar, doing, .. } = &step.phase {
                for bar in bar.iter().chain(doing) {
                    bar.finish_and_clear();
                    self.output.bars().remove(bar);
                }
            }
        }
        if let Some(overall) = state.overall.take() {
            overall.finish_and_clear();
            self.output.bars().remove(&overall);
        }
    }
}

/// How often a running step's indicator and time move.
const TICK: Duration = Duration::from_millis(100);

/// The line of a step that ended.
fn line(look: Look, state: &State, index: usize, width: usize) -> String {
    let total = state.planned.then_some(state.steps.len());
    let Some(step) = state.steps.get(index) else {
        return String::new();
    };
    let place = look.place(index, total);
    match &step.phase {
        Phase::Done { took, cached } => {
            let right = if *cached {
                look.dim("cached")
            } else {
                look.dim(&look::duration(*took))
            };
            look::spread(
                &format!(" {} {place} {}", look.good(CHECK), step.name),
                &right,
                width,
            )
        }
        Phase::Failed { took } => look::spread(
            &format!("   {place} {}", step.name),
            &look.bad(&format!("failed after {}", look::duration(*took))),
            width,
        ),
        Phase::Waiting | Phase::Running { .. } => format!("   {place} {}", step.name),
    }
}

/// What the bar under the steps says.
fn step_of(running: Option<usize>, done: usize, total: usize) -> String {
    match running {
        Some(index) => format!("Step {} of {total}", index + 1),
        None => format!("{done} of {total} done"),
    }
}

/// A running step: the indicator, its place, its name and what it does now,
/// and the time it has taken.
fn running_style(look: Look) -> ProgressStyle {
    let template = if look.colour() {
        " {spinner:.cyan} {prefix} {wide_msg} {took:.dim}"
    } else {
        " {spinner} {prefix} {wide_msg} {took}"
    };
    ProgressStyle::with_template(template)
        .unwrap_or_else(|_| ProgressStyle::default_spinner())
        .tick_strings(look::SPINNER)
        .with_key("took", took)
}

/// What a running step is doing now: the newest line it logged, dim, under
/// it and set off from it, cut where the terminal ends.
fn doing_style(look: Look) -> ProgressStyle {
    let template = if look.colour() {
        format!("   {} {{wide_msg:.dim}}", look.dim(look::ACTIVITY))
    } else {
        format!("   {} {{wide_msg}}", look::ACTIVITY)
    };
    ProgressStyle::with_template(&template).unwrap_or_else(|_| ProgressStyle::default_spinner())
}

/// A running step that moves bytes: how many, how fast, how long still.
fn bytes_style(look: Look) -> ProgressStyle {
    let template = if look.colour() {
        " {spinner:.cyan} {prefix} {wide_msg} {bar:24.green/dim} {binary_bytes:>9} of \
         {binary_total_bytes:<9} {binary_bytes_per_sec:>11} {eta:>4} {took:.dim}"
    } else {
        " {spinner} {prefix} {wide_msg} {bar:24} {binary_bytes:>9} of {binary_total_bytes:<9} \
         {binary_bytes_per_sec:>11} {eta:>4} {took}"
    };
    ProgressStyle::with_template(template)
        .unwrap_or_else(|_| ProgressStyle::default_bar())
        .tick_strings(look::SPINNER)
        .progress_chars(look::BAR)
        .with_key("took", took)
}

/// The bar over the whole route.
fn overall_style(look: Look) -> ProgressStyle {
    let template = if look.colour() {
        "   {bar:32.green/dim} {wide_msg} {took:.dim}"
    } else {
        "   {bar:32} {wide_msg} {took}"
    };
    ProgressStyle::with_template(template)
        .unwrap_or_else(|_| ProgressStyle::default_bar())
        .progress_chars(look::BAR)
        .with_key("took", took)
}

/// The time a bar has been there, the way every time is written.
fn took(state: &ProgressState, out: &mut dyn std::fmt::Write) {
    let _ = out.write_str(&look::duration(state.elapsed()));
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tracing::Level;

    use super::{Ended, Phase};
    use crate::{Output, Sink};

    #[test]
    fn what_a_step_does_now_is_a_line_of_its_own_under_it() {
        // Drawn, so that a running step has a line to stay short: the newest
        // logged line goes under it, and the step's own line keeps its name.
        let output = Output::with(
            false,
            true,
            false,
            Sink::Kept(Arc::new(Mutex::new(Vec::new()))),
        );
        let route = output.route("Build gw");
        let step = route.add("Install packages: chromium");
        route.plan();
        route.begin(step);
        output.logged(
            Level::INFO,
            "sandbox",
            "Unpacking chromium (140.0-1) ...\nmore",
        );
        {
            let state = route.shared.state();
            let Phase::Running {
                bar: Some(bar),
                doing: Some(doing),
                ..
            } = &state.steps[step].phase
            else {
                panic!("a running step with a line under it");
            };
            assert_eq!(bar.message(), "Install packages: chromium");
            assert_eq!(doing.message(), "Unpacking chromium (140.0-1) ...");
        }
        route.end(step, Ended::Done);
        assert!(matches!(
            route.shared.state().steps[step].phase,
            Phase::Done { .. }
        ));
    }
}
