// SPDX-License-Identifier: Apache-2.0

//! The route: every step a command takes, known before the first, and each of
//! them as it runs and as it ends.
//!
//! A command adds its steps, plans the route -- which says how many there are
//! -- and walks it. A step that runs is one line with the activity indicator
//! and the time it has taken, its place on the route -- `[9/41]` -- in it;
//! once anything it does is logged, a line of its own under it says what it
//! is doing now. A step that ends becomes a line of its own, above, with the
//! check mark and what it took; a step that fails says so in the same place.
//!
//! A command may run a few steps before it can know the rest -- reading the
//! configuration is how a build learns its plan. Those are steps like any
//! other, and their lines are held until the route is planned, then said with
//! their places on it: what the reader sees is one route, numbered from one.
//!
//! Where nothing is drawn -- a pipe, a log -- a finished step is still its
//! line, and nothing else is: no indicator, no line redrawn. A step that
//! still runs after thirty seconds says so there, and again at each later
//! bound, by the clock that draws a running step on a terminal: the
//! board's, which keeps a running step's time either way.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use atomos_terminal_text::{Margins, wrap};

use crate::board::{Board, Id, Line};
use crate::look::{self, CHECK, Look};
use crate::outcome::StepOutcome;
use crate::timeline::Timed;
use crate::{Ended, Output};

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
            .field("title", &self.shared.shown)
            .field("steps", &state.steps.len())
            .field("planned", &state.planned)
            .finish_non_exhaustive()
    }
}

/// What a route and the log share: the log's lines name what a running step
/// is doing.
pub(crate) struct Shared {
    /// The title as it was given, for the timeline, whose JSON holds any text.
    title: String,
    /// The title as a terminal is shown it: escaped.
    shown: String,
    state: Mutex<State>,
    /// Its track on the command's timeline, where one is asked for.
    track: Option<u64>,
    /// What a step added without saying is, for the timeline.
    timed: Timed,
}

struct State {
    steps: Vec<Step>,
    planned: bool,
    /// Steps that ended before the route was planned, said once it is.
    held: Vec<usize>,
    /// Running steps, in the order they began: the last is the one a log
    /// line is about.
    running: Vec<usize>,
    started: Instant,
}

struct Step {
    /// Its name as a terminal is shown it: escaped.
    name: String,
    /// Its name as it was given, for the timeline.
    given: String,
    /// What it is, for the timeline.
    timed: Timed,
    phase: Phase,
}

enum Phase {
    Waiting,
    Running {
        since: Instant,
        /// Its line on the board: drawn on a terminal, and where nothing is
        /// drawn the time the board keeps for a log's bounds.
        bar: Id,
        /// What it is doing now, under it: there once anything is logged.
        doing: Option<Id>,
    },
    /// It ended other than by failing: done, cached or unanswered.
    Done {
        took: Duration,
        how: Ended,
    },
    Failed {
        took: Duration,
    },
}

impl Phase {
    /// How the step ended, as its line and the timeline say it alike: read
    /// from the phase itself, so that the two never disagree; none for a
    /// step that has not ended.
    fn outcome(&self) -> Option<StepOutcome> {
        match self {
            Self::Done { how, .. } => Some(StepOutcome::from(*how)),
            Self::Failed { .. } => Some(StepOutcome::Failed),
            Self::Waiting | Self::Running { .. } => None,
        }
    }
}

/// A step of a route that ended, as its line says it: what
/// [`Route::timings`] answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timing {
    /// Its place on the route, counting from nought, as
    /// [`Route::begin`] and [`Route::end`] name it.
    pub at: usize,
    /// What it is called, as it was given: not escaped for a terminal.
    pub name: String,
    /// Its phase and module, as the timeline names them.
    pub timed: Timed,
    /// How long it took: the time its line says, measured once, from its
    /// beginning to its end.
    pub took: Duration,
    /// How it ended.
    pub how: Ended,
}

impl Timing {
    /// How it ended, in the timeline's and the build record's word:
    /// `ran`, `cached` or `unanswered` ([`StepOutcome::word`]).
    #[must_use]
    pub fn outcome(&self) -> &'static str {
        StepOutcome::from(self.how).word()
    }
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        // Nothing that holds it can panic; a poisoned lock is still the state.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A line the log said, escaped already, as what the newest running step
    /// is doing now: on a line of its own under the step's, which it never
    /// makes longer.
    pub(crate) fn said(&self, board: &Board, text: &str) {
        let mut state = self.state();
        let Some(&index) = state.running.last() else {
            return;
        };
        let Some(Step {
            phase: Phase::Running { bar, doing, .. },
            ..
        }) = state.steps.get_mut(index)
        else {
            return;
        };
        // Where nothing is drawn, nothing shows it.
        if !board.drawn() {
            return;
        }
        // Its first line: escaped already, it holds nothing that would move
        // the cursor.
        let line = text.lines().next().unwrap_or_default().trim();
        if line.is_empty() {
            return;
        }
        match doing {
            Some(doing) => board.update(*doing, |shown| *shown = Line::Doing(line.to_owned())),
            None => *doing = Some(board.add(Line::Doing(line.to_owned()), Some(*bar))),
        }
    }
}

impl Route {
    /// A route with nothing on it yet, under a title: `Build office-gateway`,
    /// escaped; a step added without saying what it is, `timed`.
    pub(crate) fn new(output: Output, title: &str, timed: Timed) -> Self {
        let track = output.track(title);
        let shared = Arc::new(Shared {
            title: title.to_owned(),
            shown: crate::escaped(title),
            track,
            timed,
            state: Mutex::new(State {
                steps: Vec::new(),
                planned: false,
                held: Vec::new(),
                running: Vec::new(),
                started: output.board().now(),
            }),
        });
        output.follow(&shared);
        Self { output, shared }
    }

    /// The output the route is drawn on: where what is found as a step
    /// runs -- a finding, a diagnostic -- is said, above the steps.
    #[must_use]
    pub fn output(&self) -> &Output {
        &self.output
    }

    /// Put a step on the route, its name escaped; answers its place,
    /// counting from nought.
    ///
    /// Every step is added before the route is planned. One added later
    /// lengthens it: the count was wrong, and the places say the right one
    /// from then on rather than stopping the command over it.
    pub fn add(&self, name: impl Into<String>) -> usize {
        self.add_timed(name, self.shared.timed)
    }

    /// [`Route::add`], saying what the step is for the command's timeline:
    /// its phase, and the module that does it (roadmap M15.49).
    pub fn add_timed(&self, name: impl Into<String>, timed: Timed) -> usize {
        let mut state = self.shared.state();
        let given = name.into();
        state.steps.push(Step {
            name: crate::escaped(&given),
            given,
            timed,
            phase: Phase::Waiting,
        });
        state.steps.len() - 1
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
            look.strong(&self.shared.shown),
            look.dim(&format!(
                "\u{b7} {total} step{}",
                if total == 1 { "" } else { "s" }
            ))
        ));
        for index in std::mem::take(&mut state.held) {
            self.output
                .emit(&line(look, &state, index, self.output.drawn_width()));
        }
        // A step begun before the route was known runs on with its place on
        // it, drawn and said alike: one route, numbered from one.
        for &index in &state.running {
            if let Some(Step {
                phase: Phase::Running { bar, .. },
                ..
            }) = state.steps.get(index)
            {
                self.output.board().update(*bar, |shown| {
                    if let Line::Step { place, .. } = shown {
                        *place = Look::new(false).place(index, Some(total));
                    }
                });
            }
        }
    }

    /// A step begins.
    pub fn begin(&self, index: usize) {
        let mut state = self.shared.state();
        if index >= state.steps.len() {
            return;
        }
        let total = state.planned.then_some(state.steps.len());
        let since = self.output.board().now();
        let Some(step) = state.steps.get_mut(index) else {
            return;
        };
        // The place plain: the board puts the colour on.
        let bar = self.output.board().add(
            Line::Step {
                place: Look::new(false).place(index, total),
                name: step.name.clone(),
                since,
                bytes: None,
                passed: 0,
            },
            None,
        );
        step.phase = Phase::Running {
            since,
            bar,
            doing: None,
        };
        state.running.push(index);
    }

    /// How far a step that moves bytes is: `done` of `total`.
    pub fn bytes(&self, index: usize, done: u64, total: u64) {
        let state = self.shared.state();
        let Some(Step {
            phase: Phase::Running { bar, .. },
            ..
        }) = state.steps.get(index)
        else {
            return;
        };
        self.output.board().update(*bar, |line| {
            if let Line::Step { bytes, .. } = line {
                *bytes = Some((done, total));
            }
        });
    }

    /// A step ended.
    pub fn end(&self, index: usize, how: Ended) {
        self.ended(index, |took| Phase::Done { took, how });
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
        let (since, took) = match std::mem::replace(&mut step.phase, Phase::Waiting) {
            Phase::Running { since, bar, doing } => {
                let board = self.output.board();
                for line in std::iter::once(bar).chain(doing) {
                    board.remove(line);
                }
                (Some(since), board.now().saturating_duration_since(since))
            }
            _ => (None, Duration::ZERO),
        };
        step.phase = phase(took);
        let outcome = step.phase.outcome();
        if let (Some(track), Some(since), Some(outcome)) = (self.shared.track, since, outcome) {
            let (name, timed) = (step.given.as_str(), step.timed);
            self.output.timed(|timeline| {
                timeline.step(
                    (&self.shared.title, track),
                    (name, timed),
                    (since, took),
                    outcome,
                )
            });
        }
        let failed = outcome == Some(StepOutcome::Failed);
        state.running.retain(|running| *running != index);
        let (look, width) = (self.output.look(), self.output.drawn_width());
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

    /// Run a step that asks another -- a resolver, a server, a feed -- for
    /// what the command can go on without: begin it, ask, and end it done,
    /// or [`Ended::Unanswered`] where nothing usable came back. Never a
    /// failure: the command goes on, and its answer says what it lacks.
    /// A step whose answer the command needs is [`Route::run`]'s.
    ///
    /// # Errors
    ///
    /// What the step returned, for the command to say in its answer.
    pub fn ask<T, E>(&self, index: usize, step: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
        self.begin(index);
        let result = step();
        self.end(
            index,
            if result.is_ok() {
                Ended::Done
            } else {
                Ended::Unanswered
            },
        );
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
        self.step_timed(name, self.shared.timed, step)
    }

    /// [`Route::step`], saying what the step is for the command's timeline
    /// ([`Route::add_timed`]).
    ///
    /// # Errors
    ///
    /// What the step returned.
    pub fn step_timed<T, E>(
        &self,
        name: impl Into<String>,
        timed: Timed,
        step: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        let index = self.add_timed(name, timed);
        self.run(index, step)
    }

    /// How long the route has taken so far.
    #[must_use]
    pub fn elapsed(&self) -> Duration {
        let started = self.shared.state().started;
        self.output.board().now().saturating_duration_since(started)
    }

    /// Every step that has ended so far and did not fail, in the route's
    /// order, each by its name as it was given -- a record's JSON holds any
    /// text, as the timeline's does -- with the time its line says: what a
    /// build lays into its record, so that a step grown slower is seen by name from one record
    /// to the next. A step still waiting or running is not among them.
    #[must_use]
    pub fn timings(&self) -> Vec<Timing> {
        self.shared
            .state()
            .steps
            .iter()
            .enumerate()
            .filter_map(|(at, step)| match step.phase {
                Phase::Done { took, how } => Some(Timing {
                    at,
                    name: step.given.clone(),
                    timed: step.timed,
                    took,
                    how,
                }),
                Phase::Waiting | Phase::Running { .. } | Phase::Failed { .. } => None,
            })
            .collect()
    }
}

impl Drop for Route {
    /// Nothing of a route outlives it on the screen: a command that stops
    /// halfway leaves its lines, not its indicators -- and the lines of the
    /// steps that ended before it knew its length, which would otherwise never
    /// be said.
    fn drop(&mut self) {
        let mut state = self.shared.state();
        if let Some(track) = self.shared.track {
            let started = state.started;
            let took = self.output.board().now().saturating_duration_since(started);
            self.output
                .timed(|timeline| timeline.route((&self.shared.title, track), (started, took)));
        }
        if !state.planned {
            let (look, width) = (self.output.look(), self.output.drawn_width());
            for held in std::mem::take(&mut state.held) {
                self.output.emit(&line(look, &state, held, width));
            }
        }
        for step in &mut state.steps {
            if let Phase::Running { bar, doing, .. } = &step.phase {
                for line in std::iter::once(bar).chain(doing) {
                    self.output.board().remove(*line);
                }
            }
        }
    }
}

/// What the end of a step's line says of an ending that took `took`, its
/// time by the one writer of a duration ([`look::duration`]): `failed after
/// 18.2 s`, `no answer after 8.1 s`, a no-break space before the unit.
fn after(ending: StepOutcome, took: Duration) -> String {
    format!("{ending} after {}", look::duration(took))
}

/// The line of a step that ended. Where it is drawn, as wide as the
/// terminal: its name wrapped under itself at its spaces, whole, with its
/// time at the end of its first line (decision 0028, 2026-12-13: a step's
/// own line, once it ends, says its name whole); where it is not, a line of
/// a log's width, its name on it whatever its length.
fn line(look: Look, state: &State, index: usize, width: Option<usize>) -> String {
    let total = state.planned.then_some(state.steps.len());
    let Some(step) = state.steps.get(index) else {
        return String::new();
    };
    let place = look.place(index, total);
    match &step.phase {
        Phase::Done {
            took,
            how: how @ (Ended::Done | Ended::Cached),
        } => {
            let right = if *how == Ended::Cached {
                look.dim(&StepOutcome::Cached.to_string())
            } else {
                look.dim(&look::duration(*took))
            };
            ended(
                &format!(" {} {place} ", look.good(CHECK)),
                &step.name,
                &right,
                width,
            )
        }
        // No check mark, and not the colour of a failure: the command
        // goes on, and its answer says what the step did not bring.
        Phase::Done {
            took,
            how: Ended::Unanswered,
        } => ended(
            &format!("   {place} "),
            &step.name,
            &look.warn(&after(StepOutcome::Unanswered, *took)),
            width,
        ),
        Phase::Failed { took } => ended(
            &format!("   {place} "),
            &step.name,
            &look.bad(&after(StepOutcome::Failed, *took)),
            width,
        ),
        Phase::Waiting | Phase::Running { .. } => format!("   {place} {}", step.name),
    }
}

/// A finished step's line: `before` it, its `name`, and `right` at its end,
/// `width` wide where it is drawn ([`line`]).
fn ended(before: &str, name: &str, right: &str, width: Option<usize>) -> String {
    let Some(width) = width else {
        return look::spread(&format!("{before}{name}"), right, look::PLAIN_WIDTH);
    };
    let at = look::width(before);
    let lines = wrap(
        name,
        width,
        Margins {
            first: at + look::width(right) + 1,
            indent: at,
            hang: 0,
        },
    );
    let (first, rest) = lines
        .split_first()
        .map_or(("", &[][..]), |(first, rest)| (first.as_str(), rest));
    std::iter::once(look::spread(&format!("{before}{first}"), right, width))
        .chain(rest.iter().cloned())
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{Ended, Phase, Timing};
    use crate::board::Line;
    use crate::board::tests::{Hand, MOMENT, bound, screen, turned};
    use crate::log::Level;
    use crate::outcome::StepOutcome;
    use crate::{Kept, Output, Sink, Timed};

    #[test]
    fn the_steps_finished_are_those_that_ended_in_the_route_s_order_with_their_times() {
        let kept = Kept::new();
        let output = Output::with(
            false,
            false,
            false,
            &Sink::Kept(kept.clone()),
            crate::tests::columns(80),
        );
        let route = output.route("Build gw");
        let step = Timed {
            phase: "step",
            module: Some("packages"),
        };
        // A tab its line shows escaped; the record, JSON, holds it as given.
        let ran = route.add_timed("Install packages: chromium\tvim", step);
        let cached = route.add_timed("Compress root filesystem", Timed::phase("pack"));
        let failed = route.add("Write unified kernel image");
        let running = route.add("Write the record");
        let waiting = route.add("Place the files");
        route.plan();
        // Ended out of their order: the answer keeps the route's.
        route.begin(cached);
        route.end(cached, Ended::Cached);
        route.begin(ran);
        route.end(ran, Ended::Done);
        route.begin(failed);
        route.fail(failed);
        route.begin(running);

        let finished = route.timings();
        assert_eq!(
            finished
                .iter()
                .map(|done| (
                    done.at,
                    done.name.as_str(),
                    done.timed,
                    done.how,
                    done.outcome()
                ))
                .collect::<Vec<_>>(),
            [
                (
                    ran,
                    "Install packages: chromium\tvim",
                    step,
                    Ended::Done,
                    "ran"
                ),
                (
                    cached,
                    "Compress root filesystem",
                    Timed::phase("pack"),
                    Ended::Cached,
                    "cached"
                ),
            ],
            "neither the failed step, the running one nor {waiting}, still waiting"
        );
        // Each its own time, the one its line was said with, within the
        // route's.
        let state = route.shared.state();
        for (Timing { took, .. }, index) in finished.iter().zip([ran, cached]) {
            assert!(
                matches!(state.steps[index].phase, Phase::Done { took: said, .. } if said == *took)
            );
            assert!(*took <= state.started.elapsed());
        }
    }

    /// Requirement: a step's outcome, which its line and the timeline say
    /// alike, is read from its phase alone: done, cached and unanswered
    /// from how it ended, failed from its failure, none before it ended
    /// (the review of outcomewords, finding 7). Technique: exhaustive over
    /// the phases. Oracle: `StepOutcome`'s definitions.
    #[test]
    fn a_step_s_outcome_is_its_phase_s() {
        let took = Duration::ZERO;
        assert_eq!(
            [Ended::Done, Ended::Cached, Ended::Unanswered]
                .map(|how| Phase::Done { took, how }.outcome()),
            [
                Some(StepOutcome::Done),
                Some(StepOutcome::Cached),
                Some(StepOutcome::Unanswered)
            ]
        );
        assert_eq!(Phase::Failed { took }.outcome(), Some(StepOutcome::Failed));
        assert_eq!(Phase::Waiting.outcome(), None);
        let running = Phase::Running {
            since: Instant::now(),
            bar: crate::board::tests::id(0),
            doing: None,
        };
        assert_eq!(running.outcome(), None);
    }

    /// Requirement: a step that asked and got nothing it could use ends
    /// `no answer after` its time, with no check mark and not in the colour
    /// of a failure, the command going on -- in a pipe and on a terminal
    /// that takes colour; one that answered ends done; the timeline's and
    /// the build record's word is `unanswered` (clarity round 6, O12).
    /// Technique: example, each way a step is asked, in a pipe with
    /// colour and without, and drawn on a terminal. Oracle: the
    /// vocabulary's definitions (`StepOutcome`).
    #[test]
    fn a_step_that_got_no_answer_says_so_and_the_route_goes_on() {
        for colour in [false, true] {
            let kept = Kept::new();
            let output = Output::with(
                false,
                false,
                colour,
                &Sink::Kept(kept.clone()),
                crate::tests::columns(80),
            );
            let route = output.route("Ask why c2.example.net is refused");
            let machine = route.add("Ask gw01's resolver, at 192.168.10.1");
            let upstream = route.add("Ask a resolver gw01 asks upstream: 9.9.9.9");
            route.plan();
            let silent: Result<(), &str> = route.ask(machine, || Err("nothing arrived within 2s"));
            assert_eq!(silent, Err("nothing arrived within 2s"));
            assert_eq!(route.ask(upstream, || Ok::<_, ()>(7)), Ok(7));
            let said = kept.status();
            let lines: Vec<&str> = said.lines().collect();
            let look = crate::Look::new(colour);
            assert!(
                lines[1].starts_with(&format!("   {} Ask gw01's resolver", look.dim("[1/2]"))),
                "{said}"
            );
            let end = look.warn("no answer after 0.0\u{a0}s");
            assert!(lines[1].ends_with(&end), "{said}");
            assert!(!lines[1].contains("failed"), "{said}");
            assert!(
                lines[2].starts_with(&format!(" {} ", look.good("\u{2713}"))),
                "{said}"
            );
            let finished = route.timings();
            assert_eq!(
                finished
                    .iter()
                    .map(|done| (done.at, done.how, done.outcome()))
                    .collect::<Vec<_>>(),
                [
                    (machine, Ended::Unanswered, "unanswered"),
                    (upstream, Ended::Done, "ran")
                ]
            );
        }
        // Drawn on a terminal, the step's line on the screen says it the
        // same way, in the colour of a warning, and the next step ends done.
        let kept = Kept::new();
        let output = Output::with(
            false,
            true,
            true,
            &Sink::Kept(kept.clone()),
            crate::tests::columns(80),
        );
        let route = output.route("Ask why c2.example.net is refused");
        let machine = route.add("Ask gw01's resolver, at 192.168.10.1");
        let upstream = route.add("Ask a resolver gw01 asks upstream: 9.9.9.9");
        route.plan();
        assert!(
            route
                .ask(machine, || Err::<(), _>("nothing arrived"))
                .is_err()
        );
        assert_eq!(route.ask(upstream, || Ok::<_, ()>(7)), Ok(7));
        let drawn = kept.status.bytes();
        let screen = crate::board::tests::screen(&drawn);
        let asked = screen
            .iter()
            .find(|line| line.contains("Ask gw01's resolver"))
            .expect("its line");
        assert!(
            asked.trim_end().ends_with("no answer after 0.0\u{a0}s"),
            "{screen:?}"
        );
        assert!(
            !screen.iter().any(|line| line.contains("failed")),
            "{screen:?}"
        );
        assert!(
            screen
                .iter()
                .any(|line| line.contains("\u{2713}") && line.contains("asks upstream")),
            "{screen:?}"
        );
        let text = String::from_utf8_lossy(&drawn);
        let look = crate::Look::new(true);
        assert!(
            text.contains(&look.warn("no answer after 0.0\u{a0}s")),
            "{text:?}"
        );
    }

    /// Verifies: REQ-OUT-6. Technique: partition (a debug line whose field
    /// is a program's line, an escape in it and a second field beside it;
    /// a debug line of no such field; one of a command run; a line of
    /// information). Oracle: specification -- the step's line compared
    /// whole. Of a debug line a running step shows exactly the value of its
    /// field of `log::DOING`, escaped by the one escape, and a debug line of
    /// no such field leaves it as it was (decision 0352).
    #[test]
    fn a_running_step_shows_of_a_debug_line_only_the_words_its_work_is_on() {
        let kept = Kept::new();
        let output = Output::with(
            false,
            true,
            false,
            &Sink::Kept(kept),
            crate::tests::columns(80),
        );
        let route = output.route("Build gw");
        let step = route.add("Install packages: vim");
        route.plan();
        route.begin(step);
        let doing = || {
            let id = match &route.shared.state().steps[step].phase {
                Phase::Running { doing, .. } => *doing,
                _ => None,
            };
            id.and_then(|id| output.board().line(id))
        };
        let debug = |text: &[u8], fields: &[(&str, &str)]| {
            output.log(Level::Debug, "atomos_engine", None, text, fields);
        };
        debug(b"a step found", &[("ATOMOS_STEP_KEY", "ab12")]);
        assert_eq!(doing(), None);
        debug(
            b"a program wrote",
            &[
                (
                    "ATOMOS_PROGRAM_LINE",
                    "  Unpacking vim (2:9.1) ...\u{1b}[2J",
                ),
                ("ATOMOS_STEP_POSITION", "3"),
            ],
        );
        let unpacking = Some(Line::Doing("Unpacking vim (2:9.1) ...\\x1b[2J".to_owned()));
        assert_eq!(doing(), unpacking);
        debug(b"a step found", &[("ATOMOS_STEP_KEY", "ab12")]);
        assert_eq!(doing(), unpacking);
        debug(
            b"a command run in the sandbox",
            &[
                ("ATOMOS_GRANT", "none"),
                ("ATOMOS_COMMAND", "dpkg --configure -a"),
            ],
        );
        assert_eq!(doing(), Some(Line::Doing("dpkg --configure -a".to_owned())));
        output.log(Level::Info, "atomos_engine", None, b"informing", &[]);
        assert_eq!(doing(), Some(Line::Doing("informing".to_owned())));
    }

    #[test]
    fn what_a_step_finds_is_said_on_its_route_s_output_above_the_steps() {
        // Technique: state -- a step running, a note said through the
        // route. Oracle: the screen, the note between the title and the
        // step that found it.
        let kept = Kept::new();
        let output = Output::with(
            false,
            false,
            false,
            &Sink::Kept(kept.clone()),
            crate::tests::columns(80),
        );
        let route = output.route("Read gw");
        let step = route.add("Check schema and coherence");
        route.plan();
        route.begin(step);
        route.output().note("the file of desk is refused");
        route.end(step, Ended::Done);
        let shown = screen(&kept.status.bytes());
        assert!(shown[0].starts_with("Read gw"), "{shown:?}");
        assert!(
            shown[1].ends_with("note: the file of desk is refused"),
            "{shown:?}"
        );
        assert!(
            shown[2].contains("[1/1] Check schema and coherence"),
            "{shown:?}"
        );
    }

    #[test]
    fn what_a_step_does_now_is_a_line_of_its_own_under_it() {
        // Drawn, so that a running step has a line to stay short: the newest
        // logged line goes under it, and the step's own line keeps its name.
        let kept = Kept::new();
        let output = Output::with(
            false,
            true,
            false,
            &Sink::Kept(kept.clone()),
            crate::tests::columns(80),
        );
        let route = output.route("Build gw");
        let step = route.add("Install packages: chromium");
        route.plan();
        route.begin(step);
        output.logged(
            crate::log::Level::Info,
            "sandbox",
            &crate::log::Record::of("Unpacking chromium (140.0-1) ...\nmore"),
        );
        let (bar, doing) = {
            let state = route.shared.state();
            let Phase::Running {
                bar,
                doing: Some(doing),
                ..
            } = &state.steps[step].phase
            else {
                panic!("a running step with a line under it");
            };
            (*bar, *doing)
        };
        let board = output.board();
        assert!(
            matches!(board.line(bar), Some(Line::Step { name, .. }) if name == "Install packages: chromium")
        );
        assert_eq!(
            board.line(doing),
            Some(Line::Doing("Unpacking chromium (140.0-1) ...".to_owned()))
        );
        let shown = screen(&kept.status.bytes());
        assert_eq!(
            shown.len(),
            3,
            "the title, the step, what it does: {shown:?}"
        );
        assert!(
            shown[2].ends_with("Unpacking chromium (140.0-1) ..."),
            "{shown:?}"
        );

        route.end(step, Ended::Done);
        assert!(matches!(
            route.shared.state().steps[step].phase,
            Phase::Done { .. }
        ));
        assert_eq!((board.line(bar), board.line(doing)), (None, None));
        // What is left on the screen is the route's lines, and nothing drawn.
        let shown = screen(&kept.status.bytes());
        assert!(shown[0].starts_with("Build gw"), "{shown:?}");
        assert!(
            shown[1].starts_with(" \u{2713} [1/1] Install packages: chromium"),
            "{shown:?}"
        );
        assert!(shown[2..].iter().all(String::is_empty), "{shown:?}");
    }

    /// The long step of an install, as a pseudo-terminal of eighty columns
    /// showed it (clarity round 27, A27-5): its finished line wraps under
    /// itself, its name whole, its time at the end of its first line.
    #[test]
    fn a_finished_step_wider_than_the_terminal_wraps_under_itself() {
        let look = crate::look::Look::new(false);
        let before = format!(" {} {} ", super::CHECK, look.place(29, Some(50)));
        let name = "Write atomos Setup's target, its install program's service and what the \
                    image declares its installation lays out";
        assert_eq!(
            super::ended(&before, name, "0.4 s", Some(80))
                .lines()
                .collect::<Vec<_>>(),
            [
                " \u{2713} [30/50] Write atomos Setup's target, its install program's service and  0.4 s",
                "           what the image declares its installation lays out",
            ]
        );
        assert_eq!(
            super::ended(&before, name, "0.4 s", None),
            format!("{before}{name} 0.4 s"),
            "a log's line is one, whatever its length"
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever its name, a finished step's line on a terminal of forty,
        /// eighty or a hundred and twenty columns is no wider than the
        /// terminal, and its name is whole: its words in their order, on the
        /// first line and those under it (clarity round 27, A27-5).
        #[test]
        fn a_finished_step_s_name_is_whole_and_inside_the_terminal(
            words in proptest::collection::vec("[A-Za-z0-9:/,.()'-]{1,15}", 1..30),
            cached in proptest::bool::ANY,
        ) {
            let name = words.join(" ");
            let look = crate::look::Look::new(false);
            let before = format!(" {} {} ", super::CHECK, look.place(29, Some(50)));
            let right = if cached { "cached" } else { "2 min 01 s" };
            for width in [40, 80, 120] {
                let said = super::ended(&before, &name, right, Some(width));
                let lines: Vec<&str> = said.lines().collect();
                for line in &lines {
                    proptest::prop_assert!(
                        crate::look::width(line) <= width,
                        "{:?} at {}", line, width
                    );
                }
                let first = lines[0]
                    .strip_prefix(before.as_str())
                    .and_then(|line| line.strip_suffix(right))
                    .map(str::trim_end);
                proptest::prop_assert!(first.is_some(), "{:?}", lines[0]);
                let read: Vec<&str> = first
                    .into_iter()
                    .chain(lines[1..].iter().map(|line| line.trim_start()))
                    .collect();
                proptest::prop_assert_eq!(read.join(" "), name.clone(), "at {}", width);
            }
        }
    }

    /// A display where nothing is drawn -- a pipe, a CI's log -- on a clock
    /// of the test's own, and what it keeps.
    fn logged_by_hand(verbose: bool) -> (Output, Kept, Hand) {
        let kept = Kept::new();
        let (clock, hand) = Hand::new();
        let output = Output::clocked(
            verbose,
            false,
            false,
            &Sink::Kept(kept.clone()),
            crate::tests::columns(80),
            clock,
        );
        (output, kept, hand)
    }

    /// Each line said, as what stands before its time and its time: the
    /// line split at its last gap of two spaces or more, the time empty for
    /// a line without one.
    fn read(kept: &Kept) -> Vec<(String, String)> {
        kept.status()
            .lines()
            .map(|line| match line.rsplit_once("  ") {
                Some((before, time)) => (before.trim_end().to_owned(), time.to_owned()),
                None => (line.to_owned(), String::new()),
            })
            .collect()
    }

    /// What a log says of a route of one step that runs for `ran` and logs
    /// nothing, with `--verbose` or without.
    fn said_of_one_step(ran: Duration, verbose: bool) -> Vec<(String, String)> {
        let (output, kept, hand) = logged_by_hand(verbose);
        let route = output.route("Build gw");
        let step = route.add("Build OpenZFS 2.4.5 for the kernel 6.12");
        route.plan();
        route.begin(step);
        turned(output.board(), &hand, ran);
        route.end(step, Ended::Done);
        assert_eq!(
            kept.answered(),
            "",
            "nothing on standard output: it is status"
        );
        read(&kept)
    }

    /// The lines of a log a route of one step says: its title, the step's
    /// line at each time in `running`, and its finished line with `took`.
    fn of_one_step(running: &[&str], took: &str) -> Vec<(String, String)> {
        let name = "Build OpenZFS 2.4.5 for the kernel 6.12";
        std::iter::once(("Build gw \u{b7} 1 step".to_owned(), String::new()))
            .chain(running.iter().map(|time| {
                (
                    format!("   [1/1] {name}"),
                    format!("still running after {time}"),
                )
            }))
            .chain(std::iter::once((
                format!(" \u{2713} [1/1] {name}"),
                took.to_owned(),
            )))
            .collect()
    }

    /// Verifies: REQ-CLI-290. Technique: boundary. Oracle: specification
    /// (decision 0028, 2026-12-30; CLI-126).
    ///
    /// Where nothing is drawn, a step that ends within thirty seconds is
    /// its finished line alone, and so is one that ends at thirty seconds,
    /// the bound: only a step still running after it is said before its
    /// end.
    #[test]
    fn a_step_that_ends_by_thirty_seconds_is_its_finished_line_alone() {
        assert_eq!(
            said_of_one_step(Duration::from_secs(29), false),
            of_one_step(&[], "29.0\u{a0}s")
        );
        assert_eq!(
            said_of_one_step(Duration::from_secs(30), false),
            of_one_step(&[], "30.0\u{a0}s")
        );
    }

    /// Verifies: REQ-CLI-290. Technique: boundary. Oracle: specification.
    ///
    /// A step of five minutes is said at thirty seconds, one, two and four
    /// minutes, by its place, its name whole and how long it has run, on a
    /// log's line of a hundred columns; one of twenty-five minutes at eight
    /// and eighteen too.
    #[test]
    fn a_long_step_is_said_at_each_bound_it_runs_past() {
        let five = said_of_one_step(Duration::from_mins(5), false);
        assert_eq!(
            five,
            of_one_step(
                &["30.0\u{a0}s", "1\u{a0}min", "2\u{a0}min", "4\u{a0}min"],
                "5\u{a0}min"
            )
        );
        assert_eq!(
            said_of_one_step(Duration::from_mins(25), false),
            of_one_step(
                &[
                    "30.0\u{a0}s",
                    "1\u{a0}min",
                    "2\u{a0}min",
                    "4\u{a0}min",
                    "8\u{a0}min",
                    "18\u{a0}min"
                ],
                "25\u{a0}min"
            )
        );
    }

    /// Verifies: REQ-CLI-290. Technique: scenario. Oracle: specification.
    ///
    /// Two steps after each other: each is said by its own time, from its
    /// own start -- the second's first line thirty seconds after it began,
    /// not after the first did -- and the first, ending at a minute, its
    /// second bound, says its end alone there.
    #[test]
    fn two_steps_after_each_other_are_each_said_by_their_own_time() {
        let (output, kept, hand) = logged_by_hand(false);
        let route = output.route("Build gw");
        let first = route.add("Build OpenZFS 2.4.5");
        let second = route.add("Build the kernel 6.12");
        route.plan();
        route.begin(first);
        turned(output.board(), &hand, bound(1));
        route.end(first, Ended::Done);
        route.begin(second);
        turned(output.board(), &hand, bound(1) + bound(2));
        route.end(second, Ended::Done);
        let line = |name: &str, time: &str| (name.to_owned(), time.to_owned());
        assert_eq!(
            read(&kept),
            [
                line("Build gw \u{b7} 2 steps", ""),
                line(
                    "   [1/2] Build OpenZFS 2.4.5",
                    "still running after 30.0\u{a0}s"
                ),
                line(" \u{2713} [1/2] Build OpenZFS 2.4.5", "1\u{a0}min"),
                line(
                    "   [2/2] Build the kernel 6.12",
                    "still running after 30.0\u{a0}s"
                ),
                line(
                    "   [2/2] Build the kernel 6.12",
                    "still running after 1\u{a0}min"
                ),
                line(" \u{2713} [2/2] Build the kernel 6.12", "2\u{a0}min"),
            ]
        );
        let status = kept.status();
        let still = status.lines().nth(1).expect("the first step's line");
        // Its drawn width, as the board measures it: the no-break space
        // before a unit is one column and two bytes.
        assert_eq!(
            crate::look::width(still),
            crate::look::PLAIN_WIDTH,
            "a log's width"
        );
    }

    /// Verifies: REQ-CLI-290. Technique: partition. Oracle: specification
    /// (clarity round 50, A50-1: OpenZFS's configure logs nothing for
    /// minutes under `-v`).
    ///
    /// Under `--verbose` a step that logs nothing is said as it is without.
    #[test]
    fn under_verbose_a_step_that_logs_nothing_is_said_as_without() {
        assert_eq!(
            said_of_one_step(Duration::from_mins(5), true),
            said_of_one_step(Duration::from_mins(5), false)
        );
    }

    /// Verifies: REQ-CLI-290. Technique: partition. Oracle: specification
    /// (clarity round 50, A50-1).
    ///
    /// Under `--verbose` the clock, not what the step logs, says it still
    /// runs: a step that logged a line at fifteen seconds is said at thirty
    /// all the same, counted from its start; the logged line is laid out by
    /// the same clock.
    #[test]
    fn under_verbose_a_step_that_logged_is_still_said_by_its_start() {
        let (output, kept, hand) = logged_by_hand(true);
        let route = output.route("Build gw");
        let step = route.add("Build OpenZFS 2.4.5");
        route.plan();
        route.begin(step);
        hand.set(bound(0) / 2);
        output.logged(
            crate::log::Level::Info,
            "sandbox",
            &crate::log::Record::of("checking for kernel interfaces"),
        );
        turned(output.board(), &hand, bound(0) + MOMENT);
        route.end(step, Ended::Done);
        let status = kept.status();
        let lines: Vec<&str> = status.lines().collect();
        assert_eq!(lines.len(), 4, "{status}");
        assert!(lines[1].trim_start().starts_with("15.000"), "{status}");
        assert!(
            lines[1].ends_with("checking for kernel interfaces"),
            "{status}"
        );
        assert!(
            lines[2].ends_with(" still running after 30.0\u{a0}s"),
            "{status}"
        );
        assert!(lines[3].ends_with(" 30.0\u{a0}s"), "{status}");
    }

    /// Verifies: REQ-CLI-290. Technique: scenario. Oracle: specification.
    ///
    /// Two steps that run at once are each said at their own bounds, in the
    /// order of their times: the second, begun at five minutes while the
    /// first waits for its eighth, at its own first three before it; and
    /// the clock next turns at the sooner of their bounds.
    #[test]
    fn steps_that_run_at_once_are_each_said_at_their_own_bounds() {
        let (output, kept, hand) = logged_by_hand(false);
        let route = output.route("Build gw");
        let first = route.add("Build OpenZFS 2.4.5");
        let second = route.add("Fetch the firmware");
        route.plan();
        route.begin(first);
        turned(output.board(), &hand, bound(3) + bound(1));
        route.begin(second);
        turned(output.board(), &hand, bound(4) + bound(0));
        assert_eq!(
            output.board().turn(),
            bound(0),
            "the second's four minutes, at 9 min, before the first's eighteen"
        );
        route.end(first, Ended::Done);
        route.end(second, Ended::Done);
        let line = |name: &str, time: &str| (name.to_owned(), time.to_owned());
        let still = |name: &str, time: &str| line(name, &format!("still running after {time}"));
        assert_eq!(
            read(&kept),
            [
                line("Build gw \u{b7} 2 steps", ""),
                still("   [1/2] Build OpenZFS 2.4.5", "30.0\u{a0}s"),
                still("   [1/2] Build OpenZFS 2.4.5", "1\u{a0}min"),
                still("   [1/2] Build OpenZFS 2.4.5", "2\u{a0}min"),
                still("   [1/2] Build OpenZFS 2.4.5", "4\u{a0}min"),
                still("   [2/2] Fetch the firmware", "30.0\u{a0}s"),
                still("   [2/2] Fetch the firmware", "1\u{a0}min"),
                still("   [2/2] Fetch the firmware", "2\u{a0}min"),
                still("   [1/2] Build OpenZFS 2.4.5", "8\u{a0}min"),
                line(
                    " \u{2713} [1/2] Build OpenZFS 2.4.5",
                    "8\u{a0}min 30\u{a0}s"
                ),
                line(" \u{2713} [2/2] Fetch the firmware", "3\u{a0}min 30\u{a0}s"),
            ]
        );
    }

    /// Verifies: REQ-CLI-290. Technique: state-transition. Oracle:
    /// specification (decision 0028: one route, numbered from one).
    ///
    /// A step begun before the route is known is said by the place it has
    /// then, `[1]` -- before the route's title, which is not known yet --
    /// and once the route is planned by its place on it, as its end is.
    #[test]
    fn a_step_begun_before_the_plan_is_said_by_its_place_on_the_route_once_known() {
        let (output, kept, hand) = logged_by_hand(false);
        let route = output.route("Build gw");
        let reading = route.add("Read configuration");
        route.begin(reading);
        turned(output.board(), &hand, bound(0) + MOMENT);
        route.add("Derive build plan");
        route.plan();
        turned(output.board(), &hand, bound(1) + MOMENT);
        route.end(reading, Ended::Done);
        let line = |name: &str, time: &str| (name.to_owned(), time.to_owned());
        assert_eq!(
            read(&kept),
            [
                line(
                    "   [1] Read configuration",
                    "still running after 30.0\u{a0}s"
                ),
                line("Build gw \u{b7} 2 steps", ""),
                line(
                    "   [1/2] Read configuration",
                    "still running after 1\u{a0}min"
                ),
                line(" \u{2713} [1/2] Read configuration", "1\u{a0}min"),
            ]
        );
    }
}
