// SPDX-License-Identifier: Apache-2.0

//! The harness's commands, as `cargo xtask trace`, `animation`, `latency`
//! and `frame` run them (decision 0225): every tool of the project lives in the CI folder, and its
//! grammar is the workspace's task runner's; what a command does, and the
//! exit status it ends with, is here.
//!
//! In the guest, as root, it records: [`start`] sets the kernel's trace of
//! the display up and starts it, [`mark`] writes a trigger's or an input's
//! mark, [`stop`] stops it and writes the trace into a file. On the host it
//! judges: [`judge`] a batch of runs of one reference animation,
//! [`latency()`] the inputs of a batch, [`idle`] a stretch of idle, and
//! [`compare`] the compositor's frame records against the trace of the
//! same run.
//!
//! The exit status says what the harness found: 0 passed, [`FAILED`] the
//! frames or the scene failed, [`WRONG`] the command or its input was
//! wrong, and [`AGAIN`] (`EX_TEMPFAIL`) too few runs were valid to say
//! anything, so that the job runs again rather than failing the compositor
//! for a noisy host.

use std::path::{Path, PathBuf};

use atomos_compositor_interface::frame_record;
use atomos_output::{Outcome, Output, Summary};
use atomos_statistics::{BudgetSequence, Level, QuantileSequence, Sample, Standing};

use crate::batch::{self, Policy};
use crate::compositor;
use crate::frames::{self, Refused};
use crate::latency::{self, Pooled};
use crate::marker::{self, Input, Marker};
use crate::run::{self, Run, Settings, Verdict};
use crate::trace::{self, Trace};
use crate::tracefs::{self, Tracefs};

/// The exit status of a batch whose frames or scenes failed.
pub const FAILED: u8 = 1;

/// The exit status of a command whose input could not be read.
pub const WRONG: u8 = 2;

/// The exit status of a batch with too few valid runs: `EX_TEMPFAIL`.
pub const AGAIN: u8 = 75;

atomos_error::error! {
    /// Why a command failed.
    #[derive(Debug)]
    pub enum Error {
        /// A file could not be read.
        #[error("{} could not be read", path.display())]
        Read {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The trace could not be written.
        #[error("the trace could not be written into {}", path.display())]
        Write {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A trace does not read.
        #[error("{} is no trace of the harness", path.display())]
        Trace {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: trace::Error,
        },
        /// A trace's output cannot be told.
        #[error("{} holds no one output's frames", path.display())]
        Output {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: Refused,
        },
        /// The records do not read.
        #[error("{} holds no frame records", path.display())]
        Records {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: frame_record::Error,
        },
        /// The recorder failed.
        #[error(transparent)]
        Recorder(#[from] tracefs::Error),
        /// A mark is refused.
        #[error(transparent)]
        Marker(#[from] marker::Error),
    }
}

/// Set the kernel's trace of the display up at `root` and start it, with
/// `buffer_kib` of buffer per CPU.
///
/// # Errors
///
/// [`Error::Recorder`] where tracefs refused a step.
pub fn start(root: &Path, buffer_kib: u32) -> Result<u8, Error> {
    Tracefs::new(root).start(buffer_kib)?;
    Ok(0)
}

/// Write `marker` into the trace at `root`.
///
/// # Errors
///
/// [`Error::Recorder`] where tracefs refused it.
pub fn mark(root: &Path, marker: &Marker) -> Result<u8, Error> {
    Tracefs::new(root).mark(marker)?;
    Ok(0)
}

/// Stop the trace at `root`, write it into `into`, and take away what
/// [`start`] set.
///
/// # Errors
///
/// [`Error::Recorder`] where tracefs refused a step, [`Error::Write`]
/// where the trace could not be written. The trace is written where it
/// was read, before a failure of the teardown is said.
pub fn stop(root: &Path, into: &Path) -> Result<u8, Error> {
    let stopped = Tracefs::new(root).stop();
    std::fs::write(into, stopped.trace?).map_err(|source| Error::Write {
        path: into.to_owned(),
        source,
    })?;
    stopped.teardown?;
    Ok(0)
}

/// Read the trace at `path`.
fn read(path: &Path) -> Result<Trace, Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_owned(),
        source,
    })?;
    trace::read(&text).map_err(|source| Error::Trace {
        path: path.to_owned(),
        source,
    })
}

/// Judge the runs in `traces` as one batch; its exit status.
///
/// # Errors
///
/// [`Error`] where a trace could not be read.
pub fn judge(
    traces: &[PathBuf],
    settings: &Settings,
    policy: Policy,
    slack_baseline_ns: Option<i64>,
    output: &Output,
) -> Result<u8, Error> {
    let route = output.route(format!("Judge {} runs", traces.len()));
    let steps: Vec<usize> = traces
        .iter()
        .map(|path| route.add(format!("Judge the run in {}", path.display())))
        .collect();
    route.plan();
    let mut runs: Vec<Run> = Vec::new();
    for (path, step) in traces.iter().zip(steps) {
        let run = route.run(step, || {
            read(path).map(|trace| run::judged(&trace, settings))
        })?;
        said(&run, path, output);
        runs.push(run);
    }
    let judgement = batch::judged(&runs, policy, slack_baseline_ns);
    let mut summary = Summary::new("Frames");
    summary
        .row([
            "Runs".to_owned(),
            format!(
                "{} valid, {} invalid, {} failed, of {}",
                judgement.valid, judgement.invalid, judgement.failed, judgement.runs
            ),
        ])
        .row([
            "Frames".to_owned(),
            format!(
                "{} new, {} dropped in {} runs, {} marginal",
                judgement.frames, judgement.dropped, judgement.runs_with_drop, judgement.marginal
            ),
        ])
        .row(["Refresh".to_owned(), milliseconds(judgement.refresh_ns)])
        .row([
            "First frame p95".to_owned(),
            milliseconds(judgement.first_frame_p95_ns),
        ])
        .row([
            "Slack, median of the runs' p50".to_owned(),
            milliseconds(judgement.slack_median_ns),
        ]);
    if policy == Policy::Recorded {
        summary.row([
            "Dropped frames".to_owned(),
            "recorded, not gated".to_owned(),
        ]);
    }
    for finding in &judgement.findings {
        summary.row(["Failed".to_owned(), finding.to_string()]);
    }
    output.summary(&summary);
    Ok(if judgement.passed() {
        0
    } else if judgement.is_infrastructure_failure() {
        AGAIN
    } else {
        FAILED
    })
}

/// Say a run's verdict as it is known.
fn said(run: &Run, path: &Path, output: &Output) {
    let name = path.display().to_string();
    match &run.verdict {
        Verdict::Valid(animation) => output.outcome(
            if animation.dropped == 0 {
                Outcome::Held
            } else {
                Outcome::Failed
            },
            &format!(
                "{name}: {} frames at {} blanks, {} dropped{}",
                animation.frames,
                animation.blanks,
                animation.dropped,
                if animation.excluded == 0 {
                    String::new()
                } else {
                    format!(", {} retimed blanks excluded", animation.excluded)
                }
            ),
            &format!(
                "slack p50 {}, first frame {}",
                milliseconds(animation.slack(Level::MEDIAN)),
                milliseconds(Some(animation.first_frame_ns))
            ),
        ),
        Verdict::Invalid(invalidities) => {
            output.outcome(Outcome::Invalid, &name, &joined(invalidities));
        }
        Verdict::Failed(unmet) => {
            output.outcome(Outcome::Failed, &name, &joined(unmet));
        }
    }
}

/// The rows of input to latch's percentiles: its median, its 95th
/// percentile with its confidence sequence, how the budget stands and at
/// which input the sequence decided it, and the always-valid p-values of
/// either side.
fn percentiles(summary: &mut Summary, pooled: &Pooled) {
    let judged = pooled.judged();
    let sequence = judged.map(BudgetSequence::sequence);
    summary
        .row([
            "p50".to_owned(),
            milliseconds(
                Sample::of_integers(pooled.samples_ns())
                    .ok()
                    .as_ref()
                    .map(Sample::median_rounded),
            ),
        ])
        .row([
            "p95, 95 % confidence sequence".to_owned(),
            format!(
                "{} [{}, {}]",
                milliseconds(pooled.point_ns()),
                milliseconds(sequence.and_then(QuantileSequence::lower_rounded)),
                milliseconds(sequence.and_then(QuantileSequence::upper_rounded))
            ),
        ])
        .row([
            "Budget".to_owned(),
            format!(
                "{}: {}{}",
                milliseconds(pooled.budget_ns()),
                judged
                    .and_then(BudgetSequence::standing)
                    .map_or("not measured", Standing::word),
                judged.and_then(BudgetSequence::decided_at).map_or_else(
                    String::new,
                    |count| format!(
                        ", decided at input {count} of {}",
                        judged.map_or(0, |judged| judged.sequence().count())
                    )
                )
            ),
        ])
        .row([
            "Always-valid p-values".to_owned(),
            judged.map_or_else(
                || "not measured".to_owned(),
                |judged| {
                    format!(
                        "{:.4} that it is within, {:.4} that it is above",
                        judged.p_within(),
                        judged.p_above()
                    )
                },
            ),
        ]);
}

/// Reasons said in one line.
fn joined<T: std::fmt::Display>(reasons: &[T]) -> String {
    reasons
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// Measure input to latch over `traces`, and hold its 95th percentile to
/// its budget; its exit status: [`AGAIN`] where a recording is invalid,
/// [`FAILED`] where a scene was unmet or the budget not held.
///
/// # Errors
///
/// [`Error`] where a trace could not be read or holds no one output.
pub fn latency(traces: &[PathBuf], input: Input, output: &Output) -> Result<u8, Error> {
    let mut pooled = Pooled::new(input);
    let mut invalid = Vec::new();
    let mut unmet = Vec::new();
    for path in traces {
        let trace = read(path)?;
        let latency = latency::measured(&trace, input).map_err(|source| Error::Output {
            path: path.clone(),
            source,
        })?;
        let own = pooled.take(&latency);
        if !own.is_empty() {
            invalid.push(format!("{}: {}", path.display(), joined(&own)));
        }
        if !latency.unmet.is_empty() {
            unmet.push(format!("{}: {}", path.display(), joined(&latency.unmet)));
        }
    }
    let standing = pooled.judged().and_then(BudgetSequence::standing);
    let mut summary = Summary::new(format!("Input to latch, {}", input.word()));
    summary
        .row([
            "Inputs".to_owned(),
            format!(
                "{} measured, {} unanswered",
                pooled.samples_ns().len(),
                pooled.unanswered()
            ),
        ])
        .row(["Refresh".to_owned(), milliseconds(pooled.refresh_ns())])
        .row([
            "Vblank handlers' p99, the valid runs' blanks".to_owned(),
            milliseconds(pooled.handler_p99_ns()),
        ])
        .row([
            "Validity".to_owned(),
            if invalid.is_empty() {
                "every run valid".to_owned()
            } else {
                format!("invalid, recorded again: {}", invalid.join("; "))
            },
        ])
        .row([
            "Scenes".to_owned(),
            if unmet.is_empty() {
                "every scene as asked".to_owned()
            } else {
                format!("failed: {}", unmet.join("; "))
            },
        ]);
    percentiles(&mut summary, &pooled);
    output.summary(&summary);
    let holds =
        pooled.unanswered() == 0 && unmet.is_empty() && standing.is_some_and(Standing::holds);
    Ok(if !invalid.is_empty() {
        AGAIN
    } else if holds {
        0
    } else {
        FAILED
    })
}

/// Count the flips of a stretch of idle; its exit status: [`AGAIN`] where
/// the trace lost events, [`FAILED`] where anything flipped.
///
/// # Errors
///
/// [`Error`] where the trace could not be read or holds no one output.
pub fn idle(path: &Path, output: &Output) -> Result<u8, Error> {
    let trace = read(path)?;
    let idle = run::idled(&trace).map_err(|source| Error::Output {
        path: path.to_owned(),
        source,
    })?;
    let mut summary = Summary::new("Idle");
    summary
        .row([
            "Flips".to_owned(),
            format!("{}, {} of them new frames", idle.flips, idle.new_frames),
        ])
        .row(["Lost events".to_owned(), idle.lost.to_string()]);
    output.summary(&summary);
    Ok(if idle.lost > 0 {
        AGAIN
    } else if idle.flips > 0 {
        FAILED
    } else {
        0
    })
}

/// Hold the compositor's records -- `records`, its entries as `journalctl
/// --namespace=atomos-record --output=json --all` writes them, each
/// holding its records in a field (decision 0352) -- to the trace of the
/// same run; its exit
/// status: [`AGAIN`] where the recording is invalid -- a lost event or a
/// late handler is the host's noise, not the compositor's disagreement --,
/// [`FAILED`] where the records disagree with the kernel.
///
/// # Errors
///
/// [`Error`] where the trace or the records could not be read.
pub fn compare(path: &Path, records: &Path, output: &Output) -> Result<u8, Error> {
    let trace = read(path)?;
    let frames = frames::output(&trace).map_err(|source| Error::Output {
        path: path.to_owned(),
        source,
    })?;
    let text = std::fs::read_to_string(records).map_err(|source| Error::Read {
        path: records.to_owned(),
        source,
    })?;
    let read = frame_record::read_journal(&text).map_err(|source| Error::Records {
        path: records.to_owned(),
        source,
    })?;
    let invalid = run::invalidities(&trace, &frames);
    let disagreements = compositor::compared(&frames, &read);
    for disagreement in &disagreements {
        output.outcome(
            Outcome::Failed,
            "the records and the kernel",
            &disagreement.to_string(),
        );
    }
    let mut summary = Summary::new("Frame records");
    summary.row([
        "Records".to_owned(),
        format!(
            "{}, {} disagreeing with the kernel",
            read.len(),
            disagreements.len()
        ),
    ]);
    summary.row([
        "Validity".to_owned(),
        if invalid.is_empty() {
            "valid".to_owned()
        } else {
            format!("invalid, recorded again: {}", joined(&invalid))
        },
    ]);
    output.summary(&summary);
    Ok(if !invalid.is_empty() {
        AGAIN
    } else if disagreements.is_empty() {
        0
    } else {
        FAILED
    })
}

/// Nanoseconds said in milliseconds to the microsecond; "none" for none.
fn milliseconds(nanoseconds: Option<i64>) -> String {
    nanoseconds.map_or_else(
        || "none".to_owned(),
        |nanoseconds| {
            let micros = nanoseconds.div_euclid(1000);
            let sign = if micros < 0 { "-" } else { "" };
            format!(
                "{sign}{}.{:03} ms",
                micros.abs() / 1000,
                micros.abs() % 1000
            )
        },
    )
}
