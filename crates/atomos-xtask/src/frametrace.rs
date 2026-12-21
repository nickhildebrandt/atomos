// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask frametrace`: the fluidity harness of the atomos Desktop
//! (roadmap M22.31, decision 0225), as the desktop's QEMU suites and a
//! person run it. Its grammar is here; what each command does, and the
//! exit status it ends with, is `atomos-frametrace`'s
//! ([`atomos_frametrace::command`]).
//!
//! In the guest, as root, it records -- `start`, `mark`, `stop` -- and on
//! the host it judges: `judge`, `latency`, `idle`, `compare`. The exit
//! status is the harness's: 0 passed, 1 failed, 2 the command or its input
//! was wrong, and 75 (`EX_TEMPFAIL`) the host was too noisy to say
//! anything, so that the job runs again.

use std::path::PathBuf;
use std::process::ExitCode;

use atomos_frametrace::batch::Policy;
use atomos_frametrace::command::{self, WRONG};
use atomos_frametrace::marker::{Input, Marker};
use atomos_frametrace::run::Settings;
use atomos_frametrace::tracefs;
use atomos_output::Output;
use clap::{Subcommand, ValueEnum};

/// What the harness does.
#[derive(Debug, Subcommand)]
pub(crate) enum FrametraceTask {
    /// Set the kernel's trace of the display up and start it (in the
    /// guest, as root).
    Start {
        /// Where tracefs is mounted.
        #[arg(long, default_value = tracefs::ROOT)]
        tracefs: PathBuf,
        /// The buffer per CPU, in KiB.
        #[arg(long, default_value_t = tracefs::BUFFER_KIB)]
        buffer_kib: u32,
    },
    /// Mark a moment in the trace.
    Mark {
        /// Where tracefs is mounted.
        #[arg(long, default_value = tracefs::ROOT)]
        tracefs: PathBuf,
        /// What is marked.
        #[command(subcommand)]
        what: Mark,
    },
    /// Stop the trace, write it into a file and take away what `start`
    /// set.
    Stop {
        /// Where tracefs is mounted.
        #[arg(long, default_value = tracefs::ROOT)]
        tracefs: PathBuf,
        /// The file the trace is written into.
        #[arg(long)]
        into: PathBuf,
    },
    /// Judge the runs of one reference animation, a trace each.
    Judge {
        /// The traces.
        #[arg(required = true)]
        traces: Vec<PathBuf>,
        /// How long the animation takes from its trigger, in milliseconds:
        /// every blank in that time without a new frame is dropped.
        #[arg(long)]
        duration_ms: u32,
        /// The mode's refresh rate, in millihertz, which the blanks must
        /// keep to a microsecond.
        #[arg(long)]
        refresh_millihertz: Option<u32>,
        /// Say dropped frames without failing for them (120 Hz until
        /// calibrated).
        #[arg(long)]
        recorded: bool,
        /// The last release's median slack, in microseconds, which the
        /// batch's may pass by a millisecond at the most.
        #[arg(long)]
        slack_baseline_us: Option<u32>,
    },
    /// Measure input to latch over the inputs marked in the traces.
    Latency {
        /// The traces.
        #[arg(required = true)]
        traces: Vec<PathBuf>,
        /// The kind of input.
        #[arg(long, value_enum)]
        input: Kind,
    },
    /// Count the flips of a stretch of idle, which must be none.
    Idle {
        /// The trace.
        trace: PathBuf,
    },
    /// Hold the compositor's frame records to the trace of the same run.
    Compare {
        /// The trace.
        trace: PathBuf,
        /// The records, one JSON object a line.
        records: PathBuf,
    },
}

/// What a mark says.
#[derive(Debug, Subcommand)]
pub(crate) enum Mark {
    /// A reference animation is asked for now.
    Trigger {
        /// Its name: lower-case letters, digits and hyphens.
        name: String,
    },
    /// An input is injected now.
    Input {
        /// Its kind.
        #[arg(value_enum)]
        kind: Kind,
    },
}

/// The kind of an input, on the command line.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum Kind {
    /// A key.
    Key,
    /// A pointer's motion.
    Motion,
}

impl From<Kind> for Input {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::Key => Self::Key,
            Kind::Motion => Self::Motion,
        }
    }
}

/// Run `task`; the harness's exit status, an error said as it is.
pub(crate) fn ran(task: FrametraceTask, output: &Output) -> ExitCode {
    let ended = match task {
        FrametraceTask::Start {
            tracefs,
            buffer_kib,
        } => command::start(&tracefs, buffer_kib),
        FrametraceTask::Mark { tracefs, what } => match what {
            Mark::Trigger { name } => Marker::trigger(&name)
                .map_err(command::Error::from)
                .and_then(|marker| command::mark(&tracefs, &marker)),
            Mark::Input { kind } => command::mark(&tracefs, &Marker::Input(kind.into())),
        },
        FrametraceTask::Stop { tracefs, into } => command::stop(&tracefs, &into),
        FrametraceTask::Judge {
            traces,
            duration_ms,
            refresh_millihertz,
            recorded,
            slack_baseline_us,
        } => command::judge(
            &traces,
            &Settings {
                refresh_millihertz,
                ..Settings::lasting(i64::from(duration_ms) * 1_000_000)
            },
            if recorded {
                Policy::Recorded
            } else {
                Policy::Gated
            },
            slack_baseline_us.map(|us| i64::from(us) * 1000),
            output,
        ),
        FrametraceTask::Latency { traces, input } => {
            command::latency(&traces, input.into(), output)
        }
        FrametraceTask::Idle { trace } => command::idle(&trace, output),
        FrametraceTask::Compare { trace, records } => command::compare(&trace, &records, output),
    };
    match ended {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            output.error(&atomos_journal::said(&error));
            ExitCode::from(WRONG)
        }
    }
}
