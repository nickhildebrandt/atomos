// SPDX-License-Identifier: Apache-2.0

//! What the command line shows while it works, and how much it says.
//!
//! Two things, kept apart ([decision 0023](../../../docs/decisions/0023-the-command-line-shows-and-says.md)).
//! **Progress** is the plan going by: which part of a build it is in, and in
//! the steps a bar with the one that is running -- drawn on standard error when
//! that is a terminal, and nowhere when it is not, because a log full of
//! redrawn bars is noise. **The log** is what the build says about itself, at
//! the level asked for: nothing but errors with `-q`, warnings without a flag,
//! and with each `-v` more -- what each part took, then every key, command and
//! request, then everything. `ATOMOS_LOG` takes a filter of its own,
//! `atomos_oci=trace`, for the one part somebody is looking into. A log line
//! is written above the bars, never through them.

use std::io::{IsTerminal as _, Write as _};
use std::sync::{Mutex, MutexGuard, PoisonError};

use anyhow::{Result, anyhow};
use atomos_engine::progress::{Ended, Phase, Progress};
use indicatif::{MultiProgress, ProgressBar, ProgressDrawTarget, ProgressStyle};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::MakeWriter;

/// How much the command says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verbosity {
    /// `-q`: errors, and nothing drawn.
    Quiet,
    /// No flag: warnings, and the progress on a terminal.
    Normal,
    /// `-v` once or more.
    More(u8),
}

impl Verbosity {
    /// From the two flags, which the parser keeps from being given together.
    pub(crate) fn of(quiet: bool, verbose: u8) -> Self {
        match (quiet, verbose) {
            (true, _) => Self::Quiet,
            (false, 0) => Self::Normal,
            (false, more) => Self::More(more),
        }
    }

    /// The most detailed level that is written.
    fn level(self) -> LevelFilter {
        match self {
            Self::Quiet => LevelFilter::ERROR,
            Self::Normal => LevelFilter::WARN,
            Self::More(1) => LevelFilter::INFO,
            Self::More(2) => LevelFilter::DEBUG,
            Self::More(_) => LevelFilter::TRACE,
        }
    }
}

/// The display: drawn on standard error when it is a terminal and the command
/// was not told to be quiet, kept and not drawn otherwise.
pub(crate) struct Watching {
    bars: MultiProgress,
    part: ProgressBar,
    steps: Mutex<Option<(ProgressBar, Vec<String>)>>,
    /// Whether anything is drawn.
    drawn: bool,
    /// Whether the clock beside the part has been started.
    ticking: std::sync::Once,
}

impl Watching {
    /// The display for a command run at this verbosity, on a standard error
    /// that is or is not a terminal.
    pub(crate) fn new(verbosity: Verbosity, terminal: bool) -> Self {
        let drawn = terminal && verbosity != Verbosity::Quiet;
        let bars = MultiProgress::with_draw_target(if drawn {
            ProgressDrawTarget::stderr()
        } else {
            ProgressDrawTarget::hidden()
        });
        let part = bars.add(ProgressBar::new_spinner());
        part.set_style(styled(
            "{spinner:.green} {msg} {elapsed:.dim}",
            ProgressStyle::default_spinner(),
        ));
        Self {
            bars,
            part,
            steps: Mutex::new(None),
            drawn,
            ticking: std::sync::Once::new(),
        }
    }

    /// Take the display away, before what the command has to say is said.
    pub(crate) fn done(&self) {
        self.part.finish_and_clear();
        if let Some((bar, _)) = self.steps().take() {
            bar.finish_and_clear();
        }
        let _ = self.bars.clear();
    }

    /// A bar of its own in the display, for a command that counts bytes
    /// rather than steps -- or nothing, when nothing is drawn.
    pub(crate) fn bar(&self) -> Option<ProgressBar> {
        self.drawn.then(|| self.bars.add(ProgressBar::hidden()))
    }

    /// Where a log line goes: above the display.
    pub(crate) fn above(&self) -> Above {
        Above(self.bars.clone())
    }

    /// Where the step bar is, whoever held it last: nothing that holds it can
    /// panic.
    fn steps(&self) -> MutexGuard<'_, Option<(ProgressBar, Vec<String>)>> {
        self.steps.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Progress for Watching {
    fn phase(&self, phase: Phase) {
        self.part.set_message(phase.says());
        // The clock goes on while a step does: a package step is a minute, and
        // a minute of a frozen line is a minute of wondering. Started with the
        // first part of a build and not before, because it is a thread, and a
        // process that wants a user namespace of its own -- this program, as
        // the inside of a sandbox -- may have no thread but one (unshare(2)).
        if self.drawn {
            self.ticking.call_once(|| {
                self.part
                    .enable_steady_tick(std::time::Duration::from_millis(200));
            });
        }
    }

    fn planned(&self, steps: &[&str]) {
        let bar = self.bars.add(ProgressBar::new(steps.len() as u64));
        bar.set_style(styled(
            "{bar:30.cyan/blue} {pos:>2}/{len} {wide_msg}",
            ProgressStyle::default_bar(),
        ));
        let names = steps.iter().map(|step| (*step).to_owned()).collect();
        *self.steps() = Some((bar, names));
    }

    fn began(&self, position: usize) {
        if let Some((bar, names)) = self.steps().as_ref() {
            bar.set_message(names.get(position - 1).cloned().unwrap_or_default());
        }
    }

    fn ended(&self, _: usize, _: Ended) {
        if let Some((bar, _)) = self.steps().as_ref() {
            bar.inc(1);
        }
    }

    fn finished(&self) {
        self.done();
    }
}

/// A style from a template, or the plain one if the template is not one --
/// which a test of this file would catch, and which is no reason to stop a
/// build.
fn styled(template: &str, plain: ProgressStyle) -> ProgressStyle {
    ProgressStyle::with_template(template).unwrap_or(plain)
}

/// Start writing the log, at this verbosity or at what `ATOMOS_LOG` says.
///
/// # Errors
///
/// When `ATOMOS_LOG` is set to something that is not a filter: a filter that
/// silently fell back to the default would be a log that says less than was
/// asked for, and nobody would know (§6a). Set to nothing, it is not set.
pub(crate) fn listen(verbosity: Verbosity, above: Above, terminal: bool) -> Result<()> {
    let filter = match std::env::var("ATOMOS_LOG") {
        // Set to nothing is how a shell unsets a name for one command.
        Ok(asked) if asked.trim().is_empty() => None,
        Ok(asked) => Some(EnvFilter::try_new(&asked).map_err(|why| {
            anyhow!(
                "ATOMOS_LOG={asked:?} is not a filter: {why}. It takes a level -- `debug` -- or \
                 crates and levels, `atomos_engine=debug,atomos_oci=trace`"
            )
        })?),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(anyhow!(
                "ATOMOS_LOG is not a filter: it is not UTF-8, and every filter is"
            ));
        }
    }
    .unwrap_or_else(|| EnvFilter::default().add_directive(verbosity.level().into()));
    let detailed = !matches!(
        verbosity,
        Verbosity::Quiet | Verbosity::Normal | Verbosity::More(1)
    );
    // Already listening is not something a command does twice; a test that
    // starts several in one process keeps the first.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(above)
        .with_ansi(terminal && std::env::var_os("NO_COLOR").is_none())
        .with_target(detailed)
        .with_timer(tracing_subscriber::fmt::time::uptime())
        .try_init();
    Ok(())
}

/// Where a log line goes: standard error, with the display taken away while
/// it is written so that a bar is never cut in half.
#[derive(Clone)]
pub(crate) struct Above(MultiProgress);

impl<'a> MakeWriter<'a> for Above {
    type Writer = Line;

    fn make_writer(&'a self) -> Line {
        Line {
            bars: self.0.clone(),
            text: Vec::new(),
        }
    }
}

/// One log line, written whole when it is complete.
pub(crate) struct Line {
    bars: MultiProgress,
    text: Vec<u8>,
}

impl std::io::Write for Line {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.text.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        let text = std::mem::take(&mut self.text);
        // A standard error nobody reads is no reason to stop a build.
        self.bars
            .suspend(|| drop(std::io::stderr().write_all(&text)));
    }
}

/// Whether standard error is a terminal, which decides whether anything is
/// drawn and whether a log line is coloured.
pub(crate) fn on_a_terminal() -> bool {
    std::io::stderr().is_terminal()
}

#[cfg(test)]
mod tests {
    use super::{Verbosity, Watching};
    use atomos_engine::progress::{Ended, Phase, Progress};
    use tracing_subscriber::filter::LevelFilter;

    #[test]
    fn each_flag_says_more_or_less() {
        for (quiet, verbose, level) in [
            (true, 0, LevelFilter::ERROR),
            (false, 0, LevelFilter::WARN),
            (false, 1, LevelFilter::INFO),
            (false, 2, LevelFilter::DEBUG),
            (false, 3, LevelFilter::TRACE),
            (false, 9, LevelFilter::TRACE),
        ] {
            assert_eq!(Verbosity::of(quiet, verbose).level(), level);
        }
    }

    #[test]
    fn the_bar_follows_the_plan_and_goes_away() {
        // Not drawn -- this is no terminal -- and kept all the same, which is
        // what the bar's position says.
        let watching = Watching::new(Verbosity::Normal, false);
        watching.phase(Phase::Planning);
        watching.planned(&["first", "second", "third"]);
        for position in 1..=2 {
            watching.began(position);
            watching.ended(position, Ended::Ran);
        }
        let position = watching
            .steps()
            .as_ref()
            .map(|(bar, _)| (bar.position(), bar.length(), bar.message()));
        assert_eq!(position, Some((2, Some(3), "second".to_owned())));
        watching.done();
        assert!(watching.steps().is_none(), "and gone once the build is");
    }
}
