// SPDX-License-Identifier: Apache-2.0

//! The watch's run: the monitors listed and their alarms held open, then
//! rounds -- every sensor and every memory controller read, each change
//! since the round before said once ([`crate::verdict`]), and systemd told
//! the verdict (`STATUS=`) and ready after the first round (`READY=1`) --
//! each round woken by what [`crate::kernel`] waits for -- and keeping
//! systemd's watch ([`Watch`]): alive while it works, its round watched.
//!
//! **The timer runs where something is read on it.** A machine with
//! sensors or memory controllers is read again each [`PERIOD`], today's
//! minute, the memory controllers on the same timer: their counts raise no
//! event, and reading them costs no wake of its own beside the sensors'.
//! Its rounds come within half the watchdog's time of each other, and it
//! never rests: knowing when its timer next brings a round, it says it is
//! alive before a wait whose round would come past the half, woken by
//! nothing else. A machine with neither -- a virtual one --
//! disarms it, rests once half the watchdog's time has passed, and is woken
//! by the kernel's announcement of one that comes, and by nothing else.
//!
//! **What a run keeps** is the moment before, in its runtime directory
//! ([`crate::kept`]), which systemd keeps over a restart of the unit and
//! removes when it stops: a restart says nothing again, a boot says every
//! sensor past a limit and every count above nought once, as a change from
//! nothing. A kept moment that cannot be read is said, and counts as none.
//! A memory controller whose counts cannot be read is said unread, never
//! well, and keeps its last counts, so that a reading missed is no rise
//! said again; one that is gone takes its counts with it.

use std::convert::Infallible;
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_hardware::inventory::Unread;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::message::Message;
use atomos_journal::message::node_health::{
    HEALTH_MOMENT_NOT_KEPT, HEALTH_MOMENT_UNREAD, HEALTH_STOPPED,
};
use atomos_journal::notify::{Supervisor, Systemd, Watch};
use atomos_journal::{Journal, Priority};

use crate::kept::{self, Loaded};
use crate::kernel::{self, Kernel, NOTIFIED, Waiting};
use crate::observation::{self, HELD, Monitors, Observed};
use crate::verdict::{self, Said};

/// How often the sensors and the memory controllers are read again where
/// nothing tells of a change: today's minute (roadmap M7.16) -- sampling:
/// a temperature against its mark and a memory controller's counts raise
/// no event (a hardware monitor's `_input` and a controller's `ce_count`
/// are read on request, and `sysfs_notify` comes only of an alarm a driver
/// notifies, which is waited on apart, [`crate::kernel`]), and a machine
/// with neither is never woken by it.
pub const PERIOD: Duration = Duration::from_mins(1);

/// The places the watch reads, and keeps its last moment in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The root of the kernel's sysfs.
    pub sysfs: PathBuf,
    /// The file the last moment is kept in ([`crate::kept`]); none where
    /// nothing is kept.
    pub kept: Option<PathBuf>,
}

impl Places {
    /// The places on a machine: `/sys`, and the runtime directory systemd
    /// names (`RUNTIME_DIRECTORY`), where the unit has one.
    #[must_use]
    pub fn machine() -> Self {
        Self {
            sysfs: PathBuf::from("/sys"),
            kept: std::env::var_os("RUNTIME_DIRECTORY")
                .map(|directory| PathBuf::from(directory).join(kept::FILE)),
        }
    }
}

/// Why the watch cannot go on.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It cannot wait for the kernel.
    #[error(transparent)]
    Kernel(#[from] kernel::Error),
    /// The monitors or the controllers cannot be listed.
    #[error(transparent)]
    Unread(#[from] Unread),
}

/// The program as its unit runs it, with nothing else: the watch over the
/// machine's sysfs, systemd as the environment names it, the process's
/// journal. It runs until it fails, said, and fails its unit: systemd
/// starts it again.
pub fn run(places: &Places) -> ExitCode {
    let mut journal = atomos_journal::Process;
    let watched = Kernel::open().map_err(Error::from).and_then(|mut kernel| {
        watch(
            places,
            &mut kernel,
            &mut journal,
            &mut Systemd::of_the_process(),
        )
    });
    let Err(error) = watched;
    say(
        &mut journal,
        Priority::Error,
        &HEALTH_STOPPED,
        &format!(
            "the hardware is not watched any more: {}",
            atomos_error::said(&error)
        ),
    );
    ExitCode::FAILURE
}

/// Watches the sensors and the memory controllers under `places`, woken by
/// `waiting`, saying each change to `journal` and telling `supervisor`
/// what it found, round after round; it ends only by failing.
///
/// # Errors
///
/// [`Error`], where the kernel cannot be waited for or the monitors or
/// controllers cannot be listed.
pub fn watch(
    places: &Places,
    waiting: &mut dyn Waiting,
    journal: &mut dyn Journal,
    supervisor: &mut dyn Supervisor,
) -> Result<Infallible, Error> {
    let mut monitors = Monitors::listed(&places.sysfs, HELD)?;
    let mut before = places
        .kept
        .as_deref()
        .map_or_default(|path| started(path, journal));
    let mut storing = true;
    let mut told: Option<String> = None;
    let mut paced = None;
    // When the timer was armed, and its period: its rounds come at each
    // period from then on.
    let mut rounds_from = None;
    let mut watched = Watch::of(supervisor, waiting.now());
    loop {
        let sensors = monitors.read();
        let relist = !sensors.gone.is_empty();
        let now = Observed::after(
            &before,
            &monitors,
            sensors,
            observation::memory(&places.sysfs)?,
        );
        for said in verdict::changes(&before, &now) {
            record(journal, &said);
        }
        let status = verdict::status(&now);
        let mut state = Vec::new();
        if told.is_none() {
            state.push("READY=1".to_owned());
        }
        if told.as_ref() != Some(&status) {
            state.push(format!("STATUS={status}"));
            told = Some(status);
        }
        if !state.is_empty() {
            supervisor.tell(&state.join("\n"));
        }
        let period =
            (monitors.reads_anything() || !now.memory.is_empty() || !now.unread.is_empty())
                .then_some(PERIOD);
        if paced != Some(period) {
            waiting.pace(period)?;
            paced = Some(period);
            rounds_from = period.map(|period| (waiting.now(), period));
        }
        if let Some(path) = places.kept.as_deref()
            && now != before
        {
            storing = stored(path, &now, storing, journal);
        }
        before = now;
        monitors = standing(monitors, relist, &places.sysfs)?;
        loop {
            let held: Vec<(BorrowedFd<'_>, _)> = monitors
                .held()
                .into_iter()
                .map(|descriptor| (descriptor, NOTIFIED))
                .collect();
            let now = waiting.now();
            let longest = watched
                .until(supervisor, now, next_round(rounds_from, now))
                .map(|until| until.saturating_duration_since(now));
            let wake = waiting.wait(&held, longest)?;
            drop(held);
            // The watchdog's half alone passed, or another device was
            // announced: nothing is due, and a rest may begin.
            let due = wake.round || wake.listing;
            watched.woken(supervisor, waiting.now(), due);
            if wake.listing {
                monitors = Monitors::listed(&places.sysfs, HELD)?;
            }
            if due {
                break;
            }
        }
    }
}

/// When the timer armed at `armed` with `period` (`rounds_from`) next
/// brings a round after `now`: the first of its periods from then that has
/// not passed; none where it is disarmed. Read on the clock the waits are
/// measured by: the timer's own, the boot clock, runs no slower, so a round
/// comes no later than said.
fn next_round(rounds_from: Option<(Instant, Duration)>, now: Instant) -> Option<Instant> {
    let (armed, period) = rounds_from?;
    let periods = now.saturating_duration_since(armed).as_nanos() / period.as_nanos().max(1) + 1;
    armed.checked_add(period.checked_mul(u32::try_from(periods).ok()?)?)
}

/// `monitors` as they stand after a round: listed again under `sysfs`
/// where one of them went (`gone`), as they were otherwise.
fn standing(monitors: Monitors, gone: bool, sysfs: &Path) -> Result<Monitors, Unread> {
    if gone {
        Monitors::listed(sysfs, HELD)
    } else {
        Ok(monitors)
    }
}

/// The moment kept at `path` as the watch starts: none where nothing was
/// kept, and where what was kept cannot be read, which is said.
fn started(path: &Path, journal: &mut dyn Journal) -> Observed {
    match kept::load(path) {
        Loaded::Nothing => Observed::default(),
        Loaded::Kept(observed) => observed,
        Loaded::Unreadable(why) => {
            say(
                journal,
                Priority::Warning,
                &HEALTH_MOMENT_UNREAD,
                &format!(
                    "the moment kept at {} cannot be read, and what stands is said anew: {why}",
                    path.display()
                ),
            );
            Observed::default()
        }
    }
}

/// `now` kept at `path`: whether it was. A failure is said where the one
/// before was kept (`storing`), so that one that lasts is said once.
fn stored(path: &Path, now: &Observed, storing: bool, journal: &mut dyn Journal) -> bool {
    match kept::store(path, now) {
        Ok(()) => true,
        Err(error) => {
            if storing {
                say(
                    journal,
                    Priority::Warning,
                    &HEALTH_MOMENT_NOT_KEPT,
                    &format!(
                        "the moment cannot be kept at {}, and a restart says what stands anew: {}",
                        path.display(),
                        atomos_error::said(&error)
                    ),
                );
            }
            false
        }
    }
}

/// `said` recorded in `journal`.
#[track_caller]
fn record(journal: &mut dyn Journal, said: &Said) {
    let fields: Vec<(FieldName, &str)> = said
        .fields
        .iter()
        .map(|(name, value)| (name.clone(), value.as_str()))
        .collect();
    let text = format!("atomos-node-health: {}", said.text);
    journal.record(&Entry::new(said.priority, said.message, &text).with(&fields));
}

/// Says `text` to `journal` at `priority`, an entry of `message`: that the
/// program cannot go on, or was started with words it does not take, or
/// what it keeps between its starts could not be read or kept.
#[track_caller]
pub fn say(journal: &mut dyn Journal, priority: Priority, message: &'static Message, text: &str) {
    let text = format!("atomos-node-health: {text}");
    journal.record(&Entry::new(priority, message, &text));
}

#[cfg(test)]
mod tests {
    use super::{HELD, Monitors, standing};

    /// Verifies: REQ-OBSERVE-5. Technique: partition. Oracle: specification.
    /// After a round in which a monitor went -- a held file answered
    /// `ENODEV`, which only sysfs answers -- the monitors are listed again
    /// and the one that came since is among them; after any other round
    /// they stay as they were.
    #[test]
    fn the_monitors_are_listed_again_only_where_one_went() {
        let root = tempfile::tempdir().expect("a directory");
        let put = |path: &str| {
            let file = root.path().join(path);
            std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
            std::fs::write(file, "0\n").expect("written");
        };
        put("class/hwmon/hwmon0/fan1_alarm");
        let monitors = Monitors::listed(root.path(), HELD).expect("listed");
        put("class/hwmon/hwmon1/fan1_alarm");
        let kept = standing(monitors, false, root.path()).expect("kept");
        assert_eq!(kept.names().into_iter().collect::<Vec<_>>(), ["hwmon0"]);
        let listed = standing(kept, true, root.path()).expect("listed again");
        assert_eq!(
            listed.names().into_iter().collect::<Vec<_>>(),
            ["hwmon0", "hwmon1"]
        );
    }
}
