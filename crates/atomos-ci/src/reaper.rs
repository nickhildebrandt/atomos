// SPDX-License-Identifier: Apache-2.0

//! The reaper of a run: the process `cargo xtask` is, which starts the
//! driver as its child and outlives it, so that no job outlives the run
//! however the driver ends (decision 0200).
//!
//! Each job leads a process group of its own, which the terminal's
//! `Ctrl-C` and a signal to the driver do not reach: the driver ends them
//! itself. Where the driver cannot -- `SIGKILL`ed, or out of memory -- its
//! jobs would run on, orphans of the init process. So the run is two
//! processes:
//!
//! - **the reaper**, made the reaper of its descendants'
//!   orphans (`PR_SET_CHILD_SUBREAPER`): a job whose driver ended is handed
//!   to it, and once the driver ended, everything handed to it is asked to
//!   end with its group (`SIGTERM`), ended a [`GRACE`] later (`SIGKILL`),
//!   and reaped. A signal it notes it hands on to the driver. It ends with
//!   the driver's status, or 128 and the signal that ended the driver;
//! - **the driver**, which hears the reaper's end (`PR_SET_PDEATHSIG`) as
//!   `SIGTERM`: a reaper `SIGKILL`ed is a run asked to end, whose jobs the
//!   driver ends as on any signal.
//!
//! The reaper starts the driver with [`REAPER`] set to its own ID; a driver
//! whose parent is not that process when it has set the signal -- the
//! reaper ended first -- does not start.
//!
//! Where the run is started among a person's apps -- in a terminal of the
//! desktop, whose shell lies in [`control_groups::APPS`] -- the reaper
//! starts the driver in a scope of [`SLICE`] instead ([`APART`]): a program
//! under test that tells an app by its unit refuses a process among the
//! apps that runs as no app's (decision 0227), so no job of the run may
//! run there. Each job's scope lies in the slice the driver runs in
//! (`--slice-inherit`), and so does every job: one place, the run's start,
//! sets that up for every stage. `systemd-run --scope` becomes the driver,
//! so that the driver is still the reaper's child. A run started
//! elsewhere -- a gate's, the release lane's -- starts its driver as it is.

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_output::Output;
use atomos_syscall_process::Errno;
use atomos_syscall_process::control_group::Hierarchy;
use atomos_syscall_process::process::{
    self, Pid, Signal, WaitId, WaitIdOptions, kill_process, kill_process_group, note_signals,
    noted_signal, times_noted, waitid,
};
use atomos_syscall_process::supervision::{Exit, GRACE};

use crate::control_groups;
use crate::orphans;
use crate::process::{Program, REAPER};

/// How often the reaper looks at its children.
const LOOK: Duration = Duration::from_millis(25);

/// How long the reaper waits for what the driver left, past the
/// [`GRACE`]: ended by `SIGKILL` by then, unless the kernel cannot end it.
const LEFT_WITHIN: Duration = Duration::from_secs(30);

/// The slice of the person's service manager a driver started among the
/// apps runs in: one of the run's own, beside [`control_groups::APPS`].
pub const SLICE: &str = "atomos-ci.slice";

/// How the reaper starts a driver among the apps: in a transient scope of
/// the person's service manager, in [`SLICE`], which the program after
/// `--` becomes.
pub const APART: [&str; 8] = [
    "systemd-run",
    "--user",
    "--scope",
    "--quiet",
    "--collect",
    "--slice",
    SLICE,
    "--",
];

/// The signals the reaper hands on to the driver.
pub const HANDED_ON: [Signal; 3] = [Signal::INT, Signal::TERM, Signal::HUP];

atomos_error::error! {
    /// Why the reaper could not run the driver, or the driver is not run
    /// beneath its reaper.
    #[derive(Debug)]
    pub enum Error {
        /// The signals it hands on could not be noted.
        #[error("the run's signals could not be noted")]
        Noted(#[source] atomos_syscall_process::Errno),
        /// It could not be made the reaper of its descendants' orphans.
        #[error("the run's reaper could not be made (PR_SET_CHILD_SUBREAPER)")]
        Subreaper(#[source] atomos_syscall_process::Errno),
        /// Its own program, which the driver is, could not be found.
        #[error("the driver's own program could not be found")]
        Program(#[source] std::io::Error),
        /// The driver could not be started.
        #[error("the driver could not be started")]
        Started(#[source] atomos_syscall_process::supervision::Error),
        /// The driver started has no process ID.
        #[error("the driver has no process ID")]
        Unnumbered,
        /// The driver could not be waited for.
        #[error("the driver could not be waited for")]
        Waited(#[source] atomos_syscall_process::Errno),
        /// The driver that ended could not be reaped.
        #[error("the driver could not be reaped")]
        Reaped(#[source] std::io::Error),
        /// The reaper's ID the driver was told is none.
        #[error("{REAPER}={0} names no process")]
        Told(String),
        /// The driver could not ask to hear its reaper's end.
        #[error("the driver cannot hear its reaper's end (PR_SET_PDEATHSIG)")]
        Unheard(#[source] atomos_syscall_process::Errno),
        /// The reaper ended before its driver started.
        #[error("the run's reaper {0} ended before its driver started; it is not run")]
        Gone(u32),
    }
}

/// `cargo xtask` with `arguments`, its whole command line -- a run of the
/// pipeline -- run as the driver's reaper, saying through `output` why it
/// could not: its status, the driver's.
pub fn reaped(arguments: &[OsString], output: &Output) -> ExitCode {
    // A group that cannot be read is none of the apps': the flakes stage,
    // which needs one apart, reads it again and says why it cannot.
    let among = Hierarchy::system()
        .group_of(std::process::id())
        .is_ok_and(|group| control_groups::among_apps(group.path()));
    let driver = std::env::current_exe()
        .map_err(Error::Program)
        .map(|program| {
            let driver = driver(&program, arguments, among);
            // The gate's record of the mutation stage's verdicts, which no
            // program inherits (crate::process): handed the driver, which
            // hands it the mutation job alone.
            match std::env::var_os(crate::mutation::recorded::RECORD) {
                Some(record) => driver.env(crate::mutation::recorded::RECORD, record),
                None => driver,
            }
        });
    match driver.and_then(|driver| reaping(&driver, output)) {
        Ok(exit) => ExitCode::from(u8::try_from(exit.status()).unwrap_or(u8::MAX)),
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// The driver: `program` as `cargo xtask` with `arguments`, started
/// through [`APART`] where the reaper runs `among` a person's apps.
fn driver(program: &Path, arguments: &[OsString], among: bool) -> Program {
    let started = if among {
        Program::new(APART[0]).args(&APART[1..]).arg(program)
    } else {
        Program::new(program)
    };
    started.with_the_caller_s_variables().args(arguments)
}

/// `driver` started beneath this process, made the reaper of its
/// descendants' orphans, and told its ID in [`REAPER`]; waited for, and
/// what it left ended: how the driver ended.
///
/// This process is the reaper for good, and waits for any child of its
/// own: a process that has children of its own to wait for -- a test's
/// harness running other tests -- is no place to call it.
///
/// # Errors
///
/// [`Error`] where the signals, the reaper or the driver could not be set
/// up, or the driver could not be waited for.
pub fn reaping(driver: &Program, output: &Output) -> Result<Exit, Error> {
    note_signals(&HANDED_ON).map_err(Error::Noted)?;
    process::set_child_subreaper().map_err(Error::Subreaper)?;
    let mut driver = driver
        .clone()
        .env(REAPER, std::process::id().to_string())
        .start_leading_a_group()
        .map_err(Error::Started)?;
    let pid = Pid::from_child(driver.id()).ok_or(Error::Unnumbered)?;
    let mut handed_on = 0;
    let exit = loop {
        // Each signal noted since the last look, handed on: the last of
        // them where several came between two looks.
        let noted = times_noted();
        if noted > handed_on
            && let Some(signal) = noted_signal()
        {
            // The driver is unreaped: its ID is its own.
            let _ = kill_process(pid, signal);
            handed_on = noted;
        }
        let at_once = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
        match waitid(WaitId::All, at_once)
            .map_err(Error::Waited)?
            .map(|ended| ended.pid)
        {
            Some(ended) if ended == pid => {
                break driver.wait().map(Exit::of).map_err(Error::Reaped)?;
            }
            // An orphan handed over while the driver runs, ended: reaped.
            Some(orphan) => {
                let _ = waitid(WaitId::Pid(orphan), WaitIdOptions::EXITED);
            }
            None => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/polls.tsv): a poll of the driver's end, its orphans' and the signals noted; the \
                              event would be SIGCHLD and the noted signals, read from a signal \
                              descriptor"
                )]
                std::thread::sleep(LOOK);
            }
        }
    };
    let left = ended_left();
    let named = left.join(", ");
    let count = left.len();
    if let Exit::Signal(signal) = exit {
        output.error(&format!(
            "the driver was ended by signal {signal}; {count} process(es) it left were ended: {named}"
        ));
    } else if count > 0 {
        // Not why the run failed -- it may have passed -- but what a job
        // left running past its end, which a person should know of, by
        // name, so that the job that left it is found.
        output.note(&format!(
            "{count} process(es) the driver left were ended: {named}"
        ));
    }
    Ok(exit)
}

/// Every process handed to the reaper, ended and reaped: asked to end with
/// its group, then ended a [`GRACE`] later. Each, as its name and ID:
/// `sleep (4242)`.
///
/// The end is the kernel's word that no child is left (`ECHILD`), never an
/// empty listing of children: a process handed over while the listing is
/// read may be in none of it.
fn ended_left() -> Vec<String> {
    let asked = Instant::now();
    let mut seen: Vec<Pid> = Vec::new();
    let mut named: Vec<String> = Vec::new();
    loop {
        if reaped_all() || asked.elapsed() >= GRACE + LEFT_WITHIN {
            return named;
        }
        let signal = if asked.elapsed() < GRACE {
            Signal::TERM
        } else {
            Signal::KILL
        };
        for child in orphans::children() {
            let new = !seen.contains(&child);
            if new {
                seen.push(child);
                named.push(orphans::name_of(child));
            }
            if new || signal == Signal::KILL {
                // A child unreaped: its ID, and its group's where it leads
                // one, are its own.
                let _ = kill_process_group(child, signal);
                let _ = kill_process(child, signal);
            }
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of the children's ends and of the orphans handed over since; the event \
                      would be SIGCHLD for an end, while an orphan handed over raises none and is \
                      found by the next listing"
        )]
        std::thread::sleep(LOOK);
    }
}

/// Whatever ended, reaped -- a job's group outlives its leader, whose
/// children are handed over as each ends: whether no child is left.
fn reaped_all() -> bool {
    loop {
        match waitid(WaitId::All, WaitIdOptions::EXITED | WaitIdOptions::NOHANG) {
            Ok(Some(_)) => {}
            Ok(None) => return false,
            Err(errno) => return errno == Errno::CHILD,
        }
    }
}

/// The reaper `told` names, where it started this driver and the driver
/// hears its end: the parent's death signal set, and the parent still the
/// reaper after it was -- where the reaper had ended before, the driver
/// would hear nothing. Its ID is the run's own beside the driver's: a
/// sweep keeps away from neither ([`crate::sweep::users`]).
///
/// # Errors
///
/// Why it does not.
pub fn bound(told: &str) -> Result<u32, Error> {
    let reaper: u32 = told.parse().map_err(|_| Error::Told(told.to_owned()))?;
    process::set_parent_process_death_signal(Some(Signal::TERM)).map_err(Error::Unheard)?;
    let parent = std::os::unix::process::parent_id();
    if parent != reaper {
        return Err(Error::Gone(reaper));
    }
    Ok(reaper)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;

    use super::{SLICE, bound, driver};

    /// Oracle: systemd-run(1) -- `--scope` runs the program in a transient
    /// scope, `--slice` names the slice it lies in.
    #[test]
    fn a_run_among_a_person_s_apps_starts_its_driver_in_a_slice_of_its_own() {
        let program = Path::new("/bin/atomos-xtask");
        let arguments = ["test", "flakes"].map(OsString::from);
        assert_eq!(
            driver(program, &arguments, false).said(),
            "/bin/atomos-xtask test flakes"
        );
        assert_eq!(
            driver(program, &arguments, true).said(),
            format!(
                "systemd-run --user --scope --quiet --collect --slice {SLICE} -- \
                 /bin/atomos-xtask test flakes"
            )
        );
    }

    #[test]
    fn a_driver_runs_only_under_the_reaper_that_started_it() {
        let refused = |told: &str| bound(told).map_err(|error| atomos_error::said(&error));
        assert_eq!(
            refused("many"),
            Err("ATOMOS_CI_REAPER=many names no process".to_owned())
        );
        // The test's parent is the reaper of its own ID, which is the
        // run's own beside the driver's, and no reaper of another.
        let parent = std::os::unix::process::parent_id();
        assert_eq!(refused(&parent.to_string()), Ok(parent));
        let other = parent.wrapping_add(1).to_string();
        assert_eq!(
            refused(&other),
            Err(format!(
                "the run's reaper {other} ended before its driver started; it is not run"
            ))
        );
    }
}
