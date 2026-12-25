// SPDX-License-Identifier: Apache-2.0

//! The reaper of a run: the process `cargo xtask ci` is, which starts the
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

use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_output::Output;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{
    self, Pid, Signal, WaitId, WaitIdOptions, kill_process, kill_process_group, note_signals,
    noted_signal, times_noted, waitid,
};

use crate::process::{Exit, GRACE, Program, REAPER};

/// How often the reaper looks at its children.
const LOOK: Duration = Duration::from_millis(25);

/// How long the reaper waits for what the driver left, past the
/// [`GRACE`]: ended by `SIGKILL` by then, unless the kernel cannot end it.
const LEFT_WITHIN: Duration = Duration::from_secs(30);

/// How much of a left process's command line the reaper says.
const LINE: usize = 160;

/// The signals the reaper hands on to the driver.
pub const HANDED_ON: [Signal; 3] = [Signal::INT, Signal::TERM, Signal::HUP];

/// Why the reaper could not run the driver, or the driver is not run
/// beneath its reaper.
#[derive(Debug, thiserror::Error)]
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
    Started(#[source] crate::process::Error),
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

/// `cargo xtask ci` with `arguments`, run as the driver's reaper: its
/// status, the driver's.
pub fn reaped(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    let driver = std::env::current_exe()
        .map_err(Error::Program)
        .map(|program| {
            Program::new(program)
                .with_the_caller_s_variables()
                .arg("ci")
                .args(arguments)
        });
    match driver.and_then(|driver| reaping(&driver, &output)) {
        Ok(exit) => ExitCode::from(u8::try_from(exit.status()).unwrap_or(u8::MAX)),
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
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
#[expect(
    clippy::disallowed_methods,
    reason = "the reaper waits for the driver, its own child, for as long as the driver runs: its end is the reaper's -- a product's wait, no test's (CONTRIBUTING.md §5d rule 35)"
)]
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
        match waitid(WaitId::All, at_once).map_err(Error::Waited)? {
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
        for child in children() {
            let new = !seen.contains(&child);
            if new {
                seen.push(child);
                named.push(name_of(child));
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

/// The process `pid`'s name, ID and command line, as the kernel says them
/// (`/proc/<pid>/comm` and `cmdline`), so that the job that left it is
/// found: `sleep (4242: sleep 600)`, its command line cut at [`LINE`]
/// characters and without control characters; `? (4242)` where it ended
/// before it was read.
fn name_of(pid: Pid) -> String {
    let id = pid.as_raw_nonzero();
    let name = std::fs::read_to_string(format!("/proc/{id}/comm")).unwrap_or_default();
    let name = name.trim();
    let line = std::fs::read(format!("/proc/{id}/cmdline")).unwrap_or_default();
    let line: String = String::from_utf8_lossy(&line)
        .split('\0')
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|character| !character.is_control())
        .take(LINE)
        .collect();
    let name = if name.is_empty() { "?" } else { name };
    if line.is_empty() {
        format!("{name} ({id})")
    } else {
        format!("{name} ({id}: {line})")
    }
}

/// This process's children, as the kernel lists them for each of its
/// threads (`/proc/self/task/<tid>/children`).
fn children() -> Vec<Pid> {
    children_in(std::path::Path::new("/proc/self/task"))
}

/// The children listed under `tasks`, a process's directory of threads:
/// none where it cannot be read.
fn children_in(tasks: &std::path::Path) -> Vec<Pid> {
    let Ok(tasks) = std::fs::read_dir(tasks) else {
        return Vec::new();
    };
    tasks
        .filter_map(Result::ok)
        .filter_map(|task| std::fs::read_to_string(task.path().join("children")).ok())
        .flat_map(|listed| {
            listed
                .split_whitespace()
                .filter_map(|pid| pid.parse().ok())
                .filter_map(Pid::from_raw)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Whether this driver was started by the reaper `told` names, and hears
/// its end: the parent's death signal set, and the parent still the
/// reaper after it was -- where the reaper had ended before, the driver
/// would hear nothing.
///
/// # Errors
///
/// Why it does not.
pub fn bound(told: &str) -> Result<(), Error> {
    let reaper: u32 = told.parse().map_err(|_| Error::Told(told.to_owned()))?;
    process::set_parent_process_death_signal(Some(Signal::TERM)).map_err(Error::Unheard)?;
    let parent = std::os::unix::process::parent_id();
    if parent != reaper {
        return Err(Error::Gone(reaper));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::process::Pid;

    use super::{bound, children_in, name_of};

    #[test]
    fn every_thread_s_children_are_read_and_none_where_there_are_no_threads() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let tasks = directory.path().join("task");
        assert_eq!(children_in(&tasks), Vec::new());
        for (thread, listed) in [("7", "12 13 "), ("8", "14"), ("9", "")] {
            std::fs::create_dir_all(tasks.join(thread)).expect("made");
            std::fs::write(tasks.join(thread).join("children"), listed).expect("written");
        }
        // A thread that ended between the listing and the read.
        std::fs::create_dir_all(tasks.join("10")).expect("made");
        let mut read = children_in(&tasks);
        read.sort();
        assert_eq!(
            read,
            [12, 13, 14]
                .into_iter()
                .filter_map(Pid::from_raw)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_process_is_named_as_the_kernel_names_it_or_by_its_id_alone() {
        let own = Pid::from_child(std::process::id()).expect("an ID");
        let comm = std::fs::read_to_string("/proc/self/comm").expect("read");
        // Its program's path, as far as the line is said: a build directory
        // as deep as coverage's is longer than that.
        let program: String = std::env::args()
            .next()
            .expect("its program")
            .chars()
            .take(super::LINE)
            .collect();
        let named = name_of(own);
        assert!(
            named.starts_with(&format!(
                "{} ({}: {program}",
                comm.trim(),
                std::process::id()
            )),
            "{named}"
        );
        // A command line longer than is said, cut, and a control character
        // in it left out.
        let long = format!("a\x1b{}", "b".repeat(super::LINE));
        let mut child = atomos_testkit::run::command("/bin/sh")
            .args(["-c", "echo; read _", &long])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("started");
        // Its first line said: the shell runs, its exec done.
        let mut first = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(child.stdout.take().expect("its output")),
            &mut first,
        )
        .expect("read");
        let said = name_of(Pid::from_child(child.id()).expect("an ID"));
        drop(child.stdin.take());
        atomos_testkit::run::reaped(&mut child, atomos_testkit::timeout::Timeout::Answer)
            .expect("ended");
        let line = format!("/bin/sh -c echo; read _ a{}", "b".repeat(super::LINE));
        let cut: String = line.chars().take(super::LINE).collect();
        assert_eq!(said, format!("sh ({}: {cut})", child.id()));
        // Above every pid_max the kernel allows: no such process.
        let gone = Pid::from_raw(i32::MAX).expect("an ID");
        assert_eq!(name_of(gone), format!("? ({})", i32::MAX));
    }

    #[test]
    fn a_driver_runs_only_under_the_reaper_that_started_it() {
        let refused = |told: &str| bound(told).map_err(|error| atomos_error::said(&error));
        assert_eq!(
            refused("many"),
            Err("ATOMOS_CI_REAPER=many names no process".to_owned())
        );
        // The test's parent is no reaper of this ID.
        let parent = std::os::unix::process::parent_id();
        let other = parent.wrapping_add(1).to_string();
        assert_eq!(
            refused(&other),
            Err(format!(
                "the run's reaper {other} ended before its driver started; it is not run"
            ))
        );
    }
}
