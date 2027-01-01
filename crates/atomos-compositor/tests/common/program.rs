// SPDX-License-Identifier: GPL-3.0-or-later

//! The program as it ships, started headless in a runtime directory of its
//! own and read until it says it serves: the one way the tests start it
//! (`tests/program.rs`, and `tests/retained.rs` under memcheck), so that
//! its serving line is read in one place.

use std::ffi::OsStr;
use std::io::{BufRead as _, BufReader, Read};
use std::os::fd::AsFd;
use std::process::{Child, ChildStderr, Command, Stdio};
use std::time::Instant;

use atomos_journal::Priority;
use atomos_journal::entry::Entry;
use atomos_journal::message::compositor::COMPOSITOR_SERVING;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;

/// The program, as cargo built it for the tests.
pub(crate) const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-compositor");

/// What the program begins the line it serves on with: its entry
/// `compositor-serving`, as `atomos_journal::entry::Entry::text` writes it
/// -- its level, then the message's name.
fn serving() -> String {
    Entry::new(Priority::Info, &COMPOSITOR_SERVING, "serving ")
        .text()
        .trim_end_matches('\n')
        .to_owned()
}

/// The program started headless in a runtime directory of its own.
pub(crate) struct Started {
    pub(crate) child: Killed,
    pub(crate) runtime: atomos_testkit::shallow::Directory,
    /// The socket's name, as its serving line says it.
    pub(crate) name: String,
    /// Its serving line.
    pub(crate) serving: String,
    /// The lines it said before it.
    pub(crate) before: String,
    /// The lines it says after it.
    pub(crate) lines: BufReader<ChildStderr>,
}

/// A child that is killed and waited for when it goes, unless it was
/// waited for before: a test that fails leaves no program behind, holding
/// the test's output open.
pub(crate) struct Killed(pub(crate) Child);

impl Drop for Killed {
    fn drop(&mut self) {
        // A child already waited for is not signalled again.
        let _killed = self.0.kill();
        let _waited = self.0.wait();
    }
}

/// [`PROGRAM`] itself started headless with `arguments` after
/// `--headless`, its environment's `variables` set, as [`started_by`]
/// starts it.
pub(crate) fn started_on(arguments: &[&OsStr], variables: &[(&str, &OsStr)]) -> Started {
    started_by(
        atomos_testkit::run::command(PROGRAM),
        Timeout::Start,
        arguments,
        variables,
    )
}

/// The program `command` runs -- [`PROGRAM`] itself, or a program that
/// runs it, as memcheck does -- started headless with `arguments` after
/// `--headless`, in the runtime directory systemd names for it, its
/// environment's `variables` set: no session's bus but one `--bus` names
/// among `arguments`, so that no test reaches the machine's. It says it
/// serves `within` its start: [`Timeout::Start`] for the program itself,
/// `atomos_testkit::retained::WITHIN` under memcheck.
pub(crate) fn started_by(
    mut command: Command,
    within: Timeout,
    arguments: &[&OsStr],
    variables: &[(&str, &OsStr)],
) -> Started {
    // The kit's directory (§5d rule 31), whose path is short wherever it
    // lies: the program binds its display's socket by its path in the
    // runtime directory.
    let runtime = atomos_testkit::shallow::directory("compositor").expect("a runtime directory");
    let mut child = command
        .arg("--headless")
        .args(arguments)
        .env("RUNTIME_DIRECTORY", runtime.path())
        .envs(variables.iter().copied())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the program started");
    let mut lines = BufReader::new(child.stderr.take().expect("its lines"));
    // Mesa may say lines of its own first.
    let deadline = Instant::now() + within.duration();
    let mut said = String::new();
    let mut before = String::new();
    let opened = serving();
    let serving = loop {
        let line = next_line(&mut lines, &mut said, deadline, &opened);
        if line.starts_with(&opened) {
            break line;
        }
        before.push_str(&line);
    };
    let name = serving
        .strip_prefix(&opened)
        .and_then(|rest| rest.split(' ').next())
        .unwrap_or_default()
        .to_owned();
    Started {
        child: Killed(child),
        runtime,
        name,
        serving: serving.trim_end().to_owned(),
        before,
        lines,
    }
}

/// The program's next line, with its end: waited for until `deadline` at
/// most, as the line that says `awaited` is, and the test failed past it,
/// showing `said` -- what it said while it was awaited, to which the line
/// is added. The program writes each of its lines whole, in one `write(2)`.
pub(crate) fn next_line<R: Read + AsFd>(
    lines: &mut BufReader<R>,
    said: &mut String,
    deadline: Instant,
    awaited: &str,
) -> String {
    assert!(
        line_waits(lines, deadline),
        "{awaited:?} not said in time: {said}"
    );
    let mut line = String::new();
    let read = lines.read_line(&mut line).expect("its lines");
    assert!(read > 0, "it ended before it said {awaited:?}: {said}");
    said.push_str(&line);
    line
}

/// Whether a line, or the pipe's end, waits on `lines` by `deadline`: at
/// once where a whole line is in the reader's buffer already.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
pub(crate) fn line_waits<R: Read + AsFd>(lines: &BufReader<R>, deadline: Instant) -> bool {
    if lines.buffer().contains(&b'\n') {
        return true;
    }
    let left = Timespec::from(deadline.saturating_duration_since(Instant::now()));
    let mut polled = [PollFd::new(lines.get_ref(), PollFlags::IN)];
    poll(&mut polled, Some(&left)).expect("its lines waited for") > 0
}
