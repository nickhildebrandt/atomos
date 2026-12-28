// SPDX-License-Identifier: Apache-2.0

//! Running a program a claim asks: what it printed and what it complained
//! of beside it, within how long it is given
//! ([`atomos_test_world::patience`]), and a
//! program kept running to be talked to; and `date`, asked of a zone. Each
//! is started by the one runner (`atomos_syscall_process::supervision`):
//! in a process group of its own, which is ended at its patience -- what a
//! command starts never outlives its patience, nor the program kept running
//! the value that holds it; what a command that ended in time left running
//! is left its own, as a shell leaves it -- in the machine's own
//! environment, the machine the daemon answers for.

use atomos_error::said;
use atomos_syscall_process::supervision::{
    Bound, Deadline, Environment, Error, Exit, Program, Said, Started, Streams, Waited,
};
use atomos_test_world::patience::patience_of;

use super::PATIENCE;

/// What a command printed, and what it complained of beside it.
///
/// Kept apart, because a claim about its answer is asked of what it printed:
/// an error names the thing it could not find -- `no such connection profile
/// office` -- and a needle of `office` found there passed a claim about a
/// profile that was not there. What it complained of is what a failure says.
pub(super) fn output_of(argv: &[&str]) -> Result<Ran, String> {
    output_within(argv, patience_of(argv))
}

/// A program that runs until it is dropped: what the prober keeps going while
/// it asks -- the DHCP server of a network the machine joins, the listeners a
/// probe reaches -- and a program the daemon talks to ([`talk_to`]). Dropped,
/// its group is ended and it is reaped.
#[derive(Debug)]
pub(crate) struct Running(Started);

impl Running {
    /// Its process's id, until it is reaped: whether it is still there is
    /// the kernel's to say.
    pub(crate) fn id(&self) -> u32 {
        self.0
            .id()
            .map_or(0, |pid| pid.as_raw_nonzero().get().cast_unsigned())
    }

    /// Its standard input, where [`talk_to`] gave it one that is not taken
    /// yet.
    pub(crate) fn input(&mut self) -> Option<impl std::io::Write + Send + 'static> {
        self.0.take_input()
    }

    /// Its standard output, the same.
    pub(crate) fn output(&mut self) -> Option<impl std::io::Read + Send + 'static> {
        self.0.take_output()
    }

    /// Its standard error, the same: what it complained of, read once it
    /// ended, since nothing empties it before.
    pub(crate) fn errors(&mut self) -> Option<impl std::io::Read + Send + 'static> {
        self.0.take_errors()
    }

    /// Waited for until it ends by itself, `patience` at most: how it
    /// ended, or none where it has not ended by then -- its group is ended
    /// then. What a program started to be timed is asked: the wait is woken
    /// by its end, its pidfd turning readable, so that the time is the
    /// kernel's to within a wake-up.
    pub(crate) fn waited(mut self, patience: std::time::Duration) -> Option<Exit> {
        match self.0.wait(&mut Deadline::within(patience), None) {
            Ok(Waited::Exited(exit)) => Some(exit),
            _ => None,
        }
    }

    /// How it ended, said, where it has: none while it runs.
    #[expect(
        clippy::disallowed_methods,
        reason = "a program reaped once Started::ended said it ended (decision 0200, roadmap M0.501)"
    )]
    pub(crate) fn ended(&mut self) -> Option<String> {
        if !self.0.ended().ok()? {
            return None;
        }
        self.0.waited().ok().map(|exit| exit.to_string())
    }
}

/// Start `argv`, which runs until what is answered is dropped. Nothing it
/// says is read: a program kept running is asked through what it serves.
pub(crate) fn start(argv: &[&str]) -> Result<Running, String> {
    started(argv, Streams::Discarded, false)
}

/// Start `argv` to be talked to, a line at a time: its standard input,
/// output and error piped to the daemon ([`Running::input`],
/// [`Running::output`], [`Running::errors`]). It runs until what is
/// answered is dropped.
pub(crate) fn talk_to(argv: &[&str]) -> Result<Running, String> {
    started(argv, Streams::Piped, true)
}

/// `argv` as the daemon runs every program: in the machine's own
/// environment.
#[expect(
    clippy::disallowed_methods,
    reason = "what the in-image daemon asks the machine it answers for, a product's program and no test's: on that machine its buses are the machine's own"
)]
fn program(argv: &[&str]) -> Result<Program, String> {
    let (program, arguments) = argv.split_first().ok_or("nothing to start")?;
    Ok(Program::new(program, Environment::Machine).args(arguments))
}

/// `argv` started, its output where `streams` says, its standard input a
/// pipe of the daemon's where `talked_to`.
fn started(argv: &[&str], streams: Streams, talked_to: bool) -> Result<Running, String> {
    let mut program = program(argv)?;
    if talked_to {
        program = program.input_kept();
    }
    program
        .start(streams, |_| {})
        .map(Running)
        .map_err(|error| format!("{} could not be started: {}", argv[0], said(&error)))
}

/// What a command did: whether it worked, how it ended, and what it said.
#[derive(Debug)]
pub(crate) struct Ran {
    pub(crate) worked: bool,
    pub(super) status: String,
    /// What it printed: what a claim about its output is asked of.
    pub(crate) printed: String,
    /// That, and what it complained of: what a failure says.
    pub(crate) said: String,
    /// Whether it read all it was asked: not where a journal read left a
    /// file out in each of its reads ([`crate::journal::read_whole`]), so
    /// that what it did not print says nothing.
    pub(crate) whole: bool,
}

impl Ran {
    /// How it ended, as the standard library says it: `exit status: 1`.
    pub(crate) fn status(&self) -> &str {
        &self.status
    }

    /// What it complained of: its standard error, after what it printed.
    pub(crate) fn complained(&self) -> &str {
        self.said.get(self.printed.len()..).unwrap_or_default()
    }
}

/// [`output_of`], with how long it may take as an argument, so that a test
/// of the limit does not wait a minute -- every command the daemon runs, run
/// so: a journal read among them is read whole where it can be
/// ([`crate::journal::read_whole`]).
pub(crate) fn output_within(argv: &[&str], patience: std::time::Duration) -> Result<Ran, String> {
    crate::journal::read_whole(argv, patience, crate::journal::PAUSE)
}

/// `argv` run once, within `patience`: how it ended, and what it said.
/// Past its patience its group is ended -- what it started with it -- and
/// what it said is read to its end within the same patience.
pub(crate) fn ran_once(argv: &[&str], patience: std::time::Duration) -> Result<Ran, String> {
    if argv.is_empty() {
        return Err("a command with no program in it".to_owned());
    }
    match program(argv)?.output(Bound::Within(patience), None) {
        Ok(ran) => {
            let printed = String::from_utf8_lossy(&ran.output).into_owned();
            let mut said = printed.clone();
            said.push_str(&String::from_utf8_lossy(&ran.errors));
            Ok(Ran {
                worked: ran.exit.success(),
                status: ran.exit.to_string(),
                printed,
                said,
                whole: true,
            })
        }
        Err(Error::Start { source, .. }) => {
            Err(format!("{} could not be run: {}", argv[0], said(&source)))
        }
        Err(Error::Overran { .. }) => Err(format!(
            "{} did not answer within {} seconds",
            argv.join(" "),
            patience.as_secs()
        )),
        Err(error) => Err(format!("{}: {}", argv.join(" "), said(&error))),
    }
}

/// `date` asked for the offset and the abbreviation of the zone `zone`
/// names, or of the machine's own: `TZ` taken out of its environment, so
/// that `/etc/localtime` answers whatever zone this program was started in
/// -- a `TZ` of the caller's was taken for the machine's, and the claim
/// failed in a test run under another zone (the flake hunt, 2026-12-21).
pub(super) fn dated(zone: Option<&str>) -> Program {
    // Seconds are deliberately absent: the two runs are not simultaneous.
    #[expect(
        clippy::disallowed_methods,
        reason = "what the in-image daemon asks the machine it answers for, a product's program and no test's: on that machine its buses are the machine's own"
    )]
    let date = Program::new("date", Environment::Machine).arg("+%z %Z");
    match zone {
        Some(zone) => date.env("TZ", zone),
        None => date.env_remove("TZ"),
    }
}

/// What `date` says of the zone `zone` names, or of the machine's own
/// ([`dated`]), run to its end by the runner within [`PATIENCE`].
///
/// # Errors
///
/// It could not be started, or did not end within its patience.
pub(super) fn date_of(zone: Option<&str>) -> Result<Said, Error> {
    dated(zone).output(Bound::Within(PATIENCE), None)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;
    use std::time::{Duration, Instant};

    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::{Pid, ended_by, pidfd_open};
    use atomos_testkit::timeout::Timeout;

    use super::ran_once;

    /// How long a command that runs on is given here.
    const SHORT: Duration = Duration::from_millis(300);

    /// How long a command that starts a child is given here: far past what
    /// the shell takes to start it and say its ID, on a loaded machine.
    const STARTS: Duration = Duration::from_secs(2);

    /// Requirement: what a claim's command starts never outlives its
    /// patience -- the in-image daemon runs it on the machine under test,
    /// where a child left behind runs on beside every claim after it.
    /// Technique: state transition, a command that starts a child of its
    /// own and runs past its patience. Oracle: `pidfd_open(2)` -- the child is
    /// gone, or its pidfd says it ended, once the answer is given.
    #[test]
    fn a_command_past_its_patience_ends_with_what_it_started() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = directory.path().join("child");
        let script = format!("sleep 60 & echo $! >{}; exec sleep 60", file.display());
        let began = Instant::now();
        let why = ran_once(&["/bin/sh", "-c", &script], STARTS).expect_err("it ran on");
        assert!(began.elapsed() >= STARTS);
        assert_eq!(
            why,
            format!("/bin/sh -c {script} did not answer within 2 seconds")
        );
        // Its group's kill is delivered, not done, when the answer is
        // given: the child's end is waited for, by its pidfd.
        let child = std::fs::read_to_string(&file).expect("its child's ID");
        let pid = child
            .trim()
            .parse()
            .ok()
            .and_then(Pid::from_raw)
            .expect("an ID");
        match pidfd_open(pid, 0) {
            Err(errno) => assert_eq!(errno, Errno::SRCH, "{child}"),
            Ok(pidfd) => assert_eq!(
                ended_by(pidfd.as_fd(), Instant::now() + Timeout::Answer.duration()),
                Ok(true),
                "its child runs on"
            ),
        }
    }

    /// Requirement: a command that ends is answered with how it ended and
    /// what it said on each stream, apart. Technique: example. Oracle: the
    /// shell's status and words.
    #[test]
    fn a_command_is_answered_with_how_it_ended_and_what_it_said() {
        let ran = ran_once(
            &["/bin/sh", "-c", "echo said; echo complained >&2; exit 3"],
            Timeout::Answer.duration(),
        )
        .expect("it ran");
        assert!(!ran.worked);
        assert_eq!(ran.status(), "exit status: 3");
        assert_eq!(
            (ran.printed.as_str(), ran.complained()),
            ("said\n", "complained\n")
        );
        assert_eq!(
            ran_once(&[], SHORT).map(|ran| ran.status),
            Err("a command with no program in it".to_owned())
        );
        assert!(
            ran_once(&["/nonexistent/program"], SHORT)
                .is_err_and(|why| why.starts_with("/nonexistent/program could not be run"))
        );
    }
}
