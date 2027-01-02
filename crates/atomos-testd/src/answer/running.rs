// SPDX-License-Identifier: Apache-2.0

//! Running a program a claim asks: what it printed and what it complained
//! of beside it, within how long it is given
//! ([`atomos_test_world::patience`]), and a
//! program kept running to be talked to; and `date`, asked of a zone. Each
//! is started by the one runner (`atomos_syscall_process::supervision`):
//! in a process group of its own, which is ended with it where it runs
//! past its patience or a program kept running is dropped -- what it
//! started with it -- in the machine's own environment, the machine the
//! daemon answers for.

use atomos_error::said;
use atomos_syscall_process::supervision::{
    Bound, Deadline, Environment, Error, Exit, Program, Started, Streams, Waited,
};
use atomos_test_world::patience::patience_of;

/// The kernel's out-of-memory weight of every program the daemon starts:
/// any process's (`oom_score_adj` 0 of proc(5)). The daemon's own unit is
/// out of the killer's reach (`OOMScoreAdjust=-1000`), which a child
/// inherits -- and a claim's shell, a probe or a breaker the daemon starts
/// is to be killed for memory as any other process of the machine's would
/// be (the flagship's breaking run of 2026-12-27, whose attack the killer
/// answered by taking the daemon itself).
pub(crate) const WEIGHT: i16 = 0;

/// The daemon's subcommand that takes a weight and becomes the program
/// after it ([`weighed_run`]).
pub(crate) const WEIGHED: &str = "weighed";

/// What the daemon starts its programs through: itself, as [`WEIGHED`].
/// The path is the kernel's link to the program a process runs, read in
/// the child the daemon forks before it becomes another program -- the
/// daemon's own binary, with no lookup that could fail (proc(5)'s
/// `/proc/[pid]/exe`).
const ITSELF: &str = "/proc/self/exe";

/// Whether this process starts its programs through [`ITSELF`]: told once,
/// by the daemon's own run, before it starts any ([`weighing`]). A process
/// never told, a test of the daemon's parts, starts its programs at its own
/// weight.
static WEIGHING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Every program from here on started through [`ITSELF`] as [`WEIGHED`], at
/// [`WEIGHT`].
pub(crate) fn weighing() {
    // Ordering: Relaxed -- set once on the main thread before it starts any thread or program: a
    // thread's spawn orders it before every later load; it publishes no data.
    WEIGHING.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Whether this process was told to weigh what it starts ([`weighing`]).
fn weighs() -> bool {
    // Ordering: Relaxed -- the flag is set before any thread is spawned, which orders it before
    // this load; it publishes no data.
    WEIGHING.load(std::sync::atomic::Ordering::Relaxed)
}

/// `program` with `arguments`, as the daemon starts it ([`weighed_by`]). An
/// error, as a start would say it, where `program` is nowhere to be started
/// -- a path that is no file, or a name no directory of `$PATH` holds -- so
/// that a program not there is told apart from one that failed, though the
/// program the daemon starts is first itself. It is told whether its
/// machine is a virtual one ([`crate::taken::HOSTED`]), the daemon's one
/// judgement of it.
fn weighed(program: &str, arguments: &[&str]) -> Result<Program, std::io::Error> {
    let there = |path: &std::path::Path| path.is_file();
    let found = if program.contains('/') {
        there(std::path::Path::new(program))
    } else {
        std::env::var_os("PATH").is_some_and(|path| {
            std::env::split_paths(&path).any(|directory| there(&directory.join(program)))
        })
    };
    if !found {
        return Err(atomos_syscall_process::Errno::NOENT.into());
    }
    Ok(weighed_by(weighs(), program, arguments)
        .env(crate::taken::HOSTED, crate::taken::Watch::machine().told()))
}

/// `program` with `arguments`, started through [`ITSELF`] as [`WEIGHED`] at
/// [`WEIGHT`] where `weighed` -- or as it is; in the machine's own
/// environment, by the one runner.
#[expect(
    clippy::disallowed_methods,
    reason = "what the in-image daemon asks the machine it answers for, a product's program and no test's: on that machine its buses are the machine's own"
)]
fn weighed_by(weighed: bool, program: &str, arguments: &[&str]) -> Program {
    let started = if weighed {
        Program::new(ITSELF, Environment::Machine).args([WEIGHED, &WEIGHT.to_string(), program])
    } else {
        Program::new(program, Environment::Machine)
    };
    started.args(arguments)
}

/// [`WEIGHED`]: told a weight, a program and its arguments, the process
/// takes the weight (proc(5)'s `oom_score_adj`) and becomes the program --
/// its standard streams, its environment and its process the program's --
/// or says why it could not. It never returns otherwise.
#[expect(
    clippy::disallowed_methods,
    reason = "what the in-image daemon asks the machine it answers for, a product's program and no test's: on that machine its buses are the machine's own"
)]
pub(crate) fn weighed_run(arguments: &[String]) -> Result<std::convert::Infallible, String> {
    use std::os::unix::process::CommandExt as _;

    let [weight, program, rest @ ..] = arguments else {
        return Err("told a weight and a program, then the program's arguments".to_owned());
    };
    let weight: i16 = weight
        .parse()
        .map_err(|_| format!("{weight} is no weight"))?;
    std::fs::write("/proc/self/oom_score_adj", weight.to_string())
        .map_err(|error| format!("the weight {weight} could not be taken: {}", said(&error)))?;
    let error = Program::new(program, Environment::Machine)
        .args(rest)
        .command()
        .exec();
    Err(format!("{program} could not be run: {}", said(&error)))
}

/// What a command printed, and what it complained of beside it.
///
/// Kept apart, because a claim about its answer is asked of what it printed:
/// an error names the thing it could not find -- `no such connection profile
/// office` -- and a needle of `office` found there passed a claim about a
/// profile that was not there. What it complained of is what a failure says.
pub(super) fn output_of(argv: &[&str]) -> Result<Ran, Unran> {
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

    /// Killed now, with its group, and reaped: how it ended, as the
    /// standard library says it -- `signal: 9 (SIGKILL)` for one killed
    /// while it ran.
    pub(crate) fn killed(mut self) -> String {
        self.0.kill();
        self.0
            .waited()
            .ok()
            .map_or_else(String::new, |exit| exit.to_string())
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

/// `argv` started as the daemon starts every program ([`weighed`]), its
/// output where `streams` says, its standard input a pipe of the daemon's
/// where `talked_to`.
fn started(argv: &[&str], streams: Streams, talked_to: bool) -> Result<Running, String> {
    let (program, arguments) = argv.split_first().ok_or("nothing to start")?;
    let mut command = weighed(program, arguments)
        .map_err(|error| format!("{program} could not be started: {}", said(&error)))?;
    if talked_to {
        command = command.input_kept();
    }
    command
        .start(streams, |_| {})
        .map(Running)
        .map_err(|error| format!("{program} could not be started: {}", said(&error)))
}

/// What a command did: whether it worked, how it ended, and what it said.
#[derive(Debug)]
pub(crate) struct Ran {
    pub(crate) worked: bool,
    pub(super) status: String,
    /// The status it exited with, where it exited rather than was ended by
    /// a signal.
    code: Option<i32>,
    /// What it printed: what a claim about its output is asked of.
    pub(crate) printed: String,
    /// That, as the bytes it wrote: a journal's export holds values that
    /// are no text ([`crate::handed`]).
    pub(crate) bytes: Vec<u8>,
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

    /// The status it exited with -- none where a signal ended it.
    pub(crate) const fn code(&self) -> Option<i32> {
        self.code
    }

    /// What it complained of: its standard error, after what it printed.
    pub(crate) fn complained(&self) -> &str {
        self.said.get(self.printed.len()..).unwrap_or_default()
    }

    /// A command's end as a test stands it in: whether it `worked`, what it
    /// `printed`, and what it `complained` of after -- read whole.
    #[cfg(test)]
    pub(crate) fn stood_in(worked: bool, printed: &str, complained: &str) -> Self {
        Self {
            worked,
            status: if worked {
                "exit status: 0"
            } else {
                "exit status: 1"
            }
            .to_owned(),
            code: Some(i32::from(!worked)),
            printed: printed.to_owned(),
            bytes: printed.as_bytes().to_vec(),
            said: format!("{printed}{complained}"),
            whole: true,
        }
    }
}

/// Why a program a claim asks said nothing to judge it by: it could not be
/// started -- the machine's own answer that it has no such program, another
/// answer ([`Outcome::Otherwise`](super::Outcome::Otherwise)) -- or it did
/// not end within its patience, no answer
/// ([`Outcome::Silent`](super::Outcome::Silent)). Kept apart as types, so
/// that a breaking run tells a question that went unanswered from one
/// answered otherwise (M3.226).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unran {
    /// It could not be started, and why.
    Unstarted(String),
    /// It did not end within its patience: what was asked, and how long it
    /// was given.
    Unanswered(String),
}

impl std::fmt::Display for Unran {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unstarted(why) | Self::Unanswered(why) => formatter.write_str(why),
        }
    }
}

impl From<Unran> for String {
    fn from(unran: Unran) -> Self {
        unran.to_string()
    }
}

impl From<Unran> for super::Answer {
    /// The claim's answer where its program said nothing: failed, as its
    /// outcome is ([`super::Failing`]'s, the one mapping).
    fn from(unran: Unran) -> Self {
        super::Failing::from(unran).answer()
    }
}

/// [`output_of`], with how long it may take as an argument, so that a test
/// of the limit does not wait a minute -- every command the daemon runs, run
/// so: a journal read among them is read whole where it can be
/// ([`crate::journal::read_whole`]).
pub(crate) fn output_within(argv: &[&str], patience: std::time::Duration) -> Result<Ran, Unran> {
    crate::journal::read_whole(argv, patience, crate::journal::PAUSE)
}

/// `argv` run once, within `patience`: how it ended, and what it said.
/// Past its patience its group is ended -- what it started with it -- and
/// what it said is read to its end within the same patience.
pub(crate) fn ran_once(argv: &[&str], patience: std::time::Duration) -> Result<Ran, Unran> {
    let (program, arguments) = argv
        .split_first()
        .ok_or_else(|| Unran::Unstarted("a command with no program in it".to_owned()))?;
    let command = weighed(program, arguments).map_err(|error| {
        Unran::Unstarted(format!("{program} could not be run: {}", said(&error)))
    })?;
    match command.output(Bound::Within(patience), None) {
        Ok(ran) => {
            let printed = String::from_utf8_lossy(&ran.output).into_owned();
            let mut said = printed.clone();
            said.push_str(&String::from_utf8_lossy(&ran.errors));
            Ok(Ran {
                worked: ran.exit.success(),
                status: ran.exit.to_string(),
                code: match ran.exit {
                    Exit::Code(code) => Some(code),
                    Exit::Signal(_) => None,
                },
                printed,
                bytes: ran.output,
                said,
                whole: true,
            })
        }
        Err(Error::Start { source, .. }) => Err(Unran::Unstarted(format!(
            "{program} could not be run: {}",
            said(&source)
        ))),
        Err(Error::Overran { .. }) => Err(Unran::Unanswered(format!(
            "{} did not answer within {} seconds",
            super::command(argv),
            patience.as_secs()
        ))),
        // Not followed to its end: said as a failure of its own, with what
        // the kernel said.
        Err(error) => Err(Unran::Unstarted(format!(
            "{}: {}",
            super::command(argv),
            said(&error)
        ))),
    }
}

/// `date` asked for the offset and the abbreviation of the zone `zone`
/// names, or of the machine's own: `TZ` taken out of its environment, so
/// that `/etc/localtime` answers whatever zone this program was started in
/// -- a `TZ` of the caller's was taken for the machine's, and the claim
/// failed in a test run under another zone (the flake hunt, 2026-12-21).
/// Weighed as every program the daemon starts ([`weighed_by`]).
pub(super) fn dated(zone: Option<&str>) -> Program {
    // Seconds are deliberately absent: the two runs are not simultaneous.
    let date = weighed_by(weighs(), "date", &["+%z %Z"]);
    match zone {
        Some(zone) => date.env("TZ", zone),
        None => date.env_remove("TZ"),
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use atomos_syscall::process::{PidfdFlags, pidfd_open};
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Pid;
    use atomos_testkit::peers;
    use atomos_testkit::timeout::Timeout;

    use super::{Unran, ran_once};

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
            Unran::Unanswered(format!(
                "/bin/sh -c {script} did not answer within 2 seconds"
            ))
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
        match pidfd_open(pid, PidfdFlags::empty()) {
            Err(errno) => assert_eq!(errno, Errno::SRCH, "{child}"),
            Ok(pidfd) => assert!(
                peers::readable(&pidfd, Timeout::Answer),
                "its child runs on"
            ),
        }
    }

    /// Requirement: a command that ends is answered with how it ended -- its
    /// status, or none where a signal ended it -- and what it said on each
    /// stream, apart. Technique: example. Oracle: the shell's status and
    /// words.
    #[test]
    fn a_command_is_answered_with_how_it_ended_and_what_it_said() {
        let ran = ran_once(
            &["/bin/sh", "-c", "echo said; echo complained >&2; exit 3"],
            Timeout::Answer.duration(),
        )
        .expect("it ran");
        assert!(!ran.worked);
        assert_eq!(ran.status(), "exit status: 3");
        assert_eq!((ran.code, ran.bytes.as_slice()), (Some(3), &b"said\n"[..]));
        assert_eq!(
            (ran.printed.as_str(), ran.complained()),
            ("said\n", "complained\n")
        );
        // Ended by a signal: no status of its own.
        let killed = ran_once(
            &["/bin/sh", "-c", "kill -KILL $$"],
            Timeout::Answer.duration(),
        )
        .expect("it ran");
        assert_eq!(
            (killed.worked, killed.code, killed.status()),
            (false, None, "signal: 9 (SIGKILL)")
        );
        assert_eq!(
            ran_once(&[], SHORT)
                .map(|ran| ran.status)
                .map_err(String::from),
            Err("a command with no program in it".to_owned())
        );
        let Err(Unran::Unstarted(why)) = ran_once(&["/nonexistent/program"], SHORT) else {
            panic!("a program that is not there is not refused as unstarted");
        };
        assert!(
            why.starts_with("/nonexistent/program could not be run"),
            "{why}"
        );
    }

    /// Requirement: the daemon starts every program through itself as
    /// `weighed`, at [`super::WEIGHT`], its arguments after the program's
    /// name -- the daemon out of the killer's reach, what it starts not
    /// (the coordinator's mend of 2026-12-27); a process not told to weigh
    /// starts the program as it is. Technique: partition (weighed, not).
    /// Oracle: the command's own program and arguments, as the runner's
    /// `Command` keeps them; what the subcommand does is the daemon's
    /// `tests/weighed.rs`.
    #[test]
    fn a_program_is_started_through_the_daemon_itself_at_its_weight() {
        let words = |command: &std::process::Command| {
            std::iter::once(command.get_program())
                .chain(command.get_args())
                .map(|word| word.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            words(&super::weighed_by(true, "cat", &["-A", "a file"]).command()),
            ["/proc/self/exe", "weighed", "0", "cat", "-A", "a file"]
        );
        assert_eq!(
            words(&super::weighed_by(false, "cat", &["-A", "a file"]).command()),
            ["cat", "-A", "a file"]
        );
        assert_eq!(super::WEIGHT, 0, "every program at any process's weight");
        // Read by the daemon's tree as its own command.
        assert_eq!(
            crate::program::tests::reached(
                &words(&super::weighed_by(true, "cat", &["-A", "a file"]).command()),
                "/proc/self/exe"
            ),
            ["weighed"]
        );
    }

    /// Requirement: a program that is not there is still told apart from
    /// one that failed, though the daemon starts each through itself.
    /// Technique: partition (a path that is no file, a name on no
    /// directory of `$PATH`). Oracle: the start's own error, as a spawn
    /// says it.
    #[test]
    fn a_program_that_is_not_there_is_not_started() {
        for program in ["/nonexistent/program", "atomos-no-such-program"] {
            let Err(why) = super::start(&[program]) else {
                panic!("{program} was started");
            };
            assert!(
                why.starts_with(&format!("{program} could not be started: "))
                    && why.ends_with("(os error 2)"),
                "{why}"
            );
        }
    }
}
