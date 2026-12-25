// SPDX-License-Identifier: Apache-2.0

//! Running a program a claim asks: what it printed and what it complained
//! of beside it, within how long it is given
//! ([`atomos_test_world::patience`]), and a
//! program kept running to be talked to; and `date`, asked of a zone.

use std::process::Command;

use atomos_error::said;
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
    WEIGHING.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Whether this process was told to weigh what it starts ([`weighing`]).
fn weighs() -> bool {
    WEIGHING.load(std::sync::atomic::Ordering::Relaxed)
}

/// `program` with `arguments`, as the daemon starts it ([`weighed_by`]). An
/// error, as a start would say it, where `program` is nowhere to be started
/// -- a path that is no file, or a name no directory of `$PATH` holds -- so
/// that a program not there is told apart from one that failed, though the
/// program the daemon starts is first itself.
fn weighed(program: &str, arguments: &[&str]) -> Result<Command, std::io::Error> {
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
    Ok(weighed_by(weighs(), program, arguments))
}

/// `program` with `arguments`, started through [`ITSELF`] as [`WEIGHED`] at
/// [`WEIGHT`] where `weighed` -- or as it is.
#[expect(
    clippy::disallowed_methods,
    reason = "what the in-image daemon asks the machine it answers for, a product's program and no test's: on that machine its buses are the machine's own"
)]
fn weighed_by(weighed: bool, program: &str, arguments: &[&str]) -> Command {
    let mut command = if weighed {
        let mut command = Command::new(ITSELF);
        command.args([WEIGHED, &WEIGHT.to_string(), program]);
        command
    } else {
        Command::new(program)
    };
    command.args(arguments);
    command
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
    let error = Command::new(program).args(rest).exec();
    Err(format!("{program} could not be run: {}", said(&error)))
}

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
/// probe reaches -- and a program the daemon talks to ([`talk_to`]).
#[derive(Debug)]
pub(crate) struct Running(std::process::Child);

impl Running {
    /// Its process's id: whether it is still there is the kernel's to say.
    pub(crate) fn id(&self) -> u32 {
        self.0.id()
    }

    /// Its standard input, where [`talk_to`] gave it one that is not taken
    /// yet.
    pub(crate) fn input(&mut self) -> Option<impl std::io::Write + Send + 'static> {
        self.0.stdin.take()
    }

    /// Its standard output, the same.
    pub(crate) fn output(&mut self) -> Option<impl std::io::Read + Send + 'static> {
        self.0.stdout.take()
    }

    /// Its standard error, the same: what it complained of, read once it
    /// ended, since nothing empties it before.
    pub(crate) fn errors(&mut self) -> Option<impl std::io::Read + Send + 'static> {
        self.0.stderr.take()
    }

    /// Waited for until it ends by itself, `patience` at most: how it
    /// ended, as the kernel says it, or none where it has not ended by
    /// then -- it is killed and reaped as it is dropped. What a program
    /// started to be timed is asked: the wait is woken by its end
    /// ([`ended_by`]), so that the time is the kernel's to within a
    /// wake-up.
    ///
    /// # Errors
    ///
    /// Why the kernel gave no pidfd for it, or did not wait on it.
    pub(crate) fn waited(
        mut self,
        patience: std::time::Duration,
    ) -> Result<Option<std::process::ExitStatus>, String> {
        ended_by(&mut self.0, std::time::Instant::now() + patience)
    }

    /// The first line it says on its standard output, without its end,
    /// waited for until `deadline` ([`Running::line_where`]).
    ///
    /// # Errors
    ///
    /// That it said no line by then, or ended first -- and how --, or that
    /// its standard output is no pipe of the daemon's.
    pub(crate) fn first_line(&mut self, deadline: std::time::Instant) -> Result<String, String> {
        match self.line_where(deadline, |_| true)? {
            Heard::Said(line) => Ok(line),
            Heard::Late(heard) => Err(format!(
                "it said no line by its deadline: {:?}",
                heard.unwrap_or_default()
            )),
            Heard::Ended(how) => Err(format!("it ended before it said a line: {how}")),
        }
    }

    /// The first line it says on its standard output that `wanted` takes,
    /// without its end, waited for until `deadline`: each read waits on the
    /// pipe's readiness ([`atomos_syscall::event::poll_until`]), so that a
    /// line is taken as it is said. Lines before it are read and passed
    /// over, and what it said after it in the same read is not kept. Where
    /// its output ends, its own end is waited for by the deadline: one that
    /// closed its output and runs on is late.
    ///
    /// # Errors
    ///
    /// That its standard output is no pipe of the daemon's, or could not
    /// be waited on or read.
    pub(crate) fn line_where(
        &mut self,
        deadline: std::time::Instant,
        mut wanted: impl FnMut(&str) -> bool,
    ) -> Result<Heard, String> {
        use std::io::Read as _;

        use atomos_syscall::event::{PollFd, PollFlags, poll_until};

        let output = self
            .0
            .stdout
            .as_mut()
            .ok_or("its standard output is no pipe of the daemon's")?;
        let mut heard = Vec::new();
        let mut last = None;
        let mut read = vec![0_u8; 64 * 1024];
        loop {
            while let Some(end) = heard.iter().position(|byte| *byte == b'\n') {
                let line = String::from_utf8_lossy(&heard[..end]).into_owned();
                heard.drain(..=end);
                if wanted(&line) {
                    return Ok(Heard::Said(line));
                }
                last = Some(line);
            }
            let ready = poll_until(&mut [PollFd::new(&*output, PollFlags::IN)], Some(deadline))
                .map_err(super::failed("its output was not waited for"))?;
            if ready > 0 {
                let length = output
                    .read(&mut read)
                    .map_err(super::failed("its output was not read"))?;
                if length > 0 {
                    heard.extend_from_slice(&read[..length]);
                    continue;
                }
                // Its output ended: it has ended -- or ends by the deadline
                // -- or runs on without it.
                if let Some(status) = ended_by(&mut self.0, deadline)? {
                    return Ok(Heard::Ended(self.complaining(status)));
                }
            }
            let begun = (!heard.is_empty()).then(|| String::from_utf8_lossy(&heard).into_owned());
            return Ok(Heard::Late(begun.or(last)));
        }
    }

    /// How it ended, said as the standard library says it -- and after a
    /// colon what it complained of, where its standard error is a pipe of
    /// the daemon's and it said anything there: read now that it ended, as
    /// the pipe has its end, so that a program that fails says why
    /// (`listen: <why>`) rather than only its status.
    fn complaining(&mut self, status: std::process::ExitStatus) -> String {
        use std::io::Read as _;

        let complained = self.0.stderr.take().map_or_else(String::new, |mut errors| {
            let mut complained = String::new();
            errors
                .read_to_string(&mut complained)
                .map_or_else(super::failed("its standard error was not read"), |_| {
                    complained
                })
        });
        match complained.trim() {
            "" => status.to_string(),
            complained => format!("{status}: {}", super::shorten(complained)),
        }
    }

    /// Nothing more of its standard output heard: the daemon's end of the
    /// pipe closed, so that what it says from now on finds no reader
    /// (`EPIPE`) rather than a pipe that fills -- a server that reports
    /// each of its events, waited for once ([`crate::dhcp::serve`]).
    pub(crate) fn deafened(&mut self) {
        self.0.stdout = None;
    }

    /// How it ended, said, where it has: none while it runs.
    pub(crate) fn ended(&mut self) -> Option<String> {
        self.0
            .try_wait()
            .ok()
            .flatten()
            .map(|status| status.to_string())
    }
}

/// What a wait for a line of a program's ([`Running::line_where`]) heard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Heard {
    /// The line wanted.
    Said(String),
    /// None by the deadline: the last line it said before, or the line it
    /// had begun, where it said any.
    Late(Option<String>),
    /// It ended first, said as the standard library says how, and what it
    /// complained of, where that is read ([`Running::line_where`]).
    Ended(String),
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// How `child` ended by `deadline`: none where it runs on then. The wait
/// is woken by the kernel's word of its end -- its pidfd turning readable
/// (`pidfd_open(2)`), opened while it is not reaped, so that its number is
/// still its own -- and the end is then reaped.
///
/// # Errors
///
/// Why the kernel gave no pidfd for it, or did not wait on it.
fn ended_by(
    child: &mut std::process::Child,
    deadline: std::time::Instant,
) -> Result<Option<std::process::ExitStatus>, String> {
    use atomos_syscall::process::{PidfdFlags, pidfd_ended_by, pidfd_open};

    // An end reaped before is the standard library's to say: its number may
    // be another process's by now. One not reaped keeps its number ours.
    if let Some(status) = child
        .try_wait()
        .map_err(super::failed("its end was not asked"))?
    {
        return Ok(Some(status));
    }
    let pid = atomos_syscall_process::process::Pid::from_child(child.id())
        .ok_or(format!("no process has the ID {}", child.id()))?;
    let pidfd =
        pidfd_open(pid, PidfdFlags::empty()).map_err(super::failed("its pidfd was not opened"))?;
    if !pidfd_ended_by(&pidfd, deadline).map_err(super::failed("its end was not waited for"))? {
        return Ok(None);
    }
    child
        .try_wait()
        .map_err(super::failed("its end was not reaped"))
}

/// Start `argv`, which runs until what is answered is dropped. Nothing it
/// says is read: a program kept running is asked through what it serves.
pub(crate) fn start(argv: &[&str]) -> Result<Running, String> {
    started(argv, [std::process::Stdio::null; 3])
}

/// Start `argv`, which runs until what is answered is dropped, and which says
/// on its standard output when it is ready ([`Running::first_line`]) or
/// what it waits for came; its standard error is read once it ended, as
/// why it did ([`Heard::Ended`]). A program started so complains on its
/// standard error only as it fails -- what it could not do while it runs
/// goes to the journal --, so the pipe is not filled while nobody reads it.
pub(crate) fn start_saying(argv: &[&str]) -> Result<Running, String> {
    use std::process::Stdio;
    started(argv, [Stdio::null, Stdio::piped, Stdio::piped])
}

/// Start `argv` to be talked to, a line at a time: its standard input,
/// output and error piped to the daemon ([`Running::input`],
/// [`Running::output`], [`Running::errors`]). It runs until what is
/// answered is dropped.
pub(crate) fn talk_to(argv: &[&str]) -> Result<Running, String> {
    started(argv, [std::process::Stdio::piped; 3])
}

/// `argv` started, its standard input, output and error each what `pipes`
/// makes, in that order.
fn started(argv: &[&str], pipes: [fn() -> std::process::Stdio; 3]) -> Result<Running, String> {
    let (program, arguments) = argv.split_first().ok_or("nothing to start")?;
    let [input, output, errors] = pipes;
    weighed(program, arguments)
        .and_then(|mut command| {
            command
                .stdin(input())
                .stdout(output())
                .stderr(errors())
                .spawn()
        })
        .map(Running)
        .map_err(|error| format!("{program} could not be started: {}", said(&error)))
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
pub(crate) fn ran_once(argv: &[&str], patience: std::time::Duration) -> Result<Ran, String> {
    use std::io::Read as _;
    use std::process::Stdio;

    let (program, arguments) = argv
        .split_first()
        .ok_or("a command with no program in it")?;
    let mut child = weighed(program, arguments)
        .and_then(|mut command| {
            command
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
        })
        .map_err(|error| format!("{program} could not be run: {}", said(&error)))?;

    // Read while it runs: a program that fills a pipe nobody empties waits
    // for ever, and so would this.
    let drain = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut said = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut said);
            }
            said
        })
    };
    let out = drain(child.stdout.take().map(|pipe| Box::new(pipe) as Box<_>));
    let stderr = drain(child.stderr.take().map(|pipe| Box::new(pipe) as Box<_>));

    let deadline = std::time::Instant::now() + patience;
    let status = match ended_by(&mut child, deadline) {
        Ok(Some(status)) => status,
        unended => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(match unended {
                Err(why) => format!("{}: {why}", argv.join(" ")),
                Ok(_) => format!(
                    "{} did not answer within {} seconds",
                    argv.join(" "),
                    patience.as_secs()
                ),
            });
        }
    };

    let printed = String::from_utf8_lossy(&out.join().unwrap_or_default()).into_owned();
    let mut said = printed.clone();
    said.push_str(&String::from_utf8_lossy(&stderr.join().unwrap_or_default()));
    Ok(Ran {
        worked: status.success(),
        status: status.to_string(),
        printed,
        said,
        whole: true,
    })
}

/// `date` asked for the offset and the abbreviation of the zone `zone`
/// names, or of the machine's own: `TZ` taken out of its environment, so
/// that `/etc/localtime` answers whatever zone this program was started in
/// -- a `TZ` of the caller's was taken for the machine's, and the claim
/// failed in a test run under another zone (the flake hunt, 2026-12-21).
/// Weighed as every program the daemon starts ([`weighed_by`]).
pub(super) fn dated(zone: Option<&str>) -> Command {
    // Seconds are deliberately absent: the two runs are not simultaneous.
    let mut date = weighed_by(weighs(), "date", &["+%z %Z"]);
    match zone {
        Some(zone) => date.env("TZ", zone),
        None => date.env_remove("TZ"),
    };
    date
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use atomos_syscall::event::{PollFd, PollFlags, poll_until};
    use atomos_testkit::timeout::Timeout;

    use super::{ran_once, start, start_saying};

    /// A bound short of any program's start, which a wait that misses its
    /// event waits out.
    const SHORT: Duration = Duration::from_millis(50);

    /// State transition, oracle `pidfd_open(2)`: a program that ends is
    /// answered as soon as it ends, long before its patience -- woken by
    /// its end, never by a look -- with how it ended.
    #[test]
    fn a_program_that_ends_is_answered_at_its_end_with_how_it_ended() {
        let patience = Timeout::Start.duration();
        let began = Instant::now();
        let ran = ran_once(
            &["sh", "-c", "echo said; echo complained >&2; exit 3"],
            patience,
        )
        .expect("it ran");
        assert!(began.elapsed() < patience, "woken by its end");
        assert!(!ran.worked);
        assert_eq!(ran.status(), "exit status: 3");
        assert_eq!(
            (ran.printed.as_str(), ran.complained()),
            ("said\n", "complained\n")
        );

        let began = Instant::now();
        let ended = start(&["true"]).expect("started").waited(patience);
        assert!(
            ended
                .as_ref()
                .is_ok_and(|ended| ended.is_some_and(|status| status.success())),
            "{ended:?}"
        );
        assert!(began.elapsed() < patience, "woken by its end");
    }

    /// Boundary of the patience: a program that runs past it is waited for
    /// to its bound and no longer, killed, and said to have not answered by
    /// its command line.
    #[test]
    fn a_program_that_runs_past_its_patience_is_ended_there_and_said_so() {
        let began = Instant::now();
        let why = ran_once(&["sleep", "60"], SHORT).expect_err("it ran on");
        assert!(began.elapsed() >= SHORT, "{:?}", began.elapsed());
        assert!(
            began.elapsed() < Timeout::Answer.duration(),
            "not to its own end"
        );
        assert_eq!(why, "sleep 60 did not answer within 0 seconds");

        let began = Instant::now();
        assert_eq!(
            start(&["sleep", "60"]).expect("started").waited(SHORT),
            Ok(None)
        );
        assert!(began.elapsed() >= SHORT, "{:?}", began.elapsed());
    }

    /// A program reaped before it is waited for is answered by the end
    /// already reaped, never by a pidfd of whatever has its number now.
    #[test]
    fn a_program_reaped_before_is_answered_by_its_end_reaped() {
        let mut running = start(&["true"]).expect("started");
        let pidfd = atomos_syscall::process::pidfd_open(
            atomos_syscall_process::process::Pid::from_child(running.id()).expect("an ID"),
            atomos_syscall::process::PidfdFlags::empty(),
        )
        .expect("its pidfd");
        assert_eq!(
            atomos_syscall::process::pidfd_ended_by(
                &pidfd,
                Instant::now() + Timeout::Start.duration()
            ),
            Ok(true)
        );
        assert!(running.ended().is_some(), "reaped");
        let ended = running.waited(SHORT);
        assert!(
            ended
                .as_ref()
                .is_ok_and(|ended| ended.is_some_and(|status| status.success())),
            "{ended:?}"
        );
    }

    /// State transition: a program's first line is taken as it says it,
    /// long before the bound, without its end; one that ends first is said
    /// to have ended, and how; one that says nothing is said so at the
    /// bound.
    #[test]
    fn a_program_s_first_line_is_taken_as_it_is_said() {
        let bound = Timeout::Start.duration();
        let began = Instant::now();
        let mut ready = start_saying(&[
            "sh",
            "-c",
            "printf 'list'; printf 'ening\\nmore\\n'; exec sleep 60",
        ])
        .expect("started");
        assert_eq!(ready.first_line(began + bound), Ok("listening".to_owned()));
        assert!(began.elapsed() < bound, "woken by the line");

        let mut ended = start_saying(&["sh", "-c", "printf 'half'; exit 4"]).expect("started");
        assert_eq!(
            ended.first_line(Instant::now() + bound),
            Err("it ended before it said a line: exit status: 4".to_owned())
        );

        let mut silent = start_saying(&["sleep", "60"]).expect("started");
        let began = Instant::now();
        assert_eq!(
            silent.first_line(began + SHORT),
            Err("it said no line by its deadline: \"\"".to_owned())
        );
        assert!(began.elapsed() >= SHORT, "{:?}", began.elapsed());

        // Its output closed, and running on: late at the deadline, not
        // waited for past it. Its close is waited for first -- POLLHUP,
        // which poll(2) reports asked or not -- so that the wait finds the
        // line it began and the end of its output both there, and takes the
        // way of an output ended rather than of a deadline reached first.
        let mut closed =
            start_saying(&["sh", "-c", "printf 'half'; exec >&-; exec sleep 60"]).expect("started");
        let output = closed.0.stdout.as_ref().expect("piped");
        let mut hung_up = [PollFd::new(output, PollFlags::empty())];
        assert_eq!(
            poll_until(&mut hung_up, Some(Instant::now() + bound)),
            Ok(1)
        );
        assert!(hung_up[0].revents().contains(PollFlags::HUP));
        let began = Instant::now();
        assert_eq!(
            closed.first_line(began + SHORT),
            Err("it said no line by its deadline: \"half\"".to_owned())
        );
        assert!(began.elapsed() >= SHORT, "{:?}", began.elapsed());
        assert!(began.elapsed() < bound, "{:?}", began.elapsed());

        let mut unpiped = start(&["sleep", "60"]).expect("started");
        assert_eq!(
            unpiped.first_line(Instant::now() + SHORT),
            Err("its standard output is no pipe of the daemon's".to_owned())
        );
    }

    /// Requirement: the daemon starts every program through itself as
    /// `weighed`, at [`super::WEIGHT`], its arguments after the program's
    /// name -- the daemon out of the killer's reach, what it starts not
    /// (the coordinator's mend of 2026-12-27); a process not told to weigh
    /// starts the program as it is. Technique: partition (weighed, not).
    /// Oracle: the command's own program and arguments, as `Command` keeps
    /// them; what the subcommand does is the daemon's `tests/weighed.rs`.
    #[test]
    fn a_program_is_started_through_the_daemon_itself_at_its_weight() {
        let words = |command: &std::process::Command| {
            std::iter::once(command.get_program())
                .chain(command.get_args())
                .map(|word| word.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            words(&super::weighed_by(true, "cat", &["-A", "a file"])),
            ["/proc/self/exe", "weighed", "0", "cat", "-A", "a file"]
        );
        assert_eq!(
            words(&super::weighed_by(false, "cat", &["-A", "a file"])),
            ["cat", "-A", "a file"]
        );
        assert_eq!(super::WEIGHT, 0, "every program at any process's weight");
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
