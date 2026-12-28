// SPDX-License-Identifier: Apache-2.0

//! Running a program a claim asks: what it printed and what it complained
//! of beside it, within how long it is given
//! ([`atomos_test_world::patience`]), and a
//! program kept running to be talked to; and `date`, asked of a zone.

use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

use atomos_error::said;
use atomos_syscall_process::process::Pid;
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
static WEIGHING: AtomicBool = AtomicBool::new(false);

/// Every program from here on started through [`ITSELF`] as [`WEIGHED`], at
/// [`WEIGHT`].
pub(crate) fn weighing() {
    // Ordering: Relaxed -- a flag that publishes no other data, stored before the
    // daemon starts a program or a thread, so a thread's start orders it before every read.
    WEIGHING.store(true, Ordering::Relaxed);
}

/// Whether this process was told to weigh what it starts ([`weighing`]).
fn weighs() -> bool {
    // Ordering: Relaxed -- only the flag's own value is read; it publishes no other data.
    WEIGHING.load(Ordering::Relaxed)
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

/// How often [`Running::waited`] looks whether its program has ended: a
/// tenth of a millisecond, below what a cold start is told apart by.
const ENDING_LOOKED_FOR: std::time::Duration = std::time::Duration::from_micros(100);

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
    /// then -- it is killed and reaped as it is dropped. A program whose
    /// end the kernel cannot say is waited for as one that has not ended.
    /// What a program started to be timed is asked; the time is known to
    /// within [`ENDING_LOOKED_FOR`].
    #[expect(
        clippy::disallowed_methods,
        reason = "the daemon's own child, a program a claim times, looked at and reaped by the daemon in the image -- a product's wait, no test's (CONTRIBUTING.md §5d rule 35)"
    )]
    pub(crate) fn waited(
        mut self,
        patience: std::time::Duration,
    ) -> Option<std::process::ExitStatus> {
        let deadline = std::time::Instant::now() + patience;
        loop {
            if let Ok(Some(status)) = self.0.try_wait() {
                return Some(status);
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/polls.tsv): a poll of the program's end every ENDING_LOOKED_FOR within its patience; the event would be its pidfd turning readable (pidfd_open(2), poll(2) bounded by the patience)"
            )]
            std::thread::sleep(ENDING_LOOKED_FOR);
        }
    }

    /// How it ended, said, where it has: none while it runs.
    #[expect(
        clippy::disallowed_methods,
        reason = "the daemon's own child, a program a claim times, looked at and reaped by the daemon in the image -- a product's wait, no test's (CONTRIBUTING.md §5d rule 35)"
    )]
    pub(crate) fn ended(&mut self) -> Option<String> {
        self.0
            .try_wait()
            .ok()
            .flatten()
            .map(|status| status.to_string())
    }
}

impl Drop for Running {
    #[expect(
        clippy::disallowed_methods,
        reason = "the daemon's own child, a program a claim times, looked at and reaped by the daemon in the image -- a product's wait, no test's (CONTRIBUTING.md §5d rule 35)"
    )]
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Start `argv`, which runs until what is answered is dropped. Nothing it
/// says is read: a program kept running is asked through what it serves.
pub(crate) fn start(argv: &[&str]) -> Result<Running, String> {
    started(argv, std::process::Stdio::null)
}

/// Start `argv` to be talked to, a line at a time: its standard input,
/// output and error piped to the daemon ([`Running::input`],
/// [`Running::output`], [`Running::errors`]). It runs until what is
/// answered is dropped.
pub(crate) fn talk_to(argv: &[&str]) -> Result<Running, String> {
    started(argv, std::process::Stdio::piped)
}

/// `argv` started, its standard input, output and error each `pipe`.
fn started(argv: &[&str], pipe: fn() -> std::process::Stdio) -> Result<Running, String> {
    let (program, arguments) = argv.split_first().ok_or("nothing to start")?;
    weighed(program, arguments)
        .and_then(|mut command| command.stdin(pipe()).stdout(pipe()).stderr(pipe()).spawn())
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
    /// Why the daemon ended it before it ended by itself, where it did: what
    /// its watch saw ([`ran_once`]).
    pub(crate) ended_for: Option<String>,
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

/// A program watched for nothing: never ended before it ends by itself.
pub(crate) const fn unwatched() -> Option<String> {
    None
}

/// `argv` run once, within `patience`: how it ended, and what it said --
/// asking `watch` meanwhile, each time it looks whether the program ended,
/// for a reason to end it first. The first reason `watch` gives ends the
/// program's script ([`terminated`]) and is kept as why it ended
/// ([`Ran::ended_for`]); `watch` is asked no more after it.
#[expect(
    clippy::disallowed_methods,
    reason = "the daemon's own child, a program a claim runs once, looked at and reaped by the daemon in the image -- a product's wait, no test's (CONTRIBUTING.md §5d rule 35)"
)]
pub(crate) fn ran_once(
    argv: &[&str],
    patience: std::time::Duration,
    watch: &mut dyn FnMut() -> Option<String>,
) -> Result<Ran, String> {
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

    let under_timeout = std::path::Path::new(program)
        .file_name()
        .is_some_and(|name| name == "timeout");
    let started = std::time::Instant::now();
    let mut ended_for = None;
    let status = loop {
        if let Some(status) = child.try_wait().ok().flatten() {
            break status;
        }
        if ended_for.is_none()
            && let Some(proof) = watch()
        {
            ended_for = Some(ending_said(proof, terminated(child.id(), under_timeout)));
        }
        if started.elapsed() > patience {
            let _ = child.kill();
            let _ = child.wait();
            let unanswered = format!(
                "{} did not answer within {} seconds",
                argv.join(" "),
                patience.as_secs()
            );
            return Err(match ended_for {
                Some(why) => format!("{why}; and {unanswered}"),
                None => unanswered,
            });
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of the program's end, every 10 ms within its patience; the event \
                      would be its pidfd turning readable (pidfd_open(2), poll(2) bounded by the \
                      patience)"
        )]
        std::thread::sleep(std::time::Duration::from_millis(10));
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
        ended_for,
    })
}

/// The script of the program `child` ended by its `TERM`: where the program
/// is a `timeout` -- every claim's script runs under one of its own
/// (`atomos_config`'s claims) -- its child, the script, and never the
/// `timeout` itself, which would send its `KILL` to the whole group a
/// little later (`--kill-after`), cutting short the cleanup the script's
/// `TERM` runs, an attack's units waited for until they are gone; any other
/// program itself. The script's own children are sent it too, after the
/// script: a shell runs its trap only once the command it waits for has
/// ended, and an inner `timeout` -- a start in the base, given twenty
/// seconds -- ends at its `TERM` and sends it on, as the outer `timeout`
/// would have sent it to the whole group. Each is named by its pidfd
/// (`pidfd_open(2)`) and found again among its parent's children after its
/// pidfd was opened, so that a number another process took meanwhile is
/// never sent the signal; one gone meanwhile has ended, and is sent nothing.
///
/// What it came to: the script ended, and why each of the script's
/// children that refused its `TERM` did -- the script ends all the same,
/// its trap run once the child it waits for has ended.
///
/// # Errors
///
/// Why the script could not be sent its `TERM`: its process's children
/// not read, its pidfd not opened or not signalled, or no script left
/// under the `timeout` to end.
fn terminated(child: u32, under_timeout: bool) -> Result<Vec<String>, String> {
    terminated_by(child, under_timeout, (&children_of, &signalled))
}

/// The children of a process as `children_of` reads them.
type Children<'a> = dyn Fn(Pid) -> Result<Vec<Pid>, String> + 'a;

/// `SIGTERM` sent as [`signalled`] sends it.
type Signaller<'a> = dyn Fn(Pid, Option<Pid>) -> Result<(), String> + 'a;

/// [`terminated`], each process's children read by `children` and each
/// signal sent by `signal`.
///
/// # Errors
///
/// As [`terminated`].
fn terminated_by(
    child: u32,
    under_timeout: bool,
    (children, signal): (&Children<'_>, &Signaller<'_>),
) -> Result<Vec<String>, String> {
    let own = Pid::from_child(child).ok_or(format!("no process has the ID {child}"))?;
    if !under_timeout {
        return signal(own, None).map(|()| Vec::new());
    }
    let scripts = children(own)?;
    if scripts.is_empty() {
        return Err("the script under the timeout had ended".to_owned());
    }
    let mut refused = Vec::new();
    for script in scripts {
        signal(script, Some(own))?;
        // A script gone meanwhile has no children to read.
        for grandchild in children(script).unwrap_or_default() {
            if let Err(why) = signal(grandchild, Some(script)) {
                refused.push(why);
            }
        }
    }
    Ok(refused)
}

/// Why a watched program was ended, `proof`, and what its ending came to
/// (`ending`, [`terminated`]): the proof alone where its script was ended
/// whole; the proof, and that its script was sent its `TERM` but which of
/// its children refused it; or the proof, and why the script itself could
/// not be ended.
fn ending_said(proof: String, ending: Result<Vec<String>, String>) -> String {
    match ending {
        Ok(refused) if refused.is_empty() => proof,
        Ok(refused) => format!(
            "{proof}; its script was sent its TERM, a child of it not: {}",
            refused.join("; ")
        ),
        Err(why) => format!("{proof}; its script could not be ended: {why}"),
    }
}

/// The processes `parent` started that live, as its main thread's
/// `children` file lists them (`proc_pid_task(5)`).
///
/// # Errors
///
/// Why the file could not be read.
fn children_of(
    parent: atomos_syscall_process::process::Pid,
) -> Result<Vec<atomos_syscall_process::process::Pid>, String> {
    let listed = format!("/proc/{0}/task/{0}/children", parent.as_raw_nonzero());
    std::fs::read_to_string(&listed)
        .map(|said| children_in(&said))
        .map_err(|error| format!("{listed}: {}", said(&error)))
}

/// `SIGTERM` sent to `process` by its pidfd -- where it is `parent`'s, only
/// while it is still among `parent`'s children once its pidfd is open -- and
/// nothing where it ended meanwhile.
///
/// # Errors
///
/// Why its pidfd could not be opened or signalled.
fn signalled(
    process: atomos_syscall_process::process::Pid,
    parent: Option<atomos_syscall_process::process::Pid>,
) -> Result<(), String> {
    use atomos_syscall::process::{PidfdFlags, pidfd_open, pidfd_send_signal};
    use atomos_syscall_process::process::Signal;

    let Some(named) = opened(process, pidfd_open(process, PidfdFlags::empty()))? else {
        return Ok(());
    };
    // A parent whose children cannot be read has ended, and its child with
    // it is no longer its own.
    if let Some(parent) = parent
        && !children_of(parent).unwrap_or_default().contains(&process)
    {
        return Ok(());
    }
    sent(process, pidfd_send_signal(&named, Signal::TERM))
}

/// What `opening` the pidfd of `process` came to: the pidfd, or none where
/// the process had ended.
///
/// # Errors
///
/// Why it could not be opened otherwise.
fn opened<Named>(
    process: atomos_syscall_process::process::Pid,
    opening: Result<Named, atomos_syscall_process::Errno>,
) -> Result<Option<Named>, String> {
    match opening {
        Ok(named) => Ok(Some(named)),
        Err(atomos_syscall_process::Errno::SRCH) => Ok(None),
        Err(errno) => Err(format!(
            "process {}'s pidfd: {}",
            process.as_raw_nonzero(),
            said(&errno)
        )),
    }
}

/// What sending `process` its `TERM` came to: sent, or nothing to send it
/// to where it had ended.
///
/// # Errors
///
/// Why it could not be sent otherwise.
fn sent(
    process: atomos_syscall_process::process::Pid,
    sending: Result<(), atomos_syscall_process::Errno>,
) -> Result<(), String> {
    match sending {
        Ok(()) | Err(atomos_syscall_process::Errno::SRCH) => Ok(()),
        Err(errno) => Err(format!(
            "process {}'s TERM: {}",
            process.as_raw_nonzero(),
            said(&errno)
        )),
    }
}

/// The processes a task's `children` file lists, a number each, apart by
/// spaces (`proc_pid_task(5)`).
fn children_in(said: &str) -> Vec<atomos_syscall_process::process::Pid> {
    said.split_whitespace()
        .filter_map(|number| number.parse().ok())
        .filter_map(Pid::from_raw)
        .collect()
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

/// What `date` says of the zone `zone` names, or of the machine's own
/// ([`dated`]): run to its end in this module, the daemon's one way to
/// start a program.
#[expect(
    clippy::disallowed_methods,
    reason = "what the in-image daemon asks the machine it answers for, run to its end as the daemon's one way to start a program runs it: the machine's own `date`, which ends at once"
)]
pub(super) fn date_of(zone: Option<&str>) -> Result<std::process::Output, std::io::Error> {
    dated(zone).output()
}

#[cfg(test)]
mod tests {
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

    /// Verifies: REQ-BOOT-222. Technique: state-transition. Oracle: specification.
    /// Decision 0152, amended 2026-12-27: a program whose
    /// watch says why to end it is ended by its script's `TERM`, which runs
    /// the script's cleanup whole, the `timeout` around it sent nothing, so
    /// that its `--kill-after` cuts nothing short; the watch is asked no
    /// more once it said why, and the reason is kept. A program watched for
    /// nothing runs to its own end. Technique: state transition over a
    /// script whose `TERM` takes longer to clean up than its `timeout`'s
    /// `--kill-after`. Oracle: the script's own words and its status,
    /// `124`, the trap's, where a `KILL` would have left `137` and no word.
    #[test]
    fn a_watched_script_is_ended_by_its_own_term_and_its_cleanup_runs_whole() {
        // Each script says it is ready, its trap set, in a file of its own;
        // its watch says why to end it once the file is there, and fails
        // the test where it is asked again after it said why.
        let directory = tempfile::tempdir().expect("a directory");
        let ready = directory.path().join("ready");
        let ready_word = ready.display().to_string();
        let watch = |said: &mut bool| {
            assert!(!*said, "asked again after it said why");
            *said = ready.exists();
            said.then(|| "seen past its bound".to_owned())
        };
        let script = format!(
            "trap 'sleep 2; echo cleaned; exit 124' TERM; echo started; : > {ready_word}; while \
             :; do sleep 0.05; done"
        );
        let argv = ["timeout", "--kill-after=1", "60", "bash", "-c", &script];
        let mut said = false;
        let begun = std::time::Instant::now();
        let ran = super::ran_once(
            &argv,
            atomos_testkit::timeout::Timeout::Start.duration(),
            &mut || watch(&mut said),
        )
        .expect("it ran");
        assert_eq!(ran.ended_for.as_deref(), Some("seen past its bound"));
        assert_eq!(ran.status(), "exit status: 124", "{}", ran.said);
        assert_eq!(ran.printed, "started\ncleaned\n");
        assert!(
            begun.elapsed() < atomos_testkit::timeout::Timeout::Answer.duration(),
            "{:?}",
            begun.elapsed()
        );
        std::fs::remove_file(&ready).expect("taken away");
        // A program that is not a `timeout` is sent its `TERM` itself.
        let script = format!(
            "trap 'echo ended; exit 3' TERM; : > {ready_word}; while :; do sleep 0.05; done"
        );
        let mut said = false;
        let ran = super::ran_once(
            &["bash", "-c", &script],
            atomos_testkit::timeout::Timeout::Start.duration(),
            &mut || watch(&mut said),
        )
        .expect("it ran");
        assert_eq!(ran.ended_for.as_deref(), Some("seen past its bound"));
        assert_eq!(
            (ran.status(), ran.printed.as_str()),
            ("exit status: 3", "ended\n")
        );
        // Watched for nothing: its own end.
        let ran = super::ran_once(
            &["timeout", "10", "bash", "-c", "echo own"],
            atomos_testkit::timeout::Timeout::Start.duration(),
            &mut super::unwatched,
        )
        .expect("it ran");
        assert_eq!(
            (ran.worked, ran.ended_for, ran.printed.as_str()),
            (true, None, "own\n")
        );
    }

    /// Verifies: REQ-BOOT-222. Technique: partition. Oracle: specification.
    /// The processes a task's `children` file lists are read
    /// as the kernel writes them, a number and a space each; nothing else
    /// is a process. Technique: equivalence partitioning. Oracle:
    /// `proc_pid_task(5)`.
    #[test]
    fn a_task_s_children_are_read_as_the_kernel_lists_them() {
        let pid = |raw| atomos_syscall_process::process::Pid::from_raw(raw).expect("a pid");
        assert_eq!(super::children_in("812 1093 "), [pid(812), pid(1093)]);
        assert_eq!(super::children_in(""), []);
        assert_eq!(super::children_in("0 -4 x 7\n"), [pid(7)]);
    }

    /// Verifies: REQ-BOOT-222. Technique: partition. Oracle: specification.
    #[test]
    fn a_script_that_cannot_be_ended_or_answers_too_late_is_said_after_the_proof() {
        // What the watch saw is said first, whatever ending the script came
        // to: a `timeout` with no script left under it -- a stand-in named
        // so, `sleep`, which starts none -- is said to have none, and runs
        // on to its own end; a script that ignores its `TERM` past its
        // patience is said after the proof as unanswered. Partitions over
        // how the end fails; oracle: the program's own children and status.
        let directory = tempfile::tempdir().expect("a directory");
        let named = directory.path().join("timeout");
        std::os::unix::fs::symlink("/usr/bin/sleep", &named).expect("linked");
        let named = named.display().to_string();
        let ran = super::ran_once(
            &[&named, "1"],
            atomos_testkit::timeout::Timeout::Start.duration(),
            &mut || Some("seen past its bound".to_owned()),
        )
        .expect("it ran");
        assert_eq!(
            (ran.worked, ran.ended_for.as_deref()),
            (
                true,
                Some(
                    "seen past its bound; its script could not be ended: the script under the \
                     timeout had ended"
                )
            )
        );
        let script = "trap '' TERM; while :; do sleep 0.05; done";
        let unanswered = super::ran_once(
            &["bash", "-c", script],
            std::time::Duration::ZERO,
            &mut || Some("seen past its bound".to_owned()),
        )
        .expect_err("past its patience");
        assert_eq!(
            unanswered,
            format!("seen past its bound; and bash -c {script} did not answer within 0 seconds")
        );
    }

    /// Verifies: REQ-BOOT-222. Technique: partition. Oracle: specification.
    #[test]
    fn a_process_ended_or_another_s_child_is_sent_nothing_and_a_refusal_is_said() {
        // A process that ended is sent nothing, and has no children to
        // read; one that is no longer the child of the parent it was found
        // under is sent nothing either; a pidfd the kernel refused to open,
        // or a signal it refused to send, for any other reason than the
        // process gone, is said. Partitions over the process's state;
        // oracle: its status as its parent reads it (a `TERM` sent decides
        // a process's end at once, signal(7)), and the errors injected.
        use std::os::unix::process::ExitStatusExt as _;

        use atomos_syscall_process::Errno;
        use atomos_syscall_process::process::Pid;

        let started = |program: &str, arguments: &[&str]| {
            super::weighed(program, arguments)
                .expect("there")
                .spawn()
                .expect("started")
        };
        let pid = |child: &std::process::Child| Pid::from_child(child.id()).expect("a process");
        let mut ended = started("true", &[]);
        let gone = pid(&ended);
        atomos_testkit::run::reaped(&mut ended, atomos_testkit::timeout::Timeout::Answer)
            .expect("ended");
        assert_eq!(super::signalled(gone, None), Ok(()));
        let why = super::children_of(gone).expect_err("no children to read");
        assert!(
            why.starts_with(&format!(
                "/proc/{0}/task/{0}/children: ",
                gone.as_raw_nonzero()
            )),
            "{why}"
        );
        let mut parent = started("sleep", &["60"]);
        let mut other = started("sleep", &["60"]);
        assert_eq!(super::signalled(pid(&other), Some(pid(&parent))), Ok(()));
        for child in [&mut parent, &mut other] {
            child.kill().expect("killed");
            assert_eq!(
                atomos_testkit::run::reaped(child, atomos_testkit::timeout::Timeout::Answer)
                    .expect("ended")
                    .signal(),
                Some(9),
                "sent nothing before"
            );
        }
        assert_eq!(super::opened(gone, Ok::<_, Errno>(7)), Ok(Some(7)));
        assert_eq!(super::opened(gone, Err::<u8, _>(Errno::SRCH)), Ok(None));
        let why = super::opened(gone, Err::<u8, _>(Errno::INVAL)).expect_err("refused");
        assert!(why.contains("'s pidfd: "), "{why}");
        assert_eq!(super::sent(gone, Ok(())), Ok(()));
        assert_eq!(super::sent(gone, Err(Errno::SRCH)), Ok(()));
        let why = super::sent(gone, Err(Errno::PERM)).expect_err("refused");
        assert!(why.contains("'s TERM: "), "{why}");
    }

    /// Verifies: REQ-BOOT-222. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_child_of_the_script_that_refuses_its_term_is_said_beside_the_script_ended() {
        // Decision table over who refuses the `TERM`: a child of a script
        // that refuses it leaves the script ended, and is said beside it; a
        // script that refuses it is the ending failed; no script, or no
        // process, is said so; a program under no `timeout` is sent it
        // itself. On a stand-in tree of processes -- a `timeout` 10, its
        // scripts 20 (children 30 and 31) and 21 (children unread) -- and a
        // stand-in sender. Oracle: what was sent, in order, and the
        // sentence each ending makes.
        use std::cell::RefCell;

        use super::Pid;

        let pid = |raw| Pid::from_raw(raw).expect("a pid");
        let raw = |process: Pid| process.as_raw_nonzero().get();
        let children = |of: Pid| match raw(of) {
            10 => Ok(vec![pid(20), pid(21)]),
            20 => Ok(vec![pid(30), pid(31)]),
            21 => Err("gone".to_owned()),
            _ => Ok(Vec::new()),
        };
        let sent = RefCell::new(Vec::new());
        let sending = &sent;
        let refusing = |by: i32| {
            move |process: Pid, parent: Option<Pid>| {
                sending.borrow_mut().push((raw(process), parent.map(raw)));
                if raw(process) == by {
                    Err(format!("process {by}'s TERM: refused"))
                } else {
                    Ok(())
                }
            }
        };
        let child_refuses = refusing(31);
        let refused = super::terminated_by(10, true, (&children, &child_refuses));
        assert_eq!(refused, Ok(vec!["process 31's TERM: refused".to_owned()]));
        assert_eq!(
            sent.take(),
            [
                (20, Some(10)),
                (30, Some(20)),
                (31, Some(20)),
                (21, Some(10))
            ]
        );
        assert_eq!(
            super::ending_said("seen".to_owned(), refused),
            "seen; its script was sent its TERM, a child of it not: process 31's TERM: refused"
        );
        let script_refuses = refusing(20);
        let failed = super::terminated_by(10, true, (&children, &script_refuses));
        assert_eq!(failed, Err("process 20's TERM: refused".to_owned()));
        assert_eq!(sent.take(), [(20, Some(10))]);
        assert_eq!(
            super::ending_said("seen".to_owned(), failed),
            "seen; its script could not be ended: process 20's TERM: refused"
        );
        let none_refuses = refusing(0);
        assert_eq!(
            super::terminated_by(10, false, (&children, &none_refuses)),
            Ok(Vec::new())
        );
        assert_eq!(sent.take(), [(10, None)]);
        assert_eq!(
            super::ending_said("seen".to_owned(), Ok(Vec::new())),
            "seen"
        );
        let childless = |_: Pid| Ok(Vec::new());
        assert_eq!(
            super::terminated_by(10, true, (&childless, &none_refuses)),
            Err("the script under the timeout had ended".to_owned())
        );
        assert_eq!(
            super::terminated_by(u32::MAX, false, (&children, &none_refuses)),
            Err(format!("no process has the ID {}", u32::MAX))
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
