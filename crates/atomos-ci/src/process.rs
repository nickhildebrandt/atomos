// SPDX-License-Identifier: Apache-2.0

//! The CI's driver's own naming of the one runner
//! (`atomos_syscall_process::supervision`; decision 0200, "Supervision, in
//! one module"; roadmap M0.294): every program the workspace's own tasks
//! start is started there, the way every program of atomos is, and this
//! module names the CI's policy over it (CONTRIBUTING §15.15, granted by the
//! owner on 2026-12-20).
//!
//! §3 forbids starting a program, and the CI's driver cannot do its work
//! without starting cargo, Git and the tools of the stages. So it does it
//! here and nowhere else of its crates -- Clippy refuses the runner's
//! `Program::new` and `std::process::Command::new` in every crate by their
//! resolved paths, and `ci/owners.tsv` grants this file alone of the four
//! crates to lift the refusal (CONTRIBUTING §7a rule 17) -- and always with
//! the same policy:
//!
//! - **a fixed environment** (the runner's `Environment::Fixed`): the
//!   caller's, but its locale `C.UTF-8` and its time zone UTC whatever the
//!   person's are, and without what `cargo run` set for the driver alone;
//!   without the reaper the driver reports to ([`REAPER`]); the run's mask
//!   of permissions `022` ([`fixed_mask`]); and of the caller's variables of
//!   the project's own only the inputs [`crate::inputs`] names, so that no
//!   switch of the caller's makes a job write what it judges -- every
//!   program but the two of the driver's own that read them whole
//!   ([`Program::with_the_caller_s_variables`]);
//! - **the runner's supervision**: a process group of its own, its
//!   standard input closed, its end heard on its pidfd, a deadline -- a
//!   job's from its stage's own runs ([`crate::deadline`]), a program the
//!   driver runs for itself from what it is for -- past which the group is
//!   asked to end and ended a [`GRACE`](supervision::GRACE) later; a
//!   signal the driver noted, which ends a wait at once
//!   ([`Waited::Interrupted`](supervision::Waited::Interrupted)); and the
//!   job's [`Stop`], set where the job that started the program is asked
//!   to end ([`Program::until`],
//!   [`Waited::Stopped`](supervision::Waited::Stopped));
//! - a program the driver hands its terminal to -- the manual's task --
//!   stays in the driver's group, so that `Ctrl-C` reaches it as it reaches
//!   the driver ([`Program::run_in_place`]);
//! - the driver, as its reaper starts it, leads a group of its own too, so
//!   that what ends the reaper's group -- `kill -KILL -- -<group>`,
//!   `timeout -k` -- ends the reaper alone, whose end the driver hears and
//!   ends its jobs on ([`Program::start_leading_a_group`]).

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read as _;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use atomos_syscall_process::supervision::{
    self, Bound, Environment, Error, Exit, Given, RELAYED, Said, Started, Stop, Streams,
};

/// The variable the reaper of a run starts its driver with: the reaper's
/// own ID, which the driver checks is its parent's ([`crate::reaper`]).
pub const REAPER: &str = "ATOMOS_CI_REAPER";

const _: () = assert!(RELAYED.as_millis() < crate::run::ENDING.as_millis());

/// The mask of permissions every program of the run starts with: `022`, a
/// file the run makes readable by all and written by its owner, whatever
/// the person's own mask is (§13).
pub fn fixed_mask() {
    let _ = atomos_syscall_process::process::umask(0o022);
}

/// A program to start, and how: the runner's, under the CI's policy.
#[derive(Debug, Clone)]
pub struct Program {
    /// The runner's program, in the fixed environment unless it is given
    /// one whole ([`Program::environment`]).
    runner: supervision::Program,
    /// The job's stop, which ends it.
    stop: Option<Arc<Stop>>,
    /// Whether it is handed the caller's variables of the project's own
    /// whole.
    callers: bool,
}

impl Program {
    /// `program`, to be started with no arguments in the caller's directory.
    #[must_use]
    #[expect(
        clippy::disallowed_methods,
        reason = "the CI's one way to start a program (§15.15): each job's environment is the driver's, both buses closed (atomos_ci::task)"
    )]
    pub fn new(program: impl AsRef<OsStr>) -> Self {
        Self {
            runner: supervision::Program::new(program, Environment::Fixed),
            stop: None,
            callers: false,
        }
    }

    /// Handed the caller's variables of the project's own (`ATOMOS_*`)
    /// whole, where every other program is handed of them only the inputs
    /// [`crate::inputs::INPUTS`] names: a program of the driver's own that
    /// reads them -- the driver the reaper starts, which takes its inputs
    /// from them ([`crate::reaper`]), and `ci/revision.py`, which refuses a
    /// revision the caller stated otherwise (decision 0068). What the
    /// driver sets itself ([`Program::env`]) every program is handed.
    #[must_use]
    pub fn with_the_caller_s_variables(mut self) -> Self {
        self.callers = true;
        self
    }

    /// Cargo: the one that runs the driver, as it names itself to what it
    /// runs (`CARGO`), or the path's.
    #[must_use]
    pub fn cargo() -> Self {
        Self::new(std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo")))
    }

    /// Ended by [`Program::output`] once `stop` is set, as a job of the
    /// driver's own is asked to end while the program runs: on another
    /// job's failure, which sends the driver no signal.
    #[must_use]
    pub fn until(mut self, stop: Arc<Stop>) -> Self {
        self.stop = Some(stop);
        self
    }

    /// What [`Program::output`] and [`Program::start`] hand it on its
    /// standard input, which is closed otherwise.
    #[must_use]
    pub fn input(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.runner = self.runner.input(bytes);
        self
    }

    /// An argument more.
    #[must_use]
    pub fn arg(mut self, argument: impl AsRef<OsStr>) -> Self {
        self.runner = self.runner.arg(argument);
        self
    }

    /// Arguments more.
    #[must_use]
    pub fn args<I, S>(mut self, arguments: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.runner = self.runner.args(arguments);
        self
    }

    /// Started in `directory`.
    #[must_use]
    pub fn current_dir(mut self, directory: impl AsRef<Path>) -> Self {
        self.runner = self.runner.current_dir(directory);
        self
    }

    /// A variable set, over the caller's and the fixed ones.
    #[must_use]
    pub fn env(mut self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Self {
        self.runner = self.runner.env(name, value);
        self
    }

    /// Run under the release of Rust's `release` alone, as rustup's proxies
    /// -- `cargo` and every tool run as its subcommand -- choose a
    /// toolchain: `RUSTUP_TOOLCHAIN`, which outranks every toolchain file
    /// and the one rustup hands the driver when it starts it, and never
    /// installed on the way (`RUSTUP_AUTO_INSTALL`), so that a release the
    /// machine does not hold fails rather than reaching the network.
    #[must_use]
    pub fn under_release(self, release: &str) -> Self {
        self.env("RUSTUP_TOOLCHAIN", release)
            .env("RUSTUP_AUTO_INSTALL", "0")
    }

    /// A variable of the caller's not handed on.
    #[must_use]
    pub fn env_remove(mut self, name: impl AsRef<OsStr>) -> Self {
        self.runner = self.runner.env_remove(name);
        self
    }

    /// Started with `environment` -- and what is named over it
    /// ([`Program::env`], [`Program::env_remove`]) -- and nothing else:
    /// neither the caller's variables nor the fixed ones -- a test program as cargo starts it,
    /// in the environment cargo handed it (decision 0144), which the
    /// program's own tests read as they would under cargo.
    #[must_use]
    pub fn environment<I, K, V>(mut self, environment: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.runner = self.runner.with_environment(Environment::only(environment));
        self
    }

    /// The program and its arguments, as a person would type them.
    #[must_use]
    pub fn said(&self) -> String {
        self.runner.said()
    }

    /// The runner's program under the CI's policy: in the fixed
    /// environment, without the reaper's variable and -- unless it is handed
    /// them whole -- the caller's variables of the project's own the inputs
    /// do not name. What its caller set ([`Program::env`]) is set still.
    fn supervised(&self) -> supervision::Program {
        if *self.runner.environment() != Environment::Fixed {
            return self.runner.clone();
        }
        std::env::vars_os()
            .map(|(name, _)| name)
            .filter(|name| !self.callers && crate::inputs::withheld(name))
            .chain([OsString::from(REAPER)])
            .filter(|name| !self.runner.names_variable(name))
            .fold(self.runner.clone(), supervision::Program::env_remove)
    }

    /// Started in a group of its own, its standard input closed after what
    /// [`Program::input`] gave it, what it says written to `log` -- its
    /// output and its errors, in the order it wrote them -- and handed the
    /// jobserver's tokens where `jobserver` is given.
    ///
    /// # Errors
    ///
    /// [`Error::Start`] where it could not be started.
    pub fn start(
        &self,
        log: &File,
        jobserver: Option<&jobserver::Client>,
    ) -> Result<Started, Error> {
        let started = |source| Error::Start {
            program: self.said(),
            source,
        };
        self.supervised()
            .start(
                Streams::Into(log.try_clone().map_err(started)?),
                |command| {
                    if let Some(jobserver) = jobserver {
                        jobserver.configure_make(command);
                    }
                },
            )
            .map_err(started)
    }

    /// Run to its end, in a group of its own, its standard input closed
    /// after what [`Program::input`] gave it, what it says kept -- and ended
    /// at `within`, or once its job's stop is set ([`Program::until`]).
    ///
    /// # Errors
    ///
    /// Where it could not be started or waited for, or overran.
    pub fn output(&self, within: Duration) -> Result<Said, Error> {
        self.supervised()
            .output(Bound::Within(within), self.stop.as_deref())
    }

    /// Run to its end in the driver's own group, its standard streams the
    /// driver's: a task the driver hands the terminal to, which `Ctrl-C`
    /// reaches as it reaches the driver.
    ///
    /// # Errors
    ///
    /// Where it could not be started or waited for.
    #[expect(
        clippy::disallowed_methods,
        reason = "the CI's driver waits for its own child, a stage, bounded by the stage's deadline it keeps itself -- a product's wait, no test's (CONTRIBUTING.md §5d rule 35)"
    )]
    pub fn run_in_place(&self) -> Result<Exit, Error> {
        self.start_in_place()?
            .waited()
            .map_err(|source| Error::Wait {
                program: self.said(),
                source,
            })
    }

    /// Started by the runner in the caller's own group, its standard streams
    /// the caller's, and handed back as the runner's [`Started`] for the
    /// caller to wait for and reap -- ended with it where it is dropped
    /// unreaped: a program the
    /// caller hands its terminal to ([`Program::run_in_place`]), and a test
    /// program as its stage starts it, the stage reaping what the program
    /// leaves ([`crate::programs::stage`]).
    ///
    /// # Errors
    ///
    /// [`Error::Start`] where it could not be started.
    pub fn start_in_place(&self) -> Result<Started, Error> {
        self.started(&self.supervised().in_starters_group())
    }

    /// Started by the runner as the leader of a process group of its own,
    /// its standard streams the caller's, and handed back as the runner's
    /// [`Started`] for the caller to wait for: the
    /// driver, as its reaper starts it ([`crate::reaper`]), which a signal
    /// to the reaper's group -- `SIGKILL` included -- does not reach, so
    /// that the reaper outlives it.
    ///
    /// # Errors
    ///
    /// [`Error::Start`] where it could not be started.
    pub fn start_leading_a_group(&self) -> Result<Started, Error> {
        self.started(&self.supervised())
    }

    /// This process turned into the program (`execve(2)`), its standard
    /// streams, its group and its parent this process's: a stage on the
    /// way to a program that is to run as though its starter had started it
    /// -- a test program bound to its stage ([`crate::programs::stage`]).
    /// Returns only where the kernel refused, with what it said.
    #[must_use]
    pub fn replace_this_process(&self) -> std::io::Error {
        self.supervised().command().exec()
    }

    /// `program`, this one as the runner starts it, started with the
    /// caller's standard streams: [`Error::Start`] where it could not be.
    fn started(&self, program: &supervision::Program) -> Result<Started, Error> {
        let given = Given {
            input: Some(Stdio::inherit()),
            output: Some(Stdio::inherit()),
            errors: Some(Stdio::inherit()),
        };
        program
            .start(Streams::Given(given), |_| {})
            .map_err(|source| Error::Start {
                program: self.said(),
                source,
            })
    }
}

/// What `path` holds from `offset` on, and where it ends: the new part of a
/// job's log, read as it grows.
///
/// # Errors
///
/// What the file system answered.
pub fn grown(path: &Path, offset: u64) -> Result<(Vec<u8>, u64), std::io::Error> {
    use std::io::Seek as _;
    let mut file = File::open(path)?;
    file.seek(std::io::SeekFrom::Start(offset))?;
    let mut bytes = Vec::new();
    let read = file.read_to_end(&mut bytes)?;
    Ok((bytes, offset + read as u64))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use atomos_syscall_process::supervision::{Deadline, Error, Exit, GRACE, Stop, Waited};
    use atomos_testkit::timeout::Timeout;

    use super::{Program, fixed_mask, grown};

    /// Verifies: REQ-CI-359. Technique: partition. Oracle: specification.
    #[test]
    fn a_program_runs_in_the_fixed_environment_and_says_what_it_says() {
        let said = Program::new("/bin/sh")
            .args([
                "-c",
                "printf '%s %s %s %s %s %s' \"$LC_ALL\" \"$TZ\" \"${LANG:-none}\" \
                 \"${CARGO_PKG_NAME:-none}\" \"${CARGO_CRATE_NAME:-none}\" \
                 \"${LD_LIBRARY_PATH:-none}\"; echo oops >&2; exit 3",
            ])
            .env("LANG", "de_DE.UTF-8")
            .env_remove("HOME")
            .output(Timeout::Start.duration())
            .expect("ran");
        assert_eq!(said.exit, Exit::Code(3));
        // The test runs under cargo, which set its package's variables and
        // its libraries' path, as `cargo run` sets them for the driver: none
        // reaches the program.
        assert_eq!(std::env::var("CARGO_PKG_NAME").as_deref(), Ok("atomos-ci"));
        assert!(std::env::var_os("LD_LIBRARY_PATH").is_some());
        assert_eq!(
            String::from_utf8_lossy(&said.output),
            "C.UTF-8 UTC de_DE.UTF-8 none none none"
        );
        assert_eq!(said.errors, b"oops\n");
        assert_eq!(said.exit.status(), 3);
        assert!(!said.exit.success());
    }

    /// Verifies: REQ-DEP-10. Technique: partition. Oracle: specification (the
    /// variables rustup reads, as the program sees them).
    ///
    /// The partition: what the caller handed the program.
    #[test]
    fn a_program_under_a_release_runs_under_it_alone_whatever_it_was_handed() {
        // Partition: a foreign toolchain and auto-install handed before,
        // as rustup hands the driver its own; none handed.
        for handed in [
            Program::new("/bin/sh")
                .env("RUSTUP_TOOLCHAIN", "foreign")
                .env("RUSTUP_AUTO_INSTALL", "1"),
            Program::new("/bin/sh").env_remove("RUSTUP_TOOLCHAIN"),
        ] {
            let said = handed
                .under_release("1.100.1")
                .args([
                    "-c",
                    "printf '%s %s' \"$RUSTUP_TOOLCHAIN\" \"$RUSTUP_AUTO_INSTALL\"",
                ])
                .output(Timeout::Start.duration())
                .expect("ran");
            assert_eq!(String::from_utf8_lossy(&said.output), "1.100.1 0");
        }
    }

    #[test]
    fn a_started_program_s_account_is_its_own_as_it_ended() {
        // The case: a program that keeps the processor busy and waits for
        // a child that does too; decided by proc(5) -- the account
        // read before the reaping is the program's own stat line, and its
        // waited-for child's time is counted in it, not in any other
        // program this one waits for.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = std::fs::File::create(directory.path().join("log")).expect("made");
        let busy = "i=0; while [ $i -lt 100000 ]; do i=$((i + 1)); done";
        let mut started = Program::new("/bin/sh")
            .args(["-c", &format!("{busy}; /bin/sh -c '{busy}'")])
            .start(&log, None)
            .expect("started");
        assert_eq!(started.account(), None, "nothing to read before it ends");
        let pid = started.id().expect("running").as_raw_nonzero();
        assert_eq!(
            started
                .finished(&mut Deadline::within(Timeout::Start.duration()), None)
                .expect("ended"),
            Exit::Code(0)
        );
        let account = started.account().expect("its account");
        assert!(account.starts_with(&format!("{pid} (sh) Z ")), "{account}");
        let after = &account[account.rfind(')').expect("its name's end") + 1..];
        let ticks: Vec<u64> = after
            .split_whitespace()
            .skip(11)
            .take(4)
            .map(|word| word.parse().expect("a count"))
            .collect();
        let [user, system, children_user, children_system] = ticks[..] else {
            panic!("utime, stime, cutime and cstime: {account}");
        };
        assert!(user + system > 0, "its own: {account}");
        assert!(
            children_user + children_system > 0,
            "its child's: {account}"
        );
    }

    #[test]
    fn a_program_is_handed_its_input() {
        let said = Program::new("/bin/sh")
            .args(["-c", "tr a-z A-Z"])
            .input("loud\n".repeat(100_000))
            .output(Timeout::Start.duration())
            .expect("ran");
        assert_eq!(said.output.len(), 500_000);
        assert!(said.output.starts_with(b"LOUD\n"));
    }

    #[test]
    fn a_program_started_into_a_log_is_handed_its_input_and_one_that_reads_none_ends() {
        // The cases: a program that reads its input and one that reads
        // nothing of a larger input than a pipe holds; decided by
        // `Program::start`'s contract -- standard input closed after what
        // `input` gave -- and the wait's: a program that does not read is
        // not held by its writer.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("log");
        let log = std::fs::File::create(&path).expect("made");
        let mut started = Program::new("/bin/sh")
            .args(["-c", "read line; echo \"read: $line\""])
            .input("a passphrase\nmore\n")
            .start(&log, None)
            .expect("started");
        assert_eq!(
            started
                .finished(&mut Deadline::within(Timeout::Start.duration()), None)
                .expect("ended"),
            Exit::Code(0)
        );
        let mut deaf = Program::new("/bin/true")
            .input("x".repeat(1 << 20))
            .start(&log, None)
            .expect("started");
        assert_eq!(
            deaf.finished(&mut Deadline::within(Timeout::Start.duration()), None)
                .expect("ended"),
            Exit::Code(0)
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("its log"),
            "read: a passphrase\n"
        );
    }

    /// Verifies: REQ-CI-13. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_program_past_its_deadline_is_ended_with_its_group() {
        // It sleeps as long as a test waits for an answer at the most: a
        // wait that held no deadline ends there, and the test fails at
        // once, saying so, and leaves nothing running.
        let hang = format!(
            "sleep {0} & sleep {0}",
            Timeout::Answer.duration().as_secs()
        );
        let started = std::time::Instant::now();
        let error = match Program::new("/bin/sh")
            .args(["-c", &hang])
            .output(Duration::from_millis(300))
        {
            Ok(said) => panic!(
                "it was not ended at its deadline: it ran to its own end, {:?}, after {:?}",
                said.exit,
                started.elapsed()
            ),
            Err(error) => error,
        };
        assert!(
            matches!(error, Error::Overran { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            format!("/bin/sh -c {hang} ran past its deadline of 0 s and was ended")
        );
        assert!(
            started.elapsed() < GRACE,
            "ended at once, not after the grace"
        );
    }

    /// A pipe whose write end is a file a program's output can be written
    /// to: what it says is read from the other end, as it says it, and the
    /// read ends once every writer has ended.
    fn piped() -> (std::io::BufReader<std::io::PipeReader>, std::fs::File) {
        let (reading, writing) = std::io::pipe().expect("a pipe");
        (
            std::io::BufReader::new(reading),
            std::fs::File::from(std::os::fd::OwnedFd::from(writing)),
        )
    }

    /// The name the test of the caller's variables runs under.
    const HANDED: &str =
        "process::tests::a_program_is_handed_of_the_caller_s_variables_only_the_inputs_by_default";

    /// The names of the project's own variables `program` finds set, in
    /// order.
    fn project_s_own(program: &Program) -> Vec<String> {
        let said = program.output(Timeout::Start.duration()).expect("env ran");
        let mut names: Vec<String> = String::from_utf8_lossy(&said.output)
            .lines()
            .filter_map(|line| line.split_once('=').map(|(name, _)| name.to_owned()))
            .filter(|name| name.starts_with("ATOMOS_"))
            .collect();
        names.sort();
        names
    }

    /// Verifies: REQ-CI-601. Technique: partition (a program as every
    /// starter starts one, one of the driver's own that reads the caller's
    /// variables whole, a variable the driver sets itself). Oracle:
    /// specification (`crate::inputs`: a writer's mode reaches no program
    /// by default).
    #[test]
    fn a_program_is_handed_of_the_caller_s_variables_only_the_inputs_by_default() {
        if std::env::var_os("ATOMOS_CI_HANDED_CHILD").is_some() {
            assert_eq!(
                project_s_own(&Program::new("/usr/bin/env")),
                ["ATOMOS_PROPTEST_CASES"]
            );
            assert_eq!(
                project_s_own(&Program::new("/usr/bin/env").env("ATOMOS_BLESS", "1")),
                ["ATOMOS_BLESS", "ATOMOS_PROPTEST_CASES"]
            );
            assert_eq!(
                project_s_own(&Program::new("/usr/bin/env").with_the_caller_s_variables()),
                [
                    "ATOMOS_BLESS",
                    "ATOMOS_CI_HANDED_CHILD",
                    "ATOMOS_COVERAGE_GAPS",
                    "ATOMOS_PROPTEST_CASES"
                ]
            );
            return;
        }
        // The test again, in a process whose caller set two writers' modes
        // and an input, and nothing else of the project's.
        let program = std::env::current_exe().expect("the test's own program");
        let mut child = atomos_testkit::run::cleared(program);
        child
            .args(["--exact", HANDED, "--test-threads", "1"])
            .env("ATOMOS_CI_HANDED_CHILD", "1")
            .env("ATOMOS_BLESS", "")
            .env("ATOMOS_COVERAGE_GAPS", "write")
            .env("ATOMOS_PROPTEST_CASES", "16");
        if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
            child.env("LLVM_PROFILE_FILE", profile);
        }
        let status = child.status().expect("run");
        assert!(status.success(), "{status:?}");
    }

    /// The name this module's tests run under.
    const WAITED: &str = "process::tests::a_wait_the_kernel_refuses_is_said";

    #[test]
    fn a_wait_the_kernel_refuses_is_said() {
        if std::env::var_os("ATOMOS_CI_UNWAITED").is_some() {
            // Here SIGCHLD is ignored: the kernel takes every child's status
            // itself, and a wait for one is refused.
            let error = Program::new("/bin/true")
                .output(Timeout::Start.duration())
                .expect_err("no status to wait for");
            assert!(
                matches!(error, Error::Wait { .. }),
                "{}",
                atomos_error::said(&error)
            );
            let error = Program::new("/bin/true")
                .run_in_place()
                .expect_err("no status to wait for");
            let said = atomos_error::said(&error);
            assert!(
                said.starts_with("/bin/true could not be waited for"),
                "{said}"
            );
            return;
        }
        // The test again, in a process that ignores SIGCHLD -- a disposition
        // a program inherits through exec, which coreutils' env sets.
        let program = std::env::current_exe().expect("the test's own program");
        let status = atomos_testkit::run::command("/usr/bin/env")
            .arg("--ignore-signal=CHLD")
            .arg(program)
            .args(["--exact", WAITED, "--test-threads", "1"])
            .env("ATOMOS_CI_UNWAITED", "1")
            .status()
            .expect("run");
        assert!(status.success(), "{status:?}");
    }

    /// Verifies: REQ-CI-363. Technique: state-transition. Oracle: specification.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the driver's tests reap a program known to have ended (decision 0200, roadmap M0.501)"
    )]
    fn a_reaped_program_is_signalled_nothing() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = std::fs::File::create(directory.path().join("log")).expect("made");
        let mut started = Program::new("/bin/sh")
            .args(["-c", "exit 4"])
            .start(&log, None)
            .expect("started");
        assert_eq!(started.waited().expect("waited"), Exit::Code(4));
        // Reaped, its ID may be another's: no signal is sent, nor is it
        // said to have been asked to end.
        started.end();
        started.kill();
        assert!(!started.asked());
        assert_eq!(started.id(), None);
    }

    /// The state `/proc/<pid>/stat` says `pid` is in, `'-'` where it is
    /// gone.
    fn state(pid: u32) -> char {
        std::fs::read_to_string(format!("/proc/{pid}/stat")).map_or('-', |stat| {
            stat.rsplit_once(") ")
                .and_then(|(_, rest)| rest.chars().next())
                .unwrap_or('?')
        })
    }

    /// Verifies: REQ-CI-363. Technique: state-transition. Oracle: observation (the leader's
    /// state in /proc, and the end of the pipe its group's sleep held).
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the driver's tests reap a program known to have ended (decision 0200, roadmap M0.501)"
    )]
    fn an_ended_leader_is_left_unreaped_until_its_group_is_signalled() {
        use std::io::{BufRead as _, Read as _};
        let (mut said, log) = piped();
        // The leader ends at once, and leaves a sleep behind in its group,
        // which holds the pipe's write end for as long as it lives.
        let mut started = Program::new("/bin/sh")
            .args(["-c", "sleep 600 & echo $!"])
            .start(&log, None)
            .expect("started");
        drop(log);
        let pid = started.id().expect("running");
        let leader = pid.as_raw_nonzero().get().cast_unsigned();
        // Its end waited for as the driver learns it, without reaping it.
        atomos_syscall_process::process::waitid(
            atomos_syscall_process::process::WaitId::Pid(pid),
            atomos_syscall_process::process::WaitIdOptions::EXITED
                | atomos_syscall_process::process::WaitIdOptions::NOWAIT,
        )
        .expect("waited");
        assert!(started.ended().expect("looked"));
        // Ended and not reaped: a zombie, its ID -- its group's -- no
        // other process's while the group is signalled.
        assert_eq!(state(leader), 'Z');
        assert!(started.ended().expect("looked again"), "it stays ended");
        let mut line = String::new();
        said.read_line(&mut line).expect("read");
        assert!(
            line.trim().parse::<u32>().is_ok(),
            "the sleep's ID: {line:?}"
        );
        started.kill();
        assert!(!started.asked(), "it had ended of its own");
        assert_eq!(started.waited().expect("reaped"), Exit::Code(0));
        assert_eq!(state(leader), '-', "reaped");
        // The sleep ended with its group: the last writer of the pipe gone,
        // its reader comes to the end.
        let (ending, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = ending.send(said.read_to_end(&mut Vec::new()));
        });
        assert_eq!(
            atomos_testkit::waited::received(&ended, Timeout::Answer)
                .expect("the sleep lived on")
                .expect("read"),
            0,
            "nothing more said"
        );
    }

    /// Verifies: REQ-CI-359. Technique: partition. Oracle: observation (the mode the kernel
    /// gives a file made under the mask).
    #[test]
    fn the_run_s_mask_is_022() {
        fixed_mask();
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("made");
        std::fs::write(&path, "").expect("written");
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&path).expect("read").permissions(),
        );
        assert_eq!(mode & 0o777, 0o644);
    }

    #[test]
    fn a_job_s_log_is_read_as_it_grows() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("log");
        let log = std::fs::File::create(&path).expect("made");
        let jobserver = jobserver::Client::new(2).expect("a jobserver");
        let mut started = Program::new("/bin/sh")
            .args([
                "-c",
                "echo one; echo \"$CARGO_MAKEFLAGS\" | grep -q jobserver && echo tokens >&2",
            ])
            .current_dir(directory.path())
            .start(&log, Some(&jobserver))
            .expect("started");
        assert_eq!(
            started
                .wait(&mut Deadline::within(Timeout::Answer.duration()), None)
                .expect("waited"),
            Waited::Exited(Exit::Code(0))
        );
        let (bytes, end) = grown(&path, 0).expect("read");
        assert_eq!(bytes, b"one\ntokens\n");
        assert_eq!(grown(&path, 4).expect("read"), (b"tokens\n".to_vec(), end));
    }

    /// Verifies: REQ-CI-13. Technique: fault-injection, partition. Oracle: specification.
    #[test]
    fn a_program_that_is_not_there_is_said_with_why() {
        let error = Program::new("/nonexistent/program")
            .output(Timeout::Answer.duration())
            .expect_err("not there");
        assert_eq!(
            atomos_error::said(&error),
            "/nonexistent/program could not be started: No such file or directory (os error 2)"
        );
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = std::fs::File::create(directory.path().join("log")).expect("made");
        assert!(matches!(
            Program::new("/nonexistent/program").start(&log, None),
            Err(Error::Start { .. })
        ));
        assert!(matches!(
            Program::new("/nonexistent/program").run_in_place(),
            Err(Error::Start { .. })
        ));
        assert!(matches!(
            Program::new("/nonexistent/program").start_leading_a_group(),
            Err(Error::Start { .. })
        ));
        assert_eq!(
            Program::new("/bin/true").run_in_place().expect("ran"),
            Exit::Code(0)
        );
    }

    /// Verifies: REQ-CI-12. Technique: state-transition. Oracle: specification (decision 0200,
    /// no job outlives the run: the program's group is ended within the grace, and said so).
    ///
    /// The stop set once the program says it runs, and a stop never set.
    #[test]
    fn a_program_of_a_job_asked_to_end_is_ended_with_its_group() {
        use std::io::BufRead as _;
        let (mut said, log) = piped();
        let stop = Arc::new(Stop::new());
        let mut started = Program::new("/bin/sh")
            .args(["-c", "sleep 600 & echo running; sleep 600"])
            .until(Arc::clone(&stop))
            .start(&log, None)
            .expect("started");
        drop(log);
        let mut line = String::new();
        said.read_line(&mut line).expect("read");
        assert_eq!(line, "running\n");
        stop.set();
        let error = started
            .finished(
                &mut Deadline::within(Timeout::Start.duration()),
                Some(&stop),
            )
            .expect_err("stopped");
        assert_eq!(
            error.to_string(),
            "/bin/sh -c sleep 600 & echo running; sleep 600 was ended, as the job that started it was asked to end"
        );
        assert!(started.elapsed() < GRACE);
        // What its group held of the log is let go: the reader comes to
        // its end.
        assert_eq!(
            std::io::Read::read_to_end(&mut said, &mut Vec::new()).expect("read"),
            0
        );
        // A stop that is never set changes nothing.
        let said = Program::new("/bin/sh")
            .args(["-c", "echo done"])
            .until(Arc::new(Stop::new()))
            .output(Timeout::Start.duration())
            .expect("ran");
        assert_eq!(said.output, b"done\n");
    }

    /// The process group `/proc` says the process `pid` is in, and whether
    /// it is there at all: none once it is reaped.
    fn group_of(pid: atomos_syscall_process::process::Pid) -> Option<String> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // The group is the third field after the command's name, which may
        // hold a `)`.
        let (_, after) = stat.rsplit_once(") ")?;
        after.split(' ').nth(2).map(str::to_owned)
    }

    /// Verifies: REQ-CI-12. Technique: state-transition, partition. Oracle:
    /// specification (decision 0200: one runner, which ends what its
    /// handle leaves unreaped; the reaper's driver leads a group of its own,
    /// a program run in place is in the driver's).
    ///
    /// The partition: started leading a group of its own, and in place.
    #[test]
    fn a_program_the_driver_starts_ends_with_its_handle_in_the_group_it_was_started_in() {
        let own = group_of(
            atomos_syscall_process::process::Pid::from_child(std::process::id())
                .expect("this process"),
        )
        .expect("this process's group");
        for (started, leads) in [
            (
                Program::new("/bin/sleep")
                    .args(["600"])
                    .start_leading_a_group(),
                true,
            ),
            (
                Program::new("/bin/sleep").args(["600"]).start_in_place(),
                false,
            ),
        ] {
            let started = started.expect("started");
            let pid = started.id().expect("not yet reaped");
            let group = group_of(pid).expect("running");
            if leads {
                assert_eq!(group, pid.to_string(), "it leads a group of its own");
            } else {
                assert_eq!(group, own, "it is in the driver's group");
            }
            // Dropped unreaped: ended and reaped, never left to run on.
            drop(started);
            assert_eq!(group_of(pid), None, "{pid} outlived its handle");
        }
    }

    #[test]
    fn a_signal_is_said_as_a_shell_says_it() {
        assert_eq!(Exit::Signal(15).status(), 143);
        assert!(Exit::Code(0).success());
    }
}
