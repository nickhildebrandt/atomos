// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/mod.rs`; its option reader's crate
//! renamed, its items documented and the helpers the builtins' tests share
//! added.
//!
//! The Shell's builtins: one module per builtin command, each a function
//! of the parser, the command's streams and its arguments, and what they
//! share (`shared`). The documentation of each command is its page under
//! `doc_src/cmds/`.

mod shared;

pub mod abbr;
pub mod argparse;
pub mod bg;
pub mod bind;
pub mod block;
pub mod r#break;
pub mod breakpoint;
pub mod builtin;
pub mod cd;
pub mod command;
pub mod commandline;
pub mod complete;
pub mod contains;
pub mod r#continue;
pub mod count;
pub mod disown;
pub mod echo;
pub mod emit;
pub mod eval;
pub mod exit;
pub mod r#false;
pub mod fg;
pub mod fish_indent;
pub mod fish_key_reader;
pub mod function;
pub mod function_management;
pub mod r#gettext;
pub mod history;
pub mod jobs;
pub mod math;
pub mod path;
pub mod printf;
pub mod pwd;
pub mod random;
pub mod read;
pub mod realpath;
pub mod r#return;
pub mod set;
pub mod set_color;
pub mod source;
pub mod status;
pub mod string;
pub mod test;
pub mod r#true;
pub mod r#type;
pub mod ulimit;
pub mod wait;

/// What every builtin's module imports at once: the shared parts of the
/// builtins, the parser and its streams, and the option reader.
mod prelude {
    pub(crate) use super::shared::*;
    pub(crate) use crate::{
        flog::flogf,
        io::{IoStreams, SeparationType},
        parser::Parser,
        prelude::*,
        wutil::{fish_wcstoi, fish_wcstol, fish_wcstoul},
    };
    pub(crate) use atomos_aosh_wgetopt::{
        ArgType::{self, *},
        NON_OPTION_CHAR, WGetopter, WOption, wopt,
    };
    pub(crate) use libc::c_int;
    pub(crate) use std::borrow::Cow;
}

pub use shared::*;

#[cfg(test)]
pub(crate) mod tests {
    use std::fs::{File, OpenOptions};
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::panic::AssertUnwindSafe;
    use std::rc::Rc;
    use std::sync::MutexGuard;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::time::Duration;

    use atomos_syscall::pseudo_terminal::PseudoTerminal;
    use atomos_syscall_process::process::{
        Pid as ProcessId, Signal, WaitId, WaitIdOptions, WaitStatus, kill_process, waitid,
    };
    use libc::{STDERR_FILENO, STDOUT_FILENO};

    use super::{BuiltinResult, BuiltinResultExt as _};
    use crate::io::{IoBufferfill, IoChain, IoStreams, OutputStream, StringOutputStream};
    use crate::parser::Parser;
    use crate::prelude::*;
    use crate::proc::{Job, JobGroupRef, JobProperties, Pid, Process};
    use crate::tests::prelude::{TestParser, serial, test_init};
    use crate::topic_monitor::{Topic, principal};

    /// What a script left when a Shell of the test's own ran it: its
    /// standard output and its standard error, each read as UTF-8, and the
    /// value of `$status` after it.
    pub(crate) struct Ran {
        /// What the script wrote to its standard output.
        pub(crate) output: String,
        /// What the script wrote to its standard error.
        pub(crate) errors: String,
        /// The script's `$status` when it ended.
        pub(crate) status: i32,
    }

    /// A Shell of the test's own: a parser with an environment of its own,
    /// held while no other test that touches the process's shared state
    /// runs (`serial`), since the functions, the abbreviations, the jobs and
    /// the working directory are the process's.
    pub(crate) struct Shell {
        parser: TestParser,
        _serial: MutexGuard<'static, ()>,
    }

    impl Shell {
        /// Makes the Shell, once no other such test runs.
        pub(crate) fn new() -> Self {
            let serial = serial();
            test_init();
            Self {
                parser: TestParser::new(),
                _serial: serial,
            }
        }

        /// The Shell's parser, for a test that asks it directly.
        pub(crate) fn parser(&mut self) -> &mut crate::parser::Parser {
            &mut self.parser
        }

        /// Runs `script` as the Shell's top level runs a line, with its
        /// standard output and error each read into a buffer of its own.
        pub(crate) fn ran(&mut self, script: &str) -> Ran {
            let output = IoBufferfill::create_opts(0, STDOUT_FILENO)
                .expect("a pipe for the script's standard output");
            let errors = IoBufferfill::create_opts(0, STDERR_FILENO)
                .expect("a pipe for the script's standard error");
            let mut chain = IoChain::new();
            chain.push(output.clone());
            chain.push(errors.clone());
            let result = self.parser.eval(&WString::from_str(script), &chain);
            chain.clear();
            let output = IoBufferfill::finish(output).newline_serialised();
            let errors = IoBufferfill::finish(errors).newline_serialised();
            Ran {
                output: String::from_utf8(output).expect("the script's output is UTF-8"),
                errors: String::from_utf8(errors).expect("the script's errors are UTF-8"),
                status: result.status.status_value(),
            }
        }
    }

    /// Runs `script` in a Shell of its own (`Shell::ran`).
    pub(crate) fn ran(script: &str) -> Ran {
        Shell::new().ran(script)
    }

    /// Runs `script` in a Shell of its own, and gives the process its
    /// working directory back after it, for a script that changes it.
    pub(crate) fn ran_elsewhere(script: &str) -> Ran {
        let mut shell = Shell::new();
        let back = std::env::current_dir().expect("the working directory");
        let ran = shell.ran(script);
        std::env::set_current_dir(back).expect("the working directory back");
        ran
    }

    /// A directory of the test's own, `name` below the build directory,
    /// made anew with `real/` and a link `linked` to it; given back with
    /// its own links resolved.
    pub(crate) fn linked_directory(name: &str) -> std::path::PathBuf {
        let base = std::path::Path::new(crate::common::BUILD_DIR)
            .join("builtins-tests")
            .join(name);
        _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).expect("the real directory");
        std::os::unix::fs::symlink("real", base.join("linked")).expect("the link");
        base.canonicalize().expect("the base resolved")
    }

    /// A Shell of the test's own that reaps the children it starts: the
    /// Shell's own handler of SIGCHLD in place of the default the tests'
    /// set-up leaves (`test_init`), as `parser`'s tests of cancellation do.
    /// Dropped, even by a failed test, it kills and reaps its jobs'
    /// processes and puts job control and the default handlers back.
    pub(crate) struct Children {
        /// The Shell.
        pub(crate) shell: Shell,
    }

    /// The change of a child a test waits for.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Change {
        /// The child has stopped.
        Stop,
        /// The child has ended.
        End,
    }

    /// How long a test waits for a child's change before it kills the
    /// child and fails.
    const CHANGE_BOUND: Duration = Duration::from_secs(30);

    /// Runs `wait` with a watchdog beside it that kills `children` where
    /// `wait` has not returned within `bound`; answers what `wait` gave and
    /// whether the watchdog killed. A `wait` that fails kills nothing: the
    /// numbers may name no child of the test's by then. The watchdog has
    /// ended when this returns or fails.
    fn watched<T>(
        children: Vec<ProcessId>,
        bound: Duration,
        wait: impl FnOnce() -> T,
    ) -> (T, bool) {
        let (told, heard) = mpsc::channel::<()>();
        let watchdog = std::thread::spawn(move || {
            let late = matches!(heard.recv_timeout(bound), Err(RecvTimeoutError::Timeout));
            if late {
                for child in children {
                    _ = kill_process(child, Signal::KILL);
                }
            }
            late
        });
        let answer = std::panic::catch_unwind(AssertUnwindSafe(wait));
        // The watchdog hears the channel close, whether `wait` returned or
        // failed, and kills nothing then.
        drop(told);
        let late = watchdog.join().expect("the watchdog ends");
        match answer {
            Ok(answer) => (answer, late),
            Err(failure) => std::panic::resume_unwind(failure),
        }
    }

    impl Children {
        /// Makes the Shell and installs the Shell's signal handlers.
        pub(crate) fn new() -> Self {
            let shell = Shell::new();
            crate::signal::signal_set_handlers(false);
            Self { shell }
        }

        /// Returns once the process whose ID the script left in the
        /// variable `name` has stopped, the Shell told of it; fails where
        /// it ended instead, or did neither within `CHANGE_BOUND`.
        pub(crate) fn stopped(&mut self, name: &str) {
            self.changed(name, Change::Stop);
        }

        /// Returns once the process whose ID the script left in the
        /// variable `name` has ended, the Shell told of it; fails where it
        /// stopped instead, or did neither within `CHANGE_BOUND`.
        pub(crate) fn ended(&mut self, name: &str) {
            self.changed(name, Change::End);
        }

        /// Waits for the next change of the process in `name`, where the
        /// Shell has not seen the change `awaited` already, without taking
        /// the change from the Shell (`WNOWAIT`), then posts `SIGCHLD`'s
        /// topic, so that the Shell's next look at its children finds it.
        fn changed(&mut self, name: &str, awaited: Change) {
            let ran = self.shell.ran(&format!("echo ${name}"));
            let number: i32 = ran.output.trim().parse().expect("a process ID");
            let pid = Pid::new(number);
            let seen = |process: &Process| match awaited {
                Change::Stop => process.is_stopped(),
                Change::End => process.is_completed(),
            };
            // Only the Shell's own thread, this one, takes changes from
            // the kernel; one it has not taken yet stays to be waited for.
            let known = self.shell.parser().job_get_from_pid(pid).is_none_or(|job| {
                job.processes
                    .iter()
                    .filter(|process| process.pid() == Some(pid))
                    .all(seen)
            });
            if !known {
                let child = ProcessId::from_raw(number).expect("a process's ID");
                let (waited, late) = watched(vec![child], CHANGE_BOUND, || {
                    waitid(
                        WaitId::Pid(child),
                        WaitIdOptions::STOPPED | WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
                    )
                    .expect("the child's change")
                    .expect("a child, as a wait without WNOHANG returns with one")
                });
                assert!(!late, "process {number} neither stopped nor ended in time");
                let status = waited.status;
                let stopped = matches!(status, WaitStatus::Stopped(_));
                assert_eq!(
                    stopped,
                    awaited == Change::Stop,
                    "process {number} awaited to {awaited:?}: {status:?}"
                );
            }
            principal().post(Topic::SigChld);
        }

        /// Waits for every job the script left; fails where `wait` does, or
        /// where the jobs have not ended within `CHANGE_BOUND` (a `kill` of
        /// the script's that reached no child), killing them then.
        pub(crate) fn done(mut self) {
            let left = self.left();
            let (ran, late) = watched(left.clone(), CHANGE_BOUND, || self.shell.ran("wait"));
            assert!(
                !late,
                "the jobs of {left:?} did not end within {CHANGE_BOUND:?}"
            );
            assert_eq!(ran.status, 0, "{}", ran.errors);
        }

        /// The processes of the jobs the script left that have not ended,
        /// by their own IDs.
        fn left(&mut self) -> Vec<ProcessId> {
            self.shell
                .parser()
                .jobs()
                .iter()
                .flat_map(|job| job.external_procs())
                .filter(|process| !process.is_completed())
                .filter_map(Process::pid)
                .filter_map(|pid| ProcessId::from_raw(pid.get()))
                .collect()
        }
    }

    impl Drop for Children {
        fn drop(&mut self) {
            // The processes of the jobs a failed test left; `wait` then
            // reaps them.
            for child in self.left() {
                _ = kill_process(child, Signal::KILL);
            }
            self.shell.ran("wait; status job-control interactive");
            crate::signal::signal_reset_handlers();
        }
    }

    /// Adds to the head of the Shell's job list a constructed background
    /// job of the command text `command`, of one external process `pid`
    /// in `group`: a job no script makes, for the arms only such a job
    /// reaches. The test takes it out again before its children go.
    pub(crate) fn made_job(
        shell: &mut Shell,
        command: &str,
        pid: i32,
        group: JobGroupRef,
    ) -> Rc<Job> {
        let mut job = Job::new(
            JobProperties {
                initial_background: true,
                ..Default::default()
            },
            WString::from_str(command),
        );
        let mut process = Process::new();
        process.argv = vec![L!("sh").to_owned()];
        process.set_pid(Pid::new(pid));
        job.processes = vec![process].into_boxed_slice();
        job.group = Some(group);
        job.mark_constructed();
        let job = Rc::new(job);
        shell.parser().job_add(Rc::clone(&job));
        job
    }

    /// Takes `job` out of the Shell's job list.
    pub(crate) fn taken_out(shell: &mut Shell, job: &Rc<Job>) {
        shell
            .parser()
            .jobs_mut()
            .retain(|listed| !Rc::ptr_eq(listed, job));
    }

    /// A new pseudo-terminal, and its terminal's side opened to read and
    /// write without becoming the test process's controlling terminal
    /// (`O_NOCTTY`, as openpty(3) opens it), so that the controlling side's
    /// close hangs up no process of the test's.
    pub(crate) fn pseudo_terminal() -> (PseudoTerminal, File) {
        let terminal = atomos_syscall::pseudo_terminal::open().expect("a pseudo-terminal");
        let side = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open(terminal.path())
            .expect("the terminal's side");
        (terminal, side)
    }

    /// Calls `builtin` with `args` on the Shell's parser, its output and
    /// errors into strings and not redirected, as at a terminal: its
    /// output, its errors and its status.
    pub(crate) fn at_a_terminal(
        shell: &mut Shell,
        builtin: impl FnOnce(&mut Parser, &mut IoStreams, &mut [&wstr]) -> BuiltinResult,
        args: &[&str],
    ) -> (String, String, i32) {
        let mut output = OutputStream::String(StringOutputStream::new());
        let mut errors = OutputStream::String(StringOutputStream::new());
        let chain = IoChain::new();
        let owned: Vec<WString> = args.iter().copied().map(WString::from_str).collect();
        let mut line: Vec<&wstr> = owned.iter().map(WString::as_utfstr).collect();
        let status = {
            let mut streams = IoStreams::new(&mut output, &mut errors, &chain);
            builtin(shell.parser(), &mut streams, &mut line).builtin_status_code()
        };
        (
            output.contents().to_string(),
            errors.contents().to_string(),
            status,
        )
    }

    mod watchdog {
        use std::time::Duration;

        use atomos_syscall_process::Errno;
        use atomos_syscall_process::process::{
            Pid as ProcessId, Signal, WaitId, WaitIdOptions, WaitStatus, Waited, kill_process,
            waitid,
        };

        use super::{CHANGE_BOUND, Children, watched};

        /// Starts a job that runs until it is told to end; its process.
        fn sleeper(children: &mut Children) -> ProcessId {
            let ran = children
                .shell
                .ran("command sleep infinity &; echo $last_pid");
            ProcessId::from_raw(ran.output.trim().parse().expect("a process ID"))
                .expect("a process's ID")
        }

        /// How `child` ended, once it has ended, waited for within
        /// `CHANGE_BOUND` and left for the Shell to reap.
        fn ending(child: ProcessId) -> WaitStatus {
            let (ended, late) = watched(vec![child], CHANGE_BOUND, || {
                waitid(
                    WaitId::Pid(child),
                    WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
                )
            });
            assert!(!late, "process {child:?} did not end in time");
            let waited = ended
                .expect("the child's end")
                .expect("a child, as a wait without WNOHANG returns with one");
            assert_eq!(waited.pid, child);
            waited.status
        }

        /// Verifies: REQ-SHELL-453. Technique: fault-injection. Oracle: specification.
        #[test]
        fn a_wait_that_fails_kills_nothing_and_fails_on() {
            let mut children = Children::new();
            let child = sleeper(&mut children);
            let failed = std::panic::catch_unwind(|| {
                watched(vec![child], CHANGE_BOUND, || panic!("the wait fails"))
            });
            assert!(failed.is_err());
            // A watchdog that killed did so before `watched` failed on, and
            // SIGKILL then wins over the SIGTERM sent here.
            kill_process(child, Signal::TERM).expect("the child is told to end");
            assert_eq!(ending(child), WaitStatus::Killed(Signal::TERM));
        }

        /// Verifies: REQ-SHELL-453. Technique: partition. Oracle: specification.
        #[test]
        fn a_wait_that_returns_in_time_gives_its_answer_and_kills_nothing() {
            let mut children = Children::new();
            let child = sleeper(&mut children);
            assert_eq!(watched(vec![child], CHANGE_BOUND, || 7), (7, false));
            kill_process(child, Signal::TERM).expect("the child is told to end");
            assert_eq!(ending(child), WaitStatus::Killed(Signal::TERM));
        }

        /// Verifies: REQ-SHELL-453. Technique: boundary. Oracle: specification.
        #[test]
        fn a_wait_past_its_bound_has_its_child_killed_and_is_said_late() {
            let mut children = Children::new();
            let child = sleeper(&mut children);
            let (ended, late) = watched(vec![child], Duration::ZERO, || {
                waitid(
                    WaitId::Pid(child),
                    WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
                )
            });
            assert!(late);
            assert_eq!(
                ended,
                Ok(Some(Waited {
                    pid: child,
                    status: WaitStatus::Killed(Signal::KILL),
                }))
            );
        }

        /// Verifies: REQ-SHELL-455. Technique: fault-injection. Oracle: specification.
        #[test]
        fn the_jobs_a_failed_test_leaves_are_killed_and_reaped() {
            let mut children = Children::new();
            let ran = children
                .shell
                .ran("command sleep infinity &; echo $last_pid");
            let number: i32 = ran.output.trim().parse().expect("a process ID");
            // A test that fails drops its children without `done`.
            drop(children);
            // The null signal of kill(2), 0, sends nothing and asks only
            // whether the process is there; `Signal` holds the number as
            // the kernel reads it.
            let child = ProcessId::from_raw(number).expect("a process's ID");
            assert_eq!(kill_process(child, Signal::from_raw(0)), Err(Errno::SRCH));
        }
    }
}
