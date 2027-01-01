// SPDX-License-Identifier: Apache-2.0

//! The stage every test program is started through, `cargo xtask programs
//! enter`: the program bound to its runner, in its network, and nothing it
//! starts outliving it unsaid (CONTRIBUTING §5d rule 33, §7 "A test leaves
//! no process behind"; REQ-CI-672).
//!
//! **The bond.** The stage binds itself to the runner that started it
//! (`PR_SET_PDEATHSIG`: the kernel kills it where the runner dies first --
//! killed itself, by the OOM killer or a timeout's KILL, the runner can end
//! no program's group -- and it starts nothing where the runner died before
//! the bond was made), and the program to itself the same way, through a
//! second stage of the driver's own, `cargo xtask programs bond` ([`bond`]),
//! which turns into the program: the driver adds no system call between a
//! fork and an exec ([`crate::process`]), so a bond is made by the process
//! bound, after its start, and checked there.
//!
//! **What the program leaves.** The stage is the reaper of the orphans of
//! everything the program starts (`PR_SET_CHILD_SUBREAPER`,
//! [`crate::orphans`]): a child the program did not wait for, the grandchild
//! of a double fork, a process that made a session of its own -- whatever
//! leaves the program's group or session stays a descendant, and is handed
//! to the stage as its parent ends. While the program runs, each orphan
//! that ends is reaped. Once the program has ended, whatever it left still
//! running -- not ended, not ending, not killed -- is named on the
//! program's log (its standard output, which the stage shares), ended at
//! once, and reaped with whatever it started in turn; and the program's
//! step fails: the stage ends with the program's own status where that
//! failed, and with [`LEFT_RUNNING`] where it passed. A process the kernel is
//! ending already -- one the program killed and did not wait for -- is
//! waited for and not named: it outlives nothing.
//!
//! The reaper of orphans is a property of a process, which any user may
//! give its own (`prctl(2)`), in a namespace of its own or none, so that
//! the stage works the same for a slot's user on a build VM, under a
//! service manager or none, and on a person's own machine, where no control
//! group is delegated to the user. A control group would see no more: what
//! a program starts is its descendant either way, and what another process
//! starts for it -- a unit of a service manager, a bus's activation -- is
//! in neither. A program that runs past its deadline is ended with its
//! group by its runner, the stage with it; what it left in another group is
//! handed to the run's reaper above ([`crate::reaper`]), which ends it as
//! the run ends.
//!
//! **Signals.** The stage notes `SIGINT`, `SIGTERM` and `SIGHUP`, which
//! reach it with the program's group, and goes on waiting for the program:
//! the program hears them as it would without a stage, and its runner's
//! grace holds for it; the stage ends as the program does, or with the
//! group's `SIGKILL`.

use std::ffi::OsString;
use std::process::ExitCode;

use atomos_output::Output;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{
    Pid, Signal, WaitId, WaitIdOptions, note_signals, set_child_subreaper,
    set_parent_process_death_signal, waitid,
};

use super::network::{self, Entered, Unmade};
use crate::orphans;
use crate::process::{Exit, Program};

/// The status of a program that could not be started, as a shell says it
/// of a command it cannot run.
pub const NOT_STARTED: u8 = 126;

/// The stage's status where the program passed and left a process running:
/// the status `timeout(1)` and `env(1)` end with where they themselves
/// failed, as the stage did, the program having passed.
pub const LEFT_RUNNING: u8 = 125;

/// The task of the driver's own that binds the program to its stage
/// ([`bond`]).
pub const BOND: [&str; 2] = ["programs", "bond"];

/// The signals the stage notes rather than ends by.
const NOTED: [Signal; 3] = [Signal::INT, Signal::TERM, Signal::HUP];

atomos_error::error! {
    /// Why the stage did not start the program, or the bond did not turn into
    /// it.
    #[derive(Debug)]
    pub enum Unstarted {
        /// It could not be bound to the process that started it.
        #[error("it could not be bound to its {0}")]
        Bond(&'static str, #[source] Errno),
        /// The process that started it ended before it started.
        #[error("its {0} ended before it started")]
        Ended(&'static str),
        /// This kernel lists no task's children: what the program left could
        /// not be found.
        #[error(
            "this kernel lists no task's children (CONFIG_PROC_CHILDREN), so what the program leaves could not be found"
        )]
        Unlisted,
        /// It could not be made the reaper of what the program leaves.
        #[error("it could not be made the reaper of what the program leaves (PR_SET_CHILD_SUBREAPER)")]
        Reaper(#[source] Errno),
        /// The program's network could not be made.
        #[error(transparent)]
        Network(#[from] Unmade),
        /// The signals it notes could not be noted.
        #[error("its signals could not be noted")]
        Signals(#[source] Errno),
        /// The driver's own program, which the bond is, cannot be named.
        #[error("the driver's own program cannot be named")]
        Driver(#[source] std::io::Error),
        /// The bond could not be started.
        #[error(transparent)]
        Start(#[from] crate::process::Error),
        /// The kernel refused to turn this process into the program.
        #[error(transparent)]
        Exec(std::io::Error),
    }
}

/// `cargo xtask programs enter <runner> own|machine <low>-<high>|- --
/// <program> [<argument>...]`: the program started as the module says, and
/// waited for; the stage's status, the program's but where it left a
/// process running ([`LEFT_RUNNING`]). Says why on its standard output -- the
/// program's log -- through `output`, and ends with [`NOT_STARTED`] where
/// the program is not started.
pub fn enter(arguments: &[String], output: &Output) -> ExitCode {
    let Some(entered) = network::entered(arguments) else {
        output.error(
            "programs enter takes <runner> own|machine <low>-<high>|- -- <program> [<argument>...]",
        );
        return ExitCode::from(crate::task::USAGE);
    };
    let mut child = match started(&entered) {
        Ok(child) => child,
        Err(error) => {
            output.answer(&format!(
                "the program could not be started {}: {}\n",
                network::said(entered.network),
                atomos_error::said(&error)
            ));
            return ExitCode::from(NOT_STARTED);
        }
    };
    let exit = match waited(&mut child) {
        Ok(exit) => exit,
        Err(error) => {
            // What is left of it is ended with the rest of what it left,
            // and said by its runner as failed.
            let _ = child.kill();
            let _ = orphans::ended(&mut |name| said_left(output, name));
            output.answer(&format!(
                "the stage could not wait for the program's end: {}\n",
                atomos_error::said(&error)
            ));
            return ExitCode::from(super::FAILED);
        }
    };
    let left = orphans::ended(&mut |name| said_left(output, name));
    ExitCode::from(status(exit, &left, output))
}

/// The program `entered` names started beneath this process, as the
/// module says: this process bound to its runner, made the reaper of what
/// the program leaves, in its network, its signals noted.
///
/// # Errors
///
/// [`Unstarted`] where it is not started.
fn started(entered: &Entered) -> Result<std::process::Child, Unstarted> {
    if let Some(runner) = entered.runner {
        bind_to(runner, "runner")?;
    }
    if !orphans::listed() {
        return Err(Unstarted::Unlisted);
    }
    set_child_subreaper().map_err(Unstarted::Reaper)?;
    let words = network::made(entered)?;
    note_signals(&NOTED).map_err(Unstarted::Signals)?;
    let driver = std::env::current_exe().map_err(Unstarted::Driver)?;
    let environment: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    Ok(Program::new(driver)
        .args(BOND)
        .arg(std::process::id().to_string())
        .arg("--")
        .args(words)
        .environment(environment)
        .start_in_place()?)
}

/// The program `child` waited for to its end and reaped: how it ended. Each
/// orphan handed to this process that ends meanwhile is reaped as it ends.
///
/// # Errors
///
/// What the kernel answered a wait with.
fn waited(child: &mut std::process::Child) -> Result<Exit, std::io::Error> {
    let program = Pid::from_child(child.id());
    loop {
        // Its end learnt without reaping it, as an orphan's is.
        let ended = waitid(WaitId::All, WaitIdOptions::EXITED | WaitIdOptions::NOWAIT)?;
        if ended == program {
            return child.wait().map(Exit::of);
        }
        // An orphan handed over while the program runs, ended: reaped.
        // (Without `WNOHANG` the kernel names a child, never none.)
        let _ = ended.map(|orphan| waitid(WaitId::Pid(orphan), WaitIdOptions::EXITED));
    }
}

/// A process the program left running, said on its log as it is found
/// ([`orphans::ended`]), through `output`.
fn said_left(output: &Output, name: &str) {
    output.answer(&format!(
        "the program left a process running as it ended, ended now: {name}\n"
    ));
}

/// The stage's status where the program ended as `exit` and `left` says
/// how many processes it left running ([`orphans::ended`], which said
/// each): the program's own -- 128 and the signal's number where one ended
/// it, as a shell says it, and said --, and [`LEFT_RUNNING`] where it passed
/// and left a process running, or what it left could not be waited for,
/// which is said, through `output`.
fn status(exit: Exit, left: &Result<usize, Errno>, output: &Output) -> u8 {
    if let Exit::Signal(signal) = exit {
        output.answer(&format!(
            "the program was ended by {}\n",
            Signal::from_raw(signal)
        ));
    }
    let failed = match left {
        Ok(count) => *count > 0,
        Err(errno) => {
            output.answer(&format!(
                "what the program left could not be waited for: {}\n",
                atomos_error::said(errno)
            ));
            true
        }
    };
    let own = u8::try_from(exit.status()).unwrap_or(u8::MAX);
    if failed && exit.success() {
        LEFT_RUNNING
    } else {
        own
    }
}

/// This process bound to `parent`, its `role`'s ID: killed by the kernel
/// where its parent ends first, and not run on where `parent` ended before
/// the bond was made -- its parent is another process then.
///
/// # Errors
///
/// [`Unstarted::Bond`] where the kernel refused the bond,
/// [`Unstarted::Ended`] where `parent` had ended.
fn bind_to(parent: u32, role: &'static str) -> Result<(), Unstarted> {
    set_parent_process_death_signal(Some(Signal::KILL))
        .map_err(|errno| Unstarted::Bond(role, errno))?;
    if std::os::unix::process::parent_id() != parent {
        return Err(Unstarted::Ended(role));
    }
    Ok(())
}

/// `cargo xtask programs bond <stage> -- <program> [<argument>...]`: this
/// process bound to its stage, whose ID is `<stage>`, and turned into the
/// program, with the environment it was handed. Says why on its standard
/// output, through `output`, and ends with [`NOT_STARTED`] where it does
/// not.
pub fn bond(arguments: &[String], output: &Output) -> ExitCode {
    let [stage, separator, program, handed @ ..] = arguments else {
        return misused(output);
    };
    let Ok(stage) = stage.parse::<u32>() else {
        return misused(output);
    };
    if separator != "--" {
        return misused(output);
    }
    let error = match bind_to(stage, "stage") {
        Ok(()) => Unstarted::Exec(
            Program::new(program)
                .args(handed)
                .environment(std::env::vars_os())
                .replace_this_process(),
        ),
        Err(error) => error,
    };
    output.answer(&format!(
        "the program could not be started: {}\n",
        atomos_error::said(&error)
    ));
    ExitCode::from(NOT_STARTED)
}

/// The bond's usage said through `output`, and the status of a misuse.
fn misused(output: &Output) -> ExitCode {
    output.error("programs bond takes <stage> -- <program> [<argument>...]");
    ExitCode::from(crate::task::USAGE)
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{LEFT_RUNNING, status};
    use crate::process::Exit;

    /// Verifies: REQ-CI-672. Technique: decision-table. Oracle: specification.
    /// The program passed or failed, by its status or a signal, and left
    /// nothing, something, or what could not be waited for.
    #[test]
    fn the_stage_s_status_is_the_program_s_but_where_it_passed_and_left_a_process() {
        let nothing = Ok(0);
        let something = Ok(1);
        let unwaited = Err(Errno::INTR);
        let (output, kept) = atomos_output::Output::kept(false);
        for (exit, left, expected) in [
            (Exit::Code(0), &nothing, 0),
            (Exit::Code(101), &nothing, 101),
            (Exit::Signal(6), &nothing, 134),
            (Exit::Code(0), &something, LEFT_RUNNING),
            (Exit::Code(101), &something, 101),
            (Exit::Signal(9), &something, 137),
            (Exit::Code(0), &unwaited, LEFT_RUNNING),
            (Exit::Code(300), &nothing, u8::MAX),
        ] {
            assert_eq!(status(exit, left, &output), expected, "{exit:?} {left:?}");
        }
        // Each said on the program's log: the signals that ended it, and
        // what it left that could not be waited for.
        assert_eq!(
            kept.answered(),
            "the program was ended by signal 6\n\
             the program was ended by SIGKILL\n\
             what the program left could not be waited for: Interrupted system call (os \
             error 4)\n"
        );
    }
}
