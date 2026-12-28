// SPDX-License-Identifier: Apache-2.0

//! The process group a program the engine starts leads: signalled, so that
//! what the program started in turn is reached with it, and its leader's
//! end learnt without reaping it, so that the group's ID stays its own
//! while it is signalled.
//!
//! A child's ID always names a process the kernel could give: it gives none
//! above `PID_MAX_LIMIT` (2^22, `include/linux/threads.h`), far below
//! `i32::MAX`, so the ID of a child the standard library started is never
//! one `Pid::from_child` refuses. An ID it refuses -- none a child has --
//! is taken as a group nobody leads, as the kernel answers (`ESRCH`) for a
//! group whose every member has ended.

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{
    Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid,
};

/// `signal` to the process group the child `leader` leads: quietly where
/// the group has ended -- the ordinary case, for a program stopped once it
/// is done -- and said in the log, as the engine says what it leaves
/// behind, where the kernel refused it for another reason.
pub(crate) fn signal(leader: u32, signal: Signal) {
    let sent = Pid::from_child(leader)
        .ok_or(Errno::SRCH)
        .and_then(|group| kill_process_group(group, signal));
    said(leader, signal, sent);
}

/// What a signal to the group `leader` leads came to, said in the log
/// unless the group had ended.
fn said(leader: u32, signal: Signal, sent: Result<(), Errno>) {
    if let Err(error) = sent
        && error != Errno::SRCH
    {
        let why = std::io::Error::from(error);
        tracing::info!("the process group {leader} was not sent {signal}: {why}");
    }
}

/// Wait for the child `leader` to end, without reaping it: until it is
/// reaped, its ID -- its group's -- is no other process's, so that what
/// [`signal`] sends its group afterwards reaches that group and nothing
/// else.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INTR`] where a signal came first,
/// [`Errno::CHILD`] where `leader` is no child of this process, or one
/// already reaped; [`Errno::SRCH`] for an ID no process can have.
pub(crate) fn ended(leader: u32) -> Result<(), Errno> {
    Pid::from_child(leader)
        .ok_or(Errno::SRCH)
        .and_then(|child| {
            waitid(
                WaitId::Pid(child),
                WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
            )
        })
        .map(drop)
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};

    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Signal;
    use atomos_testkit::timeout::Timeout;

    use super::{ended, said, signal};

    /// The process group an ID above every one the kernel gives would name
    /// (`PID_MAX_LIMIT`, 2^22): nobody's, on any machine.
    const NOBODY_S: u32 = i32::MAX.cast_unsigned();

    /// `program` with `arguments`, started leading a process group of its
    /// own, as the engine starts the programs whose group it signals.
    fn leading(program: &str, arguments: &[&str]) -> std::process::Child {
        atomos_testkit::run::command(program)
            .args(arguments)
            .process_group(0)
            .spawn()
            .expect("started")
    }

    /// Verifies: REQ-CONTAINER-101, REQ-BUILD-86. Technique: state-transition. Oracle: observation.
    ///
    /// A group that runs is sent the signal: a program that would sleep for
    /// a minute ends at once by it, and nothing is said in the log.
    #[test]
    fn a_running_group_is_sent_the_signal_and_nothing_is_said() {
        let log = atomos_testkit::heard::listen();
        let mut child = leading("/bin/sleep", &["60"]);
        signal(child.id(), Signal::KILL);
        assert!(
            atomos_testkit::run::ended(&child, Timeout::Start).expect("waited for"),
            "the group was sent SIGKILL"
        );
        let status = child.wait().expect("reaped");
        assert_eq!(status.signal(), Some(9), "{status}");
        assert!(log.heard().is_empty(), "{log}");
    }

    /// Verifies: REQ-CONTAINER-101, REQ-BUILD-86. Technique: partition. Oracle: specification.
    ///
    /// A group nobody leads -- an ID above every one the kernel gives, and
    /// one above `i32::MAX`, which names no group at all -- is quiet: the
    /// kernel's `ESRCH` is the ordinary end of a program's group, and no
    /// other process is reached.
    #[test]
    fn a_group_nobody_leads_is_quiet() {
        let log = atomos_testkit::heard::listen();
        signal(NOBODY_S, Signal::KILL);
        signal(u32::MAX, Signal::KILL);
        assert!(log.heard().is_empty(), "{log}");
    }

    /// Verifies: REQ-CONTAINER-101, REQ-BUILD-86. Technique: fault-injection. Oracle: specification.
    ///
    /// A refusal other than an ended group is said in the log, naming the
    /// group, the signal and the kernel's words; an ended group and a signal
    /// sent are not. The refusal is injected: the kernel's other answers
    /// for a group -- `EPERM`, a group of another user's processes -- need a
    /// group the test does not own, which only a look over the machine's
    /// processes finds, and a signal sent to it would reach work that is not
    /// the test's.
    #[test]
    fn a_refusal_other_than_an_ended_group_is_said_in_the_log() {
        let log = atomos_testkit::heard::listen();
        said(42, Signal::KILL, Ok(()));
        said(42, Signal::KILL, Err(Errno::SRCH));
        assert!(log.heard().is_empty(), "{log}");
        said(42, Signal::TERM, Err(Errno::PERM));
        assert_eq!(
            log.heard(),
            [(
                tracing::Level::INFO,
                format!(
                    "the process group 42 was not sent SIGTERM: {}",
                    std::io::Error::from_raw_os_error(1)
                )
            )]
        );
    }

    /// Verifies: REQ-CONTAINER-101. Technique: state-transition. Oracle: observation.
    ///
    /// A child's end is learnt without reaping it: the child is still there
    /// to be reaped afterwards, with how it ended. An ID no process can have
    /// is answered `ESRCH`.
    #[test]
    fn a_child_s_end_is_learnt_without_reaping_it() {
        let mut child = leading("/bin/true", &[]);
        assert_eq!(ended(child.id()), Ok(()));
        let status = child
            .try_wait()
            .expect("still to be reaped")
            .expect("ended");
        assert!(status.success(), "{status}");
        assert_eq!(ended(u32::MAX), Err(Errno::SRCH));
    }
}
