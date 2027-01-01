// SPDX-License-Identifier: GPL-3.0-or-later

//! The console the compositor is shown on, which it does not hold, and the
//! consoles it never switches (decision 0293, rule 2).
//!
//! The kernel gives a console to one session as its terminal, and lets
//! every process whose controlling terminal a console is switch the
//! consoles (`VT_ACTIVATE`, `VT_SETACTIVATE`), and answer a switch logind
//! waits on (`VT_RELDISP`), in front or behind: a session behind another
//! could bring itself to the front, and with it whatever it wanted the
//! person to see. A console no session holds goes to the next leader of a
//! session without one that opens it -- and logind makes the console the
//! person's own file when the session takes control. So the console is
//! never the compositor's: its end, which the person can bring about, and
//! its giving the console up would leave the console to any process of
//! the person's. The compositor's session's unit gives it no terminal, and
//! the console is held for the session's life by a process of root's that
//! leads a session of its own and holds the console's descriptor alone --
//! `atomos-init hold-the-console`, its unit the session's unit is bound
//! to.
//!
//! The compositor needs no switch of its own either. It asks logind for a
//! switch (`SwitchTo`), which logind's policy decides, and logind itself
//! holds the console's switching. So on a device's screen, the console's,
//! before anything else runs -- no thread, no client, no library that could
//! be steered; its command line read, and nothing more -- it puts itself
//! under a seccomp filter that ends it at any `ioctl` of the console's own
//! kind (`linux/vt.h`, requests 0x5600 to 0x56ff with no argument size
//! encoded), for good: the kernel keeps a filter through every `fork` and
//! `execve`, and nothing lifts it. Everything else runs as it did. Where
//! the filter cannot be put in place, the compositor does not serve. A
//! headless screen has no console to guard, and the filter is not asked
//! there.

use atomos_syscall::seccomp::{
    AUDIT_ARCH_X86_64, Action, Argument, Half, Instruction, SystemCall, Unknown,
    X32_SYSTEM_CALL_BIT,
};
use atomos_syscall_process::Errno;

/// The requests of the console's own kind, `VT_OPENQRY` (0x5600) to the
/// last `linux/vt.h` could name: `_IO('V', n)`, which encodes no direction
/// and no size. Another driver's requests of the letter `V` -- V4L2's, the
/// video devices' -- encode both, and fall outside.
pub const CONSOLE_REQUESTS: std::ops::Range<u32> = 0x5600..0x5700;

/// What the compositor says once it is under its filter, the first thing
/// it says.
pub const REFUSED: &str = "the consoles are switched by logind alone: a request of the console's \
                           own kind (VT_ACTIVATE among them) ends the compositor";

atomos_error::error! {
    /// Why the compositor did not put itself under its filter.
    #[derive(Debug)]
    pub enum Error {
        /// The table of system calls names no `ioctl`.
        #[error("the compositor's filter names a call the table does not")]
        Unknown(#[from] Unknown),
        /// `no_new_privs`, which a filter needs, was refused.
        #[error("no_new_privs was refused")]
        NoNewPrivs(#[source] Errno),
        /// The kernel refused the filter.
        #[error("the kernel refused the filter against switching the consoles")]
        Filter(#[source] Errno),
    }
}

/// The filter: an `ioctl` of the console's kind ([`CONSOLE_REQUESTS`])
/// answered `answer`, a call of another architecture or of x32's ABI ending
/// the process, every other call run.
///
/// # Errors
///
/// [`Error::Unknown`] if the table names no `ioctl`.
pub fn filter(answer: Action) -> Result<[Instruction; 12], Error> {
    let ioctl: SystemCall = "ioctl".parse()?;
    Ok([
        Instruction::load_architecture(),
        Instruction::jump_if_equal(AUDIT_ARCH_X86_64, 1, 0),
        Instruction::give(Action::KillProcess),
        Instruction::load_system_call(),
        Instruction::jump_if_at_least(X32_SYSTEM_CALL_BIT, 6, 0),
        Instruction::jump_if_equal(ioctl.number(), 0, 4),
        // The kernel reads the request as an `unsigned int`: its low half
        // is all of it.
        Instruction::load_argument(Argument::Second, Half::Low),
        Instruction::jump_if_at_least(CONSOLE_REQUESTS.start, 0, 2),
        Instruction::jump_if_at_least(CONSOLE_REQUESTS.end, 1, 0),
        Instruction::give(answer),
        Instruction::give(Action::Allow),
        Instruction::give(Action::KillProcess),
    ])
}

/// The calling thread, and every thread and process it makes from now on,
/// put under [`filter`] with the process ended at a console's request: the
/// first thing the compositor does on a device's screen, before it has a
/// thread of its own.
///
/// # Errors
///
/// What the kernel refused; the compositor does not run without it.
pub fn refuse_console_switches() -> Result<(), Error> {
    atomos_syscall::thread::set_no_new_privs(true).map_err(Error::NoNewPrivs)?;
    atomos_syscall::seccomp::seccomp_set_mode_filter(&filter(Action::KillProcess)?)
        .map_err(Error::Filter)
}
