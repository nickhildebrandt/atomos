// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's console: the virtual terminal the compositor's unit runs
//! on, which systemd hands it as its standard input and controlling
//! terminal (`TTYPath=/dev/ttyN`, `StandardInput=tty-fail`) -- what a switch
//! of the virtual terminal is asked on, for the desktop's Ctrl+Alt+F1 to F12
//! and the kiosk's administrator's chord alike.
//!
//! The switch is the kernel's `VT_ACTIVATE`, as the kernel's own
//! Ctrl+Alt+Fn on a text console makes it: logind keeps the session's
//! terminal in `VT_PROCESS` mode, is asked to let go, takes the session's
//! devices away and lets the switch be made. logind's own `SwitchTo` is
//! not asked: it asks polkit of a caller without `CAP_SYS_ADMIN`, and no
//! atomos image has polkit's daemon until polkit 128 ships (decision 0244;
//! `crate::logind`). The kernel lets a process switch from its
//! controlling terminal alone, which the session's console is.
//!
//! A compositor whose standard input is no virtual terminal -- headless,
//! nested, or a test -- has no console, and switches nothing.

use std::fmt::Debug;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};

use atomos_syscall::console::{is_virtual_terminal, vt_activate};
use atomos_syscall::fs::fstat;
use atomos_syscall_process::Errno;

/// What a switch of the virtual terminal is asked on: the session's
/// [`VirtualTerminal`], or a test's.
pub trait Console: Debug {
    /// Brings the virtual terminal numbered `number` to the front.
    ///
    /// # Errors
    ///
    /// What the kernel answered: see [`vt_activate`].
    fn switch_to(&mut self, number: u32) -> Result<(), Errno>;
}

/// A virtual terminal of the kernel's, by a descriptor of its own.
#[derive(Debug)]
pub struct VirtualTerminal(OwnedFd);

impl VirtualTerminal {
    /// The virtual terminal `terminal` opens, taken as it is.
    #[must_use]
    pub const fn new(terminal: OwnedFd) -> Self {
        Self(terminal)
    }

    /// The compositor's standard input, where it is a virtual terminal: a
    /// duplicate of it, closed on `exec`. Read once, at the start.
    ///
    /// # Errors
    ///
    /// When standard input cannot be duplicated, or what it is cannot be
    /// read.
    pub fn standard_input() -> Result<Option<Self>, io::Error> {
        let input = io::stdin().as_fd().try_clone_to_owned()?;
        let status = fstat(&input)?;
        Ok(is_virtual_terminal(&status).then_some(Self(input)))
    }
}

impl Console for VirtualTerminal {
    fn switch_to(&mut self, number: u32) -> Result<(), Errno> {
        vt_activate(&self.0, number)
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::fd::OwnedFd;

    use atomos_syscall_process::Errno;

    use super::{Console as _, VirtualTerminal};

    #[test]
    fn a_console_that_is_no_virtual_terminal_refuses_the_switch() {
        let mut null = VirtualTerminal::new(OwnedFd::from(File::open("/dev/null").expect("null")));
        assert_eq!(null.switch_to(2), Err(Errno::NOTTY));
    }

    #[test]
    fn a_test_s_standard_input_is_no_virtual_terminal() {
        // Cargo's tests run with no virtual terminal for their input.
        assert!(
            VirtualTerminal::standard_input()
                .expect("standard input read")
                .is_none()
        );
    }
}
