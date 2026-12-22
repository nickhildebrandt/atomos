// SPDX-License-Identifier: GPL-3.0-or-later

//! A console of the test's own, standing in for the session's virtual
//! terminal: every switch asked of it recorded, and refused as the kernel
//! refuses one to a terminal it does not let the compositor switch to,
//! but for the one terminal it has.

use std::cell::RefCell;
use std::rc::Rc;

use atomos_compositor::console::Console;
use atomos_syscall_process::Errno;

/// The console: the terminal it switches to, and the switches asked.
#[derive(Debug, Clone)]
pub(crate) struct Recording {
    /// The one terminal it switches to; any other is refused.
    pub(crate) switches_to: u32,
    /// Every switch asked of it, by the terminal's number.
    pub(crate) asked: Rc<RefCell<Vec<u32>>>,
}

impl Recording {
    /// A console that switches to `terminal` alone.
    pub(crate) fn switching_to(terminal: u32) -> Self {
        Self {
            switches_to: terminal,
            asked: Rc::default(),
        }
    }

    /// The switches asked so far.
    pub(crate) fn asked(&self) -> Vec<u32> {
        self.asked.borrow().clone()
    }
}

impl Console for Recording {
    fn switch_to(&mut self, number: u32) -> Result<(), Errno> {
        self.asked.borrow_mut().push(number);
        if number == self.switches_to {
            Ok(())
        } else {
            Err(Errno::PERM)
        }
    }
}
