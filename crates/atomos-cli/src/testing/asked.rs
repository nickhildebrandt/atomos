// SPDX-License-Identifier: Apache-2.0

//! What a round, and a disturbance, ask a machine through (roadmap M3.175):
//! a machine whose daemon is asked on its line and answers on its own port
//! (docs/boot/testd.md, "Asked on its line", "Its answers on a port of
//! their own") -- one under QEMU ([`Running`]), or a test's stand-in.

use std::time::Duration;

use anyhow::Error;

use super::qemu::Running;

/// A machine whose daemon is asked on its line, as one under QEMU is
/// ([`Running`]): what a round, and a disturbance, ask it through, and what
/// its daemon answers on its own port, which they read.
pub(crate) trait Asked {
    /// Everything its daemon answered so far.
    fn answered(&self) -> String;

    /// Say `line` to its daemon.
    ///
    /// # Errors
    ///
    /// When it cannot be said.
    fn tell(&mut self, line: &str) -> Result<(), Error>;

    /// Wait, within `patience`, until `enough` is true of what its daemon
    /// answered, and what it answered.
    ///
    /// # Errors
    ///
    /// When it was not, in time.
    fn until(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        enough: &dyn Fn(&str) -> bool,
    ) -> Result<String, Error>;

    /// Say `line` to its daemon, and the first line it says after that
    /// `answered` recognises, within `patience`.
    ///
    /// # Errors
    ///
    /// When it cannot be said, or nothing was answered in time.
    fn told(
        &mut self,
        line: &str,
        patience: Duration,
        answered: &dyn Fn(&str) -> bool,
    ) -> Result<String, Error>;
}

/// A machine under QEMU, as a round asks it.
impl Asked for Running {
    fn answered(&self) -> String {
        Running::answered(self)
    }

    fn tell(&mut self, line: &str) -> Result<(), Error> {
        Running::tell(self, line)
    }

    fn until(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        enough: &dyn Fn(&str) -> bool,
    ) -> Result<String, Error> {
        Running::until_answered(self, waiting_for, patience, enough)
    }

    fn told(
        &mut self,
        line: &str,
        patience: Duration,
        answered: &dyn Fn(&str) -> bool,
    ) -> Result<String, Error> {
        Running::told(self, line, patience, answered)
    }
}
