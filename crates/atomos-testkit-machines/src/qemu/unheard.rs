// SPDX-License-Identifier: Apache-2.0

//! How a wait for what a machine says ends without it: QEMU ended, the
//! machine halted, or the wait's patience was spent -- and what a test
//! that waited fails saying.

use std::time::{Duration, Instant};

use super::{Said, plain};

/// What Linux says last when the machine halts rather than powers off --
/// `systemctl halt`, or a unit's `FailureAction=halt` -- after which nothing
/// more is said.
pub(super) const HALTED: &str = "reboot: System halted";

/// How a wait for the serial line ends without what it waited for, where it
/// ends now: QEMU `ended`, after which nothing more is said; the machine
/// halted -- `whole`, its whole lines, hold [`HALTED`] -- which says
/// nothing more while QEMU goes on running it, its kernel's last line an
/// end as QEMU's own is; or the `deadline`, `patience` after the wait
/// began, passed. None while it goes on.
pub(super) fn cut_short(
    ended: bool,
    whole: &str,
    deadline: Instant,
    patience: Duration,
) -> Option<Cut> {
    if ended {
        Some(Cut::Ended)
    } else if whole.contains(HALTED) {
        Some(Cut::Halted)
    } else if Instant::now() > deadline {
        Some(Cut::Patience(patience))
    } else {
        None
    }
}

/// How many of a machine's last lines a wait that ended without its own
/// shows: where the boot stood when it was given up on, enough to see
/// what it last did, few enough to read in a test's failure.
const LAST_LINES: usize = 40;

/// How a wait for a machine's serial line ended without what it waited for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    /// Its patience was spent.
    Patience(Duration),
    /// QEMU ended, and nothing more was coming.
    Ended,
    /// The machine halted, `reboot: System halted`, and nothing more was
    /// coming.
    Halted,
}

/// A wait for a machine's serial line that ended without what it waited
/// for ([`super::Machine::try_waiting_for`]): how it ended, and all the
/// machine said by then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unheard {
    /// How the wait ended.
    pub cut: Cut,
    /// All the machine said by then: its console, the line it is in the
    /// middle of included, and its daemon's transcript.
    pub said: Said,
}

impl Unheard {
    /// What a test that waited for `awaited` fails saying: what it waited
    /// for, how the wait ended, and the machine's last lines, which is
    /// where its boot stood -- and its daemon's last lines, as its
    /// transcript holds them, where it said any.
    #[must_use]
    pub fn told(&self, awaited: &str) -> String {
        let ended = match self.cut {
            Cut::Patience(patience) => format!("within {patience:?}"),
            Cut::Ended => "before QEMU ended".to_owned(),
            Cut::Halted => "before it halted".to_owned(),
        };
        let plain = plain(self.said.console());
        let lines: Vec<&str> = plain.lines().collect();
        let last = &lines[lines.len().saturating_sub(LAST_LINES)..];
        let daemon: Vec<&str> = self.said.transcript().lines().collect();
        let transcribed = if daemon.is_empty() {
            String::new()
        } else {
            let last = &daemon[daemon.len().saturating_sub(LAST_LINES)..];
            format!(
                "\nthe last {} of its daemon's {} lines, as its transcript holds them:\n{}",
                last.len(),
                daemon.len(),
                last.join("\n")
            )
        };
        format!(
            "the machine did not say {awaited} {ended}; the last {} of its {} lines:\n{}{transcribed}",
            last.len(),
            lines.len(),
            last.join("\n")
        )
    }
}
