// SPDX-License-Identifier: Apache-2.0

//! How a wait for what a machine says ends without it: QEMU ended, the
//! machine halted, or the wait's patience was spent
//! ([`atomos_qemu::launch::Unsaid`]) -- and what a test that waited fails
//! saying.

use atomos_qemu::serial::plain;

/// How many of a machine's last lines a wait that ended without its own
/// shows: where the boot stood when it was given up on, enough to see
/// what it last did, few enough to read in a test's failure.
const LAST_LINES: usize = 40;

/// How a wait for a machine's serial line ended without what it waited for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cut {
    /// Its patience was spent: how, in the measure it was given in
    /// ([`atomos_qemu::launch::Spent`]).
    Patience(String),
    /// QEMU ended, and nothing more was coming.
    Ended,
    /// The machine halted, `reboot: System halted`, and nothing more was
    /// coming.
    Halted,
}

impl Cut {
    /// How the wait ended, as a failure says it after what it waited for.
    #[must_use]
    pub fn said(&self) -> String {
        match self {
            Self::Patience(spent) => format!("within its patience ({spent})"),
            Self::Ended => "before QEMU ended".to_owned(),
            Self::Halted => "before it halted".to_owned(),
        }
    }
}

impl From<atomos_qemu::launch::Unsaid> for Cut {
    /// How a watch of the machine ended without what it looked for.
    fn from(unsaid: atomos_qemu::launch::Unsaid) -> Self {
        match unsaid {
            atomos_qemu::launch::Unsaid::Ended(_) => Self::Ended,
            atomos_qemu::launch::Unsaid::Halted => Self::Halted,
            atomos_qemu::launch::Unsaid::Spent(spent) => Self::Patience(spent.to_string()),
        }
    }
}

/// A wait for a machine's serial line that ended without what it waited
/// for ([`super::Machine::try_waiting_for`]): how it ended, and all the
/// machine said by then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unheard {
    /// How the wait ended.
    pub cut: Cut,
    /// All the machine said by then, the line it is in the middle of
    /// included.
    pub said: String,
}

impl Unheard {
    /// What a test that waited for `awaited` fails saying: what it waited
    /// for, how the wait ended, and the machine's last lines, which is
    /// where its boot stood.
    #[must_use]
    pub fn told(&self, awaited: &str) -> String {
        let ended = self.cut.said();
        let plain = plain(&self.said);
        let lines: Vec<&str> = plain.lines().collect();
        let last = &lines[lines.len().saturating_sub(LAST_LINES)..];
        format!(
            "the machine did not say {awaited} {ended}; the last {} of its {} lines:\n{}",
            last.len(),
            lines.len(),
            last.join("\n")
        )
    }
}
