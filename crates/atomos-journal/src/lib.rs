// SPDX-License-Identifier: Apache-2.0

//! A line for the journal: its [`Priority`], named as `sd-daemon(3)` names
//! the prefixes a program writes before a line on its standard error, and an
//! error [`said`] with every cause under it.
//!
//! ## Why it is a crate of its own
//!
//! Each program inside an image writes its lines through one function of its
//! own, `say(Priority, ...)` (§5d rule 27) -- `atomos-init` into the kernel's
//! log, `atomos-keyring` and `atomos-dyndns` on their standard error, which
//! journald reads -- and they share the priorities, which were digits written
//! into each line by hand. An error becomes such a line, or a build report's
//! text, the same way on both sides of §5: no crate both sides may reach held
//! it, so this one does (§5d rule 28). It depends on nothing, and writes
//! nothing itself but what a service tells systemd: [`notify`], of the same
//! `sd-daemon(3)`.

//!
//! A serving loop's failures to accept are said the same way in every
//! program that serves a socket, and waited out the same way: [`accepting`].
//!
//! The journal's files are read by one reader of their format, [`file`](mod@file):
//! the verifier of a sealed journal holds a file whole, and the shipper of a
//! machine's journal reads one journald is still writing, an object at a
//! time; both are held to the checks systemd makes before it trusts a byte.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod accepting;
pub mod file;
pub mod notify;

/// How much a line matters, as syslog and the journal count it: the prefix
/// `sd-daemon(3)` names, written before the line as `<N>`. The priorities a
/// program of atomos says; the others are added when one does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priority {
    /// `SD_CRIT`: something a person has to act on, now.
    Critical = 2,
    /// `SD_ERR`: something did not work.
    Error = 3,
    /// `SD_WARNING`: something did not work, and the program goes on without
    /// it.
    Warning = 4,
    /// `SD_NOTICE`: something worth knowing was done of the program's own
    /// accord.
    Notice = 5,
    /// `SD_INFO`: what was done.
    Info = 6,
}

impl Priority {
    /// The number syslog counts it by, from 0, the most urgent.
    #[must_use]
    pub fn level(self) -> u8 {
        self as u8
    }
}

impl std::fmt::Display for Priority {
    /// The prefix before a line: `<4>`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "<{}>", self.level())
    }
}

/// An error and every cause under it, as one line: for the places an error
/// stops being an error and becomes text -- a line for the journal, a
/// sandbox's refusal, a cache's complaint in the build report, a program's
/// last word, a test's failure. An error says its cause once, and in
/// `source()` when the cause is an error (§6), so its own message alone
/// leaves out why; this is the one way an error is shown whole (§5d rule
/// 39).
///
/// Each cause is said once. A layer of another crate's that writes its
/// source into its own message and returns it as `source()` too -- which
/// §6 forbids atomos's own -- would say it twice: a cause whose whole text
/// the layer directly above it holds is passed over, and the walk goes on
/// beneath it. Only that layer is asked: a short cause -- "gone", "timed
/// out" -- that a message further up happens to contain is still said.
#[must_use]
pub fn said(error: &dyn std::error::Error) -> String {
    let mut line = error.to_string();
    let mut above = line.clone();
    let mut cause = error.source();
    while let Some(next) = cause {
        let text = next.to_string();
        if !above.contains(&text) {
            line.push_str(": ");
            line.push_str(&text);
        }
        above = text;
        cause = next.source();
    }
    line
}

#[cfg(test)]
mod tests {
    use super::{Priority, said};

    #[derive(Debug, thiserror::Error)]
    #[error("the vault does not open")]
    struct Refused(#[source] std::io::Error);

    #[derive(Debug, thiserror::Error)]
    #[error("the keyring stopped")]
    struct Stopped(#[source] Refused);

    /// A layer as another crate may write one: its source in its message,
    /// and returned as `source()` too -- by hand, as §6 lets no error of
    /// atomos's own be written.
    #[derive(Debug)]
    struct Repeating(Refused);

    impl std::fmt::Display for Repeating {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "the store failed: {}", self.0)
        }
    }

    impl std::error::Error for Repeating {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    #[derive(Debug, thiserror::Error)]
    #[error("the build stopped")]
    struct Halted(#[source] Repeating);

    #[test]
    fn a_failure_is_said_with_each_cause_under_it_once() {
        let failure = Stopped(Refused(std::io::Error::other("the disk is gone")));
        assert_eq!(
            said(&failure),
            "the keyring stopped: the vault does not open: the disk is gone"
        );
        assert_eq!(said(&std::io::Error::other("alone")), "alone");
    }

    #[test]
    fn a_cause_a_message_already_says_is_not_said_again() {
        let failure = Halted(Repeating(Refused(std::io::Error::other(
            "the disk is gone",
        ))));
        assert_eq!(
            said(&failure),
            "the build stopped: the store failed: the vault does not open: the disk is gone"
        );
    }

    /// A layer that names where it failed, its path ending in a word its
    /// cause's message is.
    #[derive(Debug, thiserror::Error)]
    #[error("the cache at /var/cache/gone")]
    struct Placed(#[source] Refused);

    #[test]
    fn a_cause_a_layer_further_up_happens_to_contain_is_still_said() {
        let failure = Placed(Refused(std::io::Error::other("gone")));
        assert_eq!(
            said(&failure),
            "the cache at /var/cache/gone: the vault does not open: gone"
        );
    }

    #[test]
    fn an_operating_system_error_is_said_with_its_number() {
        let full = Refused(std::io::Error::from_raw_os_error(28));
        assert_eq!(
            said(&full),
            "the vault does not open: No space left on device (os error 28)"
        );
    }

    #[test]
    fn each_priority_is_the_prefix_sd_daemon_names() {
        let written: Vec<String> = [
            Priority::Critical,
            Priority::Error,
            Priority::Warning,
            Priority::Notice,
            Priority::Info,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(written, ["<2>", "<3>", "<4>", "<5>", "<6>"]);
        assert_eq!(Priority::Warning.level(), 4);
    }
}
