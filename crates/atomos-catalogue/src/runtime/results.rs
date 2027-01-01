// SPDX-License-Identifier: MIT OR Apache-2.0

//! How a service's last run ended, as systemd says it (its `Result`
//! property and `$SERVICE_RESULT`): each word with what it means, from
//! systemd 257's own table of them (`systemd.exec(5)`, "Defined
//! `$SERVICE_RESULT` values"), so that a person reads `exit-code` as what
//! it means with the word beside it ([`Meanings::of`]) -- the console's
//! `Failed with result 'exit-code'` among them. No verdict: what judges a
//! service is its unit's state, `unit-failed`'s check.

use super::{Meant, UNLISTED_MEANING};

/// A program's words for one thing it says, each with what it means: what
/// a person's text of the word is read from.
#[derive(Debug, PartialEq, Eq)]
pub struct Meanings {
    /// Who says the words, as a person names it beside a word: `systemd`.
    pub source: &'static str,
    /// Every word the source names, each with what it means, as the
    /// source's documentation defines it: a phrase, no full stop.
    pub words: &'static [(&'static str, &'static str)],
}

impl Meanings {
    /// `word` as a person reads it, with what it means; a word the list
    /// does not name is one atomos does not know, never guessed.
    #[must_use]
    pub fn of<'word>(&self, word: &'word str) -> Meant<'word> {
        Meant {
            source: self.source,
            meaning: self
                .words
                .iter()
                .find(|(named, _)| *named == word)
                .map_or(UNLISTED_MEANING, |(_, meaning)| meaning),
            word,
        }
    }
}

/// systemd's results of a service's run.
pub static SERVICE_RESULTS: Meanings = Meanings {
    source: "systemd",
    words: &[
        ("success", "it ran and ended cleanly"),
        (
            "protocol",
            "it did not take the steps its unit's `Type=` makes the service manager \
             wait for",
        ),
        (
            "timeout",
            "one of its steps took longer than its time allows",
        ),
        (
            "exit-code",
            "its process exited with an error, an exit code other than nought",
        ),
        (
            "signal",
            "its process was ended by a signal, without dumping core",
        ),
        (
            "core-dump",
            "its process crashed: it ended on a signal and dumped core",
        ),
        (
            "watchdog",
            "it stopped answering its watchdog within its deadline",
        ),
        (
            "exec-condition",
            "it did not run: its `ExecCondition=` said no",
        ),
        (
            "oom-kill",
            "the kernel killed its process for want of memory",
        ),
        (
            "start-limit-hit",
            "it was started more often than its start limit allows, and is not started \
             again",
        ),
        ("resources", "a system operation it needed failed"),
    ],
};
