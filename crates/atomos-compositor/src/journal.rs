// SPDX-License-Identifier: GPL-3.0-or-later

//! A line for the journal, as every atomos program inside an image says one
//! (§5d rule 27): through atomos-journal's journal of the process, which
//! speaks journald's native protocol where the compositor's standard error
//! is journald's (decision 0256). The compositor's one place that writes
//! them.

use atomos_journal::Priority;

/// Says `text` to the journal at `priority`, through the process's journal
/// (decision 0256), from the line that calls it: each of its lines a line
/// of the journal's where it is written as text.
#[track_caller]
#[expect(
    clippy::disallowed_methods,
    reason = "free text of a program not yet converted to the journal's catalogue: a debt of ci/journal-unidentified.tsv (CONTRIBUTING.md §5d rule 27)"
)]
pub fn say(priority: Priority, text: &str) {
    atomos_journal::record(&atomos_journal::entry::Entry::unidentified(priority, text));
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;

    use super::say;

    #[test]
    fn a_line_is_said_through_the_process_s_journal() {
        // What the journal makes of it is atomos-journal's to prove; here,
        // it is said on the test's standard error, which the runner keeps,
        // and nothing fails.
        say(Priority::Info, "the compositor serves");
    }
}
