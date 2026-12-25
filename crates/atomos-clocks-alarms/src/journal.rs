// SPDX-License-Identifier: GPL-3.0-or-later

//! A line for the journal, as every atomos program inside an image says one
//! (§5d rule 27): through atomos-journal's journal of the process, which
//! speaks journald's native protocol where the service's standard error is
//! journald's (decision 0256). A failure is said whole, with every cause
//! under it (§5d rule 39).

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

/// Says `error` to the journal at `priority`, after `what` failed: its
/// message and every cause under it.
#[track_caller]
pub fn failed(priority: Priority, what: &str, error: &dyn std::error::Error) {
    say(priority, &format!("{what}: {}", atomos_error::said(error)));
}

/// Says the error of `result` to the journal at `priority`, after `what`
/// failed ([`failed`]); a success says nothing. For a call whose failure the
/// service only reports -- a signal not sent, an object not withdrawn -- and
/// that no test can make fail on a working machine.
#[track_caller]
pub fn failed_if<E: std::error::Error>(result: Result<(), E>, priority: Priority, what: &str) {
    if let Err(error) = result {
        failed(priority, what, &error);
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;

    use super::{failed, failed_if, say};

    #[test]
    fn a_line_and_a_failure_are_said_through_the_process_s_journal() {
        // The two say through the function held above, on the test's
        // standard error, which the runner keeps.
        say(Priority::Info, "started");
        failed(
            Priority::Warning,
            "the alarms could not be kept",
            &std::io::Error::other("the disk is full"),
        );
        failed_if(
            Ok::<(), std::io::Error>(()),
            Priority::Warning,
            "nothing failed",
        );
        failed_if(
            Err(std::io::Error::other("the bus is gone")),
            Priority::Warning,
            "the change could not be said",
        );
    }
}
