// SPDX-License-Identifier: Apache-2.0

//! A line for the journal, as every atomos program inside an image says one
//! (§5d rule 27): through atomos-journal's journal of the process, which
//! speaks journald's native protocol where the app's standard error is
//! journald's, as the session starts it (decision 0256). A failure is said
//! whole, with every cause under it (§5d rule 39). What the libraries the
//! program links say through GLib's logging -- GLib's, GTK's, libadwaita's
//! -- reaches the same journal, through the one writer of [`library`].

pub mod library;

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
    say(priority, &failure(what, error));
}

/// Says the error of `result` to the journal at `priority`, after `what`
/// failed ([`failed`]); a success says nothing. For a call whose failure the
/// app only reports -- a signal to the shell not sent on a connection gone
/// -- and that no test can make fail on a working machine.
#[track_caller]
pub fn failed_if<T, E: std::error::Error>(result: Result<T, E>, priority: Priority, what: &str) {
    if let Err(error) = result {
        failed(priority, what, &error);
    }
}

/// What [`failed`] says: `what`, and the error with every cause under it
/// -- for a caller to hold what it says to the journal in a test.
#[must_use]
pub fn failure(what: &str, error: &dyn std::error::Error) -> String {
    format!("{what}: {}", atomos_error::said(error))
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;

    use super::{failed, failed_if, failure, say};

    #[test]
    fn a_failure_is_said_with_its_cause() {
        #[derive(Debug, thiserror::Error)]
        #[error("the history could not be opened")]
        struct Unopened(#[source] std::io::Error);
        let error = Unopened(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no such file",
        ));
        assert_eq!(
            failure("the app could not start", &error),
            "the app could not start: the history could not be opened: no such file"
        );
        // The two say through the functions held above, on the test's
        // standard error, which the runner keeps.
        say(Priority::Info, "started");
        failed(Priority::Warning, "the app could not start", &error);
        failed_if(
            Ok::<bool, Unopened>(true),
            Priority::Warning,
            "nothing failed",
        );
        failed_if(
            Err::<bool, Unopened>(error),
            Priority::Warning,
            "the change could not be said",
        );
    }
}
