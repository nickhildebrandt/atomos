// SPDX-License-Identifier: Apache-2.0

//! A line for the journal, as every atomos program inside an image says one
//! (§5d rule 27): `<N>` and the text on standard error, which the journal
//! reads with its priority wherever the session started the app. A failure
//! is said whole, with every cause under it (§5d rule 39).

use std::fmt::Write as _;
use std::io::Write;

use atomos_journal::Priority;

/// Says `text` to the journal at `priority`, a line of its own for each of
/// its lines. Where standard error is gone, there is nobody to tell.
#[expect(
    clippy::disallowed_methods,
    reason = "its journal line goes to standard error, which the unit that runs it reads: the one place it speaks (CONTRIBUTING.md §6b, §5d rule 27)"
)]
pub fn say(priority: Priority, text: &str) {
    let _ = written(&mut std::io::stderr().lock(), priority, text);
}

/// Writes `text` to `out` as the journal's lines at `priority`.
fn written(out: &mut impl Write, priority: Priority, text: &str) -> Result<(), std::io::Error> {
    out.write_all(lines(priority, text).as_bytes())
}

/// `text` as the journal's lines at `priority`: each of its lines prefixed.
fn lines(priority: Priority, text: &str) -> String {
    let mut lines = String::new();
    for part in text.lines() {
        let _ = writeln!(lines, "{priority}{part}");
    }
    lines
}

/// Says `error` to the journal at `priority`, after `what` failed: its
/// message and every cause under it.
pub fn failed(priority: Priority, what: &str, error: &dyn std::error::Error) {
    say(priority, &failure(what, error));
}

/// Says the error of `result` to the journal at `priority`, after `what`
/// failed ([`failed`]); a success says nothing. For a call whose failure the
/// app only reports -- a signal to the shell not sent on a connection gone
/// -- and that no test can make fail on a working machine.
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

    use super::{failed, failed_if, failure, lines, say, written};

    #[test]
    fn each_line_of_a_text_is_a_journal_line_of_its_priority() {
        assert_eq!(
            lines(Priority::Error, "the variables\ncould not be read"),
            format!("{0}the variables\n{0}could not be read\n", Priority::Error)
        );
        assert_eq!(lines(Priority::Notice, ""), "");
        let mut out = Vec::new();
        written(&mut out, Priority::Info, "started\nand ready")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            String::from_utf8_lossy(&out),
            format!("{0}started\n{0}and ready\n", Priority::Info)
        );
    }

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
