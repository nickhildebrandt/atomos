// SPDX-License-Identifier: GPL-3.0-or-later

//! A line for the journal, as every atomos program inside an image says one
//! (§5d rule 27): `<N>` and the text on standard error, which the journal
//! reads with its priority from the service's unit. A failure is said
//! whole, with every cause under it (§5d rule 39).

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
    let _ = std::io::stderr()
        .lock()
        .write_all(lines(priority, text).as_bytes());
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
    say(priority, &format!("{what}: {}", atomos_error::said(error)));
}

/// Says the error of `result` to the journal at `priority`, after `what`
/// failed ([`failed`]); a success says nothing. For a call whose failure the
/// service only reports -- a signal not sent, an object not withdrawn -- and
/// that no test can make fail on a working machine.
pub fn failed_if<E: std::error::Error>(result: Result<(), E>, priority: Priority, what: &str) {
    if let Err(error) = result {
        failed(priority, what, &error);
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;

    use super::{failed, failed_if, lines, say};

    #[test]
    fn each_line_of_a_text_is_a_journal_line_of_its_priority() {
        assert_eq!(
            lines(Priority::Error, "the alarms\ncould not be read"),
            format!("{0}the alarms\n{0}could not be read\n", Priority::Error)
        );
        assert_eq!(lines(Priority::Notice, ""), "");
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
