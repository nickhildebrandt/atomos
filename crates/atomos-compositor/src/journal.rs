// SPDX-License-Identifier: GPL-3.0-or-later

//! A line for the journal, as every atomos program inside an image says one
//! (§5d rule 27): `<N>` and the text on standard error, which the journal
//! reads with its priority from the unit that runs the compositor. The
//! compositor's one place that writes them.

use std::fmt::Write as _;
use std::io::Write as _;

use atomos_journal::Priority;

/// Says `text` to the journal at `priority`, a line of its own for each of
/// its lines. Where standard error is gone, there is nobody to tell.
#[expect(
    clippy::disallowed_methods,
    reason = "its journal line goes to standard error, which the unit that runs it reads: the one place it speaks (CONTRIBUTING.md §6b, §5d rule 27)"
)]
pub fn say(priority: Priority, text: &str) {
    let _written = std::io::stderr()
        .lock()
        .write_all(lines(priority, text).as_bytes());
}

/// `text` as the journal's lines at `priority`: each of its lines prefixed.
fn lines(priority: Priority, text: &str) -> String {
    let mut lines = String::new();
    for part in text.lines() {
        let _written = writeln!(lines, "{priority}{part}");
    }
    lines
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;

    use super::lines;

    #[test]
    fn each_line_of_a_text_is_a_journal_line_of_its_priority() {
        assert_eq!(
            lines(Priority::Error, "the device\ncould not be opened"),
            "<3>the device\n<3>could not be opened\n"
        );
        assert_eq!(lines(Priority::Info, ""), "");
    }
}
