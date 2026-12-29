// SPDX-License-Identifier: GPL-3.0-or-later

//! The lines a part of the compositor said, as a test compares them: each
//! line's priority, the catalogue's message it is an instance of and its
//! text, the place of the source that made it left out -- that place is the
//! journal's to count by (decision 0256), and no test of what was said
//! asserts it.

use atomos_journal::Priority;
use atomos_journal::entry::Deferred;
use atomos_journal::message::Message;

/// A line said, as a test compares it: its priority, its message and its
/// text.
pub(crate) type Said = (Priority, &'static Message, String);

/// Lines said ([`Deferred`]), read as a test compares them.
pub(crate) trait Parts {
    /// Each line's priority, message and text, in the order said.
    fn parts(self) -> Vec<Said>;
}

impl Parts for Vec<Deferred> {
    fn parts(self) -> Vec<Said> {
        self.into_iter()
            .map(|line| (line.priority, line.identity, line.text))
            .collect()
    }
}
