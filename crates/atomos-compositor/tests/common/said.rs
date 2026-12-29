// SPDX-License-Identifier: GPL-3.0-or-later

//! The lines a part of the compositor said, as a test compares them: each
//! line's priority and text, the place of the source that made it left
//! out -- that place is the journal's to count by (decision 0256), and no
//! test of what was said asserts it.

use atomos_journal::Priority;
use atomos_journal::entry::Deferred;

/// Lines said ([`Deferred`]), read as a test compares them.
pub(crate) trait Parts {
    /// Each line's priority and text, in the order said.
    fn parts(self) -> Vec<(Priority, String)>;
}

impl Parts for Vec<Deferred> {
    fn parts(self) -> Vec<(Priority, String)> {
        self.into_iter()
            .map(|line| (line.priority, line.text))
            .collect()
    }
}
