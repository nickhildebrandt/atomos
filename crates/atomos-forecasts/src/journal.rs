// SPDX-License-Identifier: Apache-2.0

//! The service's journal: the process's, through atomos-journal (decision
//! 0256), shared by the threads that answer its connections; each entry
//! said whole, with its priority and the line that said it, through
//! [`Journal::say`] (§5d rule 27).
//!
//! What it says of a fetch names the cell and never a position a caller
//! gave: the cell's centre is all of a place the service knows past the
//! call that asked.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use atomos_journal::Priority;
use atomos_journal::entry::Entry;

/// Where the service's entries go.
#[derive(Clone)]
pub struct Journal(Arc<Mutex<Box<dyn atomos_journal::Journal + Send>>>);

impl fmt::Debug for Journal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Journal")
    }
}

impl Journal {
    /// A journal that says its entries to `journal`: the process's
    /// ([`atomos_journal::Process`]), or a test's stream, which takes them
    /// as text.
    #[must_use]
    pub fn new(journal: impl atomos_journal::Journal + Send + 'static) -> Self {
        Self(Arc::new(Mutex::new(Box::new(journal))))
    }

    /// An entry of `priority`, said from the line that calls it:
    /// `<4>atomos-forecasts: ...` where it is written as text.
    #[track_caller]
    #[expect(
        clippy::disallowed_methods,
        reason = "free text of a program not yet converted to the journal's catalogue: a debt of ci/journal-unidentified.tsv (CONTRIBUTING.md §5d rule 27)"
    )]
    pub fn say(&self, priority: Priority, text: impl fmt::Display) {
        let message = format!("atomos-forecasts: {text}");
        let entry = Entry::unidentified(priority, &message);
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record(&entry);
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex, PoisonError};

    use atomos_journal::Priority;

    use super::Journal;

    /// A writer whose bytes a test reads back.
    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u8>>>);

    impl Write for Kept {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn each_line_is_said_with_its_priority_and_the_program_s_name() {
        let kept = Kept::default();
        let journal = Journal::new(kept.clone());
        journal.say(Priority::Warning, "a cell was throttled");
        journal.clone().say(Priority::Info, 7);
        let mut flushed = kept.clone();
        flushed.flush().expect("flushed");
        assert_eq!(
            String::from_utf8(kept.0.lock().expect("kept").clone()).expect("text"),
            "<4>atomos-forecasts: a cell was throttled\n<6>atomos-forecasts: 7\n"
        );
        assert_eq!(format!("{journal:?}"), "Journal");
    }
}
