// SPDX-License-Identifier: Apache-2.0

//! The service's journal: the process's, through atomos-journal (decision
//! 0256), shared by the threads that answer its connections; each entry
//! said whole, with its priority and the line that said it, through
//! [`Journal::say`] (§5d rule 27), or handed as atomos-journal's
//! [`atomos_journal::Journal`] to a part of it that says its own lines
//! ([`atomos_journal::accepting::serve`]).
//!
//! What it says of a fetch names the cell and never a position a caller
//! gave: the cell's centre is all of a place the service knows past the
//! call that asked.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use atomos_journal::entry::Entry;
use atomos_journal::{Named, Priority};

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
        Self(Arc::new(Mutex::new(Box::new(Named {
            name: "atomos-forecasts: ",
            journal,
        }))))
    }

    /// An entry of `priority`, said from the line that calls it:
    /// `<4>atomos-forecasts: ...` where it is written as text.
    #[track_caller]
    pub fn say(&self, priority: Priority, text: impl fmt::Display) {
        let text = text.to_string();
        self.named(&Entry::new(priority, &text));
    }

    /// `entry` said with the program's name before its message, from the
    /// place it carries.
    fn named(&self, entry: &Entry<'_>) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record(entry);
    }
}

/// The service's journal handed to a part of atomos-journal: each entry
/// said as [`Journal::say`] says one, from the place the entry carries.
impl atomos_journal::Journal for Journal {
    fn record(&mut self, entry: &Entry<'_>) {
        self.named(entry);
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex, PoisonError};

    use atomos_journal::entry::Entry;
    use atomos_journal::{Priority, Recorded, Sending};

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

    /// The service's journal handed as atomos-journal's says an entry with
    /// the program's name, at its priority, from the line that made it.
    #[test]
    fn an_entry_handed_on_is_said_with_the_program_s_name_from_its_own_line() {
        let (sent, heard) = std::sync::mpsc::channel::<Recorded>();
        let mut journal = Journal::new(Sending(sent));
        let entry = Entry::new(Priority::Warning, "its socket: accepting again");
        atomos_journal::Journal::record(&mut journal, &entry);
        let said = heard.try_recv().expect("said");
        assert_eq!(said.text, "atomos-forecasts: its socket: accepting again");
        assert_eq!(said.priority, Priority::Warning);
        assert_eq!(said.line, Some(entry.location.line()));
    }
}
