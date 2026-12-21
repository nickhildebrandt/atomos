// SPDX-License-Identifier: Apache-2.0

//! The service's journal: its standard error, which journald reads, shared
//! by the threads that answer its connections; each line said whole, with
//! its priority, through [`Journal::say`] (§5d rule 27).
//!
//! What it says of a fetch names the cell and never a position a caller
//! gave: the cell's centre is all of a place the service knows past the
//! call that asked.

use std::fmt;
use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};

use atomos_journal::Priority;

/// Where the service's lines go.
#[derive(Clone)]
pub struct Journal(Arc<Mutex<Box<dyn Write + Send>>>);

impl fmt::Debug for Journal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Journal")
    }
}

impl Journal {
    /// A journal that writes to `writer`: the program's standard error.
    #[must_use]
    pub fn new(writer: impl Write + Send + 'static) -> Self {
        Self(Arc::new(Mutex::new(Box::new(writer))))
    }

    /// A line of `priority`: `<4>atomos-forecasts: ...`.
    pub fn say(&self, priority: Priority, text: impl fmt::Display) {
        let mut writer = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        // A journal that cannot be written to has nobody to tell.
        let _ = writeln!(writer, "{priority}atomos-forecasts: {text}");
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
