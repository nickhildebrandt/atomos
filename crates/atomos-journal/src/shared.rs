// SPDX-License-Identifier: Apache-2.0

//! A program's journal, shared by its threads: each entry said whole
//! through one [`Shared::say`] (§5d rule 27), with its priority, the line
//! that said it and the program's name before its text -- to the process's
//! journal ([`crate::Process`]), whose [`limit`](crate::limit) holds each
//! line, or to a test's stream, which takes the entries as `<N>` text.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use crate::entry::Entry;
use crate::{Journal, Priority};

/// Where a program's entries go, shared by its threads.
#[derive(Clone)]
pub struct Shared {
    /// The program's name, said before every entry's text.
    program: &'static str,
    /// The process's journal, or a test's stream.
    out: Arc<Mutex<Box<dyn Journal + Send>>>,
}

impl fmt::Debug for Shared {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Shared")
            .field("program", &self.program)
            .finish_non_exhaustive()
    }
}

impl Shared {
    /// The journal of `program` that says its entries to `journal`: the
    /// process's ([`crate::Process`]), or a test's stream.
    #[must_use]
    pub fn new(program: &'static str, journal: impl Journal + Send + 'static) -> Self {
        Self {
            program,
            out: Arc::new(Mutex::new(Box::new(journal))),
        }
    }

    /// An entry of `priority`, said from the line that calls it:
    /// `<5>program: ...` where it is written as text.
    #[track_caller]
    pub fn say(&self, priority: Priority, text: impl fmt::Display) {
        let message = format!("{}: {text}", self.program);
        let entry = Entry::new(priority, &message);
        self.out
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record(&entry);
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex, PoisonError};

    use super::Shared;
    use crate::Priority;

    /// A stream whose bytes a test reads back.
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

    /// Verifies: §5d rule 27 (each entry is said whole, with its priority
    /// and the program's name, from every clone). Technique: a known
    /// answer.
    #[test]
    fn each_line_is_said_with_its_priority_and_the_program_s_name() {
        let kept = Kept::default();
        let journal = Shared::new("atomos-example", kept.clone());
        journal.say(Priority::Warning, "a cell was throttled");
        journal.clone().say(Priority::Info, 7);
        let mut flushed = kept.clone();
        flushed.flush().expect("flushed");
        assert_eq!(
            String::from_utf8(kept.0.lock().expect("kept").clone()).expect("text"),
            "<4>atomos-example: a cell was throttled\n<6>atomos-example: 7\n"
        );
        assert_eq!(
            format!("{journal:?}"),
            "Shared { program: \"atomos-example\", .. }"
        );
    }
}
