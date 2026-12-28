// SPDX-License-Identifier: Apache-2.0

//! What a display keeps where it is made to keep rather than show
//! ([`crate::Output::kept`]): the lines of status it would have written to
//! standard error, and the answers its command would have written to
//! standard output, each in the order written, for whoever made it to read.
//!
//! A test that runs a command's work in its own process hands that work a
//! display of this kind, so that what the work says -- a fixture's failure
//! among it -- reaches the test and never the test program's own standard
//! error or output, which libtest does not capture and which the CI's job
//! log holds whole: a red said there by a fixture is read as the job's own
//! (archreview-r69 R69-7).

use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};

/// Bytes written, kept in the order written: every clone keeps into the
/// same place.
#[derive(Debug, Clone, Default)]
pub(crate) struct Buffer(Arc<Mutex<Vec<u8>>>);

impl Buffer {
    /// Everything written so far.
    pub(crate) fn bytes(&self) -> Vec<u8> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// `bytes` kept after what is kept already.
    pub(crate) fn append(&self, bytes: &[u8]) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
    }
}

impl Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.append(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What a display made by [`crate::Output::kept`] kept: cheap to clone,
/// every clone reading the same.
#[derive(Debug, Clone)]
pub struct Kept {
    /// The lines of status, as standard error would have had them.
    pub(crate) status: Buffer,
    /// The answers, as standard output would have had them.
    pub(crate) answers: Buffer,
}

impl Kept {
    /// Nothing kept yet: what a display keeps into ([`crate::Output::kept`]).
    pub(crate) fn new() -> Self {
        Self {
            status: Buffer::default(),
            answers: Buffer::default(),
        }
    }

    /// Every line of status the display showed, in order: what standard
    /// error would have held, nothing drawn and no colour. Bytes that are
    /// no UTF-8 -- a relayed program's -- are shown as U+FFFD.
    #[must_use]
    pub fn status(&self) -> String {
        String::from_utf8_lossy(&self.status.bytes()).into_owned()
    }

    /// Everything the command answered, in order: what standard output
    /// would have held, its summary among it, as a file has it. Bytes that
    /// are no UTF-8 are shown as U+FFFD.
    #[must_use]
    pub fn answered(&self) -> String {
        String::from_utf8_lossy(&self.answers.bytes()).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::{Buffer, Kept};

    #[test]
    fn every_clone_keeps_into_one_place_in_the_order_written() {
        let kept = Kept::new();
        let mut status = kept.status.clone();
        status.write_all(b"first\n").expect("kept");
        kept.clone().status.append(b"second\n");
        status.flush().expect("flushed");
        kept.answers.clone().append(b"an answer\n");
        assert_eq!(kept.status(), "first\nsecond\n");
        assert_eq!(kept.answered(), "an answer\n");
    }

    #[test]
    fn bytes_that_are_no_utf_8_are_read_as_the_replacement_character() {
        let kept = Kept::new();
        kept.status.append(b"a\xffb");
        kept.answers.append(b"\xfe");
        assert_eq!(kept.status(), "a\u{fffd}b");
        assert_eq!(kept.answered(), "\u{fffd}");
        assert_eq!(Buffer::default().bytes(), Vec::<u8>::new());
    }
}
