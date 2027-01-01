// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/fr-process.c`, `src/fr-command.c`; ported to Rust as to
//! cancelling and progress alone, shared by a control, with limits an archive cannot make the
//! engine exceed.
//!
//! What bounds an operation: the cancel flag and progress a [`Control`]
//! shares between the thread that works and the window that waits, and the
//! [`Limits`] an archive cannot make the engine exceed (the rulebook, R4.6).
//!
//! Upstream bounded nothing: an archive of a million names or a name of a
//! megabyte was listed until memory ran out, and Stop killed the command it
//! had started, leaving its half-written files behind.

use std::io::{self, BufRead, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::Duration;

use atomos_archive::name::{Bounds, NAME_BYTES};
use atomos_confinement::parent::Cancel;

use crate::error::Error;
use crate::register::Register;

/// The cancel flag of one operation and how far it has come, shared between
/// the thread that runs it and the program that shows it.
#[derive(Debug, Default)]
pub struct Control {
    /// Whether the person stopped the operation: the cancel a wait for
    /// the archive's reader watches, so that Stop ends the reader at once
    /// (decision 0350).
    cancel: Cancel,
    /// The stop said to work that waits for it ([`Control::cancelled_within`]):
    /// a lock its look is made under, and the condition variable
    /// [`Control::cancel`] notifies once the cancel is set.
    stopping: (Mutex<()>, Condvar),
    /// Bytes done.
    done: AtomicU64,
    /// Bytes to do, where they are known.
    total: AtomicU64,
    /// Where the partial files the operation writes are recorded, so that
    /// a later start removes what a killed process left; none records
    /// nothing.
    register: Option<Register>,
}

impl Control {
    /// A control nobody has cancelled, with nothing done.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The control, its partial files recorded in `register`.
    #[must_use]
    pub fn recorded_in(mut self, register: Register) -> Self {
        self.register = Some(register);
        self
    }

    /// Where the operation's partial files are recorded, if anywhere.
    #[must_use]
    pub(crate) fn register(&self) -> Option<&Register> {
        self.register.as_ref()
    }

    /// Stops the operation at its next check, a wait for its reader at
    /// once, and wakes the work that waits for the stop.
    pub fn cancel(&self) {
        self.cancel.cancel();
        let (looking, stopped) = &self.stopping;
        // Taken once the cancel is set: a waiter looks under the lock, so it
        // either finds the cancel or is waiting already when it is notified.
        drop(looking.lock().unwrap_or_else(PoisonError::into_inner));
        stopped.notify_all();
    }

    /// Waits until the operation is stopped, `within` at most: for work
    /// that has nothing to do but wait, woken by [`Control::cancel`] rather
    /// than looking at the cancel again after a while. Whether it was
    /// stopped.
    #[must_use]
    pub fn cancelled_within(&self, within: Duration) -> bool {
        let (looking, stopped) = &self.stopping;
        drop(
            stopped
                .wait_timeout_while(
                    looking.lock().unwrap_or_else(PoisonError::into_inner),
                    within,
                    |()| !self.is_cancelled(),
                )
                .unwrap_or_else(PoisonError::into_inner),
        );
        self.is_cancelled()
    }

    /// Whether the operation was stopped.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// The cancel a wait for the reader watches.
    pub(crate) const fn cancelling(&self) -> &Cancel {
        &self.cancel
    }

    /// Nothing where the operation goes on.
    ///
    /// # Errors
    ///
    /// [`Error::Cancelled`] where it was stopped.
    pub fn checked(&self) -> Result<(), Error> {
        if self.is_cancelled() {
            return Err(Error::Cancelled);
        }
        Ok(())
    }

    /// Says how many bytes the operation will do, and that none are done.
    pub fn begin(&self, total: u64) {
        // Ordering: Relaxed -- enough for progress counters that are a statistic: only their
        // own values are read, by `progress` for display, and no other data is published
        // through them; no ordering would make the pair one atomic step anyway.
        self.total.store(total, Ordering::Relaxed);
        self.done.store(0, Ordering::Relaxed);
    }

    /// Counts `bytes` more done.
    pub fn advance(&self, bytes: u64) {
        // Ordering: Relaxed -- enough for a progress counter that is a statistic: the
        // read-modify-write loses no count, only its value is read, and it publishes no data.
        self.done.fetch_add(bytes, Ordering::Relaxed);
    }

    /// How far the operation has come: the bytes done, at most all, and
    /// all the bytes it does; nothing where its size is not known. The
    /// size is what the operation weighs in the progress of all the work
    /// shown together.
    #[must_use]
    pub fn progress(&self) -> Option<(u64, u64)> {
        // Ordering: Relaxed -- enough for reading the progress statistic of `begin` and
        // `advance` for display: no other data is read on the strength of it.
        let total = self.total.load(Ordering::Relaxed);
        if total == 0 {
            return None;
        }
        // Ordering: Relaxed -- as above: a statistic, clamped to the total, publishing nothing.
        Some((self.done.load(Ordering::Relaxed).min(total), total))
    }
}

/// What an archive cannot make the engine exceed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Entries listed.
    pub entries: usize,
    /// How long and how deep an entry's name may be, which every name is
    /// read within (`atomos_archive::name`).
    pub names: Bounds,
    /// Bytes of a symbolic link's target.
    pub link_bytes: usize,
}

impl Default for Limits {
    /// A million entries, and names, depths and links as long as Linux
    /// takes them: the bounds of every member's name
    /// (`atomos_archive::name`), and a link's target, a path too, as long
    /// as a name.
    fn default() -> Self {
        Self {
            entries: 1_000_000,
            names: Bounds::default(),
            link_bytes: NAME_BYTES,
        }
    }
}

/// The size of the pieces a file is read in where it is copied: the
/// buffer of its reader, and so the most written between two checks of
/// the cancel flag.
pub const PIECE: usize = 64 * 1024;

/// Copies `from` into `to` in the pieces `from` holds -- each written
/// from its buffer, copied nowhere on the way -- counting each on
/// `control` and stopping where it is cancelled, and at most `bound`
/// bytes: a stream that says more than its header did is damaged. Returns
/// the bytes copied.
///
/// # Errors
///
/// [`Error::Cancelled`] where the operation was stopped, and the error
/// `reading` or `writing` makes of a failure of either side.
pub(crate) fn copied(
    from: &mut dyn BufRead,
    to: &mut dyn Write,
    bound: Option<u64>,
    control: &Control,
    reading: &dyn Fn(io::Error) -> Error,
    writing: &dyn Fn(io::Error) -> Error,
) -> Result<u64, Error> {
    let mut copied: u64 = 0;
    loop {
        control.checked()?;
        let piece = match from.fill_buf() {
            Ok([]) => return Ok(copied),
            Ok(piece) => piece,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(reading(error)),
        };
        let read = piece.len();
        let read_bytes = u64::try_from(read).unwrap_or(u64::MAX);
        copied = copied.saturating_add(read_bytes);
        if bound.is_some_and(|bound| copied > bound) {
            return Err(reading(io::Error::new(
                io::ErrorKind::InvalidData,
                "the entry holds more data than its header says",
            )));
        }
        to.write_all(piece).map_err(writing)?;
        from.consume(read);
        control.advance(read_bytes);
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, BufRead, Read};
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::{Control, copied};
    use crate::error::Error;

    /// A reader interrupted once, then failing once, then giving `data`.
    struct Troubled {
        /// What goes wrong on the next reads, the last first.
        steps: Vec<io::ErrorKind>,
        /// What it gives once its troubles are over.
        data: &'static [u8],
    }

    impl Read for Troubled {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let count = self.fill_buf()?.len().min(buffer.len());
            buffer[..count].copy_from_slice(&self.data[..count]);
            self.consume(count);
            Ok(count)
        }
    }

    impl BufRead for Troubled {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            match self.steps.pop() {
                Some(kind) => Err(kind.into()),
                None => Ok(self.data),
            }
        }

        fn consume(&mut self, amount: usize) {
            self.data = &self.data[amount..];
        }
    }

    /// The error a failed read is said as in these tests.
    fn failed(source: io::Error) -> Error {
        Error::Damaged {
            path: std::path::PathBuf::from("test"),
            source,
        }
    }

    #[test]
    fn progress_is_the_bytes_done_of_what_was_expected() {
        let control = Control::new();
        assert_eq!(control.progress(), None);
        control.begin(200);
        control.advance(50);
        assert_eq!(control.progress(), Some((50, 200)));
        control.advance(500);
        assert_eq!(control.progress(), Some((200, 200)));
        assert!(control.checked().is_ok());
        control.cancel();
        assert!(matches!(control.checked(), Err(Error::Cancelled)));
    }

    /// State transition of the stop, oracle the contract of
    /// `Condvar::wait_timeout_while`: work that waits for the stop is not
    /// stopped while nobody stops it, and is told of a stop made while it
    /// waits, an answer's bound at most. Which comes first, the waiter's
    /// wait or the stop, is not fixed: the two threads leave a barrier
    /// together, and the waiter finds a stop made before its wait at once
    /// or is woken by one made during it -- both answer that it was
    /// stopped, the second by the notification alone. A stop made before
    /// any wait is found at once.
    #[test]
    fn work_waiting_for_the_stop_is_woken_by_it() {
        let control = Control::new();
        assert!(!control.cancelled_within(Duration::ZERO));
        let together = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| {
                together.wait();
                control.cancelled_within(Timeout::Answer.duration())
            });
            together.wait();
            control.cancel();
            assert!(
                waiting.join().unwrap_or_else(|_| panic!("the waiter")),
                "the waiter was not told of the stop within an answer's bound"
            );
        });
        assert!(control.cancelled_within(Duration::ZERO));
    }

    #[test]
    fn a_copy_reads_on_after_an_interruption_and_stops_at_a_failure() {
        let control = Control::new();
        let mut written = Vec::new();
        let mut reader = Troubled {
            steps: vec![io::ErrorKind::Interrupted],
            data: b"words",
        };
        let count = copied(
            &mut reader,
            &mut written,
            Some(5),
            &control,
            &failed,
            &failed,
        );
        assert!(matches!(count, Ok(5)), "{count:?}");
        assert_eq!(written, b"words");
        let mut broken = Troubled {
            steps: vec![io::ErrorKind::UnexpectedEof],
            data: b"",
        };
        let result = copied(&mut broken, &mut written, None, &control, &failed, &failed);
        assert!(matches!(result, Err(Error::Damaged { .. })), "{result:?}");
    }

    #[test]
    fn a_copy_of_more_than_its_bound_is_damaged() {
        let control = Control::new();
        let mut reader = Troubled {
            steps: Vec::new(),
            data: b"more than four",
        };
        let result = copied(
            &mut reader,
            &mut Vec::new(),
            Some(4),
            &control,
            &failed,
            &failed,
        );
        assert!(matches!(result, Err(Error::Damaged { .. })), "{result:?}");
    }
}
