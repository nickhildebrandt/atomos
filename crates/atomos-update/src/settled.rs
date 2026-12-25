// SPDX-License-Identifier: Apache-2.0

//! What the writer writes settled as it goes, and reads back forgotten as
//! it goes (measurement 0240): a slot's partitions and the UKI it stages on
//! the ESP alike, so that a push holds a few mebibytes of the kernel's
//! cache rather than what it writes -- one way for every file it writes.

use std::io::Seek as _;
use std::os::unix::fs::FileExt as _;

/// A device the writer writes and reads back: a disk's or a partition's,
/// a file it stages on the ESP, or what a test stands in for one.
pub trait Device {
    /// `bytes` written at byte `at`.
    ///
    /// # Errors
    ///
    /// What the device said.
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error>;

    /// `bytes` filled from byte `at`.
    ///
    /// # Errors
    ///
    /// What the device said.
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error>;

    /// What was written on the disk, and what the kernel keeps in its cache
    /// of the `length` bytes from byte `at` -- `None`, to the end --
    /// dropped, so that what is read next is the disk's, and a part written
    /// never holds more of the cache than [`SETTLED_EVERY`].
    ///
    /// # Errors
    ///
    /// What the device said.
    fn settled(&self, at: u64, length: Option<u64>) -> Result<(), std::io::Error>;

    /// What the kernel keeps in its cache of the `length` bytes read from
    /// byte `at` dropped: read back once, they are read no more.
    ///
    /// # Errors
    ///
    /// What the device said.
    fn forgotten(&self, at: u64, length: u64) -> Result<(), std::io::Error>;

    /// How many bytes it holds.
    ///
    /// # Errors
    ///
    /// What the device said.
    fn length(&self) -> Result<u64, std::io::Error>;
}

impl Device for std::fs::File {
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
        self.write_all_at(bytes, at)
    }

    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        self.read_exact_at(bytes, at)
    }

    fn settled(&self, at: u64, length: Option<u64>) -> Result<(), std::io::Error> {
        self.sync_all()?;
        atomos_syscall::fs::fadvise(self, at, length, atomos_syscall::fs::Advice::DontNeed)
            .map_err(Into::into)
    }

    fn forgotten(&self, at: u64, length: u64) -> Result<(), std::io::Error> {
        atomos_syscall::fs::fadvise(self, at, Some(length), atomos_syscall::fs::Advice::DontNeed)
            .map_err(Into::into)
    }

    fn length(&self) -> Result<u64, std::io::Error> {
        // A block device's metadata says no length; its end does.
        let mut file = self;
        file.seek(std::io::SeekFrom::End(0))
    }
}

/// How much of a part the writer writes, or reads back, before it settles
/// it and drops it from the kernel's cache ([`Device::settled`],
/// [`Device::forgotten`]): 8 MiB, a few seconds of a slow line and a
/// fraction of a second of a disk, so that a push holds a few mebibytes of
/// the cache rather than the part it writes (measurement 0240).
pub const SETTLED_EVERY: u64 = 8 << 20;

/// What is written onto a device from its start, settled a piece of
/// [`SETTLED_EVERY`] at a time as it comes.
pub struct Settling<'a> {
    device: &'a dyn Device,
    unsettled: u64,
}

/// Where writing a device settled failed: its bytes stored, or settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Storing what came.
    Writing,
    /// Settling what was stored.
    Settling,
}

impl std::fmt::Debug for Settling<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Settling")
            .field("unsettled", &self.unsettled)
            .finish_non_exhaustive()
    }
}

impl Step {
    /// The step, as an error names what failed: `writing`, `settling`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Writing => "writing",
            Self::Settling => "settling",
        }
    }
}

impl<'a> Settling<'a> {
    /// Nothing written onto `device` yet.
    #[must_use]
    pub fn of(device: &'a dyn Device) -> Self {
        Self {
            device,
            unsettled: 0,
        }
    }

    /// `bytes` stored at byte `at`, and all not settled before them
    /// settled once it is [`SETTLED_EVERY`] or more.
    ///
    /// # Errors
    ///
    /// The step that failed, and what the device said.
    pub fn store(&mut self, bytes: &[u8], at: u64) -> Result<(), (Step, std::io::Error)> {
        self.device
            .store(bytes, at)
            .map_err(|error| (Step::Writing, error))?;
        let end = at.saturating_add(bytes.len() as u64);
        if end.saturating_sub(self.unsettled) >= SETTLED_EVERY {
            self.device
                .settled(self.unsettled, Some(end - self.unsettled))
                .map_err(|error| (Step::Settling, error))?;
            self.unsettled = end;
        }
        Ok(())
    }

    /// The rest settled, to the device's end: everything written is on
    /// the disk, and none of it in the cache.
    ///
    /// # Errors
    ///
    /// What the device said.
    pub fn finished(self) -> Result<(), std::io::Error> {
        self.device.settled(self.unsettled, None)
    }
}

/// The bytes of `device` from byte `from` to byte `to` read back from the
/// disk a mebibyte at a time, each handed to `each`, and forgotten a piece
/// of [`SETTLED_EVERY`] at a time and at their end: read once, never held
/// whole in the cache. A part read back whole is read from its start; one
/// taken up past what a push cut short left, from there
/// ([`crate::prefix`]).
///
/// # Errors
///
/// What the device said.
pub fn read_back(
    device: &dyn Device,
    (from, to): (u64, u64),
    mut each: impl FnMut(&[u8]),
) -> Result<(), std::io::Error> {
    let mut buffer = vec![0u8; 1 << 20];
    let (mut at, mut unforgotten) = (from, from);
    while at < to {
        let length = buffer
            .len()
            .min(usize::try_from(to - at).unwrap_or(usize::MAX));
        let piece = &mut buffer[..length];
        device.load(piece, at)?;
        each(piece);
        at += length as u64;
        if at - unforgotten >= SETTLED_EVERY || at == to {
            device.forgotten(unforgotten, at - unforgotten)?;
            unforgotten = at;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::{Device, SETTLED_EVERY, Settling, Step, read_back};

    /// A device in memory that keeps what the kernel would hold of it in
    /// its cache: the bytes stored and not settled, those loaded and not
    /// forgotten -- each at its most -- and every call it was made.
    #[derive(Default)]
    struct Kept {
        bytes: RefCell<Vec<u8>>,
        unsettled: Cell<u64>,
        unforgotten: Cell<u64>,
        most: Cell<(u64, u64)>,
        refused: Option<Step>,
    }

    impl Device for Kept {
        fn store(&self, bytes: &[u8], at: u64) -> std::io::Result<()> {
            if self.refused == Some(Step::Writing) {
                return Err(std::io::Error::other("full"));
            }
            let at = usize::try_from(at).expect("small");
            let mut kept = self.bytes.borrow_mut();
            let length = kept.len().max(at + bytes.len());
            kept.resize(length, 0);
            kept[at..at + bytes.len()].copy_from_slice(bytes);
            self.unsettled
                .set(self.unsettled.get() + bytes.len() as u64);
            let (unsettled, unforgotten) = self.most.get();
            self.most
                .set((unsettled.max(self.unsettled.get()), unforgotten));
            Ok(())
        }

        fn load(&self, bytes: &mut [u8], at: u64) -> std::io::Result<()> {
            let at = usize::try_from(at).expect("small");
            bytes.copy_from_slice(&self.bytes.borrow()[at..at + bytes.len()]);
            self.unforgotten
                .set(self.unforgotten.get() + bytes.len() as u64);
            let (unsettled, unforgotten) = self.most.get();
            self.most
                .set((unsettled, unforgotten.max(self.unforgotten.get())));
            Ok(())
        }

        fn settled(&self, _: u64, _: Option<u64>) -> std::io::Result<()> {
            if self.refused == Some(Step::Settling) {
                return Err(std::io::Error::other("gone"));
            }
            self.unsettled.set(0);
            Ok(())
        }

        fn forgotten(&self, _: u64, length: u64) -> std::io::Result<()> {
            self.unforgotten
                .set(self.unforgotten.get().saturating_sub(length));
            Ok(())
        }

        fn length(&self) -> std::io::Result<u64> {
            Ok(self.bytes.borrow().len() as u64)
        }
    }

    /// Requirement: measurement 0240 -- what the writer writes and reads
    /// back, a slot's part or the UKI it stages, is never held whole in the
    /// kernel's cache: a piece of [`SETTLED_EVERY`] at the most, and none
    /// once it is done. Technique: boundary values -- two and a half
    /// pieces, handed a mebibyte at a time. Oracle: what the device counts
    /// as stored and not settled, loaded and not forgotten.
    #[test]
    fn what_is_written_and_read_back_is_held_a_piece_at_a_time_never_whole() {
        let piece = usize::try_from(SETTLED_EVERY).expect("small");
        let written: Vec<u8> = (0..piece * 5 / 2)
            .map(|n| u8::try_from(n % 251).expect("below 251"))
            .collect();
        let device = Kept::default();
        let mut settling = Settling::of(&device);
        for (n, bytes) in written.chunks(1 << 20).enumerate() {
            settling.store(bytes, (n << 20) as u64).expect("stored");
        }
        assert_eq!(
            format!("{settling:?}"),
            format!("Settling {{ unsettled: {}, .. }}", 2 * SETTLED_EVERY)
        );
        settling.finished().expect("settled");
        let mut back = Vec::new();
        read_back(&device, (0, written.len() as u64), |bytes| {
            back.extend_from_slice(bytes);
        })
        .expect("read back");
        assert_eq!(back, written);
        assert_eq!(device.length().expect("its length"), written.len() as u64);
        assert_eq!(device.most.get(), (SETTLED_EVERY, SETTLED_EVERY));
        assert_eq!((device.unsettled.get(), device.unforgotten.get()), (0, 0));
    }

    /// Requirement: a device that refuses a write or a settling says which
    /// step it refused. Technique: error guessing, one refusal each.
    /// Oracle: the step and the device's word.
    #[test]
    fn a_refusal_is_said_with_the_step_it_refused() {
        for step in [Step::Writing, Step::Settling] {
            let device = Kept {
                refused: Some(step),
                ..Kept::default()
            };
            let mut settling = Settling::of(&device);
            let bytes = vec![1u8; usize::try_from(SETTLED_EVERY).expect("small")];
            let (said, error) = settling.store(&bytes, 0).expect_err("refused");
            assert_eq!(said, step);
            assert_eq!(
                (said.word(), error.to_string().as_str()),
                match step {
                    Step::Writing => ("writing", "full"),
                    Step::Settling => ("settling", "gone"),
                }
            );
        }
        let device = Kept {
            refused: Some(Step::Settling),
            ..Kept::default()
        };
        assert_eq!(
            Settling::of(&device)
                .finished()
                .expect_err("refused")
                .to_string(),
            "gone"
        );
    }
}
