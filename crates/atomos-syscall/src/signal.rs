// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! rustix has no signalfd(2). calloop 0.14.5 made these calls through nix for
//! its source of signals; atomos-event-loop, which adopts calloop, makes them
//! here (decision 0149).
//!
//! Signals read from a descriptor instead of caught by a handler: the
//! calling thread's signal mask, `pthread_sigmask(3)`, and `signalfd(2)`.
//!
//! A signal blocked in every thread of a process stays pending until it is
//! read from a signalfd; its default action -- ending the process, for
//! `SIGTERM` -- never runs. A thread made after the mask was changed
//! inherits it, so a program blocks them before it starts any.

use std::os::fd::{AsFd, OwnedFd};

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use bitflags::bitflags;

use crate::raw;

/// A set of signals, `sigset_t`: what a mask blocks, what a signalfd reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SignalSet {
    /// Bit `n - 1` for signal `n`, as the kernel's own `sigset_t` holds them.
    members: u64,
}

impl SignalSet {
    /// No signal.
    #[must_use]
    pub const fn empty() -> Self {
        Self { members: 0 }
    }

    /// Every signal a set can hold: 1 to 64 but 32 and 33, which the C
    /// library keeps for its own threads (as `sigfillset(3)` fills it).
    #[must_use]
    pub const fn every() -> Self {
        Self {
            members: !(0b11 << 31),
        }
    }

    /// The set with `signal` in it besides.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] for a number `sigaddset(3)` refuses: none outside 1
    /// to 64, and neither 32 nor 33, which the C library keeps for its own
    /// threads' cancellation and credentials.
    pub fn with(self, signal: Signal) -> Result<Self, Errno> {
        let bit = Self::bit(signal).ok_or(Errno::INVAL)?;
        Ok(Self {
            members: self.members | bit,
        })
    }

    /// Whether `signal` is in it: never, for a number it cannot hold.
    #[must_use]
    pub fn contains(self, signal: Signal) -> bool {
        Self::bit(signal).is_some_and(|bit| self.members & bit != 0)
    }

    /// The signals in it that are not in `other`.
    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self {
            members: self.members & !other.members,
        }
    }

    /// The signals in it, by their numbers, lowest first.
    fn numbers(self) -> impl Iterator<Item = i32> {
        (1..=64)
            .zip(0..u64::BITS)
            .filter(move |&(_, bit)| self.members & (1 << bit) != 0)
            .map(|(number, _)| number)
    }

    /// The set as the C library holds it.
    pub(crate) fn raw(self) -> Result<libc::sigset_t, Errno> {
        raw::signal::sigset(self.numbers())
    }

    /// The set the C library holds as `set`: each number a set can hold,
    /// asked of it (`sigismember(3)`).
    fn of_raw(set: &libc::sigset_t) -> Result<Self, Errno> {
        (1..=64)
            .filter_map(|number| Self::bit(Signal::from_raw(number)).map(|bit| (number, bit)))
            .try_fold(Self::empty(), |held, (number, bit)| {
                Ok(if raw::signal::is_member(set, number)? {
                    Self {
                        members: held.members | bit,
                    }
                } else {
                    held
                })
            })
    }

    /// The bit of `signal`, where the C library lets a set hold it:
    /// [`Signal::from_raw`] takes any number the kernel says.
    const fn bit(signal: Signal) -> Option<u64> {
        match signal.as_raw() {
            // Bit `number - 1`: the top bit turned `number` places on,
            // which brings signal 1's round to bit nought.
            number @ (1..=31 | 34..=64) => {
                Some(1_u64.rotate_right(1).rotate_left(number.unsigned_abs()))
            }
            _ => None,
        }
    }
}

/// What [`pthread_sigmask`] does with its set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Masking {
    /// `SIG_BLOCK`: the set's signals blocked besides those already.
    Block,
    /// `SIG_UNBLOCK`: the set's signals no longer blocked.
    Unblock,
}

bitflags! {
    /// `SFD_*` of signalfd(2): how the descriptor is made.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct SignalfdFlags: u32 {
        /// `SFD_NONBLOCK`: a read waits for nothing.
        const NONBLOCK = libc::SFD_NONBLOCK as u32;
        /// `SFD_CLOEXEC`: closed when the process executes a program.
        const CLOEXEC = libc::SFD_CLOEXEC as u32;
    }
}

/// `pthread_sigmask(3)`: the calling thread's signal mask changed by `set`,
/// as `how` says, and the mask it was before -- so that a caller can put
/// back exactly what it changed. Other threads keep theirs.
///
/// # Errors
///
/// What the C library answered: none for the two ways this takes.
pub fn pthread_sigmask(how: Masking, set: SignalSet) -> Result<SignalSet, Errno> {
    let how = match how {
        Masking::Block => libc::SIG_BLOCK,
        Masking::Unblock => libc::SIG_UNBLOCK,
    };
    SignalSet::of_raw(&raw::signal::pthread_sigmask(how, &set.raw()?)?)
}

/// `signalfd(2)`: a new descriptor the signals of `set` are read from,
/// readable while one of them is pending.
///
/// # Errors
///
/// What the kernel answered: `EMFILE` where the process has as many
/// descriptors as it may.
pub fn signalfd(set: SignalSet, flags: SignalfdFlags) -> Result<OwnedFd, Errno> {
    raw::signal::signalfd(&set.raw()?, flags.bits().cast_signed())
}

/// One pending signal read from a signalfd (`struct signalfd_siginfo`), and
/// taken off the pending ones.
///
/// # Errors
///
/// What the kernel answered: [`Errno::AGAIN`] where none is pending and
/// the descriptor does not wait, [`Errno::INVAL`] for a descriptor that is
/// no signalfd.
pub fn signalfd_read(signalfd: impl AsFd) -> Result<Signal, Errno> {
    let information = raw::signal::signalfd_read(signalfd.as_fd())?;
    let number = i32::try_from(information.ssi_signo).map_err(|_| Errno::INVAL)?;
    Ok(Signal::from_raw(number))
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Signal;

    use super::{Masking, SignalSet, SignalfdFlags};

    #[test]
    fn a_set_holds_what_was_put_in_it() {
        let set = SignalSet::empty()
            .with(Signal::TERM)
            .and_then(|set| set.with(Signal::INT))
            .expect("signals");
        assert!(set.contains(Signal::TERM));
        assert!(set.contains(Signal::INT));
        assert!(!set.contains(Signal::KILL));
        assert_eq!(
            set.numbers().collect::<Vec<_>>(),
            [libc::SIGINT, libc::SIGTERM]
        );
        assert_eq!(SignalSet::default(), SignalSet::empty());
        assert_eq!(SignalSet::empty().numbers().count(), 0);
    }

    /// Verifies: REQ-SYSCALL-125, M24.63 (the starter's set of signals at their default).
    /// Technique: boundary -- the first and last numbers, the two the C
    /// library keeps. Oracle: signal(7) and nptl(7): signals 1 to 64, of
    /// which glibc keeps 32 and 33 for its threads; the C library's set
    /// read back member by member.
    #[test]
    fn every_signal_is_every_one_the_c_library_lets_a_set_hold() {
        let every = SignalSet::every();
        assert_eq!(
            every.numbers().collect::<Vec<_>>(),
            (1..=31).chain(34..=64).collect::<Vec<_>>()
        );
        assert!(every.contains(Signal::HUP) && every.contains(Signal::from_raw(64)));
        assert!(!every.contains(Signal::from_raw(32)) && !every.contains(Signal::from_raw(33)));
        assert_eq!(SignalSet::of_raw(&every.raw().expect("a set")), Ok(every));
        assert_eq!(every.without(every), SignalSet::empty());
    }

    /// Verifies: decision 0149 §3 (the mask restored exactly: the signals a
    /// block added). Technique: partition, a set less a larger one, a
    /// smaller one and an empty one. Oracle: specification, set difference.
    #[test]
    fn a_set_less_another_holds_what_the_other_does_not() {
        let both = SignalSet::empty()
            .with(Signal::TERM)
            .and_then(|set| set.with(Signal::INT))
            .expect("signals");
        let term = SignalSet::empty().with(Signal::TERM).expect("a signal");
        assert_eq!(
            both.without(term),
            SignalSet::empty().with(Signal::INT).expect("a signal")
        );
        assert_eq!(term.without(both), SignalSet::empty());
        assert_eq!(both.without(SignalSet::empty()), both);
    }

    /// Verifies: decision 0149 §3. Technique: state-transition. Oracle:
    /// observation, the kernel's own word of the thread's mask.
    ///
    /// The mask is this test thread's own: no other thread's changes.
    #[test]
    fn each_change_of_the_mask_returns_the_mask_before_it_whole() {
        let blocked = || {
            let status =
                std::fs::read_to_string("/proc/thread-self/status").expect("the kernel's /proc");
            let mask = status
                .lines()
                .find_map(|line| line.strip_prefix("SigBlk:"))
                .expect("the blocked signals");
            u64::from_str_radix(mask.trim(), 16).expect("a hexadecimal mask")
        };
        // The lowest and the highest a set holds.
        let ends = SignalSet::empty()
            .with(Signal::from_raw(1))
            .and_then(|set| set.with(Signal::from_raw(64)))
            .expect("the ends");
        let usr1 = SignalSet::empty().with(Signal::USR1).expect("a signal");
        let first = super::pthread_sigmask(Masking::Block, SignalSet::empty()).expect("asked");
        assert_eq!(first.members, blocked());
        let before = super::pthread_sigmask(Masking::Block, ends).expect("blocked");
        assert_eq!(before, first);
        let between = super::pthread_sigmask(Masking::Block, usr1).expect("blocked");
        assert_eq!(between.members, first.members | ends.members);
        assert_eq!(blocked(), first.members | ends.members | usr1.members);
        let after = super::pthread_sigmask(Masking::Unblock, ends.without(first))
            .and_then(|_| super::pthread_sigmask(Masking::Unblock, usr1.without(first)))
            .expect("unblocked");
        assert_eq!(after.members, first.members | usr1.members);
        assert_eq!(blocked(), first.members);
    }

    #[test]
    fn a_number_no_signal_has_is_refused_and_never_held() {
        // The lowest and the highest a set holds, and either side of them --
        // and the two the C library keeps for itself, which its sigaddset(3)
        // refuses as well.
        let ends = SignalSet::empty()
            .with(Signal::from_raw(1))
            .and_then(|set| set.with(Signal::from_raw(64)))
            .expect("the ends");
        assert_eq!(ends.numbers().collect::<Vec<_>>(), [1, 64]);
        for number in [0, -1, 32, 33, 65, i32::MIN, i32::MAX] {
            let signal = Signal::from_raw(number);
            assert_eq!(ends.with(signal), Err(Errno::INVAL), "{number}");
            assert!(!ends.contains(signal), "{number}");
        }
    }

    #[test]
    fn a_descriptor_that_is_no_signalfd_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let written = std::fs::File::create(directory.path().join("empty")).expect("a file");
        // One not open for reading is the kernel's refusal.
        assert_eq!(super::signalfd_read(&written), Err(Errno::BADF));
        // A short read -- nought bytes of a whole record -- is refused.
        let read = std::fs::File::open(directory.path().join("empty")).expect("opened");
        assert_eq!(super::signalfd_read(&read), Err(Errno::INVAL));
    }

    #[test]
    fn the_constants_and_the_record_are_the_kernel_s() {
        use linux_raw_sys::general as kernel;
        assert_eq!(libc::SIG_BLOCK.cast_unsigned(), kernel::SIG_BLOCK);
        assert_eq!(libc::SIG_UNBLOCK.cast_unsigned(), kernel::SIG_UNBLOCK);
        // `<linux/signalfd.h>` defines them as the open flags they are.
        assert_eq!(SignalfdFlags::NONBLOCK.bits(), kernel::O_NONBLOCK);
        assert_eq!(SignalfdFlags::CLOEXEC.bits(), kernel::O_CLOEXEC);
        // signalfd(2): each record is 128 bytes, the signal's number first.
        assert_eq!(size_of::<libc::signalfd_siginfo>(), 128);
        assert_eq!(std::mem::offset_of!(libc::signalfd_siginfo, ssi_signo), 0);
    }
}
