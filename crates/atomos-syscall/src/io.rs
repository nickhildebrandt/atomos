// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `io` by Dan Gohman and the rustix
// contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! What is done with any descriptor: reading from it, duplicating it, its
//! flags, the descriptors systemd hands a service at its start, and a call
//! interrupted by a signal made again.

use std::os::fd::{AsFd, AsRawFd as _, OwnedFd};
// The claim's atomic is loom's where its model runs (CONTRIBUTING §7a
// rule 13), the standard library's everywhere else.
#[cfg(not(all(test, loom)))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, PoisonError};

use atomos_syscall_process::Errno;
use bitflags::bitflags;
#[cfg(all(test, loom))]
use loom::sync::atomic::AtomicBool;

use crate::raw;

bitflags! {
    /// `FD_*`: a descriptor's own flags, as distinct from its file's.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct FdFlags: u32 {
        /// `FD_CLOEXEC`: closed when the process executes a program.
        const CLOEXEC = libc::FD_CLOEXEC as u32;

        // A set the kernel hands back keeps the bits it set.
        const _ = !0;
    }
}

/// `read(2)`: up to `buffer`'s length read; how much was, nought at the
/// end.
///
/// # Errors
///
/// What the kernel answered: [`Errno::AGAIN`] where a descriptor that does
/// not wait has nothing, [`Errno::INTR`] where a signal came first.
pub fn read(file: impl AsFd, buffer: &mut [u8]) -> Result<usize, Errno> {
    raw::io::read(file.as_fd(), buffer)
}

/// `fcntl(F_DUPFD_CLOEXEC)`: a second descriptor of the same open file,
/// closed when the process executes a program.
///
/// # Errors
///
/// What the kernel answered.
pub fn dup(file: impl AsFd) -> Result<OwnedFd, Errno> {
    raw::io::dup(file.as_fd(), 0)
}

/// `fcntl(F_DUPFD_CLOEXEC)` from `slot` on: a second descriptor of the
/// same open file at exactly the number `slot`, closed when the process
/// executes a program -- a descriptor placed where a program's seccomp
/// filter knows it by its number (roadmap M21.6). The kernel gives the
/// lowest free number from `slot` on and never replaces an open one, so
/// no two `OwnedFd`s are made of one number.
///
/// # Errors
///
/// [`Errno::BUSY`] where `slot` is open already -- the copy the kernel
/// made at a higher number is closed again --; [`Errno::INVAL`] for a
/// negative number or one past the process's limit; what else the kernel
/// answered.
pub fn dup_at_slot(file: impl AsFd, slot: i32) -> Result<OwnedFd, Errno> {
    if slot < 0 {
        return Err(Errno::INVAL);
    }
    let copy = raw::io::dup(file.as_fd(), slot)?;
    if copy.as_raw_fd() == slot {
        Ok(copy)
    } else {
        Err(Errno::BUSY)
    }
}

/// `fcntl(2)`'s command that asks a descriptor's own flags, as a seccomp
/// filter compares `fcntl`'s second argument with it: the one command a
/// confined program that must never copy a descriptor is allowed (roadmap
/// M21.6).
pub const F_GETFD: i32 = libc::F_GETFD;

/// `fcntl(F_GETFD)`: the descriptor's own flags.
///
/// # Errors
///
/// What the kernel answered.
pub fn fcntl_getfd(file: impl AsFd) -> Result<FdFlags, Errno> {
    raw::io::fcntl_getfd(file.as_fd()).map(|flags| FdFlags::from_bits_retain(flags.cast_unsigned()))
}

/// `fcntl(F_SETFD)`: the descriptor's own flags set to `flags` -- its
/// `FD_CLOEXEC` cleared for a program the process starts to inherit it, and
/// set again.
///
/// # Errors
///
/// What the kernel answered.
pub fn fcntl_setfd(file: impl AsFd, flags: FdFlags) -> Result<(), Errno> {
    raw::io::fcntl_setfd(file.as_fd(), flags.bits().cast_signed())
}

/// The first descriptor systemd hands a service (`SD_LISTEN_FDS_START`).
pub const INHERITED_START: i32 = 3;

/// Whether the process has taken its inherited descriptors.
#[cfg(not(all(test, loom)))]
static INHERITED_TAKEN: Claim = Claim(AtomicBool::new(false));
#[cfg(all(test, loom))]
loom::lazy_static! {
    static ref INHERITED_TAKEN: Claim = Claim(AtomicBool::new(false));
}

/// A claim one caller holds: taken once, and given back where what it was
/// taken for could not be done, so that a later call may take it.
///
/// Taking it acquires and giving it back releases, so that what a caller
/// did before it gave the claim back happens before whatever the next
/// caller that takes it does.
#[derive(Debug)]
struct Claim(AtomicBool);

impl Claim {
    /// Takes the claim: whether nobody held it.
    fn take(&self) -> bool {
        self.0
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Gives the claim back, what its holder did published with it.
    fn give_back(&self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Held while inherited numbers are checked and marked close-on-exec, by
/// [`take_inherited`] and [`take_inherited_number`] alike: a number found
/// not close-on-exec is marked before any other call looks at it, so that
/// no two calls own one.
static MARKING: Mutex<()> = Mutex::new(());

/// The `count` descriptors systemd handed the service at its start, from
/// [`INHERITED_START`] on, as `sd_listen_fds(3)` hands them -- the sockets
/// of its `.socket` units, and what it kept for the service in its file
/// descriptor store --, each owned and closed when the process executes a
/// program from then on. The caller reads `LISTEN_PID`, `LISTEN_FDS` and
/// `LISTEN_FDNAMES` itself, and passes the count they name.
///
/// **Why it is safe to call.** A number becomes an owned descriptor here
/// only where nothing else of the process can own it: it is open (`F_GETFD`
/// answers) and not close-on-exec. Every descriptor this crate makes, and
/// every one the standard library makes, is close-on-exec from its first
/// moment, so one that is not came in across the `execve` that started the
/// program -- systemd clears the flag on what it hands over. The numbers
/// are taken once a process: a static guard answers a second call
/// [`Errno::BUSY`], so no two `OwnedFd`s are ever made of one. What is left,
/// said plainly: a descriptor made without `FD_CLOEXEC` by foreign code in
/// the process -- a C library, another crate's `unsafe` -- at a number
/// from 3 on, before this call, would be taken as inherited; atomos's
/// programs call this first, before any such code runs.
///
/// # Errors
///
/// [`Errno::BUSY`] for a second call, and for a number that is
/// close-on-exec, which the process made itself; [`Errno::BADF`] for one
/// that is not open; [`Errno::INVAL`] for a count no descriptor number
/// reaches. Nothing is taken where one fails, and the call may be made
/// again.
pub fn take_inherited(count: usize) -> Result<Vec<OwnedFd>, Errno> {
    taken(count, |number, flags| {
        raw::io::fcntl_setfd_number(number, flags.bits().cast_signed())
    })
}

/// [`take_inherited`], each number's flags set by `mark`: every number
/// checked, then every one marked close-on-exec, and owned only once all
/// are -- one that cannot be marked gives the flag back to those before it
/// and the guard back to the process, so that nothing is taken.
fn taken(
    count: usize,
    mark: impl Fn(i32, FdFlags) -> Result<(), Errno>,
) -> Result<Vec<OwnedFd>, Errno> {
    if !INHERITED_TAKEN.take() {
        return Err(Errno::BUSY);
    }
    let marking = MARKING.lock().unwrap_or_else(PoisonError::into_inner);
    let numbers = i32::try_from(count)
        .ok()
        .and_then(|count| INHERITED_START.checked_add(count))
        .map(|end| INHERITED_START..end)
        .ok_or(Errno::INVAL);
    let marked = numbers
        .and_then(|numbers| {
            for number in numbers.clone() {
                let flags =
                    FdFlags::from_bits_retain(raw::io::fcntl_getfd_number(number)?.cast_unsigned());
                if flags.contains(FdFlags::CLOEXEC) {
                    return Err(Errno::BUSY);
                }
            }
            Ok(numbers)
        })
        .and_then(|numbers| {
            for number in numbers.clone() {
                if let Err(error) = mark(number, FdFlags::CLOEXEC) {
                    // Where giving the flag back fails too, that answer
                    // is the one that says what is left.
                    let given_back = (numbers.start..number)
                        .try_for_each(|earlier| mark(earlier, FdFlags::empty()));
                    return given_back.and(Err(error));
                }
            }
            Ok(numbers)
        });
    drop(marking);
    match marked {
        Ok(numbers) => Ok(numbers.map(raw::io::inherited).collect()),
        Err(error) => {
            INHERITED_TAKEN.give_back();
            Err(error)
        }
    }
}

/// The one descriptor a program was handed by its number, as the process
/// that started it names it in the environment -- `WAYLAND_SOCKET`, the
/// connection a compositor makes for a client it starts (R22.34) --, owned
/// and closed when the process executes a program from then on.
///
/// **Why it is safe to call.** As for [`take_inherited`]: the number is
/// open and not close-on-exec, so no descriptor this crate or the standard
/// library made, which are close-on-exec from their first moment. It is
/// marked close-on-exec before it is owned, and the check and the mark are
/// made under the lock [`take_inherited`] marks under: a second call for the
/// number, or [`take_inherited`] reaching it, finds it close-on-exec and is
/// refused, so no two `OwnedFd`s are ever made of one. A standard stream is
/// never taken: it is the process's already. What is left is
/// [`take_inherited`]'s: a descriptor foreign code made without
/// `FD_CLOEXEC` would be taken as handed.
///
/// # Errors
///
/// [`Errno::INVAL`] for a negative number or a standard stream's;
/// [`Errno::BADF`] for one that is not open; [`Errno::BUSY`] for one that is
/// close-on-exec, which the process made or took already. Nothing is taken
/// where one fails.
pub fn take_inherited_number(number: i32) -> Result<OwnedFd, Errno> {
    if number <= libc::STDERR_FILENO {
        return Err(Errno::INVAL);
    }
    let marking = MARKING.lock().unwrap_or_else(PoisonError::into_inner);
    let flags = FdFlags::from_bits_retain(raw::io::fcntl_getfd_number(number)?.cast_unsigned());
    if flags.contains(FdFlags::CLOEXEC) {
        return Err(Errno::BUSY);
    }
    raw::io::fcntl_setfd_number(number, (flags | FdFlags::CLOEXEC).bits().cast_signed())?;
    drop(marking);
    Ok(raw::io::inherited(number))
}

/// `call` made again for as long as a signal interrupts it ([`Errno::INTR`]).
///
/// # Errors
///
/// What `call` answered otherwise.
pub fn retry_on_intr<T>(mut call: impl FnMut() -> Result<T, Errno>) -> Result<T, Errno> {
    loop {
        match call() {
            Err(Errno::INTR) => {}
            answered => return answered,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};

    use atomos_syscall_process::Errno;

    use super::FdFlags;

    #[test]
    fn a_read_takes_what_is_there_and_nought_at_the_end() {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"written").expect("written");
        let mut buffer = [0_u8; 4];
        assert_eq!(super::read(&reader, &mut buffer), Ok(4));
        assert_eq!(&buffer, b"writ");
        assert_eq!(super::read(&reader, &mut buffer), Ok(3));
        drop(writer);
        assert_eq!(super::read(&reader, &mut buffer), Ok(0));
        // A descriptor open for writing alone cannot be read.
        let (_reader, writer) = std::io::pipe().expect("a pipe");
        assert_eq!(super::read(&writer, &mut buffer), Err(Errno::BADF));
    }

    /// The descriptor borrowed for `dup` is open and written through after the
    /// call, and the copy the kernel returns is a number of its own, owned by
    /// one `OwnedFd` and close-on-exec.
    ///
    /// Verifies: SC-2, SC-5
    #[test]
    fn a_copy_is_another_number_for_the_same_file_and_closed_on_exec() {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let copy = super::dup(&writer).expect("copied");
        assert_ne!(copy.as_raw_fd(), writer.as_raw_fd());
        assert!(
            super::fcntl_getfd(&copy)
                .expect("its flags")
                .contains(FdFlags::CLOEXEC)
        );
        let mut copy = std::fs::File::from(copy);
        copy.write_all(b"c").expect("written");
        writer.write_all(b"w").expect("written");
        let mut buffer = [0_u8; 2];
        assert_eq!(super::read(&reader, &mut buffer), Ok(2));
        assert_eq!(&buffer, b"cw");
    }

    /// Verifies: SC-2, SC-5. Technique: partition, boundary. Oracle: specification.
    ///
    /// A copy placed at a slot is at that number, of the same file; a slot
    /// that is open is refused and left as it was, and a negative one
    /// refused before the kernel is asked.
    #[test]
    fn a_copy_is_placed_at_its_slot_and_an_open_slot_is_refused() {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        // A number far above what the test process has open.
        let slot = 900;
        let placed = super::dup_at_slot(&writer, slot).expect("placed");
        assert_eq!(placed.as_raw_fd(), slot);
        assert!(
            super::fcntl_getfd(&placed)
                .expect("its flags")
                .contains(FdFlags::CLOEXEC)
        );
        assert_eq!(
            super::dup_at_slot(&reader, slot).map(drop),
            Err(Errno::BUSY)
        );
        let mut placed = std::fs::File::from(placed);
        placed.write_all(b"p").expect("written");
        writer.write_all(b"w").expect("written");
        let mut buffer = [0_u8; 2];
        assert_eq!(super::read(&reader, &mut buffer), Ok(2));
        assert_eq!(&buffer, b"pw");
        assert_eq!(super::dup_at_slot(&reader, -1).map(drop), Err(Errno::INVAL));
    }

    /// In a forked child with nothing open above the standard streams:
    /// `files` made close-on-exec, as the process makes its own, then each
    /// put at 3, 4, ... without the flag, as systemd hands descriptors
    /// over; their copies, which the process made, returned.
    fn inherited_as_systemd_hands_them(files: usize) -> Vec<OwnedFd> {
        crate::raw::io::close_above_standard_streams();
        let made: Vec<std::fs::File> = (0..files)
            .map(|_| tempfile::tempfile().expect("a file"))
            .collect();
        let copies: Vec<OwnedFd> = made
            .iter()
            .map(|file| super::dup(file).expect("copied"))
            .collect();
        drop(made);
        for (number, copy) in (super::INHERITED_START..).zip(&copies) {
            crate::raw::io::place_inherited(copy.as_fd(), number);
        }
        copies
    }

    /// The descriptors systemd hands over are taken once, each owned by one
    /// `OwnedFd` and marked close-on-exec, and a second taking is refused.
    ///
    /// Verifies: SC-11
    #[test]
    fn the_descriptors_systemd_hands_over_are_taken_once_and_closed_on_exec() {
        // In a child of its own, which has the guard to itself.
        let status = crate::raw::process::forked(|| {
            let copies = inherited_as_systemd_hands_them(2);
            let inode = |file: &OwnedFd| crate::fs::fstat(file).map(|stat| stat.st_ino);
            super::take_inherited(2).is_ok_and(|taken| {
                taken.len() == 2
                    && taken.iter().all(|descriptor| {
                        super::fcntl_getfd(descriptor)
                            .is_ok_and(|flags| flags.contains(FdFlags::CLOEXEC))
                    })
                    && inode(&taken[0]) == inode(&copies[0])
                    && inode(&taken[1]) == inode(&copies[1])
                    && taken[0].as_raw_fd() == super::INHERITED_START
                    && super::take_inherited(0).map(drop) == Err(Errno::BUSY)
            })
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn a_descriptor_the_process_made_or_none_at_all_is_not_taken() {
        let status = crate::raw::process::forked(|| {
            // 3 inherited, 4 closed.
            drop(inherited_as_systemd_hands_them(1));
            let missing = super::take_inherited(2).map(drop) == Err(Errno::BADF);
            let unreachable = super::take_inherited(usize::MAX).map(drop) == Err(Errno::INVAL);
            // 4 the process's own, close-on-exec.
            let own = tempfile::tempfile().expect("a file");
            let refused = own.as_raw_fd() == super::INHERITED_START + 1
                && super::take_inherited(2).map(drop) == Err(Errno::BUSY);
            // Refusals take nothing: the one inherited is taken after.
            missing
                && unreachable
                && refused
                && super::take_inherited(1).is_ok_and(|taken| taken.len() == 1)
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn a_descriptor_that_cannot_be_marked_leaves_every_one_untaken() {
        let status = crate::raw::process::forked(|| {
            let copies = inherited_as_systemd_hands_them(2);
            // The second number cannot be marked close-on-exec.
            let refused = super::taken(2, |number, flags| {
                if number == super::INHERITED_START + 1 {
                    Err(Errno::BADF)
                } else {
                    crate::raw::io::fcntl_setfd_number(number, flags.bits().cast_signed())
                }
            })
            .map(drop)
                == Err(Errno::BADF);
            // The first is still open and not close-on-exec, owned by
            // nobody, and the call made again takes both.
            let untouched = crate::raw::io::fcntl_getfd_number(super::INHERITED_START) == Ok(0);
            refused
                && untouched
                && super::take_inherited(2).is_ok_and(|taken| {
                    taken.len() == 2 && taken[0].as_raw_fd() == super::INHERITED_START
                })
                && copies.len() == 2
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn a_descriptor_s_own_flags_are_set_and_read_back() {
        let file = tempfile::tempfile().expect("a file");
        assert_eq!(super::fcntl_getfd(&file), Ok(FdFlags::CLOEXEC));
        super::fcntl_setfd(&file, FdFlags::empty()).expect("cleared");
        assert_eq!(super::fcntl_getfd(&file), Ok(FdFlags::empty()));
        super::fcntl_setfd(&file, FdFlags::CLOEXEC).expect("set");
        assert_eq!(super::fcntl_getfd(&file), Ok(FdFlags::CLOEXEC));
    }

    /// A descriptor handed by its number is taken once and marked
    /// close-on-exec, and a number where nothing is open is answered `EBADF` by
    /// the kernel's own lookup.
    ///
    /// Verifies: SC-11, SC-16
    #[test]
    fn a_descriptor_handed_by_its_number_is_taken_once_and_closed_on_exec() {
        let status = crate::raw::process::forked(|| {
            // 3 handed as systemd hands it; a copy of the same file at 7,
            // as a compositor names its client's connection.
            let copies = inherited_as_systemd_hands_them(1);
            crate::raw::io::place_inherited(copies[0].as_fd(), 7);
            let inode = |file: &OwnedFd| crate::fs::fstat(file).map(|stat| stat.st_ino);
            let seventh = super::take_inherited_number(7).expect("taken");
            let taken = seventh.as_raw_fd() == 7
                && inode(&seventh) == inode(&copies[0])
                && super::fcntl_getfd(&seventh) == Ok(FdFlags::CLOEXEC)
                && super::take_inherited_number(7).map(drop) == Err(Errno::BUSY);
            // Taken by its number, the third is refused to systemd's count.
            let third = super::take_inherited_number(super::INHERITED_START).expect("taken");
            let once = super::take_inherited(1).map(drop) == Err(Errno::BUSY);
            let refused = super::take_inherited_number(libc::STDERR_FILENO).map(drop)
                == Err(Errno::INVAL)
                && super::take_inherited_number(-1).map(drop) == Err(Errno::INVAL)
                && super::take_inherited_number(9).map(drop) == Err(Errno::BADF)
                && super::take_inherited_number(copies[0].as_raw_fd()).map(drop)
                    == Err(Errno::BUSY);
            drop((seventh, third));
            taken && once && refused
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn a_call_a_signal_interrupts_is_made_again() {
        let mut calls = 0;
        let answered = super::retry_on_intr(|| {
            calls += 1;
            if calls < 3 {
                Err(Errno::INTR)
            } else {
                Ok(calls)
            }
        });
        assert_eq!(answered, Ok(3));
        assert_eq!(
            super::retry_on_intr(|| Err::<(), _>(Errno::BADF)),
            Err(Errno::BADF)
        );
    }

    /// The claim on the inherited descriptors under every interleaving loom
    /// explores of two callers, the first of which gives it back as a call
    /// that could not mark a number does (CONTRIBUTING §7a rule 13):
    /// compiled with `--cfg loom` alone, and run by the `loom` jobs of the
    /// `affected` and `mechanism` stages.
    #[cfg(loom)]
    mod interleavings {
        use loom::sync::Arc;
        use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use super::super::Claim;

        /// Verifies: REQ-SYSCALL-89. Technique: exhaustive. Oracle: invariant.
        #[test]
        fn a_claim_is_held_once_and_taken_again_only_once_given_back() {
            loom::model(|| {
                let claim = Arc::new(Claim(AtomicBool::new(false)));
                // What a holder changes, relaxed, as plain memory is, so that
                // the claim's own orderings alone order it.
                let marked = Arc::new(AtomicUsize::new(0));
                let holders = Arc::new(AtomicUsize::new(0));
                let callers: Vec<_> = [true, false]
                    .into_iter()
                    .map(|gives_back| {
                        let claim = Arc::clone(&claim);
                        let marked = Arc::clone(&marked);
                        let holders = Arc::clone(&holders);
                        loom::thread::spawn(move || {
                            if !claim.take() {
                                return 0;
                            }
                            let others = holders.fetch_add(1, Ordering::Relaxed);
                            assert_eq!(others, 0, "two callers hold the claim at once");
                            let seen = marked.load(Ordering::Relaxed);
                            marked.store(seen + 1, Ordering::Relaxed);
                            holders.fetch_sub(1, Ordering::Relaxed);
                            if gives_back {
                                claim.give_back();
                            }
                            1
                        })
                    })
                    .collect();
                let took: Vec<usize> = callers
                    .into_iter()
                    .map(|caller| {
                        caller
                            .join()
                            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                    })
                    .collect();
                let taken: usize = took.iter().sum();
                assert!(taken >= 1, "neither of two callers took the claim");
                assert_eq!(
                    marked.load(Ordering::Relaxed),
                    taken,
                    "a caller lost what the one before it did"
                );
                // Held at the end by the caller that keeps it, if it took
                // it, and free otherwise.
                assert_eq!(claim.take(), took[1] == 0, "the claim's end");
            });
        }
    }
}
