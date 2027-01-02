// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/io/dup.rs`, `src/io/errno.rs`, `src/io/fcntl.rs`,
//! `src/io/read_write.rs`, `src/stdio.rs`; the descriptors systemd hands over,
//! taken safely, are atomos's own.
//!
//! What is done with any descriptor: reading from it, duplicating it, its
//! flags, the descriptors a process is handed at its start, and a call
//! interrupted by a signal made again.

use std::ffi::OsStr;
use std::ops::Range;
use std::os::fd::{AsFd, AsRawFd as _, OwnedFd};
use std::os::unix::fs::FileTypeExt as _;
use std::sync::atomic::{AtomicBool, Ordering};

use atomos_syscall_process::Errno;
use bitflags::bitflags;

use crate::fs::{FileType, OFlags};
use crate::raw;
use crate::raw::start::Recorded;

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

/// `fcntl(2)`'s command that copies a descriptor onto the lowest free
/// number from its third argument on, closed when the process executes a
/// program -- how the standard library's `try_clone` copies one --, as a
/// seccomp filter compares `fcntl`'s second argument with it: for a
/// confined program that copies the descriptors it was handed for its own
/// threads, and is allowed no other command.
pub const F_DUPFD_CLOEXEC: i32 = libc::F_DUPFD_CLOEXEC;

/// `fcntl(F_GETFD)`: the descriptor's own flags. Called outside this crate
/// by atomos-bus's and atomos-picture-loader's tests and by the unit tests
/// of atomos-testkit's `listening` module.
///
/// # Errors
///
/// What the kernel answered.
pub fn fcntl_getfd(file: impl AsFd) -> Result<FdFlags, Errno> {
    raw::io::fcntl_getfd(file.as_fd()).map(|flags| FdFlags::from_bits_retain(flags.cast_unsigned()))
}

/// `fcntl(F_SETFD)`: the descriptor's own flags set to `flags` -- its
/// `FD_CLOEXEC` cleared for a program the process starts to inherit it, and
/// set again. Called outside this crate by atomos-confinement's,
/// atomos-instance-listener's and atomos-settingsd's tests.
///
/// # Errors
///
/// What the kernel answered.
pub fn fcntl_setfd(file: impl AsFd, flags: FdFlags) -> Result<(), Errno> {
    raw::io::fcntl_setfd(file.as_fd(), flags.bits().cast_signed())
}

/// The first descriptor systemd hands a service (`SD_LISTEN_FDS_START`).
pub const INHERITED_START: i32 = 3;

/// The variable a program's parent counts the descriptors it hands the
/// program from [`INHERITED_START`] on by, for [`take_counted`]: atomos's
/// own hand-over, as `LISTEN_FDS` is systemd's, for a program whose parent
/// starts it with descriptors of several kinds -- a confined helper's
/// journal, its channel and its folders. It names no process, as no
/// variable [`take_inherited`] takes by does: the take removes it, so a
/// program started after it finds none.
pub const COUNTED: &str = raw::start::COUNTED;

/// What the record of a process's start takes of its environment: the
/// numbers a program may take as handed over, and whether more were handed
/// than the record holds.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Handed {
    /// The numbers recorded, in the order the environment named them.
    pub numbers: Vec<i32>,
    /// Whether the start handed more than the record holds, so that a
    /// number it does not hold is refused as unrecorded.
    pub overflowed: bool,
}

/// What the record of a process's start takes of `environment` -- its
/// variables, each `NAME=value` as the C library hands them -- for the
/// process `ours`, whose numbers `open` says are open and not
/// close-on-exec: each number a variable names from [`INHERITED_START`]
/// on, [`COUNTED`]'s count of them, and systemd's `LISTEN_FDS` where
/// `LISTEN_PID` is `ours`, each where it is open. The record's reading
/// alone, before `main` and without a descriptor looked at; its one caller
/// beside the crate's tests is the fuzz target `judge_handed_environment`,
/// which hands it raw bytes (CONTRIBUTING section 7, every outermost
/// reader fuzzed raw).
#[must_use]
pub fn handed_at_start<'a>(
    environment: impl IntoIterator<Item = &'a [u8]>,
    ours: i32,
    open: impl Fn(i32) -> bool,
) -> Handed {
    let (numbers, overflowed) = raw::start::noted(environment.into_iter(), ours, open);
    Handed {
        numbers,
        overflowed,
    }
}

/// What a descriptor a program's parent counted must be, as the program
/// says of each it takes ([`take_counted`]); any other is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A socket.
    Socket,
    /// A folder opened to be read: a directory, not a path alone
    /// (`O_PATH`), which nothing beneath can be listed through.
    Folder,
    /// A regular file opened as the access says, not a path alone.
    File(Access),
}

/// How a regular file a program takes must be open ([`Kind::File`]), or
/// how a descriptor's access mode says it is ([`Access::of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Access {
    /// For reading alone (`O_RDONLY`).
    Read,
    /// For writing alone (`O_WRONLY`).
    Write,
    /// For reading and writing (`O_RDWR`).
    ReadWrite,
}

impl Access {
    /// The access an open file's status flags `flags` hold
    /// ([`fcntl_getfl`](crate::fs::fcntl_getfl)), read from its access mode
    /// whole -- `O_ACCMODE`'s two bits, never one of them alone: none for
    /// the mode `3`, which open(2) takes for a file that is neither read
    /// nor written through the descriptor, though it was judged as if both
    /// were asked (`ioctl` alone, as some drivers use it). A path alone
    /// (`O_PATH`) has no access mode, and is none either.
    #[must_use]
    pub fn of(flags: OFlags) -> Option<Self> {
        if flags.contains(OFlags::PATH) {
            return None;
        }
        match flags & (OFlags::WRONLY | OFlags::RDWR) {
            OFlags::RDONLY => Some(Self::Read),
            OFlags::WRONLY => Some(Self::Write),
            OFlags::RDWR => Some(Self::ReadWrite),
            _ => None,
        }
    }
}

impl Kind {
    /// Whether `file`, the copy of descriptor `number`, is of this kind,
    /// as `fstat(2)` and its status flags say.
    fn held(self, file: &OwnedFd, number: i32) -> Result<(), Inheritance> {
        let found = crate::fs::fstat(file)
            .map(|status| FileType::from_raw_mode(status.st_mode))
            .map_err(called(number))?;
        let flags = crate::fs::fcntl_getfl(file).map_err(called(number))?;
        match self {
            Self::Socket if found != FileType::Socket => Err(Inheritance::NoSocket {
                variable: COUNTED,
                number,
            }),
            Self::Folder if found != FileType::Directory => Err(Inheritance::NoFolder { number }),
            Self::File(_) if found != FileType::RegularFile => Err(Inheritance::NoFile { number }),
            Self::Folder | Self::File(_) if flags.contains(OFlags::PATH) => {
                Err(Inheritance::PathAlone { number })
            }
            Self::File(access) if Access::of(flags) != Some(access) => {
                Err(Inheritance::Access { number, access })
            }
            Self::Socket | Self::Folder | Self::File(_) => Ok(()),
        }
    }
}

/// The variables of systemd's hand-over, `sd_listen_fds(3)`: the process
/// they are for, how many descriptors, and their names.
const SYSTEMD_VARIABLES: [&str; 3] = ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"];

/// The name `sd_listen_fds_with_names(3)` gives a descriptor where
/// `LISTEN_FDNAMES` names none.
const UNNAMED: &str = "unknown";

/// Whether the process has taken what it was handed.
static INHERITED_TAKEN: AtomicBool = AtomicBool::new(false);

/// What a process was handed at its start, taken by [`take_inherited`]
/// and held here alone: the descriptors systemd handed it, by their names,
/// and each one the process's parent named by its number in a variable of
/// the environment.
///
/// Every descriptor in it is owned, and closed when the process executes
/// a program. What the program does not take out is closed with it.
#[derive(Debug)]
pub struct Inherited {
    /// systemd's, in the order it handed them, each with its name.
    listening: Vec<(String, OwnedFd)>,
    /// The variables' own, each with the variable that named it.
    named: Vec<(&'static str, OwnedFd)>,
}

impl Inherited {
    /// The descriptors systemd handed the process -- the sockets of its
    /// `.socket` units and what it kept in its file descriptor store --,
    /// each with its name (`LISTEN_FDNAMES`, `unknown` where it names
    /// none), in the order it handed them; none where systemd handed this
    /// process none. Taken out: a second call has none.
    pub fn listening(&mut self) -> Vec<(String, OwnedFd)> {
        std::mem::take(&mut self.listening)
    }

    /// The one descriptor systemd handed the process, for a program its
    /// unit files hand exactly one socket; none where it handed none or
    /// more than one, which are then closed. Taken out, as by
    /// [`Inherited::listening`]: a second call has none.
    pub fn one_listening(&mut self) -> Option<OwnedFd> {
        let [(_, socket)] = <[(String, OwnedFd); 1]>::try_from(self.listening()).ok()?;
        Some(socket)
    }

    /// The socket `variable` named, where the process asked for it and was
    /// handed one; taken out: a second call has none.
    pub fn named(&mut self, variable: &str) -> Option<OwnedFd> {
        let at = self.named.iter().position(|(name, _)| *name == variable)?;
        Some(self.named.swap_remove(at).1)
    }
}

/// What systemd's variables say it handed a process (`sd_listen_fds(3)`),
/// read from their values alone: the reading [`take_inherited`] makes of
/// the process's own environment before it takes a descriptor, and which
/// the fuzz target `read_listen_fds` reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listened {
    /// How many descriptors, from [`INHERITED_START`] on.
    count: i32,
    /// `LISTEN_FDNAMES` as it was set, where it was.
    names: Option<String>,
}

impl Listened {
    /// How many descriptors systemd handed, from [`INHERITED_START`] on:
    /// nought where `LISTEN_PID` names another process or none, or no
    /// count is set.
    #[must_use]
    pub fn count(&self) -> i32 {
        self.count
    }

    /// The numbers handed, from [`INHERITED_START`] on: as many as
    /// [`Listened::count`], whose last a process's numbers reach, as
    /// [`Listened::read`] held it to.
    fn numbers(&self) -> Range<i32> {
        INHERITED_START..INHERITED_START.saturating_add(self.count)
    }

    /// `LISTEN_PID`'s, `LISTEN_FDS`'s and `LISTEN_FDNAMES`' values -- `pid`,
    /// `fds` and `names` -- read for the process whose ID is `ours`: a
    /// count only where `LISTEN_PID` names that process and `LISTEN_FDS` is
    /// set. The names are read apart, by [`Listened::names`], once the
    /// count is known to be handed.
    ///
    /// # Errors
    ///
    /// [`Inheritance::Number`] where `LISTEN_FDS` is no count of
    /// descriptors from [`INHERITED_START`] on that a process's numbers
    /// reach.
    pub fn read(
        pid: Option<&OsStr>,
        fds: Option<&OsStr>,
        names: Option<&OsStr>,
        ours: &str,
    ) -> Result<Self, Inheritance> {
        let names = names.map(|names| names.to_string_lossy().into_owned());
        let count = match fds {
            Some(fds) if pid.is_some_and(|pid| pid == ours) => count_in("LISTEN_FDS", fds)?.0,
            _ => 0,
        };
        Ok(Self { count, names })
    }

    /// Each descriptor's name, in the order systemd handed them:
    /// `LISTEN_FDNAMES`' parts, separated by `:`, or `unknown` for each
    /// where it is not set (`sd_listen_fds_with_names(3)`); none where none
    /// was handed, whatever `LISTEN_FDNAMES` says. A caller asks for them
    /// once the count is known to be handed -- [`take_inherited`] once the
    /// highest number is open --, since where no names are set one is made
    /// for each.
    ///
    /// # Errors
    ///
    /// [`Inheritance::Names`] where `LISTEN_FDNAMES` names another number
    /// of descriptors than the count.
    pub fn names(&self) -> Result<Vec<String>, Inheritance> {
        let count = usize::try_from(self.count).unwrap_or_default();
        if count == 0 {
            return Ok(Vec::new());
        }
        let names: Vec<String> = match &self.names {
            Some(names) => names.split(':').map(str::to_owned).collect(),
            None => std::iter::repeat_n(UNNAMED.to_owned(), count).collect(),
        };
        if names.len() != count {
            return Err(Inheritance::Names {
                names: names.len(),
                count,
            });
        }
        Ok(names)
    }
}

/// Why [`take_inherited`] or [`take_counted`] took nothing.
#[derive(Debug, thiserror::Error)]
pub enum Inheritance {
    /// The process took what it was handed already.
    #[error("the process took what it was handed already")]
    Taken,
    /// The process runs more threads than the one that asks: a thread
    /// could read the environment the call changes, or a library could
    /// have made a descriptor the call would take.
    #[error("the process runs {count} threads, and what it was handed is taken on its first alone")]
    Threads {
        /// How many it runs.
        count: usize,
    },
    /// The kernel could not say how many threads the process runs.
    #[error("the process's threads could not be counted from /proc/self/status")]
    Unknown(#[source] std::io::Error),
    /// `/proc/self/status` holds no count of threads.
    #[error("/proc/self/status says no count of threads")]
    Uncounted,
    /// A variable is no number of a descriptor above the standard streams,
    /// or `LISTEN_FDS` no count.
    #[error("{variable}={value:?} names no descriptor a process is handed")]
    Number {
        /// The variable.
        variable: &'static str,
        /// What it says.
        value: String,
    },
    /// `LISTEN_FDNAMES` names another number of descriptors than
    /// `LISTEN_FDS` counts.
    #[error("LISTEN_FDNAMES names {names} descriptors, and LISTEN_FDS counts {count}")]
    Names {
        /// How many it names.
        names: usize,
        /// How many `LISTEN_FDS` counts.
        count: usize,
    },
    /// Two variables, or a variable and systemd's count, name one number.
    #[error("descriptor {number} is named twice")]
    Twice {
        /// The number.
        number: i32,
    },
    /// A number is no open descriptor.
    #[error("descriptor {number} is not open")]
    Closed {
        /// The number.
        number: i32,
    },
    /// A number is a descriptor the process made itself: close-on-exec,
    /// which nothing handed across an `execve` is.
    #[error("descriptor {number} is close-on-exec: the process made it, nobody handed it")]
    Own {
        /// The number.
        number: i32,
    },
    /// A number is a descriptor the process was not handed at its start:
    /// not open then, close-on-exec then, or open now on another file --
    /// one made since, which no `execve` handed (SC-21).
    #[error("descriptor {number} is not the one open at the program's start: nobody handed it")]
    Unrecorded {
        /// The number.
        number: i32,
    },
    /// A number the record of the program's start does not hold, where the
    /// start handed more descriptors than the record holds.
    #[error("descriptor {number} is beyond the {capacity} the program's start was recorded with")]
    Overflowed {
        /// The number.
        number: i32,
        /// How many the record holds.
        capacity: usize,
    },
    /// A variable names a descriptor that is no socket, or [`COUNTED`]
    /// counts one the program takes as a socket.
    #[error("{variable} names descriptor {number}, which is no socket")]
    NoSocket {
        /// The variable.
        variable: &'static str,
        /// The number.
        number: i32,
    },
    /// [`COUNTED`] counts another number of descriptors than the program
    /// takes.
    #[error("ATOMOS_HANDED counts {count} descriptors, and the program takes {kinds}")]
    Count {
        /// How many it counts.
        count: i32,
        /// How many the program takes.
        kinds: usize,
    },
    /// A descriptor the program takes as a folder is no directory.
    #[error("descriptor {number} is no folder")]
    NoFolder {
        /// The number.
        number: i32,
    },
    /// A descriptor the program takes as a file is no regular file.
    #[error("descriptor {number} is no regular file")]
    NoFile {
        /// The number.
        number: i32,
    },
    /// A descriptor the program takes as a folder or a file is open as a
    /// path alone (`O_PATH`), through which it can be neither read nor
    /// written.
    #[error("descriptor {number} is open as a path alone (O_PATH)")]
    PathAlone {
        /// The number.
        number: i32,
    },
    /// A file the program takes is open otherwise than it takes it.
    #[error("descriptor {number} is not open as the program takes it: {access:?}")]
    Access {
        /// The number.
        number: i32,
        /// How the program takes it.
        access: Access,
    },
    /// A descriptor's status could not be read through `/proc/self/fd`.
    #[error("descriptor {number}'s status could not be read")]
    Status {
        /// The number.
        number: i32,
        /// What reading it answered.
        #[source]
        source: std::io::Error,
    },
    /// A call on a descriptor failed.
    #[error("descriptor {number} could not be taken")]
    Call {
        /// The number.
        number: i32,
        /// What the kernel answered.
        #[source]
        source: Errno,
    },
}

/// What the process was handed at its start, taken whole, once, on its one
/// thread: the descriptors systemd hands a service (`sd_listen_fds(3)`:
/// `LISTEN_PID` this process, `LISTEN_FDS` of them from
/// [`INHERITED_START`] on, `LISTEN_FDNAMES` their names), and the socket
/// each of `variables` names by its number -- `WAYLAND_SOCKET`, the
/// connection a compositor makes for a client it starts (R22.34) --, each
/// owned by the [`Inherited`] returned as a copy closed when the process
/// executes a program, the number handed closed. systemd's variables and
/// each of `variables` are removed from the environment, so that nothing
/// after this call -- a library, a program the process starts -- takes a
/// descriptor by them again. A program calls it before it starts a
/// thread, which the call refuses to run beside; a variable it does not
/// name stays for the library that reads it (GTK's `WAYLAND_SOCKET`, which
/// libwayland takes).
///
/// **Why it is safe to call.** A number becomes an owned descriptor only
/// where nothing else of the process can own it. The call takes nothing in
/// a process that runs a second thread, which is the only way code of the
/// process runs beside it; and it takes a number only where the
/// environment names it and the descriptor is open and not close-on-exec:
/// every descriptor this crate and the standard library make is
/// close-on-exec from its first moment, so one that is not came in across
/// the `execve` that started the program. It takes once a process: a
/// static guard answers a second call [`Inheritance::Taken`], and what it
/// took is a close-on-exec copy, which no taking takes. And a number is
/// taken only where the record of the program's start holds it, open on
/// the same file (SC-11, SC-21): the program's first initialiser records,
/// before any library's constructor runs, each number the environment
/// names that is open and not close-on-exec, with its device and inode --
/// so a descriptor made since, by a constructor or by a library in `main`,
/// is refused, wherever the program calls this.
///
/// # Errors
///
/// [`Inheritance`]: the guard, the threads, a variable that names no
/// descriptor or one twice, or a descriptor that is not open, the
/// process's own, not the one open at the program's start, or -- for
/// `variables` -- no socket. Nothing is taken where one fails. A refusal
/// made once the process was found on its one thread removes the variables
/// all the same, as a take does and as `sd_listen_fds(3)` does with
/// `unset_environment`, and first marks close-on-exec each descriptor they
/// counted that was handed -- open, not close-on-exec, and held by the
/// record of the program's start, or beyond a record that overflowed --,
/// so that neither a later read nor a program the process starts finds a
/// descriptor no variable names any more. It sets no guard: a later call
/// finds no variables and takes nothing. [`Inheritance::Taken`],
/// [`Inheritance::Threads`], [`Inheritance::Unknown`] and
/// [`Inheritance::Uncounted`] change nothing, for the environment is
/// changed only on the process's one thread (SC-20). `LISTEN_FDS` is
/// checked by its highest number first, so that a count beyond what the
/// process has open is refused before anything is counted out for it.
pub fn take_inherited(variables: &[&'static str]) -> Result<Inherited, Inheritance> {
    alone()?;
    taken(variables).inspect_err(|_| refused(variables))
}

/// The descriptors a program's parent handed it from [`INHERITED_START`]
/// on and counted by [`COUNTED`], taken whole, once, on the process's one
/// thread, each as the program says it must be: `kinds`, one for each, in
/// their order -- a socket, a folder opened to be read, a regular file open
/// for reading or for reading and writing. Each is owned as a copy closed
/// when the process executes a program, the number handed closed; the
/// variable and systemd's are removed from the environment.
///
/// **Why it is safe to call.** As [`take_inherited`], under its guard and
/// its record: one take a process, of the two; nothing beside a second
/// thread; and a number taken only where it is open, not close-on-exec and
/// held by the record of the program's start on the same file -- the
/// program's first initialiser records the numbers [`COUNTED`] counts as it
/// records systemd's. Its kind is read from the copy, which the process
/// owns.
///
/// # Errors
///
/// [`Inheritance`]: the guard, the threads, a count that is no number or
/// another than `kinds` says, a descriptor that is not open, the process's
/// own or not the one open at the program's start, and one of another kind
/// than the program takes: no socket, no folder, no regular file, a path
/// alone, a file open otherwise. Nothing is taken where one fails. A
/// refusal made on the process's one thread marks close-on-exec each
/// descriptor the variable counted that was handed, and removes the
/// variables, as [`take_inherited`]'s does.
pub fn take_counted(kinds: &[Kind]) -> Result<Vec<OwnedFd>, Inheritance> {
    alone()?;
    counted(kinds).inspect_err(|_| counted_refused())
}

/// Whether the process may take what it was handed: not taken yet, and on
/// its one thread.
fn alone() -> Result<(), Inheritance> {
    // Ordering: Acquire -- pairs with the Release store of a call that took, whose
    // work then happens before this one's; a take runs only on the process's one
    // thread, so no two calls race between the load and the store.
    if INHERITED_TAKEN.load(Ordering::Acquire) {
        return Err(Inheritance::Taken);
    }
    let count = threads()?;
    if count != 1 {
        return Err(Inheritance::Threads { count });
    }
    Ok(())
}

/// What [`take_counted`] takes, once it found the process on its one
/// thread.
fn counted(kinds: &[Kind]) -> Result<Vec<OwnedFd>, Inheritance> {
    let (count, numbers) = handed_count()?;
    if usize::try_from(count).ok() != Some(kinds.len()) {
        return Err(Inheritance::Count {
            count,
            kinds: kinds.len(),
        });
    }
    // The highest first, as for systemd's count.
    for number in numbers.clone().rev() {
        handed(number)?;
    }
    let copies = numbers
        .clone()
        .map(|number| raw::io::dup_number(number).map_err(called(number)))
        .collect::<Result<Vec<_>, Inheritance>>()?;
    for ((kind, copy), number) in kinds.iter().zip(&copies).zip(numbers.clone()) {
        kind.held(copy, number)?;
    }
    for number in numbers {
        drop(raw::io::inherited(number));
    }
    removed(&[COUNTED]);
    // Ordering: Release -- pairs with the Acquire load of a later call, which then
    // follows all this take did.
    INHERITED_TAKEN.store(true, Ordering::Release);
    Ok(copies)
}

/// After [`take_counted`]'s refusal on the process's one thread: each
/// descriptor [`COUNTED`] counts that was handed marked close-on-exec,
/// then the variables removed.
fn counted_refused() {
    let numbers = handed_count().map_or(0..0, |(_, numbers)| numbers);
    marked(|number| numbers.contains(&number));
    removed(&[COUNTED]);
}

/// How many descriptors [`COUNTED`] counts, and their numbers: none where
/// it is not set.
fn handed_count() -> Result<(i32, Range<i32>), Inheritance> {
    std::env::var_os(COUNTED).map_or(Ok((0, INHERITED_START..INHERITED_START)), |value| {
        count_in(COUNTED, &value)
    })
}

/// The failed call on descriptor `number`, said.
fn called(number: i32) -> impl FnOnce(Errno) -> Inheritance {
    move |source| Inheritance::Call { number, source }
}

/// What [`take_inherited`] takes, once it found the process on its one
/// thread.
fn taken(variables: &[&'static str]) -> Result<Inherited, Inheritance> {
    let listening = systemd_numbers()?;
    let mut named = Vec::with_capacity(variables.len());
    for &variable in variables {
        let Some(value) = std::env::var_os(variable) else {
            continue;
        };
        let number = named_number(&value).ok_or_else(|| Inheritance::Number {
            variable,
            value: value.to_string_lossy().into_owned(),
        })?;
        named.push((variable, number));
    }
    let mut numbers: Vec<i32> = listening
        .iter()
        .map(|(_, number)| *number)
        .chain(named.iter().map(|(_, number)| *number))
        .collect();
    numbers.sort_unstable();
    if let Some(number) = numbers
        .iter()
        .zip(numbers.iter().skip(1))
        .find_map(|(first, second)| (first == second).then_some(*first))
    {
        return Err(Inheritance::Twice { number });
    }
    for &number in &numbers {
        handed(number)?;
    }
    for &(variable, number) in &named {
        // The descriptor's own status, through its link in /proc -- which
        // `stat(2)` follows to the open file -- so that no number is handed
        // to a call as a descriptor before it is owned.
        let link = format!("/proc/self/fd/{number}");
        let status =
            std::fs::metadata(link).map_err(|source| Inheritance::Status { number, source })?;
        if !status.file_type().is_socket() {
            return Err(Inheritance::NoSocket { variable, number });
        }
    }
    // Every number checked: each is copied close-on-exec, and only once
    // every copy is made are the numbers handed closed. A copy that cannot
    // be made -- the process's table full -- drops those made before it,
    // and the numbers stay as they were handed.
    let copied = |number: i32| raw::io::dup_number(number).map_err(called(number));
    let listening = listening
        .into_iter()
        .map(|(name, number)| Ok((name, copied(number)?)))
        .collect::<Result<Vec<_>, Inheritance>>()?;
    let named = named
        .into_iter()
        .map(|(variable, number)| Ok((variable, copied(number)?)))
        .collect::<Result<Vec<_>, Inheritance>>()?;
    for &number in &numbers {
        drop(raw::io::inherited(number));
    }
    removed(variables);
    // Ordering: Release -- pairs with the Acquire load of a later call, which then
    // follows all this take did.
    INHERITED_TAKEN.store(true, Ordering::Release);
    Ok(Inherited { listening, named })
}

/// After a refusal on the process's one thread: each descriptor the
/// variables count -- systemd's count for this process, and each number
/// one of `variables` names -- that was handed, marked close-on-exec,
/// then the variables removed. A mark the kernel refuses leaves that
/// descriptor as it was: the refusal returned is the call's answer.
fn refused(variables: &[&'static str]) {
    let systemd = systemd_listened().map_or(0..0, |listened| listened.numbers());
    let named: Vec<i32> = variables
        .iter()
        .filter_map(|variable| named_number(&std::env::var_os(variable)?))
        .collect();
    marked(|number| systemd.contains(&number) || named.contains(&number));
    removed(variables);
}

/// Each open descriptor `counted` holds that was handed -- open, not
/// close-on-exec, and held by the record of the program's start, or beyond
/// a record that overflowed -- marked close-on-exec. A mark the kernel
/// refuses leaves that descriptor as it was.
fn marked(counted: impl Fn(i32) -> bool) {
    // The open numbers, read whole before any is marked: the listing's own
    // descriptor is closed by then, and a count as high as `LISTEN_FDS`
    // can say costs no more than what is open.
    let open: Vec<i32> = std::fs::read_dir("/proc/self/fd")
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    for number in open.into_iter().filter(|&number| counted(number)) {
        if matches!(handed(number), Ok(()) | Err(Inheritance::Overflowed { .. })) {
            let _unmarked = raw::io::fcntl_getfd_number(number)
                .and_then(|flags| raw::io::fcntl_setfd_number(number, flags | libc::FD_CLOEXEC));
        }
    }
}

/// systemd's variables and each of `variables` removed from the
/// environment, on the process's one thread.
fn removed(variables: &[&'static str]) {
    for variable in SYSTEMD_VARIABLES
        .into_iter()
        .chain(variables.iter().copied())
    {
        raw::io::remove_environment(variable);
    }
}

/// The number of a descriptor above the standard streams `value` says.
fn named_number(value: &std::ffi::OsStr) -> Option<i32> {
    raw::start::decimal(value.as_encoded_bytes()).filter(|&number| number >= INHERITED_START)
}

/// How many threads the process runs, as `/proc/self/status` says.
fn threads() -> Result<usize, Inheritance> {
    let status = std::fs::read_to_string("/proc/self/status").map_err(Inheritance::Unknown)?;
    counted_threads(&status)
}

/// The count of threads `status`, a `/proc/<pid>/status`, says: its line
/// `Threads:` (`proc_pid_status(5)`).
fn counted_threads(status: &str) -> Result<usize, Inheritance> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Threads:"))
        .and_then(|count| count.trim().parse().ok())
        .ok_or(Inheritance::Uncounted)
}

/// What systemd's variables in the process's environment say it handed
/// this process ([`Listened::read`]).
fn systemd_listened() -> Result<Listened, Inheritance> {
    let ours = std::process::id().to_string();
    Listened::read(
        std::env::var_os("LISTEN_PID").as_deref(),
        std::env::var_os("LISTEN_FDS").as_deref(),
        std::env::var_os("LISTEN_FDNAMES").as_deref(),
        &ours,
    )
}

/// The count of descriptors from [`INHERITED_START`] on `value`, of
/// `variable`, says, and their numbers: one no number reaches refused.
fn count_in(
    variable: &'static str,
    value: &std::ffi::OsStr,
) -> Result<(i32, Range<i32>), Inheritance> {
    let refused = || Inheritance::Number {
        variable,
        value: value.to_string_lossy().into_owned(),
    };
    raw::start::decimal(value.as_encoded_bytes())
        .and_then(|count| Some((count, INHERITED_START..INHERITED_START.checked_add(count)?)))
        .ok_or_else(refused)
}

/// The numbers systemd handed this process, each with its name: none
/// where `LISTEN_PID` names another process or none.
fn systemd_numbers() -> Result<Vec<(String, i32)>, Inheritance> {
    let listened = systemd_listened()?;
    let numbers = listened.numbers();
    let Some(highest) = numbers.clone().next_back() else {
        // sd_listen_fds(3): none handed, whatever `LISTEN_FDNAMES` says.
        return Ok(Vec::new());
    };
    // The highest first: a count the process's table does not hold is
    // refused before a name or a number is made for each.
    handed(highest)?;
    Ok(listened.names()?.into_iter().zip(numbers).collect())
}

/// Whether `number` is a descriptor the process was handed: open, not
/// close-on-exec, and open at the program's start on the file it is open
/// on now (SC-21).
fn handed(number: i32) -> Result<(), Inheritance> {
    let flags = raw::io::fcntl_getfd_number(number).map_err(|source| {
        if source == Errno::BADF {
            Inheritance::Closed { number }
        } else {
            Inheritance::Call { number, source }
        }
    })?;
    if FdFlags::from_bits_retain(flags.cast_unsigned()).contains(FdFlags::CLOEXEC) {
        return Err(Inheritance::Own { number });
    }
    match raw::start::recorded(number) {
        Recorded::Handed => Ok(()),
        Recorded::Not => Err(Inheritance::Unrecorded { number }),
        Recorded::Overflowed => Err(Inheritance::Overflowed {
            number,
            capacity: raw::start::CAPACITY,
        }),
    }
}

bitflags! {
    /// `SPLICE_F_*`: how [`splice`] moves bytes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct SpliceFlags: u32 {
        /// `SPLICE_F_MOVE`: pages moved rather than copied, where the
        /// kernel can; a hint.
        const MOVE = libc::SPLICE_F_MOVE;
        /// `SPLICE_F_NONBLOCK`: no wait on a pipe that is full or empty:
        /// [`Errno::AGAIN`] instead. A file's own `O_NONBLOCK` is asked
        /// apart.
        const NONBLOCK = libc::SPLICE_F_NONBLOCK;
        /// `SPLICE_F_MORE`: more follows, so that a socket holds what it
        /// has for it.
        const MORE = libc::SPLICE_F_MORE;
    }
}

/// An offset as the kernel takes it, `loff_t`: [`Errno::INVAL`] for one
/// beyond what a file can hold, before the kernel is asked. The kernel
/// moves an offset it was given forward from where it was, never below
/// nought, so the one it hands back is the caller's again by
/// `unsigned_abs`.
pub(crate) fn kernel_offset(offset: u64) -> Result<i64, Errno> {
    i64::try_from(offset).map_err(|_| Errno::INVAL)
}

/// An offset a caller may give, beside the one the kernel takes for it
/// ([`kernel_offset`]).
fn given_offset(offset: Option<&mut u64>) -> Result<Option<(&mut u64, i64)>, Errno> {
    offset
        .map(|offset| kernel_offset(*offset).map(|taken| (offset, taken)))
        .transpose()
}

/// `splice(2)`: up to `length` bytes moved from `from` to `to`, one of
/// them a pipe, inside the kernel; how many were, nought where `from` is
/// at its end or a pipe with no writer. A file's offset given is where it
/// is read or written, moved on by what was moved, and the descriptor's
/// own is left; where none is given, the descriptor's own is used and
/// moved. A pipe takes none.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] where neither is a pipe or a
/// descriptor cannot be spliced, or for an offset beyond what a file can
/// hold, before the kernel is asked; `ESPIPE` for an offset given to a
/// pipe; [`Errno::AGAIN`] with [`SpliceFlags::NONBLOCK`] where it would
/// wait.
pub fn splice(
    from: impl AsFd,
    from_offset: Option<&mut u64>,
    to: impl AsFd,
    to_offset: Option<&mut u64>,
    length: usize,
    flags: SpliceFlags,
) -> Result<usize, Errno> {
    let mut from_offset = given_offset(from_offset)?;
    let mut to_offset = given_offset(to_offset)?;
    let moved = raw::io::splice(
        from.as_fd(),
        from_offset.as_mut().map(|(_, taken)| taken),
        to.as_fd(),
        to_offset.as_mut().map(|(_, taken)| taken),
        length,
        flags.bits(),
    )?;
    // The kernel moves each forward from where it was, never below nought.
    for (offset, taken) in [from_offset, to_offset].into_iter().flatten() {
        *offset = taken.unsigned_abs();
    }
    Ok(moved)
}

/// `sendfile(2)`: up to `count` bytes of the file `from` written to `to`
/// -- any descriptor that takes writes -- inside the kernel; how many
/// were, nought at the file's end. Read at `offset`, moved on by what was
/// written, the descriptor's own offset left; where none is given, at the
/// descriptor's own, which is moved.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] where `from` cannot be read
/// so, or for an offset beyond what a file can hold, before the kernel is
/// asked; [`Errno::AGAIN`] where `to` does not wait and is full.
pub fn sendfile(
    to: impl AsFd,
    from: impl AsFd,
    offset: Option<&mut u64>,
    count: usize,
) -> Result<usize, Errno> {
    let mut offset = given_offset(offset)?;
    let sent = raw::io::sendfile(
        to.as_fd(),
        from.as_fd(),
        offset.as_mut().map(|(_, taken)| taken),
        count,
    )?;
    if let Some((offset, taken)) = offset {
        // The kernel moves it forward from where it was, never below
        // nought.
        *offset = taken.unsigned_abs();
    }
    Ok(sent)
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
    use std::ffi::OsStr;
    use std::io::Write as _;
    use std::os::fd::AsRawFd as _;

    use atomos_syscall_process::Errno;

    use super::{
        Access, FdFlags, Handed, Inheritance, Inherited, Listened, count_in, counted_threads,
        handed_at_start, named_number,
    };
    use crate::fs::{Mode, OFlags};

    /// Technique: partition (a plus sign, a space, a minus sign, leading
    /// zeros, digits alone). Oracle: specification -- `sd_listen_fds(3)`, a
    /// count in decimal, and the record of the program's start (SC-21),
    /// which reads a handed number as ASCII digits alone: the take reads
    /// every form as the record does, so a sign or a space is refused as no
    /// number, never taken as the number it would parse to.
    ///
    /// Verifies: SC-21
    #[test]
    fn a_handed_number_is_read_as_the_record_of_the_start_reads_it() {
        let refused = |value: &str| {
            matches!(
                count_in("LISTEN_FDS", std::ffi::OsStr::new(value)),
                Err(Inheritance::Number { variable: "LISTEN_FDS", value: said }) if said == value
            )
        };
        for value in ["+1", " 1", "-1", "1 ", ""] {
            assert!(refused(value), "{value:?} counted");
            assert_eq!(named_number(std::ffi::OsStr::new(value)), None, "{value:?}");
        }
        for (value, number, numbers) in [
            ("0001", 1, 3..4),
            ("1", 1, 3..4),
            ("0003", 3, 3..6),
            ("3", 3, 3..6),
            ("0", 0, 3..3),
        ] {
            assert!(
                matches!(
                    count_in("LISTEN_FDS", std::ffi::OsStr::new(value)),
                    Ok((count, counted)) if count == number && counted == numbers
                ),
                "{value:?}"
            );
        }
        assert_eq!(named_number(std::ffi::OsStr::new("0003")), Some(3));
        assert_eq!(named_number(std::ffi::OsStr::new("3")), Some(3));
        assert_eq!(named_number(std::ffi::OsStr::new("+3")), None);
        assert_eq!(
            named_number(std::ffi::OsStr::new("2")),
            None,
            "a standard stream"
        );
        // The record of the start reads each form as the take does: a
        // count with a sign or a space hands nothing over.
        let none = Handed {
            numbers: Vec::new(),
            overflowed: false,
        };
        for value in ["+1", " 1", "-1", "1 ", ""] {
            let count = format!("ATOMOS_HANDED={value}");
            assert_eq!(
                handed_at_start([count.as_bytes()], 7, |_| true),
                none,
                "{value:?}"
            );
        }
        assert_eq!(
            handed_at_start(
                [b"ATOMOS_HANDED=0001".as_slice(), b"NAMED=0005", b"CLOSED=4"],
                7,
                |number| number != 4
            ),
            Handed {
                numbers: vec![5, 3],
                overflowed: false
            }
        );
        assert!(handed_at_start([b"ATOMOS_HANDED=65".as_slice()], 7, |_| true).overflowed);
    }

    /// Technique: boundary (the highest count whose last number an `int`
    /// holds, and one more). Oracle: specification -- `sd_listen_fds(3)`,
    /// the descriptors numbered from 3 on, each number an `int`: a count
    /// whose numbers reach past the highest `int` names no descriptor, and
    /// is refused as no count.
    ///
    /// Verifies: SC-16
    #[test]
    fn a_count_whose_numbers_pass_the_highest_descriptor_is_refused() {
        assert!(matches!(
            count_in("LISTEN_FDS", std::ffi::OsStr::new("2147483644")),
            Ok((2_147_483_644, numbers)) if numbers == (3..i32::MAX)
        ));
        assert!(matches!(
            count_in("LISTEN_FDS", std::ffi::OsStr::new("2147483645")),
            Err(Inheritance::Number { variable: "LISTEN_FDS", value }) if value == "2147483645"
        ));
    }

    /// Technique: partition (each access mode open(2) takes, and a path
    /// alone). Oracle: open(2) -- the flags the kernel hands back for a
    /// file opened each way: reading, writing, and reading and writing are
    /// the three accesses, and the mode `3` that reads and writes nothing,
    /// and a path alone, none.
    #[test]
    fn a_file_s_access_is_read_from_its_access_mode_whole() {
        let place = tempfile::tempdir().expect("a directory");
        let path = place.path().join("file");
        std::fs::write(&path, b"").expect("written");
        let access = |flags: OFlags| {
            let opened = crate::fs::open(path.as_path(), flags, Mode::empty()).expect("opened");
            Access::of(crate::fs::fcntl_getfl(&opened).expect("its flags"))
        };
        assert_eq!(access(OFlags::RDONLY), Some(Access::Read));
        assert_eq!(access(OFlags::RDWR), Some(Access::ReadWrite));
        assert_eq!(access(OFlags::WRONLY), Some(Access::Write));
        assert_eq!(access(OFlags::WRONLY | OFlags::RDWR), None, "the mode 3");
        assert_eq!(access(OFlags::PATH), None);
    }

    /// Technique: decision table over `LISTEN_PID` (this process's, another's,
    /// unset) and `LISTEN_FDS` (unset, a count, nought, no number, below
    /// nought, beyond the numbers a process has), with boundary values at
    /// the highest count `INHERITED_START` reaches. Oracle:
    /// `sd_listen_fds(3)` -- a count only for the process `LISTEN_PID`
    /// names, a value that is no count refused -- and the numbers a process
    /// has (`i32`).
    #[test]
    fn systemd_s_count_is_read_for_the_process_it_names_alone() {
        let read = |pid: Option<&str>, fds: Option<&str>| {
            Listened::read(pid.map(OsStr::new), fds.map(OsStr::new), None, "4242")
                .map(|listened| listened.count())
        };
        let highest = i32::MAX - super::INHERITED_START;
        for (pid, fds, count) in [
            (Some("4242"), Some("2"), 2),
            (Some("4242"), Some("0"), 0),
            (Some("4242"), None, 0),
            (Some("4243"), Some("2"), 0),
            (None, Some("2"), 0),
            (Some("4242"), Some(highest.to_string().as_str()), highest),
        ] {
            assert_eq!(read(pid, fds).ok(), Some(count), "{pid:?} {fds:?}");
        }
        for fds in ["-1", "two", "", " 2", (highest + 1).to_string().as_str()] {
            assert!(
                matches!(
                    read(Some("4242"), Some(fds)),
                    Err(Inheritance::Number {
                        variable: "LISTEN_FDS",
                        ..
                    })
                ),
                "{fds:?}"
            );
        }
    }

    /// Technique: decision table over `LISTEN_FDNAMES` (unset, as many names
    /// as the count, fewer, more, empty) against the count (nought, one,
    /// two). Oracle: `sd_listen_fds_with_names(3)` -- `unknown` for each
    /// where the names are not set, none where none was handed -- and the
    /// refusal of names another number than the count.
    #[test]
    fn each_handed_descriptor_is_named_as_systemd_names_it() {
        let reading = |count: &str, names: Option<&str>| {
            Listened::read(
                Some(OsStr::new("7")),
                Some(OsStr::new(count)),
                names.map(OsStr::new),
                "7",
            )
            .expect("a count")
            .names()
        };
        let named = |count: &str, given: Option<&str>| reading(count, given).expect("its names");
        assert_eq!(named("2", Some("bus:control")), ["bus", "control"]);
        assert_eq!(named("2", None), ["unknown", "unknown"]);
        assert_eq!(named("1", Some("")), [""]);
        assert_eq!(named("0", Some("bus:control")), Vec::<String>::new());
        for (count, given, (said, counted)) in [("2", "bus", (1, 2)), ("1", "bus:control", (2, 1))]
        {
            assert!(
                matches!(
                    reading(count, Some(given)),
                    Err(Inheritance::Names { names: listed, count: of }) if (listed, of) == (said, counted)
                ),
                "{given:?} for {count}"
            );
        }
    }

    /// What systemd handed, as `take_inherited` would have taken it: one
    /// pipe's reading end for each of `names`.
    fn handed(names: &[&str]) -> Inherited {
        let listening = names
            .iter()
            .map(|name| {
                let (reader, _writer) = std::io::pipe().expect("a pipe");
                ((*name).to_owned(), std::os::fd::OwnedFd::from(reader))
            })
            .collect();
        Inherited {
            listening,
            named: Vec::new(),
        }
    }

    /// Technique: boundary (none, one and two descriptors handed); oracle:
    /// the unit file's one socket -- a program that serves on exactly one
    /// takes it, and a hand-over of another count is none.
    #[test]
    fn the_one_socket_handed_is_taken_and_no_other_count() {
        assert!(handed(&[]).one_listening().is_none());
        let mut one = handed(&["one"]);
        let number = one.listening[0].1.as_raw_fd();
        let taken = one.one_listening().expect("taken");
        assert_eq!(taken.as_raw_fd(), number);
        assert!(one.one_listening().is_none());
        let mut two = handed(&["first", "second"]);
        assert!(two.one_listening().is_none());
        assert!(two.listening().is_empty());
    }

    /// Technique: partition (a count; no line of it; a line that is no
    /// count). Oracle: `proc_pid_status(5)` -- `Threads:` and the number of
    /// the process's threads, a tab between.
    #[test]
    fn the_threads_are_the_count_the_status_says_or_none() {
        assert_eq!(
            counted_threads("Name:\ttest\nThreads:\t3\nSigQ:\t0/1\n").ok(),
            Some(3)
        );
        for status in ["Name:\ttest\n", "Threads:\tmany\n", ""] {
            assert!(matches!(
                counted_threads(status),
                Err(Inheritance::Uncounted)
            ));
        }
    }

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

    #[test]
    fn a_descriptor_s_own_flags_are_set_and_read_back() {
        let file = tempfile::tempfile().expect("a file");
        assert_eq!(super::fcntl_getfd(&file), Ok(FdFlags::CLOEXEC));
        super::fcntl_setfd(&file, FdFlags::empty()).expect("cleared");
        assert_eq!(super::fcntl_getfd(&file), Ok(FdFlags::empty()));
        super::fcntl_setfd(&file, FdFlags::CLOEXEC).expect("set");
        assert_eq!(super::fcntl_getfd(&file), Ok(FdFlags::CLOEXEC));
    }

    /// Technique: partition (each of the six calls that make a descriptor
    /// with flags of their own, asked with no flag); oracle: fcntl(2)'s
    /// `FD_CLOEXEC` -- every descriptor they make is closed when the process
    /// executes a program, which no flag can ask otherwise.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "an inotify instance and a fanotify group are made close-on-exec as every descriptor is: their calls' own test (ci/owners.tsv)"
    )]
    fn every_descriptor_a_call_makes_is_closed_on_exec_whatever_it_is_asked() {
        use crate::event::{EventfdFlags, eventfd};
        use crate::fs::fanotify::InitFlags;
        use crate::fs::{MemfdFlags, Mode, OFlags, ResolveFlags, memfd_create};
        use crate::time::{TimerfdClockId, TimerfdFlags, timerfd_create};
        let made = [
            (
                "open",
                crate::fs::open("/dev/null", OFlags::RDONLY, Mode::empty()),
            ),
            (
                "openat",
                crate::fs::openat(crate::fs::CWD, "/dev/null", OFlags::RDONLY, Mode::empty()),
            ),
            (
                "openat2",
                crate::fs::openat2(
                    crate::fs::CWD,
                    "/dev/null",
                    OFlags::RDONLY,
                    Mode::empty(),
                    ResolveFlags::empty(),
                ),
            ),
            ("eventfd", eventfd(0, EventfdFlags::empty())),
            (
                "memfd_create",
                memfd_create(c"atomos-syscall", MemfdFlags::empty()),
            ),
            (
                "timerfd_create",
                timerfd_create(TimerfdClockId::Monotonic, TimerfdFlags::empty()),
            ),
            (
                "inotify",
                crate::fs::inotify::init(crate::fs::inotify::CreateFlags::empty()),
            ),
            ("fanotify", crate::fs::fanotify::init(InitFlags::empty())),
        ];
        for (call, made) in made {
            let flags = made.and_then(|made| super::fcntl_getfd(&made));
            assert_eq!(flags, Ok(FdFlags::CLOEXEC), "{call}");
        }
    }

    /// Technique: state transition (two interruptions, then an answer; an
    /// error of another kind); oracle: signal(7) -- a call a handler
    /// interrupted is made again, and any other answer is the caller's.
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

    /// The bytes of a source file, long enough for several moves: each
    /// byte its own place's, so that one moved out of order is told.
    fn source_bytes() -> Vec<u8> {
        (0..200_000_u32)
            .map(|place| u8::try_from(place % 251).expect("below 251"))
            .collect()
    }

    /// A file of `bytes` in `directory`, opened for reading.
    fn file_of(directory: &tempfile::TempDir, name: &str, bytes: &[u8]) -> std::fs::File {
        let path = directory.path().join(name);
        std::fs::write(&path, bytes).expect("written");
        std::fs::File::open(path).expect("opened")
    }

    /// A file in `directory` opened for writing, empty.
    fn written(directory: &tempfile::TempDir, name: &str) -> std::fs::File {
        std::fs::File::create(directory.path().join(name)).expect("made")
    }

    /// Verifies: REQ-SYSCALL-112. Technique: scenario (a file through a
    /// pipe into another, in moves of at most a pipe's room). Oracle:
    /// invariant -- the copy is its source, byte for byte; each offset
    /// given ends at the length moved, and the descriptors' own offsets
    /// stay where they were.
    #[test]
    fn a_file_spliced_through_a_pipe_into_another_is_its_source() {
        use std::io::Seek as _;

        let directory = tempfile::tempdir().expect("a directory");
        let bytes = source_bytes();
        let mut source = file_of(&directory, "source", &bytes);
        let mut target = written(&directory, "target");
        let (reader, writer) = std::io::pipe().expect("a pipe");
        let (mut read_at, mut written_at) = (0_u64, 0_u64);
        loop {
            let moved = super::splice(
                &source,
                Some(&mut read_at),
                &writer,
                None,
                16_384,
                super::SpliceFlags::MOVE,
            )
            .expect("into the pipe");
            if moved == 0 {
                break;
            }
            let mut left = moved;
            while left > 0 {
                left -= super::splice(
                    &reader,
                    None,
                    &target,
                    Some(&mut written_at),
                    left,
                    super::SpliceFlags::empty(),
                )
                .expect("out of the pipe");
            }
        }
        let length = u64::try_from(bytes.len()).expect("a length");
        assert_eq!((read_at, written_at), (length, length));
        assert_eq!(
            std::fs::read(directory.path().join("target")).ok(),
            Some(bytes)
        );
        assert_eq!(source.stream_position().ok(), Some(0));
        assert_eq!(target.stream_position().ok(), Some(0));
        // Without an offset, the descriptor's own is read from and moved.
        assert_eq!(
            super::splice(
                &source,
                None,
                &writer,
                None,
                100,
                super::SpliceFlags::empty()
            ),
            Ok(100)
        );
        assert_eq!(source.stream_position().ok(), Some(100));
    }

    /// Verifies: REQ-SYSCALL-112. Technique: partition (each way a splice
    /// is refused) and boundary (an offset one past what `loff_t` holds).
    /// Oracle: specification -- splice(2): `EINVAL` where neither end is a
    /// pipe, `ESPIPE` for an offset given to a pipe, `EAGAIN` for a pipe
    /// that would wait under `SPLICE_F_NONBLOCK`; an offset no `loff_t`
    /// holds is refused before the call and left as it was.
    #[test]
    fn a_splice_the_kernel_refuses_is_said_and_an_offset_too_far_is_refused_first() {
        let directory = tempfile::tempdir().expect("a directory");
        let source = file_of(&directory, "source", b"bytes");
        let target = written(&directory, "target");
        let flags = super::SpliceFlags::empty();
        assert_eq!(
            super::splice(&source, None, &target, None, 5, flags),
            Err(Errno::INVAL)
        );
        let (reader, writer) = std::io::pipe().expect("a pipe");
        let mut offset = 0;
        assert_eq!(
            super::splice(&source, None, &writer, Some(&mut offset), 5, flags)
                .map_err(Errno::raw_os_error),
            Err(libc::ESPIPE)
        );
        assert_eq!(
            super::splice(
                &reader,
                None,
                &target,
                None,
                5,
                super::SpliceFlags::NONBLOCK
            ),
            Err(Errno::AGAIN)
        );
        let mut far = u64::try_from(i64::MAX).expect("positive") + 1;
        assert_eq!(
            super::splice(&source, Some(&mut far), &writer, None, 5, flags),
            Err(Errno::INVAL)
        );
        assert_eq!(far, 1 << 63);
        // A pipe with no writer is at its end.
        drop(writer);
        assert_eq!(super::splice(&reader, None, &target, None, 5, flags), Ok(0));
    }

    /// Verifies: REQ-SYSCALL-112. Technique: scenario (a file sent into
    /// another in parts, at an offset; then from the descriptor's own).
    /// Oracle: invariant -- the copy is its source; the offset given ends
    /// at the source's length, the descriptor's own stays; nought at the
    /// end; without an offset the descriptor's own moves.
    #[test]
    fn a_file_sent_into_another_is_its_source() {
        use std::io::Seek as _;

        let directory = tempfile::tempdir().expect("a directory");
        let bytes = source_bytes();
        let mut source = file_of(&directory, "source", &bytes);
        let target = written(&directory, "target");
        let mut offset = 0_u64;
        loop {
            let sent = super::sendfile(&target, &source, Some(&mut offset), 50_000).expect("sent");
            if sent == 0 {
                break;
            }
        }
        assert_eq!(offset, u64::try_from(bytes.len()).expect("a length"));
        assert_eq!(
            std::fs::read(directory.path().join("target")).ok(),
            Some(bytes)
        );
        assert_eq!(source.stream_position().ok(), Some(0));
        assert_eq!(super::sendfile(&target, &source, None, 7), Ok(7));
        assert_eq!(source.stream_position().ok(), Some(7));
        let mut far = u64::try_from(i64::MAX).expect("positive") + 1;
        assert_eq!(
            super::sendfile(&target, &source, Some(&mut far), 1),
            Err(Errno::INVAL)
        );
        // A pipe is no file to send from.
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        assert_eq!(
            super::sendfile(&target, &reader, None, 1),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn the_splice_flags_are_the_kernel_s() {
        use linux_raw_sys::general as kernel;
        for (ours, theirs) in [
            (super::SpliceFlags::MOVE, kernel::SPLICE_F_MOVE),
            (super::SpliceFlags::NONBLOCK, kernel::SPLICE_F_NONBLOCK),
            (super::SpliceFlags::MORE, kernel::SPLICE_F_MORE),
        ] {
            assert_eq!(ours.bits(), theirs);
        }
    }
}
