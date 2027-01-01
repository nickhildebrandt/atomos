// SPDX-License-Identifier: GPL-3.0-or-later

//! The lock's record: whether the session is locked, kept by systemd for the
//! compositor across a restart, so that a crash -- or a restart asked for --
//! is never a way past the lock (the external devices' security review,
//! S3; roadmap M22.17). A compositor that comes back starts locked where
//! the session was locked, or where what it was is not known, before it
//! accepts input or draws a client; one whose session was known unlocked
//! starts unlocked, and the unit's first start starts as it always did.
//!
//! **Where it is kept.** In the session unit's file descriptor store
//! (`FileDescriptorStoreMax=1`, `sd_notify(3)`'s `FDSTORE=1`): systemd keeps
//! the descriptor the compositor hands it while the unit runs -- through
//! every restart, a crash's and one asked for, and through a logout, which
//! the unit answers with a restart -- hands it back to the compositor it
//! starts in the place of the one before (`LISTEN_FDS`, `LISTEN_FDNAMES`),
//! and lets it go once the unit has stopped for good -- stopped, or past
//! its start limit -- so that a new run starts afresh. logind's
//! `LockedHint` would not do: the session a restart opens is a new one, and
//! any process of the person may set the hint. Nor would a file of the
//! runtime directory, which any process of the person may write. The store
//! is told only by the unit's main process (`NotifyAccess=main`) -- the
//! precedent is logind's own, which keeps its sessions' descriptors there
//! across its restarts.
//!
//! **The record is one byte of one memfd**, stored under [`NAME`] once, at
//! the unit's first start, before any client is served: [`UNLOCKED`] while
//! the session is known unlocked, written once an unlock is released, and
//! [`LOCKED`] written before a lock engages. systemd holds the same file
//! the compositor writes, so a change is a write of one byte to a page the
//! file already has -- no message to systemd, nothing queued that a
//! flooded socket could hold up or refuse. The memfd is sealed against
//! growing, shrinking and further seals: one byte, always.
//!
//! **No other process of the person's reaches it** (decision 0365).
//! systemd's copy is the service manager's: its
//! `/proc/1/fd` and `pidfd_getfd(2)` are root's, and the store is told only
//! by the unit's main process. The compositor's copy is in the compositor
//! from its `execve(2)` on -- systemd hands it in at 3 before the program's
//! first instruction -- so a process made undumpable by a call of its own
//! (`PR_SET_DUMPABLE`) would leave a moment in which another of the
//! person's opens it anew through `/proc/<pid>/fd`, which asks only that
//! the opener may read the process's state (Yama's scopes guard attaching,
//! not that), writes it unlocked, and kills the compositor. The kernel
//! closes that moment itself: the compositor's program is laid executable
//! and not readable by those who run it (`atomos_programs::Program::undumpable`,
//! `0711`), and a program its user may not read is started undumpable
//! (`fs/exec.c`, `would_dump`) -- no `/proc/<pid>/fd`, `/proc/<pid>/mem`,
//! `ptrace(2)` or `pidfd_getfd(2)` of the person's reaches it from the
//! exec on. The compositor reads at its first step whether the kernel
//! started it so ([`FromExec`]): a record handed to one it did not is in
//! doubt -- it may have been written, or held open for writing, before the
//! compositor could stop it -- and the session is not served
//! ([`Unkept::Exposed`]).
//!
//! A compositor handed it back reads it: [`UNLOCKED`] alone starts
//! unlocked; anything else -- [`LOCKED`], nothing, another byte, a read
//! that fails -- starts locked ([`Start::of`]): whatever is not known to be
//! unlocked is locked. A record named among the descriptors systemd handed
//! back that cannot be taken ends the compositor ([`Unkept::Taken`]): the
//! session would start locked, but no change of its lock could be written
//! to the record systemd still holds.
//!
//! **Where there is no store** -- headless, nested in a session started
//! from a terminal, or a unit that keeps none -- nothing is recorded, and
//! that is said: a restart then cannot be told from a first start. Where
//! the unit keeps one and the first start's record cannot be made or sent
//! to it, the compositor does not run ([`Unkept::Stored`]). A record sent
//! is not a record kept: systemd lets a descriptor go unsaid where the unit
//! keeps none or no more, or where the sender is not its main process. That
//! it is kept is held by the unit atomos writes -- `FileDescriptorStoreMax`
//! and `NotifyAccess=main` beside the compositor as its main process
//! (`atomos-modules`' desktop unit, its golden) -- and by the QEMU test that
//! reads systemd's `NFileDescriptorStore=1` of the running session, kills
//! the compositor and sees it come back as the record says.

use std::fs::File;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::fs::FileExt as _;

use atomos_journal::message::Message;
use atomos_journal::message::compositor::{
    COMPOSITOR_DESCRIPTORS_NOT_TAKEN, COMPOSITOR_LOCK_NOT_KEPT, COMPOSITOR_LOCK_RECORD_NOT_WRITTEN,
};
use atomos_journal::{Priority, Said};
use atomos_syscall::fs::{MemfdFlags, SealFlags};

/// The name the record is stored under.
pub const NAME: &str = "session-lock";

/// The record's byte while the session is known unlocked.
pub const UNLOCKED: u8 = b'u';

/// The record's byte from before a lock engages until its unlock is
/// released.
pub const LOCKED: u8 = b'l';

/// Whether the compositor was undumpable from its `execve(2)` on, as the
/// kernel answers at its first step, before it makes itself so: whether
/// what systemd handed it was out of every other process's reach of the
/// person's from the start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FromExec {
    /// Started undumpable: its program is not readable by those who run it.
    Undumpable,
    /// Started dumpable, or not known to be undumpable: another process of
    /// the person's could reach what it was handed before it made itself
    /// undumpable.
    Dumpable,
}

impl FromExec {
    /// What the kernel answered `PR_GET_DUMPABLE` with at the first step
    /// (`atomos_syscall::process::dumpable`): undumpable where it said so;
    /// dumpable where it said dumpable, or answered with an error -- not
    /// known to be undumpable.
    #[must_use]
    pub fn of(dumpable: Result<bool, atomos_syscall_process::Errno>) -> Self {
        if matches!(dumpable, Ok(false)) {
            Self::Undumpable
        } else {
            Self::Dumpable
        }
    }
}

/// What a compositor starts as, by what systemd handed back of the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Start {
    /// No compositor kept a record in this run of the unit: its first start
    /// -- the session just opened, by a password or automatically. Unlocked,
    /// as a session opens.
    #[default]
    First,
    /// The compositor before this one left the session known unlocked.
    Unlocked,
    /// The compositor before this one left the session locked, or not
    /// known to be unlocked: locked.
    Locked,
}

impl Start {
    /// How a compositor starts whose record `read` back: unlocked where it
    /// reads [`UNLOCKED`] and nothing else; locked otherwise.
    #[must_use]
    pub fn of(read: Result<&[u8], &io::Error>) -> Self {
        if read.is_ok_and(|bytes| bytes == [UNLOCKED]) {
            Self::Unlocked
        } else {
            Self::Locked
        }
    }

    /// Whether the compositor starts locked.
    #[must_use]
    pub const fn is_locked(self) -> bool {
        matches!(self, Self::Locked)
    }

    /// What is said of it, at the compositor's start.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::First => "the session starts unlocked: no compositor ran in it before",
            Self::Unlocked => {
                "the session starts unlocked, as its compositor before this one left it"
            }
            Self::Locked => {
                "the session starts locked: its compositor before this one left it locked, or not \
                 known to be unlocked"
            }
        }
    }
}

/// What systemd handed back of the record: how the compositor starts, the
/// record's file where it was taken, and what is to be said of the hand-over
/// ([`Handed::said`]).
#[derive(Debug, Default)]
pub struct Handed {
    start: Start,
    file: Option<File>,
    said: Option<Said>,
}

impl Handed {
    /// The record handed back as `file`, read: how the compositor starts,
    /// by its first two bytes at most ([`Start::of`]); the file kept, to be
    /// written from here on.
    #[must_use]
    pub fn read(file: File) -> Self {
        let mut bytes = [0; 2];
        let read = file.read_at(&mut bytes, 0);
        let start = Start::of(
            read.as_ref()
                .map(|length| bytes.get(..*length).unwrap_or(&bytes[..])),
        );
        Self {
            start,
            file: Some(file),
            said: None,
        }
    }

    /// How the compositor starts.
    #[must_use]
    pub const fn start(&self) -> Start {
        self.start
    }

    /// What is to be said of the hand-over -- descriptors handed in that
    /// could not be taken, none of them the record -- by the compositor at
    /// its start, whatever it serves.
    #[must_use]
    pub fn said(&self) -> Option<(Priority, &'static Message, &str)> {
        self.said
            .as_ref()
            .map(|(priority, message, line)| (*priority, *message, line.as_str()))
    }
}

/// The record among the descriptors handed back at the start, `inherited`
/// as `atomos_syscall::io::take_inherited`, the one reader of `LISTEN_PID`,
/// `LISTEN_FDS` and `LISTEN_FDNAMES`, took them, named as
/// `atomos_journal::notify::inherited` says them from `LISTEN_FDNAMES` read
/// before the take, which removes it, to a compositor started as
/// `from_exec` says. The descriptor named [`NAME`] is read and kept
/// ([`Handed::read`]); any other is closed. Where they could not be taken
/// and none was the record, that is said, and the start is a first one.
///
/// The caller takes them, once, on the process's one thread: every taking
/// after the first is refused. This reads only what it is handed.
///
/// # Errors
///
/// [`Unkept::Taken`] where they could not be taken and the record was among
/// them, and [`Unkept::Exposed`] where the record was handed to a
/// compositor started dumpable: the compositor does not run.
pub fn handed(
    inherited: Result<Vec<(String, OwnedFd)>, atomos_journal::notify::NotTaken>,
    from_exec: FromExec,
) -> Result<Handed, Unkept> {
    match inherited {
        Ok(inherited) => match inherited.into_iter().find(|(name, _)| name == NAME) {
            None => Ok(Handed::default()),
            Some(_) if from_exec == FromExec::Dumpable => Err(Unkept::Exposed),
            Some((_, descriptor)) => Ok(Handed::read(File::from(descriptor))),
        },
        Err(refused) if refused.names.iter().any(|name| name == NAME) => {
            Err(Unkept::Taken(refused))
        }
        Err(refused) => Ok(Handed {
            said: Some((
                Priority::Warning,
                &COMPOSITOR_DESCRIPTORS_NOT_TAKEN,
                atomos_error::said(&refused),
            )),
            ..Handed::default()
        }),
    }
}

atomos_error::error! {
    /// Why the lock's record could not be kept: the compositor does not run.
    #[derive(Debug)]
    pub enum Unkept {
        /// The first start's record could not be made, or sent to the store of
        /// a unit that keeps one.
        #[error(
            "the lock's record could not be kept at {socket}; the session is not served without it"
        )]
        Stored {
            /// systemd's socket, as `NOTIFY_SOCKET` named it.
            socket: String,
            /// What failed.
            #[source]
            error: io::Error,
        },
        /// The record systemd handed back could not be taken: no change of the
        /// lock could be written to it.
        #[error(
            "the lock's record systemd handed back could not be taken; the session is not served without it"
        )]
        Taken(#[source] atomos_journal::notify::NotTaken),
        /// The record was handed to a compositor the kernel started dumpable:
        /// another process of the person's could have written it, or kept it
        /// open for writing, before the compositor made itself undumpable. In
        /// doubt; and no state it is left in could be trusted from here on.
        #[error(
            "the lock's record systemd handed back is in doubt: the compositor was started dumpable, \
             its program readable by its person's other processes, which could reach the record \
             before it made itself undumpable (atomos lays the program executable alone, 0711); \
             the session is not served without it"
        )]
        Exposed,
    }
}

/// The record as the compositor keeps it.
#[derive(Debug, Default)]
pub struct Record {
    /// The record's file, which systemd holds too; none where nothing is
    /// kept.
    file: Option<File>,
    /// How the compositor starts.
    start: Start,
    /// What was said since the last [`Record::take_said`].
    said: Vec<Said>,
}

impl Record {
    /// The record of a compositor `handed` what systemd kept: the file
    /// handed back, kept on; or, at the unit's first start, a new one
    /// stored in the store of the unit whose `NOTIFY_SOCKET` is `socket` --
    /// a path, or a name in the abstract namespace after an `@` -- and whose
    /// `FDSTORE` is `store`, the most it keeps. Without a socket, or
    /// without a store, nothing is kept, and that is said.
    ///
    /// # Errors
    ///
    /// [`Unkept::Stored`] where the unit keeps a store and the record cannot
    /// be made or sent to it.
    pub fn kept(socket: Option<&str>, store: Option<&str>, handed: Handed) -> Result<Self, Unkept> {
        // What the hand-over said is said by the caller at its start
        // ([`Handed::said`]), for a kiosk and a greeter as for a desktop.
        let Handed { start, file, .. } = handed;
        let mut record = Self {
            file,
            start,
            said: Vec::new(),
        };
        if record.file.is_some() {
            return Ok(record);
        }
        let room = store
            .and_then(|store| store.parse::<usize>().ok())
            .unwrap_or(0);
        let Some(socket) = socket.filter(|socket| !socket.is_empty()) else {
            record.unkept("no service manager is told (NOTIFY_SOCKET)");
            return Ok(record);
        };
        if room == 0 {
            record.unkept("the unit keeps no descriptor across a restart (FDSTORE)");
            return Ok(record);
        }
        record.file = Some(stored(socket).map_err(|error| Unkept::Stored {
            socket: socket.to_owned(),
            error,
        })?);
        Ok(record)
    }

    /// Says that nothing is kept, and why.
    fn unkept(&mut self, why: &str) {
        self.said.push((
            Priority::Notice,
            &COMPOSITOR_LOCK_NOT_KEPT,
            format!("the lock is not kept across a restart: {why}"),
        ));
    }

    /// How the compositor starts, by what systemd handed back.
    #[must_use]
    pub const fn start(&self) -> Start {
        self.start
    }

    /// Records that the session is `locked` -- before the lock engages, and
    /// once it is released -- where it is kept. A write that fails is said.
    pub fn record(&mut self, locked: bool) {
        let Some(file) = &self.file else {
            return;
        };
        let byte = if locked { LOCKED } else { UNLOCKED };
        if let Err(error) = file.write_all_at(&[byte], 0) {
            self.said.push((
                Priority::Error,
                &COMPOSITOR_LOCK_RECORD_NOT_WRITTEN,
                format!(
                    "the lock's record could not be written ({}): {}",
                    if locked { "locked" } else { "unlocked" },
                    atomos_error::said(&error)
                ),
            ));
        }
    }

    /// The lines said since the last call, taken.
    pub fn take_said(&mut self) -> Vec<Said> {
        std::mem::take(&mut self.said)
    }
}

/// A new record, [`UNLOCKED`], stored under [`NAME`] in the store at
/// `socket`: a memfd of the one byte, sealed against growing, shrinking
/// and further seals.
#[expect(
    clippy::disallowed_methods,
    reason = "the lock's record is written in place, so it is sealed against no write (decision 0365, its Alternatives)"
)]
fn stored(socket: &str) -> Result<File, io::Error> {
    let file = File::from(atomos_syscall::fs::memfd_create(
        c"atomos-compositor-lock",
        MemfdFlags::ALLOW_SEALING,
    )?);
    file.write_all_at(&[UNLOCKED], 0)?;
    atomos_syscall::fs::fcntl_add_seals(
        &file,
        SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
    )?;
    atomos_journal::notify::notify_with(
        Some(socket),
        &format!("FDSTORE=1\nFDNAME={NAME}"),
        &[file.as_fd()],
    )?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::os::fd::OwnedFd;

    use atomos_journal::notify::NotTaken;
    use atomos_syscall::io::Inheritance;
    use proptest::prelude::*;

    use super::{FromExec, Handed, LOCKED, NAME, Start, UNLOCKED, Unkept};

    #[test]
    fn only_the_unlocked_byte_alone_starts_unlocked() {
        // Partition of what a record reads back: the unlocked byte, the
        // locked one, nothing, another byte, more than one, a failed read.
        let failed = io::Error::from(io::ErrorKind::PermissionDenied);
        assert_eq!(Start::of(Ok(&[UNLOCKED])), Start::Unlocked);
        for read in [
            Ok(&[LOCKED][..]),
            Ok(&[][..]),
            Ok(&b"x"[..]),
            Ok(&[UNLOCKED, UNLOCKED][..]),
            Err(&failed),
        ] {
            assert_eq!(Start::of(read), Start::Locked, "{read:?}");
        }
        assert!(Start::Locked.is_locked());
        assert!(!Start::Unlocked.is_locked());
        assert!(!Start::First.is_locked());
    }

    #[test]
    fn each_start_is_said() {
        assert_eq!(
            Start::First.said(),
            "the session starts unlocked: no compositor ran in it before"
        );
        assert_eq!(
            Start::Unlocked.said(),
            "the session starts unlocked, as its compositor before this one left it"
        );
        assert_eq!(
            Start::Locked.said(),
            "the session starts locked: its compositor before this one left it locked, or not \
             known to be unlocked"
        );
    }

    /// What could not be taken, its names `names`: descriptor 1002 was not
    /// open.
    fn not_taken(names: &[&str]) -> NotTaken {
        NotTaken {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            error: Inheritance::Closed { number: 1002 },
        }
    }

    #[test]
    fn none_handed_or_none_named_the_record_is_a_first_start() {
        // Nothing handed -- `LISTEN_PID` another process's or none, no
        // count, a count of none (`notify::inherited`'s own partition) --
        // or descriptors none of which is the record: a first start, and
        // nothing said.
        let other = OwnedFd::from(tempfile::tempfile().expect("a file"));
        for inherited in [Vec::new(), vec![("other".to_owned(), other)]] {
            let names: Vec<String> = inherited.iter().map(|(name, _)| name.clone()).collect();
            let handed = super::handed(Ok(inherited), FromExec::Dumpable).expect("a first start");
            assert_eq!(handed.start(), Start::First, "{names:?}");
            assert!(handed.file.is_none() && handed.said.is_none(), "{names:?}");
        }
    }

    #[test]
    fn the_record_among_those_handed_is_read_and_kept() {
        let record = tempfile::tempfile().expect("a file");
        std::os::unix::fs::FileExt::write_all_at(&record, &[LOCKED], 0).expect("written");
        let other = tempfile::tempfile().expect("a file");
        let handed = super::handed(
            Ok(vec![
                ("other".to_owned(), OwnedFd::from(other)),
                (NAME.to_owned(), OwnedFd::from(record)),
            ]),
            FromExec::Undumpable,
        )
        .expect("a restart");
        assert_eq!(handed.start(), Start::Locked);
        assert!(handed.file.is_some() && handed.said.is_none());
    }

    #[test]
    fn a_record_named_but_not_taken_ends_the_compositor() {
        // The breaker of a record kept on: the descriptors handed could not
        // be taken. The record among them is no session served -- were it,
        // no change of its lock could be written to the record systemd
        // still holds. Without the record among them, a first start, and
        // that said.
        let unkept = super::handed(Err(not_taken(&["other", NAME])), FromExec::Undumpable)
            .expect_err("no session served");
        assert!(matches!(unkept, Unkept::Taken(_)), "{unkept:?}");
        assert_eq!(
            atomos_error::said(&unkept),
            "the lock's record systemd handed back could not be taken; the session is not \
             served without it: the descriptors systemd handed in could not be taken: \
             descriptor 1002 is not open"
        );
        let handed =
            super::handed(Err(not_taken(&["other"])), FromExec::Undumpable).expect("a first start");
        assert_eq!(handed.start(), Start::First);
        assert!(handed.file.is_none());
        let (priority, message, line) = handed.said().expect("said");
        assert_eq!(
            (priority, message.name),
            (
                atomos_journal::Priority::Warning,
                atomos_journal::message::compositor::COMPOSITOR_DESCRIPTORS_NOT_TAKEN.name
            )
        );
        // Why, with every cause.
        assert_eq!(
            line,
            "the descriptors systemd handed in could not be taken: descriptor 1002 is not open"
        );
    }

    #[test]
    fn only_a_start_the_kernel_said_undumpable_is_one() {
        // Partition of what `PR_GET_DUMPABLE` answers at the first step:
        // not dumpable; dumpable; an error, which leaves it not known --
        // and what is not known to be undumpable is dumpable.
        assert_eq!(FromExec::of(Ok(false)), FromExec::Undumpable);
        assert_eq!(FromExec::of(Ok(true)), FromExec::Dumpable);
        assert_eq!(
            FromExec::of(Err(atomos_syscall_process::Errno::INVAL)),
            FromExec::Dumpable
        );
    }

    #[test]
    fn a_record_in_doubt_says_why_the_session_is_not_served() {
        assert_eq!(
            atomos_error::said(&Unkept::Exposed),
            "the lock's record systemd handed back is in doubt: the compositor was started \
             dumpable, its program readable by its person's other processes, which could reach \
             the record before it made itself undumpable (atomos lays the program executable \
             alone, 0711); the session is not served without it"
        );
    }

    #[test]
    fn a_record_read_back_is_kept_to_be_written() {
        let file = tempfile::tempfile().expect("a file");
        std::os::unix::fs::FileExt::write_all_at(&file, &[UNLOCKED], 0).expect("written");
        let handed = Handed::read(file);
        assert_eq!(handed.start(), Start::Unlocked);
        assert!(handed.file.is_some());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        // Any bytes a record may hold read as locked, but the one unlocked
        // byte alone: no content a record could be left with by a crash,
        // a stray write or a truncation reads as unlocked unless it is
        // exactly the unlocked record.
        #[test]
        fn no_bytes_but_the_unlocked_record_read_unlocked(
            bytes in proptest::collection::vec(any::<u8>(), 0..4),
        ) {
            prop_assert_eq!(
                Start::of(Ok(&bytes[..])) == Start::Unlocked,
                bytes == [UNLOCKED]
            );
        }
    }
}
