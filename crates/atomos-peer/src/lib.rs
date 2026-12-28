// SPDX-License-Identifier: Apache-2.0

//! A peer judged by its pidfd (rulebook R22.35, decision 0216): whether the
//! process at the other end of a Unix socket is one of the units of a
//! person's own service manager that a system service lets ask it, the
//! person logged in. The one way every service names who connected and
//! judges it, by what the service's policy asks of the caller: a [`User`]
//! where the user alone is judged (the power service, the Network Manager,
//! the scan service, the search feed, the forecast service), which opens
//! nothing; a [`Caller`], judged into a [`Judged`] caller, where its
//! process is (the broker that wakes the machine, decision 0138; the
//! location service, decision 0201; the login daemon; the keyring; the
//! Secret Service's own socket, decision 0242). A service's handler of a
//! connection's requests takes the one or the other as a parameter its
//! type requires.
//!
//! A connection is judged once, when it is accepted, before a byte of it is
//! read:
//!
//! 1. the kernel names the process at the other end by a pidfd
//!    (`SO_PEERPIDFD`), which names that process for as long as it is open,
//!    whatever reuses its number, and the user it ran as when it connected
//!    (`SO_PEERCRED`): a [`Caller`];
//! 2. logind says the person is logged in ([`logind`]);
//! 3. the process is one of the control group that is exactly one of the
//!    units allowed, a [`UserUnit`] of that person's own service manager
//!    ([`group_of`]), as the group's `cgroup.procs` lists them
//!    ([`members`]) -- everyone's to read, so that the service sees no
//!    other user's `/proc` (`ProtectProc=invisible` kept);
//! 4. the process is still there after all of that: its pidfd is not yet
//!    readable, as a pidfd is once its process ends. A process that ended
//!    while it was judged, whose number another may have taken, was never
//!    what was judged. The pidfd is closed as the judgment ends.
//!
//! **What it holds, and what it does not.** The boundary is the user: a
//! connection speaks for the user the kernel names, and a service that
//! keeps what it is asked per user keeps no person from another's. Within
//! one user, the group is a hurdle, not a boundary. The person's service
//! manager is delegated its subtree (`Delegate=yes`), the person owns every
//! `cgroup.procs` in it, and any process of theirs may move itself into the
//! group of a unit allowed while that unit runs, and then pass. Nor does a
//! system service see a user unit's fragment and drop-ins, which the
//! person's own service manager and home hold: a unit of the same name the
//! person wrote passes too. What any of them gains is what the person may
//! ask of the service anyway, so a service lets a unit ask only what the
//! person may. Nothing a process of the same user can show the service is
//! beyond that user's reach -- the user manager and its `MainPID` are the
//! person's too -- so no check tells the person's own unit from another
//! process of theirs (decision 0138, "What it costs").
//!
//! The files are read under [`Roots`], the control groups' file system and
//! logind's directory on a machine, a test's own directories in a test.
//!
//! A service that judges or records a caller by its account names the
//! [`User`] by the machine's [`accounts`].
//!
//! The same reader of a process's group tells a program which unit it runs
//! in itself, and so what that unit held at most ([`peak`]): what a unit
//! instantiated for one connection, or one whose machine reboots after it,
//! says as it ends (measurement 0240, amended 2026-12-26).
//!
//! The users a process runs as -- its real, effective, saved and file
//! system user IDs -- are read from its `/proc/<pid>/status` by
//! [`status::read`], the one reader of that file's `Uid:` line.

#![forbid(unsafe_code)]

pub mod accounts;
pub mod fdinfo;
pub mod logind;
pub mod members;
pub mod peak;
pub mod session;
pub mod status;
pub mod unit;

use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use atomos_syscall_process::Errno;

use logind::State;

/// Where a service reads who asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roots {
    /// The control groups, `/sys/fs/cgroup` on a machine: a group's
    /// `cgroup.procs` under its path.
    pub groups: PathBuf,
    /// logind's records of the people, `/run/systemd/users`: `<uid>` under
    /// it.
    pub users: PathBuf,
    /// logind's records of the sessions, `/run/systemd/sessions`: `<id>`
    /// under it.
    pub sessions: PathBuf,
}

impl Roots {
    /// The machine's own.
    #[must_use]
    pub fn machine() -> Self {
        Self {
            groups: PathBuf::from("/sys/fs/cgroup"),
            users: PathBuf::from("/run/systemd/users"),
            sessions: PathBuf::from("/run/systemd/sessions"),
        }
    }
}

/// A unit of a person's own service manager, in a slice of it: one a
/// service lets ask it. Its slice and its name are each one component of
/// a path under the control groups' root: neither empty, `.` nor `..`, and
/// with neither `/` nor NUL in it -- a unit that is not so is refused
/// before any file is read ([`Refusal::Unnamable`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserUnit<'a> {
    /// The slice of the person's service manager the unit runs in, as
    /// `session.slice`.
    pub slice: &'a str,
    /// The unit's name, as `atomos-clocks-alarms.service`.
    pub name: &'a str,
}

/// A kind of logind session a service lets ask it: of `class`, opened
/// through the PAM service `service` (a system unit's `PAMName=`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionKind<'a> {
    /// The session's class, as `user` or `greeter`.
    pub class: &'a str,
    /// The PAM service it was opened through, as `atomos-desktop`.
    pub service: &'a str,
}

/// A process found in a session that may ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InSession {
    /// The kind, by its index in the kinds allowed.
    pub kind: usize,
    /// The session's ID, the name of logind's record.
    pub id: String,
    /// Whether the process is the session's leader: the one that opened it
    /// -- a system unit's main process -- rather than one it started.
    pub leader: bool,
    /// Whether the session is the one in the foreground of its seat
    /// ([`session::Record::in_foreground`]): the person at the machine's
    /// screen is at it.
    pub foreground: bool,
}

/// Why a connection is not answered.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// A unit allowed whose slice or name is no unit's: it would name
    /// another group than its own, or none.
    #[error("{unit:?} is no unit's name")]
    Unnamable {
        /// The slice or the name.
        unit: String,
    },
    /// The kernel could not say who is at the other end.
    #[error("the kernel could not say who connected")]
    Untold(#[source] std::io::Error),
    /// A file that says who it is could not be read.
    #[error("{path} could not be read")]
    Unreadable {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The pidfd's information names no process to judge.
    #[error("the process that connected cannot be named")]
    Unnamed(#[source] fdinfo::Error),
    /// The processes of a unit allowed do not read.
    #[error("the processes of user {uid}'s {unit} do not read")]
    Unlisted {
        /// The person's user.
        uid: u32,
        /// The unit's name.
        unit: String,
        /// Why.
        #[source]
        source: members::Error,
    },
    /// logind's record of the person does not read.
    #[error("logind's record of user {uid} does not read")]
    Unrecorded {
        /// The person's user.
        uid: u32,
        /// Why.
        #[source]
        source: logind::Error,
    },
    /// The person is not logged in.
    #[error("user {uid} is not logged in: logind says {}", state.word())]
    NotLoggedIn {
        /// The person's user.
        uid: u32,
        /// What logind says.
        state: State,
    },
    /// The process is in none of the units allowed of the person's manager.
    #[error("process {pid} of user {uid} is in none of the units that may ask")]
    Outside {
        /// The process.
        pid: u32,
        /// Its user.
        uid: u32,
    },
    /// The process is in none of the sessions allowed of its user.
    #[error("process {pid} of user {uid} is in none of the sessions that may ask")]
    Sessionless {
        /// The process.
        pid: u32,
        /// Its user.
        uid: u32,
    },
    /// The process ended while it was judged.
    #[error("the process that connected ended while it was judged")]
    Gone,
    /// The process's control group does not read.
    #[error("the control group of the process that connected does not read")]
    Unplaced(#[source] unit::Error),
    /// The bus names another user than the person's as the process's.
    #[error("the process that connected runs as user {uid}, not as the person")]
    Stranger {
        /// The user the bus named.
        uid: u32,
    },
    /// The process runs where apps run, and in no app's own unit.
    #[error("the process that connected runs where apps run, as no app")]
    NoApp(#[source] unit::Error),
}

/// The control group of `unit` of user `uid`'s manager.
#[must_use]
pub fn group_of(uid: u32, unit: &UserUnit<'_>) -> String {
    format!(
        "/user.slice/user-{uid}.slice/user@{uid}.service/{}/{}",
        unit.slice, unit.name
    )
}

/// The user at the other end of a Unix socket, as the kernel named it when
/// the process there connected (`SO_PEERCRED`): the user the connection
/// speaks for, whatever that process does since. What a service takes that
/// judges its caller by the user alone -- the power service, the Network
/// Manager, the scan service, the search feed and the forecast service: it
/// opens nothing, and holds nothing of the process.
///
/// Only the kernel makes one ([`User::of`], [`Judged::user`]): a service's
/// handler of a connection's requests takes the `User` (or the [`Judged`])
/// as a parameter, so that no handler can be written that serves a
/// connection whose caller was not named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct User {
    /// The user's ID.
    uid: u32,
}

impl User {
    /// The user at the other end of `stream`, named by the kernel.
    ///
    /// # Errors
    ///
    /// [`Refusal::Untold`] where the kernel cannot say who connected, as
    /// for a descriptor that is no socket.
    pub fn of(stream: &impl AsFd) -> Result<Self, Refusal> {
        let credentials = atomos_syscall::net::sockopt::socket_peercred(stream).map_err(untold)?;
        Ok(Self {
            uid: credentials.uid.as_raw(),
        })
    }

    /// The user's ID.
    #[must_use]
    pub fn uid(self) -> u32 {
        self.uid
    }
}

/// The process at the other end of a Unix socket, as the kernel named it
/// when it connected: its [`User`] (`SO_PEERCRED`) and the process itself
/// by its pidfd (`SO_PEERPIDFD`), which names that process whatever later
/// takes its number. What a service takes that judges its caller's process
/// -- its unit or its session: the wake broker, the location service, the
/// login daemon, the keyring and the Secret Service. Each judgment takes the caller and closes
/// its pidfd as it ends: the process is held no longer than it is judged,
/// and what is left is the [`Judged`] caller.
///
/// The kernel keeps both from the moment of `connect(2)`: a caller named
/// after its process ended is still the user that connected, and a
/// judgment of its process refuses it ([`Refusal::Gone`]).
#[derive(Debug)]
pub struct Caller {
    /// The user it ran as when it connected.
    user: User,
    /// Its pidfd, or what the kernel answered where it named none.
    process: Result<OwnedFd, Errno>,
}

impl Caller {
    /// The process at the other end of `stream`, named by the kernel.
    ///
    /// # Errors
    ///
    /// [`Refusal::Untold`] where the kernel cannot say who connected, as
    /// for a descriptor that is no socket. A process that ended since it
    /// connected is no error here: its user still speaks for the
    /// connection, and a judgment of the process refuses it.
    pub fn of(stream: &impl AsFd) -> Result<Self, Refusal> {
        Ok(Self {
            user: User::of(stream)?,
            process: atomos_syscall::net::sockopt::socket_peerpidfd(stream),
        })
    }

    /// The user the process ran as when it connected: the user the
    /// connection speaks for -- for a bound a service holds each user to
    /// before it judges the process.
    #[must_use]
    pub fn user(&self) -> User {
        self.user
    }

    /// The process's pidfd.
    ///
    /// # Errors
    ///
    /// [`Refusal::Gone`] where the process ended and was waited for before
    /// the kernel was asked -- its number free for any other: Linux 6.12
    /// answers `EINVAL` then (`pidfd_prepare` finds no task), later
    /// kernels `ESRCH` --, and [`Refusal::Untold`] for any other answer of
    /// the kernel's, as for a table of descriptors that is full.
    fn pidfd(&self) -> Result<BorrowedFd<'_>, Refusal> {
        match &self.process {
            Ok(pidfd) => Ok(pidfd.as_fd()),
            Err(Errno::SRCH | Errno::INVAL) => Err(Refusal::Gone),
            Err(errno) => Err(untold(*errno)),
        }
    }

    /// What `judgment` says of the process, as the process numbered when
    /// it was said, and still there once said ([`alive`]).
    fn judged_by<T>(
        self,
        judgment: impl FnOnce(u32, u32) -> Result<T, Refusal>,
    ) -> Result<Judged<T>, Refusal> {
        let uid = self.user.uid;
        let (pid, verdict) = alive(&self.pidfd()?, |pid| judgment(uid, pid))?;
        Ok(Judged {
            user: self.user,
            pid,
            verdict,
        })
    }

    /// Whether the process may ask, and as which unit: judged under `roots`
    /// against the units `allowed` of its user's own service manager
    /// ([`judged_process`]), and still there. The verdict is the unit's
    /// index in `allowed`.
    ///
    /// # Errors
    ///
    /// [`Refusal`] for anything that is not a unit allowed of a person who
    /// is logged in, or that cannot be told; [`Refusal::Unnamable`] for a
    /// unit allowed that is none, before anything is read.
    pub fn judged(self, roots: &Roots, allowed: &[UserUnit<'_>]) -> Result<Judged<usize>, Refusal> {
        named(allowed)?;
        self.judged_by(|uid, pid| listed(uid, pid, roots, allowed))
    }

    /// Whether the process is one of a logind session of a kind `allowed`,
    /// and of which: judged under `roots` ([`judged_session_process`]), and
    /// still there -- [`Caller::judged`] for a caller that a session's scope
    /// holds rather than a unit.
    ///
    /// # Errors
    ///
    /// As [`judged_session_process`]'s; [`Refusal::Gone`] where the process
    /// ended while it was judged, [`Refusal::Unnamed`] where its pidfd
    /// names none.
    pub fn judged_session(
        self,
        roots: &Roots,
        allowed: &[SessionKind<'_>],
    ) -> Result<Judged<InSession>, Refusal> {
        self.judged_by(|uid, pid| judged_session_process(uid, pid, roots, allowed))
    }

    /// Whether the process is one of the system unit `unit` that runs
    /// directly in its own user's session slice
    /// ([`unit::session_group`]): listed by that unit's own group's
    /// `cgroup.procs` under `roots`, and still there once judged. How a
    /// system service that sees no other user's `/proc` tells a program
    /// of a session the image runs as a unit of its own -- the login
    /// screen, which the login daemon answers by its unit
    /// (`atomos-login`'s `caller`) -- from every other process of the same
    /// user: a system unit's group that delegates nothing is root's, so no
    /// process moves itself into it, and only root makes or changes a
    /// system unit; a group below the unit's is none of it. The user is
    /// the kernel's word, and the slice is that user's alone: the same name
    /// in another person's slice, in a person's own service manager, in a
    /// session's scope or anywhere else lists none of its processes here.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unnamable`] for a unit that is no one component of a
    /// path, before anything is read; [`Refusal::Outside`] for a process
    /// the group does not list -- the unit not running among it --;
    /// [`Refusal::Unreadable`] and [`Refusal::Unlisted`] for a group's
    /// processes that cannot be read or do not read; [`Refusal::Gone`]
    /// where the process ended while it was judged.
    pub fn judged_in_session(self, roots: &Roots, unit: &str) -> Result<Judged<()>, Refusal> {
        one_component([unit])?;
        self.judged_by(|uid, pid| in_session(uid, pid, roots, unit))
    }

    /// Whether the process is one of the system unit `unit` in the system
    /// manager's slice `slice`: listed by that unit's own group's
    /// `cgroup.procs` under `roots` -- `<slice>/<unit>` below the groups'
    /// root, the slice under the slices systemd nests it in by its name's
    /// dashes ([`unit::slice_groups`]: `atomos.slice/atomos-test.slice/`
    /// for `atomos-test.slice`) --, and still there once judged. How a
    /// service that sees no other user's `/proc` (`ProtectProc=invisible`)
    /// tells a process of one system unit, root's among them, from every
    /// other process of the
    /// same user -- the compositor, which runs as the person, its observer,
    /// the test agent's unit (the session road, D-20261227-1526-4): a
    /// system unit's group that delegates nothing is root's, so no process
    /// moves itself into it, and only root makes or changes a system unit;
    /// a group below the unit's is none of it. The user is the kernel's
    /// word, for the service to hold to its own bound first.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unnamable`] for a slice or a unit that is no one
    /// component of a path, or a slice that is no slice's name systemd
    /// takes, before anything is read; [`Refusal::Outside`]
    /// for a process the group does not list -- the unit not running among
    /// it --; [`Refusal::Unreadable`] and [`Refusal::Unlisted`] for a
    /// group's processes that cannot be read or do not read;
    /// [`Refusal::Gone`] where the process ended while it was judged.
    pub fn judged_in_system_unit(
        self,
        roots: &Roots,
        slice: &str,
        unit: &str,
    ) -> Result<Judged<()>, Refusal> {
        one_component([slice, unit])?;
        let slices = unit::slice_groups(slice).ok_or_else(|| Refusal::Unnamable {
            unit: slice.to_owned(),
        })?;
        self.judged_by(|uid, pid| in_system_unit(uid, pid, roots, &slices, unit))
    }

    /// Where in its own user's service manager the process runs, its files
    /// read under `processes` (`/proc` on a machine), and still there once
    /// read ([`unit::placed`]): `None` where it runs outside that manager
    /// -- how a person's own service tells which of the person's units
    /// connected to its socket.
    ///
    /// # Errors
    ///
    /// As [`Caller::system_unit`]'s; [`Refusal::Unplaced`] also for a group
    /// of the manager that is no unit's.
    pub fn placed(self, processes: &Path) -> Result<Judged<Option<unit::Placement>>, Refusal> {
        self.judged_by(|uid, pid| {
            unit::of_process(processes, pid, |group| {
                group.manager(uid).map_err(Refusal::Unplaced)
            })
        })
    }

    /// The unit of the system's service manager whose own group holds the
    /// process, its files read under `processes` (`/proc` on a machine),
    /// and still there once read ([`unit::system`]): `None` where its group
    /// is no unit's own.
    ///
    /// # Errors
    ///
    /// [`Refusal::Gone`] where the process ended before it was named or
    /// while it was read, [`Refusal::Untold`] where the kernel could not
    /// name it otherwise, [`Refusal::Unnamed`] where its pidfd names no
    /// process, [`Refusal::Unreadable`] where its control group's file
    /// cannot be read, [`Refusal::Unplaced`] where that does not read.
    pub fn system_unit(self, processes: &Path) -> Result<Judged<Option<unit::Placement>>, Refusal> {
        self.judged_by(|_, pid| unit::of_process(processes, pid, |group| Ok(group.system())))
    }
}

/// A [`Caller`] its process judged: the user it speaks for, the process
/// as it was numbered while it was judged -- for the journal, its pidfd
/// closed since --, and the verdict. Only a judgment makes one: a
/// service's handler that takes it serves no connection whose process was
/// not judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged<T> {
    /// The user the connection speaks for.
    user: User,
    /// The process's number while it was judged.
    pid: u32,
    /// What the judgment said.
    verdict: T,
}

impl<T> Judged<T> {
    /// The user the connection speaks for.
    #[must_use]
    pub fn user(&self) -> User {
        self.user
    }

    /// The process's number while it was judged: what the journal says of
    /// it, never a name of the process since.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// What the judgment said.
    #[must_use]
    pub fn verdict(&self) -> &T {
        &self.verdict
    }
}

/// Whether the process `pidfd` names, running as `uid`, may ask, and as
/// which unit: [`Caller::judged`] for a pidfd had otherwise than from a
/// socket -- one a bus hands over as a message's sender's
/// (`GetConnectionCredentials`' `ProcessFD`), the bus's word for who sent
/// it. Judged under `roots` against the units `allowed`
/// ([`judged_process`]), and still there.
///
/// # Errors
///
/// As [`Caller::judged`]'s; [`Refusal::Unnamed`] for a descriptor that is
/// no pidfd, whose information names no process.
pub fn judged_pidfd(
    pidfd: &impl AsFd,
    uid: u32,
    roots: &Roots,
    allowed: &[UserUnit<'_>],
) -> Result<usize, Refusal> {
    named(allowed)?;
    alive(pidfd, |pid| listed(uid, pid, roots, allowed)).map(|(_, unit)| unit)
}

/// Whether the process `pidfd` names, running as `uid`, is one of a logind
/// session of a kind `allowed`, and of which: [`Caller::judged_session`]
/// for a pidfd had otherwise than from a socket -- one a bus hands over
/// as a message's sender's (`GetConnectionCredentials`' `ProcessFD`).
/// Judged under `roots` ([`judged_session_process`]), and still there.
///
/// # Errors
///
/// As [`judged_session_process`]'s; [`Refusal::Unnamed`] for a descriptor
/// that is no pidfd, [`Refusal::Gone`] where its process ended while it
/// was judged.
pub fn judged_session_pidfd(
    pidfd: &impl AsFd,
    uid: u32,
    roots: &Roots,
    allowed: &[SessionKind<'_>],
) -> Result<InSession, Refusal> {
    alive(pidfd, |pid| {
        judged_session_process(uid, pid, roots, allowed)
    })
    .map(|(_, session)| session)
}

/// Whether the person `uid` has a session in the foreground of a seat, as
/// logind's record of the person under `roots` says (`ACTIVE_SEATS=`, what
/// `sd_uid_get_seats(3)` reads when it is asked for the active ones): the
/// person is at the machine's screen and keyboard. A login over SSH alone
/// is at no seat; neither is a person with no record.
///
/// # Errors
///
/// [`Refusal::Unreadable`] for a record that cannot be read.
pub fn seated(uid: u32, roots: &Roots) -> Result<bool, Refusal> {
    let record = present(read(&roots.users.join(uid.to_string())))?;
    Ok(record.is_some_and(|record| !logind::active_seats(&record).is_empty()))
}

/// What `judged` says of the process `pidfd` names, and that process's
/// number, where that process is still there once it is said: the pidfd is
/// readable once its process ended, and what was judged was the process
/// that connected only if it is there now.
fn alive<T>(
    pidfd: &impl AsFd,
    judged: impl FnOnce(u32) -> Result<T, Refusal>,
) -> Result<(u32, T), Refusal> {
    let text = read(&Path::new("/proc/self/fdinfo").join(pidfd.as_fd().as_raw_fd().to_string()))?;
    let pid = fdinfo::read(&text).map_err(Refusal::Unnamed)?;
    let verdict = judged(pid)?;
    if atomos_syscall::process::pidfd_ended(pidfd).map_err(untold)? {
        Err(Refusal::Gone)
    } else {
        Ok((pid, verdict))
    }
}

/// Whether process `pid`, running as user `uid`, is one of a logind session
/// of a kind `allowed`, and of which, as the files under `roots` say: a
/// session of `uid`'s whose class and PAM service are a kind allowed, that
/// is open (online or active), and whose scope's `cgroup.procs` lists the
/// process --
/// everyone's to read, as logind's records are, so that the service sees
/// no other user's `/proc`. The sessions are read in the order of their
/// IDs; the kind is the first allowed that the session is. Whether the
/// process is the session's leader is said, for the service to ask: the
/// leader is the system unit's main process, any other the processes it
/// started. A record that cannot be read, or does not read, is passed
/// over: it holds no process that may ask, and refuses no other.
///
/// # Errors
///
/// [`Refusal::Unreadable`] for the records' directory or a scope's
/// processes that cannot be read, [`Refusal::Unlisted`] for a scope's processes that do not read, and
/// [`Refusal::Sessionless`] for a process in none of the sessions allowed.
pub fn judged_session_process(
    uid: u32,
    pid: u32,
    roots: &Roots,
    allowed: &[SessionKind<'_>],
) -> Result<InSession, Refusal> {
    let mut ids = match std::fs::read_dir(&roots.sessions) {
        Ok(entries) => entries
            .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<String>, std::io::Error>>(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error),
    }
    .map_err(|source| Refusal::Unreadable {
        path: roots.sessions.clone(),
        source,
    })?;
    // A session's record is its ID alone; `<id>.ref` beside it is its
    // FIFO, which nobody reads.
    ids.retain(|id| !id.contains('.'));
    ids.sort_unstable();
    for id in ids {
        // A record gone since the directory was read is a session closed;
        // one that cannot be read, or does not read, is passed over: it
        // holds no process that may ask, and it refuses nobody else.
        let Ok(Some(text)) = present(read(&roots.sessions.join(&id))) else {
            continue;
        };
        let Ok(record) = session::read(&text) else {
            continue;
        };
        let kind = allowed
            .iter()
            .position(|kind| kind.class == record.class && kind.service == record.service);
        let Some(kind) = kind.filter(|_| record.uid == uid) else {
            continue;
        };
        // Only an open session's processes may ask: an opening one's are
        // not all in place yet, a closing one's are on their way out; one
        // without a scope holds none.
        let group = match record.group() {
            Some(group) if record.state.open() => group,
            _ => continue,
        };
        let group = roots
            .groups
            .join(group.trim_start_matches('/'))
            .join("cgroup.procs");
        let listed = present(read(&group))?.unwrap_or_default();
        let members = members::read(&listed).map_err(|source| Refusal::Unlisted {
            uid,
            unit: record.scope.clone().unwrap_or_default(),
            source,
        })?;
        if members.contains(&pid) {
            return Ok(InSession {
                kind,
                id,
                leader: record.leader == pid,
                foreground: record.in_foreground(),
            });
        }
    }
    Err(Refusal::Sessionless { pid, uid })
}

/// Whether process `pid`, running as user `uid`, may ask, and as which
/// unit: the person logged in and the process in the group of one of the
/// units `allowed`, as the files under `roots` say. The units are read in
/// their order, and the first that lists the process admits it, its index
/// in `allowed` the answer; a unit that does not run has no group, and
/// lists nobody. What the kernel says of the connection
/// -- the user, the process and that it is still there -- is the caller's
/// to ask ([`Caller::judged`]).
///
/// # Errors
///
/// [`Refusal`]: a unit allowed that is none, before any file is read; a
/// file that cannot be read or does not read, a person not logged in, a
/// process in none of the units allowed.
pub fn judged_process(
    uid: u32,
    pid: u32,
    roots: &Roots,
    allowed: &[UserUnit<'_>],
) -> Result<usize, Refusal> {
    named(allowed)?;
    listed(uid, pid, roots, allowed)
}

/// Every unit of `allowed` one whose slice and name each name one
/// component of a path: what [`UserUnit`] says.
fn named(allowed: &[UserUnit<'_>]) -> Result<(), Refusal> {
    one_component(allowed.iter().flat_map(|unit| [unit.slice, unit.name]))
}

/// Every one of `words` one component of a path: neither empty, `.` nor
/// `..`, and with neither `/` nor NUL in it.
fn one_component<'a>(words: impl IntoIterator<Item = &'a str>) -> Result<(), Refusal> {
    let unnamable = words
        .into_iter()
        .find(|word| matches!(*word, "" | "." | "..") || word.contains(['/', '\0']));
    match unnamable {
        Some(word) => Err(Refusal::Unnamable {
            unit: word.to_owned(),
        }),
        None => Ok(()),
    }
}

/// [`judged_process`] of units already [`named`].
fn listed(uid: u32, pid: u32, roots: &Roots, allowed: &[UserUnit<'_>]) -> Result<usize, Refusal> {
    // logind keeps a record of every person whose manager runs, and none of
    // anybody else.
    let state = match present(read(&roots.users.join(uid.to_string())))? {
        Some(record) => {
            logind::read(&record).map_err(|source| Refusal::Unrecorded { uid, source })?
        }
        None => State::Offline,
    };
    if !state.logged_in() {
        return Err(Refusal::NotLoggedIn { uid, state });
    }
    for (index, unit) in allowed.iter().enumerate() {
        // A unit that does not run has no group: none of its processes.
        let group = roots
            .groups
            .join(group_of(uid, unit).trim_start_matches('/'))
            .join("cgroup.procs");
        let listed = present(read(&group))?.unwrap_or_default();
        let members = members::read(&listed).map_err(|source| Refusal::Unlisted {
            uid,
            unit: unit.name.to_owned(),
            source,
        })?;
        if members.contains(&pid) {
            return Ok(index);
        }
    }
    Err(Refusal::Outside { pid, uid })
}

/// Whether process `pid`, running as user `uid`, is one of the system unit
/// `unit`, already [`one_component`], directly in that user's session
/// slice, as the unit's own group's processes under `roots` list them: a
/// unit that does not run has no group, and lists nobody.
fn in_session(uid: u32, pid: u32, roots: &Roots, unit: &str) -> Result<(), Refusal> {
    let group = roots
        .groups
        .join(unit::session_group(uid, unit).trim_start_matches('/'))
        .join("cgroup.procs");
    let listed = present(read(&group))?.unwrap_or_default();
    let members = members::read(&listed).map_err(|source| Refusal::Unlisted {
        uid,
        unit: unit.to_owned(),
        source,
    })?;
    if members.contains(&pid) {
        Ok(())
    } else {
        Err(Refusal::Outside { pid, uid })
    }
}

/// Whether process `pid`, running as user `uid`, is one of the system unit
/// `unit` in the slices `slices` -- the groups [`unit::slice_groups`] names,
/// outermost first --, each already [`one_component`], as the unit's own
/// group's processes under `roots` list them: a unit that does not run has
/// no group, and lists nobody.
fn in_system_unit(
    uid: u32,
    pid: u32,
    roots: &Roots,
    slices: &[String],
    unit: &str,
) -> Result<(), Refusal> {
    let group = slices
        .iter()
        .fold(roots.groups.clone(), |path, slice| path.join(slice))
        .join(unit)
        .join("cgroup.procs");
    let listed = present(read(&group))?.unwrap_or_default();
    let members = members::read(&listed).map_err(|source| Refusal::Unlisted {
        uid,
        unit: unit.to_owned(),
        source,
    })?;
    if members.contains(&pid) {
        Ok(())
    } else {
        Err(Refusal::Outside { pid, uid })
    }
}

/// A file's text, or none where it is not there.
fn present(read: Result<String, Refusal>) -> Result<Option<String>, Refusal> {
    match read {
        Ok(text) => Ok(Some(text)),
        Err(Refusal::Unreadable { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(None)
        }
        Err(refusal) => Err(refusal),
    }
}

/// A file's text.
///
/// # Errors
///
/// [`Refusal::Unreadable`], with the file's path.
fn read(path: &Path) -> Result<String, Refusal> {
    std::fs::read_to_string(path).map_err(|source| Refusal::Unreadable {
        path: path.to_owned(),
        source,
    })
}

/// What the kernel answered where it was asked who connected.
fn untold(errno: Errno) -> Refusal {
    Refusal::Untold(errno.into())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_error::said;
    use atomos_syscall_process::Errno;
    use atomos_testkit::peers::written;

    use super::logind::State;
    use super::{
        Caller, InSession, Refusal, Roots, SessionKind, User, UserUnit, group_of, judged_process,
        judged_session_process,
    };

    /// The unit the tests allow, of the desktop's infrastructure.
    const ASKING: UserUnit<'static> = UserUnit {
        slice: "session.slice",
        name: "atomos-asking.service",
    };

    /// A second unit, of the person's applications.
    const APPLICATION: UserUnit<'static> = UserUnit {
        slice: "app.slice",
        name: "atomos-application.service",
    };

    /// Roots of a test, anew at `at`: a person `1000` with `state`, and
    /// each group of `groups` with process `42`.
    fn rooted(at: &Path, state: Option<&str>, groups: &[&str]) -> Roots {
        std::fs::remove_dir_all(at).ok();
        let written = written(at, (1000, 42), groups, state);
        Roots {
            groups: written.groups,
            users: written.users,
            sessions: written.sessions,
        }
    }

    #[test]
    fn the_machine_s_roots_are_the_control_groups_and_logind_s_directory() {
        let machine = Roots::machine();
        assert_eq!(machine.groups, Path::new("/sys/fs/cgroup"));
        assert_eq!(machine.users, Path::new("/run/systemd/users"));
        assert_eq!(machine.sessions, Path::new("/run/systemd/sessions"));
    }

    #[test]
    fn a_unit_s_group_is_its_slice_of_the_person_s_own_manager() {
        assert_eq!(
            group_of(1000, &ASKING),
            "/user.slice/user-1000.slice/user@1000.service/session.slice/atomos-asking.service"
        );
        assert_eq!(
            group_of(1001, &APPLICATION),
            "/user.slice/user-1001.slice/user@1001.service/app.slice/atomos-application.service"
        );
    }

    #[test]
    fn a_unit_allowed_of_a_logged_in_person_may_ask() {
        let at = tempfile::tempdir().expect("a directory");
        for state in ["active", "online"] {
            let roots = rooted(at.path(), Some(state), &[&group_of(1000, &ASKING)]);
            // Every process the group lists.
            std::fs::write(
                roots
                    .groups
                    .join(group_of(1000, &ASKING).trim_start_matches('/'))
                    .join("cgroup.procs"),
                "7\n42\n",
            )
            .expect("its processes");
            assert!(
                matches!(judged_process(1000, 42, &roots, &[ASKING]), Ok(0)),
                "{state}"
            );
            assert!(
                matches!(judged_process(1000, 7, &roots, &[ASKING]), Ok(0)),
                "{state}"
            );
        }
    }

    #[test]
    fn a_process_in_the_second_of_two_units_allowed_may_ask() {
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        // The first unit allowed does not run; the second lists the process.
        let roots = rooted(&at, Some("active"), &[&group_of(1000, &APPLICATION)]);
        assert!(matches!(
            judged_process(1000, 42, &roots, &[ASKING, APPLICATION]),
            Ok(1)
        ));
        // The first runs and lists others: the second is still read.
        let roots = rooted(
            &at,
            Some("active"),
            &[&group_of(1000, &APPLICATION), &group_of(1000, &ASKING)],
        );
        std::fs::write(
            roots
                .groups
                .join(group_of(1000, &ASKING).trim_start_matches('/'))
                .join("cgroup.procs"),
            "8\n",
        )
        .expect("others");
        assert!(matches!(
            judged_process(1000, 42, &roots, &[ASKING, APPLICATION]),
            Ok(1)
        ));
        // In both, the first that lists it.
        assert!(matches!(
            judged_process(1000, 42, &roots, &[APPLICATION, ASKING]),
            Ok(0)
        ));
        // The control: the same process, the second unit not allowed.
        assert!(matches!(
            judged_process(1000, 42, &roots, &[ASKING]),
            Err(Refusal::Outside { pid: 42, uid: 1000 })
        ));
    }

    #[test]
    fn a_process_in_a_unit_not_allowed_is_refused_and_said() {
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        let roots = rooted(&at, Some("active"), &[&group_of(1000, &APPLICATION)]);
        assert_eq!(
            judged_process(1000, 42, &roots, &[ASKING]).map_err(|refusal| said(&refusal)),
            Err("process 42 of user 1000 is in none of the units that may ask".to_owned())
        );
        // No unit allowed: nobody may ask.
        let roots = rooted(&at, Some("active"), &[&group_of(1000, &ASKING)]);
        assert!(matches!(
            judged_process(1000, 42, &roots, &[]),
            Err(Refusal::Outside { pid: 42, uid: 1000 })
        ));
    }

    #[test]
    fn a_person_not_logged_in_is_refused() {
        let at = tempfile::tempdir().expect("a directory");
        for (state, expected) in [
            (Some("lingering"), State::Lingering),
            (Some("closing"), State::Closing),
            (Some("offline"), State::Offline),
            (None, State::Offline),
        ] {
            let roots = rooted(at.path(), state, &[&group_of(1000, &ASKING)]);
            let refusal = judged_process(1000, 42, &roots, &[ASKING]).expect_err("refused");
            assert!(
                matches!(refusal, Refusal::NotLoggedIn { uid: 1000, state } if state == expected),
                "{}",
                said(&refusal)
            );
        }
        let roots = rooted(at.path(), Some("lingering"), &[]);
        assert_eq!(
            judged_process(1000, 42, &roots, &[ASKING]).map_err(|refusal| said(&refusal)),
            Err("user 1000 is not logged in: logind says lingering".to_owned())
        );
    }

    #[test]
    fn a_process_outside_the_person_s_unit_is_refused() {
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        // Process 42 in every other group, and none in the unit's group of
        // user 1000; and a unit that does not run at all.
        let others: [&[&str]; 2] = [
            &[
                "/user.slice/user-1000.slice/user@1000.service/app.slice/atomos-asking.service",
                "/user.slice/user-1000.slice/user@1000.service/session.slice/impostor.service",
                "/user.slice/user-1001.slice/user@1001.service/session.slice/atomos-asking.service",
                "/user.slice/user-1000.slice/session-3.scope",
                "/system.slice/atomos-asking.service",
            ],
            &[],
        ];
        for groups in others {
            let roots = rooted(&at, Some("active"), groups);
            let refusal = judged_process(1000, 42, &roots, &[ASKING]).expect_err("refused");
            assert_eq!(
                said(&refusal),
                "process 42 of user 1000 is in none of the units that may ask"
            );
        }
        // Process 43 is not one of the unit's.
        let roots = rooted(&at, Some("active"), &[&group_of(1000, &ASKING)]);
        assert!(matches!(
            judged_process(1000, 43, &roots, &[ASKING]),
            Err(Refusal::Outside { pid: 43, uid: 1000 })
        ));
    }

    #[test]
    fn a_record_or_a_group_that_does_not_read_is_refused_and_said_whole() {
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        let roots = rooted(&at, Some("asleep"), &[&group_of(1000, &ASKING)]);
        assert_eq!(
            judged_process(1000, 42, &roots, &[ASKING]).map_err(|refusal| said(&refusal)),
            Err(
                "logind's record of user 1000 does not read: logind's record of the person \
                 says the state \"asleep\", which is none of logind's"
                    .to_owned()
            )
        );
        let roots = rooted(&at, Some("active"), &[&group_of(1000, &ASKING)]);
        let procs = roots
            .groups
            .join(group_of(1000, &ASKING).trim_start_matches('/'))
            .join("cgroup.procs");
        std::fs::write(&procs, "42\nforty-two\n").expect("written");
        assert_eq!(
            judged_process(1000, 42, &roots, &[ASKING]).map_err(|refusal| said(&refusal)),
            Err(
                "the processes of user 1000's atomos-asking.service do not read: the line \
                 \"forty-two\" of the group's processes is no process ID"
                    .to_owned()
            )
        );
        // A unit allowed after one that does not read is never reached: the
        // process in it is refused, not admitted past a list nobody read.
        let other = roots
            .groups
            .join(group_of(1000, &APPLICATION).trim_start_matches('/'));
        std::fs::create_dir_all(&other).expect("a group");
        std::fs::write(other.join("cgroup.procs"), "42\n").expect("its processes");
        assert!(matches!(
            judged_process(1000, 42, &roots, &[ASKING, APPLICATION]),
            Err(Refusal::Unlisted { uid: 1000, unit, .. }) if unit == "atomos-asking.service"
        ));
        assert!(matches!(
            judged_process(1000, 42, &roots, &[APPLICATION, ASKING]),
            Ok(0)
        ));
        // A list that is there and cannot be read: a directory.
        std::fs::remove_file(&procs).expect("removed");
        std::fs::create_dir(&procs).expect("a directory in its place");
        let refusal = judged_process(1000, 42, &roots, &[ASKING]).expect_err("refused");
        assert!(
            matches!(&refusal, Refusal::Unreadable { path, .. } if path.ends_with("cgroup.procs")),
            "{}",
            said(&refusal)
        );
        // logind's record that is there and cannot be read: a directory.
        std::fs::remove_file(roots.users.join("1000")).expect("removed");
        std::fs::create_dir(roots.users.join("1000")).expect("a directory in its place");
        let refusal = judged_process(1000, 42, &roots, &[ASKING]).expect_err("refused");
        assert!(
            matches!(&refusal, Refusal::Unreadable { path, .. } if path.ends_with("users/1000")),
            "{}",
            said(&refusal)
        );
    }

    #[test]
    fn a_unit_whose_slice_or_name_is_no_component_is_refused_before_anything_is_read() {
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        // Logind's record and every group a word could reach are there to
        // be read: a refusal is the name's, not a file's.
        let roots = rooted(&at, Some("active"), &[&group_of(1000, &ASKING)]);
        for word in ["", ".", "..", "a/b", "/", "a\0b"] {
            for unit in [
                UserUnit {
                    slice: word,
                    name: ASKING.name,
                },
                UserUnit {
                    slice: ASKING.slice,
                    name: word,
                },
            ] {
                // Allowed after a unit that lists the process, and before.
                for allowed in [[ASKING, unit], [unit, ASKING]] {
                    let refusal = judged_process(1000, 42, &roots, &allowed).expect_err("refused");
                    assert!(
                        matches!(&refusal, Refusal::Unnamable { unit } if unit == word),
                        "{word:?}: {}",
                        said(&refusal)
                    );
                }
            }
        }
        // Nothing is read: logind's record, which cannot be read, refuses
        // only a unit that is named.
        std::fs::remove_file(roots.users.join("1000")).expect("removed");
        std::fs::create_dir(roots.users.join("1000")).expect("a directory in its place");
        let unnamed = UserUnit {
            slice: "..",
            name: ASKING.name,
        };
        assert_eq!(
            judged_process(1000, 42, &roots, &[unnamed]).map_err(|refusal| said(&refusal)),
            Err("\"..\" is no unit's name".to_owned())
        );
        assert!(matches!(
            judged_process(1000, 42, &roots, &[ASKING]),
            Err(Refusal::Unreadable { .. })
        ));
        let roots = rooted(&at, Some("active"), &[&group_of(1000, &ASKING)]);
        // The control: a dot inside a word is a name's, as `session.slice`.
        let dotted = UserUnit {
            slice: "session.slice",
            name: "a..b.service",
        };
        assert!(matches!(
            judged_process(1000, 42, &roots, &[dotted]),
            Err(Refusal::Outside { pid: 42, uid: 1000 })
        ));
    }

    // Requirement: a caller whose process the kernel cannot name is judged
    // by nothing of its process (R22.35). Technique: each answer of
    // getsockopt(SO_PEERPIDFD) a connection can have; oracle: socket(7)
    // and pidfd_open(2) -- no task is a process gone, anything else is
    // untold.
    #[test]
    fn a_caller_whose_process_is_not_named_is_gone_or_untold_by_the_kernel_s_answer() {
        for (errno, gone) in [
            (Errno::SRCH, true),
            (Errno::INVAL, true),
            (Errno::MFILE, false),
            (Errno::NODATA, false),
        ] {
            let caller = Caller {
                user: User { uid: 1000 },
                process: Err(errno),
            };
            assert_eq!(caller.user().uid(), 1000);
            let refusal = caller.pidfd().map(drop).expect_err("no process");
            assert_eq!(matches!(refusal, Refusal::Gone), gone, "{errno:?}");
            assert_eq!(matches!(refusal, Refusal::Untold(_)), !gone, "{errno:?}");
        }
    }

    #[test]
    fn the_refusals_the_kernel_side_makes_say_what_failed() {
        assert_eq!(
            said(&Refusal::Untold(std::io::Error::from_raw_os_error(9))),
            "the kernel could not say who connected: Bad file descriptor (os error 9)"
        );
        assert_eq!(
            said(&Refusal::Unnamed(super::fdinfo::Error::Ended)),
            "the process that connected cannot be named: the process has ended"
        );
        assert_eq!(
            said(&Refusal::Gone),
            "the process that connected ended while it was judged"
        );
    }

    /// The desktop's sessions, the kind the tests allow first.
    const DESKTOP: SessionKind<'static> = SessionKind {
        class: "user",
        service: "atomos-desktop",
    };

    /// The greeter's, the second.
    const GREETER: SessionKind<'static> = SessionKind {
        class: "greeter",
        service: "atomos-greeter",
    };

    /// Roots of a test, anew at `at`, with no session yet.
    fn sessioned(at: &Path) -> Roots {
        rooted(at, Some("active"), &[])
    }

    /// Writes logind's record of session `id` -- `record` with its scope
    /// `session-<id>.scope` -- and the scope's processes `procs`.
    fn session(roots: &Roots, id: &str, uid: u32, record: &str, procs: &str) {
        std::fs::write(
            roots.sessions.join(id),
            format!("UID={uid}\nSCOPE=session-{id}.scope\n{record}"),
        )
        .expect("a record");
        let scope = roots
            .groups
            .join(format!("user.slice/user-{uid}.slice/session-{id}.scope"));
        std::fs::create_dir_all(&scope).expect("a scope");
        std::fs::write(scope.join("cgroup.procs"), procs).expect("its processes");
    }

    /// A record of the desktop's kind led by process 42, in `state`.
    fn desktop(state: &str) -> String {
        format!("CLASS=user\nSERVICE=atomos-desktop\nLEADER=42\nSTATE={state}\n")
    }

    #[test]
    fn a_session_s_leader_and_its_other_processes_are_found_and_told_apart() {
        let at = tempfile::tempdir().expect("a directory");
        let roots = sessioned(at.path());
        session(&roots, "c1", 1000, &desktop("active"), "42\n43\n");
        // Its FIFO beside it is no record; the person's service manager's
        // session beside it, which logind writes without a scope (the DQ-3
        // spike), holds no process.
        std::fs::write(roots.sessions.join("c1.ref"), "").expect("a FIFO's place");
        std::fs::write(
            roots.sessions.join("1"),
            "UID=1000\nCLASS=manager-early\nSERVICE=atomos-desktop\nLEADER=42\nSTATE=online\n",
        )
        .expect("a record");
        let found = |pid| judged_session_process(1000, pid, &roots, &[GREETER, DESKTOP]).ok();
        let expected = |leader, foreground| {
            Some(InSession {
                kind: 1,
                id: "c1".to_owned(),
                leader,
                foreground,
            })
        };
        assert_eq!(found(42), expected(true, false));
        assert_eq!(found(43), expected(false, false));
        // An online session, not in the foreground, is one too.
        session(&roots, "c1", 1000, &desktop("online"), "42\n");
        assert_eq!(found(42), expected(true, false));
        // On its seat, in the foreground and behind.
        let seated = format!("{}SEAT=seat0\nACTIVE=1\n", desktop("active"));
        session(&roots, "c1", 1000, &seated, "42\n");
        assert_eq!(found(42), expected(true, true));
        session(
            &roots,
            "c1",
            1000,
            &seated.replace("ACTIVE=1", "ACTIVE=0"),
            "42\n",
        );
        assert_eq!(found(42), expected(true, false));
    }

    #[test]
    fn a_process_of_no_session_allowed_is_refused_and_said() {
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        let refused = |roots: &Roots| {
            judged_session_process(1000, 42, roots, &[DESKTOP]).map_err(|refusal| said(&refusal))
        };
        let sessionless =
            Err("process 42 of user 1000 is in none of the sessions that may ask".to_owned());
        // No session at all, and no directory of them.
        let roots = sessioned(&at);
        assert_eq!(refused(&roots), sessionless);
        std::fs::remove_dir(&roots.sessions).expect("removed");
        assert_eq!(refused(&roots), sessionless);
        // Of another person; of another class; of another PAM service;
        // opening or closing; and one whose scope holds others only, or that has no
        // scope's group at all.
        let others = [
            ("1001", desktop("active"), "42\n"),
            (
                "1000",
                "CLASS=greeter\nSERVICE=atomos-desktop\nLEADER=42\nSTATE=active\n".to_owned(),
                "42\n",
            ),
            (
                "1000",
                "CLASS=user\nSERVICE=login\nLEADER=42\nSTATE=active\n".to_owned(),
                "42\n",
            ),
            ("1000", desktop("opening"), "42\n"),
            ("1000", desktop("closing"), "42\n"),
            ("1000", desktop("active"), "7\n"),
        ];
        for (uid, record, procs) in others {
            let roots = sessioned(&at);
            session(&roots, "3", uid.parse().expect("a user"), &record, procs);
            assert_eq!(refused(&roots), sessionless, "{uid} {record}");
            // The control: as the desktop's session of person 1000 holding
            // the process, it passes.
            session(&roots, "3", 1000, &desktop("active"), "42\n");
            assert!(refused(&roots).is_ok(), "{uid} {record}");
        }
        let roots = sessioned(&at);
        std::fs::write(
            roots.sessions.join("4"),
            format!("UID=1000\nSCOPE=session-4.scope\n{}", desktop("active")),
        )
        .expect("a record");
        assert_eq!(refused(&roots), sessionless);
        // A record gone between the directory's reading and its own -- a
        // link to nothing, here -- is a session closed.
        let roots = sessioned(&at);
        std::os::unix::fs::symlink(at.join("nothing"), roots.sessions.join("5")).expect("a link");
        assert_eq!(refused(&roots), sessionless);
    }

    #[test]
    fn a_record_that_does_not_read_refuses_none_but_its_own() {
        let at = tempfile::tempdir().expect("a directory");
        let roots = sessioned(at.path());
        let found = |pid| judged_session_process(1000, pid, &roots, &[DESKTOP]).ok();
        // Beside the desktop's session c3: a record that does not read, one
        // in a state logind does not write, and one that is no file -- each
        // read before c3, none of them refusing its leader.
        session(&roots, "c3", 1000, &desktop("active"), "42\n");
        std::fs::write(roots.sessions.join("c1"), "UID=1000\n").expect("a record");
        session(&roots, "c2", 1000, &desktop("dormant"), "43\n");
        std::fs::create_dir(roots.sessions.join("c0")).expect("a directory");
        let c3 = Some(InSession {
            kind: 0,
            id: "c3".to_owned(),
            leader: true,
            foreground: false,
        });
        assert_eq!(found(42), c3);
        // The malformed session's own process is in no session that may ask.
        assert_eq!(found(43), None);
    }

    /// The login screen's unit, as the tests judge a caller by it.
    const SCREEN: &str = "atomos-greeter.service";

    /// A caller judged by [`Caller::judged_in_session`] against [`SCREEN`]
    /// under `roots`: the test's own process at the other end of a socket
    /// pair, as the kernel names it.
    fn judged_screen(roots: &Roots, unit: &str) -> Result<super::Judged<()>, Refusal> {
        let (near, _far) = std::os::unix::net::UnixStream::pair().expect("a pair");
        Caller::of(&near)
            .expect("named by the kernel")
            .judged_in_session(roots, unit)
    }

    /// Writes that the group of [`SCREEN`] in user `uid`'s session slice
    /// lists `procs`.
    fn listing(roots: &Roots, uid: u32, procs: &str) {
        let group = roots
            .groups
            .join(super::unit::session_group(uid, SCREEN).trim_start_matches('/'));
        std::fs::create_dir_all(&group).expect("a group");
        std::fs::write(group.join("cgroup.procs"), procs).expect("its processes");
    }

    /// Requirement: the login daemon answers the login screen by its unit
    /// in its account's session slice, and nothing else of that account's
    /// (block greeterunit; decision 0216's root-owned path). Technique:
    /// equivalence partitioning of where the process is listed. Oracle:
    /// the unit's own group's `cgroup.procs`, at the one path
    /// `unit::session_group` writes, of the user the kernel names.
    #[test]
    fn a_process_of_the_unit_in_its_own_session_slice_is_judged_its_unit_s() {
        let at = tempfile::tempdir().expect("a directory");
        let uid = atomos_syscall::process::getuid().as_raw();
        let own = std::process::id();
        let roots = rooted(&at.path().join("listed"), None, &[]);
        listing(&roots, uid, &format!("7\n{own}\n"));
        let judged = judged_screen(&roots, SCREEN).expect("its unit's");
        assert_eq!(judged.user().uid(), uid);
        assert_eq!(judged.pid(), own);
        // Not listed there: another process of the unit's, the unit not
        // running, and the unit of the same name in another user's session
        // slice that lists the process.
        let outside = |roots: &Roots| {
            judged_screen(roots, SCREEN)
                .map(|_| ())
                .map_err(|refusal| said(&refusal))
        };
        let expected = Err(format!(
            "process {own} of user {uid} is in none of the units that may ask"
        ));
        let roots = rooted(&at.path().join("other"), None, &[]);
        listing(&roots, uid, "7\n");
        assert_eq!(outside(&roots), expected);
        let roots = rooted(&at.path().join("stopped"), None, &[]);
        assert_eq!(outside(&roots), expected);
        let roots = rooted(&at.path().join("another's"), None, &[]);
        listing(&roots, uid.wrapping_add(1), &format!("{own}\n"));
        assert_eq!(outside(&roots), expected);
        // Another unit's name, its own group listing the process.
        let roots = rooted(&at.path().join("named"), None, &[]);
        listing(&roots, uid, &format!("{own}\n"));
        assert_eq!(
            judged_screen(&roots, "atomos-greeter-session.service")
                .map(|_| ())
                .map_err(|refusal| said(&refusal)),
            expected
        );
    }

    /// Requirement: a unit that is no component is refused before anything
    /// is read, and a group's processes that do not read are refused and
    /// said whole. Technique: error guessing. Oracle: [`Refusal`]'s texts.
    #[test]
    fn a_unit_judged_by_its_session_group_fails_closed_and_says_why() {
        let at = tempfile::tempdir().expect("a directory");
        let uid = atomos_syscall::process::getuid().as_raw();
        let roots = rooted(&at.path().join("roots"), None, &[]);
        for unit in ["", ".", "..", "a/b.service", "a\0.service"] {
            assert!(
                matches!(judged_screen(&roots, unit), Err(Refusal::Unnamable { .. })),
                "{unit:?}"
            );
        }
        listing(&roots, uid, "forty-two\n");
        assert_eq!(
            judged_screen(&roots, SCREEN)
                .map(|_| ())
                .map_err(|refusal| said(&refusal)),
            Err(format!(
                "the processes of user {uid}'s {SCREEN} do not read: the line \"forty-two\" of \
                 the group's processes is no process ID"
            ))
        );
        // A group's processes that are no file.
        let roots = rooted(&at.path().join("unreadable"), None, &[]);
        let group = roots
            .groups
            .join(super::unit::session_group(uid, SCREEN).trim_start_matches('/'));
        std::fs::create_dir_all(group.join("cgroup.procs")).expect("a directory in its place");
        assert!(matches!(
            judged_screen(&roots, SCREEN),
            Err(Refusal::Unreadable { .. })
        ));
    }

    /// The test agent's unit and slice, as the tests judge a caller by
    /// them.
    const AGENT: (&str, &str) = ("atomos-test.slice", "atomos-testd.service");

    /// The test's own process, at the other end of a socket pair as the
    /// kernel names it, judged by [`Caller::judged_in_system_unit`] under
    /// `roots` against `slice` and `unit`.
    fn judged_agent(
        roots: &Roots,
        (slice, unit): (&str, &str),
    ) -> Result<super::Judged<()>, Refusal> {
        let (near, _far) = std::os::unix::net::UnixStream::pair().expect("a pair");
        Caller::of(&near)
            .expect("named by the kernel")
            .judged_in_system_unit(roots, slice, unit)
    }

    /// The agent's own group below the groups' root, as systemd places
    /// it: `atomos-test.slice` in `atomos.slice`, by its name's dash.
    const AGENT_GROUP: &str = "atomos.slice/atomos-test.slice/atomos-testd.service";

    /// Writes that the group at `group` below the groups' root lists
    /// `procs`.
    fn listing_system(roots: &Roots, group: &str, procs: &str) {
        let group = roots.groups.join(group);
        std::fs::create_dir_all(&group).expect("a group");
        std::fs::write(group.join("cgroup.procs"), procs).expect("its processes");
    }

    /// Requirement: the compositor answers its observer by the test
    /// agent's system unit alone (the session road, D-20261227-1526-4;
    /// decision 0216's root-owned path). Technique: equivalence
    /// partitioning of where the process is listed, and error guessing of
    /// the names. Oracle: the unit's own group's `cgroup.procs`, at
    /// `<slice>/<unit>` with the slice nested by its name's dashes, as
    /// systemd places it (systemd.slice(5)).
    #[test]
    fn a_process_of_a_system_unit_is_judged_by_its_own_group_alone() {
        let at = tempfile::tempdir().expect("a directory");
        let uid = atomos_syscall::process::getuid().as_raw();
        let own = std::process::id();
        let roots = rooted(&at.path().join("listed"), None, &[]);
        listing_system(&roots, AGENT_GROUP, &format!("7\n{own}\n"));
        let judged = judged_agent(&roots, AGENT).expect("its unit's");
        assert_eq!(judged.user().uid(), uid);
        assert_eq!(judged.pid(), own);
        let refused = |roots: &Roots, named: (&str, &str)| {
            judged_agent(roots, named)
                .map(|_| ())
                .map_err(|refusal| said(&refusal))
        };
        let outside = Err(format!(
            "process {own} of user {uid} is in none of the units that may ask"
        ));
        // Another process of the unit's; the unit not running; the same
        // unit's name in another slice, another unit in the slice, and the
        // slice's name at the groups' root, where systemd never places a
        // slice whose name holds a dash, each listing the process.
        let roots = rooted(&at.path().join("other"), None, &[]);
        listing_system(&roots, AGENT_GROUP, "7\n");
        assert_eq!(refused(&roots, AGENT), outside);
        let roots = rooted(&at.path().join("stopped"), None, &[]);
        assert_eq!(refused(&roots, AGENT), outside);
        let roots = rooted(&at.path().join("elsewhere"), None, &[]);
        for group in [
            "system.slice/atomos-testd.service",
            "atomos.slice/atomos-test.slice/atomos-other.service",
            "atomos-test.slice/atomos-testd.service",
            "atomos.slice/atomos-testd.service",
        ] {
            listing_system(&roots, group, &format!("{own}\n"));
        }
        assert_eq!(refused(&roots, AGENT), outside);
        // A slice of no dash is the group at the root.
        let roots = rooted(&at.path().join("system"), None, &[]);
        listing_system(
            &roots,
            "system.slice/atomos-testd.service",
            &format!("{own}\n"),
        );
        assert_eq!(refused(&roots, ("system.slice", AGENT.1)), Ok(()));
        // Names that are no component, refused before anything is read.
        for named in [
            ("", AGENT.1),
            (AGENT.0, ".."),
            ("a/b.slice", AGENT.1),
            (AGENT.0, "a\0.service"),
            // No slice systemd takes: no `.slice`, the root slice, and an
            // empty part between dashes.
            ("atomos-test", AGENT.1),
            ("-.slice", AGENT.1),
            ("atomos--test.slice", AGENT.1),
            ("-atomos.slice", AGENT.1),
        ] {
            assert!(
                matches!(judged_agent(&roots, named), Err(Refusal::Unnamable { .. })),
                "{named:?}"
            );
        }
        // A group's processes that do not read.
        let roots = rooted(&at.path().join("unread"), None, &[]);
        listing_system(&roots, AGENT_GROUP, "forty-two\n");
        assert_eq!(
            refused(&roots, AGENT),
            Err(format!(
                "the processes of user {uid}'s {} do not read: the line \"forty-two\" of \
                 the group's processes is no process ID",
                AGENT.1
            ))
        );
    }

    #[test]
    fn what_does_not_read_is_refused_and_said_whole() {
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        let refused = |roots: &Roots| {
            judged_session_process(1000, 42, roots, &[DESKTOP]).map_err(|refusal| said(&refusal))
        };
        // A scope's processes that do not read.
        let roots = sessioned(&at);
        session(&roots, "c1", 1000, &desktop("active"), "forty-two\n");
        assert_eq!(
            refused(&roots),
            Err(
                "the processes of user 1000's session-c1.scope do not read: the line \
                 \"forty-two\" of the group's processes is no process ID"
                    .to_owned()
            )
        );
        // A directory of records that is none.
        let roots = sessioned(&at);
        std::fs::remove_dir(&roots.sessions).expect("removed");
        std::fs::write(&roots.sessions, "").expect("a file");
        assert!(matches!(
            judged_session_process(1000, 42, &roots, &[DESKTOP]),
            Err(Refusal::Unreadable { .. })
        ));
    }
}
