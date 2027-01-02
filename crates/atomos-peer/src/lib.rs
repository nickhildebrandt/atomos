// SPDX-License-Identifier: Apache-2.0

//! A peer named by its pidfd and admitted by one typed rule (rulebook
//! R22.35, decision 0216 and its amendments): who is at the other end of a
//! Unix socket, and whether the service lets it ask. The one way every
//! service names who connected and judges it: a [`User`] where the
//! service admits every user and keeps what it is asked per user -- the
//! scan service, the search feed and the forecast service: [`Rule::AnyUser`]
//! and nothing else, stated by the type, which opens nothing; a [`Caller`],
//! judged by the service's [`Rule`]s into an [`Admitted`] caller
//! ([`Caller::admitted`], [`admission`]) -- the power service, the Network
//! Manager, the broker that wakes the machine (decision 0138), the location
//! service (decision 0201), the login daemon, the compositor's observer and
//! the compositor's bus callers ([`admitted_pidfd`]) --, or placed where its process runs ([`mod@unit`]: the
//! keyring's system units, the Secret Service's and the portal's person's
//! units). A service's handler of a connection's requests takes the one or
//! the other as a parameter its type requires. **The policy is each
//! service's, the judgment is this crate's:** a service states who may ask
//! as data, a list of rules, and one function judges it.
//!
//! **A person's own service serves its person alone** (the person's-user
//! bound, coretech-r46 B1): the compositor, the session manager, the
//! console host, the Secret Service, the portal, the notification daemon
//! and the shell state their rules with the person they serve
//! ([`PersonService`]), and a caller of another user is refused whichever
//! of their rules admits it ([`Refusal::Unserved`]) -- one judgement over
//! the whole rule set, never a rule beside the others, which would admit
//! more, not less. A service of the machine's -- the realtime grant, whose
//! callers are each person's sound server and compositor -- states its
//! rules alone ([`Caller::admitted`], [`admitted_pidfd`]).
//!
//! A rule that reads the process judges it as follows:
//!
//! 1. the kernel names the process at the other end by a pidfd
//!    (`SO_PEERPIDFD`), which names that process for as long as it is open,
//!    whatever reuses its number, and the user it ran as when it connected
//!    (`SO_PEERCRED`): a [`Caller`];
//! 2. logind's records and the control groups' files say where the process
//!    is -- a unit of its person's own service manager ([`group_of`]), the
//!    person logged in ([`logind`]); a session's scope ([`session`]); the
//!    session polkitd places it in ([`admission::placed_session`]) --, as the
//!    groups' `cgroup.procs` list them ([`members`]): everyone's to read,
//!    so that the service sees no other user's `/proc`
//!    (`ProtectProc=invisible` kept);
//! 3. the process is still there after all of that: its pidfd is not yet
//!    readable, as a pidfd is once its process ends. A process that ended
//!    while it was judged, whose number another may have taken, was never
//!    what was judged.
//!
//! **logind's state is read here alone, exactly as sd-login reads it**
//! (makeshift B3-29; Nick, 2026-12-23 07:20): the lines of a person's and a
//! session's records that `sd_uid_get_*(3)` and `sd_session_get_*(3)`
//! read, of the systemd atomos builds ([`logind`], [`session`]). Asking
//! logind over its bus (`org.freedesktop.login1`) would take a bus client
//! this crate does not have (point 3: `atomos-syscall` alone).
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
//! process of theirs (decision 0138, "What it costs"). A session's scope is
//! not delegated: a process cannot move itself into one, and a session's
//! leader is named once, when it opens.
//!
//! The files are read under [`Roots`], the control groups' file system and
//! logind's directory on a machine, a test's own directories in a test.
//!
//! A service that judges or records a caller by its account names the
//! [`User`] by the machine's [`accounts`].
//!
//! A message bus names a connection whole -- its user and group, its
//! supplementary groups, its process -- by its [`Credentials`]: the bus's
//! broker, whose policy judges users and groups.
//!
//! The same reader of a process's group tells a program which unit it runs
//! in itself, and so what that unit held at most ([`peak`]): what a unit
//! instantiated for one connection, or one whose machine reboots after it,
//! says as it ends (measurement 0240, amended 2026-12-26).
//!
//! The users a process runs as -- its real, effective, saved and file
//! system user IDs -- are read from its `/proc/<pid>/status` by
//! [`status::read`], the one reader of that file's `Uid:` line.
//!
//! And who holds the other end of a TCP connection of this machine's
//! ([`tcp`]): TCP has no `SO_PEERCRED`, so the kernel's sockets'
//! diagnostics say the account of the other end's socket, asked by the
//! connection's exact four-tuple -- a second way of the one question, for
//! that transport alone. What it proves is its own type, never a
//! [`Caller`] or a [`User`], and no [`Rule`] admits by it.

#![forbid(unsafe_code)]

pub mod accounts;
pub mod admission;
pub mod fdinfo;
pub mod logind;
pub mod members;
pub mod peak;
pub mod session;
pub mod status;
pub mod tcp;
pub mod unit;

use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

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

/// A person's desktop session: of class `user`, opened through the PAM
/// service of the desktop module's session unit, `atomos-desktop`. The one
/// identity of it every service that judges a desktop's caller reads -- the
/// login daemon, the polkit agent and the realtime grant (archreview-r38
/// addendum to the brief sessionunits) -- so that a change of its class is
/// one line.
pub const DESKTOP_SESSION: SessionKind<'static> = SessionKind {
    class: "user",
    service: "atomos-desktop",
};

/// A unit of the system's manager whose process a [`Rule::SystemUnit`]
/// admits: the one kind of a caller in a system unit (coretech-r96 N-E1),
/// its slice, its name and the account it runs as said by its variant.
/// In a user's session slice ([`unit::session_slices`]), a group of
/// root's that no process of the user's can join (D-20261223-0720-3,
/// D-20261223-0822), it runs as the user whose slice it is; in the
/// system's slice ([`unit::system_group`]) or another slice of the system's
/// manager ([`unit::slice_group`]), as the [`Account`] it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemUnit<'a> {
    /// A system unit of its own run as its user -- the login screen:
    /// `user-<uid>-session.slice/<name>`. Its name is one component of a
    /// path, as a [`UserUnit`]'s are, or refused before any file is read
    /// ([`Refusal::Unnamable`]).
    Own(&'a str),
    /// The person's instance of a session service:
    /// `user-<uid>-session.slice/<name>@<uid>.service`
    /// ([`unit::SessionService::instance`]). Its name was checked as it was
    /// made, as the build makes each constant of it ([`unit::PIPEWIRE`]).
    Person(unit::SessionService),
    /// A unit in the system's slice, `system.slice/<name>`, run as the
    /// account named: another system service of an account of its own --
    /// a person's credential store, whichever account. Its name is one
    /// component of a path, as [`SystemUnit::Own`]'s is.
    System(&'a str, Account),
    /// A unit in another slice of the system's manager than
    /// `system.slice`, `<slice>/<name>` with the slice nested by its name's
    /// dashes as systemd places it ([`unit::slice_groups`]), run as the
    /// account named: the test agent in `atomos-test.slice`, the session's
    /// one observer (the session road, D-20261227-1526-4). Its slice is
    /// one systemd takes below the root and never `system.slice`, whose
    /// units are [`SystemUnit::System`]'s alone, so that no unit has two
    /// spellings; its slice and its name are each one component of a path
    /// -- each refused otherwise before any file is read
    /// ([`Refusal::Unnamable`]).
    Slice(&'a str, &'a str, Account),
}

impl<'a> SystemUnit<'a> {
    /// Its name, as `atomos-greeter.service`, or the session service's, as
    /// `pipewire.service`.
    #[must_use]
    pub const fn name(&self) -> &'a str {
        match self {
            Self::Own(name) | Self::System(name, _) | Self::Slice(_, name, _) => name,
            Self::Person(service) => service.word(),
        }
    }

    /// Its control group for user `uid`, as [`unit::session_group`],
    /// [`unit::system_group`] and [`unit::slice_group`] write it: the
    /// person's instance for a session service.
    #[must_use]
    pub fn group(&self, uid: u32) -> String {
        match self {
            Self::Own(name) => unit::session_group(uid, name),
            Self::Person(service) => unit::session_group(uid, &service.instance(uid)),
            Self::System(name, _) => unit::system_group(name),
            Self::Slice(slice, name, _) => unit::slice_group(slice, name),
        }
    }

    /// Whether a process of user `uid` runs as the account it must: in a
    /// session slice the slice's own user, which [`SystemUnit::group`] names
    /// by `uid`; in the system's slice its [`Account`].
    #[must_use]
    pub const fn runs_as(&self, uid: u32) -> bool {
        match self {
            Self::Own(_) | Self::Person(_) => true,
            Self::System(_, account) | Self::Slice(_, _, account) => account.is(uid),
        }
    }
}

/// The account a [`SystemUnit::System`]'s or a [`SystemUnit::Slice`]'s
/// process must run as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Account {
    /// Whichever account: the unit's group alone says the process.
    Any,
    /// Root's.
    Root,
    /// The account of this user ID: an account of the image's.
    Uid(u32),
}

impl Account {
    /// Whether user `uid` is it.
    #[must_use]
    pub const fn is(self, uid: u32) -> bool {
        match self {
            Self::Any => true,
            Self::Root => uid == 0,
            Self::Uid(own) => uid == own,
        }
    }
}

impl std::fmt::Display for Account {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Any => formatter.write_str("any account"),
            Self::Root => formatter.write_str("root"),
            Self::Uid(uid) => write!(formatter, "user {uid}"),
        }
    }
}

/// A process found in a session that may ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InSession {
    /// The session's ID, the name of logind's record.
    pub id: String,
    /// Whether the process is the session's leader: the one that opened it
    /// -- a system unit's main process -- rather than one it started.
    pub leader: bool,
}

/// Which processes of a session a [`Rule::Session`] admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The session's leader alone: the process that opened it, a system
    /// unit's main process with `PAMName=`, which logind names once.
    Leader,
    /// Any process of the session's scope, its leader among them.
    Member,
}

/// A kind of caller a service admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule<'a> {
    /// Every user the kernel names: a service that keeps what it is asked
    /// per user, so that no person reaches another's.
    AnyUser,
    /// The user of this ID: root, or an account of the image's.
    User(u32),
    /// A process of this unit of its person's own service manager, the
    /// person logged in.
    PersonUnit(UserUnit<'a>),
    /// A process of an open logind session of this kind, in this role.
    Session(SessionKind<'a>, Role),
    /// A process of this unit of the system's manager, listed in the unit's
    /// own group ([`SystemUnit::group`]) and run as the account it must
    /// ([`SystemUnit::runs_as`]): a part of a session the image runs as a
    /// unit of its own in its user's session slice -- the login screen --,
    /// the person's instance of a session service there -- the sound
    /// server --, or a system service in the system's slice -- a person's
    /// credential store.
    SystemUnit(SystemUnit<'a>),
    /// A process of the person in front of the machine: its session in
    /// the foreground of a seat, opened at the machine.
    ActiveLocalSession,
    /// The user of an active local session: a user one of whose sessions,
    /// whichever -- a text console's as well as the desktop's --, is in the
    /// foreground of a seat and opened at the machine. The person in front,
    /// whichever session their process is placed in: a rule of the user
    /// alone, which reads nothing of the process.
    ActiveLocalUser,
}

impl Rule<'_> {
    /// Whether the rule asks about the caller's process, not only its
    /// user.
    #[must_use]
    pub fn reads_the_process(&self) -> bool {
        !matches!(self, Self::AnyUser | Self::User(_) | Self::ActiveLocalUser)
    }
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
    /// No rule of the service's admits the caller ([`admission`]).
    #[error(
        "{} of user {uid} is admitted by none of the rules{}",
        pid.map_or_else(|| "a process".to_owned(), |pid| format!("process {pid}")),
        if why.is_empty() { String::new() } else { format!(": {why}") }
    )]
    Unadmitted {
        /// Its user.
        uid: u32,
        /// The process, where a rule read it.
        pid: Option<u32>,
        /// Why each rule does not admit it, in their order.
        why: String,
    },
    /// The person's slice holds more groups than are read to find a
    /// process in it ([`admission::MOST_GROUPS`]).
    #[error("user {uid}'s slice holds more than {} groups", admission::MOST_GROUPS)]
    Overgrown {
        /// The person's user.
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
    /// A rule of a person's own service admits a caller of another user
    /// than the person it serves ([`PersonService`]): the rule by its
    /// index in the service's list, and what kind of user the caller is,
    /// never a value the caller sent.
    #[error("the caller rule {rule} admits runs as {user}, not as the person the service serves")]
    Unserved {
        /// The index of the rule that admits it.
        rule: usize,
        /// What kind of user it runs as.
        user: Stranger,
    },
    /// The process runs where apps run, and in no app's own unit.
    #[error("the process that connected runs where apps run, as no app")]
    NoApp(#[source] unit::Error),
}

/// The control group of user `uid`'s own service manager,
/// `user@<uid>.service` in `user-<uid>.slice` of `user.slice`: every unit
/// it starts has its group below, each the person's own.
#[must_use]
pub fn manager_group(uid: u32) -> String {
    format!("/user.slice/user-{uid}.slice/user@{uid}.service")
}

/// What kind of user a caller of a person's own service runs as that is
/// not the person it serves ([`Refusal::Unserved`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stranger {
    /// Root.
    Root,
    /// Another user than root and the person: another person, or an
    /// account of the image's.
    Another,
}

impl Stranger {
    /// The kind of user `uid` is, where it is not the person.
    #[must_use]
    pub fn of(uid: u32) -> Self {
        if uid == 0 { Self::Root } else { Self::Another }
    }
}

impl std::fmt::Display for Stranger {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Root => "root",
            Self::Another => "another user",
        })
    }
}

/// A person's own service's rules -- the compositor's, the session
/// manager's, the console host's, the Secret Service's, the portal's, the
/// notification daemon's, the shell's --: who of the person's may call it,
/// and the person it serves. The person's-user bound (coretech-r46 B1):
/// whichever of the rules admits a caller, one of another user than the
/// person is refused ([`Refusal::Unserved`]), so that no rule of a
/// person's own service -- [`Rule::AnyUser`], a unit's or a session's of
/// another person -- lets another user in. It is no [`Rule`] beside the
/// others: the first rule that admits is the verdict, so a rule more would
/// admit more callers, never fewer. The bound reads the user the kernel or
/// the bus names the caller's, never the service's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersonService<'a> {
    /// The person the service serves.
    person: u32,
    /// Who may call it, in their order.
    rules: &'a [Rule<'a>],
}

impl<'a> PersonService<'a> {
    /// The service of `person`, whose callers `rules` admit.
    #[must_use]
    pub const fn new(person: u32, rules: &'a [Rule<'a>]) -> Self {
        Self { person, rules }
    }

    /// Whether `caller` may ask ([`Caller::admitted`]), and is of the
    /// person: the user the kernel named at its `connect(2)`.
    ///
    /// # Errors
    ///
    /// As [`Caller::admitted`]'s; [`Refusal::Unserved`] for a caller a rule
    /// admits whose user is not the person.
    pub fn admitted(&self, caller: &Caller, roots: &Roots) -> Result<Admitted, Refusal> {
        let (rule, pid) = admitted(
            caller.user.uid,
            || caller.pidfd(),
            roots,
            self.rules,
            Some(self.person),
        )?;
        Ok(Admitted {
            user: caller.user,
            pid,
            rule,
        })
    }

    /// Whether the process `pidfd` names, running as `uid` -- the user the
    /// bus names the sender's (`GetConnectionCredentials`' `UnixUserID`)
    /// --, may ask ([`admitted_pidfd`]), and is of the person.
    ///
    /// # Errors
    ///
    /// As [`admitted_pidfd`]'s; [`Refusal::Unserved`] for a caller a rule
    /// admits whose user is not the person.
    pub fn admitted_pidfd(
        &self,
        pidfd: &impl AsFd,
        uid: u32,
        roots: &Roots,
    ) -> Result<usize, Refusal> {
        admitted(
            uid,
            || Ok(pidfd.as_fd()),
            roots,
            self.rules,
            Some(self.person),
        )
        .map(|(index, _)| index)
    }
}

/// The control group of `unit` of user `uid`'s manager.
#[must_use]
pub fn group_of(uid: u32, unit: &UserUnit<'_>) -> String {
    format!("{}/{}/{}", manager_group(uid), unit.slice, unit.name)
}

/// The user at the other end of a Unix socket, as the kernel named it when
/// the process there connected (`SO_PEERCRED`): the user the connection
/// speaks for, whatever that process does since. What a service takes that
/// admits every user ([`Rule::AnyUser`]) and keeps what it is asked per
/// user -- the scan service, the search feed and the forecast service: it
/// opens nothing, and holds nothing of the process.
///
/// Only the kernel makes one ([`User::of`], [`Admitted::user`],
/// [`Judged::user`]): a service's handler of a connection's requests takes
/// the `User` (or the [`Admitted`] or [`Judged`] caller) as a parameter, so that no handler can be written that serves a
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
        named(stream).map(|(user, _)| user).map_err(untold)
    }

    /// The user's ID.
    #[must_use]
    pub fn uid(self) -> u32 {
        self.uid
    }
}

/// Who is at the other end of a Unix socket, whole, as a message bus names
/// its connections (D-Bus's `GetConnectionCredentials`) and judges them by
/// its policy of users and groups: the [`User`] and the group it connected
/// as (`SO_PEERCRED`), its supplementary groups (`SO_PEERGROUPS`), its
/// process's number where this process's PID namespace sees it, and the
/// process itself by its pidfd (`SO_PEERPIDFD`) where the kernel names one
/// -- each as the kernel kept it at `connect(2)`. The bus's broker
/// (`atomos-bus`) names every connection by it.
#[derive(Debug)]
pub struct Credentials {
    /// The user it ran as when it connected.
    user: User,
    /// Its effective group then.
    gid: u32,
    /// Its supplementary groups then, in the kernel's order.
    groups: Vec<u32>,
    /// Its process's number, where this process's PID namespace sees it.
    pid: Option<u32>,
    /// Its pidfd, where the kernel named the process: `None` for a process
    /// ended and waited for before it was asked, whose number alone is
    /// known then.
    process: Option<OwnedFd>,
}

/// Why who is at the other end of a socket was not had whole
/// ([`Credentials::of`]): each refuses that connection alone, never the
/// service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Untold {
    /// The kernel could not say who connected (`SO_PEERCRED`), or its
    /// groups (`SO_PEERGROUPS`): the peer gone already, among the causes,
    /// which no policy of users or groups could judge.
    #[error("who is at its other end could not be read")]
    Kernel(#[source] Errno),
    /// No descriptor is left to hold its process by (`EMFILE`, the
    /// process's own limit, or `ENFILE`, the machine's), which it is judged
    /// by.
    #[error("no descriptor is left for the process of its user {uid}")]
    Unheld {
        /// The user it connected as.
        uid: u32,
        /// What the kernel answered.
        #[source]
        errno: Errno,
    },
}

impl Credentials {
    /// Who is at the other end of `stream`, as the kernel named it.
    ///
    /// # Errors
    ///
    /// [`Untold::Kernel`] where the kernel cannot say who connected or its
    /// groups; [`Untold::Unheld`] where no descriptor is left for its
    /// process's pidfd. A process that ended since it connected is no error
    /// here: its user still speaks for the connection.
    pub fn of(stream: &impl AsFd) -> Result<Self, Untold> {
        let (user, peer) = named(stream).map_err(Untold::Kernel)?;
        let process = held(Pidfd::of(stream), user.uid)?;
        let groups = atomos_syscall::net::sockopt::socket_peergroups(stream)
            .map_err(Untold::Kernel)?
            .into_iter()
            .map(atomos_syscall::process::Gid::as_raw)
            .collect();
        Ok(Self {
            user,
            gid: peer.gid.as_raw(),
            groups,
            pid: peer
                .pid
                .and_then(|pid| u32::try_from(pid.as_raw_nonzero().get()).ok()),
            process,
        })
    }

    /// The user it connected as.
    #[must_use]
    pub const fn user(&self) -> User {
        self.user
    }

    /// The group it connected as: its effective one.
    #[must_use]
    pub const fn gid(&self) -> u32 {
        self.gid
    }

    /// Its supplementary groups, in the kernel's order.
    #[must_use]
    pub fn groups(&self) -> &[u32] {
        &self.groups
    }

    /// Its process's number, where this process's PID namespace sees it.
    #[must_use]
    pub const fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// Its process's pidfd, taken: `None` where the kernel named none.
    #[must_use]
    pub fn into_process(self) -> Option<OwnedFd> {
        self.process
    }
}

/// The user at the other end of `stream`, and the rest of what the kernel
/// kept of the peer at `connect(2)` (`SO_PEERCRED`): the one reader of it,
/// for [`User`], [`Caller`] and [`Credentials`] alike.
fn named(stream: &impl AsFd) -> Result<(User, atomos_syscall::net::sockopt::UCred), Errno> {
    let peer = atomos_syscall::net::sockopt::socket_peercred(stream)?;
    Ok((
        User {
            uid: peer.uid.as_raw(),
        },
        peer,
    ))
}

/// What the kernel answered asked for the process at the other end of a
/// socket (`SO_PEERPIDFD`), told apart once for every reader of it:
/// [`Caller`]'s judgment and [`Credentials`]' naming.
#[derive(Debug)]
enum Pidfd {
    /// The process, held by its pidfd.
    Held(OwnedFd),
    /// The process ended and was waited for before the kernel was asked --
    /// its number free for any other: Linux 6.12 answers `EINVAL` then
    /// (`pidfd_prepare` finds no task), later kernels `ESRCH`.
    Gone,
    /// No descriptor is left to hold it by (`EMFILE`, the process's own
    /// limit, or `ENFILE`, the machine's).
    Unheld(Errno),
    /// Any other answer of the kernel's.
    Untold(Errno),
}

impl Pidfd {
    /// The process at the other end of `stream`, as the kernel answers.
    fn of(stream: &impl AsFd) -> Self {
        Self::answered(atomos_syscall::net::sockopt::socket_peerpidfd(stream))
    }

    /// What the kernel's `answer` is.
    fn answered(answer: Result<OwnedFd, Errno>) -> Self {
        match answer {
            Ok(pidfd) => Self::Held(pidfd),
            Err(Errno::SRCH | Errno::INVAL) => Self::Gone,
            Err(errno @ (Errno::MFILE | Errno::NFILE)) => Self::Unheld(errno),
            Err(errno) => Self::Untold(errno),
        }
    }
}

/// The pidfd of a peer of user `uid` as [`Credentials`] keeps it: `None`
/// for a process gone, whose user still speaks for the connection.
///
/// # Errors
///
/// [`Untold::Unheld`] where no descriptor is left for it (`EMFILE`,
/// `ENFILE`), and [`Untold::Kernel`] for any other answer but a process
/// gone.
fn held(pidfd: Pidfd, uid: u32) -> Result<Option<OwnedFd>, Untold> {
    match pidfd {
        Pidfd::Held(pidfd) => Ok(Some(pidfd)),
        Pidfd::Gone => Ok(None),
        Pidfd::Unheld(errno) => Err(Untold::Unheld { uid, errno }),
        Pidfd::Untold(errno) => Err(Untold::Kernel(errno)),
    }
}

/// The process at the other end of a Unix socket, as the kernel named it
/// when it connected: its [`User`] (`SO_PEERCRED`) and the process itself
/// by its pidfd (`SO_PEERPIDFD`), which names that process whatever later
/// takes its number. What a service takes that admits its caller by rules
/// ([`Caller::admitted`]): the power service, the Network Manager, the wake
/// broker, the location service and the login daemon; or that places its
/// process: the keyring and the Secret Service. A placement takes the
/// caller and closes its pidfd as it ends; an admission and a judgment of
/// its system unit borrow it, and a service that judges once drops it with
/// the judgment, so that the process is held no longer than it is judged --
/// what is left is the [`Admitted`] or [`Judged`] caller --, while one that
/// judges each call anew, or ends the process by its pidfd, holds it as
/// long as the connection.
///
/// The kernel keeps both from the moment of `connect(2)`: a caller named
/// after its process ended is still the user that connected, and a
/// judgment of its process refuses it ([`Refusal::Gone`]). So it keeps the
/// process's number as it was then ([`Caller::pid`]): what a bound a
/// service holds each process to is keyed by, never a judgment.
#[derive(Debug)]
pub struct Caller {
    /// The user it ran as when it connected.
    user: User,
    /// Its process's ID as the kernel gave it at the connection, where it
    /// gave one.
    pid: Option<u32>,
    /// Its pidfd, or what the kernel answered where it named none.
    process: Pidfd,
}

impl Caller {
    /// The process at the other end of `stream`, named by the kernel.
    ///
    /// # Errors
    ///
    /// [`Refusal::Untold`] where the kernel cannot say who connected, as
    /// for a descriptor that is no socket, or a vsock socket, whose peer is
    /// a machine named by its context ID and no process of this one's. A
    /// process that ended since it connected is no error here: its user
    /// still speaks for the connection, and a judgment of the process
    /// refuses it.
    pub fn of(stream: &impl AsFd) -> Result<Self, Refusal> {
        let (user, peer) = named(stream).map_err(untold)?;
        Ok(Self::credited(
            user.uid,
            peer.pid,
            atomos_syscall::net::sockopt::socket_peerpidfd(stream),
        ))
    }

    /// The caller the kernel named: the user `uid`, its process's ID
    /// `pid`, where it gave one, and `process`, its pidfd or what the
    /// kernel answered.
    fn credited(uid: u32, pid: Option<Pid>, process: Result<OwnedFd, Errno>) -> Self {
        Self {
            user: User { uid },
            pid: pid.map(|pid| pid.as_raw_nonzero().get().cast_unsigned()),
            process: Pidfd::answered(process),
        }
    }

    /// The user the process ran as when it connected: the user the
    /// connection speaks for -- for a bound a service holds each user to
    /// before it judges the process.
    #[must_use]
    pub fn user(&self) -> User {
        self.user
    }

    /// The process's ID as the kernel gave it when the process connected
    /// (`SO_PEERCRED`), before any judgment: what a service keys a
    /// process's share by as it takes the connection. `None` where the
    /// kernel gave none: a process of another PID namespace than the
    /// reader's. The ID names the process only while it runs -- another
    /// may take it once it ended --, so whatever is judged of the process
    /// is judged by its pidfd ([`Judged::pid`], [`Admitted::pid`]).
    #[must_use]
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// The process's pidfd, as the kernel named it when the process
    /// connected: what names that process for as long as it is open --
    /// whatever takes its number since --, for a service that ends it or
    /// hands it on (`SCM_RIGHTS`) rather than judges it here.
    ///
    /// # Errors
    ///
    /// [`Refusal::Gone`] where the process ended and was waited for before
    /// the kernel was asked -- its number free for any other: Linux 6.12
    /// answers `EINVAL` then (`pidfd_prepare` finds no task), later
    /// kernels `ESRCH` --, and [`Refusal::Untold`] for any other answer of
    /// the kernel's, as for a table of descriptors that is full.
    pub fn pidfd(&self) -> Result<BorrowedFd<'_>, Refusal> {
        match &self.process {
            Pidfd::Held(pidfd) => Ok(pidfd.as_fd()),
            Pidfd::Gone => Err(Refusal::Gone),
            Pidfd::Unheld(errno) | Pidfd::Untold(errno) => Err(untold(*errno)),
        }
    }

    /// What `judgment` says of the process, as the process numbered when
    /// it was said, and still there once said ([`alive`]).
    fn judged_by<T>(
        &self,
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

    /// Whether the caller may ask, by the service's `rules`
    /// ([`admission`]), judged under `roots`: the verdict is the index of
    /// the first rule that admits it. A rule of the user alone reads
    /// nothing of the process; where a rule that reads it admits the
    /// caller, the process must still be there once judged: its pidfd not yet readable.
    /// The caller is borrowed: a service that judges each call of a
    /// connection anew -- who is in front of the machine changes while a
    /// connection lasts -- keeps it, and its pidfd, as long as the
    /// connection; one that judges once drops it as the judgment ends. A
    /// service of the machine's judges by it; a person's own service by
    /// [`PersonService::admitted`], which holds every caller to its person.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unnamable`] for a rule's unit that is none, before
    /// anything is read; [`Refusal::Gone`] where the process a rule reads
    /// ended before or while it was judged; [`Refusal::Untold`] or
    /// [`Refusal::Unnamed`] where the kernel names no process; a file that
    /// cannot be read or does not read; [`Refusal::Unadmitted`] for a
    /// caller no rule admits.
    pub fn admitted(&self, roots: &Roots, rules: &[Rule<'_>]) -> Result<Admitted, Refusal> {
        let (rule, pid) = admitted(self.user.uid, || self.pidfd(), roots, rules, None)?;
        Ok(Admitted {
            user: self.user,
            pid,
            rule,
        })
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
        self.system_unit_kept(processes)
    }

    /// [`Caller::system_unit`], the caller kept rather than taken: for a
    /// service that keeps it for as long as the connection -- the
    /// compositor, which ends the process by its pidfd at the person's word
    /// -- and judges it as it accepts it, naming it no second time. Its
    /// pidfd is held until the caller is dropped, as a rule's borrowed
    /// judgment holds it (decision 0216 as amended 2026-12-23, point 1).
    ///
    /// # Errors
    ///
    /// As [`Caller::system_unit`]'s.
    pub fn system_unit_kept(
        &self,
        processes: &Path,
    ) -> Result<Judged<Option<unit::Placement>>, Refusal> {
        self.judged_by(|_, pid| unit::of_process(processes, pid, |group| Ok(group.system())))
    }

    /// The unit of the system's service manager whose own group holds the
    /// process, as [`Caller::system_unit`] says it, and the program it runs
    /// (`<processes>/<pid>/exe`), both read under `processes` (`/proc` on a
    /// machine) and still there once read (`alive`): a program judged by
    /// what it runs is the process that connected, never one that took its
    /// number after it ended.
    ///
    /// # Errors
    ///
    /// As [`Caller::system_unit`]'s; [`Refusal::Unreadable`] also where the
    /// program's link cannot be read.
    pub fn system_unit_running(
        self,
        processes: &Path,
    ) -> Result<Judged<(Option<unit::Placement>, PathBuf)>, Refusal> {
        self.judged_by(|_, pid| {
            let placement = unit::of_process(processes, pid, |group| Ok(group.system()))?;
            let link = processes.join(pid.to_string()).join("exe");
            let program = std::fs::read_link(&link)
                .map_err(|source| Refusal::Unreadable { path: link, source })?;
            Ok((placement, program))
        })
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

/// A [`Caller`] a service's rules admitted ([`Caller::admitted`]): the
/// user it speaks for, the rule that admitted it, and its process's number
/// where a rule read it -- for the journal, never a name of the process
/// since. Only an admission makes one: a service's handler that takes it
/// serves no connection its rules did not admit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admitted {
    /// The user the connection speaks for.
    user: User,
    /// The process's number while it was judged; none where a rule of the
    /// user alone admitted it before any rule read the process.
    pid: Option<u32>,
    /// The index of the rule that admitted it, in the service's list.
    rule: usize,
}

impl Admitted {
    /// The user the connection speaks for.
    #[must_use]
    pub fn user(&self) -> User {
        self.user
    }

    /// The process's number while it was judged, where a rule read it.
    #[must_use]
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// The index of the rule that admitted the caller, in the list the
    /// service gave.
    #[must_use]
    pub fn rule(&self) -> usize {
        self.rule
    }
}

/// Whether the process `pidfd` names, running as `uid`, may ask by
/// `rules`: [`Caller::admitted`] for a pidfd had otherwise than from a
/// socket -- one a bus hands over as a message's sender's
/// (`GetConnectionCredentials`' `ProcessFD`), with the user the bus names
/// (`UnixUserID`), the bus's word for who sent it. The verdict is the
/// index of the first rule that admits the process. A service of the
/// machine's judges by it; a person's own service by
/// [`PersonService::admitted_pidfd`].
///
/// # Errors
///
/// As [`Caller::admitted`]'s; [`Refusal::Unnamed`] for a descriptor that is
/// no pidfd, whose information names no process.
pub fn admitted_pidfd(
    pidfd: &impl AsFd,
    uid: u32,
    roots: &Roots,
    rules: &[Rule<'_>],
) -> Result<usize, Refusal> {
    admitted(uid, || Ok(pidfd.as_fd()), roots, rules, None).map(|(index, _)| index)
}

/// Whether process `pid`, running as user `uid`, may ask by `rules`, as
/// the files under `roots` say: the verdict [`Caller::admitted`] reaches,
/// for a process number a test names. A service judges a caller by its
/// pidfd, never by a number another process may have taken.
///
/// # Errors
///
/// As [`Caller::admitted`]'s, but for what the kernel says of a pidfd.
pub fn judged_process(
    uid: u32,
    pid: u32,
    roots: &Roots,
    rules: &[Rule<'_>],
) -> Result<usize, Refusal> {
    admission::judge(uid, || Ok(pid), roots, rules).map(|(index, _)| index)
}

/// What `rules` say of a caller of user `uid` whose pidfd `pidfd` gives,
/// asked only once a rule reads the process, held to `person` where they
/// are a person's own service's ([`PersonService`]): the index of the rule
/// that admits it and the process's number where it was read -- the
/// process still there where the rule read it.
fn admitted<'f>(
    uid: u32,
    pidfd: impl Fn() -> Result<BorrowedFd<'f>, Refusal>,
    roots: &Roots,
    rules: &[Rule<'_>],
    person: Option<u32>,
) -> Result<(usize, Option<u32>), Refusal> {
    let process = || -> Result<u32, Refusal> { number(&pidfd()?) };
    let (index, pid) = match person {
        Some(person) => admission::judge_served(person, uid, process, roots, rules)?,
        None => admission::judge(uid, process, roots, rules)?,
    };
    if rules.get(index).is_some_and(Rule::reads_the_process) && ended(&pidfd()?)? {
        return Err(Refusal::Gone);
    }
    Ok((index, pid))
}

/// Whether the process `pidfd` names, running as `uid`, is one of a logind
/// session of `kind`, and of which: [`judged_session_process`] for a pidfd
/// a bus hands over as a message's sender's (`GetConnectionCredentials`'
/// `ProcessFD`), judged under `roots`, and still there.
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
    kind: SessionKind<'_>,
) -> Result<InSession, Refusal> {
    alive(pidfd, |pid| judged_session_process(uid, pid, roots, kind)).map(|(_, session)| session)
}

/// What `judged` says of the process `pidfd` names, and that process's
/// number, where that process is still there once it is said: the pidfd is
/// readable once its process ended, and what was judged was the process
/// that connected only if it is there now. A judgment that failed is the
/// process's own failure only while it is there: one that ended meanwhile
/// -- its files gone with it as it was waited for -- is gone.
fn alive<T>(
    pidfd: &impl AsFd,
    judged: impl FnOnce(u32) -> Result<T, Refusal>,
) -> Result<(u32, T), Refusal> {
    let pid = number(pidfd)?;
    let verdict = judged(pid);
    if ended(pidfd)? {
        Err(Refusal::Gone)
    } else {
        Ok((pid, verdict?))
    }
}

/// The number of the process `pidfd` names, as its information says.
///
/// # Errors
///
/// [`Refusal::Unreadable`] where the information cannot be read,
/// [`Refusal::Unnamed`] where it names no process.
fn number(pidfd: &impl AsFd) -> Result<u32, Refusal> {
    let text = read(&Path::new("/proc/self/fdinfo").join(pidfd.as_fd().as_raw_fd().to_string()))?;
    fdinfo::read(&text).map_err(Refusal::Unnamed)
}

/// Whether the process `pidfd` names has ended: its pidfd readable.
///
/// # Errors
///
/// [`Refusal::Untold`] where the kernel cannot say.
fn ended(pidfd: &impl AsFd) -> Result<bool, Refusal> {
    atomos_syscall::process::pidfd_ended(pidfd).map_err(untold)
}

/// Whether process `pid`, running as user `uid`, is one of a logind session
/// of `kind`, and of which, as the files under `roots` say: a session of
/// `uid`'s whose class and PAM service are `kind`'s, that is open (online
/// or active), and whose scope's `cgroup.procs` lists the process --
/// everyone's to read, as logind's records are, so that the service sees
/// no other user's `/proc`. The sessions are read in the order of their
/// IDs. Whether the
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
    kind: SessionKind<'_>,
) -> Result<InSession, Refusal> {
    let mut ids = match std::fs::read_dir(&roots.sessions) {
        Ok(entries) => entries
            .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<String>, std::io::Error>>(),
        Err(error) if absent(&error) => Ok(Vec::new()),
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
        if record.uid != uid || record.class != kind.class || record.service != kind.service {
            continue;
        }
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
                id,
                leader: record.leader == pid,
            });
        }
    }
    Err(Refusal::Sessionless { pid, uid })
}

/// A file's text, or none where it is not there ([`absent`]).
pub(crate) fn present(read: Result<String, Refusal>) -> Result<Option<String>, Refusal> {
    match read {
        Ok(text) => Ok(Some(text)),
        Err(Refusal::Unreadable { source, .. }) if absent(&source) => Ok(None),
        Err(refusal) => Err(refusal),
    }
}

/// Whether `error` says a file or a directory is not there: it never was,
/// or it is being taken away -- kernfs answers `ENODEV` for a control
/// group's `cgroup.procs` or directory opened or read while the group is
/// removed, as an app's scope that ends while a person's slice is walked.
/// A group gone is a group of no process, never a refusal.
pub(crate) fn absent(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound
        || error.raw_os_error() == Some(Errno::NODEV.raw_os_error())
}

/// A file's text.
///
/// # Errors
///
/// [`Refusal::Unreadable`], with the file's path.
pub(crate) fn read(path: &Path) -> Result<String, Refusal> {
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

    use super::{
        Account, Caller, Credentials, InSession, Pidfd, Refusal, Roots, Rule, SessionKind,
        SystemUnit, Untold, User, UserUnit, absent, group_of, held, judged_session_process,
        manager_group, present, unit,
    };

    /// Verifies: REQ-PERM-289 -- a connection whose process cannot be held
    /// is refused alone, and said, naming its user. Technique: partition --
    /// the kernel's answer for the process's pidfd: one, none for a process
    /// gone, and no descriptor left, the process's own or the machine's.
    /// Oracle: getsockopt(2)'s `SO_PEERPIDFD`, and the errors of a
    /// descriptor not to be had (`EMFILE`, `ENFILE`).
    #[test]
    fn a_peer_whose_process_cannot_be_held_is_untold_naming_its_user() {
        let null = std::fs::File::open("/dev/null").expect("null");
        assert!(matches!(
            held(Pidfd::answered(Ok(std::os::fd::OwnedFd::from(null))), 7),
            Ok(Some(_))
        ));
        for errno in [Errno::SRCH, Errno::INVAL] {
            assert!(matches!(held(Pidfd::answered(Err(errno)), 7), Ok(None)));
        }
        assert_eq!(
            held(Pidfd::answered(Err(Errno::NODATA)), 7).map(|_| ()),
            Err(Untold::Kernel(Errno::NODATA))
        );
        for errno in [Errno::MFILE, Errno::NFILE] {
            let untold = held(Pidfd::answered(Err(errno)), 7).map(|_| ());
            assert_eq!(untold, Err(Untold::Unheld { uid: 7, errno }));
            assert_eq!(
                untold.map_err(|why| said(&why)),
                Err(format!(
                    "no descriptor is left for the process of its user 7: {}",
                    said(&errno)
                ))
            );
        }
        assert_eq!(
            said(&Untold::Kernel(Errno::NOTCONN)),
            format!(
                "who is at its other end could not be read: {}",
                said(&Errno::NOTCONN)
            )
        );
    }

    /// Verifies: REQ-PERM-76. Technique: scenario -- the test at both ends
    /// of a socket pair; and a descriptor that is no socket. Oracle: the
    /// test's own user, groups and process, as the kernel says them in
    /// `/proc/self/status` and a pidfd's information; getsockopt(2)'s
    /// `ENOTSOCK`.
    #[test]
    fn a_peer_s_credentials_are_its_user_its_groups_and_its_process() {
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
        let credentials = Credentials::of(&ours).expect("told");
        assert_eq!(
            credentials.user().uid(),
            atomos_syscall::process::getuid().as_raw()
        );
        assert_eq!(
            credentials.gid(),
            atomos_syscall::process::getegid().as_raw()
        );
        let status = std::fs::read_to_string("/proc/self/status").expect("the status");
        let groups: Vec<u32> = status
            .lines()
            .find_map(|line| line.strip_prefix("Groups:"))
            .expect("a line of groups")
            .split_whitespace()
            .map(|group| group.parse().expect("a group"))
            .collect();
        assert_eq!(credentials.groups(), groups.as_slice());
        assert_eq!(credentials.pid(), Some(std::process::id()));
        let process = credentials.into_process().expect("a pidfd");
        let information = std::fs::read_to_string(format!(
            "/proc/self/fdinfo/{}",
            std::os::fd::AsRawFd::as_raw_fd(&process)
        ))
        .expect("its information");
        assert_eq!(
            super::fdinfo::read(&information).expect("a process"),
            std::process::id()
        );
        let file = std::fs::File::open("/dev/null").expect("null");
        assert_eq!(
            Credentials::of(&file).map(|_| ()),
            Err(Untold::Kernel(Errno::NOTSOCK))
        );
    }

    /// Verifies: REQ-PERM-172. Technique: fault-injection. Oracle: specification.
    ///
    /// A control group's file or directory being removed as it is read --
    /// kernfs's `ENODEV`, an app's scope ending while a person's slice is
    /// walked -- is a group not there, of no process, as a file never there
    /// is; any other failure still refuses.
    #[test]
    fn a_group_removed_while_it_is_read_is_one_not_there() {
        let unreadable = |errno: Errno| Refusal::Unreadable {
            path: "/sys/fs/cgroup/user.slice/app.scope/cgroup.procs".into(),
            source: std::io::Error::from_raw_os_error(errno.raw_os_error()),
        };
        for gone in [Errno::NODEV, Errno::NOENT] {
            assert!(absent(&std::io::Error::from_raw_os_error(
                gone.raw_os_error()
            )));
            assert!(
                matches!(present(Err(unreadable(gone))), Ok(None)),
                "{gone:?}"
            );
        }
        assert!(!absent(&std::io::Error::from_raw_os_error(
            Errno::ACCESS.raw_os_error()
        )));
        assert!(matches!(
            present(Err(unreadable(Errno::ACCESS))),
            Err(Refusal::Unreadable { .. })
        ));
        assert!(matches!(present(Ok("7\n".to_owned())), Ok(Some(text)) if text == "7\n"));
    }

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

    /// The verdict of rules that admit a process of each of `units`, in
    /// their order, on process `pid` of user `uid`.
    fn judged_process(
        uid: u32,
        pid: u32,
        roots: &Roots,
        units: &[UserUnit<'_>],
    ) -> Result<usize, Refusal> {
        let rules: Vec<Rule<'_>> = units.iter().copied().map(Rule::PersonUnit).collect();
        super::judged_process(uid, pid, roots, &rules)
    }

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
            manager_group(1000),
            "/user.slice/user-1000.slice/user@1000.service"
        );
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
            Err(Refusal::Unadmitted {
                uid: 1000,
                pid: Some(42),
                ..
            })
        ));
    }

    #[test]
    fn a_process_in_a_unit_not_allowed_is_refused_and_said() {
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        let roots = rooted(&at, Some("active"), &[&group_of(1000, &APPLICATION)]);
        assert_eq!(
            judged_process(1000, 42, &roots, &[ASKING]).map_err(|refusal| said(&refusal)),
            Err(
                "process 42 of user 1000 is admitted by none of the rules: not in \
                 atomos-asking.service"
                    .to_owned()
            )
        );
        // No unit allowed: nobody may ask.
        let roots = rooted(&at, Some("active"), &[&group_of(1000, &ASKING)]);
        assert!(matches!(
            judged_process(1000, 42, &roots, &[]),
            Err(Refusal::Unadmitted {
                uid: 1000,
                pid: None,
                ..
            })
        ));
    }

    #[test]
    fn a_person_not_logged_in_is_refused() {
        let at = tempfile::tempdir().expect("a directory");
        for state in [Some("lingering"), Some("closing"), Some("offline"), None] {
            let roots = rooted(at.path(), state, &[&group_of(1000, &ASKING)]);
            let refusal = judged_process(1000, 42, &roots, &[ASKING]).expect_err("refused");
            assert!(
                matches!(
                    refusal,
                    Refusal::Unadmitted {
                        uid: 1000,
                        pid: Some(42),
                        ..
                    }
                ),
                "{state:?}: {}",
                said(&refusal)
            );
        }
        let roots = rooted(at.path(), Some("lingering"), &[]);
        assert_eq!(
            super::judged_process(1000, 42, &roots, &[Rule::PersonUnit(ASKING), Rule::User(0)])
                .map_err(|refusal| said(&refusal)),
            Err(
                "process 42 of user 1000 is admitted by none of the rules: user 1000 is not \
                 logged in: logind says lingering; not user 0"
                    .to_owned()
            )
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
                "process 42 of user 1000 is admitted by none of the rules: not in \
                 atomos-asking.service"
            );
        }
        // Process 43 is not one of the unit's.
        let roots = rooted(&at, Some("active"), &[&group_of(1000, &ASKING)]);
        assert!(matches!(
            judged_process(1000, 43, &roots, &[ASKING]),
            Err(Refusal::Unadmitted {
                uid: 1000,
                pid: Some(43),
                ..
            })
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
            Err(Refusal::Unadmitted {
                uid: 1000,
                pid: Some(42),
                ..
            })
        ));
    }

    #[test]
    fn a_session_service_s_group_is_its_person_s_instance_in_her_session_slice() {
        assert_eq!(
            SystemUnit::Person(unit::PIPEWIRE).group(1000),
            "/user.slice/user-1000.slice/user-1000-session.slice/pipewire@1000.service"
        );
        assert_eq!(
            SystemUnit::Person(unit::PIPEWIRE).name(),
            "pipewire.service"
        );
        assert_eq!(SystemUnit::Own(SCREEN).name(), SCREEN);
    }

    #[test]
    fn a_unit_named_as_a_session_service_outside_its_root_owned_group_is_refused() {
        // Requirement (D-20261223-0822; the brief sessionunits: "a client
        // in a same-named unit outside the slices is refused by
        // atomos-peer"): a session service is judged by the person's
        // instance's group in her root-owned session slice alone, never by
        // its name. Technique: equivalence partitioning of where a unit of
        // the service's name runs -- each slice of the person's own manager
        // and directly below it, her user slice beside the session slice,
        // the session slice by the template's bare name, another person's
        // instance -- the instance's own group the control. Oracle:
        // systemd.special(7), user@.service(5): the person's manager and
        // its slices are groups the person owns.
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        for service in [unit::PIPEWIRE, unit::PIPEWIRE_PULSE] {
            let allowed = [Rule::SystemUnit(SystemUnit::Person(service))];
            let name = service.word();
            let stem = name.trim_end_matches(".service");
            let manager = "/user.slice/user-1000.slice/user@1000.service";
            for group in [
                format!("{manager}/session.slice/{name}"),
                format!("{manager}/app.slice/{name}"),
                format!("{manager}/{name}"),
                format!("/user.slice/user-1000.slice/{stem}@1000.service"),
                format!("/user.slice/user-1000.slice/user-1000-session.slice/{name}"),
                format!("/user.slice/user-1001.slice/user-1001-session.slice/{stem}@1001.service"),
            ] {
                let roots = rooted(&at, Some("active"), &[&group]);
                assert!(
                    matches!(
                        super::judged_process(1000, 42, &roots, &allowed),
                        Err(Refusal::Unadmitted {
                            uid: 1000,
                            pid: Some(42),
                            ..
                        })
                    ),
                    "{group}"
                );
            }
            let roots = rooted(
                &at,
                Some("active"),
                &[&SystemUnit::Person(service).group(1000)],
            );
            assert!(
                super::judged_process(1000, 42, &roots, &allowed).is_ok(),
                "{name}"
            );
        }
    }

    // Requirement: a caller whose process the kernel cannot name is judged
    // by nothing of its process (R22.35), and one the kernel gave no number
    // keeps none (R-P1). Technique: each answer of getsockopt(SO_PEERPIDFD)
    // a connection can have, with the number SO_PEERCRED gives as none (its
    // process in no namespace of the reader's); oracle: socket(7) and
    // pidfd_open(2) -- no task is a process gone, anything else is untold.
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
                pid: None,
                process: Pidfd::answered(Err(errno)),
            };
            assert_eq!((caller.user().uid(), caller.pid()), (1000, None));
            let refusal = caller.pidfd().map(drop).expect_err("no process");
            assert_eq!(matches!(refusal, Refusal::Gone), gone, "{errno:?}");
            assert_eq!(matches!(refusal, Refusal::Untold(_)), !gone, "{errno:?}");
        }
    }

    /// Verifies: REQ-PERM-169. Technique: partition. Oracle: specification
    /// (unix(7) `SO_PEERCRED`: the credentials "that were in effect at the
    /// time of the call to connect(2)"; `pid_namespaces(7)`: a process of no
    /// namespace of the reader's is process nought).
    ///
    /// A caller says its process's ID as the kernel gave it at the
    /// connection, before any judgment: a process that lives -- the test's
    /// own, at the other end of a pair -- says its own, read from the
    /// kernel. The two answers no live pair gives a test are laid as the
    /// kernel gives them: a process ended since (its credentials' ID, and
    /// `ESRCH` for its pidfd) says the ID it had, while a judgment of it is
    /// refused as gone; and one of another PID namespace (process nought)
    /// says none.
    #[test]
    fn a_caller_says_its_process_s_id_as_the_kernel_gave_it_at_the_connection() {
        use atomos_syscall_process::process::Pid;

        let (near, _far) = std::os::unix::net::UnixStream::pair().expect("a pair");
        let living = Caller::of(&near).expect("named by the kernel");
        assert_eq!(living.pid(), Some(std::process::id()));
        assert!(living.pidfd().is_ok(), "its process is there to judge");
        // Ended and waited for: the kernel names no task by its pidfd.
        let ended = Caller::credited(1000, Pid::from_raw(4_242), Err(Errno::SRCH));
        assert_eq!((ended.user().uid(), ended.pid()), (1000, Some(4_242)));
        assert!(matches!(ended.pidfd(), Err(Refusal::Gone)));
        // Of another PID namespace: the kernel's process nought.
        let elsewhere = Caller::credited(1000, Pid::from_raw(0), Err(Errno::INVAL));
        assert_eq!(elsewhere.pid(), None);
        // A descriptor that is no socket names no caller.
        let file = std::fs::File::open("/proc/self/stat").expect("a file");
        assert!(matches!(Caller::of(&file), Err(Refusal::Untold(_))));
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

    /// The desktop's sessions, the kind the tests allow.
    const DESKTOP: SessionKind<'static> = SessionKind {
        class: "user",
        service: "atomos-desktop",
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
        let found = |pid| judged_session_process(1000, pid, &roots, DESKTOP).ok();
        let expected = |leader| {
            Some(InSession {
                id: "c1".to_owned(),
                leader,
            })
        };
        assert_eq!(found(42), expected(true));
        assert_eq!(found(43), expected(false));
        // An online session, not in the foreground, is one too.
        session(&roots, "c1", 1000, &desktop("online"), "42\n");
        assert_eq!(found(42), expected(true));
    }

    #[test]
    fn a_process_of_no_session_allowed_is_refused_and_said() {
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        let refused = |roots: &Roots| {
            judged_session_process(1000, 42, roots, DESKTOP).map_err(|refusal| said(&refusal))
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
        let found = |pid| judged_session_process(1000, pid, &roots, DESKTOP).ok();
        // Beside the desktop's session c3: a record that does not read, one
        // in a state logind does not write, and one that is no file -- each
        // read before c3, none of them refusing its leader.
        session(&roots, "c3", 1000, &desktop("active"), "42\n");
        std::fs::write(roots.sessions.join("c1"), "UID=1000\n").expect("a record");
        session(&roots, "c2", 1000, &desktop("dormant"), "43\n");
        std::fs::create_dir(roots.sessions.join("c0")).expect("a directory");
        let c3 = Some(InSession {
            id: "c3".to_owned(),
            leader: true,
        });
        assert_eq!(found(42), c3);
        // The malformed session's own process is in no session that may ask.
        assert_eq!(found(43), None);
    }

    /// The login screen's unit, as the tests judge a caller by it.
    pub(crate) const SCREEN: &str = "atomos-greeter.service";

    /// A caller judged by [`Rule::SystemUnit`] of its own `unit` under `roots`:
    /// the test's own process at the other end of a socket pair, as the
    /// kernel names it.
    fn judged_screen(roots: &Roots, unit: &str) -> Result<super::Admitted, Refusal> {
        let (near, _far) = std::os::unix::net::UnixStream::pair().expect("a pair");
        Caller::of(&near)
            .expect("named by the kernel")
            .admitted(roots, &[Rule::SystemUnit(SystemUnit::Own(unit))])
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
        assert_eq!(judged.pid(), Some(own));
        assert_eq!(judged.rule(), 0);
        // Not listed there: another process of the unit's, the unit not
        // running, and the unit of the same name in another user's session
        // slice that lists the process.
        let outside = |roots: &Roots| {
            judged_screen(roots, SCREEN)
                .map(|_| ())
                .map_err(|refusal| said(&refusal))
        };
        let expected = |unit: &str| {
            Err(format!(
                "process {own} of user {uid} is admitted by none of the rules: not in {unit} of \
                 user {uid}'s session slice"
            ))
        };
        let roots = rooted(&at.path().join("other"), None, &[]);
        listing(&roots, uid, "7\n");
        assert_eq!(outside(&roots), expected(SCREEN));
        let roots = rooted(&at.path().join("stopped"), None, &[]);
        assert_eq!(outside(&roots), expected(SCREEN));
        let roots = rooted(&at.path().join("another's"), None, &[]);
        listing(&roots, uid.wrapping_add(1), &format!("{own}\n"));
        assert_eq!(outside(&roots), expected(SCREEN));
        // Another unit's name, its own group listing the process.
        let roots = rooted(&at.path().join("named"), None, &[]);
        listing(&roots, uid, &format!("{own}\n"));
        assert_eq!(
            judged_screen(&roots, "atomos-greeter-session.service")
                .map(|_| ())
                .map_err(|refusal| said(&refusal)),
            expected("atomos-greeter-session.service")
        );
    }

    /// Verifies: REQ-PERM-290. Technique: partition -- the caller of a socket and
    /// of a pidfd a bus hands over, of the person and of another user, a
    /// rule of the user alone and one that reads the process. Oracle:
    /// specification -- the person's-user bound (coretech-r46 B1): a
    /// person's own service admits its person and refuses another user by
    /// the user the kernel or the bus names, whichever rule admits them;
    /// the machine's admission of the same caller stands.
    #[test]
    fn a_person_s_own_service_admits_the_person_alone_on_a_socket_and_on_a_bus() {
        let at = tempfile::tempdir().expect("a directory");
        let uid = atomos_syscall::process::getuid().as_raw();
        let own = std::process::id();
        let roots = rooted(&at.path().join("listed"), None, &[]);
        listing(&roots, uid, &format!("{own}\n"));
        let other = uid.wrapping_add(1);
        let (near, _far) = std::os::unix::net::UnixStream::pair().expect("a pair");
        let caller = Caller::of(&near).expect("named by the kernel");
        let pidfd = atomos_syscall::net::sockopt::socket_peerpidfd(&near).expect("a pidfd");
        for rules in [
            &[Rule::AnyUser][..],
            &[Rule::User(other), Rule::SystemUnit(SystemUnit::Own(SCREEN))],
        ] {
            let index = rules.len() - 1;
            let served = super::PersonService::new(uid, rules);
            let admitted = served.admitted(&caller, &roots).expect("the person's");
            assert_eq!((admitted.user().uid(), admitted.rule()), (uid, index));
            assert_eq!(served.admitted_pidfd(&pidfd, uid, &roots).ok(), Some(index));
            // The same caller at another person's service: refused by the
            // rule that admits it.
            let stranger = super::PersonService::new(other, rules);
            let refused = stranger.admitted(&caller, &roots).expect_err("another's");
            assert!(
                matches!(refused, Refusal::Unserved { rule, user } if rule == index && user == super::Stranger::of(uid)),
                "{refused:?}"
            );
            // A sender the bus names another user's, at the person's: the
            // rule of that user's own refused too.
            let refused = served
                .admitted_pidfd(&pidfd, other, &roots)
                .expect_err("another's");
            assert!(
                matches!(refused, Refusal::Unserved { rule: 0, user } if user == super::Stranger::of(other)),
                "{refused:?}"
            );
            // The machine's service of the same rules admits it.
            assert_eq!(
                super::admitted_pidfd(&pidfd, uid, &roots, rules).ok(),
                Some(index)
            );
            assert_eq!(
                caller
                    .admitted(&roots, rules)
                    .map(|admitted| admitted.rule())
                    .ok(),
                Some(index)
            );
        }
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

    /// The person's credential store's unit, as the tests judge a caller
    /// by a system unit.
    const STORE: &str = "atomos-credentials-store@1000.service";

    /// Writes that the group of the system unit `unit` lists `procs`.
    fn system_listing(roots: &Roots, unit: &str, procs: &str) {
        let group = roots
            .groups
            .join(super::unit::system_group(unit).trim_start_matches('/'));
        std::fs::create_dir_all(&group).expect("a group");
        std::fs::write(group.join("cgroup.procs"), procs).expect("its processes");
    }

    /// A caller judged by [`Rule::SystemUnit`] of the system's `unit`, run
    /// as any account, under `roots`: the test's own process, as the kernel
    /// names it.
    fn judged_system(roots: &Roots, unit: &str) -> Result<super::Admitted, Refusal> {
        let (near, _far) = std::os::unix::net::UnixStream::pair().expect("a pair");
        Caller::of(&near).expect("named by the kernel").admitted(
            roots,
            &[Rule::SystemUnit(SystemUnit::System(unit, Account::Any))],
        )
    }

    /// Verifies: REQ-SECRETS-78. Technique: partition. Oracle: specification.
    #[test]
    fn a_process_of_a_system_unit_is_judged_by_its_own_group_whichever_its_account() {
        let at = tempfile::tempdir().expect("a directory");
        let uid = atomos_syscall::process::getuid().as_raw();
        let own = std::process::id();
        let roots = rooted(&at.path().join("listed"), None, &[]);
        system_listing(&roots, STORE, &format!("7\n{own}\n"));
        let judged = judged_system(&roots, STORE).expect("its unit's");
        assert_eq!(judged.user().uid(), uid);
        assert_eq!(judged.pid(), Some(own));
        // Not listed there: another process of the unit's, the unit not
        // running, another person's instance listing the process, and the
        // same name in the account's session slice.
        let expected = |unit: &str| {
            Err(format!(
                "process {own} of user {uid} is admitted by none of the rules: not in the \
                 system's {unit}"
            ))
        };
        let outside = |roots: &Roots, unit: &str| {
            judged_system(roots, unit)
                .map(|_| ())
                .map_err(|refusal| said(&refusal))
        };
        let roots = rooted(&at.path().join("other"), None, &[]);
        system_listing(&roots, STORE, "7\n");
        assert_eq!(outside(&roots, STORE), expected(STORE));
        let roots = rooted(&at.path().join("stopped"), None, &[]);
        assert_eq!(outside(&roots, STORE), expected(STORE));
        let roots = rooted(&at.path().join("another's"), None, &[]);
        system_listing(
            &roots,
            "atomos-credentials-store@1001.service",
            &format!("{own}\n"),
        );
        assert_eq!(outside(&roots, STORE), expected(STORE));
        let roots = rooted(&at.path().join("session"), None, &[]);
        let group = roots
            .groups
            .join(super::unit::session_group(uid, STORE).trim_start_matches('/'));
        std::fs::create_dir_all(&group).expect("a group");
        std::fs::write(group.join("cgroup.procs"), format!("{own}\n")).expect("listed");
        assert_eq!(outside(&roots, STORE), expected(STORE));
        // A unit that is no component: refused before anything is read.
        for unit in ["", "..", "a/b.service"] {
            assert!(
                matches!(judged_system(&roots, unit), Err(Refusal::Unnamable { .. })),
                "{unit:?}"
            );
        }
    }

    /// Verifies: REQ-SECRETS-78 (coretech-r96 N-E1: one kind of a caller in
    /// a system unit, its account a parameter). Technique: decision table.
    /// Oracle: specification.
    #[test]
    fn a_system_unit_s_process_is_admitted_only_as_the_account_its_rule_names() {
        let at = tempfile::tempdir().expect("a directory");
        let uid = atomos_syscall::process::getuid().as_raw();
        let own = std::process::id();
        let roots = rooted(&at.path().join("listed"), None, &[]);
        system_listing(&roots, STORE, &format!("{own}\n"));
        let judged = |account| {
            let (near, _far) = std::os::unix::net::UnixStream::pair().expect("a pair");
            Caller::of(&near)
                .expect("named by the kernel")
                .admitted(
                    &roots,
                    &[Rule::SystemUnit(SystemUnit::System(STORE, account))],
                )
                .map(|_| ())
                .map_err(|refusal| said(&refusal))
        };
        assert_eq!(judged(Account::Any), Ok(()));
        assert_eq!(judged(Account::Uid(uid)), Ok(()));
        // Another account: refused by it, before anything of the process.
        let other = uid.wrapping_add(1);
        assert_eq!(
            judged(Account::Uid(other)),
            Err(format!(
                "a process of user {uid} is admitted by none of the rules: {STORE} runs as \
                 user {other}, not as user {uid}"
            ))
        );
        assert_eq!(judged(Account::Root).is_ok(), uid == 0);
        assert_eq!(Account::Root.to_string(), "root");
        assert_eq!(Account::Any.to_string(), "any account");
    }

    #[test]
    fn what_does_not_read_is_refused_and_said_whole() {
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        let refused = |roots: &Roots| {
            judged_session_process(1000, 42, roots, DESKTOP).map_err(|refusal| said(&refusal))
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
            judged_session_process(1000, 42, &roots, DESKTOP),
            Err(Refusal::Unreadable { .. })
        ));
    }
}
