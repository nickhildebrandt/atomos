// SPDX-License-Identifier: Apache-2.0

//! Who a check is of and who asks it, read from the kernel and logind --
//! never from a number a caller says (decision 0297 point 6, decision
//! 0216): a process named by a pidfd, which names it for as long as it is
//! open whatever reuses its number, its user and groups as the kernel says
//! them now, and where it stands as logind's records say it.
//!
//! | The caller names | The pidfd | Checked |
//! | --- | --- | --- |
//! | `unix-process`, `pidfd` | the one the call carries | -- |
//! | `unix-process`, `pid` and `start-time` | `pidfd_open(2)` of the pid | the process's start time, read while the pidfd is held, is the one given |
//! | `system-bus-name` | the bus's `ProcessFD` of that connection (`GetConnectionCredentials`) | -- |
//!
//! Then, for every pidfd alike: the process's number from the pidfd's own
//! information; its start time (`/proc/<pid>/stat`, the 22nd field, clock
//! ticks since boot); its effective user and every group it is in
//! (`/proc/<pid>/status`), and its start time again, the same, after them; its session from its control group
//! (`sd_pid_get_session(3)`'s reading, [`atomos_peer::unit::Group`]) and
//! that session's standing from logind's record -- the active session of a
//! seat, one at a seat that is not active, or none of a seat's, an SSH
//! login among them, as polkit tells its implicit authorisations apart;
//! and last, that the process is still there. A process that ended while
//! it was read, whose number another may have taken, was never what was
//! read: every resolution ends with that check, and refuses where it
//! fails.
//!
//! A process is told by its number and start time together ([`Process`]):
//! a number alone is reused, the two together are not while the machine
//! runs.

use std::collections::BTreeSet;
use std::os::fd::{AsFd, AsRawFd as _};
use std::path::{Path, PathBuf};

use atomos_authority_model::action::Standing;
use atomos_authority_model::decide::Subject;
use atomos_peer::Roots;
use atomos_syscall::process::PidfdFlags;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

/// A process, as the authority tells one from another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Process {
    /// Its number.
    pub pid: u32,
    /// When it started, in clock ticks since boot.
    pub start: u64,
}

/// Why a process did not resolve.
#[derive(Debug, thiserror::Error)]
pub enum Unresolved {
    /// The descriptor names no process.
    #[error("the descriptor names no process")]
    Unnamed(#[source] atomos_peer::fdinfo::Error),
    /// A file of the kernel's or logind's could not be read.
    #[error("{} could not be read", .path.display())]
    Unreadable {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A file of the kernel's does not read as the kernel writes it.
    #[error("{} is not in the form its writer, the kernel or logind, writes", .0.display())]
    Malformed(PathBuf),
    /// The number names no process to open.
    #[error("process {pid} could not be opened")]
    Unopened {
        /// The number.
        pid: u32,
        /// What the kernel answered.
        #[source]
        errno: Errno,
    },
    /// The number names a process that started at another time: another
    /// than the one the caller meant. When it did is not said: a caller
    /// learns nothing of a process it does not name rightly.
    #[error("process {pid} did not start at {given}: its number names another process")]
    Restarted {
        /// The number.
        pid: u32,
        /// The start time the caller gave.
        given: u64,
    },
    /// The process runs as another user than the one the caller gave: it
    /// executed another user's program since the mechanism named it (an
    /// exec race, the CVE-2018-1116 class). Whom it runs as is not said: a
    /// caller learns nothing of a process it does not name rightly.
    #[error("process {pid} does not run as user {given}")]
    OtherUser {
        /// The number.
        pid: u32,
        /// The user the caller gave.
        given: u32,
    },
    /// The process runs as more than one user or group: it changed who it
    /// runs as, as a set-user-ID or set-group-ID program does, or is
    /// changing it, and is decided for as nobody.
    #[error(
        "the process's real, effective, saved and file system users or groups differ: it is \
         decided for as none of them"
    )]
    Mixed,
    /// The bus says the connection's user is another than its process's.
    #[error("the connection's process runs as user {found}, and connected as {connected}")]
    Connected {
        /// The user the bus says the connection was made by.
        connected: u32,
        /// The user its process runs as now.
        found: u32,
    },
    /// The process ended while it was resolved.
    #[error("the process ended while it was resolved")]
    Gone,
    /// The kernel could not say whether the process is still there.
    #[error("whether the process is still there could not be told")]
    Untold(#[source] Errno),
}

/// Where processes are read: the kernel's files of the processes, `/proc`
/// on a machine, and logind's records under `roots`.
#[derive(Debug, Clone)]
pub struct Machine {
    /// The kernel's files of the processes.
    pub proc: PathBuf,
    /// logind's records.
    pub roots: Roots,
}

impl Machine {
    /// The machine's own.
    #[must_use]
    pub fn own() -> Self {
        Self {
            proc: PathBuf::from("/proc"),
            roots: Roots::machine(),
        }
    }

    /// The subject `pidfd` names, as the kernel and logind say it now.
    ///
    /// # Errors
    ///
    /// [`Unresolved`]: a descriptor that names no process, a file that
    /// cannot be read or does not read, a process that ended while it was
    /// read.
    pub fn subject(&self, pidfd: &impl AsFd) -> Result<Subject<Process>, Unresolved> {
        let information =
            Path::new("/proc/self/fdinfo").join(pidfd.as_fd().as_raw_fd().to_string());
        let pid = atomos_peer::fdinfo::read(&read(&information)?).map_err(Unresolved::Unnamed)?;
        let own = self.proc.join(pid.to_string());
        let start = started(&own.join("stat"))?;
        let identity = credentials(&own.join("status"))?;
        let (uid, groups) = judged(start, &identity, started(&own.join("stat"))?)?;
        let standing = self.standing(&own.join("cgroup"), uid)?;
        let ended = atomos_syscall::process::pidfd_ended(pidfd).map_err(Unresolved::Untold)?;
        if ended {
            return Err(Unresolved::Gone);
        }
        Ok(Subject {
            process: Process { pid, start },
            uid,
            groups,
            standing,
        })
    }

    /// The subject the bus's descriptor `pidfd` of a connection the bus says
    /// user `connected` made names: [`Machine::subject`], refused where the
    /// process runs as another user now -- one that changed who it runs as
    /// since it connected.
    ///
    /// # Errors
    ///
    /// [`Unresolved::Connected`] for another user, and
    /// [`Machine::subject`]'s.
    pub fn connected(
        &self,
        pidfd: &impl AsFd,
        connected: u32,
    ) -> Result<Subject<Process>, Unresolved> {
        let subject = self.subject(pidfd)?;
        if subject.uid != connected {
            return Err(Unresolved::Connected {
                connected,
                found: subject.uid,
            });
        }
        Ok(subject)
    }

    /// The subject process `pid`, which started at `start`, is: opened by
    /// its number, and refused where the process the number names now
    /// started at another time, or runs as another user than `uid`, where
    /// the caller gave one -- as [`Machine::connected`] refuses a
    /// connection's.
    ///
    /// # Errors
    ///
    /// [`Unresolved::Unopened`] for a number no process has,
    /// [`Unresolved::Restarted`] for one another process has now,
    /// [`Unresolved::OtherUser`] for one that runs as another user than
    /// `uid`, and [`Machine::subject`]'s.
    pub fn started(
        &self,
        pid: u32,
        start: u64,
        uid: Option<u32>,
    ) -> Result<Subject<Process>, Unresolved> {
        let opened = i32::try_from(pid)
            .ok()
            .and_then(Pid::from_raw)
            .ok_or(Errno::SRCH)
            .and_then(|number| atomos_syscall::process::pidfd_open(number, PidfdFlags::empty()))
            .map_err(|errno| Unresolved::Unopened { pid, errno })?;
        let subject = self.subject(&opened)?;
        if subject.process.start != start {
            return Err(Unresolved::Restarted { pid, given: start });
        }
        as_given(subject, uid)
    }

    /// The subject the pidfd `pidfd` a caller handed names:
    /// [`Machine::subject`], refused where the process runs as another user
    /// than `uid`, where the caller gave one -- as [`Machine::started`]
    /// refuses a process named by its start.
    ///
    /// # Errors
    ///
    /// [`Unresolved::OtherUser`] for one that runs as another user than
    /// `uid`, and [`Machine::subject`]'s.
    pub fn handed(
        &self,
        pidfd: &impl AsFd,
        uid: Option<u32>,
    ) -> Result<Subject<Process>, Unresolved> {
        as_given(self.subject(pidfd)?, uid)
    }

    /// Where user `uid`'s process whose control group `cgroup` names
    /// stands: in the active session of a seat, in a seat's session that
    /// is not active, or in no seat's session -- none, a remote one, an SSH
    /// login. A process of the session's own -- in the session's scope, as
    /// `sd_pid_get_session(3)` finds it, or a part of its programs, a
    /// system unit directly in the person's session slice
    /// ([`atomos_peer::unit::session_slice`]) or in their account's slice
    /// ([`in_account`]), which stands in the person's
    /// display session as `sd_uid_get_display(3)` names it and polkit
    /// counts a process of no session's scope; an app, in no session
    /// (decision 0293), and every other process of the person's in none.
    fn standing(&self, cgroup: &Path, uid: u32) -> Result<Standing, Unresolved> {
        let text = read(cgroup)?;
        let group = atomos_peer::unit::group(&text)
            .map_err(|_| Unresolved::Malformed(cgroup.to_owned()))?;
        let part = group.system().is_some_and(|placement| {
            placement.in_session(uid).is_some() || in_account(&placement, uid)
        });
        let id = match group.session(uid) {
            Some(id) => id.to_owned(),
            None if part => {
                let user = record(&self.roots.users.join(uid.to_string()))?;
                // A name of logind's own, never a path.
                match user.as_deref().and_then(atomos_peer::logind::display) {
                    Some(id) if !id.contains('/') => id.to_owned(),
                    _ => return Ok(Standing::Any),
                }
            }
            None => return Ok(Standing::Any),
        };
        // A session's record gone is a session closed: its process stands
        // in none.
        let path = self.roots.sessions.join(&id);
        let Some(record) = record(&path)? else {
            return Ok(Standing::Any);
        };
        let record =
            atomos_peer::session::read(&record).map_err(|_| Unresolved::Malformed(path))?;
        Ok(
            match (
                record.uid == uid,
                record.seat.is_some(),
                record.state == atomos_peer::session::State::Active,
            ) {
                (true, true, true) => Standing::Active,
                (true, true, false) => Standing::Inactive,
                _ => Standing::Any,
            },
        )
    }
}

/// The one user, and the groups, of a process read in three steps: its
/// start time `first`, then who it runs as, `identity`, then its start time
/// again, `second`. Refused where the two start times differ -- the user
/// read is another process's, one that took the number between the reads
/// -- or where it runs as more than one user or group
/// ([`status::Identity::single`]).
///
/// # Errors
///
/// [`Unresolved::Gone`] for two start times, [`Unresolved::Mixed`] for
/// more than one user or group.
pub fn judged(
    first: u64,
    identity: &status::Identity,
    second: u64,
) -> Result<(u32, BTreeSet<u32>), Unresolved> {
    if second != first {
        return Err(Unresolved::Gone);
    }
    identity.single().ok_or(Unresolved::Mixed)
}

/// `subject`, refused where it runs as another user than `uid`, where the
/// caller gave one: a process that executed another user's program since
/// its mechanism named it (an exec race, the CVE-2018-1116 class).
fn as_given(subject: Subject<Process>, uid: Option<u32>) -> Result<Subject<Process>, Unresolved> {
    match uid {
        Some(given) if subject.uid != given => Err(Unresolved::OtherUser {
            pid: subject.process.pid,
            given,
        }),
        _ => Ok(subject),
    }
}

/// Whether `placement` is a system unit directly in user `uid`'s account
/// slice, `user-<uid>.slice`: a program of the person's session the image
/// installs there, as the session manager (the owner, 2026-12-23 07:20:
/// the person's program in their account's slice; decision 0209), which
/// only root can make. Not the person's own service manager,
/// `user@<uid>.service`, whose processes are in groups below its own.
fn in_account(placement: &atomos_peer::unit::Placement, uid: u32) -> bool {
    placement.slices == ["user.slice".to_owned(), format!("user-{uid}.slice")]
        && placement.unit != format!("user@{uid}.service")
}

/// The text of logind's record at `path`: `None` where it is gone, a
/// session closed or a person logged out.
fn record(path: &Path) -> Result<Option<String>, Unresolved> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(Unresolved::Unreadable {
            path: path.to_owned(),
            source,
        }),
    }
}

/// A file's text.
fn read(path: &Path) -> Result<String, Unresolved> {
    std::fs::read_to_string(path).map_err(|source| Unresolved::Unreadable {
        path: path.to_owned(),
        source,
    })
}

/// When the process whose `stat` file is `path` started.
fn started(path: &Path) -> Result<u64, Unresolved> {
    stat::read(&read(path)?).ok_or_else(|| Unresolved::Malformed(path.to_owned()))
}

/// The users and groups of the process whose `status` file is `path`.
fn credentials(path: &Path) -> Result<status::Identity, Unresolved> {
    status::read(&read(path)?).ok_or_else(|| Unresolved::Malformed(path.to_owned()))
}

/// A process's `stat` file, as the authority reads it.
pub mod stat {
    /// When a process started, as its `stat` file, `text`, says it: the
    /// 22nd field, counted after the command's closing parenthesis -- the
    /// last one, as the command itself may hold one (proc(5)). None where
    /// it is not there or is no number.
    #[must_use]
    pub fn read(text: &str) -> Option<u64> {
        text.rsplit_once(')')
            .and_then(|(_, after)| after.split_whitespace().nth(19))
            .and_then(|start| start.parse().ok())
    }
}

/// A process's `status` file, as the authority reads it.
pub mod status {
    use std::collections::BTreeSet;

    /// Who a process runs as, as its `status` file says (proc(5)).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Identity {
        /// Its real, effective, saved and file system users: `Uid:`.
        pub users: [u32; 4],
        /// Its real, effective, saved and file system groups: `Gid:`.
        pub groups: [u32; 4],
        /// Its supplementary groups: `Groups:`.
        pub supplementary: BTreeSet<u32>,
    }

    impl Identity {
        /// Its one user, and its one group with every supplementary one,
        /// where each of the four of `Uid:` and of `Gid:` agree: a process
        /// that runs as more than one -- a set-user-ID program between its
        /// start and its own `setuid(2)`, whose request its caller made
        /// before -- is decided for as none.
        #[must_use]
        pub fn single(&self) -> Option<(u32, BTreeSet<u32>)> {
            let [user, ..] = self.users;
            let [group, ..] = self.groups;
            let agree = self.users.iter().all(|each| *each == user)
                && self.groups.iter().all(|each| *each == group);
            agree.then(|| {
                let mut every = self.supplementary.clone();
                every.insert(group);
                (user, every)
            })
        }
    }

    /// Who a process runs as, as its `status` file, `text`, says it: the
    /// four IDs of its `Uid:` and of its `Gid:` line, and those of its
    /// `Groups:` line. None where a line is missing, holds other than four
    /// IDs, or holds what is no ID.
    #[must_use]
    pub fn read(text: &str) -> Option<Identity> {
        let field = |name: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(name))
                .map(str::split_whitespace)
        };
        let four = |name: &str| {
            let ids: Vec<u32> = field(name)?
                .map(str::parse)
                .collect::<Result<_, _>>()
                .ok()?;
            <[u32; 4]>::try_from(ids).ok()
        };
        Some(Identity {
            users: four("Uid:")?,
            groups: four("Gid:")?,
            supplementary: field("Groups:")?
                .map(str::parse)
                .collect::<Result<_, _>>()
                .ok()?,
        })
    }
}
