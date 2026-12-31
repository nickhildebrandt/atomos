// SPDX-License-Identifier: Apache-2.0

//! The layers a helper confines itself by, before its work (decision 0139).
//!
//! [`confine`] lays all five, in the order each needs of the one before,
//! and ends the helper where one cannot be laid: a helper never goes on to
//! its work unconfined, whatever its caller does with an error.
//!
//! 1. [`limit_resources`]: the address space, a file's size, the
//!    descriptors and the processor time bounded, soft and hard alike, no
//!    dump of the memory, and `SIGKILL` sent at the end of the thread that
//!    started the helper -- so that an orphan, its parent gone, neither
//!    waits nor computes for ever; the limits are set while the calls that
//!    set them may still be made.
//! 2. [`drop_capabilities`]: every capability the helper was started with
//!    taken out of its effective, permitted and inheritable sets -- the
//!    ambient set with them -- and, where it may (`CAP_SETPCAP`), out of
//!    its bounding set: a helper started by a privileged process, or as the
//!    root of a user namespace, holds none. One started without any holds
//!    none already: its sets are read and left as they are, with no
//!    `capset` made -- a call a unit refusing `@privileged` refuses it --
//!    and its bounding set stays as the kernel leaves it to a process
//!    without `CAP_SETPCAP`; past `no_new_privs` and its list of system
//!    calls it runs no program that could regain one.
//! 3. [`forbid_privileges`]: `no_new_privs`, which Landlock and an
//!    unprivileged seccomp filter require, and the process made
//!    undumpable, so that no other process of its user can trace it or read
//!    its memory -- what it decoded, a password it was handed.
//! 4. [`restrict_access`]: a Landlock domain that handles every right of
//!    ABI 6 and grants none -- no file opened or made, no TCP port -- but
//!    the rights a helper is granted beneath the descriptors it was
//!    handed ([`Beneath`]), and scopes abstract Unix sockets and signals
//!    to the domain. A kernel
//!    below ABI 6 is refused, never confined by less. UDP, a Unix socket
//!    by its path and a file's metadata are not Landlock's in ABI 6; the
//!    seccomp list stops them.
//! 5. [`restrict_system_calls`]: the helper's seccomp filter, last, so that
//!    the calls the layers before it make need not be on its list.
//!
//! Each layer is a function of its own, so that a breaker can lay all of
//! them but the one whose attack it shows succeeding (rules R22.52); a
//! helper calls [`confine`] and nothing else, first thing in `main`, while
//! it has one thread: Landlock and seccomp confine the thread that asks and
//! the threads and processes it starts after, never one already running,
//! and [`confine`] refuses a process with another.
//!
//! A confined helper does not end by itself: whatever runs at a process's
//! exit may open a file, which the filter ends it for. It says it is done,
//! and its parent ends it (`launch::Helper`'s drop).

use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};

use atomos_arguments::Exit;
use atomos_journal::message::confinement::{HELPER_NOT_CONFINED, HELPER_WORK_ENDED};
use atomos_journal::{Journal, Priority};
use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall::landlock::{self, AccessFs, AccessNet, Handled, Scope};
use atomos_syscall::process;
use atomos_syscall::seccomp;
use atomos_syscall::thread;
use atomos_syscall_process::Errno;
use atomos_syscall_process::limit::{Resource, Rlimit, setrlimit};
use atomos_syscall_process::process::{Signal, set_parent_process_death_signal};

use crate::system_calls::AllowList;

/// The status a helper that could not confine itself ends with:
/// `EX_OSERR` of sysexits(3), the kernel having refused a layer -- one
/// definition, which every confined helper's command line lists among its
/// exit statuses as its `--help` says them (D-20261223-0659-4).
pub static UNCONFINED: Exit = Exit {
    status: 71,
    meaning: "unconfined: a layer of its confinement could not be laid; nothing was read",
};

/// The Landlock ABI a helper needs: Linux 6.12's, the first that scopes
/// abstract Unix sockets and signals.
pub const LANDLOCK_ABI: u32 = 6;

/// A layer that could not be laid. The helper must not go on to its work.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The process had threads other than the one confining it.
    #[error("the helper has {threads} threads; it confines itself before it starts any")]
    Threads {
        /// How many it had.
        threads: usize,
    },
    /// Its threads could not be counted.
    #[error("the helper's threads could not be counted")]
    Counted(#[source] io::Error),
    /// A limit could not be set.
    #[error("the limit of {resource} could not be set")]
    Limit {
        /// The limit, as getrlimit(2) names it.
        resource: &'static str,
        /// Why.
        #[source]
        source: Errno,
    },
    /// A capability could not be dropped.
    #[error("the helper's capabilities could not be dropped")]
    Capabilities(#[source] Errno),
    /// `no_new_privs` could not be set.
    #[error("no_new_privs could not be set")]
    NoNewPrivileges(#[source] Errno),
    /// The process could not be made undumpable.
    #[error("the process could not be made undumpable")]
    Dumpable(#[source] Errno),
    /// The kernel has no Landlock to confine by.
    #[error("the kernel has no Landlock to confine by")]
    Landlock(#[source] Errno),
    /// The kernel's Landlock is older than the confinement needs.
    #[error(
        "the kernel speaks Landlock ABI {abi}, and {needed} is needed: Linux {release} or later"
    )]
    LandlockAbi {
        /// The ABI it speaks.
        abi: u32,
        /// The ABI needed.
        needed: u32,
        /// The first release of Linux that speaks it.
        release: &'static str,
    },
    /// The Landlock domain could not be made or entered.
    #[error("the Landlock domain could not be made")]
    Domain(#[source] Errno),
    /// A place the Landlock domain grants rights beneath could not be
    /// opened, or its rule added.
    #[error("the Landlock domain could not grant its rights beneath {path}")]
    Rule {
        /// The place.
        path: std::path::PathBuf,
        /// Why.
        #[source]
        source: Errno,
    },
    /// A grant beneath a descriptor a helper was handed could not be added
    /// to its domain.
    #[error("the helper's grant beneath a descriptor it was handed could not be made")]
    Grant(#[source] Errno),
    /// The seccomp filter could not be installed.
    #[error("the seccomp filter could not be installed")]
    Filter(#[source] Errno),
    /// The list holds a call no helper may make
    /// (`system_calls::REFUSED`).
    #[error("the helper's list holds {call}, which no helper may make: {why}")]
    Refused {
        /// The call.
        call: atomos_syscall::seccomp::SystemCall,
        /// Why no helper may make it.
        why: &'static str,
    },
    /// The list holds a call whose meaning lies in a command, and its
    /// program said neither how it is restricted nor why it is not
    /// (`system_calls::COMMANDED`).
    #[error(
        "the helper's list holds {call}, and says neither how it is restricted nor why it is not: {reaches}; its program says one in its code, `AllowList::restricted` with the commands it makes, or `AllowList::unrestricted` with why every command may run"
    )]
    Unsaid {
        /// The call.
        call: atomos_syscall::seccomp::SystemCall,
        /// What its commands reach.
        reaches: &'static str,
    },
    /// The helper's list was not made (`system_calls::AllowList::made`).
    #[error("the helper's list was not made: {why}")]
    Unmade {
        /// Why.
        why: String,
    },
    /// The signal of its starting thread's end could not be set.
    #[error("the helper could not be tied to the end of the thread that started it")]
    Orphan(#[source] Errno),
    /// A limit beyond what the kernel reads as one: it compares a limit
    /// with a file's offset as a signed number, so a file size above
    /// 2^63 - 1 would end the process at its first write anywhere.
    #[error("the limit of {resource}, {bytes}, is beyond the kernel's largest, 2^63 - 1")]
    Beyond {
        /// The limit, as getrlimit(2) names it.
        resource: &'static str,
        /// What it was asked to be.
        bytes: u64,
    },
    /// The hard limit this process was started with is below the one a
    /// program action holds exactly: raising it needs a capability, and a
    /// lower one would show a build another machine (roadmap M24.72).
    #[error(
        "this machine's hard limit of {resource} is {}, below the {} every build has: start the build with that hard limit or more (systemd's `LimitNOFILE=` and `LimitSTACK=`, a shell's `ulimit -H`), for a build is never shown a lower one",
        said_limit(*machine),
        said_limit(*needed)
    )]
    Below {
        /// The limit, as getrlimit(2) names it.
        resource: &'static str,
        /// The machine's hard limit: none for none.
        machine: Option<u64>,
        /// The hard limit the action holds: none for none.
        needed: Option<u64>,
    },
}

/// A limit as getrlimit(2)'s reader says it: its number, or `unlimited`.
fn said_limit(limit: Option<u64>) -> String {
    limit.map_or_else(|| "unlimited".to_owned(), |limit| limit.to_string())
}

/// The bounds of a helper's resources, each its soft and hard limit, and
/// none above 2^63 - 1: a helper's limits are bounds, never unlimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Limits {
    /// The bytes of its address space: its decoder's budget and a margin.
    pub address_space: u64,
    /// The bytes it may make a file grow to: nought, for a helper that
    /// writes into no file it is given.
    pub file_size: u64,
    /// The descriptors it may have open at once.
    pub descriptors: u64,
    /// The seconds of processor time it may use in all: what bounds a
    /// helper that computes on after its parent is gone, or for ever on a
    /// hostile input.
    pub processor_seconds: u64,
}

/// What a helper confines itself by.
#[derive(Debug, Clone, Copy)]
pub struct Confinement<'a> {
    /// Its limits.
    pub limits: Limits,
    /// The calls it may make, once confined.
    pub system_calls: &'a AllowList,
    /// What it may do beneath the folders and files it was handed: for
    /// most helpers nothing, as they read what they were handed and open
    /// nothing.
    pub beneath: &'a [Beneath<'a>],
}

/// Rights granted beneath a descriptor a helper was handed: everything
/// below a folder, or a file itself (`LANDLOCK_RULE_PATH_BENEATH`).
#[derive(Debug, Clone, Copy)]
pub struct Beneath<'a> {
    /// The folder or file.
    pub descriptor: BorrowedFd<'a>,
    /// What may be done there.
    pub access: AccessFs,
}

/// What an app is granted of a folder of the person's: the folder read
/// whole or written whole, never a part (decision 0335 §3, amended
/// 2026-12-29; roadmap M22.3). An app's confinement grants a folder by
/// [`FolderGrant::rule`] alone -- the rule the sandbox of roadmap M22.3,
/// unbuilt, lays an app's folders by; until it does no app is confined by
/// Landlock at all --, so that a right a process outside the app
/// sees it use there stands for every right of its grant, where Landlock
/// leaves nothing to show the others by: a folder opened to be listed for
/// reading its files, which no descriptor of the folder shows, and a file
/// moved in for writing there, which a file opened elsewhere does not
/// show. The operations service reads those two from it
/// (`atomos_operations::running` and `proof`), and so does no more for an
/// app than the app may itself. A helper is granted beneath what it was
/// handed exactly what its work takes ([`Beneath`]), but for one, the
/// deliberate exception: the operations service's copy helper reads each
/// source folder by [`FolderGrant::Reading`]'s rule, as it reads for the
/// app, and only while that rule grants listing a folder and reading its
/// files and nothing else -- held by an assertion the operations service
/// is built with (`atomos_operations::running`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FolderGrant {
    /// Read whole: listed, and its files read.
    Reading,
    /// Written whole: read whole, and its files written and cut, folders,
    /// files and links made and removed, and moved between folders.
    Writing,
}

impl FolderGrant {
    /// Its rights, beneath the folder and every folder in it.
    #[must_use]
    pub const fn access(self) -> AccessFs {
        let reading = AccessFs::READ_DIR.union(AccessFs::READ_FILE);
        match self {
            Self::Reading => reading,
            Self::Writing => reading
                .union(AccessFs::WRITE_FILE)
                .union(AccessFs::TRUNCATE)
                .union(AccessFs::MAKE_DIR)
                .union(AccessFs::MAKE_REG)
                .union(AccessFs::MAKE_SYM)
                .union(AccessFs::REMOVE_DIR)
                .union(AccessFs::REMOVE_FILE)
                .union(AccessFs::REFER),
        }
    }

    /// The rule that grants it beneath `folder`: the one way a folder is
    /// granted to an app.
    #[must_use]
    pub const fn rule(self, folder: BorrowedFd<'_>) -> Beneath<'_> {
        Beneath {
            descriptor: folder,
            access: self.access(),
        }
    }
}

/// The process's threads, counted by the kernel's list of them.
///
/// # Errors
///
/// [`Error::Counted`] where `/proc/self/task` cannot be listed; [`Error::Threads`]
/// where there are more than one.
pub fn single_threaded() -> Result<(), Error> {
    let threads = std::fs::read_dir("/proc/self/task")
        .map_err(Error::Counted)?
        .count();
    alone(threads)
}

/// Whether a process of `threads` threads may confine itself.
fn alone(threads: usize) -> Result<(), Error> {
    if threads == 1 {
        Ok(())
    } else {
        Err(Error::Threads { threads })
    }
}

/// The first layer: `limits`, soft and hard alike, a dump's limit nought,
/// and `SIGKILL` at the end of the thread that started the helper.
///
/// The signal comes at that thread's end, not at its process's: a helper
/// is started from a thread that outlives it (`launch`). Where the thread
/// ended before the helper got here, no signal comes; the helper's limit
/// of processor time and its parent's end of its channel end it then.
///
/// # Errors
///
/// [`Error::Beyond`] for a limit above 2^63 - 1, before any is set;
/// [`Error::Limit`] naming the limit the kernel refused: one raised above
/// its hard limit; [`Error::Orphan`] where the signal could not be set.
pub fn limit_resources(limits: &Limits) -> Result<(), Error> {
    set_limits(&[
        (Resource::AddressSpace, "RLIMIT_AS", limits.address_space),
        (Resource::FileSize, "RLIMIT_FSIZE", limits.file_size),
        (Resource::Nofile, "RLIMIT_NOFILE", limits.descriptors),
        (Resource::Core, "RLIMIT_CORE", 0),
        (
            Resource::ProcessorTime,
            "RLIMIT_CPU",
            limits.processor_seconds,
        ),
    ])?;
    set_parent_process_death_signal(Some(Signal::KILL)).map_err(Error::Orphan)
}

/// Each of `limits` -- a resource, its name as getrlimit(2) gives it, and
/// its bound -- set as its soft and hard limit alike: every bound checked
/// before any is set, then each set in its order. What a helper's limits
/// and a program action's are laid by (`crate::program`), one way.
///
/// # Errors
///
/// [`Error::Beyond`] for a bound above 2^63 - 1, before any is set;
/// [`Error::Limit`] naming the limit the kernel refused.
pub(crate) fn set_limits(limits: &[(Resource, &'static str, u64)]) -> Result<(), Error> {
    for &(_, resource, bytes) in limits {
        bounded(resource, bytes)?;
    }
    for &(resource, word, bytes) in limits {
        let limit = Rlimit {
            current: Some(bytes),
            maximum: Some(bytes),
        };
        setrlimit(resource, limit).map_err(|source| Error::Limit {
            resource: word,
            source,
        })?;
    }
    Ok(())
}

/// Whether `bytes` is a limit the kernel reads as the bound it is: at most
/// 2^63 - 1, as `RLIMIT_FSIZE` is compared with a signed offset.
fn bounded(resource: &'static str, bytes: u64) -> Result<(), Error> {
    if i64::try_from(bytes).is_ok() {
        Ok(())
    } else {
        Err(Error::Beyond { resource, bytes })
    }
}

/// The second layer: every capability dropped -- out of the bounding set
/// where the helper holds `CAP_SETPCAP`, and out of its own three sets,
/// the ambient set with them -- by the one way a thread gives its
/// capabilities up, [`thread::give_up_capabilities`].
///
/// A helper that holds none is left as it is, with no `capset` made: its
/// effective, permitted and inheritable sets are empty already; its
/// ambient set is too, as the kernel keeps no capability ambient that is
/// not both permitted and inheritable (capabilities(7)); and its bounding
/// set is the one this layer leaves to a helper without `CAP_SETPCAP`: an
/// empty effective set leaves it untouched, as it did before, and
/// `no_new_privs` keeps what it still holds from ever mattering. A
/// unit that refuses `@privileged`, `capset` among it, thus never ends a
/// helper for a call that would change nothing.
///
/// # Errors
///
/// [`Error::Capabilities`], with what the kernel answered.
pub fn drop_capabilities() -> Result<(), Error> {
    thread::give_up_capabilities().map_err(Error::Capabilities)
}

/// The third layer: `no_new_privs` set for the thread, and the process
/// made undumpable.
///
/// # Errors
///
/// [`Error::NoNewPrivileges`] or [`Error::Dumpable`], with what the kernel
/// answered.
pub fn forbid_privileges() -> Result<(), Error> {
    atomos_syscall::thread::set_no_new_privs(true).map_err(Error::NoNewPrivileges)?;
    process::set_dumpable(false).map_err(Error::Dumpable)
}

/// The fourth layer: a Landlock domain that handles every right of ABI 6
/// and grants none but `beneath`'s. Needs `no_new_privs`.
///
/// # Errors
///
/// [`Error::Landlock`] for a kernel without it, [`Error::LandlockAbi`] for
/// one below ABI 6, [`Error::Domain`] where the domain could not be made
/// or entered, [`Error::Grant`] where a grant beneath a descriptor was
/// refused.
pub fn restrict_access(beneath: &[Beneath<'_>]) -> Result<(), Error> {
    let ruleset = made(&Domain {
        handled: Handled {
            fs: AccessFs::all(),
            net: AccessNet::all(),
            scoped: Scope::all(),
        },
        needed: (LANDLOCK_ABI, "6.12"),
    })?;
    for grant in beneath {
        landlock::landlock_add_path_beneath(&ruleset, grant.access, grant.descriptor)
            .map_err(Error::Grant)?;
    }
    landlock::landlock_restrict_self(&ruleset).map_err(Error::Domain)
}

/// A Landlock domain: what it handles, and the ABI that handles it with
/// the first release of Linux that speaks it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Domain {
    /// The rights it handles, refused wherever no rule grants them.
    pub(crate) handled: Handled,
    /// The ABI it needs, and the first release of Linux that speaks it.
    pub(crate) needed: (u32, &'static str),
}

/// The calling thread confined to `domain`, which grants each of `rules`
/// -- rights of a file, and the place beneath which they are granted,
/// opened as a path alone and without following a link at its end --
/// and nothing else it handles. What a helper's domain and a program
/// action's are laid by (`crate::program`), one way. Needs `no_new_privs`.
///
/// # Errors
///
/// [`Error::Landlock`] for a kernel without it, [`Error::LandlockAbi`] for
/// one below the domain's ABI, [`Error::Rule`] naming a place that could
/// not be opened or granted, [`Error::Domain`] where the domain could not
/// be made or entered.
pub(crate) fn enter_domain(
    domain: &Domain,
    rules: &[(AccessFs, &std::path::Path)],
) -> Result<(), Error> {
    let ruleset = made(domain)?;
    for &(rights, path) in rules {
        let refused = |source| Error::Rule {
            path: path.to_path_buf(),
            source,
        };
        let place = atomos_syscall::fs::open(path, OFlags::PATH | OFlags::NOFOLLOW, Mode::empty())
            .map_err(refused)?;
        landlock::landlock_add_path_beneath(&ruleset, rights, &place).map_err(refused)?;
    }
    landlock::landlock_restrict_self(&ruleset).map_err(Error::Domain)
}

/// The ruleset of `domain`, made where the kernel speaks its ABI: what
/// [`restrict_access`] and [`enter_domain`] add their rules to.
///
/// # Errors
///
/// [`Error::Landlock`] for a kernel without Landlock, [`Error::LandlockAbi`]
/// for one below the domain's ABI, [`Error::Domain`] where the ruleset
/// could not be made.
fn made(domain: &Domain) -> Result<OwnedFd, Error> {
    let abi = landlock::landlock_abi_version().map_err(Error::Landlock)?;
    supported(abi, domain.needed)?;
    landlock::landlock_create_ruleset(domain.handled).map_err(Error::Domain)
}

/// Whether Landlock's ABI `abi` is at least `needed`'s, a domain's need
/// and the first release of Linux that speaks it: never confined by less.
fn supported(abi: u32, (needed, release): (u32, &'static str)) -> Result<(), Error> {
    if abi >= needed {
        Ok(())
    } else {
        Err(Error::LandlockAbi {
            abi,
            needed,
            release,
        })
    }
}

/// The fifth layer: the seccomp filter of `list`. Needs `no_new_privs`;
/// once it is installed, a call not on the list ends the process. A list
/// that holds a call no helper may make is refused before anything is
/// installed, however it was made: the project-wide rule holds where the
/// filter is laid, not only where a list is read. So is a list that holds a
/// call whose meaning lies in a command, where its program said neither
/// how it is restricted nor why it is not (`system_calls::COMMANDED`),
/// and a list its program could not make, which holds why.
///
/// # Errors
///
/// [`Error::Unmade`] for a list its program could not make,
/// [`Error::Refused`] and [`Error::Unsaid`] for such lists;
/// [`Error::Filter`], with what the kernel answered.
pub fn restrict_system_calls(list: &AllowList) -> Result<(), Error> {
    if let Some(why) = list.unmade() {
        return Err(Error::Unmade {
            why: why.to_owned(),
        });
    }
    if let Some((call, why)) = list.refused() {
        return Err(Error::Refused { call, why });
    }
    if let Some((call, reaches)) = list.unsaid() {
        return Err(Error::Unsaid { call, reaches });
    }
    seccomp::seccomp_set_mode_filter(&list.filter()).map_err(Error::Filter)
}

/// The helper confined by `confinement`, for good: first thing in `main`,
/// while it has one thread. Returns only confined: where a layer cannot be
/// laid, the helper says why to the journal and ends with [`UNCONFINED`],
/// so that no caller can go on to the work without it.
#[expect(
    clippy::disallowed_methods,
    reason = "a helper's one line, that it could not confine itself and ends, goes to standard error, which its parent reads (decision 0139, CONTRIBUTING.md §6b)"
)]
pub fn confine(confinement: &Confinement<'_>) {
    if let Err(error) = laid(confinement) {
        unconfined(&error, &mut io::stderr().lock());
        std::process::exit(i32::from(UNCONFINED.status));
    }
}

/// Every layer laid, in its order: the first that could not be, said.
fn laid(confinement: &Confinement<'_>) -> Result<(), Error> {
    all_but_the_filter(&confinement.limits, confinement.beneath)?;
    restrict_system_calls(confinement.system_calls)
}

/// Every layer of a confinement limited by `limits` and granted `beneath`
/// but its filter, laid in their order -- as [`confine`] lays them before
/// its list: the first that could not be, said. A breaker's control of its filter (REQ-PERM-293):
/// what the kernel lets a process so confined do where no list holds it.
///
/// # Errors
///
/// The first layer that could not be laid.
pub fn all_but_the_filter(limits: &Limits, beneath: &[Beneath<'_>]) -> Result<(), Error> {
    single_threaded()?;
    limit_resources(limits)?;
    drop_capabilities()?;
    forbid_privileges()?;
    restrict_access(beneath)
}

/// Says to the journal, at priority error, why a confined helper's work
/// ended before its parent ended it, as [`HELPER_WORK_ENDED`]: `what` --
/// its work ended, its descriptors could not be taken -- and the `error`
/// under it, with every cause. Its end follows by its filter, at its exit,
/// which tells its parent no more than that (`launch::Ending`); this line
/// tells why. Its journal is standard error, as [`confine`]'s, in one
/// write, so that no line of another process on the same stream -- the
/// bus's launcher shares its broker's -- comes between its parts.
/// Formatting it and writing it make no call a helper's list lacks: memory
/// and `write`. Where standard error is gone, there is nobody to tell.
#[expect(
    clippy::disallowed_methods,
    reason = "a helper's one line, that its work ended, goes to standard error, which its parent reads (decision 0139, CONTRIBUTING.md §6b)"
)]
#[track_caller]
pub fn ended(what: &str, error: &dyn std::error::Error) {
    let journal: &mut dyn Journal = &mut io::stderr().lock();
    journal.say(
        Priority::Error,
        &HELPER_WORK_ENDED,
        format_args!("{what}: {}", atomos_error::said(error)),
    );
}

/// Says why the helper is not confined, `error`, at the critical level as
/// [`HELPER_NOT_CONFINED`] to `journal`: [`confine`]'s is standard error,
/// as text, which its parent and journald read -- a helper's list of
/// system calls holds no socket's (decision 0256 §1). Where standard error
/// is gone, there is nobody to tell.
fn unconfined(error: &Error, journal: &mut dyn Journal) {
    journal.say(
        Priority::Critical,
        &HELPER_NOT_CONFINED,
        atomos_error::said(error),
    );
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use atomos_journal::message::confinement::HELPER_NOT_CONFINED;
    use atomos_journal::{Priority, Recording};
    use atomos_syscall::landlock::AccessFs;
    use atomos_syscall_process::Errno;

    use super::{
        Error, FolderGrant, LANDLOCK_ABI, alone, bounded, restrict_system_calls, single_threaded,
        supported, unconfined,
    };

    /// Verifies: REQ-PERM-288. Technique: exhaustive (both grants, and
    /// every right of a file Landlock names). Oracle: specification
    /// (decision 0335 §3): reading whole is listing and reading files, and
    /// nothing of it is granted without the rest; writing whole is reading
    /// whole and every right of making, writing, cutting, removing and
    /// moving folders, files and links; and no grant holds running a
    /// program, a device, a pipe or a socket made, or a device's `ioctl`.
    #[test]
    fn a_folder_is_granted_for_reading_whole_or_for_writing_whole() {
        const GRANTS: [FolderGrant; 2] = [FolderGrant::Reading, FolderGrant::Writing];
        let reading = AccessFs::READ_DIR | AccessFs::READ_FILE;
        let writing = reading
            | AccessFs::WRITE_FILE
            | AccessFs::TRUNCATE
            | AccessFs::MAKE_DIR
            | AccessFs::MAKE_REG
            | AccessFs::MAKE_SYM
            | AccessFs::REMOVE_DIR
            | AccessFs::REMOVE_FILE
            | AccessFs::REFER;
        assert_eq!(FolderGrant::Reading.access(), reading);
        assert_eq!(FolderGrant::Writing.access(), writing);
        for right in AccessFs::all().iter() {
            let granted: Vec<FolderGrant> = GRANTS
                .into_iter()
                .filter(|grant| grant.access().contains(right))
                .collect();
            let expected: &[FolderGrant] = if reading.contains(right) {
                &GRANTS
            } else if writing.contains(right) {
                &[FolderGrant::Writing]
            } else {
                &[]
            };
            assert_eq!(granted, expected, "{right:?}");
        }
        let place = std::fs::File::open("/").expect("opened");
        for grant in GRANTS {
            let rule = grant.rule(std::os::fd::AsFd::as_fd(&place));
            assert_eq!(rule.access, grant.access());
            assert_eq!(
                std::os::fd::AsRawFd::as_raw_fd(&rule.descriptor),
                std::os::fd::AsRawFd::as_raw_fd(&place)
            );
        }
    }

    #[test]
    fn a_process_with_threads_is_refused_and_one_with_one_is_not() {
        // A test runs on a thread of the harness's.
        let refused = single_threaded();
        assert!(
            matches!(refused, Err(Error::Threads { threads }) if threads > 1),
            "{refused:?}"
        );
        assert!(alone(1).is_ok());
        assert!(matches!(alone(2), Err(Error::Threads { threads: 2 })));
    }

    #[test]
    fn landlock_below_abi_6_is_refused_and_never_confines_by_less() {
        let helpers = (LANDLOCK_ABI, "6.12");
        assert!(supported(6, helpers).is_ok());
        assert!(supported(7, helpers).is_ok());
        assert!(matches!(
            supported(5, helpers),
            Err(Error::LandlockAbi {
                abi: 5,
                needed: 6,
                release: "6.12"
            })
        ));
    }

    #[test]
    fn a_limit_above_the_kernel_s_signed_largest_is_refused_and_one_at_it_is_not() {
        assert!(bounded("RLIMIT_FSIZE", 0).is_ok());
        assert!(bounded("RLIMIT_FSIZE", i64::MAX.cast_unsigned()).is_ok());
        let beyond = bounded("RLIMIT_FSIZE", u64::MAX - 1);
        assert!(
            matches!(
                beyond,
                Err(Error::Beyond {
                    resource: "RLIMIT_FSIZE",
                    bytes
                }) if bytes == u64::MAX - 1
            ),
            "{beyond:?}"
        );
    }

    #[test]
    fn a_list_made_in_code_with_a_call_no_helper_may_make_is_refused_before_it_is_installed() {
        // Refused before the kernel is asked, on a thread of the test's
        // own: one the filter were installed on would end the process at
        // its next call off the list.
        let list = crate::system_calls::AllowList::of(["read", "execve", "clone3"].map(|name| {
            crate::system_calls::Entry {
                call: name.parse().expect("a call"),
                reason: None,
            }
        }));
        let refused = std::thread::spawn(move || restrict_system_calls(&list))
            .join()
            .expect("unfiltered, the thread ended by itself");
        assert!(
            matches!(
                &refused,
                Err(Error::Refused { call, why })
                    if call.word() == "clone3" && why.contains("no filter reads them")
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn a_list_with_a_commanded_call_said_neither_way_is_refused_before_it_is_installed() {
        // Refused before the kernel is asked, on a thread of the test's
        // own, as a list with a call no helper may make is; and, once its
        // program says how the call is restricted, the refusal goes.
        let list = || {
            crate::system_calls::AllowList::of(["read", "fcntl"].map(|name| {
                crate::system_calls::Entry {
                    call: name.parse().expect("a call"),
                    reason: None,
                }
            }))
        };
        let unsaid = list();
        let refused = std::thread::spawn(move || restrict_system_calls(&unsaid))
            .join()
            .expect("unfiltered, the thread ended by itself");
        assert!(
            matches!(
                &refused,
                Err(Error::Unsaid { call, reaches })
                    if call.word() == "fcntl" && reaches.contains("copy descriptors")
            ),
            "{refused:?}"
        );
        let said = list()
            .restricted(crate::system_calls::Restriction::descriptor_flags_read())
            .expect("restricted");
        assert_eq!(said.unsaid(), None);
    }

    #[test]
    fn a_list_its_program_could_not_make_is_refused_with_why_before_it_is_installed() {
        // A restriction the list refuses: the list holds why and no call,
        // and the layer refuses it before the kernel is asked.
        let unmade = crate::system_calls::AllowList::made(
            "read\n",
            [crate::system_calls::Restriction::descriptor_flags_read()],
        );
        let refused = std::thread::spawn(move || restrict_system_calls(&unmade))
            .join()
            .expect("unfiltered, the thread ended by itself");
        assert!(
            matches!(
                &refused,
                Err(Error::Unmade { why })
                    if why == "fcntl is restricted, and the list does not hold it"
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn every_layer_says_why_it_could_not_be_laid() {
        for (error, said) in [
            (
                Error::Threads { threads: 3 },
                "the helper has 3 threads; it confines itself before it starts any",
            ),
            (
                Error::Counted(std::io::Error::from(ErrorKind::NotFound)),
                "the helper's threads could not be counted",
            ),
            (
                Error::Limit {
                    resource: "RLIMIT_AS",
                    source: Errno::PERM,
                },
                "the limit of RLIMIT_AS could not be set",
            ),
            (
                Error::NoNewPrivileges(Errno::PERM),
                "no_new_privs could not be set",
            ),
            (
                Error::Dumpable(Errno::PERM),
                "the process could not be made undumpable",
            ),
            (
                Error::Landlock(Errno::NOSYS),
                "the kernel has no Landlock to confine by",
            ),
            (
                Error::LandlockAbi {
                    abi: 5,
                    needed: 6,
                    release: "6.12",
                },
                "the kernel speaks Landlock ABI 5, and 6 is needed: Linux 6.12 or later",
            ),
            (
                Error::Domain(Errno::PERM),
                "the Landlock domain could not be made",
            ),
            (
                Error::Rule {
                    path: "/tree".into(),
                    source: Errno::NOENT,
                },
                "the Landlock domain could not grant its rights beneath /tree",
            ),
            (
                Error::Filter(Errno::ACCESS),
                "the seccomp filter could not be installed",
            ),
            (
                Error::Orphan(Errno::INVAL),
                "the helper could not be tied to the end of the thread that started it",
            ),
            (
                Error::Refused {
                    call: "ptrace".parse().expect("a call"),
                    why: "it traces another process",
                },
                "the helper's list holds ptrace, which no helper may make: it traces another process",
            ),
            (
                Error::Unmade {
                    why: String::from("line 1 names no system call"),
                },
                "the helper's list was not made: line 1 names no system call",
            ),
            (
                Error::Unsaid {
                    call: "ioctl".parse().expect("a call"),
                    reaches: "its requests reach whatever the descriptor's driver answers",
                },
                "the helper's list holds ioctl, and says neither how it is restricted nor why it is not: its requests reach whatever the descriptor's driver answers; its program says one in its code, `AllowList::restricted` with the commands it makes, or `AllowList::unrestricted` with why every command may run",
            ),
            (
                Error::Beyond {
                    resource: "RLIMIT_AS",
                    bytes: 1 << 63,
                },
                "the limit of RLIMIT_AS, 9223372036854775808, is beyond the kernel's largest, 2^63 - 1",
            ),
        ] {
            assert_eq!(error.to_string(), said);
        }
        assert_eq!(LANDLOCK_ABI, 6);
    }

    /// Requirement: decision 0256 as amended 2026-12-25 -- a helper that
    /// cannot confine itself says so as the catalogue's
    /// `helper-not-confined`, at the critical level, with every cause.
    /// Technique: one fault, recorded.
    #[test]
    fn a_helper_not_confined_says_the_catalogue_s_message_with_its_cause() {
        let mut journal = Recording::default();
        unconfined(&Error::Filter(Errno::ACCESS), &mut journal);
        assert_eq!(journal.said(), [HELPER_NOT_CONFINED.name]);
        let entry = &journal.entries[0];
        assert_eq!(entry.priority, Priority::Critical);
        assert_eq!(
            entry.text,
            atomos_error::said(&Error::Filter(Errno::ACCESS))
        );
    }
}
