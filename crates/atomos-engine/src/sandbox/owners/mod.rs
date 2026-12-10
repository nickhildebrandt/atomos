// SPDX-License-Identifier: Apache-2.0

//! Owners the namespace cannot have, kept as data.
//!
//! Decision 0050 (round 16, the `no_new_privs` question). The sandbox maps
//! exactly one id -- the person building, as root -- which needs no helper and no
//! privilege. Every other owner a program gives a file is written down rather
//! than given: the programs' system calls that change or read an owner are
//! answered by the programs' own process, through seccomp's user
//! notification, from what is written down.
//!
//! - **Written down where the file is**: in the extended attribute
//!   [`ATTRIBUTE`], `uid:gid`, absent for root. It moves with a rename, is
//!   shared by a file's names, goes with the file, and survives overlayfs's
//!   copy-up -- the inode is the record. A link, a pipe, a socket or a device
//!   node cannot carry a user attribute, so theirs are kept in a table by
//!   path ([`ByPath`]).
//! - **Asked by every program alike**: `chown` and its relatives, the `stat`
//!   family, and switching ids. A static binary is asked like any other; there
//!   is no library to preload.
//! - **Answered as the asking program would have been**: a path is looked up
//!   from the asking process's own root, working directory and descriptors,
//!   `/proc/self` included -- not from the answering thread's.
//! - **Who a process is, followed as the kernel follows it**: switching ids,
//!   what a process starts inheriting what it was when it started, running a
//!   set-user-ID program, and what capabilities do to all of it.

mod answering;
mod asked;
mod changing;
mod creating;
mod filter;
mod moving;
mod processes;
mod switching;
mod telling;

use std::collections::{BTreeMap, HashMap};
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::mpsc;

use libseccomp::{ScmpFd, ScmpNotifReq};
use rustix::fs::{AtFlags, CWD, Mode, OFlags, ResolveFlags, StatxFlags};
use rustix::io::Errno;
use rustix::process::{PidfdFlags, PidfdGetfdFlags};

use self::filter::filter;
use self::processes::command_of;

/// The attribute a file's owner is written in, when it is not root.
pub const ATTRIBUTE: &str = "user.atomos.owner";

/// POSIX ACLs, as the kernel keeps them. The image's filesystem, squashfs,
/// has no place for them (its attributes are `user.`, `trusted.` and
/// `security.` alone), so the tree answers as a filesystem without ACLs does,
/// `EOPNOTSUPP`: `setfacl` then sets an ACL the mode can say through `chmod`,
/// and `systemd-tmpfiles` leaves the rest to the boot that applies it.
const ACLS: [&str; 2] = ["system.posix_acl_access", "system.posix_acl_default"];

const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_SYMLINK_FOLLOW: u64 = 0x400;
const AT_EMPTY_PATH: u64 = 0x1000;
const AT_NO_AUTOMOUNT: u64 = 0x800;
const AT_STATX_SYNC_TYPE: u64 = 0x6000;
const AT_REMOVEDIR: u64 = 0x200;
const PATH_MAX: usize = 4096;
/// The `statx` fields [`statx_bytes`] writes: what the kernel says it filled
/// in is said of these only.
const STATX_WRITTEN: u32 = 0x3_ffff;
/// `-1` as an id: leave it as it is.
const KEEP: u32 = u32::MAX;
/// The links a lookup follows before it gives up, as the kernel's `MAXSYMLINKS`.
const MAX_LINKS: u32 = 40;
/// How long a thread starting a process is followed for its child.
const FORK_FOLLOWED: std::time::Duration = std::time::Duration::from_secs(1);
/// Failures in a row, and for how long, the answering thread lives through
/// ([`Answering::serve`]).
const FAILURES_TOLERATED: u32 = 1000;
const FAILING_TOLERATED: std::time::Duration = std::time::Duration::from_secs(2);
/// Programs asked for and not yet seen to run, past which those of threads
/// that are gone are let go ([`Answering::exec`]).
const EXECS_KEPT: usize = 64;

const S_IFMT: u32 = 0o170_000;
const S_IFREG: u32 = 0o100_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFLNK: u32 = 0o120_000;
const S_ISUID: u32 = 0o4000;
const S_ISGID: u32 = 0o2000;
const S_IXGRP: u32 = 0o010;

/// Capabilities by number (capabilities(7)): the ones the answers ask for.
const CAP_CHOWN: u32 = 0;
const CAP_SETGID: u32 = 6;
const CAP_SETUID: u32 = 7;
const CAP_SETPCAP: u32 = 8;
/// What leaves the effective set when the file-system user id leaves root,
/// and comes back when it returns (capabilities(7), "Effect of user ID
/// changes on capabilities"): `CAP_CHOWN`, `CAP_DAC_OVERRIDE`,
/// `CAP_DAC_READ_SEARCH`, `CAP_FOWNER`, `CAP_FSETID`, `CAP_LINUX_IMMUTABLE`,
/// `CAP_MKNOD` and `CAP_MAC_OVERRIDE`.
const CAP_FS_MASK: u64 = 1 | 1 << 1 | 1 << 2 | 1 << 3 | 1 << 4 | 1 << 9 | 1 << 27 | 1 << 32;
/// The securebits the answers follow (capabilities(7), "The securebits
/// flags"), each with the bit that locks it one above.
const SECBIT_NOROOT: u32 = 1;
const SECBIT_NO_SETUID_FIXUP: u32 = 1 << 2;
const SECBIT_KEEP_CAPS: u32 = 1 << 4;
const SECBIT_KEEP_CAPS_LOCKED: u32 = 1 << 5;
const SECBIT_NO_CAP_AMBIENT_RAISE: u32 = 1 << 6;
/// Every securebit there is, and every lock among them.
const SECBITS_ALL: u32 = 0xff;
const SECBITS_LOCKS: u32 = 0xaa;

/// The system calls that change an owner.
const CHANGING: &[&str] = &["chown", "fchown", "lchown", "fchownat"];
/// The ones that tell it.
const TELLING: &[&str] = &["stat", "fstat", "lstat", "newfstatat", "statx"];
/// The ones that switch ids.
const SWITCHING: &[&str] = &[
    "setuid",
    "setgid",
    "setreuid",
    "setregid",
    "setresuid",
    "setresgid",
    "setfsuid",
    "setfsgid",
    "setgroups",
];
/// The ones that could show [`ATTRIBUTE`] to a program, or let one write it:
/// the record is the sandbox's, and a program sees owners, not the record.
const HIDING: &[&str] = &[
    "getxattr",
    "lgetxattr",
    "fgetxattr",
    "setxattr",
    "lsetxattr",
    "fsetxattr",
    "removexattr",
    "lremovexattr",
    "fremovexattr",
    "listxattr",
    "llistxattr",
    "flistxattr",
];
/// The ones that do file work the filter never sees: `io_uring`'s `statx` would
/// tell a real owner. Refused as a kernel without `io_uring` would, which every
/// program that uses it falls back from -- and Docker's default profile
/// refuses them too.
const UNSEEN: &[&str] = &[
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    // A process started through `struct clone_args`: refused as Docker's
    // default profile refuses it, because a filter cannot read a structure's
    // flags. Every C library falls back to `clone`, whose flags it can read:
    // a namespace is refused there ([`NAMESPACES`]), a process is watched
    // there ([`CLONING`]), and a thread passes without a question.
    "clone3",
];

/// What a maintainer script never needs and a container never allows: the
/// kernel code that a namespace's root reaches and an unprivileged program
/// otherwise cannot (docs/build/sandbox-security.md, R6). Refused with
/// `EPERM`, as Docker's default profile and an unprivileged container refuse
/// them, which a program that tries one is written to expect. The sandbox
/// makes its own mounts before the filter is in place.
const SURFACE: &[&str] = &[
    // Mounting, in every spelling, and a root of another's.
    "mount",
    "umount2",
    "pivot_root",
    "open_tree",
    "move_mount",
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "mount_setattr",
    // Another namespace to join.
    "setns",
    // Programs for the kernel, and the kernel's own interfaces to exploits.
    "bpf",
    "perf_event_open",
    "userfaultfd",
    // The kernel's keyrings, which are not the namespace's.
    "keyctl",
    "add_key",
    "request_key",
    // Loading code into the kernel, or another kernel.
    "init_module",
    "finit_module",
    "delete_module",
    "kexec_load",
    "kexec_file_load",
    // The machine's swap, accounting and quotas.
    "swapon",
    "swapoff",
    "acct",
    "quotactl",
    "quotactl_fd",
];

/// The flags of `clone` and `unshare` that make a namespace: a sandbox in the
/// sandbox, with capabilities of its own, is refused with `EPERM`
/// ([`SURFACE`]). `CLONE_NEWTIME` ([`NEWTIME`]) is `unshare`'s alone: in `clone`'s first
/// argument the same bit is part of the exit signal (`CSIGNAL`), so the rule
/// for it is `unshare`'s only.
const NEWTIME: u64 = 0x80;

const NAMESPACES: [u64; 8] = [
    NEWTIME,
    0x2_0000,    // CLONE_NEWNS
    0x200_0000,  // CLONE_NEWCGROUP
    0x400_0000,  // CLONE_NEWUTS
    0x800_0000,  // CLONE_NEWIPC
    0x1000_0000, // CLONE_NEWUSER
    0x2000_0000, // CLONE_NEWPID
    0x4000_0000, // CLONE_NEWNET
];

/// The newest system call this filter was reviewed against: `mseal`, the last
/// call Linux 6.12 has on x86-64 (no call came after it through 6.12).
///
/// Every call numbered after it is refused as a kernel without it would
/// refuse it (`ENOSYS`), which every program has to fall back from, since it
/// may run on an older kernel -- and Docker's default profile does the same.
/// A newer kernel's call that reads or writes owners or attributes therefore
/// cannot pass the filter unseen: Linux 6.13's `getxattrat` and `setxattrat`
/// are two. Reviewing a newer kernel means going through its new calls,
/// watching those that touch owners, and moving this number.
const NEWEST_REVIEWED: i32 = 462;
/// How far past [`NEWEST_REVIEWED`] the refusal reaches. Linux adds about five
/// calls a year, and numbers past this are a long way off; x32's calls carry
/// a bit of their own and are refused as another architecture.
const REFUSED_UP_TO: i32 = 1023;
const _: () = assert!(
    REFUSED_UP_TO > NEWEST_REVIEWED,
    "the refusal reaches past the line"
);

/// The ones that change what a process may do -- its capabilities, and what
/// becomes of them when it switches ids or runs a program -- which decides
/// whether it may switch again. `prctl` only for what it says of
/// capabilities and of gaining privileges ([`PRCTL_WATCHED`]).
const CAPABLE: &[&str] = &["capset", "capget", "execve", "execveat"];
const PR_GET_KEEPCAPS: u64 = 7;
const PR_SET_KEEPCAPS: u64 = 8;
const PR_GET_SECUREBITS: u64 = 27;
const PR_CAPBSET_DROP: u64 = 24;
const PR_SET_SECUREBITS: u64 = 28;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
const PR_CAP_AMBIENT: u64 = 47;
const AMBIENT_IS_SET: u64 = 1;
const AMBIENT_RAISE: u64 = 2;
const AMBIENT_LOWER: u64 = 3;
const AMBIENT_CLEAR_ALL: u64 = 4;
/// The `prctl` options the filter hands over: keeping capabilities past
/// giving up root, dropping one from the bounding set, the securebits, no
/// new privileges, and the ambient set -- and reading back the first two,
/// which the kernel would answer from what it holds, not from what was set.
const PRCTL_WATCHED: [u64; 7] = [
    PR_GET_KEEPCAPS,
    PR_GET_SECUREBITS,
    PR_SET_KEEPCAPS,
    PR_CAPBSET_DROP,
    PR_SET_SECUREBITS,
    PR_SET_NO_NEW_PRIVS,
    PR_CAP_AMBIENT,
];
/// `pidfd_open`'s flag for a pidfd of the thread itself (Linux 6.9), which is
/// `O_EXCL`'s value: rustix names no such flag, and takes it by its bits.
const PIDFD_THREAD: PidfdFlags = PidfdFlags::from_bits_retain(0o200);
/// `renameat2`'s flag to trade places.
const RENAME_NOREPLACE: u64 = 1;
const RENAME_EXCHANGE: u64 = 2;
const RENAME_WHITEOUT: u64 = 4;
/// The ones that tell a process who it is.
const ASKING: &[&str] = &[
    "getuid",
    "geteuid",
    "getgid",
    "getegid",
    "getresuid",
    "getresgid",
    "getgroups",
];
/// The ones that make something new, which a process that has become
/// somebody else makes as them. `open` and `openat` only with `O_CREAT`, which
/// the filter itself looks at ([`CREATING_OPENS`]).
const CREATING: &[&str] = &[
    "creat",
    "mkdir",
    "mkdirat",
    "mknod",
    "mknodat",
    "symlink",
    "symlinkat",
    "openat2",
];
/// `open` and `openat`, and which argument holds their flags.
const CREATING_OPENS: &[(&str, u32)] = &[("open", 1), ("openat", 2)];
/// `O_CREAT`, the same on every architecture Linux runs atomos on.
const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;
const O_NOFOLLOW: u64 = 0o400_000;
/// `struct open_how` as Linux 5.6 made it: flags, mode, resolve.
const OPEN_HOW_SIZE: u64 = 24;
/// The ones that move, name again or remove what was made: what is still to
/// be written down is written down first, while it is where it was made; an
/// owner kept by path follows its path, or goes with it. And `link` names a
/// file made without a name (`O_TMPFILE`), whose owner is written then.
const MOVING: &[&str] = &[
    "rename",
    "renameat",
    "renameat2",
    "link",
    "linkat",
    "unlink",
    "unlinkat",
];
/// A process ending: what it started outlives it, and keeps what it inherited.
const ENDING: &[&str] = &["exit_group"];
/// The one way a program changes its root -- `pivot_root` is refused
/// ([`SURFACE`]) -- watched so that until the first, nobody's root is asked
/// after ([`Home::rooted`]).
const ROOTING: &[&str] = &["chroot"];
/// The ones that start a process, which is who its parent is when it starts
/// -- written down as soon as it is there, so a parent killed later leaves it
/// who it was ([`Answering::forking`]). `clone` only for a process, not a
/// thread ([`CLONING`]).
const FORKING: &[&str] = &["fork", "vfork"];
/// `clone`, watched for what it starts unless that is a thread.
const CLONING: &str = "clone";
/// `getsockopt`, watched only for `SO_PEERCRED` at `SOL_SOCKET`: who the
/// other end of a socket is, which a daemon asks before it trusts a client
/// (D-Bus, PostgreSQL's `peer`). Every other option passes unasked.
const PEERING: &str = "getsockopt";
const SOL_SOCKET: u64 = 1;
const SO_PEERCRED: u64 = 17;
const CLONE_THREAD: u64 = 0x1_0000;
const CLONE_PARENT: u64 = 0x8000;
/// The ones that send a signal, which may end a process without
/// `exit_group`: its children are written down first ([`Answering::signalling`]).
const SIGNALLING: &[&str] = &[
    "kill",
    "tkill",
    "tgkill",
    "rt_sigqueueinfo",
    "rt_tgsigqueueinfo",
    "pidfd_send_signal",
];

/// An owner as the attribute spells it.
#[must_use]
pub fn spelled(uid: u32, gid: u32) -> String {
    format!("{uid}:{gid}")
}

/// An owner attribute that does not say `uid:gid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an owner that is not uid:gid")]
pub struct Malformed;

/// An owner from what the attribute holds.
///
/// # Errors
///
/// [`Malformed`] for a value that is not two numbers with a colon between.
pub fn read(value: &[u8]) -> Result<(u32, u32), Malformed> {
    std::str::from_utf8(value)
        .ok()
        .and_then(|text| text.split_once(':'))
        .and_then(|(uid, gid)| Some((uid.parse().ok()?, gid.parse().ok()?)))
        .ok_or(Malformed)
}

/// The owner written on a path (not following a link), if one is.
///
/// # Errors
///
/// What reading the attribute said, other than that there is none.
pub fn written(path: &Path) -> io::Result<Option<(u32, u32)>> {
    let mut buffer = [0u8; 32];
    match rustix::fs::lgetxattr(path, ATTRIBUTE, &mut buffer) {
        Ok(length) => Ok(read(&buffer[..length]).ok()),
        Err(Errno::NODATA | Errno::NOTSUP | Errno::PERM) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Write an owner on a path that is not a link: root is no attribute at all.
///
/// # Errors
///
/// What setting or removing the attribute said.
pub fn write(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    if (uid, gid) == (0, 0) {
        return match rustix::fs::lremovexattr(path, ATTRIBUTE) {
            Ok(()) | Err(Errno::NODATA) => Ok(()),
            Err(error) => Err(error.into()),
        };
    }
    rustix::fs::lsetxattr(
        path,
        ATTRIBUTE,
        spelled(uid, gid).as_bytes(),
        rustix::fs::XattrFlags::empty(),
    )
    .map_err(Into::into)
}

/// The owners of what cannot carry [`ATTRIBUTE`] -- links, and the pipes,
/// sockets and device nodes a program makes -- by path in the tree, without
/// a leading slash.
pub type ByPath = BTreeMap<String, (u32, u32)>;

/// The table as a file holds it: `uid:gid`, the path, each ended by a NUL.
#[must_use]
pub fn encode_by_path(table: &ByPath) -> Vec<u8> {
    let mut out = Vec::new();
    for (path, (uid, gid)) in table {
        out.extend_from_slice(spelled(*uid, *gid).as_bytes());
        out.push(0);
        out.extend_from_slice(path.as_bytes());
        out.push(0);
    }
    out
}

/// And back.
#[must_use]
pub fn decode_by_path(bytes: &[u8]) -> ByPath {
    let mut parts = bytes.split(|byte| *byte == 0);
    let mut table = ByPath::new();
    while let (Some(owner), Some(path)) = (parts.next(), parts.next()) {
        if let Ok(owner) = read(owner) {
            table.insert(String::from_utf8_lossy(path).into_owned(), owner);
        }
    }
    table
}

/// Why this machine cannot answer for its kernel: what is missing, and where
/// it comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unready {
    /// The kernel or libseccomp cannot hand calls over to be answered.
    #[error(
        "the kernel or libseccomp cannot hand a program's system calls to the sandbox to \
         answer (seccomp user notification, Linux 5.0 and libseccomp 2.5): API level {level} \
         of 6"
    )]
    NoNotification {
        /// The API level libseccomp says it has.
        level: u32,
    },
    /// The kernel has no `openat2`.
    #[error(
        "the kernel has no openat2 (Linux 5.6), which the sandbox looks a program's paths up \
         with"
    )]
    NoOpenat2,
    /// Yama lets no process read another's memory.
    #[error(
        "kernel.yama.ptrace_scope is 3: no process may read another's memory, which is how \
         the sandbox reads what a program asks. It is a setting of the build machine's kernel \
         (sysctl), and 3 cannot be lowered without a reboot"
    )]
    YamaScope,
    /// `SELinux` enforces `deny_ptrace`.
    #[error(
        "SELinux enforces deny_ptrace: no process may read another's memory, which is how \
         the sandbox reads what a program asks. It is an SELinux boolean of the build \
         machine, turned off with `setsebool -P deny_ptrace off` as root"
    )]
    DenyPtrace,
}

/// Whether this machine can answer for its kernel: what the sandbox needs to
/// keep owners as data, said by name where it cannot.
///
/// # Errors
///
/// What is missing, and where it comes from.
pub fn ready() -> Result<(), Unready> {
    // Level 6: the kernel hands calls over to be answered and libseccomp can
    // ask for it -- Linux 5.0 and libseccomp 2.5, with what came after them.
    let level = libseccomp::get_api();
    if level < 6 {
        return Err(Unready::NoNotification { level });
    }
    if let Err(Errno::NOSYS) = rustix::fs::openat2(
        CWD,
        "/",
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_MAGICLINKS,
    ) {
        return Err(Unready::NoOpenat2);
    }
    let read = |path: &str| std::fs::read_to_string(path).ok();
    match memory_refused(
        read("/proc/sys/kernel/yama/ptrace_scope").as_deref(),
        read("/sys/fs/selinux/enforce").as_deref(),
        read("/sys/fs/selinux/booleans/deny_ptrace").as_deref(),
    ) {
        Some(why) => Err(why),
        None => Ok(()),
    }
}

/// Why no process here may read another's memory, if none may -- which is
/// how the sandbox reads what a program asks: given Yama's scope, whether
/// `SELinux` enforces, and its `deny_ptrace` (`current pending`).
///
/// Yama's scopes 1 and 2 still let the sandbox in: it is its programs'
/// ancestor, and root in their namespace. Scope 3 lets nobody, and so does
/// `deny_ptrace` where `SELinux` enforces it.
fn memory_refused(
    yama: Option<&str>,
    enforcing: Option<&str>,
    deny_ptrace: Option<&str>,
) -> Option<Unready> {
    if yama.map(str::trim) == Some("3") {
        return Some(Unready::YamaScope);
    }
    let denied = deny_ptrace
        .and_then(|value| value.split_whitespace().next())
        .is_some_and(|current| current == "1");
    if enforcing.map(str::trim) == Some("1") && denied {
        return Some(Unready::DenyPtrace);
    }
    None
}

/// What the programs' process learned while it answered.
#[derive(Debug, Default)]
pub struct Report {
    /// Calls answered, by name.
    pub answered: BTreeMap<&'static str, u64>,
    /// Processes that became somebody else, and whom.
    pub switched: BTreeMap<String, u64>,
    /// Lookups that could not be left to the kernel: a process in a root of
    /// its own, or a path through `/proc/self` or a descriptor's link.
    pub walked: u64,
    /// Time spent answering, in nanoseconds.
    pub nanos: u128,
    /// The owners of what cannot carry the attribute, as the programs left
    /// them.
    pub by_path: ByPath,
    /// Why the run is not to be trusted, if it is not: the thread could no
    /// longer answer (every program asked after that was refused), or what
    /// the programs did cannot be followed (provenance R3).
    pub broken: Option<String>,
}

/// The programs' process answering for the kernel.
#[derive(Debug)]
pub struct Supervision {
    add: mpsc::Sender<OwnedFd>,
    wake: OwnedFd,
    reports: mpsc::Receiver<Report>,
}

impl Supervision {
    /// Start answering, with the owners kept by path as they are.
    ///
    /// # Errors
    ///
    /// When the thread or its wake-up pipe cannot be made.
    pub fn start(by_path: ByPath) -> io::Result<Self> {
        let (add, added) = mpsc::channel();
        let (report, reports) = mpsc::channel();
        let (woken, wake) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
        let home = Home::here()?;
        // Never joined: it answers until the process ends, its own last
        // calls included ([`Self::finish`]).
        std::thread::Builder::new()
            .name("owners".to_owned())
            .spawn(move || Answering::new(by_path, home).serve(&added, &woken, &report))?;
        Ok(Self { add, wake, reports })
    }

    /// Put the calling thread under the filter, and give the thread that
    /// answers its listener: what this thread starts from now on -- every
    /// program, and every process a program starts -- is asked about.
    ///
    /// The answering thread was started before this and is not under it, so
    /// the two never wait for each other. A filter is the calling thread's
    /// alone unless it is synchronised, which this one is not.
    ///
    /// # Errors
    ///
    /// When the filter cannot be made or loaded, or its listener handed over.
    pub fn watch_this_thread(&self) -> io::Result<()> {
        let failed = |what: &str, error: &dyn std::fmt::Display| {
            io::Error::other(format!("the owners' filter: {what}: {error}"))
        };
        let filter = filter()?;
        filter.load().map_err(|error| {
            // The kernel refused it: libseccomp says no more. The refusal a
            // machine that has the rest can give is a listener already
            // there, around this build -- one at a time (EBUSY).
            if error.errno() == Some(libseccomp::error::SeccompErrno::ECANCELED) {
                failed(
                    "loading it",
                    &format!(
                        "{error}; the usual reason is something around this build that answers its \
                         programs' system calls already, and the kernel takes one at a time"
                    ),
                )
            } else {
                failed("loading it", &error)
            }
        })?;
        let number = filter
            .get_notify_fd()
            .map_err(|error| failed("its listener", &error))?;
        // The listener as a descriptor this code owns, without `unsafe`: a
        // copy taken through this process's own pidfd.
        let this = rustix::process::pidfd_open(rustix::process::getpid(), PidfdFlags::empty())?;
        let listener = rustix::process::pidfd_getfd(&this, number, PidfdGetfdFlags::empty())?;
        self.add
            .send(listener)
            .map_err(|_| io::Error::other("the owners thread is gone"))?;
        rustix::io::write(&self.wake, b"a")?;
        Ok(())
    }

    /// Say what was answered, once every program has ended.
    ///
    /// The thread goes on answering what this process still asks -- ending
    /// is a call it is asked about too -- until the process ends.
    ///
    /// # Errors
    ///
    /// When the thread cannot be told, does not say within a minute, ended
    /// by panicking, or found the run not to be trusted.
    pub fn finish(self) -> io::Result<Report> {
        drop(self.add);
        rustix::io::write(&self.wake, b"f")?;
        let report = self
            .reports
            .recv_timeout(std::time::Duration::from_secs(60))
            .map_err(|error| io::Error::other(format!("the owners thread did not say: {error}")))?;
        if let Some(why) = &report.broken {
            return Err(io::Error::other(format!(
                "the run is not to be trusted: {why}"
            )));
        }
        Ok(report)
    }
}

/// The root the answering thread stands in, which is the programs' unless
/// one of them changed its own. Its mounts are theirs always: no program
/// makes a mount namespace of its own or joins another -- `unshare` and
/// `clone` with `CLONE_NEWNS`, `setns` and every way to mount are refused
/// ([`NAMESPACES`], [`SURFACE`]) -- so they are never asked after.
#[derive(Debug, Clone, Copy)]
struct Home {
    root: (u64, u64),
    /// Whether the answering thread stands in its own `/proc/self/fd`, so
    /// that a descriptor's place there is its number alone: one name for
    /// the kernel to look up under `/proc` rather than four, which is most
    /// of what reading a file's owner costs (measurement 0083).
    in_descriptors: bool,
    /// Whether a program has changed its root this run. Until one has, every
    /// program stands in the thread's root -- each starts there, and
    /// `chroot` is the only way out ([`ROOTING`]) -- and a root is not looked
    /// up under `/proc` for every path asked about, which is a quarter of an
    /// answer's time (measurement 0083).
    rooted: bool,
}

impl Home {
    fn here() -> io::Result<Self> {
        let root = rustix::fs::statx(CWD, "/", AtFlags::empty(), StatxFlags::INO)?;
        Ok(Self {
            root: identity(&root),
            in_descriptors: false,
            rooted: false,
        })
    }

    /// Where a descriptor of the answering thread's is, to name it by.
    fn place(self, descriptor: &impl std::os::fd::AsRawFd) -> String {
        if self.in_descriptors {
            descriptor.as_raw_fd().to_string()
        } else {
            format!("/proc/self/fd/{}", descriptor.as_raw_fd())
        }
    }
}

/// A file's device and inode: which file it is.
fn identity(found: &rustix::fs::Statx) -> (u64, u64) {
    (
        (u64::from(found.stx_dev_major) << 32) | u64::from(found.stx_dev_minor),
        found.stx_ino,
    )
}

/// Failures in a row of the answering thread. One passes -- a program gone
/// between the poll and the read is one, and libseccomp says ECANCELED for
/// that and for every other failure alike. Failing for seconds on end, the
/// thread can answer nobody, and every program would wait for ever.
#[derive(Default)]
struct Failing(Option<(std::time::Instant, u32)>);

/// The thread that answers.
struct Answering {
    report: Report,
    names: BTreeMap<i32, &'static str>,
    home: Home,
    /// Who each thread is, by thread id, with when the thread started -- a
    /// thread id used again is somebody else. Empty until a process first
    /// becomes somebody else: until then everybody is root.
    who: HashMap<u32, (u64, Credentials)>,
    /// What a process that is somebody else is making, owned by them once it
    /// is there.
    pending: Vec<Pending>,
    /// Threads starting a process, whose children are written down once
    /// they are there.
    forking: Vec<Forking>,
    /// Questions of a child started beside its starter before the start is
    /// settled: held, the child waiting, until who it is is written down
    /// ([`Self::awaits_its_start`]).
    held: Vec<(ScmpFd, ScmpNotifReq)>,
    /// Paths of the table being moved or removed, followed once done.
    moving: Vec<Moving>,
    /// Programs being run, with who their runner was before: undone if the
    /// thread is still running what it ran before ([`Self::check_exec`]).
    execs: HashMap<u32, Running>,
}

/// A rename or an unlink of something whose owner, or whose contents'
/// owners, the table keeps by path.
#[derive(Debug)]
struct Moving {
    /// Its path in the tree, and the file it is.
    from: String,
    identity: (u64, u64),
    /// Where it goes, or nothing for an unlink; and whether it trades places
    /// with what is there (`RENAME_EXCHANGE`).
    to: Option<String>,
    exchange: bool,
    by: u32,
    call: i32,
}

/// A program a thread asked to run, and what it was before.
#[derive(Debug)]
struct Running {
    old: Credentials,
    started: u64,
    /// The program the thread ran before, and the one it asked for.
    before: Option<(u64, u64)>,
    program: (u64, u64),
}

/// A thread starting a process.
#[derive(Debug)]
struct Forking {
    by: u32,
    /// The process the asking thread is of: its children are the process's.
    process: u32,
    /// Whether the process ended through `exit_group`, which hands down to
    /// its children itself -- rather than at a signal the kernel sent.
    ended: bool,
    /// Who the caller was as it asked: what its child is born as. Read then,
    /// since a caller that has ended can no longer be asked.
    what: Credentials,
    /// Its name (`comm`), for the report should it end unseen.
    command: String,
    /// The process's children when it asked: a child not among them is the
    /// one it started.
    before: Vec<u32>,
    /// Whether that child has been found, and so written down.
    found: bool,
    call: i32,
    since: std::time::Instant,
    /// `clone` with `CLONE_PARENT`: the child is the caller's parent's, so it
    /// is found among that process's children -- the ones that were not
    /// there when the caller asked.
    beside: Option<(u32, Vec<u32>)>,
}

/// Something a process that is not root is making.
#[derive(Debug)]
struct Pending {
    /// The directory it is made in, and its name there.
    parent: OwnedFd,
    leaf: OsString,
    /// Whose it is.
    owner: (u32, u32),
    /// The thread making it, and the call it makes it with: once the thread
    /// is in no such call, it is made, or never will be.
    by: u32,
    call: i32,
}

/// One set of ids, as the kernel keeps four of each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Ids {
    real: u32,
    effective: u32,
    saved: u32,
    fs: u32,
}

/// The capability sets the kernel keeps for a thread (capabilities(7)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Capabilities {
    effective: u64,
    permitted: u64,
    inheritable: u64,
    ambient: u64,
    bounding: u64,
}

/// What a program grants whoever runs it: the ids of a set-ID program, and
/// the capabilities written on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Grants {
    set_uid: Option<u32>,
    set_gid: Option<u32>,
    file: Option<FileCapabilities>,
}

/// `security.capability`, as `setcap` writes it (revisions 1 and 2; a
/// revision 3 attribute reads as revision 2 inside the namespace that wrote
/// it, and one written for another namespace's root grants nothing here).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileCapabilities {
    permitted: u64,
    inheritable: u64,
    effective: bool,
}

/// Who a process believes it is.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Credentials {
    uid: Ids,
    gid: Ids,
    /// Supplementary groups once set; root's own until then.
    groups: Option<Vec<u32>>,
    /// Its capability sets once the answers changed them; until then the
    /// kernel's, which are the truth ([`Capabilities::of`]).
    caps: Option<Capabilities>,
    /// The securebits it set (`PR_SET_SECUREBITS`, `PR_SET_KEEPCAPS`).
    secure: u32,
    /// Whether it promised to gain no privileges (`PR_SET_NO_NEW_PRIVS`):
    /// from then on a set-ID program or a file's capabilities grant it
    /// nothing. The sandbox is answered as a machine without it, whatever
    /// the process around the build had set.
    no_new_privs: bool,
}

enum Answer {
    Value(i64),
    Failed(Errno),
    Continue,
}

/// A path a program named, in the tree and without its leading slash: a
/// relative one from where the program stands.
fn in_the_tree(tid: u32, path: &OsStr) -> String {
    let path = path.to_string_lossy();
    if path.starts_with('/') {
        return path.trim_start_matches('/').to_owned();
    }
    let here = readlink(&format!("/proc/{tid}/cwd")).unwrap_or_default();
    if here.is_empty() {
        path.into_owned()
    } else {
        format!("{here}/{path}")
    }
}

/// Who a program is, as a notice names it: the package whose maintainer
/// script it is, or runs under -- dpkg says so in the environment it
/// starts the script with, which every program the script starts inherits
/// -- or else the program.
fn by_whom(tid: u32) -> String {
    let environment = std::fs::read(format!("/proc/{tid}/environ")).unwrap_or_default();
    let variable = |name: &str| {
        environment.split(|byte| *byte == 0).find_map(|entry| {
            entry
                .strip_prefix(name.as_bytes())?
                .strip_prefix(b"=")
                .map(|value| String::from_utf8_lossy(value).into_owned())
        })
    };
    match (
        variable("DPKG_MAINTSCRIPT_PACKAGE"),
        variable("DPKG_MAINTSCRIPT_NAME"),
    ) {
        (Some(package), Some(script)) => {
            format!("package {package}, in its {script} ({})", command_of(tid))
        }
        (Some(package), None) => format!("package {package} ({})", command_of(tid)),
        _ => format!("`{}`", command_of(tid)),
    }
}

/// The path a descriptor stands for, in the tree, without its leading slash.
fn readlink(place: &str) -> Result<String, Errno> {
    let target = std::fs::read_link(place).map_err(|_| Errno::NOENT)?;
    Ok(target.to_string_lossy().trim_start_matches('/').to_owned())
}

/// The owner written on what a descriptor path stands for.
fn owner_of(place: &str) -> Option<(u32, u32)> {
    let mut buffer = [0u8; 32];
    let length = rustix::fs::getxattr(place, ATTRIBUTE, &mut buffer).ok()?;
    read(&buffer[..length]).ok()
}

/// One request, and what it takes to read and write the asker's memory and
/// to look up a path as the asker would.
struct Asked<'a> {
    listener: ScmpFd,
    request: &'a ScmpNotifReq,
    home: Home,
    /// Lookups walked rather than left to the kernel.
    walked: std::cell::Cell<u64>,
}

#[cfg(test)]
mod tests {
    use super::{ByPath, Malformed, decode_by_path, encode_by_path, memory_refused, read, spelled};

    #[test]
    fn memory_is_refused_only_where_nobody_may_read_it() {
        // Yama's scopes up to 2 let an ancestor that is root in the
        // namespace in; 3 lets nobody.
        for scope in ["0\n", "1\n", "2\n"] {
            assert_eq!(memory_refused(Some(scope), None, None), None, "{scope}");
        }
        let said = memory_refused(Some("3\n"), None, None)
            .expect("scope 3")
            .to_string();
        assert!(said.contains("ptrace_scope is 3"), "{said}");
        // SELinux's deny_ptrace, only where SELinux enforces and only as it
        // is now (the first of "current pending").
        let said = memory_refused(None, Some("1\n"), Some("1 1"))
            .expect("denied")
            .to_string();
        assert!(said.contains("setsebool -P deny_ptrace off"), "{said}");
        assert_eq!(memory_refused(None, Some("0\n"), Some("1 1")), None);
        assert_eq!(memory_refused(None, Some("1\n"), Some("0 1")), None);
        assert_eq!(memory_refused(None, Some("1"), None), None);
    }

    #[test]
    fn an_owner_is_spelled_and_read_back() {
        assert_eq!(read(spelled(100, 101).as_bytes()), Ok((100, 101)));
        assert_eq!(read(b"x:1"), Err(Malformed));
        assert_eq!(read(b"100"), Err(Malformed));
        assert_eq!(read(b"\xff:1"), Err(Malformed));
        assert_eq!(Malformed.to_string(), "an owner that is not uid:gid");
    }

    #[test]
    fn the_table_survives_its_file() {
        let mut table = ByPath::new();
        table.insert("usr/bin/x".to_owned(), (5, 6));
        table.insert("a b".to_owned(), (7, 8));
        assert_eq!(decode_by_path(&encode_by_path(&table)), table);
    }
}
