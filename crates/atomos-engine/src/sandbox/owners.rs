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

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd as _, OwnedFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::FileExt as _;
use std::path::Path;
use std::sync::mpsc;

use libseccomp::{
    ScmpAction, ScmpFd, ScmpFilterContext, ScmpNotifReq, ScmpNotifResp, ScmpNotifRespFlags,
    ScmpSyscall, notify_id_valid,
};
use rustix::fs::{AtFlags, CWD, Mode, OFlags, ResolveFlags, StatxFlags};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, PidfdGetfdFlags};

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

/// Every call the filter hands to the answering thread unconditionally.
fn watched() -> impl Iterator<Item = &'static &'static str> {
    CHANGING
        .iter()
        .chain(TELLING)
        .chain(SWITCHING)
        .chain(HIDING)
        .chain(ASKING)
        .chain(CREATING)
        .chain(CAPABLE)
        .chain(MOVING)
        .chain(ENDING)
        .chain(ROOTING)
        .chain(FORKING)
        .chain(SIGNALLING)
}

/// A call the filter names, as this machine's libseccomp numbers it.
///
/// Every name here is a call x86-64 has had since Linux 5.6 and libseccomp
/// 2.5 knows ([`ready`] asks for both), so a name libseccomp cannot number
/// is a libseccomp older than it says -- and a call left unwatched would let
/// owners past the filter. Refused, never skipped.
fn call(name: &str) -> io::Result<ScmpSyscall> {
    ScmpSyscall::from_name(name).map_err(|error| {
        io::Error::other(format!(
            "the owners' filter: libseccomp does not know the system call {name} ({error}); a \
             newer libseccomp is needed"
        ))
    })
}

/// Refuse every call numbered in `numbers` as a kernel without it would.
fn refuse(
    filter: &mut ScmpFilterContext,
    numbers: std::ops::RangeInclusive<i32>,
) -> io::Result<()> {
    let nosys = ScmpAction::Errno(Errno::NOSYS.raw_os_error());
    for number in numbers {
        filter
            .add_rule(nosys, ScmpSyscall::from_raw_syscall(number))
            .map_err(|error| {
                io::Error::other(format!(
                    "the owners' filter: refusing the system call numbered {number}: {error}"
                ))
            })?;
    }
    Ok(())
}

/// The filter: the watched calls handed to the answering thread, the calls it
/// cannot see refused, and every call newer than [`NEWEST_REVIEWED`] refused.
fn filter() -> io::Result<ScmpFilterContext> {
    let failed = |what: &str, error: &dyn std::fmt::Display| {
        io::Error::other(format!("the owners' filter: {what}: {error}"))
    };
    let nosys = ScmpAction::Errno(Errno::NOSYS.raw_os_error());
    let mut filter =
        ScmpFilterContext::new(ScmpAction::Allow).map_err(|error| failed("a filter", &error))?;
    // A program of another architecture -- i386's chown32 and stat64 --
    // would change and read owners past this filter. Refused whole, as a
    // kernel without that architecture would, rather than half-watched.
    filter
        .set_act_badarch(nosys)
        .map_err(|error| failed("other architectures", &error))?;
    // A program waiting for an answer is not woken by a signal to ask
    // again (5.19 on; an older kernel asks again, which is only slower).
    let _ = filter.set_ctl_waitkill(true);
    // Several hundred rules: looked up as a tree rather than one by one,
    // so a call passes in a few comparisons.
    filter
        .set_ctl_optimize(2)
        .map_err(|error| failed("its lookup", &error))?;
    for name in watched() {
        filter
            .add_rule(ScmpAction::Notify, call(name)?)
            .map_err(|error| failed(name, &error))?;
    }
    for (name, flags) in CREATING_OPENS {
        filter
            .add_rule_conditional(
                ScmpAction::Notify,
                call(name)?,
                &[libseccomp::ScmpArgCompare::new(
                    *flags,
                    libseccomp::ScmpCompareOp::MaskedEqual(O_CREAT),
                    O_CREAT,
                )],
            )
            .map_err(|error| failed(name, &error))?;
    }
    filter
        .add_rule_conditional(
            ScmpAction::Notify,
            call(CLONING)?,
            &[libseccomp::ScmpArgCompare::new(
                0,
                libseccomp::ScmpCompareOp::MaskedEqual(CLONE_THREAD),
                0,
            )],
        )
        .map_err(|error| failed(CLONING, &error))?;
    filter
        .add_rule_conditional(
            ScmpAction::Notify,
            call(PEERING)?,
            &[
                libseccomp::ScmpArgCompare::new(1, libseccomp::ScmpCompareOp::Equal, SOL_SOCKET),
                libseccomp::ScmpArgCompare::new(2, libseccomp::ScmpCompareOp::Equal, SO_PEERCRED),
            ],
        )
        .map_err(|error| failed(PEERING, &error))?;
    for option in PRCTL_WATCHED {
        filter
            .add_rule_conditional(
                ScmpAction::Notify,
                call("prctl")?,
                &[libseccomp::ScmpArgCompare::new(
                    0,
                    libseccomp::ScmpCompareOp::Equal,
                    option,
                )],
            )
            .map_err(|error| failed("prctl", &error))?;
    }
    for name in UNSEEN {
        filter
            .add_rule(nosys, call(name)?)
            .map_err(|error| failed(name, &error))?;
    }
    let eperm = ScmpAction::Errno(Errno::PERM.raw_os_error());
    for name in SURFACE {
        filter
            .add_rule(eperm, call(name)?)
            .map_err(|error| failed(name, &error))?;
    }
    // A refusal outranks a question: a `clone` that makes a namespace is
    // refused, not asked about.
    for flag in NAMESPACES {
        for name in ["clone", "unshare"] {
            if name == "clone" && flag == NEWTIME {
                continue;
            }
            filter
                .add_rule_conditional(
                    eperm,
                    call(name)?,
                    &[libseccomp::ScmpArgCompare::new(
                        0,
                        libseccomp::ScmpCompareOp::MaskedEqual(flag),
                        flag,
                    )],
                )
                .map_err(|error| failed(name, &error))?;
        }
    }
    refuse(&mut filter, NEWEST_REVIEWED + 1..=REFUSED_UP_TO)?;
    Ok(filter)
}

/// Every call the answering thread can be asked, for its names.
fn answerable() -> impl Iterator<Item = &'static str> {
    watched()
        .copied()
        .chain(CREATING_OPENS.iter().map(|(name, _)| *name))
        .chain(std::iter::once("prctl"))
        .chain(std::iter::once(CLONING))
        .chain(std::iter::once(PEERING))
}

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

impl Failing {
    fn failed(&mut self, why: &str) {
        let (since, count) = self.0.get_or_insert_with(|| (std::time::Instant::now(), 0));
        *count += 1;
        if *count >= FAILURES_TOLERATED && since.elapsed() >= FAILING_TOLERATED {
            // Ends the programs' process, and with it every program: the
            // build fails, and the build that started it says why.
            super::notice(&format!("the owners thread cannot answer: {why}"));
            std::process::abort();
        }
    }
}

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

impl Ids {
    fn has(&self, id: u32) -> bool {
        id == self.real || id == self.effective || id == self.saved
    }

    /// `setuid(2)`.
    fn set(&mut self, id: u32, privileged: bool) -> Result<(), Errno> {
        if privileged {
            *self = Self {
                real: id,
                effective: id,
                saved: id,
                fs: id,
            };
        } else if id == self.real || id == self.saved {
            self.effective = id;
            self.fs = id;
        } else {
            return Err(Errno::PERM);
        }
        Ok(())
    }

    /// `setreuid(2)`.
    fn set_re(&mut self, real: u32, effective: u32, privileged: bool) -> Result<(), Errno> {
        let old = *self;
        if !privileged
            && ((real != KEEP && real != old.real && real != old.effective)
                || (effective != KEEP && !old.has(effective)))
        {
            return Err(Errno::PERM);
        }
        if real != KEEP {
            self.real = real;
        }
        if effective != KEEP {
            self.effective = effective;
        }
        if real != KEEP || (effective != KEEP && effective != old.real) {
            self.saved = self.effective;
        }
        self.fs = self.effective;
        Ok(())
    }

    /// `setresuid(2)`.
    fn set_res(&mut self, ids: [u32; 3], privileged: bool) -> Result<(), Errno> {
        let old = *self;
        if !privileged && ids.iter().any(|id| *id != KEEP && !old.has(*id)) {
            return Err(Errno::PERM);
        }
        if ids[0] != KEEP {
            self.real = ids[0];
        }
        if ids[1] != KEEP {
            self.effective = ids[1];
        }
        if ids[2] != KEEP {
            self.saved = ids[2];
        }
        self.fs = self.effective;
        Ok(())
    }

    /// `setfsuid(2)`, which answers the old one whatever it does.
    fn set_fs(&mut self, id: u32, privileged: bool) -> u32 {
        let old = self.fs;
        if id != KEEP && (privileged || self.has(id) || id == self.fs) {
            self.fs = id;
        }
        old
    }

    /// What running a program does: the effective id is the program's owner
    /// if it is set-ID, and the saved and file-system ids follow it.
    fn after_exec(&mut self, set: Option<u32>) {
        if let Some(id) = set {
            self.effective = id;
        }
        self.saved = self.effective;
        self.fs = self.effective;
    }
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

impl Capabilities {
    /// Root's in a namespace of its own, as the sandbox starts its
    /// programs: everything effective and permitted, nothing inheritable.
    const ROOT: Self = Self {
        effective: u64::MAX,
        permitted: u64::MAX,
        inheritable: 0,
        ambient: 0,
        bounding: u64::MAX,
    };

    /// A thread's, as the kernel holds them (proc(5): `CapInh`, `CapPrm`,
    /// `CapEff`, `CapBnd`, `CapAmb`) -- the truth for a thread whose ids the
    /// answers never changed.
    fn of(tid: u32) -> Option<Self> {
        let status = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
        Self::from_status(&status)
    }

    fn from_status(status: &str) -> Option<Self> {
        let field = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
        };
        Some(Self {
            effective: field("CapEff:")?,
            permitted: field("CapPrm:")?,
            inheritable: field("CapInh:")?,
            ambient: field("CapAmb:").unwrap_or(0),
            bounding: field("CapBnd:")?,
        })
    }

    fn holds(&self, capability: u32) -> bool {
        self.effective & 1 << capability != 0
    }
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

impl FileCapabilities {
    fn read(value: &[u8]) -> Option<Self> {
        let word = |at: usize| {
            value.get(at..at + 4).map(|bytes| {
                u64::from(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            })
        };
        let magic = word(0)?;
        let effective = magic & 1 != 0;
        match (magic & 0xff00_0000, value.len()) {
            (0x0100_0000, 12) => Some(Self {
                permitted: word(4)?,
                inheritable: word(8)?,
                effective,
            }),
            (0x0200_0000, 20) => Some(Self {
                permitted: word(4)? | word(12)? << 32,
                inheritable: word(8)? | word(16)? << 32,
                effective,
            }),
            _ => None,
        }
    }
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

impl Credentials {
    /// Root as the sandbox starts it, with its capabilities written down.
    #[cfg(test)]
    fn root() -> Self {
        Self {
            caps: Some(Capabilities::ROOT),
            ..Self::default()
        }
    }

    /// Its capabilities, as the kernel holds them where the answers never
    /// changed them.
    fn materialise(&mut self, tid: u32) {
        if self.caps.is_none() {
            self.caps = Some(Capabilities::of(tid).unwrap_or(Capabilities::ROOT));
        }
    }

    fn capabilities(&self) -> Capabilities {
        self.caps.unwrap_or(Capabilities::ROOT)
    }

    /// Holds a capability in its effective set.
    fn holds(&self, capability: u32) -> bool {
        self.capabilities().holds(capability)
    }

    /// Belongs to a group: its own, or one of its supplementary ones.
    fn in_group(&self, gid: u32) -> bool {
        gid == self.gid.fs
            || self
                .groups
                .as_ref()
                .is_some_and(|groups| groups.contains(&gid))
    }

    /// What the kernel does to capabilities when user ids change by
    /// `setuid`, `setreuid` or `setresuid` (capabilities(7), "Effect of
    /// user ID changes on capabilities").
    fn after_switching(&mut self, old: Ids) {
        if self.secure & SECBIT_NO_SETUID_FIXUP != 0 {
            return;
        }
        let mut caps = self.capabilities();
        let was_root = old.real == 0 || old.effective == 0 || old.saved == 0;
        let is_root = self.uid.real == 0 || self.uid.effective == 0 || self.uid.saved == 0;
        if was_root && !is_root {
            if self.secure & SECBIT_KEEP_CAPS == 0 {
                caps.permitted = 0;
                caps.effective = 0;
            }
            caps.ambient = 0;
        }
        if old.effective == 0 && self.uid.effective != 0 {
            caps.effective = 0;
        }
        if old.effective != 0 && self.uid.effective == 0 {
            caps.effective = caps.permitted;
        }
        self.caps = Some(caps);
    }

    /// And when only the file-system user id changes (`setfsuid`).
    fn after_switching_fs(&mut self, old: u32) {
        if self.secure & SECBIT_NO_SETUID_FIXUP != 0 {
            return;
        }
        let mut caps = self.capabilities();
        if old == 0 && self.uid.fs != 0 {
            caps.effective &= !CAP_FS_MASK;
        }
        if old != 0 && self.uid.fs == 0 {
            caps.effective |= caps.permitted & CAP_FS_MASK;
        }
        self.caps = Some(caps);
    }

    /// What running a program does (capabilities(7), "Transformation of
    /// capabilities during `execve()`" and "Capabilities and execution of
    /// programs by root"; prctl(2), `PR_SET_NO_NEW_PRIVS`): a set-ID
    /// program's owner becomes the effective id, and the capabilities are
    /// worked out from the thread's and the file's.
    ///
    /// # Errors
    ///
    /// `EPERM` where the kernel refuses the program: one whose capabilities
    /// are to be effective at once, which would not get all it is given.
    fn after_exec(&mut self, grants: &Grants) -> Result<(), Errno> {
        let caps = self.capabilities();
        if let Some(file) = grants.file
            && file.effective
            && file.permitted
                & !((caps.bounding & file.permitted) | (caps.inheritable & file.inheritable))
                != 0
        {
            return Err(Errno::PERM);
        }
        self.uid.after_exec(grants.set_uid);
        self.gid.after_exec(grants.set_gid);
        let (mut permitted_file, mut inheritable_file, mut effective_file) =
            grants.file.map_or((0, 0, false), |file| {
                (file.permitted, file.inheritable, file.effective)
            });
        if self.secure & SECBIT_NOROOT == 0 {
            // A set-user-ID-root program with capabilities of its own, run
            // by somebody else, is given those and no more.
            let exception =
                grants.file.is_some() && grants.set_uid == Some(0) && self.uid.real != 0;
            if !exception && (self.uid.real == 0 || self.uid.effective == 0) {
                permitted_file = u64::MAX;
                inheritable_file = u64::MAX;
            }
            if !exception && self.uid.effective == 0 {
                effective_file = true;
            }
        }
        let privileged_file =
            grants.file.is_some() || grants.set_uid.is_some() || grants.set_gid.is_some();
        let mut permitted =
            (caps.inheritable & inheritable_file) | (permitted_file & caps.bounding);
        if self.no_new_privs
            && (self.uid.effective != self.uid.real
                || self.gid.effective != self.gid.real
                || permitted & !caps.permitted != 0)
        {
            self.uid.effective = self.uid.real;
            self.gid.effective = self.gid.real;
            permitted &= caps.permitted;
        }
        self.uid.saved = self.uid.effective;
        self.uid.fs = self.uid.effective;
        self.gid.saved = self.gid.effective;
        self.gid.fs = self.gid.effective;
        let ambient = if privileged_file { 0 } else { caps.ambient };
        let permitted = permitted | ambient;
        self.caps = Some(Capabilities {
            effective: if effective_file { permitted } else { ambient },
            permitted,
            inheritable: caps.inheritable,
            ambient,
            bounding: caps.bounding,
        });
        self.secure &= !SECBIT_KEEP_CAPS;
        Ok(())
    }
}

enum Answer {
    Value(i64),
    Failed(Errno),
    Continue,
}

impl Answering {
    fn new(by_path: ByPath, home: Home) -> Self {
        let mut names = BTreeMap::new();
        for name in answerable() {
            if let Ok(call) = ScmpSyscall::from_name(name) {
                names.insert(i32::from(call), name);
            }
        }
        Self {
            report: Report {
                by_path,
                ..Report::default()
            },
            names,
            home,
            who: HashMap::new(),
            pending: Vec::new(),
            forking: Vec::new(),
            held: Vec::new(),
            moving: Vec::new(),
            execs: HashMap::new(),
        }
    }

    fn serve(
        mut self,
        added: &mpsc::Receiver<OwnedFd>,
        woken: &OwnedFd,
        report: &mpsc::Sender<Report>,
    ) {
        use rustix::event::{PollFd, PollFlags, poll};
        // A working directory of this thread's own, in its descriptors
        // ([`Home::place`]); where it cannot have one, every place is named
        // in full.
        // From here a relative path this thread opens is one of its own
        // descriptors: every other path it names is absolute.
        self.home.in_descriptors = nix::sched::unshare(nix::sched::CloneFlags::CLONE_FS).is_ok()
            && rustix::process::chdir("/proc/self/fd").is_ok();
        let mut listeners: Vec<OwnedFd> = Vec::new();
        // Until the other end is gone, after which there is nothing more to
        // be told, only programs to answer.
        let mut told = true;
        let mut failing = Failing::default();
        loop {
            while let Ok(listener) = added.try_recv() {
                listeners.push(listener);
            }
            if !told && listeners.is_empty() {
                return;
            }
            let mut fds: Vec<PollFd<'_>> = Vec::with_capacity(listeners.len() + 1);
            // Left out once closed: a closed pipe is a hang-up at every
            // poll, asked for or not.
            if told {
                fds.push(PollFd::new(woken, PollFlags::IN));
            }
            for listener in &listeners {
                fds.push(PollFd::new(listener, PollFlags::IN));
            }
            // What is being made is written down as soon as it is there,
            // whether or not anybody asks about it.
            let wait = (!self.pending.is_empty()
                || !self.moving.is_empty()
                || !self.forking.is_empty()
                || !self.held.is_empty())
            .then_some(rustix::event::Timespec {
                tv_sec: 0,
                tv_nsec: 1_000_000,
            });
            match poll(&mut fds, wait.as_ref()) {
                Ok(_) => {}
                Err(Errno::INTR) => continue,
                // The thread never ends while the process lives: the library
                // holds the listener too, so a program asking a thread that
                // is gone would wait for ever. The run is not to be trusted,
                // and says so when it ends.
                Err(error) => {
                    let why = format!("waiting for a question: {error}");
                    failing.failed(&why);
                    self.report.broken.get_or_insert(why);
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                }
            }
            let events: Vec<PollFlags> = fds.iter().map(PollFd::revents).collect();
            drop(fds);
            self.settle(None);
            self.answer_held();
            let (wake, asking) = events.split_at(usize::from(told));
            if wake
                .first()
                .is_some_and(|wake| wake.intersects(PollFlags::IN | PollFlags::HUP))
            {
                let mut said = [0u8; 64];
                match rustix::io::read(woken, &mut said) {
                    Ok(0) | Err(_) => told = false,
                    Ok(length) => {
                        if said[..length].contains(&b'f') {
                            self.conclude();
                            let _ = report.send(std::mem::take(&mut self.report));
                        }
                    }
                }
            }
            let mut gone = Vec::new();
            for (index, revents) in asking.iter().enumerate() {
                if revents.contains(PollFlags::IN) {
                    let fd = listeners[index].as_raw_fd();
                    // A program that is gone before it was read has nothing
                    // to be answered.
                    let request = match ScmpNotifReq::receive(fd) {
                        Ok(request) => request,
                        Err(error) => {
                            failing.failed(&format!("reading a question: {error}"));
                            continue;
                        }
                    };
                    failing = Failing::default();
                    self.answer_or_hold(fd, request);
                } else if revents.intersects(PollFlags::HUP | PollFlags::ERR) {
                    gone.push(index);
                }
            }
            for index in gone.into_iter().rev() {
                listeners.swap_remove(index);
            }
        }
    }

    /// Whether a thread is of a child started beside its starter -- a new
    /// child of a parent one of whose children is starting one beside itself
    /// -- before that start is settled. Asked now, it would be answered as
    /// whoever its parent is rather than its starter: a child asking at once
    /// may ask before its starter's `clone` is through, and where the two
    /// bear one name nothing tells them apart until then. So it waits: its
    /// question is answered once the start is settled, at most
    /// [`FORK_FOLLOWED`] on. A child of the parent's own waits as long, and
    /// is answered as before.
    fn awaits_its_start(&self, tid: u32) -> bool {
        if self.forking.is_empty() {
            return false;
        }
        let process = tgid_of(tid).unwrap_or(tid);
        if self
            .who
            .get(&process)
            .is_some_and(|(when, _)| *when == started_of(process))
        {
            return false;
        }
        let Some(parent) = status_field(process, "PPid:") else {
            return false;
        };
        self.forking.iter().any(|item| {
            !item.found
                && item.process != process
                && item
                    .beside
                    .as_ref()
                    .is_some_and(|(of, known)| *of == parent && !known.contains(&process))
        })
    }

    /// The questions held for a start to settle, answered once it has.
    fn answer_held(&mut self) {
        for (fd, request) in std::mem::take(&mut self.held) {
            self.answer_or_hold(fd, request);
        }
    }

    /// A question answered now, or held while its asker waits for its start
    /// to settle ([`Self::awaits_its_start`]).
    fn answer_or_hold(&mut self, fd: ScmpFd, request: ScmpNotifReq) {
        if self.awaits_its_start(request.pid) {
            self.held.push((fd, request));
        } else {
            self.answer_guarded(fd, &request);
        }
    }

    /// Answer a question; one whose answering panicked is refused rather
    /// than left waiting, and the run is not to be trusted. (A release build
    /// aborts on a panic: the programs' process ends, and every program with
    /// it -- as loud.)
    fn answer_guarded(&mut self, fd: ScmpFd, request: &ScmpNotifReq) {
        let began = std::time::Instant::now();
        let handled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.handle(fd, request);
        }));
        if handled.is_err() {
            let _ = ScmpNotifResp::new_error(
                request.id,
                -Errno::NOSYS.raw_os_error(),
                ScmpNotifRespFlags::empty(),
            )
            .respond(fd);
            self.report.broken.get_or_insert_with(|| {
                format!(
                    "answering a program's call {} panicked",
                    request.data.syscall
                )
            });
        }
        self.report.nanos += began.elapsed().as_nanos();
    }

    /// Every program has ended: what they made is all there is.
    fn conclude(&mut self) {
        for item in std::mem::take(&mut self.pending) {
            if let Ok(made) = rustix::fs::openat(
                &item.parent,
                item.leaf.as_os_str(),
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                self.own_new(&made, item.owner);
            }
        }
    }

    /// Give what processes that are somebody else made to them, once it is
    /// there.
    ///
    /// `asking` is a thread asking something now: whatever it was making is
    /// made by then, or never will be.
    fn settle(&mut self, asking: Option<u32>) {
        if !self.moving.is_empty() {
            self.settle_moves(asking);
        }
        if !self.forking.is_empty() {
            self.settle_forks();
        }
        if self.pending.is_empty() {
            return;
        }
        for item in std::mem::take(&mut self.pending) {
            match rustix::fs::openat(
                &item.parent,
                item.leaf.as_os_str(),
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(made) => self.own_new(&made, item.owner),
                Err(_) if asking == Some(item.by) => {}
                // Not there yet: kept while the call that makes it may still
                // be going -- a thread let go on it reads as running until it
                // is through -- and dropped once the thread waits in another
                // call, or is gone. Never made, or gone again.
                Err(_) => match in_call(item.by) {
                    Calling::Running => self.pending.push(item),
                    Calling::Waiting(call) if call == i64::from(item.call) => {
                        self.pending.push(item);
                    }
                    Calling::Waiting(_) | Calling::Gone => {}
                },
            }
        }
    }

    /// Children started since a thread asked to start one: who it is, written
    /// down for them. Kept while the thread may still be starting it -- a
    /// thread let go on its call reads as running until it is through -- and
    /// for a second at most.
    fn settle_forks(&mut self) {
        let pending = std::mem::take(&mut self.forking);
        // Starts of one process at once -- its threads forking side by side --
        // whose children cannot be told apart: each is found only once there
        // are as many new children as starts.
        // Per process: how many starts are pending, and the children it had
        // when the first of them asked -- every child since is one of theirs.
        let mut starts: HashMap<u32, (usize, std::time::Instant, Vec<u32>)> = HashMap::new();
        for item in &pending {
            let entry = starts
                .entry(item.process)
                .or_insert_with(|| (0, item.since, item.before.clone()));
            entry.0 += 1;
            if item.since < entry.1 {
                entry.1 = item.since;
                entry.2.clone_from(&item.before);
            }
        }
        for mut item in pending {
            let what = item.what.clone();
            // Ended -- gone, or a zombie, whose children the kernel gave the
            // namespace's init as it exited -- or through its call.
            let ended = process_ended(item.process);
            let through = ended
                || match in_call(item.by) {
                    Calling::Running => false,
                    Calling::Waiting(call) => call != i64::from(item.call),
                    // The thread ended and its process lives on: the child
                    // is the process's, and is handed down below.
                    Calling::Gone => true,
                };
            match &item.beside {
                None => {
                    self.hand_down(item.process, &what);
                    let (pending_starts, before) = starts
                        .get(&item.process)
                        .map_or((1, &item.before), |(count, _, first)| (*count, first));
                    let new = children(item.process)
                        .iter()
                        .filter(|child| !before.contains(child))
                        .count();
                    item.found |= new >= pending_starts;
                }
                // Beside the caller, among its parent's children: the new one,
                // written down as soon as it is there, on every pass, since a
                // caller busy in its own code after the call is not "through"
                // to /proc. Where the parent started another at the same
                // moment, the one bearing the caller's name -- as a child
                // `clone` started does until it runs another program -- and
                // where that does not settle it, which is the caller's cannot
                // be known.
                // Found already: a later child of the parent is not this one.
                Some(_) if item.found => {}
                Some((parent, known)) => {
                    let new: Vec<u32> = children(*parent)
                        .into_iter()
                        .filter(|child| !known.contains(child))
                        .collect();
                    let named: Vec<u32> = new
                        .iter()
                        .copied()
                        .filter(|child| command_of(*child) == item.command)
                        .collect();
                    // Told apart by name only where the parent's is another.
                    let distinct = command_of(*parent) != item.command;
                    let settled = through || item.since.elapsed() >= FORK_FOLLOWED;
                    // Whether the one new child can be nobody else's: the
                    // parent has no start of its own under way -- one that
                    // went through before had its child written down as the
                    // parent's, which is kept -- or taking the parent's for
                    // the caller's would change nothing, both being alike.
                    let only = settled
                        && new.len() == 1
                        && (!starts.contains_key(parent) || self.credentials(*parent) == what);
                    let chosen = match (settled, new.as_slice(), named.as_slice()) {
                        // Before the call is through, only a child that bears
                        // the caller's name, which the parent's cannot.
                        (false, _, [child]) if distinct => Some(Some(*child)),
                        (false, _, _) | (true, [], _) => None,
                        // Through: the one new child where it can be nobody
                        // else's -- not where the parent is starting one too,
                        // and the caller's `clone` may have failed or its
                        // child be gone already (provenance R3) -- or of
                        // several the one with the caller's name; else nobody
                        // can say.
                        (true, [child], _) if only => Some(Some(*child)),
                        (true, _, [child]) if distinct => Some(Some(*child)),
                        (true, _, _) => Some(None),
                    };
                    match chosen {
                        None => {}
                        Some(Some(child)) => {
                            item.found = true;
                            self.who
                                .entry(child)
                                .or_insert_with(|| (started_of(child), what.clone()));
                        }
                        Some(None) => {
                            self.report.broken.get_or_insert_with(|| {
                                format!(
                                    "{} (process {}) started a child beside itself while its \
                                     parent started another, so which is its cannot be known \
                                     (provenance R3): the run is invalid",
                                    item.command, item.process
                                )
                            });
                        }
                    }
                }
            }
            // Ended not by `exit_group` but at a signal the kernel sent
            // (`SIGSEGV`), which the filter does not see, before the child it
            // started was found: who that one is cannot be known, so the run
            // is not to be trusted, and says why (sandbox-security.md, R3).
            if ended
                && !item.ended
                && !item.found
                && item.beside.is_none()
                && what != Credentials::default()
            {
                self.report.broken.get_or_insert_with(|| {
                    format!(
                        "{} (process {}), which was {}:{}, ended at a signal from the \
                         kernel while it started another, so who that one is cannot be \
                         known (provenance R3): the run is invalid",
                        item.command, item.process, what.uid.effective, what.gid.effective
                    )
                });
            }
            if !through && item.since.elapsed() < FORK_FOLLOWED {
                self.forking.push(item);
            }
        }
    }

    /// `fork`, `vfork`, or `clone` of a process: its children are written
    /// down once it is there ([`Self::settle_forks`]).
    fn forking(&mut self, tid: u32, call: i32, flags: u64) -> Answer {
        if !self.who.is_empty() {
            // Beside the caller, a child of the caller's parent: who that is
            // has children already, and the new one is the one that was not.
            let what = self.credentials(tid);
            let beside = (flags & CLONE_PARENT != 0)
                .then(|| status_field(tgid_of(tid).unwrap_or(tid), "PPid:"))
                .flatten()
                .map(|parent| (parent, children(parent)));
            self.forking.push(Forking {
                by: tid,
                process: tgid_of(tid).unwrap_or(tid),
                ended: false,
                before: if flags & CLONE_PARENT == 0 {
                    children(tgid_of(tid).unwrap_or(tid))
                } else {
                    Vec::new()
                },
                found: false,
                what,
                command: command_of(tid),
                call,
                since: std::time::Instant::now(),
                beside,
            });
        }
        Answer::Continue
    }

    /// A signal that may end processes without `exit_group`: who they are is
    /// written down for their children first, as their ending would. `target`
    /// as kill(2) takes it: a process, 0 for the sender's group, -1 for
    /// every process, or a group negated.
    fn signalling(&mut self, asked: &Asked<'_>, target: i32, signal: u64) -> Answer {
        if self.who.is_empty() || signal == 0 {
            return Answer::Continue;
        }
        // Numbered in another PID namespace, the target is not this /proc's.
        if !asked.in_home_pids() {
            return Answer::Continue;
        }
        let tid = asked.request.pid;
        let targets: Vec<u32> = match target {
            1.. => vec![target.unsigned_abs()],
            0 => group_of(tid).map_or_else(Vec::new, in_group),
            -1 => processes(),
            _ => in_group(target.unsigned_abs()),
        };
        for process in targets {
            let what = self.credentials(process);
            self.hand_down(process, &what);
            // A start it had finished is handed down now: its ending at this
            // signal leaves nobody of unknown provenance.
            for item in &mut self.forking {
                if item.process == process
                    && !matches!(in_call(item.by), Calling::Waiting(call) if call == i64::from(item.call))
                {
                    item.ended = true;
                }
            }
        }
        Answer::Continue
    }

    /// Write an owner on something just made, unless it has one already --
    /// a `chown` that came first is what its maker wanted.
    fn own_new(&mut self, made: &OwnedFd, owner: (u32, u32)) {
        let Ok(found) = rustix::fs::statx(made, "", AtFlags::EMPTY_PATH, StatxFlags::TYPE) else {
            return;
        };
        let place = format!("/proc/self/fd/{}", made.as_raw_fd());
        if carries_attribute(u32::from(found.stx_mode)) {
            if owner_of(&place).is_none() {
                let _ = rustix::fs::setxattr(
                    &place,
                    ATTRIBUTE,
                    spelled(owner.0, owner.1).as_bytes(),
                    rustix::fs::XattrFlags::empty(),
                );
            }
        } else if let Ok(path) = readlink(&place) {
            self.report.by_path.entry(path).or_insert(owner);
        }
    }

    /// Who a thread is: what it switched to, or what the thread or process it
    /// came from was when it came.
    fn credentials(&mut self, tid: u32) -> Credentials {
        // Nobody switched: everybody is root, and nothing need be read.
        if self.who.is_empty() {
            return Credentials::default();
        }
        let started = started_of(tid);
        if let Some((when, credentials)) = self.who.get(&tid)
            && *when == started
        {
            return credentials.clone();
        }
        let mut from = tid;
        let mut found = Credentials::default();
        // A thread is its process's; a process is its parent's until it
        // switches. Whoever switched wrote down what it had started before
        // ([`Self::hand_down`]), so the nearest one written down is the one.
        for _ in 0..64 {
            let Some(next) = origin(from) else { break };
            if next == 0 || next == from {
                break;
            }
            if self.execs.contains_key(&next) {
                self.check_exec(next);
            }
            if let Some((when, credentials)) = self.who.get(&next)
                && *when == started_of(next)
            {
                found = credentials.clone();
                break;
            }
            from = next;
        }
        // Kept: what it inherited does not change when the one it inherited
        // from switches later, and it may outlive it.
        self.who.insert(tid, (started, found.clone()));
        found
    }

    /// `getsockopt(SO_PEERCRED)`: the other end of the socket as it is now --
    /// who it was when it connected, unless it switched since -- with its
    /// ids as the answers give them, not the kernel's one. Root everywhere,
    /// nobody having switched, is the kernel's own answer.
    fn peer(
        &mut self,
        asked: &Asked<'_>,
        socket: i32,
        value: u64,
        length: u64,
    ) -> Result<Answer, Errno> {
        let theirs = asked.base(socket)?;
        // Through nix, whose `ucred` takes the pid 0 the kernel gives a
        // socket without a peer (rustix's would be undefined behaviour).
        // A socket the kernel has an error for, or no peer of, it answers.
        let Ok(found) =
            nix::sys::socket::getsockopt(&theirs, nix::sys::socket::sockopt::PeerCredentials)
        else {
            return Ok(Answer::Continue);
        };
        let Some(peer) = u32::try_from(found.pid()).ok().filter(|pid| *pid != 0) else {
            return Ok(Answer::Continue);
        };
        let who = self.credentials(peer);
        if who == Credentials::default() {
            return Ok(Answer::Continue);
        }
        // `struct ucred` as the asker's PID namespace numbers the peer.
        let pid = own_ids(peer).map_or(0, |(process, _)| process);
        let mut ucred = Vec::with_capacity(12);
        ucred.extend_from_slice(&pid.to_ne_bytes());
        ucred.extend_from_slice(&who.uid.effective.to_ne_bytes());
        ucred.extend_from_slice(&who.gid.effective.to_ne_bytes());
        // As much of it as there is room for, and the room it took, as the
        // kernel gives it (`sk_getsockopt`).
        let room = asked.bytes(length, 4)?;
        let room = i32::from_ne_bytes([room[0], room[1], room[2], room[3]]);
        let room = usize::try_from(room).map_err(|_| Errno::INVAL)?;
        let taken = room.min(ucred.len());
        asked.put(value, &ucred[..taken])?;
        asked.put(length, &u32::try_from(taken).unwrap_or(12).to_ne_bytes())?;
        Ok(Answer::Value(0))
    }

    /// What a thread is from now on.
    fn remember(&mut self, tid: u32, credentials: Credentials) {
        // Root with the kernel's own capabilities is what everybody is
        // while nobody has been anybody else: nothing to write down.
        let plain = Credentials {
            caps: None,
            ..credentials.clone()
        } == Credentials::default()
            && credentials
                .caps
                .is_none_or(|caps| Some(caps) == Capabilities::of(tid));
        if self.who.is_empty() && plain {
            return;
        }
        self.who.insert(tid, (started_of(tid), credentials));
    }

    /// Before a process changes who it is, or ends: what it started so far
    /// is what it was, and is written down as such -- a process started
    /// before its parent switched did not switch, and one whose parent is gone
    /// cannot be traced back to it.
    ///
    /// Root's too, before the first switch of all: a child that is root
    /// stays root when its parent becomes somebody else.
    fn hand_down(&mut self, tid: u32, what: &Credentials) {
        let process = tgid_of(tid).unwrap_or(tid);
        for child in children(process) {
            let started = started_of(child);
            // Kept where it is the child's own already -- it switched, or
            // asked -- and written over where the id was somebody else's.
            if self
                .who
                .get(&child)
                .is_none_or(|(when, _)| *when != started)
            {
                self.who.insert(child, (started, what.clone()));
            }
        }
    }

    /// A thread is somebody else from now on: what it started so far keeps
    /// what it was, and the change is counted.
    fn change(&mut self, tid: u32, old: &Credentials, new: Credentials) {
        if *old == new {
            return;
        }
        self.hand_down(tid, old);
        if new.uid != Ids::default() {
            *self
                .report
                .switched
                .entry(format!("{} as {}", comm(tid), new.uid.effective))
                .or_default() += 1;
        }
        self.remember(tid, new);
    }

    fn handle(&mut self, listener: ScmpFd, request: &ScmpNotifReq) {
        let name = self
            .names
            .get(&i32::from(request.data.syscall))
            .copied()
            .unwrap_or("?");
        *self.report.answered.entry(name).or_default() += 1;
        // Whatever was being made is made by now, if the kernel made it:
        // written down before anything is asked about it, or moved.
        self.settle(Some(request.pid));
        if !self.execs.is_empty() {
            self.check_exec(request.pid);
        }
        let asked = Asked {
            listener,
            request,
            home: self.home,
            walked: std::cell::Cell::new(0),
        };
        let answer = self.answer(name, &asked).unwrap_or_else(Answer::Failed);
        self.report.walked += asked.walked.get();
        let response = match answer {
            Answer::Value(value) => {
                ScmpNotifResp::new_val(request.id, value, ScmpNotifRespFlags::empty())
            }
            Answer::Failed(errno) => ScmpNotifResp::new_error(
                request.id,
                -errno.raw_os_error(),
                ScmpNotifRespFlags::empty(),
            ),
            Answer::Continue => {
                ScmpNotifResp::new_continue(request.id, ScmpNotifRespFlags::empty())
            }
        };
        // A program that is gone has nobody to answer.
        let _ = response.respond(listener);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per call, each a line or a few"
    )]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "arguments are registers; ids and fds are their low half"
    )]
    fn answer(&mut self, name: &str, asked: &Asked<'_>) -> Result<Answer, Errno> {
        let a = asked.request.data.args;
        let fd = |raw: u64| raw as i32;
        // A call that takes a descriptor only: AT_FDCWD is no descriptor.
        let only_fd = |raw: u64| match raw as i32 {
            AT_FDCWD => Err(Errno::BADF),
            fd => Ok(fd),
        };
        let tid = asked.request.pid;
        if flags_refused(name, &a) {
            return Err(Errno::INVAL);
        }
        match name {
            "chown" => self.chown(asked, AT_FDCWD, Some(a[0]), a[1], a[2], 0),
            "lchown" => self.chown(asked, AT_FDCWD, Some(a[0]), a[1], a[2], AT_SYMLINK_NOFOLLOW),
            "fchown" => self.chown(asked, only_fd(a[0])?, None, a[1], a[2], AT_EMPTY_PATH),
            "fchownat" => self.chown(asked, fd(a[0]), Some(a[1]), a[2], a[3], a[4]),
            "stat" => asked.stat(AT_FDCWD, Some(a[0]), 0, a[1], None, &self.report.by_path),
            "lstat" => asked.stat(
                AT_FDCWD,
                Some(a[0]),
                AT_SYMLINK_NOFOLLOW,
                a[1],
                None,
                &self.report.by_path,
            ),
            "fstat" => asked.stat(
                only_fd(a[0])?,
                None,
                AT_EMPTY_PATH,
                a[1],
                None,
                &self.report.by_path,
            ),
            "newfstatat" => {
                asked.stat(fd(a[0]), Some(a[1]), a[3], a[2], None, &self.report.by_path)
            }
            "statx" => asked.stat(
                fd(a[0]),
                Some(a[1]),
                a[2],
                a[4],
                Some(a[3] as u32),
                &self.report.by_path,
            ),
            "getxattr" | "lgetxattr" | "fgetxattr" => Ok(match asked.string(a[1])? {
                name if name == ATTRIBUTE => Answer::Failed(Errno::NODATA),
                name if ACLS.iter().any(|acl| name == *acl) => Answer::Failed(Errno::OPNOTSUPP),
                _ => Answer::Continue,
            }),
            "setxattr" | "lsetxattr" | "fsetxattr" | "removexattr" | "lremovexattr"
            | "fremovexattr" => Ok(match asked.string(a[1])? {
                attribute if attribute == ATTRIBUTE => Answer::Failed(Errno::PERM),
                attribute if ACLS.iter().any(|acl| attribute == *acl) => {
                    // Never in the image (Q-305), and said each time one would
                    // have said more than the file's mode: a package that
                    // wanted that is a package somebody may want to know
                    // about. coreutils' `install` and `cp` set each file's
                    // mode as an ACL first, and lose nothing when refused.
                    let attribute = attribute.to_string_lossy();
                    let value = if name.contains("set") {
                        usize::try_from(a[3])
                            .ok()
                            .filter(|size| *size <= 4 + 8 * 64)
                            .and_then(|size| asked.bytes(a[2], size).ok())
                    } else {
                        None
                    };
                    // Removing the access ACL leaves the mode, which is all
                    // it can have said; one set that is larger than any the
                    // mode makes, or cannot be read, may say more.
                    let nothing_lost = attribute == ACLS[0]
                        && value
                            .as_deref()
                            .map_or(!name.contains("set"), only_the_mode);
                    let path = if name.starts_with('f') {
                        readlink(&format!("/proc/{tid}/fd/{}", a[0]))
                    } else {
                        asked.string(a[0]).map(|path| in_the_tree(tid, &path))
                    };
                    let said = acl_refused(
                        &attribute,
                        &path.unwrap_or_else(|_| "?".to_owned()),
                        &by_whom(tid),
                    );
                    if nothing_lost {
                        tracing::debug!("{said}, and it said no more than the mode");
                    } else {
                        super::notice(&said);
                    }
                    Answer::Failed(Errno::OPNOTSUPP)
                }
                _ => Answer::Continue,
            }),
            "listxattr" => asked.list(AT_FDCWD, Some(a[0]), 0, a[1], a[2]),
            "llistxattr" => asked.list(AT_FDCWD, Some(a[0]), AT_SYMLINK_NOFOLLOW, a[1], a[2]),
            "flistxattr" => asked.list(only_fd(a[0])?, None, AT_EMPTY_PATH, a[1], a[2]),
            "getuid" | "geteuid" | "getgid" | "getegid" => {
                let who = self.credentials(tid);
                if who == Credentials::default() {
                    return Ok(Answer::Continue);
                }
                Ok(Answer::Value(i64::from(match name {
                    "getuid" => who.uid.real,
                    "geteuid" => who.uid.effective,
                    "getgid" => who.gid.real,
                    _ => who.gid.effective,
                })))
            }
            "getresuid" | "getresgid" => {
                let who = self.credentials(tid);
                if who == Credentials::default() {
                    return Ok(Answer::Continue);
                }
                let ids = if name == "getresuid" {
                    who.uid
                } else {
                    who.gid
                };
                for (address, id) in [(a[0], ids.real), (a[1], ids.effective), (a[2], ids.saved)] {
                    asked.put(address, &id.to_ne_bytes())?;
                }
                Ok(Answer::Value(0))
            }
            "getgroups" => {
                // Root's own until set: none -- not the build's, which the
                // kernel would give as the overflow group, once each.
                let groups = self.credentials(tid).groups.unwrap_or_default();
                let size = usize::try_from(a[0] as i32).map_err(|_| Errno::INVAL)?;
                if size == 0 {
                    return Ok(Answer::Value(
                        i64::try_from(groups.len()).unwrap_or(i64::MAX),
                    ));
                }
                if size < groups.len() {
                    return Err(Errno::INVAL);
                }
                let bytes: Vec<u8> = groups.iter().flat_map(|id| id.to_ne_bytes()).collect();
                asked.put(a[1], &bytes)?;
                Ok(Answer::Value(
                    i64::try_from(groups.len()).unwrap_or(i64::MAX),
                ))
            }
            "setgroups" => {
                let mut old = self.credentials(tid);
                old.materialise(tid);
                if !old.holds(CAP_SETGID) {
                    return Err(Errno::PERM);
                }
                let count = (a[0] as u32) as usize;
                if count > 65_536 {
                    return Err(Errno::INVAL);
                }
                let bytes = asked.bytes(a[1], count * 4)?;
                let groups: Vec<u32> = bytes
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|chunk| u32::from_ne_bytes(*chunk))
                    .collect();
                // -1 is nobody's id (`gid_valid`).
                if groups.contains(&KEEP) {
                    return Err(Errno::INVAL);
                }
                let mut new = old.clone();
                // Kept in order, as the kernel keeps them (`groups_sort`).
                let mut groups = groups;
                groups.sort_unstable();
                new.groups = Some(groups);
                self.change(tid, &old, new);
                Ok(Answer::Value(0))
            }
            "setuid" | "setgid" | "setreuid" | "setregid" | "setresuid" | "setresgid" => {
                // -1 keeps an id where there are several; as the one id, it
                // is nobody's (`uid_valid`).
                if matches!(name, "setuid" | "setgid") && a[0] as u32 == KEEP {
                    return Err(Errno::INVAL);
                }
                let mut old = self.credentials(tid);
                old.materialise(tid);
                let mut new = old.clone();
                let users = name.contains("uid");
                let privileged = old.holds(if users { CAP_SETUID } else { CAP_SETGID });
                let ids = if users { &mut new.uid } else { &mut new.gid };
                let id = |raw: u64| raw as u32;
                match name {
                    "setuid" | "setgid" => ids.set(id(a[0]), privileged)?,
                    "setreuid" | "setregid" => ids.set_re(id(a[0]), id(a[1]), privileged)?,
                    _ => ids.set_res([id(a[0]), id(a[1]), id(a[2])], privileged)?,
                }
                if users {
                    new.after_switching(old.uid);
                }
                self.change(tid, &old, new);
                Ok(Answer::Value(0))
            }
            "setfsuid" | "setfsgid" => {
                let mut old = self.credentials(tid);
                old.materialise(tid);
                let mut new = old.clone();
                let before = if name == "setfsuid" {
                    let before = new.uid.set_fs(a[0] as u32, old.holds(CAP_SETUID));
                    new.after_switching_fs(before);
                    before
                } else {
                    new.gid.set_fs(a[0] as u32, old.holds(CAP_SETGID))
                };
                self.change(tid, &old, new);
                Ok(Answer::Value(i64::from(before)))
            }
            "prctl" => self.prctl(tid, a),
            "capset" => self.capset(asked, a[0], a[1]),
            "capget" => self.capget(asked, a[0], a[1]),
            "execve" => Ok(self.exec(asked, AT_FDCWD, a[0], 0)),
            "execveat" => Ok(self.exec(asked, fd(a[0]), a[1], a[4])),
            // An open that creates follows a link where it would make a
            // file: one that leads nowhere makes the file it leads to.
            "open" => self.create_resolved(asked, AT_FDCWD, a[0], follows(a[1]), false),
            "creat" => self.create_resolved(asked, AT_FDCWD, a[0], true, false),
            "openat" => self.create_resolved(asked, fd(a[0]), a[1], follows(a[2]), false),
            "mkdir" | "mknod" => self.create(asked, AT_FDCWD, a[0]),
            "mkdirat" | "mknodat" => self.create(asked, fd(a[0]), a[1]),
            // `struct open_how`: its flags, of which only O_CREAT makes
            // something, its mode, and how the path is looked up. Of those
            // ways, RESOLVE_IN_ROOT alone changes where a path leads; the
            // others only refuse paths, which the kernel does.
            "openat2" => {
                if a[3] < OPEN_HOW_SIZE {
                    return Ok(Answer::Continue);
                }
                let how = asked.bytes(a[2], 24)?;
                let word =
                    |at: usize| u64::from_ne_bytes(how[at..at + 8].try_into().unwrap_or_default());
                if word(0) & O_CREAT == 0 {
                    return Ok(Answer::Continue);
                }
                let resolve = word(16);
                let in_root = resolve & ResolveFlags::IN_ROOT.bits() != 0;
                let follows = follows(word(0)) && resolve & ResolveFlags::NO_SYMLINKS.bits() == 0;
                self.create_resolved(asked, fd(a[0]), a[1], follows, in_root)
            }
            "symlink" => self.create(asked, AT_FDCWD, a[1]),
            "symlinkat" => self.create(asked, fd(a[1]), a[2]),
            "rename" => Ok(self.move_listed(asked, (AT_FDCWD, a[0]), (AT_FDCWD, a[1]), 0)),
            "renameat" => Ok(self.move_listed(asked, (fd(a[0]), a[1]), (fd(a[2]), a[3]), 0)),
            "renameat2" => Ok(self.move_listed(asked, (fd(a[0]), a[1]), (fd(a[2]), a[3]), a[4])),
            "unlink" => Ok(self.unlist(asked, AT_FDCWD, a[0])),
            "unlinkat" => Ok(self.unlist(asked, fd(a[0]), a[1])),
            "link" => Ok(self.name_unnamed(asked, AT_FDCWD, a[0], 0)),
            "linkat" => Ok(self.name_unnamed(asked, fd(a[0]), a[1], a[4])),
            "getsockopt" => self.peer(asked, only_fd(a[0])?, a[3], a[4]),
            "fork" | "vfork" => Ok(self.forking(tid, i32::from(asked.request.data.syscall), 0)),
            "clone" => Ok(self.forking(tid, i32::from(asked.request.data.syscall), a[0])),
            "kill" | "rt_sigqueueinfo" => Ok(self.signalling(asked, fd(a[0]), a[1])),
            "tgkill" | "rt_tgsigqueueinfo" => Ok(self.signalling(asked, fd(a[0]).max(1), a[2])),
            "tkill" => {
                let process = u32::try_from(fd(a[0])).ok().and_then(tgid_of);
                Ok(
                    match process.and_then(|process| i32::try_from(process).ok()) {
                        Some(process) => self.signalling(asked, process, a[1]),
                        None => Answer::Continue,
                    },
                )
            }
            "pidfd_send_signal" => {
                let process = asked
                    .base(fd(a[0]))
                    .ok()
                    .and_then(|pidfd| pidfd_process(&pidfd));
                Ok(match process {
                    Some(process) => self.signalling(asked, process, a[1]),
                    None => Answer::Continue,
                })
            }
            // From now on, a root is asked after: written down before the
            // kernel changes it, as the answer lets it go on.
            "chroot" => {
                self.home.rooted = true;
                Ok(Answer::Continue)
            }
            "exit_group" => {
                if !self.who.is_empty() {
                    let what = self.credentials(tid);
                    self.hand_down(tid, &what);
                    let process = tgid_of(tid).unwrap_or(tid);
                    for item in &mut self.forking {
                        if item.process == process {
                            item.ended = true;
                        }
                    }
                }
                Ok(Answer::Continue)
            }
            // `rename` and the rest: what was made is written down already.
            _ => Ok(Answer::Continue),
        }
    }

    /// The `prctl` options that change capabilities or what running a
    /// program may grant (prctl(2), capabilities(7)). The kernel applies
    /// each to the process as well: it is root to the kernel and allowed
    /// everything the answer allows.
    fn prctl(&mut self, tid: u32, a: [u64; 6]) -> Result<Answer, Errno> {
        let mut old = self.credentials(tid);
        let mut new = old.clone();
        match a[0] {
            PR_GET_KEEPCAPS | PR_GET_SECUREBITS => {
                // Nobody switched: the kernel's own answer is everybody's.
                if old == Credentials::default() {
                    return Ok(Answer::Continue);
                }
                let secure = old.secure;
                return Ok(Answer::Value(i64::from(if a[0] == PR_GET_KEEPCAPS {
                    u32::from(secure & SECBIT_KEEP_CAPS != 0)
                } else {
                    secure
                })));
            }
            PR_SET_KEEPCAPS => {
                // The kernel says whether the value is one it takes.
                if a[1] > 1 {
                    return Ok(Answer::Continue);
                }
                if old.secure & SECBIT_KEEP_CAPS_LOCKED != 0 {
                    return Err(Errno::PERM);
                }
                if a[1] == 1 {
                    new.secure |= SECBIT_KEEP_CAPS;
                } else {
                    new.secure &= !SECBIT_KEEP_CAPS;
                }
            }
            PR_SET_SECUREBITS => {
                old.materialise(tid);
                new.materialise(tid);
                let wanted = u32::try_from(a[1]).map_err(|_| Errno::INVAL)?;
                // Bits newer than the kernel this was reviewed against
                // (Linux 6.14's SECBIT_EXEC_*) are refused as 6.12 refuses
                // a bit it does not have (`cap_task_prctl`): EPERM.
                if wanted & !SECBITS_ALL != 0 {
                    return Err(Errno::PERM);
                }
                // A locked bit stays as it is, a lock stays on, and only the
                // bits there are (prctl(2): EPERM).
                let locked = old.secure & SECBITS_LOCKS;
                let changed_locked = (wanted ^ old.secure) & (locked >> 1);
                if changed_locked != 0 || locked & !wanted != 0 || !old.holds(CAP_SETPCAP) {
                    return Err(Errno::PERM);
                }
                new.secure = wanted;
            }
            PR_SET_NO_NEW_PRIVS => {
                if a[1] != 1 || a[2] != 0 || a[3] != 0 || a[4] != 0 {
                    return Ok(Answer::Continue);
                }
                new.no_new_privs = true;
            }
            PR_CAPBSET_DROP => {
                // Nobody's capabilities changed by an answer: the kernel's
                // are the truth, and it decides.
                if old.caps.is_none() {
                    return Ok(Answer::Continue);
                }
                let Some(bit) = capability_bit(a[1]) else {
                    return Ok(Answer::Continue);
                };
                if !old.holds(CAP_SETPCAP) {
                    return Err(Errno::PERM);
                }
                let mut caps = new.capabilities();
                caps.bounding &= !bit;
                new.caps = Some(caps);
            }
            PR_CAP_AMBIENT => {
                if old.caps.is_none() {
                    return Ok(Answer::Continue);
                }
                let mut caps = new.capabilities();
                match a[1] {
                    AMBIENT_CLEAR_ALL => caps.ambient = 0,
                    AMBIENT_IS_SET | AMBIENT_RAISE | AMBIENT_LOWER => {
                        let Some(bit) = capability_bit(a[2]) else {
                            return Ok(Answer::Continue);
                        };
                        match a[1] {
                            AMBIENT_IS_SET => {
                                return Ok(Answer::Value(i64::from(caps.ambient & bit != 0)));
                            }
                            AMBIENT_RAISE => {
                                if caps.permitted & caps.inheritable & bit == 0
                                    || old.secure & SECBIT_NO_CAP_AMBIENT_RAISE != 0
                                {
                                    return Err(Errno::PERM);
                                }
                                caps.ambient |= bit;
                            }
                            _ => caps.ambient &= !bit,
                        }
                    }
                    _ => return Ok(Answer::Continue),
                }
                new.caps = Some(caps);
            }
            _ => return Ok(Answer::Continue),
        }
        self.change(tid, &old, new);
        Ok(Answer::Continue)
    }

    /// `capset(2)`, for a thread whose capabilities an answer changed: held
    /// to the kernel's rules (capabilities(7), "Programmatically adjusting
    /// capability sets"), and then applied by the kernel too. One whose
    /// capabilities no answer changed is the kernel's alone.
    fn capset(&mut self, asked: &Asked<'_>, header: u64, data: u64) -> Result<Answer, Errno> {
        let tid = asked.request.pid;
        let old = self.credentials(tid);
        let Some(caps) = old.caps else {
            return Ok(Answer::Continue);
        };
        let Some((words, own)) = asked.capability_header(header, tid)? else {
            return Ok(Answer::Continue);
        };
        if !own {
            return Ok(Answer::Continue);
        }
        let read = asked.bytes(data, words * 12)?;
        let word = |at: usize| {
            u64::from(u32::from_ne_bytes([
                read[at],
                read[at + 1],
                read[at + 2],
                read[at + 3],
            ]))
        };
        let set = |index: usize| {
            (0..words).fold(0, |all, struct_at| {
                all | word(struct_at * 12 + index * 4) << (32 * struct_at)
            })
        };
        let (effective, permitted, inheritable) = (set(0), set(1), set(2));
        let inheritable_allowed = if caps.holds(CAP_SETPCAP) {
            caps.inheritable | caps.bounding
        } else {
            caps.inheritable | caps.permitted
        };
        if inheritable & !inheritable_allowed != 0
            || inheritable & !(caps.inheritable | caps.bounding) != 0
            || permitted & !caps.permitted != 0
            || effective & !permitted != 0
        {
            return Err(Errno::PERM);
        }
        let mut new = old.clone();
        new.caps = Some(Capabilities {
            effective,
            permitted,
            inheritable,
            ambient: caps.ambient & permitted & inheritable,
            bounding: caps.bounding,
        });
        self.change(tid, &old, new);
        Ok(Answer::Continue)
    }

    /// `capget(2)` of itself, for a thread whose capabilities an answer
    /// changed: what it holds as the answers keep it. Everybody else's is
    /// the kernel's.
    fn capget(&mut self, asked: &Asked<'_>, header: u64, data: u64) -> Result<Answer, Errno> {
        let tid = asked.request.pid;
        let Some(caps) = self.credentials(tid).caps else {
            return Ok(Answer::Continue);
        };
        let Some((words, own)) = asked.capability_header(header, tid)? else {
            return Ok(Answer::Continue);
        };
        if !own || data == 0 {
            return Ok(Answer::Continue);
        }
        let mut written = Vec::with_capacity(words * 12);
        for at in 0..words {
            for set in [caps.effective, caps.permitted, caps.inheritable] {
                let word =
                    u32::try_from(set >> (32 * at) & u64::from(u32::MAX)).unwrap_or(u32::MAX);
                written.extend_from_slice(&word.to_ne_bytes());
            }
        }
        asked.put(data, &written)?;
        Ok(Answer::Value(0))
    }

    /// `execve(2)`: a set-user-ID or set-group-ID program makes whoever runs
    /// it its owner in effect -- its owner as written down, which the kernel
    /// cannot see -- and running anything changes capabilities.
    fn exec(&mut self, asked: &Asked<'_>, dirfd: i32, path: u64, flags: u64) -> Answer {
        let tid = asked.request.pid;
        let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
        // Not found, or not a program: the kernel says so.
        let Ok(program) = asked.object(dirfd, Some(path), follow, flags & AT_EMPTY_PATH != 0)
        else {
            return Answer::Continue;
        };
        let grants = grants_of(&program);
        // Nobody is anybody else, and the program makes nobody so: the
        // kernel works out the same, capabilities and all.
        if self.who.is_empty()
            && grants.set_uid.unwrap_or(0) == 0
            && grants.set_gid.unwrap_or(0) == 0
        {
            return Answer::Continue;
        }
        let mut old = self.credentials(tid);
        old.materialise(tid);
        let mut new = old.clone();
        if let Err(refused) = new.after_exec(&grants) {
            return Answer::Failed(refused);
        }
        if old == new {
            return Answer::Continue;
        }
        // Taken as run: whoever asks before the thread does again asks a
        // process running it. Undone once the thread asks again and is
        // still running what it was ([`Self::check_exec`]).
        let program = rustix::fs::statx(&program, "", AtFlags::EMPTY_PATH, StatxFlags::INO)
            .map_or_default(|found| identity(&found));
        // A thread that is not its process's first becomes it.
        if let Some(process) = tgid_of(tid)
            && process != tid
        {
            let leader = self.credentials(process);
            self.execs.insert(
                process,
                Running {
                    old: leader,
                    started: started_of(process),
                    before: running(process),
                    program,
                },
            );
            self.remember(process, new.clone());
        }
        // Those whose threads are gone, which nobody will ask about again.
        if self.execs.len() >= EXECS_KEPT {
            self.execs
                .retain(|tid, running| started_of(*tid) == running.started);
        }
        self.execs.insert(
            tid,
            Running {
                old: old.clone(),
                started: started_of(tid),
                before: running(tid),
                program,
            },
        );
        self.change(tid, &old, new);
        Answer::Continue
    }

    /// A thread that asked to run a program, asking again or asked about:
    /// if it still runs what it ran before, the program never ran, and it is
    /// who it was.
    fn check_exec(&mut self, tid: u32) {
        let Some(asked) = self.execs.remove(&tid) else {
            return;
        };
        // Another thread with the id of one that ran a program and is gone,
        // as a thread that is not its process's first is once its program
        // runs.
        if started_of(tid) != asked.started {
            return;
        }
        let now = running(tid);
        if now.is_some() && now == asked.before && now != Some(asked.program) {
            self.who.insert(tid, (asked.started, asked.old));
        }
    }

    /// `rename(2)` of something the table keeps an owner for, itself or
    /// below it, or over something it keeps one for: followed there once it
    /// is done.
    fn move_listed(
        &mut self,
        asked: &Asked<'_>,
        from: (i32, u64),
        to: (i32, u64),
        flags: u64,
    ) -> Answer {
        if self.report.by_path.is_empty() {
            return Answer::Continue;
        }
        // The kernel says why it cannot be moved.
        let Some((key, found)) = asked
            .object(from.0, Some(from.1), false, false)
            .ok()
            .and_then(|moved| listed_as(&moved))
        else {
            return Answer::Continue;
        };
        let Some(target) = asked.string(to.1).ok().and_then(|name| {
            let (directory, leaf) = split_leaf(&name)?;
            let parent = asked.object_at(to.0, directory, true, false).ok()?;
            let at = readlink(&format!("/proc/self/fd/{}", parent.as_raw_fd())).ok()?;
            Some(join_key(&at, leaf))
        }) else {
            return Answer::Continue;
        };
        let exchange = flags & RENAME_EXCHANGE != 0;
        // Moved over something kept here, whatever it is that moves: what
        // was there goes, as `ln -sf` and dpkg's `.dpkg-new` replace a link.
        if !(self.lists(&key) || self.lists(&target)) {
            return Answer::Continue;
        }
        self.moving.push(Moving {
            from: key,
            identity: found,
            to: Some(target),
            exchange,
            by: asked.request.pid,
            call: i32::from(asked.request.data.syscall),
        });
        Answer::Continue
    }

    /// `unlink(2)` of something the table keeps an owner for: the owner goes
    /// with it once it is gone.
    fn unlist(&mut self, asked: &Asked<'_>, dirfd: i32, path: u64) -> Answer {
        if self.report.by_path.is_empty() {
            return Answer::Continue;
        }
        let Some((key, found)) = asked
            .object(dirfd, Some(path), false, false)
            .ok()
            .and_then(|removed| listed_as(&removed))
        else {
            return Answer::Continue;
        };
        if self.report.by_path.contains_key(&key) {
            self.moving.push(Moving {
                from: key,
                identity: found,
                to: None,
                exchange: false,
                by: asked.request.pid,
                call: i32::from(asked.request.data.syscall),
            });
        }
        Answer::Continue
    }

    /// Whether the table keeps an owner at a path or below it.
    fn lists(&self, key: &str) -> bool {
        let below = format!("{key}/");
        self.report.by_path.contains_key(key)
            || self
                .report
                .by_path
                .range(below.clone()..)
                .next()
                .is_some_and(|(path, _)| path.starts_with(&below))
    }

    /// Follow what was moved or removed, once it is: kept while the call may
    /// still be going, as what is being made is ([`Self::settle`]).
    fn settle_moves(&mut self, asking: Option<u32>) {
        for item in std::mem::take(&mut self.moving) {
            let at = |key: &str| {
                rustix::fs::statx(
                    CWD,
                    format!("/{key}"),
                    AtFlags::SYMLINK_NOFOLLOW,
                    StatxFlags::INO,
                )
                .ok()
                .map(|found| identity(&found))
            };
            let done = match &item.to {
                Some(to) => at(to) == Some(item.identity),
                None => at(&item.from) != Some(item.identity),
            };
            if done {
                self.moved(&item);
                continue;
            }
            if asking == Some(item.by) {
                continue;
            }
            match in_call(item.by) {
                Calling::Running => self.moving.push(item),
                Calling::Waiting(call) if call == i64::from(item.call) => self.moving.push(item),
                Calling::Waiting(_) | Calling::Gone => {}
            }
        }
    }

    /// The table's paths at and below one moved, or removed.
    fn moved(&mut self, item: &Moving) {
        let take = |table: &mut ByPath, key: &str| -> Vec<(String, (u32, u32))> {
            let below = format!("{key}/");
            let mut taken: Vec<String> = table
                .range(below.clone()..)
                .map(|(path, _)| path)
                .take_while(|path| path.starts_with(&below))
                .cloned()
                .collect();
            if table.contains_key(key) {
                taken.push(key.to_owned());
            }
            taken
                .into_iter()
                .filter_map(|path| {
                    let owner = table.remove(&path)?;
                    Some((path[key.len()..].to_owned(), owner))
                })
                .collect()
        };
        let table = &mut self.report.by_path;
        let from = take(table, &item.from);
        let Some(to) = &item.to else {
            return;
        };
        // What was there is replaced -- or, exchanged, goes where this was.
        let there = take(table, to);
        for (rest, owner) in from {
            table.insert(format!("{to}{rest}"), owner);
        }
        if item.exchange {
            for (rest, owner) in there {
                table.insert(format!("{}{rest}", item.from), owner);
            }
        }
    }

    /// Something made by a process that is somebody else, or in a directory
    /// that gives what is made in it its group: its owner written down once
    /// it is there. The kernel makes it; this only says whose it is.
    fn create(&mut self, asked: &Asked<'_>, dirfd: i32, path: u64) -> Result<Answer, Errno> {
        self.create_resolved(asked, dirfd, path, false, false)
    }

    /// The same, for an open that `follows` a link it names to make what the
    /// link leads to, and a path that may be looked up `in_root`: with the
    /// directory it starts from as its root (openat2(2), `RESOLVE_IN_ROOT`).
    fn create_resolved(
        &mut self,
        asked: &Asked<'_>,
        dirfd: i32,
        path: u64,
        follows: bool,
        in_root: bool,
    ) -> Result<Answer, Errno> {
        let who = self.credentials(asked.request.pid);
        let name = asked.string(path)?;
        let Some((directory, leaf)) = split_leaf(&name) else {
            return Ok(Answer::Continue);
        };
        // The kernel says why it cannot be made.
        let parent = if in_root {
            asked.base(dirfd).and_then(|base| {
                rustix::fs::openat2(
                    &base,
                    directory,
                    OFlags::PATH | OFlags::CLOEXEC,
                    Mode::empty(),
                    ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
                )
            })
        } else {
            asked.object_at(dirfd, directory, true, false)
        };
        let Ok(parent) = parent else {
            return Ok(Answer::Continue);
        };
        let (parent, leaf) = if follows && !in_root && !asked.elsewhere() {
            match led_to(parent, leaf) {
                Some(found) => found,
                None => return Ok(Answer::Continue),
            }
        } else {
            (parent, leaf.to_owned())
        };
        let leaf = leaf.as_os_str();
        let Ok(found) = rustix::fs::statx(&parent, "", AtFlags::EMPTY_PATH, StatxFlags::MODE)
        else {
            return Ok(Answer::Continue);
        };
        // A directory with set-group-ID gives what is made in it its own
        // group -- the group written down, which the kernel cannot see.
        let place = format!("/proc/self/fd/{}", parent.as_raw_fd());
        let group = if u32::from(found.stx_mode) & S_ISGID != 0 {
            owner_of(&place).map_or(who.gid.fs, |(_, gid)| gid)
        } else {
            who.gid.fs
        };
        let owner = (who.uid.fs, group);
        if owner == (0, 0) {
            return Ok(Answer::Continue);
        }
        // What is there already keeps its owner: O_CREAT opens it.
        if rustix::fs::statx(&parent, leaf, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::TYPE).is_ok() {
            return Ok(Answer::Continue);
        }
        self.pending.push(Pending {
            parent,
            leaf: leaf.to_owned(),
            owner,
            by: asked.request.pid,
            call: i32::from(asked.request.data.syscall),
        });
        Ok(Answer::Continue)
    }

    /// `link(2)` of a file made without a name (`O_TMPFILE`), which no
    /// `open` with `O_CREAT` announced: it is its maker's from here.
    fn name_unnamed(&mut self, asked: &Asked<'_>, dirfd: i32, path: u64, flags: u64) -> Answer {
        if self.who.is_empty() {
            return Answer::Continue;
        }
        let who = self.credentials(asked.request.pid);
        let owner = (who.uid.fs, who.gid.fs);
        if owner == (0, 0) {
            return Answer::Continue;
        }
        let Ok(object) = asked.object(
            dirfd,
            Some(path),
            flags & AT_SYMLINK_FOLLOW != 0,
            flags & AT_EMPTY_PATH != 0,
        ) else {
            return Answer::Continue;
        };
        if let Ok(found) =
            rustix::fs::statx(&object, "", AtFlags::EMPTY_PATH, StatxFlags::BASIC_STATS)
            && found.stx_nlink == 0
        {
            // Made in a set-group-ID directory, it is the directory's group's,
            // as the kernel gives it when it makes the file (`inode_init_owner`).
            let group = made_in(&object).unwrap_or(owner.1);
            self.own_new(&object, (owner.0, group));
        }
        Answer::Continue
    }

    fn chown(
        &mut self,
        asked: &Asked<'_>,
        dirfd: i32,
        path: Option<u64>,
        uid: u64,
        gid: u64,
        flags: u64,
    ) -> Result<Answer, Errno> {
        #[expect(clippy::cast_possible_truncation, reason = "ids are 32 bits wide")]
        let (uid, gid) = (uid as u32, gid as u32);
        // Linux 6.11 takes no path for an empty one in the stat calls only.
        if path == Some(0) {
            return Err(Errno::FAULT);
        }
        let who = self.credentials(asked.request.pid);
        let object = asked.object(
            dirfd,
            path,
            flags & AT_SYMLINK_NOFOLLOW == 0,
            flags & AT_EMPTY_PATH != 0,
        )?;
        // `fchown` changes an open file, which a descriptor that only points
        // is not.
        if path.is_none() && rustix::fs::fcntl_getfl(&object)?.contains(OFlags::PATH) {
            return Err(Errno::BADF);
        }
        let found = rustix::fs::statx(&object, "", AtFlags::EMPTY_PATH, StatxFlags::BASIC_STATS)?;
        let mode = u32::from(found.stx_mode);
        let place = format!("/proc/self/fd/{}", object.as_raw_fd());
        let kept = !carries_attribute(mode);
        let key = if kept { Some(readlink(&place)?) } else { None };
        let old = match &key {
            Some(key) => self.report.by_path.get(key).copied(),
            None => owner_of(&place),
        }
        .unwrap_or((0, 0));
        let new = (
            if uid == KEEP { old.0 } else { uid },
            if gid == KEEP { old.1 } else { gid },
        );
        // Somebody who is not root changes nothing but the group of what is
        // theirs, and only to a group of their own (`chown_ok`, `chgrp_ok`);
        // changing neither id takes set-ID off a file, which only its owner
        // may (`notify_change`, `ATTR_KILL_SUID`).
        let mut who = who;
        who.materialise(asked.request.pid);
        if !who.holds(CAP_CHOWN) {
            let owns = who.uid.fs == old.0;
            let set_id = mode & S_IFMT != S_IFDIR
                && (mode & S_ISUID != 0 || mode & (S_ISGID | S_IXGRP) == S_ISGID | S_IXGRP);
            if (uid != KEEP && (uid != old.0 || !owns))
                || (gid != KEEP && (!owns || (gid != old.1 && !who.in_group(gid))))
                || (uid == KEEP && gid == KEEP && !owns && set_id)
            {
                return Err(Errno::PERM);
            }
        }
        if let Some(key) = key {
            // Changed as the kernel would change it, ids aside: a link the
            // image had is copied up into the run's layer, where its new
            // owner is read back with it.
            rustix::fs::chownat(&object, "", None, None, AtFlags::EMPTY_PATH)?;
            if new == (0, 0) {
                self.report.by_path.remove(&key);
            } else {
                self.report.by_path.insert(key, new);
            }
            return Ok(Answer::Value(0));
        }
        if new == (0, 0) {
            match rustix::fs::removexattr(&place, ATTRIBUTE) {
                Ok(()) | Err(Errno::NODATA) => {}
                Err(error) => return Err(error),
            }
        } else {
            rustix::fs::setxattr(
                &place,
                ATTRIBUTE,
                spelled(new.0, new.1).as_bytes(),
                rustix::fs::XattrFlags::empty(),
            )?;
        }
        // chown(2) takes set-user-ID off anything but a directory, and
        // set-group-ID where group execution is on -- root or not, and even
        // when neither id changes -- and so does this.
        if mode & S_IFMT != S_IFDIR {
            let mut kept_mode = mode & 0o7777 & !S_ISUID;
            if mode & S_IXGRP != 0 {
                kept_mode &= !S_ISGID;
            }
            if kept_mode != mode & 0o7777 {
                rustix::fs::chmod(&place, Mode::from_raw_mode(kept_mode))?;
            }
            // And its capabilities, which belonged to the old owner.
            match rustix::fs::removexattr(&place, "security.capability") {
                Ok(()) | Err(Errno::NODATA) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(Answer::Value(0))
    }
}

/// Whether a file of this type can carry [`ATTRIBUTE`]: the kernel takes a
/// user attribute on a regular file or a directory only.
fn carries_attribute(mode: u32) -> bool {
    matches!(mode & S_IFMT, S_IFREG | S_IFDIR)
}

/// The directory and the name of what a path makes, or nothing for a path
/// that makes nothing by its name (`/`, `.`, `..`).
fn split_leaf(path: &OsStr) -> Option<(&OsStr, &OsStr)> {
    let mut bytes = path.as_bytes();
    while let [rest @ .., b'/'] = bytes {
        bytes = rest;
    }
    let (directory, leaf): (&[u8], &[u8]) = match bytes.iter().rposition(|byte| *byte == b'/') {
        Some(0) => (b"/", &bytes[1..]),
        Some(at) => (&bytes[..at], &bytes[at + 1..]),
        None => (b".", bytes),
    };
    if leaf.is_empty() || leaf == b"." || leaf == b".." {
        return None;
    }
    Some((OsStr::from_bytes(directory), OsStr::from_bytes(leaf)))
}

/// What running a program grants (execve(2)): its owner's ids if it is
/// set-user-ID or set-group-ID, and the capabilities written on it -- none
/// of either from a file system mounted `nosuid`, or for a script, which
/// runs as its interpreter does.
fn grants_of(program: &OwnedFd) -> Grants {
    let Ok(found) = rustix::fs::statx(program, "", AtFlags::EMPTY_PATH, StatxFlags::BASIC_STATS)
    else {
        return Grants::default();
    };
    let mode = u32::from(found.stx_mode);
    if mode & S_IFMT != S_IFREG
        || rustix::fs::fstatvfs(program).is_ok_and(|mounted| {
            mounted
                .f_flag
                .contains(rustix::fs::StatVfsMountFlags::NOSUID)
        })
    {
        return Grants::default();
    }
    let place = format!("/proc/self/fd/{}", program.as_raw_fd());
    let mut start = [0u8; 2];
    if File::open(&place)
        .and_then(|file| file.read_exact_at(&mut start, 0))
        .is_ok()
        && &start == b"#!"
    {
        return Grants::default();
    }
    let set_uid = mode & S_ISUID != 0;
    // Set-group-ID without group execution marks mandatory locking, not a
    // program to run as its group.
    let set_gid = mode & S_ISGID != 0 && mode & S_IXGRP != 0;
    let (uid, gid) = if set_uid || set_gid {
        owner_of(&place).unwrap_or((0, 0))
    } else {
        (0, 0)
    };
    let mut value = [0u8; 24];
    let file = rustix::fs::fgetxattr(program, "security.capability", &mut value)
        .ok()
        .and_then(|length| FileCapabilities::read(&value[..length]));
    Grants {
        set_uid: set_uid.then_some(uid),
        set_gid: set_gid.then_some(gid),
        file,
    }
}

/// What a thread runs now, as the file it is.
fn running(tid: u32) -> Option<(u64, u64)> {
    rustix::fs::statx(
        CWD,
        format!("/proc/{tid}/exe"),
        AtFlags::empty(),
        StatxFlags::INO,
    )
    .ok()
    .map(|found| identity(&found))
}

/// What the table would keep for something: its path in the tree, and the
/// file it is.
fn listed_as(object: &OwnedFd) -> Option<(String, (u64, u64))> {
    let found = rustix::fs::statx(object, "", AtFlags::EMPTY_PATH, StatxFlags::INO).ok()?;
    let key = readlink(&format!("/proc/self/fd/{}", object.as_raw_fd())).ok()?;
    Some((key, identity(&found)))
}

/// A path in the tree, as the table spells it, from a directory's and a
/// name.
fn join_key(directory: &str, leaf: &OsStr) -> String {
    let leaf = leaf.to_string_lossy();
    if directory.is_empty() {
        leaf.into_owned()
    } else {
        format!("{directory}/{leaf}")
    }
}

/// A thread's command name.
fn comm(tid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{tid}/comm"))
        .unwrap_or_default()
        .trim()
        .to_owned()
}

/// When a thread started, in clock ticks since boot: with its id, who it is.
fn started_of(pid: u32) -> u64 {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return 0;
    };
    starttime(&stat).unwrap_or(0)
}

/// Whether a process has ended: gone, or a zombie its parent has not yet
/// waited for -- either way, its children are no longer its own. Each of
/// its threads is asked: a leader that ended on its own (`pthread_exit`) is
/// `Z` while the others run on, and the children are theirs.
fn process_ended(pid: u32) -> bool {
    let Ok(threads) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return true;
    };
    !threads.flatten().any(|thread| {
        std::fs::read_to_string(thread.path().join("stat")).is_ok_and(|stat| {
            stat.rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().next())
                .is_some_and(|state| !matches!(state, "Z" | "X"))
        })
    })
}

/// A process's name (`comm`), empty where it is gone.
fn command_of(pid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map_or_default(|name| name.trim_end().to_owned())
}

/// The starttime in what `/proc/<pid>/stat` says: after the command name,
/// which can hold anything but ends at the last closing parenthesis, the
/// twentieth field from there.
fn starttime(stat: &str) -> Option<u64> {
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().nth(19))
        .and_then(|field| field.parse().ok())
}

/// The call a thread is in, as `/proc/<tid>/syscall` says: none when it is
/// running, or gone.
fn in_call(tid: u32) -> Calling {
    let Ok(said) = std::fs::read_to_string(format!("/proc/{tid}/syscall")) else {
        return Calling::Gone;
    };
    match said.split_whitespace().next() {
        Some(number) => number.parse().map_or(Calling::Running, Calling::Waiting),
        None => Calling::Gone,
    }
}

/// What `/proc/<tid>/syscall` says a thread is doing.
#[derive(Debug, PartialEq, Eq)]
enum Calling {
    /// Waiting in this call (or `-1`, in none).
    Waiting(i64),
    /// On a processor: in its own code, or in a call it was let go on.
    Running,
    /// Ended.
    Gone,
}

/// A field of `/proc/<tid>/status`.
fn status_field(tid: u32, name: &str) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix(name))
        .and_then(|value| value.trim().parse::<u32>().ok())
}

/// A thread or process id as the calls that take one want it.
fn pid_of(id: u32) -> Result<Pid, Errno> {
    i32::try_from(id)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or(Errno::SRCH)
}

/// A pidfd a descriptor of the thread `tid` can be taken through.
///
/// A descriptor is its process's, which the threads share, and the asker is
/// a thread -- rustc's threads stat what they opened. The asking thread's own
/// pidfd (`PIDFD_THREAD`, Linux 6.9); a kernel that does not know the flag
/// refuses it (EINVAL), and there the process's, through its first thread.
/// Without the flag a thread that is not the first has no pidfd at all, which
/// kernels have said differently: EINVAL on Linux 6.12, ENOENT on 6.17.
fn pidfd_of(tid: u32) -> Result<OwnedFd, Errno> {
    match rustix::process::pidfd_open(pid_of(tid)?, PIDFD_THREAD) {
        Err(Errno::INVAL) => {
            let process = tgid_of(tid).ok_or(Errno::SRCH)?;
            rustix::process::pidfd_open(pid_of(process)?, PidfdFlags::empty())
        }
        found => found,
    }
}

/// A capability's bit, if the kernel has a capability of that number
/// (capabilities(7): `/proc/sys/kernel/cap_last_cap`).
fn capability_bit(number: u64) -> Option<u64> {
    static LAST: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let last = *LAST.get_or_init(|| {
        std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
            .ok()
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(40)
    });
    (number <= last && number < 64).then(|| 1 << number)
}

/// A thread's process and its own id, as the innermost PID namespace it is
/// in numbers them -- the one whose /proc it sees.
fn own_ids(tid: u32) -> Option<(u32, u32)> {
    let status = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    let innermost = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|value| value.split_whitespace().last())
            .and_then(|value| value.parse::<u32>().ok())
    };
    Some((innermost("NStgid:")?, innermost("NSpid:")?))
}

fn tgid_of(tid: u32) -> Option<u32> {
    status_field(tid, "Tgid:")
}

/// A process's group (proc(5): the fifth field of `/proc/<pid>/stat`).
fn group_of(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(2)?
        .parse()
        .ok()
}

/// Every process there is.
fn processes() -> Vec<u32> {
    std::fs::read_dir("/proc").map_or_else(
        |_| Vec::new(),
        |entries| {
            entries
                .flatten()
                .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
                .collect()
        },
    )
}

/// The processes in a group.
fn in_group(group: u32) -> Vec<u32> {
    processes()
        .into_iter()
        .filter(|pid| group_of(*pid) == Some(group))
        .collect()
}

/// The process a pidfd stands for (proc(5): `Pid` in its fdinfo), if it is
/// in this PID namespace and still there.
fn pidfd_process(pidfd: &OwnedFd) -> Option<i32> {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd())).ok()?;
    let pid: i32 = info
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))?
        .trim()
        .parse()
        .ok()?;
    (pid > 0).then_some(pid)
}

/// Where a thread's ids came from: its process, if it is another thread of
/// it, or else its parent.
fn origin(tid: u32) -> Option<u32> {
    let process = tgid_of(tid)?;
    if process != tid {
        return Some(process);
    }
    status_field(tid, "PPid:")
}

/// The processes a process's threads started that are still there: those
/// whose parent it is (proc(5), `PPid`). Not `/proc/<tid>/children`, which
/// needs `CONFIG_PROC_CHILDREN` and is exact only while every thread is
/// stopped.
fn children(tgid: u32) -> Vec<u32> {
    processes()
        .into_iter()
        .filter(|pid| *pid != tgid && status_field(*pid, "PPid:") == Some(tgid))
        .collect()
}

/// The group an unnamed file (`O_TMPFILE`) takes from the directory it was
/// made in, where that directory is set-group-ID. Its descriptor names it as
/// `<directory>/#<inode> (deleted)`.
fn made_in(unnamed: &OwnedFd) -> Option<u32> {
    let named = readlink(&format!("/proc/self/fd/{}", unnamed.as_raw_fd())).ok()?;
    let (directory, _) = named.strip_suffix(" (deleted)")?.rsplit_once("/#")?;
    group_of_set_group_id(&format!("/{directory}"))
}

/// The group a set-group-ID directory gives what is made in it, from its
/// record; none where it is not set-group-ID.
fn group_of_set_group_id(directory: &str) -> Option<u32> {
    let found =
        rustix::fs::statx(CWD, directory, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::MODE).ok()?;
    if u32::from(found.stx_mode) & S_ISGID == 0 {
        return None;
    }
    // A directory nobody gave away is root's, as it was in the image.
    Some(owner_of(directory).map_or(0, |(_, gid)| gid))
}

/// What is said of an access control list a program was refused: what kind,
/// on what, and by whom.
fn acl_refused(attribute: &str, path: &str, by: &str) -> String {
    let kind = if attribute.ends_with("default") {
        "a default access control list"
    } else {
        "an access control list"
    };
    format!(
        "{by} was refused {kind} on /{path}: none goes into the image, whose filesystem \
         cannot carry one (Q-305)"
    )
}

/// Whether an access control list, as `setxattr` is handed it, says no more
/// than a file's mode: its owner, group and others, and no named user or
/// group, nor the mask that comes with them (acl(5); the kernel's
/// `posix_acl_xattr` layout: a version of 2, then eight bytes an entry, the
/// tag first). A removal says nothing at all.
fn only_the_mode(value: &[u8]) -> bool {
    const USER_OBJ: u16 = 0x01;
    const GROUP_OBJ: u16 = 0x04;
    const OTHER: u16 = 0x20;
    let Some(entries) = value.strip_prefix(&2u32.to_le_bytes()) else {
        return false;
    };
    let (whole, rest) = entries.as_chunks::<8>();
    rest.is_empty()
        && whole.iter().all(|entry| {
            matches!(
                u16::from_le_bytes([entry[0], entry[1]]),
                USER_OBJ | GROUP_OBJ | OTHER
            )
        })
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

impl Asked<'_> {
    /// The asker as `process_vm_readv` and `process_vm_writev` name it.
    fn process(&self) -> Result<nix::unistd::Pid, Errno> {
        i32::try_from(self.request.pid)
            .map(nix::unistd::Pid::from_raw)
            .map_err(|_| Errno::SRCH)
    }

    /// Reads the asker's memory at `address` into `buffer`, as the kernel's
    /// `copy_from_user` would: through `process_vm_readv`, which keeps to
    /// the pages' protection where `/proc/<pid>/mem` reads past it (Q-304).
    /// It stops at the first page the program cannot read, with everything
    /// before it read: how many bytes that is comes back. Each page is asked
    /// as a piece of its own, which makes that stop a page's edge on every
    /// kernel, whether it splits a piece or not.
    ///
    /// The process id could have been another process's by the time it was
    /// read: asked afterwards, the request is still the asker's, and so was
    /// what was read (`seccomp_unotify(2)`).
    fn read_pages(&self, address: u64, buffer: &mut [u8]) -> Result<usize, Errno> {
        const PAGE: u64 = 4096;
        let end = address
            .checked_add(buffer.len() as u64)
            .ok_or(Errno::FAULT)?;
        let mut pieces = Vec::new();
        let mut at = address;
        while at < end {
            let next = (at / PAGE + 1).saturating_mul(PAGE).min(end);
            pieces.push(nix::sys::uio::RemoteIoVec {
                base: usize::try_from(at).map_err(|_| Errno::FAULT)?,
                len: usize::try_from(next - at).map_err(|_| Errno::FAULT)?,
            });
            at = next;
        }
        let read = match nix::sys::uio::process_vm_readv(
            self.process()?,
            &mut [std::io::IoSliceMut::new(buffer)],
            &pieces,
        ) {
            Ok(read) => read,
            Err(nix::errno::Errno::EFAULT) => 0,
            Err(nix::errno::Errno::ESRCH) => return Err(Errno::SRCH),
            Err(other) => return Err(Errno::from_raw_os_error(other as i32)),
        };
        self.still_asking()?;
        Ok(read)
    }

    /// A path the asker gave, as `getname` reads it: up to its terminating
    /// zero, `ENAMETOOLONG` without one within `PATH_MAX`, `EFAULT` where it
    /// runs into a page the program cannot read. Read to the end of its
    /// first page first, which holds nearly every path whole.
    fn string(&self, address: u64) -> Result<OsString, Errno> {
        let mut bytes = vec![0u8; PATH_MAX];
        let first = usize::try_from(4096 - address % 4096)
            .unwrap_or(PATH_MAX)
            .min(PATH_MAX);
        let mut read = self.read_pages(address, &mut bytes[..first])?;
        if read == first && !bytes[..read].contains(&0) && first < PATH_MAX {
            read += self.read_pages(address + first as u64, &mut bytes[first..])?;
        }
        match bytes[..read].iter().position(|byte| *byte == 0) {
            Some(end) => {
                bytes.truncate(end);
                Ok(OsString::from_vec(bytes))
            }
            // PATH_MAX counts the terminating zero.
            None if read == PATH_MAX => Err(Errno::NAMETOOLONG),
            None => Err(Errno::FAULT),
        }
    }

    /// What `struct __user_cap_header_struct` at `header` says: how many
    /// 32-bit words each set has in that version (capget(2): one for
    /// version 1, two for versions 2 and 3), and whether the thread it names
    /// is the asker -- 0, or the asker's own id in its namespace. `None`
    /// for a version the kernel does not take, which it answers itself.
    fn capability_header(&self, header: u64, tid: u32) -> Result<Option<(usize, bool)>, Errno> {
        let read = self.bytes(header, 8)?;
        let version = u32::from_ne_bytes([read[0], read[1], read[2], read[3]]);
        let pid = i32::from_ne_bytes([read[4], read[5], read[6], read[7]]);
        let words = match version {
            0x1998_0330 => 1,
            0x2007_1026 | 0x2008_0522 => 2,
            _ => return Ok(None),
        };
        let own = pid == 0 || own_ids(tid).is_some_and(|(_, me)| i64::from(me) == i64::from(pid));
        Ok(Some((words, own)))
    }

    /// `count` bytes of the asker's memory, all of them or `EFAULT`.
    fn bytes(&self, address: u64, count: usize) -> Result<Vec<u8>, Errno> {
        let mut bytes = vec![0u8; count];
        if self.read_pages(address, &mut bytes)? < count {
            return Err(Errno::FAULT);
        }
        Ok(bytes)
    }

    /// Writes an answer into the asker's memory, as the kernel's
    /// `copy_to_user` would: through `process_vm_writev`, which keeps to the
    /// pages' protection and answers `EFAULT` for a buffer the program
    /// cannot write. A write cut short at such a page is `EFAULT` too, as
    /// `copy_to_user`'s is, whatever it wrote before the page.
    ///
    /// The request is asked first whether it is still the asker's, since a
    /// write cannot be taken back. The asker waits in its call until it is
    /// answered, so it can vanish only by `SIGKILL`; and its id goes to no
    /// other process until the PID namespace's allocator, which hands ids
    /// out in turn, has gone round all of them -- not in the instant between
    /// the question and the write.
    fn put(&self, address: u64, bytes: &[u8]) -> Result<(), Errno> {
        self.still_asking()?;
        let piece = nix::sys::uio::RemoteIoVec {
            base: usize::try_from(address).map_err(|_| Errno::FAULT)?,
            len: bytes.len(),
        };
        match nix::sys::uio::process_vm_writev(
            self.process()?,
            &[std::io::IoSlice::new(bytes)],
            &[piece],
        ) {
            Ok(written) if written == bytes.len() => Ok(()),
            Ok(_) | Err(nix::errno::Errno::EFAULT) => Err(Errno::FAULT),
            Err(nix::errno::Errno::ESRCH) => Err(Errno::SRCH),
            Err(other) => Err(Errno::from_raw_os_error(other as i32)),
        }
    }

    /// The directory a request's path is relative to: the asker's working
    /// directory, or one of its descriptors.
    fn base(&self, dirfd: i32) -> Result<OwnedFd, Errno> {
        if dirfd == AT_FDCWD {
            let found = rustix::fs::openat(
                CWD,
                format!("/proc/{}/cwd", self.request.pid),
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| Errno::SRCH)?;
            self.still_asking()?;
            Ok(found)
        } else {
            let pidfd = pidfd_of(self.request.pid)?;
            // The pidfd holds on to the process it was opened for: if that is
            // still the asker, every descriptor taken through it is its.
            self.still_asking()?;
            rustix::process::pidfd_getfd(&pidfd, dirfd, PidfdGetfdFlags::empty())
        }
    }

    /// What the request names, as a descriptor that only points: `follow`
    /// a link it ends in or not, and with `empty` an empty path -- or none at
    /// all, which Linux 6.11 takes too -- names the descriptor itself.
    fn object(
        &self,
        dirfd: i32,
        path: Option<u64>,
        follow: bool,
        empty: bool,
    ) -> Result<OwnedFd, Errno> {
        let path = match path {
            Some(0) if empty => OsString::new(),
            Some(address) => self.string(address)?,
            None => OsString::new(),
        };
        self.object_at(dirfd, &path, follow, empty)
    }

    /// The same, for a path read already.
    fn object_at(
        &self,
        dirfd: i32,
        path: &OsStr,
        follow: bool,
        empty: bool,
    ) -> Result<OwnedFd, Errno> {
        if path.is_empty() {
            if !empty {
                return Err(Errno::NOENT);
            }
            return self.base(dirfd);
        }
        self.resolve(dirfd, path, follow)
    }

    /// Look a path up as the asking thread would.
    ///
    /// Left to the kernel, from this thread, where that means the same: the
    /// asker stands in this root and these mounts, and the path passes no
    /// link of the asker's own -- `/proc/self`, or a descriptor's link under
    /// `/proc`, which from here would be this process's. Otherwise walked a
    /// name at a time ([`Self::walk`]).
    fn resolve(&self, dirfd: i32, path: &OsStr, follow: bool) -> Result<OwnedFd, Errno> {
        let bytes = path.as_bytes();
        if !bytes.windows(4).any(|part| part == b"self") && !self.elsewhere() {
            let mut flags = OFlags::PATH | OFlags::CLOEXEC;
            if !follow {
                flags |= OFlags::NOFOLLOW;
            }
            let found = if bytes.first() == Some(&b'/') {
                rustix::fs::openat2(CWD, path, flags, Mode::empty(), ResolveFlags::NO_MAGICLINKS)
            } else {
                let base = self.base(dirfd)?;
                rustix::fs::openat2(
                    &base,
                    path,
                    flags,
                    Mode::empty(),
                    ResolveFlags::NO_MAGICLINKS,
                )
            };
            match found {
                // A descriptor's link on the way, or a loop: the walk tells
                // the two apart.
                Err(Errno::LOOP) => {}
                found => return found,
            }
        }
        self.walked.set(self.walked.get() + 1);
        self.walk(dirfd, path, follow)
    }

    /// Whether the asker stands in another root than this thread: it changed
    /// its root ([`Home`]: its mounts it cannot change).
    fn elsewhere(&self) -> bool {
        if !self.home.rooted {
            return false;
        }
        let pid = self.request.pid;
        rustix::fs::statx(
            CWD,
            format!("/proc/{pid}/root"),
            AtFlags::empty(),
            StatxFlags::INO,
        )
        .map_or(true, |root| identity(&root) != self.home.root)
    }

    /// Look a path up a name at a time, as the kernel would for the asker:
    /// from its root and through its mounts, `..` stopping at its root, an
    /// absolute link starting again there, `/proc/self` the asker's, and a
    /// link of `/proc`'s own followed by the kernel from where it stands --
    /// where the asker's descriptors and working directory are.
    fn walk(&self, dirfd: i32, path: &OsStr, follow: bool) -> Result<OwnedFd, Errno> {
        let thread = self.request.pid;
        // The asker's ids as its own PID namespace numbers them, which is the
        // one its /proc shows.
        let (process, task) = own_ids(thread).ok_or(Errno::SRCH)?;
        let root = rustix::fs::openat(
            CWD,
            format!("/proc/{thread}/root"),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Errno::SRCH)?;
        self.still_asking()?;
        let root_is = identity(&rustix::fs::statx(
            &root,
            "",
            AtFlags::EMPTY_PATH,
            StatxFlags::INO,
        )?);
        let bytes = path.as_bytes();
        let mut at = if bytes.first() == Some(&b'/') {
            rustix::io::fcntl_dupfd_cloexec(&root, 0)?
        } else {
            self.base(dirfd)?
        };
        let mut rest = names(bytes);
        // A path that ends in a slash, or in `.` or `..`, names a directory,
        // and follows a link to one.
        let mut directory = names_a_directory(bytes);
        let mut follow_last = follow || directory;
        let mut links = 0;
        while let Some(mut name) = rest.pop_front() {
            if name.as_bytes() == b".." {
                let here = identity(&rustix::fs::statx(
                    &at,
                    "",
                    AtFlags::EMPTY_PATH,
                    StatxFlags::INO,
                )?);
                if here != root_is {
                    at = rustix::fs::openat(
                        &at,
                        "..",
                        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                        Mode::empty(),
                    )?;
                }
                continue;
            }
            let proc = procfs(&at)?;
            if proc == Some(true) && (name == "self" || name == "thread-self") {
                if name == "thread-self" {
                    rest.push_front(task.to_string().into());
                    rest.push_front("task".into());
                }
                name = process.to_string().into();
            }
            let last = rest.is_empty();
            let next = rustix::fs::openat(
                &at,
                name.as_os_str(),
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            let kind = rustix::fs::statx(&next, "", AtFlags::EMPTY_PATH, StatxFlags::TYPE)?;
            if u32::from(kind.stx_mode) & S_IFMT != S_IFLNK || (last && !follow_last) {
                at = next;
                continue;
            }
            links += 1;
            if links > MAX_LINKS {
                return Err(Errno::LOOP);
            }
            if proc == Some(false) {
                // A descriptor's, the working directory's, the root's: the
                // kernel follows it from the asker's own directory under
                // /proc, to where it really leads.
                at = rustix::fs::openat(
                    &at,
                    name.as_os_str(),
                    OFlags::PATH | OFlags::CLOEXEC,
                    Mode::empty(),
                )?;
                continue;
            }
            let target = rustix::fs::readlinkat(&next, "", Vec::new())?.into_bytes();
            if target.first() == Some(&b'/') {
                at = rustix::io::fcntl_dupfd_cloexec(&root, 0)?;
            }
            for part in names(&target).into_iter().rev() {
                rest.push_front(part);
            }
            // A link's target that ends in a slash or a `.` asks for a
            // directory as much as the path did, and follows a link there.
            if last && names_a_directory(&target) {
                directory = true;
                follow_last = true;
            }
        }
        if directory {
            let kind = rustix::fs::statx(&at, "", AtFlags::EMPTY_PATH, StatxFlags::TYPE)?;
            if u32::from(kind.stx_mode) & S_IFMT != S_IFDIR {
                return Err(Errno::NOTDIR);
            }
        }
        Ok(at)
    }

    /// Whether the asker numbers processes as this thread does: in the PID
    /// namespace whose /proc this is.
    fn in_home_pids(&self) -> bool {
        let of = |path: String| {
            rustix::fs::statx(CWD, path, AtFlags::empty(), StatxFlags::INO)
                .ok()
                .map(|found| identity(&found))
        };
        let theirs = of(format!("/proc/{}/ns/pid", self.request.pid));
        theirs.is_some() && theirs == of("/proc/thread-self/ns/pid".to_owned())
    }

    /// Whether the asker is still the one that asked: a thread id can be
    /// somebody else's by the time something of `/proc/<tid>` was opened.
    fn still_asking(&self) -> Result<(), Errno> {
        notify_id_valid(self.listener, self.request.id).map_err(|_| Errno::SRCH)
    }

    /// The names of a file's attributes, without the record's.
    fn list(
        &self,
        dirfd: i32,
        path: Option<u64>,
        flags: u64,
        buffer: u64,
        size: u64,
    ) -> Result<Answer, Errno> {
        let object = self.object(
            dirfd,
            path,
            flags & AT_SYMLINK_NOFOLLOW == 0,
            flags & AT_EMPTY_PATH != 0,
        )?;
        // `flistxattr` reads an open file, which a descriptor that only
        // points is not.
        if path.is_none() && rustix::fs::fcntl_getfl(&object)?.contains(OFlags::PATH) {
            return Err(Errno::BADF);
        }
        let found = rustix::fs::statx(&object, "", AtFlags::EMPTY_PATH, StatxFlags::TYPE)?;
        if !carries_attribute(u32::from(found.stx_mode)) {
            // It carries no user attribute, so none of the record's: the
            // kernel's own answer is the whole answer.
            return Ok(Answer::Continue);
        }
        let place = format!("/proc/self/fd/{}", object.as_raw_fd());
        let wanted = rustix::fs::listxattr_query(&place)?;
        let mut names = vec![0u8; wanted];
        let length = rustix::fs::listxattr(&place, &mut names)?;
        let record = format!("{ATTRIBUTE}\0");
        let shown: Vec<u8> = names[..length]
            .split_inclusive(|byte| *byte == 0)
            .filter(|name| *name != record.as_bytes())
            .flatten()
            .copied()
            .collect();
        let length = i64::try_from(shown.len()).unwrap_or(i64::MAX);
        if size == 0 {
            return Ok(Answer::Value(length));
        }
        if usize::try_from(size).unwrap_or(usize::MAX) < shown.len() {
            return Err(Errno::RANGE);
        }
        self.put(buffer, &shown)?;
        Ok(Answer::Value(length))
    }

    fn stat(
        &self,
        dirfd: i32,
        path: Option<u64>,
        flags: u64,
        buffer: u64,
        mask: Option<u32>,
        by_path: &ByPath,
    ) -> Result<Answer, Errno> {
        let object = self.object(
            dirfd,
            path,
            flags & AT_SYMLINK_NOFOLLOW == 0,
            flags & AT_EMPTY_PATH != 0,
        )?;
        let passed =
            AtFlags::from_bits_truncate((flags & (AT_STATX_SYNC_TYPE | AT_NO_AUTOMOUNT)) as u32);
        let wanted = StatxFlags::from_bits_retain(mask.unwrap_or(StatxFlags::BASIC_STATS.bits()));
        let mut found = rustix::fs::statx(&object, "", AtFlags::EMPTY_PATH | passed, wanted)?;
        let place = self.home.place(&object);
        let owner = if carries_attribute(u32::from(found.stx_mode)) {
            owner_of(&place)
        } else {
            readlink(&place)
                .ok()
                .and_then(|path| by_path.get(&path).copied())
        };
        let (uid, gid) = owner.unwrap_or((0, 0));
        found.stx_uid = uid;
        found.stx_gid = gid;
        found.stx_mask &= STATX_WRITTEN;
        let bytes = if mask.is_some() {
            statx_bytes(&found)
        } else {
            stat_bytes(&found)
        };
        self.put(buffer, &bytes)?;
        Ok(Answer::Value(0))
    }
}

/// Whether an open with these flags follows a link it ends in, to make
/// what it leads to (open(2): not with `O_EXCL`, nor `O_NOFOLLOW`).
fn follows(flags: u64) -> bool {
    flags & (O_EXCL | O_NOFOLLOW) == 0
}

/// Where a name in a directory leads, through the links it is: the directory
/// and name of what an open that creates makes there -- the name itself
/// unless it is a link. Nothing for a loop, or a link that leads into no
/// directory: the kernel says why.
///
/// Looked up from this thread's root, which is the asker's
/// ([`Asked::elsewhere`] says when it is not).
fn led_to(parent: OwnedFd, leaf: &OsStr) -> Option<(OwnedFd, OsString)> {
    let (mut parent, mut leaf) = (parent, leaf.to_owned());
    for _ in 0..=MAX_LINKS {
        let Ok(target) = rustix::fs::readlinkat(&parent, leaf.as_os_str(), Vec::new()) else {
            return Some((parent, leaf));
        };
        let target = OsStr::from_bytes(target.as_bytes());
        let (directory, name) = split_leaf(target)?;
        let start = if target.as_bytes().first() == Some(&b'/') {
            rustix::fs::openat(
                CWD,
                "/",
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()?
        } else {
            parent
        };
        parent = rustix::fs::openat2(
            &start,
            directory,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_MAGICLINKS,
        )
        .ok()?;
        name.clone_into(&mut leaf);
    }
    None
}

/// Whether a watched call carries a flag the reviewed kernel does not have
/// ([`NEWEST_REVIEWED`]): answered `EINVAL`, as that kernel would, rather than
/// taken for what the flags it has would mean -- a newer flag on an old call
/// is a new call, as much as a new number is.
fn flags_refused(name: &str, a: &[u64; 6]) -> bool {
    let (at, reviewed) = match name {
        "fchownat" | "execveat" => (4, AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH),
        "newfstatat" => (3, AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH),
        "statx" => (
            2,
            AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH | AT_STATX_SYNC_TYPE,
        ),
        "linkat" => (4, AT_SYMLINK_FOLLOW | AT_EMPTY_PATH),
        "renameat2" => (4, RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT),
        "unlinkat" => (2, AT_REMOVEDIR),
        _ => return false,
    };
    // An int, whatever the rest of the register holds.
    a[at] & u64::from(u32::MAX) & !reviewed != 0
}

/// Whether a directory is in a `/proc`, and if so whether it is its top.
fn procfs(directory: &impl AsFd) -> Result<Option<bool>, Errno> {
    let system = rustix::fs::fstatfs(directory)?;
    if system.f_type != rustix::fs::PROC_SUPER_MAGIC {
        return Ok(None);
    }
    let found = rustix::fs::statx(directory, "", AtFlags::EMPTY_PATH, StatxFlags::empty())?;
    // The top of a /proc is where it is mounted (statx(2),
    // STATX_ATTR_MOUNT_ROOT, Linux 5.8) -- and not a part of one mounted on
    // its own, as `/proc/sys` may be: the top has `self` in it (proc(5)).
    let top = found
        .stx_attributes
        .contains(rustix::fs::StatxAttributes::MOUNT_ROOT)
        && rustix::fs::statx(
            directory,
            "self",
            AtFlags::SYMLINK_NOFOLLOW,
            StatxFlags::TYPE,
        )
        .is_ok_and(|link| u32::from(link.stx_mode) & S_IFMT == S_IFLNK);
    Ok(Some(top))
}

/// Whether a path names a directory by how it ends: in a slash, or in `.`
/// or `..` (`path_resolution(7)`).
fn names_a_directory(path: &[u8]) -> bool {
    path.ends_with(b"/")
        || path == b"."
        || path == b".."
        || path.ends_with(b"/.")
        || path.ends_with(b"/..")
}

/// A path's names, in order, without the empty ones and the `.`s.
fn names(path: &[u8]) -> VecDeque<OsString> {
    path.split(|byte| *byte == b'/')
        .filter(|name| !name.is_empty() && *name != b".")
        .map(|name| OsStr::from_bytes(name).to_owned())
        .collect()
}

/// The kernel's encoding of a device number in `struct stat`.
fn encode(major: u32, minor: u32) -> u64 {
    u64::from(minor & 0xff)
        | (u64::from(major & 0xfff) << 8)
        | (u64::from(minor & !0xff) << 12)
        | (u64::from(major & !0xfff) << 32)
}

/// `struct stat` as x86-64 lays it out: 144 bytes.
#[cfg(target_arch = "x86_64")]
fn stat_bytes(s: &rustix::fs::Statx) -> Vec<u8> {
    let mut b = Vec::with_capacity(144);
    b.extend(encode(s.stx_dev_major, s.stx_dev_minor).to_ne_bytes());
    b.extend(s.stx_ino.to_ne_bytes());
    b.extend(u64::from(s.stx_nlink).to_ne_bytes());
    b.extend(u32::from(s.stx_mode).to_ne_bytes());
    b.extend(s.stx_uid.to_ne_bytes());
    b.extend(s.stx_gid.to_ne_bytes());
    b.extend(0u32.to_ne_bytes());
    b.extend(encode(s.stx_rdev_major, s.stx_rdev_minor).to_ne_bytes());
    b.extend(s.stx_size.to_ne_bytes());
    b.extend(u64::from(s.stx_blksize).to_ne_bytes());
    b.extend(s.stx_blocks.to_ne_bytes());
    for t in [&s.stx_atime, &s.stx_mtime, &s.stx_ctime] {
        b.extend(t.tv_sec.to_ne_bytes());
        b.extend(u64::from(t.tv_nsec).to_ne_bytes());
    }
    b.extend([0u8; 24]);
    b
}

/// `struct statx`: 256 bytes, the same everywhere.
fn statx_bytes(s: &rustix::fs::Statx) -> Vec<u8> {
    let mut b = Vec::with_capacity(256);
    b.extend(s.stx_mask.to_ne_bytes());
    b.extend(s.stx_blksize.to_ne_bytes());
    b.extend(s.stx_attributes.bits().to_ne_bytes());
    b.extend(s.stx_nlink.to_ne_bytes());
    b.extend(s.stx_uid.to_ne_bytes());
    b.extend(s.stx_gid.to_ne_bytes());
    b.extend(s.stx_mode.to_ne_bytes());
    b.extend(0u16.to_ne_bytes());
    b.extend(s.stx_ino.to_ne_bytes());
    b.extend(s.stx_size.to_ne_bytes());
    b.extend(s.stx_blocks.to_ne_bytes());
    b.extend(s.stx_attributes_mask.bits().to_ne_bytes());
    for t in [&s.stx_atime, &s.stx_btime, &s.stx_ctime, &s.stx_mtime] {
        b.extend(t.tv_sec.to_ne_bytes());
        b.extend(t.tv_nsec.to_ne_bytes());
        b.extend(0i32.to_ne_bytes());
    }
    for value in [
        s.stx_rdev_major,
        s.stx_rdev_minor,
        s.stx_dev_major,
        s.stx_dev_minor,
    ] {
        b.extend(value.to_ne_bytes());
    }
    b.extend(s.stx_mnt_id.to_ne_bytes());
    b.extend(s.stx_dio_mem_align.to_ne_bytes());
    b.extend(s.stx_dio_offset_align.to_ne_bytes());
    b.extend(s.stx_subvol.to_ne_bytes());
    for value in [
        s.stx_atomic_write_unit_min,
        s.stx_atomic_write_unit_max,
        s.stx_atomic_write_segments_max,
        s.stx_dio_read_offset_align,
        s.stx_atomic_write_unit_max_opt,
    ] {
        b.extend(value.to_ne_bytes());
    }
    b.extend([0u8; 4 + 64]);
    b
}

#[cfg(test)]
mod tests {

    #[test]
    fn an_access_control_list_of_the_mode_alone_is_told_from_one_that_says_more() {
        let acl = |entries: &[(u16, u16, u32)]| {
            let mut value = 2u32.to_le_bytes().to_vec();
            for (tag, permissions, id) in entries {
                value.extend(tag.to_le_bytes());
                value.extend(permissions.to_le_bytes());
                value.extend(id.to_le_bytes());
            }
            value
        };
        let any = u32::MAX;
        assert!(super::only_the_mode(&acl(&[
            (1, 7, any),
            (4, 5, any),
            (0x20, 5, any)
        ])));
        // The journal's: group 4 named, and the mask that comes with it.
        assert!(!super::only_the_mode(&acl(&[
            (1, 7, any),
            (4, 5, any),
            (8, 5, 4),
            (0x10, 5, any),
            (0x20, 5, any)
        ])));
        assert!(!super::only_the_mode(b"\x01\0\0\0"), "another version");
        assert!(!super::only_the_mode(&[2, 0, 0, 0, 1]), "not whole entries");
    }

    #[test]
    fn a_refused_access_control_list_is_said_with_its_path_and_who() {
        assert_eq!(
            super::acl_refused(
                "system.posix_acl_access",
                "var/log/journal",
                "package systemd, in its postinst (systemd-tmpfiles)"
            ),
            "package systemd, in its postinst (systemd-tmpfiles) was refused an access control \
             list on /var/log/journal: none goes into the image, whose filesystem cannot carry \
             one (Q-305)"
        );
        assert!(
            super::acl_refused("system.posix_acl_default", "x", "`setfacl`")
                .starts_with("`setfacl` was refused a default access control list on /x:")
        );
    }

    use libseccomp::{ScmpAction, ScmpFilterContext};
    use rustix::io::Errno;

    use super::{
        ByPath, CAP_CHOWN, CAP_SETUID, Capabilities, Credentials, FileCapabilities, Grants, Ids,
        KEEP, Malformed, NEWEST_REVIEWED, SECBIT_KEEP_CAPS, SECBIT_NO_SETUID_FIXUP, SECBIT_NOROOT,
        SURFACE, UNSEEN, answerable, call, decode_by_path, encode_by_path, filter, flags_refused,
        memory_refused, names, pidfd_of, read, refuse, spelled, split_leaf, starttime,
    };

    #[test]
    fn a_child_started_beside_its_starter_waits_until_whose_it_is_is_known() {
        use super::{Answering, Forking, Home, started_of};
        // A child of this process stands for the new one: this process is
        // the parent one of whose children -- another, the starter -- is
        // starting one beside itself.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("a child");
        let pid = child.id();
        let parent = std::process::id();
        let mut answering =
            Answering::new(ByPath::new(), Home::here().expect("this process's root"));
        let start = |known: Vec<u32>, found: bool| Forking {
            by: u32::MAX,
            process: u32::MAX,
            ended: false,
            what: Credentials::default(),
            command: "perl".to_owned(),
            before: Vec::new(),
            found,
            call: 0,
            since: std::time::Instant::now(),
            beside: Some((parent, known)),
        };
        assert!(!answering.awaits_its_start(pid), "nobody is starting one");
        answering.forking.push(start(Vec::new(), false));
        assert!(
            answering.awaits_its_start(pid),
            "new beside a start not settled"
        );
        answering.forking.clear();
        // Known before the start, or found already, or the starter itself,
        // or another parent's: none waits.
        answering.forking.push(start(vec![pid], false));
        assert!(!answering.awaits_its_start(pid), "there before the start");
        answering.forking[0] = start(Vec::new(), true);
        assert!(
            !answering.awaits_its_start(pid),
            "the start found its child"
        );
        answering.forking[0] = Forking {
            process: pid,
            ..start(Vec::new(), false)
        };
        assert!(!answering.awaits_its_start(pid), "the starter itself");
        answering.forking[0] = Forking {
            beside: Some((u32::MAX, Vec::new())),
            ..start(Vec::new(), false)
        };
        assert!(!answering.awaits_its_start(pid), "another parent's");
        // Written down already: it is who it is.
        answering.forking[0] = start(Vec::new(), false);
        answering
            .who
            .insert(pid, (started_of(pid), Credentials::default()));
        assert!(!answering.awaits_its_start(pid), "written down");
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn a_thread_s_descriptor_is_taken_through_its_own_pidfd() {
        // A thread that is not its process's first, holding a descriptor:
        // what is taken through its pidfd is the same file. Linux 6.17
        // refuses such a thread a pidfd without PIDFD_THREAD (ENOENT), which
        // once left rustc's threads unable to stat what they had opened.
        let file = std::fs::File::open("/proc/self/exe").expect("a file");
        let (sent, received) = std::sync::mpsc::channel();
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            sent.send(rustix::thread::gettid()).expect("sent");
            wait.recv().ok();
        });
        let tid = received.recv().expect("its id");
        let pidfd = pidfd_of(u32::try_from(tid.as_raw_nonzero().get()).expect("an id"))
            .expect("a pidfd of a thread that is not the first");
        let taken = rustix::process::pidfd_getfd(
            &pidfd,
            std::os::fd::AsRawFd::as_raw_fd(&file),
            rustix::process::PidfdGetfdFlags::empty(),
        )
        .expect("taken through it");
        let (mine, its) = (
            rustix::fs::fstat(&file).expect("mine"),
            rustix::fs::fstat(&taken).expect("its"),
        );
        assert_eq!((mine.st_dev, mine.st_ino), (its.st_dev, its.st_ino));
        done.send(()).expect("told");
        holder.join().expect("the holder");
    }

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
    fn every_call_watched_is_one_reviewed_and_numbered() {
        // A watched call past the reviewed ones would be refused instead of
        // answered; a name libseccomp cannot number would not be watched.
        for name in answerable().chain(UNSEEN.iter().chain(SURFACE).copied()) {
            let number = i32::from(call(name).expect(name));
            assert!(number <= NEWEST_REVIEWED, "{name} is {number}");
        }
        let said = call("no_such_call").expect_err("not a call").to_string();
        assert!(said.contains("no_such_call"), "{said}");
        // Linux 6.12's newest, where this machine's libseccomp knows it.
        if let Ok(newest) = libseccomp::ScmpSyscall::from_name("mseal") {
            assert_eq!(i32::from(newest), NEWEST_REVIEWED);
        }
    }

    #[test]
    fn the_filter_fits_in_a_kernel_filter_and_looks_up_as_a_tree() {
        // A classic BPF program holds at most 4096 instructions of 8 bytes.
        let built = filter().expect("the filter");
        let (reader, writer) = rustix::pipe::pipe().expect("a pipe");
        let size = std::thread::scope(|scope| {
            let read = scope.spawn(move || {
                let mut all = Vec::new();
                std::io::Read::read_to_end(&mut std::fs::File::from(reader), &mut all)
                    .expect("read");
                all.len()
            });
            built.export_bpf(&writer).expect("exported");
            drop(writer);
            read.join().expect("the reader")
        });
        let instructions = size / 8;
        assert!(instructions > 0 && instructions < 4096, "{instructions}");
    }

    #[test]
    fn a_refused_call_is_one_the_kernel_does_not_have() {
        // In a thread of its own, which the filter stays with: a call refused
        // by number answers as a kernel without it would, and the rest pass.
        let getcwd = i32::from(call("getcwd").expect("getcwd"));
        let (refused, passed) = std::thread::spawn(move || {
            let mut alone = ScmpFilterContext::new(ScmpAction::Allow).expect("a filter");
            refuse(&mut alone, getcwd..=getcwd).expect("refused");
            alone.load().expect("loaded");
            (
                rustix::process::getcwd(Vec::new()).map(drop),
                rustix::process::getpid(),
            )
        })
        .join()
        .expect("the thread");
        assert_eq!(refused, Err(Errno::NOSYS));
        assert_eq!(passed, rustix::process::getpid());
        assert!(
            rustix::process::getcwd(Vec::new()).is_ok(),
            "this thread unfiltered"
        );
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

    #[test]
    fn the_structures_are_the_kernel_s_size() {
        let statx: rustix::fs::Statx = rustix::fs::statx(
            rustix::fs::CWD,
            "/",
            rustix::fs::AtFlags::empty(),
            rustix::fs::StatxFlags::BASIC_STATS,
        )
        .expect("statx of /");
        assert_eq!(super::statx_bytes(&statx).len(), 256);
        #[cfg(target_arch = "x86_64")]
        assert_eq!(super::stat_bytes(&statx).len(), 144);
    }

    #[test]
    fn what_a_path_makes() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;
        let split = |path: &str| {
            split_leaf(OsStr::new(path)).map(|(directory, leaf)| {
                (
                    directory.to_string_lossy().into_owned(),
                    leaf.to_string_lossy().into_owned(),
                )
            })
        };
        let pair = |directory: &str, leaf: &str| Some((directory.to_owned(), leaf.to_owned()));
        assert_eq!(split("a"), pair(".", "a"));
        assert_eq!(split("/a"), pair("/", "a"));
        assert_eq!(split("x/y/"), pair("x", "y"));
        assert_eq!(split("/"), None);
        assert_eq!(split("x/.."), None);
        assert_eq!(names(b"/a//./b/../c/"), ["a", "b", "..", "c"]);
        // A name is bytes, whatever they spell.
        let latin = OsStr::from_bytes(b"/d/caf\xe9");
        assert_eq!(
            split_leaf(latin).map(|(_, leaf)| leaf.as_bytes().to_vec()),
            Some(b"caf\xe9".to_vec())
        );
    }

    #[test]
    fn a_start_time_past_a_name_with_parentheses() {
        let stat = "7 (a) b) S 1 7 7 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 4242 1 2";
        assert_eq!(starttime(stat), Some(4242));
    }

    /// `setuid` as root gives up root for good; as anybody else it only
    /// moves between what the process has.
    #[test]
    fn switching_users_as_the_kernel_does() {
        let mut ids = Ids::default();
        ids.set(42, true).expect("root may");
        assert_eq!(
            (ids.real, ids.effective, ids.saved, ids.fs),
            (42, 42, 42, 42)
        );
        assert!(ids.set(0, false).is_err(), "and cannot come back");

        // seteuid(42) as root -- setresuid(-1, 42, -1), as glibc has it --
        // keeps the saved id, so it can come back.
        let mut ids = Ids::default();
        ids.set_res([KEEP, 42, KEEP], true).expect("root may");
        assert_eq!((ids.real, ids.effective, ids.saved), (0, 42, 0));
        ids.set_res([KEEP, 0, KEEP], false)
            .expect("back to what it saved");
        assert_eq!(ids.effective, 0);

        // setreuid(-1, 42) is another matter: an effective id other than the
        // real one is saved too.
        let mut ids = Ids::default();
        ids.set_re(KEEP, 42, true).expect("root may");
        assert_eq!((ids.real, ids.effective, ids.saved), (0, 42, 42));

        // A real id changed makes the saved one the effective one.
        let mut ids = Ids::default();
        ids.set_re(42, 43, true).expect("root may");
        assert_eq!((ids.real, ids.effective, ids.saved), (42, 43, 43));
    }

    /// Giving up root takes the capabilities with it unless they are kept,
    /// and taking it back gives them back only if they were.
    #[test]
    fn capabilities_follow_the_user() {
        let permitted = |who: &Credentials| who.capabilities().permitted != 0;
        // Root giving up every root id: nothing permitted, nothing held.
        let mut gone = Credentials::root();
        let old = gone.uid;
        gone.uid.set(42, true).expect("root may");
        gone.after_switching(old);
        assert!(!permitted(&gone) && !gone.holds(CAP_SETUID));

        // With SECBIT_KEEP_CAPS: permitted still, but not effective, and the
        // ambient set goes all the same.
        let mut kept = Credentials {
            secure: SECBIT_KEEP_CAPS,
            caps: Some(Capabilities {
                ambient: 1 << CAP_CHOWN,
                inheritable: 1 << CAP_CHOWN,
                ..Capabilities::ROOT
            }),
            ..Credentials::default()
        };
        let old = kept.uid;
        kept.uid.set_res([42, 42, 42], true).expect("root may");
        kept.after_switching(old);
        assert!(
            permitted(&kept) && !kept.holds(CAP_SETUID),
            "permitted, not effective"
        );
        assert_eq!(kept.capabilities().ambient, 0);

        // Root only in the saved id: permitted, not effective, and effective
        // again as soon as the effective id is root.
        let mut back = Credentials::root();
        let old = back.uid;
        back.uid.set_res([KEEP, 42, KEEP], true).expect("root may");
        back.after_switching(old);
        assert!(permitted(&back) && !back.holds(CAP_SETUID));
        let old = back.uid;
        back.uid
            .set_res([KEEP, 0, KEEP], false)
            .expect("its saved id");
        back.after_switching(old);
        assert!(
            back.holds(CAP_SETUID),
            "root in effect again, with what it kept"
        );

        // The file-system id alone: the file-system capabilities go and come
        // back, and nothing else moves.
        let mut fs = Credentials::root();
        let before = fs.uid.set_fs(42, true);
        fs.after_switching_fs(before);
        assert!(!fs.holds(CAP_CHOWN) && fs.holds(CAP_SETUID));
        let before = fs.uid.set_fs(0, true);
        fs.after_switching_fs(before);
        assert!(fs.holds(CAP_CHOWN));

        // SECBIT_NO_SETUID_FIXUP: switching changes no capability.
        let mut fixed = Credentials {
            secure: SECBIT_NO_SETUID_FIXUP,
            ..Credentials::root()
        };
        let old = fixed.uid;
        fixed.uid.set(42, true).expect("root may");
        fixed.after_switching(old);
        assert!(fixed.holds(CAP_SETUID));
    }

    /// A set-user-ID program run by root makes it its owner in effect, with
    /// root's capabilities permitted but not held; one owned by root makes
    /// anybody root.
    #[test]
    fn running_a_set_id_program() {
        let set = |uid: Option<u32>, gid: Option<u32>| Grants {
            set_uid: uid,
            set_gid: gid,
            file: None,
        };
        let mut root = Credentials::root();
        root.after_exec(&set(Some(42), None)).expect("run");
        assert_eq!(
            (root.uid.real, root.uid.effective, root.uid.saved),
            (0, 42, 42)
        );
        assert!(root.capabilities().permitted != 0 && !root.holds(CAP_SETUID));

        let mut somebody = Credentials::root();
        somebody.uid.set(42, true).expect("root may");
        somebody.after_switching(Ids::default());
        somebody.after_exec(&set(Some(0), Some(5))).expect("run");
        assert_eq!((somebody.uid.effective, somebody.gid.effective), (0, 5));
        assert!(somebody.holds(CAP_SETUID));

        let mut plain = Credentials::root();
        plain.uid.set(42, true).expect("root may");
        plain.secure = SECBIT_KEEP_CAPS;
        plain.after_exec(&Grants::default()).expect("run");
        assert!(
            plain.capabilities().permitted == 0 && plain.secure & SECBIT_KEEP_CAPS == 0,
            "nothing kept past a program"
        );

        // No new privileges: a set-ID program runs as whoever ran it.
        let mut promised = Credentials::root();
        promised.uid.set(42, true).expect("root may");
        promised.after_switching(Ids::default());
        promised.no_new_privs = true;
        promised.after_exec(&set(Some(0), None)).expect("run");
        assert_eq!(promised.uid.effective, 42);
        assert!(!promised.holds(CAP_SETUID));
    }

    /// File capabilities, as capabilities(7) works them out: somebody who is
    /// not root gets what the file permits, within the bounding set; the
    /// ambient set survives a plain program and not a privileged one; and a
    /// program that is to hold its capabilities at once is refused where it
    /// would not get them all.
    #[test]
    fn a_program_s_capabilities() {
        const RAW: u32 = 13;
        let raw = FileCapabilities {
            permitted: 1 << RAW,
            inheritable: 0,
            effective: true,
        };
        let with = |file| Grants {
            set_uid: None,
            set_gid: None,
            file: Some(file),
        };
        let mut somebody = Credentials::root();
        somebody.uid.set(42, true).expect("root may");
        somebody.after_switching(Ids::default());
        somebody.after_exec(&with(raw)).expect("run");
        let caps = somebody.capabilities();
        assert_eq!((caps.permitted, caps.effective), (1 << RAW, 1 << RAW));

        // Outside the bounding set: the kernel refuses to run it.
        let mut bounded = Credentials::root();
        bounded.uid.set(42, true).expect("root may");
        bounded.after_switching(Ids::default());
        bounded.caps = Some(Capabilities {
            bounding: !(1 << RAW),
            ..bounded.capabilities()
        });
        assert_eq!(bounded.after_exec(&with(raw)), Err(Errno::PERM));

        // The ambient set, through a plain program and not a capable one.
        let ambient = |who: &mut Credentials| {
            who.caps = Some(Capabilities {
                permitted: 1 << CAP_CHOWN,
                inheritable: 1 << CAP_CHOWN,
                ambient: 1 << CAP_CHOWN,
                effective: 0,
                bounding: u64::MAX,
            });
        };
        let mut plain = Credentials::root();
        plain.uid.set(42, true).expect("root may");
        ambient(&mut plain);
        plain.after_exec(&Grants::default()).expect("run");
        assert!(plain.holds(CAP_CHOWN), "the ambient set is held");
        let mut capable = Credentials::root();
        capable.uid.set(42, true).expect("root may");
        ambient(&mut capable);
        capable.after_exec(&with(raw)).expect("run");
        assert!(!capable.holds(CAP_CHOWN) && capable.holds(RAW));

        // Root: everything within the bounding set, the file's sets aside.
        let mut root = Credentials::root();
        root.after_exec(&with(raw)).expect("run");
        assert!(root.holds(CAP_SETUID) && root.holds(RAW));
        // SECBIT_NOROOT: root is given what the file says, like anybody.
        let mut noroot = Credentials {
            secure: SECBIT_NOROOT,
            ..Credentials::root()
        };
        noroot.after_exec(&Grants::default()).expect("run");
        assert_eq!(noroot.capabilities().permitted, 0);
    }

    #[test]
    fn a_file_s_capabilities_are_read_as_setcap_writes_them() {
        // `setcap cap_net_raw+ep`, revision 2.
        let two = [
            1, 0, 0, 2, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(
            FileCapabilities::read(&two),
            Some(FileCapabilities {
                permitted: 1 << 13,
                inheritable: 0,
                effective: true
            })
        );
        // Revision 1, 32 bits, without the effective flag.
        let one = [0, 0, 0, 1, 1, 0, 0, 0, 2, 0, 0, 0];
        assert_eq!(
            FileCapabilities::read(&one),
            Some(FileCapabilities {
                permitted: 1,
                inheritable: 2,
                effective: false
            })
        );
        // Revision 3, for another namespace's root, and nonsense: nothing.
        let mut three = [0u8; 24];
        three[3] = 3;
        assert_eq!(FileCapabilities::read(&three), None);
        assert_eq!(FileCapabilities::read(&two[..19]), None);
    }

    #[test]
    fn a_thread_s_capabilities_are_the_kernel_s_until_an_answer_changes_them() {
        let status = "Name:\tx\nCapInh:\t0000000000000000\nCapPrm:\t000001ffffffffff\n\
                      CapEff:\t000001ffffffffff\nCapBnd:\t000001ffffffffff\n\
                      CapAmb:\t0000000000000000\n";
        let caps = Capabilities::from_status(status).expect("read");
        assert_eq!(caps.permitted, 0x01ff_ffff_ffff);
        assert!(Capabilities::from_status("Name:\tx\n").is_none());
        // This thread's own, as the kernel says them.
        let own = Capabilities::of(std::process::id()).expect("this thread's");
        assert_eq!(
            own.bounding & 1,
            1,
            "CAP_CHOWN is in every bounding set here"
        );
        let mut plain = Credentials::default();
        assert_eq!(plain.caps, None);
        plain.materialise(std::process::id());
        assert_eq!(plain.caps, Some(own));
        assert_eq!(super::capability_bit(0), Some(1));
        assert_eq!(super::capability_bit(64), None);
    }

    #[test]
    fn a_newer_flag_is_refused_as_the_reviewed_kernel_refuses_it() {
        let with = |at: usize, value: u64| {
            let mut a = [0u64; 6];
            a[at] = value;
            a
        };
        // AT_EXECVE_CHECK (Linux 6.14) is a new call, not an exec.
        assert!(flags_refused("execveat", &with(4, 0x1_0000)));
        assert!(!flags_refused("execveat", &with(4, 0x1000 | 0x100)));
        // An int: what is above it in the register is no flag.
        assert!(!flags_refused("fchownat", &with(4, 0xffff_ffff_0000_0100)));
        assert!(flags_refused("fchownat", &with(4, 0x800)));
        assert!(!flags_refused("statx", &with(2, 0x6000 | 0x800)));
        assert!(flags_refused("renameat2", &with(4, 8)));
        assert!(flags_refused("unlinkat", &with(2, 0x100)));
        assert!(!flags_refused("chown", &with(4, u64::MAX)));
    }
}
