// SPDX-License-Identifier: Apache-2.0
//
// atomos's own: rustix has no Landlock (decision 0139).

//! Landlock, landlock(7): a domain of access rights the calling thread
//! confines itself to, inherited by every thread and process it starts
//! after, and never left.
//!
//! A ruleset names the rights it handles; a right it handles is refused
//! wherever no rule grants it, and one it does not handle is left alone.
//! Landlock's ABI numbers what a kernel knows: 6, Linux 6.12's, handles
//! every right of a file, binding and connecting TCP, and scopes abstract
//! Unix sockets and signals to the domain.

use std::os::fd::{AsFd, OwnedFd};

use atomos_syscall_process::Errno;
use bitflags::bitflags;

use crate::raw;
use crate::raw::landlock::RulesetAttr;

bitflags! {
    /// `LANDLOCK_ACCESS_FS_*`: what may be done with a file or a directory.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct AccessFs: u64 {
        /// Executing a file.
        const EXECUTE = 1 << 0;
        /// Opening a file for writing.
        const WRITE_FILE = 1 << 1;
        /// Opening a file for reading.
        const READ_FILE = 1 << 2;
        /// Opening a directory, or listing it.
        const READ_DIR = 1 << 3;
        /// Removing a directory, or renaming one away.
        const REMOVE_DIR = 1 << 4;
        /// Unlinking a file, or renaming one away.
        const REMOVE_FILE = 1 << 5;
        /// Making a character device.
        const MAKE_CHAR = 1 << 6;
        /// Making a directory.
        const MAKE_DIR = 1 << 7;
        /// Making a regular file.
        const MAKE_REG = 1 << 8;
        /// Making a Unix socket's file.
        const MAKE_SOCK = 1 << 9;
        /// Making a named pipe.
        const MAKE_FIFO = 1 << 10;
        /// Making a block device.
        const MAKE_BLOCK = 1 << 11;
        /// Making a symbolic link.
        const MAKE_SYM = 1 << 12;
        /// Linking or renaming a file into another directory (ABI 2).
        const REFER = 1 << 13;
        /// Truncating a file (ABI 3).
        const TRUNCATE = 1 << 14;
        /// An `ioctl` on a device opened (ABI 5).
        const IOCTL_DEV = 1 << 15;
    }
}

bitflags! {
    /// `LANDLOCK_ACCESS_NET_*`: what may be done with a TCP port (ABI 4).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct AccessNet: u64 {
        /// Binding a TCP socket to a port.
        const BIND_TCP = 1 << 0;
        /// Connecting a TCP socket to a port.
        const CONNECT_TCP = 1 << 1;
    }
}

bitflags! {
    /// `LANDLOCK_SCOPE_*`: what the domain is kept from reaching outside
    /// itself (ABI 6).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Scope: u64 {
        /// Connecting to an abstract Unix socket bound outside the domain.
        const ABSTRACT_UNIX_SOCKET = 1 << 0;
        /// Signalling a process outside the domain.
        const SIGNAL = 1 << 1;
    }
}

/// What a ruleset handles, `struct landlock_ruleset_attr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Handled {
    /// The rights of files and directories it handles.
    pub fs: AccessFs,
    /// The rights of TCP ports it handles.
    pub net: AccessNet,
    /// What the domain is kept from reaching outside itself.
    pub scoped: Scope,
}

/// `landlock_create_ruleset(2)` asked for the ABI: the version of Landlock
/// the kernel speaks.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOSYS`] for a kernel built without
/// Landlock, [`Errno::OPNOTSUPP`] for one that has it and did not start it.
pub fn landlock_abi_version() -> Result<u32, Errno> {
    let version = raw::landlock::abi_version()?;
    u32::try_from(version).map_err(|_| Errno::INVAL)
}

/// `landlock_create_ruleset(2)`: a ruleset that handles `handled`, with no
/// rule yet -- every right it handles refused -- close-on-exec.
///
/// # Errors
///
/// [`Errno::INVAL`] for a set holding a bit this crate does not name
/// (SC-8), before the kernel is asked; what the kernel answered:
/// [`Errno::INVAL`] for a right this kernel does not know, `ENOMSG` for
/// nothing handled at all.
pub fn landlock_create_ruleset(handled: Handled) -> Result<OwnedFd, Errno> {
    let unknown = !handled.fs.difference(AccessFs::all()).is_empty()
        || !handled.net.difference(AccessNet::all()).is_empty()
        || !handled.scoped.difference(Scope::all()).is_empty();
    if unknown {
        return Err(Errno::INVAL);
    }
    raw::landlock::create_ruleset(&RulesetAttr {
        handled_access_fs: handled.fs.bits(),
        handled_access_net: handled.net.bits(),
        scoped: handled.scoped.bits(),
    })
}

/// `landlock_add_rule(2)` of a rule of a file hierarchy
/// (`LANDLOCK_RULE_PATH_BENEATH`): `allowed` granted to `ruleset` in the file
/// or directory `parent` and everything beneath it, whatever path it is
/// reached by. `parent` may be opened as a path alone (`O_PATH`).
///
/// # Errors
///
/// [`Errno::INVAL`] for a set holding a bit this crate does not name
/// (SC-8), before the kernel is asked; what the kernel answered:
/// [`Errno::INVAL`] for a right the ruleset does not handle, or one of a
/// directory granted on a file; `ENOMSG` for no right at all;
/// `EBADFD` for a descriptor that is no ruleset.
pub fn landlock_add_path_beneath(
    ruleset: impl AsFd,
    allowed: AccessFs,
    parent: impl AsFd,
) -> Result<(), Errno> {
    if !allowed.difference(AccessFs::all()).is_empty() {
        return Err(Errno::INVAL);
    }
    raw::landlock::add_path_beneath(ruleset.as_fd(), allowed.bits(), parent.as_fd())
}

/// `landlock_restrict_self(2)`: the calling thread confined to `ruleset`'s
/// domain, on top of any it is in, for good. A thread may confine itself
/// only with `no_new_privs` set, or with `CAP_SYS_ADMIN`.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] without `no_new_privs`,
/// `EBADFD` for a descriptor that is no ruleset.
pub fn landlock_restrict_self(ruleset: impl AsFd) -> Result<(), Errno> {
    raw::landlock::restrict_self(ruleset.as_fd())
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use atomos_syscall_process::Errno;

    use super::{
        AccessFs, AccessNet, Handled, Scope, landlock_abi_version, landlock_add_path_beneath,
        landlock_create_ruleset, landlock_restrict_self,
    };

    /// Every right of ABI 6.
    fn everything() -> Handled {
        Handled {
            fs: AccessFs::all(),
            net: AccessNet::all(),
            scoped: Scope::all(),
        }
    }

    #[test]
    fn every_right_is_the_kernel_s_bit_for_it() {
        use linux_raw_sys::landlock as kernel;
        for (ours, theirs) in [
            (AccessFs::EXECUTE, kernel::LANDLOCK_ACCESS_FS_EXECUTE),
            (AccessFs::WRITE_FILE, kernel::LANDLOCK_ACCESS_FS_WRITE_FILE),
            (AccessFs::READ_FILE, kernel::LANDLOCK_ACCESS_FS_READ_FILE),
            (AccessFs::READ_DIR, kernel::LANDLOCK_ACCESS_FS_READ_DIR),
            (AccessFs::REMOVE_DIR, kernel::LANDLOCK_ACCESS_FS_REMOVE_DIR),
            (
                AccessFs::REMOVE_FILE,
                kernel::LANDLOCK_ACCESS_FS_REMOVE_FILE,
            ),
            (AccessFs::MAKE_CHAR, kernel::LANDLOCK_ACCESS_FS_MAKE_CHAR),
            (AccessFs::MAKE_DIR, kernel::LANDLOCK_ACCESS_FS_MAKE_DIR),
            (AccessFs::MAKE_REG, kernel::LANDLOCK_ACCESS_FS_MAKE_REG),
            (AccessFs::MAKE_SOCK, kernel::LANDLOCK_ACCESS_FS_MAKE_SOCK),
            (AccessFs::MAKE_FIFO, kernel::LANDLOCK_ACCESS_FS_MAKE_FIFO),
            (AccessFs::MAKE_BLOCK, kernel::LANDLOCK_ACCESS_FS_MAKE_BLOCK),
            (AccessFs::MAKE_SYM, kernel::LANDLOCK_ACCESS_FS_MAKE_SYM),
            (AccessFs::REFER, kernel::LANDLOCK_ACCESS_FS_REFER),
            (AccessFs::TRUNCATE, kernel::LANDLOCK_ACCESS_FS_TRUNCATE),
            (AccessFs::IOCTL_DEV, kernel::LANDLOCK_ACCESS_FS_IOCTL_DEV),
        ] {
            assert_eq!(ours.bits(), u64::from(theirs), "{ours:?}");
        }
        assert_eq!(
            AccessNet::BIND_TCP.bits(),
            u64::from(kernel::LANDLOCK_ACCESS_NET_BIND_TCP)
        );
        assert_eq!(
            AccessNet::CONNECT_TCP.bits(),
            u64::from(kernel::LANDLOCK_ACCESS_NET_CONNECT_TCP)
        );
        assert_eq!(
            Scope::ABSTRACT_UNIX_SOCKET.bits(),
            u64::from(kernel::LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET)
        );
        assert_eq!(
            Scope::SIGNAL.bits(),
            u64::from(kernel::LANDLOCK_SCOPE_SIGNAL)
        );
    }

    /// The kernel answers the question of its ABI, asked with a null attribute
    /// of size nought, with a number.
    #[test]
    fn the_kernel_speaks_abi_6_at_least() {
        // Linux 6.12, the one atomos runs on and builds on.
        assert!(landlock_abi_version().expect("Landlock started") >= 6);
    }

    #[test]
    fn a_thread_confined_with_no_rule_opens_nothing_and_another_thread_still_does() {
        let ruleset = landlock_create_ruleset(everything()).expect("made");
        let confined = std::thread::spawn(move || {
            let refused_before = landlock_restrict_self(&ruleset);
            crate::thread::set_no_new_privs(true).expect("set");
            landlock_restrict_self(&ruleset).expect("confined");
            (
                refused_before,
                std::fs::File::open("/etc/hostname").map(drop),
            )
        })
        .join()
        .expect("the thread ended");
        assert_eq!(confined.0, Err(Errno::PERM), "no_new_privs comes first");
        assert_eq!(
            confined.1.map_err(|error| error.kind()),
            Err(ErrorKind::PermissionDenied)
        );
        // Landlock confines the thread that asked, and this one is not it.
        std::fs::File::open("/etc/hostname").expect("opened here");
    }

    /// Verifies: decision 0310 (the admission service writes beneath what it
    /// is granted alone). Technique: partition -- a write beneath the
    /// granted directory, one beside it, and a read, which the ruleset does
    /// not handle. Oracle: landlock(7), "path beneath" rules.
    #[test]
    fn a_thread_confined_to_one_hierarchy_writes_beneath_it_alone() {
        let place = tempfile::tempdir().expect("a directory");
        let granted = place.path().join("granted");
        let beside = place.path().join("beside");
        std::fs::create_dir_all(granted.join("deeper")).expect("made");
        std::fs::create_dir(&beside).expect("made");
        std::fs::write(granted.join("deeper/switch"), "0").expect("written");
        std::fs::write(beside.join("switch"), "0").expect("written");
        let writes = AccessFs::WRITE_FILE | AccessFs::TRUNCATE;
        let ruleset = landlock_create_ruleset(Handled {
            fs: writes | AccessFs::MAKE_REG,
            net: AccessNet::empty(),
            scoped: Scope::empty(),
        })
        .expect("made");
        let parent = std::fs::File::open(&granted).expect("opened");
        landlock_add_path_beneath(&ruleset, writes, &parent).expect("a rule");
        let (inside, outside, read, made) = std::thread::spawn(move || {
            crate::thread::set_no_new_privs(true).expect("set");
            landlock_restrict_self(&ruleset).expect("confined");
            (
                std::fs::write(granted.join("deeper/switch"), "1"),
                std::fs::write(beside.join("switch"), "1"),
                std::fs::read(beside.join("switch")),
                std::fs::write(granted.join("new"), "1"),
            )
        })
        .join()
        .expect("the thread ended");
        inside.expect("written beneath the granted directory");
        assert_eq!(
            outside.map_err(|error| error.kind()),
            Err(ErrorKind::PermissionDenied)
        );
        assert_eq!(read.expect("read"), b"0");
        // Making a file is handled and granted nowhere.
        assert_eq!(
            made.map_err(|error| error.kind()),
            Err(ErrorKind::PermissionDenied)
        );
    }

    /// Verifies: decision 0310. Technique: partition of what a rule may
    /// name: an unknown right, a right the ruleset does not handle, no
    /// right at all, and a directory's right on a file. Oracle:
    /// `landlock_add_rule(2)`, ERRORS.
    #[test]
    fn a_rule_of_unknown_unhandled_no_or_a_directory_s_rights_on_a_file_is_refused() {
        let ruleset = landlock_create_ruleset(Handled {
            fs: AccessFs::WRITE_FILE | AccessFs::MAKE_REG,
            net: AccessNet::empty(),
            scoped: Scope::empty(),
        })
        .expect("made");
        let place = tempfile::tempdir().expect("a directory");
        let directory = std::fs::File::open(place.path()).expect("opened");
        assert_eq!(
            landlock_add_path_beneath(&ruleset, AccessFs::from_bits_retain(1 << 40), &directory),
            Err(Errno::INVAL)
        );
        assert_eq!(
            landlock_add_path_beneath(&ruleset, AccessFs::READ_FILE, &directory),
            Err(Errno::INVAL)
        );
        assert_eq!(
            landlock_add_path_beneath(&ruleset, AccessFs::empty(), &directory),
            Err(Errno::from_raw_os_error(libc::ENOMSG))
        );
        std::fs::write(place.path().join("file"), "").expect("written");
        let file = std::fs::File::open(place.path().join("file")).expect("opened");
        assert_eq!(
            landlock_add_path_beneath(&ruleset, AccessFs::MAKE_REG, &file),
            Err(Errno::INVAL)
        );
        assert_eq!(
            landlock_add_path_beneath(&directory, AccessFs::WRITE_FILE, &directory),
            Err(Errno::from_raw_os_error(libc::EBADFD))
        );
    }

    #[test]
    fn a_ruleset_of_unknown_rights_or_of_none_is_refused() {
        let unknown = Handled {
            fs: AccessFs::from_bits_retain(1 << 40),
            ..everything()
        };
        assert_eq!(
            landlock_create_ruleset(unknown).map(drop),
            Err(Errno::INVAL)
        );
        let unknown = Handled {
            net: AccessNet::from_bits_retain(1 << 9),
            ..everything()
        };
        assert_eq!(
            landlock_create_ruleset(unknown).map(drop),
            Err(Errno::INVAL)
        );
        let unknown = Handled {
            scoped: Scope::from_bits_retain(1 << 9),
            ..everything()
        };
        assert_eq!(
            landlock_create_ruleset(unknown).map(drop),
            Err(Errno::INVAL)
        );
        let nothing = Handled {
            fs: AccessFs::empty(),
            net: AccessNet::empty(),
            scoped: Scope::empty(),
        };
        assert_eq!(
            landlock_create_ruleset(nothing).map(drop),
            Err(Errno::from_raw_os_error(libc::ENOMSG))
        );
        let file = std::fs::File::open("/dev/null").expect("opened");
        let refused = std::thread::spawn(move || {
            crate::thread::set_no_new_privs(true).expect("set");
            landlock_restrict_self(&file)
        })
        .join()
        .expect("the thread ended");
        assert_eq!(refused, Err(Errno::from_raw_os_error(libc::EBADFD)));
    }

    /// Verifies: REQ-OPS-5. Technique: equivalence partitioning (beneath,
    /// beside, above). Oracle: the kernel's own answer to each open.
    #[test]
    fn a_rule_grants_its_rights_beneath_its_directory_and_nowhere_else() {
        let place = tempfile::tempdir().expect("a directory");
        let inside = place.path().join("inside");
        std::fs::create_dir(&inside).expect("made");
        std::fs::write(inside.join("file"), b"in").expect("written");
        std::fs::write(place.path().join("outside"), b"out").expect("written");
        let ruleset = landlock_create_ruleset(everything()).expect("made");
        let directory = std::fs::File::open(&inside).expect("opened");
        landlock_add_path_beneath(
            &ruleset,
            AccessFs::READ_FILE | AccessFs::READ_DIR | AccessFs::MAKE_REG | AccessFs::WRITE_FILE,
            &directory,
        )
        .expect("added");
        let root = place.path().to_owned();
        let (read, made, outside) = std::thread::spawn(move || {
            crate::thread::set_no_new_privs(true).expect("set");
            landlock_restrict_self(&ruleset).expect("confined");
            (
                std::fs::read(root.join("inside/file")).map_err(|error| error.kind()),
                std::fs::File::create_new(root.join("inside/new"))
                    .map(drop)
                    .map_err(|error| error.kind()),
                std::fs::read(root.join("outside")).map_err(|error| error.kind()),
            )
        })
        .join()
        .expect("the thread ended");
        assert_eq!(read, Ok(b"in".to_vec()));
        assert_eq!(made, Ok(()));
        assert_eq!(outside, Err(ErrorKind::PermissionDenied));
    }

    /// Verifies: REQ-OPS-5. Technique: error guessing. Oracle:
    /// `landlock_add_rule(2)`'s documented errors.
    #[test]
    fn a_rule_of_unknown_unhandled_or_no_rights_is_refused() {
        let directory = std::fs::File::open("/").expect("opened");
        let ruleset = landlock_create_ruleset(Handled {
            fs: AccessFs::READ_FILE,
            net: AccessNet::empty(),
            scoped: Scope::empty(),
        })
        .expect("made");
        assert_eq!(
            landlock_add_path_beneath(&ruleset, AccessFs::from_bits_retain(1 << 40), &directory),
            Err(Errno::INVAL)
        );
        assert_eq!(
            landlock_add_path_beneath(&ruleset, AccessFs::WRITE_FILE, &directory),
            Err(Errno::INVAL)
        );
        assert_eq!(
            landlock_add_path_beneath(&ruleset, AccessFs::empty(), &directory),
            Err(Errno::from_raw_os_error(libc::ENOMSG))
        );
        assert_eq!(
            landlock_add_path_beneath(&directory, AccessFs::READ_FILE, &directory),
            Err(Errno::from_raw_os_error(libc::EBADFD))
        );
    }
}
