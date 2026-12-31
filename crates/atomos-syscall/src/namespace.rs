// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! rustix has no requests of a namespace's descriptor (decision 0125).
//!
//! A user namespace, asked by its descriptor -- `/proc/<pid>/ns/user`
//! opened, or one the kernel handed back -- what `ioctl_ns(2)` answers: whose
//! it is ([`owner`]), which namespace is its parent ([`parent`]), and whether a
//! namespace is the machine's first ([`initial`]).
//!
//! [`parent`] is refused with [`Errno::PERM`] for the initial user
//! namespace, which has no parent, and as much for a namespace whose parent
//! lies outside the caller's own -- an ancestor of the caller's namespace,
//! its own parent among them. So a process cannot tell by it whether its
//! own namespace is the first; the kernel names the first by the inode
//! number it gives it once, [`INITIAL_USER_NAMESPACE`], which [`initial`]
//! reads -- what the idmap service holds a person's namespace's parent to,
//! with no `/proc/1` that a unit's `ProtectProc=invisible` would hide.

use std::os::fd::{AsFd, OwnedFd};

use atomos_syscall_process::Errno;

use crate::process::Uid;
use crate::raw;

/// The `ioctl(2)` requests this module makes, `NS_GET_OWNER_UID` and
/// `NS_GET_PARENT`, as a seccomp filter reads a call's second argument: for
/// a program whose filter lets `ioctl` run with these alone (the idmap
/// service's instance).
pub const REQUESTS: [u64; 2] = [libc::NS_GET_OWNER_UID, libc::NS_GET_PARENT];

/// `ioctl(NS_GET_OWNER_UID)` (`ioctl_ns(2)`): the user who owns the user
/// namespace `namespace` names -- whose effective ID made it -- as the
/// calling process's namespace maps that user: the overflow ID (65534) for
/// one it maps to none.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for a descriptor of a
/// namespace that is no user namespace, [`Errno::NOTTY`] for one that is
/// no namespace at all.
pub fn owner(namespace: impl AsFd) -> Result<Uid, Errno> {
    raw::namespace::owner_uid(namespace.as_fd()).map(Uid::from_raw)
}

/// `ioctl(NS_GET_PARENT)` (`ioctl_ns(2)`): a descriptor of the parent of the
/// user namespace `namespace` names, close-on-exec, as the kernel opens
/// every namespace's descriptor.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] for the initial user
/// namespace, which has no parent, and for a namespace whose parent lies
/// outside the caller's namespace -- an ancestor of it; [`Errno::NOTTY`]
/// for a descriptor that is no namespace.
pub fn parent(namespace: impl AsFd) -> Result<OwnedFd, Errno> {
    raw::namespace::parent(namespace.as_fd())
}

/// The inode number of the initial user namespace's file on the kernel's
/// namespace file system: `PROC_USER_INIT_INO` of the kernel's
/// `include/linux/proc_ns.h`, fixed since Linux 3.8, which `lsns(8)` and
/// `/proc/<pid>/ns/user`'s link (`user:[4026531837]`) show.
pub const INITIAL_USER_NAMESPACE: u64 = 0xEFFF_FFFD;

/// The kernel's namespace file system's magic number (`NSFS_MAGIC` of
/// `include/uapi/linux/magic.h`), on which every namespace's descriptor
/// lies.
const NAMESPACE_FILE_SYSTEM: i64 = 0x6e73_6673;

/// Whether the descriptor `namespace` names the initial user namespace:
/// a file of the kernel's namespace file system whose inode number is
/// [`INITIAL_USER_NAMESPACE`] -- an inode number no other file there has,
/// the namespaces after the first being numbered from the kernel's
/// allocator of them.
///
/// # Errors
///
/// What the kernel answered to `fstat(2)` or `fstatfs(2)`.
pub fn initial(namespace: impl AsFd) -> Result<bool, Errno> {
    let file_system = crate::fs::fstatfs(namespace.as_fd())?;
    let status = crate::fs::fstat(namespace)?;
    Ok(file_system.f_type == NAMESPACE_FILE_SYSTEM && status.st_ino == INITIAL_USER_NAMESPACE)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader};
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::process::{Child, Stdio};

    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::{Pid, Signal};
    use atomos_testkit::run::watched;
    use atomos_testkit::timeout::Timeout;

    use crate::fs::{Mode, OFlags};
    use crate::process::{PidfdFlags, pidfd_open, pidfd_send_signal};

    /// A child in a user namespace of its own, made by util-linux's
    /// `unshare`: known by its pidfd, and ended by it as the test ends.
    struct Namespaced {
        child: Child,
        process: OwnedFd,
    }

    impl Namespaced {
        /// The child started, and waited for until its namespace is made:
        /// it says so on its standard output once `unshare` has made it,
        /// and then sleeps.
        fn started() -> Self {
            let mut child = atomos_testkit::run::command("unshare")
                .args(["--user", "--", "sh", "-c", "echo made; exec sleep 60"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .spawn()
                .expect("unshare started");
            let pid = Pid::from_child(child.id()).expect("a child's ID");
            let process = pidfd_open(pid, PidfdFlags::empty()).expect("its pidfd");
            let output = child.stdout.take().expect("its output");
            let mut said = String::new();
            watched(process.as_fd(), Timeout::Start, || {
                BufReader::new(output).read_line(&mut said)
            })
            .expect("watched")
            .expect("read");
            assert_eq!(said, "made\n", "the namespace was not made");
            Self { child, process }
        }

        /// Its user namespace, opened.
        fn namespace(&self) -> OwnedFd {
            open(&format!("/proc/{}/ns/user", self.child.id()))
        }
    }

    impl Drop for Namespaced {
        fn drop(&mut self) {
            let _ended = pidfd_send_signal(&self.process, Signal::KILL);
            let _reaped = self.child.wait();
        }
    }

    /// The device and inode of a namespace's descriptor: one namespace,
    /// one pair (`ioctl_ns(2)`).
    fn identity(namespace: &OwnedFd) -> (u64, u64) {
        let status = crate::fs::fstat(namespace).expect("its status");
        (status.st_dev, status.st_ino)
    }

    /// `path` opened to be read.
    fn open(path: &str) -> OwnedFd {
        crate::fs::open(path, OFlags::RDONLY, Mode::empty()).expect(path)
    }

    /// Verifies: SC-7. Technique: exhaustive. Oracle: reference.
    ///
    /// The requests made are `ioctl_ns(2)`'s: one case per request, held to
    /// the kernel's `include/uapi/linux/nsfs.h` through linux-raw-sys.
    #[test]
    fn the_requests_are_the_kernel_s() {
        assert_eq!(super::REQUESTS, [0xb704, 0xb702]);
        assert_eq!(
            libc::NS_GET_OWNER_UID,
            u64::from(linux_raw_sys::ioctl::NS_GET_OWNER_UID)
        );
        assert_eq!(
            libc::NS_GET_PARENT,
            u64::from(linux_raw_sys::ioctl::NS_GET_PARENT)
        );
    }

    /// Verifies: SC-4, SC-5, SC-7. Technique: partition. Oracle:
    /// observation.
    ///
    /// A user namespace's owner and parent are named as the kernel knows
    /// them, the parent's descriptor one of the same namespace as this
    /// process's: a child's namespace made by this process's user, this
    /// process's own, and the parent of its own. `ioctl_ns(2)`: the owner is
    /// the effective user that made the namespace, as the caller's
    /// namespace maps it; the parent of a namespace a process made is that
    /// process's; the parent of the caller's own namespace is outside its
    /// scope, or there is none (the initial one), `EPERM` either way.
    #[test]
    fn a_namespace_s_owner_and_parent_are_named_as_the_kernel_knows_them() {
        let child = Namespaced::started();
        let theirs = child.namespace();
        let ours = open("/proc/self/ns/user");
        assert_eq!(super::owner(&theirs), Ok(crate::process::geteuid()));
        let parent = super::parent(&theirs).expect("its parent");
        assert_eq!(identity(&parent), identity(&ours));
        assert_ne!(identity(&theirs), identity(&ours));
        assert_eq!(super::parent(&ours).map(drop), Err(Errno::PERM));
        // A namespace this process made is never the first.
        assert_eq!(super::initial(&theirs), Ok(false));
        assert_eq!(super::initial(&parent), super::initial(&ours));
    }

    /// Verifies: SC-4. Technique: partition. Oracle: observation.
    ///
    /// The first user namespace is told by the kernel's own number of it,
    /// and nothing else is taken for it: the link the kernel names this
    /// process's namespace by, read beside what `initial` says of it; a
    /// file of another file system whose inode number could be anything --
    /// proc(5)'s `ns/user` link, `user:[<inode>]`, and the kernel's
    /// `PROC_USER_INIT_INO`.
    #[test]
    fn the_first_namespace_is_told_by_the_kernel_s_number_of_it() {
        let ours = open("/proc/self/ns/user");
        let link = std::fs::read_link("/proc/self/ns/user").expect("the namespace's link");
        let first = link.to_str() == Some("user:[4026531837]");
        assert_eq!(super::initial(&ours), Ok(first), "{}", link.display());
        assert_eq!(super::INITIAL_USER_NAMESPACE, 4_026_531_837);
        assert_eq!(super::initial(open("/proc/self/status")), Ok(false));
    }

    /// Verifies: SC-7. Technique: partition. Oracle: specification.
    ///
    /// A descriptor that is no namespace is refused, never read: a file of
    /// `/proc` opened in the namespace's place -- ioctl(2): `ENOTTY` for a
    /// request the file's driver does not answer.
    #[test]
    fn a_descriptor_that_is_no_namespace_is_refused() {
        let status = open("/proc/self/status");
        assert_eq!(super::owner(&status), Err(Errno::NOTTY));
        assert_eq!(super::parent(&status).map(drop), Err(Errno::NOTTY));
    }
}
