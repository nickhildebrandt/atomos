// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `mount` by Dan Gohman and the rustix
// contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! Mounting a file system, binding a tree elsewhere, moving a mount,
//! changing how mounts propagate, and unmounting: mount(2), umount2(2).

use atomos_syscall_process::Errno;
use bitflags::bitflags;

use crate::path::Argument;
use crate::raw;

bitflags! {
    /// `MS_*`: how a file system is mounted.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct MountFlags: u64 {
        /// `MS_RDONLY`: read-only.
        const RDONLY = libc::MS_RDONLY;
        /// `MS_NOSUID`: set-user-ID and set-group-ID bits and file
        /// capabilities not honoured.
        const NOSUID = libc::MS_NOSUID;
        /// `MS_NODEV`: device files not opened.
        const NODEV = libc::MS_NODEV;
        /// `MS_NOEXEC`: nothing executed.
        const NOEXEC = libc::MS_NOEXEC;
        /// `MS_STRICTATIME`: every access's time written.
        const STRICTATIME = libc::MS_STRICTATIME;
    }
}

bitflags! {
    /// `MS_*` of a change of propagation: how mounts made under a mount
    /// reach its peers.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct MountPropagationFlags: u64 {
        /// `MS_PRIVATE`: they reach none, and none reaches it.
        const PRIVATE = libc::MS_PRIVATE;
        /// `MS_REC`: every mount below it too.
        const REC = libc::MS_REC;
    }
}

bitflags! {
    /// `MNT_*` and `UMOUNT_*`: how umount2(2) unmounts.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct UnmountFlags: u32 {
        /// `MNT_DETACH`: taken out of the tree now, let go once unused.
        const DETACH = libc::MNT_DETACH as u32;
        /// `UMOUNT_NOFOLLOW`: a symbolic link as the target is not followed.
        const NOFOLLOW = libc::UMOUNT_NOFOLLOW as u32;
    }
}

/// `mount(2)`: `source` mounted as a `file_system` at `target`, with the
/// file system's own options `data` (`mode=0755,size=20%`), empty for none.
///
/// # Errors
///
/// [`Errno::INVAL`] for flags this crate does not name -- a bind, a move
/// or a remount retained by `from_bits_retain`, which would make another
/// call of this one -- before the kernel is asked; what the kernel
/// answered: [`Errno::PERM`] without `CAP_SYS_ADMIN`.
pub fn mount(
    source: impl Argument,
    target: impl Argument,
    file_system: impl Argument,
    flags: MountFlags,
    data: impl Argument,
) -> Result<(), Errno> {
    if !flags.difference(MountFlags::all()).is_empty() {
        return Err(Errno::INVAL);
    }
    source.with_c_str(|source| {
        target.with_c_str(|target| {
            file_system.with_c_str(|file_system| {
                data.with_c_str(|data| {
                    raw::mount::mount(
                        Some(source),
                        target,
                        Some(file_system),
                        flags.bits(),
                        Some(data),
                    )
                })
            })
        })
    })
}

/// `mount(2)` with `MS_BIND`: the tree at `source` seen at `target` too.
///
/// # Errors
///
/// What the kernel answered.
pub fn mount_bind(source: impl Argument, target: impl Argument) -> Result<(), Errno> {
    source.with_c_str(|source| {
        target
            .with_c_str(|target| raw::mount::mount(Some(source), target, None, libc::MS_BIND, None))
    })
}

/// `mount(2)` with `MS_REMOUNT | MS_BIND`: the mount at `target` given
/// `flags` -- read-only, without set-ID files or devices -- and no others,
/// its file system unchanged. Its access times are kept as they are, as a
/// remount that names none keeps them.
///
/// # Errors
///
/// [`Errno::INVAL`] for flags this crate does not name, before the kernel
/// is asked; what the kernel answered: [`Errno::PERM`] where `flags` leaves
/// out one the mount was locked with in a user namespace.
pub fn mount_remount_bind(target: impl Argument, flags: MountFlags) -> Result<(), Errno> {
    if !flags.difference(MountFlags::all()).is_empty() {
        return Err(Errno::INVAL);
    }
    target.with_c_str(|target| {
        raw::mount::mount(
            None,
            target,
            None,
            libc::MS_REMOUNT | libc::MS_BIND | flags.bits(),
            None,
        )
    })
}

/// `mount(2)` with `MS_MOVE`: the mount at `source`, and what is mounted
/// under it, moved to `target`.
///
/// # Errors
///
/// What the kernel answered.
pub fn mount_move(source: impl Argument, target: impl Argument) -> Result<(), Errno> {
    source.with_c_str(|source| {
        target
            .with_c_str(|target| raw::mount::mount(Some(source), target, None, libc::MS_MOVE, None))
    })
}

/// `mount(2)` with `MS_REMOUNT`: the file system mounted at `target` given
/// the options `data` in place of its own -- a tmpfs's `size=` and
/// `nr_inodes=` -- its mount's flags cleared.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for a tmpfs given less room
/// than it holds already, [`Errno::PERM`] without `CAP_SYS_ADMIN` over its
/// namespace.
pub fn mount_remount(target: impl Argument, data: impl Argument) -> Result<(), Errno> {
    target.with_c_str(|target| {
        data.with_c_str(|data| raw::mount::mount(None, target, None, libc::MS_REMOUNT, Some(data)))
    })
}

/// `mount(2)` changing a mount's propagation.
///
/// # Errors
///
/// [`Errno::INVAL`] for flags this crate does not name, before the kernel
/// is asked; what the kernel answered.
pub fn mount_change(target: impl Argument, flags: MountPropagationFlags) -> Result<(), Errno> {
    if !flags.difference(MountPropagationFlags::all()).is_empty() {
        return Err(Errno::INVAL);
    }
    target.with_c_str(|target| raw::mount::mount(None, target, None, flags.bits(), None))
}

/// `umount2(2)`: the mount at `target` unmounted.
///
/// # Errors
///
/// What the kernel answered: [`Errno::BUSY`] where something uses it and
/// it is not detached.
pub fn unmount(target: impl Argument, flags: UnmountFlags) -> Result<(), Errno> {
    target.with_c_str(|target| raw::mount::umount2(target, flags.bits().cast_signed()))
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{MountFlags, MountPropagationFlags, UnmountFlags};
    use crate::raw::process::forked;
    use crate::thread::in_namespaces;

    #[test]
    fn a_file_system_is_mounted_bound_moved_and_unmounted_in_a_namespace() {
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let (first, second, moved) = (
            directory.path().join("first"),
            directory.path().join("second"),
            directory.path().join("moved"),
        );
        for path in [&first, &second, &moved] {
            std::fs::create_dir(path).expect("made");
        }
        let status = forked(|| {
            in_namespaces()
                && super::mount_change(
                    "/",
                    MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
                )
                .is_ok()
                && super::mount(
                    "tmpfs",
                    &first,
                    "tmpfs",
                    MountFlags::NOSUID
                        | MountFlags::NODEV
                        | MountFlags::NOEXEC
                        | MountFlags::STRICTATIME,
                    c"mode=0700,size=1m",
                )
                .is_ok()
                && std::fs::write(first.join("inside"), b"x").is_ok()
                && super::mount_bind(&first, &second).is_ok()
                && second.join("inside").exists()
                && super::mount_move(&second, &moved).is_ok()
                && moved.join("inside").exists()
                && !second.join("inside").exists()
                && super::unmount(&moved, UnmountFlags::NOFOLLOW).is_ok()
                && !moved.join("inside").exists()
                && super::mount("tmpfs", &second, "tmpfs", MountFlags::RDONLY, "").is_ok()
                && std::fs::write(second.join("x"), b"x").is_err()
                && super::unmount(&second, UnmountFlags::DETACH).is_ok()
                && super::unmount(&first, UnmountFlags::empty()).is_ok()
                && super::unmount(&first, UnmountFlags::empty()) == Err(Errno::INVAL)
        });
        assert_eq!(status, 0);
    }

    /// Verifies: Q-308. Technique: boundary (its files, one more; less than it holds). Oracle: specification (tmpfs(5), `nr_inodes=`).
    /// A tmpfs holds the files it was given and no more -- its root one of
    /// them -- and a remount gives it more, never less than it holds.
    #[test]
    fn a_tmpfs_remounted_holds_what_its_new_options_say() {
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let place = directory.path().join("room");
        std::fs::create_dir(&place).expect("made");
        let status = forked(|| {
            let made = |name: &str| std::fs::write(place.join(name), b"").is_ok();
            in_namespaces()
                && super::mount_change(
                    "/",
                    MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
                )
                .is_ok()
                && super::mount("tmpfs", &place, "tmpfs", MountFlags::empty(), "nr_inodes=2")
                    .is_ok()
                && made("one")
                && !made("two")
                && super::mount_remount(&place, "nr_inodes=3").is_ok()
                && made("two")
                && !made("three")
                && super::mount_remount(&place, "nr_inodes=2") == Err(Errno::INVAL)
                && super::unmount(&place, UnmountFlags::empty()).is_ok()
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn mounting_without_the_right_to_is_refused() {
        // In a process that dropped every capability, as the build sandbox
        // leaves its programs.
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let place = directory.path().to_path_buf();
        let status = forked(|| {
            crate::thread::without_capabilities()
                && super::mount("tmpfs", &place, "tmpfs", MountFlags::empty(), "")
                    == Err(Errno::PERM)
                && super::mount_bind(&place, &place) == Err(Errno::PERM)
                && super::mount_move(&place, &place) == Err(Errno::PERM)
                && super::mount_change(&place, MountPropagationFlags::PRIVATE) == Err(Errno::PERM)
                && super::mount_remount(&place, "") == Err(Errno::PERM)
                && super::unmount(&place, UnmountFlags::empty()) == Err(Errno::PERM)
        });
        assert_eq!(status, 0);
        assert_eq!(
            super::mount("tmpfs", "/no\0where", "tmpfs", MountFlags::empty(), ""),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn a_flag_this_crate_does_not_name_never_reaches_the_kernel() {
        // A bind or a move retained into the flags past their constants:
        // refused as such, not left for the kernel to refuse for want of the
        // right to -- which, with it, would bind or move.
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let place = directory.path();
        let bind = MountFlags::from_bits_retain(libc::MS_BIND);
        assert_eq!(
            super::mount("tmpfs", place, "tmpfs", bind, ""),
            Err(Errno::INVAL)
        );
        let moved = MountPropagationFlags::from_bits_retain(libc::MS_MOVE);
        assert_eq!(super::mount_change(place, moved), Err(Errno::INVAL));
        assert_eq!(super::mount_remount_bind(place, bind), Err(Errno::INVAL));
    }

    /// A bind remounted read-only refuses a write through it, and says so
    /// in `statvfs`'s flags, while its source stays writable; a process
    /// without the right to remount is refused (`mount(2)`, the oracle).
    #[test]
    fn a_bind_is_remounted_read_only_and_says_so() {
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let (source, target) = (
            directory.path().join("source"),
            directory.path().join("target"),
        );
        for path in [&source, &target] {
            std::fs::create_dir(path).expect("made");
        }
        let status = forked(|| {
            in_namespaces()
                && super::mount_change(
                    "/",
                    MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
                )
                .is_ok()
                && super::mount_bind(&source, &target).is_ok()
                && super::mount_remount_bind(
                    &target,
                    MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
                )
                .is_ok()
                && std::fs::write(target.join("x"), b"x").is_err()
                && std::fs::write(source.join("x"), b"x").is_ok()
                && crate::fs::statvfs(&target).is_ok_and(|room| {
                    room.f_flag
                        .contains(MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV)
                })
                && crate::fs::statvfs(&source)
                    .is_ok_and(|room| !room.f_flag.contains(MountFlags::RDONLY))
        });
        assert_eq!(status, 0);
        let status = forked(|| {
            crate::thread::without_capabilities()
                && super::mount_remount_bind(&target, MountFlags::RDONLY) == Err(Errno::PERM)
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn the_flags_are_the_kernel_s() {
        use linux_raw_sys::general as kernel;
        for (ours, theirs) in [
            (MountFlags::RDONLY.bits(), kernel::MS_RDONLY),
            (MountFlags::NOSUID.bits(), kernel::MS_NOSUID),
            (MountFlags::NODEV.bits(), kernel::MS_NODEV),
            (MountFlags::NOEXEC.bits(), kernel::MS_NOEXEC),
            (MountFlags::STRICTATIME.bits(), kernel::MS_STRICTATIME),
            (MountPropagationFlags::PRIVATE.bits(), kernel::MS_PRIVATE),
            (MountPropagationFlags::REC.bits(), kernel::MS_REC),
            (libc::MS_BIND, kernel::MS_BIND),
            (libc::MS_MOVE, kernel::MS_MOVE),
            (libc::MS_REMOUNT, kernel::MS_REMOUNT),
        ] {
            assert_eq!(ours, u64::from(theirs));
        }
        assert_eq!(UnmountFlags::DETACH.bits(), kernel::MNT_DETACH);
        assert_eq!(UnmountFlags::NOFOLLOW.bits(), kernel::UMOUNT_NOFOLLOW);
    }
}
