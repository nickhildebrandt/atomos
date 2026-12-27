// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `mount` by Dan Gohman and the rustix
// contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! Mounting a file system, binding a tree elsewhere, moving a mount,
//! changing how mounts propagate, and unmounting: mount(2), umount2(2).
//! And the kernel's newer way: a file system made from a context of its
//! own, mounted detached -- in no namespace's tree, held by a descriptor
//! that can be handed to another process -- and attached where it is
//! wanted: fsopen(2), fsconfig(2), fsmount(2), `move_mount(2)`.

use std::os::fd::{AsFd, OwnedFd};

use atomos_syscall_process::Errno;
use bitflags::bitflags;

use crate::fs::Directory;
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

bitflags! {
    /// `MOUNT_ATTR_*`: how fsmount(2) mounts a file system.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct MountAttributes: u32 {
        /// `MOUNT_ATTR_RDONLY`: read-only.
        const RDONLY = attribute(libc::MOUNT_ATTR_RDONLY);
        /// `MOUNT_ATTR_NOSUID`: set-user-ID and set-group-ID bits and file
        /// capabilities not honoured.
        const NOSUID = attribute(libc::MOUNT_ATTR_NOSUID);
        /// `MOUNT_ATTR_NODEV`: device files not opened.
        const NODEV = attribute(libc::MOUNT_ATTR_NODEV);
        /// `MOUNT_ATTR_NOEXEC`: nothing executed.
        const NOEXEC = attribute(libc::MOUNT_ATTR_NOEXEC);
    }
}

/// A `MOUNT_ATTR_*` as fsmount(2) takes it, an `unsigned int`: the C
/// library declares them `u64`, for `mount_setattr(2)`'s structure.
#[expect(
    clippy::cast_possible_truncation,
    reason = "every MOUNT_ATTR_* named here is below 2^32, as the kernel's header defines it"
)]
const fn attribute(bits: u64) -> u32 {
    bits as u32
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

/// `fsopen(2)` with `FSOPEN_CLOEXEC`: a context for a mount of
/// `file_system` (`tmpfs`), whose options [`fsconfig_set_string`] and
/// [`fsconfig_set_flag`] set and [`fsconfig_create`] makes the file system
/// of.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NODEV`] for a file system the
/// kernel does not know, [`Errno::PERM`] without `CAP_SYS_ADMIN` in the
/// user namespace that owns the caller's mount namespace.
pub fn fsopen(file_system: impl Argument) -> Result<OwnedFd, Errno> {
    file_system
        .with_c_str(|file_system| raw::mount::fsopen(file_system, raw::mount::FSOPEN_CLOEXEC))
}

/// `fsconfig(2)` with `FSCONFIG_SET_STRING`: the file system's option
/// `key` set to `value` in `context`, as `size=1m` would set it in
/// mount(2)'s data.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for an option the file
/// system does not know, or a value it refuses.
pub fn fsconfig_set_string(
    context: impl AsFd,
    key: impl Argument,
    value: impl Argument,
) -> Result<(), Errno> {
    key.with_c_str(|key| {
        value.with_c_str(|value| {
            raw::mount::fsconfig(
                context.as_fd(),
                raw::mount::FSCONFIG_SET_STRING,
                Some(key),
                Some(value),
            )
        })
    })
}

/// `fsconfig(2)` with `FSCONFIG_SET_FLAG`: the file system's option `key`,
/// one that takes no value (FUSE's `default_permissions`), set in
/// `context`.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for an option the file
/// system does not know, or one that takes a value.
pub fn fsconfig_set_flag(context: impl AsFd, key: impl Argument) -> Result<(), Errno> {
    key.with_c_str(|key| {
        raw::mount::fsconfig(
            context.as_fd(),
            raw::mount::FSCONFIG_SET_FLAG,
            Some(key),
            None,
        )
    })
}

/// `fsconfig(2)` with `FSCONFIG_CMD_CREATE`: the file system made as
/// `context`'s options say, ready for [`fsmount`].
///
/// # Errors
///
/// What the kernel answered.
pub fn fsconfig_create(context: impl AsFd) -> Result<(), Errno> {
    raw::mount::fsconfig(context.as_fd(), raw::mount::FSCONFIG_CMD_CREATE, None, None)
}

/// `fsmount(2)` with `FSMOUNT_CLOEXEC`: the file system [`fsconfig_create`]
/// made, mounted with `attributes` and detached: in no namespace's tree
/// until [`move_mount_attach`] attaches it, and reached meanwhile through
/// the descriptor returned, as a directory of the `*at` calls.
///
/// # Errors
///
/// [`Errno::INVAL`] for attributes this crate does not name, retained by
/// `from_bits_retain`, before the kernel is asked; what the kernel
/// answered.
pub fn fsmount(context: impl AsFd, attributes: MountAttributes) -> Result<OwnedFd, Errno> {
    if !attributes.difference(MountAttributes::all()).is_empty() {
        return Err(Errno::INVAL);
    }
    raw::mount::fsmount(
        context.as_fd(),
        raw::mount::FSMOUNT_CLOEXEC,
        attributes.bits(),
    )
}

/// `move_mount(2)` with `MOVE_MOUNT_F_EMPTY_PATH`: the detached mount
/// `mount` -- [`fsmount`]'s -- attached at `target`, a name relative to
/// `directory`: a descriptor, or [`CWD`](crate::fs::CWD) for the working
/// directory. An absolute `target` is looked up from the root and
/// `directory` is not consulted, as the call does with every `*at` name.
/// A `directory` opened in another mount namespace's tree than the
/// caller's is refused, as the call refuses a target there.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] without `CAP_SYS_ADMIN` in
/// the user namespace that owns the caller's mount namespace,
/// [`Errno::INVAL`] for a target in another mount namespace's tree.
pub fn move_mount_attach(
    mount: impl AsFd,
    directory: impl Directory,
    target: impl Argument,
) -> Result<(), Errno> {
    target.with_c_str(|target| {
        raw::mount::move_mount(
            mount.as_fd(),
            c"",
            directory.raw_directory(),
            target,
            libc::MOVE_MOUNT_F_EMPTY_PATH,
        )
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::os::unix::net::UnixStream;

    use atomos_syscall_process::Errno;

    use super::{MountAttributes, MountFlags, MountPropagationFlags, UnmountFlags};
    use crate::fs::{CWD, Mode, OFlags};
    use crate::net::{RecvFlags, SendFlags};
    use crate::raw::process::forked;
    use crate::thread::in_namespaces;

    /// A tmpfs of a mebibyte made by its context and mounted detached with
    /// `attributes`.
    fn tmpfs(attributes: MountAttributes) -> Result<OwnedFd, Errno> {
        let context = super::fsopen("tmpfs")?;
        super::fsconfig_set_string(&context, "size", "1m")?;
        super::fsconfig_create(&context)?;
        super::fsmount(&context, attributes)
    }

    /// Whether `contents` was written to a new file `name` in `directory`.
    fn written(directory: &OwnedFd, name: &str, contents: &[u8]) -> bool {
        crate::fs::openat(
            directory,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .is_ok_and(|file| std::fs::File::from(file).write_all(contents).is_ok())
    }

    /// What the file `name` in `directory` holds, read through it.
    fn read(directory: &OwnedFd, name: &str) -> Option<Vec<u8>> {
        let file = crate::fs::openat(
            directory,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        let mut contents = Vec::new();
        std::fs::File::from(file).read_to_end(&mut contents).ok()?;
        Some(contents)
    }

    #[test]
    fn a_file_system_is_mounted_bound_moved_and_unmounted_in_a_namespace() {
        let directory = tempfile::tempdir().expect("a directory");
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
        let directory = tempfile::tempdir().expect("a directory");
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
        let directory = tempfile::tempdir().expect("a directory");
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
        let directory = tempfile::tempdir().expect("a directory");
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
        let directory = tempfile::tempdir().expect("a directory");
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

        use crate::raw::mount as raw;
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
        for (ours, theirs) in [
            (MountAttributes::RDONLY.bits(), kernel::MOUNT_ATTR_RDONLY),
            (MountAttributes::NOSUID.bits(), kernel::MOUNT_ATTR_NOSUID),
            (MountAttributes::NODEV.bits(), kernel::MOUNT_ATTR_NODEV),
            (MountAttributes::NOEXEC.bits(), kernel::MOUNT_ATTR_NOEXEC),
            (raw::FSOPEN_CLOEXEC, kernel::FSOPEN_CLOEXEC),
            (raw::FSMOUNT_CLOEXEC, kernel::FSMOUNT_CLOEXEC),
            (
                libc::MOVE_MOUNT_F_EMPTY_PATH,
                kernel::MOVE_MOUNT_F_EMPTY_PATH,
            ),
            (
                raw::FSCONFIG_SET_FLAG,
                kernel::fsconfig_command::FSCONFIG_SET_FLAG as u32,
            ),
            (
                raw::FSCONFIG_SET_STRING,
                kernel::fsconfig_command::FSCONFIG_SET_STRING as u32,
            ),
            (
                raw::FSCONFIG_CMD_CREATE,
                kernel::fsconfig_command::FSCONFIG_CMD_CREATE as u32,
            ),
        ] {
            assert_eq!(ours, theirs);
        }
        // The conversion the attributes are declared by, run here as well
        // as in their constants.
        assert_eq!(
            super::attribute(libc::MOUNT_ATTR_NOEXEC),
            kernel::MOUNT_ATTR_NOEXEC
        );
    }

    #[test]
    fn a_file_system_made_from_its_context_is_detached_until_attached() {
        let directory = tempfile::tempdir().expect("a directory");
        let (attached, working, read_only) = (
            directory.path().join("attached"),
            directory.path().join("working"),
            directory.path().join("read-only"),
        );
        for path in [&attached, &working, &read_only] {
            std::fs::create_dir(path).expect("made");
        }
        // Opened here, in the test's mount namespace: a place in another
        // namespace's tree than the caller's, which move_mount(2) refuses.
        let outside = std::fs::File::open(directory.path()).expect("opened");
        let status = forked(|| {
            in_namespaces()
                && std::fs::File::open(directory.path()).is_ok_and(|place| {
                    tmpfs(MountAttributes::NOSUID | MountAttributes::NODEV | MountAttributes::NOEXEC)
                        .is_ok_and(|mount| {
                            // Reached through its descriptor alone, in no tree.
                            written(&mount, "inside", b"made")
                                && read(&mount, "inside").as_deref() == Some(b"made".as_slice())
                                && !attached.join("inside").exists()
                                && super::move_mount_attach(&mount, &outside, "attached")
                                    == Err(Errno::INVAL)
                                && super::move_mount_attach(&mount, &place, "attached").is_ok()
                                && std::fs::read(attached.join("inside")).ok().as_deref()
                                    == Some(b"made".as_slice())
                        })
                })
                // The working directory, carried into the namespace by
                // unshare(2) with the rest of the tree.
                && std::env::set_current_dir(directory.path()).is_ok()
                && tmpfs(MountAttributes::empty()).is_ok_and(|mount| {
                    written(&mount, "here", b"working")
                        && super::move_mount_attach(&mount, CWD, "working").is_ok()
                        && std::fs::read(working.join("here")).ok().as_deref()
                            == Some(b"working".as_slice())
                })
                // An absolute target: the directory, of the other
                // namespace's tree, is not consulted.
                && tmpfs(MountAttributes::RDONLY).is_ok_and(|mount| {
                    super::move_mount_attach(&mount, &outside, &read_only).is_ok()
                        && std::fs::write(read_only.join("file"), b"x")
                            .is_err_and(|error| error.raw_os_error() == Some(libc::EROFS))
                })
        });
        assert_eq!(status, 0);
        // The mounts were the child's namespace's alone.
        assert!(!attached.join("inside").exists());
    }

    #[test]
    fn what_the_file_system_does_not_know_is_refused() {
        let status = forked(|| {
            in_namespaces()
                && super::fsopen("no-such-fs").map(drop) == Err(Errno::NODEV)
                && super::fsopen("tmpfs").is_ok_and(|context| {
                    super::fsconfig_set_string(&context, "no-such-option", "1")
                        == Err(Errno::INVAL)
                        // A flag tmpfs takes, unprivileged as here.
                        && super::fsconfig_set_flag(&context, "inode64").is_ok()
                        // An option that takes a string is no flag.
                        && super::fsconfig_set_flag(&context, "size") == Err(Errno::INVAL)
                        && super::fsconfig_set_flag(&context, "no-such-flag")
                            == Err(Errno::INVAL)
                })
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn mounting_by_a_context_without_the_right_to_is_refused() {
        // Attributes this crate does not name -- an ID-mapped mount, which
        // asks for a user namespace's descriptor this call does not take --
        // are refused before the kernel is asked: it would refuse the
        // process without a capability for want of the right to.
        let idmapped = MountAttributes::from_bits_retain(0x0010_0000);
        let place = tempfile::tempdir().expect("a directory");
        let file = std::fs::File::open(place.path()).expect("opened");
        let status = forked(|| {
            crate::thread::without_capabilities()
                && super::fsopen("tmpfs").map(drop) == Err(Errno::PERM)
                && super::fsmount(&file, MountAttributes::RDONLY).map(drop) == Err(Errno::PERM)
                && super::fsmount(&file, idmapped).map(drop) == Err(Errno::INVAL)
                && super::move_mount_attach(&file, &file, "x") == Err(Errno::PERM)
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn a_mount_made_in_one_user_namespace_is_attached_in_another() {
        // The store makes the file system in a namespace of its own and
        // hands the detached mount over a Unix socket; a sandbox, a sibling
        // in namespaces of its own, attaches it in its tree.
        let directory = tempfile::tempdir().expect("a directory");
        let attached = directory.path().join("attached");
        std::fs::create_dir(&attached).expect("made");
        let (store, sandbox) = UnixStream::pair().expect("a pair");
        let made = forked(|| {
            in_namespaces()
                && tmpfs(MountAttributes::NOSUID | MountAttributes::NODEV).is_ok_and(|mount| {
                    written(&mount, "inside", b"handed")
                        && crate::net::sendmsg(&store, b"m", &[mount.as_fd()], SendFlags::empty())
                            == Ok(1)
                })
        });
        assert_eq!(made, 0);
        let attaching = forked(|| {
            let mut byte = [0_u8; 1];
            in_namespaces()
                // Opened in the sandbox's own tree, where it attaches.
                && std::fs::File::open(directory.path()).is_ok_and(|place| {
                    crate::net::recvmsg(&sandbox, &mut byte, RecvFlags::empty()).is_ok_and(
                        |received| {
                            received.length == 1
                                && received.descriptors.len() == 1
                                && received.descriptors.first().is_some_and(|mount| {
                                    super::move_mount_attach(mount, &place, "attached").is_ok()
                                })
                        },
                    )
                })
                && std::fs::read(attached.join("inside")).ok().as_deref()
                    == Some(b"handed".as_slice())
        });
        assert_eq!(attaching, 0);
        assert!(!attached.join("inside").exists());
    }
}
