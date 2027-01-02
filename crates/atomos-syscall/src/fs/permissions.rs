// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A file's permission bits and its owner changed: `fchmodat2(2)` and
//! `fchownat(2)`, of the file a name in a directory names, of a symbolic
//! link itself ([`AtFlags::SYMLINK_NOFOLLOW`]), or of the file an open
//! descriptor is open on -- an `O_PATH` one included -- with
//! [`AtFlags::EMPTY_PATH`] and an empty name: the file a caller checked,
//! which no name moved in between can change for another.
//!
//! `fchmodat2` is Linux 6.6's, which the kernels atomos ships have; a
//! kernel without it answers [`Errno::NOSYS`], which is handed on as it is:
//! there is no second way, and nothing emulates the call -- glibc's
//! `fchmodat`, asked not to follow a link on such a kernel, would, through
//! `/proc`. Its callers are the image's own commands, which run on the
//! image's kernel; the command line on a build machine calls neither. A
//! descriptor open for its content has its permission bits changed by the
//! standard library's `File::set_permissions`, `fchmod(2)`, which needs no
//! function here.

use atomos_syscall_process::Errno;

use super::{AtFlags, Directory, Mode};
use crate::path::Argument;
use crate::process::{Gid, Uid};
use crate::raw;

/// `(uid_t) -1` and `(gid_t) -1`: an ID `fchownat(2)` leaves as it is.
const UNCHANGED: u32 = u32::MAX;

/// `fchmodat2(2)`: the permission bits of the file `path` names in
/// `directory` set to `mode` -- of a symbolic link itself where `flags`
/// hold [`AtFlags::SYMLINK_NOFOLLOW`], which the kernel refuses with
/// [`Errno::OPNOTSUPP`], a link having no bits of its own; of the file
/// `directory` is open on where they hold [`AtFlags::EMPTY_PATH`] and
/// `path` is empty.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOSYS`] on a kernel older than Linux
/// 6.6, [`Errno::PERM`] for a file the process does not own,
/// [`Errno::INVAL`] for a flag the call does not take.
pub fn fchmodat2(
    directory: impl Directory,
    path: impl Argument,
    mode: Mode,
    flags: AtFlags,
) -> Result<(), Errno> {
    path.with_c_str(|path| {
        raw::fs::fchmodat2(directory.raw_directory(), path, mode.bits(), flags.bits())
    })
}

/// `fchownat(2)`: the file `path` names in `directory` given `owner` and
/// `group`, each left as it is where it is none -- of a symbolic link
/// itself where `flags` hold [`AtFlags::SYMLINK_NOFOLLOW`]; of the file
/// `directory` is open on where they hold [`AtFlags::EMPTY_PATH`] and
/// `path` is empty. A file that is not a directory loses its set-user-ID
/// bit, and its set-group-ID bit where it is group-executable, at every
/// call that succeeds -- Linux's way, a call that gives neither ID
/// included, where chown(2) speaks of an owner or group changed; a
/// directory keeps both.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] where the process may not give
/// the file away, [`Errno::INVAL`] for an ID the process's user namespace
/// does not map.
pub fn fchownat(
    directory: impl Directory,
    path: impl Argument,
    owner: Option<Uid>,
    group: Option<Gid>,
    flags: AtFlags,
) -> Result<(), Errno> {
    let (owner, group) = raw_ids(owner, group);
    path.with_c_str(|path| {
        raw::fs::fchownat(directory.raw_directory(), path, owner, group, flags.bits())
    })
}

/// `owner` and `group` as `fchownat(2)` takes them: each ID as it is, and
/// one left as it is -- none -- as [`UNCHANGED`].
fn raw_ids(owner: Option<Uid>, group: Option<Gid>) -> (u32, u32) {
    (
        owner.map_or(UNCHANGED, Uid::as_raw),
        group.map_or(UNCHANGED, Gid::as_raw),
    )
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    use atomos_syscall_process::Errno;

    use super::super::{AtFlags, CWD, Mode, OFlags};
    use crate::process::{Gid, Uid};

    /// The permission bits of `path`, a link followed.
    fn bits(path: &std::path::Path) -> u32 {
        std::fs::metadata(path).expect("there").mode() & 0o7777
    }

    /// `file`, the test's own, given the bits `mode` by the standard
    /// library's chmod(2), as the cases start from.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch file, given the mode the cases start from"
    )]
    fn given_by_the_library(file: &std::path::Path, mode: u32) {
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(mode)).expect("set");
    }

    /// The bits `mode` set through `handle` by the standard library's
    /// fchmod(2), or the kernel's error number: an `O_PATH` handle's is
    /// refused.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch file, whose O_PATH handle fchmod(2) refuses"
    )]
    fn set_through_by_the_library(
        handle: std::os::fd::OwnedFd,
        mode: u32,
    ) -> Result<(), Option<i32>> {
        std::fs::File::from(handle)
            .set_permissions(std::fs::Permissions::from_mode(mode))
            .map_err(|error| error.raw_os_error())
    }

    /// A directory with a file, `file`, of mode 0644 and a symbolic link
    /// to it, `link`, and the directory opened.
    fn laid() -> (tempfile::TempDir, std::os::fd::OwnedFd) {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("file");
        std::fs::write(&file, b"x").expect("written");
        given_by_the_library(&file, 0o644);
        std::os::unix::fs::symlink("file", directory.path().join("link")).expect("linked");
        let opened = super::super::open(
            directory.path(),
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .expect("opened");
        (directory, opened)
    }

    /// Verifies: REQ-SYSCALL-109. Technique: partition (by a name in a
    /// directory, through a link followed, through a descriptor of the
    /// file, through an `O_PATH` one; the set-ID and sticky bits).
    /// Oracle: differential -- the mode the standard library's `metadata`
    /// reads back, stat(2).
    #[test]
    fn a_file_s_bits_are_set_by_its_name_through_a_link_and_through_a_descriptor() {
        let (directory, opened) = laid();
        let file = directory.path().join("file");
        super::fchmodat2(
            &opened,
            "file",
            Mode::from_raw_mode(0o600),
            AtFlags::empty(),
        )
        .expect("set");
        assert_eq!(bits(&file), 0o600);
        // A link followed sets its target's bits.
        super::fchmodat2(
            &opened,
            "link",
            Mode::from_raw_mode(0o640),
            AtFlags::empty(),
        )
        .expect("set");
        assert_eq!(bits(&file), 0o640);
        // Through a descriptor open on it, an `O_PATH` one too, which
        // fchmod(2) refuses: the set-user-ID bit among them.
        let handle =
            super::super::openat(&opened, "file", OFlags::PATH, Mode::empty()).expect("a handle");
        super::fchmodat2(
            &handle,
            "",
            Mode::from_raw_mode(0o4750),
            AtFlags::EMPTY_PATH,
        )
        .expect("set");
        assert_eq!(bits(&file), 0o4750);
        let refused = set_through_by_the_library(handle.try_clone().expect("a copy"), 0o600);
        assert_eq!(refused, Err(Some(libc::EBADF)));
        // From the working directory, by its whole path; a directory's
        // sticky bit.
        super::fchmodat2(CWD, &file, Mode::from_raw_mode(0o400), AtFlags::empty()).expect("set");
        assert_eq!(bits(&file), 0o400);
        super::fchmodat2(
            CWD,
            directory.path(),
            Mode::from_raw_mode(0o1777),
            AtFlags::empty(),
        )
        .expect("set");
        assert_eq!(bits(directory.path()), 0o1777);
    }

    /// Verifies: REQ-SYSCALL-109. Technique: partition (a link not
    /// followed, by its name and through an `O_PATH` handle of the link
    /// itself). Oracle: specification -- fchmodat(2), `AT_SYMLINK_NOFOLLOW`:
    /// a symbolic link has no permission bits of its own to change, and
    /// Linux refuses with `EOPNOTSUPP`; the target keeps its bits.
    #[test]
    fn a_link_not_followed_is_refused_and_its_target_keeps_its_bits() {
        let (directory, opened) = laid();
        let file = directory.path().join("file");
        assert_eq!(
            super::fchmodat2(
                &opened,
                "link",
                Mode::from_raw_mode(0o600),
                AtFlags::SYMLINK_NOFOLLOW
            ),
            Err(Errno::OPNOTSUPP)
        );
        let link = super::super::openat(
            &opened,
            "link",
            OFlags::PATH | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .expect("the link's own handle");
        assert_eq!(
            super::fchmodat2(&link, "", Mode::from_raw_mode(0o600), AtFlags::EMPTY_PATH),
            Err(Errno::OPNOTSUPP)
        );
        assert_eq!(bits(&file), 0o644);
        // A file's own name, not followed, is the file.
        super::fchmodat2(
            &opened,
            "file",
            Mode::from_raw_mode(0o611),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .expect("set");
        assert_eq!(bits(&file), 0o611);
    }

    /// Verifies: REQ-SYSCALL-109. Technique: partition (each way the call
    /// is refused). Oracle: specification -- fchmodat(2): `ENOENT` for a
    /// name that is not there, `EINVAL` for a flag it does not take,
    /// `ENOENT` for an empty name without `AT_EMPTY_PATH`, `EPERM` for a
    /// file of another owner, asked by a test not run as root; a name with
    /// a NUL is refused before the kernel is asked.
    #[test]
    fn a_change_the_kernel_refuses_is_said_as_it_said_it() {
        let (_directory, opened) = laid();
        let mode = Mode::from_raw_mode(0o600);
        assert_eq!(
            super::fchmodat2(&opened, "nothing", mode, AtFlags::empty()),
            Err(Errno::NOENT)
        );
        assert_eq!(
            super::fchmodat2(&opened, "file", mode, AtFlags::REMOVEDIR),
            Err(Errno::INVAL)
        );
        assert_eq!(
            super::fchmodat2(&opened, "", mode, AtFlags::empty()),
            Err(Errno::NOENT)
        );
        assert_eq!(
            super::fchmodat2(&opened, "fi\0le", mode, AtFlags::empty()),
            Err(Errno::INVAL)
        );
        // `/` is root's, and nobody else changes its bits or its owner. A
        // test run as root asks nothing of `/`, which it would change, and
        // which a read-only root or a user namespace that maps not its
        // owner would refuse for reasons that are not the call's.
        let user = crate::process::geteuid();
        let asked = (!user.is_root()).then(|| {
            (
                super::fchmodat2(CWD, "/", Mode::from_raw_mode(0o755), AtFlags::empty()),
                super::fchownat(CWD, "/", Some(user), None, AtFlags::empty()),
            )
        });
        assert!(
            asked.is_none_or(|answers| answers == (Err(Errno::PERM), Err(Errno::PERM))),
            "{asked:?}"
        );
    }

    /// Verifies: REQ-SYSCALL-109. Technique: partition (the owner given,
    /// the group given, both left; by a name, through a link followed,
    /// through an `O_PATH` handle; set-group-ID with and without the
    /// group's execute bit; a directory). Oracle: specification -- chown(2)
    /// and Linux's way: a file that is not a directory loses its
    /// set-user-ID bit, and its set-group-ID bit where it is
    /// group-executable, at every call, one that gives neither ID included;
    /// read back by the standard library's `metadata`.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_file_given_its_owner_again_loses_its_set_user_id_bit_where_it_is_named() {
        let (directory, opened) = laid();
        let file = directory.path().join("file");
        let (user, group) = (crate::process::geteuid(), crate::process::getegid());
        let set = |mode| {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).expect("set");
        };
        let set_user_id = || set(0o4755);
        // Neither ID given: neither changes, and the set-user-ID bit goes
        // all the same.
        set_user_id();
        super::fchownat(&opened, "file", None, None, AtFlags::empty()).expect("asked");
        let status = std::fs::metadata(&file).expect("there");
        assert_eq!(
            (status.uid(), status.gid()),
            (user.as_raw(), group.as_raw())
        );
        assert_eq!(bits(&file), 0o755);
        // Set-group-ID goes where the group may execute the file, and
        // stays where it may not.
        set(0o2755);
        super::fchownat(&opened, "file", None, None, AtFlags::empty()).expect("asked");
        assert_eq!(bits(&file), 0o755);
        set(0o2745);
        super::fchownat(&opened, "file", None, None, AtFlags::empty()).expect("asked");
        assert_eq!(bits(&file), 0o2745);
        // A directory keeps both.
        let folder = directory.path().join("folder");
        std::fs::create_dir(&folder).expect("made");
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o6755)).expect("set");
        super::fchownat(&opened, "folder", Some(user), Some(group), AtFlags::empty())
            .expect("given");
        assert_eq!(bits(&folder), 0o6755);
        set_user_id();
        // The owner it has, given again, by its name: the bit goes.
        super::fchownat(&opened, "file", Some(user), None, AtFlags::empty()).expect("given");
        assert_eq!(bits(&file), 0o755);
        // Through the link, followed; through an `O_PATH` handle.
        set_user_id();
        super::fchownat(&opened, "link", None, Some(group), AtFlags::empty()).expect("given");
        assert_eq!(bits(&file), 0o755);
        set_user_id();
        let handle =
            super::super::openat(&opened, "file", OFlags::PATH, Mode::empty()).expect("a handle");
        super::fchownat(
            handle.as_fd(),
            "",
            Some(user),
            Some(group),
            AtFlags::EMPTY_PATH,
        )
        .expect("given");
        assert_eq!(bits(&file), 0o755);
        let status = std::fs::metadata(&file).expect("there");
        assert_eq!(
            (status.uid(), status.gid()),
            (user.as_raw(), group.as_raw())
        );
    }

    /// Verifies: REQ-SYSCALL-109. Technique: partition (a link not
    /// followed, by its name). Oracle: specification -- chown(2),
    /// `AT_SYMLINK_NOFOLLOW`: the link itself is given the owner, and its
    /// target, untouched, keeps its set-user-ID bit.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_link_not_followed_is_given_its_owner_and_its_target_is_untouched() {
        let (directory, opened) = laid();
        let file = directory.path().join("file");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o4755)).expect("set");
        let user = crate::process::geteuid();
        super::fchownat(&opened, "link", Some(user), None, AtFlags::SYMLINK_NOFOLLOW)
            .expect("the link given its owner");
        assert_eq!(bits(&file), 0o4755);
        let link = std::fs::symlink_metadata(directory.path().join("link")).expect("there");
        assert_eq!(link.uid(), user.as_raw());
        assert_eq!(
            super::fchownat(&opened, "nothing", Some(user), None, AtFlags::empty()),
            Err(Errno::NOENT)
        );
    }

    /// Verifies: REQ-SYSCALL-109. Technique: boundary (nought, the
    /// largest ID below the one chown(2) reads as "unchanged", and none).
    /// Oracle: specification -- `(uid_t) -1` names no user and `(gid_t) -1`
    /// no group: an ID is given as the number it is, and left by an
    /// `Option`, which alone reaches the kernel as that number.
    #[test]
    fn the_number_that_means_unchanged_is_said_by_none_alone() {
        let (root, largest) = (Uid::from_raw(0), Gid::from_raw(u32::MAX - 1));
        assert_eq!(super::raw_ids(Some(root), Some(largest)), (0, u32::MAX - 1));
        assert_eq!(super::raw_ids(None, None), (u32::MAX, u32::MAX));
        assert_eq!(super::raw_ids(Some(root), None), (0, u32::MAX));
    }
}
