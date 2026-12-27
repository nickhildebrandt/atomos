// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A file opened beneath a directory by its path, name by name, following
//! no symbolic link: the one way atomos opens beneath a directory where a
//! unit's filter may refuse `openat2(2)`.
//!
//! systemd's `RestrictSUIDSGID=`, which every unit's baseline holds, cannot
//! read the flags `openat2` holds in a struct, so its seccomp rule answers
//! the call `ENOSYS` as a whole (systemd.exec(5)). [`open_beneath`] asks
//! `openat(2)` alone, which that rule reads: each name of the path from the
//! directory the name before it opened, held until the next is open, with
//! `O_NOFOLLOW` -- a link is never followed, wherever it lies on the path --
//! and the names before the last with `O_PATH | O_DIRECTORY`, opened only
//! to be searched, as the kernel's own resolution of a path searches them.
//! A name that is empty, `.` or `..` is refused before anything is opened,
//! so every step goes one directory down; the path is held to
//! [`PATH_MAX`], as the kernel holds every path it resolves.
//!
//! What it gives, against `openat2`'s `RESOLVE_BENEATH |
//! RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` on a path without `..`: a
//! chain of lookups each one directory down from the directory, each name
//! looked up in the directory the name before it was at that moment, none
//! through a link, a magic link of `/proc` least of all. What it does not:
//! `openat2` checks once more as it ends that the file it reached still lies
//! beneath the directory (the kernel's `complete_walk`), so a directory on
//! the path renamed out of the tree during the call is refused there; here
//! the file is reached by its parent, wherever that lies by then. Only one
//! who may rename within the tree and write outside it on the same file
//! system can do so, and a caller that must hold its file to a place judges
//! the file it reached (its device and inode, or its mount) as it would
//! after `openat2`. Mounts are crossed as `openat2` without
//! `RESOLVE_NO_XDEV` crosses them; a caller held to some mounts judges the
//! file's mount.
//!
//! It holds two descriptors at most, whatever the depth.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{Mode, OFlags, PATH_MAX, openat};

/// The file at `path` beneath `directory`, its names parted by `/`, opened
/// with `flags` and `mode`, `O_NOFOLLOW` added: name by name, each from
/// the directory the name before it opened (`O_PATH | O_DIRECTORY`),
/// following no link.
///
/// # Errors
///
/// [`Errno::XDEV`] for a path that would leave the directory (a name
/// `..`); [`Errno::INVAL`] for a name that is empty or `.` -- an absolute
/// path among them -- or holds a NUL; [`Errno::NAMETOOLONG`] for a path of
/// [`PATH_MAX`] bytes or more; and what the kernel answered:
/// [`Errno::NOTDIR`] for a name before the last that is a link or no
/// directory, and for a last one that is a link where `flags` hold
/// `O_DIRECTORY`; [`Errno::LOOP`] for a last one that is a link otherwise,
/// but where `flags` hold `O_PATH`, which opens the link itself;
/// [`Errno::NOENT`] for a name that is not there.
pub fn open_beneath(
    directory: impl AsFd,
    path: &[u8],
    flags: OFlags,
    mode: Mode,
) -> Result<OwnedFd, Errno> {
    if path.len() >= PATH_MAX {
        return Err(Errno::NAMETOOLONG);
    }
    for name in path.split(|byte| *byte == b'/') {
        match name {
            b".." => return Err(Errno::XDEV),
            b"" | b"." => return Err(Errno::INVAL),
            _ => {}
        }
    }
    let root = directory.as_fd();
    let mut parts = path.rsplitn(2, |byte| *byte == b'/');
    let last = parts.next().unwrap_or_default();
    let mut held: Option<OwnedFd> = None;
    for name in parts
        .next()
        .into_iter()
        .flat_map(|before| before.split(|byte| *byte == b'/'))
    {
        let parent: BorrowedFd<'_> = held.as_ref().map_or(root, AsFd::as_fd);
        held = Some(openat(
            parent,
            name,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )?);
    }
    let parent: BorrowedFd<'_> = held.as_ref().map_or(root, AsFd::as_fd);
    openat(parent, last, flags | OFlags::NOFOLLOW, mode)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Read as _;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use atomos_syscall_process::Errno;

    use super::open_beneath;
    use crate::fs::{FileType, Mode, OFlags, PATH_MAX, fstat, mkdirat, openat};

    /// The directory at `path`, opened to be read: where a test's tree
    /// begins.
    fn directory_opened(path: &Path) -> OwnedFd {
        OwnedFd::from(fs::File::open(path).expect("a directory opened"))
    }

    /// The kind of file `file` is.
    fn kind_opened(file: &OwnedFd) -> FileType {
        FileType::from_raw_mode(fstat(file).expect("its status").st_mode)
    }

    /// Verifies: R18.2. Technique: partition. Oracle: specification.
    ///
    /// A file beneath the directory is reached name by name, never through a
    /// link and never above the directory. Inputs: equivalence partitioning
    /// -- a directory one and two names down, a file opened to be read, `..`
    /// alone and inside a path, a link last and in the middle (to a directory
    /// and to a file, as a directory, as a file and as a path), a file in
    /// the middle, a name not there, an empty name (an absolute path among
    /// them), `.`, a NUL. Judged by: open(2)'s `O_NOFOLLOW` (`ELOOP` for a
    /// link last; `O_PATH` opens the link), `O_DIRECTORY` (`ENOTDIR`), and the
    /// names refused before any call.
    #[test]
    fn a_path_through_a_link_or_above_the_directory_is_refused() {
        let tree = tempfile::tempdir().expect("a tree");
        fs::create_dir_all(tree.path().join("plain/inner")).expect("a directory");
        fs::write(tree.path().join("plain/inner/file"), b"read").expect("a file");
        std::os::unix::fs::symlink("plain", tree.path().join("link")).expect("a link");
        std::os::unix::fs::symlink("inner/file", tree.path().join("plain/to-file"))
            .expect("a link");
        let root = directory_opened(tree.path());
        let directory = OFlags::RDONLY | OFlags::DIRECTORY;
        let beneath = |path: &[u8], flags| open_beneath(&root, path, flags, Mode::empty());
        assert_eq!(
            beneath(b"plain", directory).map(|file| kind_opened(&file)),
            Ok(FileType::Directory)
        );
        assert_eq!(
            beneath(b"plain/inner", directory).map(|file| kind_opened(&file)),
            Ok(FileType::Directory)
        );
        let mut read = String::new();
        fs::File::from(beneath(b"plain/inner/file", OFlags::RDONLY).expect("a file"))
            .read_to_string(&mut read)
            .expect("read");
        assert_eq!(read, "read");
        assert_eq!(beneath(b"..", directory).map(drop), Err(Errno::XDEV));
        assert_eq!(
            beneath(b"plain/../plain", directory).map(drop),
            Err(Errno::XDEV)
        );
        assert_eq!(beneath(b"link", directory).map(drop), Err(Errno::NOTDIR));
        assert_eq!(
            beneath(b"link/inner", directory).map(drop),
            Err(Errno::NOTDIR)
        );
        assert_eq!(
            beneath(b"plain/to-file", OFlags::RDONLY).map(drop),
            Err(Errno::LOOP)
        );
        assert_eq!(
            beneath(b"plain/to-file", OFlags::PATH).map(|file| kind_opened(&file)),
            Ok(FileType::Symlink),
            "O_PATH opens the link itself, and follows it nowhere"
        );
        assert_eq!(
            beneath(b"plain/inner/file/x", OFlags::RDONLY).map(drop),
            Err(Errno::NOTDIR)
        );
        assert_eq!(
            beneath(b"plain/none", directory).map(drop),
            Err(Errno::NOENT)
        );
        for unnamed in [
            &b""[..],
            b"plain//inner",
            b"plain/",
            b"/plain",
            b"./plain",
            b"plain/.",
        ] {
            assert_eq!(
                beneath(unnamed, directory).map(drop),
                Err(Errno::INVAL),
                "{unnamed:?}"
            );
        }
        assert_eq!(beneath(b"pla\0in", directory).map(drop), Err(Errno::INVAL));
        assert_eq!(
            beneath(b"plain/in\0ner", directory).map(drop),
            Err(Errno::INVAL)
        );
    }

    /// Verifies: R18.2. Technique: partition. Oracle: specification.
    ///
    /// A magic link of `/proc` is a link like any other: never followed.
    /// Inputs: `/proc` as the directory, the test's own process's directory
    /// by its number, reached, and its `cwd` -- a magic link to a directory
    /// -- last and in the middle. Judged by: proc(5)'s magic links are
    /// symbolic links, which `O_NOFOLLOW` opens nothing through.
    #[test]
    fn a_magic_link_is_never_followed() {
        let proc = OwnedFd::from(fs::File::open("/proc").expect("/proc"));
        let directory = OFlags::RDONLY | OFlags::DIRECTORY;
        let own = std::process::id().to_string();
        assert_eq!(
            open_beneath(&proc, own.as_bytes(), directory, Mode::empty())
                .map(|file| kind_opened(&file)),
            Ok(FileType::Directory)
        );
        for through in [format!("{own}/cwd"), format!("{own}/cwd/x")] {
            assert_eq!(
                open_beneath(&proc, through.as_bytes(), directory, Mode::empty()).map(drop),
                Err(Errno::NOTDIR),
                "{through}"
            );
        }
    }

    /// Verifies: R18.2. Technique: boundary. Oracle: specification.
    ///
    /// A path is held to `PATH_MAX`, as the kernel holds every path it
    /// resolves; within it, any depth is reached. Inputs: boundary values of
    /// the path's length -- `PATH_MAX - 1` bytes, reached; `PATH_MAX`,
    /// refused. Judged by: `path_resolution(7)`'s `ENAMETOOLONG`, and the
    /// directory at the deepest name opened.
    #[test]
    fn a_path_is_held_to_the_longest_the_kernel_resolves() {
        let tree = tempfile::tempdir().expect("a tree");
        // 16 names of 240 bytes, 3,855 bytes with the slashes between, and
        // one name more: laid name by name, as no path of that length beside
        // the tree's own can be made whole.
        let name = "n".repeat(240);
        let mut held = directory_opened(tree.path());
        for _ in 0..16 {
            mkdirat(&held, name.as_str(), Mode::from_bits_truncate(0o700)).expect("a directory");
            held = openat(&held, name.as_str(), OFlags::PATH, Mode::empty()).expect("opened");
        }
        let last = "l".repeat(239);
        mkdirat(&held, last.as_str(), Mode::from_bits_truncate(0o700)).expect("the deepest");
        let deepest = vec![name; 16].join("/");
        let root = directory_opened(tree.path());
        let directory = OFlags::RDONLY | OFlags::DIRECTORY;
        let longest = format!("{deepest}/{last}");
        assert_eq!(longest.len(), PATH_MAX - 1);
        open_beneath(&root, longest.as_bytes(), directory, Mode::empty()).expect("within PATH_MAX");
        let longer = format!("{longest}l");
        assert_eq!(longer.len(), PATH_MAX);
        assert_eq!(
            open_beneath(&root, longer.as_bytes(), directory, Mode::empty()).map(drop),
            Err(Errno::NAMETOOLONG)
        );
    }

    /// Verifies: R18.2. Technique: partition. Oracle: specification.
    ///
    /// The names before the last are searched, not read: a directory that
    /// may be searched and not read (`--x`) is passed through, as the
    /// kernel's resolution of a whole path passes through it; one that may
    /// be neither stops the path. Inputs: equivalence partitioning over the
    /// middle directory's mode -- `--x`, `---`. Judged by:
    /// `path_resolution(7)`, search permission on each directory of the path,
    /// read on none but the last opened to be read.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_directory_that_may_only_be_searched_is_passed_through() {
        let tree = tempfile::tempdir().expect("a tree");
        fs::create_dir_all(tree.path().join("passed/inner")).expect("a directory");
        let middle = tree.path().join("passed");
        let root = directory_opened(tree.path());
        let directory = OFlags::RDONLY | OFlags::DIRECTORY;
        fs::set_permissions(&middle, fs::Permissions::from_mode(0o100)).expect("--x");
        let searched = open_beneath(&root, b"passed/inner", directory, Mode::empty()).map(drop);
        fs::set_permissions(&middle, fs::Permissions::from_mode(0o000)).expect("---");
        let closed = open_beneath(&root, b"passed/inner", directory, Mode::empty()).map(drop);
        fs::set_permissions(&middle, fs::Permissions::from_mode(0o700)).expect("rwx");
        assert_eq!(searched, Ok(()));
        assert_eq!(closed, Err(Errno::ACCESS));
    }
}
