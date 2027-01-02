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
//! It holds two descriptors at most, whatever the depth. Its two other
//! forms: [`open_absolute`], an absolute path opened so from the process's
//! root directory; and a [`Descent`], which keeps the directories on its way
//! down, so that a walk opens each file from the deepest one its path
//! shares -- one `openat(2)` for a file beside the last -- rather than from
//! the directory again (measurement 0538).

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{CWD, Mode, OFlags, PATH_MAX, openat};

/// Why `path` is refused before anything is opened, if it is:
/// [`Errno::NAMETOOLONG`] for [`PATH_MAX`] bytes or more,
/// [`Errno::XDEV`] for a name `..`, and [`Errno::INVAL`] for a name that
/// is empty or `.`.
fn refused(path: &[u8]) -> Option<Errno> {
    if path.len() >= PATH_MAX {
        return Some(Errno::NAMETOOLONG);
    }
    path.split(|byte| *byte == b'/')
        .find_map(|name| match name {
            b".." => Some(Errno::XDEV),
            b"" | b"." => Some(Errno::INVAL),
            _ => None,
        })
}

/// The directory `name` in `parent`, opened only to be searched
/// (`O_PATH | O_DIRECTORY | O_NOFOLLOW`): a name before the last.
fn searched(parent: BorrowedFd<'_>, name: &[u8]) -> Result<OwnedFd, Errno> {
    openat(
        parent,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    )
}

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
    if let Some(errno) = refused(path) {
        return Err(errno);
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
        held = Some(searched(held.as_ref().map_or(root, AsFd::as_fd), name)?);
    }
    let parent: BorrowedFd<'_> = held.as_ref().map_or(root, AsFd::as_fd);
    openat(parent, last, flags | OFlags::NOFOLLOW, mode)
}

/// The file at the absolute `path`, opened as [`open_beneath`] opens a
/// path beneath a directory, from the process's root directory: `/` itself
/// for `/`, opened with `flags` and `O_NOFOLLOW` as any other. For a path a
/// table or the kernel names whole -- a mount's point, where the kernel
/// says a descriptor is -- which no link on the way may lead elsewhere.
///
/// # Errors
///
/// [`Errno::INVAL`] for a path that is not absolute; and as
/// [`open_beneath`]'s for the rest of the path.
pub fn open_absolute(path: &[u8], flags: OFlags, mode: Mode) -> Result<OwnedFd, Errno> {
    let Some(rest) = path.strip_prefix(b"/") else {
        return Err(Errno::INVAL);
    };
    if rest.is_empty() {
        return openat(CWD, c"/", flags | OFlags::NOFOLLOW, mode);
    }
    if let Some(errno) = refused(rest) {
        return Err(errno);
    }
    let root = openat(
        CWD,
        c"/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    open_beneath(&root, rest, flags, mode)
}

/// The directories a [`Descent`] keeps open on its way down, at most: a
/// directory deeper than this is opened name by name from the deepest one
/// kept.
pub const KEPT: usize = 32;

/// A descent beneath a directory, for one thread of a walk: the directories
/// on the way to the last file it opened, each kept open by its name, so
/// that the next file -- most often a sibling or a cousin of the last, as a
/// walk reads a directory's entries together -- is opened from the deepest
/// one its path shares, by the names that differ alone. At most [`KEPT`]
/// are kept, opened only to be searched (`O_PATH`); every name is opened by
/// [`open_beneath`]'s rules, following no link.
///
/// What it gives beyond [`open_beneath`] from the directory each time: one
/// `openat(2)` for a file beside the last rather than one for each name of
/// its path (measurement 0538). What it gives less: a directory kept is the
/// one its name named when it was opened -- a held descriptor no link can
/// be put in place of -- so one renamed out of the tree while it is kept
/// leads the descent on where it went, until the descent leaves its path
/// (as the coordinator ruled acceptable for a walk, 2026-12-29). `D` is the
/// directory's descriptor, owned or borrowed.
#[derive(Debug)]
pub struct Descent<D> {
    /// The directory it descends beneath.
    directory: D,
    /// The directories on the way to the last file opened, from the
    /// directory's first: each name, and the directory opened by it.
    kept: Vec<(Vec<u8>, OwnedFd)>,
}

impl<D: AsFd> Descent<D> {
    /// A descent beneath `directory`, nothing kept yet.
    #[must_use]
    pub const fn new(directory: D) -> Self {
        Self {
            directory,
            kept: Vec::new(),
        }
    }

    /// The directory it descends beneath.
    #[must_use]
    pub fn directory(&self) -> BorrowedFd<'_> {
        self.directory.as_fd()
    }

    /// The file at `path` beneath the directory, as [`open_beneath`] opens
    /// it and with its errors, opened from the deepest directory kept that
    /// its path shares; the directories on its way kept in place of those
    /// it left.
    ///
    /// # Errors
    ///
    /// As [`open_beneath`]'s.
    pub fn opened(&mut self, path: &[u8], flags: OFlags, mode: Mode) -> Result<OwnedFd, Errno> {
        if let Some(errno) = refused(path) {
            return Err(errno);
        }
        let mut names = path.split(|byte| *byte == b'/');
        let last = names.next_back().unwrap_or_default();
        let before: Vec<&[u8]> = names.collect();
        let shared = self
            .kept
            .iter()
            .zip(&before)
            .take_while(|((kept, _), name)| kept.as_slice() == **name)
            .count();
        self.kept.truncate(shared);
        let mut beyond: Option<OwnedFd> = None;
        for name in before.iter().skip(shared) {
            let opened = searched(self.deepest(beyond.as_ref()), name)?;
            if beyond.is_none() && self.kept.len() < KEPT {
                self.kept.push((name.to_vec(), opened));
            } else {
                beyond = Some(opened);
            }
        }
        openat(
            self.deepest(beyond.as_ref()),
            last,
            flags | OFlags::NOFOLLOW,
            mode,
        )
    }

    /// The deepest directory open: `beyond` those kept where there is one,
    /// else the last kept, else the directory itself.
    fn deepest<'a>(&'a self, beyond: Option<&'a OwnedFd>) -> BorrowedFd<'a> {
        beyond
            .or_else(|| self.kept.last().map(|(_, kept)| kept))
            .map_or_else(|| self.directory.as_fd(), AsFd::as_fd)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Read as _;
    use std::os::fd::{AsRawFd as _, OwnedFd};
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use atomos_syscall_process::Errno;

    use super::{Descent, KEPT, open_absolute, open_beneath};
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

    /// The device and inode of `file`: which file it is.
    fn identity(file: &OwnedFd) -> (u64, u64) {
        let status = fstat(file).expect("its status");
        (status.st_dev, status.st_ino)
    }

    /// The four ways of the opener, each opening `path` beneath `root`
    /// (the directory at `absolute`) as a file to read: by
    /// [`open_beneath`], by [`open_absolute`] from `absolute`, by a descent
    /// new each time, and by one descent kept across the calls.
    struct Ways {
        /// The directory the paths are beneath.
        root: OwnedFd,
        /// Its absolute path, reached through no link.
        absolute: Vec<u8>,
        /// The descent kept across the calls.
        kept: Descent<OwnedFd>,
    }

    impl Ways {
        /// The ways beneath the directory at `path`, which holds no link.
        fn of(path: &Path) -> Self {
            let absolute = fs::canonicalize(path).expect("its absolute path");
            Self {
                root: directory_opened(&absolute),
                absolute: absolute.into_os_string().into_encoded_bytes(),
                kept: Descent::new(directory_opened(path)),
            }
        }

        /// `path` opened with `flags` each of the four ways, each way's
        /// answer told by `told`, named.
        fn answers<T>(
            &mut self,
            path: &[u8],
            flags: OFlags,
            told: impl Fn(Result<OwnedFd, Errno>) -> T,
        ) -> [(&'static str, T); 4] {
            let whole = [&self.absolute[..], b"/", path].concat();
            [
                (
                    "open_beneath",
                    told(open_beneath(&self.root, path, flags, Mode::empty())),
                ),
                (
                    "open_absolute",
                    told(open_absolute(&whole, flags, Mode::empty())),
                ),
                (
                    "a new descent",
                    told(Descent::new(&self.root).opened(path, flags, Mode::empty())),
                ),
                (
                    "a kept descent",
                    told(self.kept.opened(path, flags, Mode::empty())),
                ),
            ]
        }
    }

    /// Verifies: R18.2. Technique: partition. Oracle: specification.
    ///
    /// A link planted at any depth of a path is never followed, by any way
    /// of the opener: the directory at each depth of `a/b/c/file` in turn
    /// taken away and a link to a copy of it outside put at its name -- a
    /// kept descent having opened the file before, so that it keeps the
    /// directories above -- and the file opened. Inputs: boundary values of
    /// the depth, 0 to 3 (3 is the file itself). Judged by: open(2)'s
    /// `O_NOFOLLOW` and `O_DIRECTORY` (`ENOTDIR` for a link before the last,
    /// `ELOOP` for one last); a kept descent, whose held directories no link
    /// can take the place of, opens the file inside from those it holds and
    /// never the copy outside.
    #[test]
    fn a_link_planted_at_any_depth_is_never_followed() {
        let scratch = tempfile::tempdir().expect("a scratch");
        let inside = scratch.path().join("tree");
        let outside = scratch.path().join("outside");
        let names = ["a", "b", "c", "file"];
        for depth in 0..names.len() {
            fs::create_dir_all(inside.join("a/b/c")).expect("a tree");
            fs::write(inside.join("a/b/c/file"), b"inside").expect("a file");
            fs::create_dir_all(outside.join("a/b/c")).expect("outside");
            fs::write(outside.join("a/b/c/file"), b"outside").expect("a file outside");
            let mut ways = Ways::of(&inside);
            let read = |opened: Result<OwnedFd, Errno>| {
                opened.map(|file| {
                    let mut text = String::new();
                    fs::File::from(file)
                        .read_to_string(&mut text)
                        .expect("read");
                    text
                })
            };
            for (way, answer) in ways.answers(b"a/b/c/file", OFlags::RDONLY, read) {
                assert_eq!(answer.as_deref(), Ok("inside"), "{way}, before");
            }
            let planted: std::path::PathBuf = names[..=depth].iter().collect();
            let at = inside.join(&planted);
            if depth + 1 == names.len() {
                fs::remove_file(&at).expect("the file taken away");
            } else {
                fs::remove_dir_all(&at).expect("the directory taken away");
            }
            std::os::unix::fs::symlink(outside.join(&planted), &at).expect("a link planted");
            let refused = if depth + 1 == names.len() {
                Errno::LOOP
            } else {
                Errno::NOTDIR
            };
            for (way, answer) in ways.answers(b"a/b/c/file", OFlags::RDONLY, read) {
                match (way, depth) {
                    // The kept descent holds a, b and c: the link at their
                    // names is never looked up, and the file it reaches
                    // is the one beneath what it holds -- gone with the
                    // directory taken away, never the copy outside.
                    ("a kept descent", 0..=2) => {
                        assert_eq!(answer, Err(Errno::NOENT), "{way}, depth {depth}");
                    }
                    _ => assert_eq!(answer, Err(refused), "{way}, depth {depth}"),
                }
            }
            fs::remove_dir_all(&inside).expect("the tree taken away");
            fs::remove_dir_all(&outside).expect("outside taken away");
        }
    }

    /// Ends the swaps of
    /// [`an_ancestor_exchanged_during_the_call_leads_nowhere_outside`] as
    /// it is dropped.
    struct Ending<'a>(&'a std::sync::atomic::AtomicBool);

    impl Drop for Ending<'_> {
        fn drop(&mut self) {
            // Ordering: Relaxed -- a flag alone, guarding no other memory;
            // the scope's join orders the rest.
            self.0.store(false, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Verifies: R18.2. Technique: fault-injection. Oracle: invariant.
    ///
    /// An ancestor exchanged for a link while the opener walks: a thread of
    /// the test's own swaps the directory `a` and a link to a directory
    /// outside by `RENAME_EXCHANGE`, again and again, while the file beneath
    /// is opened each way. Inputs: 2,000 openings of each way against the
    /// swaps, started once the first swap is made. Judged by: every file
    /// opened is the one inside, by its device and inode -- never the one
    /// outside -- and every refusal is a link's (`ENOTDIR`) or a name not
    /// there at that moment (`ENOENT`).
    #[test]
    fn an_ancestor_exchanged_during_the_call_leads_nowhere_outside() {
        let scratch = tempfile::tempdir().expect("a scratch");
        let inside = scratch.path().join("tree");
        let outside = scratch.path().join("outside");
        fs::create_dir_all(inside.join("a/b")).expect("a tree");
        fs::write(inside.join("a/b/file"), b"inside").expect("a file");
        fs::create_dir_all(outside.join("b")).expect("outside");
        fs::write(outside.join("b/file"), b"outside").expect("a file outside");
        std::os::unix::fs::symlink(&outside, inside.join("x")).expect("a link");
        let mut ways = Ways::of(&inside);
        let within = identity(
            &open_beneath(&ways.root, b"a/b/file", OFlags::RDONLY, Mode::empty())
                .expect("the file inside"),
        );
        let swapping = std::sync::atomic::AtomicBool::new(true);
        let exchanges = std::sync::atomic::AtomicU64::new(0);
        let (one, other) = (inside.join("a"), inside.join("x"));
        std::thread::scope(|scope| {
            let swapper = scope.spawn(|| {
                // Ordering: Relaxed -- a flag alone, guarding no other
                // memory; the scope's join orders the rest.
                while swapping.load(std::sync::atomic::Ordering::Relaxed) {
                    atomos_syscall_process::replacement::exchanged(
                        atomos_syscall_process::replacement::Name::path(&one),
                        atomos_syscall_process::replacement::Name::path(&other),
                    )
                    .expect("exchanged");
                    // Ordering: Relaxed -- a count alone, guarding no other
                    // memory.
                    exchanges.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            });
            // The swaps end however the openings end, a failed assertion's
            // unwinding among them, so that the scope's join is reached.
            let ending = Ending(&swapping);
            // The openings start once the swaps have, however late the
            // swapper is first run, within the time a thread answers in.
            let deadline =
                std::time::Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
            // Ordering: Relaxed -- a count alone, guarding no other memory.
            while exchanges.load(std::sync::atomic::Ordering::Relaxed) == 0
                && std::time::Instant::now() < deadline
            {
                std::thread::yield_now();
            }
            let mut opened = 0_u32;
            for _ in 0..2_000 {
                for (way, answer) in ways.answers(b"a/b/file", OFlags::RDONLY, |answer| {
                    answer.map(|file| identity(&file))
                }) {
                    match answer {
                        Ok(file) => {
                            assert_eq!(file, within, "{way} opened a file outside");
                            opened += 1;
                        }
                        Err(errno) => assert!(
                            matches!(errno, Errno::NOTDIR | Errno::NOENT),
                            "{way}: {errno:?}"
                        ),
                    }
                }
            }
            drop(ending);
            swapper.join().expect("the swapper");
            // Ordering: Relaxed -- read after the join, which orders it.
            let swaps = exchanges.load(std::sync::atomic::Ordering::Relaxed);
            assert!(swaps > 0, "nothing swapped");
            assert!(opened > 0, "nothing opened against the swaps");
        });
    }

    /// Verifies: R18.2. Technique: partition. Oracle: specification.
    ///
    /// An absolute path is opened from the process's root directory, as
    /// beneath a directory: `/` itself; the test's tree by its path; a path
    /// that is not absolute, or leaves a directory, refused before anything
    /// is opened. Inputs: equivalence partitioning -- `/`, a directory and a
    /// file by their absolute paths, a relative path, an empty one, `..`
    /// and `.` within, a link on the way. Judged by: the files reached, by
    /// device and inode, against `stat(2)` of their paths; and
    /// [`open_beneath`]'s refusals.
    #[test]
    fn an_absolute_path_is_opened_from_the_root_through_no_link() {
        let tree = tempfile::tempdir().expect("a tree");
        let absolute = fs::canonicalize(tree.path()).expect("its absolute path");
        fs::create_dir(absolute.join("inner")).expect("a directory");
        fs::write(absolute.join("inner/file"), b"").expect("a file");
        std::os::unix::fs::symlink("inner", absolute.join("link")).expect("a link");
        let of = |path: &Path| {
            let status = fs::symlink_metadata(path).expect("its status");
            (
                std::os::unix::fs::MetadataExt::dev(&status),
                std::os::unix::fs::MetadataExt::ino(&status),
            )
        };
        let path = |rest: &str| [absolute.as_os_str().as_encoded_bytes(), rest.as_bytes()].concat();
        let opened = |bytes: &[u8], flags| open_absolute(bytes, flags, Mode::empty());
        assert_eq!(
            opened(b"/", OFlags::PATH | OFlags::DIRECTORY).map(|file| identity(&file)),
            Ok(of(Path::new("/")))
        );
        assert_eq!(
            opened(&path(""), OFlags::RDONLY | OFlags::DIRECTORY).map(|file| identity(&file)),
            Ok(of(&absolute))
        );
        assert_eq!(
            opened(&path("/inner/file"), OFlags::RDONLY).map(|file| identity(&file)),
            Ok(of(&absolute.join("inner/file")))
        );
        assert_eq!(
            opened(&path("/link/file"), OFlags::RDONLY).map(drop),
            Err(Errno::NOTDIR)
        );
        assert_eq!(
            opened(&path("/inner/../inner"), OFlags::PATH).map(drop),
            Err(Errno::XDEV)
        );
        for refused in [&b"inner/file"[..], b"", b"//", b"/./x"] {
            assert_eq!(
                opened(refused, OFlags::PATH).map(drop),
                Err(Errno::INVAL),
                "{refused:?}"
            );
        }
    }

    /// Verifies: R18.2. Technique: state-transition. Oracle: observation.
    ///
    /// A descent opens what [`open_beneath`] opens and refuses what it
    /// refuses, from whatever it kept before: paths in the order a walk
    /// asks them -- down, a sibling, a cousin, back up, a file last, a link
    /// last as itself (`O_PATH`) -- and refused paths between, which keep
    /// nothing wrong; then a path deeper than it keeps. Inputs: one
    /// sequence of paths through one descent, and a tree 40 deep. Judged
    /// by: the file each way opened, by device and inode; the same error
    /// numbers; at most [`KEPT`] directories kept.
    #[test]
    fn a_descent_opens_what_the_opener_opens_from_what_it_kept() {
        let tree = tempfile::tempdir().expect("a tree");
        fs::create_dir_all(tree.path().join("a/b/c")).expect("a tree");
        fs::create_dir_all(tree.path().join("a/d/e")).expect("a tree");
        fs::write(tree.path().join("a/b/c/file"), b"").expect("a file");
        std::os::unix::fs::symlink("c", tree.path().join("a/b/link")).expect("a link");
        let root = directory_opened(tree.path());
        let mut descent = Descent::new(&root);
        let directory = OFlags::RDONLY | OFlags::DIRECTORY;
        for (path, flags) in [
            (&b"a/b/c"[..], directory),
            (b"a/b/c/file", OFlags::RDONLY),
            (b"a/b", directory),
            (b"a/d/e", directory),
            (b"a/../a", directory),
            (b"a/b/link", OFlags::PATH),
            (b"a/b/link/file", OFlags::RDONLY),
            (b"a//b", directory),
            (b"a/none/c", directory),
            (b"a/b/c/file/x", OFlags::RDONLY),
            (b"a", directory),
            (b"a/d", directory),
        ] {
            assert_eq!(
                descent
                    .opened(path, flags, Mode::empty())
                    .map(|file| identity(&file)),
                open_beneath(&root, path, flags, Mode::empty()).map(|file| identity(&file)),
                "{}",
                String::from_utf8_lossy(path)
            );
            assert!(descent.kept.len() <= KEPT);
        }
        assert_eq!(descent.directory().as_raw_fd(), root.as_raw_fd());
        let deep: std::path::PathBuf = std::iter::repeat_n("d", 40).collect();
        fs::create_dir_all(tree.path().join(&deep)).expect("a deep tree");
        let deep = deep.into_os_string().into_encoded_bytes();
        let mut descent = Descent::new(&root);
        assert_eq!(
            descent
                .opened(&deep, directory, Mode::empty())
                .map(|file| identity(&file)),
            open_beneath(&root, &deep, directory, Mode::empty()).map(|file| identity(&file))
        );
        assert_eq!(descent.kept.len(), KEPT);
        assert_eq!(
            descent
                .opened("d/".repeat(2_048).as_bytes(), directory, Mode::empty())
                .map(drop),
            Err(Errno::NAMETOOLONG)
        );
    }
}
