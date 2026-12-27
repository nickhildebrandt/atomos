// SPDX-License-Identifier: Apache-2.0

//! The warden: what takes a sandbox's tree away, whoever of the sandbox's ids
//! owns what is in it, once the build that made it is gone -- whether the
//! build let it go or was killed.
//!
//! The tree a sandbox keeps from run to run holds files of the subordinate
//! ids its namespace maps (decision 0055), and outside a namespace that maps
//! them the person building cannot remove those. A build that dropped its
//! sandbox removed the tree from inside one; a build that was killed -- a
//! stopped gate, a `timeout`, Ctrl-C -- removed nothing, and left a tree in
//! the cache, or in a test's directory, that no later run of the same user
//! could take away without entering a namespace of its own.
//!
//! So a sandbox's first run starts a **warden**: this binary again, in a user
//! namespace of its own given the sandbox's ids, which waits on the end of a
//! pipe only the build holds. When that pipe ends -- the build closes it as
//! the sandbox is dropped, or the kernel closes it as the build ends,
//! however it ends -- the warden takes the sandbox's directory away and ends
//! itself. A stop of the whole process group, which a terminal's Ctrl-C and
//! `timeout(1)` send, does not end it with the build: it notes those signals
//! rather than ending on them, and is gone once its one job is done.
//!
//! The same process, let go at once, is the one way a tree only a namespace
//! can remove is removed ([`take_away`]): a sandbox's tree written anew, a
//! killed build's directory the next build finds, and -- through this binary
//! started as `__sandbox <path> take-away` ([`TAKE_AWAY`]) -- a test's
//! directory an earlier run left (`atomos-testkit`'s workspaces).
//!
//! ```text
//!   the build                          the warden
//!   ---------                          ----------
//!   start it, its pipes  ──────────▶   notes SIGINT, SIGTERM, SIGHUP
//!                                      unshare(user)
//!   wait                    ◀───────   "u": a namespace of its own
//!   newuidmap, newgidmap
//!   "g"  ──────────────────────────▶   waits for its standard input to end
//!   ... the build runs ...
//!   dropped, or killed: the pipe ends ▶ removes the directory, never
//!                                      through a link, and ends
//! ```

use std::ffi::{CString, OsStr};
use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use atomos_syscall::fs::{AtFlags, DirEntry, FileType, Mode, OFlags, ResolveFlags};
use atomos_syscall::malformed::Unreadable;

use super::{Error, OrUnavailable as _};

/// The word after the warded directory on the inside's command line that
/// makes it the warden rather than a part of a run ([`super::inside`]).
pub(super) const WARD: &str = "ward";

/// The word after a path on the inside's command line that has this binary
/// take the path away ([`taken_away_here`]): what a test's harness, which
/// links no sandbox, asks the program that made a test's directory for.
pub(super) const TAKE_AWAY: &str = "take-away";

/// What ends the build without ending the warden: a terminal's interrupt and
/// hang-up, and the termination `timeout(1)` and a service manager send --
/// each sent to every process of a group, the warden's included.
const OUTLIVED: [atomos_syscall_process::process::Signal; 3] = [
    atomos_syscall_process::process::Signal::INT,
    atomos_syscall_process::process::Signal::TERM,
    atomos_syscall_process::process::Signal::HUP,
];

/// `path` taken away whole, whichever of the sandbox's ids own what is in
/// it: at once where this process may, and otherwise by a warden of it --
/// `helper` started under `name` with `sentinel` -- let go as soon as it has
/// its ids.
///
/// What a build that was killed with its warden leaves -- a tree of files of
/// the subordinate ids in a sandbox's directory, or in a test's -- is taken
/// away so. A path that is not there is taken away already, and a link is
/// taken away itself, never followed.
///
/// # Errors
///
/// [`Error::Io`] for what could not be taken away even in the namespace,
/// and what [`super::Warden::start`] answers where the namespace was needed and
/// could not be had.
pub(super) fn take_away(
    path: &Path,
    helper: &Path,
    name: &OsStr,
    sentinel: &OsStr,
) -> Result<(), Error> {
    match removed(path) {
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            super::Warden::start(helper, name, sentinel, path)?.end()
        }
        removal => removal.map_err(|source| Error::Io {
            path: path.display().to_string(),
            source,
        }),
    }
}

/// How many times a removal is made over a tree that something made a name
/// in while it was removed ([`removed`]).
const PASSES: usize = 4;

/// `path` taken away, by whoever this process is, on every core: the one way
/// a sandbox's tree is removed -- dropped with its build, or killed with it.
///
/// Through descriptors, never through a link. `path` itself, a link, is
/// removed itself. Under it, each directory is opened beneath the tree's own
/// descriptor, with no link and no mount anywhere on the way ([`beneath`]),
/// and what is in it removed through that descriptor: a link a program put
/// where a directory was is a name removed, never a way out of the tree.
/// Level by level, each level's directories on every core
/// ([`emptied_but_directories`]), and then the directories themselves,
/// deepest first ([`directories_removed`]) -- a tree is tens of thousands of
/// names, and taking them away one after another took four to five times as
/// long ([measurement 0206]).
///
/// What another process took away or changed meanwhile is left to it
/// ([`unless_changed`]): a killed build's warden and the next build may take
/// one directory away at once. A path not there is taken away already; only
/// `path` itself, its parent and the tree's root can be found not there --
/// anything under the root gone meanwhile is left as it is -- so a removal
/// that met another never says it is done while something is left. And a pass is made again where a directory was
/// not empty when its turn came: the kernel closes a killed build's pipe to
/// its warden before it sends the sandbox's parts their death signal, so a
/// program of the run may still make or change a name for a moment while the
/// warden removes. [`PASSES`] passes, each after the last ended, never a while
/// waited.
///
/// [measurement 0206]: ../../../../docs/measurements/0206-the-tree-taken-away-through-descriptors.md
fn removed(path: &Path) -> Result<(), std::io::Error> {
    again(PASSES, || match removed_once(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        removal => removal,
    })
}

/// One pass of [`removed`] over `path`.
fn removed_once(path: &Path) -> Result<(), std::io::Error> {
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let above = atomos_syscall::fs::open(
        path.parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
        OFlags::PATH | OFlags::DIRECTORY,
        Mode::empty(),
    )?;
    let itself = atomos_syscall::fs::statat(&above, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(itself.st_mode) == FileType::Symlink {
        return Ok(atomos_syscall::fs::unlinkat(
            &above,
            name,
            AtFlags::empty(),
        )?);
    }
    let root = atomos_syscall::fs::openat(&above, name, OPENED | OFlags::NOFOLLOW, Mode::empty())?;

    // Every directory's files away, a level at a time, and the names of the
    // directories in each kept for the way back up.
    let mut levels = Vec::new();
    let mut level = vec![PathBuf::from(".")];
    while !level.is_empty() {
        let emptied = super::tree::on_every_core(&level, |directory| {
            emptied_but_directories(&root, directory)
        })
        .into_iter()
        .collect::<std::io::Result<Vec<_>>>()?;
        let mut here: Vec<_> = level.into_iter().zip(emptied).collect();
        level = here
            .iter()
            .flat_map(|(directory, inner)| {
                inner
                    .iter()
                    .map(|name| directory.join(OsStr::from_bytes(name.to_bytes())))
            })
            .collect();
        here.retain(|(_, inner)| !inner.is_empty());
        levels.push(here);
    }
    for level in levels.iter().rev() {
        super::tree::on_every_core(level, |(directory, inner)| {
            directories_removed(&root, directory, inner)
        })
        .into_iter()
        .collect::<std::io::Result<()>>()?;
    }
    drop(root);
    Ok(atomos_syscall::fs::unlinkat(
        &above,
        name,
        AtFlags::REMOVEDIR,
    )?)
}

/// How each directory of a tree is opened: to be read, never into a program.
const OPENED: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::empty());

/// How each directory beneath a tree's root is reached: through no link and
/// no `..` out of it, and across no mount -- a file system mounted in the
/// tree, a bind mount of somebody's directory a killed test left, is
/// refused, never emptied.
const RESOLVED: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);

/// The directory `directory` names beneath `root`, opened as [`RESOLVED`]
/// says: none where it is gone or no directory any longer
/// ([`unless_changed`]). A path longer than the kernel takes at once -- a
/// tree a program made deeper than 4096 bytes of names -- is walked a name
/// at a time ([`walked`]).
fn beneath(root: &OwnedFd, directory: &Path) -> Result<Option<OwnedFd>, std::io::Error> {
    match atomos_syscall::fs::openat2(
        root,
        directory,
        OPENED | OFlags::NOFOLLOW,
        Mode::empty(),
        RESOLVED,
    ) {
        Err(atomos_syscall_process::Errno::NAMETOOLONG) => walked(root, directory),
        opened => unless_changed(opened),
    }
}

/// The directory `directory` names beneath `root`, opened a name at a time,
/// each beneath the last as [`RESOLVED`] says: holding two descriptors at
/// most, however deep it is.
fn walked(root: &OwnedFd, directory: &Path) -> Result<Option<OwnedFd>, std::io::Error> {
    let mut here = atomos_syscall::fs::openat(root, c".", OPENED, Mode::empty())?;
    for name in directory.iter().filter(|name| *name != ".") {
        let Some(next) = unless_changed(atomos_syscall::fs::openat2(
            &here,
            name,
            OPENED | OFlags::NOFOLLOW,
            Mode::empty(),
            RESOLVED,
        ))?
        else {
            return Ok(None);
        };
        here = next;
    }
    Ok(Some(here))
}

/// Everything in `directory`, beneath `root`, taken away but its
/// directories: their names ([`emptied`]).
fn emptied_but_directories(
    root: &OwnedFd,
    directory: &Path,
) -> Result<Vec<CString>, std::io::Error> {
    let Some(opened) = beneath(root, directory)? else {
        return Ok(Vec::new());
    };
    emptied(&opened, read_whole(&opened)?)
}

/// The names in the directory `opened` is open on, read whole before any is
/// removed: none where another process took the directory away meanwhile,
/// which leaves nothing to do here.
fn read_whole(opened: &OwnedFd) -> Result<Vec<DirEntry>, std::io::Error> {
    let read = atomos_syscall::fs::Dir::read_from(opened)
        .map_err(Unreadable::Kernel)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>);
    Ok(unless_changed(read)?.unwrap_or_default())
}

/// Everything `entries` names in the directory `opened` is open on taken
/// away but its directories: their names. A name its entry calls a
/// directory is kept as one; any other is removed as a file, and kept as a
/// directory where the kernel says it is one -- an entry of no type, which
/// a file system need not give, or a file a directory took the place of
/// since the names were read.
fn emptied(opened: &OwnedFd, entries: Vec<DirEntry>) -> Result<Vec<CString>, std::io::Error> {
    let mut directories = Vec::new();
    for entry in entries {
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        if entry.file_type() == Some(FileType::Directory) {
            directories.push(name.to_owned());
            continue;
        }
        match atomos_syscall::fs::unlinkat(opened, name, AtFlags::empty()) {
            Err(error) if error.kind() == std::io::ErrorKind::IsADirectory => {
                directories.push(name.to_owned());
            }
            removal => {
                unless_changed(removal)?;
            }
        }
    }
    Ok(directories)
}

/// The directories `inner` names in `directory`, beneath `root`, taken
/// away: empty by now, unless something wrote in them meanwhile, which
/// [`removed`] makes another pass for.
fn directories_removed(
    root: &OwnedFd,
    directory: &Path,
    inner: &[CString],
) -> Result<(), std::io::Error> {
    let Some(opened) = beneath(root, directory)? else {
        return Ok(());
    };
    for name in inner {
        unless_changed(atomos_syscall::fs::unlinkat(
            &opened,
            name,
            AtFlags::REMOVEDIR,
        ))?;
    }
    Ok(())
}

/// What a call on a name answered, with a name another process took away or
/// changed meanwhile -- gone, or no directory, or a link, any longer -- as
/// none: left as it is now for the pass that finds it so, as the directory
/// that holds it is then not empty. A directory's listing that is no
/// records the kernel writes is an error as any other (`InvalidData`).
fn unless_changed<T>(
    answered: Result<T, impl Into<Unreadable>>,
) -> Result<Option<T>, std::io::Error> {
    match answered.map_err(Into::into) {
        Ok(answer) => Ok(Some(answer)),
        Err(Unreadable::Kernel(
            atomos_syscall_process::Errno::NOENT
            | atomos_syscall_process::Errno::NOTDIR
            | atomos_syscall_process::Errno::LOOP,
        )) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// `pass` made up to `passes` times, for as long as it ends with a directory
/// that is not empty -- by either number a file system answers
/// ([`atomos_syscall_process::Errno::is_directory_not_empty`]): what it ends
/// with last.
fn again(
    passes: usize,
    mut pass: impl FnMut() -> Result<(), std::io::Error>,
) -> Result<(), std::io::Error> {
    let mut ended = pass();
    for _ in 1..passes {
        match ended {
            Err(ref error) if atomos_syscall_process::Errno::says_directory_not_empty(error) => {
                ended = pass();
            }
            _ => break,
        }
    }
    ended
}

/// `path` taken away by this binary, as [`take_away`] takes it away, its
/// warden started as this process was: what `__sandbox <path> take-away`
/// does.
///
/// # Errors
///
/// As [`take_away`].
pub(super) fn taken_away_here(path: &Path) -> Result<(), Error> {
    let sentinel = std::env::args_os().nth(1).unwrap_or_default();
    take_away(
        path,
        Path::new(super::THIS_PROGRAM),
        &super::own_name(),
        &sentinel,
    )
}

/// The warden itself, the inside's half: a namespace with the sandbox's ids,
/// and `warded` taken away once its standard input ends.
///
/// # Errors
///
/// [`Error`], which the helper turns into an exit status and a message:
/// where the namespace could not be had, the build did not give it its ids,
/// or `warded` could not be taken away.
#[expect(
    clippy::disallowed_methods,
    reason = "the warden's word to the build that started it, on the standard output that build reads: a channel between the two (CONTRIBUTING.md §6b)"
)]
pub(super) fn ward(warded: &Path) -> Result<(), Error> {
    // First, so that a stop of the group from here on finds it noting the
    // signal: it outlives the build by as long as the removal takes.
    atomos_syscall_process::process::note_signals(&OUTLIVED)
        .or_unavailable("the warden could not outlive the build's signals")?;
    super::own_namespaces(atomos_syscall_process::thread::UnshareFlags::NEWUSER)?;
    let at = |source| Error::Io {
        path: warded.display().to_string(),
        source,
    };
    let mut out = std::io::stdout();
    out.write_all(b"u").and_then(|()| out.flush()).map_err(at)?;
    let mut go = [0u8; 1];
    let mut told = std::io::stdin();
    // An end before the byte is a build that is gone before it gave the
    // ids: nothing this process could take away more than it already may.
    if told.read_exact(&mut go).is_err() || go[0] != b'g' {
        return Err(Error::Unavailable {
            why: "the build could not give the warden its ids".to_owned(),
        });
    }
    // Its ids given, attached to by no process of the person's from here on,
    // as the sandbox is not.
    super::undumpable()?;
    // Until the build lets go -- or the kernel does, as it ends.
    std::io::copy(&mut told, &mut std::io::sink()).map_err(at)?;
    removed(warded).map_err(at)
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::path::Path;

    use atomos_syscall::fs::{Mode, OFlags};
    use atomos_syscall_process::Errno;

    use super::{
        Unreadable, again, beneath, directories_removed, emptied, emptied_but_directories,
        read_whole, removed, take_away, unless_changed, walked,
    };

    /// A directory of the test's own, and a descriptor of it, as
    /// [`super::removed_once`] opens a tree.
    fn opened(prefix: &str) -> (tempfile::TempDir, OwnedFd) {
        let temporary = tempfile::Builder::new()
            .prefix(prefix)
            .tempdir()
            .expect("a directory of the test's own");
        let root = atomos_syscall::fs::open(
            temporary.path(),
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .expect("opened");
        (temporary, root)
    }

    #[test]
    fn a_tree_is_taken_away_whole_on_every_core_and_through_no_link() {
        // The kit's directory (§5d rule 31), whose path is short wherever it
        // lies: the tree holds a socket bound by its path.
        let temporary = atomos_testkit::shallow::directory("engine-removed")
            .expect("a directory of the test's own");
        let at = temporary.path().join("tree");
        let (kept, _) = opened("atomos-kept-");
        let outside = kept.path();
        std::fs::write(outside.join("precious"), b"stays").expect("a file outside");
        // Wider than a core count and deeper than one level, with every kind
        // of name a tree holds but a device.
        for wide in 0..64 {
            let deep = at.join(format!("usr/share/{wide}/a/b/c"));
            std::fs::create_dir_all(&deep).expect("directories");
            std::fs::write(deep.join("file"), b"x").expect("a file");
            std::fs::write(at.join(format!("usr/share/{wide}/top")), b"x").expect("a file");
        }
        std::fs::create_dir_all(at.join("empty/er")).expect("empty directories");
        std::os::unix::fs::symlink(outside, at.join("usr/elsewhere")).expect("a link out");
        std::os::unix::fs::symlink("/nonexistent", at.join("dangling")).expect("a link");
        std::os::unix::net::UnixListener::bind(at.join("socket")).expect("a socket");

        removed(&at).expect("taken away");
        assert!(at.symlink_metadata().is_err(), "the tree is gone");
        assert_eq!(
            std::fs::read(outside.join("precious")).expect("what a link led to"),
            b"stays"
        );
    }

    #[test]
    fn a_directory_reached_through_a_link_is_neither_emptied_nor_removed() {
        let (temporary, root) = opened("atomos-removed-");
        let (kept, _) = opened("atomos-kept-");
        let outside = kept.path();
        std::fs::create_dir(outside.join("inner")).expect("a directory outside");
        std::fs::write(outside.join("inner/precious"), b"stays").expect("a file outside");
        std::fs::write(outside.join("precious"), b"stays").expect("a file outside");
        // A program put links where directories were, after the level above
        // was read: the link itself, and a link on the way to a directory.
        std::os::unix::fs::symlink(outside, temporary.path().join("was")).expect("a link");
        for directory in ["was", "was/inner"] {
            let inner = emptied_but_directories(&root, Path::new(directory)).expect(directory);
            assert!(inner.is_empty(), "{directory}: {inner:?}");
            directories_removed(&root, Path::new(directory), &[c"inner".to_owned()])
                .expect(directory);
        }
        assert_eq!(
            std::fs::read(outside.join("inner/precious")).expect("beyond a link"),
            b"stays"
        );
        assert_eq!(
            std::fs::read(outside.join("precious")).expect("beyond a link"),
            b"stays"
        );
        assert!(
            outside.join("inner").is_dir(),
            "no directory beyond a link removed"
        );
        // And gone meanwhile: nothing left to do.
        let gone = emptied_but_directories(&root, Path::new("never-there")).expect("gone");
        assert!(gone.is_empty(), "{gone:?}");
        directories_removed(&root, Path::new("never-there"), &[]).expect("gone");
    }

    #[test]
    fn a_name_changed_meanwhile_is_left_to_the_next_pass_and_anything_else_said() {
        for changed in [Errno::NOENT, Errno::NOTDIR, Errno::LOOP] {
            assert!(
                unless_changed(Err::<(), _>(changed))
                    .expect("left as it is")
                    .is_none(),
                "{changed}"
            );
        }
        assert_eq!(
            unless_changed(Ok::<_, Errno>(7)).expect("answered"),
            Some(7)
        );
        assert_eq!(
            unless_changed(Err::<(), _>(Errno::ACCESS))
                .expect_err("refused")
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        // A listing that is no records the kernel writes is said, never
        // taken for a name changed meanwhile.
        let malformed = atomos_syscall::malformed::Malformed::Record { at: 0, length: 4 };
        assert_eq!(
            unless_changed(Err::<(), _>(Unreadable::Malformed(malformed)))
                .expect_err("said")
                .kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn a_directory_another_removal_took_away_meanwhile_is_nothing_left_to_do() {
        let (temporary, _) = opened("atomos-removed-");
        let gone = temporary.path().join("gone");
        std::fs::create_dir(&gone).expect("a directory");
        let held =
            atomos_syscall::fs::open(&gone, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())
                .expect("opened");
        std::fs::remove_dir(&gone).expect("taken away by the other");
        let left = read_whole(&held).expect("nothing to do, and no failure");
        assert!(left.is_empty(), "{left:?}");
    }

    #[test]
    fn a_file_a_directory_took_the_place_of_since_its_name_was_read_is_kept_as_one() {
        let (temporary, root) = opened("atomos-removed-");
        std::fs::write(temporary.path().join("was-a-file"), b"x").expect("a file");
        let read = read_whole(&root).expect("read");
        std::fs::remove_file(temporary.path().join("was-a-file")).expect("gone");
        std::fs::create_dir(temporary.path().join("was-a-file")).expect("a directory now");
        let inner = emptied(&root, read).expect("emptied");
        assert_eq!(inner, [c"was-a-file".to_owned()]);
        assert!(
            temporary.path().join("was-a-file").is_dir(),
            "left for its level"
        );
    }

    #[test]
    fn a_tree_deeper_than_a_path_the_kernel_takes_at_once_is_taken_away() {
        let (temporary, _) = opened("atomos-removed-");
        let deep = temporary.path().join("deep");
        std::fs::create_dir(&deep).expect("a directory");
        // Thirty names of two hundred bytes: 6000 bytes of path beneath the
        // tree, past the 4096 a path may have -- made a name at a time.
        let name = "n".repeat(200);
        let mut here =
            atomos_syscall::fs::open(&deep, OFlags::PATH | OFlags::DIRECTORY, Mode::empty())
                .expect("opened");
        for _ in 0..30 {
            atomos_syscall::fs::mkdirat(
                &here,
                name.as_str(),
                Mode::RUSR | Mode::WUSR | Mode::from_bits_retain(0o100),
            )
            .expect("made");
            here = atomos_syscall::fs::openat(
                &here,
                name.as_str(),
                OFlags::PATH | OFlags::DIRECTORY,
                Mode::empty(),
            )
            .expect("entered");
        }
        drop(
            atomos_syscall::fs::openat(
                &here,
                c"file",
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
                Mode::RUSR | Mode::WUSR,
            )
            .expect("a file at the bottom"),
        );
        drop(here);

        removed(&deep).expect("taken away");
        assert!(deep.symlink_metadata().is_err(), "the tree is gone");
        // And a name on the way gone meanwhile: nothing to open.
        let (_kept, root) = opened("atomos-removed-");
        assert!(
            walked(&root, Path::new("./never-there/below"))
                .expect("gone")
                .is_none()
        );
    }

    #[test]
    fn a_mount_in_the_tree_is_refused_never_emptied() {
        // `/proc` is a file system of its own beneath `/` on every machine
        // this runs on: crossing into it is refused before anything in it is
        // read, let alone removed.
        let root = atomos_syscall::fs::open("/", OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())
            .expect("opened");
        let refused = beneath(&root, Path::new("proc")).expect_err("a mount");
        assert_eq!(
            Errno::from_io_error(&refused),
            Some(Errno::XDEV),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn a_name_that_is_no_path_s_last_is_refused() {
        assert_eq!(
            removed(Path::new("/")).expect_err("no name").kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn a_tree_written_while_it_is_removed_is_removed_again_a_bounded_number_of_times() {
        // Not empty by either number a file system answers: ENOTEMPTY, or
        // EEXIST, which POSIX allows instead.
        for not_empty in [Errno::NOTEMPTY, Errno::EXIST] {
            // Written once while it was removed: the second pass takes it.
            let mut passes = 0;
            let ended = again(4, || {
                passes += 1;
                if passes == 1 {
                    Err(not_empty.into())
                } else {
                    Ok(())
                }
            });
            assert!(ended.is_ok(), "{not_empty}");
            assert_eq!(passes, 2, "{not_empty}");
            // Written for ever: given up after the last pass, saying so.
            let mut passes = 0;
            let ended = again(4, || {
                passes += 1;
                Err(not_empty.into())
            });
            assert_eq!(
                Errno::from_io_error(&ended.expect_err("given up")),
                Some(not_empty)
            );
            assert_eq!(passes, 4, "{not_empty}");
        }
        // Any other failure is not made again.
        let mut passes = 0;
        let ended = again(4, || {
            passes += 1;
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        });
        assert!(ended.is_err());
        assert_eq!(passes, 1);
    }

    #[test]
    fn a_file_asked_to_be_taken_away_as_a_tree_is_refused_naming_it() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-removed-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = temporary.path().join("a-file");
        std::fs::write(&file, b"x").expect("a file");
        // Refused out here, so no warden is started: the helper is none.
        let refused = take_away(
            &file,
            std::path::Path::new("/nonexistent"),
            "helper".as_ref(),
            "sentinel".as_ref(),
        )
        .expect_err("not a tree");
        let said = atomos_error::said(&refused);
        assert!(said.contains("a-file"), "{said}");
        assert!(file.exists(), "nothing was taken away");
    }

    #[test]
    fn what_is_not_there_is_taken_away_already_and_a_link_is_taken_away_itself() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-removed-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let outside = at.join("outside");
        std::fs::create_dir(&outside).expect("a directory");
        std::fs::write(outside.join("precious"), b"stays").expect("a file");
        let link = at.join("link");
        std::os::unix::fs::symlink(&outside, &link).expect("a link");

        removed(&at.join("never-there")).expect("nothing to take away");
        removed(&at.join("never-there/below")).expect("nor beneath what is not there");
        removed(&link).expect("the link taken away");
        assert!(link.symlink_metadata().is_err(), "the link is gone");
        assert_eq!(
            std::fs::read(outside.join("precious")).expect("what the link led to"),
            b"stays"
        );
    }

    #[test]
    fn a_tree_this_process_may_not_change_is_refused_as_such() {
        use std::os::unix::fs::PermissionsExt as _;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-removed-")
            .tempdir()
            .expect("a directory of the test's own");
        // A file in a directory nobody may change, refused as its level is
        // emptied; and an empty directory in one, refused on the way back up.
        for inside in ["file", "directory"] {
            let tree = temporary.path().join(inside);
            let shut = tree.join("shut");
            std::fs::create_dir_all(&shut).expect("directories");
            if inside == "file" {
                std::fs::write(shut.join("inside"), b"x").expect("a file");
            } else {
                std::fs::create_dir(shut.join("inside")).expect("a directory");
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test shuts the directory it just made"
            )]
            std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o500)).expect("shut");
            let refused = removed(&tree);
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test opens its own directory again for cleanup"
            )]
            std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).expect("open");
            assert_eq!(
                refused.expect_err(inside).kind(),
                std::io::ErrorKind::PermissionDenied,
                "{inside}"
            );
        }
    }
}
