// SPDX-License-Identifier: Apache-2.0

//! A test's workspace: the directory of its own a QEMU test's machines,
//! images and pools are made in, named by the test, locked while it holds
//! it and taken away when it passes.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use atomos_syscall::fs::{Mode, OFlags};
use atomos_test_workspaces::{CHECKOUT, named_for, path_for, users};

/// [`workspace`](super::workspace) in the directory `under`.
///
/// # Panics
///
/// As [`workspace`](super::workspace).
#[track_caller]
pub(super) fn workspace_in(under: &Path) -> Workspace {
    let caller = std::panic::Location::caller().file();
    let thread = std::thread::current();
    let test = match thread.name() {
        Some(name) if name != "main" => name,
        _ => panic!(
            "a workspace is taken on its test's own thread, which the test harness names for \
             the test; this one is {:?} -- a thread the test started has no name, and `main` \
             is where the harness runs a test when it could start no thread for it",
            thread.name()
        ),
    };
    let program = std::env::current_exe().expect("the test's own program");
    let program = program
        .file_name()
        .expect("a program's file has a name")
        .to_string_lossy();
    // Cargo names a test program `<crate>-<its own digits>`, and a crate's
    // name holds no `-`: the crate's name, which no change of a dependency
    // or of the compiler renames.
    let program = program.split('-').next().unwrap_or_default();
    let user = atomos_syscall::process::geteuid().as_raw();
    let own = own_directory(under, user);
    let path = path_for(under, user, (CHECKOUT, caller, program, test));
    let beside = |extension: &str| {
        let mut named = path.clone().into_os_string();
        named.push(extension);
        PathBuf::from(named)
    };
    let lock = beside(".lock");
    let held = held(&own, &named_for(CHECKOUT, caller, program, test), &path);
    emptied_within(&path);
    let named = beside(".test");
    written_anew(&named, &format!("{caller}: {test}\n"));
    Workspace {
        path,
        named,
        lock,
        _held: held,
    }
}

/// `said` written into a file made for it at `path`, whatever an earlier
/// run left there taken away first. Made, never opened: the name is
/// predictable, and a link left in its place -- in the user's own
/// directory only the user or the superuser can leave one -- would lead
/// the write into a file of its choosing.
///
/// # Panics
///
/// If what is there cannot be taken away -- a directory in its place --
/// or the file cannot be made, naming it.
fn written_anew(path: &Path, said: &str) {
    use std::io::Write as _;
    let written = match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .and_then(|mut file| file.write_all(said.as_bytes())),
    };
    if let Err(error) = written {
        panic!(
            "{} could not be written for the test: {}",
            path.display(),
            atomos_error::said(&error)
        );
    }
}

/// What a directory is opened with: never through a link, never a file;
/// closed in every program the test starts, as every descriptor
/// `atomos_syscall::fs::openat` opens is.
const A_DIRECTORY: OFlags = OFlags::DIRECTORY.union(OFlags::NOFOLLOW);

/// The workspace `name` in the user's directory `own`, locked for this
/// holder alone and made there where it is missing, both through the
/// directory's descriptor: made in the directory judged
/// ([`own_directory`]) and in no other. `path` is the workspace's path,
/// which the test is given and which names the same directory: the user's
/// directory, in one that keeps each user's own, only the user or the
/// superuser can replace once it is theirs.
///
/// Locked by the file `<name>.lock` beside it, never the directory: what a
/// test runs writes in the workspace, and `atomos` locks every directory it
/// writes in for the write (`atomos_yaml_edit`'s writer, roadmap M0.646), so
/// a lock the test held on the directory itself held every `atomos admin
/// init` the test ran there until its own 60 s were up, waiting for the
/// test's own process (cut 7's QEMU rows, 2026-12-31).
///
/// # Panics
///
/// If the lock cannot be made or opened as a file -- a link in its place,
/// which is never followed, or anything else than a file -- if another
/// holds it -- another run of the test, or this test already -- if the
/// workspace cannot be made or opened -- a file or a link in its place,
/// which is never followed -- or if another user owns either, naming it.
pub(super) fn held(
    own: &OwnedFd,
    name: &str,
    path: &Path,
) -> atomos_syscall_process::locked::Locked {
    held_after(own, name, path, || {})
}

/// [`held`], `meanwhile` run each time between the lock opened and locked:
/// where a test plays another run's doing then.
///
/// # Panics
///
/// As [`held`], and where the lock was taken away as it was locked each of
/// [`TRIES`] times.
pub(super) fn held_after(
    own: &OwnedFd,
    name: &str,
    path: &Path,
    mut meanwhile: impl FnMut(),
) -> atomos_syscall_process::locked::Locked {
    use std::os::unix::fs::MetadataExt as _;
    let lock = {
        let mut named = path.as_os_str().to_owned();
        named.push(".lock");
        PathBuf::from(named)
    };
    // Again where the lock was taken away between opened and locked -- by
    // another run of the test that passed and took its own away as it let
    // it go: the lock held is then of a file no name leads to any more (its
    // links none), and the lock is made anew. A few times: a file system
    // that said no links of a file there is would otherwise be tried for
    // ever.
    let held = std::iter::repeat_with(|| {
        let file = lock_opened(own, &format!("{name}.lock"), &lock);
        meanwhile();
        let held = locked(file, path);
        let links = held.file().metadata().expect("the locked file").nlink();
        (links > 0).then_some(held)
    })
    .take(TRIES)
    .flatten()
    .next()
    .unwrap_or_else(|| {
        panic!(
            "{} was taken away as it was locked, each of {TRIES} times it was made: another \
             run of the test takes it away as fast, or its file system says no links of a \
             file that is there",
            lock.display()
        )
    });
    // Never a test's files in another's directory: in the user's own
    // directory only the superuser can make one of another's.
    let user = atomos_syscall::process::geteuid().as_raw();
    assert_eq!(
        held.file().metadata().expect("the locked file").uid(),
        user,
        "{} is another user's",
        lock.display()
    );
    let workspace = opened(own, name, path);
    assert_eq!(
        workspace.metadata().expect("the opened workspace").uid(),
        user,
        "{} is another user's",
        path.display()
    );
    held
}

/// How often [`held_after`] makes and locks a lock taken away as it was
/// locked before it gives up.
const TRIES: usize = 3;

/// The workspace's lock `name` in `own`, made where it is missing, and
/// opened as the file it is.
///
/// # Panics
///
/// If it cannot be made or opened -- a link in its place, which is never
/// followed, or a directory -- or what is there is no file, naming `path`.
fn lock_opened(own: &OwnedFd, name: &str, path: &Path) -> std::fs::File {
    // Read and written, as a lock (`flock(2)`) is only taken on what is
    // open; made for the user alone where it is missing.
    let opened = atomos_syscall::fs::openat(
        own,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW,
        Mode::from_bits_truncate(0o600),
    );
    let file = match opened {
        Ok(file) => std::fs::File::from(file),
        Err(errno) => panic!(
            "{} could not be opened for the test: {}",
            path.display(),
            atomos_error::said(&std::io::Error::from(errno))
        ),
    };
    assert!(
        file.metadata().expect("the lock's status").is_file(),
        "{} is no file of the test's",
        path.display()
    );
    file
}

/// The workspace `name` in `own`, made where it is missing, and opened.
///
/// # Panics
///
/// If it cannot be made or opened -- a file or a link in its place, which
/// is never followed -- naming `path`.
fn opened(own: &OwnedFd, name: &str, path: &Path) -> std::fs::File {
    let opened = match atomos_syscall::fs::mkdirat(own, name, Mode::from_bits_truncate(0o777)) {
        Err(errno) if errno != atomos_syscall_process::Errno::EXIST => Err(errno),
        // Opened to be judged by what is open: the user's own.
        _ => {
            atomos_syscall::fs::openat(own, name, A_DIRECTORY.union(OFlags::RDONLY), Mode::empty())
        }
    };
    match opened {
        Ok(directory) => std::fs::File::from(directory),
        Err(errno) => panic!(
            "{} could not be made for the test: {}",
            path.display(),
            atomos_error::said(&std::io::Error::from(errno))
        ),
    }
}

/// The open lock `file` locked for this holder alone.
///
/// # Panics
///
/// If another holds it -- another run of the test, or this test already --
/// naming the workspace `path`.
fn locked(file: std::fs::File, path: &Path) -> atomos_syscall_process::locked::Locked {
    match atomos_syscall_process::locked::Locked::try_exclusive(file) {
        Ok(held) => held,
        Err(untaken) => panic!(
            "{} could not be locked for the test -- another run of the test holds it, or this \
             test does already: a test takes one workspace, and a directory of it for each of \
             its machines (`Workspace::directory`): {}",
            path.display(),
            atomos_error::said(&std::io::Error::from(untaken))
        ),
    }
}

/// The directory of `user`'s workspaces in `under` ([`users`]), made
/// where it is missing, opened, and judged by what is open to be theirs
/// alone: the descriptor the workspace is made through.
///
/// Two users who test one checkout on one machine -- two slots of a build
/// machine, each a user of its own, on one checkout's directory -- name
/// each test's workspace alike, as both name it for the checkout and the
/// test; with one directory of workspaces for every user, the second to
/// take one found the first's under its name and was refused, "is another
/// user's" (clocktwomodes, 2026-12-25). A directory of each user's own ends
/// that by construction: no workspace's path is the same for two users.
/// And it ends the sharing of a directory every user may write to, where
/// any name a test uses is one another user may take first: in a directory
/// that keeps each user's own (`/var/tmp`, its sticky bit, `chmod(2)`),
/// nobody but the user and the superuser can replace or remove this one
/// once it is theirs, and in it nobody else can make, enter or read
/// anything.
///
/// # Panics
///
/// If it cannot be made or opened, or what is at its name is not a
/// directory of the user's own -- a link, which is never followed, a file,
/// another's, taken first, or one other users may enter, read or write --
/// naming it. Never mended: a directory made so by somebody else is theirs
/// to look at.
fn own_directory(under: &Path, user: u32) -> OwnedFd {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
    let path = users(under, user);
    if let Err(error) = std::fs::DirBuilder::new().mode(0o700).create(&path)
        && error.kind() != std::io::ErrorKind::AlreadyExists
    {
        panic!(
            "{} could not be made for the test: {}",
            path.display(),
            atomos_error::said(&error)
        );
    }
    // Opened as a place alone (`O_PATH`, `open(2)`): what it is judged by,
    // and what the workspace is made and opened through, need no right to
    // read it -- which another's, taken first, withholds.
    let opened =
        match atomos_syscall::fs::open(&path, A_DIRECTORY.union(OFlags::PATH), Mode::empty()) {
            Ok(opened) => std::fs::File::from(opened),
            Err(errno) => panic!(
                "{} is no directory of the user's workspaces -- a link or a file in its place, \
                 which is never followed: {}",
                path.display(),
                atomos_error::said(&std::io::Error::from(errno))
            ),
        };
    let found = opened.metadata().expect("an open directory's status");
    assert_eq!(
        found.uid(),
        user,
        "{} is another user's, who took the name first",
        path.display()
    );
    assert_eq!(
        found.mode() & 0o077,
        0,
        "{} is open to other users (mode {:o}): a user's workspaces are theirs alone, mode 700",
        path.display(),
        found.mode() & 0o7777
    );
    OwnedFd::from(opened)
}

/// Everything in the directory `path` taken away, the directory kept.
///
/// # Panics
///
/// As [`emptied`].
pub(super) fn emptied_within(path: &Path) {
    let entries = std::fs::read_dir(path).expect("a readable workspace");
    for entry in entries {
        emptied(&entry.expect("an entry of the workspace").path());
    }
}

/// `path` taken away whole, whatever an earlier run left in it -- by the
/// build sandbox of the release's `atomos`, which made what is in it, where
/// the person testing cannot ([`emptied_by`]).
///
/// # Panics
///
/// If anything is still there, naming it.
pub(super) fn emptied(path: &Path) {
    emptied_by(path, &crate::measured::programs().join("atomos"));
}

/// `path` removed as what it is: a directory with everything in it, and
/// anything else -- a file such as the SSH `key`, or a link, which is never
/// followed -- as the one name it is.
fn removed(path: &Path) -> Result<(), std::io::Error> {
    if std::fs::symlink_metadata(path)?.is_dir() {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    }
}

/// How `atomos` is started as the inside of its build sandbox (the hidden
/// `atomos __sandbox`), and the word after a path that has it take the path
/// away as the sandbox takes its own tree away: what the harness asks it
/// with, and what atomos-cli's tests hold its real grammar to.
pub const TAKEN_AWAY_BY: [&str; 2] = ["__sandbox", "take-away"];

/// `path` taken away whole, whoever of the build sandbox's ids own what is in
/// it: by this process where it may, and otherwise by the sandbox of the
/// `atomos` at `atomos`, in a namespace with the sandbox's ids.
///
/// An earlier run killed while its build had a sandbox -- a gate stopped or
/// evicted -- leaves files of the sandbox's subordinate ids, say uid 100997
/// under `cache/sandbox/<n>/root/base/run/systemd/netif`, which the person
/// testing cannot remove, and directories nobody may enter, an overlay's
/// `work`. Every later run of the test stopped at its first line, "could
/// not be emptied for the test" (QA, 2026-12-22); one that stopped silently
/// left the earlier run's files for this one to trip over, as a vault that
/// "is already a vault" (QA, 2026-12-09). The sandbox takes such a tree away
/// as it takes its own -- the one way, in atomos-engine's `sandbox::warden`
/// -- so the harness asks the program that made it, which links that way,
/// rather than a second copy of it here.
///
/// # Panics
///
/// If anything is still there, naming it and why.
pub(super) fn emptied_by(path: &Path, atomos: &Path) {
    match removed(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {}
        _ => return,
    }
    let [sandbox, take_away] = TAKEN_AWAY_BY;
    let taken = crate::run::Run::new(atomos)
        .args([sandbox.as_ref(), path.as_os_str(), take_away.as_ref()])
        .timeout(crate::timeout::Timeout::Start)
        .output();
    let why = match taken {
        Ok(output) if output.status.success() => return,
        Ok(output) => format!(
            "{} {}: {}",
            atomos.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ),
        Err(error) => atomos_error::said(&error),
    };
    panic!(
        "{} could not be emptied for the test: {why}",
        path.display()
    );
}

/// The test's directory ([`workspace`](super::workspace)) that `path` lies
/// in, or is: the nearest of its ancestors named as a test's directory is
/// named -- six hexadecimal digits of the checkout, `-`, twelve of the
/// test -- in a user's directory of workspaces, named as
/// [`atomos_test_workspaces::users`] names it. None where it lies in no
/// test's directory. What a helper given only a path in it -- a key, a
/// disk -- keeps a file of the test's own in, beside the files the test
/// made.
#[must_use]
pub fn workspace_holding(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .find(|ancestor| {
            let named = ancestor
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.split_once('-'))
                .is_some_and(|(checkout, test)| {
                    checkout.len() == 6
                        && test.len() == 12
                        && [checkout, test]
                            .iter()
                            .all(|part| part.bytes().all(|byte| byte.is_ascii_hexdigit()))
                });
            named && ancestor.parent().is_some_and(users_directory)
        })
        .map(Path::to_path_buf)
}

/// Whether `path` is a user's directory of workspaces by its name: the
/// one [`users`] gives the user whose ID its name ends with, in the
/// directory it lies in.
fn users_directory(path: &Path) -> bool {
    let user = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.rsplit_once('-'))
        .and_then(|(_, digits)| digits.parse::<u32>().ok());
    user.zip(path.parent())
        .is_some_and(|(user, under)| users(under, user) == path)
}

/// A test's directory, taken away when the test passes and kept when it
/// fails -- which is when somebody looks at what is in it. A gigabyte a test
/// left behind on every passing run filled a temporary directory that is
/// memory. What a passed test's machines said and what its time went to are
/// kept all the same, in its record ([`crate::evidence`]), before the
/// directory is taken away.
#[derive(Debug)]
pub struct Workspace {
    path: PathBuf,
    /// The file beside it that says whose it is: `<directory>.test`.
    named: PathBuf,
    /// The file beside it the workspace is locked by: `<directory>.lock`.
    lock: PathBuf,
    /// The workspace's lock, let go after the directory and its lock's
    /// file are taken away.
    _held: atomos_syscall_process::locked::Locked,
}

impl std::ops::Deref for Workspace {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl Workspace {
    /// A directory of the workspace's own for one of the test's machines,
    /// or for one of several runs of a tool -- each where the others' files
    /// are not, and all of them taken away, or kept, with the workspace.
    ///
    /// # Panics
    ///
    /// If the workspace has one of that name already: two parts of a test
    /// in one directory are the sharing the workspace's name rules out.
    #[must_use]
    pub fn directory(&self, name: &str) -> PathBuf {
        let path = self.path.join(name);
        if let Err(error) = std::fs::create_dir(&path) {
            panic!(
                "{} could not be made for the test: {}",
                path.display(),
                atomos_error::said(&error)
            );
        }
        path
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        // The test's record first, from its consoles here: kept whether it
        // passed or failed ([`crate::evidence`]). A passed test whose record
        // could not be kept fails for it, its workspace kept as every failed
        // test's is; one that failed already says it beside its own failure.
        let passed = !std::thread::panicking();
        match crate::evidence::end(passed) {
            Err(unkept) if passed => panic!("{}", atomos_error::said(&unkept)),
            Err(unkept) => atomos_output::Output::new(false).error(&atomos_error::said(&unkept)),
            Ok(()) if passed => {
                let _ = std::fs::remove_dir_all(&self.path);
                let _ = std::fs::remove_file(&self.named);
                let _ = std::fs::remove_file(&self.lock);
            }
            Ok(()) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::PoisonError;

    use atomos_test_workspaces::{CHECKOUT, named_for, path_for, users};

    use crate::qemu::tests::{called, own, with_mode};
    use crate::run::{Answer, Run};
    use crate::timeout::Timeout;

    /// Partitions of a path: in a test's directory, deep or the directory
    /// itself, under any place; in a directory merely named alike, one in
    /// no user's directory of workspaces, or in none. Oracle: the names
    /// `users` and `named_for` make.
    /// Verifies: M0.572
    #[test]
    fn the_test_s_directory_a_path_lies_in_is_found_by_its_name() {
        use std::path::PathBuf;

        use super::workspace_holding;

        let named = named_for("/c", "tests/a.rs", "a", "t");
        let workspace = users(Path::new("/var/tmp"), 1044).join(&named);
        assert_eq!(
            workspace_holding(&workspace.join("first/keys/ssh-root")),
            Some(workspace.clone())
        );
        assert_eq!(workspace_holding(&workspace), Some(workspace.clone()));
        let elsewhere = users(Path::new("/tmp/x"), 0).join(&named).join("ada");
        assert_eq!(
            workspace_holding(&elsewhere),
            elsewhere.parent().map(Path::to_path_buf)
        );
        for unheld in [
            "/var/tmp/atomos-qemu-keys/ssh-root",
            "/var/tmp/atomos-qemu-1044/0123456-0123456789ab/x",
            "/var/tmp/atomos-qemu-1044/01234g-0123456789ab/x",
            "/var/tmp/atomos-qemu-01044/012345-0123456789ab/x",
            "/var/tmp/atomos-qemu-lane/012345-0123456789ab/x",
            "/var/tmp/elsewhere/012345-0123456789ab/x",
            "/home/someone/keys/ssh-root",
        ] {
            assert_eq!(workspace_holding(&PathBuf::from(unheld)), None, "{unheld}");
        }
    }

    /// Verifies: REQ-CI-6120. Technique: partition, fault-injection. Oracle: specification.
    #[test]
    fn a_user_s_directory_of_workspaces_is_made_theirs_alone_and_anything_else_refused() {
        use std::os::unix::fs::MetadataExt as _;

        // Made where it is missing: the user's, closed to everyone else.
        let under = tempfile::tempdir().expect("a directory of the test's own");
        let at = called::in_directory(under.path());
        let made = std::fs::symlink_metadata(own(under.path())).expect("made");
        assert!(made.is_dir());
        assert_eq!(made.mode() & 0o777, 0o700);
        assert_eq!(made.uid(), atomos_syscall::process::geteuid().as_raw());
        assert_eq!(at.parent(), Some(own(under.path()).as_path()));
        drop(at);
        // Kept when the workspace goes: the user's other workspaces are in it.
        assert!(own(under.path()).is_dir());

        // Open to other users: refused, never closed by the test -- whoever
        // opened it is to look at why.
        with_mode(&own(under.path()), 0o750);
        let said = refused_in(under.path());
        assert!(said.contains("is open to other users (mode 750)"), "{said}");
        assert!(
            said.contains(&own(under.path()).display().to_string()),
            "{said}"
        );
        assert_eq!(
            std::fs::symlink_metadata(own(under.path()))
                .expect("there")
                .mode()
                & 0o777,
            0o750,
            "left as it was found"
        );

        // A link in its place, even to a directory of the user's own: never
        // followed.
        let linked = tempfile::tempdir().expect("a directory of the test's own");
        let elsewhere = linked.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("made");
        with_mode(&elsewhere, 0o700);
        std::os::unix::fs::symlink(&elsewhere, own(linked.path())).expect("a link");
        let said = refused_in(linked.path());
        assert!(
            said.contains("is no directory of the user's workspaces"),
            "{said}"
        );
        assert!(
            std::fs::read_dir(&elsewhere)
                .expect("a directory")
                .next()
                .is_none(),
            "nothing made through the link"
        );

        // A file in its place.
        let filed = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(own(filed.path()), "").expect("a file");
        let said = refused_in(filed.path());
        assert!(
            said.contains("is no directory of the user's workspaces"),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-6120. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_workspace_whose_name_holds_no_directory_is_refused_naming_it() {
        // A file, or a link to a directory, where the workspace is to be: no
        // workspace is made through either, and what refused it names it.
        let under = tempfile::tempdir().expect("a directory of the test's own");
        let name = named_for(
            CHECKOUT,
            called::FILE,
            "atomos_testkit",
            "qemu::workspaces::tests::a_workspace_whose_name_holds_no_directory_is_refused_naming_it",
        );
        std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
            .create(own(under.path()))
            .expect("the user's directory");
        let at = own(under.path()).join(&name);
        std::fs::write(&at, "a file of the user's").expect("a file");
        let said = refused_in(under.path());
        assert!(said.contains("could not be made for the test"), "{said}");
        assert!(said.contains(&at.display().to_string()), "{said}");
        std::fs::remove_file(&at).expect("taken away");
        let elsewhere = under.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("made");
        std::os::unix::fs::symlink(&elsewhere, &at).expect("a link");
        let said = refused_in(under.path());
        assert!(said.contains("could not be made for the test"), "{said}");
        assert!(
            std::fs::read_dir(&elsewhere)
                .expect("a directory")
                .next()
                .is_none(),
            "nothing made through the link"
        );
    }

    /// Verifies: REQ-CI-6120. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_workspace_is_made_and_locked_in_the_directory_judged_whatever_its_path_names() {
        // The user's directory replaced after it was judged: its path naming
        // another directory than the one opened. The workspace is made, opened
        // and locked in the one judged, through its descriptor, never by its
        // path in whatever the path names meanwhile.
        let under = tempfile::tempdir().expect("a directory of the test's own");
        let judged = under.path().join("judged");
        let named = under.path().join("named");
        std::fs::create_dir(&judged).expect("made");
        std::fs::create_dir(&named).expect("made");
        let opened = std::os::fd::OwnedFd::from(std::fs::File::open(&judged).expect("opened"));
        let held = super::held(&opened, "workspace", &named.join("workspace"));
        assert!(judged.join("workspace").is_dir(), "made in the one judged");
        assert!(
            std::fs::read_dir(&named)
                .expect("a directory")
                .next()
                .is_none(),
            "nothing made by its path"
        );
        // Held: locked, and a second holder through the same directory refused.
        let again = std::panic::catch_unwind(|| {
            super::held(&opened, "workspace", &named.join("workspace"))
        })
        .expect_err("held already");
        let said = again.downcast_ref::<String>().map_or_default(String::clone);
        assert!(said.contains("could not be locked for the test"), "{said}");
        drop(held);
    }

    /// Verifies: REQ-CI-6120. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_workspace_s_lock_taken_away_as_it_was_locked_is_made_anew_and_held() {
        use std::os::unix::fs::MetadataExt as _;

        // Another run of the test passed, and took its workspace's lock away
        // as it let it go -- after this run opened it, before it locked it:
        // the lock taken then is of a file no name leads to. Made anew and
        // held, the one its path names.
        let under = tempfile::tempdir().expect("a directory of the test's own");
        let path = under.path().join("workspace");
        let lock = under.path().join("workspace.lock");
        let opened = std::os::fd::OwnedFd::from(std::fs::File::open(under.path()).expect("opened"));
        let mut taken = 0;
        let held = super::held_after(&opened, "workspace", &path, || {
            if taken == 0 {
                std::fs::remove_file(&lock).expect("taken away by the other run");
            }
            taken += 1;
        });
        assert_eq!(taken, 2, "opened twice: again after it was taken away");
        let locked = held.file().metadata().expect("the locked file");
        let named = std::fs::symlink_metadata(&lock).expect("made anew");
        assert_eq!((locked.dev(), locked.ino()), (named.dev(), named.ino()));
        assert!(path.is_dir(), "the workspace made once it is held");
        drop(held);

        // Taken away each time: given up after a few, naming it.
        let mut taken = 0;
        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            super::held_after(&opened, "workspace", &path, || {
                std::fs::remove_file(&lock).expect("taken away by the other run");
                taken += 1;
            })
        }))
        .expect_err("given up");
        let said = refused
            .downcast_ref::<String>()
            .map_or_default(String::clone);
        assert!(
            said.contains("was taken away as it was locked, each of 3 times it was made"),
            "{said}"
        );
        assert!(said.contains(&lock.display().to_string()), "{said}");
        assert_eq!(taken, 3);
    }

    /// A directory of `/var/tmp`'s for the test, named `name` and a few
    /// characters: where a process of another user reaches it by its path
    /// (FHS 3.0, 5.15), as the workspaces are, while the test's own temporary
    /// directory may lie in one only its user may enter (CONTRIBUTING.md
    /// section 5d, rule 31). The person's alone until [`opened_to_all`].
    fn in_var_tmp(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(name)
            .tempdir_in("/var/tmp")
            .expect("a directory of the test's own")
    }

    /// The directory `path` opened to every user and keeping each user's own,
    /// as `/var/tmp` itself is (its sticky bit).
    fn opened_to_all(path: &Path) {
        with_mode(path, 0o1777);
    }

    /// A run as another user than the person: ID 1 of a user namespace that
    /// maps the person to its root and the person's subordinate IDs from 1 on
    /// (`unshare --map-root-user --map-auto`, through newuidmap and newgidmap,
    /// which a namespace of the test's own, mapping one ID, cannot map again:
    /// `ci/machine-bound.tsv`), started by `setpriv` with no group of the
    /// person's; the program and its arguments given after.
    fn as_the_other_user() -> Run {
        Run::new("unshare")
            .args(["--map-root-user", "--map-auto", "setpriv"])
            .args(["--reuid=1", "--regid=1", "--clear-groups"])
            .timeout(Timeout::Start)
            .stderr_to_stdout()
    }

    /// The other user's directory of workspaces ([`as_the_other_user`]),
    /// taken away by the other when the test ends, passed or failed: the
    /// person may not take away what is in it, so the test's directory would
    /// be left in `/var/tmp`, with whatever the other's runs left there.
    struct TheOthers(std::path::PathBuf);

    impl Drop for TheOthers {
        fn drop(&mut self) {
            let removed = as_the_other_user()
                .args(["rm", "-rf", "--one-file-system"])
                .args([&self.0])
                .output();
            // A failed test's own panic is what it says; this one's only where
            // the test passed.
            if !std::thread::panicking() {
                let removed = removed.expect("run");
                assert!(
                    removed.status.success(),
                    "{}",
                    String::from_utf8_lossy(&removed.stdout)
                );
            }
        }
    }

    /// What refused a workspace taken in `under`.
    fn refused_in(under: &Path) -> String {
        let refused =
            std::panic::catch_unwind(|| called::in_directory(under)).expect_err("refused");
        refused
            .downcast_ref::<String>()
            .map_or_default(String::clone)
    }

    /// Verifies: REQ-CI-6120. Technique: fault-injection. Oracle: observation.
    #[test]
    fn a_name_of_the_user_s_that_another_user_took_first_is_refused_and_left() {
        // The attack a directory every user may write to allows: another user
        // makes the directory of the person's workspaces first, as one of the
        // person's subordinate IDs ([`as_the_other_user`]). Refused, naming
        // it, and left as it was for whoever looks at it.
        let squatted = in_var_tmp("atomos-squatted-");
        opened_to_all(squatted.path());
        let theirs = own(squatted.path());
        let _taken_away = TheOthers(theirs.clone());
        let made = as_the_other_user()
            .args(["mkdir", "-m", "700"])
            .args([&theirs])
            .output()
            .expect("run");
        assert!(
            made.status.success(),
            "{}",
            String::from_utf8_lossy(&made.stdout)
        );
        let said = refused_in(squatted.path());
        assert!(
            said.contains("is another user's, who took the name first"),
            "{said}"
        );
        assert!(said.contains(&theirs.display().to_string()), "{said}");
        // Left as it was: the other's, empty, which the person, owning the
        // directory it is in, takes away with the test's directory.
        assert_eq!(
            std::fs::remove_dir(&theirs).map_err(|error| error.kind()),
            Ok(())
        );
    }

    /// Set, to the directory of workspaces to take one in, where [`TWO_USERS`]
    /// runs as one of its two users.
    const ONE_USER_S: &str = "ATOMOS_TESTKIT_ONE_USER_S_WORKSPACES";

    /// The test of two users, by its name in this binary: the name both its
    /// users' runs take their workspaces under.
    const TWO_USERS: &str =
        "qemu::workspaces::tests::two_users_testing_one_checkout_side_by_side_meet_in_no_workspace";

    /// Verifies: REQ-CI-6120. Technique: scenario. Oracle: observation.
    #[test]
    fn two_users_testing_one_checkout_side_by_side_meet_in_no_workspace() {
        // The fault of 2026-12-25 played: one test of one checkout run by two
        // users of one machine -- the person, and one of the person's
        // subordinate IDs ([`as_the_other_user`]), another user to the kernel
        // as to the file system -- each run this test again, taking its
        // workspace as one of them ([`held_until_its_input_has_ended`]).
        // Side by side: the other's run takes one while the person's holds
        // its own, which before met the person's lock. And one after the
        // other, as on 2026-12-25: the person's run fails, its workspace kept
        // as a failed test's, then the other's takes one, which before met
        // the person's kept one, "is another user's". Each takes a workspace
        // of its own, in its own directory, with the same name there.
        if let Some(under) = std::env::var_os(ONE_USER_S) {
            held_until_its_input_has_ended(Path::new(&under));
            return;
        }
        let under = in_var_tmp("atomos-two-users-");
        // The test's own program where the other user may start it, named as
        // this one is, so that its runs name their workspaces as this one's;
        // copied before the directory is opened to all.
        let program = std::env::current_exe().expect("the test's own program");
        let copied = crate::executable::alone(&program, &under.path().join("programs"));
        opened_to_all(under.path());
        let _taken_away = TheOthers(users(under.path(), 1));
        let me = atomos_syscall::process::geteuid().as_raw();
        let name = (CHECKOUT, called::FILE, "atomos_testkit", TWO_USERS);
        let theirs = path_for(under.path(), 1, name);
        let mine = path_for(under.path(), me, name);
        let person = || Run::new(&program);
        let other = {
            let (program, under) = (copied.program().to_owned(), under.path().to_owned());
            move || {
                as_the_other_user()
                    .args([&program])
                    // A coverage run's profile, which the other user may not
                    // write where the person's go: in the test's directory,
                    // taken away with it. The lines it ran are the person's
                    // run's too.
                    .env("LLVM_PROFILE_FILE", under.join("%p.profraw"))
            }
        };

        // Side by side.
        let beside = std::sync::Arc::new(std::sync::Mutex::new(None));
        let first = one_user_s_run(person(), under.path(), "", {
            let beside = std::sync::Arc::clone(&beside);
            let (other, under) = (other.clone(), under.path().to_owned());
            move || {
                *beside.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some(one_user_s_run(other(), &under, "", || {}));
            }
        });
        let second = beside
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .unwrap_or_else(|| panic!("the other's run was never started: {first:?}"));
        passed_in(&second, &theirs);
        passed_in(&first, &mine);

        // One after the other.
        let failed = one_user_s_run(person(), under.path(), "fail", || {});
        assert!(!failed.0, "{}", failed.1);
        assert!(failed.1.contains("told to fail"), "{}", failed.1);
        assert!(mine.join("own").is_file(), "kept as a failed test's");
        passed_in(&one_user_s_run(other(), under.path(), "", || {}), &theirs);
        passed_in(&one_user_s_run(person(), under.path(), "", || {}), &mine);

        // The other's closed to the person as the person's to the other; and
        // taken away, empty, by the person, who owns the test's directory.
        let others = users(under.path(), 1);
        assert_eq!(
            std::fs::read_dir(&others)
                .map(|_| ())
                .map_err(|error| error.kind()),
            Err(std::io::ErrorKind::PermissionDenied),
            "closed to the person"
        );
        assert_eq!(
            std::fs::remove_dir(&others).map_err(|error| error.kind()),
            Ok(())
        );
    }

    /// One user's run of [`TWO_USERS`]: its workspace taken in `under`, a file
    /// of the run's own written in it, said, and held until its input has
    /// ended; told to fail, it fails, its workspace kept as a failed test's.
    fn held_until_its_input_has_ended(under: &Path) {
        let held = called::in_directory(under);
        std::fs::write(held.join("own"), "this run's").expect("a file of the run's own");
        println!("held {}", held.display());
        let mut input = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut input).expect("its input");
        assert_eq!(
            std::fs::read_to_string(held.join("own")).ok().as_deref(),
            Some("this run's"),
            "nothing of it touched by the other's run"
        );
        assert_eq!(
            input, "",
            "told to fail: its workspace kept as a failed test's"
        );
    }

    /// `run`, a program of this test's, run as one user of [`TWO_USERS`] in
    /// `under`: once it says it holds its workspace, `meanwhile` is done and
    /// `input` typed, standard input closed after it. Whether it passed, and
    /// what it said.
    fn one_user_s_run(
        run: Run,
        under: &Path,
        input: &'static str,
        meanwhile: impl FnOnce() + Send + 'static,
    ) -> (bool, String) {
        let mut meanwhile = Some(meanwhile);
        let ran = run
            .args(["--exact", TWO_USERS, "--nocapture"])
            .env(ONE_USER_S, under)
            .timeout(Timeout::Start)
            .stderr_to_stdout()
            .answering(move |said: &str| match (held_in(said), meanwhile.take()) {
                (Some(_), Some(meanwhile)) => {
                    meanwhile();
                    Answer::Last(input.to_owned())
                }
                (_, unheld) => {
                    meanwhile = unheld;
                    Answer::Waiting
                }
            })
            .output()
            .expect("a user's run");
        (
            ran.status.success(),
            String::from_utf8_lossy(&ran.stdout).into_owned(),
        )
    }

    /// The path a user's run of [`TWO_USERS`] said it held, from all it said.
    fn held_in(said: &str) -> Option<std::path::PathBuf> {
        said.lines()
            .find_map(|line| line.strip_prefix("held "))
            .map(std::path::PathBuf::from)
    }

    /// That a user's run, as [`one_user_s_run`] says it, passed and held the
    /// workspace `at`.
    fn passed_in((passed, said): &(bool, String), at: &Path) {
        assert!(*passed, "{said}");
        assert!(said.contains("test result: ok. 1 passed"), "{said}");
        assert_eq!(held_in(said).as_deref(), Some(at), "{said}");
    }
}
