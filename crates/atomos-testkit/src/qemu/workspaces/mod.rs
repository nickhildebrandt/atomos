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
    let held = held(&own, &named_for(CHECKOUT, caller, program, test), &path);
    emptied_within(&path);
    let mut named = path.clone().into_os_string();
    named.push(".test");
    let named = PathBuf::from(named);
    written_anew(&named, &format!("{caller}: {test}\n"));
    Workspace {
        path,
        named,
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

/// What a directory is opened with: never through a link, never a file --
/// and closed in every program the test starts, as `atomos_syscall::fs`
/// opens every descriptor (`O_CLOEXEC`).
const A_DIRECTORY: OFlags = OFlags::DIRECTORY.union(OFlags::NOFOLLOW);

/// The workspace `name` in the user's directory `own`, made there where it
/// is missing and locked for this holder alone, both through the
/// directory's descriptor: made in the directory judged
/// ([`own_directory`]) and in no other. `path` is the workspace's path,
/// which the test is given and which names the same directory: the user's
/// directory, in one that keeps each user's own, only the user or the
/// superuser can replace once it is theirs.
///
/// # Panics
///
/// If it cannot be made or opened -- a file or a link in its place, which
/// is never followed -- if another holds it -- another run of the test, or
/// this test already -- or if another user owns it, naming it.
pub(super) fn held(
    own: &OwnedFd,
    name: &str,
    path: &Path,
) -> atomos_syscall_process::locked::Locked {
    held_after(own, name, path, || {})
}

/// [`held`], `meanwhile` run each time between the workspace opened and
/// locked: where a test plays another run's doing then.
///
/// # Panics
///
/// As [`held`], and where the workspace was taken away as it was locked
/// each of [`TRIES`] times.
pub(super) fn held_after(
    own: &OwnedFd,
    name: &str,
    path: &Path,
    mut meanwhile: impl FnMut(),
) -> atomos_syscall_process::locked::Locked {
    use std::os::unix::fs::MetadataExt as _;
    // Again where the workspace was taken away between opened and locked --
    // by another run of the test that passed and took its own away as it
    // let it go: the lock held is then of a directory no name leads to any
    // more (its links none), and the workspace is made anew. A few times:
    // a file system that said no links of a directory there is would
    // otherwise be tried for ever.
    let held = std::iter::repeat_with(|| {
        let directory = opened(own, name, path);
        meanwhile();
        let held = locked(directory, path);
        let links = held
            .file()
            .metadata()
            .expect("the locked directory")
            .nlink();
        (links > 0).then_some(held)
    })
    .take(TRIES)
    .flatten()
    .next()
    .unwrap_or_else(|| {
        panic!(
            "{} was taken away as it was locked, each of {TRIES} times it was made: another \
             run of the test takes it away as fast, or its file system says no links of a \
             directory that is there",
            path.display()
        )
    });
    // Never a test's files in another's directory: in the user's own
    // directory only the superuser can make one of another's.
    assert_eq!(
        held.file().metadata().expect("the locked directory").uid(),
        atomos_syscall::process::geteuid().as_raw(),
        "{} is another user's",
        path.display()
    );
    held
}

/// How often [`held_after`] makes and locks a workspace taken away as it
/// was locked before it gives up.
const TRIES: usize = 3;

/// The workspace `name` in `own`, made where it is missing, and opened.
///
/// # Panics
///
/// If it cannot be made or opened -- a file or a link in its place, which
/// is never followed -- naming `path`.
fn opened(own: &OwnedFd, name: &str, path: &Path) -> std::fs::File {
    let opened = match atomos_syscall::fs::mkdirat(own, name, Mode::from_bits_truncate(0o777)) {
        Err(errno) if errno != atomos_syscall_process::Errno::EXIST => Err(errno),
        // Read, as a lock (`flock(2)`) is only taken on what is open.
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

/// The open workspace `directory` locked for this holder alone.
///
/// # Panics
///
/// If another holds it -- another run of the test, or this test already --
/// naming `path`.
fn locked(directory: std::fs::File, path: &Path) -> atomos_syscall_process::locked::Locked {
    match atomos_syscall_process::locked::Locked::try_exclusive(directory) {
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
    /// The directory's lock, let go after the directory is taken away.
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
            }
            Ok(()) => {}
        }
    }
}

#[cfg(test)]
mod tests;
