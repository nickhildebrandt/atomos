// SPDX-License-Identifier: Apache-2.0

//! A test's workspace: the directory of its own a QEMU test's machines,
//! images and pools are made in, named by the test, locked while it holds
//! it and taken away when it passes.

use std::path::{Path, PathBuf};

use atomos_checksum::fnv;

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
    // The prefix is written here, never by `named_for`: whatever name a
    // changed `named_for` made, the path is a directory of `under`'s own,
    // never `under` itself, which the emptying would take away.
    let path = under.join(format!(
        "{NAMED}{}",
        named_for(CHECKOUT, caller, program, test)
    ));
    if let Err(error) = std::fs::create_dir_all(&path) {
        panic!(
            "{} could not be made for the test: {}",
            path.display(),
            atomos_error::said(&error)
        );
    }
    let beside = |extension: &str| {
        let mut named = path.clone().into_os_string();
        named.push(extension);
        PathBuf::from(named)
    };
    let lock = beside(".lock");
    let held = held(&lock);
    owned(&path);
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
/// predictable in a directory every user may write to, where a link left
/// in its place would lead the write into a file of another's choosing, and
/// a file made here is this user's own, as the workspace beside it is.
///
/// # Panics
///
/// If what is there cannot be taken away -- another user's, in a directory
/// that keeps each user's own -- or the file cannot be made, naming it.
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

/// The workspace's lock, the file `path` beside it, taken for this holder
/// alone: made where it is not there, never through a link.
///
/// A file beside the directory, never the directory: what a test runs
/// writes in the workspace, and `atomos` locks every directory it writes
/// in for the write (`atomos_yaml_edit`'s writer, roadmap M0.646), so a
/// lock the test held on the directory itself held every `atomos admin
/// init` the test ran there until its own 60 s were up, waiting for the
/// test's own process (cut 7's QEMU rows, 2026-12-31).
///
/// # Panics
///
/// If another holds it -- another run of the test, or this test already --
/// if it was taken away between its opening and its lock, which leaves a
/// lock no path names, if something other than a file is there, or if
/// another user owns it.
fn held(path: &Path) -> atomos_syscall_process::locked::Locked {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    // Made where it is not there -- `create_new` makes it or finds a name
    // there, a link among them, which it never follows -- then opened as
    // the file the name is, a link refused.
    let made = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path);
    if let Err(error) = made
        && error.kind() != std::io::ErrorKind::AlreadyExists
    {
        panic!(
            "{} could not be made for the test: {}",
            path.display(),
            atomos_error::said(&error)
        );
    }
    let lock = atomos_syscall_process::file::regular(path).unwrap_or_else(|error| {
        panic!(
            "{} could not be opened for the test: {}",
            path.display(),
            atomos_error::said(&error)
        )
    });
    let held = match atomos_syscall_process::locked::Locked::try_exclusive(lock) {
        Ok(held) => held,
        Err(untaken) => panic!(
            "{} could not be locked for the test -- another run of the test holds it, or this \
             test does already: a test takes one workspace, and a directory of it for each of \
             its machines (`Workspace::directory`): {}",
            path.display(),
            atomos_error::said(&std::io::Error::from(untaken))
        ),
    };
    let locked = held.file().metadata().expect("the locked file");
    let named = std::fs::symlink_metadata(path).ok();
    assert!(
        named.is_some_and(|named| (named.dev(), named.ino()) == (locked.dev(), locked.ino())),
        "{} was taken away by another run as this one locked it",
        path.display()
    );
    // In a directory every user may write to, a name anyone may take first:
    // never a test's files in another's directory.
    assert_eq!(
        locked.uid(),
        atomos_syscall::process::geteuid().as_raw(),
        "{} is another user's",
        path.display()
    );
    held
}

/// The workspace `path` held to be a directory, no link, and this user's
/// own, once its lock is had: never a test's files in another's directory.
///
/// # Panics
///
/// If it is not.
fn owned(path: &Path) {
    use std::os::unix::fs::MetadataExt as _;
    let found = std::fs::symlink_metadata(path).ok();
    assert!(
        found.as_ref().is_some_and(std::fs::Metadata::is_dir),
        "{} is no directory of the test's",
        path.display()
    );
    assert_eq!(
        found.map(|found| found.uid()),
        Some(atomos_syscall::process::geteuid().as_raw()),
        "{} is another user's",
        path.display()
    );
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

/// How every test's directory's name begins, before [`named_for`]'s digits.
const NAMED: &str = "atomos-qemu-";

/// The test's directory ([`workspace`](super::workspace)) that `path` lies
/// in, or is: the nearest of its ancestors named as a test's directory is
/// named -- `atomos-qemu-`, six hexadecimal digits of the checkout, `-`,
/// twelve of the test, as the workspace is named. None where it lies in no test's
/// directory. What a helper given only a path in it -- a key, a disk --
/// keeps a file of the test's own in, beside the files the test made.
#[must_use]
pub fn workspace_holding(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .find(|ancestor| {
            ancestor
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_prefix(NAMED))
                .and_then(|digits| digits.split_once('-'))
                .is_some_and(|(checkout, test)| {
                    checkout.len() == 6
                        && test.len() == 12
                        && [checkout, test]
                            .iter()
                            .all(|part| part.bytes().all(|byte| byte.is_ascii_hexdigit()))
                })
        })
        .map(Path::to_path_buf)
}

/// Where tests' directories are: on a disk, not in a temporary directory
/// that is memory (§10). How long its path is matters to no socket: each
/// is named in its machine's directory (`atomos_qemu::directory`).
pub(super) const WORKSPACES: &str = "/var/tmp";

/// The checkout this crate was built in: what tells two checkouts' tests
/// apart.
pub(super) const CHECKOUT: &str = env!("CARGO_MANIFEST_DIR");

/// A test's directory's name after `atomos-qemu-`: six hexadecimal digits
/// of the checkout's path, which every directory of one checkout begins
/// with, and twelve of the test's identity -- the source file that asks,
/// which tells two packages' test programs of one name apart, the test
/// program's crate and the test's name within it. Digits rather than the
/// names: a test's name is up to a hundred characters, and a path that
/// long is wider than the frame a command's summary sets a file's path in
/// (`atomos-cli`'s `tests/common/summary.rs`). Forty-eight bits: three
/// hundred tests of a checkout are 44,850 pairs, so two of them share a
/// name with a chance of 44,850 / 2^48, about 1.6e-10 -- once in some six
/// billion checkouts -- and where they did, the lock refuses the second
/// rather than sharing it.
pub(super) fn named_for(checkout: &str, caller: &str, program: &str, test: &str) -> String {
    format!(
        "{:06x}-{:012x}",
        fnv1a([checkout]) & 0xff_ffff,
        fnv1a([caller, program, test]) & 0xffff_ffff_ffff
    )
}

/// FNV-1a over `parts`, a NUL after each, which none holds: an identity
/// told apart by its parts, never by where one ends. The workspace's one
/// FNV-1a, atomos-checksum's.
fn fnv1a<const N: usize>(parts: [&str; N]) -> u64 {
    parts.iter().fold(fnv::START, |carried, part| {
        fnv::hash(&[0], fnv::hash(part.as_bytes(), carried))
    })
}

/// The file in a failed test's workspace that says why its record could
/// not be kept, where it could not.
const RECORD_UNKEPT: &str = "record-unkept";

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
        // test's is; one that failed already says it in its workspace, which
        // is kept, in the file `RECORD_UNKEPT`: the test kit writes nothing on
        // a test program's standard error by hand (CONTRIBUTING.md §6b).
        let passed = !std::thread::panicking();
        match crate::evidence::end(passed) {
            Err(unkept) if passed => panic!("{}", atomos_error::said(&unkept)),
            Err(unkept) => {
                let said = format!("{}\n", atomos_error::said(&unkept));
                let _ = std::fs::write(self.path.join(RECORD_UNKEPT), said);
            }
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
    use std::path::{Path, PathBuf};

    use super::{named_for, workspace_holding};

    /// Partitions of a path: in a test's directory, deep or the directory
    /// itself, under any place; in a directory merely named alike, or in
    /// none. Oracle: the names `named_for` makes.
    /// Verifies: M0.572
    #[test]
    fn the_test_s_directory_a_path_lies_in_is_found_by_its_name() {
        let named = format!("atomos-qemu-{}", named_for("/c", "tests/a.rs", "a", "t"));
        let workspace = Path::new("/var/tmp").join(&named);
        assert_eq!(
            workspace_holding(&workspace.join("first/keys/ssh-root")),
            Some(workspace.clone())
        );
        assert_eq!(workspace_holding(&workspace), Some(workspace.clone()));
        let elsewhere = PathBuf::from("/tmp/x").join(&named).join("ada");
        assert_eq!(
            workspace_holding(&elsewhere),
            elsewhere.parent().map(Path::to_path_buf)
        );
        assert_eq!(
            workspace_holding(Path::new("/var/tmp/atomos-qemu-keys/ssh-root")),
            None
        );
        assert_eq!(
            workspace_holding(Path::new("/var/tmp/atomos-qemu-0123456-0123456789ab/x")),
            None
        );
        assert_eq!(
            workspace_holding(Path::new("/var/tmp/atomos-qemu-01234g-0123456789ab/x")),
            None
        );
        assert_eq!(
            workspace_holding(Path::new("/home/someone/keys/ssh-root")),
            None
        );
    }
}
