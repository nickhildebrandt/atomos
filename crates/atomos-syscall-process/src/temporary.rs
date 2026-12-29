// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A directory of its own for as long as one is needed: made under a name
//! no other has, its owner's alone, and removed with everything in it when
//! it is dropped -- the one temporary directory of atomos, a program's and
//! a test's (CONTRIBUTING §5d rule 31, D-20261227-1953).
//!
//! A program's and a test's differ in two things. A test's is named by the
//! test that makes it -- the name its harness says ([`RunningTest`]), or
//! else the name of the thread the harness runs it on -- and made in the
//! test's place: under the test crate's
//! `CARGO_TARGET_TMPDIR` in an integration test, in the system's temporary
//! directory in a unit test, where Cargo sets none. And what of a test's
//! cannot be removed fails the test, as Go's `testing.T.TempDir` fails it:
//! a test that leaves what its directory's removal cannot take -- a mount,
//! a file a child it did not end still writes -- has a defect no later run
//! should meet. A program's leaves it, as a crash would, for its owner's
//! next start to find. Either way a directory a test or a program made
//! unwritable on purpose is made writable again first, as pytest's
//! removal of its `tmp_path` does: the one cause a removal is tried twice
//! for. The directory goes when its value is dropped, also while a test's
//! panic unwinds, as the test harness's own catch of every test's panic
//! does (the test `a_test_s_directory_goes_while_its_panic_unwinds`).

use std::ffi::{CString, OsString};
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use crate::Errno;
use crate::file::{At, mkdirat};

/// The longest a test's name stands in its directory's name, in bytes: the
/// beginning of the test's own function's name, short enough that a socket
/// a test binds by its path in a directory in the system's temporary
/// directory still fits an address (`sun_path`, 108 bytes).
const NAME_ROOM: usize = 32;

/// A directory made for a while, removed when it is dropped unless it is
/// [kept](Self::keep).
#[derive(Debug)]
pub struct TemporaryDirectory {
    /// Where it is; none once it is kept.
    path: Option<PathBuf>,
    /// Whose it is: what a removal that fails is to it.
    owner: Owner,
}

/// Whose a directory is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Owner {
    /// A program's: what cannot be removed stays.
    Program,
    /// A test's: what cannot be removed fails the test.
    Test,
}

impl TemporaryDirectory {
    /// A new directory of a program's in `parent`, named `prefix` and 16
    /// random hexadecimal digits, mode `0700`.
    ///
    /// # Errors
    ///
    /// What the kernel answered: `parent` is not there or not writable,
    /// or -- by a writer that knew the name in advance, which none can --
    /// the name is taken.
    pub fn new_in(parent: &Path, prefix: &str) -> Result<Self, io::Error> {
        Self::made(parent, prefix, Owner::Program)
    }

    /// A new directory of a program's in the system's temporary directory,
    /// `TMPDIR` or `/tmp`, as [`new_in`](Self::new_in) names it: for a
    /// program whose files have no place of their own, such as the CI's
    /// driver's copies of a tree.
    ///
    /// # Errors
    ///
    /// As [`new_in`](Self::new_in).
    pub fn new(prefix: &str) -> Result<Self, io::Error> {
        Self::made(&system_temporary_directory(), prefix, Owner::Program)
    }

    /// A new directory of a program's in the system's temporary directory,
    /// named `prefix` and six random characters of `0-9` and `a-z`, mode
    /// `0700`: for a directory whose path has a budget -- a socket's
    /// address holds 107 bytes of a path below it -- made where the
    /// temporary directory is the program's own, so that no other writer
    /// meets on its 31 bits; the CI driver's places of a job
    /// (REQ-CI-773).
    ///
    /// # Errors
    ///
    /// As [`new_in`](Self::new_in).
    pub fn new_short(prefix: &str) -> Result<Self, io::Error> {
        Self::new_short_in(&system_temporary_directory(), prefix)
    }

    /// As [`new_short`](Self::new_short), in `parent`.
    ///
    /// # Errors
    ///
    /// As [`new_in`](Self::new_in).
    pub fn new_short_in(parent: &Path, prefix: &str) -> Result<Self, io::Error> {
        let path = parent.join(short_random_name(prefix)?);
        let named = CString::new(path.as_os_str().as_bytes())?;
        mkdirat(At::WorkingDirectory, &named, 0o700)?;
        Ok(Self {
            path: Some(path),
            owner: Owner::Program,
        })
    }

    /// A new directory of the running test's own in its place: under
    /// `target`, the test crate's `CARGO_TARGET_TMPDIR` as
    /// `option_env!` reads it where the test is compiled, or in the
    /// system's temporary directory where Cargo sets none, in a unit test;
    /// named by the test, as [`for_test_in`](Self::for_test_in) names it.
    ///
    /// # Errors
    ///
    /// As [`new_in`](Self::new_in).
    pub fn for_test(target: Option<&str>) -> Result<Self, io::Error> {
        Self::for_test_as(target, &running_test())
    }

    /// A new directory of a test's own in its place, as
    /// [`for_test`](Self::for_test) makes it, but named by `name` rather
    /// than by the thread it runs on.
    fn for_test_as(target: Option<&str>, name: &str) -> Result<Self, io::Error> {
        let prefix = format!("{}-", test_name(Some(name)));
        match target {
            Some(target) => Self::made(Path::new(target), &prefix, Owner::Test),
            None => Self::made(&system_temporary_directory(), &prefix, Owner::Test),
        }
    }

    /// A new directory of the running test's own in `parent`, named by the
    /// test -- the name its harness says it runs by ([`RunningTest`]), else
    /// its thread's name: of that name's last `::`-separated part, the
    /// first 32 bytes, each character but a letter, a digit,
    /// `_` and `-` written as `_` -- a `-` and 16 random hexadecimal
    /// digits, mode `0700`; what of it cannot be removed when it is
    /// dropped fails the test.
    ///
    /// # Errors
    ///
    /// As [`new_in`](Self::new_in).
    pub fn for_test_in(parent: &Path) -> Result<Self, io::Error> {
        let name = test_name(Some(&running_test()));
        Self::made(parent, &format!("{name}-"), Owner::Test)
    }

    /// A new directory of the running test's own in `parent`, named
    /// `prefix` and 16 random hexadecimal digits rather than by the test:
    /// for a directory whose path must stay short, a socket's.
    ///
    /// # Errors
    ///
    /// As [`new_in`](Self::new_in).
    pub fn for_test_named(parent: &Path, prefix: &str) -> Result<Self, io::Error> {
        Self::made(parent, prefix, Owner::Test)
    }

    /// The place a test's directory is made in where its crate names none,
    /// a unit test's: the system's temporary directory, `TMPDIR` or `/tmp`.
    #[must_use]
    pub fn system_place() -> PathBuf {
        system_temporary_directory()
    }

    /// The directory made, `prefix` and 16 random hexadecimal digits in
    /// `parent`, of mode `0700`.
    fn made(parent: &Path, prefix: &str, owner: Owner) -> Result<Self, io::Error> {
        let path = parent.join(random_name(prefix)?);
        let named = CString::new(path.as_os_str().as_bytes())?;
        mkdirat(At::WorkingDirectory, &named, 0o700)?;
        Ok(Self {
            path: Some(path),
            owner,
        })
    }

    /// Where it is.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.path.as_deref().unwrap_or(Path::new(""))
    }

    /// Where it is, no longer removed: its owner removes it.
    #[must_use]
    pub fn keep(mut self) -> PathBuf {
        self.path.take().unwrap_or_default()
    }

    /// Removed now, with everything in it, as a drop removes it, but what
    /// kept it from being removed answered rather than left or failing
    /// the test: for an owner that says what it could not take away.
    ///
    /// # Errors
    ///
    /// What the removal met: a directory no longer there, which another
    /// took away, a file a directory in it holds that is not its owner's
    /// to remove, a mount on it.
    pub fn remove(mut self) -> Result<(), io::Error> {
        // No path only after `keep`, which takes the directory as `remove` does.
        self.path.take().map_or(Ok(()), |path| {
            std::fs::symlink_metadata(&path)?;
            removed(&path)
        })
    }
}

impl AsRef<Path> for TemporaryDirectory {
    fn as_ref(&self) -> &Path {
        self.path()
    }
}

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let removal = removed(&path);
            if let Some(said) = leftover(self.owner, &path, removal, std::thread::panicking()) {
                panic!("{said}");
            }
        }
    }
}

/// A new file of no name in the system's temporary directory, `TMPDIR` or
/// `/tmp`, open for reading and writing: the kernel removes it with its
/// last descriptor, so nothing of it is ever left (`O_TMPFILE`).
///
/// # Errors
///
/// What the kernel answered: the directory is not there or not writable,
/// or its file system makes no file without a name.
pub fn unnamed_file() -> Result<std::fs::File, io::Error> {
    unnamed_file_in(&system_temporary_directory())
}

/// A new file of no name in `directory`, open for reading and writing, of
/// mode `0600`: the kernel removes it with its last descriptor
/// (`O_TMPFILE`).
///
/// # Errors
///
/// As [`unnamed_file`].
pub fn unnamed_file_in(directory: &Path) -> Result<std::fs::File, io::Error> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_TMPFILE)
        .mode(0o600)
        .open(directory)
}

/// The tests the process's harnesses say run now ([`RunningTest`]), each
/// with the thread it was said on, the latest last: a harness that runs one
/// test at a time on the process's own thread, whose name, `main`, names no
/// test.
static RUNNING: std::sync::Mutex<Vec<(std::thread::ThreadId, String)>> =
    std::sync::Mutex::new(Vec::new());

/// The tests said to run now, however a thread that panicked left them.
fn running() -> std::sync::MutexGuard<'static, Vec<(std::thread::ThreadId, String)>> {
    RUNNING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The test a harness runs on the process's own thread, said for as long
/// as this stands: what a test's directory is named by before its
/// thread's name ([`TemporaryDirectory::for_test`]) -- on the thread that
/// said it, and on one whose own name names no test (none, or `main`): a
/// thread another test runs on under libtest keeps the name it has -- and
/// what else of the test asks which test runs. A harness says it as the
/// test begins and drops it as the test ends, after a panic too; the test
/// said before it, if one, is the running one again then.
#[derive(Debug)]
#[must_use = "the test is said to run only for as long as this stands"]
pub struct RunningTest {
    /// The thread it was said on.
    thread: std::thread::ThreadId,
    /// The test said.
    name: String,
}

impl RunningTest {
    /// `name` said as the test the process runs now, on this thread.
    pub fn said(name: &str) -> Self {
        let said = Self {
            thread: std::thread::current().id(),
            name: name.to_owned(),
        };
        running().push((said.thread, said.name.clone()));
        said
    }

    /// The test a harness says runs now: the latest said on this thread,
    /// else the latest said at all; none where none is said.
    #[must_use]
    pub fn name() -> Option<String> {
        let here = std::thread::current().id();
        let running = running();
        running
            .iter()
            .rev()
            .find(|(thread, _)| *thread == here)
            .or_else(|| running.last())
            .map(|(_, name)| name.clone())
    }
}

impl Drop for RunningTest {
    fn drop(&mut self) {
        // Its own entry, the latest of its thread's of its name: one a
        // guard said before it on its thread stands again.
        let mut running = running();
        let own = running
            .iter()
            .rposition(|(thread, name)| *thread == self.thread && *name == self.name);
        let _unsaid = own.map(|at| running.remove(at));
    }
}

/// The running test's name: its harness's word ([`RunningTest`]) said on
/// this thread, else its thread's name where that names a test, else the
/// latest word said on any thread; empty where nothing names one.
fn running_test() -> String {
    let thread = std::thread::current();
    let here = thread.id();
    let own = thread
        .name()
        .filter(|name| !name.is_empty() && *name != "main");
    let running = running();
    let said_here = running.iter().rev().find(|(by, _)| *by == here);
    match (said_here, own) {
        (Some((_, name)), _) => name.clone(),
        (None, Some(own)) => own.to_owned(),
        (None, None) => running
            .last()
            .map_or_else(String::new, |(_, name)| name.clone()),
    }
}

/// The system's temporary directory, `TMPDIR` or `/tmp`.
#[expect(
    clippy::disallowed_methods,
    reason = "the temporary directory's one way to the system's temporary directory (§5d rule 31)"
)]
fn system_temporary_directory() -> PathBuf {
    std::env::temp_dir()
}

/// `path` removed with everything in it: once, and where a directory in it
/// refused, once more after every directory in it is its owner's to write
/// again. One already gone is removed.
fn removed(path: &Path) -> Result<(), io::Error> {
    match std::fs::remove_dir_all(path) {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            writable(path)?;
            gone(std::fs::remove_dir_all(path))
        }
        removal => gone(removal),
    }
}

/// A removal's answer, a path already gone counted as removed.
fn gone(removal: Result<(), io::Error>) -> Result<(), io::Error> {
    match removal {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        removal => removal,
    }
}

/// Every directory at and beneath `path` given its owner's reading,
/// writing and searching; no symbolic link followed.
fn writable(path: &Path) -> Result<(), io::Error> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_dir() {
        return Ok(());
    }
    let mode = metadata.permissions().mode();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode | 0o700))?;
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            writable(&entry.path())?;
        }
    }
    Ok(())
}

/// What a directory's removal that failed says, if anything: a test's
/// fails the test, but while it panics already, which a second panic would
/// turn into the harness's abort; a program's stays unsaid.
fn leftover(
    owner: Owner,
    path: &Path,
    removal: Result<(), io::Error>,
    panicking: bool,
) -> Option<String> {
    match (owner, removal) {
        (Owner::Test, Err(error)) if !panicking => Some(format!(
            "the test's directory {} could not be removed: {}; the test left what its \
             removal cannot take",
            path.display(),
            atomos_error::said(&error)
        )),
        _ => None,
    }
}

/// A test's name as a directory's begins: the last part of `name`'s path,
/// the test's function, every byte but an ASCII letter, digit, `_` and `-`
/// as `_`, its first [`NAME_ROOM`] bytes; `test` where nothing names the
/// test: no harness said one ([`RunningTest`]), and its thread has no name
/// or is the process's main thread.
fn test_name(name: Option<&str>) -> String {
    let name = match name {
        Some(name) if !name.is_empty() && name != "main" => name,
        _ => "test",
    };
    let function = name.rsplit("::").next().unwrap_or(name);
    function
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '_' | '-') {
                character
            } else {
                '_'
            }
        })
        .take(NAME_ROOM)
        .collect()
}

/// `prefix` and 64 bits of the kernel's randomness, in 16 lowercase
/// hexadecimal digits: a name no other writer meets on, which a sweep
/// knows by its form -- a temporary directory's, a replacement's own, a
/// hidden name a program makes beside what it moves into place.
///
/// # Errors
///
/// What the kernel's randomness answered.
pub fn random_name(prefix: &str) -> Result<OsString, Errno> {
    let mut random = [0_u8; 8];
    crate::random::fill(&mut random)?;
    let number = u64::from_be_bytes(random);
    Ok(OsString::from(format!("{prefix}{number:016x}")))
}

/// `prefix` and six characters of `0-9` and `a-z` drawn from 64 bits of
/// the kernel's randomness: [`TemporaryDirectory::new_short`]'s name.
fn short_random_name(prefix: &str) -> Result<OsString, Errno> {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut random = [0_u8; 8];
    crate::random::fill(&mut random)?;
    let mut number = u64::from_be_bytes(random);
    let mut name = prefix.to_owned();
    for _ in 0..6 {
        let digit = usize::try_from(number % 36).unwrap_or_default();
        name.push(char::from(DIGITS.get(digit).copied().unwrap_or(b'0')));
        number /= 36;
    }
    Ok(OsString::from(name))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;

    use super::{
        NAME_ROOM, Owner, RunningTest, TemporaryDirectory, leftover, test_name, unnamed_file,
        unnamed_file_in,
    };

    /// What a thread named `name` that makes a directory by `make` in
    /// `parent`, hands its path out and then runs `then` ends in: the path,
    /// and the thread's panic said, if it panicked.
    fn on_a_thread(
        name: &str,
        parent: &Path,
        make: fn(&Path) -> TemporaryDirectory,
        then: fn(&Path),
    ) -> (PathBuf, Option<String>) {
        let (sender, receiver) = mpsc::channel();
        let parent = parent.to_owned();
        let joined = std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                let directory = make(&parent);
                sender.send(directory.path().to_owned()).expect("sent");
                then(directory.path());
            })
            .expect("a thread")
            .join();
        let path = receiver.recv().expect("the directory's path");
        let said = joined.err().map(|panic| {
            panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|said| (*said).to_owned()))
                .unwrap_or_default()
        });
        (path, said)
    }

    /// Verifies: REQ-FILE-5. Technique: state transition -- made, filled,
    /// dropped. Oracle: specification -- its owner's alone, named by its
    /// prefix and 16 hexadecimal digits, and gone with what it held.
    #[test]
    fn a_temporary_directory_is_its_owner_s_and_goes_with_what_it_holds() {
        let parent = TemporaryDirectory::for_test(None).expect("a directory of the test's own");
        let made = TemporaryDirectory::new_in(parent.path(), "member-").expect("made");
        let path = made.path().to_owned();
        let name = path
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        let digits = name.strip_prefix("member-").expect("its prefix");
        assert_eq!(digits.len(), 16);
        assert!(digits.chars().all(|digit| digit.is_ascii_hexdigit()));
        let permissions = fs::metadata(&path).expect("there").permissions().mode();
        assert_eq!(permissions & 0o7777, 0o700);
        fs::create_dir(path.join("inner")).expect("made");
        fs::write(path.join("inner/file"), b"held").expect("written");
        let other = TemporaryDirectory::new_in(parent.path(), "member-").expect("made");
        assert_ne!(other.path(), path, "two are never one");
        assert_eq!(
            made.as_ref(),
            path.as_path(),
            "its path as a path's reference"
        );
        drop(made);
        assert!(!path.exists());
        assert!(other.path().is_dir());
    }

    /// Verifies: REQ-CI-773. Technique: state transition -- made short,
    /// dropped. Oracle: specification -- its prefix and six characters of
    /// `0-9` and `a-z`, its owner's alone, in the system's temporary
    /// directory or the parent given, and gone when dropped.
    #[test]
    fn a_short_directory_is_named_in_six_characters_and_goes() {
        let parent = TemporaryDirectory::for_test(None).expect("a directory of the test's own");
        for made in [
            TemporaryDirectory::new_short_in(parent.path(), "c").expect("made"),
            TemporaryDirectory::new_short("c").expect("made"),
        ] {
            let path = made.path().to_owned();
            let name = path
                .file_name()
                .expect("a name")
                .to_string_lossy()
                .into_owned();
            let drawn = name.strip_prefix('c').expect("its prefix");
            assert_eq!(drawn.len(), 6, "{name}");
            assert!(
                drawn
                    .chars()
                    .all(|character| character.is_ascii_digit() || character.is_ascii_lowercase()),
                "{name}"
            );
            let permissions = fs::metadata(&path).expect("there").permissions().mode();
            assert_eq!(permissions & 0o7777, 0o700);
            drop(made);
            assert!(!path.exists());
        }
        let short = TemporaryDirectory::new_short("c").expect("made");
        assert_eq!(
            short.path().parent(),
            Some(super::system_temporary_directory().as_path()),
            "in the system's temporary directory"
        );
    }

    /// Verifies: REQ-FILE-5. Technique: state transition -- kept, then
    /// dropped. Oracle: specification -- a kept directory stays.
    #[test]
    fn a_kept_directory_stays() {
        let parent = TemporaryDirectory::for_test(None).expect("a directory of the test's own");
        let made = TemporaryDirectory::new_in(parent.path(), "kept-").expect("made");
        let path = made.keep();
        assert!(path.is_dir());
        fs::remove_dir(&path).expect("its owner removes it");
    }

    /// Verifies: REQ-FILE-5. Technique: equivalence partitioning -- a
    /// parent that is not there. Oracle: specification -- the kernel's
    /// answer.
    #[test]
    fn a_parent_that_is_not_there_is_answered() {
        let parent = TemporaryDirectory::for_test(None).expect("a directory of the test's own");
        let error =
            TemporaryDirectory::new_in(&parent.path().join("absent"), "x-").expect_err("no parent");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    /// Verifies: REQ-FILE-5. Technique: equivalence partitioning -- a
    /// program's and a unit test's directory, made where no place is
    /// given. Oracle: specification -- both lie in the system's temporary
    /// directory, the test's named by the test.
    #[test]
    fn a_directory_with_no_place_given_lies_in_the_system_s_temporary_directory() {
        let program = TemporaryDirectory::new("atomos-program-").expect("made");
        let test = TemporaryDirectory::for_test(None).expect("made");
        #[expect(
            clippy::disallowed_methods,
            reason = "the test of the system's place, beside its one way (§5d rule 31)"
        )]
        let system = TemporaryDirectory::system_place();
        assert_eq!(system, super::system_temporary_directory());
        assert_eq!(program.path().parent(), Some(system.as_path()));
        assert_eq!(test.path().parent(), Some(system.as_path()));
        let name = test
            .path()
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        assert!(
            name.starts_with("a_directory_with_no_place_given_-"),
            "{name} names its test"
        );
    }

    /// Verifies: REQ-FILE-9. Technique: example-based -- a test's
    /// directory under the place its crate's `CARGO_TARGET_TMPDIR` names.
    /// Oracle: specification -- it lies there, named by the test's
    /// function, a `-` and 16 hexadecimal digits.
    #[test]
    fn a_test_s_directory_lies_in_its_place_named_by_its_test() {
        let place = TemporaryDirectory::for_test(None).expect("a directory of the test's own");
        let made = TemporaryDirectory::for_test(place.path().to_str()).expect("made");
        assert_eq!(made.path().parent(), Some(place.path()));
        let name = made
            .path()
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        let (named, digits) = name.rsplit_once('-').expect("named, then its digits");
        assert!(
            named.ends_with("a_test_s_directory_lies_in_its_p"),
            "{named}"
        );
        assert_eq!(digits.len(), 16);
    }

    /// Verifies: REQ-FILE-9. Technique: equivalence partitioning -- a
    /// thread's name: none, empty, the main thread's, a test's path, one
    /// longer than the room, one with bytes no file's name should hold.
    /// Oracle: specification -- `test`, the path's last part, its
    /// beginning, those bytes as `_`.
    #[test]
    fn a_test_s_name_is_said_as_a_file_s() {
        assert_eq!(test_name(None), "test");
        assert_eq!(test_name(Some("")), "test");
        assert_eq!(test_name(Some("main")), "test");
        assert_eq!(test_name(Some("tests::topic::its_case")), "its_case");
        assert_eq!(test_name(Some("a b/c.d")), "a_b_c_d");
        let long = format!("tests::{}end", "x".repeat(100));
        let said = test_name(Some(&long));
        assert_eq!(said.len(), NAME_ROOM);
        assert_eq!(said, "x".repeat(NAME_ROOM));
    }

    /// Verifies: REQ-FILE-9. Technique: error guessing -- a test that
    /// panics while its directory is held, on a thread as the test harness
    /// runs every test, the panic caught as the harness catches it.
    /// Oracle: specification -- the directory is gone once the panic has
    /// unwound.
    #[test]
    fn a_test_s_directory_goes_while_its_panic_unwinds() {
        let parent = TemporaryDirectory::for_test(None).expect("a directory of the test's own");
        let (path, said) = on_a_thread(
            "temporary::tests::panicking",
            parent.path(),
            |parent| TemporaryDirectory::for_test_in(parent).expect("made"),
            |path| {
                fs::write(path.join("file"), b"held").expect("written");
                panic!("the test fails");
            },
        );
        assert_eq!(said.as_deref(), Some("the test fails"));
        assert!(!path.exists(), "{} is gone", path.display());
        let name = path
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        assert!(name.starts_with("panicking-"), "{name}");
    }

    /// Verifies: REQ-FILE-9. Technique: error guessing -- a test that left
    /// what its directory's removal cannot take: a file where the
    /// directory was. Oracle: specification -- the test fails, naming the
    /// directory; a program's stays unsaid.
    #[test]
    fn what_a_test_left_unremovable_fails_it() {
        let parent = TemporaryDirectory::for_test(None).expect("a directory of the test's own");
        let replaced: fn(&Path) = |path| {
            fs::remove_dir(path).expect("removed");
            fs::write(path, b"a file").expect("written where it was");
        };
        let (path, said) = on_a_thread(
            "temporary::tests::leaving",
            parent.path(),
            |parent| TemporaryDirectory::for_test_in(parent).expect("made"),
            replaced,
        );
        let said = said.expect("the test failed");
        assert!(said.starts_with("the test's directory "), "{said}");
        assert!(said.contains(&path.display().to_string()), "{said}");
        fs::remove_file(&path).expect("removed");
        let (path, said) = on_a_thread(
            "a-program",
            parent.path(),
            |parent| TemporaryDirectory::new_in(parent, "program-").expect("made"),
            replaced,
        );
        assert_eq!(said, None, "a program's leftover stays unsaid");
        assert!(path.is_file());
    }

    /// Verifies: REQ-FILE-9. Technique: error guessing -- a directory
    /// removed by its owner now, one whose place holds a file instead, and
    /// one another took away. Oracle: specification -- the first is gone
    /// and answers so, the others answer the kernel's refusal and fail no
    /// test.
    #[test]
    fn a_removal_asked_for_answers_what_it_met() {
        let parent = TemporaryDirectory::for_test(None).expect("a directory of the test's own");
        let made = TemporaryDirectory::for_test_in(parent.path()).expect("made");
        let path = made.path().to_owned();
        fs::write(path.join("file"), b"held").expect("written");
        made.remove().expect("removed");
        assert!(!path.exists());
        let made = TemporaryDirectory::for_test_in(parent.path()).expect("made");
        let path = made.path().to_owned();
        fs::remove_dir(&path).expect("removed");
        fs::write(&path, b"a file").expect("written where it was");
        let refused = made.remove().expect_err("a file is no directory");
        assert_eq!(refused.kind(), io::ErrorKind::NotADirectory);
        fs::remove_file(&path).expect("removed");
        let made = TemporaryDirectory::for_test_in(parent.path()).expect("made");
        fs::remove_dir(made.path()).expect("taken away");
        let refused = made.remove().expect_err("nothing to remove");
        assert_eq!(refused.kind(), io::ErrorKind::NotFound);
        let kept = TemporaryDirectory::new_in(parent.path(), "kept-").expect("made");
        let path = kept.path().to_owned();
        drop(kept.keep());
        assert!(path.is_dir(), "a kept directory stays after it is kept");
    }

    /// Verifies: REQ-FILE-9. Technique: decision table -- owner, removal,
    /// panicking. Oracle: specification -- only a test's failed removal
    /// while the test does not panic already is said.
    #[test]
    fn only_a_test_s_failed_removal_is_said_and_never_twice() {
        let path = Path::new("/a");
        let failed = || Err(io::Error::from(io::ErrorKind::DirectoryNotEmpty));
        assert!(leftover(Owner::Test, path, failed(), false).is_some());
        assert_eq!(leftover(Owner::Test, path, failed(), true), None);
        assert_eq!(leftover(Owner::Program, path, failed(), false), None);
        assert_eq!(leftover(Owner::Test, path, Ok(()), false), None);
    }

    /// Verifies: REQ-FILE-9. Technique: error guessing -- a directory in
    /// it made unwritable, holding a file, and one already removed by its
    /// test. Oracle: specification -- both are gone and nothing is said:
    /// the unwritable one is made writable and removed again.
    #[test]
    fn an_unwritable_directory_in_it_is_removed_too() {
        let parent = TemporaryDirectory::for_test(None).expect("a directory of the test's own");
        let made = TemporaryDirectory::for_test_in(parent.path()).expect("made");
        let path = made.path().to_owned();
        let shut = path.join("shut");
        fs::create_dir(&shut).expect("made");
        fs::write(shut.join("file"), b"held").expect("written");
        fs::set_permissions(&shut, fs::Permissions::from_mode(0o500)).expect("shut");
        drop(made);
        assert!(!path.exists());
        let made = TemporaryDirectory::for_test_in(parent.path()).expect("made");
        fs::remove_dir(made.path()).expect("removed by its test");
        drop(made);
    }

    /// Verifies: REQ-FILE-9. Technique: error guessing -- the directory
    /// made writable again is a file, or a symbolic link to a directory
    /// shut. Oracle: specification -- no symbolic link is followed: the
    /// file and the linked directory keep their modes.
    #[test]
    fn only_directories_are_made_writable_and_no_link_is_followed() {
        let made = TemporaryDirectory::for_test(None).expect("a directory of the test's own");
        let file = made.path().join("file");
        fs::write(&file, b"held").expect("written");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).expect("shut");
        let shut = made.path().join("shut");
        fs::create_dir(&shut).expect("made");
        fs::set_permissions(&shut, fs::Permissions::from_mode(0o500)).expect("shut");
        let link = made.path().join("link");
        std::os::unix::fs::symlink(&shut, &link).expect("linked");
        super::writable(&file).expect("a file is left as it is");
        super::writable(&link).expect("a link is left as it is");
        let bits_of = |path: &Path| fs::metadata(path).expect("there").permissions().mode() & 0o777;
        assert_eq!(bits_of(&file), 0o400);
        assert_eq!(bits_of(&shut), 0o500);
        super::writable(made.path()).expect("made writable");
        assert_eq!(bits_of(&shut), 0o700);
    }

    /// Verifies: REQ-FILE-5. Technique: example-based -- an unnamed file
    /// written and read back, in the system's temporary directory and in
    /// one given. Oracle: specification -- it holds what was written, its
    /// own alone, and no name of it is in the directory.
    #[test]
    fn an_unnamed_file_holds_what_is_written_and_has_no_name() {
        use std::io::{Read as _, Seek as _, Write as _};
        let mut file = unnamed_file().expect("made");
        file.write_all(b"held").expect("written");
        file.rewind().expect("rewound");
        let mut read = String::new();
        file.read_to_string(&mut read).expect("read");
        assert_eq!(read, "held");
        let mode = file.metadata().expect("its metadata").permissions().mode();
        assert_eq!(mode & 0o7777, 0o600);
        let parent = TemporaryDirectory::for_test(None).expect("a directory of the test's own");
        let _file = unnamed_file_in(parent.path()).expect("made");
        assert_eq!(fs::read_dir(parent.path()).expect("listed").count(), 0);
        let refused = unnamed_file_in(&parent.path().join("absent")).expect_err("no directory");
        assert_eq!(refused.kind(), io::ErrorKind::NotFound);
    }

    /// Verifies: REQ-FILE-9. Technique: example-based -- a test's
    /// directory named by a name it is given. Oracle: specification --
    /// named by that name, said as a file's, not by the thread.
    #[test]
    fn a_test_s_directory_may_be_named_by_its_harness() {
        let place = TemporaryDirectory::for_test(None).expect("a directory of the test's own");
        let made = TemporaryDirectory::for_test_as(place.path().to_str(), "trials::one trial")
            .expect("made");
        assert_eq!(made.path().parent(), Some(place.path()));
        let name = made
            .path()
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        assert!(name.starts_with("one_trial-"), "{name}");
    }

    /// What a directory made in `parent` on a new thread named `name` --
    /// none: a thread of no name -- is named by, its random end aside; the
    /// directory goes again.
    fn named_on(name: Option<&str>, parent: &Path) -> String {
        let parent = parent.to_owned();
        let mut thread = std::thread::Builder::new();
        if let Some(name) = name {
            thread = thread.name(name.to_owned());
        }
        let made = thread
            .spawn(move || TemporaryDirectory::for_test_in(&parent).expect("made"))
            .expect("a thread")
            .join()
            .expect("made on its thread");
        let file = made.path().file_name().expect("a name").to_string_lossy();
        file.rsplit_once('-')
            .expect("a test's name and a -")
            .0
            .to_owned()
    }

    /// Verifies: REQ-FILE-9. Technique: state transition -- no test said,
    /// one said by a harness on the process's thread (`main`), a second
    /// said within it and gone, the first gone. Oracle: specification --
    /// a directory on the saying thread and on one whose name names no
    /// test is named by the test said, one on a thread of a name of its
    /// own keeps that name, and with no test said a `main` thread's is
    /// `test`, nothing naming it.
    #[test]
    fn a_test_s_directory_is_named_by_the_test_its_harness_says_runs() {
        let place = TemporaryDirectory::for_test(None).expect("a directory of the test's own");
        let parent = place.path().to_owned();
        let seen = std::thread::Builder::new()
            .name("main".to_owned())
            .spawn(move || {
                let here = || {
                    let made = TemporaryDirectory::for_test_in(&parent).expect("made");
                    let file = made.path().file_name().expect("a name").to_string_lossy();
                    file.rsplit_once('-').expect("a name and a -").0.to_owned()
                };
                let mut seen = vec![here()];
                let first = RunningTest::said("suite::the_first_test");
                seen.extend([
                    here(),
                    named_on(None, &parent),
                    named_on(Some("main"), &parent),
                    named_on(Some("its_own"), &parent),
                ]);
                // Asked on a thread that said none: the latest said at all.
                let elsewhere = std::thread::spawn(RunningTest::name).join().expect("asked");
                assert_eq!(elsewhere.as_deref(), Some("suite::the_first_test"));
                let second = RunningTest::said("the_second_test");
                seen.push(here());
                drop(second);
                seen.push(here());
                assert_eq!(
                    RunningTest::name().as_deref(),
                    Some("suite::the_first_test")
                );
                drop(first);
                seen.push(here());
                assert_eq!(RunningTest::name(), None);
                seen
            })
            .expect("a thread")
            .join()
            .expect("ran");
        assert_eq!(
            seen,
            [
                "test",
                "the_first_test",
                "the_first_test",
                "the_first_test",
                "its_own",
                "the_second_test",
                "the_first_test",
                "test"
            ]
        );
    }

    /// Verifies: REQ-FILE-9. Technique: example-based -- a test's
    /// directory with a prefix of its own. Oracle: specification -- named
    /// by the prefix, not the test.
    #[test]
    fn a_test_s_directory_may_be_named_short() {
        let parent = TemporaryDirectory::for_test(None).expect("a directory of the test's own");
        let made = TemporaryDirectory::for_test_named(parent.path(), "s-").expect("made");
        let name = made
            .path()
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        assert_eq!(name.len(), 18, "{name}");
        assert!(name.starts_with("s-"));
    }
}
