// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/tests/prelude.rs`; its own test lock and
//! signal handlers, the property-test helper named from atomos-aosh-util,
//! a test's own directory and file on atomos's temporary directory, and its
//! items documented.
//!
//! What the Shell's unit tests share: the process set up as the program
//! sets itself up ([`test_init`]), a hold on the process's shared state
//! ([`serial`]), a directory and a file of a test's own
//! ([`scratch_directory`], [`ScratchFile`]), environments and a parser for a
//! test, and the one
//! property-test helper ([`property`], the lead's ruling 8 of 2026-12-29,
//! atomos-aosh-util's since the coordinator's ruling of 2026-12-30).
//! A module of its own because tests in every part of the crate need the
//! same start and the same environments (CONTRIBUTING §5d rule 30).

use std::cell::Cell;
use std::collections::HashMap;
use std::env::set_current_dir;
use std::fs::File;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, Once, PoisonError};

use atomos_syscall_process::temporary::TemporaryDirectory;

use crate::common::BUILD_DIR;
use crate::env::{EnvMode, EnvStack, EnvVar, EnvVarFlags, Environment};
use crate::locale::set_libc_locales;
use crate::parser::{CancelBehaviour, Parser};
use crate::prelude::*;
use crate::proc::proc_init;
use crate::signal::signal_set_handlers;
use crate::wutil::wgetcwd;

// The one property-test helper, the Shell's crates' since the coordinator's
// ruling of 2026-12-30, named here for the crate's tests.
pub(crate) use atomos_aosh_util::property;

thread_local! {
    /// Whether this test thread's autoloads hand out the data directory's files.
    static DATA_DIRECTORY_REACHED: Cell<bool> = const { Cell::new(false) };
}

/// Whether this test thread's autoloads load the files of the Shell's data
/// directory (autoload.rs): no, but while a [`DataDirectoryReached`] lives;
/// the files are found all the same. Upstream loaded none of its embedded
/// files in its tests: a function or completion a file defines stays defined
/// for the whole process, so one test's load would change what every later
/// test runs.
pub(crate) fn data_directory_reached() -> bool {
    DATA_DIRECTORY_REACHED.with(Cell::get)
}

/// While it lives, this test thread's autoloads hand out the data
/// directory's files to be loaded, as the built program's do: for the tests
/// of autoloading itself, which source none of them.
pub(crate) struct DataDirectoryReached;

impl DataDirectoryReached {
    /// Lets this thread's autoloads hand out the data directory's files.
    pub(crate) fn new() -> Self {
        DATA_DIRECTORY_REACHED.with(|reached| reached.set(true));
        Self
    }
}

impl Drop for DataDirectoryReached {
    fn drop(&mut self) {
        DATA_DIRECTORY_REACHED.with(|reached| reached.set(false));
    }
}

/// A directory of the test's own in the test build's directory, as a test's
/// is under the build's (§5d rule 31), removed with everything in it when it
/// is dropped: atomos's one temporary directory (the coordinator's ruling of
/// 2026-12-29 14:09: temporary files have one maker).
pub(crate) fn scratch_directory() -> TemporaryDirectory {
    TemporaryDirectory::new_in(Path::new(BUILD_DIR), "aosh-test-")
        .expect("a test's own directory is made")
}

/// A file of the test's own: made empty, open for reading and writing, in a
/// [`scratch_directory`] of its own, which goes with it when it is dropped.
pub(crate) struct ScratchFile {
    /// The file, open for reading and writing; closed first when dropped.
    file: File,
    /// Where it is.
    path: PathBuf,
    /// The directory it stands in, removed last.
    _directory: TemporaryDirectory,
}

impl ScratchFile {
    /// An empty file, `file` in a directory of its own.
    pub(crate) fn new() -> Self {
        let directory = scratch_directory();
        let path = directory.path().join("file");
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("a test's own file is made");
        Self {
            file,
            path,
            _directory: directory,
        }
    }

    /// The file, to read or to write through a shared reference.
    pub(crate) fn file(&self) -> &File {
        &self.file
    }

    /// The file, to write.
    pub(crate) fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    /// Where it is.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

/// What `#[serial]` held before (`serial_test`): a test that touches the
/// process's shared state -- the environment, the working directory, the
/// global parser -- runs while no other such test does. The guard ends the
/// hold when the test ends, a failed test's included.
pub(crate) fn serial() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Sets the test process up as the program sets itself up: once, its
/// working directory in the test build's `fish-test`, its locale, its
/// threads and processes; at every call, the Shell's non-interactive signal
/// handlers (a test that set others resets them at its end), so that a
/// child's `SIGCHLD` posts the topic its wait reads, as in `aosh`.
pub(crate) fn test_init() {
    static DONE: Once = Once::new();
    DONE.call_once(|| {
        let mut test_directory = PathBuf::from(BUILD_DIR);
        test_directory.push("fish-test");
        std::fs::create_dir_all(&test_directory).expect("the tests' directory is made");
        set_current_dir(&test_directory).expect("the tests run in their directory");
        // SAFETY: the precondition of `set_libc_locales` (locale.rs): every
        // test that reads the locale starts here, and this runs once.
        unsafe {
            set_libc_locales(/*log_ok=*/ false)
        };
        crate::topic_monitor::init();
        crate::threads::init();
        proc_init();
        // `$PWD` from the working directory (fish-shell issue 5599).
        EnvStack::globals().set_pwd_from_getcwd();
    });
    // Every test runs with the Shell's own non-interactive handlers, as
    // aosh does: a child's SIGCHLD posts the topic its wait reads, so a
    // shipped function the data directory loads may run a command. Set at
    // each test's start, since a test that sets other handlers resets them
    // at its end.
    signal_set_handlers(false);
}

/// An environment of the variables a test names, each a single value.
#[derive(Clone, Default)]
pub(crate) struct TestEnvironment {
    /// The variables, by name.
    pub(crate) vars: HashMap<WString, WString>,
}

impl TestEnvironment {
    /// An environment without variables.
    pub(crate) fn new() -> Self {
        Self::default()
    }
}

impl Environment for TestEnvironment {
    fn getf(&self, name: &wstr, _mode: EnvMode) -> Option<EnvVar> {
        self.vars
            .get(name)
            .map(|value| EnvVar::new(value.clone(), EnvVarFlags::default()))
    }

    fn get_names(&self, _flags: EnvMode) -> Vec<WString> {
        self.vars.keys().cloned().collect()
    }
}

/// A test environment whose `$PWD` is the process's working directory.
#[derive(Default)]
pub(crate) struct PwdEnvironment {
    /// The variables beside `$PWD`.
    pub(crate) parent: TestEnvironment,
}

impl PwdEnvironment {
    /// An environment of `$PWD` alone.
    pub(crate) fn new() -> Self {
        Self::default()
    }
}

impl Environment for PwdEnvironment {
    fn getf(&self, name: &wstr, mode: EnvMode) -> Option<EnvVar> {
        if name == "PWD" {
            return Some(EnvVar::new(wgetcwd(), EnvVarFlags::default()));
        }
        self.parent.getf(name, mode)
    }

    fn get_names(&self, flags: EnvMode) -> Vec<WString> {
        let mut names = self.parent.get_names(flags);
        if !names.iter().any(|name| name == "PWD") {
            names.push(L!("PWD").to_owned());
        }
        names
    }
}

/// A parser of a fresh environment for one test, with the directories its
/// test changed into.
pub(crate) struct TestParser {
    /// The parser.
    pub(crate) parser: Parser,
    /// The working directories [`ParserExt::pushd`] left, the last on top.
    pub(crate) pushed_dirs: Vec<String>,
}

impl TestParser {
    /// A parser of a new environment, no directory changed.
    pub(crate) fn new() -> TestParser {
        TestParser {
            parser: Parser::new(EnvStack::new(), CancelBehaviour::default()),
            pushed_dirs: Vec::new(),
        }
    }

    /// The parser, with the errors a test expects kept off standard error.
    pub(crate) fn suppressing_stderr(mut self) -> TestParser {
        self.parser.test_only_suppress_stderr = true;
        self
    }
}

/// Changing a parser's working directory, `$PWD` with it, and back.
pub(crate) trait ParserExt {
    /// Changes into `path` (made where it is missing) and keeps the
    /// directory left on `pushed_dirs`.
    fn pushd(&self, pushed_dirs: &mut Vec<String>, path: &str);
    /// Changes back into the directory last kept on `pushed_dirs`.
    fn popd(&self, pushed_dirs: &mut Vec<String>);
}

impl ParserExt for Parser {
    fn pushd(&self, pushed_dirs: &mut Vec<String>, path: &str) {
        pushed_dirs.push(wgetcwd().to_string());
        // The directory may be there already.
        std::fs::create_dir_all(path).expect("the directory is made");
        set_current_dir(path).expect("the test changes into its directory");
        self.vars().set_pwd_from_getcwd();
    }

    fn popd(&self, pushed_dirs: &mut Vec<String>) {
        let left = pushed_dirs.pop().expect("a directory was pushed");
        set_current_dir(left).expect("the test changes back");
        self.vars().set_pwd_from_getcwd();
    }
}

impl Deref for TestParser {
    type Target = Parser;

    fn deref(&self) -> &Self::Target {
        &self.parser
    }
}

impl DerefMut for TestParser {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.parser
    }
}

#[cfg(test)]
mod tests {
    mod scratch {
        use std::io::{Read as _, Seek as _, SeekFrom, Write as _};

        use crate::tests::prelude::{ScratchFile, scratch_directory};

        /// Verifies: REQ-FILE-5. Technique: state-transition (made, filled,
        /// dropped). Oracle: specification (a temporary directory is removed
        /// with what it holds when it is dropped).
        #[test]
        fn a_scratch_directory_goes_with_what_it_holds_when_dropped() {
            let directory = scratch_directory();
            let path = directory.path().to_owned();
            std::fs::create_dir(path.join("inner")).expect("a directory in it is made");
            std::fs::write(path.join("inner/file"), b"held").expect("a file in it is written");
            assert!(path.join("inner/file").is_file());
            drop(directory);
            assert!(!path.exists(), "{} is gone", path.display());
        }

        /// Verifies: REQ-FILE-5. Technique: state-transition (made, written,
        /// read back, dropped). Oracle: specification (the bytes written read
        /// back; the file and its directory go when it is dropped).
        #[test]
        fn a_scratch_file_reads_back_what_is_written_and_goes_when_dropped() {
            let mut scratch = ScratchFile::new();
            scratch
                .file_mut()
                .write_all(b"test")
                .expect("the file takes four bytes");
            let mut read = String::new();
            let mut file = scratch.file();
            file.seek(SeekFrom::Start(0)).expect("the file is rewound");
            file.read_to_string(&mut read).expect("the file is read");
            assert_eq!(read, "test");
            let path = scratch.path().to_owned();
            let directory = path.parent().expect("its directory").to_owned();
            drop(scratch);
            assert!(!path.exists() && !directory.exists());
        }
    }

    mod environments {
        use crate::env::{EnvMode, Environment as _};
        use crate::prelude::*;
        use crate::tests::prelude::{
            ParserExt as _, PwdEnvironment, TestEnvironment, TestParser, serial, test_init,
        };
        use crate::wutil::wgetcwd;

        /// Verifies: REQ-SHELL-334. Technique: partition. Oracle: the
        /// `Environment` contract (a variable reads as it was set; `$PWD`
        /// is the working directory, listed once).
        #[test]
        fn a_test_environment_reads_its_variables_and_pwd_the_working_directory() {
            let _serial = serial();
            test_init();
            let mut variables = TestEnvironment::new();
            variables
                .vars
                .insert(L!("a").to_owned(), L!("1").to_owned());
            assert_eq!(
                variables
                    .getf(L!("a"), EnvMode::default())
                    .map(|variable| variable.as_string()),
                Some(L!("1").to_owned())
            );
            assert!(variables.getf(L!("b"), EnvMode::default()).is_none());

            let mut with_pwd = PwdEnvironment::new();
            with_pwd.parent = variables;
            assert_eq!(
                with_pwd
                    .getf(L!("PWD"), EnvMode::default())
                    .map(|variable| variable.as_string()),
                Some(wgetcwd())
            );
            assert!(with_pwd.getf(L!("a"), EnvMode::default()).is_some());
            let mut names = with_pwd.get_names(EnvMode::default());
            names.sort();
            assert_eq!(names, [L!("PWD").to_owned(), L!("a").to_owned()]);
            with_pwd
                .parent
                .vars
                .insert(L!("PWD").to_owned(), L!("/").to_owned());
            assert_eq!(with_pwd.get_names(EnvMode::default()).len(), 2);
        }

        /// Verifies: REQ-SHELL-334. Technique: state-transition. Oracle:
        /// POSIX `chdir` and fish's `doc_src/language.rst` (`$PWD` follows
        /// the working directory).
        #[test]
        fn pushd_and_popd_change_the_directory_and_pwd_and_back() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            assert!(parser.test_only_suppress_stderr);
            let before = wgetcwd();
            let mut pushed = Vec::new();
            parser.pushd(&mut pushed, "prelude-pushd");
            assert!(wgetcwd().ends_with(L!("/prelude-pushd")));
            assert_eq!(
                parser
                    .vars()
                    .get(L!("PWD"))
                    .map(|variable| variable.as_string()),
                Some(wgetcwd())
            );
            parser.popd(&mut pushed);
            assert_eq!(wgetcwd(), before);
            let parser = &mut *parser;
            assert!(parser.test_only_suppress_stderr);
        }
    }
}
