// SPDX-License-Identifier: Apache-2.0

//! A test's directory (CONTRIBUTING.md §5d rule 31, D-20261227-1953): an
//! [`atomos_syscall_process::temporary::TemporaryDirectory`] of the test's
//! own, named by the test, removed with everything in it when it is
//! dropped -- also while the test's panic unwinds -- and failing the test
//! where what it left cannot be removed. This module gives it its places:
//!
//! - [`directory!`](crate::directory!), the test's place: under the test
//!   crate's `CARGO_TARGET_TMPDIR` in an integration test, which the macro
//!   reads where the test is compiled, and in the system's temporary
//!   directory in a unit test, where Cargo sets none;
//! - [`within`], in a directory the test has already, a home or a tree of
//!   its own;
//! - [`system`], in the system's temporary directory, for one that lies
//!   outside the checkout;
//! - [`shared_memory`], under `/dev/shm`, a second file system, a mount GIO
//!   counts as the system's own;
//! - [`crate::shallow::directory`], one whose path does not depend on
//!   where the checkout lies, for a socket reached by its path;
//! - and [`kept_directory!`](crate::kept_directory!), the one directory
//!   kept on purpose across a crate's tests and runs -- a cache, a
//!   download, a program linked once for a test process -- which no test
//!   removes.
//!
//! A crate the kit depends on, which cannot take the kit (§5d rule 30),
//! makes its tests' directories by `TemporaryDirectory::for_test` itself.

use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};

use atomos_syscall_process::temporary::TemporaryDirectory;

/// A new directory of the running test's own in the test's place: under
/// the test crate's `CARGO_TARGET_TMPDIR` in an integration test, in the
/// system's temporary directory in a unit test; named by the test. It is
/// [`made`] with the place read where the test is compiled.
///
/// # Panics
///
/// Where it cannot be made, saying where and why.
#[macro_export]
macro_rules! directory {
    () => {
        $crate::directory::made(::core::option_env!("CARGO_TARGET_TMPDIR"))
    };
}

/// A new directory of the running test's own under `target`, the test
/// crate's `CARGO_TARGET_TMPDIR`, or in the system's temporary directory
/// where there is none; what [`directory!`](crate::directory!) makes.
///
/// # Panics
///
/// Where it cannot be made, saying where and why.
#[must_use]
pub fn made(target: Option<&str>) -> TemporaryDirectory {
    TemporaryDirectory::for_test(target).unwrap_or_else(|error| {
        panic!(
            "the test's directory could not be made in {}: {}",
            target.unwrap_or("the system's temporary directory"),
            atomos_error::said(&error)
        )
    })
}

/// A directory kept on purpose under the test crate's place, named `name`
/// -- a cache the tests of a crate share, a program linked once for a
/// test process (`&format!("linked-{}", std::process::id())`) -- made where
/// it is not there yet, the person's own (0700), and never removed by a
/// test: [`kept`] with the place read where the test is compiled.
///
/// # Panics
///
/// Where it cannot be made, saying where and why; where `name` is empty or
/// names more than a file.
#[macro_export]
macro_rules! kept_directory {
    ($name:expr) => {
        $crate::directory::kept(::core::option_env!("CARGO_TARGET_TMPDIR"), $name)
    };
}

/// The directory `name` under `target`, the test crate's
/// `CARGO_TARGET_TMPDIR`, or in the system's temporary directory where
/// there is none, made where it is not there yet, at 0700, and kept: what
/// [`kept_directory!`](crate::kept_directory!) gives. Its name is the
/// test's own word, so that every test that asks for it meets the same
/// one; a temporary directory's would differ each time.
///
/// # Panics
///
/// Where it cannot be made, saying where and why; where `name` is empty or
/// names more than a file.
#[must_use]
pub fn kept(target: Option<&str>, name: &str) -> PathBuf {
    assert!(
        !name.is_empty() && !name.contains('/') && name != "." && name != "..",
        "a kept directory's name is a word of a file's name, and {name:?} is not"
    );
    let place = target.map_or_else(system_place, PathBuf::from);
    let path = place.join(name);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&path)
        .unwrap_or_else(|error| {
            panic!(
                "the kept directory {} could not be made: {}",
                path.display(),
                atomos_error::said(&error)
            )
        });
    path
}

/// A new directory of the running test's own in the system's temporary
/// directory, named by the test, whatever kind of test it is: for a
/// directory that lies outside the checkout -- a tool that refuses one
/// inside a Git repository, a `TMPDIR` handed on to a child, a second file
/// system's absence asserted -- and a comment beside the call says why.
/// A socket reached by its path takes [`crate::shallow::directory`].
///
/// # Panics
///
/// Where it cannot be made, saying where and why.
#[must_use]
pub fn system() -> TemporaryDirectory {
    within(system_place())
}

/// The system's temporary directory, `TMPDIR` or `/tmp`: a unit test's
/// place, and one outside the checkout -- the kit's one way to it, which
/// [`system`], [`crate::shallow::directory`] and the QEMU tests' workspace
/// take (the owner table's row of `TemporaryDirectory::system_place`).
#[expect(
    clippy::disallowed_methods,
    reason = "the test kit's one way to the system's temporary directory (§5d rule 31)"
)]
pub(crate) fn system_place() -> PathBuf {
    TemporaryDirectory::system_place()
}

/// A new directory of the running test's own in `parent`, named by the
/// test.
///
/// # Panics
///
/// Where it cannot be made, saying where and why.
#[must_use]
pub fn within(parent: impl AsRef<Path>) -> TemporaryDirectory {
    let parent = parent.as_ref();
    TemporaryDirectory::for_test_in(parent).unwrap_or_else(|error| {
        panic!(
            "the test's directory could not be made in {}: {}",
            parent.display(),
            atomos_error::said(&error)
        )
    })
}

/// The shared memory's file system, a mount of its own.
const SHARED_MEMORY: &str = "/dev/shm";

/// A new directory of the running test's own under `/dev/shm`: a file
/// system other than the test's place, which GIO counts as the system's own
/// and keeps no trash on (§5d rule 31).
///
/// # Panics
///
/// Where it cannot be made, saying where and why.
#[must_use]
pub fn shared_memory() -> TemporaryDirectory {
    within(SHARED_MEMORY)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;

    use super::{SHARED_MEMORY, kept, made, shared_memory, system, within};

    /// Verifies: REQ-FILE-9. Technique: example-based -- a unit test's
    /// directory, made where Cargo sets no `CARGO_TARGET_TMPDIR`. Oracle:
    /// specification -- the macro reads none here and makes it all the
    /// same, named by the test.
    #[test]
    fn a_unit_test_s_directory_is_made_where_cargo_names_no_place() {
        assert_eq!(option_env!("CARGO_TARGET_TMPDIR"), None);
        let made = crate::directory!();
        assert!(made.path().is_dir());
        let name = made
            .path()
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        assert!(
            name.starts_with("a_unit_test_s_directory_is_made_-"),
            "{name}"
        );
    }

    /// Verifies: REQ-FILE-9. Technique: example-based -- a directory in
    /// the system's place. Oracle: specification -- it lies in the
    /// system's temporary directory, named by the test.
    #[test]
    fn a_directory_in_the_system_s_place_lies_there() {
        let made = system();
        assert_eq!(made.path().parent(), Some(super::system_place().as_path()));
        let name = made
            .path()
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        assert!(
            name.starts_with("a_directory_in_the_system_s_plac-"),
            "{name}"
        );
    }

    /// Verifies: REQ-FILE-9. Technique: example-based -- a directory made
    /// within another and one under the shared memory. Oracle:
    /// specification -- each lies where it was asked, the second on a file
    /// system of its own.
    #[test]
    fn a_directory_lies_where_it_is_asked() {
        let place = crate::directory!();
        let inner = within(place.path());
        assert_eq!(inner.path().parent(), Some(place.path()));
        let shared = shared_memory();
        assert_eq!(shared.path().parent(), Some(Path::new(SHARED_MEMORY)));
        let device = |path: &Path| std::fs::metadata(path).expect("there").dev();
        assert_ne!(device(shared.path()), device(place.path()));
    }

    /// Verifies: REQ-FILE-9. Technique: error guessing -- a place that is
    /// not there. Oracle: specification -- the test fails, saying where.
    #[test]
    #[should_panic(
        expected = "the test's directory could not be made in /proc/self/nothing-here: "
    )]
    fn a_place_that_is_not_there_fails_the_test_saying_where() {
        let _made = made(Some("/proc/self/nothing-here"));
    }

    /// Verifies: REQ-FILE-9. Technique: state transition -- a kept
    /// directory asked for twice, then by a name that is no file's. Oracle:
    /// specification -- the same one, made once and left there; the name
    /// refused.
    #[test]
    fn a_kept_directory_is_the_same_each_time_and_stays() {
        let place = crate::directory!();
        let target = place.path().to_str().expect("a path of text");
        let first = kept(Some(target), "cache");
        std::fs::write(first.join("entry"), b"kept").expect("written");
        let again = kept(Some(target), "cache");
        assert_eq!(first, again);
        assert_eq!(std::fs::read(again.join("entry")).expect("read"), b"kept");
        assert_eq!(first.parent(), Some(place.path()));
        let refused = std::panic::catch_unwind(|| kept(Some(target), "a/b"));
        assert!(refused.is_err(), "a name of more than a file is refused");
        let refused = std::panic::catch_unwind(|| kept(Some(target), ""));
        assert!(refused.is_err(), "an empty name is refused");
    }

    /// Verifies: REQ-FILE-9. Technique: error guessing -- a kept
    /// directory whose place cannot hold it. Oracle: specification -- the
    /// test fails, saying where.
    #[test]
    #[should_panic(
        expected = "the kept directory /proc/self/nothing-here/cache could not be made: "
    )]
    fn a_kept_directory_that_cannot_be_made_fails_the_test_saying_where() {
        let _kept = kept(Some("/proc/self/nothing-here"), "cache");
    }

    /// The calls that make a test's directory named by its test.
    const MADE_BY: [&str; 6] = [
        "directory!(",
        "directory::within(",
        "directory::system(",
        "directory::shared_memory(",
        "for_test(",
        "for_test_in(",
    ];

    /// The runners that say each test they run on the process's own
    /// thread as the running one
    /// (`atomos_syscall_process::temporary::RunningTest`): atomos's test
    /// harness, the desktop's, which runs its tests by it, and the kit's
    /// runners of tests in a network of their own, which run theirs by it;
    /// and a target's own `main` that says each test it runs itself.
    const SAYING: [&str; 5] = [
        "atomos_test_harness::",
        "atomos_desktop_testkit::harness",
        "network_namespace::run(",
        "network_namespace::administered(",
        "RunningTest::said(",
    ];

    /// Every test target of `manifest` without libtest's harness
    /// (`harness = false`): its name, and the file its `main` is in.
    fn unharnessed(manifest: &Path) -> Vec<(String, std::path::PathBuf)> {
        let crate_directory = manifest.parent().expect("a crate's directory");
        let text = std::fs::read_to_string(manifest).expect("a manifest");
        let mut targets = Vec::new();
        let mut block: Option<(Option<String>, Option<String>, bool)> = None;
        let mut close = |block: Option<(Option<String>, Option<String>, bool)>| {
            if let Some((Some(name), path, true)) = block {
                let file = path.unwrap_or_else(|| format!("tests/{name}.rs"));
                targets.push((name, crate_directory.join(file)));
            }
        };
        for line in text.lines().map(str::trim) {
            if line.starts_with('[') {
                close(block.take());
                block = (line == "[[test]]").then_some((None, None, false));
            } else if let Some((name, path, unharnessed)) = block.as_mut() {
                let value = |key: &str| {
                    line.strip_prefix(key)
                        .map(str::trim_start)
                        .and_then(|rest| rest.strip_prefix('='))
                        .map(|rest| rest.trim().trim_matches('"').to_owned())
                };
                if let Some(given) = value("name") {
                    *name = Some(given);
                } else if let Some(given) = value("path") {
                    *path = Some(given);
                } else if value("harness").as_deref() == Some("false") {
                    *unharnessed = true;
                }
            }
        }
        close(block);
        targets
    }

    /// The text of `main_file` and of every Rust file in the directory of
    /// its modules beside it.
    fn target_text(main_file: &Path) -> String {
        let mut text = std::fs::read_to_string(main_file).unwrap_or_default();
        let mut waiting = vec![main_file.with_extension("")];
        while let Some(directory) = waiting.pop() {
            let Ok(entries) = std::fs::read_dir(&directory) else {
                continue;
            };
            for entry in entries.map(|entry| entry.expect("an entry")) {
                let path = entry.path();
                if path.is_dir() {
                    waiting.push(path);
                } else if path.extension().is_some_and(|extension| extension == "rs") {
                    text.push_str(&std::fs::read_to_string(&path).expect("a module"));
                }
            }
        }
        text
    }

    /// Whether a target's text makes a test's directory but runs its tests
    /// by no runner that says the running one.
    fn unsaid(text: &str) -> bool {
        MADE_BY.iter().any(|call| text.contains(call))
            && !SAYING.iter().any(|runner| text.contains(runner))
    }

    /// Verifies: REQ-FILE-9. Technique: exhaustive -- every test target of
    /// the workspace without libtest's harness, whose tests may run on the
    /// process's own thread. Oracle: specification (CONTRIBUTING §5d rule
    /// 31: a test's directory is named by its test) -- one that makes a
    /// test's directory runs its tests by a runner that says each as the
    /// running one; one that runs them otherwise is refused, as its
    /// directories would be named `test`, its thread's name, `main`,
    /// naming none.
    #[test]
    fn every_test_target_on_the_process_s_thread_says_the_test_its_directory_is_named_by() {
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates");
        let targets: Vec<(String, std::path::PathBuf)> = std::fs::read_dir(&crates)
            .expect("the crates")
            .map(|entry| entry.expect("a crate").path().join("Cargo.toml"))
            .filter(|manifest| manifest.is_file())
            .flat_map(|manifest| unharnessed(&manifest))
            .collect();
        assert!(
            !targets.is_empty(),
            "no test target without libtest's harness was read"
        );
        let refused: Vec<&(String, std::path::PathBuf)> = targets
            .iter()
            .filter(|(_, main_file)| unsaid(&target_text(main_file)))
            .collect();
        assert_eq!(refused, Vec::<&(String, std::path::PathBuf)>::new());
    }

    /// Verifies: REQ-FILE-9. Technique: example-based -- a manifest's test
    /// targets, one without libtest's harness at a path of its own, one
    /// without it at the usual path, one with it; and three mains. Oracle:
    /// specification (Cargo's manifest format; CONTRIBUTING §5d rule 31)
    /// -- the two without, at their files with their modules' text; a main
    /// of its own loop that makes a directory refused, the others not.
    #[test]
    fn the_targets_without_libtest_s_harness_are_read_at_their_files() {
        let place = crate::directory!();
        let manifest = place.path().join("Cargo.toml");
        std::fs::write(
            &manifest,
            "[package]\nname = \"x\"\n\n[[test]]\nname = \"own\"\npath = \"tests/elsewhere.rs\"\nharness = false\n\n[[test]]\nname = \"usual\"\nharness = false\n\n[[test]]\nname = \"libtest\"\n\n[dependencies]\nharness = false\n",
        )
        .expect("written");
        assert_eq!(
            unharnessed(&manifest),
            [
                ("own".to_owned(), place.path().join("tests/elsewhere.rs")),
                ("usual".to_owned(), place.path().join("tests/usual.rs")),
            ]
        );
        std::fs::create_dir_all(place.path().join("tests/usual/deeper")).expect("made");
        std::fs::write(place.path().join("tests/usual.rs"), "main ").expect("written");
        std::fs::write(place.path().join("tests/usual/deeper/a.rs"), "module").expect("written");
        std::fs::write(place.path().join("tests/usual/notes.txt"), "no Rust").expect("written");
        assert_eq!(
            target_text(&place.path().join("tests/usual.rs")),
            "main module"
        );
        // A loop of its own over its tests, making a directory: refused;
        // the same by atomos's harness, or making none: not.
        let own_loop =
            "fn main() { for test in TESTS { let made = atomos_testkit::directory!(); } }";
        assert!(unsaid(own_loop));
        assert!(!unsaid(&format!(
            "{own_loop} atomos_test_harness::main(Threads::Main, trials)"
        )));
        assert!(!unsaid(
            "fn main() { for test in TESTS { (test.body)(); } }"
        ));
    }

    /// Verifies: REQ-FILE-9. Technique: error guessing -- a parent that is
    /// not there. Oracle: specification -- the test fails, saying where.
    #[test]
    #[should_panic(
        expected = "the test's directory could not be made in /proc/self/nothing-here: "
    )]
    fn a_parent_that_is_not_there_fails_the_test_saying_where() {
        let _made = within("/proc/self/nothing-here");
    }
}
