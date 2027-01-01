// SPDX-License-Identifier: Apache-2.0

//! The configuration every property test runs by, held to what proptest
//! does with it (§5d rule 51): a failing case kept beside the test's own
//! file, and tried first by the next run.

use std::cell::Cell;
use std::path::Path;

use proptest::test_runner::{TestCaseError, TestError, TestRunner};

/// The test's directory, under `CARGO_TARGET_TMPDIR` (§5d rule 31).
fn directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("properties")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// The names in `directory`, in order.
fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .expect("the directory is listed")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("a name in UTF-8")
        })
        .collect();
    names.sort();
    names
}

/// Verifies: REQ-CI-593.
///
/// §5d rule 51. Technique: state transition (no
/// kept case, a run fails, a case kept, the next run). Oracle:
/// specification -- proptest's documentation of `WithSource` and of the
/// cases it keeps: the file `<test>.proptest-regressions` beside the
/// test, holding the seed of the failing case, whose value the next run
/// draws first.
#[test]
fn a_failing_case_is_kept_beside_its_test_and_drawn_first_by_the_next_run() {
    // A crate's layout, `src/lib.rs` beside the test's file: proptest's
    // default would keep the case apart from it, in
    // `proptest-regressions/search.txt` above `src/`.
    let directory = directory();
    let sources = directory.path().join("src");
    std::fs::create_dir(&sources).expect("the crate's sources");
    std::fs::write(sources.join("lib.rs"), "").expect("the crate's root");
    let test = sources.join("search.rs");
    std::fs::write(&test, "").expect("the test's own file");
    // proptest names a test's file as `file!()` gives it, for the whole run.
    let source: &'static str = test.to_str().expect("a path in UTF-8").to_owned().leak();
    let mut configuration = atomos_testkit::properties::configuration();
    configuration.source_file = Some(source);
    // A person's run, whatever place a run around this test names for its
    // cases (`ATOMOS_PROPTEST_KEPT`): the case kept beside the test. The
    // run's own place is held by the module's own tests.
    configuration.failure_persistence = Some(Box::new(atomos_testkit::properties::Persistence {
        kept: None,
    }));
    // The first run: the property fails for every number from a thousand,
    // and the first such number drawn is the case kept.
    let drawn = Cell::new(None);
    let mut first = TestRunner::new(configuration.clone());
    let failed = first.run(&(0_u32..1_000_000), |number| {
        if number < 1000 {
            return Ok(());
        }
        if drawn.get().is_none() {
            drawn.set(Some(number));
        }
        Err(TestCaseError::fail("a thousand or more"))
    });
    let Err(TestError::Fail(why, shrunk)) = failed else {
        panic!("the property fails: {failed:?}");
    };
    assert_eq!((why.message(), shrunk), ("a thousand or more", 1000));
    assert_eq!(names(directory.path()), ["src"]);
    assert_eq!(
        names(&sources),
        ["lib.rs", "search.proptest-regressions", "search.rs"]
    );
    let kept = std::fs::read_to_string(sources.join("search.proptest-regressions"))
        .expect("the kept cases");
    let seeds: Vec<&str> = kept
        .lines()
        .filter(|line| line.starts_with("cc "))
        .collect();
    assert_eq!(seeds.len(), 1, "{kept}");
    assert!(seeds[0].ends_with(" # shrinks to 1000"), "{kept}");
    // The next run: the kept case is the first it draws.
    let first_drawn = Cell::new(None);
    let mut next = TestRunner::new(configuration);
    let passed = next.run(&(0_u32..1_000_000), |number| {
        if first_drawn.get().is_none() {
            first_drawn.set(Some(number));
        }
        Ok(())
    });
    assert_eq!(passed, Ok(()));
    assert_eq!(first_drawn.get(), drawn.get());
}
