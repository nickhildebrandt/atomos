// SPDX-License-Identifier: Apache-2.0

//! Whether a test may start a program where it runs (CONTRIBUTING.md §5d
//! rule 54): a program a test starts is a fork of the test's process, which
//! holds every descriptor of that process until it executes -- those the
//! tests beside it have open too: a file another is writing, which then
//! cannot be executed (`ETXTBSY`), a listener another closed, which still
//! takes connections (§5d rules 36 and 37). The CI's runner tells every
//! test program it starts whether its tests share its process
//! ([`TEST_PROCESS`]; `atomos_ci::programs::forking`), and runs each test
//! `ci/forking-tests.tsv` names in a process of its own. Where the tests
//! share it, the testkit's one way to start a program,
//! [`crate::run::command`], refuses, naming the test and the list.

/// The variable the CI's runner tells every test program it starts by
/// whether its tests share its process -- [`SHARED`] -- or one of them runs
/// in it alone (`atomos_ci::programs::forking::VARIABLE`).
pub const TEST_PROCESS: &str = "ATOMOS_TEST_PROCESS";

/// What [`TEST_PROCESS`] says of a process whose tests run side by side,
/// threads of one process: none of them may start a program.
pub const SHARED: &str = "shared";

/// What [`TEST_PROCESS`] says of a process one test runs in alone: what
/// it finds started under the process is its own.
pub const ALONE: &str = "alone";

/// Refuses the test of this thread a program started here, unless its
/// process is the test's alone or the runner did not start it -- a test
/// started by `cargo test` alone, or a documentation's example, is told
/// nothing, and starts its programs.
///
/// # Panics
///
/// In a process whose tests the runner runs side by side, naming the test,
/// by its thread, and the list it is to be named in.
pub(crate) fn refused() {
    if let Some(why) = beside_others(std::env::var_os(TEST_PROCESS).as_deref()) {
        panic!("{why}");
    }
}

/// Why a test may not start a program in a process the runner says of
/// `told` ([`TEST_PROCESS`]).
fn beside_others(told: Option<&std::ffi::OsStr>) -> Option<String> {
    (told? == SHARED).then(|| {
        let thread = std::thread::current();
        format!(
            "{} starts a program while the other tests of its program run beside it, threads of \
             one process, whose every descriptor the program's fork holds until it executes: \
             name the test in ci/forking-tests.tsv, whose tests run each in a process of its \
             own (CONTRIBUTING.md §5d rule 54)",
            thread.name().unwrap_or("a test")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::{SHARED, TEST_PROCESS, beside_others};
    use crate::run::{Run, command};
    use crate::timeout::Timeout;

    /// The variable that makes the test of the refusal below the test it
    /// runs in a child of its own: one that starts a program.
    const STARTS: &str = "ATOMOS_TESTKIT_SHARING_STARTS";

    /// Verifies: REQ-TEST-881. Technique: partition. Oracle: specification.
    /// The runner's words: a process whose tests share it refused, naming
    /// the test by its thread and the list; one test's alone, one the
    /// runner did not start, and another word, not.
    #[test]
    fn a_program_is_refused_where_the_tests_beside_its_test_share_its_process() {
        let refused = beside_others(Some(std::ffi::OsStr::new(SHARED))).expect("refused");
        assert!(
            refused.starts_with(
                "sharing::tests::a_program_is_refused_where_the_tests_beside_its_test_share_its_process \
                 starts a program while the other tests of its program run beside it"
            ) && refused.contains("name the test in ci/forking-tests.tsv")
                && refused.ends_with("(CONTRIBUTING.md §5d rule 54)"),
            "{refused}"
        );
        for told in [None, Some("alone"), Some(""), Some("Shared")] {
            assert_eq!(
                beside_others(told.map(std::ffi::OsStr::new)),
                None,
                "{told:?}"
            );
        }
        // A thread of no name -- one a test started -- is said as a test.
        let unnamed = std::thread::spawn(|| beside_others(Some(std::ffi::OsStr::new(SHARED))))
            .join()
            .expect("the thread")
            .expect("refused");
        assert!(unnamed.starts_with("a test starts a program"), "{unnamed}");
    }

    /// Verifies: REQ-TEST-881. Technique: scenario. Oracle: specification.
    /// This test run again alone, told its process is shared, alone, and
    /// nothing: the start of `/bin/true` refused with the test named only
    /// where it is shared, and started otherwise. As the child, it starts
    /// the program.
    #[test]
    fn a_test_s_start_of_a_program_is_refused_in_a_shared_process() {
        const TEST: &str =
            "sharing::tests::a_test_s_start_of_a_program_is_refused_in_a_shared_process";
        if std::env::var_os(STARTS).is_some() {
            let status = command("/bin/true").status().expect("started");
            assert!(status.success());
            return;
        }
        let child = |told: Option<&str>| {
            let mut run = Run::new(std::env::current_exe().expect("this program"))
                .args(["--exact", TEST, "--test-threads", "1"])
                .env(STARTS, "1")
                .env_remove(TEST_PROCESS);
            if let Some(told) = told {
                run = run.env(TEST_PROCESS, told);
            }
            run.timeout(Timeout::Start)
                .output()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        let shared = child(Some(SHARED));
        let said = String::from_utf8_lossy(&shared.stdout).into_owned()
            + &String::from_utf8_lossy(&shared.stderr);
        assert_eq!(shared.status.code(), Some(101), "{said}");
        assert!(
            said.contains(&format!(
                "{TEST} starts a program while the other tests of its program run beside it"
            )),
            "{said}"
        );
        for told in [Some("alone"), None] {
            let output = child(told);
            assert!(
                output.status.success(),
                "{told:?}: {}",
                String::from_utf8_lossy(&output.stdout)
            );
        }
    }
}
