// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask binding regenerate` end to end: the driver's program asked to write
//! the generated bindings to C libraries again (decision 0261), where it
//! cannot -- a name of no binding, no repository, a repository without the
//! crates. Writing them is the generator's tests' (atomos-ci's `binding`),
//! and holding the repository's to it the `deps` stage's.

mod common;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use crate::common::Said;
use crate::common::driver::xtask;

/// Verifies: REQ-CI-640. Technique: error guessing, one cause a case.
/// Oracle: the exit codes CONTRIBUTING.md §10 promises -- 3 a usage
/// error, 1 a failure -- and the cause named.
#[test]
fn what_cannot_be_named_found_or_read_is_said_and_fails() {
    let outside = tempfile::tempdir().expect("a directory of the test's own");
    let said = xtask(
        outside.path(),
        &["binding", "regenerate", "atomos-pam", "atomos-nothing"],
        &[],
    );
    assert_eq!(said.code, Some(3), "{said:?}");
    assert!(
        said.all().contains(
            "invalid argument 'atomos-nothing' for 'CRATE'\nValid arguments are:\n  - \
             'atomos-openssl'\n  - 'atomos-pam'"
        ),
        "{said:?}"
    );
    let said = xtask(outside.path(), &["binding", "regenerate"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains("git rev-parse --show-toplevel failed"),
        "{said:?}"
    );
    let said = Said::from(
        Run::new("git")
            .args(["init", "-q"])
            .current_dir(outside.path())
            .timeout(Timeout::Start)
            .output()
            .expect("git ran"),
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    let said = xtask(
        outside.path(),
        &["binding", "regenerate", "atomos-pam"],
        &[],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains("crates/atomos-pam/src/raw/ffi.rs: "),
        "the binding named, with why it was not written: {said:?}"
    );
}
