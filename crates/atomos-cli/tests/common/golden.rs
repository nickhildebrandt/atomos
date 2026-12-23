// SPDX-License-Identifier: Apache-2.0

//! A golden copy (CONTRIBUTING §5d rule 32): what a test wrote, held to
//! the copy approved, which `ATOMOS_BLESS=1` writes again for its diff to
//! be read. Its place is `tests/golden/<id>/`, but for a copy the manual
//! shows: the manual includes nothing outside `manual/listings/`, so such
//! a copy is its listing's file -- a new project's `AGENTS.md`, in the
//! tutorial's project as `atomos init` makes it.

use std::path::Path;

/// `written`, what the test calls `what`, held to the golden copy at
/// `path`; with `ATOMOS_BLESS=1` written as it instead.
///
/// # Panics
///
/// A copy that is not there, or one other than `written`.
pub(crate) fn held(path: &Path, what: &str, written: &str) {
    if std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1") {
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("the directory");
        std::fs::write(path, written).expect("the golden copy");
        return;
    }
    let expected = std::fs::read_to_string(path).unwrap_or_else(|_| {
        panic!(
            "{} is not there: write it with ATOMOS_BLESS=1 and read it",
            path.display()
        )
    });
    assert!(
        expected == written,
        "{what} is other than {} holds; if that is meant, ATOMOS_BLESS=1 writes it again, for \
         its diff to be read\n{written}",
        path.display()
    );
}
