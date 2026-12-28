// SPDX-License-Identifier: Apache-2.0

//! The keyring's two other commands, as their units run them: `keep`, which
//! hands a file over to the keyring (decision 0033), and `early`, which
//! opens the early key the pool keeps sealed (Q-399). Given what it cannot
//! take -- `keep` a file that cannot be read, `early` a way that is none of
//! the keyring's -- each stops at once and says which, before any socket is
//! asked or made.

use std::path::Path;

use atomos_testkit::run::Run;

/// What the program says on standard error, run with `words`: it fails, with
/// the exit status of a failure, and says nothing on standard output.
fn failed(words: &[&str]) -> String {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-keyring"))
        .args(words)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(1), "{words:?}: {said}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "", "{words:?}");
    said
}

/// A path in a directory of the test's own where nothing is.
fn absent(at: &Path) -> String {
    at.join("absent")
        .to_str()
        .expect("a path of text")
        .to_owned()
}

#[test]
fn keep_fails_on_a_file_it_cannot_read_and_says_which() {
    // Partition of `keep`'s file: one that is not there, said as an error
    // (the unit's failure, not the machine's).
    let at = atomos_testkit::shallow::directory("keyring-keep").expect("a directory");
    let file = absent(at.path());
    let said = failed(&["keep", "ssh_host_ed25519_key", &file]);
    assert!(
        said.starts_with(&format!("<3>atomos-keyring: {file} cannot be read: ")),
        "{said}"
    );
}

#[test]
fn early_fails_on_a_way_it_does_not_know_and_says_which() {
    // Partition of `early`'s way: one that is none of the keyring's, said
    // as critical -- the reason the machine stops, as a vault that does not
    // open stops it (Q-399) -- before the vault is read. The vault it
    // opens is the image's own, at its one place (decision 0258), which a
    // test does not give it.
    let said = failed(&["early", "pin"]);
    assert!(
        said.starts_with(
            "<2>atomos-keyring: the unit says to open the vault by \"pin\"; the ways are "
        ),
        "{said}"
    );
}
