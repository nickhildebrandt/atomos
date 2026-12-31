// SPDX-License-Identifier: Apache-2.0

//! What `atomos-keyring early <way>` does with a way it does not know: the
//! early unit (Q-399) takes the way alone -- no file of the early key's
//! since the early key is derived and kept nowhere (decision 0258, as
//! amended 2026-12-23) -- and its command line's tree refuses any but the
//! three it knows before it reads anything, in GNU's words, as the
//! journal's `command-line-refused` at the level a vault that does not open
//! is said at (D-20261223-0659-4).

use atomos_testkit::run::Run;

#[test]
fn the_early_unit_refuses_a_way_it_does_not_know_before_it_reads_anything() {
    // Partition of the ways: `tpm`, `hypervisor` and `passphrase` are the
    // unit tests' (main.rs, command_line.rs); any other word is refused by
    // the tree, its refusal's words the oracle. No vault is on the machine
    // that runs the test, and none is asked for.
    assert!(
        !std::path::Path::new(atomos_keyring::VAULT).exists(),
        "a vault at {} on the machine that runs the test",
        atomos_keyring::VAULT
    );
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-keyring"))
        .args(["early", "sideways"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stderr);
    // The tree's usage status, and every line of its refusal the journal's
    // message, critical.
    assert_eq!(out.status.code(), Some(2), "{said}");
    let entry = format!(
        "<2>[{}] ",
        atomos_journal::message::journal::COMMAND_LINE_REFUSED.name
    );
    assert!(said.lines().all(|line| line.starts_with(&entry)), "{said}");
    assert!(
        said.contains("invalid argument 'sideways' for 'WAY'"),
        "{said}"
    );
    for way in ["tpm", "passphrase", "hypervisor"] {
        assert!(said.contains(&format!("  - '{way}'")), "{said}");
    }
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    // A way it knows with a word after it that is not `without-early-key`:
    // refused the same, by the tree, the one word it takes there said.
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-keyring"))
        .args(["early", "tpm", "with-it"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{said}");
    assert!(said.lines().all(|line| line.starts_with(&entry)), "{said}");
    assert!(
        said.contains("invalid argument 'with-it' for 'EARLY-KEY'"),
        "{said}"
    );
    assert!(said.contains("  - 'without-early-key'"), "{said}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
}
