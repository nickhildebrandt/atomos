// SPDX-License-Identifier: Apache-2.0

//! What `atomos-keyring early <way>` does with a way it does not know: the
//! early unit (Q-399) takes the way alone -- no file of the early key's
//! since the early key is derived and kept nowhere (decision 0258, as
//! amended 2026-12-23) -- and refuses any but the three it knows before it
//! reads anything, failing as a vault that does not open fails.

use atomos_testkit::run::Run;

#[test]
fn the_early_unit_refuses_a_way_it_does_not_know_before_it_reads_anything() {
    // Partition of the ways: `tpm`, `hypervisor` and `passphrase` are the
    // unit tests' (main.rs); any other word is refused by its name, the
    // program's own text the oracle. No vault is on the machine that runs
    // the test, and none is asked for.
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
    assert!(!out.status.success(), "{said}");
    assert_eq!(
        said,
        format!(
            "<2>[{}] the unit says to open the vault by \"sideways\"; the ways are `tpm`, \
             `passphrase` and `hypervisor`\n",
            atomos_journal::message::keyring::KEYRING_EARLY_KEY_FAILED.name
        )
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    // A way it knows with a word after it that is not `without-early-key`:
    // refused the same, every word said.
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-keyring"))
        .args(["early", "tpm", "with-it"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert_eq!(
        said,
        format!(
            "<2>[{}] the unit says to open the vault by \"tpm with-it\"; the ways are `tpm`, \
             `passphrase` and `hypervisor`\n",
            atomos_journal::message::keyring::KEYRING_EARLY_KEY_FAILED.name
        )
    );
}
