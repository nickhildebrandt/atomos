// SPDX-License-Identifier: Apache-2.0

//! The keyring where the image carries no vault: it opens nothing and says
//! why at once, at the journal's critical level -- the alarm of a vault that
//! does not open, with its cause and the way back (Q-499) -- and then, off
//! the image, where its runtime directory is not there, ends as it cannot
//! make the socket it refuses hand-overs on.

use std::path::Path;

use atomos_testkit::run::Run;

#[test]
fn the_keyring_with_no_vault_says_why_at_once() {
    assert!(
        !Path::new(atomos_keyring::VAULT).exists(),
        "a vault at {} on the machine that runs the test",
        atomos_keyring::VAULT
    );
    // The way alone, and with the runtime vault's place and a word more:
    // three words that are neither `keep` nor `early` are the unit's too.
    for words in [
        &["passphrase"][..],
        &["hypervisor", "/run/atomos-vault", "x"],
    ] {
        let out = Run::new(env!("CARGO_BIN_EXE_atomos-keyring"))
            .args(words)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{words:?}: {said}");
        assert!(
            said.starts_with(&format!(
                "<2>atomos-keyring: warning[vault-not-opened]: the vault did not open at this \
                 start: what it is kept as cannot be read, or is damaged: the vault at {} cannot \
                 be read",
                atomos_keyring::VAULT
            )),
            "{words:?}: {said}"
        );
        assert!(
            said.ends_with(
                "<2>atomos-keyring: the socket at /run/atomos-keyring/keep cannot be made: No such \
                 file or directory (os error 2)\n"
            ),
            "{words:?}: {said}"
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout), "", "{words:?}");
    }
}
