// SPDX-License-Identifier: Apache-2.0

//! The keyring where the image carries no vault: it opens nothing and says
//! why at once, at the journal's critical level -- the alarm of a vault that
//! does not open, with its cause and the way back (Q-499) -- and then, off
//! the image, where its runtime directory is not there, ends as it cannot
//! make the socket it refuses hand-overs on.

use std::path::Path;

use atomos_journal::message::keyring::{
    KEYRING_PERIODS, KEYRING_STOPPED, KEYRING_VAULT_NOT_OPENED,
};
use atomos_testkit::run::Run;

/// Verifies: REQ-VAULT-83. Technique: partition. Oracle: specification.
#[test]
fn the_keyring_with_no_vault_says_why_at_once() {
    for place in [atomos_keyring::VAULT, atomos_keyring::configuration::FILE] {
        assert!(
            !Path::new(place).exists(),
            "{place} on the machine that runs the test"
        );
    }
    // The way alone, and with the device vault's place and a word more:
    // three words that are neither `keep` nor `early` are the unit's too;
    // and the way told the layout a person types in, before it, as the
    // unit tells it where it asks.
    for words in [
        &["passphrase"][..],
        &["hypervisor", "/run/atomos-vault", "x"],
        &["--keyboard", "de", "passphrase", "/run/atomos-vault"],
    ] {
        let out = Run::new(env!("CARGO_BIN_EXE_atomos-keyring"))
            .args(words)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{words:?}: {said}");
        // First the periods it keeps, as a machine without a configuration
        // of the keyring's keeps them (Q-266), then why the vault did not
        // open, critical, then the reason it stops: the keyring's stopping,
        // critical, naming the socket.
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(lines.len(), 3, "{words:?}: {said}");
        assert!(
            lines[0].starts_with(&format!(
                "<6>[{}] the keyring keeps the periods an image ships",
                KEYRING_PERIODS.name
            )),
            "{words:?}: {said}"
        );
        assert!(
            lines[1].starts_with(&format!(
                "<2>[{}] the vault did not open at this start: what it is kept as cannot be \
                 read, or is damaged: the vault at {} cannot be read",
                KEYRING_VAULT_NOT_OPENED.name,
                atomos_keyring::VAULT
            )),
            "{words:?}: {said}"
        );
        assert!(
            said.ends_with(&format!(
                "<2>[{}] the socket at /run/atomos-keyring/keep cannot be made: No such file or \
                 directory (os error 2)\n",
                KEYRING_STOPPED.name
            )),
            "{words:?}: {said}"
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout), "", "{words:?}");
    }
}
