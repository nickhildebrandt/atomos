// SPDX-License-Identifier: Apache-2.0

//! The keyring where the image carries no vault: it opens nothing and stops
//! at once, saying why at the journal's critical level -- the reason the
//! machine stops, as a vault that does not open stops it (decision 0031).

use std::path::Path;

use atomos_journal::message::keyring::{KEYRING_PERIODS, KEYRING_STOPPED};
use atomos_testkit::run::Run;

#[test]
fn the_keyring_with_no_vault_stops_at_once_and_says_why() {
    for place in [atomos_keyring::VAULT, atomos_keyring::configuration::FILE] {
        assert!(
            !Path::new(place).exists(),
            "{place} on the machine that runs the test"
        );
    }
    // The way alone, and with the device vault's place and a word more:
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
        // First the periods it keeps, as a machine without a configuration
        // of the keyring's keeps them (Q-266), then the reason it stops:
        // the keyring's stopping, critical, naming the vault.
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(lines.len(), 2, "{words:?}: {said}");
        assert!(
            lines[0].starts_with(&format!(
                "<6>[{}] the keyring keeps the periods an image ships",
                KEYRING_PERIODS.name
            )),
            "{words:?}: {said}"
        );
        assert!(
            lines[1].starts_with(&format!("<2>[{}] ", KEYRING_STOPPED.name))
                && lines[1].contains(atomos_keyring::VAULT),
            "{words:?}: {said}"
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout), "", "{words:?}");
    }
}
