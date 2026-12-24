// SPDX-License-Identifier: Apache-2.0

//! The program started outside its unit: without the credential systemd
//! hands the unit -- the secret the keyring gives it -- it ends at once with
//! status 1, said on its standard error, which is the journal's, before it
//! reads anything else.

use atomos_testkit::run::Run;

/// A start with no credentials directory ends at once and says why, at the
/// error priority (equivalence class: `$CREDENTIALS_DIRECTORY` unset; the
/// oracle is systemd.exec(5)'s credentials, which the unit names, and the
/// journal's line format).
#[test]
fn a_start_without_the_credential_ends_at_once_and_says_so() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-dyndns"))
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<3>atomos-dyndns: systemd handed the service no credentials; its unit loads the secret \
         from the keyring\n"
    );
}
