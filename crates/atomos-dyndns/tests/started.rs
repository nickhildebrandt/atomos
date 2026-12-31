// SPDX-License-Identifier: Apache-2.0

//! The program started outside its unit: without the settings the image
//! writes for it, it ends at once with status 1, said on its standard
//! error, which is the journal's, before it asks for anything else.

use atomos_testkit::run::Run;

/// A start where its settings are not ends at once and says why, at the
/// error priority, naming the file it read (equivalence class: no
/// `/etc/atomos/dyndns`, as on a machine the module did not write it on;
/// the oracle is the program's own documentation of where its settings
/// are, and the journal's line format).
#[test]
fn a_start_without_its_settings_ends_at_once_and_says_so() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-dyndns"))
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<3>atomos-dyndns: reading /etc/atomos/dyndns: No such file or directory (os error 2)\n"
    );
}
