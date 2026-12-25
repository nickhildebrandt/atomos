// SPDX-License-Identifier: Apache-2.0

//! The daemon's `held-back` (decision 0086 as amended 2026-12-24): what the
//! QEMU test of the gateway runs by a test of the machine's own, never a
//! claim -- called as anything but an interface and its two scripts, it
//! holds nothing back and says how it is called.

use atomos_testkit::run::Run;

/// Verifies: REQ-FIREWALL-196. Technique: error guessing on the command's
/// arguments. Oracle: specification of the command's usage.
#[test]
fn held_back_called_without_its_scripts_holds_nothing_back_and_says_how() {
    for arguments in [&["held-back"][..], &["held-back", "lan"][..]] {
        let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "held-back: usage: held-back <interface> <holding> <releasing>\n"
        );
    }
}
