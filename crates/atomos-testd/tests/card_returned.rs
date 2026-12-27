// SPDX-License-Identifier: Apache-2.0

//! The daemon's `card-returned` (decision 0086 as amended 2026-12-24 and
//! 2026-12-27): what the QEMU test of the router runs by a test of the
//! machine's own, never a claim -- called as anything but an interface, a
//! network's number, a VLAN and a socket, it takes no card off and says how
//! it is called.

use atomos_testkit::run::Run;

/// Verifies: REQ-FIREWALL-221. Technique: error guessing on the command's
/// arguments. Oracle: specification of the command's usage.
#[test]
fn card_returned_called_without_its_card_takes_nothing_off_and_says_how() {
    for arguments in [
        &["card-returned"][..],
        &["card-returned", "lan", "1", "0", "52:54:00:00:30:01"][..],
        &[
            "card-returned",
            "lan",
            "one",
            "0",
            "52:54:00:00:30:01",
            "lan-1",
        ][..],
    ] {
        let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "card-returned: usage: card-returned <interface> <number> <vlan> <socket> <card>\n"
        );
    }
}
