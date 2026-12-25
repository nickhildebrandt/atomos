// SPDX-License-Identifier: Apache-2.0

//! A person's profile of the joining kinds as its file holds it (§7: every
//! parser boundary; roadmap M21.31), read by
//! `atomos_network_manager::profile::read` -- a file of the reconciler's
//! state directory, whose content a person's calls shape.
//!
//! What reads holds every bound the reader states, holds no person's
//! secret, and is written again as what reads back the same.
//!
//! Checksums: none.

use atomos_network_manager::profile::{Kind, LONGEST_NAME, Owner, read};
use atomos_network_manager::supplicant::elements::LONGEST_SSID;
use atomos_network_manager::wifi::station::REMEMBERED_FREQUENCIES;

/// One run: the profile read, its bounds, and its file written and read
/// again.
fn exercise(data: &[u8]) {
    let Ok(profile) = read(data) else {
        return;
    };
    assert!(!profile.name.is_empty() && profile.name.len() <= LONGEST_NAME);
    let personal = matches!(profile.owner, Owner::User(_));
    match &profile.kind {
        Kind::Wlan(wlan) => {
            assert!((1..=LONGEST_SSID).contains(&wlan.ssid().len()));
            assert!(!(personal && wlan.passphrase.is_some()));
            assert!(wlan.frequencies.len() <= REMEMBERED_FREQUENCIES);
        }
        Kind::Wired(_) => {}
        Kind::Wireguard(tunnel) => {
            assert!(!tunnel.addresses.is_empty() && tunnel.peer.endpoint.is_some());
            assert!(!(personal && tunnel.private_key.is_some()));
        }
    }
    let again = read(profile.json().expose_secret());
    assert_eq!(again.ok().as_ref(), Some(&profile));
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_profile: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
