// SPDX-License-Identifier: Apache-2.0

//! The information elements an access point announces, as `wpa_supplicant`
//! hands them on in a BSS's `IEs` property (§7: every parser boundary;
//! roadmap M21.12): read by `atomos_network_manager::supplicant::elements::read`
//! -- what anyone in radio range writes -- and the security the station
//! decides by read from them.
//!
//! What reads holds every bound the grammar states: an SSID of 32 bytes at
//! most, the OWE twin's too, and a security that is never a key's
//! management the elements did not offer, nor hash-to-element they did not
//! say.

use atomos_network_manager::supplicant::elements::{Akm, LONGEST_SSID, read};
use atomos_network_manager::supplicant::network::KeyManagement;
use atomos_network_manager::wifi::security::Security;

/// One run: the elements read, and their security under either privacy.
fn exercise(data: &[u8]) {
    let Ok(elements) = read(data) else {
        return;
    };
    assert!(
        elements
            .ssid
            .as_ref()
            .is_none_or(|ssid| ssid.len() <= LONGEST_SSID)
    );
    if let Some(twin) = &elements.owe_transition {
        assert!(twin.ssid.len() <= LONGEST_SSID);
    }
    for privacy in [false, true] {
        let security = Security::of(privacy, &elements);
        if let Security::Personal(personal) = &security {
            let Some(rsn) = &elements.rsn else {
                panic!("a personal network without RSN");
            };
            assert!(!personal.managements.is_empty());
            for management in &personal.managements {
                let offered = match management {
                    KeyManagement::Sae => Akm::Sae,
                    KeyManagement::FtSae => Akm::FtSae,
                    KeyManagement::WpaPsk => Akm::Psk,
                    KeyManagement::WpaPskSha256 => Akm::PskSha256,
                    KeyManagement::FtPsk => Akm::FtPsk,
                    other => panic!("{other:?} is no personal key management"),
                };
                assert!(
                    rsn.akms.contains(&offered),
                    "{management:?} was not offered"
                );
            }
            assert_eq!(personal.hash_to_element, elements.hash_to_element);
        }
        if elements.rsn.is_none() && privacy {
            assert!(matches!(security, Security::Refused(_)));
        }
    }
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
        eprintln!("read_bss_ies: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
