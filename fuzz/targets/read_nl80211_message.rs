// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NETLINK-21, REQ-NETLINK-24. Technique: property. Oracle: invariant.
//!
//! What atomos reads of nl80211 (§7: every parser boundary, decision
//! 0360): a datagram of the kernel's answer to the split dump of the
//! wiphys -- each part's interface types, combinations, commands and
//! extended features --, of interfaces and of the regulatory domain, as
//! `atomos_netlink` frames and reads it, the wiphys' parts made whole and
//! each asked what the hotspot and the Wi-Fi protection ask of it.
//!
//! What reads is wiphys each made of parts the input held, none twice, and
//! an access point beside a station only of a wiphy that can be both.

use atomos_netlink::Requests;
use atomos_netlink::generic::Generic;
use atomos_netlink::nl80211::{self, ExtendedFeature, InterfaceType, Nl80211};

/// One run: read the input as a datagram of the answer to a socket's first
/// request -- the wiphys' dump, which the seeds' messages answer.
fn exercise(data: &[u8]) {
    let mut requests = Requests::default();
    let asked = nl80211::wiphys().expect("a request").to(0x15);
    let mut answer = requests.framed(asked, 0).answer();
    let mut said: Vec<Nl80211> = Vec::new();
    if answer
        .read(data, |message: Generic<Nl80211>| said.push(message.message))
        .is_err()
    {
        return;
    }
    let parts: Vec<_> = said
        .iter()
        .filter_map(|message| match message {
            Nl80211::Wiphy(wiphy) => Some(wiphy.clone()),
            _ => None,
        })
        .collect();
    let count = parts.len();
    let whole = nl80211::merged(parts);
    assert!(whole.len() <= count);
    assert!(whole.windows(2).all(|pair| pair[0].index < pair[1].index));
    for wiphy in &whole {
        if wiphy.access_point_beside_station() {
            assert!(wiphy.interface_types.contains(&InterfaceType::Station));
            assert!(wiphy.interface_types.contains(&InterfaceType::AccessPoint));
        }
        for feature in [
            ExtendedFeature::BeaconProtection,
            ExtendedFeature::BeaconProtectionClient,
            ExtendedFeature::OperatingChannelValidation,
        ] {
            if wiphy.has(feature) {
                assert!(!wiphy.extended_features.is_empty());
            }
        }
        let _ = wiphy.host_sme();
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_nl80211_message: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
