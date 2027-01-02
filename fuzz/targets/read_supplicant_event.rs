// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-WIFI-6. Technique: fuzz. Oracle: invariant (what is read
//! holds every bound the reader states, and a station joining hears each
//! event read without a panic).
//!
//! What `wpa_supplicant` says unasked over a card's control socket (§7:
//! every parser boundary; roadmap M21.12; decision 0243, point 1 as
//! amended 2027-01-02): one datagram read by
//! `atomos_network_manager::supplicant::event::read` -- whose SSIDs,
//! frames and reasons anyone in radio range shapes -- and, where it is an
//! event, handed to a station that has a profile and joins, so that no
//! event of any form moves the station to ask or say what it cannot.
//!
//! What reads holds every bound the reader states: a datagram within
//! 4,096 bytes, each word within its length.
//!
//! Checksums: none.

use std::time::Duration;

use atomos_network_manager::supplicant::event::{self, Event, LONGEST_EVENT, LONGEST_WORD};
use atomos_network_manager::wifi::security::Proven;
use atomos_network_manager::wifi::station::{Profile, Station};

/// One run: the datagram read, and its event told a station joining.
fn exercise(data: &[u8]) {
    let Ok(read) = event::read(data) else {
        return;
    };
    assert!(data.len() <= LONGEST_EVENT);
    let Some(event) = read else {
        return;
    };
    match &event {
        Event::ChannelValidationFailed { frame, .. } => assert!(frame.len() <= LONGEST_WORD),
        Event::Requested(requested) => assert!(requested.field.len() <= LONGEST_WORD),
        _ => {}
    }
    let mut station = Station::new();
    let _ = station.join(
        Some(Profile {
            ssid: b"home".to_vec(),
            hidden: false,
            declared: false,
            proven: Proven::Nothing,
            passphrase: None,
            frequencies: vec![2412],
        }),
        Duration::ZERO,
    );
    let _ = station.heard(&event, Duration::from_secs(1));
    let _ = station.tick(Duration::from_secs(3600));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
