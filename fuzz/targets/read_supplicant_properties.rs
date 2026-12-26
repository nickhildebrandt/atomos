// SPDX-License-Identifier: Apache-2.0

//! `wpa_supplicant`'s signals and the property maps they carry (§7: every
//! parser boundary; roadmap M21.12): a D-Bus message read by atomos-dbus,
//! then by `atomos_network_manager::supplicant::event::read`, and each
//! value of its body by the readers of an interface's and a BSS's
//! properties -- whose SSIDs, elements and lists anyone in radio range
//! shapes.
//!
//! What reads holds every bound the readers state: an SSID of 32 bytes at
//! most, elements within the longest a beacon carries, lists within the
//! longest `wpa_supplicant` sends.

use atomos_dbus::message::Message;
use atomos_network_manager::supplicant::elements::LONGEST_SSID;
use atomos_network_manager::supplicant::event::{self, Event};
use atomos_network_manager::supplicant::properties::{Bss, Interface, LONGEST_ELEMENTS, MOST_BSSS};

/// The bounds a BSS's properties read hold to.
fn bounded(bss: &Bss) {
    assert!(
        bss.ssid
            .as_ref()
            .is_none_or(|ssid| ssid.len() <= LONGEST_SSID)
    );
    assert!(
        bss.elements
            .as_ref()
            .is_none_or(|elements| elements.len() <= LONGEST_ELEMENTS)
    );
}

/// One run: the message read, its event, and each of its values as
/// properties.
fn exercise(data: &[u8]) {
    let Ok(message) = Message::read(data) else {
        return;
    };
    match event::read(&message) {
        Ok(Some(
            Event::BssAdded { properties, .. }
            | Event::BssChanged {
                change: properties, ..
            },
        )) => {
            bounded(&properties);
        }
        Ok(Some(Event::Interface { change, .. })) => {
            assert!(
                change
                    .bsss
                    .as_ref()
                    .is_none_or(|bsss| bsss.len() <= MOST_BSSS)
            );
        }
        _ => {}
    }
    let Ok(body) = message.body() else {
        return;
    };
    for value in body {
        if let Ok(bss) = Bss::read(value) {
            bounded(&bss);
        }
        if let Ok(interface) = Interface::read(value) {
            assert!(
                interface
                    .bsss
                    .as_ref()
                    .is_none_or(|bsss| bsss.len() <= MOST_BSSS)
            );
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
        eprintln!("read_supplicant_properties: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
