// SPDX-License-Identifier: Apache-2.0

//! What the scan service reads of a device plugged in by USB (decision
//! 0305, roadmap M22.95): its descriptors, as the kernel hands them on in
//! sysfs, read into the device, its configurations, their interfaces'
//! settings and endpoints, and the interfaces of IPP over USB chosen of
//! each configuration. The device writes every byte of them.
//!
//! Checksums: none.

use atomos_usb::descriptor::{self, Transfer};
use atomos_usb::ippusb;

/// One run: the bytes as a device's descriptors; what reads is held to the
/// reader's bounds, and every interface chosen for IPP over USB is one of
/// the configuration's settings of IPP over USB's class, once, with a bulk
/// endpoint each way.
fn exercise(data: &[u8]) {
    let Ok(device) = descriptor::read(data) else {
        return;
    };
    assert!(device.configurations.len() <= descriptor::MOST_CONFIGURATIONS);
    for configuration in &device.configurations {
        assert!(configuration.settings.len() <= descriptor::MOST_SETTINGS);
        let chosen = ippusb::interfaces(configuration);
        assert!(
            chosen
                .windows(2)
                .all(|pair| pair[0].number < pair[1].number)
        );
        for interface in chosen {
            let setting = configuration
                .settings
                .iter()
                .find(|setting| {
                    setting.interface == interface.number
                        && setting.alternate == interface.alternate
                })
                .expect("an interface chosen is one of the configuration's");
            assert_eq!(
                (setting.class, setting.subclass, setting.protocol),
                (ippusb::CLASS, ippusb::SUBCLASS, ippusb::PROTOCOL)
            );
            let bulk = |address: u8| {
                setting.endpoints.iter().any(|endpoint| {
                    endpoint.address == address && endpoint.transfer == Transfer::Bulk
                })
            };
            assert!(bulk(interface.inward) && bulk(interface.outward));
            assert!(interface.inward & 0x80 != 0 && interface.outward & 0x80 == 0);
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
        eprintln!("read_usb_descriptors: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
