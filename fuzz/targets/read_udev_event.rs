// SPDX-License-Identifier: GPL-3.0-or-later

//! A device's event as udev sends it to its monitor group of
//! `NETLINK_KOBJECT_UEVENT` and the compositor reads it to learn of a hot
//! plug, through `atomos_compositor::kms::udev::read` (CONTRIBUTING.md 7:
//! every parser boundary). What is checked: it reads or refuses, never
//! panics; a message read starts with libudev's prefix and magic, its
//! subsystem hash the header's, in network order; no key holds an `=` or a
//! NUL, no value a NUL; a property asked for is the first of its key; a hot
//! plug is known only from `change`, `drm`, `HOTPLUG=1` and the card's
//! numbers as the text says them.
//!
//! Checksums: none.

use atomos_compositor::kms::udev;

/// One run.
fn exercise(data: &[u8]) {
    let Ok(event) = udev::read(data) else {
        return;
    };
    assert!(data.starts_with(b"libudev\0"), "no prefix");
    assert_eq!(data.get(8..12), Some(&0xfeed_cafe_u32.to_be_bytes()[..]));
    assert_eq!(
        data.get(24..28),
        Some(&event.subsystem_hash.to_be_bytes()[..])
    );
    for &(key, value) in &event.properties {
        assert!(!key.contains(['=', '\0']), "{key:?}");
        assert!(!value.contains('\0'), "{value:?}");
        let first = event
            .properties
            .iter()
            .find(|(name, _)| *name == key)
            .map(|&(_, value)| value);
        assert_eq!(event.property(key), first, "{key:?}");
    }
    let number = |key| event.property(key).and_then(|value| value.parse().ok());
    if let (Some(major), Some(minor)) = (number("MAJOR"), number("MINOR")) {
        let said = event.property("ACTION") == Some("change")
            && event.property("SUBSYSTEM") == Some(udev::DRM)
            && event.property("HOTPLUG") == Some("1");
        assert_eq!(event.is_hotplug_of(major, minor), said, "{event:?}");
        assert!(
            !event.is_hotplug_of(major.wrapping_add(1), minor),
            "another card's major"
        );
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
        eprintln!("read_udev_event: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
