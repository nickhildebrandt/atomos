// SPDX-License-Identifier: Apache-2.0

//! A device's event as udev sends it to its group of
//! `NETLINK_KOBJECT_UEVENT`, read by `atomos_syscall::net::netlink::udev`,
//! the one reader of them, through which the compositor hears a monitor's
//! hot plug and the Network Manager a card's arrival (CONTRIBUTING.md 7:
//! every parser boundary). What is checked: it reads or refuses, never
//! panics; an event read starts with libudev's prefix and magic, its
//! subsystem hash the header's, in network order; its fields are the
//! message's bytes after the header, each `KEY=VALUE` and ended by a NUL,
//! no key empty, holding an `=` or given twice; a field asked for is the
//! one of its key; and the action, the device's path from `/sys`'s root,
//! the subsystem and the kernel's count are those fields' values, the count
//! above nought.

use atomos_syscall::net::netlink::udev::Event;

/// One run.
fn exercise(data: &[u8]) {
    let Ok(event) = Event::read(data) else {
        return;
    };
    assert!(data.starts_with(b"libudev\0"), "no prefix");
    assert_eq!(data.get(8..12), Some(&0xfeed_cafe_u32.to_be_bytes()[..]));
    assert_eq!(
        data.get(24..28),
        Some(&event.subsystem_hash().to_be_bytes()[..])
    );
    let mut written = Vec::new();
    let mut keys = std::collections::HashSet::new();
    for &(key, value) in event.fields() {
        assert!(keys.insert(key), "{key:?} twice");
        assert!(!key.is_empty(), "an empty key");
        assert!(!key.contains(&b'=') && !key.contains(&0), "{key:?}");
        assert!(!value.contains(&0), "{value:?}");
        let first = event
            .fields()
            .iter()
            .find(|(name, _)| *name == key)
            .map(|&(_, value)| value);
        if let Ok(name) = std::str::from_utf8(key) {
            assert_eq!(event.field(name), first, "{name:?}");
        }
        written.extend([key, b"=", value, b"\0"].concat());
    }
    assert!(
        data.ends_with(&written),
        "the fields are not the message's end"
    );
    assert_eq!(
        event.field("ACTION"),
        Some(event.action().word().as_bytes())
    );
    assert_eq!(event.field("DEVPATH"), Some(event.devpath()));
    assert!(
        event.devpath().starts_with(b"/"),
        "a path not from the root"
    );
    assert_eq!(event.field("SUBSYSTEM"), Some(event.subsystem()));
    let sequence = event
        .field("SEQNUM")
        .and_then(|digits| std::str::from_utf8(digits).ok())
        .and_then(|digits| digits.parse::<u64>().ok());
    assert_eq!(sequence, Some(event.sequence()));
    assert!(event.sequence() > 0);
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
