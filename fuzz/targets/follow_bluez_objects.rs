// SPDX-License-Identifier: Apache-2.0

//! BlueZ's objects followed as atomos-bluetooth follows them (decision
//! 0226; §7: every parser boundary): the bytes as D-Bus messages one after
//! the other -- the first the answer to `GetManagedObjects`, every other a
//! signal of a change -- each read or refused, never a panic. What the
//! model holds after each is held to what BlueZ always gives: every
//! adapter and device an address, every device its adapter's path, and a
//! label no longer than a Bluetooth name and free of control, format and
//! separator characters, whatever name the device sent.
//!
//! Checksums: none.

use atomos_bluetooth::model::{Objects, shown};
use atomos_dbus::message::Message;

/// The messages in `data`, whole, one after the other.
fn messages(mut data: &[u8]) -> Vec<Message> {
    let mut read = Vec::new();
    while let Ok(Some(length)) = Message::length(data) {
        if length > data.len() {
            break;
        }
        let (one, rest) = data.split_at(length);
        if let Ok(message) = Message::read(one) {
            read.push(message);
        }
        data = rest;
    }
    read
}

/// What the model holds, held to what BlueZ always gives.
fn hold(objects: &Objects) {
    for (path, adapter) in &objects.adapters {
        assert_eq!(&adapter.path, path);
        assert!(!adapter.address.is_empty(), "an adapter without its address");
    }
    for (path, device) in &objects.devices {
        assert_eq!(&device.path, path);
        assert!(!device.address.is_empty(), "a device without its address");
        let label = device.label();
        assert!(label.len() <= 248, "a label longer than a name");
        assert!(label.chars().all(shown), "a hidden character in a label");
    }
}

/// One run: the first message read whole, the rest followed.
fn exercise(data: &[u8]) {
    let mut messages = messages(data).into_iter();
    let Some(first) = messages.next() else {
        return;
    };
    let mut objects = Objects::of(&first).unwrap_or_default();
    hold(&objects);
    for message in messages {
        let before = objects.clone();
        match objects.changed(&message) {
            Ok(false) => assert_eq!(objects, before, "nothing changed, and the model did"),
            Ok(true) | Err(_) => {}
        }
        hold(&objects);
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
        eprintln!("follow_bluez_objects: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
