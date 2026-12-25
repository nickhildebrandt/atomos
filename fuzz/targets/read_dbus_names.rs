// SPDX-License-Identifier: Apache-2.0

//! The names of D-Bus and its signatures as atomos-dbus reads them
//! (decision 0150; §7: every parser boundary): what every message's header
//! and every match rule carries. Any text is read or refused as each of
//! the five names and as a signature, never a panic; and what is read is
//! written as its very text.
//!
//! Checksums: none.

use atomos_dbus::names::{BusName, ErrorName, InterfaceName, MemberName, ObjectPath};
use atomos_dbus::signature::Signature;

/// One run: the text as every name and as a signature.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(name) = BusName::read(text) {
        assert_eq!(name.to_string(), text);
        assert_eq!(name.is_unique(), text.starts_with(':'));
    }
    if let Ok(name) = InterfaceName::read(text) {
        assert_eq!(name.to_string(), text);
        assert!(
            BusName::read(text).is_ok(),
            "an interface's name is a bus name"
        );
    }
    if let Ok(name) = ErrorName::read(text) {
        assert_eq!(name.to_string(), text);
    }
    if let Ok(name) = MemberName::read(text) {
        assert_eq!(name.to_string(), text);
        assert!(!text.contains('.'));
    }
    if let Ok(path) = ObjectPath::read(text) {
        assert_eq!(path.to_string(), text);
        assert!(path.contains(text), "a path holds itself");
        assert!(ObjectPath::root().contains(text));
    }
    if let Ok(signature) = Signature::read(text) {
        assert_eq!(signature.to_string(), text);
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
        eprintln!("read_dbus_names: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
