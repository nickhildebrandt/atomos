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
#[expect(
    clippy::disallowed_methods,
    reason = "the fuzzed bytes stand for a message's header off the wire (decision 0319)"
)]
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
