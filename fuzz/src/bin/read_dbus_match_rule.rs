// SPDX-License-Identifier: Apache-2.0

//! A match rule as atomos-dbus reads it (decision 0150; §7: every parser
//! boundary): what a connection hands the bus with `AddMatch`, which the
//! bus atomos-dbus is to serve reads from every peer. Any text is read or
//! refused, never a panic; and a rule read is written as text that reads
//! as the same rule, and is written the same way again.
//!
//! Checksums: none.

use atomos_dbus::matching::MatchRule;

/// One run: the text as a rule.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(rule) = MatchRule::read(text) else {
        return;
    };
    let written = rule.to_string();
    let again = MatchRule::read(&written).expect("a rule written reads");
    assert_eq!(again, rule);
    assert_eq!(again.to_string(), written);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
