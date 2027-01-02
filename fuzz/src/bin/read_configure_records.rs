// SPDX-License-Identifier: Apache-2.0

//! The effective switches' record of a configure script of FFmpeg's design
//! -- its headers and make fragments, as `tail -v -n +1` prints them -- as
//! `atomos_recipe::effective` reads it with the set of the components its
//! header defines (the brief ffmpegrecipe; `Format::Components`): files an
//! FFmpeg or libvpx recipe's build writes, which the plan holds every switch
//! and the build's whole component set to (CONTRIBUTING.md 7: every parser
//! boundary). What is checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time, as either format;
//! - a record read holds a request made of its own entries: the check
//!   refuses nothing a record says;
//! - no entry's key is empty; the components' entry is there exactly where
//!   they are asked, and the record read without them is the same less it.
//!
//! Its seeds are the FFmpeg builds' records, configured on a build VM, a
//! test holding them equal to the fixtures.
//!
//! Checksums: none.

use atomos_recipe::effective::{Format, Requested, differences};
use atomos_recipe::system::COMPONENTS;

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let first = Format::Components.read(&text);
    assert_eq!(
        first,
        Format::Components.read(&text),
        "read, or refused, the same each time"
    );
    let plain = Format::Configure.read(&text);
    assert_eq!(
        first.is_ok(),
        plain.is_ok(),
        "one grammar, components or not"
    );
    let (Ok(effective), Ok(plain)) = (first, plain) else {
        return;
    };
    let own: Vec<Requested> = effective
        .entries
        .iter()
        .map(|(key, value)| Requested {
            switch: key.clone(),
            key: key.clone(),
            value: Some(value.clone()),
        })
        .collect();
    assert!(
        differences(Format::Components, &own, &effective).is_empty(),
        "a record holds its own entries"
    );
    assert!(
        effective.entries.keys().all(|key| !key.is_empty()),
        "no key is empty"
    );
    let mut less = effective.entries.clone();
    assert!(less.remove(COMPONENTS).is_some(), "the components said");
    assert_eq!(less, plain.entries, "the same record but the components");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
