// SPDX-License-Identifier: Apache-2.0

//! What a sound card's plugin hands the sound policy's device listener,
//! as atomos-spa reads it (D-20261229-1411; §7: every parser boundary):
//! the four callbacks of SPA's `struct spa_device_events`, each handed
//! structures built from the input by the crate's `harness`. Whatever they
//! say is read whole or said unreadable, never a panic -- a panic of the
//! readers is resumed, not kept; a parameter read is written, and what is
//! written reads as a value written as the very same bytes -- bytes, not
//! values, since a NaN is no value equal to itself --; and a dictionary
//! read holds no more items and no longer strings than the bounds.
//!
//! Checksums: none.

use atomos_spa::Event;

/// One run: the events heard, each read value held to itself.
fn exercise(data: &[u8]) {
    for event in atomos_spa::harness::heard(data) {
        match event {
            Event::Param { param, .. } | Event::Event(param) => {
                let written = param.encode().expect("a value read is written");
                let again = atomos_pipewire::pod::read(&written).expect("a value written reads");
                assert_eq!(
                    again.encode().expect("written again"),
                    written,
                    "the same bytes"
                );
            }
            Event::Info(info) => {
                let properties = info.properties.unwrap_or_default();
                assert!(properties.len() <= atomos_spa::MOST_ITEMS as usize);
                for (key, value) in properties.iter() {
                    assert!(key.as_bytes().len() <= atomos_spa::MOST_STRING);
                    assert!(
                        value.is_none_or(|value| value.as_bytes().len() <= atomos_spa::MOST_STRING)
                    );
                }
            }
            _ => {}
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
