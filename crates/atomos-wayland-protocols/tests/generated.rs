// SPDX-License-Identifier: Apache-2.0

//! The pins as the crate holds them. That `src/generated/` and the code of
//! the tests' own protocol of every construct (`tests/golden/every-construct/`,
//! which `tests/every_construct.rs` compiles) are what their generators
//! write from the XML, byte for byte, is stage 2's comparison of every
//! generated file (`cargo xtask validate generated`, `atomos-manual-build`'s
//! test of it), and `cargo xtask build generated wayland every-construct`
//! writes them anew; here the pins are written as `cargo xtask protocol
//! update` writes them.

use std::path::Path;

use atomos_wayland_scanner::pins;

#[test]
fn the_pins_are_written_as_the_update_writes_them() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(pins::PINS);
    let text = std::fs::read_to_string(path).expect("the pins read");
    let read = pins::read(&text, pins::PINS)
        .unwrap_or_else(|error| panic!("pins: {}", atomos_error::said(&error)));
    assert_eq!(pins::written(&read), text);
}
