// SPDX-License-Identifier: Apache-2.0

//! Values of a signature as atomos-dbus reads them from a message's body
//! (decision 0150; §7: every parser boundary): the first byte says the byte
//! order (its lowest bit) and how many descriptors the message carries (the
//! rest), the second how long the signature is, which follows, and the
//! body is what is left. Any input is read or refused, never a panic; a
//! signature read is written as its text; and since the wire has one
//! writing of each value -- padding zero, a boolean 0 or 1 -- values read
//! are written as the very bytes they were read from, and written in the
//! other order and read back, as those bytes again.
//!
//! Checksums: none.

use atomos_dbus::marshalling::{self, Endianness};
use atomos_dbus::signature::Signature;

/// One run: the bytes as a byte order, a signature and a body.
fn exercise(data: &[u8]) {
    let [first, length, rest @ ..] = data else {
        return;
    };
    let endianness = if first & 1 == 0 {
        Endianness::Little
    } else {
        Endianness::Big
    };
    let other = if first & 1 == 0 {
        Endianness::Big
    } else {
        Endianness::Little
    };
    let fds = u32::from(first >> 1);
    let Some((text, body)) = rest.split_at_checked(usize::from(*length)) else {
        return;
    };
    let Ok(text) = std::str::from_utf8(text) else {
        return;
    };
    let Ok(signature) = Signature::read(text) else {
        return;
    };
    assert_eq!(signature.to_string(), text);
    assert_eq!(
        Signature::of(signature.types())
            .expect("its types")
            .to_string(),
        text
    );
    let Ok(values) = marshalling::decode(body, signature.types(), endianness, fds) else {
        return;
    };
    assert_eq!(values.len(), signature.types().len());
    for (value, kind) in values.iter().zip(signature.types()) {
        assert_eq!(&value.type_of(), kind);
    }
    assert_eq!(
        marshalling::encode(&values, endianness, fds).expect("values read are written"),
        body
    );
    let turned = marshalling::encode(&values, other, fds).expect("written in the other order");
    let back = marshalling::decode(&turned, signature.types(), other, fds)
        .expect("read in the other order");
    assert_eq!(
        marshalling::encode(&back, endianness, fds).expect("written in its own order"),
        body
    );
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
        eprintln!("read_dbus_values: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
