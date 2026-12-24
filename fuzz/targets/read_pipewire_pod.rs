// SPDX-License-Identifier: Apache-2.0

//! A SPA POD as atomos-pipewire reads it (decision 0332; §7: every parser
//! boundary): what PipeWire's daemon, and through it any client of the
//! daemon, sends in every message. Any bytes are read or refused, never a
//! panic; a value read is written, and what is written reads as a value
//! that is written as the very same bytes -- padding, which reading passes
//! over, written as zeros -- no longer than the input; and a value read as
//! a dictionary is that again once written.

use atomos_pipewire::pod;
use atomos_pipewire::properties::Properties;

/// One run: the bytes as one POD.
fn exercise(data: &[u8]) {
    let Ok(value) = pod::read(data) else {
        return;
    };
    let written = value.encode().expect("a value read is written");
    assert!(
        written.len() <= data.len(),
        "written no longer than it was read"
    );
    let again = pod::read(&written).expect("a value written reads");
    assert_eq!(
        again.encode().expect("written again"),
        written,
        "the same bytes"
    );
    if let Ok(properties) = Properties::try_from(&value) {
        let dictionary = properties.value();
        assert_eq!(
            Properties::try_from(&dictionary).as_ref(),
            Ok(&properties),
            "a dictionary written reads as itself"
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
        eprintln!("read_pipewire_pod: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
