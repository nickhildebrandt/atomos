// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-FORMAT-244, REQ-FORMAT-245. Technique: property. Oracle: relation, invariant.
//! Percent-encoding as atomos reads and writes it (decision 0366): any
//! bytes are decoded or refused at a `%` -- never a panic -- what decodes
//! is no longer than its input and reads back from its writing, and any
//! bytes written over any set read back as themselves.

use atomos_uri::percent::{self, Bare};

/// One run: the input decoded, and written and read back, its first byte
/// choosing the set it is written over.
fn exercise(data: &[u8]) {
    match percent::read(data) {
        Ok(decoded) => {
            assert!(decoded.len() <= data.len());
            let written = percent::write(&decoded, percent::SEGMENT);
            assert_eq!(percent::read(written.as_bytes()), Ok(decoded));
        }
        Err(error) => assert_eq!(data.get(error.offset), Some(&b'%')),
    }
    let bare = match data.first() {
        Some(choice) => Bare::NONE.with(
            &data
                .iter()
                .skip(1)
                .take(usize::from(*choice % 32))
                .copied()
                .filter(|byte| byte.is_ascii() && *byte != b'%')
                .collect::<Vec<u8>>(),
        ),
        None => percent::UNRESERVED,
    };
    let written = percent::write(data, bare);
    assert_eq!(percent::read(written.as_bytes()).as_deref(), Ok(data));
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_percent: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
