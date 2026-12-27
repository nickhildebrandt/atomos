// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-FORMAT-244, REQ-FORMAT-245. Technique: property. Oracle: relation, invariant.
//! Percent-encoding as atomos reads and writes it (decision 0366): any
//! bytes are decoded or refused at a `%` -- never a panic -- what decodes
//! is no longer than its input and reads back from its writing, and any
//! bytes written over any set read back as themselves.
//!
//! Checksums: none.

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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
