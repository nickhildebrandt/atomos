// SPDX-License-Identifier: Apache-2.0

//! What a machine under test says to `cargo xtask hardware` (decision
//! 0263), as the CI's driver reads it: the harness's output, whose last line
//! that is not blank is a claim's record or refused, and the machine's boot
//! and command line, a boot of the kernel's UUID form with the image's root
//! hash where it has one, or refused; and the input as one line of the
//! one record's conclusion (`atomos-test-record`), its reader beneath both.
//! Whatever the input, a record read writes back as JSON that reads as
//! itself, a conclusion's line reads as itself, and an identity's boot is a
//! UUID of the input.

use atomos_ci::hardware::{record, remote};
use atomos_test_record::Conclusion;

/// One run: the input read as both.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Ok(read) = record::read(&text) {
        let written = serde_json::to_string(&read).expect("a record writes");
        assert_eq!(
            record::read(&written).ok().as_ref(),
            Some(&read),
            "a record written reads back as itself"
        );
    }
    if let Ok(conclusion) = Conclusion::read(&text) {
        assert_eq!(
            Conclusion::read(&conclusion.line()).ok().as_ref(),
            Some(&conclusion),
            "a conclusion's line reads back as itself"
        );
    }
    if let Ok(identity) = remote::read(&text) {
        assert_eq!(identity.boot.len(), 36, "a boot is a UUID");
        assert!(text.contains(&identity.boot), "a boot is the input's");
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
        eprintln!("read_hardware_record: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
