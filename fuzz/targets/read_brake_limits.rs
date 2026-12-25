// SPDX-License-Identifier: Apache-2.0

//! The velocity brake's limits as the writer reads them from the image
//! (decision 0097, §7: every parser boundary). Whatever the bytes are, the
//! reader refuses them or reads a limit for every class, one administrator's
//! and the project's, none above its day -- never a crash -- and what it
//! read, written out again, reads back the same.
//!
//! Checksums: none.

use atomos_brake::class::Class;
use atomos_brake::limits::{Limits, Scope};

/// One run: read the limits, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(limits) = Limits::read(text) {
        for class in Class::ALL {
            for scope in Scope::ALL {
                let limit = limits.of(class, scope);
                assert!(limit.hour >= 1 && limit.hour <= limit.day);
            }
        }
        let again = Limits::read(&limits.text());
        assert!(again.is_ok_and(|again| again == limits));
    }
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
        eprintln!("read_brake_limits: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
