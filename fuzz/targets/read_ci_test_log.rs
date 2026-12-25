// SPDX-License-Identifier: Apache-2.0

//! A test job's log read for its tests as the CI's driver reads it
//! (`atomos_ci::verdict::log`; decision 0259 §9): which programs ran, each
//! test each said it ran and how it came out, the panic a failed test gave,
//! the programs that failed naming no test, and the stage's findings. The
//! log is what the test programs printed, any bytes a test writes to its
//! output among them. Whatever it is, it is read, every test names a
//! program the log named, and a program that failed unnamed is one that
//! failed.
//!
//! Checksums: none.

use atomos_ci::verdict::log::read;

/// One run: the input read as a log.
fn exercise(data: &[u8]) {
    let read = read(&String::from_utf8_lossy(data));
    for test in &read.tests {
        assert!(
            test.program < read.programs.len(),
            "a test names a program the log named"
        );
    }
    for (program, _) in &read.failed {
        assert!(*program < read.programs.len(), "a failed program is named");
    }
    for (program, how) in read.unnamed() {
        assert!(
            read.failed
                .iter()
                .any(|(failed, said)| *failed == program && said == how),
            "an unnamed failure is a failed program's"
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
        eprintln!("read_ci_test_log: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
