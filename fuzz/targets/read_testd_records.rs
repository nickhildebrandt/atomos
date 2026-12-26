// SPDX-License-Identifier: Apache-2.0

//! The test daemon's records (docs/boot/testd.md, "Said on its line"), read
//! as `atomos test` and the test kit read QEMU's log of the daemon's port
//! (§7: every parser boundary): any octets give their whole records in
//! order, what is no record said with where it is, and a pending end, never
//! a panic; every line read, written again as a record, is read back as
//! itself; and what it says is no record lies within the octets read, in
//! order.

use atomos_test_world::record;

/// One run: the octets read as records, each line written back and read
/// again as itself, and the reading checked against the octets it read.
fn exercise(data: &[u8]) {
    let reading = record::read(data);
    assert!(reading.pending <= data.len());
    let mut last = 0;
    for damaged in &reading.damaged {
        assert!(damaged.at >= last && damaged.at < damaged.to && damaged.to <= data.len());
        last = damaged.to;
    }
    let written: Vec<u8> = reading
        .lines
        .iter()
        .flat_map(|line| record::encoded(line).expect("a line read is short enough to write"))
        .collect();
    let again = record::read(&written);
    assert_eq!(again.lines, reading.lines);
    assert!(again.damaged.is_empty() && again.pending == 0);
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
        eprintln!("read_testd_records: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
