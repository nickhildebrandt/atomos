// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BACKUP-8, REQ-BACKUP-7. Technique: syntax. Oracle: relation.
//!
//! A pool's restore order (Q-454), as `atomos restore` writes it beside a
//! machine's keys, the build reads it from there and an image carries it
//! (section 7: every parser boundary): read or refused, never a panic; an
//! order read written again as the very line it was read from, and read back
//! as itself; the line the image carries the order's, without its pool.
//!
//! Checksums: none.

use atomos_config::schema::backup::Order;

/// One run: the input read as an order.
fn exercise(data: &[u8]) {
    let line = String::from_utf8_lossy(data);
    match Order::read(&line) {
        Ok(order) => {
            let written = order.line();
            assert_eq!(written, line, "an order is written as it was read");
            assert_eq!(Order::read(&written).as_ref(), Ok(&order));
            let carried = order.carried();
            let pool = order.pool();
            assert_eq!(written.replacen(&format!(" {pool} "), " ", 1), carried);
        }
        Err(refusal) => assert!(!refusal.to_string().is_empty()),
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
        eprintln!("read_restore_order: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
