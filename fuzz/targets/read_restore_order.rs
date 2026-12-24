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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
