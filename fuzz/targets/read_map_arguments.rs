// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-ENV-41. Technique: fuzz. Oracle: invariant.
//! newuidmap(1)'s and newgidmap(1)'s arguments, read by the clients
//! `atomos-newuidmap` and `atomos-newgidmap` (decision 0325 point 7; §7:
//! every parser boundary): whatever a tool that executes them writes. The
//! input is the arguments, each ended by a NUL as the kernel hands them to
//! a program. They are read as a process and its extents or refused, never
//! a panic; a process read is above nought, every extent is three numbers
//! of the input, and what was read, written again in decimal, reads back
//! to itself.
//!
//! Checksums: none.

use atomos_idmap_interface::arguments;

/// One run: the input's NUL-separated words read as the arguments.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let words: Vec<&str> = text.split('\0').collect();
    let Ok(asked) = arguments::read(&words) else {
        return;
    };
    assert!(asked.pid > 0, "a process's number is above nought");
    assert!(!asked.extents.is_empty(), "a map has an extent");
    assert_eq!(
        words.len(),
        1 + 3 * asked.extents.len(),
        "every word is the process or a number of an extent"
    );
    let mut again = vec![asked.pid.to_string()];
    for extent in &asked.extents {
        again.extend([
            extent.inside.to_string(),
            extent.outside.to_string(),
            extent.count.to_string(),
        ]);
    }
    let again: Vec<&str> = again.iter().map(String::as_str).collect();
    assert_eq!(
        arguments::read(&again),
        Ok(asked),
        "arguments written again read back"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
