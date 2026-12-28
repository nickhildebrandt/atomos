// SPDX-License-Identifier: Apache-2.0

//! What the counts stage of `cargo xtask ci` reads of valgrind's tools and
//! the kernel (roadmap M0.569, measurement 0498), the first byte choosing:
//! a callgrind output file read for its instructions, a valgrind log for
//! its traced system calls, a dhat log for its allocations and bytes,
//! `callgrind_annotate`'s table for each function's instructions, and a
//! `/proc/<pid>/status` for the processors a process may run on -- each
//! any bytes a program under count could have made its tool write. Whatever
//! the bytes, each reader answers its count or refuses; never a panic. What
//! it answers holds: a count read where the line it is read from is there,
//! no more system calls than lines, no function named empty or the
//! program's totals, and a processor list never empty.
//!
//! Verifies: REQ-CI-6143. Technique: fuzz. Oracle: invariant.
//!
//! Checksums: none.

use atomos_ci::counts::readings::{calls, functions, heap, instructions, processors};

/// One run: the first byte chooses the reader, the rest is its text.
fn exercise(data: &[u8]) {
    let Some((choice, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    match choice % 5 {
        0 => {
            if instructions(&text).is_ok() {
                assert!(
                    text.lines()
                        .any(|line| line.starts_with("totals:") || line.starts_with("summary:")),
                    "a count of instructions without its line"
                );
            }
        }
        1 => {
            let lines = u64::try_from(text.lines().count()).unwrap_or(u64::MAX);
            assert!(calls(&text) <= lines, "more calls than lines");
        }
        2 => {
            if heap(&text).is_ok() {
                assert!(text.contains("Total:"), "a heap's count without its line");
            }
        }
        3 => {
            for name in functions(&text).keys() {
                assert!(
                    !name.is_empty() && name != "PROGRAM TOTALS",
                    "a function named empty or the program's totals"
                );
            }
        }
        _ => {
            if let Some(listed) = processors(&text) {
                assert!(!listed.is_empty(), "an empty list of processors");
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
