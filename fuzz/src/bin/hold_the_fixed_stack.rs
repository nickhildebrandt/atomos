// SPDX-License-Identifier: Apache-2.0

//! The harness's own target (CONTRIBUTING.md §7, C-FUZZ-1; REQ-CI-609):
//! that an input runs on its build's one fixed stack -- 512 KiB, and 16 MiB
//! in the build for AddressSanitizer's target -- whoever runs the target. It
//! reads the process's stack limit as the input sees it -- soft and hard,
//! the harness's `STACK_BYTES` both -- and recurses a kibibyte a level,
//! one level an input byte, up to half that stack, which passes. A harness
//! that runs an input on another stack fails the `replay` stage here,
//! where every other target's inputs would pass on any larger one; that a
//! recursion past the limit ends the program is atomos-syscall's test of
//! the limit (`tests/stack.rs`). Its seeds are one byte and the deepest
//! input it recurses for.
//!
//! Checksums: none.

use std::hint::black_box;

use atomos_fuzz::STACK_BYTES;
use atomos_syscall_process::limit::{Resource, getrlimit};

/// The levels of a kibibyte the recursion goes down at most: half the
/// fixed stack.
const DEEPEST: usize = STACK_BYTES / 2 / 1024;

/// A kibibyte of stack a level, `levels` deep.
fn descend(levels: usize) -> u8 {
    let frame = black_box([u8::try_from(levels % 256).unwrap_or(0); 1024]);
    if levels == 0 {
        frame[0]
    } else {
        descend(levels - 1).wrapping_add(frame[1023])
    }
}

fn exercise(data: &[u8]) {
    let limit = getrlimit(Resource::Stack).expect("the stack's limit reads");
    let fixed = u64::try_from(STACK_BYTES).ok();
    assert_eq!(
        (limit.current, limit.maximum),
        (fixed, fixed),
        "the input runs on the one fixed stack, soft and hard"
    );
    black_box(descend(data.len().min(DEEPEST)));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
