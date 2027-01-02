// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BUILD-720. Technique: property. Oracle: model.
//!
//! What a build reads of the kernel it runs on (§7: every parser boundary):
//! its release string, as `uname(2)` names it and
//! `atomos_syscall::seccomp::release_of` reads it -- raw bytes, the string
//! of a kernel the build machine runs, which no atomos part wrote.
//!
//! What reads is what a model of the release reads: the digits before the
//! first dot and the digits after it, each ASCII digits alone and one an
//! `i32` holds, or none; and a kernel is below the floor exactly where its
//! release is none or older than `FLOOR`.
//!
//! Checksums: none.

use atomos_syscall::seccomp::{FLOOR, below_the_floor, release_of};

/// One run: read the input as a kernel's release.
fn exercise(data: &[u8]) {
    let read = release_of(data);
    assert_eq!(read, modelled(data));
    assert_eq!(
        below_the_floor(data),
        read.is_none_or(|release| release < FLOOR)
    );
}

/// A number of the release: ASCII digits alone, one an `i32` holds.
fn number(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let number: i32 = std::str::from_utf8(digits).ok()?.parse().ok()?;
    u32::try_from(number).ok()
}

/// The release the model reads of `data`.
fn modelled(data: &[u8]) -> Option<(u32, u32)> {
    let mut parts = data.splitn(2, |&byte| byte == b'.');
    let major = number(parts.next()?)?;
    let minor: Vec<u8> = parts
        .next()?
        .iter()
        .copied()
        .take_while(u8::is_ascii_digit)
        .collect();
    Some((major, number(&minor)?))
}

fn main() {
    atomos_fuzz::run(exercise);
}
