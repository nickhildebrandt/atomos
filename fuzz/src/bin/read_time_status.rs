// SPDX-License-Identifier: Apache-2.0

//! The time service's status record as `atomos-time status` reads it
//! (decision 0207), from the file the synchronising process writes.
//!
//! Checksums: none.

/// One run: the bytes as the input.
fn exercise(data: &[u8]) {
    use atomos_time_record::Status;
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(status) = Status::read(text) {
        assert_eq!(Status::read(&status.written()), Ok(status));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
