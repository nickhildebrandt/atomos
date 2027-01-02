// SPDX-License-Identifier: Apache-2.0

//! The authority's table (decision 0297 point 4), as `atomos-authority`
//! reads it at its start: JSON of the table's form, every action named by
//! an identifier. Input the build wrote on the verified root, read as if
//! anyone had. What reads is written again as the same table.
//!
//! Checksums: none: the table lies on the verified root, whose hash tree
//! the kernel checks below every reader; the table itself carries none.

use atomos_authority_model::table::read;

/// One run: read the input as the table.
fn exercise(data: &[u8]) {
    let Ok(table) = read(data) else {
        return;
    };
    let written = table.json().expect("a table read is written");
    assert_eq!(read(written.as_bytes()).expect("written reads"), table);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
