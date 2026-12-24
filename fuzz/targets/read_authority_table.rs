// SPDX-License-Identifier: Apache-2.0

//! The authority's table (decision 0297 point 4), as `atomos-authority`
//! reads it at its start: JSON of the table's form, every action named by
//! an identifier. Input the build wrote on the verified root, read as if
//! anyone had. What reads is written again as the same table.

use atomos_authority_model::table::read;

/// One run: read the input as the table.
fn exercise(data: &[u8]) {
    let Ok(table) = read(data) else {
        return;
    };
    let written = table.json().expect("a table read is written");
    assert_eq!(read(written.as_bytes()).expect("written reads"), table);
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
        eprintln!("read_authority_table: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
