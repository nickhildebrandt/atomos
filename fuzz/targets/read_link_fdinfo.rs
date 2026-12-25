// SPDX-License-Identifier: Apache-2.0

//! A descriptor's information as the kernel writes it in
//! `/proc/self/fdinfo`, as `atomos-ingress` reads it to know which port each
//! pinned XDP link runs on (§7: every parser boundary, decision 0086): lines of a key, a colon and a value. A link
//! read is one whose type the text says is `xdp`.
//!
//! Checksums: none.

/// One run: the bytes as what is read.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if atomos_ingress::xdp::links::read(text).is_some() {
        assert!(
            text.contains("link_type:"),
            "a link read where no type was said"
        );
    }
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
        eprintln!("read_link_fdinfo: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
