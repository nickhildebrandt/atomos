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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
