// SPDX-License-Identifier: Apache-2.0

//! An attachment of the XDP program as `atomos-ingress` reads it from the
//! command line its units start it with (§7: every parser boundary,
//! decision 0086): the network's number, `:`, an interface's name, the VLAN
//! a network arriving tagged is after `/`, the sockets its cards sit in
//! after `+`, `=`, protections apart by
//! commas, and the subnet Kea serves after `@`. What it reads is written
//! again as it was read, and read back the same.

/// One run: the bytes as an attachment, and what it reads as again.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(attachment) = atomos_ingress_definition::attachment::read(text) {
        let written = attachment.to_string();
        assert_eq!(
            atomos_ingress_definition::attachment::read(&written).ok(),
            Some(attachment),
            "{written:?} is not read back as it was written"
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
        eprintln!("read_xdp_attachment: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
