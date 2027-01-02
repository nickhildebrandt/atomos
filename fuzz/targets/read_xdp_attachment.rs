// SPDX-License-Identifier: Apache-2.0

//! An attachment of the XDP program as `atomos-ingress` reads it from the
//! command line its units start it with (§7: every parser boundary,
//! decision 0086): the network's number, `:`, an interface's name, the VLAN
//! a network arriving tagged is after `/`, the sockets its cards sit in
//! after `+` -- each a slot, or an address and where its card was found --,
//! `=`, protections apart by
//! commas, and the subnet Kea serves after `@`. What it reads is written
//! again as it was read, and read back the same.
//!
//! Checksums: none.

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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
