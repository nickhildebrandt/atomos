// SPDX-License-Identifier: Apache-2.0

//! A UEFI boot entry, as `atomos install --beside` reads every `Boot####`
//! of the machine's firmware for one that names atomos's loader already
//! (§7: every parser boundary; decision 0061) -- what another system's
//! installer, the firmware itself or anybody root on the machine wrote.
//! Whatever the bytes, the reading ends in an entry or in a message, never
//! in a panic; an entry read is written back as the very bytes it was read
//! from, and said; and the same bytes as a boot order, and as the signature
//! database `db` it reads for the project's certificate, read the same way.
//!
//! Checksums: none.

/// One run: the entry, written back and said; the boot order; and the
/// signature lists, with the certificates among them.
fn exercise(data: &[u8]) {
    if let Ok(option) = atomos_image::load_option::read(data) {
        let written = option.bytes().expect("an entry read writes back");
        assert!(
            written == data,
            "an entry read is not written back as it was read"
        );
        let _ = option.to_string();
        let _ = option.names(
            atomos_image::gpt::Guid::from_bytes([0; 16]),
            atomos_image::load_option::LOADER,
        );
    }
    if let Ok(order) = atomos_image::boot_order::read(data) {
        assert!(
            atomos_image::boot_order::bytes(&order) == data,
            "a boot order read is not written back as it was read"
        );
    }
    if let Ok(lists) = atomos_image::signature_list::read(data) {
        assert!(
            atomos_image::signature_list::bytes(&lists) == data,
            "a signature database read is not written back as it was read"
        );
        let _ = atomos_image::signature_list::certificates(&lists).count();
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
        eprintln!("read_load_option: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
