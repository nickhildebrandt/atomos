// SPDX-License-Identifier: Apache-2.0

//! A copy of the machine record as PID 1 and every writer read it from an
//! ESP's region (decision 0304 §3, roadmap M7.61): whoever writes the
//! ESP's reserved sectors or its tail -- another system, a person with the
//! disk -- writes the input. Whatever the bytes are, the reader refuses them
//! or reads a copy within its bounds -- never a crash --; a copy read,
//! written again under its head, reads back as the same record, and its
//! second writing is its first's bytes (a body's entries are kept in their
//! kinds' order, so that one read out of it is written in that order); and
//! the sets of the vault's files a reader hands on before the vault opens
//! are read from it.
//!
//! Checksums: the SHA-256 of a copy's head and body, which `Parsed::checked`
//! holds to the checksum written, recomputed by `checksum_of`, so that every
//! body reaches the reader of entries.

use atomos_machine_record::chosen;
use atomos_machine_record::copy::{Message, Parsed};

/// The SHA-256 of a copy's head and body, `message`, taken anew.
fn checksum_of(message: &[u8]) -> [u8; 32] {
    atomos_cryptography::digest::content(message)
}

/// One run: read the input as a region whose ESP is the one its head names.
fn exercise(data: &[u8]) {
    let mut partition = [0xA5; 16];
    if let Some(named) = data.get(16..32) {
        partition.copy_from_slice(named);
    }
    let Ok(parsed) = Parsed::read(data, partition) else {
        return;
    };
    assert!(parsed.message().len() + 64 <= data.len());
    assert_eq!(parsed.header().partition, partition);
    let checksum = checksum_of(parsed.message());
    let Ok(copy) = parsed.checked(checksum) else {
        return;
    };
    let _ = chosen::vaults(std::slice::from_ref(&copy));
    // Written again: the same record, and one writing of it.
    let message = Message::of(&copy.header(), copy.record()).expect("a copy read fits a region");
    let written = message.bytes().to_vec();
    let again = message.sealed(checksum_of(&written), *copy.tag());
    let reread = Parsed::read(&again, partition).expect("a copy written reads");
    let reread = reread
        .checked(checksum_of(reread.message()))
        .expect("its checksum holds");
    assert_eq!(reread.record(), copy.record());
    assert_eq!(reread.header(), copy.header());
    let twice = Message::of(&reread.header(), reread.record()).expect("fits");
    assert_eq!(twice.bytes(), written);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
