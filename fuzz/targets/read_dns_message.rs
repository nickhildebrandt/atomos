// SPDX-License-Identifier: Apache-2.0

//! A DNS message as atomos-dns reads it for every reader in the project
//! (§7: every parser boundary; decision 0271): its header, questions and
//! records, names through compression pointers that point only backwards,
//! each record's data by its type, and a transaction signature only as the
//! last record. The reading ends in a message or an error. A message read
//! is written again and reads back as itself, byte for byte -- or is
//! refused as longer than 65,535 bytes, where names it held compressed,
//! written whole, make it so, and nothing else; its signature split off and
//! appended again gives the message as it was signed, under the same
//! bound; and each name's text names it again.
//!
//! Checksums: none.

use atomos_dns::message::{self, Data};
use atomos_dns::name::Name;
use atomos_dns::{Error, Fault, tsig};

/// `written`, where it is a message; none where it was refused as too
/// long, the one refusal a message read may meet when written again.
fn bounded(written: Result<Vec<u8>, Error>) -> Option<Vec<u8>> {
    match written {
        Ok(bytes) => Some(bytes),
        Err(error) => {
            assert_eq!(error, Error::new(65_535, Fault::MessageTooLong));
            None
        }
    }
}

/// `name`'s text, read back, is `name` byte for byte.
fn names_itself(name: &Name) {
    let again: Name = name.to_string().parse().expect("a name's text");
    assert_eq!(again.wire(), name.wire(), "{name}");
}

/// One run: the bytes as a message that arrived.
fn exercise(data: &[u8]) {
    let Ok(read) = message::read(data) else {
        assert!(tsig::read(data).is_err(), "no message, no signature");
        return;
    };
    if let Some(written) = bounded(read.bytes()) {
        let again = message::read(&written);
        assert_eq!(
            again,
            Ok(read.clone()),
            "a message read, written again, reads back as itself"
        );
        assert_eq!(
            again.and_then(|again| again.bytes()),
            Ok(written),
            "and writes as it was written, byte for byte"
        );
    }
    for question in &read.questions {
        names_itself(&question.name);
    }
    for record in read
        .answers
        .iter()
        .chain(&read.authorities)
        .chain(&read.additionals)
    {
        names_itself(&record.name);
        if let Data::Pointer(name) | Data::NameServer(name) | Data::CanonicalName(name) =
            &record.data
        {
            names_itself(name);
        }
    }
    if let Some(signed) = tsig::read(data).expect("a message's signature is read") {
        let Some(again) = bounded(tsig::signed(
            &signed.unsigned,
            &signed.key,
            &signed.signature,
        )) else {
            return;
        };
        let mut expected = read;
        expected.id = signed.signature.original_id;
        assert_eq!(
            message::read(&again),
            Ok(expected),
            "signed again, the message as it was signed"
        );
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_dns_message: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
