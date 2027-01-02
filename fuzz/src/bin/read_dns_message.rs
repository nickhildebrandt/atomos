// SPDX-License-Identifier: Apache-2.0

//! A DNS message as atomos-dns reads it for every reader in the project
//! (§7: every parser boundary; decision 0271): its header, questions and
//! records, names through compression pointers that point only backwards,
//! each record's data by its type, and a transaction signature only as the
//! last record. The reading ends in a message or an error. A message read
//! is written again, its names compressed by unicast DNS's rules and by
//! multicast DNS's, and reads back as itself, and written again is the
//! same bytes; each written form's every cut reads as the message's first
//! questions and records -- or it is refused as longer than 65,535 bytes,
//! where its sender compressed it by pointers the writer does not make,
//! and nothing else; its signature split off and
//! appended again gives the message as it was signed, under the same
//! bound; and each name's text names it again. A prefix of the bytes is
//! read as the message whole is where they are one, and a prefix of a
//! message, cut anywhere past its header, breaks no rule: it reads as the
//! message's first questions and records.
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

/// The bytes as the first of a message: read as `read` reads them where
/// they are one, and where `read` is that message, each cut of it -- past
/// its header, halfway, and one byte short -- its first questions and
/// records.
fn prefixes(data: &[u8], read: Option<&message::Message>) {
    let prefix = message::read_prefix(data);
    let Some(read) = read else {
        assert!(
            prefix.is_err() || prefix.is_ok_and(|prefix| !prefix.is_whole()),
            "a whole message is read by read"
        );
        return;
    };
    assert_eq!(
        prefix.map(|prefix| prefix.message),
        Ok(read.clone()),
        "a message is its own prefix"
    );
    for at in [12, data.len() / 2, data.len().saturating_sub(1)] {
        if at < 12 || at >= data.len() {
            continue;
        }
        let cut = message::read_prefix(&data[..at]).expect("a message's prefix breaks no rule");
        assert!(!cut.is_whole(), "a message cut short is not whole");
        for (kept, whole) in [
            (&cut.message.answers, &read.answers),
            (&cut.message.authorities, &read.authorities),
            (&cut.message.additionals, &read.additionals),
        ] {
            assert_eq!(kept[..], whole[..kept.len()], "its first records");
        }
        assert_eq!(
            cut.message.questions[..],
            read.questions[..cut.message.questions.len()],
            "its first questions"
        );
    }
}

/// One run: the bytes as a message that arrived.
fn exercise(data: &[u8]) {
    let Ok(read) = message::read(data) else {
        prefixes(data, None);
        assert!(tsig::read(data).is_err(), "no message, no signature");
        return;
    };
    prefixes(data, Some(&read));
    // Written by unicast DNS's rules and by multicast DNS's, each
    // compressed: read back as itself, and written again byte for byte.
    for multicast in [false, true] {
        let write = |message: &message::Message| {
            if multicast {
                message.multicast_bytes()
            } else {
                message.bytes()
            }
        };
        let Some(written) = bounded(write(&read)) else {
            continue;
        };
        let again = message::read(&written);
        assert_eq!(
            again,
            Ok(read.clone()),
            "a message read, written again, reads back as itself"
        );
        assert_eq!(
            again.and_then(|again| write(&again)),
            Ok(written.clone()),
            "and writes as it was written, byte for byte"
        );
        prefixes(&written, Some(&read));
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
