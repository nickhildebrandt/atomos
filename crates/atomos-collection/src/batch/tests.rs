// SPDX-License-Identifier: Apache-2.0

//! A batch written and read back as it was, signed by its author's key and
//! by no other, in its one deterministic form; its header read where its
//! entries do not, and a wrap by a suite not on the list refused at its
//! place.

use std::sync::OnceLock;

use atomos_cbor::{Form, Value};
use atomos_cryptography::hpke::{Commitment, PrivateKey, Wrapped, wrap};
use atomos_cryptography::one_time::Salt;
use atomos_cryptography::signature::SigningKey;
use atomos_secret::Key;
use proptest::prelude::*;

use super::{
    Body, Entry, Header, Keys, LONGEST, Malformed, Reach, RecordKind, Sealed, Seen, Signed, To,
    Unwritten, Wrap, length,
};
use crate::id::{CollectionId, DeviceId, Generation, Head, RecordId};
use crate::suite::{Suite, Unlisted};

/// The author's signing key.
fn signing(byte: u8) -> SigningKey {
    SigningKey::from_seed(&Key::new(Box::new([byte; 32]))).expect("a key")
}

/// A wrap, the same for every test: a key of nines to a holder of its own.
fn wrapped() -> &'static Wrapped {
    static WRAPPED: OnceLock<Wrapped> = OnceLock::new();
    WRAPPED.get_or_init(|| {
        let holder = PrivateKey::derive(&atomos_secret::bytes(&[3; 32])).expect("a key pair");
        wrap(
            holder.public_key(),
            b"atomos test",
            &Key::new(Box::new([9; 32])),
        )
        .expect("wrapped")
    })
}

/// A body of every kind of entry.
fn body(index: u64) -> Body {
    Body {
        collection: CollectionId::of([1; 16]),
        reach: Reach::Synchronised,
        index,
        author: DeviceId::of([2; 16]),
        seen: Seen {
            collection: Head {
                size: index,
                root: [4; 32],
            },
            roster: Head {
                size: 3,
                root: [5; 32],
            },
            others: vec![(
                CollectionId::of([6; 16]),
                Head {
                    size: 8,
                    root: [7; 32],
                },
            )],
        },
        entries: vec![
            Entry::Keys(Keys {
                generation: Generation::FIRST,
                wraps: vec![
                    Wrap {
                        to: To::Device(DeviceId::of([2; 16])),
                        suite: Suite::HpkeMlkem1024P384,
                        wrapped: wrapped().clone(),
                    },
                    Wrap {
                        to: To::Recovery,
                        suite: Suite::HpkeMlkem1024P384,
                        wrapped: wrapped().clone(),
                    },
                ],
                commitment: Commitment::read([8; 32]),
            }),
            Entry::Record(Sealed {
                record: RecordId::of([9; 16]),
                generation: Generation::FIRST,
                kind: RecordKind(7),
                salt: Salt::read([10; 32]),
                sealed: vec![11; 528],
            }),
            Entry::Removal(RecordId::of([12; 16])),
            Entry::Pruning { minimum: 0 },
        ],
    }
}

/// The body's entries' value, as the batch holds them.
fn entries_of(signed: &Signed) -> Vec<Entry> {
    signed.entries().expect("entries")
}

#[test]
fn a_batch_reads_back_as_it_was_written_and_its_author_s_key_alone_signed_it() {
    let body = body(5);
    let signed = Signed::new(&body, &signing(2)).expect("signed");
    let bytes = signed.bytes();
    let read = Signed::read(&bytes).expect("read");
    assert_eq!(read, signed);
    assert_eq!(
        read.header(),
        &Header {
            collection: body.collection,
            reach: body.reach,
            index: 5,
            author: body.author,
            seen: body.seen.clone(),
        }
    );
    assert_eq!(entries_of(&read), body.entries);
    assert!(read.verify(&signing(2).public()));
    assert!(!read.verify(&signing(3).public()));
    // Its one form: the deterministic encoding, which reads again to the
    // same bytes.
    let decoded = atomos_cbor::read(
        &bytes,
        &atomos_cbor::Admission {
            depth: 2,
            length: LONGEST,
            tags: &[],
            floats: false,
            form: None,
        },
    )
    .expect("CBOR");
    assert_eq!(decoded.forms.departure(Form::Deterministic), None);
}

#[test]
fn each_part_that_is_not_the_form_s_is_named() {
    let signed = Signed::new(&body(5), &signing(2)).expect("signed");
    let Value::Array(outer) = atomos_cbor::read(
        &signed.bytes(),
        &atomos_cbor::Admission {
            depth: 2,
            length: LONGEST,
            tags: &[],
            floats: false,
            form: None,
        },
    )
    .expect("CBOR")
    .value
    else {
        panic!("an array");
    };
    let body_bytes = outer[0].as_bytes().expect("bytes").to_vec();
    let Value::Array(fields) = atomos_cbor::read(
        &body_bytes,
        &atomos_cbor::Admission {
            depth: 6,
            length: LONGEST,
            tags: &[],
            floats: false,
            form: None,
        },
    )
    .expect("CBOR")
    .value
    else {
        panic!("an array");
    };
    // A batch whose body's field `at` is `value`, signed again.
    let changed = |at: usize, value: Value| {
        let mut fields = fields.clone();
        fields[at] = value;
        let body = atomos_cbor::write(&Value::Array(fields), Form::Deterministic).expect("CBOR");
        let batch = Value::Array(vec![Value::Bytes(body), outer[1].clone()]);
        Signed::read(&atomos_cbor::write(&batch, Form::Deterministic).expect("CBOR"))
    };
    assert_eq!(
        changed(0, Value::from(2_u64)),
        Err(Malformed::Version { version: 2 })
    );
    // The body's `seen` with its other heads `others`.
    let seen_with = |others: Value| {
        let Value::Array(mut seen) = fields[5].clone() else {
            panic!("seen");
        };
        seen[4] = others;
        Value::Array(seen)
    };
    for (at, value, part) in [
        (0, Value::from("one"), "version"),
        (1, Value::Bytes(vec![1; 15]), "collection"),
        (2, Value::from(2_u64), "reach"),
        (3, Value::from(-1_i64), "index"),
        (4, Value::Bytes(vec![2; 17]), "author"),
        (5, Value::Array(Vec::new()), "seen"),
        (5, seen_with(Value::from(0_u64)), "other heads"),
        (
            5,
            seen_with(Value::Array(vec![Value::Array(Vec::new())])),
            "other head",
        ),
        (6, Value::from(0_u64), "entries"),
    ] {
        assert_eq!(changed(at, value), Err(Malformed::Part { part }), "{part}");
    }
    assert!(matches!(Signed::read(b"\xff"), Err(Malformed::Cbor(_))));
    assert!(matches!(
        Signed::read(
            &atomos_cbor::write(&Value::Array(Vec::new()), Form::Deterministic).expect("CBOR")
        ),
        Err(Malformed::Part { part: "batch" })
    ));
}

#[test]
fn each_part_of_an_entry_that_is_not_the_form_s_is_named_where_the_entries_are_read() {
    let signed = Signed::new(&body(5), &signing(2)).expect("signed");
    // The batch's entries read, with the part of entry `at` that `path`
    // leads to set to `value`.
    let changed = |at: usize, path: &[usize], value: Value| {
        let mut entries = signed.entries.clone();
        let mut place = &mut entries[at];
        for step in path {
            let Value::Array(parts) = place else {
                panic!("an array");
            };
            place = &mut parts[*step];
        }
        *place = value;
        Signed {
            entries,
            ..signed.clone()
        }
        .entries()
    };
    // The entries are the body's: keys, a record, a removal, a statement.
    for (at, path, value, part) in [
        (1, &[2][..], Value::from(0_u64), "generation"),
        (0, &[2][..], Value::from(0_u64), "wraps"),
        (
            0,
            &[2, 0, 0][..],
            Value::Array(vec![Value::from(2_u64)]),
            "recipient",
        ),
        (3, &[0][..], Value::from(4_u64), "entry"),
        (2, &[][..], Value::Array(vec![Value::from(1_u64)]), "entry"),
    ] {
        assert_eq!(
            changed(at, path, value),
            Err(Malformed::Part { part }),
            "{part}"
        );
    }
}

#[test]
fn a_wrap_by_a_suite_not_on_the_list_is_refused_at_its_entry_and_the_header_still_reads() {
    // Every other suite RFC 9180 numbers, and one it does not: none is on
    // the list, and nothing is negotiated.
    for identifiers in [
        [0x0010, 0x0001, 0x0001],
        [0x0051, 0x0002, 0x0003],
        [0x0050, 0x0002, 0x0002],
    ] {
        let signed = Signed::new(&body(5), &signing(2)).expect("signed");
        let mut entries = signed.entries.clone();
        let Value::Array(mut keys) = entries[0].clone() else {
            panic!("a key entry");
        };
        let Value::Array(mut wraps) = keys[2].clone() else {
            panic!("wraps");
        };
        let Value::Array(mut first) = wraps[0].clone() else {
            panic!("a wrap");
        };
        first[1] = Value::Array(
            identifiers
                .iter()
                .map(|identifier| Value::from(u64::from(*identifier)))
                .collect(),
        );
        wraps[0] = Value::Array(first);
        keys[2] = Value::Array(wraps);
        entries[0] = Value::Array(keys);
        let changed = Signed { entries, ..signed };
        let [kem, kdf, aead] = identifiers;
        assert_eq!(
            changed.entries(),
            Err(Malformed::Unlisted(Unlisted { kem, kdf, aead }))
        );
        assert_eq!(changed.header().index, 5);
    }
}

#[test]
fn a_batch_longer_than_one_entry_of_the_log_is_not_written() {
    let mut body = body(5);
    body.entries = vec![Entry::Record(Sealed {
        record: RecordId::of([9; 16]),
        generation: Generation::FIRST,
        kind: RecordKind(7),
        salt: Salt::read([10; 32]),
        sealed: vec![0; LONGEST],
    })];
    assert!(matches!(
        Signed::new(&body, &signing(2)),
        Err(Unwritten::Long { length }) if length > LONGEST
    ));
}

#[test]
fn a_body_s_room_and_its_entries_lengths_keep_a_batch_within_one_entry_of_the_log() {
    let mut body = body(5);
    let room = body.room();
    let filler = |length: usize| {
        Entry::Record(Sealed {
            record: RecordId::of([9; 16]),
            generation: Generation::FIRST,
            kind: RecordKind(7),
            salt: Salt::read([10; 32]),
            sealed: vec![0; length],
        })
    };
    // The longest record that fits the room, written, fills it to the byte.
    let fixed = length(&filler(0)) - 1;
    let mut sealed = room - fixed - 9;
    while length(&filler(sealed + 1)) <= room {
        sealed += 1;
    }
    body.entries = vec![filler(sealed)];
    assert!(length(&body.entries[0]) <= room);
    let signed = Signed::new(&body, &signing(2)).expect("within one entry");
    assert!(signed.bytes().len() <= LONGEST);
}

/// Any entry.
fn entry() -> impl Strategy<Value = Entry> {
    prop_oneof![
        (
            any::<[u8; 16]>(),
            1..u32::MAX,
            any::<u16>(),
            any::<[u8; 32]>(),
            proptest::collection::vec(any::<u8>(), 0..600)
        )
            .prop_map(|(record, generation, kind, salt, sealed)| {
                Entry::Record(Sealed {
                    record: RecordId::of(record),
                    generation: Generation::of(generation).expect("above nought"),
                    kind: RecordKind(kind),
                    salt: Salt::read(salt),
                    sealed,
                })
            }),
        any::<[u8; 16]>().prop_map(|record| Entry::Removal(RecordId::of(record))),
        (
            1..u32::MAX,
            any::<[u8; 32]>(),
            proptest::collection::vec(any::<Option<[u8; 16]>>(), 0..3)
        )
            .prop_map(|(generation, commitment, to)| {
                Entry::Keys(Keys {
                    generation: Generation::of(generation).expect("above nought"),
                    wraps: to
                        .into_iter()
                        .map(|device| Wrap {
                            to: device
                                .map_or(To::Recovery, |device| To::Device(DeviceId::of(device))),
                            suite: Suite::HpkeMlkem1024P384,
                            wrapped: wrapped().clone(),
                        })
                        .collect(),
                    commitment: Commitment::read(commitment),
                })
            }),
        any::<u64>().prop_map(|minimum| Entry::Pruning { minimum }),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Any body written reads back as it was.
    #[test]
    fn any_batch_reads_back_as_it_was_written(
        index in any::<u64>(),
        local in any::<bool>(),
        others in proptest::collection::vec((any::<[u8; 16]>(), any::<u64>(), any::<[u8; 32]>()), 0..3),
        entries in proptest::collection::vec(entry(), 0..6),
    ) {
        let mut body = body(index);
        body.reach = if local { Reach::Local } else { Reach::Synchronised };
        body.seen.others = others
            .into_iter()
            .map(|(collection, size, root)| (CollectionId::of(collection), Head { size, root }))
            .collect();
        body.entries = entries;
        let signed = Signed::new(&body, &signing(2)).expect("signed");
        let read = Signed::read(&signed.bytes()).expect("read");
        prop_assert_eq!(read.header().seen.clone(), body.seen);
        prop_assert_eq!(read.entries().expect("entries"), body.entries);
        prop_assert!(read.verify(&signing(2).public()));
    }

    /// No changed byte of a batch is taken as its author's: it does not
    /// read, or its signature does not hold.
    #[test]
    fn no_changed_batch_is_its_author_s(at in any::<usize>(), flip in 1..=u8::MAX) {
        let signed = Signed::new(&body(5), &signing(2)).expect("signed");
        let mut bytes = signed.bytes();
        let at = at % bytes.len();
        bytes[at] ^= flip;
        if let Ok(read) = Signed::read(&bytes) {
            prop_assert!(!read.verify(&signing(2).public()));
        }
    }
}
