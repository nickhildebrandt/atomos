// SPDX-License-Identifier: Apache-2.0

//! A record sealed and opened at its place under its generation's key
//! alone, padded to its step, each seal under a key of its own (A19's
//! fixes: the salt drawn inside, every seal anew).

use atomos_cryptography::one_seal::{OneTimeKey, TAG as TAG_LENGTH};
use proptest::prelude::*;

use super::{LONGEST, Place, STEP, Unopened, Unsealed, bound, label, open, seal};
use crate::batch::{RecordKind, Sealed};
use crate::id::{CollectionId, DeviceId, Generation, RecordId};
use crate::key::CollectionKey;

/// The tests' place.
fn place() -> Place {
    Place {
        collection: CollectionId::of([1; 16]),
        record: RecordId::of([2; 16]),
        kind: RecordKind(7),
        author: DeviceId::of([3; 16]),
        index: 9,
    }
}

/// A key of the first generation, drawn.
fn key() -> CollectionKey {
    CollectionKey::drawn(Generation::FIRST).expect("drawn")
}

/// Verifies: REQ-SECRETS-89. Technique: boundary (a step filled, one byte
/// past it). Oracle: specification.
#[test]
fn a_record_is_padded_to_its_step_and_opens_as_it_was_at_its_place() {
    let key = key();
    for length in [0, 1, STEP - 5, STEP - 4, STEP - 3, 3 * STEP, LONGEST] {
        let content = vec![0x61; length];
        let sealed = seal(&key, &place(), &content).expect("sealed");
        assert_eq!((sealed.sealed.len() - TAG_LENGTH) % STEP, 0, "{length}");
        assert!(sealed.sealed.len() - TAG_LENGTH >= length + 4, "{length}");
        assert_eq!(sealed.record, place().record);
        assert_eq!(sealed.kind, place().kind);
        assert_eq!(sealed.generation, Generation::FIRST);
        let opened = open(
            &key,
            place().collection,
            place().author,
            place().index,
            &sealed,
        )
        .expect("its key derived")
        .expect("opened");
        assert_eq!(opened.expose_secret(), &content[..], "{length}");
    }
    // A step holds its length's four bytes and the record's: 508 bytes fill
    // one, 509 begin a second.
    let one = seal(&key, &place(), &[0; STEP - 4]).expect("sealed");
    let two = seal(&key, &place(), &[0; STEP - 3]).expect("sealed");
    assert_eq!(one.sealed.len(), STEP + TAG_LENGTH);
    assert_eq!(two.sealed.len(), 2 * STEP + TAG_LENGTH);
}

#[test]
fn a_record_longer_than_the_longest_is_not_sealed() {
    assert!(matches!(
        seal(&key(), &place(), &vec![0; LONGEST + 1]),
        Err(Unsealed::Long { length }) if length == LONGEST + 1
    ));
}

#[test]
fn each_seal_of_one_record_draws_its_own_salt_and_is_another() {
    let key = key();
    let first = seal(&key, &place(), b"the same").expect("sealed");
    let second = seal(&key, &place(), b"the same").expect("sealed");
    assert_ne!(first.salt, second.salt);
    assert_ne!(first.sealed, second.sealed);
}

#[test]
fn a_record_opens_under_its_own_generation_s_key_alone() {
    let key = key();
    let sealed = seal(&key, &place(), b"a secret").expect("sealed");
    let other = key_of(Generation::FIRST);
    assert_eq!(
        open(
            &other,
            place().collection,
            place().author,
            place().index,
            &sealed
        )
        .expect("its key derived")
        .map(|_| ()),
        Err(Unopened)
    );
    // The same key named as another generation opens nothing either.
    let later = CollectionKey::drawn(Generation::FIRST.next().expect("a second")).expect("drawn");
    assert_eq!(
        open(
            &later,
            place().collection,
            place().author,
            place().index,
            &sealed
        )
        .expect("its key derived")
        .map(|_| ()),
        Err(Unopened)
    );
}

#[test]
fn a_record_whose_padding_is_not_the_form_s_does_not_open() {
    // Sealed as a writer would that does not keep the form: no length, a
    // length past the step, a step too many, a byte of the padding set.
    let key = key();
    let mut past = vec![0; STEP];
    past[..4].copy_from_slice(&600_u32.to_be_bytes());
    let mut more = vec![0; 2 * STEP];
    more[..4].copy_from_slice(&8_u32.to_be_bytes());
    let mut set = vec![0; STEP];
    set[..4].copy_from_slice(&8_u32.to_be_bytes());
    set[STEP - 1] = 1;
    for padded in [vec![0; 3], past, more, set] {
        let sealing = OneTimeKey::new(key.key(), &label(&place(), &key)).expect("made");
        let salt = *sealing.salt();
        let sealed = Sealed {
            record: place().record,
            generation: Generation::FIRST,
            kind: place().kind,
            salt,
            sealed: sealing
                .seal(&bound(&place(), &key, salt.bytes()), &padded)
                .expect("sealed"),
        };
        assert_eq!(
            open(
                &key,
                place().collection,
                place().author,
                place().index,
                &sealed
            )
            .expect("its key derived")
            .map(|_| ()),
            Err(Unopened),
            "{} bytes",
            padded.len()
        );
    }
}

/// A key of `generation`, drawn.
fn key_of(generation: Generation) -> CollectionKey {
    CollectionKey::drawn(generation).expect("drawn")
}

/// What a test moves a sealed record to.
#[derive(Debug, Clone)]
enum Moved {
    Collection,
    Record,
    Kind,
    Author,
    Index,
    Salt,
    Byte(usize),
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SECRETS-88. Technique: property (every part the seal
    /// binds, moved). Oracle: specification.
    ///
    /// A sealed record moved to another collection, record, kind, author
    /// or place, under another salt, or changed, opens nowhere.
    #[test]
    fn a_moved_or_changed_record_opens_nowhere(
        content in proptest::collection::vec(any::<u8>(), 0..700),
        moved in prop_oneof![
            Just(Moved::Collection),
            Just(Moved::Record),
            Just(Moved::Kind),
            Just(Moved::Author),
            Just(Moved::Index),
            Just(Moved::Salt),
            any::<usize>().prop_map(Moved::Byte),
        ],
    ) {
        let key = key();
        let mut sealed = seal(&key, &place(), &content).expect("sealed");
        let mut at = place();
        match moved {
            Moved::Collection => at.collection = CollectionId::of([4; 16]),
            Moved::Record => sealed.record = RecordId::of([5; 16]),
            Moved::Kind => sealed.kind = RecordKind(8),
            Moved::Author => at.author = DeviceId::of([6; 16]),
            Moved::Index => at.index = 10,
            Moved::Salt => {
                let mut salt = *sealed.salt.bytes();
                salt[0] ^= 1;
                sealed.salt = atomos_cryptography::one_seal::Salt::read(salt);
            }
            Moved::Byte(byte) => {
                let byte = byte % sealed.sealed.len();
                sealed.sealed[byte] ^= 1;
            }
        }
        prop_assert_eq!(
            open(&key, at.collection, at.author, at.index, &sealed)
                .expect("its key derived")
                .map(|_| ()),
            Err(Unopened)
        );
    }
}
