// SPDX-License-Identifier: Apache-2.0

//! A generation of a collection's key: wrapped to each recipient the
//! roster names and the person's recovery key, under the one suite on the
//! list, each wrap bound to its collection, generation and recipient, and
//! every key opened held to the entry's commitment.

mod common;

use atomos_collection::batch::{Keys, RecordKind, To};
use atomos_collection::id::{CollectionId, DeviceId, Generation, RecordId};
use atomos_collection::key::{CollectionKey, Unmade, Unopened};
use atomos_collection::record::{self, Place};
use atomos_collection::suite::{Suite, Unlisted};
use atomos_cryptography::signature::SigningKey;
use atomos_ledger::key::Verifier;
use atomos_secret::Key;
use proptest::prelude::*;

use common::{Fixed, Party, another_code, code, notes, recovery, scope};

const ONE: Party = Party(1);
const TWO: Party = Party(2);
const THREE: Party = Party(3);

/// That `opened` is the key `key` is: what one seals the other opens.
fn same(key: &CollectionKey, opened: &CollectionKey) -> bool {
    let place = Place {
        collection: notes(),
        record: RecordId::of([9; 16]),
        kind: RecordKind(7),
        author: ONE.id(),
        index: 3,
    };
    let sealed = record::seal(key, &place, b"the same key").expect("sealed");
    record::open(opened, notes(), ONE.id(), 3, &sealed)
        .expect("its key derived")
        .is_ok()
}

/// A drawn key of `generation` and its entry among `roster`.
fn entry(generation: Generation, roster: &Fixed) -> (CollectionKey, Keys) {
    let key = CollectionKey::drawn(generation).expect("drawn");
    let entry = key.entry(notes(), roster).expect("wrapped");
    (key, entry)
}

#[test]
fn every_recipient_opens_the_generation_s_key_and_no_other_device_does() {
    let mut roster = Fixed::of(&[ONE, TWO, THREE], recovery());
    roster.recipients.retain(|device| *device != THREE.id());
    let (key, keys) = entry(Generation::FIRST, &roster);
    let to: Vec<To> = keys.wraps.iter().map(|wrap| wrap.to).collect();
    assert_eq!(
        to,
        [To::Device(ONE.id()), To::Device(TWO.id()), To::Recovery]
    );
    assert!(
        keys.wraps
            .iter()
            .all(|wrap| wrap.suite == Suite::HpkeMlkem1024P384)
    );
    for party in [ONE, TWO] {
        let opened =
            CollectionKey::opened(notes(), &keys, party.id(), &party.holder()).expect("opened");
        assert_eq!(opened.generation(), Generation::FIRST);
        assert!(same(&key, &opened));
    }
    assert_eq!(
        CollectionKey::opened(notes(), &keys, THREE.id(), &THREE.holder()).map(|_| ()),
        Err(Unopened::NotWrapped)
    );
    // A recipient's identifier with another device's key pair.
    assert_eq!(
        CollectionKey::opened(notes(), &keys, ONE.id(), &THREE.holder()).map(|_| ()),
        Err(Unopened::Shut)
    );
}

#[test]
fn a_wrap_moved_to_another_device_generation_or_collection_does_not_open() {
    let roster = Fixed::of(&[ONE, TWO], recovery());
    let (_, keys) = entry(Generation::FIRST, &roster);
    // ONE's wrap handed to TWO, in an entry that names TWO for it.
    let mut moved = keys.clone();
    moved.wraps[1].wrapped = keys.wraps[0].wrapped.clone();
    assert_eq!(
        CollectionKey::opened(notes(), &moved, TWO.id(), &TWO.holder()).map(|_| ()),
        Err(Unopened::Shut)
    );
    let mut later = keys.clone();
    later.generation = Generation::FIRST.next().expect("a second");
    assert_eq!(
        CollectionKey::opened(notes(), &later, ONE.id(), &ONE.holder()).map(|_| ()),
        Err(Unopened::Shut)
    );
    let elsewhere = CollectionId::of([0xc1; 16]);
    assert_eq!(
        CollectionKey::opened(elsewhere, &keys, ONE.id(), &ONE.holder()).map(|_| ()),
        Err(Unopened::Shut)
    );
}

/// Verifies: REQ-SECRETS-91. Technique: partition (a wrap swapped in, a
/// commitment swapped in). Oracle: specification.
#[test]
fn a_wrap_of_another_key_is_not_the_key_the_entry_commits_to() {
    // A wrap of another generation's entry swapped in: the commitment covers
    // every wrap, so no recipient takes a key from the entry -- neither under
    // its own commitment nor under the other entry's. (The writer who
    // commits to one of two keys it wrapped, archreview-r155 R155-6, is
    // atomos-cryptography's `Commitment` tests' breaker.)
    let roster = Fixed::of(&[ONE, TWO], recovery());
    let (_, keys) = entry(Generation::FIRST, &roster);
    let (_, other) = entry(Generation::FIRST, &roster);
    let mut split = keys.clone();
    split.wraps[1] = other.wraps[1].clone();
    let mut recommitted = split.clone();
    recommitted.commitment = other.commitment;
    for entry in [&split, &recommitted] {
        for party in [ONE, TWO] {
            assert_eq!(
                CollectionKey::opened(notes(), entry, party.id(), &party.holder()).map(|_| ()),
                Err(Unopened::Uncommitted)
            );
        }
    }
}

#[test]
fn the_recovery_code_opens_the_wrap_to_the_recovery_key_and_no_other_code_does() {
    let typed = code();
    let scope = scope();
    let roster = Fixed::of(&[ONE], typed.code().recipient(&scope).expect("derived"));
    let (key, keys) = entry(Generation::FIRST, &roster);
    let recovered =
        CollectionKey::recovered(notes(), &keys, typed.code(), &scope).expect("recovered");
    assert!(same(&key, &recovered));
    let other = another_code();
    assert_eq!(
        CollectionKey::recovered(notes(), &keys, other.code(), &scope).map(|_| ()),
        Err(Unopened::Shut)
    );
    let elsewhere = CollectionId::of([0xc1; 16]);
    assert_eq!(
        CollectionKey::recovered(elsewhere, &keys, typed.code(), &scope).map(|_| ()),
        Err(Unopened::Shut)
    );
    let mut unwrapped = keys.clone();
    unwrapped.wraps.retain(|wrap| wrap.to != To::Recovery);
    assert_eq!(
        CollectionKey::recovered(notes(), &unwrapped, typed.code(), &scope).map(|_| ()),
        Err(Unopened::NotWrapped)
    );
}

#[test]
fn a_recipient_the_roster_knows_no_device_of_is_refused() {
    let mut roster = Fixed::of(&[ONE], recovery());
    roster.recipients.push(TWO.id());
    let key = CollectionKey::drawn(Generation::FIRST).expect("drawn");
    let refused = key.entry(notes(), &roster).expect_err("unknown");
    assert!(
        matches!(refused, Unmade::Unknown { device } if device == TWO.id()),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_key_s_debug_shows_its_generation_and_nothing_of_the_key() {
    let key = CollectionKey::drawn(Generation::FIRST).expect("drawn");
    assert_eq!(
        format!("{key:?}"),
        "CollectionKey { generation: Generation(1), .. }"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SECRETS-90. Technique: property (any three
    /// identifiers). Oracle: specification.
    ///
    /// The list holds one suite; any other identifiers are refused, and
    /// named as they were.
    #[test]
    fn any_identifiers_but_the_listed_suite_s_are_refused(kem: u16, kdf: u16, aead: u16) {
        let named = Suite::named([kem, kdf, aead]);
        if [kem, kdf, aead] == [0x51, 2, 2] {
            prop_assert_eq!(named, Ok(Suite::HpkeMlkem1024P384));
        } else {
            prop_assert_eq!(named, Err(Unlisted { kem, kdf, aead }));
        }
    }

    /// Verifies: REQ-SECRETS-86. Technique: property (any device
    /// identifier and signing key). Oracle: specification.
    ///
    /// Every device a roster can name has a checkpoint verifier: its name,
    /// `device-` and its identifier, is one the ledger admits, and its key
    /// is read back whole -- why a collection's opening refuses no roster
    /// for its devices' keys.
    #[test]
    fn every_device_s_name_and_key_make_a_checkpoint_verifier(
        id: [u8; 16],
        seed: [u8; 32],
    ) {
        let key = SigningKey::from_seed(&Key::new(Box::new(seed))).expect("a key");
        let made = Verifier::composite(&DeviceId::of(id).name(), &key.public());
        prop_assert!(made.is_ok(), "{:?}", made.err());
    }
}
