// SPDX-License-Identifier: Apache-2.0

//! The one wrap held to RFC 9180's single-shot encryption -- what it makes
//! opens by the recipient's context as `OpenBase` opens it -- and to what
//! it promises: a key opens for its holder under its `info` alone, the
//! reader takes its one form alone, and a commitment holds one key to the
//! wraps it was made over.

use std::sync::OnceLock;

use atomos_secret::{KEY, Key};
use proptest::prelude::*;

use super::{
    COMMITMENT, Commitment, ENCAPSULATED_KEY, EncapsulatedKey, PrivateKey, RecipientContext, TAG,
    Unopened, Unreadable, WRAPPED, Wrapped, unwrap, wrap,
};

/// The holder made of the key material of 32 bytes of `byte`.
fn holder(byte: u8) -> PrivateKey {
    PrivateKey::derive(&atomos_secret::bytes(&[byte; 32])).expect("a key")
}

/// Two holders, the same for every test that needs them.
fn holders() -> &'static [PrivateKey; 2] {
    static HOLDERS: OnceLock<[PrivateKey; 2]> = OnceLock::new();
    HOLDERS.get_or_init(|| [holder(1), holder(2)])
}

/// The key of `byte`s.
fn key(byte: u8) -> Key {
    Key::new(Box::new([byte; KEY]))
}

#[test]
fn a_wrap_is_the_encapsulated_key_then_the_key_sealed_as_open_base_opens_it() {
    // RFC 9180 section 6.1: `SealBase(pkR, info, aad, pt)` is `enc` and the
    // one message of the sender's context, `aad` empty here.
    let [one, _] = holders();
    let wrapped = wrap(one.public_key(), b"atomos example", &key(9)).expect("wrapped");
    assert_eq!(WRAPPED, ENCAPSULATED_KEY + KEY + TAG);
    let (encapsulated, sealed) = wrapped.bytes().split_at(ENCAPSULATED_KEY);
    let encapsulated = EncapsulatedKey::read(encapsulated).expect("an encapsulated key");
    let mut context =
        RecipientContext::new(one, &encapsulated, b"atomos example").expect("a context");
    let opened = context.open(b"", sealed).expect("opened");
    assert_eq!(opened.expose_secret(), &[9; KEY][..]);
}

#[test]
fn a_wrap_opens_for_its_holder_under_its_info_alone() {
    let [one, two] = holders();
    let wrapped = wrap(one.public_key(), b"atomos example", &key(9)).expect("wrapped");
    let opened = unwrap(one, b"atomos example", &wrapped).expect("opened");
    assert_eq!(opened.expose_secret(), &[9; KEY]);
    assert_eq!(
        unwrap(two, b"atomos example", &wrapped).map(|_| ()),
        Err(Unopened)
    );
    assert_eq!(
        unwrap(one, b"atomos another", &wrapped).map(|_| ()),
        Err(Unopened)
    );
}

#[test]
fn each_wrap_of_one_key_is_another_by_its_ephemeral_key() {
    let [one, _] = holders();
    let first = wrap(one.public_key(), b"atomos example", &key(9)).expect("wrapped");
    let second = wrap(one.public_key(), b"atomos example", &key(9)).expect("wrapped");
    assert_ne!(first, second);
}

#[test]
fn the_reader_takes_a_wrap_s_length_alone_and_an_encapsulated_key_of_the_suite_s() {
    let [one, _] = holders();
    let wrapped = wrap(one.public_key(), b"atomos example", &key(9)).expect("wrapped");
    let bytes = wrapped.bytes().to_vec();
    assert_eq!(Wrapped::read(&bytes), Ok(wrapped));
    for length in [0, ENCAPSULATED_KEY, WRAPPED - 1, WRAPPED + 1] {
        let mut changed = bytes.clone();
        changed.resize(length, 0);
        assert_eq!(
            Wrapped::read(&changed).map(|_| ()),
            Err(Unreadable),
            "{length}"
        );
    }
    // The ephemeral point's first byte says it is uncompressed; another is
    // no point of P-384's as the suite writes it.
    let mut pointless = bytes;
    pointless[ENCAPSULATED_KEY - 97] = 0x05;
    assert_eq!(Wrapped::read(&pointless).map(|_| ()), Err(Unreadable));
}

#[test]
fn a_wrap_prints_its_name_alone() {
    let [one, _] = holders();
    let wrapped = wrap(one.public_key(), b"atomos example", &key(9)).expect("wrapped");
    assert_eq!(format!("{wrapped:?}"), "Wrapped");
}

#[test]
fn a_commitment_holds_its_key_to_its_wraps_and_to_nothing_else() {
    let [one, two] = holders();
    let wraps = [
        wrap(one.public_key(), b"atomos example", &key(9)).expect("wrapped"),
        wrap(two.public_key(), b"atomos example", &key(9)).expect("wrapped"),
    ];
    let listed = || wraps.iter().map(|wrapped| &wrapped.bytes()[..]);
    let commitment = Commitment::of(&key(9), listed()).expect("committed");
    assert_eq!(commitment.bytes().len(), COMMITMENT);
    assert_eq!(Commitment::read(*commitment.bytes()), commitment);
    assert!(commitment.holds(&key(9), listed()).expect("checked"));
    // Another key, a wrap left out, the wraps in another order.
    assert!(!commitment.holds(&key(8), listed()).expect("checked"));
    assert!(
        !commitment
            .holds(&key(9), listed().take(1))
            .expect("checked")
    );
    assert!(!commitment.holds(&key(9), listed().rev()).expect("checked"));
}

#[test]
fn two_wraps_of_different_keys_under_one_commitment_are_refused_by_the_holder_of_the_other() {
    // archreview-r155's breaker: a writer wraps one key to one holder and
    // another to the second under one container. Each holder checks the
    // commitment with the key it opened; it holds for one key at most, so
    // the two never both take what they opened.
    let [one, two] = holders();
    let wraps = [
        wrap(one.public_key(), b"atomos example", &key(9)).expect("wrapped"),
        wrap(two.public_key(), b"atomos example", &key(8)).expect("wrapped"),
    ];
    let listed = || wraps.iter().map(|wrapped| &wrapped.bytes()[..]);
    for committed in [key(9), key(8)] {
        let commitment = Commitment::of(&committed, listed()).expect("committed");
        let taken: Vec<bool> = [(one, &wraps[0]), (two, &wraps[1])]
            .into_iter()
            .map(|(holder, wrapped)| {
                let opened = unwrap(holder, b"atomos example", wrapped).expect("opened");
                commitment.holds(&opened, listed()).expect("checked")
            })
            .collect();
        assert_eq!(taken.iter().filter(|taken| **taken).count(), 1, "{taken:?}");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Any key wrapped under any `info` opens as it was for its holder under
    /// that `info`, and a wrap changed anywhere opens for nobody.
    #[test]
    fn any_key_opens_as_it_was_and_no_changed_wrap_opens(
        secret in any::<[u8; KEY]>(),
        info in proptest::collection::vec(any::<u8>(), 0..48),
        at in 0..WRAPPED,
        flip in 1..=u8::MAX,
    ) {
        let [one, _] = holders();
        let wrapped = wrap(one.public_key(), &info, &Key::new(Box::new(secret)))
            .expect("wrapped");
        let opened = unwrap(one, &info, &wrapped).expect("opened");
        prop_assert_eq!(opened.expose_secret(), &secret);
        let mut changed = wrapped.bytes().to_vec();
        changed[at] ^= flip;
        if let Ok(changed) = Wrapped::read(&changed) {
            prop_assert_eq!(unwrap(one, &info, &changed).map(|_| ()), Err(Unopened));
        }
    }
}
