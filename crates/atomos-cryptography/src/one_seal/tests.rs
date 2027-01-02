// SPDX-License-Identifier: Apache-2.0

//! The one-time seal held to its parts' published answers -- GCM's under a
//! key of zeros, HKDF-SHA-384's as an independent implementation computes
//! it -- and to what it promises: a salt drawn for each sealing, and what
//! it sealed opened under the same key, label, salt and associated data
//! alone.

use atomos_secret::{Key, SecretBox};
use proptest::prelude::*;

use super::{KEY, OneTimeKey, Opening, SALT, Salt, TAG, Unopened, derived};

/// A one-time key of the bytes `key`, as [`OneTimeKey::new`] would make
/// one whose derivation gave it.
fn keyed(key: [u8; KEY]) -> OneTimeKey {
    OneTimeKey {
        key: SecretBox::new(Box::new(key)),
        salt: Salt([0; SALT]),
    }
}

/// The long-lived key of 32 bytes of 0x0b.
fn long_lived() -> Key {
    Key::new(Box::new([0x0b; 32]))
}

#[test]
fn a_seal_under_a_key_and_a_nonce_of_zeros_is_gcm_s_published_answer() {
    // McGrew and Viega, "The Galois/Counter Mode of Operation", test case
    // 14: AES-256, the key, the IV and 16 bytes of plain text all zeros, no
    // associated data.
    let sealed = keyed([0; KEY]).seal(b"", &[0; 16]).expect("sealed");
    assert_eq!(
        atomos_hexadecimal::encode(&sealed),
        "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
    );
}

#[test]
fn the_key_is_hkdf_sha_384_extracted_under_the_salt_and_expanded_under_the_label() {
    // Python's hmac and hashlib, RFC 5869's two steps written out over
    // SHA-384: the salt 0x00 to 0x1f, the key 32 bytes of 0x0b, the info
    // `atomos example v1`, 32 bytes.
    let salt: [u8; SALT] = std::array::from_fn(|index| u8::try_from(index).expect("small"));
    let key = derived(&long_lived(), b"atomos example v1", &Salt::read(salt)).expect("derived");
    assert_eq!(
        atomos_hexadecimal::encode(key.expose_secret()),
        "18c90474177193d3a8aeeb77e19fb8231eeb8aed97e98820f0a718bdd2f5afcf"
    );
}

#[test]
fn each_sealing_draws_a_salt_of_its_own_and_so_a_key_of_its_own() {
    let first = OneTimeKey::new(&long_lived(), b"atomos example v1").expect("made");
    let second = OneTimeKey::new(&long_lived(), b"atomos example v1").expect("made");
    assert_ne!(first.salt(), second.salt());
    let (one, two) = (*first.salt(), *second.salt());
    let sealed = [
        first.seal(b"", b"the same").expect("sealed"),
        second.seal(b"", b"the same").expect("sealed"),
    ];
    assert_ne!(sealed[0], sealed[1]);
    // Each opens under its own salt alone.
    let open = |salt: &Salt, sealed: &[u8]| {
        Opening::new(&long_lived(), b"atomos example v1", salt)
            .expect("derived")
            .open(b"", sealed)
            .map(|plain| plain.expose_secret().to_vec())
    };
    assert_eq!(open(&one, &sealed[0]).as_deref(), Ok(&b"the same"[..]));
    assert_eq!(open(&two, &sealed[1]).as_deref(), Ok(&b"the same"[..]));
    assert_eq!(open(&two, &sealed[0]), Err(Unopened));
    assert_eq!(open(&one, &sealed[1]), Err(Unopened));
}

#[test]
fn a_thing_shorter_than_a_tag_opens_nothing() {
    let salt = Salt::read([7; SALT]);
    for length in [0, 1, TAG - 1] {
        let opened = Opening::new(&long_lived(), b"atomos example v1", &salt)
            .expect("derived")
            .open(b"", &vec![0; length]);
        assert_eq!(opened.map(|_| ()), Err(Unopened), "{length} bytes");
    }
}

#[test]
fn neither_a_sealing_nor_an_opening_prints_its_key() {
    let sealing = keyed([0x5a; KEY]);
    let printed = format!("{sealing:?}");
    assert!(printed.starts_with("OneTimeKey { salt: Salt("), "{printed}");
    assert!(!printed.contains("90, 90"), "{printed}");
    let opening =
        Opening::new(&long_lived(), b"atomos example v1", &Salt::read([0; SALT])).expect("derived");
    assert_eq!(format!("{opening:?}"), "Opening");
}

/// What a test changes of a sealed thing before it opens it.
#[derive(Debug, Clone)]
enum Change {
    /// A byte of the sealed thing.
    Sealed(usize),
    /// A byte of the associated data, one appended where there is none.
    Bound(usize),
    /// A byte of the label.
    Label(usize),
    /// A byte of the salt.
    Salt(usize),
    /// The long-lived key.
    Key,
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// What is sealed opens under its long-lived key, label, salt and
    /// associated data, as it was.
    #[test]
    fn what_is_sealed_opens_as_it_was(
        plain in proptest::collection::vec(any::<u8>(), 0..300),
        aad in proptest::collection::vec(any::<u8>(), 0..64),
        label in proptest::collection::vec(any::<u8>(), 1..64),
    ) {
        let sealing = OneTimeKey::new(&long_lived(), &label).expect("made");
        let salt = *sealing.salt();
        let sealed = sealing.seal(&aad, &plain).expect("sealed");
        prop_assert_eq!(sealed.len(), plain.len() + TAG);
        let opened = Opening::new(&long_lived(), &label, &salt)
            .expect("derived")
            .open(&aad, &sealed)
            .expect("opened");
        prop_assert_eq!(opened.expose_secret(), &plain[..]);
    }

    /// Nothing changed opens: a byte of the sealed thing, of the associated
    /// data, of the label or of the salt, or another long-lived key.
    #[test]
    fn nothing_changed_opens(
        plain in proptest::collection::vec(any::<u8>(), 0..64),
        aad in proptest::collection::vec(any::<u8>(), 0..32),
        change in prop_oneof![
            any::<usize>().prop_map(Change::Sealed),
            any::<usize>().prop_map(Change::Bound),
            any::<usize>().prop_map(Change::Label),
            any::<usize>().prop_map(Change::Salt),
            Just(Change::Key),
        ],
        flip in 1..=u8::MAX,
    ) {
        let mut label = b"atomos example v1".to_vec();
        let sealing = OneTimeKey::new(&long_lived(), &label).expect("made");
        let mut salt = *sealing.salt().bytes();
        let mut sealed = sealing.seal(&aad, &plain).expect("sealed");
        let mut aad = aad;
        let mut key = long_lived();
        match change {
            Change::Sealed(at) => {
                let at = at % sealed.len();
                sealed[at] ^= flip;
            }
            Change::Bound(at) => {
                if aad.is_empty() {
                    aad.push(flip);
                } else {
                    let at = at % aad.len();
                    aad[at] ^= flip;
                }
            }
            Change::Label(at) => {
                let at = at % label.len();
                label[at] ^= flip;
            }
            Change::Salt(at) => salt[at % SALT] ^= flip,
            Change::Key => key = Key::new(Box::new([0x0c; 32])),
        }
        let opened = Opening::new(&key, &label, &Salt::read(salt))
            .expect("derived")
            .open(&aad, &sealed);
        prop_assert_eq!(opened.map(|_| ()), Err(Unopened));
    }
}
