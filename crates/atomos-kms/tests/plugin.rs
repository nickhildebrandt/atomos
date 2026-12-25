// SPDX-License-Identifier: Apache-2.0

//! The plugin's calls as an API server makes them: a seed sealed opens to
//! itself, under the key ID `Status` names; a key ID differs for every
//! cluster, generation and key; a sealing changed in any byte, presented
//! under another key ID, with annotations or under another cluster's key
//! does not open; a plaintext of any length but a seed's is refused; and
//! any bytes are answered or refused, whatever the method.

mod common;

use atomos_kms::key::KeyId;
use atomos_kms::message::{
    CIPHERTEXT_LONGEST, DecryptRequest, EncryptRequest, HEALTHY, KEY_ID_LONGEST, Method, SEED,
};
use atomos_kms::plugin::Refusal;
use atomos_secret::KEY;
use proptest::prelude::{any, prop_assert, prop_assert_eq, prop_assert_ne, proptest};

use common::{cluster, generation, kek, plugin};

fn encrypt_request(seed: &[u8]) -> EncryptRequest {
    EncryptRequest {
        plaintext: atomos_secret::bytes(seed),
        uid: "4d2b0f3e-6c1a-4c33-9d58-6f1d0b1f2e3a".to_owned(),
    }
}

/// A `DecryptRequest` of what `Encrypt` answered.
fn decrypt_request(ciphertext: Vec<u8>, key_id: String) -> DecryptRequest {
    DecryptRequest {
        ciphertext,
        key_id,
        uid: "a7c1".to_owned(),
        ..DecryptRequest::default()
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Every seed sealed opens to itself, under the key ID `Status` names,
    /// and is sealed anew each time.
    ///
    /// Verifies: REQ-KMS-8, REQ-KMS-9. Technique: property. Oracle: invariant.
    /// Decrypt(Encrypt(seed)) = seed; RFC 8452's correctness.
    #[test]
    fn every_seed_sealed_opens_to_itself(
        seed in any::<[u8; SEED]>(),
        key in any::<[u8; KEY]>(),
        number in 1..=u32::MAX,
    ) {
        let plugin = plugin("office", number, key);
        let sealed = plugin.encrypt(&encrypt_request(&seed)).expect("sealed");
        prop_assert_eq!(&sealed.key_id, &plugin.status().key_id);
        prop_assert!(sealed.ciphertext.len() <= CIPHERTEXT_LONGEST);
        prop_assert!(sealed.key_id.len() <= KEY_ID_LONGEST);
        let again = plugin.encrypt(&encrypt_request(&seed)).expect("sealed again");
        prop_assert_ne!(&again.ciphertext, &sealed.ciphertext, "a fresh nonce each time");
        let opened = plugin
            .decrypt(&decrypt_request(sealed.ciphertext, sealed.key_id))
            .expect("opened");
        prop_assert_eq!(opened.plaintext.expose_secret().as_slice(), seed.as_slice());
    }

    /// Two clusters, two generations or two keys never share a key ID.
    ///
    /// Verifies: REQ-KMS-10. Technique: property. Oracle: invariant.
    /// A key ID names its cluster and generation and the bytes derived of its key.
    #[test]
    fn a_key_id_is_never_another_cluster_s_generation_s_or_key_s(
        key in any::<[u8; KEY]>(),
        other_key in any::<[u8; KEY]>(),
        number in 1..u32::MAX,
    ) {
        let id = |name: &str, number: u32, key: [u8; KEY]| {
            KeyId::of(&cluster(name), generation(number), &kek(key)).expect("an ID")
        };
        let ours = id("office", number, key);
        prop_assert_ne!(&ours, &id("office", number + 1, key));
        prop_assert_ne!(&ours, &id("office-2", number, key));
        prop_assert_ne!(&ours, &id("offic", number, key));
        if key != other_key {
            prop_assert_ne!(&ours, &id("office", number, other_key));
        }
    }

    /// A sealing changed in any one byte does not open.
    ///
    /// Verifies: REQ-KMS-9. Technique: property, fault-injection. Oracle: specification.
    /// RFC 8452: AES-GCM-SIV's authenticity.
    #[test]
    fn a_sealing_changed_in_a_byte_does_not_open(
        seed in any::<[u8; SEED]>(),
        at in any::<usize>(),
        flip in 1..=u8::MAX,
    ) {
        let plugin = plugin("office", 1, [3; KEY]);
        let mut sealed = plugin.encrypt(&encrypt_request(&seed)).expect("sealed");
        let at = at % sealed.ciphertext.len();
        sealed.ciphertext[at] ^= flip;
        let refused = plugin.decrypt(&decrypt_request(sealed.ciphertext, sealed.key_id));
        prop_assert!(matches!(refused, Err(Refusal::Unopened { .. })), "{refused:?}");
    }
}

/// Verifies: REQ-KMS-9. Technique: exhaustive. Oracle: specification.
/// RFC 8452: AES-GCM-SIV's authenticity: every byte of one sealing, each bit
/// of it turned, and the sealing cut at every length.
#[test]
fn no_byte_of_a_sealing_can_be_changed_or_cut() {
    let plugin = plugin("office", 1, [5; KEY]);
    let sealed = plugin
        .encrypt(&encrypt_request(&[7; SEED]))
        .expect("sealed");
    // A 96-bit nonce, the seed and a 128-bit tag (RFC 8452).
    assert_eq!(sealed.ciphertext.len(), 12 + SEED + 16);
    for at in 0..sealed.ciphertext.len() {
        for bit in 0..8 {
            let mut turned = sealed.ciphertext.clone();
            turned[at] ^= 1 << bit;
            let refused = plugin.decrypt(&decrypt_request(turned, sealed.key_id.clone()));
            assert!(
                matches!(refused, Err(Refusal::Unopened { .. })),
                "byte {at} bit {bit}"
            );
        }
    }
    for length in 0..sealed.ciphertext.len() {
        let cut = sealed.ciphertext[..length].to_vec();
        let refused = plugin.decrypt(&decrypt_request(cut, sealed.key_id.clone()));
        assert!(
            matches!(refused, Err(Refusal::Unopened { .. })),
            "cut to {length}"
        );
    }
}

/// Verifies: REQ-KMS-9. Technique: partition. Oracle: specification.
/// The sealing is bound to the key ID and the cluster; a key ID it does not
/// hold is refused before anything is opened.
#[test]
fn a_sealing_opens_only_under_its_own_key_id_cluster_and_key() {
    let ours = plugin("office", 1, [9; KEY]);
    let sealed = ours.encrypt(&encrypt_request(&[1; SEED])).expect("sealed");
    let others = [
        // The same key for another cluster, and another generation.
        plugin("depot", 1, [9; KEY]),
        plugin("office", 2, [9; KEY]),
        // Another key under the same name and generation: a vault made
        // anew.
        plugin("office", 1, [8; KEY]),
    ];
    for other in &others {
        let asked = decrypt_request(sealed.ciphertext.clone(), sealed.key_id.clone());
        match other.decrypt(&asked) {
            Err(Refusal::UnknownKeyId { key_id, held }) => {
                assert_eq!(key_id, sealed.key_id);
                assert_eq!(&held, other.key_id());
            }
            refused => panic!("{refused:?}"),
        }
        // Under the other's own key ID, the binding refuses it.
        let presented = decrypt_request(sealed.ciphertext.clone(), other.key_id().to_string());
        assert!(matches!(
            other.decrypt(&presented),
            Err(Refusal::Unopened { .. })
        ));
    }
    let refused = others[0]
        .decrypt(&decrypt_request(
            sealed.ciphertext.clone(),
            sealed.key_id.clone(),
        ))
        .expect_err("another cluster's");
    assert_eq!(
        refused.to_string(),
        format!(
            "the key ID {:?} is none this plugin holds; it holds {}",
            sealed.key_id,
            others[0].key_id()
        )
    );
    let unopened = others[0]
        .decrypt(&decrypt_request(
            sealed.ciphertext,
            others[0].key_id().to_string(),
        ))
        .expect_err("bound to another cluster");
    assert_eq!(
        unopened.to_string(),
        format!(
            "the ciphertext does not open under {}: it was sealed under another key, for another \
             key ID or cluster, or changed",
            others[0].key_id()
        )
    );
}

/// Verifies: REQ-KMS-8. Technique: boundary. Oracle: specification.
/// An API server's seed is 32 bytes, kmsv2's DEK seed.
#[test]
fn only_a_seed_s_length_is_sealed() {
    let plugin = plugin("office", 1, [2; KEY]);
    for length in [0, 1, SEED - 1, SEED + 1, 64, 1024] {
        match plugin.encrypt(&encrypt_request(&vec![0; length])) {
            Err(Refusal::SeedLength { length: refused }) => assert_eq!(refused, length),
            answered => panic!("{length}: {answered:?}"),
        }
    }
    assert!(plugin.encrypt(&encrypt_request(&[0; SEED])).is_ok());
    assert_eq!(
        Refusal::SeedLength { length: 31 }.to_string(),
        "the plaintext to encrypt is 31 bytes, where an API server's data encryption key seed is 32"
    );
}

/// Verifies: REQ-KMS-8. Technique: partition. Oracle: specification.
/// Atomos writes no annotations, so a request that carries any is not of
/// atomos's sealing.
#[test]
fn a_decrypt_request_with_annotations_is_refused() {
    let plugin = plugin("office", 1, [4; KEY]);
    let sealed = plugin
        .encrypt(&encrypt_request(&[6; SEED]))
        .expect("sealed");
    let mut asked = decrypt_request(sealed.ciphertext, sealed.key_id);
    asked
        .annotations
        .insert("kms.example.com/wrapped".to_owned(), vec![1]);
    asked
        .annotations
        .insert("b.example.org/x".to_owned(), Vec::new());
    let refused = plugin.decrypt(&asked).expect_err("annotated");
    assert!(matches!(refused, Refusal::Annotated { count: 2 }));
    assert_eq!(
        refused.to_string(),
        "the decrypt request carries 2 annotation(s), where atomos's plugin writes none"
    );
}

/// Verifies: REQ-KMS-7, REQ-KMS-8. Technique: scenario. Oracle: specification.
/// (KMS v2's calls in the order an API server makes them: `Status`, then
/// `Encrypt` of a new seed, then after a restart `Decrypt`), over the calls'
/// bytes.
#[test]
fn the_calls_answer_in_the_order_an_api_server_makes_them() {
    let plugin = plugin("office", 3, [1; KEY]);
    let status = plugin
        .answer(Method::Status, &[])
        .expect("a status answered");
    let expected = plugin.status();
    assert_eq!(expected.healthz, HEALTHY);
    assert_eq!(status.expose_secret(), &expected.written());
    let key_id = plugin.key_id().to_string();
    assert!(key_id.starts_with("office.3."), "{key_id}");
    // EncryptRequest { plaintext = 1: 32 bytes of 0x11, uid = 2: "u" }.
    let request = [&[0x0a, 0x20][..], &[0x11; SEED], &[0x12, 0x01, b'u']].concat();
    let encrypted = plugin
        .answer(Method::Encrypt, &request)
        .expect("a seed sealed");
    let encrypted = encrypted.expose_secret();
    // EncryptResponse { ciphertext = 1: 60 bytes, key_id = 2 }.
    assert_eq!(encrypted[..2], [0x0a, 60]);
    let ciphertext = &encrypted[2..62];
    let length = u8::try_from(key_id.len()).expect("a key ID of one byte's length");
    assert_eq!(
        &encrypted[62..],
        [&[0x12, length][..], key_id.as_bytes()].concat()
    );
    // DecryptRequest { ciphertext = 1, uid = 2: "v", key_id = 3 }.
    let request = [
        &[0x0a, 60][..],
        ciphertext,
        &[0x12, 0x01, b'v'],
        &[0x1a, length],
        key_id.as_bytes(),
    ]
    .concat();
    let decrypted = plugin
        .answer(Method::Decrypt, &request)
        .expect("a seed opened");
    assert_eq!(
        decrypted.expose_secret().as_slice(),
        [&[0x0a, 0x20][..], &[0x11; SEED]].concat()
    );
}

/// Verifies: REQ-KMS-6. Technique: partition. Oracle: specification.
/// Bytes that are no request of the method are refused, saying why.
#[test]
fn bytes_that_are_no_request_are_refused_saying_why() {
    let plugin = plugin("office", 1, [1; KEY]);
    for method in Method::ALL {
        let refused = plugin.answer(method, &[0x0f]).expect_err("wire type 7");
        assert!(matches!(refused, Refusal::Unreadable(_)), "{refused:?}");
        let said = atomos_error::said(&refused);
        assert!(
            said.ends_with("has wire type 7 at byte 0, which protobuf does not define"),
            "{said}"
        );
    }
    let refused = plugin
        .answer(Method::Encrypt, &[])
        .expect_err("no plaintext");
    assert!(matches!(refused, Refusal::SeedLength { length: 0 }));
    let refused = plugin.answer(Method::Decrypt, &[]).expect_err("no key ID");
    assert!(matches!(refused, Refusal::UnknownKeyId { .. }));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Any bytes, to any method, are answered or refused, never a panic.
    ///
    /// Verifies: REQ-KMS-6. Technique: property. Oracle: invariant.
    /// CONTRIBUTING §7: no input panics a reader.
    #[test]
    fn any_bytes_are_answered_or_refused(
        bytes in proptest::collection::vec(any::<u8>(), 0..256),
        method in 0..3_usize,
    ) {
        let plugin = plugin("office", 1, [1; KEY]);
        if let Err(refused) = plugin.answer(Method::ALL[method], &bytes) {
            prop_assert!(!atomos_error::said(&refused).is_empty());
        }
    }
}
