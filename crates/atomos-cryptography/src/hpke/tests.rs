// SPDX-License-Identifier: Apache-2.0

//! The suite held to its specifications: draft-ietf-hpke-pq-05 appendix
//! A.6 and draft-irtf-cfrg-concrete-hybrid-kems-04 appendix B.3, as
//! known answers; the forms the readers refuse, at their boundaries; and
//! the properties RFC 9180 states -- what is sealed opens, in order, and
//! nothing altered does.

use std::sync::OnceLock;

use atomos_openssl::bn::{BigNum, BigNumContext};
use atomos_openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use atomos_openssl::nid::Nid;
use atomos_openssl::pkey::PKey;
use atomos_secret::SecretBox;
use proptest::prelude::*;

use super::hybrid::{self, SEED};
use super::{
    ENCAPSULATED_KEY, EncapsulatedKey, KEY_MATERIAL, PUBLIC_KEY, PrivateKey, PublicKey,
    RecipientContext, SenderContext, TAG, Unopened,
};
use crate::{derive, kem};

/// draft-ietf-hpke-pq-05 appendix A.6, as the fixture writes it.
const A6: &str = include_str!("../../tests/fixtures/hpke-pq/a6-mlkem1024-p384.txt");

/// draft-irtf-cfrg-concrete-hybrid-kems-04 appendix B.3, as the fixture
/// writes it.
const B3: &str = include_str!("../../tests/fixtures/hpke-pq/b3-mlkem1024-p384.txt");

/// A fixture's blocks, each its fields in order -- a name and its value,
/// continuation lines joined -- the blank lines between blocks and the
/// comment lines dropped.
fn blocks(text: &str) -> Vec<Vec<(String, String)>> {
    let mut blocks: Vec<Vec<(String, String)>> = vec![Vec::new()];
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        if line.is_empty() {
            if blocks.last().is_some_and(|block| !block.is_empty()) {
                blocks.push(Vec::new());
            }
        } else if let Some(continued) = line.strip_prefix("  ") {
            let block = blocks.last_mut().expect("a block");
            block
                .last_mut()
                .expect("a field before")
                .1
                .push_str(continued);
        } else {
            let (name, value) = line.split_once(": ").expect("a field");
            let block = blocks.last_mut().expect("a block");
            block.push((name.to_owned(), value.to_owned()));
        }
    }
    blocks.retain(|block| !block.is_empty());
    blocks
}

/// The bytes of the field `name` of `block`, written in hexadecimal.
fn field(block: &[(String, String)], name: &str) -> Vec<u8> {
    let (_, value) = block
        .iter()
        .find(|(field, _)| field == name)
        .unwrap_or_else(|| panic!("no field {name}"));
    hex::decode(value).expect("hexadecimal")
}

/// The secret box of `bytes`.
fn secret<const N: usize>(bytes: &[u8]) -> SecretBox<[u8; N]> {
    SecretBox::new(Box::new(bytes.try_into().expect("its length")))
}

/// Key material of `byte`, `length` bytes long.
fn material(byte: u8, length: usize) -> SecretBox<[u8]> {
    atomos_secret::bytes(&vec![byte; length])
}

/// A recipient's key, the same for every test that needs one.
fn recipient() -> &'static PrivateKey {
    static RECIPIENT: OnceLock<PrivateKey> = OnceLock::new();
    RECIPIENT.get_or_init(|| PrivateKey::derive(&material(7, KEY_MATERIAL)).expect("a key"))
}

/// Technique: known answer. Oracle: draft-ietf-hpke-pq-05 appendix A.6 --
/// `skRm` is `SHAKE256.LabeledDerive(ikmR, "DeriveKeyPair", "", 32)`, and
/// `pkRm` the public key the KEM derives from it.
#[test]
fn the_draft_s_key_material_derives_its_seed_and_its_public_key() {
    let a6 = &blocks(A6)[0];
    let ikm = atomos_secret::bytes(&field(a6, "ikmR"));
    let seed = hybrid::seed(&ikm).expect("a seed");
    assert_eq!(seed.expose_secret().as_slice(), field(a6, "skRm"));
    let key = PrivateKey::derive(&ikm).expect("a key");
    assert_eq!(key.public_key().bytes(), field(a6, "pkRm"));
    assert_eq!(key.public_key().bytes().len(), PUBLIC_KEY);
}

/// Technique: known answer, end to end on the recipient's side. Oracle:
/// draft-ietf-hpke-pq-05 appendix A.6 -- `enc` decapsulated by the key of
/// `ikmR` schedules `key`, `base_nonce` and `exporter_secret` under
/// `info`; its ten messages open in order at their nonces, and its five
/// exports are its exported values.
#[test]
fn the_draft_s_encapsulated_key_opens_its_ten_messages_and_exports_its_five_secrets() {
    let blocks = blocks(A6);
    let a6 = &blocks[0];
    let key = PrivateKey::derive(&atomos_secret::bytes(&field(a6, "ikmR"))).expect("a key");
    let encapsulated = EncapsulatedKey::read(&field(a6, "enc")).expect("an encapsulated key");
    assert_eq!(encapsulated.bytes(), field(a6, "enc"));
    let shared = key.decapsulate(&encapsulated).expect("decapsulated");
    assert_eq!(
        shared.expose_secret().as_slice(),
        field(a6, "shared_secret")
    );
    let mut context =
        RecipientContext::new(&key, &encapsulated, &field(a6, "info")).expect("a context");
    assert_eq!(context.0.key.expose_secret().as_slice(), field(a6, "key"));
    assert_eq!(
        context.0.base_nonce.expose_secret().as_slice(),
        field(a6, "base_nonce")
    );
    assert_eq!(
        context.0.exporter.expose_secret().as_slice(),
        field(a6, "exporter_secret")
    );
    let encryptions: Vec<_> = blocks
        .iter()
        .filter(|block| block[0].0 == "encryption")
        .collect();
    assert_eq!(encryptions.len(), 10);
    for (number, encryption) in (0u64..).zip(encryptions) {
        assert_eq!(context.0.sequence, number);
        assert_eq!(context.0.nonce().as_slice(), field(encryption, "nonce"));
        let opened = context
            .open(&field(encryption, "aad"), &field(encryption, "ct"))
            .expect("opened");
        assert_eq!(*opened.expose_secret(), field(encryption, "pt"));
    }
    let exports: Vec<_> = blocks
        .iter()
        .filter(|block| block[0].0 == "export")
        .collect();
    assert_eq!(exports.len(), 5);
    for export in exports {
        let (_, length) = export.iter().find(|(name, _)| name == "L").expect("L");
        let length: usize = length.parse().expect("a length");
        let mut exported = vec![0u8; length];
        context
            .export(&field(export, "exporter_context"), &mut exported)
            .expect("exported");
        assert_eq!(exported, field(export, "exported_value"));
    }
}

/// Technique: known answer on the sender's side. Oracle:
/// draft-ietf-hpke-pq-05 appendix A.6 -- its shared secret, scheduled under
/// `info`, seals its ten plaintexts to its ten ciphertexts and exports its
/// five values.
#[test]
fn the_draft_s_shared_secret_seals_the_draft_s_ten_ciphertexts() {
    let blocks = blocks(A6);
    let a6 = &blocks[0];
    let mut context =
        SenderContext::scheduled(&secret(&field(a6, "shared_secret")), &field(a6, "info"))
            .expect("a context");
    assert_eq!(context.0.key.expose_secret().as_slice(), field(a6, "key"));
    for encryption in blocks.iter().filter(|block| block[0].0 == "encryption") {
        let sealed = context
            .seal(&field(encryption, "aad"), &field(encryption, "pt"))
            .expect("sealed");
        assert_eq!(sealed, field(encryption, "ct"));
    }
    assert_eq!(context.0.sequence, 10);
    for export in blocks.iter().filter(|block| block[0].0 == "export") {
        let (_, length) = export.iter().find(|(name, _)| name == "L").expect("L");
        let mut exported = vec![0u8; length.parse().expect("a length")];
        context
            .export(&field(export, "exporter_context"), &mut exported)
            .expect("exported");
        assert_eq!(exported, field(export, "exported_value"));
    }
}

/// Technique: known answer, ten vectors. Oracle:
/// draft-irtf-cfrg-concrete-hybrid-kems-04 appendix B.3 -- each seed
/// expands to its decapsulation key's ML-KEM-1024 half and samples its
/// P-384 half, derives its encapsulation key and decapsulates its
/// ciphertext to its shared secret; and the P-384 half of its
/// deterministic encapsulation, `RandomScalar` of the randomness' last 48
/// bytes, is the ciphertext's ephemeral point.
#[test]
fn the_hybrid_kem_s_ten_vectors_derive_decapsulate_and_sample_as_the_draft_s() {
    let vectors = blocks(B3);
    assert_eq!(vectors.len(), 10);
    for vector in &vectors {
        let seed: SecretBox<[u8; SEED]> = secret(&field(vector, "seed"));
        assert_eq!(field(vector, "decapsulation_key"), field(vector, "seed"));
        let expanded = hybrid::expanded(&seed).expect("expanded");
        let (ml_kem, p384) = expanded.expose_secret().split_at(kem::SEED);
        assert_eq!(ml_kem, field(vector, "decapsulation_key_pq"));
        let scalar = derive::p384_sampled_scalar(p384).expect("a scalar");
        assert_eq!(
            scalar.number().to_vec_padded(48).expect("48 bytes"),
            field(vector, "decapsulation_key_t")
        );
        let key = PrivateKey::from_seed(&seed).expect("a key");
        assert_eq!(key.public_key().bytes(), field(vector, "encapsulation_key"));
        let ciphertext = field(vector, "ciphertext");
        let encapsulated = EncapsulatedKey::read(&ciphertext).expect("an encapsulated key");
        let shared = key.decapsulate(&encapsulated).expect("decapsulated");
        assert_eq!(
            shared.expose_secret().as_slice(),
            field(vector, "shared_secret")
        );
        let randomness = field(vector, "randomness");
        let ephemeral = derive::p384_sampled_scalar(&randomness[32..]).expect("a scalar");
        let (_, point) = hybrid::p384_pair(&ephemeral).expect("a pair");
        assert_eq!(point, ciphertext[kem::CIPHERTEXT..]);
    }
}

/// Technique: boundary value, a leading zero byte. Oracle:
/// draft-irtf-cfrg-concrete-hybrid-kems-04 section 3.1.1 --
/// `ElementToSharedSecret` writes the x coordinate in `Nss`, 48 bytes
/// (SEC 1's Field-Element-to-Octet-String): a point whose x begins with a
/// zero byte, agreed with the scalar 1, is that x in all its 48 bytes.
#[test]
fn an_agreed_x_with_a_leading_zero_byte_is_written_in_all_48_bytes() {
    let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");
    let mut context = BigNumContext::new().expect("a context");
    let multiple = |k: u32, context: &mut BigNumContext| {
        let mut point = EcPoint::new(&group).expect("a point");
        let k = BigNum::from_u32(k).expect("a number");
        point
            .mul_generator(&group, &k, context)
            .expect("multiplied");
        point
    };
    let one = BigNum::from_u32(1).expect("one");
    let generator = multiple(1, &mut context);
    let own = EcKey::from_private_components(&group, &one, &generator).expect("a key");
    let own = PKey::from_ec_key(own).expect("a key");
    // The first multiple of the generator whose x begins with a zero byte:
    // one in 256 of them.
    let (point, x) = (2..10_000)
        .find_map(|k| {
            let point = multiple(k, &mut context);
            let bytes = point
                .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)
                .expect("its bytes");
            (bytes[1] == 0).then(|| (point, bytes[1..49].to_vec()))
        })
        .expect("a multiple");
    let theirs = EcKey::from_public_key(&group, &point).expect("a key");
    let agreed = hybrid::agreed(&own, &PKey::from_ec_key(theirs).expect("a key")).expect("agreed");
    assert_eq!(*agreed.expose_secret(), x);
    assert_eq!(x.len(), 48);
}

/// Technique: boundary value. Oracle: draft-ietf-hpke-pq-05 section 4,
/// "the input to this function SHOULD be at least 32 bytes long", held as
/// a rule: 31 bytes are refused, 32 taken.
#[test]
fn key_material_shorter_than_32_bytes_derives_no_key() {
    let said = atomos_error::said(
        &PrivateKey::derive(&material(7, KEY_MATERIAL - 1)).expect_err("refused"),
    );
    assert!(said.contains("32 bytes of key material or more"), "{said}");
    assert!(PrivateKey::derive(&material(7, KEY_MATERIAL)).is_ok());
    assert!(PrivateKey::derive(&material(7, 4 * KEY_MATERIAL)).is_ok());
}

/// The refusals of `read`, a reader of keys whose point begins at `at`, of
/// `bytes`, a key it reads: another length, SEC 1's hybrid form of the same
/// point, a point off the curve and the point at infinity's bytes.
fn refusals(bytes: &[u8], at: usize, read: fn(&[u8]) -> Result<(), crate::Refused>) {
    assert!(read(bytes).is_ok());
    for length in [0, bytes.len() - 1, bytes.len() + 1] {
        let mut other = bytes.to_vec();
        other.resize(length, 4);
        let said = atomos_error::said(&read(&other).expect_err("refused"));
        assert!(said.contains("1665 bytes long"), "{said}");
    }
    // SEC 1's hybrid form (section 2.3.3) is as long as the uncompressed
    // one, its tag 6 or 7 by the parity of y, and OpenSSL reads it as the
    // same point; the draft takes the uncompressed form alone.
    let mut hybrid = bytes.to_vec();
    hybrid[at] = 0x06 | (bytes[bytes.len() - 1] & 1);
    let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");
    let mut context = BigNumContext::new().expect("a context");
    assert!(EcPoint::from_bytes(&group, &hybrid[at..], &mut context).is_ok());
    let said = atomos_error::said(&read(&hybrid).expect_err("refused"));
    assert!(said.contains("uncompressed form"), "{said}");
    // A point whose last coordinate's byte is changed is on no curve:
    // OpenSSL's refusal, past the form's.
    let mut off = bytes.to_vec();
    *off.last_mut().expect("a byte") ^= 1;
    let said = atomos_error::said(&read(&off).expect_err("refused"));
    assert!(said.contains("point is not on curve"), "{said}");
    // The point at infinity has no uncompressed form -- SEC 1 writes it as
    // one byte of nought -- so 97 bytes of nought are refused by their
    // form.
    let mut infinity = bytes.to_vec();
    infinity[at..].fill(0);
    let said = atomos_error::said(&read(&infinity).expect_err("refused"));
    assert!(said.contains("uncompressed form"), "{said}");
}

/// Technique: boundary value and partition of the encodings. Oracle:
/// draft-ietf-hpke-pq-05 section 4 (`Npk` and `Nenc`, 1665 bytes),
/// draft-irtf-cfrg-concrete-hybrid-kems-04 section 3.1.1 (a point in SEC
/// 1's uncompressed form) and FIPS 203 section 7.2 (an encapsulation key's
/// coefficients reduced).
#[test]
fn a_key_of_another_length_or_point_form_or_off_the_curve_is_refused() {
    let public = recipient().public_key().bytes().to_vec();
    let (encapsulated, _) = SenderContext::new(recipient().public_key(), b"").expect("a context");
    let encapsulated = encapsulated.bytes().to_vec();
    assert_eq!(encapsulated.len(), ENCAPSULATED_KEY);
    refusals(&public, kem::ENCAPSULATION_KEY, |bytes| {
        PublicKey::read(bytes).map(|_| ())
    });
    refusals(&encapsulated, kem::CIPHERTEXT, |bytes| {
        EncapsulatedKey::read(bytes).map(|_| ())
    });
    // An encapsulation key's coefficients are checked; a ciphertext is any
    // bytes of its length.
    let mut unreduced = public.clone();
    unreduced[..kem::ENCAPSULATION_KEY].fill(0xff);
    assert!(PublicKey::read(&unreduced).is_err());
    let mut any = encapsulated.clone();
    any[..kem::CIPHERTEXT].fill(0xff);
    assert!(EncapsulatedKey::read(&any).is_ok());
}

/// Technique: state transition at the counter's end. Oracle: RFC 9180
/// section 5.2 -- the nonce is the base nonce exclusive-ored with the
/// sequence number; a context's messages are spent before the number
/// wraps (here at 2^64 - 1, within the RFC's 2^96 - 1), and a refused
/// message leaves the number where it was.
#[test]
fn a_context_s_messages_are_spent_before_its_count_wraps() {
    let (encapsulated, mut sender) =
        SenderContext::new(recipient().public_key(), b"info").expect("a context");
    let mut receiver =
        RecipientContext::new(recipient(), &encapsulated, b"info").expect("a context");
    let base = *sender.0.base_nonce.expose_secret();
    sender.0.sequence = u64::MAX - 1;
    receiver.0.sequence = u64::MAX - 1;
    let mut expected = base;
    for (byte, number) in expected[4..].iter_mut().zip((u64::MAX - 1).to_be_bytes()) {
        *byte ^= number;
    }
    assert_eq!(sender.0.nonce(), expected);
    assert_eq!(expected[..4], base[..4]);
    let sealed = sender.seal(b"aad", b"the last").expect("sealed");
    assert_eq!(sender.0.sequence, u64::MAX);
    let said = atomos_error::said(&sender.seal(b"aad", b"one more").expect_err("spent"));
    assert!(said.contains("no sequence number is left"), "{said}");
    assert_eq!(sender.0.sequence, u64::MAX);
    let opened = receiver.open(b"aad", &sealed).expect("opened");
    assert_eq!(opened.expose_secret().as_slice(), b"the last");
    assert_eq!(receiver.open(b"aad", &sealed).err(), Some(Unopened));
    assert_eq!(receiver.0.sequence, u64::MAX);
}

/// Technique: state transition. Oracle: RFC 9180 section 5.2 -- `Open`
/// raises `OpenError` and leaves the sequence number where it was; a
/// message is its ciphertext and its 16-byte tag.
#[test]
fn a_message_that_does_not_open_leaves_the_sequence_where_it_was() {
    let (encapsulated, mut sender) =
        SenderContext::new(recipient().public_key(), b"").expect("a context");
    let mut receiver = RecipientContext::new(recipient(), &encapsulated, b"").expect("a context");
    let first = sender.seal(b"", b"first").expect("sealed");
    assert_eq!(first.len(), b"first".len() + TAG);
    let second = sender.seal(b"", b"second").expect("sealed");
    // Out of order, shorter than a tag, empty: refused, and nothing moved.
    for refused in [&second[..], &first[..TAG - 1], &[]] {
        assert_eq!(receiver.open(b"", refused).err(), Some(Unopened));
        assert_eq!(receiver.0.sequence, 0);
    }
    assert_eq!(Unopened.to_string(), "an HPKE message did not open");
    let opened = receiver.open(b"", &first).expect("opened");
    assert_eq!(opened.expose_secret().as_slice(), b"first");
    let opened = receiver.open(b"", &second).expect("opened");
    assert_eq!(opened.expose_secret().as_slice(), b"second");
    assert_eq!(receiver.0.sequence, 2);
    // A message of nothing but its tag opens as nothing.
    let empty = sender.seal(b"", b"").expect("sealed");
    assert_eq!(empty.len(), TAG);
    let opened = receiver.open(b"", &empty).expect("opened");
    assert_eq!(opened.expose_secret().as_slice(), b"");
}

/// Technique: boundary value. Oracle: RFC 5869 (at most 255 blocks of
/// HKDF-SHA384's 48 bytes, and no bytes for a length of nought) and RFC
/// 9180 section 4 (`I2OSP(L, 2)`, two bytes): an export of no bytes and of
/// 12240 bytes is given, of 12241 refused by HKDF, and of 65536 refused
/// before HKDF is asked.
#[test]
fn an_export_of_nought_bytes_is_none_and_one_beyond_hkdf_or_two_bytes_is_refused() {
    let (encapsulated, sender) =
        SenderContext::new(recipient().public_key(), b"").expect("a context");
    let receiver = RecipientContext::new(recipient(), &encapsulated, b"").expect("a context");
    // The export of no bytes is none, on either side (RFC 5869 section
    // 2.3), which OpenSSL's HKDF is not asked for.
    sender.export(b"context", &mut []).expect("exported");
    receiver.export(b"context", &mut []).expect("exported");
    let mut longest = vec![0u8; 255 * 48];
    sender.export(b"context", &mut longest).expect("exported");
    let mut again = vec![0u8; 255 * 48];
    receiver.export(b"context", &mut again).expect("exported");
    assert_eq!(longest, again);
    assert!(
        sender
            .export(b"context", &mut vec![0u8; 255 * 48 + 1])
            .is_err()
    );
    let said = atomos_error::said(
        &receiver
            .export(b"context", &mut vec![0u8; 65_536])
            .expect_err("refused"),
    );
    assert!(said.contains("at most 65535 bytes long"), "{said}");
}

/// Technique: inspection of the printed form. Oracle: the crate's rule
/// that nothing of a secret is printed (decision 0156).
#[test]
fn keys_and_contexts_print_nothing_of_their_secrets() {
    let (encapsulated, sender) =
        SenderContext::new(recipient().public_key(), b"").expect("a context");
    let receiver = RecipientContext::new(recipient(), &encapsulated, b"").expect("a context");
    assert_eq!(format!("{:?}", recipient()), "PrivateKey");
    assert_eq!(format!("{:?}", recipient().public_key()), "PublicKey");
    assert_eq!(format!("{encapsulated:?}"), "EncapsulatedKey");
    assert_eq!(format!("{sender:?}"), "SenderContext { sequence: 0, .. }");
    assert_eq!(
        format!("{receiver:?}"),
        "RecipientContext { sequence: 0, .. }"
    );
}

/// Where a bit is flipped in [`a_flipped_bit_anywhere_is_refused`].
#[derive(Debug, Clone, Copy)]
enum Flipped {
    /// The encapsulated key.
    Encapsulated,
    /// The sealed message: its ciphertext or its tag.
    Sealed,
    /// The recipient's `info`.
    Info,
    /// The message's associated data.
    Aad,
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Technique: property (round trip). Oracle: RFC 9180 section 5.2 --
    /// what a sender's context seals, the recipient's context of the same
    /// encapsulated key and `info` opens, message by message in order, and
    /// both export the same secrets.
    #[test]
    fn what_a_sender_seals_its_recipient_opens_in_order(
        info in proptest::collection::vec(any::<u8>(), 0..64),
        messages in proptest::collection::vec(
            (
                proptest::collection::vec(any::<u8>(), 0..32),
                proptest::collection::vec(any::<u8>(), 0..1024),
            ),
            1..4,
        ),
        exporter_context in proptest::collection::vec(any::<u8>(), 0..32),
        length in 0usize..128,
    ) {
        let (encapsulated, mut sender) =
            SenderContext::new(recipient().public_key(), &info).expect("a context");
        let read = EncapsulatedKey::read(encapsulated.bytes()).expect("read again");
        let mut receiver = RecipientContext::new(recipient(), &read, &info).expect("a context");
        for (aad, plain) in &messages {
            let sealed = sender.seal(aad, plain).expect("sealed");
            prop_assert_eq!(sealed.len(), plain.len() + TAG);
            let opened = receiver.open(aad, &sealed).expect("opened");
            prop_assert_eq!(opened.expose_secret(), plain);
        }
        let (mut sent, mut received) = (vec![0u8; length], vec![0u8; length]);
        sender.export(&exporter_context, &mut sent).expect("exported");
        receiver.export(&exporter_context, &mut received).expect("exported");
        prop_assert_eq!(sent, received);
    }

    /// Technique: property (fault injection by one bit). Oracle: RFC 9180
    /// section 5.2 and FIPS 203's implicit rejection -- a bit flipped in
    /// the encapsulated key, the sealed message, `info` or the associated
    /// data leaves nothing to open: the key is refused, or the message is.
    #[test]
    fn a_flipped_bit_anywhere_is_refused(
        flipped in prop_oneof![
            Just(Flipped::Encapsulated),
            Just(Flipped::Sealed),
            Just(Flipped::Info),
            Just(Flipped::Aad),
        ],
        position in any::<prop::sample::Index>(),
        bit in 0u8..8,
        plain in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let (encapsulated, mut sender) =
            SenderContext::new(recipient().public_key(), b"info").expect("a context");
        let sealed = sender.seal(b"aad", &plain).expect("sealed");
        let (mut enc, mut sealed, mut info, mut aad) =
            (encapsulated.bytes().to_vec(), sealed, b"info".to_vec(), b"aad".to_vec());
        let target = match flipped {
            Flipped::Encapsulated => &mut enc,
            Flipped::Sealed => &mut sealed,
            Flipped::Info => &mut info,
            Flipped::Aad => &mut aad,
        };
        let at = position.index(target.len());
        target[at] ^= 1 << bit;
        let opened = EncapsulatedKey::read(&enc)
            .and_then(|read| RecipientContext::new(recipient(), &read, &info))
            .map(|mut receiver| receiver.open(&aad, &sealed));
        prop_assert!(!matches!(opened, Ok(Ok(_))), "{:?} at {} opened", flipped, at);
    }

    /// Technique: property (determinism and injectivity). Oracle:
    /// draft-ietf-hpke-pq-05 section 4 -- `DeriveKeyPair` is a function of
    /// its key material: the same material derives the same key, and two
    /// materials two keys.
    #[test]
    fn a_key_is_its_material_s_and_another_material_s_another(
        one in proptest::collection::vec(any::<u8>(), KEY_MATERIAL..2 * KEY_MATERIAL),
        other in proptest::collection::vec(any::<u8>(), KEY_MATERIAL..2 * KEY_MATERIAL),
    ) {
        let derived = |bytes: &[u8]| {
            PrivateKey::derive(&atomos_secret::bytes(bytes))
                .expect("a key")
                .public_key()
                .bytes()
                .to_vec()
        };
        let first = derived(&one);
        prop_assert_eq!(&first, &derived(&one));
        prop_assert_eq!(first == derived(&other), one == other);
    }
}
