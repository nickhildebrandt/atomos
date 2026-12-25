// SPDX-License-Identifier: Apache-2.0

//! The contact key's derivations: each its own, each the same every time,
//! each another for another key; the version number always admissible.

use atomos_secret::SecretBox;
use proptest::prelude::*;

use super::{ContactKey, TAKEN, admissible, number_of};

fn key(byte: u8) -> ContactKey {
    ContactKey::new(SecretBox::new(Box::new([byte; 32])))
}

#[test]
fn reserved_and_taken_numbers_are_not_admissible() {
    for (first, last) in TAKEN {
        assert!(first <= last, "{first:#x}");
        for number in [first, last] {
            assert!(!admissible(number), "{number:#x}");
        }
    }
    // IANA's registry as read on 2026-12-24, whole, and the working group's
    // listed versions the review named: Google's T050 and T051, mvfst's.
    for number in [
        0x0000_0000,
        0x0000_0001,
        0x5130_3433,
        0x5130_3436,
        0x5130_3530,
        0x6b33_43cf,
        0x6f7d_c0fd,
        0x709a_50c4,
        0xef7d_c0fd,
        0x5430_3530,
        0x5430_3531,
        0xface_b001,
        0xface_b002,
        0xface_b00e,
        0x5130_3430,
        0x5147_4f01,
    ] {
        assert!(!admissible(number), "{number:#x}");
    }
    for number in [
        0x0000_ffff,
        0x1a2a_3a4a,
        0xfafa_fafa,
        0xff00_001d,
        0xff00_0000,
    ] {
        assert!(!admissible(number), "{number:#x}");
    }
    for number in [
        0x4000_0000,
        0x5899_bf1d,
        0x6b33_42cf,
        0x1a2a_3a4b,
        0x7130_3530,
    ] {
        assert!(admissible(number), "{number:#x}");
    }
    assert!(!admissible(0xff01_0000), "a draft's range, all of 0xff");
}

#[test]
fn a_number_derived_onto_a_taken_or_greasing_one_is_moved_off_it() {
    assert_eq!(number_of(0x6b33_43cf_u32.to_be_bytes()), 0x4b33_43cf);
    assert_eq!(number_of(0x709a_50c4_u32.to_be_bytes()), 0x509a_50c4);
    // Q050 went to Q040 by the former one-bit move; now off every family.
    assert_eq!(number_of(0x5130_3530_u32.to_be_bytes()), 0x7130_3530);
    assert_eq!(number_of(0x5430_3530_u32.to_be_bytes()), 0x7430_3530);
    assert_eq!(number_of(0x4a5a_6a7a_u32.to_be_bytes()), 0x4a5a_6a7b);
    assert_eq!(number_of(0xffff_ffff_u32.to_be_bytes()), 0x7fff_ffff);
}

#[test]
fn every_taken_number_a_derivation_can_reach_is_moved_onto_an_admissible_one() {
    // Every number of every taken range inside the derived range, `0x4...`
    // to `0x7...`, whose last nibble is not `a`: each moved off by the flip.
    let mut walked = 0;
    for (first, last) in TAKEN {
        for number in first.max(0x4000_0000)..=last.min(0x7fff_ffff) {
            if number & 0x0f == 0x0a {
                continue;
            }
            walked += 1;
            assert!(admissible(number_of(number.to_be_bytes())), "{number:#x}");
        }
    }
    assert_eq!(walked, 4_340, "the ranges walked");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_derived_number_is_admissible(bytes in any::<[u8; 4]>()) {
        prop_assert!(admissible(number_of(bytes)));
    }
}

#[test]
fn a_key_derives_the_same_version_and_key_every_time_and_another_key_others() {
    let (one, again, other) = (key(1), key(1), key(2));
    let version = one.version().expect("derived");
    assert_eq!(version.number(), again.version().expect("derived").number());
    assert_ne!(version.number(), other.version().expect("derived").number());
    assert!(admissible(version.number()));
    assert_eq!(
        one.psk().expect("derived").expose_secret(),
        again.psk().expect("derived").expose_secret()
    );
    assert_ne!(
        one.psk().expect("derived").expose_secret(),
        other.psk().expect("derived").expose_secret()
    );
    // Each use its own bytes: the salt is not the start of the key, nor the
    // Retry key's.
    let psk = one.psk().expect("derived");
    assert_ne!(&psk.expose_secret()[..20], version.salt.expose_secret());
    assert_ne!(
        &version.salt.expose_secret()[..16],
        version.retry_key.expose_secret()
    );
    assert_eq!(format!("{one:?}"), "ContactKey { .. }");
}

#[test]
fn another_project_s_retry_tag_does_not_check() {
    let (one, other) = (key(1).version().expect("v"), key(2).version().expect("v"));
    let mut retry = b"a retry packet".to_vec();
    retry.extend_from_slice(
        &one.retry_tag(b"original", b"a retry packet")
            .expect("tagged"),
    );
    assert!(one.retry_is_valid(b"original", &retry));
    assert!(!other.retry_is_valid(b"original", &retry));
    assert!(
        !one.retry_is_valid(b"another!", &retry),
        "answering another Initial"
    );
}
